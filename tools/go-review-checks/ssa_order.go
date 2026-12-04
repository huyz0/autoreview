package main

import (
	"go/ast"
	"go/constant"
	"go/token"
	"iter"

	"golang.org/x/tools/go/ssa"
)

type instructionSite struct {
	block *ssa.BasicBlock
	index int
	pos   token.Pos
}

// A branch contributes a fact only when one edge dominates the destination.
func dominatingConditionals(destination *ssa.BasicBlock) iter.Seq2[*ssa.If, bool] {
	return func(yield func(*ssa.If, bool) bool) {
		for block := destination.Idom(); block != nil; block = block.Idom() {
			if len(block.Succs) != 2 || len(block.Instrs) == 0 {
				continue
			}
			branch, ok := block.Instrs[len(block.Instrs)-1].(*ssa.If)
			if !ok {
				continue
			}
			left, right := block.Succs[0], block.Succs[1]
			trueEdge := len(left.Preds) == 1 && left.Dominates(destination)
			falseEdge := len(right.Preds) == 1 && right.Dominates(destination)
			if trueEdge != falseEdge && !yield(branch, trueEdge) {
				return
			}
		}
	}
}

// Recognize repeated tests on the same SSA value so a contradictory exit
// does not become a witness.
func consistentDominatingBranches(destination *ssa.BasicBlock) bool {
	type fact struct {
		value      ssa.Value
		compareNil bool
	}
	known := make(map[fact]bool)
	for branch, trueEdge := range dominatingConditionals(destination) {
		value, expected := branch.Cond, trueEdge
		for unary, ok := value.(*ssa.UnOp); ok && unary.Op == token.NOT; unary, ok = value.(*ssa.UnOp) {
			value, expected = unary.X, !expected
		}
		if literal, ok := value.(*ssa.Const); ok && literal.Value != nil && literal.Value.Kind() == constant.Bool {
			if constant.BoolVal(literal.Value) != expected {
				return false
			}
			continue
		}
		key := fact{value: value}
		if operand, nilEdge := nilCheckedValue(value); operand != nil {
			key = fact{value: operand, compareNil: true}
			expected = expected == (nilEdge == 0)
		}
		if previous, exists := known[key]; exists && previous != expected {
			return false
		}
		known[key] = expected
	}
	return true
}

func precedingInstruction(block *ssa.BasicBlock, index int, candidates []instructionSite) token.Pos {
	for _, candidate := range candidates {
		if candidate.block == block && candidate.index < index ||
			candidate.block != block && candidate.block.Dominates(block) {
			return candidate.pos
		}
	}
	return token.NoPos
}

func instructionPrecedes(before, after ssa.Instruction) bool {
	if before.Block() != after.Block() {
		return before.Block().Dominates(after.Block())
	}
	for _, instruction := range after.Block().Instrs {
		if instruction == after {
			return false
		}
		if instruction == before {
			return true
		}
	}
	return false
}

func valueObserved(value ssa.Value) bool {
	users := value.Referrers()
	if users == nil {
		return true
	}
	for _, user := range *users {
		if _, debug := user.(*ssa.DebugRef); !debug {
			return true
		}
	}
	return false
}

func callResult(call *ssa.Call, index int) *ssa.Extract {
	if referrers := call.Referrers(); referrers != nil {
		for _, reference := range *referrers {
			if result, ok := reference.(*ssa.Extract); ok && result.Index == index {
				return result
			}
		}
	}
	return nil
}

func callResultObserved(call *ssa.Call, index int) bool {
	if call.Referrers() == nil {
		return true
	}
	for _, use := range *call.Referrers() {
		if result, ok := use.(*ssa.Extract); ok && result.Index == index && valueObserved(result) {
			return true
		}
	}
	return false
}

func originalInterface(value ssa.Value) ssa.Value {
	for {
		change, ok := value.(*ssa.ChangeInterface)
		if !ok {
			return value
		}
		value = change.X
	}
}

func returnPosition(function *ssa.Function, exit *ssa.Return) token.Pos {
	if pos := exit.Pos(); pos.IsValid() {
		return pos
	}
	switch source := function.Syntax().(type) {
	case *ast.FuncDecl:
		return source.Body.Rbrace
	case *ast.FuncLit:
		return source.Body.Rbrace
	}
	return token.NoPos
}

func explicitReturnPositions(functions []*ssa.Function) map[token.Pos]bool {
	positions := make(map[token.Pos]bool)
	for _, function := range functions {
		for _, block := range function.Blocks {
			if len(block.Instrs) == 0 || !function.Blocks[0].Dominates(block) {
				continue
			}
			if exit, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return); ok && exit.Pos().IsValid() && consistentDominatingBranches(block) {
				positions[exit.Pos()] = true
			}
		}
	}
	return positions
}
