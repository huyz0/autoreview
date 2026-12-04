package main

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

const (
	staleErrorGuard = "go-review-stale-error-guard"
	zeroErrorReturn = "go-review-zero-error-returned-after-failure"
)

var errorReturnAnalyzer = &analysis.Analyzer{
	Name:     "autoreview_error_returns",
	Doc:      "check local error guards, error wrappers, and fixed-width reads",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		returns := make(map[token.Pos]*ast.ReturnStmt)
		for _, file := range pass.Files {
			ast.Inspect(file, func(node ast.Node) bool {
				if result, ok := node.(*ast.ReturnStmt); ok {
					returns[result.Pos()] = result
				}
				return true
			})
		}
		functions := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs
		for _, function := range functions {
			checkErrorReturns(pass, function, returns)
			checkFixedWidthReads(pass, function)
		}
		checkPathErrorComparisons(pass, functions)
		return nil, nil
	},
}

func checkErrorReturns(pass *analysis.Pass, function *ssa.Function, returns map[token.Pos]*ast.ReturnStmt) {
	slot := singleErrorResult(function.Signature.Results())
	if slot < 0 {
		return
	}
	for _, block := range function.Blocks {
		if len(block.Succs) != 2 || len(block.Instrs) == 0 || !function.Blocks[0].Dominates(block) {
			continue
		}
		branch, ok := block.Instrs[len(block.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		checked, nilEdge := nilCheckedValue(branch.Cond)
		if checked == nil || !builtinErrorType(checked.Type()) || !branch.Cond.Pos().IsValid() || !consistentDominatingBranches(block) {
			continue
		}
		failure := directErrorReturn(block.Succs[1-nilEdge], slot)
		if failure == nil {
			continue
		}
		if origin := errorCall(checked); origin != nil && origin.Block() == block {
			checkZeroErrorReturn(pass, slot, failure, returns[failure.Pos()], branch.Cond.Pos())
		} else {
			checkStaleErrorGuard(pass, branch, checked, failure.Results[slot], nilEdge, slot)
		}
	}
}

func builtinErrorType(typ types.Type) bool {
	return types.Identical(typ, types.Universe.Lookup("error").Type())
}

func singleErrorResult(results *types.Tuple) int {
	slot := -1
	for index := 0; index < results.Len(); index++ {
		if builtinErrorType(results.At(index).Type()) {
			if slot >= 0 {
				return -1
			}
			slot = index
		}
	}
	return slot
}

func directErrorReturn(block *ssa.BasicBlock, slot int) *ssa.Return {
	if len(block.Preds) != 1 || len(block.Instrs) != 1 {
		return nil
	}
	result, _ := block.Instrs[0].(*ssa.Return)
	if result != nil && slot < len(result.Results) {
		return result
	}
	return nil
}

func errorCall(result ssa.Value) *ssa.Call {
	if result == nil || !builtinErrorType(result.Type()) {
		return nil
	}
	if extract, ok := result.(*ssa.Extract); ok {
		result = extract.Tuple
	}
	call, _ := result.(*ssa.Call)
	return call
}

func checkZeroErrorReturn(pass *analysis.Pass, slot int, failure *ssa.Return, source *ast.ReturnStmt, guard token.Pos) {
	if source == nil || len(source.Results) != len(failure.Results) || !ssaNil(failure.Results[slot]) {
		return
	}
	identifier, _ := ast.Unparen(source.Results[slot]).(*ast.Ident)
	if identifier == nil {
		return
	}
	if variable, ok := pass.TypesInfo.Uses[identifier].(*types.Var); ok && builtinErrorType(variable.Type()) {
		reportContract(pass, zeroErrorReturn, identifier, "This error variable is nil on the failure branch. Return the error that was checked or wrap it.",
			guard, "This branch runs when the call returned a non-nil error.")
	}
}

func ssaNil(value ssa.Value) bool {
	literal, ok := value.(*ssa.Const)
	return ok && literal.IsNil()
}

func checkStaleErrorGuard(pass *analysis.Pass, branch *ssa.If, checked, returned ssa.Value, nilEdge, slot int) {
	operation := errorCall(returned)
	if operation == nil || operation.Block() != branch.Block() || !operation.Pos().IsValid() {
		return
	}
	success := directErrorReturn(branch.Block().Succs[nilEdge], slot)
	if success == nil || !ssaNil(success.Results[slot]) {
		return
	}
	for ancestor, trueEdge := range dominatingConditionals(branch.Block()) {
		value, edge := nilCheckedValue(ancestor.Cond)
		if value == checked && trueEdge == (edge == 0) {
			item := analysis.Diagnostic{Pos: branch.Cond.Pos(), Category: staleErrorGuard,
				Message: "This condition checks an earlier error that is already known to be nil. Check the new error before returning success.",
				Related: []analysis.RelatedInformation{{Pos: operation.Pos(), Message: "This call produced the error returned by the guarded branch."}}}
			if prior := ancestor.Cond.Pos(); prior.IsValid() {
				item.Related = append(item.Related, analysis.RelatedInformation{Pos: prior, Message: "The earlier error is nil on this path."})
			}
			pass.Report(item)
			return
		}
	}
}
