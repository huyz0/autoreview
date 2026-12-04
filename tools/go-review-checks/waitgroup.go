package main

import (
	"go/constant"
	"go/token"
	"go/types"
	"math"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

const (
	waitGroupUnderflow = "go-review-local-waitgroup-negative-count"
	waitGroupBlocked   = "go-review-local-waitgroup-blocked"
	extraWaitGroupDone = "go-review-waitgroup-go-extra-done"
)

var waitGroupAnalyzer = &analysis.Analyzer{
	Name:     "autoreview_local_waitgroup",
	Doc:      "check a local WaitGroup with known sequential counter changes and no other owners",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		for _, function := range pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs {
			for _, block := range function.Blocks {
				for index, instruction := range block.Instrs {
					if owner, ok := instruction.(*ssa.Alloc); ok && isWaitGroupPointer(owner.Type()) && owner.Referrers() != nil {
						if localWaitGroup(owner, block) {
							checkWaitGroup(pass, owner, block.Instrs[index+1:])
						} else {
							checkWaitGroupGo(pass, owner)
						}
					}
				}
			}
		}
		return nil, nil
	},
}

func localWaitGroup(owner *ssa.Alloc, block *ssa.BasicBlock) bool {
	for _, use := range *owner.Referrers() {
		if use.Block() != block {
			return false
		}
		switch waitGroupMethod(use, owner) {
		case "Add", "Done", "Wait":
		default:
			return false
		}
	}
	return true
}

func waitGroupMethod(instruction ssa.Instruction, owner *ssa.Alloc) string {
	call, ok := instruction.(*ssa.Call)
	if !ok {
		return ""
	}
	return groupMethod(call.Common(), owner)
}

func isWaitGroupPointer(typ types.Type) bool {
	ptr, ok := types.Unalias(typ).(*types.Pointer)
	return ok && isNamed(ptr.Elem(), "sync", "WaitGroup")
}

func groupMethod(call *ssa.CallCommon, owner ssa.Value) string {
	if len(call.Args) == 0 || call.Args[0] != owner {
		return ""
	}
	method := call.StaticCallee()
	if method == nil || method.Signature.Recv() == nil || !isWaitGroupPointer(method.Signature.Recv().Type()) {
		return ""
	}
	return method.Name()
}

func checkWaitGroup(pass *analysis.Pass, owner *ssa.Alloc, instructions []ssa.Instruction) {
	var count int64
	var lastIncrease token.Pos
	for _, instruction := range instructions {
		switch waitGroupMethod(instruction, owner) {
		case "Wait":
			if count > 0 && instruction.Pos().IsValid() {
				item := analysis.Diagnostic{Pos: instruction.Pos(), Category: waitGroupBlocked,
					Message: "Wait blocks with a positive counter. This local WaitGroup can be decremented only by the goroutine now waiting."}
				if lastIncrease.IsValid() {
					item.Related = []analysis.RelatedInformation{{Pos: lastIncrease, Message: "The counter was incremented here."}}
				}
				pass.Report(item)
				return
			}
		case "Done":
			count--
		case "Add":
			call := instruction.(*ssa.Call)
			value, ok := call.Call.Args[1].(*ssa.Const)
			if !ok || value.Value == nil {
				return
			}
			delta, exact := constant.Int64Val(value.Value)
			if !exact || delta < math.MinInt32 || delta > math.MaxInt32 || count+delta > math.MaxInt32 {
				return
			}
			count += delta
			if delta > 0 {
				lastIncrease = instruction.Pos()
			}
		}
		if count < 0 && instruction.Pos().IsValid() {
			pass.Report(analysis.Diagnostic{Pos: instruction.Pos(), Category: waitGroupUnderflow,
				Message: "This operation makes the local WaitGroup counter negative and panics."})
			return
		}
	}
}
