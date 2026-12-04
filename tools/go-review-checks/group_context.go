package main

import (
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

const expiredGroupContext = "go-review-errgroup-context-after-wait"
const errgroupPackage = "golang.org/x/sync/errgroup"

var groupContextAnalyzer = &analysis.Analyzer{
	Name:     "autoreview_group_context",
	Doc:      "check errgroup context lifetime and limit changes with active workers",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		for _, function := range pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs {
			checkGroupContext(pass, function)
		}
		checkGroupLimits(pass)
		return nil, nil
	},
}

func checkGroupContext(pass *analysis.Pass, function *ssa.Function) {
	waits := make(map[ssa.Value][]instructionSite)
	for _, block := range function.Blocks {
		for index, inst := range block.Instrs {
			call, ok := inst.(*ssa.Call)
			if !ok || !groupWait(call) {
				continue
			}
			owner, ok := call.Call.Args[0].(*ssa.Extract)
			if ok && owner.Index == 0 {
				waits[owner.Tuple] = append(waits[owner.Tuple], instructionSite{block, index, inst.Pos()})
			}
		}
	}
	if len(waits) == 0 {
		return
	}
	for _, block := range function.Blocks {
		for index, inst := range block.Instrs {
			call, ok := inst.(*ssa.Call)
			if !ok || len(call.Call.Args) < 2 || !call.Pos().IsValid() {
				continue
			}
			method := call.Call.StaticCallee()
			if method == nil || method.Signature.Recv() == nil || !contextMethod(method.Signature.Recv().Type(), method.Name()) {
				continue
			}
			if previous := precedingInstruction(block, index, groupContextWaits(call.Call.Args[1], waits)); previous.IsValid() {
				pass.Report(analysis.Diagnostic{
					Pos: call.Pos(), Category: expiredGroupContext,
					Message: "The errgroup context has already been canceled. Use the parent context or create a new context for this operation.",
					Related: []analysis.RelatedInformation{{Pos: previous, Message: "Returning from this group's Wait cancels its derived context."}},
				})
			}
		}
	}
}

func groupWait(call *ssa.Call) bool {
	return groupMethodName(call) == "Wait" && len(call.Call.Args) == 1
}

func groupMethodName(call *ssa.Call) string {
	method := call.Call.StaticCallee()
	if method == nil || method.Signature.Recv() == nil {
		return ""
	}
	receiver, ok := types.Unalias(method.Signature.Recv().Type()).(*types.Pointer)
	if ok && isNamed(receiver.Elem(), errgroupPackage, "Group") {
		return method.Name()
	}
	return ""
}

func groupContextWaits(context ssa.Value, waits map[ssa.Value][]instructionSite) []instructionSite {
	part, ok := context.(*ssa.Extract)
	if !ok || part.Index != 1 {
		return nil
	}
	origin, ok := part.Tuple.(*ssa.Call)
	if !ok {
		return nil
	}
	factory := origin.Call.StaticCallee()
	if factory == nil || factory.Name() != "WithContext" || factory.Signature.Recv() != nil ||
		factory.Pkg == nil || factory.Pkg.Pkg.Path() != errgroupPackage {
		return nil
	}
	return waits[origin]
}
