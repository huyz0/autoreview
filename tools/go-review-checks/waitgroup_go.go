package main

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

func checkWaitGroupGo(pass *analysis.Pass, owner *ssa.Alloc) {
	var launch *ssa.Call
	var callback *ssa.MakeClosure
	for _, use := range *owner.Referrers() {
		switch use := use.(type) {
		case *ssa.MakeClosure:
			if callback != nil {
				return
			}
			callback = use
		case *ssa.Call:
			switch waitGroupMethod(use, owner) {
			case "Wait":
			case "Go":
				if launch != nil || use.Block() != owner.Block() {
					return
				}
				launch = use
			default:
				return
			}
		case *ssa.DebugRef:
		default:
			return
		}
	}
	if launch == nil || callback == nil || launch.Call.Args[1] != callback || callback.Referrers() == nil {
		return
	}
	for _, reference := range *callback.Referrers() {
		if reference != launch {
			if _, debug := reference.(*ssa.DebugRef); !debug {
				return
			}
		}
	}
	if done := callbackDone(callback, owner); done.IsValid() && launch.Pos().IsValid() {
		pass.Report(analysis.Diagnostic{
			Pos: done, Category: extraWaitGroupDone,
			Message: "WaitGroup.Go decrements this group when the task returns. The callback's extra Done can make its counter negative.",
			Related: []analysis.RelatedInformation{{Pos: launch.Pos(), Message: "WaitGroup.Go owns the task's counter increment and decrement."}},
		})
	}
}

func callbackDone(callback *ssa.MakeClosure, owner *ssa.Alloc) token.Pos {
	function, ok := callback.Fn.(*ssa.Function)
	index := slices.Index(callback.Bindings, ssa.Value(owner))
	if !ok || index < 0 || len(function.Blocks) == 0 {
		return token.NoPos
	}
	entry := function.Blocks[0]
	if len(entry.Succs) != 0 {
		return token.NoPos
	}
	bound := function.FreeVars[index]
	if bound.Referrers() == nil {
		return token.NoPos
	}
	var done token.Pos
	for _, use := range *bound.Referrers() {
		if _, debug := use.(*ssa.DebugRef); debug {
			continue
		}
		call, ok := use.(ssa.CallInstruction)
		if !ok || done.IsValid() || groupMethod(call.Common(), bound) != "Done" {
			return token.NoPos
		}
		switch call.(type) {
		case *ssa.Call, *ssa.Defer:
			if use.Block() == entry {
				done = call.Pos()
			}
		default:
			return token.NoPos
		}
	}
	if _, returns := entry.Instrs[len(entry.Instrs)-1].(*ssa.Return); returns {
		return done
	}
	return token.NoPos
}
