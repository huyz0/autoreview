package main

import (
	"go/constant"
	"go/token"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

func checkStrandedWorker(pass *analysis.Pass, launch *ssa.Go) {
	callee := launch.Call.StaticCallee()
	send := firstWorkerSend(callee)
	if send == nil || !launch.Pos().IsValid() || !consistentDominatingBranches(launch.Block()) {
		return
	}
	channel := workerChannel(launch, callee, originalChannel(send.Chan))
	if channel == nil || !unbuffered(channel) {
		return
	}
	pass.Report(analysis.Diagnostic{
		Pos: launch.Pos(), Category: strandedWorkerSend,
		Message: "This goroutine sends on an unbuffered channel with no receiver. Retain a receiver or give the worker an effective cancellation path.",
		Related: []analysis.RelatedInformation{{Pos: channel.Pos(), Message: "This local channel is used only by the launched worker."}},
	})
}

func firstWorkerSend(callee *ssa.Function) *ssa.Send {
	if callee == nil || callee.Signature.Recv() != nil || len(callee.Blocks) == 0 {
		return nil
	}
	for _, instruction := range callee.Blocks[0].Instrs {
		switch instruction := instruction.(type) {
		case *ssa.Send:
			return instruction
		case *ssa.DebugRef, *ssa.ChangeType:
		case *ssa.UnOp:
			if _, captured := instruction.X.(*ssa.FreeVar); instruction.Op != token.MUL || !captured {
				return nil
			}
		default:
			return nil
		}
	}
	return nil
}

func firstWorkerCall(worker *ssa.Function, allowDefers bool) *ssa.Call {
	if worker == nil || worker.Signature.Recv() != nil || len(worker.Blocks) == 0 {
		return nil
	}
	for _, instruction := range worker.Blocks[0].Instrs {
		switch instruction := instruction.(type) {
		case *ssa.Call:
			return instruction
		case *ssa.Convert, *ssa.ChangeType, *ssa.ChangeInterface, *ssa.MakeInterface, *ssa.DebugRef:
		case *ssa.Defer:
			if !allowDefers {
				return nil
			}
		case *ssa.UnOp:
			if _, captured := instruction.X.(*ssa.FreeVar); instruction.Op != token.MUL || !captured {
				return nil
			}
		default:
			return nil
		}
	}
	return nil
}

func workerParentValue(launch *ssa.Go, worker *ssa.Function, target ssa.Value) ssa.Value {
	target = originalInterface(target)
	if index := slices.IndexFunc(worker.Params, func(parameter *ssa.Parameter) bool { return target == parameter }); index >= 0 && index < len(launch.Call.Args) {
		return originalInterface(launch.Call.Args[index])
	}
	closure, ok := launch.Call.Value.(*ssa.MakeClosure)
	if !ok || !onlyUsedBy(closure, launch) {
		return nil
	}
	if value, ok := target.(*ssa.FreeVar); ok {
		if index := slices.Index(worker.FreeVars, value); index >= 0 {
			return originalInterface(closure.Bindings[index])
		}
	}
	if load, ok := target.(*ssa.UnOp); ok && load.Op == token.MUL {
		if value, ok := load.X.(*ssa.FreeVar); ok {
			if index := slices.Index(worker.FreeVars, value); index >= 0 {
				if initial := closureCellInitialization(closure.Bindings[index], closure, true); initial != nil {
					return originalInterface(initial.Val)
				}
			}
		}
	}
	return nil
}

func workerChannel(launch *ssa.Go, callee *ssa.Function, sent ssa.Value) *ssa.MakeChan {
	for index, parameter := range callee.Params {
		if parameter == sent && index < len(launch.Call.Args) {
			return privateWorkerChannel(launch.Call.Args[index], launch)
		}
	}
	closure, ok := launch.Call.Value.(*ssa.MakeClosure)
	if !ok || !onlyUsedBy(closure, launch) {
		return nil
	}
	if bound, ok := sent.(*ssa.FreeVar); ok {
		if index := slices.Index(callee.FreeVars, bound); index >= 0 {
			return privateWorkerChannel(closure.Bindings[index], closure)
		}
	}
	if load, ok := sent.(*ssa.UnOp); ok && load.Op == token.MUL {
		if bound, ok := load.X.(*ssa.FreeVar); ok {
			if index := slices.Index(callee.FreeVars, bound); index >= 0 {
				return capturedWorkerChannel(closure.Bindings[index], closure)
			}
		}
	}
	return nil
}

func capturedWorkerChannel(binding ssa.Value, closure *ssa.MakeClosure) *ssa.MakeChan {
	if initial := closureCellInitialization(binding, closure, false); initial != nil {
		return privateWorkerChannel(initial.Val, initial)
	}
	return nil
}

// Recognize one initialization of a local captured cell. Some callers can
// allow reads from the cell when they do not need exclusive value ownership.
func closureCellInitialization(binding ssa.Value, closure *ssa.MakeClosure, allowReads bool) *ssa.Store {
	cell, ok := binding.(*ssa.Alloc)
	if !ok || cell.Referrers() == nil {
		return nil
	}
	var initial *ssa.Store
	for _, use := range *cell.Referrers() {
		if use == closure {
			continue
		}
		switch use := use.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if !allowReads || use.Op != token.MUL || use.X != cell {
				return nil
			}
		case *ssa.Store:
			if use.Addr != cell || initial != nil {
				return nil
			}
			initial = use
		default:
			return nil
		}
	}
	if initial != nil && instructionPrecedes(initial, closure) {
		return initial
	}
	return nil
}

func privateWorkerChannel(value ssa.Value, consumer ssa.Instruction) *ssa.MakeChan {
	channel, _ := originalChannel(value).(*ssa.MakeChan)
	if channel != nil && onlyUsedBy(channel, consumer) {
		return channel
	}
	return nil
}

func originalChannel(value ssa.Value) ssa.Value {
	for {
		change, ok := value.(*ssa.ChangeType)
		if !ok {
			return value
		}
		value = change.X
	}
}

func unbuffered(channel *ssa.MakeChan) bool {
	size, ok := channel.Size.(*ssa.Const)
	return ok && size.Value != nil && size.Value.Kind() == constant.Int && constant.Sign(size.Value) == 0
}

func onlyUsedBy(value ssa.Value, consumers ...ssa.Instruction) bool {
	refs := value.Referrers()
	if refs == nil || len(*refs) == 0 {
		return false
	}
	for _, reference := range *refs {
		if slices.Contains(consumers, reference) {
			continue
		}
		switch reference := reference.(type) {
		case *ssa.ChangeType:
			if !onlyUsedBy(reference, consumers...) {
				return false
			}
		case *ssa.DebugRef:
		default:
			return false
		}
	}
	return true
}
