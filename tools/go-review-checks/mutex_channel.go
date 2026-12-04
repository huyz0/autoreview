package main

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

const mutexChannelDeadlock = "go-review-mutex-channel-deadlock"

func checkMutexChannelCycle(pass *analysis.Pass, launch *ssa.Go, index int) {
	worker := launch.Call.StaticCallee()
	workerLock := firstWorkerCall(worker, false)
	if workerLock == nil || len(workerLock.Call.Args) != 1 || !workerLock.Pos().IsValid() {
		return
	}
	target := workerLock.Call.Args[0]
	if operation := mutexOperation(workerLock, target); operation != "Lock" && operation != "RLock" {
		return
	}
	owner, ok := workerParentValue(launch, worker, target).(*ssa.Alloc)
	if !ok || owner.Block() != launch.Block() || (!namedPointer(owner.Type(), "sync", "Mutex") && !namedPointer(owner.Type(), "sync", "RWMutex")) {
		return
	}
	signal := originalChannel(workerSignalAfter(workerLock))
	channel, ok := originalChannel(workerParentValue(launch, worker, signal)).(*ssa.MakeChan)
	if !ok || channel.Block() != launch.Block() {
		return
	}
	closure, _ := launch.Call.Value.(*ssa.MakeClosure)
	block := launch.Block()
	for _, instruction := range block.Instrs[index+1:] {
		if _, exits := instruction.(*ssa.RunDefers); exits {
			return
		}
		receive, ok := instruction.(*ssa.UnOp)
		if !ok || receive.Op != token.ARROW || !receive.Pos().IsValid() || !privateCycleChannel(channel, receive, launch, closure) {
			continue
		}
		if parentLock := lockHeldUntilReceive(owner, launch, closure, receive); parentLock != nil &&
			consistentDominatingBranches(block) {
			pass.Report(analysis.Diagnostic{Pos: receive.Pos(), Category: mutexChannelDeadlock,
				Message: "This receive waits for a worker that cannot acquire the mutex held by the receiver. Release the mutex before waiting for the worker.",
				Related: []analysis.RelatedInformation{
					{Pos: parentLock.Pos(), Message: "The receiving goroutine holds this mutex."},
					{Pos: workerLock.Pos(), Message: "The worker needs the same mutex before it can signal on the channel."},
				}})
		}
		return
	}
}

func workerSignalAfter(lock *ssa.Call) ssa.Value {
	instructions := lock.Block().Instrs
	start := slices.Index(instructions, ssa.Instruction(lock)) + 1
	for _, instruction := range instructions[start:] {
		if send, ok := instruction.(*ssa.Send); ok {
			return send.Chan
		}
		if channel := closedChannel(instruction); channel != nil {
			return channel
		}
	}
	return nil
}

func privateCycleChannel(channel *ssa.MakeChan, receive *ssa.UnOp, launch *ssa.Go, closure *ssa.MakeClosure) bool {
	source := originalChannel(receive.X)
	if source == channel {
		return onlyUsedBy(channel, launch, closure, receive)
	}
	load, ok := source.(*ssa.UnOp)
	if !ok || load.Op != token.MUL || closure == nil {
		return false
	}
	initial := closureCellInitialization(load.X, closure, true)
	return initial != nil && originalChannel(initial.Val) == channel && onlyUsedBy(channel, initial) &&
		onlyUsedBy(load.X, initial, closure, load) && onlyUsedBy(load, receive)
}

// The only immediate acquisition must precede launch. Any immediate release
// must follow the receive. The remaining uses keep the mutex with these two
// goroutines, even if the owner's deferred release is registered before launch.
func lockHeldUntilReceive(owner *ssa.Alloc, launch *ssa.Go, closure *ssa.MakeClosure, receive *ssa.UnOp) *ssa.Call {
	if owner.Referrers() == nil {
		return nil
	}
	var acquired *ssa.Call
	for _, use := range *owner.Referrers() {
		if _, debug := use.(*ssa.DebugRef); debug || use == launch || use == closure {
			continue
		}
		switch mutexOperation(use, owner) {
		case "Lock":
			if acquired != nil || use.Block() != launch.Block() || !use.Pos().IsValid() || !instructionPrecedes(use, launch) {
				return nil
			}
			acquired = use.(*ssa.Call)
		case "Unlock":
			if !instructionPrecedes(receive, use) {
				return nil
			}
		case "deferred release":
		default:
			return nil
		}
	}
	return acquired
}
