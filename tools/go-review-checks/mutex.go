package main

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

const (
	doubleLock     = "go-review-local-mutex-locked-twice"
	unlockUnlocked = "go-review-local-mutex-unlocked-without-lock"
)

var mutexAnalyzer = &analysis.Analyzer{
	Name:     "autoreview_local_mutex",
	Doc:      "check provable acquisitions, releases, and channel wait cycles involving local mutexes",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		functions := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs
		for _, function := range functions {
			for _, block := range function.Blocks {
				for index, instruction := range block.Instrs {
					switch instruction := instruction.(type) {
					case *ssa.Alloc:
						if localMutex(instruction) {
							checkMutexOperations(pass, instruction, index)
						}
					case *ssa.Go:
						checkMutexChannelCycle(pass, instruction, index)
					}
				}
			}
		}
		return nil, nil
	},
}

func localMutex(owner *ssa.Alloc) bool {
	pointer, ok := types.Unalias(owner.Type()).(*types.Pointer)
	if !ok || (!isNamed(pointer.Elem(), "sync", "Mutex") && !isNamed(pointer.Elem(), "sync", "RWMutex")) {
		return false
	}
	users := owner.Referrers()
	if users == nil || len(*users) == 0 {
		return false
	}
	for _, use := range *users {
		if _, debug := use.(*ssa.DebugRef); debug {
			continue
		}
		switch mutexOperation(use, owner) {
		case "Lock", "Unlock", "RLock", "RUnlock", "deferred release":
		case "TryLock", "TryRLock":
			if !localTryResult(use.(*ssa.Call), use.Block()) {
				return false
			}
		case "":
			return false
		}
	}
	return true
}

func mutexOperation(instruction ssa.Instruction, owner ssa.Value) string {
	var call *ssa.CallCommon
	switch instruction := instruction.(type) {
	case *ssa.Call:
		call = instruction.Common()
	case *ssa.Defer:
		call = instruction.Common()
	default:
		return ""
	}
	if len(call.Args) != 1 || call.Args[0] != owner {
		return ""
	}
	function := call.StaticCallee()
	if function == nil || function.Signature.Recv() == nil {
		return ""
	}
	method, _ := function.Object().(*types.Func)
	if method == nil || method.Pkg() == nil || method.Pkg().Path() != "sync" {
		return ""
	}
	name := method.Name()
	if _, deferred := instruction.(*ssa.Defer); deferred {
		if name == "Unlock" || name == "RUnlock" {
			return "deferred release"
		}
		return ""
	}
	switch name {
	case "Lock", "Unlock", "RLock", "RUnlock", "TryLock", "TryRLock":
		return name
	}
	return ""
}

// Constrain a try result to a branch at the end of this block. Results
// combined with other conditions or used in another block need more facts.
func localTryResult(value ssa.Value, block *ssa.BasicBlock) bool {
	users := value.Referrers()
	if users == nil {
		return false
	}
	for _, use := range *users {
		switch use := use.(type) {
		case *ssa.DebugRef:
		case *ssa.If:
			if use.Block() != block {
				return false
			}
		case *ssa.UnOp:
			if use.Op != token.NOT || use.Block() != block || !localTryResult(use, block) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

type mutexState struct {
	writer, mixed bool
	readers       int
	previous      token.Pos
}

func mergeMutexStates(left, right mutexState) mutexState {
	if left.mixed || right.mixed || left.writer != right.writer || left.readers != right.readers {
		return mutexState{mixed: true}
	}
	if left.previous != right.previous {
		left.previous = token.NoPos
	}
	return left
}

func checkMutexOperations(pass *analysis.Pass, owner *ssa.Alloc, index int) {
	allocation := owner.Block()
	entries := map[*ssa.BasicBlock]mutexState{allocation: {previous: owner.Pos()}}
	queued := map[*ssa.BasicBlock]bool{allocation: true}
	pending := []*ssa.BasicBlock{allocation}
	for len(pending) > 0 {
		block := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		delete(queued, block)
		state, edge, issue := runMutexBlock(owner, index, block, entries[block])
		if issue != nil {
			continue
		}
		for candidate, successor := range block.Succs {
			if successor == allocation || (edge >= 0 && edge != candidate) {
				continue
			}
			incoming := state
			if previous, reached := entries[successor]; reached {
				incoming = mergeMutexStates(previous, state)
				if previous == incoming {
					continue
				}
			}
			entries[successor] = incoming
			if !queued[successor] {
				queued[successor] = true
				pending = append(pending, successor)
			}
		}
	}
	// Report from the final states. A later incoming edge can make an
	// initially precise state ambiguous.
	for _, block := range allocation.Parent().Blocks {
		if state, reached := entries[block]; reached && consistentDominatingBranches(block) {
			if _, _, issue := runMutexBlock(owner, index, block, state); issue != nil && issue.Pos.IsValid() {
				pass.Report(*issue)
				return
			}
		}
	}
}

func runMutexBlock(owner *ssa.Alloc, index int, block *ssa.BasicBlock, state mutexState) (mutexState, int, *analysis.Diagnostic) {
	if state.mixed {
		return state, -1, nil
	}
	instructions := block.Instrs
	if block == owner.Block() {
		instructions = instructions[index+1:]
	}
	edge := -1
	for _, instruction := range instructions {
		var rule, message, evidence string
		switch mutexOperation(instruction, owner) {
		case "Lock":
			if state.writer || state.readers > 0 {
				rule, message, evidence = doubleLock, "This Lock blocks because the same local mutex is already held.", "This operation left the mutex locked."
			}
			state.writer = true
		case "RLock":
			if state.writer {
				rule, message, evidence = doubleLock, "This RLock blocks because the same local mutex is write-locked.", "The write lock was acquired here."
			}
			state.readers++
		case "Unlock":
			if !state.writer {
				rule, message, evidence = unlockUnlocked, "This Unlock is invalid because the local mutex is unlocked for writing.", "The last known mutex state was established here."
			}
			state.writer = false
		case "RUnlock":
			if state.readers == 0 {
				rule, message, evidence = unlockUnlocked, "This RUnlock is invalid because the local mutex has no read lock.", "The last known mutex state was established here."
			}
			state.readers--
		case "TryLock":
			acquired := !state.writer && state.readers == 0
			edge = mutexTryEdge(instruction.(*ssa.Call), edge, acquired)
			if !acquired {
				continue
			}
			state.writer = true
		case "TryRLock":
			acquired := !state.writer
			edge = mutexTryEdge(instruction.(*ssa.Call), edge, acquired)
			if !acquired {
				continue
			}
			state.readers++
		default:
			continue
		}
		if rule != "" {
			issue := &analysis.Diagnostic{Pos: instruction.Pos(), Category: rule, Message: message}
			if state.previous.IsValid() {
				issue.Related = []analysis.RelatedInformation{{Pos: state.previous, Message: evidence}}
			}
			return state, edge, issue
		}
		state.previous = instruction.Pos()
	}
	return state, edge, nil
}

func mutexTryEdge(call *ssa.Call, edge int, acquired bool) int {
	instructions := call.Block().Instrs
	branch, _ := instructions[len(instructions)-1].(*ssa.If)
	if branch == nil {
		return edge
	}
	value := branch.Cond
	for negation, ok := value.(*ssa.UnOp); ok && negation.Op == token.NOT; negation, ok = value.(*ssa.UnOp) {
		value, acquired = negation.X, !acquired
	}
	if value != call {
		return edge
	}
	if acquired {
		return 0
	}
	return 1
}
