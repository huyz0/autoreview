package main

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

const (
	commandPipeReadAfterWait = "go-review-process-pipe-read-after-wait"
	commandWaitRacesDrain    = "go-review-process-wait-before-pipe-drain"
)

type checkedCommandCall struct {
	call    *ssa.Call
	success *ssa.BasicBlock
}

func checkCommandPipeReads(pass *analysis.Pass, function *ssa.Function) {
	pipes, waits, starts := checkedCommandCalls(function)
	if len(pipes) == 0 || (len(waits) == 0 && len(starts) == 0) {
		return
	}
	for _, block := range function.Blocks {
		for index, instruction := range block.Instrs {
			call, ok := instruction.(*ssa.Call)
			if !ok || !call.Pos().IsValid() {
				continue
			}
			if commandMethod(call.Common()) == "Wait" && len(call.Call.Args) == 1 && slices.ContainsFunc(starts[commandOwner(call)], func(start *ssa.BasicBlock) bool {
				return start.Dominates(block)
			}) {
				checkUnjoinedPipeReader(pass, call, block.Instrs[:index], pipes)
			}
			pipe, ok := pipes[originalInterface(commandReadSource(call.Common()))]
			if !ok {
				continue
			}
			for _, wait := range waits[commandOwner(pipe.call)] {
				if pipe.success.Dominates(wait.call.Block()) && wait.success.Dominates(block) && consistentDominatingBranches(block) {
					pass.Report(analysis.Diagnostic{Pos: call.Pos(), Category: commandPipeReadAfterWait,
						Message: "Wait has already closed this command's output pipe. Finish reading the pipe before calling Wait.",
						Related: []analysis.RelatedInformation{
							{Pos: wait.call.Pos(), Message: "This Wait closes the output pipe."},
							{Pos: pipe.call.Pos(), Message: "The pipe belongs to the same command."},
						}})
					break
				}
			}
		}
	}
}

func checkedCommandCalls(function *ssa.Function) (map[ssa.Value]checkedCommandCall, map[ssa.Value][]checkedCommandCall, map[ssa.Value][]*ssa.BasicBlock) {
	pipes := make(map[ssa.Value]checkedCommandCall)
	waits := make(map[ssa.Value][]checkedCommandCall)
	starts := make(map[ssa.Value][]*ssa.BasicBlock)
	for _, block := range function.Blocks {
		if len(block.Succs) != 2 || len(block.Instrs) == 0 {
			continue
		}
		branch, ok := block.Instrs[len(block.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		result, nilEdge := nilCheckedValue(branch.Cond)
		call := errorCall(result)
		if call == nil || call.Block() != block || len(call.Call.Args) != 1 || !call.Pos().IsValid() {
			continue
		}
		success := block.Succs[nilEdge]
		if len(success.Preds) != 1 {
			continue
		}
		event := checkedCommandCall{call, success}
		switch commandMethod(call.Common()) {
		case "StdoutPipe", "StderrPipe":
			if pipe := callResult(call, 0); pipe != nil {
				pipes[pipe] = event
			}
		case "Wait":
			owner := commandOwner(call)
			waits[owner] = append(waits[owner], event)
		case "Start":
			owner := commandOwner(call)
			starts[owner] = append(starts[owner], success)
		}
	}
	return pipes, waits, starts
}

func checkUnjoinedPipeReader(pass *analysis.Pass, wait *ssa.Call, before []ssa.Instruction, pipes map[ssa.Value]checkedCommandCall) {
	owner := commandOwner(wait)
	for index := len(before) - 1; index >= 0; index-- {
		switch step := before[index].(type) {
		case *ssa.Go:
			pipe, ok := pipes[workerReadSource(step)]
			if ok && commandOwner(pipe.call) == owner && pipe.success.Dominates(wait.Block()) && consistentDominatingBranches(wait.Block()) {
				pass.Report(analysis.Diagnostic{Pos: wait.Pos(), Category: commandWaitRacesDrain,
					Message: "Wait can close the output pipe before the started reader finishes. Join the reader before calling Wait.",
					Related: []analysis.RelatedInformation{
						{Pos: step.Pos(), Message: "This goroutine reads the command's output pipe."},
						{Pos: pipe.call.Pos(), Message: "The output pipe belongs to the same command."},
					}})
				return
			}
		case *ssa.MakeClosure, *ssa.ChangeInterface, *ssa.ChangeType, *ssa.DebugRef:
		case *ssa.UnOp:
			if step.Op != token.MUL || step != wait.Call.Args[0] {
				return
			}
		default:
			// An intervening operation may wait for the reader to finish.
			return
		}
	}
}

// A command captured by a helper can be loaded from the same cell at each
// call site. Match those loads only if the cell has one reaching store and
// the closures that capture it only load its value.
func commandOwner(call *ssa.Call) ssa.Value {
	value := call.Call.Args[0]
	load, ok := value.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return value
	}
	cell, ok := load.X.(*ssa.Alloc)
	if !ok || cell.Referrers() == nil {
		return value
	}
	var initial *ssa.Store
	for _, use := range *cell.Referrers() {
		switch use := use.(type) {
		case *ssa.Store:
			if use.Addr != cell || initial != nil {
				return value
			}
			initial = use
		case *ssa.UnOp:
			if use.Op != token.MUL || use.X != cell {
				return value
			}
		case *ssa.MakeClosure:
			if !readOnlyCellCapture(use, cell) {
				return value
			}
		case *ssa.DebugRef:
		default:
			return value
		}
	}
	if initial != nil && instructionPrecedes(initial, load) {
		return initial.Val
	}
	return value
}

func readOnlyCellCapture(closure *ssa.MakeClosure, cell *ssa.Alloc) bool {
	function, ok := closure.Fn.(*ssa.Function)
	if !ok {
		return false
	}
	for index, binding := range closure.Bindings {
		if binding != cell {
			continue
		}
		value := function.FreeVars[index]
		if value.Referrers() == nil {
			return false
		}
		for _, use := range *value.Referrers() {
			switch use := use.(type) {
			case *ssa.UnOp:
				if use.Op != token.MUL || use.X != value {
					return false
				}
			case *ssa.DebugRef:
			default:
				return false
			}
		}
	}
	return true
}

func workerReadSource(launch *ssa.Go) ssa.Value {
	if source := commandReadSource(launch.Common()); source != nil {
		return originalInterface(source)
	}
	worker := launch.Call.StaticCallee()
	if read := firstWorkerCall(worker, true); read != nil {
		return workerParentValue(launch, worker, commandReadSource(read.Common()))
	}
	return nil
}

func commandMethod(call *ssa.CallCommon) string {
	method := call.StaticCallee()
	if method == nil || method.Signature.Recv() == nil {
		return ""
	}
	pointer, ok := types.Unalias(method.Signature.Recv().Type()).(*types.Pointer)
	if ok && isNamed(pointer.Elem(), "os/exec", "Cmd") {
		return method.Name()
	}
	return ""
}

func commandReadSource(call *ssa.CallCommon) ssa.Value {
	if call.IsInvoke() && len(call.Args) == 1 && call.Method.Name() == "Read" && call.Method.Pkg() != nil && call.Method.Pkg().Path() == "io" {
		return call.Value
	}
	function := call.StaticCallee()
	if function == nil || function.Pkg == nil || function.Pkg.Pkg.Path() != "io" || function.Signature.Recv() != nil {
		return nil
	}
	switch function.Name() {
	case "ReadAll":
		return call.Args[0]
	case "Copy", "CopyBuffer":
		return call.Args[1]
	}
	return nil
}
