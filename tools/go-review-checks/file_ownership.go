package main

import (
	"go/token"
	"go/types"
	"iter"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

const (
	fileNotClosed       = "go-review-owned-file-not-closed"
	fileNameBeforeCheck = "go-review-file-name-before-open-check"
)

func checkFileOwnership(pass *analysis.Pass, function *ssa.Function) {
	for acquire := range checkedResourceAcquisitions(function, opensFile) {
		checkUncheckedFileName(pass, acquire.call, acquire.value)
		cleanup, known := resourceCleanup(acquire.value, fileCallMethod, func(method string) bool {
			return fileIO(method) || method == "Name"
		})
		if known && !cleanup[acquire.call.Block()] && len(acquire.success.Preds) == 1 {
			if exit := unclosedResourceExit(function, acquire, cleanup); exit.IsValid() {
				pass.Report(analysis.Diagnostic{Pos: acquire.call.Pos(), Category: fileNotClosed,
					Message: "This function can return after opening the file without closing it or transferring it to the caller.",
					Related: []analysis.RelatedInformation{{Pos: exit, Message: "The function exits with the file still open."}}})
			}
		}
	}
}

type checkedResource struct {
	call    *ssa.Call
	value   *ssa.Extract
	success *ssa.BasicBlock
}

func checkedResourceAcquisitions(function *ssa.Function, matches func(*ssa.Call) bool) iter.Seq[checkedResource] {
	return func(yield func(checkedResource) bool) {
		for _, block := range function.Blocks {
			if len(block.Instrs) == 0 {
				continue
			}
			condition, ok := block.Instrs[len(block.Instrs)-1].(*ssa.If)
			if !ok {
				continue
			}
			value, edge := nilCheckedValue(condition.Cond)
			result, ok := value.(*ssa.Extract)
			if !ok || result.Index != 1 {
				continue
			}
			acquire, _ := result.Tuple.(*ssa.Call)
			if acquire == nil || !acquire.Pos().IsValid() || acquire.Block() != block || !matches(acquire) {
				continue
			}
			if resource := callResult(acquire, 0); resource != nil && !yield(checkedResource{acquire, resource, block.Succs[edge]}) {
				return
			}
		}
	}
}

func opensFile(call *ssa.Call) bool {
	if call == nil || !call.Pos().IsValid() {
		return false
	}
	function := call.Call.StaticCallee()
	if function == nil || function.Signature.Recv() != nil {
		return false
	}
	object, _ := function.Object().(*types.Func)
	if object == nil || object.Pkg() == nil || object.Pkg().Path() != "os" {
		return false
	}
	switch object.Name() {
	case "Open", "OpenFile", "Create", "CreateTemp":
		return true
	}
	return false
}

func checkUncheckedFileName(pass *analysis.Pass, acquire *ssa.Call, file *ssa.Extract) {
	if file.Referrers() == nil {
		return
	}
	for _, use := range *file.Referrers() {
		call, ok := use.(*ssa.Call)
		if ok && call.Block() == acquire.Block() && fileMethod(call) == "Name" && call.Call.Args[0] == file && call.Pos().IsValid() {
			pass.Report(analysis.Diagnostic{Pos: call.Pos(), Category: fileNameBeforeCheck,
				Message: "Check the open error before calling File.Name. The file is nil if opening failed.",
				Related: []analysis.RelatedInformation{{Pos: acquire.Pos(), Message: "The file may be nil at this acquisition."}}})
		}
	}
}

func resourceCleanup(resource ssa.Value, methodName func(*ssa.CallCommon) string, borrows func(string) bool) (map[*ssa.BasicBlock]bool, bool) {
	refs := resource.Referrers()
	if refs == nil {
		return nil, false
	}
	cleanup := make(map[*ssa.BasicBlock]bool)
	for _, use := range *refs {
		switch use := use.(type) {
		case *ssa.Return, *ssa.DebugRef:
		case *ssa.Defer:
			if methodName(use.Common()) != "Close" || len(use.Call.Args) != 1 || use.Call.Args[0] != resource {
				return nil, false
			}
			cleanup[use.Block()] = true
		case *ssa.Call:
			method := methodName(use.Common())
			if (method != "Close" && !borrows(method)) || len(use.Call.Args) == 0 ||
				use.Call.Args[0] != resource || slices.Contains(use.Call.Args[1:], resource) {
				return nil, false
			}
			if method == "Close" {
				cleanup[use.Block()] = true
			}
		default:
			return nil, false
		}
	}
	return cleanup, true
}

// Consider every path from the successful acquisition to an exit. If a path
// to the same exit can close the resource, leave the exit unclassified so correlated
// conditions cannot turn an infeasible path into a finding.
func unclosedResourceExit(function *ssa.Function, resource checkedResource, cleanup map[*ssa.BasicBlock]bool) token.Pos {
	type visit struct {
		block  *ssa.BasicBlock
		closed bool
	}
	visited := make(map[visit]bool)
	pending := []visit{{resource.success, false}}
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if current.block == resource.call.Block() {
			continue
		}
		current.closed = current.closed || cleanup[current.block]
		if visited[current] {
			continue
		}
		visited[current] = true
		for _, successor := range current.block.Succs {
			pending = append(pending, visit{successor, current.closed})
		}
	}
	for _, block := range function.Blocks {
		if len(block.Instrs) == 0 || !visited[visit{block, false}] || visited[visit{block, true}] {
			continue
		}
		if result, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return); ok &&
			!slices.Contains(result.Results, ssa.Value(resource.value)) && consistentDominatingBranches(block) {
			if pos := returnPosition(function, result); pos.IsValid() {
				return pos
			}
		}
	}
	return token.NoPos
}
