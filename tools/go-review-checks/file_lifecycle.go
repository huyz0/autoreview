package main

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

const closedFileUse = "go-review-file-used-after-close"

var fileAnalyzer = &analysis.Analyzer{
	Name:     "autoreview_file_lifecycle",
	Doc:      "check acquired file ownership and I/O after a successful close",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		for _, function := range pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs {
			checkFileLifecycle(pass, function)
			checkFileOwnership(pass, function)
		}
		return nil, nil
	},
}

func checkFileLifecycle(pass *analysis.Pass, function *ssa.Function) {
	closed := make(map[ssa.Value][]instructionSite)
	for _, block := range function.Blocks {
		if len(block.Instrs) == 0 {
			continue
		}
		condition, ok := block.Instrs[len(block.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		call, edge := nilCheckedCall(condition.Cond)
		if fileMethod(call) != "Close" {
			continue
		}
		success := block.Succs[edge]
		owner := call.Call.Args[0]
		if len(success.Preds) == 1 && stableFile(owner) {
			closed[owner] = append(closed[owner], instructionSite{success, -1, call.Pos()})
		}
	}
	if len(closed) == 0 {
		return
	}
	for _, block := range function.Blocks {
		for index, instruction := range block.Instrs {
			call, ok := instruction.(*ssa.Call)
			if !ok || !fileIO(fileMethod(call)) || !call.Pos().IsValid() {
				continue
			}
			if previous := precedingInstruction(block, index, closed[call.Call.Args[0]]); previous.IsValid() {
				pass.Report(analysis.Diagnostic{
					Pos: call.Pos(), Category: closedFileUse,
					Message: "This I/O operation uses the same file after it was successfully closed.",
					Related: []analysis.RelatedInformation{{Pos: previous, Message: "The close of this file succeeded here."}},
				})
			}
		}
	}
}

func nilCheckedCall(condition ssa.Value) (*ssa.Call, int) {
	value, edge := nilCheckedValue(condition)
	call, _ := value.(*ssa.Call)
	return call, edge
}

func nilCheckedValue(condition ssa.Value) (ssa.Value, int) {
	comparison, ok := condition.(*ssa.BinOp)
	if !ok || (comparison.Op != token.EQL && comparison.Op != token.NEQ) {
		return nil, 0
	}
	x, y := comparison.X, comparison.Y
	if nilValue, ok := x.(*ssa.Const); ok && nilValue.IsNil() {
		x, y = y, x
	}
	nilValue, ok := y.(*ssa.Const)
	if !ok || !nilValue.IsNil() {
		return nil, 0
	}
	if comparison.Op == token.NEQ {
		return x, 1
	}
	return x, 0
}

func fileMethod(call *ssa.Call) string {
	if call == nil {
		return ""
	}
	return fileCallMethod(call.Common())
}

func fileCallMethod(call *ssa.CallCommon) string {
	if len(call.Args) == 0 {
		return ""
	}
	method := call.StaticCallee()
	if method == nil || method.Signature.Recv() == nil {
		return ""
	}
	receiver, ok := types.Unalias(method.Signature.Recv().Type()).(*types.Pointer)
	if ok && isNamed(receiver.Elem(), "os", "File") {
		return method.Name()
	}
	return ""
}

func fileIO(method string) bool {
	switch method {
	case "Read", "ReadAt", "ReadDir", "Readdir", "Readdirnames", "ReadFrom", "Write", "WriteAt", "WriteString", "Seek", "Sync", "Stat", "Truncate", "Chdir", "Chmod", "Chown":
		return true
	}
	return false
}

func stableFile(file ssa.Value) bool {
	uses := file.Referrers()
	if uses == nil {
		return false
	}
	for _, use := range *uses {
		if _, ok := use.(*ssa.DebugRef); ok {
			continue
		}
		call, ok := use.(*ssa.Call)
		if !ok || len(call.Call.Args) == 0 || call.Call.Args[0] != file {
			return false
		}
		method := fileMethod(call)
		if !fileIO(method) && method != "Close" && method != "Name" {
			return false
		}
		for _, arg := range call.Call.Args[1:] {
			if arg == file {
				return false
			}
		}
	}
	return true
}
