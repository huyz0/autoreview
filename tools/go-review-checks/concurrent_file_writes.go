package main

import (
	"go/constant"
	"go/token"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

const concurrentFileOverwrite = "go-review-concurrent-file-overwrite"

type wholeFileWrite struct {
	path ssa.Value
	data string
	pos  token.Pos
}

func checkConcurrentFileWrites(pass *analysis.Pass, function *ssa.Function) {
	for _, block := range function.Blocks {
		if !function.Blocks[0].Dominates(block) {
			continue
		}
		var pending wholeFileWrite
		for _, instruction := range block.Instrs {
			switch instruction := instruction.(type) {
			case *ssa.Call, *ssa.Go:
				write := resolveWholeFileWrite(instruction.(ssa.CallInstruction))
				if pending.pos.IsValid() && write.pos.IsValid() && write.data != pending.data &&
					sameWritePath(pending.path, write.path) && consistentDominatingBranches(block) {
					pass.Report(analysis.Diagnostic{Pos: write.pos, Category: concurrentFileOverwrite,
						Message: "These writes can truncate and replace the same file in either order. Establish an explicit write order or use distinct destinations.",
						Related: []analysis.RelatedInformation{{Pos: pending.pos, Message: "This goroutine starts another whole-file write to the same path."}}})
				}
				pending = wholeFileWrite{}
				if _, asynchronous := instruction.(*ssa.Go); asynchronous {
					pending = write
				}
			case *ssa.DebugRef, *ssa.Convert, *ssa.ChangeType, *ssa.MakeClosure:
				// Preparing arguments or a closure does not order the writes.
			default:
				pending = wholeFileWrite{}
			}
		}
	}
}

func resolveWholeFileWrite(site ssa.CallInstruction) wholeFileWrite {
	call := site
	var launch *ssa.Go
	var worker *ssa.Function
	if !isWholeFileWrite(site.Common()) {
		var ok bool
		launch, ok = site.(*ssa.Go)
		if !ok {
			return wholeFileWrite{}
		}
		worker = launch.Call.StaticCallee()
		write := firstWorkerCall(worker, false)
		if write == nil || !isWholeFileWrite(write.Common()) {
			return wholeFileWrite{}
		}
		call = write
	}
	path, data := call.Common().Args[0], call.Common().Args[1]
	if launch != nil {
		if _, constant := path.(*ssa.Const); !constant {
			path = workerParentValue(launch, worker, path)
		}
	}
	if contents, known := literalFileData(data, call); known && path != nil {
		return wholeFileWrite{path: path, data: contents, pos: site.Pos()}
	}
	return wholeFileWrite{}
}

func isWholeFileWrite(call *ssa.CallCommon) bool {
	function := call.StaticCallee()
	if function == nil || function.Signature.Recv() != nil || function.Pkg == nil || len(call.Args) != 3 || function.Name() != "WriteFile" {
		return false
	}
	return function.Pkg.Pkg.Path() == "os" || function.Pkg.Pkg.Path() == "io/ioutil"
}

func literalFileData(value ssa.Value, write ssa.Instruction) (string, bool) {
	if literal, ok := value.(*ssa.Const); ok && literal.IsNil() {
		return "", true
	}
	if conversion, ok := value.(*ssa.Convert); ok && onlyUsedBy(conversion, write) {
		return ssaString(conversion.X)
	}
	return "", false
}

func sameWritePath(left, right ssa.Value) bool {
	first, knownFirst := ssaString(left)
	if knownFirst && first == "" {
		return false
	}
	if left == right {
		return true
	}
	second, knownSecond := ssaString(right)
	return knownFirst && knownSecond && first == second
}

func ssaString(value ssa.Value) (string, bool) {
	literal, ok := value.(*ssa.Const)
	if !ok || literal.Value == nil || literal.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(literal.Value), true
}
