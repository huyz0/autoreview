package main

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

const fixedWidthShortRead = "go-review-fixed-width-decode-after-short-read"

func checkFixedWidthReads(pass *analysis.Pass, function *ssa.Function) {
	for _, block := range function.Blocks {
		if len(block.Succs) != 2 || len(block.Instrs) == 0 {
			continue
		}
		branch, ok := block.Instrs[len(block.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		checked, nilEdge := nilCheckedValue(branch.Cond)
		read := errorCall(checked)
		if read == nil || read.Block() != block || !read.Pos().IsValid() {
			continue
		}
		buffer := singleReadBuffer(read.Common())
		array, length := fullByteArray(buffer)
		if array == nil || (length != 2 && length != 4 && length != 8) || callResultObserved(read, 0) {
			continue
		}
		success := block.Succs[nilEdge]
		if len(success.Preds) != 1 || !function.Blocks[0].Dominates(success) || !consistentDominatingBranches(success) {
			continue
		}
		decode := immediateBinaryDecode(success, array, length)
		if decode != nil && decode.Pos().IsValid() && privateReadBuffer(array, read, decode) {
			pass.Report(analysis.Diagnostic{Pos: decode.Pos(), Category: fixedWidthShortRead,
				Message: "A single Read can succeed without filling this fixed-width buffer. Use io.ReadFull or verify the byte count before decoding.",
				Related: []analysis.RelatedInformation{{Pos: read.Pos(), Message: "This Read's byte count is discarded."}}})
		}
	}
}

func singleReadBuffer(call *ssa.CallCommon) ssa.Value {
	if call.IsInvoke() && len(call.Args) == 1 && call.Method.Name() == "Read" && call.Method.Pkg() != nil && call.Method.Pkg().Path() == "io" {
		return call.Args[0]
	}
	method := call.StaticCallee()
	if method == nil || len(call.Args) != 2 || method.Name() != "Read" || method.Signature.Recv() == nil {
		return nil
	}
	ptr, ok := types.Unalias(method.Signature.Recv().Type()).(*types.Pointer)
	if ok && (isNamed(ptr.Elem(), "os", "File") || isNamed(ptr.Elem(), "bufio", "Reader") || isNamed(ptr.Elem(), "bytes", "Reader")) {
		return call.Args[1]
	}
	return nil
}

func fullByteArray(value ssa.Value) (*ssa.Alloc, int64) {
	slice, ok := value.(*ssa.Slice)
	if !ok || slice.Low != nil || slice.High != nil || slice.Max != nil {
		return nil, 0
	}
	allocation, ok := slice.X.(*ssa.Alloc)
	if !ok {
		return nil, 0
	}
	ptr, ok := types.Unalias(allocation.Type()).(*types.Pointer)
	if !ok {
		return nil, 0
	}
	array, ok := ptr.Elem().Underlying().(*types.Array)
	if !ok || !types.Identical(array.Elem(), types.Typ[types.Byte]) {
		return nil, 0
	}
	return allocation, array.Len()
}

func immediateBinaryDecode(block *ssa.BasicBlock, backing *ssa.Alloc, width int64) *ssa.Call {
	for _, instruction := range block.Instrs {
		switch step := instruction.(type) {
		case *ssa.Call:
			if binaryDecodeWidth(step.Common()) != width || len(step.Call.Args) != 2 {
				return nil
			}
			if decoded, _ := fullByteArray(step.Call.Args[1]); decoded == backing {
				return step
			}
			return nil
		case *ssa.DebugRef, *ssa.Slice:
		case *ssa.UnOp:
			if _, global := step.X.(*ssa.Global); step.Op != token.MUL || !global {
				return nil
			}
		default:
			return nil
		}
	}
	return nil
}

func binaryDecodeWidth(call *ssa.CallCommon) int64 {
	method := call.StaticCallee()
	if method == nil || method.Signature.Recv() == nil {
		return 0
	}
	receiver := method.Signature.Recv().Type()
	if !isNamed(receiver, "encoding/binary", "littleEndian") && !isNamed(receiver, "encoding/binary", "bigEndian") {
		return 0
	}
	switch method.Name() {
	case "Uint16":
		return 2
	case "Uint32":
		return 4
	case "Uint64":
		return 8
	}
	return 0
}

func privateReadBuffer(backing *ssa.Alloc, read, decode *ssa.Call) bool {
	if backing.Referrers() == nil {
		return false
	}
	for _, use := range *backing.Referrers() {
		if _, debug := use.(*ssa.DebugRef); debug {
			continue
		}
		slice, ok := use.(*ssa.Slice)
		if !ok || slice.Referrers() == nil {
			return false
		}
		for _, reference := range *slice.Referrers() {
			if _, debug := reference.(*ssa.DebugRef); reference != read && reference != decode && !debug {
				return false
			}
		}
	}
	return true
}
