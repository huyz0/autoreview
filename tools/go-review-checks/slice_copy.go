package main

import (
	"go/constant"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

const zeroLengthCopy = "go-review-copy-into-zero-length-slice"

var sliceCopyAnalyzer = &analysis.Analyzer{
	Name:     "autoreview_slice_copy",
	Doc:      "check copies of known nonempty data into a zero-length slice with positive capacity",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		for _, function := range pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs {
			for _, block := range function.Blocks {
				for _, instruction := range block.Instrs {
					if call, ok := instruction.(*ssa.Call); ok {
						checkSliceCopy(pass, call)
					}
				}
			}
		}
		return nil, nil
	},
}

func checkSliceCopy(pass *analysis.Pass, call *ssa.Call) {
	builtin, ok := call.Call.Value.(*ssa.Builtin)
	if !ok || builtin.Name() != "copy" || len(call.Call.Args) != 2 || !call.Pos().IsValid() || valueObserved(call) {
		return
	}
	destination, source := call.Call.Args[0], call.Call.Args[1]
	into := sliceSize(destination)
	if into.length != 0 || into.capacity <= 0 || sliceSize(source).length <= 0 || !consistentDominatingBranches(call.Block()) {
		return
	}
	item := analysis.Diagnostic{Pos: call.Pos(), Category: zeroLengthCopy,
		Message: "This copy writes zero elements because the destination has length zero. Size the destination before copying, or use append if it should grow."}
	if pos := destination.Pos(); pos.IsValid() {
		item.Related = []analysis.RelatedInformation{{Pos: pos, Message: "This slice has capacity but no elements."}}
	}
	pass.Report(item)
}

// A negative size denotes an unknown length or capacity.
type sizes struct{ length, capacity int64 }

func sliceSize(value ssa.Value) sizes {
	unknown := sizes{-1, -1}
	switch value := value.(type) {
	case *ssa.Const:
		if value.Value != nil && value.Value.Kind() == constant.String {
			length := int64(len(constant.StringVal(value.Value)))
			return sizes{length, length}
		}
	case *ssa.MakeSlice:
		return sizes{sliceBound(value.Len, -1), sliceBound(value.Cap, -1)}
	case *ssa.ChangeType:
		return sliceSize(value.X)
	case *ssa.Slice:
		base := sliceSize(value.X)
		if pointer, ok := value.X.Type().Underlying().(*types.Pointer); ok {
			if array, ok := pointer.Elem().Underlying().(*types.Array); ok {
				base = sizes{array.Len(), array.Len()}
			}
		}
		low := sliceBound(value.Low, 0)
		high := sliceBound(value.High, base.length)
		max := sliceBound(value.Max, base.capacity)
		if low < 0 || (base.capacity >= 0 && max > base.capacity) || (max >= 0 && high > max) {
			return unknown
		}
		return sizes{
			length:   high - low,
			capacity: max - low,
		}
	}
	return unknown
}

func sliceBound(value ssa.Value, fallback int64) int64 {
	if value == nil {
		return fallback
	}
	if literal, ok := value.(*ssa.Const); ok && literal.Value != nil && literal.Value.Kind() == constant.Int {
		if bounded, exact := constant.Int64Val(literal.Value); exact && bounded >= 0 {
			return bounded
		}
	}
	return -1
}
