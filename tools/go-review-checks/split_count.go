package main

import (
	"go/ast"
	"go/types"

	"golang.org/x/tools/go/analysis"
)

const splitCount = "go-review-split-only-to-count"

var splitCountAnalyzer = &analysis.Analyzer{
	Name: "autoreview_split_count",
	Doc:  "identify a standard-library split used only to count its parts",
	Run: func(pass *analysis.Pass) (any, error) {
		for _, file := range pass.Files {
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if ok {
					checkSplitCount(pass, call)
				}
				return true
			})
		}
		return nil, nil
	},
}

func checkSplitCount(pass *analysis.Pass, call *ast.CallExpr) {
	info := pass.TypesInfo
	if len(call.Args) != 1 || objectOf(info, call.Fun) != types.Universe.Lookup("len") {
		return
	}
	split, ok := ast.Unparen(call.Args[0]).(*ast.CallExpr)
	if !ok || len(split.Args) != 2 {
		return
	}
	sep := split.Args[1]
	var pkg string
	switch {
	case isFunction(info, split, "strings", "Split"):
		pkg = "strings"
	case isFunction(info, split, "bytes", "Split"):
		pkg = "bytes"
		conversion, ok := ast.Unparen(sep).(*ast.CallExpr)
		if !ok || len(conversion.Args) != 1 || !info.Types[conversion.Fun].IsType() ||
			!types.Identical(info.TypeOf(conversion), types.NewSlice(types.Universe.Lookup("byte").Type())) {
			return
		}
		sep = conversion.Args[0]
	default:
		return
	}
	if delimiter, known := constantString(info, sep); known && delimiter != "" {
		pass.Report(analysis.Diagnostic{
			Pos: call.Pos(), End: call.End(), Category: splitCount,
			Message: "Use " + pkg + ".Count with this nonempty separator and add one to count the parts without building the slice.",
		})
	}
}
