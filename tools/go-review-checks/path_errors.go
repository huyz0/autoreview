package main

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

const pathErrorSentinel = "go-review-path-error-compared-to-sentinel"

func checkPathErrorComparisons(pass *analysis.Pass, functions []*ssa.Function) {
	if pass.Pkg.Path() != "os" && !slices.ContainsFunc(pass.Pkg.Imports(), func(pkg *types.Package) bool {
		return pkg.Path() == "os"
	}) {
		return
	}
	modified := rewrittenFileSentinels(pass)
	for _, function := range functions {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				comparison, ok := instruction.(*ssa.BinOp)
				if !ok || (comparison.Op != token.EQL && comparison.Op != token.NEQ) || !comparison.Pos().IsValid() {
					continue
				}
				origin := comparedPathError(comparison.X, comparison.Y, modified)
				if origin == nil {
					origin = comparedPathError(comparison.Y, comparison.X, modified)
				}
				if origin != nil && function.Blocks[0].Dominates(block) && consistentDominatingBranches(block) {
					pass.Report(analysis.Diagnostic{Pos: comparison.Pos(), Category: pathErrorSentinel,
						Message: "This OS call wraps failures in a PathError. Use errors.Is to compare the error chain with the filesystem sentinel.",
						Related: []analysis.RelatedInformation{{Pos: origin.Pos(), Message: "This OS call returns failures wrapped in a PathError."}}})
				}
			}
		}
	}
}

func comparedPathError(result, target ssa.Value, modified map[types.Object]bool) *ssa.Call {
	read, ok := target.(*ssa.UnOp)
	if !ok || read.Op != token.MUL {
		return nil
	}
	global, ok := read.X.(*ssa.Global)
	if !ok || !standardFileSentinel(global.Object()) || modified[global.Object()] {
		return nil
	}
	call := errorCall(result)
	if call == nil || !call.Pos().IsValid() {
		return nil
	}
	function := call.Call.StaticCallee()
	if function == nil || function.Signature.Recv() != nil || function.Pkg == nil || function.Pkg.Pkg.Path() != "os" {
		return nil
	}
	switch function.Name() {
	case "Open", "OpenFile", "Create", "Stat", "Lstat":
		return call
	}
	return nil
}

func standardFileSentinel(object types.Object) bool {
	variable, ok := object.(*types.Var)
	if !ok || variable.Pkg() == nil || variable.Parent() != variable.Pkg().Scope() ||
		(variable.Pkg().Path() != "os" && variable.Pkg().Path() != "io/fs") {
		return false
	}
	switch variable.Name() {
	case "ErrNotExist", "ErrExist", "ErrPermission", "ErrInvalid", "ErrClosed":
		return true
	}
	return false
}

// The exported sentinel variables can be reassigned. Exclude ones that this
// package modifies or takes the address of.
func rewrittenFileSentinels(pass *analysis.Pass) map[types.Object]bool {
	modified := make(map[types.Object]bool)
	mark := func(expr ast.Expr) {
		var identifier *ast.Ident
		switch name := ast.Unparen(expr).(type) {
		case *ast.Ident:
			identifier = name
		case *ast.SelectorExpr:
			identifier = name.Sel
		}
		if object := pass.TypesInfo.Uses[identifier]; standardFileSentinel(object) {
			modified[object] = true
		}
	}
	for _, file := range pass.Files {
		ast.Inspect(file, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.AssignStmt:
				for _, left := range node.Lhs {
					mark(left)
				}
			case *ast.UnaryExpr:
				if node.Op == token.AND {
					mark(node.X)
				}
			}
			return true
		})
	}
	return modified
}
