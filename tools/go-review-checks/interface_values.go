package main

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
)

const (
	failedAssertion         = "go-review-interface-assertion-always-fails"
	noncomparableComparison = "go-review-interface-comparison-panics"
)

var interfaceAnalyzer = &analysis.Analyzer{
	Name: "autoreview_interface_values",
	Doc:  "check local interface operations with known concrete dynamic types",
	Run: func(pass *analysis.Pass) (any, error) {
		functionBodies(pass, func(body *ast.BlockStmt, _ *ast.FuncType) {
			checkInterfaceOperations(pass, body)
		})
		return nil, nil
	},
}

func checkInterfaceOperations(pass *analysis.Pass, block *ast.BlockStmt) {
	info := pass.TypesInfo
	var previous ast.Stmt
	for _, stmt := range block.List {
		expression := singleValue(stmt)
		proven := func(value ast.Expr) types.Type {
			if previous != nil {
				if binding := objectOf(info, value); binding != nil && binding == newlyAssigned(info, previous) &&
					singleReceiverUse(info, stmt, binding, ast.Unparen(value).(*ast.Ident)) {
					return interfaceConversionType(info, singleValue(previous))
				}
			}
			return interfaceConversionType(info, value)
		}
		switch expr := expression.(type) {
		case *ast.TypeAssertExpr:
			if expr.Type != nil && alwaysFails(proven(expr.X), info.TypeOf(expr.Type)) {
				reportContract(pass, failedAssertion, expr, "The interface has a concrete type that cannot satisfy this assertion.", token.NoPos, "")
			}
		case *ast.BinaryExpr:
			if expr.Op == token.EQL || expr.Op == token.NEQ {
				left, right := proven(expr.X), proven(expr.Y)
				if left != nil && right != nil && types.Identical(left, right) && !types.Comparable(left) {
					reportContract(pass, noncomparableComparison, expr, "The interface operands hold the same non-comparable concrete type. Comparing them panics.", token.NoPos, "")
				}
			}
		}
		previous = stmt
	}
}

func singleValue(statement ast.Stmt) ast.Expr {
	switch stmt := statement.(type) {
	case *ast.AssignStmt:
		if len(stmt.Lhs) == 1 && len(stmt.Rhs) == 1 {
			return ast.Unparen(stmt.Rhs[0])
		}
	case *ast.ReturnStmt:
		if len(stmt.Results) == 1 {
			return ast.Unparen(stmt.Results[0])
		}
	}
	return nil
}

func interfaceConversionType(info *types.Info, expression ast.Expr) types.Type {
	conversion, _ := ast.Unparen(expression).(*ast.CallExpr)
	if conversion == nil || len(conversion.Args) != 1 || !info.Types[conversion.Fun].IsType() ||
		!types.IsInterface(info.TypeOf(conversion)) {
		return nil
	}
	arg := ast.Unparen(conversion.Args[0])
	if objectOf(info, arg) == types.Universe.Lookup("nil") {
		return nil
	}
	typ := types.Unalias(info.TypeOf(arg))
	if _, typeParameter := typ.(*types.TypeParam); typeParameter || types.IsInterface(typ) {
		return nil
	}
	return types.Default(typ)
}

func alwaysFails(dynamic, asserted types.Type) bool {
	if dynamic == nil || asserted == nil {
		return false
	}
	if _, typeParameter := types.Unalias(asserted).(*types.TypeParam); typeParameter {
		return false
	}
	if target, ok := asserted.Underlying().(*types.Interface); ok {
		return !types.Implements(dynamic, target)
	}
	return !types.Identical(dynamic, asserted)
}
