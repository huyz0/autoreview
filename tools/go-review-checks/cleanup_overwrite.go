package main

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
)

const overwrittenFailure = "go-review-deferred-cleanup-overwrites-error"

func checkCleanupOverwrite(pass *analysis.Pass, body *ast.BlockStmt, signature *ast.FuncType, liveReturns map[token.Pos]bool) {
	if signature.Results == nil {
		return
	}
	deferred := singleCleanupDefer(body)
	if deferred == nil {
		return
	}
	info := pass.TypesInfo
	assignment := cleanupAssignment(info, deferred)
	if assignment == nil {
		return
	}
	slot := namedErrorSlot(info, signature.Results, objectOf(info, assignment.Lhs[0]))
	if slot < 0 {
		return
	}
	for _, statement := range body.List {
		if statement.Pos() <= deferred.Pos() {
			continue
		}
		if exit := failureExit(info, statement, slot); exit != nil && liveReturns[exit.Pos()] {
			reportContract(pass, overwrittenFailure, assignment,
				"This deferred cleanup can replace an earlier failure with nil or a different error. Preserve the original error or join it with the cleanup error.",
				exit.Pos(), "This return supplies the original failure.")
			return
		}
	}
}

func singleCleanupDefer(body *ast.BlockStmt) *ast.DeferStmt {
	var deferred *ast.DeferStmt
	for _, statement := range body.List {
		if candidate, ok := statement.(*ast.DeferStmt); ok {
			if deferred != nil {
				return nil
			}
			deferred = candidate
		}
	}
	if deferred == nil {
		return nil
	}
	valid := true
	ast.Inspect(body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.DeferStmt:
			valid = valid && value == deferred
		case *ast.BranchStmt:
			valid = valid && value.Tok != token.GOTO
		}
		return valid
	})
	if !valid {
		return nil
	}
	return deferred
}

func cleanupAssignment(info *types.Info, deferred *ast.DeferStmt) *ast.AssignStmt {
	callback, ok := ast.Unparen(deferred.Call.Fun).(*ast.FuncLit)
	if !ok || len(callback.Body.List) != 1 {
		return nil
	}
	assignment, ok := callback.Body.List[0].(*ast.AssignStmt)
	if !ok || assignment.Tok != token.ASSIGN || len(assignment.Lhs) != 1 || len(assignment.Rhs) != 1 {
		return nil
	}
	call, ok := ast.Unparen(assignment.Rhs[0]).(*ast.CallExpr)
	if !ok {
		return nil
	}
	for _, contract := range []finalizer{
		{"os", "File", "Close", true},
		{"archive/tar", "Writer", "Close", false}, {"archive/zip", "Writer", "Close", false},
		{"compress/gzip", "Writer", "Close", false}, {"compress/zlib", "Writer", "Close", false},
		{"bufio", "Writer", "Flush", true}, {"database/sql", "Tx", "Rollback", false},
	} {
		if site, ok := receiverCall(info, call, contract.pkg, contract.typeName); ok && site.Sel.Name == contract.method {
			return assignment
		}
	}
	return nil
}

func namedErrorSlot(info *types.Info, results *ast.FieldList, target types.Object) int {
	if target == nil || !types.Identical(target.Type(), types.Universe.Lookup("error").Type()) {
		return -1
	}
	slot := 0
	for _, field := range results.List {
		for _, name := range field.Names {
			if info.Defs[name] == target {
				return slot
			}
			slot++
		}
	}
	return -1
}

func failureExit(info *types.Info, statement ast.Stmt, slot int) *ast.ReturnStmt {
	switch node := statement.(type) {
	case *ast.ReturnStmt:
		if len(node.Results) > slot {
			if call, ok := ast.Unparen(node.Results[slot]).(*ast.CallExpr); ok &&
				(isFunction(info, call, "errors", "New") || isFunction(info, call, "fmt", "Errorf")) {
				return node
			}
		}
	case *ast.IfStmt:
		if len(node.Body.List) == 1 {
			if exit, ok := node.Body.List[0].(*ast.ReturnStmt); ok && len(exit.Results) > slot &&
				failureTest(info, node, objectOf(info, exit.Results[slot])) {
				return exit
			}
		}
	}
	return nil
}
