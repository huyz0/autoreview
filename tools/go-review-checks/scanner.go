package main

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
)

var scannerAnalyzer = &analysis.Analyzer{
	Name: "autoreview_scanner_error",
	Doc:  "check that an owned bufio.Scanner observes errors after natural exhaustion",
	Run: func(pass *analysis.Pass) (any, error) {
		functionBodies(pass, func(body *ast.BlockStmt, signature *ast.FuncType) {
			checkScanner(pass, body, signature)
		})
		return nil, nil
	},
}

func checkScanner(pass *analysis.Pass, body *ast.BlockStmt, signature *ast.FuncType) {
	if !endsInSuccess(pass.TypesInfo, body, signature) {
		return
	}
	for index, statement := range body.List {
		assignment, _ := statement.(*ast.AssignStmt)
		if assignment == nil || assignment.Tok != token.DEFINE || len(assignment.Lhs) != 1 {
			continue
		}
		call := statementCall(statement)
		if call == nil || !isFunction(pass.TypesInfo, call, "bufio", "NewScanner") {
			continue
		}
		scanner := objectOf(pass.TypesInfo, assignment.Lhs[0])
		if scanner == nil || scanner.Name() == "_" {
			continue
		}
		loop := unobservedScannerLoop(pass.TypesInfo, body.List[index+1:], scanner)
		if loop != nil {
			report(pass, loop.Cond, "Check this scanner's Err after the loop. Scan returns false on both EOF and failure.", call.Pos(), "The scanner is created here.")
		}
	}
}

func endsInSuccess(info *types.Info, body *ast.BlockStmt, signature *ast.FuncType) bool {
	if signature.Results == nil || len(signature.Results.List) == 0 {
		return true
	}
	if len(body.List) == 0 {
		return false
	}
	result := signature.Results.List[len(signature.Results.List)-1]
	if !types.Identical(info.TypeOf(result.Type), types.Universe.Lookup("error").Type()) {
		return false
	}
	returned, _ := body.List[len(body.List)-1].(*ast.ReturnStmt)
	return returned != nil && len(returned.Results) > 0 &&
		objectOf(info, returned.Results[len(returned.Results)-1]) == types.Universe.Lookup("nil")
}

func unobservedScannerLoop(info *types.Info, statements []ast.Stmt, scanner types.Object) *ast.ForStmt {
	var consumed *ast.ForStmt
	for index, statement := range statements {
		if loop, ok := statement.(*ast.ForStmt); ok && consumed == nil &&
			loop.Init == nil && loop.Post == nil && loop.Cond != nil {
			call, _ := ast.Unparen(loop.Cond).(*ast.CallExpr)
			if scannerMethod(info, call, scanner, "Scan") && safeScannerBody(info, loop.Body, scanner) {
				if index+1 < len(statements) {
					if _, returns := statements[index+1].(*ast.ReturnStmt); !returns || index+2 != len(statements) {
						return nil
					}
				}
				consumed = loop
				continue
			}
		}
		if !hasObject(info, statement, scanner) {
			continue
		}
		call := statementCall(statement)
		if consumed != nil || !scannerMethod(info, call, scanner, "Buffer", "Split") {
			return nil
		}
	}
	return consumed
}

func scannerMethod(info *types.Info, call *ast.CallExpr, scanner types.Object, names ...string) bool {
	if call == nil {
		return false
	}
	site, ok := receiverCall(info, call, "bufio", "Scanner")
	if !ok || objectOf(info, site.X) != scanner {
		return false
	}
	for _, name := range names {
		if site.Sel.Name == name {
			return true
		}
	}
	return false
}

func safeScannerBody(info *types.Info, body *ast.BlockStmt, scanner types.Object) bool {
	observed := make(map[*ast.Ident]bool)
	valid := true
	ast.Inspect(body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.ReturnStmt, *ast.BranchStmt:
			valid = false
		case *ast.CallExpr:
			if scannerMethod(info, node, scanner, "Text", "Bytes") {
				site := ast.Unparen(node.Fun).(*ast.SelectorExpr)
				observed[ast.Unparen(site.X).(*ast.Ident)] = true
			}
		case *ast.Ident:
			if info.ObjectOf(node) == scanner && !observed[node] {
				valid = false
			}
		}
		return valid
	})
	return valid
}
