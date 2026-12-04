package main

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"os"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/unitchecker"
	"golang.org/x/tools/go/types/typeutil"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "project" {
		runProject()
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "ci" {
		os.Exit(runCI(os.Args[2:]))
	}
	unitchecker.Main(scannerAnalyzer, retryAnalyzer, responseAnalyzer, resourceAnalyzer, interfaceAnalyzer, channelAnalyzer, mutexAnalyzer, splitCountAnalyzer, groupContextAnalyzer, fileAnalyzer, waitGroupAnalyzer, signalAnalyzer, sliceCopyAnalyzer, errorReturnAnalyzer, libraryContractAnalyzer, timeContractAnalyzer)
}

func functionBodies(pass *analysis.Pass, analyze func(*ast.BlockStmt, *ast.FuncType)) {
	for _, file := range pass.Files {
		ast.Inspect(file, func(node ast.Node) bool {
			switch function := node.(type) {
			case *ast.FuncDecl:
				if function.Body != nil {
					analyze(function.Body, function.Type)
				}
			case *ast.FuncLit:
				analyze(function.Body, function.Type)
			}
			return true
		})
	}
}

// statementCall selects a single call evaluated as part of a simple statement.
func statementCall(statement ast.Stmt) *ast.CallExpr {
	var expression ast.Expr
	switch statement := statement.(type) {
	case *ast.ExprStmt:
		expression = statement.X
	case *ast.AssignStmt:
		if len(statement.Rhs) == 1 {
			expression = statement.Rhs[0]
		}
	}
	if expression == nil {
		return nil
	}
	call, _ := ast.Unparen(expression).(*ast.CallExpr)
	return call
}

func objectOf(info *types.Info, expression ast.Expr) types.Object {
	identifier, _ := ast.Unparen(expression).(*ast.Ident)
	return info.ObjectOf(identifier)
}

func isFunction(info *types.Info, call *ast.CallExpr, pkg, name string) bool {
	function, _ := typeutil.Callee(info, call).(*types.Func)
	if function == nil || function.Pkg() == nil || function.Pkg().Path() != pkg || function.Name() != name {
		return false
	}
	signature, _ := function.Type().(*types.Signature)
	return signature != nil && signature.Recv() == nil
}

func isNamed(typ types.Type, pkg, name string) bool {
	named, _ := types.Unalias(typ).(*types.Named)
	return named != nil && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == pkg && named.Obj().Name() == name
}

// receiverCall accepts a method value call, with the receiver supplied by the
// selector. A method expression places the receiver in a separate argument.
func receiverCall(info *types.Info, call *ast.CallExpr, pkg, name string) (*ast.SelectorExpr, bool) {
	selector, _ := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if selector == nil {
		return nil, false
	}
	selection := info.Selections[selector]
	if selection == nil || selection.Kind() != types.MethodVal {
		return nil, false
	}
	typ := types.Unalias(selection.Recv())
	if ptr, ok := typ.(*types.Pointer); ok {
		typ = ptr.Elem()
	}
	return selector, isNamed(typ, pkg, name)
}

func constantString(info *types.Info, expression ast.Expr) (string, bool) {
	value := info.Types[expression].Value
	if value == nil || value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(value), true
}

func hasObject(info *types.Info, root ast.Node, object types.Object) bool {
	found := false
	ast.Inspect(root, func(node ast.Node) bool {
		if identifier, ok := node.(*ast.Ident); ok && info.ObjectOf(identifier) == object {
			found = true
		}
		return !found
	})
	return found
}

func report(pass *analysis.Pass, at ast.Node, message string, source token.Pos, evidence string) {
	pass.Report(analysis.Diagnostic{
		Pos:     at.Pos(),
		End:     at.End(),
		Message: message,
		Related: []analysis.RelatedInformation{{Pos: source, Message: evidence}},
	})
}
