package main

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/analysis"
)

var retryAnalyzer = &analysis.Analyzer{
	Name: "autoreview_retry_context",
	Doc:  "check retry loops that cancel their shared context before the next attempt",
	Run: func(pass *analysis.Pass) (any, error) {
		functionBodies(pass, func(body *ast.BlockStmt, _ *ast.FuncType) {
			checkRetry(pass, body)
		})
		return nil, nil
	},
}

func checkRetry(pass *analysis.Pass, body *ast.BlockStmt) {
	info := pass.TypesInfo
	for index := 0; index+1 < len(body.List); index++ {
		loop, _ := body.List[index+1].(*ast.ForStmt)
		if loop == nil || loop.Cond != nil || loop.Init != nil || loop.Post != nil {
			continue
		}
		assignment, _ := body.List[index].(*ast.AssignStmt)
		if assignment == nil || assignment.Tok != token.DEFINE || len(assignment.Lhs) != 2 {
			continue
		}
		factory := statementCall(assignment)
		if factory == nil || !makesCancelableContext(info, factory) {
			continue
		}
		ctx, cancel := objectOf(info, assignment.Lhs[0]), objectOf(info, assignment.Lhs[1])
		if ctx == nil || cancel == nil || ctx.Name() == "_" || cancel.Name() == "_" {
			continue
		}
		attempt, cancellation := canceledRetry(info, loop.Body, ctx, cancel)
		if attempt != nil {
			report(pass, attempt.Args[0], "The next retry reuses this canceled context. Derive a new context for each attempt.", cancellation.Pos(), "The loop cancels the shared context before retrying.")
		}
	}
}

func makesCancelableContext(info *types.Info, call *ast.CallExpr) bool {
	for _, name := range []string{"WithCancel", "WithCancelCause", "WithDeadline", "WithDeadlineCause", "WithTimeout", "WithTimeoutCause"} {
		if isFunction(info, call, "context", name) {
			return true
		}
	}
	return false
}

func canceledRetry(info *types.Info, body *ast.BlockStmt, ctx, cancel types.Object) (*ast.CallExpr, *ast.CallExpr) {
	if len(body.List) < 2 || len(body.List) > 3 {
		return nil, nil
	}
	attempt, end := statementCall(body.List[0]), statementCall(body.List[len(body.List)-1])
	if attempt == nil || end == nil || len(attempt.Args) == 0 ||
		objectOf(info, attempt.Args[0]) != ctx || objectOf(info, end.Fun) != cancel ||
		!contextOperation(info, attempt) {
		return nil, nil
	}
	for _, argument := range slices.Concat(attempt.Args[1:], end.Args) {
		switch ast.Unparen(argument).(type) {
		case *ast.BasicLit, *ast.Ident:
		default:
			return nil, nil
		}
	}
	if _, direct := body.List[len(body.List)-1].(*ast.ExprStmt); !direct {
		return nil, nil
	}
	if assignment, ok := body.List[0].(*ast.AssignStmt); ok {
		for _, target := range assignment.Lhs {
			if hasObject(info, target, ctx) || hasObject(info, target, cancel) {
				return nil, nil
			}
		}
	}
	if len(body.List) == 3 && !returnsOnAttemptSuccess(info, body.List[0], body.List[1]) {
		return nil, nil
	}
	return attempt, end
}

func contextOperation(info *types.Info, call *ast.CallExpr) bool {
	site, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || objectOf(info, site.X) == nil {
		return false
	}
	selection := info.Selections[site]
	return selection != nil && selection.Kind() == types.MethodVal && contextMethod(selection.Recv(), site.Sel.Name)
}

func contextMethod(receiver types.Type, method string) bool {
	if pointer, ok := types.Unalias(receiver).(*types.Pointer); ok {
		receiver = pointer.Elem()
	}
	if isNamed(receiver, "net", "Dialer") {
		return method == "DialContext"
	}
	for _, name := range []string{"DB", "Tx", "Conn", "Stmt"} {
		if isNamed(receiver, "database/sql", name) {
			switch method {
			case "ExecContext", "QueryContext", "QueryRowContext", "PrepareContext", "BeginTx", "PingContext":
				return true
			}
		}
	}
	return false
}

func returnsOnAttemptSuccess(info *types.Info, attempt, middle ast.Stmt) bool {
	assignment, _ := attempt.(*ast.AssignStmt)
	condition, _ := middle.(*ast.IfStmt)
	if assignment == nil || len(assignment.Lhs) == 0 || condition == nil ||
		condition.Init != nil || condition.Else != nil || len(condition.Body.List) != 1 {
		return false
	}
	comparison, _ := ast.Unparen(condition.Cond).(*ast.BinaryExpr)
	if comparison == nil || comparison.Op != token.EQL {
		return false
	}
	observed := objectOf(info, assignment.Lhs[len(assignment.Lhs)-1])
	if observed == nil || observed.Name() == "_" || !types.Identical(observed.Type(), types.Universe.Lookup("error").Type()) {
		return false
	}
	_, returns := condition.Body.List[0].(*ast.ReturnStmt)
	return returns && objectOf(info, comparison.X) == observed && objectOf(info, comparison.Y) == types.Universe.Lookup("nil")
}
