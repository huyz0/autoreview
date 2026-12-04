package main

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
)

const (
	unflushedWriter = "go-review-buffered-writer-unflushed"
	uncheckedCSV    = "go-review-csv-writer-error-unobserved"
	unscannedRow    = "go-review-sql-row-unscanned"
	earlyRollback   = "go-review-deferred-rollback-before-begin-check"
	commandPipeRun  = "go-review-process-run-with-pipe"
	unwaitedProcess = "go-review-process-not-waited"
	nilDoneReceive  = "go-review-context-nil-done-receive"
)

var resourceAnalyzer = &analysis.Analyzer{
	Name:     "autoreview_resource_contracts",
	Doc:      "check scoped Go I/O, database, subprocess, and context contracts",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		functions := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs
		liveReturns := explicitReturnPositions(functions)
		reportedCompletionUses := make(map[token.Pos]bool)
		for _, function := range functions {
			checkCommandPipeReads(pass, function)
			checkTransactionFlow(pass, function, reportedCompletionUses)
			checkConcurrentFileWrites(pass, function)
		}
		functionBodies(pass, func(body *ast.BlockStmt, signature *ast.FuncType) {
			checkResourceContracts(pass, body, signature, reportedCompletionUses)
			checkDeferredFinalizers(pass, body, signature, liveReturns)
			checkCleanupOverwrite(pass, body, signature, liveReturns)
		})
		return nil, nil
	},
}

func reportContract(pass *analysis.Pass, rule string, at ast.Node, message string, source token.Pos, evidence string) {
	diagnostic := analysis.Diagnostic{Pos: at.Pos(), End: at.End(), Category: rule, Message: message}
	if source.IsValid() {
		diagnostic.Related = []analysis.RelatedInformation{{Pos: source, Message: evidence}}
	}
	pass.Report(diagnostic)
}

func checkResourceContracts(pass *analysis.Pass, body *ast.BlockStmt, signature *ast.FuncType, reportedCompletionUses map[token.Pos]bool) {
	for index, statement := range body.List {
		rest := body.List[index+1:]
		checkNilDoneReceive(pass, statement, rest)
		call := statementCall(statement)
		if call == nil {
			continue
		}
		checkDiscardedRow(pass, statement, call)
		checkEarlyRollback(pass, statement, call, rest)
		checkCommitError(pass, statement, call)
		checkTransaction(pass, statement, call, rest, endsInSuccess(pass.TypesInfo, body, signature), reportedCompletionUses)
		owner := newlyAssigned(pass.TypesInfo, statement)
		if owner == nil {
			continue
		}
		pkg := writerPackage(pass.TypesInfo, call)
		if pkg != "" && endsInSuccess(pass.TypesInfo, body, signature) {
			checkWriter(pass, owner, pkg, call, rest)
		}
		if isFunction(pass.TypesInfo, call, "os/exec", "Command") || isFunction(pass.TypesInfo, call, "os/exec", "CommandContext") {
			checkCommand(pass, owner, rest, endsInSuccess(pass.TypesInfo, body, signature))
		}
	}
}

func newlyAssigned(info *types.Info, statement ast.Stmt) types.Object {
	assignment, _ := statement.(*ast.AssignStmt)
	if assignment == nil || assignment.Tok != token.DEFINE || len(assignment.Lhs) != 1 {
		return nil
	}
	identifier, _ := assignment.Lhs[0].(*ast.Ident)
	if identifier == nil || identifier.Name == "_" {
		return nil
	}
	return info.Defs[identifier]
}

func writerPackage(info *types.Info, factory *ast.CallExpr) string {
	if isFunction(info, factory, "bufio", "NewWriter") || isFunction(info, factory, "bufio", "NewWriterSize") {
		input := types.Unalias(info.TypeOf(factory.Args[0]))
		if types.IsInterface(input) {
			return ""
		}
		if ptr, ok := input.(*types.Pointer); ok && isNamed(ptr.Elem(), "bufio", "Writer") {
			return ""
		}
		return "bufio"
	}
	if isFunction(info, factory, "encoding/csv", "NewWriter") {
		return "encoding/csv"
	}
	return ""
}

func checkWriter(pass *analysis.Pass, owner types.Object, pkg string, factory *ast.CallExpr, statements []ast.Stmt) {
	info := pass.TypesInfo
	var dirty, csvFlush *ast.CallExpr
	deferred := false
	for _, statement := range statements {
		if !hasObject(info, statement, owner) {
			continue
		}
		call := statementCall(statement)
		if deferStmt, ok := statement.(*ast.DeferStmt); ok {
			call = deferStmt.Call
		}
		if call == nil {
			return
		}
		site, ok := receiverCall(info, call, pkg, "Writer")
		if !ok || objectOf(info, site.X) != owner || !singleReceiverUse(info, statement, owner, ast.Unparen(site.X).(*ast.Ident)) {
			return
		}
		if _, isDefer := statement.(*ast.DeferStmt); isDefer {
			if site.Sel.Name != "Flush" {
				return
			}
			deferred = true
			continue
		}
		switch site.Sel.Name {
		case "Write", "WriteByte", "WriteRune", "WriteString":
			dirty = call
		case "WriteAll":
			dirty, csvFlush = nil, nil
		case "Flush":
			if pkg == "encoding/csv" && dirty != nil {
				csvFlush = call
			}
			dirty = nil
		case "Error":
			if !discardsResult(statement) {
				csvFlush = nil
			}
		default:
			return
		}
	}
	if dirty != nil && !deferred {
		reportContract(pass, unflushedWriter, dirty, "Flush this writer after its last write so buffered data reaches the destination.", factory.Pos(), "The writer is created here.")
	} else if csvFlush != nil && !deferred {
		reportContract(pass, uncheckedCSV, csvFlush, "Check the CSV writer's Error after Flush to observe write failures.", factory.Pos(), "The CSV writer is created here.")
	}
}

func discardsResult(statement ast.Stmt) bool {
	if _, ok := statement.(*ast.ExprStmt); ok {
		return true
	}
	if assignment, ok := statement.(*ast.AssignStmt); ok && len(assignment.Lhs) == 1 {
		name, _ := assignment.Lhs[0].(*ast.Ident)
		return name != nil && name.Name == "_"
	}
	return false
}

func checkDiscardedRow(pass *analysis.Pass, statement ast.Stmt, row *ast.CallExpr) {
	if !discardsResult(statement) {
		return
	}
	for _, receiver := range []string{"DB", "Tx", "Conn", "Stmt"} {
		if site, ok := receiverCall(pass.TypesInfo, row, "database/sql", receiver); ok &&
			(site.Sel.Name == "QueryRow" || site.Sel.Name == "QueryRowContext") {
			reportContract(pass, unscannedRow, row, "Keep the returned row and check Scan to observe the query result and its error.", token.NoPos, "")
			return
		}
	}
}

func checkEarlyRollback(pass *analysis.Pass, statement ast.Stmt, begin *ast.CallExpr, rest []ast.Stmt) {
	info := pass.TypesInfo
	assignment, _ := statement.(*ast.AssignStmt)
	if len(rest) < 2 || assignment == nil || assignment.Tok != token.DEFINE || len(assignment.Lhs) != 2 {
		return
	}
	site, ok := receiverCall(info, begin, "database/sql", "DB")
	if !ok {
		site, ok = receiverCall(info, begin, "database/sql", "Conn")
	}
	if !ok || (site.Sel.Name != "Begin" && site.Sel.Name != "BeginTx") {
		return
	}
	deferred, _ := rest[0].(*ast.DeferStmt)
	if deferred == nil {
		return
	}
	tx := objectOf(info, assignment.Lhs[0])
	rollback, known := receiverCall(info, deferred.Call, "database/sql", "Tx")
	if tx != nil && known && rollback.Sel.Name == "Rollback" && objectOf(info, rollback.X) == tx &&
		guardsFailure(info, rest[1], objectOf(info, assignment.Lhs[1])) {
		reportContract(pass, earlyRollback, deferred, "Check the begin error before deferring rollback of this transaction.", begin.Pos(), "The begin call can return a nil transaction on failure.")
	}
}

func guardsFailure(info *types.Info, statement ast.Stmt, err types.Object) bool {
	guard, _ := statement.(*ast.IfStmt)
	return guard != nil && guard.Init == nil && failureTest(info, guard, err)
}

func failureTest(info *types.Info, guard *ast.IfStmt, err types.Object) bool {
	if err == nil || guard.Else != nil || len(guard.Body.List) != 1 {
		return false
	}
	_, returns := guard.Body.List[0].(*ast.ReturnStmt)
	comparison, _ := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
	return returns && comparison != nil && comparison.Op == token.NEQ &&
		objectOf(info, comparison.X) == err && objectOf(info, comparison.Y) == types.Universe.Lookup("nil")
}

func checkCommand(pass *analysis.Pass, owner types.Object, statements []ast.Stmt, success bool) {
	info := pass.TypesInfo
	var pipe, started *ast.CallExpr
	for index, statement := range statements {
		if !hasObject(info, statement, owner) {
			continue
		}
		call, guarded := commandCall(info, statement, statements[index+1:])
		if call == nil {
			return
		}
		site, ok := receiverCall(info, call, "os/exec", "Cmd")
		if !ok || objectOf(info, site.X) != owner || !singleReceiverUse(info, statement, owner, ast.Unparen(site.X).(*ast.Ident)) {
			return
		}
		switch site.Sel.Name {
		case "StdoutPipe", "StderrPipe":
			if guarded {
				pipe = call
			}
		case "Run":
			if pipe != nil {
				reportContract(pass, commandPipeRun, call, "Use Start, finish reading the pipe, then call Wait. Run waits and can close the pipe before the read completes.", pipe.Pos(), "The command pipe is acquired here.")
			}
			return
		case "Start":
			if guarded {
				started = call
			}
		case "Wait":
			started = nil
		default:
			return
		}
	}
	if success && started != nil {
		reportContract(pass, unwaitedProcess, started, "Wait for this started command or transfer it to the owner that will wait.", token.NoPos, "")
	}
}

func commandCall(info *types.Info, statement ast.Stmt, rest []ast.Stmt) (*ast.CallExpr, bool) {
	if returned, ok := statement.(*ast.ReturnStmt); ok && len(returned.Results) == 1 {
		call, _ := ast.Unparen(returned.Results[0]).(*ast.CallExpr)
		return call, false
	}
	if deferred, ok := statement.(*ast.DeferStmt); ok {
		site, known := receiverCall(info, deferred.Call, "os/exec", "Cmd")
		if known && site.Sel.Name == "Wait" {
			return deferred.Call, false
		}
		return nil, false
	}
	if guard, ok := statement.(*ast.IfStmt); ok && guard.Init != nil {
		if assignment, ok := guard.Init.(*ast.AssignStmt); ok && len(assignment.Lhs) != 0 {
			return statementCall(assignment), failureTest(info, guard, objectOf(info, assignment.Lhs[len(assignment.Lhs)-1]))
		}
		return nil, false
	}
	call := statementCall(statement)
	if assignment, ok := statement.(*ast.AssignStmt); ok && len(assignment.Lhs) != 0 && len(rest) != 0 {
		return call, guardsFailure(info, rest[0], objectOf(info, assignment.Lhs[len(assignment.Lhs)-1]))
	}
	return call, false
}

func checkNilDoneReceive(pass *analysis.Pass, statement ast.Stmt, rest []ast.Stmt) {
	info := pass.TypesInfo
	if done := directDoneReceive(info, statement); done != nil {
		if source, ok := ast.Unparen(done.X).(*ast.CallExpr); ok && isFunction(info, source, "context", "WithoutCancel") {
			reportContract(pass, nilDoneReceive, done, "This receive waits on a nil Done channel. Use a cancellable context or a signal owned by the caller.", source.Pos(), "WithoutCancel returns a context with a nil Done channel.")
		}
	}
	owner := newlyAssigned(info, statement)
	source := statementCall(statement)
	if owner == nil || source == nil || !isFunction(info, source, "context", "WithoutCancel") {
		return
	}
	for _, following := range rest {
		if !hasObject(info, following, owner) {
			continue
		}
		if done := directDoneReceive(info, following); done != nil && objectOf(info, done.X) == owner {
			reportContract(pass, nilDoneReceive, done, "This receive waits on a nil Done channel. Use a cancellable context or a signal owned by the caller.", source.Pos(), "WithoutCancel returns a context with a nil Done channel.")
		}
		return
	}
}

func directDoneReceive(info *types.Info, statement ast.Stmt) *ast.SelectorExpr {
	var expression ast.Expr
	switch statement := statement.(type) {
	case *ast.ExprStmt:
		expression = statement.X
	case *ast.AssignStmt:
		if len(statement.Rhs) == 1 {
			expression = statement.Rhs[0]
		}
	}
	receive, _ := ast.Unparen(expression).(*ast.UnaryExpr)
	if receive == nil || receive.Op != token.ARROW {
		return nil
	}
	call, _ := ast.Unparen(receive.X).(*ast.CallExpr)
	if call != nil {
		if site, ok := receiverCall(info, call, "context", "Context"); ok && site.Sel.Name == "Done" {
			return site
		}
	}
	return nil
}
