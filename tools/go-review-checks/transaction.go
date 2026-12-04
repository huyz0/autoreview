package main

import (
	"go/ast"
	"go/token"

	"golang.org/x/tools/go/analysis"
)

const (
	unhandledCommit       = "go-review-sql-commit-error-unobserved"
	unfinishedTransaction = "go-review-sql-transaction-unfinished"
	completedTransaction  = "go-review-sql-transaction-used-after-completion"
)

func checkCommitError(pass *analysis.Pass, statement ast.Stmt, call *ast.CallExpr) {
	if site, ok := receiverCall(pass.TypesInfo, call, "database/sql", "Tx"); ok &&
		site.Sel.Name == "Commit" && discardsResult(statement) {
		reportContract(pass, unhandledCommit, call, "Observe the Commit error before reporting that the transaction succeeded.", token.NoPos, "")
	}
}

func checkTransaction(pass *analysis.Pass, statement ast.Stmt, begin *ast.CallExpr, rest []ast.Stmt, success bool, reportedCompletionUses map[token.Pos]bool) {
	info := pass.TypesInfo
	assignment, _ := statement.(*ast.AssignStmt)
	if assignment == nil || assignment.Tok != token.DEFINE || len(assignment.Lhs) != 2 || len(rest) == 0 ||
		!guardsFailure(info, rest[0], objectOf(info, assignment.Lhs[1])) {
		return
	}
	site, ok := receiverCall(info, begin, "database/sql", "DB")
	if !ok {
		site, ok = receiverCall(info, begin, "database/sql", "Conn")
	}
	if !ok || (site.Sel.Name != "Begin" && site.Sel.Name != "BeginTx") {
		return
	}
	owner := objectOf(info, assignment.Lhs[0])
	if owner == nil || owner.Name() == "_" {
		return
	}

	var completed token.Pos
	completionScheduled := false
	for index, following := range rest[1:] {
		if !hasObject(info, following, owner) {
			continue
		}
		call, guarded := commandCall(info, following, rest[index+2:])
		deferred, hasDefer := following.(*ast.DeferStmt)
		if hasDefer {
			call = deferred.Call
		}
		if call == nil {
			return
		}
		operation, known := receiverCall(info, call, "database/sql", "Tx")
		if !known || objectOf(info, operation.X) != owner || !singleReceiverUse(info, following, owner, ast.Unparen(operation.X).(*ast.Ident)) {
			return
		}
		method := operation.Sel.Name
		if hasDefer {
			if method != "Rollback" && method != "Commit" {
				return
			}
			completionScheduled = true
			continue
		}
		switch method {
		case "Rollback", "Commit":
			completionScheduled = true
			if method == "Rollback" || guarded {
				completed = call.Pos()
			}
		case "Exec", "ExecContext", "Prepare", "PrepareContext", "Query", "QueryContext", "QueryRow", "QueryRowContext", "Stmt", "StmtContext":
			if completed.IsValid() && !reportedCompletionUses[call.Lparen] {
				reportContract(pass, completedTransaction, call, "Use the transaction before committing or rolling it back.", completed, "The transaction completes here.")
			}
		default:
			return
		}
	}
	if success && site.Sel.Name == "Begin" && !completionScheduled {
		reportContract(pass, unfinishedTransaction, begin, "Commit or roll back this transaction before leaving its owner.", token.NoPos, "")
	}
}
