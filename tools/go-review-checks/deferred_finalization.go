package main

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/types/typeutil"
)

const droppedFinalization = "go-review-deferred-finalization-error-discarded"

type finalizer struct {
	pkg, typeName, method string
	needsWrite            bool
}

func checkDeferredFinalizers(pass *analysis.Pass, body *ast.BlockStmt, signature *ast.FuncType, liveReturns map[token.Pos]bool) {
	info := pass.TypesInfo
	if signature.Results == nil || !endsInSuccess(info, body, signature) {
		return
	}
	exit := body.List[len(body.List)-1]
	if !liveReturns[exit.Pos()] {
		return
	}
	for index, statement := range body.List {
		acquire := statementCall(statement)
		if acquire == nil {
			continue
		}
		contract, owner := finalizerOwner(info, acquire, statement, body.List[index+1:])
		if owner == nil {
			continue
		}
		deferCall := uncheckedFinalizer(info, contract, owner, body.List[index+1:])
		if deferCall == nil {
			continue
		}
		pass.Report(analysis.Diagnostic{Pos: deferCall.Pos(), End: deferCall.End(), Category: droppedFinalization,
			Message: "The deferred " + contract.method + " error is discarded on a path that returns success. Check or propagate finalization errors.",
			Related: []analysis.RelatedInformation{
				{Pos: acquire.Pos(), Message: "This function creates the output resource here."},
				{Pos: exit.Pos(), Message: "This exit reports success."},
			}})
	}
}

func finalizerOwner(info *types.Info, acquire *ast.CallExpr, statement ast.Stmt, rest []ast.Stmt) (finalizer, types.Object) {
	if owned := newlyAssigned(info, statement); owned != nil {
		for _, pkg := range []string{"archive/tar", "archive/zip", "compress/gzip", "compress/zlib"} {
			if isFunction(info, acquire, pkg, "NewWriter") {
				return finalizer{pkg, "Writer", "Close", false}, owned
			}
		}
		if writerPackage(info, acquire) == "bufio" {
			return finalizer{"bufio", "Writer", "Flush", true}, owned
		}
	}
	assignment, ok := statement.(*ast.AssignStmt)
	if ok && len(assignment.Lhs) == 2 && len(rest) > 0 && writableFile(info, acquire) &&
		guardsFailure(info, rest[0], objectOf(info, assignment.Lhs[1])) {
		return finalizer{"os", "File", "Close", true}, objectOf(info, assignment.Lhs[0])
	}
	return finalizer{}, nil
}

func writableFile(info *types.Info, acquire *ast.CallExpr) bool {
	if isFunction(info, acquire, "os", "Create") || isFunction(info, acquire, "os", "CreateTemp") {
		return true
	}
	if !isFunction(info, acquire, "os", "OpenFile") || len(acquire.Args) < 2 {
		return false
	}
	value := info.Types[acquire.Args[1]].Value
	if value == nil || value.Kind() != constant.Int {
		return false
	}
	scope := typeutil.Callee(info, acquire).Pkg().Scope()
	for _, name := range []string{"O_WRONLY", "O_RDWR"} {
		flag, ok := scope.Lookup(name).(*types.Const)
		if ok && constant.Sign(constant.BinaryOp(value, token.AND, flag.Val())) != 0 {
			return true
		}
	}
	return false
}

func uncheckedFinalizer(info *types.Info, contract finalizer, owner types.Object, statements []ast.Stmt) *ast.DeferStmt {
	var deferred *ast.DeferStmt
	written := false
	for index, statement := range statements {
		if !hasObject(info, statement, owner) {
			continue
		}
		call, _ := commandCall(info, statement, statements[index+1:])
		deferStmt, defers := statement.(*ast.DeferStmt)
		if defers {
			call = deferStmt.Call
		}
		if call == nil {
			return nil
		}
		site, known := receiverCall(info, call, contract.pkg, contract.typeName)
		if !known || objectOf(info, site.X) != owner || !singleReceiverUse(info, statement, owner, ast.Unparen(site.X).(*ast.Ident)) {
			return nil
		}
		if defers {
			if site.Sel.Name != contract.method || deferred != nil {
				return nil
			}
			deferred = deferStmt
			continue
		}
		if site.Sel.Name == contract.method {
			return nil
		}
		switch site.Sel.Name {
		case "Write", "WriteAt", "WriteByte", "WriteRune", "WriteString", "ReadFrom", "Create", "CreateHeader", "AddFS", "Copy":
			written = true
		case "Flush", "Name", "Stat":
		default:
			return nil
		}
	}
	if contract.needsWrite && !written {
		return nil
	}
	return deferred
}
