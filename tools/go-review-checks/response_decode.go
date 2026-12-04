package main

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
)

const decodeBeforeHTTPStatus = "go-review-http-decode-before-status-check"

func checkHTTPDecodeOrder(pass *analysis.Pass, body *ast.BlockStmt, returns map[token.Pos]bool) {
	info := pass.TypesInfo
	for index := 0; index+2 < len(body.List); index++ {
		success, ok := body.List[index+2].(*ast.ReturnStmt)
		if !ok || len(success.Results) != 2 || !returns[success.Pos()] ||
			objectOf(info, success.Results[1]) != types.Universe.Lookup("nil") {
			continue
		}
		decode, response, payload := checkedResponseDecode(info, body.List[index])
		if decode == nil || objectOf(info, success.Results[0]) != payload {
			continue
		}
		status := rejectedHTTPStatus(info, body.List[index+1], response, payload)
		prefix := body.List[:index]
		if status != nil && hasCheckedHTTPResponse(info, prefix, response) && privateDecodeTarget(info, prefix, payload) {
			reportContract(pass, decodeBeforeHTTPStatus, decode,
				"Decoding the success payload can return an error before the unexpected HTTP status is handled. Check the response status before decoding the success payload.",
				status.Pos(), "This check declares the only accepted HTTP status.")
		}
	}
}

// Require a local zero-initialized destination whose address has not escaped.
func privateDecodeTarget(info *types.Info, prefix []ast.Stmt, payload types.Object) bool {
	declared := false
	for _, statement := range prefix {
		if !hasObject(info, statement, payload) {
			continue
		}
		declaration, ok := statement.(*ast.DeclStmt)
		if !ok || declared {
			return false
		}
		group, ok := declaration.Decl.(*ast.GenDecl)
		if !ok || group.Tok != token.VAR || len(group.Specs) != 1 {
			return false
		}
		variable := group.Specs[0].(*ast.ValueSpec)
		if len(variable.Names) != 1 || len(variable.Values) != 0 || info.Defs[variable.Names[0]] != payload {
			return false
		}
		declared = true
	}
	return declared
}

func checkedResponseDecode(info *types.Info, statement ast.Stmt) (*ast.CallExpr, types.Object, types.Object) {
	guard, ok := statement.(*ast.IfStmt)
	if !ok || guard.Init == nil {
		return nil, nil, nil
	}
	err := newlyAssigned(info, guard.Init)
	if err == nil || !failureTest(info, guard, err) {
		return nil, nil, nil
	}
	returned := guard.Body.List[0].(*ast.ReturnStmt)
	if len(returned.Results) != 2 || objectOf(info, returned.Results[1]) != err {
		return nil, nil, nil
	}
	decode := statementCall(guard.Init)
	if decode == nil || len(decode.Args) != 1 {
		return nil, nil, nil
	}
	method, ok := receiverCall(info, decode, "encoding/json", "Decoder")
	if !ok || method.Sel.Name != "Decode" {
		return nil, nil, nil
	}
	factory, _ := ast.Unparen(method.X).(*ast.CallExpr)
	if factory == nil || len(factory.Args) != 1 || !isFunction(info, factory, "encoding/json", "NewDecoder") {
		return nil, nil, nil
	}
	response := httpResponseField(info, factory.Args[0], "Body")
	address, _ := ast.Unparen(decode.Args[0]).(*ast.UnaryExpr)
	if response == nil || address == nil || address.Op != token.AND {
		return nil, nil, nil
	}
	payload := objectOf(info, address.X)
	if payload == nil || hasObject(info, returned, payload) {
		return nil, nil, nil
	}
	return decode, response, payload
}

func rejectedHTTPStatus(info *types.Info, statement ast.Stmt, response, payload types.Object) *ast.BinaryExpr {
	guard, ok := statement.(*ast.IfStmt)
	if !ok || guard.Init != nil || guard.Else != nil || len(guard.Body.List) != 1 || hasObject(info, guard.Body, payload) {
		return nil
	}
	returned, _ := guard.Body.List[0].(*ast.ReturnStmt)
	if returned == nil || len(returned.Results) != 2 {
		return nil
	}
	err, _ := ast.Unparen(returned.Results[1]).(*ast.CallExpr)
	if err == nil || (!isFunction(info, err, "errors", "New") && !isFunction(info, err, "fmt", "Errorf")) {
		return nil
	}
	status, _ := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
	if status == nil || status.Op != token.NEQ {
		return nil
	}
	field, want := status.X, status.Y
	if httpResponseField(info, field, "StatusCode") != response {
		field, want = want, field
	}
	if httpResponseField(info, field, "StatusCode") != response {
		return nil
	}
	value := info.Types[want].Value
	if value == nil || value.Kind() != constant.Int {
		return nil
	}
	if code, known := constant.Int64Val(value); !known || code < 200 || code >= 300 {
		return nil
	}
	return status
}

func httpResponseField(info *types.Info, expression ast.Expr, field string) types.Object {
	selector, _ := ast.Unparen(expression).(*ast.SelectorExpr)
	if selector == nil || selector.Sel.Name != field || !namedPointer(info.TypeOf(selector.X), "net/http", "Response") {
		return nil
	}
	return objectOf(info, selector.X)
}

// Every use of the response before decoding must be its introduction or a
// deferred Body.Close. An earlier status check or an alias needs wider analysis.
func hasCheckedHTTPResponse(info *types.Info, prefix []ast.Stmt, response types.Object) bool {
	for index := len(prefix) - 1; index >= 0; index-- {
		statement := prefix[index]
		if !hasObject(info, statement, response) {
			continue
		}
		if deferredBodyClose(info, statement, response) {
			continue
		}
		assignment, _ := statement.(*ast.AssignStmt)
		if assignment == nil || assignment.Tok != token.DEFINE || len(assignment.Lhs) != 2 || index+1 == len(prefix) ||
			objectOf(info, assignment.Lhs[0]) != response {
			return false
		}
		return isHTTPRequestCall(info, statementCall(assignment)) && guardsFailure(info, prefix[index+1], objectOf(info, assignment.Lhs[1]))
	}
	return false
}

func deferredBodyClose(info *types.Info, statement ast.Stmt, response types.Object) bool {
	deferred, _ := statement.(*ast.DeferStmt)
	if deferred == nil || len(deferred.Call.Args) != 0 {
		return false
	}
	method, _ := ast.Unparen(deferred.Call.Fun).(*ast.SelectorExpr)
	return method != nil && method.Sel.Name == "Close" && httpResponseField(info, method.X, "Body") == response
}

func isHTTPRequestCall(info *types.Info, call *ast.CallExpr) bool {
	if call == nil {
		return false
	}
	if method, ok := receiverCall(info, call, "net/http", "Client"); ok {
		switch method.Sel.Name {
		case "Do", "Get", "Post", "PostForm":
			return true
		}
	}
	return isFunction(info, call, "net/http", "Get") || isFunction(info, call, "net/http", "Post") || isFunction(info, call, "net/http", "PostForm")
}
