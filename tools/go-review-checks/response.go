package main

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"net/http"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
)

var responseAnalyzer = &analysis.Analyzer{
	Name:     "autoreview_committed_response",
	Doc:      "check net/http response commitment, handler lifetime, and client decode order",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		functions := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs
		returns := explicitReturnPositions(functions)
		functionBodies(pass, func(body *ast.BlockStmt, signature *ast.FuncType) {
			checkResponse(pass, body, signature)
			checkHTTPDecodeOrder(pass, body, returns)
		})
		checkResponseWorkers(pass, functions)
		return nil, nil
	},
}

type responseAction struct {
	call   *ast.CallExpr
	method string
	status int64
	key    string
	value  string
}

func checkResponse(pass *analysis.Pass, body *ast.BlockStmt, signature *ast.FuncType) {
	for _, parameter := range signature.Params.List {
		if !isNamed(pass.TypesInfo.TypeOf(parameter.Type), "net/http", "ResponseWriter") {
			continue
		}
		for _, name := range parameter.Names {
			writer := pass.TypesInfo.Defs[name]
			actions := responseActions(pass.TypesInfo, body, writer)
			checkResponseActions(pass, actions)
		}
	}
}

func responseActions(info *types.Info, body *ast.BlockStmt, writer types.Object) []responseAction {
	var actions []responseAction
	for _, statement := range body.List {
		if !hasObject(info, statement, writer) {
			continue
		}
		action, receiver := classifyResponseCall(info, statementCall(statement))
		if receiver == nil || objectOf(info, receiver) != writer ||
			!singleReceiverUse(info, statement, writer, ast.Unparen(receiver).(*ast.Ident)) {
			// Unmodeled use of the writer can change commitment or trailers.
			return nil
		}
		actions = append(actions, action)
	}
	return actions
}

func singleReceiverUse(info *types.Info, root ast.Node, object types.Object, receiver *ast.Ident) bool {
	valid := true
	ast.Inspect(root, func(node ast.Node) bool {
		if ident, ok := node.(*ast.Ident); ok && ident != receiver && info.ObjectOf(ident) == object {
			valid = false
		}
		return valid
	})
	return valid
}

func classifyResponseCall(info *types.Info, call *ast.CallExpr) (responseAction, ast.Expr) {
	if call == nil {
		return responseAction{}, nil
	}
	if writer, ok := receiverCall(info, call, "net/http", "ResponseWriter"); ok {
		switch writer.Sel.Name {
		case "Write":
			return responseAction{call: call, method: "Write"}, writer.X
		case "WriteHeader":
			value := info.Types[call.Args[0]].Value
			if value != nil && value.Kind() == constant.Int {
				status, exact := constant.Int64Val(value)
				if exact && status >= 100 && status <= 999 {
					return responseAction{call: call, method: "WriteHeader", status: status}, writer.X
				}
			}
		}
		return responseAction{}, nil
	}
	header, ok := receiverCall(info, call, "net/http", "Header")
	if !ok {
		return responseAction{}, nil
	}
	method := header.Sel.Name
	if method != "Add" && method != "Set" && method != "Del" {
		return responseAction{}, nil
	}
	access, _ := ast.Unparen(header.X).(*ast.CallExpr)
	if access == nil {
		return responseAction{}, nil
	}
	writer, ok := receiverCall(info, access, "net/http", "ResponseWriter")
	if !ok || writer.Sel.Name != "Header" {
		return responseAction{}, nil
	}
	key, known := constantString(info, call.Args[0])
	if !known {
		return responseAction{}, nil
	}
	action := responseAction{call: call, method: method, key: key}
	if strings.EqualFold(key, "Trailer") && method != "Del" {
		value, known := constantString(info, call.Args[1])
		if !known {
			return responseAction{}, nil
		}
		action.value = value
	}
	return action, writer.X
}

func checkResponseActions(pass *analysis.Pass, actions []responseAction) {
	var committed token.Pos
	trailers := make(map[string]bool)
	for _, action := range actions {
		switch action.method {
		case "Write", "WriteHeader":
			if committed.IsValid() && action.method == "WriteHeader" {
				reportContract(pass, "go-review-http-duplicate-status", action.call, "The response already has its final status. Choose the status before committing the response.", committed, "The response was committed here.")
			}
			if !committed.IsValid() && (action.method == "Write" || action.status == 101 || action.status >= 200) {
				committed = action.call.Pos()
			}
		default:
			key := strings.ToLower(action.key)
			if !committed.IsValid() {
				if key == "trailer" {
					if action.method != "Add" {
						clear(trailers)
					}
					for value := range strings.SplitSeq(action.value, ",") {
						trailers[strings.ToLower(strings.TrimSpace(value))] = true
					}
				}
				continue
			}
			if trailers[key] || strings.HasPrefix(action.key, http.TrailerPrefix) {
				continue
			}
			report(pass, action.call, "Set this response header before the response is committed.", committed, "This write commits the response headers.")
		}
	}
}
