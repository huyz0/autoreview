package main

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

const responseWriteAfterReturn = "go-review-http-response-write-after-handler-return"

type registeredHandlers struct {
	names    map[types.Object]bool
	literals map[ast.Node]bool
}

func checkResponseWorkers(pass *analysis.Pass, functions []*ssa.Function) {
	registered := findRegisteredHandlers(pass)
	for _, function := range functions {
		writer := handlerWriter(function, registered)
		if writer == nil {
			continue
		}
		for _, block := range function.Blocks {
			if len(block.Instrs) < 2 || !function.Blocks[0].Dominates(block) {
				continue
			}
			// A receive, Wait, or RunDefers between the launch and the
			// return can synchronize with the worker.
			launch, launched := block.Instrs[len(block.Instrs)-2].(*ssa.Go)
			exit, returns := block.Instrs[len(block.Instrs)-1].(*ssa.Return)
			if !launched || !returns || !launch.Pos().IsValid() || !consistentDominatingBranches(block) {
				continue
			}
			if write := workerResponseWrite(launch, writer); write.IsValid() {
				item := analysis.Diagnostic{Pos: launch.Pos(), Category: responseWriteAfterReturn,
					Message: "This goroutine can write to the response after the handler returns. Finish writing in the handler or wait for the worker before returning."}
				if write != launch.Pos() {
					item.Related = []analysis.RelatedInformation{{Pos: write, Message: "The worker writes to the handler's response writer here."}}
				}
				if pos := returnPosition(function, exit); pos.IsValid() {
					item.Related = append(item.Related, analysis.RelatedInformation{Pos: pos, Message: "The handler can return before the goroutine writes."})
				}
				pass.Report(item)
			}
		}
	}
}

func handlerWriter(function *ssa.Function, registered registeredHandlers) ssa.Value {
	signature := function.Signature
	if signature.Params().Len() != 2 || signature.Results().Len() != 0 || len(function.Params) < 2 {
		return nil
	}
	writer := function.Params[len(function.Params)-2]
	request, ok := types.Unalias(signature.Params().At(1).Type()).(*types.Pointer)
	if !ok || !isNamed(request.Elem(), "net/http", "Request") || !isNamed(writer.Type(), "net/http", "ResponseWriter") {
		return nil
	}
	if (signature.Recv() != nil && function.Name() == "ServeHTTP") || registered.names[function.Object()] || registered.literals[function.Syntax()] {
		return writer
	}
	return nil
}

func findRegisteredHandlers(pass *analysis.Pass) registeredHandlers {
	registered := registeredHandlers{names: make(map[types.Object]bool), literals: make(map[ast.Node]bool)}
	for _, file := range pass.Files {
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			argument := httpHandlerArgument(pass.TypesInfo, call)
			switch handler := ast.Unparen(argument).(type) {
			case *ast.FuncLit:
				registered.literals[handler] = true
			case *ast.Ident:
				if function, ok := pass.TypesInfo.Uses[handler].(*types.Func); ok {
					registered.names[function] = true
				}
			}
			return true
		})
	}
	return registered
}

func httpHandlerArgument(info *types.Info, call *ast.CallExpr) ast.Expr {
	if len(call.Args) == 1 && info.Types[call.Fun].IsType() && isNamed(info.TypeOf(call), "net/http", "HandlerFunc") {
		return call.Args[0]
	}
	if len(call.Args) != 2 {
		return nil
	}
	if isFunction(info, call, "net/http", "HandleFunc") {
		return call.Args[1]
	}
	if method, ok := receiverCall(info, call, "net/http", "ServeMux"); ok && method.Sel.Name == "HandleFunc" {
		return call.Args[1]
	}
	return nil
}

func workerResponseWrite(launch *ssa.Go, writer ssa.Value) token.Pos {
	if originalInterface(responseWriteTarget(launch.Common())) == writer {
		return launch.Pos()
	}
	worker := launch.Call.StaticCallee()
	if write := firstWorkerCall(worker, false); write != nil && workerParentValue(launch, worker, responseWriteTarget(write.Common())) == writer {
		return write.Pos()
	}
	return token.NoPos
}

func responseWriteTarget(call *ssa.CallCommon) ssa.Value {
	if call.IsInvoke() {
		switch call.Method.Name() {
		case "Write", "WriteHeader":
			return call.Value
		}
		return nil
	}
	function := call.StaticCallee()
	if function == nil || function.Pkg == nil || function.Signature.Recv() != nil || len(call.Args) == 0 {
		return nil
	}
	switch function.Pkg.Pkg.Path() {
	case "net/http":
		switch function.Name() {
		case "Error", "NotFound", "Redirect":
			return call.Args[0]
		}
	case "io":
		if function.Name() == "WriteString" {
			return call.Args[0]
		}
	}
	return nil
}
