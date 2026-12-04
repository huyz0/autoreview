package main

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

const (
	missingSignalStop = "go-review-signal-notification-not-stopped"
	droppedSignalStop = "go-review-signal-context-stop-discarded"
)

var signalAnalyzer = &analysis.Analyzer{
	Name:     "autoreview_signal_lifecycle",
	Doc:      "check scoped Go signal notification registrations and discarded stop functions",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		for _, file := range pass.Files {
			ast.Inspect(file, func(node ast.Node) bool {
				if statement, ok := node.(ast.Stmt); ok {
					checkSignalStopResult(pass, statement)
				}
				return true
			})
		}
		for _, function := range pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs {
			checkSignalRegistration(pass, function)
		}
		return nil, nil
	},
}

func checkSignalStopResult(pass *analysis.Pass, statement ast.Stmt) {
	call := statementCall(statement)
	if call == nil || !isFunction(pass.TypesInfo, call, "os/signal", "NotifyContext") {
		return
	}
	discard := false
	switch stmt := statement.(type) {
	case *ast.ExprStmt:
		discard = true
	case *ast.AssignStmt:
		if len(stmt.Lhs) == 2 {
			if identifier, ok := stmt.Lhs[1].(*ast.Ident); ok && identifier.Name == "_" {
				discard = true
			}
		}
	}
	if discard {
		reportContract(pass, droppedSignalStop, call, "Keep and call the stop function when signal notification is no longer needed.", token.NoPos, "")
	}
}

func checkSignalRegistration(pass *analysis.Pass, function *ssa.Function) {
	if strings.HasPrefix(function.Name(), "init#") || function.Name() == "main" && pass.Pkg.Name() == "main" {
		return
	}
	var returns []*ssa.BasicBlock
	for _, block := range function.Blocks {
		for _, instruction := range block.Instrs {
			if call, ok := instruction.(ssa.CallInstruction); ok {
				if method := signalFunction(call.Common()); method == "Reset" || method == "Ignore" {
					return
				}
			}
			if _, ok := instruction.(*ssa.Return); ok {
				returns = append(returns, block)
			}
		}
	}
	for _, block := range function.Blocks {
		for _, instruction := range block.Instrs {
			call, ok := instruction.(*ssa.Call)
			if !ok || signalFunction(call.Common()) != "Notify" || !call.Pos().IsValid() {
				continue
			}
			channel, ok := originalChannel(call.Call.Args[0]).(*ssa.MakeChan)
			if !ok || !unstoppedSignalChannel(channel) {
				continue
			}
			for _, exit := range returns {
				if block.Dominates(exit) {
					pass.Report(analysis.Diagnostic{Pos: call.Pos(), Category: missingSignalStop,
						Message: "This function can return with its private signal channel still registered. Call signal.Stop when notification is no longer needed.",
						Related: []analysis.RelatedInformation{{Pos: channel.Pos(), Message: "This channel belongs to the function."}}})
					break
				}
			}
		}
	}
}

func signalFunction(call *ssa.CallCommon) string {
	function := call.StaticCallee()
	if function == nil || function.Signature.Recv() != nil {
		return ""
	}
	object, _ := function.Object().(*types.Func)
	if object != nil && object.Pkg() != nil && object.Pkg().Path() == "os/signal" {
		return object.Name()
	}
	return ""
}

func unstoppedSignalChannel(channel ssa.Value) bool {
	refs := channel.Referrers()
	if refs == nil {
		return false
	}
	for _, reference := range *refs {
		switch reference := reference.(type) {
		case *ssa.Call:
			if signalFunction(reference.Common()) != "Notify" || reference.Call.Args[0] != channel {
				return false
			}
		case *ssa.ChangeType:
			if !unstoppedSignalChannel(reference) {
				return false
			}
		case *ssa.UnOp:
			if reference.Op != token.ARROW {
				return false
			}
		case *ssa.Select, *ssa.DebugRef:
		default:
			return false
		}
	}
	return true
}
