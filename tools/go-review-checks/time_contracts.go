package main

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strings"
	"time"

	"golang.org/x/tools/go/analysis"
)

const (
	structuralTimeComparison = "go-review-time-instant-structural-comparison"
	elapsedCalendarDay       = "go-review-time-calendar-day-duration"
)

var timeContractAnalyzer = &analysis.Analyzer{
	Name: "autoreview_time_contracts",
	Doc:  "check declared time.Time instant comparison and calendar day contracts",
	Run: func(pass *analysis.Pass) (any, error) {
		for _, file := range pass.Files {
			for _, declaration := range file.Decls {
				if function, ok := declaration.(*ast.FuncDecl); ok && function.Doc != nil && function.Body != nil {
					checkTimeContracts(pass, function)
				}
			}
		}
		return nil, nil
	},
}

func checkTimeContracts(pass *analysis.Pass, function *ast.FuncDecl) {
	var instant, calendar token.Pos
	for _, comment := range function.Doc.List {
		line, ok := strings.CutPrefix(comment.Text, "//")
		if !ok {
			continue
		}
		switch strings.TrimSpace(line) {
		case "autoreview:compare-time-instants":
			instant = comment.Pos()
		case "autoreview:calendar-days":
			calendar = comment.Pos()
		}
	}
	if !instant.IsValid() && !calendar.IsValid() {
		return
	}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.BinaryExpr:
			if instant.IsValid() && usesStructuralTimeComparison(pass.TypesInfo, node) {
				reportContract(pass, structuralTimeComparison, node,
					"This comparison checks the time representation. Use Time.Equal to compare the instants.",
					instant, "This function declares an instant comparison contract.")
			}
		case *ast.CallExpr:
			if calendar.IsValid() && addsFixedDays(pass.TypesInfo, node) {
				reportContract(pass, elapsedCalendarDay, node,
					"Adding a fixed 24 hours per day can change the local time across a clock transition. Use Time.AddDate to advance by calendar days.",
					calendar, "This function declares a calendar day contract.")
			}
		}
		return true
	})
}

func usesStructuralTimeComparison(info *types.Info, expression *ast.BinaryExpr) bool {
	return (expression.Op == token.EQL || expression.Op == token.NEQ) &&
		isNamed(info.TypeOf(expression.X), "time", "Time") && isNamed(info.TypeOf(expression.Y), "time", "Time") &&
		(!normalizesTimeToUTC(info, expression.X) || !normalizesTimeToUTC(info, expression.Y))
}

func normalizesTimeToUTC(info *types.Info, expression ast.Expr) bool {
	call, ok := ast.Unparen(expression).(*ast.CallExpr)
	if !ok {
		return false
	}
	method, ok := receiverCall(info, call, "time", "Time")
	return ok && method.Sel.Name == "UTC"
}

func addsFixedDays(info *types.Info, call *ast.CallExpr) bool {
	if len(call.Args) != 1 {
		return false
	}
	method, ok := receiverCall(info, call, "time", "Time")
	if !ok || method.Sel.Name != "Add" {
		return false
	}
	value := info.Types[call.Args[0]].Value
	if value == nil || value.Kind() != constant.Int {
		return false
	}
	duration, exact := constant.Int64Val(value)
	return exact && duration != 0 && time.Duration(duration)%(24*time.Hour) == 0
}
