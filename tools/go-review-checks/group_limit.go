package main

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

const activeGroupLimit = "go-review-errgroup-limit-changed-with-active-worker"

func checkGroupLimits(pass *analysis.Pass) {
	info := pass.TypesInfo
	blocks := groupLimitCallBlocks(pass)
	if len(blocks) == 0 {
		return
	}
	functionBodies(pass, func(body *ast.BlockStmt, _ *ast.FuncType) {
		for index := 1; index+1 < len(body.List); index++ {
			launch, owner := directGroupCall(info, body.List[index], "Go")
			limit, group := directGroupCall(info, body.List[index+1], "SetLimit")
			if owner == nil || owner != group || info.Types[limit.Args[0]].Value == nil ||
				blocks[launch.Lparen] == nil || blocks[launch.Lparen] != blocks[limit.Lparen] {
				continue
			}
			if waitsOnFreshChannel(info, launch, body.List[index-1]) && startsPrivateGroup(info, owner, body.List[:index]) {
				reportContract(pass, activeGroupLimit, limit,
					"This limit changes while a worker is still active. Set the limit before starting the worker or wait for the work to finish.",
					launch.Pos(), "This worker waits on a newly created channel and cannot finish before the limit changes.")
			}
		}
	})
}

func groupLimitCallBlocks(pass *analysis.Pass) map[token.Pos]*ssa.BasicBlock {
	blocks := make(map[token.Pos]*ssa.BasicBlock)
	for _, function := range pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				if call, ok := instruction.(*ssa.Call); ok && call.Pos().IsValid() {
					switch groupMethodName(call) {
					case "Go", "SetLimit":
						if function.Blocks[0].Dominates(block) && consistentDominatingBranches(block) {
							blocks[call.Pos()] = block
						}
					}
				}
			}
		}
	}
	return blocks
}

func directGroupCall(info *types.Info, statement ast.Stmt, method string) (*ast.CallExpr, types.Object) {
	expr, _ := statement.(*ast.ExprStmt)
	if expr == nil {
		return nil, nil
	}
	call, _ := ast.Unparen(expr.X).(*ast.CallExpr)
	if call == nil || len(call.Args) != 1 {
		return nil, nil
	}
	if selector, ok := receiverCall(info, call, errgroupPackage, "Group"); ok && selector.Sel.Name == method {
		return call, objectOf(info, selector.X)
	}
	return nil, nil
}

func waitsOnFreshChannel(info *types.Info, launch *ast.CallExpr, statement ast.Stmt) bool {
	gate, create := newlyAssigned(info, statement), statementCall(statement)
	if gate == nil || create == nil || objectOf(info, create.Fun) != types.Universe.Lookup("make") {
		return false
	}
	if _, channel := gate.Type().Underlying().(*types.Chan); !channel {
		return false
	}
	worker, ok := ast.Unparen(launch.Args[0]).(*ast.FuncLit)
	if !ok || len(worker.Body.List) == 0 {
		return false
	}
	first, ok := worker.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	receive, ok := ast.Unparen(first.X).(*ast.UnaryExpr)
	return ok && receive.Op == token.ARROW && objectOf(info, receive.X) == gate
}

func startsPrivateGroup(info *types.Info, owner types.Object, before []ast.Stmt) bool {
	for index := len(before) - 1; index >= 0; index-- {
		statement := before[index]
		if !hasObject(info, statement, owner) {
			continue
		}
		if localGroupOrigin(info, owner, statement) {
			return true
		}
		limit, group := directGroupCall(info, statement, "SetLimit")
		if group != owner {
			return false
		}
		value := info.Types[limit.Args[0]].Value
		if value == nil || value.Kind() != constant.Int || constant.Sign(value) == 0 {
			return false
		}
	}
	return false
}

func localGroupOrigin(info *types.Info, owner types.Object, statement ast.Stmt) bool {
	switch statement := statement.(type) {
	case *ast.DeclStmt:
		decl, ok := statement.Decl.(*ast.GenDecl)
		if !ok || decl.Tok != token.VAR || !isNamed(owner.Type(), errgroupPackage, "Group") {
			return false
		}
		for _, spec := range decl.Specs {
			value := spec.(*ast.ValueSpec)
			for _, name := range value.Names {
				if info.Defs[name] == owner {
					return len(value.Values) == 0
				}
			}
		}
	case *ast.AssignStmt:
		if statement.Tok != token.DEFINE || len(statement.Rhs) != 1 || len(statement.Lhs) == 0 {
			return false
		}
		name, ok := statement.Lhs[0].(*ast.Ident)
		if !ok || info.Defs[name] != owner {
			return false
		}
		if factory := statementCall(statement); factory != nil {
			return isFunction(info, factory, errgroupPackage, "WithContext") || objectOf(info, factory.Fun) == types.Universe.Lookup("new")
		}
	}
	return false
}
