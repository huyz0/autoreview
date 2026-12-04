package main

import (
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

const (
	grpcConnectionNotClosed = "go-review-grpc-client-connection-not-closed"
	redisPipelineErrorLost  = "go-review-redis-pipeline-error-discarded"
	s3PaginatorErrorLost    = "go-review-aws-s3-paginator-error-discarded"
	grpcPackage             = "google.golang.org/grpc"
	redisPackage            = "github.com/redis/go-redis/v9"
	s3Package               = "github.com/aws/aws-sdk-go-v2/service/s3"
)

var libraryContractAnalyzer = &analysis.Analyzer{
	Name:     "autoreview_library_contracts",
	Doc:      "check scoped gRPC, go-redis and AWS S3 contracts",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		for _, function := range pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs {
			checkGRPCConnections(pass, function)
			checkRedisPipelineReturns(pass, function)
			checkRedisQueuedResults(pass, function)
			checkS3PaginatorLoops(pass, function)
		}
		return nil, nil
	},
}

func checkGRPCConnections(pass *analysis.Pass, function *ssa.Function) {
	for connection := range checkedResourceAcquisitions(function, opensGRPCConnection) {
		cleanup, known := resourceCleanup(connection.value, grpcConnectionMethod, grpcBorrowsConnection)
		if !known || cleanup[connection.call.Block()] || len(connection.success.Preds) != 1 {
			continue
		}
		if exit := unclosedResourceExit(function, connection, cleanup); exit.IsValid() {
			pass.Report(analysis.Diagnostic{Pos: connection.call.Pos(), Category: grpcConnectionNotClosed,
				Message: "This function can return with the gRPC client connection still open. Close the connection or transfer ownership to the caller.",
				Related: []analysis.RelatedInformation{{Pos: exit, Message: "This exit leaves the connection open."}}})
		}
	}
}

func opensGRPCConnection(call *ssa.Call) bool {
	function := call.Call.StaticCallee()
	if function == nil || function.Signature.Recv() != nil || function.Pkg == nil || function.Pkg.Pkg.Path() != grpcPackage {
		return false
	}
	switch function.Name() {
	case "NewClient", "Dial", "DialContext":
		return true
	}
	return false
}

func grpcConnectionMethod(call *ssa.CallCommon) string {
	method := call.StaticCallee()
	if method != nil && method.Signature.Recv() != nil && namedPointer(method.Signature.Recv().Type(), grpcPackage, "ClientConn") {
		return method.Name()
	}
	return ""
}

func grpcBorrowsConnection(method string) bool {
	switch method {
	case "Connect", "GetState", "WaitForStateChange", "Target", "CanonicalTarget", "ResetConnectBackoff", "Invoke":
		return true
	}
	return false
}

func namedPointer(typ types.Type, pkg, name string) bool {
	pointer, ok := types.Unalias(typ).(*types.Pointer)
	return ok && isNamed(pointer.Elem(), pkg, name)
}

func checkRedisPipelineReturns(pass *analysis.Pass, function *ssa.Function) {
	errorSlot := singleErrorResult(function.Signature.Results())
	if errorSlot < 0 {
		return
	}
	for _, block := range function.Blocks {
		if len(block.Instrs) < 2 || !function.Blocks[0].Dominates(block) {
			continue
		}
		end := len(block.Instrs) - 1
		exit, ok := block.Instrs[end].(*ssa.Return)
		if !ok || errorSlot >= len(exit.Results) || !ssaNil(exit.Results[errorSlot]) {
			continue
		}
		operation := lastCallBeforeReturn(block.Instrs[:end])
		if operation != nil && operation.Pos().IsValid() && redisPipelineExecution(operation.Common()) &&
			!callResultObserved(operation, 0) && !callResultObserved(operation, 1) && consistentDominatingBranches(block) {
			item := analysis.Diagnostic{Pos: operation.Pos(), Category: redisPipelineErrorLost,
				Message: "The Redis pipeline execution error is discarded before returning success. Check or propagate the pipeline error and handle command results as required."}
			if pos := returnPosition(function, exit); pos.IsValid() {
				item.Related = []analysis.RelatedInformation{{Pos: pos, Message: "The caller receives a nil error here."}}
			}
			pass.Report(item)
		}
	}
}

func lastCallBeforeReturn(instructions []ssa.Instruction) *ssa.Call {
	for index := len(instructions) - 1; index >= 0; index-- {
		switch instruction := instructions[index].(type) {
		case *ssa.Call:
			return instruction
		case *ssa.Extract, *ssa.DebugRef:
		default:
			return nil
		}
	}
	return nil
}

func redisPipelineExecution(call *ssa.CallCommon) bool {
	var name string
	if call.IsInvoke() {
		if call.Method.Pkg() == nil || call.Method.Pkg().Path() != redisPackage {
			return false
		}
		name = call.Method.Name()
	} else {
		method := call.StaticCallee()
		if method == nil || method.Signature.Recv() == nil || method.Pkg == nil || method.Pkg.Pkg.Path() != redisPackage {
			return false
		}
		name = method.Name()
	}
	if name != "Exec" && name != "Pipelined" && name != "TxPipelined" {
		return false
	}
	results := call.Signature().Results()
	if results.Len() != 2 || !builtinErrorType(results.At(1).Type()) {
		return false
	}
	list, ok := results.At(0).Type().Underlying().(*types.Slice)
	return ok && isNamed(list.Elem(), redisPackage, "Cmder")
}

func checkS3PaginatorLoops(pass *analysis.Pass, function *ssa.Function) {
	for _, block := range function.Blocks {
		for _, step := range block.Instrs {
			page, ok := step.(*ssa.Call)
			if !ok || !page.Pos().IsValid() || !s3PaginatorMethod(page.Common(), "NextPage") || callResultObserved(page, 1) {
				continue
			}
			if loop := paginatorLoopGuard(page); loop != nil && loop.Pos().IsValid() && consistentDominatingBranches(block) {
				pass.Report(analysis.Diagnostic{Pos: page.Pos(), Category: s3PaginatorErrorLost,
					Message: "The S3 paginator's NextPage error is discarded. Handle the error before consuming the page or requesting another page.",
					Related: []analysis.RelatedInformation{{Pos: loop.Pos(), Message: "This loop can request more pages from the same paginator."}}})
			}
		}
	}
}

func s3PaginatorMethod(call *ssa.CallCommon, name string) bool {
	method := call.StaticCallee()
	return method != nil && len(call.Args) > 0 && method.Name() == name && method.Signature.Recv() != nil &&
		namedPointer(method.Signature.Recv().Type(), s3Package, "ListObjectsV2Paginator")
}

func paginatorLoopGuard(page *ssa.Call) *ssa.Call {
	for branch, yes := range dominatingConditionals(page.Block()) {
		more, ok := branch.Cond.(*ssa.Call)
		if yes && ok && s3PaginatorMethod(more.Common(), "HasMorePages") && more.Call.Args[0] == page.Call.Args[0] &&
			reachesBlock(page.Block(), branch.Block()) {
			return more
		}
	}
	return nil
}

func reachesBlock(from, target *ssa.BasicBlock) bool {
	seen := map[*ssa.BasicBlock]bool{from: true}
	var pending []*ssa.BasicBlock
	pending = append(pending, from.Succs...)
	for len(pending) > 0 {
		block := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if block == target {
			return true
		}
		if !seen[block] {
			seen[block] = true
			pending = append(pending, block.Succs...)
		}
	}
	return false
}
