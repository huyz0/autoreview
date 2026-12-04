package main

import (
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

const redisResultBeforeExec = "go-review-redis-pipeline-result-read-before-exec"

func checkRedisQueuedResults(pass *analysis.Pass, function *ssa.Function) {
	for _, block := range function.Blocks {
		for _, instruction := range block.Instrs {
			result, ok := instruction.(*ssa.Call)
			if !ok || !result.Pos().IsValid() {
				continue
			}
			if queue := unexecutedRedisCommand(result); queue != nil && queue.Pos().IsValid() &&
				function.Blocks[0].Dominates(block) && consistentDominatingBranches(block) {
				pass.Report(analysis.Diagnostic{Pos: result.Pos(), Category: redisResultBeforeExec,
					Message: "This result is read before the Redis pipeline executes the command. Run Exec and check its error before reading individual command results.",
					Related: []analysis.RelatedInformation{{Pos: queue.Pos(), Message: "This call only queues the command."}}})
			}
		}
	}
}

func unexecutedRedisCommand(read *ssa.Call) *ssa.Call {
	method := read.Call.StaticCallee()
	if method == nil || method.Pkg == nil || method.Pkg.Pkg.Path() != redisPackage ||
		method.Signature.Recv() == nil || len(read.Call.Args) != 1 || (method.Name() != "Result" && method.Name() != "Val") {
		return nil
	}
	queue, ok := read.Call.Args[0].(*ssa.Call)
	if !ok || queue.Block() != read.Block() || !queue.Call.IsInvoke() || !instructionPrecedes(queue, read) {
		return nil
	}
	pipeline, ok := originalInterface(queue.Call.Value).(*ssa.Call)
	if !ok || pipeline.Block() != read.Block() || !newRedisPipeline(pipeline.Common()) || !queuedRedisCommand(queue, pipeline) ||
		!resultIsUntouched(queue, read) || !pipelineIsUnexecuted(pipeline, read) {
		return nil
	}
	return queue
}

func newRedisPipeline(call *ssa.CallCommon) bool {
	method := call.StaticCallee()
	if method == nil || method.Signature.Recv() == nil || (method.Name() != "Pipeline" && method.Name() != "TxPipeline") {
		return false
	}
	receiver := method.Signature.Recv().Type()
	return namedPointer(receiver, redisPackage, "Client") || namedPointer(receiver, redisPackage, "ClusterClient") ||
		namedPointer(receiver, redisPackage, "Ring") || namedPointer(receiver, redisPackage, "Tx")
}

func queuedRedisCommand(call, pipeline *ssa.Call) bool {
	if !call.Call.IsInvoke() || originalInterface(call.Call.Value) != pipeline {
		return false
	}
	method := call.Call.Method
	if method.Pkg() == nil || method.Pkg().Path() != redisPackage {
		return false
	}
	cmd := method.Pkg().Scope().Lookup("Cmder")
	if cmd == nil {
		return false
	}
	contract, ok := cmd.Type().Underlying().(*types.Interface)
	pointer, concrete := types.Unalias(call.Type()).(*types.Pointer)
	return ok && concrete && types.Implements(pointer, contract)
}

func resultIsUntouched(queue, read *ssa.Call) bool {
	if queue.Referrers() == nil {
		return false
	}
	for _, use := range *queue.Referrers() {
		if _, debug := use.(*ssa.DebugRef); !debug && use.Block() == read.Block() && instructionPrecedes(use, read) {
			return false
		}
	}
	return true
}

func pipelineIsUnexecuted(pipeline, read *ssa.Call) bool {
	if pipeline.Referrers() == nil {
		return false
	}
	for _, use := range *pipeline.Referrers() {
		if _, debug := use.(*ssa.DebugRef); debug || use.Block() != read.Block() || !instructionPrecedes(use, read) {
			continue
		}
		call, ok := use.(*ssa.Call)
		if !ok || !queuedRedisCommand(call, pipeline) {
			return false
		}
	}
	return true
}
