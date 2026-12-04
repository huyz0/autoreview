package main

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

const (
	writeOutsideTransaction = "go-sql-db-write-during-transaction"
	commitOnTxFailure       = "go-review-sql-commit-on-operation-failure"
)

type localTransaction struct {
	begin   *ssa.Call
	value   *ssa.Extract
	success *ssa.BasicBlock
}

func checkTransactionFlow(pass *analysis.Pass, function *ssa.Function, reportedCompletionUses map[token.Pos]bool) {
	transactions := localTransactions(function)
	if len(transactions) == 0 {
		return
	}
	errorSlot := singleErrorResult(function.Signature.Results())
	writes, commits := make(map[*ssa.Call]bool), make(map[ssa.Instruction]bool)
	for _, transaction := range transactions {
		checkUsesAfterTxCompletion(pass, transaction, reportedCompletionUses)
		interruptions, completions := transactionUses(transaction.value)
		entries := transactionEntryStates(transaction, interruptions)
		for _, block := range function.Blocks {
			if entries[block] != transactionActive || !consistentDominatingBranches(block) {
				continue
			}
			for _, instruction := range block.Instrs {
				if interruptions[instruction] {
					break
				}
				switch operation := instruction.(type) {
				case *ssa.Call:
					if !writes[operation] && parentDatabaseExec(transaction, operation) && operation.Pos().IsValid() {
						writes[operation] = true
						pass.Report(analysis.Diagnostic{Pos: operation.Pos(), Category: writeOutsideTransaction,
							Message: "This Exec uses the database that opened the active transaction. Use the transaction handle for writes that must commit or roll back with it.",
							Related: []analysis.RelatedInformation{{Pos: transaction.begin.Pos(), Message: "This call opened the transaction on the same database."}}})
					}
				case *ssa.If:
					if errorSlot >= 0 {
						checkFailedTransactionCommit(pass, transaction, operation, errorSlot, completions, commits)
					}
				}
			}
		}
	}
}

func localTransactions(function *ssa.Function) []localTransaction {
	var transactions []localTransaction
	for _, block := range function.Blocks {
		if len(block.Succs) != 2 || len(block.Instrs) == 0 {
			continue
		}
		branch, ok := block.Instrs[len(block.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		checked, nilEdge := nilCheckedValue(branch.Cond)
		begin := errorCall(checked)
		if begin == nil || begin.Block() != block || !begin.Pos().IsValid() {
			continue
		}
		switch sqlReceiverMethod(begin.Common(), "DB") {
		case "Begin", "BeginTx":
		default:
			if sqlReceiverMethod(begin.Common(), "Conn") != "BeginTx" {
				continue
			}
		}
		success := block.Succs[nilEdge]
		if len(success.Preds) != 1 || !function.Blocks[0].Dominates(success) {
			continue
		}
		if value := callResult(begin, 0); value != nil && value.Referrers() != nil {
			transactions = append(transactions, localTransaction{begin, value, success})
		}
	}
	return transactions
}

func sqlReceiverMethod(call *ssa.CallCommon, receiver string) string {
	method := call.StaticCallee()
	if method == nil || method.Signature.Recv() == nil || len(call.Args) == 0 {
		return ""
	}
	pointer, ok := types.Unalias(method.Signature.Recv().Type()).(*types.Pointer)
	if ok && isNamed(pointer.Elem(), "database/sql", receiver) {
		return method.Name()
	}
	return ""
}

func transactionUses(value *ssa.Extract) (map[ssa.Instruction]bool, []*ssa.Defer) {
	interruptions := make(map[ssa.Instruction]bool)
	var completions []*ssa.Defer
	for _, instruction := range *value.Referrers() {
		switch use := instruction.(type) {
		case *ssa.DebugRef:
			continue
		case *ssa.Call:
			if callUsesTxAsReceiver(use.Common(), value) && txWorkMethod(sqlReceiverMethod(use.Common(), "Tx")) {
				continue
			}
		case *ssa.Defer:
			if callUsesTxAsReceiver(use.Common(), value) {
				switch sqlReceiverMethod(use.Common(), "Tx") {
				case "Commit", "Rollback":
					completions = append(completions, use)
					continue
				}
			}
		}
		interruptions[instruction] = true
	}
	return interruptions, completions
}

func txWorkMethod(method string) bool {
	switch method {
	case "Exec", "ExecContext", "Query", "QueryContext", "QueryRow", "QueryRowContext",
		"Prepare", "PrepareContext", "Stmt", "StmtContext":
		return true
	}
	return false
}

func callUsesTxAsReceiver(call *ssa.CallCommon, value ssa.Value) bool {
	if len(call.Args) == 0 || call.Args[0] != value {
		return false
	}
	for _, argument := range call.Args[1:] {
		if argument == value {
			return false
		}
	}
	return true
}

type txState uint8

const (
	transactionActive txState = iota + 1
	transactionUnknown
)

// A block remains active only if all paths from this successful begin reach
// it without completing or exposing the handle. A back edge to the begin can
// create a fresh transaction and is a boundary for the current handle.
func transactionEntryStates(transaction localTransaction, interruptions map[ssa.Instruction]bool) map[*ssa.BasicBlock]txState {
	entries := map[*ssa.BasicBlock]txState{transaction.success: transactionActive}
	pending := []*ssa.BasicBlock{transaction.success}
	for len(pending) > 0 {
		block := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		state := entries[block]
		if state == transactionActive {
			for _, instruction := range block.Instrs {
				if interruptions[instruction] {
					state = transactionUnknown
					break
				}
			}
		}
		for _, successor := range block.Succs {
			if successor != transaction.begin.Block() && transaction.success.Dominates(successor) && state > entries[successor] {
				entries[successor] = state
				pending = append(pending, successor)
			}
		}
	}
	return entries
}

func parentDatabaseExec(transaction localTransaction, operation *ssa.Call) bool {
	if sqlReceiverMethod(transaction.begin.Common(), "DB") == "" || len(operation.Call.Args) == 0 || operation.Call.Args[0] != transaction.begin.Call.Args[0] {
		return false
	}
	switch sqlReceiverMethod(operation.Common(), "DB") {
	case "Exec", "ExecContext":
		return true
	}
	return false
}

func checkFailedTransactionCommit(pass *analysis.Pass, transaction localTransaction, branch *ssa.If, slot int, completions []*ssa.Defer, reported map[ssa.Instruction]bool) {
	checked, nilEdge := nilCheckedValue(branch.Cond)
	op := errorCall(checked)
	if op == nil || op.Block() != branch.Block() || !op.Pos().IsValid() || !callUsesTxAsReceiver(op.Common(), transaction.value) {
		return
	}
	switch sqlReceiverMethod(op.Common(), "Tx") {
	case "Exec", "ExecContext":
	default:
		return
	}
	failure := branch.Block().Succs[1-nilEdge]
	if len(failure.Preds) != 1 || !consistentDominatingBranches(failure) {
		return
	}
	commit := commitBeforeFailureReturn(failure, transaction.value, checked, slot, completions)
	if commit == nil || !commit.Pos().IsValid() || reported[commit] {
		return
	}
	reported[commit] = true
	pass.Report(analysis.Diagnostic{Pos: commit.Pos(), Category: commitOnTxFailure,
		Message: "This path attempts to commit the transaction even though it returns a failed operation. Roll back if these writes must succeed together.",
		Related: []analysis.RelatedInformation{{Pos: op.Pos(), Message: "This transaction operation fails on the return path."},
			{Pos: transaction.begin.Pos(), Message: "This call opened the same transaction."}}})
}

func commitBeforeFailureReturn(block *ssa.BasicBlock, tx, failure ssa.Value, slot int, completions []*ssa.Defer) ssa.Instruction {
	if len(block.Instrs) == 0 {
		return nil
	}
	exit, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return)
	if !ok || slot >= len(exit.Results) || !returnsOperationError(exit, exit.Results[slot], failure) {
		return nil
	}
	var commit ssa.Instruction
	for _, instruction := range block.Instrs[:len(block.Instrs)-1] {
		switch step := instruction.(type) {
		case *ssa.DebugRef, *ssa.RunDefers:
		case *ssa.Store:
			if !slices.ContainsFunc(exit.Results, func(result ssa.Value) bool {
				return returnCell(result, block) == step.Addr
			}) {
				return nil
			}
		case *ssa.UnOp:
			if !slices.Contains(exit.Results, ssa.Value(step)) || returnCell(step, block) == nil {
				return nil
			}
		case *ssa.Call:
			if commit != nil || !callUsesTxAsReceiver(step.Common(), tx) || sqlReceiverMethod(step.Common(), "Tx") != "Commit" {
				return nil
			}
			commit = step
		default:
			return nil
		}
	}
	if commit == nil && len(completions) == 1 && sqlReceiverMethod(completions[0].Common(), "Tx") == "Commit" && instructionPrecedes(completions[0], exit) {
		return completions[0]
	}
	return commit
}

func returnCell(result ssa.Value, block *ssa.BasicBlock) *ssa.Alloc {
	load, ok := result.(*ssa.UnOp)
	if !ok || load.Op != token.MUL || load.Block() != block {
		return nil
	}
	cell, _ := load.X.(*ssa.Alloc)
	return cell
}

func returnsOperationError(exit *ssa.Return, result, failed ssa.Value) bool {
	if result == failed {
		return true
	}
	// SSA may store the result before running defers and load it again
	// afterward. A deferred closure must not be able to change that cell.
	cell := returnCell(result, exit.Block())
	if cell == nil || cell.Referrers() == nil {
		return false
	}
	for _, use := range *cell.Referrers() {
		switch use := use.(type) {
		case *ssa.Store:
			if use.Addr != cell {
				return false
			}
		case *ssa.UnOp:
			if use.Op != token.MUL || use.X != cell {
				return false
			}
		case *ssa.DebugRef:
		default:
			return false
		}
	}
	instructions := exit.Block().Instrs
	index := slices.Index(instructions, result.(ssa.Instruction))
	if index < 0 {
		return false
	}
	for _, instruction := range slices.Backward(instructions[:index]) {
		if store, ok := instruction.(*ssa.Store); ok && store.Addr == cell {
			return store.Val == failed
		}
	}
	return false
}

func checkUsesAfterTxCompletion(pass *analysis.Pass, transaction localTransaction, reported map[token.Pos]bool) {
	var complete []instructionSite
	var work []*ssa.Call
	for _, use := range *transaction.value.Referrers() {
		call, ok := use.(*ssa.Call)
		if !ok || !call.Pos().IsValid() || !transaction.success.Dominates(call.Block()) ||
			!callUsesTxAsReceiver(call.Common(), transaction.value) {
			continue
		}
		method := sqlReceiverMethod(call.Common(), "Tx")
		switch method {
		case "Rollback":
			if index := slices.Index(call.Block().Instrs, ssa.Instruction(call)); index >= 0 {
				complete = append(complete, instructionSite{call.Block(), index, call.Pos()})
			}
		case "Commit":
			if success := checkedCompletionBlock(call); success != nil {
				complete = append(complete, instructionSite{success, -1, call.Pos()})
			}
		default:
			if txWorkMethod(method) {
				work = append(work, call)
			}
		}
	}
	for _, operation := range work {
		block := operation.Block()
		index := slices.Index(block.Instrs, ssa.Instruction(operation))
		if at := precedingInstruction(block, index, complete); at.IsValid() && !reported[operation.Pos()] && consistentDominatingBranches(block) {
			reported[operation.Pos()] = true
			pass.Report(analysis.Diagnostic{Pos: operation.Pos(), Category: completedTransaction,
				Message: "Use the transaction before committing or rolling it back.",
				Related: []analysis.RelatedInformation{{Pos: at, Message: "The transaction completes here."}}})
		}
	}
}

func checkedCompletionBlock(call *ssa.Call) *ssa.BasicBlock {
	block := call.Block()
	if len(block.Succs) != 2 || len(block.Instrs) == 0 {
		return nil
	}
	if branch, ok := block.Instrs[len(block.Instrs)-1].(*ssa.If); ok {
		result, nilEdge := nilCheckedValue(branch.Cond)
		if result == call && len(block.Succs[nilEdge].Preds) == 1 {
			return block.Succs[nilEdge]
		}
	}
	return nil
}
