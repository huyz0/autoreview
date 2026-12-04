package main

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

const (
	sendAfterChannelClose = "go-review-send-on-closed-channel"
	closeClosedChannel    = "go-review-channel-closed-twice"
	blockingNilChannel    = "go-review-nil-channel-operation"
	strandedWorkerSend    = "go-review-goroutine-send-without-receiver"
	unclosableRange       = "go-review-local-channel-range-without-close"
	closedChannelSpin     = "go-review-closed-channel-receive-spin"
)

var channelAnalyzer = &analysis.Analyzer{
	Name:     "autoreview_channel_lifecycle",
	Doc:      "check immediate operations on provably closed or nil Go channels",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		ranges := make(map[token.Pos]bool)
		for _, file := range pass.Files {
			ast.Inspect(file, func(node ast.Node) bool {
				if loop, ok := node.(*ast.RangeStmt); ok {
					ranges[loop.For] = true
				}
				return true
			})
		}
		functions := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs
		for _, function := range functions {
			checkChannels(pass, function, ranges)
		}
		return nil, nil
	},
}

func checkChannels(pass *analysis.Pass, function *ssa.Function, ranges map[token.Pos]bool) {
	closes := make(map[ssa.Value][]instructionSite)
	for _, basic := range function.Blocks {
		for index, inst := range basic.Instrs {
			if channel := originalChannel(closedChannel(inst)); channel != nil {
				if _, local := channel.(*ssa.MakeChan); local {
					closes[channel] = append(closes[channel], instructionSite{basic, index, inst.Pos()})
				}
			}
		}
	}
	for _, basic := range function.Blocks {
		for index, inst := range basic.Instrs {
			switch action := inst.(type) {
			case *ssa.Send:
				if nilChannel(action.Chan) {
					channelDiagnostic(pass, blockingNilChannel, action.Pos(), "This sends on a nil channel and will block indefinitely.", token.NoPos)
				} else if previous := precedingInstruction(basic, index, closes[originalChannel(action.Chan)]); previous.IsValid() {
					channelDiagnostic(pass, sendAfterChannelClose, action.Pos(), "This send panics because the same channel has already been closed.", previous)
				}
			case *ssa.UnOp:
				if action.Op != token.ARROW {
					continue
				}
				if nilChannel(action.X) {
					channelDiagnostic(pass, blockingNilChannel, action.Pos(), "This receives from a nil channel and will block indefinitely.", token.NoPos)
				} else if action.CommaOk && ranges[action.Pos()] {
					checkChannelRange(pass, action)
				} else if !action.CommaOk && onlyRepeatsReceive(action) {
					if closed := precedingInstruction(basic, index, closes[originalChannel(action.X)]); closed.IsValid() {
						channelDiagnostic(pass, closedChannelSpin, action.Pos(), "This receive loop spins after the channel closes and its buffer drains. Use a range or exit when the receive reports that the channel is closed.", closed)
					}
				}
			case *ssa.Call:
				if previous := precedingInstruction(basic, index, closes[originalChannel(closedChannel(action))]); previous.IsValid() {
					channelDiagnostic(pass, closeClosedChannel, action.Pos(), "This closes a channel that has already been closed.", previous)
				}
			case *ssa.Go:
				checkStrandedWorker(pass, action)
			}
		}
	}
}

func onlyRepeatsReceive(receive *ssa.UnOp) bool {
	block := receive.Block()
	if len(block.Succs) != 1 || block.Succs[0] != block {
		return false
	}
	for _, instruction := range block.Instrs {
		switch instruction.(type) {
		case *ssa.DebugRef, *ssa.Jump:
		default:
			if instruction != receive {
				return false
			}
		}
	}
	return true
}

func closedChannel(inst ssa.Instruction) ssa.Value {
	call, _ := inst.(*ssa.Call)
	if call == nil || len(call.Call.Args) != 1 {
		return nil
	}
	if builtin, ok := call.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "close" {
		return call.Call.Args[0]
	}
	return nil
}

func nilChannel(value ssa.Value) bool {
	known, ok := value.(*ssa.Const)
	if !ok || !known.IsNil() {
		return false
	}
	_, channel := known.Type().Underlying().(*types.Chan)
	return channel
}

func channelDiagnostic(pass *analysis.Pass, rule string, pos token.Pos, message string, related token.Pos) {
	if !pos.IsValid() {
		return
	}
	item := analysis.Diagnostic{Pos: pos, Category: rule, Message: message}
	if related.IsValid() {
		item.Related = []analysis.RelatedInformation{{Pos: related, Message: "The same channel is closed here."}}
	}
	pass.Report(item)
}
