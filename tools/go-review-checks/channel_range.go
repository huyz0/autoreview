package main

import (
	"go/constant"
	"go/token"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

func checkChannelRange(pass *analysis.Pass, receive *ssa.UnOp) {
	channel, ok := originalChannel(receive.X).(*ssa.MakeChan)
	if !ok {
		return
	}
	sends, scoped := channelRangeSends(channel, receive, channel.Block())
	if !scoped {
		return
	}
	header := receive.Block()
	if sends > 0 {
		size, ok := channel.Size.(*ssa.Const)
		if !ok || !constant.Compare(size.Value, token.GEQ, constant.MakeInt64(int64(sends))) ||
			!repeatsReceive(header) {
			return
		}
	}
	pass.Report(analysis.Diagnostic{
		Pos: receive.Pos(), Category: unclosableRange,
		Message: "This range waits for another value or a close after the available values are consumed. The local channel has no remaining sender or closer.",
		Related: []analysis.RelatedInformation{{Pos: channel.Pos(), Message: "This channel is created locally and does not escape."}},
	})
}

func repeatsReceive(header *ssa.BasicBlock) bool {
	if len(header.Succs) != 2 {
		return false
	}
	body := header.Succs[0]
	return body == header || (len(body.Succs) == 1 && body.Succs[0] == header)
}

func channelRangeSends(channel ssa.Value, receive *ssa.UnOp, allocation *ssa.BasicBlock) (int, bool) {
	uses := channel.Referrers()
	if uses == nil {
		return 0, false
	}
	sends := 0
	for _, use := range *uses {
		switch use := use.(type) {
		case *ssa.ChangeType:
			more, scoped := channelRangeSends(use, receive, allocation)
			if !scoped {
				return 0, false
			}
			sends += more
		case *ssa.Send:
			if use.Chan != channel || use.Block() != allocation || allocation == receive.Block() || !allocation.Dominates(receive.Block()) {
				return 0, false
			}
			sends++
		case *ssa.UnOp:
			if use != receive {
				return 0, false
			}
		case *ssa.DebugRef:
		default:
			return 0, false
		}
	}
	return sends, true
}
