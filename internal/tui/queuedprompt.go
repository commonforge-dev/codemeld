package tui

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/rivo/uniseg"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/sessions"
)

const (
	turnOutcomeCompleted   = "completed"
	turnOutcomeInterrupted = "interrupted"
	turnOutcomeTurnFailed  = "turn_failed"
)

const (
	queuedRowPrefix   = "queued: "
	sendingRowPrefix  = "sending: "
	neverSentPrefix   = "not sent: "
	queuedPromptHint  = "↑ to edit the newest queued prompt"
	alreadySentNotice = "that message was already sent; Enter sends this as another message"
	notSentNotice     = "that message was not sent; Enter sends this as a new message"
)

type queuedPrompt struct {
	text            string
	parts           []sessions.ContentPart
	draft           inputDraft
	store           *sessions.Store
	discardAppended bool
	sending         bool
	receipt         PendingReceipt
	literal         bool
	child           *ChildModel
	notice          string
}

type PendingReceipt interface {
	Withdraw() bool
	Discarded() bool
}

type unsentBatch struct {
	store    *sessions.Store
	receipts []PendingReceipt
	recorded int
	stale    bool
}

func (a *App) EnqueuePrompt(text string, parts ...sessions.ContentPart) {
	a.holdPrompt(text, parts, nil)
}

func (a *App) SendingPrompt(receipt PendingReceipt, text string, parts ...sessions.ContentPart) {
	a.holdPrompt(text, parts, receipt)
}

func (a *App) holdPrompt(text string, parts []sessions.ContentPart, receipt PendingReceipt) {
	if strings.TrimSpace(text) == "" && len(parts) == 0 {
		return
	}
	var child *ChildModel
	if choice, ok := a.ChildModelChoice(); ok {
		child = &choice
	}
	a.queued = append(a.queued, queuedPrompt{
		text:    text,
		parts:   append([]sessions.ContentPart(nil), parts...),
		draft:   a.input.snapshotDraft(),
		store:   a.ActiveStore(),
		sending: receipt != nil,
		receipt: receipt,
		literal: a.literalHold,
		child:   child,
		notice:  a.child.notice,
	})
	a.suppressNextEcho = true
	a.renderQueue()
}

func (a *App) SetLiteralPrompt(p PromptEntrypoint) { a.literalPrompt = p }

func (a *App) SubmitLiteral(text string) bool {
	if a.literalPrompt == nil {
		return false
	}
	a.literalHold = true
	defer func() { a.literalHold = false }()
	return a.literalPrompt(text)
}

func (a *App) HasQueuedPrompt() bool {
	if a.newestQueued() >= 0 {
		return true
	}
	a.unsentMu.Lock()
	defer a.unsentMu.Unlock()
	return slices.ContainsFunc(a.unsent, func(b *unsentBatch) bool { return len(b.receipts) > 0 && !b.stale })
}

func (a *App) TurnEndPending() bool {
	a.unsentMu.Lock()
	defer a.unsentMu.Unlock()
	return slices.ContainsFunc(a.unsent, func(b *unsentBatch) bool { return !b.stale })
}

func (a *App) newestQueued() int {
	for i := len(a.queued) - 1; i >= 0; i-- {
		if !a.queued[i].sending {
			return i
		}
	}
	return -1
}

func (a *App) oldestSending(store *sessions.Store) int {
	for i, p := range a.queued {
		if p.sending && p.store == store {
			return i
		}
	}
	return -1
}

// UserMessageAdded stops waiting for the event loop once abort closes, because the
// loop may be blocked in a /clear or /resume that is waiting for this turn to drain.
func (a *App) UserMessageAdded(abort <-chan struct{}, store *sessions.Store, text string, parts []sessions.ContentPart) {
	f := func() {
		if i := a.oldestSending(store); i >= 0 {
			a.queued = slices.Delete(a.queued, i, i+1)
			a.renderQueue()
		}
		if store != a.ActiveStore() {
			return
		}
		a.invalidateStreamRender()
		a.transcript.finalize()
		a.transcript.append(userBlockLines(text, parts))
	}
	if a.stopping.Load() || !a.running.Load() {
		a.streamUpdate(f)
		return
	}
	done := make(chan struct{})
	go func() {
		a.app.QueueUpdateDraw(f)
		close(done)
	}()
	select {
	case <-done:
	case <-abort:
	case <-a.lifecycle:
	}
}

func (a *App) UserMessagesUnsent(store *sessions.Store, unsent []PendingReceipt, recorded int, outcome string) func() {
	b := &unsentBatch{store: store, receipts: unsent, recorded: recorded}
	a.unsentMu.Lock()
	a.unsent = append(a.unsent, b)
	a.unsentMu.Unlock()
	return func() {
		a.streamUpdate(func() {
			a.unsentMu.Lock()
			a.unsent = slices.DeleteFunc(a.unsent, func(p *unsentBatch) bool { return p == b })
			stale := b.stale
			a.unsentMu.Unlock()
			if stale {
				return
			}
			a.applyUnsent(b)
			a.renderQueue()
			a.turnEnded(outcome)
		})
	}
}

func (a *App) TurnEnded(outcome string) {
	a.streamUpdate(func() { a.turnEnded(outcome) })
}

func (a *App) applyUnsent(b *unsentBatch) {
	for i, p := range a.queued {
		if k := slices.Index(b.receipts, p.receipt); p.sending && k >= 0 {
			p.receipt.Withdraw()
			a.queued[i].sending = false
			a.queued[i].discardAppended = k < b.recorded
		}
	}
}

func (a *App) DiscardHeldPrompts() {
	store := a.ActiveStore()
	a.unsentMu.Lock()
	for _, b := range a.unsent {
		if !b.stale {
			a.applyUnsent(b)
			b.stale = true
		}
	}
	a.unsentMu.Unlock()
	if len(a.queued) == 0 {
		return
	}
	kept := a.queued[:0]
	for _, p := range a.queued {
		if p.store != store {
			kept = append(kept, p)
			continue
		}
		if p.sending || p.discardAppended {
			continue
		}
		if _, err := events.Append(store, events.QueuedPromptDiscarded{
			Text:       p.text,
			ImageCount: int64(len(p.parts)),
			Reason:     turnOutcomeInterrupted,
		}); err != nil {
			a.Notice(fmt.Sprintf("could not record the discarded queued prompt: %v", err))
		}
	}
	a.queued = kept
	a.renderQueue()
}

func (a *App) turnEnded(outcome string) {
	if len(a.queued) == 0 {
		return
	}
	if outcome == turnOutcomeCompleted {
		a.dispatchQueuedFront()
		return
	}
	a.discardQueued(outcome)
}

func (a *App) dispatchQueuedFront() {
	n := len(a.queued)
	for len(a.queued) > 0 && a.queued[0].discardAppended {
		a.Append(neverSentPrefix + queuedPromptSummary(a.queued[0], math.MaxInt))
		a.queued = a.queued[1:]
	}
	if len(a.queued) < n {
		a.renderQueue()
	}
	if a.submit == nil || len(a.queued) == 0 {
		return
	}
	front := a.queued[0]
	held := len(a.queued)
	a.suppressNextEcho = false
	accepted := a.submitQueued(front)
	suppress := a.suppressNextEcho
	a.suppressNextEcho = false
	if !accepted {
		return
	}
	if len(a.queued) > held {
		a.queued[held].draft = front.draft
	}
	a.queued = a.queued[1:]
	a.renderQueue()
	if !suppress {
		a.transcript.append(userBlockLines(front.text, front.parts))
	}
}

func (a *App) submitQueued(p queuedPrompt) bool {
	return a.submitWithNotice(p.child, p.notice, func() bool {
		if p.literal {
			return a.SubmitLiteral(p.text)
		}
		return a.submit(p.text, p.parts...)
	})
}

func (a *App) discardQueued(reason string) {
	for len(a.queued) > 0 {
		p := a.queued[0]
		var err error
		if !p.discardAppended {
			_, err = events.Append(a.ActiveStore(), events.QueuedPromptDiscarded{
				Text:       p.text,
				ImageCount: int64(len(p.parts)),
				Reason:     reason,
			})
			if err == nil {
				a.queued[0].discardAppended = true
			}
		}
		if err == nil {
			err = a.FlushActive()
		}
		if err != nil {
			a.Notice(fmt.Sprintf("could not record the discarded queued prompt: %v", err))
			break
		}
		a.queued = a.queued[1:]
		a.Append(neverSentPrefix + queuedPromptSummary(p, math.MaxInt))
	}
	a.renderQueue()
}

func (a *App) recallQueuedPrompt() bool {
	last := len(a.queued) - 1
	if last < 0 || a.input.GetText() != "" {
		return false
	}
	p := a.queued[last]
	if p.discardAppended || p.sending && !p.receipt.Withdraw() {
		a.input.restoreDraft(p.draft)
		if p.discardAppended || p.receipt.Discarded() {
			a.Notice(notSentNotice)
		} else {
			a.Notice(alreadySentNotice)
		}
		return true
	}
	a.queued = slices.Delete(a.queued, last, last+1)
	a.input.restoreDraft(p.draft)
	a.renderQueue()
	return true
}

func (a *App) setQueueRows(width int) {
	rows := make([]string, len(a.queued))
	for i, p := range a.queued {
		prefix := queuedRowPrefix
		if p.sending {
			prefix = sendingRowPrefix
		}
		rows[i] = prefix + queuedPromptSummary(p, width-len(prefix))
	}
	a.queueRows.SetText(strings.Join(rows, "\n"))
}

func (a *App) renderQueue() {
	a.setQueueRows(math.MaxInt)
	a.root.ResizeItem(a.queueRows, len(a.queued), 0)
	hint := ""
	if a.newestQueued() >= 0 {
		hint = queuedPromptHint
	}
	a.input.setQueueHint(hint)
}

func queuedPromptSummary(p queuedPrompt, width int) string {
	var fields []string
	if p.child != nil {
		fields = append(fields, childModelNote(*p.child, width))
	}
	if text := strings.Join(strings.Fields(p.text), " "); text != "" {
		fields = append(fields, text)
	}
	if len(p.parts) == 1 {
		fields = append(fields, "[1 image]")
	} else if len(p.parts) > 1 {
		fields = append(fields, fmt.Sprintf("[%d images]", len(p.parts)))
	}
	return strings.Join(fields, " ")
}

func childModelNote(m ChildModel, width int) string {
	before, after := "[agents: "+providerCode(m.Provider)+"/", " "+m.Effort+"]"
	room := width - uniseg.StringWidth(before+after)
	if uniseg.StringWidth(m.ID) <= room {
		return before + m.ID + after
	}
	if room < 2 {
		return "[agents: " + m.Effort + "]"
	}
	return before + truncateCells(m.ID, room-1) + "…" + after
}
