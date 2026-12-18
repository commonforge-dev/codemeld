package tui

import (
	"fmt"
	"strings"

	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/events"
)

// childAgentBlock is one child agent's transcript block. index is its position in t.lines,
// which stays valid because commitLocked only appends and reset clears both together.
type childAgentBlock struct {
	index int
	start events.ChildAgentStart
	calls []string
	end   *events.ChildAgentEnd
}

func (t *transcript) openChildAgent(start events.ChildAgentStart) {
	if start.InvocationID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, open := t.childAgents[start.InvocationID]; open {
		return
	}
	if t.childAgents == nil {
		t.childAgents = make(map[string]*childAgentBlock)
	}
	block := &childAgentBlock{index: len(t.lines), start: start}
	t.childAgents[start.InvocationID] = block
	t.commitLocked(childAgentBlockText(block.start, block.calls, block.end, true), nil)
	t.renderLocked()
}

func (t *transcript) updateChildAgent(invocation string, lines []string) {
	if len(lines) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	block, open := t.childAgents[invocation]
	if !open || block.end != nil {
		return
	}
	block.calls = append(block.calls, lines...)
	t.lines[block.index] = childAgentBlockText(block.start, block.calls, block.end, true)
	t.renderLocked()
}

func (t *transcript) closeChildAgent(end events.ChildAgentEnd) {
	t.mu.Lock()
	defer t.mu.Unlock()
	block, open := t.childAgents[end.InvocationID]
	if !open || block.end != nil {
		return
	}
	block.end = &end
	t.lines[block.index] = childAgentBlockText(block.start, block.calls, block.end, false)
	t.renderLocked()
}

const (
	childAgentIndent          = "  "
	childAgentPathIndent      = "    "
	childAgentDeclaredHeading = "may write:"
	childAgentDeleteHeading   = "may delete:"
	childAgentMoveHeading     = "may move:"
	childAgentDirsHeading     = "may create directories:"
	childAgentNoFilesLine     = "changed no files"
	childAgentJournalKept     = ", but its undo journal was kept; the next codemeld launch checks it again"
	childAgentRunningHeading  = "⋯ Child agent running"
	childAgentUnclosedHeading = "⚠ Child agent — no outcome was recorded"
)

// maxChildAgentPaths bounds each path list the block prints. events.ChildAgentEnd keeps only
// the first paths of each list plus its true total once a child outgrows the record's own limit,
// so printing a bounded prefix and that total is what keeps a live block and its replayed
// twin identical.
const maxChildAgentPaths = 12

// childAgentBlockText renders one child agent's whole block. Both the live path and /resume
// replay build their text here, so a reloaded block matches the one rendered live. open
// separates a child still running from one whose end record never arrived; calls are the
// child's own tool rounds, which only the live path observes.
func childAgentBlockText(start events.ChildAgentStart, calls []string, end *events.ChildAgentEnd, open bool) string {
	heading := childAgentHeading(end, open)
	if open && start.ModelChosen {
		heading += fmt.Sprintf(" on %s/%s (%s)", start.ProviderID, start.ModelID, start.Effort)
	}
	lines := []string{heading}
	lines = append(lines, childAgentDeclaredLines(childAgentDeclaredHeading, start.DeclaredPaths)...)
	lines = append(lines, childAgentDeclaredLines(childAgentDeleteHeading, start.DeclaredDeletePaths)...)
	lines = append(lines, childAgentDeclaredLines(childAgentMoveHeading, childAgentPairLines(start.DeclaredMovePairs))...)
	lines = append(lines, childAgentDeclaredLines(childAgentDirsHeading, start.DeclaredDirs)...)
	for _, call := range calls {
		lines = append(lines, childAgentIndent+call)
	}
	if end != nil {
		lines = append(lines, childAgentIndent+fmt.Sprintf("%d provider request(s)", end.Steps))
		lines = append(lines, childAgentChangedLines(*end)...)
	}
	for i, line := range lines {
		lines[i] = tview.Escape(line)
	}
	prefix, suffix := childAgentHeadingStyle(end, open)
	lines[0] = prefix + lines[0] + suffix
	return strings.Join(lines, "\n")
}

func childAgentHeading(end *events.ChildAgentEnd, open bool) string {
	switch {
	case open:
		return childAgentRunningHeading
	case end == nil:
		return childAgentUnclosedHeading
	case end.Reason == events.ChildAgentReasonCompleted:
		return "✓ Child agent completed"
	case end.Reason == events.ChildAgentReasonCancelled:
		return "⚠ Child agent cancelled"
	case end.Reason == events.ChildAgentReasonStepCap:
		return "⚠ Child agent stopped at its step cap"
	case end.Reason == events.ChildAgentReasonFailed:
		return "⚠ Child agent failed"
	}
	return "⚠ Child agent ended: " + end.Reason
}

func childAgentHeadingStyle(end *events.ChildAgentEnd, open bool) (string, string) {
	switch {
	case open:
		return "[::d]", "[::-]"
	case end != nil && end.Reason == events.ChildAgentReasonCompleted:
		return "", ""
	}
	return "[::b]", "[::-]"
}

func childAgentDeclaredLines(heading string, paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	return append([]string{childAgentIndent + heading}, childAgentPathLines(paths, int64(len(paths)))...)
}

func childAgentChangedLines(end events.ChildAgentEnd) []string {
	written := childAgentPathTotal(end.WrittenPaths, end.WrittenPathsTotal)
	deleted := childAgentPathTotal(end.DeletedPaths, end.DeletedPathsTotal)
	moved := int64(len(end.MovedPairs))
	if written == 0 && deleted == 0 && moved == 0 {
		if end.RollbackOutcome != events.ChildRollbackUnrecovered {
			return nil
		}
		return []string{childAgentIndent + childAgentNoFilesLine + childAgentJournalKept}
	}
	completed := end.Reason == events.ChildAgentReasonCompleted
	var lines []string
	if written > 0 {
		lines = append(lines, childAgentOutcomeLines("changed", written, "are still in the worktree", end.RollbackOutcome, completed, end.WrittenPaths)...)
	}
	if deleted > 0 {
		lines = append(lines, childAgentOutcomeLines("deleted", deleted, "are still missing from the worktree", end.RollbackOutcome, completed, end.DeletedPaths)...)
	}
	if moved > 0 {
		lines = append(lines, childAgentOutcomeLines("moved", moved, "are still at their new paths", end.RollbackOutcome, completed, childAgentPairLines(end.MovedPairs))...)
	}
	return lines
}

func childAgentPairLines(pairs []events.ChildMovePair) []string {
	lines := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		lines = append(lines, pair.Source+" -> "+pair.Destination)
	}
	return lines
}

func childAgentPathTotal(paths []string, bounded int64) int64 {
	if bounded == 0 {
		return int64(len(paths))
	}
	return bounded
}

func childAgentOutcomeLines(verb string, total int64, unrecovered, rollback string, completed bool, paths []string) []string {
	heading := fmt.Sprintf("%s %d file(s)", verb, total)
	switch {
	case rollback == events.ChildRollbackRolledBack:
		heading += ", since undone:"
	case rollback == events.ChildRollbackUnrecovered && completed:
		heading += childAgentJournalKept + ":"
	case rollback == events.ChildRollbackUnrecovered:
		heading += ", which could not be undone and " + unrecovered + ":"
	default:
		heading += ":"
	}
	return append([]string{childAgentIndent + heading}, childAgentPathLines(paths, total)...)
}

func childAgentPathLines(paths []string, total int64) []string {
	shown := paths
	if len(shown) > maxChildAgentPaths {
		shown = shown[:maxChildAgentPaths]
	}
	lines := make([]string, 0, len(shown)+1)
	for _, path := range shown {
		lines = append(lines, childAgentPathIndent+path)
	}
	if remaining := total - int64(len(shown)); remaining > 0 {
		lines = append(lines, childAgentPathIndent+fmt.Sprintf("… and %d more", remaining))
	}
	return lines
}
