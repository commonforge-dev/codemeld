package tui

import "strings"

// pendingControl reports the control a release would fire without consuming the press, so
// the caller can tell a whole-reply control from a fenced-block one while activateControl
// still owns the press/release decision.
func (t *transcript) pendingControl() clickRegion {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.controls.pending()
}

// codeControlRegions turns the renderer's generated controls into click regions over the
// displayed text. Each control names the line it was written to, so model content that
// reads exactly like a control — in a fenced body or in prose — neither gains a region nor
// cancels the real ones. The control ends the line it owns, after any blockquote/list
// prefix and before the interrupted marker markInterrupted appends to it.
func codeControlRegions(text string, controls []codeControl) []clickRegion {
	if len(controls) == 0 {
		return nil
	}
	lines := strings.SplitAfter(text, "\n")
	starts := make([]int, len(lines))
	offset := 0
	for i, line := range lines {
		starts[i] = offset
		offset += len(line)
	}
	regions := make([]clickRegion, 0, len(controls))
	for _, c := range controls {
		if c.line < 0 || c.line >= len(lines) {
			continue
		}
		label := statusCopyControl
		if c.response {
			label = responseCopyControl
		}
		line := strings.TrimSuffix(strings.TrimSuffix(lines[c.line], "\n"), streamInterruptedMarker)
		if !strings.HasSuffix(line, label) {
			continue
		}
		regions = append(regions, clickRegion{
			start:    starts[c.line] + len(line) - len(label),
			end:      starts[c.line] + len(line),
			payload:  c.body,
			response: c.response,
		})
	}
	return regions
}

// scrollBy moves the transcript by delta wrapped rows: a negative delta scrolls
// toward older output and turns auto-follow off, a positive delta scrolls toward
// newer output. Auto-follow is re-enabled only when a downward scroll reaches the
// last visible row, so subsequent streamed output resumes pinning the bottom.
// It reads the drawn geometry (GetInnerRect height and the wrapped-line
// count), so before the first draw — when there is no viewport — it clamps to the
// top and stays following. It runs on the tview event-loop goroutine (the wheel and
// key handlers), like the draw it reads from, and takes the transcript mutex so it
// does not race an off-loop streamed append marshaled through the queue.
func (t *transcript) scrollBy(delta int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _, _, height := t.view.GetInnerRect()
	maxRow := t.view.GetWrappedLineCount() - height
	if maxRow < 0 {
		maxRow = 0
	}
	row, _ := t.view.GetScrollOffset()
	row += delta
	switch {
	case row < 0:
		row = 0
	case row >= maxRow:
		// At or past the last row: clamp to the bottom and resume auto-follow so the
		// next streamed delta keeps the newest line visible.
		row = maxRow
		t.following = true
	}
	if row < maxRow {
		t.following = false
	}
	t.view.ScrollTo(row, 0)
}

// scrollPage scrolls the transcript by one viewport height in dir (-1 up, +1
// down) for the PageUp/PageDown keyboard fallback. It keeps one row of
// context across the jump, like a pager, and floors the step at one row so a
// collapsed/undrawn pane still scrolls. The actual offset change and follow-mode
// update happen in scrollBy.
func (t *transcript) scrollPage(dir int) {
	_, _, _, height := t.view.GetInnerRect()
	step := height - 1
	if step < 1 {
		step = 1
	}
	t.scrollBy(dir * step)
}

func (t *transcript) wrappedLineCount(width int) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if width <= 0 {
		return 0
	}
	t.view.SetSize(0, width)
	if width != t.countWidth {
		t.countWidth = width
		t.renderLocked()
	}
	return t.view.GetWrappedLineCount()
}
