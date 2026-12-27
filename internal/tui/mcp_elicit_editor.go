package tui

import (
	"slices"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
	"github.com/rivo/uniseg"
)

const mcpElicitEditorRows = 5

// tview.TextArea can only wrap at Unicode line breaks, which split words such as "abc-def", so it edits the text unwrapped while this type lays out the rows.
type mcpElicitEditor struct {
	*tview.TextArea
	width, offset          int
	anchor, cursor, column int
	follow, dragging       bool
	stale, flipped         bool
}

type mcpElicitCell struct {
	cluster             string
	at, row, col, width int
}

func newMCPElicitEditor(text string) *mcpElicitEditor {
	e := &mcpElicitEditor{TextArea: tview.NewTextArea().SetWrap(false)}
	e.Replace(0, 0, text)
	e.move(len(text), len(text), -1)
	return e
}

func (e *mcpElicitEditor) move(anchor, cursor, column int) {
	e.anchor, e.cursor, e.column, e.follow = anchor, cursor, column, true
	e.place(anchor, cursor)
}

// Select misplaces the cursor unless every line is laid out, which selecting all of the text does.
func (e *mcpElicitEditor) place(anchor, cursor int) {
	e.TextArea.InputHandler()(tcell.NewEventKey(tcell.KeyCtrlL, 0, tcell.ModNone), nil)
	e.Select(anchor, cursor)
	e.stale, e.flipped = false, cursor < anchor
}

func (e *mcpElicitEditor) sync() {
	_, start, end := e.GetSelection()
	e.anchor, e.cursor, e.column, e.follow = start, end, -1, true
	e.flipped = false
}

// The last cell stands for the end of the text.
func wrapMCPElicitText(text string, width int) []mcpElicitCell {
	var cells []mcpElicitCell
	row, col, word, state, spaced := 0, 0, 0, -1, false
	place := func(c *mcpElicitCell) {
		c.row, c.col = row, col
		if c.width == 0 && col >= width {
			c.row, c.col = row+1, 0
		}
		col += c.width
	}
	for rest := text; rest != ""; {
		c := mcpElicitCell{at: len(text) - len(rest)}
		var boundaries int
		c.cluster, rest, boundaries, state = uniseg.StepString(rest, state)
		c.width = boundaries >> uniseg.ShiftWidth
		if c.cluster == "\t" {
			c.width = tview.TabSize
		}
		space := strings.TrimSpace(c.cluster) == "" && !strings.ContainsAny(c.cluster, "\u00a0\u2007\u202f")
		if spaced && !space {
			word = len(cells)
		}
		spaced = space
		if col > 0 && col+c.width > width {
			if word < len(cells) && cells[word].col > 0 {
				row, col = row+1, 0
				for i := word; i < len(cells); i++ {
					place(&cells[i])
				}
			}
			if col > 0 && col+c.width > width {
				row, col = row+1, 0
			}
		}
		place(&c)
		cells = append(cells, c)
		if uniseg.HasTrailingLineBreakInString(c.cluster) {
			row, col, word, spaced = row+1, 0, len(cells), false
		}
	}
	end := mcpElicitCell{at: len(text)}
	place(&end)
	return append(cells, end)
}

func (e *mcpElicitEditor) cells() []mcpElicitCell {
	return wrapMCPElicitText(e.GetText(), max(e.width, 1))
}

func mcpElicitCellOf(cells []mcpElicitCell, at int) mcpElicitCell {
	for _, c := range slices.Backward(cells) {
		if c.at <= at {
			return c
		}
	}
	return cells[0]
}

func mcpElicitOffsetAt(cells []mcpElicitCell, row, col int) int {
	for _, c := range slices.Backward(cells) {
		if c.row < row || c.row == row && c.col <= max(col, 0) {
			return c.at
		}
	}
	return 0
}

func mcpElicitLineAt(cells []mcpElicitCell, at int) (start, end int) {
	for _, c := range cells {
		if !uniseg.HasTrailingLineBreakInString(c.cluster) {
			continue
		}
		if c.at >= at {
			return start, c.at
		}
		start = c.at + len(c.cluster)
	}
	return start, cells[len(cells)-1].at
}

func (e *mcpElicitEditor) layout(width, limit int) {
	cells := wrapMCPElicitText(e.GetText(), max(width, 1))
	height := max(min(cells[len(cells)-1].row+1, limit), 1)
	if width != e.width || height != e.GetFieldHeight() {
		e.follow = true
	}
	e.width = width
	e.SetSize(height, 0)
}

func (e *mcpElicitEditor) Draw(screen tcell.Screen) {
	e.DrawForSubclass(screen, e)
	x, y, _, _ := e.GetInnerRect()
	x += e.GetLabelWidth()
	cells, height := e.cells(), e.GetFieldHeight()
	cursor := mcpElicitCellOf(cells, e.cursor)
	if e.follow {
		e.offset = max(min(e.offset, cursor.row), cursor.row-height+1)
		e.follow = false
	}
	e.offset = max(min(e.offset, cells[len(cells)-1].row+1-height), 0)
	from, to := min(e.anchor, e.cursor), max(e.anchor, e.cursor)
	for _, c := range cells {
		row := c.row - e.offset
		if row < 0 || row >= height || c.width == 0 {
			continue
		}
		style := e.GetTextStyle()
		if c.at >= from && c.at < to {
			style = style.Reverse(true)
		}
		if c.cluster == "\t" {
			for col := c.col; col < min(c.col+c.width, e.width); col++ {
				screen.SetContent(x+col, y+row, ' ', nil, style)
			}
			continue
		}
		if c.col+c.width > e.width {
			continue
		}
		runes := []rune(c.cluster)
		screen.SetContent(x+c.col, y+row, runes[0], runes[1:], style)
	}
	if !e.HasFocus() {
		return
	}
	if row := cursor.row - e.offset; row >= 0 && row < height && cursor.col < e.width {
		screen.ShowCursor(x+cursor.col, y+row)
	} else {
		screen.HideCursor()
	}
}

func (e *mcpElicitEditor) Focus(delegate func(tview.Primitive)) {
	e.follow = true
	e.TextArea.Focus(delegate)
}

func (e *mcpElicitEditor) rowMove(key tcell.Key) (at, column int, ok bool) {
	cells := e.cells()
	cursor := mcpElicitCellOf(cells, e.cursor)
	row := cursor.row
	switch key {
	case tcell.KeyHome, tcell.KeyCtrlA:
		start, _ := mcpElicitLineAt(cells, e.cursor)
		return start, -1, true
	case tcell.KeyEnd, tcell.KeyCtrlE:
		_, end := mcpElicitLineAt(cells, e.cursor)
		return end, -1, true
	case tcell.KeyUp:
		row--
	case tcell.KeyDown:
		row++
	case tcell.KeyPgUp, tcell.KeyCtrlB:
		row -= e.GetFieldHeight()
	case tcell.KeyPgDn, tcell.KeyCtrlF:
		row += e.GetFieldHeight()
	default:
		return 0, 0, false
	}
	column = e.column
	if column < 0 {
		column = cursor.col
	}
	return mcpElicitOffsetAt(cells, row, column), column, true
}

func (e *mcpElicitEditor) InputHandler() func(*tcell.EventKey, func(tview.Primitive)) {
	return func(ev *tcell.EventKey, setFocus func(tview.Primitive)) {
		key, shift := ev.Key(), ev.Modifiers()&tcell.ModShift != 0
		if at, column, ok := e.rowMove(key); ok {
			anchor := at
			if shift {
				anchor = e.anchor
			}
			e.move(anchor, at, column)
			return
		}
		if key == tcell.KeyEnter {
			ev = tcell.NewEventKey(tcell.KeyTab, 0, tcell.ModNone)
		}
		before, from, to := e.GetText(), min(e.anchor, e.cursor), max(e.anchor, e.cursor)
		forwardDelete := key == tcell.KeyDelete || key == tcell.KeyCtrlD
		word := key == tcell.KeyRune && ev.Modifiers()&tcell.ModAlt != 0 && (ev.Rune() == 'f' || ev.Rune() == 'b')
		extend := shift && (key == tcell.KeyLeft || key == tcell.KeyRight || word)
		flipped := e.flipped
		// Select always leaves TextArea's own cursor at the end of a selection, so keys that act on the cursor need it put back first.
		if flipped && (extend || word || key == tcell.KeyCtrlK || key == tcell.KeyCtrlU || key == tcell.KeyCtrlW) {
			e.place(e.cursor, e.cursor)
		} else if e.stale && !forwardDelete {
			e.place(e.anchor, e.cursor)
		}
		e.TextArea.InputHandler()(ev, setFocus)
		_, start, end := e.GetSelection()
		switch {
		case extend && flipped:
			e.move(e.anchor, start+end-e.cursor, -1)
		case extend:
			e.cursor, e.column, e.follow = start+end-e.anchor, -1, true
		case key == tcell.KeyCtrlQ && flipped:
			e.move(e.cursor, e.cursor, -1)
		case start != from || end != to || e.GetText() != before:
			e.sync()
			// A forward delete drops TextArea's laid out lines without finding its cursor again.
			e.stale = forwardDelete
		}
	}
}

func (e *mcpElicitEditor) PasteHandler() func(string, func(tview.Primitive)) {
	return func(text string, setFocus func(tview.Primitive)) {
		e.TextArea.PasteHandler()(text, setFocus)
		e.sync()
	}
}

func (e *mcpElicitEditor) MouseHandler() func(tview.MouseAction, *tcell.EventMouse, func(tview.Primitive)) (bool, tview.Primitive) {
	return e.WrapMouseHandler(func(action tview.MouseAction, ev *tcell.EventMouse, setFocus func(tview.Primitive)) (bool, tview.Primitive) {
		x, y := ev.Position()
		if !e.InRect(x, y) {
			return false, nil
		}
		left, top, _, _ := e.GetInnerRect()
		at := mcpElicitOffsetAt(e.cells(), y-top+e.offset, x-left-e.GetLabelWidth())
		switch action {
		case tview.MouseLeftDown:
			anchor := at
			if ev.Modifiers()&tcell.ModShift != 0 {
				anchor = e.anchor
			}
			setFocus(e)
			e.move(anchor, at, -1)
			e.dragging = true
			return true, e
		case tview.MouseMove:
			if !e.dragging {
				return false, nil
			}
			e.move(e.anchor, at, -1)
		case tview.MouseLeftUp:
			e.dragging = false
		case tview.MouseScrollUp:
			e.offset--
		case tview.MouseScrollDown:
			e.offset++
		default:
			return false, nil
		}
		return true, nil
	})
}
