package tui

import (
	"regexp"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

type wrapList struct {
	*tview.List
	offset        int
	mainStyle     tcell.Style
	selectedStyle tcell.Style
}

func newWrapList() *wrapList {
	return &wrapList{List: tview.NewList(), selectedStyle: tcell.StyleDefault.Reverse(true)}
}

func (w *wrapList) SetMainTextStyle(style tcell.Style) *wrapList {
	w.mainStyle = style
	return w
}

func (w *wrapList) SetSelectedStyle(style tcell.Style) *wrapList {
	w.selectedStyle = style
	return w
}

// WordWrap breaks lines on these, which would let a label forge extra rows.
var forcedBreaks = strings.NewReplacer("\n", "", "\v", "", "\f", "", "\r", "", "\u0085", "", "\u2028", "", "\u2029", "")

func (w *wrapList) wrapped(width int) [][]string {
	tags, _ := w.GetUseStyleTags()
	rows := make([][]string, w.GetItemCount())
	for i := range rows {
		text, _ := w.GetItemText(i)
		text = forcedBreaks.Replace(text)
		if !tags {
			rows[i] = tview.WordWrap(tview.Escape(text), width)
			continue
		}
		rows[i] = carryStyleTags(tview.WordWrap(text, width))
	}
	return rows
}

var tagCandidate = regexp.MustCompile(`\[[^\[\]]*\]`)

// tview.Print starts each call in the default style, so each line replays the tags of the lines before it.
func carryStyleTags(lines []string) []string {
	carry := ""
	for i, line := range lines {
		lines[i] = carry + line
		for _, tag := range tagCandidate.FindAllString(line, -1) {
			if tview.TaggedStringWidth(tag) == 0 {
				carry += tag
			}
		}
	}
	return lines
}

func (w *wrapList) lines(width int) int {
	total := 0
	for _, row := range w.wrapped(width) {
		total += len(row)
	}
	return total
}

func (w *wrapList) fitIn(flex *tview.Flex, width, maxHeight int) int {
	height := max(0, min(w.lines(width), maxHeight))
	flex.ResizeItem(w, height, 0)
	return height
}

func (w *wrapList) Draw(screen tcell.Screen) {
	w.DrawForSubclass(screen, w)
	x, y, width, height := w.GetInnerRect()
	if width <= 0 || height <= 0 {
		return
	}
	rows := w.wrapped(width)
	current := w.GetCurrentItem()
	start, total := 0, 0
	for i, row := range rows {
		if i == current {
			start = total
		}
		total += len(row)
	}
	if current < len(rows) {
		end := start + len(rows[current])
		switch {
		case end-start > height || start < w.offset:
			w.offset = start
		case end > w.offset+height:
			w.offset = end - height
		}
	}
	w.offset = max(0, min(w.offset, total-height))

	line := y - w.offset
	for i, row := range rows {
		for _, text := range row {
			if line >= y+height {
				return
			}
			if line >= y {
				_, printed := tview.Print(screen, strings.TrimRight(text, " "), x, line, width, tview.AlignLeft, tcell.ColorDefault)
				rowStyle := w.mainStyle
				if i == current {
					rowStyle = w.selectedStyle
				}
				if _, _, add := rowStyle.Decompose(); add != 0 {
					for cx := x + printed - 1; cx >= x; cx-- {
						str, style, _ := screen.Get(cx, line)
						_, _, have := style.Decompose()
						screen.Put(cx, line, str, style.Attributes(have|add))
					}
				}
			}
			line++
		}
	}
}

func (w *wrapList) MouseHandler() func(action tview.MouseAction, event *tcell.EventMouse, setFocus func(p tview.Primitive)) (consumed bool, capture tview.Primitive) {
	return w.WrapMouseHandler(func(action tview.MouseAction, event *tcell.EventMouse, _ func(p tview.Primitive)) (bool, tview.Primitive) {
		if !w.InRect(event.Position()) {
			return false, nil
		}
		switch action {
		case tview.MouseScrollUp:
			w.offset--
		case tview.MouseScrollDown:
			w.offset++
		}
		return true, nil
	})
}
