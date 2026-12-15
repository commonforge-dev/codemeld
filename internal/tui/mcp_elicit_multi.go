package tui

import (
	"fmt"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

const mcpElicitMultiRows = 5

type mcpElicitMulti struct {
	*tview.Box
	options  []MCPElicitOption
	ticked   []bool
	cursor   int
	top      int
	finished func(tcell.Key)
}

func newMCPElicitMulti(field MCPElicitField) *mcpElicitMulti {
	m := &mcpElicitMulti{Box: tview.NewBox(), options: field.Options, ticked: make([]bool, len(field.Options))}
	defaults, _ := field.Default.([]any)
	for i, opt := range field.Options {
		for _, d := range defaults {
			if s, ok := d.(string); ok && s == opt.Value {
				m.ticked[i] = true
			}
		}
	}
	return m
}

func (m *mcpElicitMulti) GetLabel() string { return "" }
func (m *mcpElicitMulti) SetFormAttributes(int, tcell.Color, tcell.Color, tcell.Color, tcell.Color) tview.FormItem {
	return m
}
func (m *mcpElicitMulti) GetFieldWidth() int { return 0 }
func (m *mcpElicitMulti) GetFieldHeight() int {
	if len(m.options) > mcpElicitMultiRows {
		return mcpElicitMultiRows + 1
	}
	return len(m.options)
}
func (m *mcpElicitMulti) SetFinishedFunc(handler func(tcell.Key)) tview.FormItem {
	m.finished = handler
	return m
}
func (m *mcpElicitMulti) SetDisabled(bool) tview.FormItem { return m }

func (m *mcpElicitMulti) values() []string {
	var values []string
	for i, opt := range m.options {
		if m.ticked[i] {
			values = append(values, opt.Value)
		}
	}
	return values
}

func (m *mcpElicitMulti) finish(key tcell.Key) {
	if m.finished != nil {
		m.finished(key)
	}
}

func (m *mcpElicitMulti) move(cursor int) {
	m.cursor = cursor
	m.top = min(m.top, cursor)
	m.top = max(m.top, cursor-mcpElicitMultiRows+1)
}

func (m *mcpElicitMulti) Draw(screen tcell.Screen) {
	m.DrawForSubclass(screen, m)
	x, y, width, _ := m.GetInnerRect()
	rows := min(len(m.options), mcpElicitMultiRows)
	for row := range rows {
		i := m.top + row
		mark := multiOpenMark
		if m.ticked[i] {
			mark = multiChosenMark
		}
		title := m.options[i].Title
		if title == "" {
			title = m.options[i].Value
		}
		line := escapeTags(mark) + " " + mcpElicitShown(title)
		if i == m.cursor && m.HasFocus() {
			line = "[::r]" + line
		}
		tview.Print(screen, line, x, y+row, width, tview.AlignLeft, tcell.ColorDefault)
	}
	if len(m.options) > rows {
		tview.Print(screen, fmt.Sprintf("    %d of %d", m.cursor+1, len(m.options)), x, y+rows, width, tview.AlignLeft, tcell.ColorDefault)
	}
}

func (m *mcpElicitMulti) InputHandler() func(*tcell.EventKey, func(tview.Primitive)) {
	return m.WrapInputHandler(func(ev *tcell.EventKey, _ func(tview.Primitive)) {
		switch key := ev.Key(); key {
		case tcell.KeyUp:
			if m.cursor == 0 {
				m.finish(tcell.KeyBacktab)
			} else {
				m.move(m.cursor - 1)
			}
		case tcell.KeyDown:
			if m.cursor == len(m.options)-1 {
				m.finish(tcell.KeyTab)
			} else {
				m.move(m.cursor + 1)
			}
		case tcell.KeyEnter:
			m.finish(tcell.KeyTab)
		case tcell.KeyTab, tcell.KeyBacktab, tcell.KeyEscape:
			m.finish(key)
		case tcell.KeyRune:
			if ev.Rune() == ' ' {
				m.ticked[m.cursor] = !m.ticked[m.cursor]
			}
		}
	})
}

func (m *mcpElicitMulti) MouseHandler() func(tview.MouseAction, *tcell.EventMouse, func(tview.Primitive)) (bool, tview.Primitive) {
	return m.WrapMouseHandler(func(action tview.MouseAction, event *tcell.EventMouse, setFocus func(tview.Primitive)) (bool, tview.Primitive) {
		x, y := event.Position()
		if action != tview.MouseLeftClick || !m.InRect(x, y) {
			return false, nil
		}
		_, top, _, _ := m.GetInnerRect()
		if row := y - top; row >= 0 && row < min(len(m.options), mcpElicitMultiRows) {
			m.move(m.top + row)
			m.ticked[m.cursor] = !m.ticked[m.cursor]
		}
		setFocus(m)
		return true, nil
	})
}

func mcpElicitItems(field MCPElicitField, values []string) (any, string) {
	if field.MinItems != nil && len(values) < *field.MinItems {
		return nil, fmt.Sprintf("must have at least %d chosen", *field.MinItems)
	}
	if field.MaxItems != nil && len(values) > *field.MaxItems {
		return nil, fmt.Sprintf("must have at most %d chosen", *field.MaxItems)
	}
	return values, ""
}
