package tui

import (
	"fmt"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

const dropDownHint = "←/→ or Space to change"

func newDropDown(app *tview.Application, label string, options []string, current int, keys map[tcell.Key]func()) *tview.DropDown {
	d := tview.NewDropDown().SetLabel(label).SetOptions(options, nil).SetCurrentOption(current)
	d.SetLabelStyle(tcell.StyleDefault.Foreground(tcell.ColorDefault).Background(tcell.ColorDefault))
	d.SetFocusedStyle(tcell.StyleDefault.Reverse(true))
	d.SetPrefixStyle(tcell.StyleDefault.Reverse(true))
	d.SetListStyles(tcell.StyleDefault.Foreground(tcell.ColorDefault).Background(tcell.ColorDefault), tcell.StyleDefault.Reverse(true))
	d.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if f := keys[ev.Key()]; f != nil {
			f()
			return nil
		}
		switch ev.Key() {
		case tcell.KeyRight:
			stepDropDown(d, 1)
		case tcell.KeyLeft:
			stepDropDown(d, -1)
		case tcell.KeyRune:
			if ev.Rune() == ' ' {
				stepDropDown(d, 1)
			}
		case tcell.KeyUp:
			return tcell.NewEventKey(tcell.KeyBacktab, 0, tcell.ModNone)
		case tcell.KeyDown, tcell.KeyEnter:
			return tcell.NewEventKey(tcell.KeyTab, 0, tcell.ModNone)
		case tcell.KeyEscape, tcell.KeyTab, tcell.KeyBacktab:
			return ev
		}
		return nil
	})
	d.SetMouseCapture(func(action tview.MouseAction, ev *tcell.EventMouse) (tview.MouseAction, *tcell.EventMouse) {
		if action == tview.MouseLeftDown && d.InRect(ev.Position()) {
			app.SetFocus(d)
			stepDropDown(d, 1)
			return tview.MouseConsumed, nil
		}
		return action, ev
	})
	d.SetDrawFunc(func(_ tcell.Screen, x, y, width, height int) (int, int, int, int) {
		i, value := d.GetCurrentOption()
		hint := ""
		if d.HasFocus() {
			if n := d.GetOptionCount(); n > 2 && i >= 0 {
				hint = fmt.Sprintf("  %d of %d", i+1, n)
			}
			hint = "[::R]" + hint + "  " + dropDownHint
		}
		d.SetTextOptions("", "", "‹ ", " ›"+hint, "‹  ›"+hint)
		if i < 0 {
			value = ""
		}
		d.SetFieldWidth(tview.TaggedStringWidth("‹ " + value + " ›" + hint))
		return x, y, width, height
	})
	return d
}

func stepDropDown(d *tview.DropDown, step int) {
	n := d.GetOptionCount()
	if n == 0 {
		return
	}
	i, _ := d.GetCurrentOption()
	if i < 0 && step < 0 {
		i = 0
	}
	d.SetCurrentOption((i + step + n) % n)
}
