package tui

import (
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

const hintText = "←/→ or Space to change"

func focusFormItem(t *testing.T, a *App, form *tview.Form, item tview.FormItem) {
	t.Helper()
	for i := range form.GetFormItemCount() {
		if form.GetFormItem(i) == item {
			form.SetFocus(i)
			a.app.SetFocus(form)
			if a.app.GetFocus() != tview.Primitive(item) {
				t.Fatalf("focus = %T, want the form item %d", a.app.GetFocus(), i)
			}
			return
		}
	}
	t.Fatal("item not in the form")
}

func openAddForm(t *testing.T) (*App, *mcpAddFlow) {
	t.Helper()
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	return a, a.settingsPicker.mcp.add
}

func threeRegionRequest() MCPElicitRequest {
	req := elicitRequest()
	req.Fields[3].Options = append(req.Fields[3].Options, MCPElicitOption{Value: "ap-south-1", Title: "Asia Pacific"})
	return req
}

type dropDownCase struct {
	name string
	open func(t *testing.T) (*App, *tview.DropDown, func())
}

func dropDownCases() []dropDownCase {
	return []dropDownCase{
		{"add type", func(t *testing.T) (*App, *tview.DropDown, func()) {
			a, fl := openAddForm(t)
			return a, fl.kind, func() { focusFormItem(t, a, fl.form, fl.kind) }
		}},
		{"add save to", func(t *testing.T) (*App, *tview.DropDown, func()) {
			a, fl := openAddForm(t)
			return a, fl.saveTo, func() { focusFormItem(t, a, fl.form, fl.saveTo) }
		}},
		{"question choice", func(t *testing.T) (*App, *tview.DropDown, func()) {
			a := New(nil)
			f := a.openMCPElicitForm(threeRegionRequest(), func(MCPElicitAnswer) {})
			d := f.widgets[3].(*tview.DropDown)
			return a, d, func() { focusFormItem(t, a, f.form, d) }
		}},
		{"quantization mode", func(t *testing.T) (*App, *tview.DropDown, func()) {
			a := New(nil)
			openModelsTable(t, a, unionSettings())
			ed := openEditor(t, a, maxPriceModelID)
			return a, ed.mode, func() { a.app.SetFocus(ed.mode) }
		}},
	}
}

func TestDropDown_KeysSwitchInPlaceAndWrap(t *testing.T) {
	for _, c := range dropDownCases() {
		t.Run(c.name, func(t *testing.T) {
			a, d, focus := c.open(t)
			d.SetCurrentOption(0)
			focus()
			n := d.GetOptionCount()
			want := 0
			for _, step := range []struct {
				ev    *tcell.EventKey
				delta int
			}{
				{keyEv(tcell.KeyLeft), -1},
				{keyEv(tcell.KeyRight), 1},
				{runeKey(' '), 1},
				{keyEv(tcell.KeyRight), 1},
				{keyEv(tcell.KeyRight), 1},
				{keyEv(tcell.KeyLeft), -1},
				{keyEv(tcell.KeyHome), 0},
				{keyEv(tcell.KeyEnd), 0},
				{keyEv(tcell.KeyPgUp), 0},
				{keyEv(tcell.KeyPgDn), 0},
				{runeKey('x'), 0},
			} {
				sendFocusedKey(a, step.ev)
				want = (want + step.delta + n) % n
				if i, _ := d.GetCurrentOption(); i != want {
					t.Fatalf("after %s: option %d, want %d", step.ev.Name(), i, want)
				}
				if d.IsOpen() || a.app.GetFocus() != tview.Primitive(d) {
					t.Fatalf("after %s: list open %v, focus %T; want closed with focus kept", step.ev.Name(), d.IsOpen(), a.app.GetFocus())
				}
			}
			for _, k := range []tcell.Key{tcell.KeyEnter, tcell.KeyUp, tcell.KeyDown} {
				focus()
				sendFocusedKey(a, keyEv(k))
				if d.IsOpen() {
					t.Fatalf("%s opened the list", keyEv(k).Name())
				}
			}
		})
	}
}

func TestDropDown_UpDownEnterMoveBetweenFields(t *testing.T) {
	type move struct {
		key  tcell.Key
		want func() bool
	}
	check := func(t *testing.T, a *App, focus func(), moves []move) {
		t.Helper()
		for _, m := range moves {
			focus()
			sendFocusedKey(a, keyEv(m.key))
			if !m.want() {
				t.Fatalf("%s: focus went to %T", keyEv(m.key).Name(), a.app.GetFocus())
			}
		}
	}
	t.Run("add form", func(t *testing.T) {
		a, fl := openAddForm(t)
		check(t, a, func() { focusFormItem(t, a, fl.form, fl.kind) }, []move{
			{tcell.KeyUp, fl.name.HasFocus},
			{tcell.KeyDown, fl.url.HasFocus},
			{tcell.KeyEnter, fl.url.HasFocus},
		})
		check(t, a, func() { focusFormItem(t, a, fl.form, fl.saveTo) }, []move{
			{tcell.KeyUp, fl.modes.HasFocus},
			{tcell.KeyDown, fl.next.HasFocus},
			{tcell.KeyEnter, fl.next.HasFocus},
		})
		if mcpAddStep(a) != "form" {
			t.Fatalf("step = %q, want the form kept", mcpAddStep(a))
		}
	})
	t.Run("question form", func(t *testing.T) {
		a := New(nil)
		f := a.openMCPElicitForm(threeRegionRequest(), func(MCPElicitAnswer) {})
		d := f.widgets[3].(*tview.DropDown)
		check(t, a, func() { focusFormItem(t, a, f.form, d) }, []move{
			{tcell.KeyUp, f.widgets[2].HasFocus},
			{tcell.KeyDown, f.buttons[0].HasFocus},
			{tcell.KeyEnter, f.buttons[0].HasFocus},
		})
	})
	t.Run("max-price editor", func(t *testing.T) {
		a := New(nil)
		openModelsTable(t, a, unionSettings())
		ed := openEditor(t, a, maxPriceModelID)
		check(t, a, func() { a.app.SetFocus(ed.mode) }, []move{
			{tcell.KeyUp, ed.levels.HasFocus},
			{tcell.KeyDown, ed.prompt.HasFocus},
			{tcell.KeyTab, ed.prompt.HasFocus},
		})
	})
}

func TestDropDown_TypeSwitchesAddLayoutAndKeepsFocus(t *testing.T) {
	a, fl := openAddForm(t)
	focusFormItem(t, a, fl.form, fl.kind)
	for _, step := range []struct {
		ev   *tcell.EventKey
		want string
	}{
		{keyEv(tcell.KeyRight), "command line"},
		{runeKey(' '), "URL"},
		{keyEv(tcell.KeyLeft), "command line"},
	} {
		sendFocusedKey(a, step.ev)
		if labels := strings.Join(mcpAddLabels(a), ","); !strings.Contains(labels, step.want) {
			t.Fatalf("after %s: labels %s, want %q", step.ev.Name(), labels, step.want)
		}
		if a.app.GetFocus() != tview.Primitive(fl.kind) || !fl.kind.HasFocus() {
			t.Fatalf("after %s: focus %T, want type", step.ev.Name(), a.app.GetFocus())
		}
	}
}

func screenLine(s tcell.SimulationScreen, prefix string) (string, int, int) {
	for row, line := range screenRows(s) {
		if i := strings.Index(line, prefix); i >= 0 {
			return strings.TrimRight(line[i:], " │║"), row, len([]rune(line[:i]))
		}
	}
	return "", -1, -1
}

func TestDropDown_ShowsValueCountAndHintOnlyWhileFocused(t *testing.T) {
	for _, width := range []int{80, 40} {
		a, fl := openAddForm(t)
		focusFormItem(t, a, fl.form, fl.kind)
		s := drawPrimitive(t, a.pages, width, 24)
		typeLine, _, _ := screenLine(s, "type")
		if !strings.HasPrefix(typeLine, "type") || !strings.Contains(typeLine, "‹ Remote ›") || strings.Contains(typeLine, " of ") {
			t.Fatalf("width %d: type row = %q, want ‹ Remote › with no count", width, typeLine)
		}
		after := typeLine[strings.Index(typeLine, "›")+len("›"):]
		if after == "" || !strings.HasPrefix("  "+hintText, after) {
			t.Fatalf("width %d: type row after the value = %q, want the hint (possibly cut)", width, after)
		}
		if width == 80 && after != "  "+hintText {
			t.Fatalf("width 80: hint = %q, want it whole", after)
		}
		saveLine, _, _ := screenLine(s, "save to")
		if want := "save to ‹ " + mcpAddJustYouChoice + " ›"; strings.Contains(saveLine, "←") || !strings.HasPrefix(want, saveLine) || width == 80 && saveLine != want {
			t.Fatalf("width %d: unfocused save to row = %q, want %q (cut at 40 columns) with no hint", width, saveLine, want)
		}
	}

	a := New(nil)
	f := a.openMCPElicitForm(threeRegionRequest(), func(MCPElicitAnswer) {})
	d := f.widgets[3].(*tview.DropDown)
	focusFormItem(t, a, f.form, d)
	s := drawPrimitive(t, a.pages, 100, 30)
	if line, _, _ := screenLine(s, "‹ US East ›"); line != "‹ US East ›  2 of 3  "+hintText {
		t.Fatalf("focused choice row = %q, want value, count and hint", line)
	}
}

func TestDropDown_FocusedValueReversedHintPlain(t *testing.T) {
	a, fl := openAddForm(t)
	focusFormItem(t, a, fl.form, fl.kind)
	s := drawPrimitive(t, a.pages, 80, 24)
	cells, sw, _ := s.GetContents()
	_, row, col := screenLine(s, "‹ Remote ›")
	for i, r := range []rune("‹ Remote ›  ←") {
		fg, bg, attrs := cells[row*sw+col+i].Style.Decompose()
		reversed := attrs&tcell.AttrReverse != 0
		if wantReversed := i < len([]rune("‹ Remote ›")); reversed != wantReversed {
			t.Fatalf("cell %q reversed = %v, want %v", r, reversed, wantReversed)
		}
		if fg != tcell.ColorDefault || bg != tcell.ColorDefault {
			t.Fatalf("cell %q colors fg %v bg %v, want terminal defaults", r, fg, bg)
		}
	}
}

func TestDropDown_ClickFocusesAndSelectsNext(t *testing.T) {
	a, fl := openAddForm(t)
	focusFormItem(t, a, fl.form, fl.kind)
	drawPrimitive(t, a.pages, 80, 24)
	x, y, _, _ := fl.saveTo.GetRect()
	a.pages.MouseHandler()(tview.MouseLeftDown, tcell.NewEventMouse(x+1, y, tcell.Button1, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
	if i, _ := fl.saveTo.GetCurrentOption(); i != 1 || fl.saveTo.IsOpen() || a.app.GetFocus() != tview.Primitive(fl.saveTo) {
		t.Fatalf("click: option %d, open %v, focus %T; want option 1 focused with no list", i, fl.saveTo.IsOpen(), a.app.GetFocus())
	}
}
