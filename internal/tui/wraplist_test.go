package tui

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func newTestWrapList(items ...string) *wrapList {
	w := newWrapList()
	w.ShowSecondaryText(false)
	for _, item := range items {
		w.AddItem(item, "", 0, nil)
	}
	return w
}

func drawnLines(t *testing.T, p tview.Primitive, width, height int) ([]string, map[int]string) {
	t.Helper()
	screen := drawPrimitive(t, p, width, height)
	cells, _, _ := screen.GetContents()
	lines := make([]string, height)
	for row := range lines {
		var b strings.Builder
		for _, c := range cells[row*width : (row+1)*width] {
			if len(c.Runes) == 0 {
				b.WriteRune(' ')
				continue
			}
			b.WriteString(string(c.Runes))
		}
		lines[row] = strings.TrimRight(b.String(), " ")
	}
	return lines, findReverseVideoRows(t, screen)
}

func TestWrapList_WrapsRowsAndCountsLines(t *testing.T) {
	w := newTestWrapList("alpha beta gamma delta epsilon", "short", "")
	if got := w.lines(20); got != 4 {
		t.Fatalf("lines(20) = %d, want 4", got)
	}
	if got := w.lines(40); got != 3 {
		t.Fatalf("lines(40) = %d, want 3", got)
	}
	lines, _ := drawnLines(t, w, 20, 6)
	want := []string{"alpha beta gamma", "delta epsilon", "short", "", "", ""}
	if !slices.Equal(lines, want) {
		t.Fatalf("drawn lines = %q, want %q", lines, want)
	}
}

func TestWrapList_HighlightsEveryLineOfTheCurrentRowOnly(t *testing.T) {
	w := newTestWrapList("alpha beta gamma delta epsilon", "short", "zeta eta theta iota kappa")
	_, reversed := drawnLines(t, w, 20, 6)
	want := map[int]string{0: "alpha beta gamma", 1: "delta epsilon"}
	if !maps.Equal(reversed, want) {
		t.Fatalf("reversed rows with row 0 current = %v, want %v", reversed, want)
	}

	w.SetCurrentItem(2)
	_, reversed = drawnLines(t, w, 20, 6)
	want = map[int]string{3: "zeta eta theta iota", 4: "kappa"}
	if !maps.Equal(reversed, want) {
		t.Fatalf("reversed rows with row 2 current = %v, want %v", reversed, want)
	}
}

func TestWrapList_KeepsTheCurrentRowWhollyInViewInAShortBox(t *testing.T) {
	w := newTestWrapList(
		"one aaaa bbbb cccc dddd",
		"two aaaa bbbb cccc dddd",
		"three aaaa bbbb cccc dddd",
		"four aaaa bbbb cccc dddd",
		"five aaaa bbbb cccc dddd",
	)
	if got := w.lines(15); got != 10 {
		t.Fatalf("lines(15) = %d, want every row on two lines", got)
	}
	w.SetCurrentItem(4)
	lines, reversed := drawnLines(t, w, 15, 3)
	want := []string{"cccc dddd", "five aaaa bbbb", "cccc dddd"}
	if !slices.Equal(lines, want) {
		t.Fatalf("drawn lines = %q, want the last row's two lines at the bottom %q", lines, want)
	}
	if want := (map[int]string{1: "five aaaa bbbb", 2: "cccc dddd"}); !maps.Equal(reversed, want) {
		t.Fatalf("reversed rows = %v, want %v", reversed, want)
	}

	if lines, _ := drawnLines(t, w, 15, 1); lines[0] != "five aaaa bbbb" {
		t.Fatalf("a one-line box drew %q, want the first line of the taller current row", lines[0])
	}
}

func TestWrapList_FitInGivesTheRowsTheirWrappedHeightUpToTheBox(t *testing.T) {
	w := newTestWrapList("alpha beta gamma delta epsilon", "short", "")
	flex := tview.NewFlex().SetDirection(tview.FlexRow).AddItem(tview.NewBox(), 0, 1, false).AddItem(w, 1, 0, false)
	for _, tc := range []struct{ maxHeight, want int }{{10, 4}, {2, 2}, {-3, 0}} {
		if got := w.fitIn(flex, 20, tc.maxHeight); got != tc.want {
			t.Fatalf("fitIn(20, %d) = %d, want %d", tc.maxHeight, got, tc.want)
		}
		drawPrimitive(t, flex, 20, 10)
		if _, _, _, height := w.GetRect(); height != tc.want {
			t.Fatalf("after fitIn(20, %d) the list is %d lines tall, want %d", tc.maxHeight, height, tc.want)
		}
	}
}

func TestWrapList_StyleTagsOnAndOff(t *testing.T) {
	tagged := newTestWrapList("[::b]allow[::-] this once")
	tagged.SetUseStyleTags(true, false)
	lines, _ := drawnLines(t, tagged, 30, 1)
	if lines[0] != "allow this once" {
		t.Fatalf("with tags on drew %q, want the tag hidden", lines[0])
	}

	literal := newTestWrapList("[x] keep brackets")
	literal.SetUseStyleTags(false, false)
	lines, _ = drawnLines(t, literal, 30, 1)
	if lines[0] != "[x] keep brackets" {
		t.Fatalf("with tags off drew %q, want the brackets printed literally", lines[0])
	}

	multi := newTestWrapList("[red::b]alpha beta gamma delta[-::-]", "plain")
	multi.SetUseStyleTags(true, false)
	multi.SetCurrentItem(1)
	styled := func(screen tcell.Screen, y int) bool {
		_, style, _ := screen.Get(0, y)
		fg, _, attr := style.Decompose()
		return fg == tcell.ColorRed && attr&tcell.AttrBold != 0
	}
	screen := drawPrimitive(t, multi, 10, 4)
	for y, want := range []bool{true, true, true, false} {
		if got := styled(screen, y); got != want {
			t.Fatalf("line %d red and bold = %v, want %v", y, got, want)
		}
	}
	screen = drawPrimitive(t, multi, 10, 2)
	if lines, _ := drawnLines(t, multi, 10, 2); !slices.Equal(lines, []string{"delta", "plain"}) {
		t.Fatalf("scrolled box drew %q, want the last continuation line above the plain row", lines)
	}
	if !styled(screen, 0) || styled(screen, 1) {
		t.Fatalf("scrolled box: continuation styled = %v, plain row styled = %v; want true, false", styled(screen, 0), styled(screen, 1))
	}
}

func TestWrapList_ClicksAreInert(t *testing.T) {
	w := newTestWrapList("alpha beta gamma delta epsilon", "short", "zeta")
	w.SetCurrentItem(1)
	var changed, selected, focused int
	w.SetChangedFunc(func(int, string, string, rune) { changed++ })
	w.SetSelectedFunc(func(int, string, string, rune) { selected++ })
	setFocus := func(tview.Primitive) { focused++ }
	drawPrimitive(t, w, 20, 6)

	handler := w.MouseHandler()
	for y := 0; y < 6; y++ {
		for _, action := range []tview.MouseAction{tview.MouseLeftDown, tview.MouseLeftUp, tview.MouseLeftClick, tview.MouseLeftDoubleClick} {
			consumed, _ := handler(action, tcell.NewEventMouse(2, y, tcell.Button1, tcell.ModNone), setFocus)
			if !consumed {
				t.Fatalf("action %d on line %d was not consumed", action, y)
			}
		}
	}
	if consumed, _ := handler(tview.MouseLeftClick, tcell.NewEventMouse(25, 1, tcell.Button1, tcell.ModNone), setFocus); consumed {
		t.Fatal("a click outside the list was consumed")
	}
	if got := w.GetCurrentItem(); got != 1 {
		t.Fatalf("current row = %d after clicks, want 1", got)
	}
	if changed != 0 || selected != 0 || focused != 0 {
		t.Fatalf("clicks fired changed=%d selected=%d focus=%d, want none", changed, selected, focused)
	}
}

func TestWrapList_WheelScrollsOneLineAndKeepsTheCurrentRow(t *testing.T) {
	w := newTestWrapList("r0", "r1", "r2", "r3", "r4")
	handler := w.MouseHandler()
	wheel := func(action tview.MouseAction) []string {
		t.Helper()
		if consumed, _ := handler(action, tcell.NewEventMouse(0, 0, tcell.ButtonNone, tcell.ModNone), func(tview.Primitive) {}); !consumed {
			t.Fatalf("wheel action %d was not consumed", action)
		}
		lines, _ := drawnLines(t, w, 10, 3)
		return lines
	}

	for _, step := range []struct {
		current int
		action  tview.MouseAction
		want    []string
	}{
		{2, tview.MouseScrollDown, []string{"r1", "r2", "r3"}},
		{2, tview.MouseScrollLeft, []string{"r1", "r2", "r3"}},
		{2, tview.MouseScrollRight, []string{"r1", "r2", "r3"}},
		{2, tview.MouseScrollDown, []string{"r2", "r3", "r4"}},
		{2, tview.MouseScrollDown, []string{"r2", "r3", "r4"}},
		{2, tview.MouseScrollUp, []string{"r1", "r2", "r3"}},
		{2, tview.MouseScrollUp, []string{"r0", "r1", "r2"}},
		{4, tview.MouseScrollDown, []string{"r2", "r3", "r4"}},
		{0, tview.MouseScrollUp, []string{"r0", "r1", "r2"}},
		{0, tview.MouseScrollDown, []string{"r0", "r1", "r2"}},
	} {
		w.SetCurrentItem(step.current)
		drawPrimitive(t, w, 10, 3)
		if got := wheel(step.action); !slices.Equal(got, step.want) {
			t.Fatalf("with row %d current, wheel action %d drew %q, want %q", step.current, step.action, got, step.want)
		}
		if got := w.GetCurrentItem(); got != step.current {
			t.Fatalf("wheel action %d changed the current row to %d", step.action, got)
		}
	}
}

func TestWrapList_RowStylesAddAttributesAndKeepTagColours(t *testing.T) {
	w := newTestWrapList("[red]al[-]pha", "beta")
	w.SetMainTextStyle(tcell.StyleDefault.Bold(true))
	w.SetSelectedStyle(tcell.StyleDefault.Reverse(true).Bold(true))
	w.SetCurrentItem(1)
	screen := drawPrimitive(t, w, 10, 2)
	for y, want := range []struct {
		text     string
		reversed bool
	}{{"alpha", false}, {"beta", true}} {
		for x, r := range want.text {
			str, style, _ := screen.Get(x, y)
			fg, _, attrs := style.Decompose()
			if str != string(r) {
				t.Fatalf("cell %d,%d = %q, want %q", x, y, str, string(r))
			}
			if attrs&tcell.AttrBold == 0 {
				t.Fatalf("cell %d,%d (%q) is not bold", x, y, str)
			}
			if got := attrs&tcell.AttrReverse != 0; got != want.reversed {
				t.Fatalf("cell %d,%d (%q) reverse = %v, want %v", x, y, str, got, want.reversed)
			}
			if wantRed := y == 0 && x < 2; (fg == tcell.ColorRed) != wantRed {
				t.Fatalf("cell %d,%d (%q) foreground = %v, want red %v", x, y, str, fg, wantRed)
			}
		}
	}
}
