package tui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

const (
	testPlanWarning = "its tools can run in Plan mode; Plan mode cannot check what they do"
	testModeHint    = "at least one mode must stay ticked"
)

func localMCPRequest() MCPApprovalRequest {
	return MCPApprovalRequest{
		ProjectRoot:  "/work/app",
		Name:         "files",
		Command:      "files-mcp",
		ResolvedPath: "/usr/local/bin/files-mcp",
		Args:         []string{"--root", "/srv", "-v"},
		Env:          map[string]string{"ZED": "1", "ALPHA": "two"},
	}
}

func mcpRows(s tcell.SimulationScreen) []string {
	cells, width, height := s.GetContents()
	rows := make([]string, height)
	for r := range rows {
		line := []rune(rowText(cells, width, r))
		rows[r] = strings.TrimRight(string(line[1:width-1]), " ")
	}
	return rows
}

func drawMCPForm(t *testing.T, req MCPApprovalRequest, w, h int) (*App, tcell.SimulationScreen) {
	t.Helper()
	a := New(nil)
	a.openMCPApprovalForm(req, func(MCPApprovalAnswer) {})
	return a, drawPrimitive(t, a.pages, w, h)
}

func TestMCPApproval_RemoteRequestShowsURLAndNoCommandLines(t *testing.T) {
	_, s := drawMCPForm(t, MCPApprovalRequest{ProjectRoot: "/work/app", Name: "docs", URL: "https://mcp.example.com/sse?team=a&x=1"}, 100, 40)
	rows := mcpRows(s)
	for _, want := range []string{"Project: /work/app", "Server: docs", "URL: https://mcp.example.com/sse?team=a&x=1"} {
		if slices.Index(rows, want) < 0 {
			t.Errorf("row %q missing:\n%s", want, strings.Join(rows, "\n"))
		}
	}
	text := strings.Join(rows, "\n")
	for _, absent := range []string{"Command:", "Resolves to:", "Arguments", "Environment"} {
		if strings.Contains(text, absent) {
			t.Errorf("remote request shows %q", absent)
		}
	}
}

func TestMCPApproval_LocalRequestShowsCommandPathArgumentsAndSortedEnv(t *testing.T) {
	_, s := drawMCPForm(t, localMCPRequest(), 100, 40)
	rows := mcpRows(s)
	want := []string{
		"Project: /work/app",
		"Server: files",
		"Command: files-mcp",
		"Resolves to: /usr/local/bin/files-mcp",
		"Arguments:",
		"  --root",
		"  /srv",
		"  -v",
		"Environment:",
		"  ALPHA=two",
		"  ZED=1",
	}
	start := slices.Index(rows, want[0])
	if start < 0 || start+len(want) > len(rows) || !slices.Equal(rows[start:start+len(want)], want) {
		t.Fatalf("body rows =\n%s\nwant consecutive\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if rows[start+len(want)] != "" {
		t.Errorf("row after the environment = %q, want nothing when GrantsNote is empty", rows[start+len(want)])
	}
}

func TestMCPApproval_ResolveErrorShowsNotFound(t *testing.T) {
	req := localMCPRequest()
	req.ResolvedPath = ""
	req.ResolveErr = `exec: "files-mcp": executable file not found in $PATH`
	_, s := drawMCPForm(t, req, 100, 40)
	want := `Resolves to: not found (exec: "files-mcp": executable file not found in $PATH)`
	if slices.Index(mcpRows(s), want) < 0 {
		t.Errorf("row %q missing:\n%s", want, strings.Join(mcpRows(s), "\n"))
	}
}

func TestMCPApproval_LongArgumentWrapsInFull(t *testing.T) {
	arg := strings.Repeat("abcdefghij", 30)
	req := localMCPRequest()
	req.Args = []string{arg}
	_, s := drawMCPForm(t, req, 60, 40)
	if joined := strings.Join(mcpRows(s), ""); !strings.Contains(joined, arg) {
		t.Errorf("the 300-character argument is not shown in full across rows:\n%s", strings.Join(mcpRows(s), "\n"))
	}
}

func TestMCPApproval_GrantsNoteShowsWhenSet(t *testing.T) {
	req := localMCPRequest()
	req.GrantsNote = "3 saved tool grants for `files` will apply to this server"
	_, s := drawMCPForm(t, req, 100, 40)
	rows := mcpRows(s)
	i := slices.Index(rows, "  ZED=1")
	if i < 0 || rows[i+1] != req.GrantsNote {
		t.Errorf("GrantsNote is not the row after the environment:\n%s", strings.Join(rows, "\n"))
	}
}

func TestMCPApproval_UntrustedTextIsShownLiterallyOnOneLine(t *testing.T) {
	values := []struct{ in, shown string }{
		{"[red]hidden[-]", "[red]hidden[-]"},
		{`["r"]x[""]`, `["r"]x[""]`},
		{"[::b]x", "[::b]x"},
		{"a\nb", `a\x0Ab`},
		{"a\tb", `a\x09b`},
		{"\x1b[2Jx", `\x1B[2Jx`},
		{"\u0085x", `\u0085x`},
		{"a\u202Eb", `a\u202Eb`},
	}
	fields := []struct {
		name string
		req  func(v string) MCPApprovalRequest
		line func(shown string) string
		next string
	}{
		{"url", func(v string) MCPApprovalRequest { return MCPApprovalRequest{URL: v, GrantsNote: "NEXT"} },
			func(s string) string { return "URL: " + s }, "NEXT"},
		{"command", func(v string) MCPApprovalRequest { return MCPApprovalRequest{Command: v, ResolvedPath: "/bin/x"} },
			func(s string) string { return "Command: " + s }, "Resolves to: /bin/x"},
		{"argument", func(v string) MCPApprovalRequest {
			return MCPApprovalRequest{Command: "c", ResolvedPath: "/bin/c", Args: []string{v}}
		}, func(s string) string { return "  " + s }, "Environment: none"},
		{"env name", func(v string) MCPApprovalRequest {
			return MCPApprovalRequest{Command: "c", ResolvedPath: "/bin/c", Env: map[string]string{v: "val"}, GrantsNote: "NEXT"}
		}, func(s string) string { return "  " + s + "=val" }, "NEXT"},
		{"env value", func(v string) MCPApprovalRequest {
			return MCPApprovalRequest{Command: "c", ResolvedPath: "/bin/c", Env: map[string]string{"K": v}, GrantsNote: "NEXT"}
		}, func(s string) string { return "  K=" + s }, "NEXT"},
	}
	for _, f := range fields {
		for _, v := range values {
			t.Run(f.name+"/"+v.shown, func(t *testing.T) {
				_, s := drawMCPForm(t, f.req(v.in), 100, 40)
				rows := mcpRows(s)
				line := f.line(v.shown)
				i := slices.Index(rows, line)
				if i < 0 {
					t.Fatalf("row %q missing:\n%s", line, strings.Join(rows, "\n"))
				}
				if rows[i+1] != f.next {
					t.Errorf("row after the value = %q, want %q", rows[i+1], f.next)
				}
				if strings.ContainsRune(screenText(s), '‮') {
					t.Error("a U+202E character reached the screen")
				}
				cells, width, _ := s.GetContents()
				first := cells[i*width+1].Style
				for col := 1; col <= len([]rune(line)); col++ {
					if cells[i*width+col].Style != first {
						t.Errorf("column %d of the value row is styled differently from the label", col)
						break
					}
				}
			})
		}
	}
}

func TestMCPModesField_InitialTicksAndCanonicalOrder(t *testing.T) {
	cases := []struct {
		initial []string
		want    []string
	}{
		{nil, []string{"build"}},
		{[]string{"bogus"}, []string{"build"}},
		{[]string{"build"}, []string{"build"}},
		{[]string{"auto_edits", "bogus", "plan"}, []string{"plan", "auto_edits"}},
	}
	for _, c := range cases {
		if got := newMCPModesField(c.initial, nil).Modes(); !slices.Equal(got, c.want) {
			t.Errorf("Modes() for %v = %v, want %v", c.initial, got, c.want)
		}
	}
}

func TestMCPApproval_ModesShowTicksFromTheRequest(t *testing.T) {
	_, s := drawMCPForm(t, localMCPRequest(), 100, 40)
	rows := mcpRows(s)
	for _, want := range []string{"[ ] Plan", "[x] Build", "[ ] Auto edits"} {
		if slices.Index(rows, want) < 0 {
			t.Errorf("row %q missing with no Modes", want)
		}
	}
	if strings.Contains(screenText(s), testPlanWarning) {
		t.Error("the Plan warning shows while Plan is not ticked")
	}

	req := localMCPRequest()
	req.Modes = []string{"plan", "auto_edits"}
	_, s = drawMCPForm(t, req, 100, 40)
	rows = mcpRows(s)
	for _, want := range []string{"[x] Plan", "[ ] Build", "[x] Auto edits", testPlanWarning} {
		if slices.Index(rows, want) < 0 {
			t.Errorf("row %q missing with Modes [plan auto_edits]", want)
		}
	}
}

func pressField(f *mcpModesField, key tcell.Key, r rune) {
	f.InputHandler()(tcell.NewEventKey(key, r, tcell.ModNone), func(tview.Primitive) {})
}

func TestMCPApproval_PlanWarningFollowsTheKeyboardToggle(t *testing.T) {
	a, _ := drawMCPForm(t, localMCPRequest(), 100, 40)
	field := a.mcpApproval.field

	pressField(field, tcell.KeyRune, ' ')
	if !strings.Contains(screenText(drawPrimitive(t, a.pages, 100, 40)), testPlanWarning) {
		t.Error("the Plan warning is missing after Space ticked Plan")
	}
	pressField(field, tcell.KeyEnter, 0)
	if strings.Contains(screenText(drawPrimitive(t, a.pages, 100, 40)), testPlanWarning) {
		t.Error("the Plan warning still shows after Enter unticked Plan")
	}
}

func TestMCPApproval_LastTickedBoxCannotBeUnticked(t *testing.T) {
	req := localMCPRequest()
	req.Modes = []string{"build"}
	a, _ := drawMCPForm(t, req, 100, 40)
	field := a.mcpApproval.field

	pressField(field, tcell.KeyDown, 0)
	pressField(field, tcell.KeyRune, ' ')
	if got := field.Modes(); !slices.Equal(got, []string{"build"}) {
		t.Errorf("Modes() = %v after unticking the last box, want [build]", got)
	}
	if !strings.Contains(screenText(drawPrimitive(t, a.pages, 100, 40)), testModeHint) {
		t.Error("the at-least-one hint is missing after the refused untick")
	}

	pressField(field, tcell.KeyDown, 0)
	pressField(field, tcell.KeyRune, ' ')
	if strings.Contains(screenText(drawPrimitive(t, a.pages, 100, 40)), testModeHint) {
		t.Error("the hint outlived the next change")
	}
}

type mcpOutcome struct {
	ans MCPApprovalAnswer
	err error
}

func askMCPLive(t *testing.T, w, h int, ctx context.Context) (*appHarness, chan mcpOutcome) {
	t.Helper()
	a := New(nil)
	harness := newAppHarnessFor(t, a, w, h)
	a.running.Store(true)
	t.Cleanup(func() { a.running.Store(false) })
	a.app.QueueUpdate(func() { a.app.SetFocus(a.input) })
	out := make(chan mcpOutcome, 1)
	go func() {
		ans, err := a.AskMCPApproval(ctx, localMCPRequest())
		out <- mcpOutcome{ans, err}
	}()
	waitOnLoop(t, a, "MCP approval mount", func() bool { return a.pages.HasPage(mcpApprovalPage) })
	harness.runDraw(func() {})
	return harness, out
}

func mcpLiveOutcome(t *testing.T, a *App, out chan mcpOutcome) mcpOutcome {
	t.Helper()
	select {
	case o := <-out:
		return o
	case <-time.After(2 * time.Second):
		a.app.Stop()
		t.Fatal("AskMCPApproval did not return within 2s")
		return mcpOutcome{}
	}
}

func liveKeys(h *appHarness, keys ...tcell.Key) {
	for _, k := range keys {
		r := rune(0)
		if k == tcell.KeyRune {
			r = ' '
		}
		h.screen.InjectKey(k, r, tcell.ModNone)
	}
}

func liveClickOn(t *testing.T, h *appHarness, target func(*mcpApprovalForm) tview.Primitive, row int) {
	t.Helper()
	var x, y int
	h.a.app.QueueUpdate(func() {
		bx, by, _, _ := target(h.a.mcpApproval).GetRect()
		x, y = bx+1, by+row
	})
	liveClickAt(t, h, x, y)
}

func fieldOf(f *mcpApprovalForm) tview.Primitive   { return f.field }
func approveOf(f *mcpApprovalForm) tview.Primitive { return f.approve }
func notNowOf(f *mcpApprovalForm) tview.Primitive  { return f.notNow }
func neverOf(f *mcpApprovalForm) tview.Primitive   { return f.never }

func TestMCPApproval_PlanWarningFollowsTheMouseToggle(t *testing.T) {
	defer func(interval time.Duration) { tview.DoubleClickInterval = interval }(tview.DoubleClickInterval)
	tview.DoubleClickInterval = time.Millisecond
	h, _ := askMCPLive(t, 100, 40, context.Background())
	defer h.stop()

	clickPlan := func(want bool) {
		liveClickOn(t, h, fieldOf, 0)
		waitOnLoop(t, h.a, "the Plan click", func() bool { return h.a.mcpApproval.field.ticked[0] == want })
		h.runDraw(func() {})
		time.Sleep(5 * time.Millisecond)
	}
	clickPlan(true)
	if !strings.Contains(liveScreenText(t, h), testPlanWarning) {
		t.Error("the Plan warning is missing after clicking Plan on")
	}
	clickPlan(false)
	if strings.Contains(liveScreenText(t, h), testPlanWarning) {
		t.Error("the Plan warning still shows after clicking Plan off")
	}
}

func TestMCPApproval_ChoicesByKeyboardAndMouse(t *testing.T) {
	defer func(interval time.Duration) { tview.DoubleClickInterval = interval }(tview.DoubleClickInterval)
	tview.DoubleClickInterval = time.Millisecond
	cases := []struct {
		name string
		act  func(t *testing.T, h *appHarness)
		want MCPApprovalAnswer
	}{
		{"keyboard approve with plan added", func(t *testing.T, h *appHarness) {
			liveKeys(h, tcell.KeyBacktab, tcell.KeyRune, tcell.KeyTab, tcell.KeyEnter)
		}, MCPApprovalAnswer{Choice: "approve", Modes: []string{"plan", "build"}}},
		{"keyboard not now", func(t *testing.T, h *appHarness) { liveKeys(h, tcell.KeyTab, tcell.KeyEnter) },
			MCPApprovalAnswer{Choice: "not_now"}},
		{"keyboard never", func(t *testing.T, h *appHarness) { liveKeys(h, tcell.KeyTab, tcell.KeyTab, tcell.KeyEnter) },
			MCPApprovalAnswer{Choice: "never"}},
		{"esc", func(t *testing.T, h *appHarness) { liveKeys(h, tcell.KeyEscape) }, MCPApprovalAnswer{Choice: "not_now"}},
		{"mouse approve with plan added", func(t *testing.T, h *appHarness) {
			liveClickOn(t, h, fieldOf, 0)
			time.Sleep(5 * time.Millisecond)
			liveClickOn(t, h, approveOf, 0)
		}, MCPApprovalAnswer{Choice: "approve", Modes: []string{"plan", "build"}}},
		{"mouse not now", func(t *testing.T, h *appHarness) { liveClickOn(t, h, notNowOf, 0) }, MCPApprovalAnswer{Choice: "not_now"}},
		{"mouse never", func(t *testing.T, h *appHarness) { liveClickOn(t, h, neverOf, 0) }, MCPApprovalAnswer{Choice: "never"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, out := askMCPLive(t, 100, 40, context.Background())
			c.act(t, h)
			got := mcpLiveOutcome(t, h.a, out)
			var focus tview.Primitive
			var mounted bool
			h.a.app.QueueUpdate(func() { focus, mounted = h.a.app.GetFocus(), h.a.pages.HasPage(mcpApprovalPage) })
			h.stop()
			if got.err != nil || got.ans.Choice != c.want.Choice || !slices.Equal(got.ans.Modes, c.want.Modes) {
				t.Errorf("answer = %+v, %v; want %+v", got.ans, got.err, c.want)
			}
			if mounted {
				t.Error("the form page outlived the choice")
			}
			if focus != tview.Primitive(h.a.input) {
				t.Errorf("focus = %T after the choice, want the input area", focus)
			}
		})
	}
}

func TestAskMCPApproval_RefusesWhileAnotherOverlayIsOpen(t *testing.T) {
	h, _ := askMCPLive(t, 100, 40, context.Background())
	_, err := h.a.AskMCPApproval(context.Background(), localMCPRequest())
	h.stop()
	if !errors.Is(err, ErrMCPApprovalBusy) {
		t.Errorf("second AskMCPApproval error = %v, want ErrMCPApprovalBusy", err)
	}

	a := New(nil)
	q := newAppHarnessFor(t, a, 100, 40)
	a.app.QueueUpdate(func() { a.openQuestionForm(questionFixture(), make(chan QuestionResult, 1)) })
	_, err = a.AskMCPApproval(context.Background(), localMCPRequest())
	q.stop()
	if !errors.Is(err, ErrMCPApprovalBusy) {
		t.Errorf("AskMCPApproval over the question form error = %v, want ErrMCPApprovalBusy", err)
	}
}

func blockLoop(a *App) (release func()) {
	blocked, released := make(chan struct{}), make(chan struct{})
	go a.app.QueueUpdate(func() { close(blocked); <-released })
	<-blocked
	return func() { close(released) }
}

func TestAskMCPApproval_MountWaitsForTheLoopToStart(t *testing.T) {
	a := New(nil)
	out := make(chan mcpOutcome, 1)
	go func() {
		ans, err := a.AskMCPApproval(context.Background(), localMCPRequest())
		out <- mcpOutcome{ans, err}
	}()
	time.Sleep(50 * time.Millisecond)
	if a.mcpApprovalShown.Load() {
		t.Fatal("the form mounted before the event loop started")
	}
	h := newAppHarnessFor(t, a, 100, 40)
	defer h.stop()
	if !a.AwaitMCPApprovalForTest(2 * time.Second) {
		t.Fatal("the form did not mount once the loop started")
	}
	if !a.AnswerMCPApprovalForTest(mcpChoiceNotNow, nil) {
		t.Fatal("AnswerMCPApprovalForTest refused")
	}
	if got := mcpLiveOutcome(t, a, out); got.err != nil || got.ans.Choice != mcpChoiceNotNow {
		t.Errorf("outcome = %+v, want not_now", got)
	}
}

func TestAskMCPApproval_ShutdownWithTheMountQueuedReturnsPromptly(t *testing.T) {
	a := New(nil)
	h := newAppHarnessFor(t, a, 100, 40)
	a.running.Store(true)
	t.Cleanup(func() { a.running.Store(false) })
	release := blockLoop(a)
	out := make(chan mcpOutcome, 1)
	go func() {
		ans, err := a.AskMCPApproval(context.Background(), localMCPRequest())
		out <- mcpOutcome{ans, err}
	}()
	time.Sleep(50 * time.Millisecond)
	a.BeginShutdown()
	got := mcpLiveOutcome(t, a, out)
	release()
	var mounted bool
	a.app.QueueUpdate(func() { mounted = a.pages.HasPage(mcpApprovalPage) })
	h.stop()
	if !errors.Is(got.err, errMCPApprovalStopped) {
		t.Errorf("error = %v, want the shutdown error", got.err)
	}
	if mounted {
		t.Error("the queued mount ran after shutdown began")
	}
}

func TestAskMCPApproval_CancelWithTheLoopBusyReturnsPromptly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	h, out := askMCPLive(t, 100, 40, ctx)
	release := blockLoop(h.a)
	cancel()
	got := mcpLiveOutcome(t, h.a, out)
	release()
	waitOnLoop(t, h.a, "the form teardown", func() bool {
		return !h.a.pages.HasPage(mcpApprovalPage) && h.a.mcpApproval == nil
	})
	h.stop()
	if !errors.Is(got.err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", got.err)
	}
}

func TestAskMCPApproval_CancelledContextRemovesTheForm(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	h, out := askMCPLive(t, 100, 40, ctx)
	cancel()
	got := mcpLiveOutcome(t, h.a, out)
	waitOnLoop(t, h.a, "the form teardown", func() bool {
		return !h.a.pages.HasPage(mcpApprovalPage) && h.a.mcpApproval == nil && !h.a.mcpApprovalOpen
	})
	h.stop()
	if !errors.Is(got.err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", got.err)
	}
}

func TestAskMCPApproval_CancelledContextLeavesALaterForm(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	h, out := askMCPLive(t, 100, 40, ctx)
	var later *mcpApprovalForm
	h.a.app.QueueUpdate(func() {
		h.a.closeMCPApproval()
		later = h.a.openMCPApprovalForm(localMCPRequest(), func(MCPApprovalAnswer) {})
	})
	cancel()
	mcpLiveOutcome(t, h.a, out)
	var kept bool
	h.a.app.QueueUpdate(func() { kept = h.a.mcpApproval == later && h.a.pages.HasPage(mcpApprovalPage) })
	h.stop()
	if !kept {
		t.Error("cancelling the first caller removed a form mounted after it")
	}
}

func TestAskMCPApproval_StopWhileWaitingReturnsAnError(t *testing.T) {
	h, out := askMCPLive(t, 100, 40, context.Background())
	h.a.Stop()
	got := mcpLiveOutcome(t, h.a, out)
	<-h.errc
	if got.err == nil || errors.Is(got.err, context.Canceled) {
		t.Errorf("error = %v, want a shutdown error", got.err)
	}
}

func TestMCPApproval_EveryButtonIsReachableAtTheSmallestSize(t *testing.T) {
	h, _ := askMCPLive(t, 40, 12, context.Background())
	defer h.stop()
	for _, b := range []struct {
		label  string
		target func(*mcpApprovalForm) tview.Primitive
	}{{"Not now", notNowOf}, {"Never for this project", neverOf}, {"Approve", approveOf}} {
		liveKeys(h, tcell.KeyTab)
		if b.label == "Approve" {
			liveKeys(h, tcell.KeyTab)
		}
		waitOnLoop(t, h.a, "Tab to "+b.label, func() bool { return h.a.app.GetFocus() == b.target(h.a.mcpApproval) })
		var y int
		h.runDraw(func() { _, y, _, _ = b.target(h.a.mcpApproval).GetRect() })
		var row string
		h.a.app.QueueUpdate(func() {
			if y >= 0 && y < 12 {
				row = mcpRows(h.screen)[y]
			}
		})
		if !strings.Contains(row, b.label) {
			t.Errorf("%q is not drawn on its row at 40x12 (row %d = %q)", b.label, y, row)
		}
	}
}

func TestMCPApproval_EscOverTheSettingsPickerClosesOnlyTheForm(t *testing.T) {
	a := New(nil)
	openEntryPicker(a, permissionsFixture(), nil, nil)
	var got []MCPApprovalAnswer
	a.openMCPApprovalForm(localMCPRequest(), func(ans MCPApprovalAnswer) { got = append(got, ans) })
	if !a.pages.HasPage(mcpApprovalPage) {
		t.Fatal("the form did not mount over the settings picker")
	}

	escKey(a)

	if len(got) != 1 || got[0].Choice != "not_now" {
		t.Errorf("done calls = %+v, want one not_now", got)
	}
	if a.pages.HasPage(mcpApprovalPage) || a.mcpApproval != nil {
		t.Error("the form outlived Esc")
	}
	if !a.settingsPickerOpen || !a.pages.HasPage(settingsPickerPage) {
		t.Error("Esc closed the settings picker under the form")
	}
}

func TestMCPApproval_TestHooksReadAndAnswerTheForm(t *testing.T) {
	a := New(nil)
	h := newAppHarnessFor(t, a, 100, 40)
	defer h.stop()
	out := make(chan mcpOutcome, 1)
	go func() {
		ans, err := a.AskMCPApproval(context.Background(), localMCPRequest())
		out <- mcpOutcome{ans, err}
	}()
	if !a.AwaitMCPApprovalForTest(2 * time.Second) {
		t.Fatal("AwaitMCPApprovalForTest saw no form")
	}
	if text := a.MCPApprovalTextForTest(); !strings.Contains(text, "Server: files\n") || !strings.Contains(text, "  ALPHA=two") {
		t.Errorf("MCPApprovalTextForTest = %q", text)
	}
	if !a.AnswerMCPApprovalForTest("approve", []string{"auto_edits"}) {
		t.Fatal("AnswerMCPApprovalForTest refused")
	}
	got := mcpLiveOutcome(t, a, out)
	if got.ans.Choice != "approve" || !slices.Equal(got.ans.Modes, []string{"auto_edits"}) {
		t.Errorf("answer = %+v, want approve [auto_edits]", got.ans)
	}
}
