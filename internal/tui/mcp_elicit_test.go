package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func elicitRequest() MCPElicitRequest {
	one, ten := 1.0, 10.0
	return MCPElicitRequest{
		Server:  "docs",
		Message: "Fill in the deploy details.",
		Fields: []MCPElicitField{
			{Name: "branch", Title: "Branch", Description: "Git branch to deploy", Kind: "string", Required: true},
			{Name: "replicas", Title: "Replicas", Kind: "integer", Min: &one, Max: &ten, Required: true},
			{Name: "dry_run", Title: "Dry run", Kind: "boolean"},
			{Name: "region", Title: "Region", Kind: "enum", Default: "us-east-1", Options: []MCPElicitOption{
				{Value: "eu-west-1", Title: "Europe (Ireland)"},
				{Value: "us-east-1", Title: "US East"},
			}},
		},
	}
}

func drawElicit(t *testing.T, req MCPElicitRequest) tcell.SimulationScreen {
	t.Helper()
	a := New(nil)
	a.openMCPElicitForm(req, func(MCPElicitAnswer) {})
	return drawPrimitive(t, a.pages, 100, 30)
}

func rowStarting(rows []string, prefix string) string {
	for _, r := range rows {
		if strings.HasPrefix(strings.TrimLeft(r, " "), prefix) {
			return r
		}
	}
	return ""
}

func TestMCPElicit_RendersEveryFieldAndButtonWithoutYellow(t *testing.T) {
	s := drawElicit(t, elicitRequest())
	rows := mcpRows(s)
	text := strings.Join(rows, "\n")
	for _, want := range []string{"Server docs asks:", "Fill in the deploy details."} {
		if slices.Index(rows, want) < 0 {
			t.Errorf("row %q missing:\n%s", want, text)
		}
	}
	for _, c := range []struct {
		prefix   string
		required bool
		also     string
	}{{"Branch", true, ""}, {"Replicas", true, ""}, {"Dry run", false, "[ ]"}, {"Region", false, "US East"}} {
		row := rowStarting(rows, c.prefix)
		if row == "" {
			t.Errorf("no row for %q:\n%s", c.prefix, text)
			continue
		}
		i := slices.Index(rows, row)
		if strings.Contains(rows[i], "*") != c.required {
			t.Errorf("row %q: required mark shown = %v, want %v", rows[i], !c.required, c.required)
		}
		if !strings.Contains(rows[i+1], c.also) {
			t.Errorf("the row under %q lacks %q", rows[i], c.also)
		}
	}
	branch := slices.Index(rows, rowStarting(rows, "Branch"))
	if branch < 0 || !strings.Contains(rows[branch+2], "Git branch to deploy") {
		t.Errorf("the description is not on the row under its field:\n%s", text)
	}
	if strings.Contains(text, "eu-west-1") || strings.Contains(text, "us-east-1") {
		t.Errorf("the drop-down shows enum values instead of titles:\n%s", text)
	}
	for _, label := range []string{"Accept", "Decline", "Cancel"} {
		if !strings.Contains(text, label) {
			t.Errorf("button %q missing:\n%s", label, text)
		}
	}
	if !strings.Contains(screenText(s), " docs ") {
		t.Error("the border title does not name the server")
	}
	cells, _, _ := s.GetContents()
	for i, c := range cells {
		if fg, bg, _ := c.Style.Decompose(); isYellow(fg) || isYellow(bg) {
			t.Fatalf("cell %d is drawn in yellow", i)
		}
	}
}

func TestMCPElicit_UntrustedTextRendersLiterally(t *testing.T) {
	req := MCPElicitRequest{
		Server:  "do[blue]cs",
		Message: "say [red]x[-]\tthen\nmore",
		Fields:  []MCPElicitField{{Name: "n", Title: "[green]Name[-]", Description: "d[::b]esc", Kind: "string"}},
	}
	rows := mcpRows(drawElicit(t, req))
	text := strings.Join(rows, "\n")
	for _, want := range []string{"Server do[blue]cs asks:", "say [red]x[-] then more"} {
		if slices.Index(rows, want) < 0 {
			t.Errorf("row %q missing:\n%s", want, text)
		}
	}
	for _, want := range []string{"[green]Name[-]", "d[::b]esc"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q not shown literally:\n%s", want, text)
		}
	}
}

type elicitOutcome struct {
	ans MCPElicitAnswer
	err error
}

func askElicitLive(t *testing.T, ctx context.Context, req MCPElicitRequest) (*appHarness, chan elicitOutcome) {
	t.Helper()
	a := New(nil)
	h := newAppHarnessFor(t, a, 100, 30)
	a.running.Store(true)
	t.Cleanup(func() { a.running.Store(false) })
	a.app.QueueUpdate(func() { a.app.SetFocus(a.input) })
	out := make(chan elicitOutcome, 1)
	go func() {
		ans, err := a.AskMCPElicitation(ctx, req)
		out <- elicitOutcome{ans, err}
	}()
	if !a.AwaitMCPElicitForTest(2 * time.Second) {
		a.app.Stop()
		t.Fatal("the dialog did not mount")
	}
	h.runDraw(func() {})
	return h, out
}

func elicitResult(t *testing.T, a *App, out chan elicitOutcome) elicitOutcome {
	t.Helper()
	select {
	case o := <-out:
		return o
	case <-time.After(2 * time.Second):
		a.app.Stop()
		t.Fatal("AskMCPElicitation did not return within 2s")
		return elicitOutcome{}
	}
}

func elicitClosed(t *testing.T, h *appHarness) {
	t.Helper()
	waitOnLoop(t, h.a, "the dialog teardown", func() bool {
		return !h.a.pages.HasPage(mcpElicitPage) && h.a.mcpElicit == nil && !h.a.mcpElicitOpen
	})
}

func TestMCPElicit_AcceptValidatesThenReturnsTypedValues(t *testing.T) {
	h, out := askElicitLive(t, context.Background(), elicitRequest())
	defer h.stop()
	a := h.a

	a.PressMCPElicitButtonForTest("Accept")
	if !strings.HasSuffix(a.MCPElicitTextForTest(), "\nBranch is required") {
		t.Errorf("text after an empty required field = %q", a.MCPElicitTextForTest())
	}
	if !strings.Contains(liveScreenText(t, h), "Branch is required") {
		t.Error("the error is not drawn")
	}

	a.SetMCPElicitFieldForTest("branch", "main")
	a.SetMCPElicitFieldForTest("replicas", "abc")
	a.PressMCPElicitButtonForTest("Accept")
	if !strings.HasSuffix(a.MCPElicitTextForTest(), "\nReplicas must be a whole number") {
		t.Errorf("text after a non-integer = %q", a.MCPElicitTextForTest())
	}
	select {
	case o := <-out:
		t.Fatalf("invalid input answered %+v", o)
	default:
	}

	a.SetMCPElicitFieldForTest("replicas", "3")
	a.SetMCPElicitFieldForTest("dry_run", "true")
	a.SetMCPElicitFieldForTest("region", "eu-west-1")
	a.PressMCPElicitButtonForTest("Accept")
	got := elicitResult(t, a, out)
	want := map[string]any{"branch": "main", "replicas": int64(3), "dry_run": true, "region": "eu-west-1"}
	if got.err != nil || got.ans.Action != "accept" || !reflect.DeepEqual(got.ans.Values, want) {
		t.Errorf("answer = %+v, %v; want accept %v", got.ans, got.err, want)
	}
	elicitClosed(t, h)
}

func TestMCPElicit_DeclineEscAndCancelledContextCloseTheDialog(t *testing.T) {
	cases := []struct {
		name    string
		act     func(h *appHarness, cancel context.CancelFunc)
		action  string
		wantErr error
	}{
		{"decline", func(h *appHarness, _ context.CancelFunc) { h.a.PressMCPElicitButtonForTest("Decline") }, "decline", nil},
		{"cancel button", func(h *appHarness, _ context.CancelFunc) { h.a.PressMCPElicitButtonForTest("Cancel") }, "cancel", nil},
		{"esc", func(h *appHarness, _ context.CancelFunc) { liveKeys(h, tcell.KeyEscape) }, "cancel", nil},
		{"context", func(_ *appHarness, cancel context.CancelFunc) { cancel() }, "", context.Canceled},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h, out := askElicitLive(t, ctx, elicitRequest())
			defer h.stop()
			c.act(h, cancel)
			got := elicitResult(t, h.a, out)
			if got.ans.Action != c.action || !errors.Is(got.err, c.wantErr) || got.ans.Values != nil {
				t.Errorf("answer = %+v, %v; want %q, %v", got.ans, got.err, c.action, c.wantErr)
			}
			elicitClosed(t, h)
		})
	}
}

func TestMCPElicit_CancelledContextLeavesALaterDialog(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	h, out := askElicitLive(t, ctx, elicitRequest())
	var later *mcpElicitForm
	h.a.app.QueueUpdate(func() {
		h.a.closeMCPElicit()
		later = h.a.openMCPElicitForm(elicitRequest(), func(MCPElicitAnswer) {})
	})
	cancel()
	elicitResult(t, h.a, out)
	var kept bool
	time.Sleep(50 * time.Millisecond)
	h.a.app.QueueUpdate(func() { kept = h.a.mcpElicit == later && h.a.pages.HasPage(mcpElicitPage) })
	h.stop()
	if !kept {
		t.Error("cancelling the first caller removed a dialog mounted after it")
	}
}

func TestAskMCPElicitation_RefusesWhileTheApprovalDialogIsOpen(t *testing.T) {
	a := New(nil)
	h := newAppHarnessFor(t, a, 100, 30)
	a.app.QueueUpdate(func() { a.openMCPApprovalForm(localMCPRequest(), func(MCPApprovalAnswer) {}) })
	_, err := a.AskMCPElicitation(context.Background(), elicitRequest())
	var mounted bool
	a.app.QueueUpdate(func() { mounted = a.pages.HasPage(mcpElicitPage) })
	h.stop()
	if !errors.Is(err, ErrMCPElicitBusy) {
		t.Errorf("error = %v, want ErrMCPElicitBusy", err)
	}
	if mounted {
		t.Error("the dialog mounted over the approval dialog")
	}
}

func TestMCPElicit_BacktabMovesWithinTheDialog(t *testing.T) {
	h, _ := askElicitLive(t, context.Background(), elicitRequest())
	defer h.stop()
	var region tview.Primitive
	h.a.app.QueueUpdate(func() { region = h.a.mcpElicit.widgets[3] })
	liveKeys(h, tcell.KeyBacktab, tcell.KeyBacktab, tcell.KeyBacktab, tcell.KeyBacktab)
	waitOnLoop(t, h.a, "Backtab to the last field", func() bool { return h.a.app.GetFocus() == region })
}

func TestMCPElicitValue_TypesRangesLengthsAndFormats(t *testing.T) {
	lo, hi, two, four := -1.5, 2.5, 2, 4
	cases := []struct {
		field   MCPElicitField
		text    string
		want    any
		problem string
	}{
		{MCPElicitField{Kind: "number", Min: &lo, Max: &hi}, "2.25", 2.25, ""},
		{MCPElicitField{Kind: "number", Min: &lo}, "-2", nil, "must be at least -1.5"},
		{MCPElicitField{Kind: "integer", Max: &hi}, "3", nil, "must be at most 2.5"},
		{MCPElicitField{Kind: "number"}, "x", nil, "must be a number"},
		{MCPElicitField{Kind: "number"}, "NaN", nil, "must be a number"},
		{MCPElicitField{Kind: "number", Min: &lo, Max: &hi}, "NaN", nil, "must be a number"},
		{MCPElicitField{Kind: "number"}, "Inf", nil, "must be a number"},
		{MCPElicitField{Kind: "number"}, "-Inf", nil, "must be a number"},
		{MCPElicitField{Kind: "number"}, "1e400", nil, "must be a number"},
		{MCPElicitField{Kind: "number", Min: &lo, Max: &hi}, "-1.5", -1.5, ""},
		{MCPElicitField{Kind: "number", Min: &lo, Max: &hi}, "2.5", 2.5, ""},
		{MCPElicitField{Kind: "integer"}, "1.5", nil, "must be a whole number"},
		{MCPElicitField{Kind: "string"}, "", nil, ""},
		{MCPElicitField{Kind: "integer", Required: true}, "", nil, "is required"},
		{MCPElicitField{Kind: "string", MinLength: &two}, "é", nil, "must be at least 2 characters"},
		{MCPElicitField{Kind: "string", MaxLength: &four}, "ééééé", nil, "must be at most 4 characters"},
		{MCPElicitField{Kind: "string", MaxLength: &four}, "éééé", "éééé", ""},
		{MCPElicitField{Kind: "string", Format: "email"}, "a@b", "a@b", ""},
		{MCPElicitField{Kind: "string", Format: "email"}, "a@b@c", nil, "must be an email address"},
		{MCPElicitField{Kind: "string", Format: "email"}, "@b", nil, "must be an email address"},
		{MCPElicitField{Kind: "string", Format: "uri"}, "https://x.test/a", "https://x.test/a", ""},
		{MCPElicitField{Kind: "string", Format: "uri"}, "x.test/a", nil, "must be a URI with a scheme"},
		{MCPElicitField{Kind: "string", Format: "date"}, "2026-12-08", "2026-12-08", ""},
		{MCPElicitField{Kind: "string", Format: "date"}, "08/12/2026", nil, "must be a date (YYYY-MM-DD)"},
		{MCPElicitField{Kind: "string", Format: "date-time"}, "2026-12-08T10:00:00Z", "2026-12-08T10:00:00Z", ""},
		{MCPElicitField{Kind: "string", Format: "date-time"}, "2026-12-08 10:00", nil, "must be a date and time (RFC 3339)"},
	}
	for _, c := range cases {
		got, problem := mcpElicitValue(c.field, tview.NewInputField().SetText(c.text))
		if problem != c.problem || (problem == "" && got != c.want) {
			t.Errorf("%+v %q = %#v, %q; want %#v, %q", c.field, c.text, got, problem, c.want, c.problem)
		}
	}
}

func TestMCPElicitValue_EnumAppliesStringLengthAndFormat(t *testing.T) {
	two, four := 2, 4
	opts := func(values ...string) []MCPElicitOption {
		var o []MCPElicitOption
		for _, v := range values {
			o = append(o, MCPElicitOption{Value: v, Title: "Title of " + v})
		}
		return o
	}
	cases := []struct {
		field   MCPElicitField
		want    any
		problem string
	}{
		{MCPElicitField{Kind: "enum", MaxLength: &four, Options: opts("abcde"), Default: "abcde"}, nil, "must be at most 4 characters"},
		{MCPElicitField{Kind: "enum", MaxLength: &four, Options: opts("abcd"), Default: "abcd"}, "abcd", ""},
		{MCPElicitField{Kind: "enum", MinLength: &two, Options: opts("a"), Default: "a"}, nil, "must be at least 2 characters"},
		{MCPElicitField{Kind: "enum", MinLength: &two, Options: opts("ab"), Default: "ab"}, "ab", ""},
		{MCPElicitField{Kind: "enum", Format: "email", Options: opts("nobody"), Default: "nobody"}, nil, "must be an email address"},
		{MCPElicitField{Kind: "enum", Format: "email", Options: opts("a@b"), Default: "a@b"}, "a@b", ""},
		{MCPElicitField{Kind: "enum", Format: "date", Options: opts("2026-13-01"), Default: "2026-13-01"}, nil, "must be a date (YYYY-MM-DD)"},
		{MCPElicitField{Kind: "enum", Format: "date", Options: opts("2026-12-08"), Default: "2026-12-08"}, "2026-12-08", ""},
		{MCPElicitField{Kind: "enum", MinLength: &two, Format: "email", Options: opts("a@b")}, nil, ""},
		{MCPElicitField{Kind: "enum", Required: true, Options: opts("a@b")}, nil, "is required"},
	}
	form := &mcpElicitForm{app: New(nil)}
	for _, c := range cases {
		w := form.widget(c.field)
		got, problem := mcpElicitValue(c.field, w)
		if problem != c.problem || (problem == "" && got != c.want) {
			t.Errorf("%+v = %#v, %q; want %#v, %q", c.field, got, problem, c.want, c.problem)
		}
	}
}

func acceptElicitStatic(t *testing.T, field MCPElicitField, text string) (*MCPElicitAnswer, string, bool) {
	t.Helper()
	a := New(nil)
	var got *MCPElicitAnswer
	f := a.openMCPElicitForm(MCPElicitRequest{Server: "docs", Fields: []MCPElicitField{field}}, func(ans MCPElicitAnswer) { got = &ans })
	if text != "" {
		f.widgets[0].(*tview.InputField).SetText(text)
	}
	f.accept()
	return got, f.errLine.GetText(true), a.pages.HasPage(mcpElicitPage)
}

func TestMCPElicit_NonFiniteNumbersKeepTheFormOpen(t *testing.T) {
	lo, hi := 0.0, 1.0
	for _, text := range []string{"NaN", "Inf", "-Inf"} {
		got, errText, open := acceptElicitStatic(t, MCPElicitField{Name: "ratio", Title: "Ratio", Kind: "number", Min: &lo, Max: &hi}, text)
		if got != nil || !open || errText != "Ratio must be a number" {
			t.Errorf("%q: answer %+v, open %v, error %q; want the form open with \"Ratio must be a number\"", text, got, open, errText)
		}
	}
}

func TestMCPElicit_IntegerDefaultsAcceptedUntouched(t *testing.T) {
	jsonNumber := func(s string) any {
		var v any
		if err := json.Unmarshal([]byte(s), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct {
		def     string
		want    any
		problem string
	}{
		{"1000000", int64(1000000), ""},
		{"3", int64(3), ""},
		{"1.5", nil, "Count must be a whole number"},
	} {
		got, errText, _ := acceptElicitStatic(t, MCPElicitField{Name: "count", Title: "Count", Kind: "integer", Default: jsonNumber(c.def)}, "")
		if c.problem != "" {
			if got != nil || errText != c.problem {
				t.Errorf("default %s: answer %+v, error %q; want %q", c.def, got, errText, c.problem)
			}
			continue
		}
		if got == nil || got.Action != "accept" || got.Values["count"] != c.want {
			t.Errorf("default %s: answer %+v, error %q; want accept %#v", c.def, got, errText, c.want)
		}
	}
}

func TestMCPElicit_TallFormKeepsTheQuestionAndControlsReachable(t *testing.T) {
	req := MCPElicitRequest{Server: "docs", Message: strings.Repeat("Please read every word of this long question. ", 8) + "LASTWORD"}
	for i := range 8 {
		name := fmt.Sprintf("Field%d", i)
		req.Fields = append(req.Fields, MCPElicitField{Name: name, Description: "Describes " + name, Kind: "string"})
	}
	a := New(nil)
	f := a.openMCPElicitForm(req, func(MCPElicitAnswer) {})
	s := drawPrimitive(t, a.pages, 60, 14)
	press := func(k tcell.Key) []string {
		a.pages.InputHandler()(tcell.NewEventKey(k, 0, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
		a.pages.Draw(s)
		s.Show()
		return mcpRows(s)
	}
	rows := mcpRows(s)
	text := strings.Join(rows, "\n")
	if slices.Index(rows, "Server docs asks:") < 0 || rowStarting(rows, "Please read every word") == "" || rowStarting(rows, "Field0") == "" {
		t.Fatalf("the attribution, question start or first field is not shown:\n%s", text)
	}
	if strings.Contains(text, "LASTWORD") {
		t.Fatalf("setup: the question fits, so nothing overflows:\n%s", text)
	}
	if rows = press(tcell.KeyPgDn); !strings.Contains(strings.Join(rows, "\n"), "LASTWORD") {
		t.Errorf("PgDn did not reveal the end of the question:\n%s", strings.Join(rows, "\n"))
	}
	if rows = press(tcell.KeyPgUp); slices.Index(rows, "Server docs asks:") < 0 {
		t.Errorf("PgUp did not return to the attribution:\n%s", strings.Join(rows, "\n"))
	}
	for range 7 {
		rows = press(tcell.KeyTab)
	}
	if rowStarting(rows, "Field7") == "" || a.app.GetFocus() != f.widgets[7] {
		t.Errorf("Tab did not reach and show the last field:\n%s", strings.Join(rows, "\n"))
	}
	rows = press(tcell.KeyTab)
	text = strings.Join(rows, "\n")
	if !strings.Contains(text, "Accept") || a.app.GetFocus() != f.buttons[0] {
		t.Errorf("Tab did not reach and show the Accept button:\n%s", text)
	}
	if slices.Index(rows, "Server docs asks:") < 0 {
		t.Errorf("the attribution scrolled away with the form:\n%s", text)
	}
}

func TestMCPElicit_ButtonsStayVisibleAndReachableAtNarrowWidths(t *testing.T) {
	for _, width := range []int{20, 30, 100} {
		for _, want := range []string{"accept", "decline", "cancel"} {
			t.Run(fmt.Sprintf("%d/%s", width, want), func(t *testing.T) {
				a := New(nil)
				var got []string
				req := elicitRequest()
				for i := range req.Fields {
					req.Fields[i].Required = false
				}
				f := a.openMCPElicitForm(req, func(ans MCPElicitAnswer) { got = append(got, ans.Action) })
				s := drawPrimitive(t, a.pages, width, 24)
				press := func(k tcell.Key) {
					a.pages.InputHandler()(tcell.NewEventKey(k, 0, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
					a.pages.Draw(s)
					s.Show()
				}
				rows := mcpRows(s)
				for _, label := range []string{"Accept", "Decline", "Cancel"} {
					if slices.IndexFunc(rows, func(r string) bool { return strings.Contains(r, label) }) < 0 {
						t.Fatalf("button %q is not drawn in full:\n%s", label, strings.Join(rows, "\n"))
					}
				}
				target := f.buttons[slices.Index([]string{"accept", "decline", "cancel"}, want)]
				for range 10 {
					if a.app.GetFocus() == target {
						break
					}
					press(tcell.KeyTab)
				}
				if a.app.GetFocus() != target {
					t.Fatalf("Tab never reached the %s button", want)
				}
				press(tcell.KeyEnter)
				if !slices.Equal(got, []string{want}) {
					t.Errorf("Enter on the %s button answered %v", want, got)
				}
			})
		}
	}
}

func TestMCPElicit_LongTitlesLeaveFieldsVisibleAndEditable(t *testing.T) {
	for _, width := range []int{20, 60} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			req := MCPElicitRequest{Server: "docs", Message: "Deploy?", Fields: []MCPElicitField{
				{Name: "env", Title: "Deployment environment", Description: "Where it goes", Kind: "string", Default: "staging"},
				{Name: "force", Title: "Force the deploy", Description: "Skips checks", Kind: "boolean"},
				{Name: "region", Title: "Target region", Description: "Pick one", Kind: "enum", Default: "eu", Options: []MCPElicitOption{
					{Value: "eu", Title: "Europe"}, {Value: "us", Title: "America"},
				}},
			}}
			a := New(nil)
			var got MCPElicitAnswer
			f := a.openMCPElicitForm(req, func(ans MCPElicitAnswer) { got = ans })
			s := drawPrimitive(t, a.pages, width, 24)
			press := func(k tcell.Key, r rune) string {
				a.pages.InputHandler()(tcell.NewEventKey(k, r, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
				a.pages.Draw(s)
				s.Show()
				return strings.Join(mcpRows(s), "\n")
			}
			text := strings.Join(mcpRows(s), "\n")
			for _, want := range []string{"Deployment", "environment", "staging", "Where it goes", "Force the deploy", "[ ]", "Skips checks", "Target region", "Europe", "Pick one", "Accept", "Decline", "Cancel"} {
				if !strings.Contains(text, want) {
					t.Errorf("%q is not shown:\n%s", want, text)
				}
			}
			if a.app.GetFocus() != f.widgets[0] {
				t.Fatal("the first field does not start focused")
			}
			press(tcell.KeyRune, '2')
			press(tcell.KeyTab, 0)
			press(tcell.KeyRune, ' ')
			press(tcell.KeyTab, 0)
			text = press(tcell.KeyRight, 0)
			for _, want := range []string{"staging2", "[x]", "America"} {
				if !strings.Contains(text, want) {
					t.Errorf("edited value %q is not shown:\n%s", want, text)
				}
			}
			for range 10 {
				if a.app.GetFocus() == f.buttons[0] {
					break
				}
				press(tcell.KeyTab, 0)
			}
			press(tcell.KeyEnter, 0)
			want := map[string]any{"env": "staging2", "force": true, "region": "us"}
			if got.Action != mcpElicitAccept || !reflect.DeepEqual(got.Values, want) {
				t.Errorf("answer = %+v, want accept %v", got, want)
			}
		})
	}
}

func TestMCPElicit_StaleFocusKeepsTypingPasteAndEnterInTheDialog(t *testing.T) {
	h, out := askElicitLive(t, context.Background(), elicitRequest())
	defer h.stop()
	a := h.a
	var widgets []tview.FormItem
	h.runDraw(func() {
		a.input.SetText("half-written prompt")
		widgets = a.mcpElicit.widgets
	})
	focusOn := func(what string, w tview.FormItem) {
		t.Helper()
		waitOnLoop(t, a, what, func() bool { return a.app.GetFocus() == tview.Primitive(w) })
	}

	liveKeys(h, tcell.KeyTab)
	focusOn("Tab to the replicas field", widgets[1])
	staleFocusOnInput(t, a)
	a.queueModalFocusRestore()
	focusOn("terminal focus to return to the active field", widgets[1])

	staleFocusOnInput(t, a)
	h.screen.InjectKey(tcell.KeyRune, '1', tcell.ModNone)
	waitOnLoop(t, a, "the typed digit to reach the field", func() bool {
		return widgets[1].(*tview.InputField).GetText() == "1"
	})
	staleFocusOnInput(t, a)
	a.app.QueueEvent(tcell.NewEventPaste(true))
	a.app.QueueEvent(tcell.NewEventKey(tcell.KeyRune, '0', tcell.ModNone))
	a.app.QueueEvent(tcell.NewEventPaste(false))
	waitOnLoop(t, a, "the paste to reach the field", func() bool {
		return widgets[1].(*tview.InputField).GetText() == "10"
	})
	staleFocusOnInput(t, a)
	liveKeys(h, tcell.KeyEnter)
	focusOn("Enter to move to the next field", widgets[2])

	liveKeys(h, tcell.KeyTab)
	focusOn("Tab to the region field", widgets[3])
	staleFocusOnInput(t, a)
	a.queueModalFocusRestore()
	focusOn("terminal focus to return to the region field", widgets[3])

	a.SetMCPElicitFieldForTest("branch", "main")
	a.PressMCPElicitButtonForTest("Accept")
	got := elicitResult(t, a, out)
	var draft, transcript string
	a.app.QueueUpdate(func() { draft, transcript = a.input.GetText(), a.TranscriptText() })
	if draft != "half-written prompt" {
		t.Errorf("input draft = %q; dialog input reached the draft", draft)
	}
	if strings.Contains(transcript, "half-written") {
		t.Errorf("transcript = %q; Enter submitted the draft", transcript)
	}
	if got.ans.Values["replicas"] != int64(10) {
		t.Errorf("replicas = %#v, want the typed and pasted 10", got.ans.Values["replicas"])
	}
}

func TestMCPElicitValue_IntegerBoundsAbove2To53AreExact(t *testing.T) {
	maxB, minB := 9007199254740992.0, 9007199254740996.0
	cases := []struct {
		field   MCPElicitField
		text    string
		want    any
		problem string
	}{
		{MCPElicitField{Name: "n", Title: "N", Kind: "integer", Max: &maxB}, "9007199254740993", nil, "N must be at most 9.007199254740992e+15"},
		{MCPElicitField{Name: "n", Title: "N", Kind: "integer", Max: &maxB}, "9007199254740992", int64(9007199254740992), ""},
		{MCPElicitField{Name: "n", Title: "N", Kind: "integer", Min: &minB}, "9007199254740995", nil, "N must be at least 9.007199254740996e+15"},
		{MCPElicitField{Name: "n", Title: "N", Kind: "integer", Min: &minB}, "9007199254740996", int64(9007199254740996), ""},
	}
	for _, c := range cases {
		got, errText, open := acceptElicitStatic(t, c.field, c.text)
		if c.problem != "" {
			if got != nil || !open || errText != c.problem {
				t.Errorf("%q: answer %+v, open %v, error %q; want the form open with %q", c.text, got, open, errText, c.problem)
			}
			continue
		}
		if got == nil || got.Values["n"] != c.want {
			t.Errorf("%q: answer %+v, error %q; want accept %#v", c.text, got, errText, c.want)
		}
	}
}

const elicitLinkURL = "https://mcp.example.com/connect?s=1"

func linkRequest(url string) MCPElicitRequest {
	return MCPElicitRequest{Server: "docs", Message: "Connect your account.", Mode: "url", URL: url}
}

func TestMCPElicit_LinkShowsSiteURLAndButtonsWithoutYellow(t *testing.T) {
	s := drawElicit(t, linkRequest(elicitLinkURL))
	rows := mcpRows(s)
	text := strings.Join(rows, "\n")
	for _, want := range []string{"Server docs asks you to open a link:", "Connect your account.", "Site: mcp.example.com", elicitLinkURL} {
		if slices.Index(rows, want) < 0 {
			t.Errorf("row %q missing:\n%s", want, text)
		}
	}
	for _, label := range []string{"Done", "Decline", "Cancel"} {
		if rowStarting(rows, label) == "" {
			t.Errorf("button %q missing:\n%s", label, text)
		}
	}
	if strings.Contains(text, "Accept") {
		t.Errorf("the link dialog shows an Accept button:\n%s", text)
	}
	cells, _, _ := s.GetContents()
	var linked strings.Builder
	for i, c := range cells {
		if fg, bg, _ := c.Style.Decompose(); isYellow(fg) || isYellow(bg) {
			t.Fatalf("cell %d is drawn in yellow", i)
		}
		if link := styleField(c.Style, "url"); link != "" {
			if link != elicitLinkURL {
				t.Fatalf("cell link = %q, want %q", link, elicitLinkURL)
			}
			linked.WriteString(string(c.Runes))
		}
	}
	if linked.String() != elicitLinkURL {
		t.Errorf("linked text = %q, want the full URL", linked.String())
	}
}

func TestMCPElicit_LinkWithTagsAndControlsRendersLiterally(t *testing.T) {
	hostile := "https://mcp.example.com/a?x=[red]b&y=[:::https://evil.example/]z\tw"
	a := New(nil)
	f := a.openMCPElicitForm(linkRequest(hostile), func(MCPElicitAnswer) {})
	rows := mcpRows(drawPrimitive(t, a.pages, 120, 30))
	shown := "https://mcp.example.com/a?x=[red]b&y=[:::https://evil.example/]z w"
	if slices.Index(rows, shown) < 0 {
		t.Errorf("row %q missing:\n%s", shown, strings.Join(rows, "\n"))
	}
	target := "https://mcp.example.com/a?x=[red%5Db&y=[:::https://evil.example/%5Dz w"
	if raw := f.header.GetText(false); !strings.Contains(raw, "[:::"+target+"]\n") {
		t.Errorf("raw header lacks the link tag with ] encoded:\n%s", raw)
	}
}

func TestMCPElicit_LinkCopyKeyAndDone(t *testing.T) {
	h, out := askElicitLive(t, context.Background(), linkRequest(elicitLinkURL))
	defer h.stop()
	var mu sync.Mutex
	var copied []string
	h.runDraw(func() {
		h.a.input.osc52 = func(seq string) error {
			mu.Lock()
			defer mu.Unlock()
			copied = append(copied, seq)
			return nil
		}
	})
	h.screen.InjectKey(tcell.KeyRune, 'c', tcell.ModNone)
	waitOnLoop(t, h.a, "the URL copy", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(copied) > 0 && h.a.NoticeText() == "Link copied"
	})
	mu.Lock()
	if want := osc52Sequence(elicitLinkURL); len(copied) != 1 || copied[0] != want {
		t.Errorf("osc52 sink = %q, want exactly one %q", copied, want)
	}
	mu.Unlock()
	if !h.a.mcpElicitShown.Load() {
		t.Fatal("c closed the dialog")
	}
	h.a.PressMCPElicitButtonForTest("Done")
	got := elicitResult(t, h.a, out)
	if got.err != nil || got.ans.Action != "accept" || got.ans.Values != nil {
		t.Errorf("answer = %+v, %v; want accept with no values", got.ans, got.err)
	}
	elicitClosed(t, h)
}

func multiSelectRequest() MCPElicitRequest {
	one, three := 1, 3
	return MCPElicitRequest{Server: "docs", Message: "Pick some.", Fields: []MCPElicitField{
		{Name: "untitledMultipleSelectEnum", Title: "Instruments", Kind: "multiselect", Default: []any{"Guitar"}, MinItems: &one, MaxItems: &three,
			Options: []MCPElicitOption{{Value: "Guitar"}, {Value: "Piano"}, {Value: "Violin"}, {Value: "Drums"}, {Value: "Bass"}}},
		{Name: "titledMultipleSelectEnum", Title: "Fish", Kind: "multiselect", Default: []any{"fish-1"}, MinItems: &one, MaxItems: &three,
			Options: []MCPElicitOption{{Value: "fish-1", Title: "Tuna"}, {Value: "fish-2", Title: "Salmon"}, {Value: "fish-3", Title: "Trout"}}},
	}}
}

func pressElicit(a *App, s tcell.SimulationScreen, ev *tcell.EventKey) []string {
	a.pages.InputHandler()(ev, func(p tview.Primitive) { a.app.SetFocus(p) })
	a.pages.Draw(s)
	s.Show()
	return mcpRows(s)
}

func TestMCPElicit_MultiSelectDrawsEveryOptionWithItsDefault(t *testing.T) {
	for _, width := range []int{80, 30} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			a := New(nil)
			a.openMCPElicitForm(multiSelectRequest(), func(MCPElicitAnswer) {})
			s := drawPrimitive(t, a.pages, width, 24)
			rows := mcpRows(s)
			text := strings.Join(rows, "\n")
			for _, want := range []string{"[x] Guitar", "[ ] Piano", "[ ] Violin", "[ ] Drums", "[ ] Bass", "[x] Tuna", "[ ] Salmon", "[ ] Trout"} {
				if slices.Index(rows, want) < 0 {
					t.Errorf("row %q missing:\n%s", want, text)
				}
			}
			for _, label := range []string{"Accept", "Decline", "Cancel"} {
				if !strings.Contains(text, label) {
					t.Errorf("button %q missing:\n%s", label, text)
				}
			}
			cells, _, _ := s.GetContents()
			for i, c := range cells {
				if fg, bg, _ := c.Style.Decompose(); isYellow(fg) || isYellow(bg) {
					t.Fatalf("cell %d is drawn in yellow", i)
				}
			}
		})
	}
}

func TestMCPElicit_MultiSelectKeysAndAnswer(t *testing.T) {
	a := New(nil)
	var got *MCPElicitAnswer
	f := a.openMCPElicitForm(multiSelectRequest(), func(ans MCPElicitAnswer) { got = &ans })
	s := drawPrimitive(t, a.pages, 80, 24)
	key := func(k tcell.Key) []string { return pressElicit(a, s, tcell.NewEventKey(k, 0, tcell.ModNone)) }
	space := func() []string { return pressElicit(a, s, tcell.NewEventKey(tcell.KeyRune, ' ', tcell.ModNone)) }
	if a.app.GetFocus() != f.widgets[0] {
		t.Fatal("the first field does not start focused")
	}
	for range 4 {
		key(tcell.KeyDown)
	}
	if a.app.GetFocus() != f.widgets[0] {
		t.Fatal("Down left the field before its last option")
	}
	key(tcell.KeyDown)
	if a.app.GetFocus() != f.widgets[1] {
		t.Fatal("Down on the last option did not focus the next field")
	}
	key(tcell.KeyUp)
	if a.app.GetFocus() != f.widgets[0] {
		t.Fatal("Up on the first option did not return to the previous field")
	}
	key(tcell.KeyUp)
	if rows := space(); slices.Index(rows, "[x] Drums") < 0 {
		t.Fatalf("Space did not tick Drums:\n%s", strings.Join(rows, "\n"))
	}
	key(tcell.KeyUp)
	key(tcell.KeyUp)
	space()
	key(tcell.KeyDown)
	key(tcell.KeyDown)
	key(tcell.KeyDown)
	space()
	f.accept()
	if got != nil || f.errLine.GetText(true) != "Instruments must have at most 3 chosen" {
		t.Fatalf("four ticked: answer %+v, error %q", got, f.errLine.GetText(true))
	}
	space()
	f.accept()
	want := map[string]any{"untitledMultipleSelectEnum": []string{"Guitar", "Piano", "Drums"}, "titledMultipleSelectEnum": []string{"fish-1"}}
	if got == nil || got.Action != "accept" || !reflect.DeepEqual(got.Values, want) {
		t.Fatalf("answer = %+v, want accept %v", got, want)
	}
}

func TestMCPElicit_MultiSelectCountsAndDefaults(t *testing.T) {
	two := 2
	opts := []MCPElicitOption{{Value: "a", Title: "A"}, {Value: "b", Title: "B"}, {Value: "c", Title: "C"}}
	field := func(def any, required bool, minItems *int) MCPElicitField {
		return MCPElicitField{Name: "pick", Title: "Pick", Kind: "multiselect", Options: opts, Default: def, Required: required, MinItems: minItems}
	}
	if got, errText, _ := acceptElicitStatic(t, field([]any{"b"}, false, &two), ""); got != nil || errText != "Pick must have at least 2 chosen" {
		t.Errorf("one ticked with MinItems 2: answer %+v, error %q", got, errText)
	}
	if got, errText, _ := acceptElicitStatic(t, field(nil, true, nil), ""); got != nil || errText != "Pick is required" {
		t.Errorf("required with nothing ticked: answer %+v, error %q", got, errText)
	}
	if got, errText, _ := acceptElicitStatic(t, field(nil, false, &two), ""); got == nil || errText != "" || len(got.Values) != 0 {
		t.Errorf("optional with nothing ticked: answer %+v, error %q; want accept without the field", got, errText)
	}
	if got, _, _ := acceptElicitStatic(t, field("b", false, nil), ""); got == nil || len(got.Values) != 0 {
		t.Errorf("a default that is not a list: answer %+v; want nothing ticked", got)
	}
	got, errText, _ := acceptElicitStatic(t, field([]any{"z", 3, "c"}, false, nil), "")
	if got == nil || !reflect.DeepEqual(got.Values, map[string]any{"pick": []string{"c"}}) {
		t.Errorf("defaults that are not options: answer %+v, error %q; want only c", got, errText)
	}
}

func TestMCPElicit_MultiSelectLongListShowsAWindow(t *testing.T) {
	var opts []MCPElicitOption
	for i := 1; i <= 9; i++ {
		opts = append(opts, MCPElicitOption{Value: fmt.Sprint(i), Title: fmt.Sprintf("Option%d", i)})
	}
	a := New(nil)
	a.openMCPElicitForm(MCPElicitRequest{Server: "docs", Message: "Pick.", Fields: []MCPElicitField{
		{Name: "pick", Title: "Pick", Kind: "multiselect", Options: opts},
	}}, func(MCPElicitAnswer) {})
	s := drawPrimitive(t, a.pages, 60, 14)
	rows := mcpRows(s)
	shown := slices.DeleteFunc(slices.Clone(rows), func(r string) bool { return !strings.HasPrefix(r, "[ ] Option") })
	if !slices.Equal(shown, []string{"[ ] Option1", "[ ] Option2", "[ ] Option3", "[ ] Option4", "[ ] Option5"}) || slices.Index(rows, "    1 of 9") < 0 {
		t.Fatalf("want Option1-5 and 1 of 9:\n%s", strings.Join(rows, "\n"))
	}
	for range 8 {
		rows = pressElicit(a, s, tcell.NewEventKey(tcell.KeyDown, 0, tcell.ModNone))
	}
	if slices.Index(rows, "[ ] Option9") < 0 || slices.Index(rows, "    9 of 9") < 0 {
		t.Fatalf("after Down 8 times, want Option9 and 9 of 9:\n%s", strings.Join(rows, "\n"))
	}
	cells, width, height := s.GetContents()
	if bottom := []rune(rowText(cells, width, height-1)); strings.Trim(string(bottom[1:width-1]), "─═") != "" {
		t.Fatalf("the bottom border row is broken: %q", string(bottom))
	}
}

func TestMCPElicit_MultiSelectStaysInsideTheScrolledForm(t *testing.T) {
	a := New(nil)
	f := a.openMCPElicitForm(multiSelectRequest(), func(MCPElicitAnswer) {})
	s := drawPrimitive(t, a.pages, 60, 14)
	_, formTop, _, _ := f.form.GetRect()
	cells, width, _ := s.GetContents()
	var above []string
	for r := range formTop {
		above = append(above, rowText(cells, width, r))
	}
	instruments := f.widgets[0].(*mcpElicitMulti)
	for a.app.GetFocus() != f.buttons[2] {
		pressElicit(a, s, tcell.NewEventKey(tcell.KeyTab, 0, tcell.ModNone))
		cells, _, _ = s.GetContents()
		for r, want := range above {
			if got := rowText(cells, width, r); got != want {
				t.Fatalf("row %d above the form changed from %q to %q:\n%s", r, want, got, strings.Join(mcpRows(s), "\n"))
			}
		}
	}
	_, itemTop, _, _ := instruments.GetRect()
	if itemTop >= formTop || itemTop+instruments.GetFieldHeight() <= formTop {
		t.Fatalf("setup: Instruments at row %d is not cut by the form top %d", itemTop, formTop)
	}
	click := func(y int) {
		a.pages.MouseHandler()(tview.MouseLeftClick, tcell.NewEventMouse(2, y, tcell.Button1, 0), func(p tview.Primitive) { a.app.SetFocus(p) })
	}
	before := slices.Clone(instruments.ticked)
	for y := itemTop; y < formTop; y++ {
		click(y)
	}
	if !slices.Equal(instruments.ticked, before) {
		t.Fatalf("a click above the form toggled %v to %v", before, instruments.ticked)
	}
	click(formTop)
	if row := formTop - itemTop; instruments.ticked[row] == before[row] {
		t.Fatalf("a click on the first visible row did not toggle option %d", row)
	}
}
