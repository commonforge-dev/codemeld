package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
	"github.com/rivo/uniseg"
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

type elicitTyping struct {
	t   *testing.T
	a   *App
	f   *mcpElicitForm
	s   tcell.SimulationScreen
	got []MCPElicitAnswer
}

func openElicitTyping(t *testing.T, width, height int, fields ...MCPElicitField) *elicitTyping {
	t.Helper()
	d := &elicitTyping{t: t, a: New(nil)}
	d.f = d.a.openMCPElicitForm(MCPElicitRequest{Server: "docs", Message: "Say more.", Fields: fields}, func(ans MCPElicitAnswer) { d.got = append(d.got, ans) })
	d.s = drawPrimitive(t, d.a.pages, width, height)
	d.checkCursor()
	return d
}

func textFields(defaults ...string) []MCPElicitField {
	fields := make([]MCPElicitField, len(defaults))
	for i, def := range defaults {
		fields[i] = MCPElicitField{Name: fmt.Sprintf("f%d", i), Title: fmt.Sprintf("Label%d", i), Description: fmt.Sprintf("About%d", i), Kind: "string", Default: def}
	}
	return fields
}

func (d *elicitTyping) draw() {
	d.t.Helper()
	d.a.pages.Draw(d.s)
	d.s.Show()
	d.checkCursor()
}

func (d *elicitTyping) press(k tcell.Key, mods ...tcell.ModMask) {
	d.t.Helper()
	mod := tcell.ModNone
	for _, m := range mods {
		mod |= m
	}
	d.a.pages.InputHandler()(tcell.NewEventKey(k, 0, mod), func(p tview.Primitive) { d.a.app.SetFocus(p) })
	d.draw()
}

func (d *elicitTyping) times(n int, k tcell.Key, mods ...tcell.ModMask) {
	d.t.Helper()
	for range n {
		d.press(k, mods...)
	}
}

func (d *elicitTyping) typeText(text string) {
	d.t.Helper()
	for _, r := range text {
		d.a.pages.InputHandler()(tcell.NewEventKey(tcell.KeyRune, r, tcell.ModNone), func(p tview.Primitive) { d.a.app.SetFocus(p) })
		d.draw()
	}
}

func (d *elicitTyping) resize(width, height int) {
	d.t.Helper()
	d.s.SetSize(width, height)
	d.a.pages.SetRect(0, 0, width, height)
	d.draw()
}

func (d *elicitTyping) focused() int {
	for i, w := range d.f.widgets {
		if w.HasFocus() {
			return i
		}
	}
	return -1
}

func (d *elicitTyping) checkCursor() {
	d.t.Helper()
	i := d.focused()
	if i < 0 {
		return
	}
	if _, ok := d.f.widgets[i].(*mcpElicitEditor); !ok {
		return
	}
	cx, cy, visible := d.s.GetCursor()
	within := func(p tview.Primitive) bool {
		x, y, w, h := p.GetRect()
		return cx >= x && cx < x+w && cy >= y && cy < y+h
	}
	if !visible || !within(d.f.widgets[i]) || !within(d.f.form) {
		d.t.Fatalf("field %d: cursor (%d,%d) visible=%v is not inside both the editor and the form:\n%s", i, cx, cy, visible, strings.Join(mcpRows(d.s), "\n"))
	}
	if _, _, _, h := d.f.widgets[i].GetRect(); h > 5 {
		d.t.Fatalf("field %d is %d rows tall, want at most 5", i, h)
	}
}

func (d *elicitTyping) cursor() [2]int {
	x, y, _, _ := d.f.widgets[d.focused()].GetRect()
	cx, cy, _ := d.s.GetCursor()
	return [2]int{cy - y, cx - x - 1}
}

func (d *elicitTyping) rows(i int) []string {
	cells, width, _ := d.s.GetContents()
	x, y, w, h := d.f.widgets[i].GetRect()
	rows := make([]string, h)
	for r := range rows {
		for c := x + 1; c < x+w; {
			cell := string(cells[(y+r)*width+c].Runes)
			rows[r] += cell
			c += max(uniseg.StringWidth(cell), 1)
		}
		rows[r] = strings.TrimRight(rows[r], " ")
	}
	return rows
}

func (d *elicitTyping) want(what string, rows []string, cursor [2]int) {
	d.t.Helper()
	if got := d.rows(d.focused()); !slices.Equal(got, rows) || d.cursor() != cursor {
		d.t.Fatalf("%s: rows %q with the cursor at %v, want %q at %v", what, got, d.cursor(), rows, cursor)
	}
}

func (d *elicitTyping) value(i int) string {
	return d.f.widgets[i].(interface{ GetText() string }).GetText()
}

func TestMCPElicit_LongAnswersWrapWithoutHorizontalScrolling(t *testing.T) {
	for _, c := range []struct {
		name, text string
		rows       []string
		cursor     [2]int
	}{
		{"words", "alpha bet gamma delta", []string{"alpha bet", "gamma", "delta"}, [2]int{2, 5}},
		{"long token", "see abcdefghijklmnopqrstuvwxyz", []string{"see", "abcdefghij", "klmnopqrst", "uvwxyz"}, [2]int{3, 6}},
		{"wide", "a日本語日本語", []string{"a日本語日", "本語"}, [2]int{1, 4}},
		{"combining", strings.Repeat("e\u0301", 12), []string{strings.Repeat("e\u0301", 10), "e\u0301e\u0301"}, [2]int{1, 2}},
		{"hyphenated word that fits a row", "aaaa abc-def", []string{"aaaa", "abc-def"}, [2]int{1, 7}},
		{"URL that fits a row", "go to x.io/a/b", []string{"go to", "x.io/a/b"}, [2]int{1, 8}},
		{"URL too long for a row", "at x.io/a/b/c/d", []string{"at", "x.io/a/b/c", "/d"}, [2]int{2, 2}},
		{"wide text that fits a row", "abcd 日本語日", []string{"abcd", "日本語日"}, [2]int{1, 8}},
		{"wide character at the row end", " abcdefghi日", []string{"", "abcdefghi", "日"}, [2]int{2, 2}},
		{"no-break space", "aaaa 100\u00a0km", []string{"aaaa", "100\u00a0km"}, [2]int{1, 6}},
		{"joined emoji", "abcdefghi👩\u200d👩\u200d👧z", []string{"abcdefghi", "👩\u200d👩\u200d👧z"}, [2]int{1, 3}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := openElicitTyping(t, 13, 24, textFields("")...)
			d.typeText(c.text)
			d.want("typed", c.rows, c.cursor)
			if got := d.value(0); got != c.text {
				t.Errorf("value = %q, want %q", got, c.text)
			}
		})
	}
}

func TestMCPElicit_LongAnswerGrowsToFiveRowsThenScrolls(t *testing.T) {
	d := openElicitTyping(t, 13, 24, textFields("")...)
	_, _, _, before := d.f.form.GetRect()
	lines := []string{"row1xxxxx", "row2xxxxx", "row3xxxxx", "row4xxxxx", "row5xxxxx", "row6xxxxx", "row7xxxxx"}
	for i, line := range lines {
		d.typeText(line)
		top := max(0, i-4)
		d.want(line, lines[top:i+1], [2]int{i - top, 9})
		if _, _, _, h := d.f.form.GetRect(); h-before != min(i, 4) {
			t.Fatalf("the form grew by %d rows after %d lines, want %d", h-before, i+1, min(i, 4))
		}
		if i < len(lines)-1 {
			d.typeText(" ")
		}
	}
	d.times(6, tcell.KeyUp)
	d.want("Up to the first row", lines[:5], [2]int{0, 9})
	d.times(5, tcell.KeyDown)
	d.want("Down past the last shown row", lines[1:6], [2]int{4, 9})
	d.times(5*10+9, tcell.KeyLeft)
	d.want("Left to the first row", lines[:5], [2]int{0, 0})
	d.times(6, tcell.KeyRight, tcell.ModCtrl)
	d.want("words right", lines[1:6], [2]int{4, 8})
	d.times(6, tcell.KeyLeft, tcell.ModCtrl)
	d.want("words left", lines[:5], [2]int{0, 0})
}

func TestMCPElicit_FullLastRowPutsTheCursorOnTheNextRow(t *testing.T) {
	d := openElicitTyping(t, 13, 24, textFields("")...)
	d.typeText("abcdefghij")
	d.want("one full row", []string{"abcdefghij", ""}, [2]int{1, 0})
	d.typeText("klmnopqrst")
	d.want("two full rows", []string{"abcdefghij", "klmnopqrst", ""}, [2]int{2, 0})
	d.press(tcell.KeyUp)
	d.want("Up", []string{"abcdefghij", "klmnopqrst", ""}, [2]int{1, 0})
	d.press(tcell.KeyDown)
	d.want("Down", []string{"abcdefghij", "klmnopqrst", ""}, [2]int{2, 0})
	d.press(tcell.KeyLeft)
	d.want("Left", []string{"abcdefghij", "klmnopqrst", ""}, [2]int{1, 9})
	d.press(tcell.KeyRight)
	d.typeText(strings.Repeat("0123456789", 3))
	d.want("five full rows", []string{"klmnopqrst", "0123456789", "0123456789", "0123456789", ""}, [2]int{4, 0})
}

func TestMCPElicit_InteriorEditsRewrapAroundTheCursor(t *testing.T) {
	d := openElicitTyping(t, 13, 24, textFields("aaaa bbbbbbbb cc")...)
	apart := []string{"aaaa", "bbbbbbbb", "cc"}
	d.want("default", apart, [2]int{2, 2})
	d.press(tcell.KeyUp)
	d.times(2, tcell.KeyLeft)
	d.times(4, tcell.KeyDelete)
	d.want("Delete joins the first two rows", []string{"aaaa bbbb", "cc"}, [2]int{0, 5})
	d.typeText("BBBB")
	d.want("typing splits them again", []string{"aaaa", "BBBBbbbb", "cc"}, [2]int{1, 4})
	d.times(3, tcell.KeyLeft, tcell.ModShift)
	d.press(tcell.KeyBackspace2)
	d.want("deleting a selection joins them", []string{"aaaa", "Bbbbb cc"}, [2]int{1, 1})
	d.times(2, tcell.KeyRight, tcell.ModShift)
	d.typeText("Z")
	d.want("replacing a selection keeps the cursor behind it", []string{"aaaa BZbb", "cc"}, [2]int{0, 7})
	if got := d.value(0); got != "aaaa BZbb cc" {
		t.Errorf("value = %q", got)
	}
	d.press(tcell.KeyDown)
	d.press(tcell.KeyCtrlZ)
	d.want("undo", []string{"aaaa", "Bbbbb cc"}, [2]int{1, 3})
}

func TestMCPElicit_ForwardDeleteLeavesTheCursorInPlace(t *testing.T) {
	for _, key := range []tcell.Key{tcell.KeyCtrlD, tcell.KeyDelete} {
		t.Run(tcell.KeyNames[key], func(t *testing.T) {
			d := openElicitTyping(t, 13, 24, textFields("abcdef")...)
			d.times(4, tcell.KeyLeft)
			d.press(key)
			d.want("after the delete", []string{"abdef"}, [2]int{0, 2})
			d.typeText("X")
			d.want("after typing", []string{"abXdef"}, [2]int{0, 3})
			d.times(2, tcell.KeyCtrlZ)
			d.want("after undo", []string{"abcdef"}, [2]int{0, 2})
			d.press(tcell.KeyCtrlY)
			d.want("after redo", []string{"abdef"}, [2]int{0, 2})
		})
	}
}

func TestMCPElicit_EditsAfterAForwardDeleteInAPastedAnswer(t *testing.T) {
	d := openElicitTyping(t, 13, 24, textFields("one\ntwo\nthree")...)
	d.press(tcell.KeyHome)
	d.press(tcell.KeyCtrlD)
	d.want("Ctrl+D", []string{"one", "two", "hree"}, [2]int{2, 0})
	d.press(tcell.KeyLeft)
	d.want("Left", []string{"one", "two", "hree"}, [2]int{1, 3})
	d.press(tcell.KeyRight)
	d.press(tcell.KeyCtrlD)
	d.press(tcell.KeyBackspace2)
	d.want("Backspace", []string{"one", "tworee"}, [2]int{1, 3})
}

func TestMCPElicit_SelectionsAcrossRows(t *testing.T) {
	d := openElicitTyping(t, 13, 24, textFields("aaaa abc-def gg")...)
	rows := []string{"aaaa", "abc-def gg"}
	d.press(tcell.KeyLeft)
	d.want("Left", append(slices.Clone(rows), ""), [2]int{1, 9})
	d.press(tcell.KeyUp, tcell.ModShift)
	d.press(tcell.KeyLeft, tcell.ModShift)
	d.want("Shift+Up then Shift+Left", append(slices.Clone(rows), ""), [2]int{0, 3})
	d.typeText("Z")
	d.want("replacing it", []string{"aaaZg"}, [2]int{0, 4})

	d = openElicitTyping(t, 13, 24, textFields("aaaa abc-def g")...)
	x, y, _, _ := d.f.widgets[0].GetRect()
	mouse := func(action tview.MouseAction, col, row int) {
		d.a.pages.MouseHandler()(action, tcell.NewEventMouse(x+1+col, y+row, tcell.Button1, 0), func(p tview.Primitive) { d.a.app.SetFocus(p) })
	}
	mouse(tview.MouseLeftDown, 4, 1)
	d.draw()
	d.want("click", []string{"aaaa", "abc-def g"}, [2]int{1, 4})
	mouse(tview.MouseMove, 2, 0)
	mouse(tview.MouseLeftUp, 2, 0)
	d.draw()
	d.want("drag up", []string{"aaaa", "abc-def g"}, [2]int{0, 2})
	d.press(tcell.KeyDelete)
	d.want("deleting the dragged text", []string{"aadef g"}, [2]int{0, 2})
}

func (d *elicitTyping) selected() string {
	cells, width, _ := d.s.GetContents()
	x, y, w, h := d.f.widgets[d.focused()].GetRect()
	var got strings.Builder
	for r := range h {
		if r > 0 {
			got.WriteByte('|')
		}
		for c := x + 1; c < x+w; {
			cell := cells[(y+r)*width+c]
			if _, _, attrs := cell.Style.Decompose(); attrs&tcell.AttrReverse != 0 {
				got.WriteString(string(cell.Runes))
			}
			c += max(uniseg.StringWidth(string(cell.Runes)), 1)
		}
	}
	return got.String()
}

func (d *elicitTyping) wantSelected(what, want string) {
	d.t.Helper()
	if got := d.selected(); got != want {
		d.t.Fatalf("%s: %q is drawn as selected, want %q", what, got, want)
	}
}

func TestMCPElicit_SelectedTextIsDrawnApart(t *testing.T) {
	d := openElicitTyping(t, 13, 24, textFields("aaaa 日本語e\u0301 g")...)
	d.wantSelected("no selection", "|")
	d.times(4, tcell.KeyLeft, tcell.ModShift)
	d.wantSelected("Shift+Left", "|語e\u0301 g")
	d.press(tcell.KeyHome, tcell.ModShift)
	d.wantSelected("Shift+Home", "aaaa |日本語e\u0301 g")
	d.press(tcell.KeyLeft)
	d.wantSelected("Left", "|")
	d.press(tcell.KeyEnd)
	d.times(3, tcell.KeyLeft, tcell.ModShift)
	d.typeText("Z")
	d.wantSelected("replacing it", "|")
	if got := d.value(0); got != "aaaa 日本語Z" {
		t.Errorf("value = %q", got)
	}

	d = openElicitTyping(t, 13, 24, textFields("a\tb\ncc")...)
	d.press(tcell.KeyUp, tcell.ModShift)
	d.press(tcell.KeyHome, tcell.ModShift)
	d.wantSelected("tab and line break", "a    b|cc")

	d = openElicitTyping(t, 13, 24, textFields("aaaa abc-def g")...)
	x, y, _, _ := d.f.widgets[0].GetRect()
	mouse := func(action tview.MouseAction, col, row int) {
		d.a.pages.MouseHandler()(action, tcell.NewEventMouse(x+1+col, y+row, tcell.Button1, 0), func(p tview.Primitive) { d.a.app.SetFocus(p) })
		d.draw()
	}
	mouse(tview.MouseLeftDown, 2, 0)
	mouse(tview.MouseMove, 4, 1)
	d.wantSelected("drag down", "aa |abc-")
	mouse(tview.MouseMove, 1, 0)
	mouse(tview.MouseLeftUp, 1, 0)
	d.wantSelected("drag back up", "a|")
	d.typeText("Z")
	d.wantSelected("replacing the dragged text", "|")
	if got := d.value(0); got != "aZaa abc-def g" {
		t.Errorf("value = %q", got)
	}
}

func TestMCPElicit_HomeAndEndMoveWithinTheTextLine(t *testing.T) {
	for _, keys := range [][2]tcell.Key{{tcell.KeyHome, tcell.KeyEnd}, {tcell.KeyCtrlA, tcell.KeyCtrlE}} {
		home, end := keys[0], keys[1]
		t.Run(tcell.KeyNames[home], func(t *testing.T) {
			d := openElicitTyping(t, 13, 24, textFields("alpha bet gamma delta")...)
			d.press(home)
			d.want("start", []string{"alpha bet", "gamma", "delta"}, [2]int{0, 0})
			d.typeText("X")
			d.press(end)
			d.want("end", []string{"Xalpha", "bet gamma", "delta"}, [2]int{2, 5})
			d.typeText("Y")
			if got := d.value(0); got != "Xalpha bet gamma deltaY" {
				t.Errorf("value = %q", got)
			}

			d = openElicitTyping(t, 13, 24, textFields("")...)
			d.a.pages.PasteHandler()("one\nalpha bet gamma\nend", func(p tview.Primitive) { d.a.app.SetFocus(p) })
			d.draw()
			rows := []string{"one", "alpha bet", "gamma", "end"}
			d.press(tcell.KeyUp)
			d.press(home)
			d.want("start of the middle line", rows, [2]int{1, 0})
			d.press(home)
			d.want("start again", rows, [2]int{1, 0})
			d.press(end)
			d.want("end of the middle line", rows, [2]int{2, 5})
			d.press(end)
			d.want("end again", rows, [2]int{2, 5})
			d.press(home, tcell.ModShift)
			d.want("Shift to the start", rows, [2]int{1, 0})
			d.wantSelected("Shift to the start", "|alpha bet |gamma|")
			d.press(end, tcell.ModShift)
			d.wantSelected("Shift back to the end", "|||")
			d.press(home)
			d.press(end, tcell.ModShift)
			d.wantSelected("Shift to the end", "|alpha bet |gamma|")
			d.typeText("Z")
			if got := d.value(0); got != "one\nZ\nend" {
				t.Errorf("value = %q", got)
			}
		})
	}
}

func TestMCPElicit_DeletingToTheLineEndKeepsTheCursorInItsLine(t *testing.T) {
	for _, c := range []struct {
		name   string
		extend tcell.Key
		row    string
		cursor [2]int
	}{
		{"no selection", 0, "aaaa bb", [2]int{0, 7}},
		{"selected backward", tcell.KeyLeft, "aaaa b", [2]int{0, 6}},
		{"selected forward", tcell.KeyRight, "aaaa bbb", [2]int{0, 8}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := openElicitTyping(t, 13, 24, textFields("aaaa bbbbbbbb\ncc")...)
			d.press(tcell.KeyUp)
			d.want("Up", []string{"aaaa", "bbbbbbbb", "cc"}, [2]int{1, 2})
			if c.extend != 0 {
				d.press(c.extend, tcell.ModShift)
			}
			d.press(tcell.KeyCtrlK)
			d.want("Ctrl+K", []string{c.row, "cc"}, c.cursor)
		})
	}
}

func TestMCPElicit_AnswerShrinksAsTextIsDeleted(t *testing.T) {
	lines := []string{"row1xxxxx", "row2xxxxx", "row3xxxxx", "row4xxxxx", "row5xxxxx", "row6xxxxx", "row7xxxxx"}
	d := openElicitTyping(t, 13, 24, textFields(strings.Join(lines, " "))...)
	for left := len(lines); left > 1; left-- {
		d.want(fmt.Sprintf("%d rows", left), lines[max(0, left-5):left], [2]int{min(left, 5) - 1, 9})
		d.times(10, tcell.KeyBackspace2)
	}
	d.want("one row", lines[:1], [2]int{0, 9})
	d.press(tcell.KeyCtrlU)
	d.want("empty", []string{""}, [2]int{0, 0})
}

func numberedWords(n int) string {
	words := make([]string, n)
	for i := range words {
		words[i] = fmt.Sprintf("word%02d", i)
	}
	return strings.Join(words, " ")
}

func (d *elicitTyping) underCursor(n int) string {
	pos := d.cursor()
	return string([]rune(d.rows(d.focused())[pos[0]])[pos[1]:][:n])
}

func TestMCPElicit_ResizeRewrapsAndKeepsTheCursorOnItsWord(t *testing.T) {
	d := openElicitTyping(t, 40, 24, textFields(numberedWords(20))...)
	d.times(6*7-1, tcell.KeyLeft)
	for _, c := range []struct{ width, height, rows int }{
		{40, 24, 4}, {17, 24, 5}, {11, 24, 5}, {60, 24, 3}, {60, 8, 3}, {13, 8, 3}, {13, 7, 2}, {13, 5, 1}, {13, 24, 5}, {200, 24, 1}, {11, 6, 2}, {60, 24, 3},
	} {
		d.resize(c.width, c.height)
		if got := d.underCursor(6); got != "word14" {
			t.Errorf("%dx%d: the cursor is on %q, want word14:\n%s", c.width, c.height, got, strings.Join(mcpRows(d.s), "\n"))
		}
		if rows := d.rows(0); len(rows) != c.rows {
			t.Errorf("%dx%d: %d rows, want %d: %q", c.width, c.height, len(rows), c.rows, rows)
		}
	}
}

func TestMCPElicit_ReturningToAScrolledAnswerShowsItsCursor(t *testing.T) {
	d := openElicitTyping(t, 13, 40, textFields(numberedWords(9), numberedWords(9))...)
	d.times(8, tcell.KeyUp)
	shown := []string{"word00", "word01", "word02", "word03", "word04"}
	d.want("Up to the start", shown, [2]int{0, 6})
	d.press(tcell.KeyTab)
	if d.focused() != 1 {
		t.Fatalf("Tab focused field %d", d.focused())
	}
	d.want("second answer", []string{"word04", "word05", "word06", "word07", "word08"}, [2]int{4, 6})
	x, y, _, _ := d.f.widgets[0].GetRect()
	for range 4 {
		d.a.pages.MouseHandler()(tview.MouseScrollDown, tcell.NewEventMouse(x+2, y, tcell.WheelDown, 0), func(p tview.Primitive) { d.a.app.SetFocus(p) })
	}
	d.draw()
	if rows := d.rows(0); rows[0] != "word04" {
		t.Fatalf("setup: the wheel left %q shown", rows)
	}
	d.press(tcell.KeyBacktab)
	if d.focused() != 0 {
		t.Fatalf("Shift+Tab focused field %d", d.focused())
	}
	d.want("back on the first answer", shown, [2]int{0, 6})
}

func TestMCPElicit_LongAnswersShareAShortForm(t *testing.T) {
	one := 1.0
	fields := append(textFields(numberedWords(9), numberedWords(9)),
		MCPElicitField{Name: "count", Title: "Count", Kind: "integer", Min: &one},
		MCPElicitField{Name: "sure", Title: "Sure", Kind: "boolean"},
		MCPElicitField{Name: "pick", Title: "Pick", Kind: "enum", Options: []MCPElicitOption{{Value: "a"}, {Value: "b"}}})
	for _, c := range []struct{ height, rows int }{{14, 5}, {9, 3}, {5, 1}} {
		t.Run(fmt.Sprint(c.height), func(t *testing.T) {
			d := openElicitTyping(t, 13, c.height, fields...)
			var stops []tview.Primitive
			for _, w := range d.f.widgets {
				stops = append(stops, w)
			}
			for _, b := range d.f.buttons {
				stops = append(stops, b)
			}
			visible := func(p tview.Primitive) {
				t.Helper()
				_, y, _, h := p.GetRect()
				_, top, _, room := d.f.form.GetRect()
				if !p.HasFocus() || y < top || y+h > top+room {
					t.Fatalf("rows %d-%d are not focused inside form rows %d-%d:\n%s", y, y+h-1, top, top+room-1, strings.Join(mcpRows(d.s), "\n"))
				}
			}
			for i, p := range stops {
				visible(p)
				if i < 2 {
					if got := d.rows(i); len(got) != c.rows || got[c.rows-1] != "word08" {
						t.Fatalf("answer %d shows %q, want %d rows ending in word08", i, got, c.rows)
					}
					d.typeText(" and more")
					d.times(9, tcell.KeyBackspace2)
				}
				d.press(tcell.KeyTab)
			}
			visible(stops[0])
			for _, p := range slices.Backward(stops) {
				d.press(tcell.KeyBacktab)
				visible(p)
			}
		})
	}
}

func TestMCPElicit_EnterLeavesTheAnswerAndArrowsStayInIt(t *testing.T) {
	d := openElicitTyping(t, 13, 24, textFields("first second third", "")...)
	d.times(4, tcell.KeyUp)
	d.want("Up at the top", []string{"first", "second", "third"}, [2]int{0, 0})
	d.times(6, tcell.KeyDown)
	d.want("Down at the bottom", []string{"first", "second", "third"}, [2]int{2, 5})
	d.press(tcell.KeyEnter)
	if d.focused() != 1 || len(d.got) != 0 {
		t.Fatalf("Enter focused field %d and answered %v", d.focused(), d.got)
	}
	d.press(tcell.KeyDown)
	d.press(tcell.KeyUp)
	if d.focused() != 1 {
		t.Fatalf("arrows in an empty answer focused field %d", d.focused())
	}
	d.press(tcell.KeyEnter)
	if !d.f.buttons[0].HasFocus() || len(d.got) != 0 {
		t.Fatalf("Enter in the last field answered %v, or did not focus Accept", d.got)
	}
	if got := []string{d.value(0), d.value(1)}; !slices.Equal(got, []string{"first second third", ""}) {
		t.Errorf("values = %q", got)
	}
}

func TestMCPElicit_LongAnswersReturnExactStrings(t *testing.T) {
	ten, forty := 10, 40
	typed := "  two  spaces, then a word that wraps   and trails  "
	def := " kept   exactly as the server sent it, over several rows  "
	req := MCPElicitRequest{Server: "docs", Message: "Say more.", Fields: []MCPElicitField{
		{Name: "typed", Title: "Typed", Kind: "string", Required: true, MinLength: &ten},
		{Name: "default", Title: "Default", Kind: "string", Default: def},
		{Name: "limited", Title: "Limited", Kind: "string", MaxLength: &forty},
		{Name: "blank", Title: "Blank", Kind: "string"},
	}}
	h, out := askElicitLive(t, context.Background(), req)
	defer h.stop()
	h.screen.SetSize(23, 30)
	keys := func(text string) {
		for _, r := range text {
			h.screen.InjectKey(tcell.KeyRune, r, tcell.ModNone)
		}
	}
	accept := func(want string) {
		t.Helper()
		h.a.PressMCPElicitButtonForTest("Accept")
		if got := h.a.MCPElicitTextForTest(); !strings.HasSuffix(got, "\n"+want) {
			t.Fatalf("Accept showed %q, want %q", got, want)
		}
	}
	filled := func(i int, want string) {
		t.Helper()
		waitOnLoop(t, h.a, "typing in field "+fmt.Sprint(i), func() bool {
			return h.a.mcpElicit.widgets[i].(interface{ GetText() string }).GetText() == want
		})
	}
	accept("Typed is required")
	keys(typed[:5])
	filled(0, typed[:5])
	accept("Typed must be at least 10 characters")
	keys(typed[5:])
	filled(0, typed)
	liveKeys(h, tcell.KeyEnter, tcell.KeyEnter)
	keys(strings.Repeat("a b ", 11))
	filled(2, strings.Repeat("a b ", 11))
	accept("Limited must be at most 40 characters")
	liveKeys(h, tcell.KeyBackspace2, tcell.KeyBackspace2, tcell.KeyBackspace2, tcell.KeyBackspace2)
	filled(2, strings.Repeat("a b ", 10))
	liveKeys(h, tcell.KeyEnter, tcell.KeyEnter, tcell.KeyEnter)
	got := elicitResult(t, h.a, out)
	want := map[string]any{"typed": typed, "default": def, "limited": strings.Repeat("a b ", 10)}
	if got.err != nil || got.ans.Action != "accept" || !reflect.DeepEqual(got.ans.Values, want) {
		t.Errorf("answer = %+v, %v; want accept %q", got.ans, got.err, want)
	}
}

func TestMCPElicit_LongAnswerEditsLikeASingleRowField(t *testing.T) {
	type edit struct {
		key  tcell.Key
		r    rune
		mods tcell.ModMask
	}
	edits := []edit{
		{tcell.KeyRune, 'a', 0}, {tcell.KeyRune, 'b', 0}, {tcell.KeyRune, ' ', 0}, {tcell.KeyRune, '-', 0}, {tcell.KeyRune, '語', 0},
		{tcell.KeyLeft, 0, 0}, {tcell.KeyRight, 0, 0}, {tcell.KeyLeft, 0, tcell.ModCtrl}, {tcell.KeyRight, 0, tcell.ModCtrl},
		{tcell.KeyLeft, 0, tcell.ModShift}, {tcell.KeyRight, 0, tcell.ModShift}, {tcell.KeyLeft, 0, tcell.ModShift | tcell.ModCtrl},
		{tcell.KeyBackspace2, 0, 0}, {tcell.KeyBackspace2, 0, tcell.ModAlt}, {tcell.KeyDelete, 0, 0},
		{tcell.KeyCtrlW, 0, 0}, {tcell.KeyCtrlK, 0, 0}, {tcell.KeyCtrlU, 0, 0}, {tcell.KeyCtrlX, 0, 0},
		{tcell.KeyCtrlD, 0, 0}, {tcell.KeyCtrlZ, 0, 0}, {tcell.KeyCtrlY, 0, 0},
		{tcell.KeyHome, 0, 0}, {tcell.KeyEnd, 0, 0}, {tcell.KeyCtrlA, 0, 0}, {tcell.KeyCtrlE, 0, 0},
		{tcell.KeyHome, 0, tcell.ModShift}, {tcell.KeyEnd, 0, tcell.ModShift},
	}
	pastes := []string{"some pasted words of text ", "averyveryverylongtoken", "x", "one\ntwo words here\n"}
	rng := rand.New(rand.NewPCG(1, 2))
	for run := range 24 {
		d := openElicitTyping(t, 13+run%9, 24, textFields(numberedWords(run%8))...)
		single := tview.NewInputField().SetText(numberedWords(run % 8))
		screen := drawPrimitive(t, single, 80, 1)
		single.Focus(func(tview.Primitive) {})
		ignore := func(tview.Primitive) {}
		var history []string
		for range 80 {
			if n := rng.IntN(len(edits) + 4); n < len(edits) {
				e := edits[n]
				ev := tcell.NewEventKey(e.key, e.r, e.mods)
				history = append(history, ev.Name())
				d.a.pages.InputHandler()(ev, ignore)
				single.InputHandler()(ev, ignore)
			} else {
				text := pastes[rng.IntN(len(pastes))]
				history = append(history, "paste "+text)
				d.a.pages.PasteHandler()(text, ignore)
				single.PasteHandler()(text, ignore)
			}
			d.draw()
			single.Draw(screen)
			if got, want := d.value(0), single.GetText(); got != want {
				t.Fatalf("run %d: after %q the answer is %q, want %q as in a single-row field", run, history, got, want)
			}
		}
	}
}
