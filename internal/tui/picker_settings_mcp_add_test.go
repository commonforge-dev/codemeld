package tui

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

type mcpCheckCall struct {
	step     string
	withName bool
	draft    MCPServerDraft
}

type fakeMCPAdd struct {
	a      *App
	checks []mcpCheckCall
	added  []MCPServerDraft
	refuse func(MCPServerDraft, bool) string
	view   MCPPageView
	fail   string
	state  string
}

func (f *fakeMCPAdd) check(d MCPServerDraft, withName bool) string {
	f.checks = append(f.checks, mcpCheckCall{step: f.a.settingsPicker.mcp.add.step, withName: withName, draft: d})
	if f.refuse != nil {
		return f.refuse(d, withName)
	}
	return ""
}

func (f *fakeMCPAdd) add(d MCPServerDraft) string {
	f.added = append(f.added, d)
	if f.fail != "" {
		f.view.Rows = append(f.view.Rows, MCPServerRow{Name: d.Name, ID: d.Name, Source: "settings.yaml", Target: "t", Remote: d.URL != "", State: "not approved"})
		return f.fail
	}
	state := "connecting"
	if f.state != "" {
		state = f.state
	}
	f.view.Rows = append(f.view.Rows, MCPServerRow{Name: d.Name, ID: d.Name, Source: "settings.yaml", Target: "t", Remote: d.URL != "", State: state})
	return d.Name + " added"
}

func openMCPAddPage(t *testing.T, view MCPPageView) (*App, *fakeMCPAdd) {
	t.Helper()
	a := New(nil)
	f := &fakeMCPAdd{a: a, view: view}
	deps := mcpTestDeps(a, func() MCPPageView { return f.view }, false)
	deps.MCP.Check, deps.MCP.Add = f.check, f.add
	openSettingsForMCP(t, a, deps)
	if !a.OpenMCPRowForTest() {
		t.Fatal("MCP page did not open")
	}
	return a, f
}

func mcpAddView() MCPPageView {
	v := twoMCPRows()
	v.SharedFile, v.LocalFile = "/p/.codemeld/settings.yaml", "/p/.codemeld/settings.local.yaml"
	return v
}

func mcpAddKey(a *App, key tcell.Key) {
	sendFocusedKey(a, tcell.NewEventKey(key, 0, tcell.ModNone))
}

func mcpAddRune(a *App, r rune) {
	sendFocusedKey(a, tcell.NewEventKey(tcell.KeyRune, r, tcell.ModNone))
}

func mcpAddStep(a *App) string {
	if fl := a.settingsPicker.mcp.add; fl != nil {
		return fl.step
	}
	return ""
}

func pickMCPAddChoice(a *App, i int) {
	a.settingsPicker.mcp.add.choices.SetCurrentItem(i)
	mcpAddKey(a, tcell.KeyEnter)
}

func enterMCPAddLine(a *App, text string) {
	a.settingsPicker.mcp.add.field.SetText(text)
	mcpAddKey(a, tcell.KeyEnter)
}

func fillMCPAddForm(a *App, name string, local bool, target, env string) {
	fl := a.settingsPicker.mcp.add
	fl.name.SetText(name)
	if local {
		fl.kind.SetCurrentOption(1)
		fl.command.SetText(target)
		fl.env.SetText(env, false)
		return
	}
	fl.kind.SetCurrentOption(0)
	fl.url.SetText(target)
}

func pressMCPAddNext(a *App) {
	a.app.SetFocus(a.settingsPicker.mcp.add.next)
	mcpAddKey(a, tcell.KeyEnter)
}

func mcpAddLabels(a *App) []string {
	form := a.settingsPicker.mcp.add.form
	var labels []string
	for i := range form.GetFormItemCount() {
		if label := form.GetFormItem(i).GetLabel(); label != "" {
			labels = append(labels, label)
		}
	}
	return labels
}

func mcpDraftEqual(a, b MCPServerDraft) bool {
	return a.Local == b.Local && a.Name == b.Name && a.URL == b.URL && a.Command == b.Command &&
		slices.Equal(a.Args, b.Args) && slices.Equal(a.EnvLines, b.EnvLines) && slices.Equal(a.Modes, b.Modes) &&
		a.Token == b.Token && a.TokenEnv == b.TokenEnv && a.BrowserSignIn == b.BrowserSignIn
}

func TestMCPAdd_OneFormNameFirst(t *testing.T) {
	a, f := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	fl := a.settingsPicker.mcp.add
	if mcpAddStep(a) != "form" || !fl.name.HasFocus() {
		t.Fatalf("step %q, name focused %v; want the form with the name field focused", mcpAddStep(a), fl.name.HasFocus())
	}
	if got, want := mcpAddLabels(a), []string{"name", "type", "URL", "modes", "save to"}; !slices.Equal(got, want) {
		t.Fatalf("remote form labels = %q, want %q", got, want)
	}
	fl.kind.SetCurrentOption(1)
	if got, want := mcpAddLabels(a), []string{"name", "type", "command line", "modes", "save to"}; !slices.Equal(got, want) {
		t.Fatalf("local form labels = %q, want %q", got, want)
	}
	s := drawPrimitive(t, a.pages, 120, 40)
	cells, width, _ := s.GetContents()
	prev := -1
	for _, label := range []string{"name", "type", "command line", "environment, NAME=value per line", "modes", "save to"} {
		r, _ := findCell(t, s, label)
		if r <= prev {
			t.Fatalf("label %q on row %d, not below the previous label (row %d):\n%s", label, r, prev, overlayText(s))
		}
		prev = r
	}
	if r, _ := findCell(t, s, "save to"); !strings.Contains(rowText(cells, width, r), "just you (settings.local.yaml)") {
		t.Fatalf("save to row = %q, want just you selected", rowText(cells, width, r))
	}
	fillMCPAddForm(a, "everything", true, "npx -y @modelcontextprotocol/server-everything", "")
	pressMCPAddNext(a)
	if mcpAddStep(a) != "summary" {
		t.Fatalf("step after Next = %q, want summary", mcpAddStep(a))
	}
	if len(f.checks) != 1 || f.checks[0].step != "form" || !f.checks[0].withName {
		t.Fatalf("Check calls = %+v, want one withName check from the form", f.checks)
	}
	mcpAddKey(a, tcell.KeyEnter)
	want := MCPServerDraft{Local: true, Name: "everything", Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-everything"}, Modes: []string{"build"}}
	if len(f.added) != 1 || !mcpDraftEqual(f.added[0], want) {
		t.Fatalf("Add calls = %+v, want %+v", f.added, want)
	}
}

func TestMCPAdd_RemoteGoesThroughCredential(t *testing.T) {
	a, f := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	fillMCPAddForm(a, "docs2", false, "https://mcp.example.com/mcp", "")
	a.settingsPicker.mcp.add.saveTo.SetCurrentOption(1)
	pressMCPAddNext(a)
	if mcpAddStep(a) != "credential" {
		t.Fatalf("step after Next = %q, want credential", mcpAddStep(a))
	}
	pickMCPAddChoice(a, 0)
	if mcpAddStep(a) != "summary" {
		t.Fatalf("step after the credential = %q, want summary", mcpAddStep(a))
	}
	if screen := mcpAddScreen(t, a); !strings.Contains(screen, "file: /p/.codemeld/settings.yaml") {
		t.Fatalf("summary does not name the team file:\n%s", screen)
	}
	mcpAddKey(a, tcell.KeyEnter)
	want := MCPServerDraft{Name: "docs2", URL: "https://mcp.example.com/mcp", Modes: []string{"build"}}
	if len(f.added) != 1 || !mcpDraftEqual(f.added[0], want) {
		t.Fatalf("Add calls = %+v, want %+v", f.added, want)
	}
	pg := a.settingsPicker.mcp
	if pg.add != nil || a.pages.HasPage(settingsMCPAddPage) || a.app.GetFocus() != pg.list {
		t.Fatal("confirming left the add flow open")
	}
	if a.NoticeText() != "docs2 added" || pg.list.GetCurrentItem() != 2 {
		t.Fatalf("after add: notice %q, cursor %d; want the Add notice and the new row highlighted", a.NoticeText(), pg.list.GetCurrentItem())
	}
	if lines := mcpPageLines(a); !strings.HasPrefix(lines[3], "docs2   ") {
		t.Fatalf("page was not re-read after the add: %q", lines)
	}
}

func TestMCPAdd_BrowserSignInChoices(t *testing.T) {
	a, _ := openMCPCredentialStep(t, "https://mcp.example.com/mcp", nil)
	want := []string{"no credential", "browser sign-in", "token", "token from environment variable"}
	if got := mcpAddChoiceTexts(a); !slices.Equal(got, want) {
		t.Fatalf("credential choices = %q, want %q", got, want)
	}
	if screen := mcpAddScreen(t, a); !strings.Contains(screen, "browser sign-in") {
		t.Fatalf("credential step not drawn:\n%s", screen)
	}

	existing := func(string) (string, string, bool) { return "https://a.example.com", "", true }
	b, _ := openMCPCredentialStep(t, "https://a.example.com/mcp", existing)
	const reason = "a token for https://a.example.com is stored in global settings; codemeld uses it, so browser sign-in does not apply"
	for _, view := range []string{"keep or replace", "replace"} {
		if got := mcpAddChoiceTexts(b); slices.Contains(got, "browser sign-in") {
			t.Fatalf("%s view offers browser sign-in: %q", view, got)
		}
		if screen := strings.Join(strings.Fields(mcpAddScreen(t, b)), " "); !strings.Contains(screen, reason) {
			t.Fatalf("%s view missing the reason %q:\n%s", view, reason, screen)
		}
		pickMCPAddChoice(b, 1)
	}
}

func TestMCPAdd_BrowserSignInStartsAfterTheWrites(t *testing.T) {
	type call struct {
		name  string
		added int
	}
	for _, tc := range []struct {
		name, fail string
	}{
		{"writes succeed", ""},
		{"approval write fails", "docs2 was added to /p/.codemeld/settings.yaml, but the approval was not saved to /h/approved-mcp-servers.yaml: permission denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, f := openMCPCredentialStep(t, "https://mcp.example.com/mcp", nil)
			f.fail = tc.fail
			calls := make(chan call, 1)
			a.settingsPicker.deps.MCP.SignIn = func(ctx context.Context, name string, _ func(MCPSignInPrompt), _ func() bool) error {
				calls <- call{name, len(f.added)}
				<-ctx.Done()
				return ctx.Err()
			}
			pickMCPAddChoice(a, 1)
			screen := finishMCPAddToSummary(t, a)
			for _, line := range []string{"credential: none", "sign-in: browser, starts after the server is added"} {
				if !strings.Contains(screen, line) {
					t.Fatalf("summary missing %q:\n%s", line, screen)
				}
			}
			mcpAddKey(a, tcell.KeyEnter)
			want := MCPServerDraft{Local: true, Name: "docs2", URL: "https://mcp.example.com/mcp", Modes: []string{"build"}, BrowserSignIn: true}
			if len(f.added) != 1 || !mcpDraftEqual(f.added[0], want) {
				t.Fatalf("Add calls = %+v, want %+v", f.added, want)
			}
			if tc.fail != "" {
				if a.NoticeText() != tc.fail || a.settingsPicker.mcp.signIn != nil || a.pages.HasPage(settingsMCPSignInPage) {
					t.Fatalf("failed write: notice %q, sign-in screen %q; want the failure reported and no sign-in", a.NoticeText(), a.MCPSignInTextForTest())
				}
				return
			}
			defer a.HandleEsc()
			if text := a.MCPSignInTextForTest(); !strings.HasPrefix(text, "Starting sign-in to docs2") || !a.pages.HasPage(settingsMCPSignInPage) {
				t.Fatalf("sign-in screen after confirming = %q", text)
			}
			select {
			case got := <-calls:
				if got != (call{"docs2", 1}) {
					t.Fatalf("SignIn call = %+v, want docs2 after the one Add call", got)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("SignIn was not called")
			}
		})
	}
}

func TestMCPAdd_BrowserSignInUsesIDAndShowsName(t *testing.T) {
	a, f := openMCPAddPage(t, mcpAddView())
	ids, release := make(chan string, 1), make(chan struct{})
	pp := a.settingsPicker
	pp.deps.MCP.Add = func(MCPServerDraft) string {
		f.view.Rows = []MCPServerRow{
			{Name: "docs", ID: "d1", Source: "settings.yaml", Target: "https://docs.example.com", Remote: true, Modes: []string{"build"}, State: "connecting"},
			{Name: "wiki", ID: "w1", Source: "settings.yaml", Target: "https://wiki.example.com", Remote: true, Modes: []string{"build"}, State: "connecting"},
		}
		return "added"
	}
	pp.deps.MCP.SignIn = func(_ context.Context, id string, _ func(MCPSignInPrompt), _ func() bool) error {
		ids <- id
		<-release
		return nil
	}
	mcpAddRune(a, 'a')
	fillMCPAddForm(a, "d1", false, "https://docs.example.com", "")
	pressMCPAddNext(a)
	pickMCPAddChoice(a, 1)
	finishMCPAddToSummary(t, a)
	h := newAppHarnessFor(t, a, 120, 40)
	t.Cleanup(h.stop)
	var text string
	h.runDraw(func() {
		mcpAddKey(a, tcell.KeyEnter)
		text = a.MCPSignInTextForTest()
	})
	if !strings.Contains(text, "docs") || strings.Contains(text, "d1") {
		t.Errorf("sign-in screen = %q, want the name docs and not the id d1", text)
	}
	select {
	case id := <-ids:
		if id != "d1" {
			t.Fatalf("SignIn got %q, want the id d1", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SignIn was not called")
	}
	pg := pp.mcp
	h.runDraw(func() { pg.list.SetCurrentItem(1) })
	close(release)
	waitOnLoop(t, a, "sign-in screen closes", func() bool { return pg.signIn == nil })
	var highlighted string
	h.runDraw(func() { highlighted = pg.view.Rows[pg.list.GetCurrentItem()].Name })
	if highlighted != "docs" {
		t.Errorf("highlighted row = %q, want docs", highlighted)
	}
}

func TestMCPAdd_BrowserSignInSkippedWhenAlreadyConnected(t *testing.T) {
	a, f := openMCPCredentialStep(t, "https://mcp.example.com/mcp", nil)
	f.state = "connected"
	called := false
	a.settingsPicker.deps.MCP.SignIn = func(context.Context, string, func(MCPSignInPrompt), func() bool) error {
		called = true
		return nil
	}
	pickMCPAddChoice(a, 1)
	finishMCPAddToSummary(t, a)
	mcpAddKey(a, tcell.KeyEnter)
	if len(f.added) != 1 || !f.added[0].BrowserSignIn {
		t.Fatalf("Add calls = %+v, want one with browser sign-in chosen", f.added)
	}
	if a.settingsPicker.mcp.signIn != nil || a.pages.HasPage(settingsMCPSignInPage) || called {
		t.Fatalf("sign-in screen %q, SignIn called %v; want neither for a server already connected", a.MCPSignInTextForTest(), called)
	}
	if a.NoticeText() != "docs2 added" {
		t.Fatalf("notice = %q, want docs2 added", a.NoticeText())
	}
}

func TestSplitMCPCommandLine(t *testing.T) {
	for _, tc := range []struct {
		line    string
		want    []string
		problem string
	}{
		{"npx -y @modelcontextprotocol/server-everything", []string{"npx", "-y", "@modelcontextprotocol/server-everything"}, ""},
		{"  npx \t  -y\t\t@m/s  ", []string{"npx", "-y", "@m/s"}, ""},
		{`srv "a b" 'a b'`, []string{"srv", "a b", "a b"}, ""},
		{`srv "say \"hi\""`, []string{"srv", `say "hi"`}, ""},
		{`srv "a\\b" "a\nb" a\b`, []string{"srv", `a\b`, `a\nb`, `a\b`}, ""},
		{`srv "" x`, []string{"srv", "", "x"}, ""},
		{`srv pre"mid dle"post`, []string{"srv", "premid dlepost"}, ""},
		{`srv "open`, nil, "unmatched quote in the command line"},
		{`srv 'open`, nil, "unmatched quote in the command line"},
		{"", nil, "Enter the whole command, for example: npx -y @modelcontextprotocol/server-everything"},
		{" \t  ", nil, "Enter the whole command, for example: npx -y @modelcontextprotocol/server-everything"},
		{`""`, nil, "Enter the whole command, for example: npx -y @modelcontextprotocol/server-everything"},
		{`"" -y`, nil, "Enter the whole command, for example: npx -y @modelcontextprotocol/server-everything"},
		{`" " -y`, nil, "Enter the whole command, for example: npx -y @modelcontextprotocol/server-everything"},
		{"npx -y @m/s\n", []string{"npx", "-y", "@m/s"}, ""},
		{"npx -y @m/s\r\n", []string{"npx", "-y", "@m/s"}, ""},
		{"npx -y\n@m/s", nil, "the command line must be one line"},
		{"npx -y @m/s\rrm x", nil, "the command line must be one line"},
	} {
		got, problem := splitMCPCommandLine(tc.line)
		if !slices.Equal(got, tc.want) || problem != tc.problem {
			t.Errorf("splitMCPCommandLine(%q) = %q, %q; want %q, %q", tc.line, got, problem, tc.want, tc.problem)
		}
	}
}

func TestMCPAdd_UnmatchedQuoteWritesNothing(t *testing.T) {
	for _, line := range []string{`npx "a b`, `npx 'a b`} {
		a, f := openMCPAddPage(t, mcpAddView())
		mcpAddRune(a, 'a')
		fillMCPAddForm(a, "srv", true, line, "")
		pressMCPAddNext(a)
		fl := a.settingsPicker.mcp.add
		if fl.step != "form" || fl.problem.GetText(false) != "unmatched quote in the command line" || len(f.checks) != 0 {
			t.Fatalf("%q: step %q, problem %q, Check calls %d", line, fl.step, fl.problem.GetText(false), len(f.checks))
		}
		if screen := mcpAddScreen(t, a); !strings.Contains(screen, "unmatched quote in the command line") {
			t.Fatalf("%q: error not on screen:\n%s", line, screen)
		}
		a.HandleEsc()
		if len(f.added) != 0 {
			t.Fatalf("%q: Add calls = %+v", line, f.added)
		}
	}
}

func TestMCPAdd_RunsPreviewFollowsTyping(t *testing.T) {
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	fl := a.settingsPicker.mcp.add
	fl.kind.SetCurrentOption(1)
	a.app.SetFocus(fl.command)
	for _, r := range `npx -y "a b"` {
		mcpAddRune(a, r)
	}
	if screen := mcpAddScreen(t, a); !strings.Contains(screen, "runs: npx [-y] [a b]") {
		t.Fatalf("preview after typing:\n%s", screen)
	}
	mcpAddRune(a, ' ')
	mcpAddRune(a, 'z')
	if screen := mcpAddScreen(t, a); !strings.Contains(screen, "runs: npx [-y] [a b] [z]") {
		t.Fatalf("preview after editing:\n%s", screen)
	}
}

func TestMCPAdd_PastedCommandLineIsOneLine(t *testing.T) {
	const command = "npx -y @modelcontextprotocol/server-everything"
	for _, tc := range []struct {
		name, paste, preview string
		added                bool
	}{
		{"trailing LF", command + "\n", "runs: npx [-y] [@modelcontextprotocol/server-everything]", true},
		{"trailing CRLF", command + "\r\n", "runs: npx [-y] [@modelcontextprotocol/server-everything]", true},
		{"several lines", command + "\nrm -rf x\n", "the command line must be one line", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, f := openMCPAddPage(t, mcpAddView())
			mcpAddRune(a, 'a')
			fillMCPAddForm(a, "everything", true, "", "")
			fl := a.settingsPicker.mcp.add
			fl.command.PasteHandler()(tc.paste, noFocus)
			if got := fl.runs.GetText(false); got != tc.preview {
				t.Fatalf("preview = %q, want %q", got, tc.preview)
			}
			pressMCPAddNext(a)
			if !tc.added {
				if fl.step != "form" || fl.problem.GetText(false) != tc.preview || len(f.checks) != 0 {
					t.Fatalf("step %q, problem %q, Check calls %d; want the error under the form", fl.step, fl.problem.GetText(false), len(f.checks))
				}
				a.HandleEsc()
				if len(f.added) != 0 {
					t.Fatalf("Add calls = %+v, want none", f.added)
				}
				return
			}
			if got := fl.draft; got.Command != "npx" || !slices.Equal(got.Args, []string{"-y", "@modelcontextprotocol/server-everything"}) {
				t.Fatalf("draft command %q args %q", got.Command, got.Args)
			}
			mcpAddKey(a, tcell.KeyEnter)
			if len(f.added) != 1 || !slices.Equal(f.added[0].Args, []string{"-y", "@modelcontextprotocol/server-everything"}) {
				t.Fatalf("Add calls = %+v", f.added)
			}
		})
	}
}

func TestMCPAdd_LongProblemReadableAt40Columns(t *testing.T) {
	for _, msg := range []string{
		"This name is not allowed. " + MCPNameRule,
		"`docs` is already declared in /home/someone/projects/a-long-project-name/.codemeld/settings.local.yaml; pick another name or remove that entry first",
	} {
		a, f := openMCPAddPage(t, mcpAddView())
		f.refuse = func(MCPServerDraft, bool) string { return msg }
		mcpAddRune(a, 'a')
		fillMCPAddForm(a, "docs", true, "npx x", "")
		pressMCPAddNext(a)
		fl := a.settingsPicker.mcp.add
		if !fl.form.HasFocus() || fl.name.GetText() != "docs" {
			t.Fatalf("focus on form %v, name %q; want both kept", fl.form.HasFocus(), fl.name.GetText())
		}
		s := drawPrimitive(t, a.pages, 40, 24)
		findCell(t, s, "Add MCP server")
		screen := strings.Join(strings.Fields(overlayText(s)), " ")
		if !strings.Contains(strings.Join(strings.Fields(screen), ""), strings.Join(strings.Fields(msg), "")) {
			t.Fatalf("problem %q not fully on a 40x24 screen:\n%s", msg, screen)
		}
		if !strings.Contains(screen, "Next Cancel") {
			t.Fatalf("focused Next button not on screen:\n%s", screen)
		}
	}
}

func TestMCPAdd_TypeSwitchKeepsOtherFields(t *testing.T) {
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	fl := a.settingsPicker.mcp.add
	fillMCPAddForm(a, "srv", true, "npx -y x", "A=b\n")
	fl.kind.SetCurrentOption(0)
	fl.url.SetText("https://x.example.com/mcp")
	fl.kind.SetCurrentOption(1)
	screen := mcpAddScreen(t, a)
	if fl.command.GetText() != "npx -y x" || fl.env.GetText() != "A=b\n" || !strings.Contains(screen, "npx -y x") || !strings.Contains(screen, "A=b") {
		t.Fatalf("command %q, env %q after Local → Remote → Local:\n%s", fl.command.GetText(), fl.env.GetText(), screen)
	}
	fl.kind.SetCurrentOption(0)
	if fl.url.GetText() != "https://x.example.com/mcp" {
		t.Fatalf("URL = %q after switching back to Remote", fl.url.GetText())
	}
}

func TestMCPAdd_TypeSwitchKeepsTabOrder(t *testing.T) {
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	fl := a.settingsPicker.mcp.add
	mcpAddKey(a, tcell.KeyTab)
	if !fl.kind.HasFocus() {
		t.Fatal("Tab from the name did not reach the type field")
	}
	fl.kind.SetCurrentOption(1)
	mcpAddKey(a, tcell.KeyTab)
	if !fl.command.HasFocus() {
		t.Fatal("Tab from the type field after switching to Local did not reach the command line")
	}
}

type mcpAddValues struct {
	name, url, command, env string
	kind, saveTo            int
	modes                   []string
}

func mcpAddFormValues(fl *mcpAddFlow) mcpAddValues {
	kind, _ := fl.kind.GetCurrentOption()
	saveTo, _ := fl.saveTo.GetCurrentOption()
	return mcpAddValues{fl.name.GetText(), fl.url.GetText(), fl.command.GetText(), fl.env.GetText(), kind, saveTo, fl.modes.Modes()}
}

func mcpAddValuesEqual(a, b mcpAddValues) bool {
	return a.name == b.name && a.url == b.url && a.command == b.command && a.env == b.env &&
		a.kind == b.kind && a.saveTo == b.saveTo && slices.Equal(a.modes, b.modes)
}

func TestMCPAdd_EscStepsBack(t *testing.T) {
	setup := func(t *testing.T, local bool) (*App, *fakeMCPAdd, mcpAddValues) {
		a, f := openMCPAddPage(t, mcpAddView())
		mcpAddRune(a, 'a')
		fl := a.settingsPicker.mcp.add
		fl.name.SetText("docs2")
		fl.url.SetText("https://mcp.example.com/mcp")
		fl.command.SetText("npx -y x")
		fl.env.SetText("A=b", false)
		if local {
			fl.kind.SetCurrentOption(1)
		}
		fl.saveTo.SetCurrentOption(1)
		fl.modes.setModes([]string{"plan", "build"})
		return a, f, mcpAddFormValues(fl)
	}
	back := func(t *testing.T, a *App, wantStep string) {
		t.Helper()
		a.HandleEsc()
		if got := mcpAddStep(a); got != wantStep {
			t.Fatalf("Esc went to %q, want %q", got, wantStep)
		}
	}
	t.Run("local summary", func(t *testing.T) {
		a, f, before := setup(t, true)
		pressMCPAddNext(a)
		back(t, a, "form")
		if got := mcpAddFormValues(a.settingsPicker.mcp.add); !mcpAddValuesEqual(got, before) {
			t.Fatalf("values after Esc = %+v, want %+v", got, before)
		}
		if screen := mcpAddScreen(t, a); !strings.Contains(screen, "Add MCP server") || !strings.Contains(screen, "docs2") {
			t.Fatalf("form not shown after Esc:\n%s", screen)
		}
		a.HandleEsc()
		if pg := a.settingsPicker.mcp; pg.add != nil || a.pages.HasPage(settingsMCPAddPage) || a.app.GetFocus() != pg.list || len(f.added) != 0 {
			t.Fatalf("Esc on the form: flow %v, Add calls %d; want closed with nothing added", pg.add != nil, len(f.added))
		}
	})
	t.Run("remote summary and credential", func(t *testing.T) {
		a, f, before := setup(t, false)
		pressMCPAddNext(a)
		pickMCPAddChoice(a, 2)
		back(t, a, "credential")
		if a.settingsPicker.mcp.add.choices == nil || !a.settingsPicker.mcp.add.choices.HasFocus() {
			t.Fatal("Esc on the token value did not return to the credential choices")
		}
		pickMCPAddChoice(a, 0)
		back(t, a, "credential")
		back(t, a, "form")
		if got := mcpAddFormValues(a.settingsPicker.mcp.add); !mcpAddValuesEqual(got, before) {
			t.Fatalf("values after Esc = %+v, want %+v", got, before)
		}
		pressMCPAddNext(a)
		if mcpAddStep(a) != "credential" {
			t.Fatalf("Next after stepping back went to %q", mcpAddStep(a))
		}
		pickMCPAddChoice(a, 0)
		mcpAddKey(a, tcell.KeyEnter)
		want := MCPServerDraft{Name: "docs2", URL: "https://mcp.example.com/mcp", Modes: []string{"plan", "build"}}
		if len(f.added) != 1 || !mcpDraftEqual(f.added[0], want) {
			t.Fatalf("Add calls = %+v, want %+v", f.added, want)
		}
	})
	t.Run("focused dropdown", func(t *testing.T) {
		a, f, _ := setup(t, true)
		a.app.SetFocus(a.settingsPicker.mcp.add.saveTo)
		a.HandleEsc()
		if a.settingsPicker.mcp.add != nil || a.pages.HasPage(settingsMCPAddPage) || len(f.added) != 0 {
			t.Fatal("Esc on a focused drop-down did not close the dialog with nothing added")
		}
	})
	t.Run("cancel button", func(t *testing.T) {
		a, f, _ := setup(t, true)
		fl := a.settingsPicker.mcp.add
		a.app.SetFocus(fl.form.GetButton(1))
		mcpAddKey(a, tcell.KeyEnter)
		if a.settingsPicker.mcp.add != nil || a.pages.HasPage(settingsMCPAddPage) || len(f.added) != 0 || len(f.checks) != 0 {
			t.Fatal("Cancel did not close the dialog without checking or writing")
		}
	})
}

func TestMCPAdd_RefusalShownUnderForm(t *testing.T) {
	for _, tc := range []struct {
		name  string
		local bool
		value string
		env   string
		msg   string
	}{
		{"bad name", false, "https://mcp.example.com/mcp", "", "Use lowercase letters"},
		{"declared name", false, "https://mcp.example.com/mcp", "", "`docs` is already declared in /p/.codemeld/settings.yaml"},
		{"bad URL", false, "http://example.com/mcp", "", "url must start with https://"},
		{"bad environment", true, "npx x", "NOEQUALS", "environment line NOEQUALS needs NAME=value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, f := openMCPAddPage(t, mcpAddView())
			f.refuse = func(MCPServerDraft, bool) string { return tc.msg }
			mcpAddRune(a, 'a')
			fillMCPAddForm(a, "docs", tc.local, tc.value, tc.env)
			fl := a.settingsPicker.mcp.add
			before := mcpAddFormValues(fl)
			pressMCPAddNext(a)
			if fl.step != "form" || fl.problem.GetText(false) != tc.msg {
				t.Fatalf("step %q, problem %q; want %q under the form", fl.step, fl.problem.GetText(false), tc.msg)
			}
			if !fl.form.HasFocus() {
				t.Fatal("focus left the form")
			}
			if got := mcpAddFormValues(fl); !mcpAddValuesEqual(got, before) {
				t.Fatalf("values after refusal = %+v, want %+v", got, before)
			}
			if screen := strings.Join(strings.Fields(mcpAddScreen(t, a)), " "); !strings.Contains(screen, tc.msg) {
				t.Fatalf("problem not on screen:\n%s", screen)
			}
			if len(f.added) != 0 {
				t.Fatalf("refused draft reached Add: %+v", f.added)
			}
		})
	}
}

func TestMCPAdd_EmptyTargetStaysWithoutCheck(t *testing.T) {
	a, f := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	fillMCPAddForm(a, "n", false, "  ", "")
	pressMCPAddNext(a)
	if fl := a.settingsPicker.mcp.add; fl.step != "form" || fl.problem.GetText(false) != "Use a URL starting with https:// (http:// only for localhost, 127.0.0.1 or [::1])." || len(f.checks) != 0 {
		t.Fatalf("empty URL: step %q, problem %q, Check calls %d", fl.step, fl.problem.GetText(false), len(f.checks))
	}
	for _, command := range []string{"   ", `""`} {
		fillMCPAddForm(a, "n", true, command, "")
		pressMCPAddNext(a)
		if fl := a.settingsPicker.mcp.add; fl.step != "form" || fl.problem.GetText(false) != "Enter the whole command, for example: npx -y @modelcontextprotocol/server-everything" || len(f.checks) != 0 {
			t.Fatalf("command %q: step %q, problem %q, Check calls %d", command, fl.step, fl.problem.GetText(false), len(f.checks))
		}
	}
}

func TestMCPAdd_EmptyCommandLineAsksForWholeCommand(t *testing.T) {
	const msg = "Enter the whole command, for example: npx -y @modelcontextprotocol/server-everything"
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	a.settingsPicker.mcp.add.kind.SetCurrentOption(1)
	for _, width := range []int{80, 40} {
		s := drawPrimitive(t, a.pages, width, 24)
		screen := overlayText(s)
		if !strings.Contains(strings.Join(strings.Fields(screen), ""), strings.Join(strings.Fields(msg), "")) {
			t.Fatalf("%d columns: runs line does not show %q:\n%s", width, msg, screen)
		}
		if strings.Contains(screen, "Enter the program to start.") {
			t.Fatalf("%d columns: old message on screen:\n%s", width, screen)
		}
		labelRow, _ := findCell(t, s, "command line")
		if msgRow, _ := findCell(t, s, "Enter"); msgRow < labelRow {
			t.Fatalf("%d columns: message on row %d, above the command line label (row %d):\n%s", width, msgRow, labelRow, screen)
		}
	}
}

func TestMCPAdd_PlanWarningAndSummary(t *testing.T) {
	const warning = "its tools can run in Plan mode; Plan mode cannot check what they do"
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	fillMCPAddForm(a, "n1", true, `srv[red] x[red]y "two words"`, "K[red]=v[red]w\n\nTOKEN=x\n")
	fl := a.settingsPicker.mcp.add
	if text := strings.Join(fl.modes.lines(200), "\n"); strings.Contains(text, warning) {
		t.Fatalf("modes without Plan warn:\n%s", text)
	}
	a.app.SetFocus(fl.modes)
	mcpAddRune(a, ' ')
	if text := strings.Join(fl.modes.lines(200), "\n"); !strings.Contains(text, warning) {
		t.Fatalf("modes with Plan ticked:\n%s", text)
	}
	pressMCPAddNext(a)
	screen := overlayText(drawPrimitive(t, a.pages, 240, 50))
	for _, want := range []string{"name: n1", "command: srv[red]", "args:", "x[red]y", "two words", "env:", "K[red]=v[red]w", "TOKEN=x", "modes: Plan, Build", "file: /p/.codemeld/settings.local.yaml", warning} {
		if !strings.Contains(screen, want) {
			t.Fatalf("summary missing %q:\n%s", want, screen)
		}
	}

	noPlan := mcpAddSummary(MCPServerDraft{Name: "n", URL: "https://x.example.com/[red]", Modes: []string{"build"}}, "/p/.codemeld/settings.yaml", "")
	if strings.Contains(noPlan, warning) || !strings.Contains(noPlan, "url: https://x.example.com/[red[]") {
		t.Fatalf("remote summary without Plan:\n%s", noPlan)
	}
}

func TestMCPAdd_UntrustedOffersNoAdd(t *testing.T) {
	view := mcpAddView()
	view.Untrusted = true
	a, f := openMCPAddPage(t, view)
	if lines := mcpPageLines(a); strings.Contains(lines[len(lines)-1], "add a") {
		t.Fatalf("untrusted footer = %q", lines[len(lines)-1])
	}
	mcpAddRune(a, 'a')
	if a.settingsPicker.mcp.add != nil || a.pages.HasPage(settingsMCPAddPage) || len(f.checks) != 0 {
		t.Fatal("a opened the add flow in an untrusted view")
	}

	b, _ := openMCPAddPage(t, mcpAddView())
	if lines := mcpPageLines(b); lines[len(lines)-1] != "add a   details enter   esc back" {
		t.Fatalf("trusted footer = %q", lines[len(lines)-1])
	}
}

func TestMCPAdd_NameRuleUnderName(t *testing.T) {
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	s := drawPrimitive(t, a.pages, 200, 40)
	nameRow, _ := findCell(t, s, "name")
	ruleRow, _ := findCell(t, s, "Use lowercase letters, digits and dashes")
	typeRow, _ := findCell(t, s, "type")
	if ruleRow <= nameRow || ruleRow >= typeRow {
		t.Fatalf("rule on row %d, want between name (%d) and type (%d):\n%s", ruleRow, nameRow, typeRow, overlayText(s))
	}
}

func TestMCPAdd_TypedNameIsLowercased(t *testing.T) {
	a, f := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	fl := a.settingsPicker.mcp.add
	for _, r := range "Cloudflare" {
		mcpAddRune(a, r)
	}
	if got := fl.name.GetText(); got != "cloudflare" {
		t.Fatalf("name field = %q, want cloudflare", got)
	}
	fl.url.SetText("https://mcp.example.com/mcp")
	pressMCPAddNext(a)
	if last := f.checks[len(f.checks)-1]; !last.withName || last.draft.Name != "cloudflare" {
		t.Fatalf("name check = %+v, want withName and Name cloudflare", last)
	}
}

func TestMCPAdd_PastedNameIsLowercased(t *testing.T) {
	a, f := openMCPAddPage(t, mcpAddView())
	f.refuse = func(MCPServerDraft, bool) string { return "refused" }
	mcpAddRune(a, 'a')
	fillMCPAddForm(a, "Cloudflare", false, "https://mcp.example.com/mcp", "")
	pressMCPAddNext(a)
	fl := a.settingsPicker.mcp.add
	if last := f.checks[len(f.checks)-1]; !last.withName || last.draft.Name != "cloudflare" {
		t.Fatalf("name check = %+v, want withName and Name cloudflare", last)
	}
	if got := fl.name.GetText(); got != "cloudflare" {
		t.Fatalf("name field = %q, want cloudflare", got)
	}
}

func TestMCPAdd_URLKeepsCapitals(t *testing.T) {
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	fl := a.settingsPicker.mcp.add
	a.app.SetFocus(fl.url)
	for _, r := range "HTTPS://Mcp.Example.com/MCP" {
		mcpAddRune(a, r)
	}
	if got := fl.url.GetText(); got != "HTTPS://Mcp.Example.com/MCP" {
		t.Fatalf("URL field = %q, want the capitals kept", got)
	}
}

func TestMCPAdd_LabelsUseTerminalForeground(t *testing.T) {
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	a.settingsPicker.mcp.add.kind.SetCurrentOption(1)
	s := drawPrimitive(t, a.pages, 120, 40)
	cells, width, height := s.GetContents()
	for _, label := range []string{"name", "type", "command line", "environment, NAME=value per line", "modes", "save to"} {
		r, c := findCell(t, s, label)
		if fg, _, _ := cells[r*width+c].Style.Decompose(); fg != tcell.ColorDefault {
			t.Errorf("label %q foreground = %v, want tcell.ColorDefault", label, fg)
		}
	}
	for i, cell := range cells[:width*height] {
		if len(cell.Runes) == 0 || cell.Runes[0] == ' ' {
			continue
		}
		if fg, _, _ := cell.Style.Decompose(); isYellow(fg) {
			t.Errorf("cell (%d,%d) %q uses fixed yellow", i/width, i%width, string(cell.Runes))
		}
	}
}

func mcpAddFieldUnderlined(t *testing.T, s tcell.SimulationScreen, label string, rowOffset int) {
	t.Helper()
	all, width, _ := s.GetContents()
	r, idx := findCell(t, s, label+" ")
	r += rowOffset
	from := utf8.RuneCountInString(rowText(all, width, r)[:idx]) + utf8.RuneCountInString(label)
	start := -1
	for c := from; c < width && start < 0; c++ {
		if _, _, attrs := all[r*width+c].Style.Decompose(); attrs&tcell.AttrUnderline != 0 {
			start = c
		}
	}
	if start < 0 {
		t.Fatalf("%s field row %d has no underlined cells:\n%s", label, rowOffset, rowText(all, width, r))
	}
	for c := start; c < start+10; c++ {
		fg, bg, attrs := all[r*width+c].Style.Decompose()
		if attrs&tcell.AttrUnderline == 0 || fg != tcell.ColorDefault || bg != tcell.ColorDefault {
			t.Fatalf("%s field cell %d style fg %v bg %v attrs %v, want underlined in terminal default colors", label, c, fg, bg, attrs)
		}
	}
}

func TestMCPAdd_EmptyFieldsUnderlined(t *testing.T) {
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	mcpAddFieldUnderlined(t, drawPrimitive(t, a.pages, 160, 40), "URL", 0)
	a.settingsPicker.mcp.add.kind.SetCurrentOption(1)
	s := drawPrimitive(t, a.pages, 160, 40)
	for _, label := range []string{"name", "command line"} {
		mcpAddFieldUnderlined(t, s, label, 0)
	}
	mcpAddFieldUnderlined(t, s, "environment, NAME=value per line", 1)
	mcpAddFieldUnderlined(t, s, "environment, NAME=value per line", 3)

	b, _ := openMCPCredentialStep(t, "https://mcp.example.com/mcp", nil)
	pickMCPAddChoice(b, 3)
	mcpAddFieldUnderlined(t, drawPrimitive(t, b.pages, 160, 40), "variable name", 0)
}

func TestMCPAdd_NextButtonFocusReversed(t *testing.T) {
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	fl := a.settingsPicker.mcp.add
	nextReversed := func(p tview.Primitive, w, h int) []bool {
		s := drawPrimitive(t, p, w, h)
		cells, width, _ := s.GetContents()
		r, idx := findCell(t, s, "Next")
		c := utf8.RuneCountInString(rowText(cells, width, r)[:idx])
		var got []bool
		for i, want := range "Next" {
			cell := cells[r*width+c+i]
			if string(cell.Runes) != string(want) {
				t.Fatalf("cell (%d,%d) = %q, want %q", r, c+i, string(cell.Runes), string(want))
			}
			_, _, attrs := cell.Style.Decompose()
			got = append(got, attrs&tcell.AttrReverse != 0)
		}
		return got
	}
	a.app.SetFocus(fl.next)
	if got := nextReversed(a.pages, 120, 40); slices.Contains(got, false) {
		t.Fatalf("focused Next cells reversed = %v, want all true", got)
	}
	a.app.SetFocus(fl.name)
	if got := nextReversed(fl.next, 8, 1); slices.Contains(got, true) {
		t.Fatalf("unfocused Next cells reversed = %v, want all false", got)
	}
}

func TestMCPAdd_FailedAddKeepsTheHighlightedServer(t *testing.T) {
	a, f := openMCPAddPage(t, mcpAddView())
	a.settingsPicker.deps.MCP.Add = func(MCPServerDraft) string {
		f.view.Rows = []MCPServerRow{f.view.Rows[1], f.view.Rows[0]}
		return "couldn't add everything"
	}
	mcpAddRune(a, 'a')
	fillMCPAddForm(a, "everything", true, "npx -y server-everything", "")
	pressMCPAddNext(a)
	mcpAddKey(a, tcell.KeyEnter)
	pg := a.settingsPicker.mcp
	if a.NoticeText() != "couldn't add everything" || pg.highlightedName() != "d1" || pg.list.GetCurrentItem() != 1 {
		t.Fatalf("notice %q, row %d (%q) highlighted; want the failure notice and d1 kept at row 1", a.NoticeText(), pg.list.GetCurrentItem(), pg.highlightedName())
	}
}
