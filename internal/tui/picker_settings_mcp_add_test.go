package tui

import (
	"context"
	"regexp"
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
		f.view.Rows = append(f.view.Rows, MCPServerRow{Name: d.Name, Source: "settings.yaml", Target: "t", Remote: d.URL != "", State: "not approved"})
		return f.fail
	}
	state := "connecting"
	if f.state != "" {
		state = f.state
	}
	f.view.Rows = append(f.view.Rows, MCPServerRow{Name: d.Name, Source: "settings.yaml", Target: "t", Remote: d.URL != "", State: state})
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

func enterMCPAddCommand(a *App, command, args, env string) {
	fl := a.settingsPicker.mcp.add
	fl.command.SetText(command)
	fl.args.SetText(args, false)
	fl.env.SetText(env, false)
	a.app.SetFocus(fl.next)
	mcpAddKey(a, tcell.KeyEnter)
}

func pressMCPAddNext(a *App) {
	a.app.SetFocus(a.settingsPicker.mcp.add.next)
	mcpAddKey(a, tcell.KeyEnter)
}

func TestMCPAdd_RemoteQuestionOrder(t *testing.T) {
	a, f := openMCPAddPage(t, mcpAddView())
	var steps []string
	record := func() { steps = append(steps, mcpAddStep(a)) }
	mcpAddRune(a, 'a')
	record()
	pickMCPAddChoice(a, 0)
	record()
	enterMCPAddLine(a, "https://mcp.example.com/mcp")
	record()
	if got := a.settingsPicker.mcp.add.field.GetText(); got != "mcp-example-com" {
		t.Fatalf("name step pre-fill = %q", got)
	}
	enterMCPAddLine(a, "docs2")
	record()
	pickMCPAddChoice(a, 0)
	record()
	pressMCPAddNext(a)
	record()
	pickMCPAddChoice(a, 0)
	record()
	want := []string{"kind", "url", "name", "credential", "modes", "file", "summary"}
	if !slices.Equal(steps, want) {
		t.Fatalf("steps = %q, want %q", steps, want)
	}
	wantChecks := []mcpCheckCall{{step: "url", withName: false}, {step: "name", withName: true}}
	if len(f.checks) != 2 || f.checks[0].step != wantChecks[0].step || f.checks[0].withName || f.checks[1].step != wantChecks[1].step || !f.checks[1].withName {
		t.Fatalf("Check calls = %+v, want %+v", f.checks, wantChecks)
	}
	if d := f.checks[0].draft; d.URL != "https://mcp.example.com/mcp" || d.Name != "mcp-example-com" {
		t.Fatalf("URL-step draft = %+v, want the URL with the pre-filled name", d)
	}
	mcpAddKey(a, tcell.KeyEnter)
	want0 := MCPServerDraft{Name: "docs2", URL: "https://mcp.example.com/mcp", Modes: []string{"build"}}
	if len(f.added) != 1 || !mcpDraftEqual(f.added[0], want0) {
		t.Fatalf("Add calls = %+v, want %+v", f.added, want0)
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

func mcpDraftEqual(a, b MCPServerDraft) bool {
	return a.Local == b.Local && a.Name == b.Name && a.URL == b.URL && a.Command == b.Command &&
		slices.Equal(a.Args, b.Args) && slices.Equal(a.EnvLines, b.EnvLines) && slices.Equal(a.Modes, b.Modes) &&
		a.Token == b.Token && a.TokenEnv == b.TokenEnv && a.BrowserSignIn == b.BrowserSignIn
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
			want := MCPServerDraft{Name: "docs2", URL: "https://mcp.example.com/mcp", Modes: []string{"build"}, BrowserSignIn: true}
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

func TestMCPAdd_LocalQuestionOrderAndDraft(t *testing.T) {
	a, f := openMCPAddPage(t, mcpAddView())
	var steps []string
	record := func() { steps = append(steps, mcpAddStep(a)) }
	mcpAddRune(a, 'a')
	record()
	pickMCPAddChoice(a, 1)
	record()
	enterMCPAddCommand(a, "/usr/bin/git-mcp", "--stdio\n\n  two words \n", "A=b=c\n\nTOKEN=x\n")
	record()
	if got := a.settingsPicker.mcp.add.field.GetText(); got != "git-mcp" {
		t.Fatalf("name step pre-fill = %q", got)
	}
	mcpAddKey(a, tcell.KeyEnter)
	record()
	mcpAddRune(a, ' ')
	pressMCPAddNext(a)
	record()
	pickMCPAddChoice(a, 1)
	record()
	if want := []string{"kind", "command", "name", "modes", "file", "summary"}; !slices.Equal(steps, want) {
		t.Fatalf("steps = %q, want %q", steps, want)
	}
	if len(f.checks) != 2 || f.checks[0].step != "command" || f.checks[0].withName || f.checks[1].step != "name" || !f.checks[1].withName {
		t.Fatalf("Check calls = %+v, want withName false after the command step and true after the name step", f.checks)
	}
	mcpAddKey(a, tcell.KeyEnter)
	want := MCPServerDraft{Local: true, Name: "git-mcp", Command: "/usr/bin/git-mcp", Args: []string{"--stdio", "  two words "},
		EnvLines: []string{"A=b=c", "TOKEN=x"}, Modes: []string{"plan", "build"}}
	if len(f.added) != 1 || !mcpDraftEqual(f.added[0], want) {
		t.Fatalf("Add calls = %+v, want %+v", f.added, want)
	}
}

func TestMCPAdd_EscAtEachStepWritesNothing(t *testing.T) {
	steps := []func(a *App){
		func(a *App) { pickMCPAddChoice(a, 0) },
		func(a *App) { enterMCPAddLine(a, "https://mcp.example.com/mcp") },
		func(a *App) { enterMCPAddLine(a, "docs2") },
		func(a *App) { pickMCPAddChoice(a, 0) },
		func(a *App) { pressMCPAddNext(a) },
		func(a *App) { pickMCPAddChoice(a, 0) },
	}
	for at := range len(steps) + 1 {
		a, f := openMCPAddPage(t, mcpAddView())
		mcpAddRune(a, 'a')
		for _, step := range steps[:at] {
			step(a)
		}
		stepName, checks := mcpAddStep(a), len(f.checks)
		a.HandleEsc()
		pg := a.settingsPicker.mcp
		if pg == nil || pg.add != nil || a.pages.HasPage(settingsMCPAddPage) || a.app.GetFocus() != pg.list {
			t.Fatalf("Esc at the %s step did not return to the page", stepName)
		}
		mcpAddKey(a, tcell.KeyEnter)
		a.HandleEsc()
		if len(f.checks) != checks || len(f.added) != 0 {
			t.Fatalf("Esc at the %s step: Check calls %d → %d, Add calls %d", stepName, checks, len(f.checks), len(f.added))
		}
		mcpAddRune(a, 'a')
		if fl := a.settingsPicker.mcp.add; fl == nil || !mcpDraftEqual(fl.draft, MCPServerDraft{}) {
			t.Fatalf("reopening after Esc at the %s step kept the draft", stepName)
		}
	}
}

func TestMCPAdd_RefusalStaysOnTheStep(t *testing.T) {
	a, f := openMCPAddPage(t, mcpAddView())
	f.refuse = func(d MCPServerDraft, withName bool) string {
		if d.URL == "http://example.com/mcp" {
			return "url must start with https://"
		}
		if withName && d.Name == "mcp-example-com" {
			return "`mcp-example-com` is already declared in /p/.codemeld/settings.yaml"
		}
		return ""
	}
	mcpAddRune(a, 'a')
	pickMCPAddChoice(a, 0)
	enterMCPAddLine(a, "http://example.com/mcp")
	if fl := a.settingsPicker.mcp.add; fl.step != "url" || fl.msg.GetText(false) != "url must start with https://" {
		t.Fatalf("refused URL: step %q, message %q", fl.step, fl.msg.GetText(false))
	}
	enterMCPAddLine(a, "https://mcp.example.com/mcp")
	fl := a.settingsPicker.mcp.add
	if fl.step != "name" {
		t.Fatalf("URL step did not move on, step %q", fl.step)
	}
	mcpAddKey(a, tcell.KeyEnter)
	if fl.step != "name" || fl.field.GetText() != "mcp-example-com" || fl.msg.GetText(false) != "`mcp-example-com` is already declared in /p/.codemeld/settings.yaml" {
		t.Fatalf("declared name: step %q, field %q, message %q", fl.step, fl.field.GetText(), fl.msg.GetText(false))
	}
	enterMCPAddLine(a, "docs2")
	if fl.step != "credential" {
		t.Fatalf("edited name did not move on, step %q", fl.step)
	}
}

func TestMCPAdd_EmptyFieldStaysOnTheStepWithoutCheck(t *testing.T) {
	a, f := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	pickMCPAddChoice(a, 0)
	enterMCPAddLine(a, "  ")
	if fl := a.settingsPicker.mcp.add; fl.step != "url" || fl.msg.GetText(false) != "Use a URL starting with https:// (http:// only for localhost, 127.0.0.1 or [::1])." || len(f.checks) != 0 {
		t.Fatalf("empty URL: step %q, message %q, Check calls %d", fl.step, fl.msg.GetText(false), len(f.checks))
	}

	a, f = openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	pickMCPAddChoice(a, 1)
	enterMCPAddCommand(a, "   ", "", "")
	if fl := a.settingsPicker.mcp.add; fl.step != "command" || fl.msg.GetText(false) != "Enter the program to start." || len(f.checks) != 0 {
		t.Fatalf("all-space command: step %q, message %q, Check calls %d", fl.step, fl.msg.GetText(false), len(f.checks))
	}
}

func TestMCPAdd_PlanWarningFileTextAndSummary(t *testing.T) {
	const warning = "its tools can run in Plan mode; Plan mode cannot check what they do"
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	pickMCPAddChoice(a, 1)
	enterMCPAddCommand(a, "srv[red]", "x[red]y", "K[red]=v[red]w")
	enterMCPAddLine(a, "n1")
	fl := a.settingsPicker.mcp.add
	if text := strings.Join(fl.modes.lines(200), "\n"); strings.Contains(text, warning) {
		t.Fatalf("modes step without Plan warns:\n%s", text)
	}
	mcpAddRune(a, ' ')
	if text := strings.Join(fl.modes.lines(200), "\n"); !strings.Contains(text, warning) {
		t.Fatalf("modes step with Plan ticked:\n%s", text)
	}
	pressMCPAddNext(a)
	var choices []string
	for i := range fl.choices.GetItemCount() {
		main, _ := fl.choices.GetItemText(i)
		choices = append(choices, main)
	}
	if len(choices) != 2 || !strings.Contains(choices[0], "everyone who pulls it is asked to approve this server") || !strings.HasPrefix(choices[0], "settings.yaml") || !strings.HasPrefix(choices[1], "settings.local.yaml") {
		t.Fatalf("file step choices = %q", choices)
	}
	pickMCPAddChoice(a, 1)
	screen := overlayText(drawPrimitive(t, a.pages, 240, 50))
	for _, want := range []string{"name: n1", "command: srv[red]", "args:", "x[red]y", "env:", "K[red]=v[red]w", "modes: Plan, Build", "file: /p/.codemeld/settings.local.yaml", warning} {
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

func TestMCPAdd_NamePrefill(t *testing.T) {
	pattern := regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)
	for _, tc := range []struct {
		source string
		remote bool
		want   string
	}{
		{"https://mcp.cloudflare.com/mcp", true, "mcp-cloudflare-com"},
		{"http://[::1]:8080/mcp", true, "1"},
		{"markdown-navigator-mcp", false, "markdown-navigator-mcp"},
		{"/usr/local/bin/My_Server.v2", false, "my-server-v2"},
		{"averyveryverylongprogramname-bin", false, "averyveryverylongprogram"},
		{"___", false, "server"},
	} {
		got := mcpNamePrefill(tc.source, tc.remote)
		if got != tc.want || !pattern.MatchString(got) {
			t.Errorf("mcpNamePrefill(%q) = %q, want %q matching the name pattern", tc.source, got, tc.want)
		}
	}
}

func openMCPAddNameStep(t *testing.T) (*App, *fakeMCPAdd) {
	t.Helper()
	a, f := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	pickMCPAddChoice(a, 0)
	enterMCPAddLine(a, "https://mcp.example.com/mcp")
	if step := mcpAddStep(a); step != "name" {
		t.Fatalf("step = %q, want name", step)
	}
	return a, f
}

func TestMCPAdd_NameStepShowsRule(t *testing.T) {
	a, _ := openMCPAddNameStep(t)
	want := "Use lowercase letters, digits and dashes, up to 24 characters, starting with a letter or digit."
	if got := a.settingsPicker.mcp.add.msg.GetText(false); got != want {
		t.Fatalf("name step message = %q, want %q", got, want)
	}
}

func TestMCPAdd_TypedNameIsLowercased(t *testing.T) {
	a, f := openMCPAddNameStep(t)
	fl := a.settingsPicker.mcp.add
	fl.field.SetText("")
	for _, r := range "Cloudflare" {
		mcpAddRune(a, r)
	}
	if got := fl.field.GetText(); got != "cloudflare" {
		t.Fatalf("name field = %q, want cloudflare", got)
	}
	mcpAddKey(a, tcell.KeyEnter)
	if last := f.checks[len(f.checks)-1]; !last.withName || last.draft.Name != "cloudflare" {
		t.Fatalf("name check = %+v, want withName and Name cloudflare", last)
	}
}

func TestMCPAdd_PastedNameIsLowercased(t *testing.T) {
	a, f := openMCPAddNameStep(t)
	f.refuse = func(MCPServerDraft, bool) string { return "refused" }
	fl := a.settingsPicker.mcp.add
	enterMCPAddLine(a, "Cloudflare")
	if last := f.checks[len(f.checks)-1]; !last.withName || last.draft.Name != "cloudflare" {
		t.Fatalf("name check = %+v, want withName and Name cloudflare", last)
	}
	if got := fl.field.GetText(); got != "cloudflare" {
		t.Fatalf("name field = %q, want cloudflare", got)
	}
}

func TestMCPAdd_URLKeepsCapitals(t *testing.T) {
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	pickMCPAddChoice(a, 0)
	for _, r := range "HTTPS://Mcp.Example.com/MCP" {
		mcpAddRune(a, r)
	}
	if got := a.settingsPicker.mcp.add.field.GetText(); got != "HTTPS://Mcp.Example.com/MCP" {
		t.Fatalf("URL field = %q, want the capitals kept", got)
	}
}

func TestMCPAdd_LabelsUseTerminalForeground(t *testing.T) {
	check := func(s tcell.SimulationScreen, labels map[string][2]int) {
		t.Helper()
		cells, width, height := s.GetContents()
		for label, at := range labels {
			if fg, _, _ := cells[at[0]*width+at[1]].Style.Decompose(); fg != tcell.ColorDefault {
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
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	pickMCPAddChoice(a, 1)
	s := drawPrimitive(t, a.pages, 120, 40)
	labels := map[string][2]int{}
	for _, label := range []string{"command", "arguments, one per line", "environment, NAME=value per line"} {
		r, c := findCell(t, s, label)
		labels[label] = [2]int{r, c}
	}
	check(s, labels)

	enterMCPAddCommand(a, "/usr/bin/git-mcp", "", "")
	s = drawPrimitive(t, a.pages, 120, 40)
	cells, width, height := s.GetContents()
	r, c := -1, -1
	for row := range height {
		if text := rowText(cells, width, row); strings.Contains(text, "name git-mcp") {
			r, c = row, strings.Index(text, "name git-mcp")
			break
		}
	}
	if r < 0 {
		t.Fatalf("no row holds the name label and the pre-filled git-mcp:\n%s", overlayText(s))
	}
	check(s, map[string][2]int{"name ": {r, c}})
}

func TestMCPAdd_NextButtonFocusReversed(t *testing.T) {
	a, _ := openMCPAddPage(t, mcpAddView())
	mcpAddRune(a, 'a')
	pickMCPAddChoice(a, 1)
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
	a.app.SetFocus(fl.command)
	if got := nextReversed(fl.next, 8, 1); slices.Contains(got, true) {
		t.Fatalf("unfocused Next cells reversed = %v, want all false", got)
	}
}
