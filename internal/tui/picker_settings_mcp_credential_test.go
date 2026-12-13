package tui

import (
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func openMCPCredentialStep(t *testing.T, url string, existing func(string) (string, string, bool)) (*App, *fakeMCPAdd) {
	t.Helper()
	a := New(nil)
	f := &fakeMCPAdd{a: a, view: mcpAddView()}
	deps := mcpTestDeps(a, func() MCPPageView { return f.view }, false)
	deps.MCP.Check, deps.MCP.Add, deps.MCP.ExistingCredential = f.check, f.add, existing
	openSettingsForMCP(t, a, deps)
	if !a.OpenMCPRowForTest() {
		t.Fatal("MCP page did not open")
	}
	mcpAddRune(a, 'a')
	fillMCPAddForm(a, "docs2", false, url, "")
	pressMCPAddNext(a)
	if step := mcpAddStep(a); step != "credential" {
		t.Fatalf("step after the name = %q, want credential", step)
	}
	return a, f
}

func mcpAddChoiceTexts(a *App) []string {
	fl := a.settingsPicker.mcp.add
	var out []string
	for i := range fl.choices.GetItemCount() {
		main, _ := fl.choices.GetItemText(i)
		out = append(out, main)
	}
	return out
}

func mcpAddScreen(t *testing.T, a *App) string {
	t.Helper()
	return overlayText(drawPrimitive(t, a.pages, 240, 50))
}

func finishMCPAddToSummary(t *testing.T, a *App) string {
	t.Helper()
	if step := mcpAddStep(a); step != "summary" {
		t.Fatalf("step = %q, want summary", step)
	}
	return mcpAddScreen(t, a)
}

func TestMCPCredential_TokenNeverOnScreen(t *testing.T) {
	const token = "Zq9-secret-TOKEN"
	a, f := openMCPCredentialStep(t, "https://MCP.example.com:443/mcp", nil)
	pickMCPAddChoice(a, 2)
	for i, r := range token {
		mcpAddRune(a, r)
		if screen := mcpAddScreen(t, a); i > 0 && strings.Contains(screen, token[:i+1]) {
			t.Fatalf("after %d characters the screen shows the token:\n%s", i+1, screen)
		}
	}
	if got := a.settingsPicker.mcp.add.field.GetText(); got != token {
		t.Fatalf("token field = %q, want the typed token", got)
	}
	mcpAddKey(a, tcell.KeyEnter)
	screen := finishMCPAddToSummary(t, a)
	if !strings.Contains(screen, "credential: token for https://mcp.example.com (hidden)") || strings.Contains(screen, token) {
		t.Fatalf("summary:\n%s", screen)
	}
	mcpAddKey(a, tcell.KeyEnter)
	if len(f.added) != 1 || f.added[0].Token != token || f.added[0].TokenEnv != "" {
		t.Fatalf("Add calls = %+v, want one draft carrying the token", f.added)
	}
	if a.settingsPicker.mcp.add != nil {
		t.Fatal("confirming kept the flow state holding the token")
	}
	if screen := mcpAddScreen(t, a); strings.Contains(screen, token) {
		t.Fatalf("after confirming the screen shows the token:\n%s", screen)
	}
}

func mcpAddCurrentChoice(a *App) int { return a.settingsPicker.mcp.add.choices.GetCurrentItem() }

func TestMCPCredential_BackKeepsValues(t *testing.T) {
	for _, tc := range []struct {
		name   string
		choice int
		value  string
		draft  MCPServerDraft
	}{
		{"token", 2, "Zq9-secret-TOKEN", MCPServerDraft{Token: "Zq9-secret-TOKEN"}},
		{"variable", 3, "MCP_TOKEN", MCPServerDraft{TokenEnv: "MCP_TOKEN"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, f := openMCPCredentialStep(t, "https://mcp.example.com/mcp", nil)
			pickMCPAddChoice(a, tc.choice)
			a.app.SetFocus(a.settingsPicker.mcp.add.field)
			for _, r := range tc.value[:4] {
				mcpAddRune(a, r)
			}
			a.HandleEsc()
			if mcpAddCurrentChoice(a) != tc.choice {
				t.Fatalf("value → choices: cursor %d, want %d", mcpAddCurrentChoice(a), tc.choice)
			}
			pickMCPAddChoice(a, tc.choice)
			if got := a.settingsPicker.mcp.add.field.GetText(); got != tc.value[:4] {
				t.Fatalf("value → choices → value: field %q, want the partly typed %q", got, tc.value[:4])
			}
			enterMCPAddLine(a, tc.value)
			finishMCPAddToSummary(t, a)
			a.HandleEsc()
			pickMCPAddChoice(a, mcpAddCurrentChoice(a))
			if got := a.settingsPicker.mcp.add.field.GetText(); got != tc.value {
				t.Fatalf("summary → choices → value: field %q, want %q", got, tc.value)
			}
			if tc.choice == 2 && strings.Contains(mcpAddScreen(t, a), tc.value) {
				t.Fatal("restored token shown unmasked")
			}
			a.HandleEsc()
			a.HandleEsc()
			pressMCPAddNext(a)
			if mcpAddCurrentChoice(a) != tc.choice {
				t.Fatalf("form → choices: cursor %d, want %d", mcpAddCurrentChoice(a), tc.choice)
			}
			pickMCPAddChoice(a, tc.choice)
			mcpAddKey(a, tcell.KeyEnter)
			finishMCPAddToSummary(t, a)
			mcpAddKey(a, tcell.KeyEnter)
			if len(f.added) != 1 || f.added[0].Token != tc.draft.Token || f.added[0].TokenEnv != tc.draft.TokenEnv {
				t.Fatalf("Add calls = %+v, want credential %+v", f.added, tc.draft)
			}
		})
	}
}

func TestMCPCredential_BackKeepsBrowserSignIn(t *testing.T) {
	a, f := openMCPCredentialStep(t, "https://mcp.example.com/mcp", nil)
	pickMCPAddChoice(a, 1)
	finishMCPAddToSummary(t, a)
	a.HandleEsc()
	if mcpAddCurrentChoice(a) != 1 {
		t.Fatalf("summary → choices: cursor %d, want browser sign-in", mcpAddCurrentChoice(a))
	}
	a.HandleEsc()
	pressMCPAddNext(a)
	if mcpAddCurrentChoice(a) != 1 {
		t.Fatalf("form → choices: cursor %d, want browser sign-in", mcpAddCurrentChoice(a))
	}
	mcpAddKey(a, tcell.KeyEnter)
	if screen := finishMCPAddToSummary(t, a); !strings.Contains(screen, "sign-in: browser") {
		t.Fatalf("summary:\n%s", screen)
	}
	mcpAddKey(a, tcell.KeyEnter)
	if len(f.added) != 1 || !f.added[0].BrowserSignIn {
		t.Fatalf("Add calls = %+v, want browser sign-in", f.added)
	}
}

func TestMCPCredential_BackKeepsReplacement(t *testing.T) {
	existing := func(string) (string, string, bool) { return "https://a.example.com", "", true }
	a, f := openMCPCredentialStep(t, "https://a.example.com/mcp", existing)
	pickMCPAddChoice(a, 1)
	pickMCPAddChoice(a, 0)
	enterMCPAddLine(a, "new-value")
	finishMCPAddToSummary(t, a)
	a.HandleEsc()
	if mcpAddCurrentChoice(a) != 1 {
		t.Fatalf("summary → keep/replace: cursor %d, want replace", mcpAddCurrentChoice(a))
	}
	pickMCPAddChoice(a, 1)
	if mcpAddCurrentChoice(a) != 0 {
		t.Fatalf("replace choices: cursor %d, want token", mcpAddCurrentChoice(a))
	}
	pickMCPAddChoice(a, 0)
	if got := a.settingsPicker.mcp.add.field.GetText(); got != "new-value" {
		t.Fatalf("replacement token = %q, want new-value", got)
	}
	mcpAddKey(a, tcell.KeyEnter)
	mcpAddKey(a, tcell.KeyEnter)
	if len(f.added) != 1 || f.added[0].Token != "new-value" {
		t.Fatalf("Add calls = %+v, want the replacement token", f.added)
	}
}

func TestMCPCredential_NewOriginStartsEmpty(t *testing.T) {
	a, f := openMCPCredentialStep(t, "https://mcp.example.com/mcp", nil)
	pickMCPAddChoice(a, 2)
	enterMCPAddLine(a, "first-origin-token")
	a.HandleEsc()
	a.HandleEsc()
	a.settingsPicker.mcp.add.url.SetText("https://other.example.com/mcp")
	pressMCPAddNext(a)
	if mcpAddCurrentChoice(a) != 0 {
		t.Fatalf("new origin: cursor %d, want the first choice", mcpAddCurrentChoice(a))
	}
	pickMCPAddChoice(a, 2)
	if got := a.settingsPicker.mcp.add.field.GetText(); got != "" {
		t.Fatalf("new origin: token field %q, want empty", got)
	}
	a.HandleEsc()
	pickMCPAddChoice(a, 0)
	mcpAddKey(a, tcell.KeyEnter)
	if len(f.added) != 1 || f.added[0].Token != "" || f.added[0].URL != "https://other.example.com/mcp" {
		t.Fatalf("Add calls = %+v, want no token for the new origin", f.added)
	}
}

func TestMCPCredential_VariableAndNoneSummaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		choice int
		value  string
		line   string
		draft  MCPServerDraft
	}{
		{"variable", 3, "MCP_TOKEN", "credential: token from MCP_TOKEN for https://mcp.example.com", MCPServerDraft{TokenEnv: "MCP_TOKEN"}},
		{"none", 0, "", "credential: none", MCPServerDraft{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, f := openMCPCredentialStep(t, "https://mcp.example.com/mcp", nil)
			pickMCPAddChoice(a, tc.choice)
			if tc.value != "" {
				enterMCPAddLine(a, tc.value)
			}
			if screen := finishMCPAddToSummary(t, a); !strings.Contains(screen, tc.line) {
				t.Fatalf("summary missing %q:\n%s", tc.line, screen)
			}
			mcpAddKey(a, tcell.KeyEnter)
			if len(f.added) != 1 || f.added[0].Token != tc.draft.Token || f.added[0].TokenEnv != tc.draft.TokenEnv {
				t.Fatalf("Add calls = %+v, want credential %+v", f.added, tc.draft)
			}
		})
	}
}

func TestMCPCredential_RefusedAtTheStep(t *testing.T) {
	for _, tc := range []struct {
		name   string
		choice int
		value  string
	}{
		{"empty token", 2, ""},
		{"variable 1BAD", 3, "1BAD"},
		{"variable A-B", 3, "A-B"},
		{"variable A B", 3, "A B"},
		{"empty variable", 3, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, f := openMCPCredentialStep(t, "https://mcp.example.com/mcp", nil)
			pickMCPAddChoice(a, tc.choice)
			enterMCPAddLine(a, tc.value)
			fl := a.settingsPicker.mcp.add
			if fl.step != "credential" || fl.msg.GetText(false) == "" || fl.draft.Token != "" || fl.draft.TokenEnv != "" {
				t.Fatalf("step %q, message %q, draft %+v; want the error shown at the credential step", fl.step, fl.msg.GetText(false), fl.draft)
			}
			if screen := mcpAddScreen(t, a); !strings.Contains(screen, fl.msg.GetText(false)) {
				t.Fatalf("error not on screen:\n%s", screen)
			}
			a.HandleEsc()
			if len(f.added) != 0 {
				t.Fatalf("refused credential reached Add: %+v", f.added)
			}
		})
	}
}

func TestMCPCredential_ExistingEntryKeepOrReplace(t *testing.T) {
	const url = "https://a.example.com:443/mcp"
	for _, tc := range []struct {
		name     string
		tokenEnv string
		shown    string
		replace  bool
		line     string
		draft    MCPServerDraft
	}{
		{"keep token", "", "https://a.example.com: token", false, "credential: keep existing for https://a.example.com", MCPServerDraft{}},
		{"keep variable", "WORK_TOKEN", "https://a.example.com: token from WORK_TOKEN", false, "credential: keep existing for https://a.example.com", MCPServerDraft{}},
		{"replace token", "", "https://a.example.com: token", true, "credential: token for https://a.example.com (hidden)", MCPServerDraft{Token: "new-value"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			existing := func(u string) (string, string, bool) {
				asked = append(asked, u)
				return "https://a.example.com", tc.tokenEnv, true
			}
			a, f := openMCPCredentialStep(t, url, existing)
			if !slices.Equal(asked, []string{url}) {
				t.Fatalf("ExistingCredential asked about %q, want %q", asked, url)
			}
			if screen := mcpAddScreen(t, a); !strings.Contains(screen, tc.shown) {
				t.Fatalf("existing entry %q not shown:\n%s", tc.shown, screen)
			}
			if got, want := mcpAddChoiceTexts(a), []string{"keep", "replace"}; !slices.Equal(got, want) {
				t.Fatalf("choices = %q, want %q", got, want)
			}
			if tc.replace {
				pickMCPAddChoice(a, 1)
				if got, want := mcpAddChoiceTexts(a), []string{"token", "token from environment variable"}; !slices.Equal(got, want) {
					t.Fatalf("replace choices = %q, want %q", got, want)
				}
				pickMCPAddChoice(a, 0)
				enterMCPAddLine(a, "new-value")
			} else {
				pickMCPAddChoice(a, 0)
			}
			screen := finishMCPAddToSummary(t, a)
			if !strings.Contains(screen, tc.line) || strings.Contains(screen, "new-value") {
				t.Fatalf("summary missing %q or showing the token:\n%s", tc.line, screen)
			}
			mcpAddKey(a, tcell.KeyEnter)
			if len(f.added) != 1 || f.added[0].Token != tc.draft.Token || f.added[0].TokenEnv != tc.draft.TokenEnv {
				t.Fatalf("Add calls = %+v, want credential %+v", f.added, tc.draft)
			}
		})
	}
}
