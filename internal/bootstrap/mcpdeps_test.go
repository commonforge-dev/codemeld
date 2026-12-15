package bootstrap

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/securitystate"
	"codemeld.dev/codemeld/internal/trust"
	"codemeld.dev/codemeld/internal/tui"
)

const mcpPagePlanLine = "Plan ticked: its tools can run in Plan mode; Plan mode cannot check what they do"

func mcpPageResult(t *testing.T, trusted bool) (*BootstrapResult, *mcpTestServer) {
	t.Helper()
	home, project := t.TempDir(), t.TempDir()
	docs := newMCPTestServer(t, mcpTestOptions{extraTool: "lookup"})
	seedMCPStore(t, home,
		mcpapproval.Entry{ProjectRoot: project, ID: "docs", Decision: "approved", Modes: []string{"plan", "build"}, URL: docs.url()},
		mcpapproval.Entry{ProjectRoot: project, ID: "nope", Decision: "declined", URL: "https://nope.example.com/mcp"})
	result := mcpTUIResult(t, home, project, map[string]string{
		"docs": docs.url(), "other": "https://other.example.com/mcp", "nope": "https://nope.example.com/mcp",
	}, "docs", "other", "nope")
	local := config.LocalSettingsPath(project)
	if err := os.WriteFile(local, []byte("mcp_servers:\n  - name: mine\n    id: mine\n    url: https://mine.example.com/mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	global := map[string]any{"permissions": []any{
		map[string]any{"kind": "direct", "subject": "ls", "path_scope": "*", "grant_kind": "global"},
	}}
	composeRoot, layers := project, append(result.ConfigLayerPaths, local)
	if !trusted {
		composeRoot, layers = "", []string{SettingsPath(home)}
	}
	composition, err := defaultComposeConfig(global, composeRoot)
	if err != nil {
		t.Fatalf("compose: %v", err)
	}
	result.Config, result.ConfigLayerPaths = composition.Config, layers
	result.SettingsLayers = []securitystate.LayerSnapshot{{Kind: securitystate.LayerGlobal, Path: SettingsPath(home), Present: true, Raw: global}}
	result.TrustDecision = trust.Decision{Trusted: trusted, Root: project}
	return result, docs
}

func awaitMCPPage(t *testing.T, app *tui.App, want string) {
	t.Helper()
	var got string
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if !app.SubmitInput("/mcp") {
			t.Fatalf("/mcp rejected; notice %q", app.NoticeText())
		}
		if got = app.MCPPageTextForTest(); got == want {
			return
		}
		app.HandleEsc()
	}
	t.Fatalf("MCP page = %q, want %q", got, want)
}

func TestMCPCommand_OpensPageWithLiveServerState(t *testing.T) {
	result, docs := mcpPageResult(t, true)
	home, root := result.Home, result.ProjectRoot
	page := strings.Join([]string{
		mcpPagePlanLine,
		"docs    connected",
		"other   not approved",
		"nope    declined",
		"mine    not approved",
		"add a   modes m   revoke y   pause p   rename n   remove r   details enter   esc close",
	}, "\n")

	t.Cleanup(swapRunApp(func(app *tui.App) error {
		awaitMCPPage(t, app, page)

		wantDetail := strings.Join([]string{
			"docs",
			"id: docs",
			"status: connected",
			"declared in: settings.yaml",
			"url: " + docs.URL + "/mcp",
			"modes: Plan, Build",
			"tools: 2, 0 skipped",
			"  echo",
			"  lookup",
			"approvals: " + home + "/.codemeld/global/approved-mcp-servers.yaml",
			"declared in: " + root + "/.codemeld/settings.yaml",
		}, "\n")
		if got := app.MCPRowDetailForTest(0); got != wantDetail {
			t.Fatalf("row 0 details = %q, want %q", got, wantDetail)
		}
		app.HandleEsc()
		if got := app.MCPPageTextForTest(); got != page || app.SettingsOverlayText() == "" {
			t.Fatalf("after Esc from details: page %q, settings overlay %q; want the MCP page with the overlay open", got, app.SettingsOverlayText())
		}
		app.HandleEsc()
		if app.MCPPageTextForTest() != "" || app.SettingsOverlayText() != "" {
			t.Fatal("second Esc left the directly opened MCP page or the settings overlay open")
		}

		if !app.SubmitInput("/settings") {
			t.Fatalf("/settings rejected; notice %q", app.NoticeText())
		}
		if !app.OpenMCPRowForTest() || app.MCPPageTextForTest() == "" {
			t.Fatal("the settings tab's MCP servers row did not open the MCP page")
		}
		app.HandleEsc()
		if app.MCPPageTextForTest() != "" || app.SettingsOverlayText() == "" {
			t.Fatalf("Esc from the MCP page: page %q, settings overlay %q; want only the page closed", app.MCPPageTextForTest(), app.SettingsOverlayText())
		}
		app.HandleEsc()
		return nil
	}))
	if err := StartTUI(context.Background(), result, io.Discard); err != nil {
		t.Fatalf("StartTUI: %v", err)
	}
}

func TestMCPCommand_UntrustedProjectShowsNoServers(t *testing.T) {
	result, docs := mcpPageResult(t, false)

	t.Cleanup(swapRunApp(func(app *tui.App) error {
		if !app.SubmitInput("/mcp") {
			t.Fatalf("/mcp rejected; notice %q", app.NoticeText())
		}
		want := "\nproject settings are not loaded: this project is not trusted\ndetails enter   esc close"
		if got := app.MCPPageTextForTest(); got != want {
			t.Fatalf("MCP page = %q, want %q", got, want)
		}
		app.HandleEsc()
		return nil
	}))
	if err := StartTUI(context.Background(), result, io.Discard); err != nil {
		t.Fatalf("StartTUI: %v", err)
	}
	if got := docs.seen(); len(got) != 0 {
		t.Fatalf("docs server got requests %v in an untrusted project", got)
	}
}
