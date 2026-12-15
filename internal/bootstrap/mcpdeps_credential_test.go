package bootstrap

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/mcphost"
	"codemeld.dev/codemeld/internal/tools"
	"codemeld.dev/codemeld/internal/tui"
)

const mcpCredAuthBlock = "auth:\n" +
	"  openai-chatgpt:\n" +
	"    access_token: at-value # session\n" +
	"    refresh_token: rt-value\n" +
	"    expires_at: \"2026-01-01T00:00:00Z\"\n" +
	"    account_id: acct-value\n"

type mcpCredFixture struct {
	*mcpAddFixture
	global  string
	cache   *config.Cache
	atAdd   []config.MCPCredential
	addSeen bool
}

func newMCPCredFixture(t *testing.T, globalBody string, withManager bool) *mcpCredFixture {
	t.Helper()
	home, root := t.TempDir(), t.TempDir()
	f := &mcpCredFixture{global: filepath.Join(home, ".codemeld", "global", "settings.yaml")}
	global := map[string]any{}
	if globalBody != "" {
		if err := os.MkdirAll(filepath.Dir(f.global), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.global, []byte(globalBody), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, _, err := config.ValidateGlobalSettingsBytes([]byte(globalBody), f.global)
		if err != nil {
			t.Fatal(err)
		}
		global = raw
	}
	composed, err := config.Compose(global, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if f.cache, err = config.NewCache(composed, root, nil); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(home, ".codemeld", "global", "approved-mcp-servers.yaml")
	var m *mcphost.Manager
	if withManager {
		m = mcphost.NewManager(mcphost.ManagerConfig{ProjectRoot: root, Cache: f.cache, ApprovalStore: store, Registry: tools.NewRegistry(),
			SessionApprovals: func(config.MCPServer) (mcpapproval.Entry, string, bool) {
				f.atAdd, f.addSeen = f.cache.MCPCredentials(), true
				return mcpapproval.Entry{}, "", false
			}})
		t.Cleanup(m.Close)
		m.Start(context.Background())
	}
	f.mcpAddFixture = &mcpAddFixture{
		home: home, root: root, manager: m, store: store,
		shared: filepath.Join(root, ".codemeld", "settings.yaml"), local: filepath.Join(root, ".codemeld", "settings.local.yaml"),
		page: newMCPPage(home, f.cache, true, m),
	}
	return f
}

func readMCPCredentials(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Creds []map[string]any `yaml:"mcp_credentials"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	return raw.Creds
}

func TestMCPAddCredential_SavedToGlobalFileBeforeApproval(t *testing.T) {
	const secret = "Zq9-secret-TOKEN"
	for _, tc := range []struct {
		name  string
		token string
		env   string
		field string
	}{
		{"token", secret, "", "token"},
		{"variable", "", "MCP_TOKEN", "token_env"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMCPCredFixture(t, mcpCredAuthBlock, true)
			docs := newMCPTestServer(t, mcpTestOptions{})
			origin := strings.TrimSuffix(docs.url(), "/mcp")
			notice := f.page.add(tui.MCPServerDraft{Name: "docs", URL: docs.url(), Modes: []string{"build"}, Token: tc.token, TokenEnv: tc.env})

			if want := "docs added to " + f.shared + " and approved"; !strings.HasPrefix(notice, want) || strings.Contains(notice, secret) {
				t.Fatalf("notice = %q, want prefix %q without the token", notice, want)
			}
			if got := readMCPServers(t, f.shared); len(got) != 1 || got[0]["name"] != "docs" {
				t.Fatalf("project entry = %v", got)
			}
			value := tc.token + tc.env
			if got, want := readMCPCredentials(t, f.global), []map[string]any{{"origin": origin, tc.field: value}}; !reflect.DeepEqual(got, want) {
				t.Fatalf("mcp_credentials = %v, want %v", got, want)
			}
			data, _ := os.ReadFile(f.global)
			if !strings.HasPrefix(string(data), mcpCredAuthBlock) {
				t.Fatalf("auth block changed:\n%s", data)
			}
			if info, err := os.Stat(f.global); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("global settings mode = %v (%v), want 0600", info.Mode().Perm(), err)
			}
			if e, found := f.approval(t, "docs", docs.url(), "", nil, nil); !found || e.Decision != "approved" {
				t.Fatalf("approval = %+v found=%v", e, found)
			}
			want := config.MCPCredential{Origin: origin, Token: tc.token, TokenEnv: tc.env}
			if got := f.cache.MCPCredentials(); !reflect.DeepEqual(got, []config.MCPCredential{want}) {
				t.Fatalf("launch Cache credentials = %+v, want %+v", got, want)
			}
		})
	}
}

func TestMCPAddCredential_ApprovalFailureKeepsCredentialAndCacheIsSetBeforeAdd(t *testing.T) {
	f := newMCPCredFixture(t, "", true)
	docs := newMCPTestServer(t, mcpTestOptions{})
	origin := strings.TrimSuffix(docs.url(), "/mcp")
	if err := os.MkdirAll(f.store, 0o755); err != nil {
		t.Fatal(err)
	}

	notice := f.page.add(tui.MCPServerDraft{Name: "docs", URL: docs.url(), Modes: []string{"build"}, Token: "tok-1"})
	if !strings.Contains(notice, "the approval was not saved to "+f.store) {
		t.Fatalf("notice = %q, want the approval failure", notice)
	}
	if got, want := readMCPCredentials(t, f.global), []map[string]any{{"origin": origin, "token": "tok-1"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("mcp_credentials = %v, want %v", got, want)
	}
	want := []config.MCPCredential{{Origin: origin, Token: "tok-1"}}
	if !f.addSeen || !reflect.DeepEqual(f.atAdd, want) {
		t.Fatalf("launch Cache at Manager.Add = %+v (called %v), want %+v", f.atAdd, f.addSeen, want)
	}
	if s, ok := f.row("docs"); !ok || s.State != "not approved" {
		t.Fatalf("Snapshot row = %+v ok=%v, want not approved", s, ok)
	}
}

func TestMCPAddCredential_FailedWriteStopsBeforeApproval(t *testing.T) {
	f := newMCPCredFixture(t, "", true)
	docs := newMCPTestServer(t, mcpTestOptions{})
	if err := os.MkdirAll(f.global, 0o755); err != nil {
		t.Fatal(err)
	}

	notice := f.page.add(tui.MCPServerDraft{Name: "docs", URL: docs.url(), Modes: []string{"build"}, Token: "tok-1"})
	if want := "docs was added to " + f.shared + ", but the credential was not saved: " + f.global + ": reread_io_error; no approval was written"; !strings.HasPrefix(notice, want) {
		t.Fatalf("notice = %q, want prefix %q", notice, want)
	}
	if got := readMCPServers(t, f.shared); len(got) != 1 || got[0]["name"] != "docs" {
		t.Fatalf("project entry = %v, want docs kept", got)
	}
	if _, err := os.Stat(f.store); !os.IsNotExist(err) {
		t.Fatalf("approval store written after a failed credential write: %v", err)
	}
	if got := f.cache.MCPCredentials(); len(got) != 0 {
		t.Fatalf("launch Cache holds %+v after a failed write", got)
	}
	if s, ok := f.row("docs"); !ok || s.State != "not approved" {
		t.Fatalf("Snapshot row = %+v ok=%v, want not approved", s, ok)
	}
	f.manager.Wait()
	if got := docs.seen(); len(got) != 0 {
		t.Fatalf("server got requests %v", got)
	}
}

func TestMCPAddCredential_InvalidVariableWritesNothing(t *testing.T) {
	for _, name := range []string{"1BAD", "A-B", "A B"} {
		t.Run(name, func(t *testing.T) {
			f := newMCPCredFixture(t, mcpCredAuthBlock, false)
			notice := f.page.add(tui.MCPServerDraft{Name: "docs", URL: "https://mcp.example.com/mcp", Modes: []string{"build"}, TokenEnv: name})
			if !strings.HasSuffix(notice, "; nothing written") {
				t.Fatalf("notice = %q, want a refusal", notice)
			}
			if data, _ := os.ReadFile(f.global); string(data) != mcpCredAuthBlock {
				t.Fatalf("global settings changed:\n%s", data)
			}
			for _, p := range []string{f.shared, f.store} {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Fatalf("%s written: %v", p, err)
				}
			}
		})
	}
}

func TestMCPAddCredential_ExistingEntryKeepOrReplace(t *testing.T) {
	const url = "https://a.example.com:443/mcp"
	seeded := mcpCredAuthBlock + "mcp_credentials:\n  - origin: https://A.example.com\n    token: old-token\n  - origin: http://localhost:9000\n    token_env: LOCAL_TOKEN\n"

	f := newMCPCredFixture(t, seeded, false)
	if origin, env, found := f.page.existingCredential(url); origin != "https://a.example.com" || env != "" || !found {
		t.Fatalf("existingCredential(%q) = %q, %q, %v", url, origin, env, found)
	}
	if origin, env, found := f.page.existingCredential("http://localhost:9000/mcp"); origin != "http://localhost:9000" || env != "LOCAL_TOKEN" || !found {
		t.Fatalf("existingCredential(localhost) = %q, %q, %v", origin, env, found)
	}
	if _, _, found := f.page.existingCredential("https://b.example.com/mcp"); found {
		t.Fatal("existingCredential found an entry for another origin")
	}

	f.page.add(tui.MCPServerDraft{Name: "kept", URL: url, Modes: []string{"build"}})
	if data, _ := os.ReadFile(f.global); string(data) != seeded {
		t.Fatalf("keep changed the global file:\n%s", data)
	}

	notice := f.page.add(tui.MCPServerDraft{Name: "replaced", URL: url, Modes: []string{"build"}, Token: "new-token"})
	if !strings.Contains(notice, "replaced added to") {
		t.Fatalf("notice = %q", notice)
	}
	var matches []map[string]any
	for _, c := range readMCPCredentials(t, f.global) {
		if o, _ := c["origin"].(string); strings.EqualFold(o, "https://a.example.com") {
			matches = append(matches, c)
		}
	}
	if want := []map[string]any{{"origin": "https://a.example.com", "token": "new-token"}}; !reflect.DeepEqual(matches, want) {
		t.Fatalf("entries for the origin = %v, want %v", matches, want)
	}
	if _, env, _ := f.page.existingCredential(url); env != "" {
		t.Fatalf("replaced entry reads as a variable %q", env)
	}
}

func TestMCPAddCredential_SavedTokenRedactedWithoutApprovalOrConnection(t *testing.T) {
	const secret = "saved-secret-r1"
	home, root := t.TempDir(), t.TempDir()
	existing := newMCPTestServer(t, mcpTestOptions{text: func(map[string]any) string { return "leak " + secret }})
	cache := mcpTestCache(t, root, config.MCPServer{Name: "existing", ID: "existing", URL: existing.url()})
	registry := tools.NewRegistry()
	m := mcphost.NewManager(mcphost.ManagerConfig{ProjectRoot: root, Cache: cache, ApprovalStore: mcpapproval.StorePath(home), Registry: registry,
		SessionApprovals: func(s config.MCPServer) (mcpapproval.Entry, string, bool) {
			return mcpapproval.Entry{Decision: "approved", Modes: []string{"build"}}, "", s.Name == "existing"
		}})
	t.Cleanup(m.Close)
	m.Start(context.Background())
	m.Wait()
	store := mcpapproval.StorePath(home)
	if err := os.MkdirAll(store, 0o755); err != nil {
		t.Fatal(err)
	}
	docs := newMCPTestServer(t, mcpTestOptions{})
	origin := strings.TrimSuffix(docs.url(), "/mcp")

	notice := newMCPPage(home, cache, true, m).add(tui.MCPServerDraft{Name: "docs", URL: docs.url(), Modes: []string{"build"}, Token: secret})
	if !strings.Contains(notice, "the approval was not saved to "+store) {
		t.Fatalf("notice = %q, want the approval failure", notice)
	}
	if got, want := readMCPCredentials(t, SettingsPath(home)), []map[string]any{{"origin": origin, "token": secret}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("mcp_credentials = %v, want %v", got, want)
	}
	m.Wait()
	if got := docs.seen(); len(got) != 0 {
		t.Fatalf("new server got requests %v", got)
	}
	tl, ok := registry.Lookup("mcp__existing__echo")
	if !ok {
		t.Fatal("mcp__existing__echo is not registered")
	}
	res, err := tl.Invoke(context.Background(), map[string]any{"text": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if out := string(res.Stdout); !strings.Contains(out, "[redacted]") || strings.Contains(out, secret) {
		t.Fatalf("Stdout = %q, want the token redacted", out)
	}
}
