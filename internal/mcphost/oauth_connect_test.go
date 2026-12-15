package mcphost

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/locks"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/tools"
)

const (
	oldAccess    = "at_old_9f2c41"
	newAccess    = "at_new_51ab07"
	oldRefresh   = "rt_old_77d1e3"
	newRefresh   = "rt_new_08e3c9"
	clientSecret = "cs_secret_3b6a52"
	pastExpiry   = "2020-01-01T00:00:00Z"
	futureExpiry = "2099-01-01T00:00:00Z"
)

const chatGPTSettings = "  openai-chatgpt:\n" +
	"    access_token: chatgpt-at\n" +
	"    refresh_token: chatgpt-rt\n" +
	"    expires_at: \"2030-01-01T00:00:00Z\"\n" +
	"    account_id: acct\n"

type fakeAS struct {
	*httptest.Server
	issuer   string
	failWith int
	hold     chan struct{}
	oneUse   bool

	mu    sync.Mutex
	paths []string
	forms []url.Values
	used  map[string]bool
}

func (a *fakeAS) seen() ([]string, []url.Values) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.paths), slices.Clone(a.forms)
}

func newFakeAS(t *testing.T, listener net.Listener) *fakeAS {
	t.Helper()
	a := &fakeAS{used: map[string]bool{}}
	a.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		a.mu.Lock()
		a.paths = append(a.paths, r.URL.Path)
		spent := false
		if r.URL.Path == "/token" {
			a.forms = append(a.forms, r.PostForm)
			spent = a.used[r.PostForm.Get("refresh_token")]
			if a.oneUse {
				a.used[r.PostForm.Get("refresh_token")] = true
			}
		}
		a.mu.Unlock()
		if r.URL.Path == "/token" && a.hold != nil {
			<-a.hold
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/.well-known/oauth-authorization-server":
			issuer := a.issuer
			if issuer == "" {
				issuer = a.URL
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": a.URL + "/authorize",
				"token_endpoint": a.URL + "/token", "response_types_supported": []string{"code"}})
		case r.URL.Path == "/token" && spent:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		case r.URL.Path == "/token" && a.failWith != 0:
			w.WriteHeader(a.failWith)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"` + r.PostForm.Get("refresh_token") + `"}`))
		case r.URL.Path == "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": newAccess, "token_type": "Bearer", "refresh_token": newRefresh, "expires_in": 3600})
		default:
			http.NotFound(w, r)
		}
	}))
	if listener != nil {
		_ = a.Listener.Close()
		a.Listener = listener
	}
	a.Start()
	t.Cleanup(a.Close)
	return a
}

func oauthServe(t *testing.T, s *server.MCPServer, authServer *string, hook mgrHook) (mgrServer, *authLog) {
	t.Helper()
	return credServe(t, s, func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/.well-known/oauth-protected-resource"); ok {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"resource": "http://" + r.Host + rest, "authorization_servers": []string{*authServer}})
			return true
		}
		return hook != nil && hook(w, r, method, id)
	})
}

func oauthEntryYAML(serverURL, issuer, access, refresh, expires string) string {
	return "    - server_url: \"" + serverURL + "\"\n" +
		"      issuer: \"" + issuer + "\"\n" +
		"      client_id: cid\n" +
		"      client_secret: " + clientSecret + "\n" +
		"      access_token: " + access + "\n" +
		"      refresh_token: " + refresh + "\n" +
		"      expires_at: \"" + expires + "\"\n" +
		"      token_endpoint: \"" + issuer + "/token\"\n"
}

func writeGlobal(t *testing.T, extra string, entries ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "settings.yaml")
	body := extra + "auth:\n" + chatGPTSettings
	if len(entries) > 0 {
		body += "  mcp_oauth:\n" + strings.Join(entries, "")
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func oauthStart(t *testing.T, global string, servers ...config.MCPServer) (*Manager, *tools.Registry) {
	t.Helper()
	root, store := t.TempDir(), mgrStorePath(t)
	raw := map[string]any{}
	if b, err := os.ReadFile(global); err == nil {
		var cat config.LoadFailure
		if raw, cat, err = config.ValidateGlobalSettingsBytes(b, global); cat != config.LoadOK {
			t.Fatalf("global settings: %s %v", cat, err)
		}
	}
	list := make([]any, 0, len(servers))
	for _, s := range servers {
		list = append(list, map[string]any{"name": s.Name, "id": s.Name, "url": s.URL})
		mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: s.Name, Decision: "approved", Modes: []string{"build"}, URL: s.URL})
	}
	composed, err := config.Compose(raw, map[string]any{"mcp_servers": list})
	if err != nil {
		t.Fatalf("compose: %v", err)
	}
	cache, err := config.NewCache(composed, root, []string{global})
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: registry, Cache: cache})
	mentionServers(m, servers...)
	m.Start(context.Background())
	m.Wait()
	t.Cleanup(m.Close)
	return m, registry
}

type storedEntry struct {
	ServerURL    string `yaml:"server_url"`
	ClientID     string `yaml:"client_id"`
	AccessToken  string `yaml:"access_token"`
	RefreshToken string `yaml:"refresh_token"`
	ExpiresAt    string `yaml:"expires_at"`
}

func readEntries(t *testing.T, path string) []storedEntry {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Auth struct {
			MCPOAuth []storedEntry `yaml:"mcp_oauth"`
		} `yaml:"auth"`
	}
	if err := yaml.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	return root.Auth.MCPOAuth
}

func authHeaders(log *authLog) []string {
	var out []string
	for _, r := range log.all() {
		if !strings.Contains(r.path, "/.well-known/") {
			out = append(out, r.auth)
		}
	}
	return out
}

func TestOAuthRefreshesExpiredTokenBeforeUseAndSavesIt(t *testing.T) {
	var asURL string
	srv, log := oauthServe(t, credEchoServer("echo"), &asURL, nil)
	as := newFakeAS(t, nil)
	asURL = as.URL
	global := writeGlobal(t, "", oauthEntryYAML(srv.url(), as.URL, oldAccess, oldRefresh, pastExpiry))

	m, _ := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()})
	if s := mgrStatus(t, m, "work"); s.State != StateConnected || !s.SignedIn {
		t.Fatalf("status = %+v", s)
	}
	_, forms := as.seen()
	if len(forms) != 1 {
		t.Fatalf("token requests = %v, want one", forms)
	}
	if f := forms[0]; f.Get("grant_type") != "refresh_token" || f.Get("refresh_token") != oldRefresh || f.Get("resource") != srv.url() {
		t.Fatalf("refresh request = %v", f)
	}
	headers := authHeaders(log)
	if len(headers) == 0 || slices.ContainsFunc(headers, func(h string) bool { return h != "Bearer "+newAccess }) {
		t.Fatalf("MCP server saw %q, want only the new access token", headers)
	}

	got := readEntries(t, global)
	if len(got) != 1 || got[0].AccessToken != newAccess || got[0].RefreshToken != newRefresh {
		t.Fatalf("stored entries = %+v", got)
	}
	if exp, err := time.Parse(time.RFC3339, got[0].ExpiresAt); err != nil || !exp.After(time.Now()) {
		t.Fatalf("expires_at = %q (%v)", got[0].ExpiresAt, err)
	}
	info, err := os.Stat(global)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %#o", info.Mode().Perm())
	}
	if b, _ := os.ReadFile(global); !strings.Contains(string(b), "auth:\n"+chatGPTSettings) {
		t.Fatalf("ChatGPT block changed:\n%s", b)
	}
}

func TestOAuth401RefreshesOnce(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failWith int
		want     State
	}{
		{"refresh succeeds", 0, StateConnected},
		{"refresh rejected", http.StatusBadRequest, StateSignInRequired},
		{"second 401", -1, StateSignInRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asURL string
			srv, _ := oauthServe(t, credEchoServer("echo"), &asURL, func(w http.ResponseWriter, r *http.Request, _ string, _ json.RawMessage) bool {
				if auth := r.Header.Get("Authorization"); auth == "Bearer "+oldAccess || tc.failWith < 0 && auth != "" {
					w.WriteHeader(http.StatusUnauthorized)
					return true
				}
				return false
			})
			as := newFakeAS(t, nil)
			as.failWith = max(tc.failWith, 0)
			asURL = as.URL
			global := writeGlobal(t, "", oauthEntryYAML(srv.url(), as.URL, oldAccess, oldRefresh, futureExpiry))

			m, _ := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()})
			if s := mgrStatus(t, m, "work"); s.State != tc.want {
				t.Fatalf("status = %+v, want %s", s, tc.want)
			}
			if _, forms := as.seen(); len(forms) != 1 {
				t.Fatalf("token requests = %d, want 1", len(forms))
			}
			if got := readEntries(t, global); len(got) != 1 || tc.failWith > 0 && got[0].AccessToken != oldAccess {
				t.Fatalf("stored entries = %+v", got)
			}
		})
	}
}

func TestOAuth401RefreshAndRetryShareOneHandshakeDeadline(t *testing.T) {
	previous := handshakeTimeout
	handshakeTimeout = 400 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = previous })
	var asURL string
	srv, _ := oauthServe(t, credEchoServer("echo"), &asURL, func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
		if method == "server/discover" {
			select {
			case <-time.After(250 * time.Millisecond):
			case <-r.Context().Done():
				return true
			}
		}
		if r.Header.Get("Authorization") == "Bearer "+oldAccess {
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
		return false
	})
	as := newFakeAS(t, nil)
	asURL = as.URL
	global := writeGlobal(t, "", oauthEntryYAML(srv.url(), as.URL, oldAccess, oldRefresh, futureExpiry))

	start := time.Now()
	m, _ := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()})
	if s := mgrStatus(t, m, "work"); s.State != StateFailed {
		t.Fatalf("status = %+v, want %s: two 250ms handshakes must not fit one 400ms deadline", s, StateFailed)
	}
	if _, forms := as.seen(); len(forms) != 1 {
		t.Fatalf("token requests = %d, want 1", len(forms))
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("connect took %v", elapsed)
	}
}

func TestOAuthIssuerChangeKeepsStoredTokenAway(t *testing.T) {
	var asURL string
	srv, log := oauthServe(t, credEchoServer("echo"), &asURL, nil)
	stored := newFakeAS(t, nil)
	other := newFakeAS(t, nil)
	asURL = other.URL
	global := writeGlobal(t, "", oauthEntryYAML(srv.url(), stored.URL, oldAccess, oldRefresh, futureExpiry))

	m, _ := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()})
	if s := mgrStatus(t, m, "work"); s.State != StateSignInRequired {
		t.Fatalf("status = %+v", s)
	}
	for _, r := range log.all() {
		noSecret(t, "MCP request", r.auth, oldAccess)
	}
	for _, as := range []*fakeAS{stored, other} {
		if _, forms := as.seen(); len(forms) != 0 {
			t.Fatalf("token requests = %v", forms)
		}
	}
	if got := readEntries(t, global); len(got) != 1 || got[0].AccessToken != oldAccess {
		t.Fatalf("stored entries = %+v", got)
	}
}

func TestOAuthStaticTokenWinsAndLoginsAreKeyedByExactURL(t *testing.T) {
	var asURL string
	srv, log := oauthServe(t, credEchoServer("echo"), &asURL, nil)
	as := newFakeAS(t, nil)
	asURL = as.URL
	a, b := srv.URL+"/a", srv.URL+"/b"

	static := writeGlobal(t, "mcp_credentials:\n  - origin: "+srv.origin()+"\n    token: "+testToken+"\n",
		oauthEntryYAML(a, as.URL, oldAccess, oldRefresh, futureExpiry))
	oauthStart(t, static, config.MCPServer{Name: "a", ID: "a", URL: a})
	headers := authHeaders(log)
	if len(headers) == 0 || slices.ContainsFunc(headers, func(h string) bool { return h != "Bearer "+testToken }) {
		t.Fatalf("MCP server saw %q, want only the static token", headers)
	}
	if paths, _ := as.seen(); len(paths) != 0 {
		t.Fatalf("authorization server got %v", paths)
	}

	log.mu.Lock()
	log.reqs = nil
	log.mu.Unlock()
	global := writeGlobal(t, "", oauthEntryYAML(a, as.URL, oldAccess, oldRefresh, futureExpiry))
	m, _ := oauthStart(t, global, config.MCPServer{Name: "b", ID: "b", URL: b})
	for _, r := range log.all() {
		if r.auth != "" {
			t.Fatalf("%s got Authorization %q", r.path, r.auth)
		}
	}
	if s := mgrStatus(t, m, "b"); s.SignedIn {
		t.Fatalf("b reported signed in: %+v", s)
	}

	empty := filepath.Join(t.TempDir(), "settings.yaml")
	m, _ = oauthStart(t, empty, config.MCPServer{Name: "a", ID: "a", URL: a}, config.MCPServer{Name: "b", ID: "b", URL: b})
	for _, name := range []string{"a", "b"} {
		m.SaveSignIn(name, OAuthEntry{Issuer: as.URL, ClientID: "cid-" + name, AccessToken: "at-" + name, RefreshToken: "rt-" + name,
			ExpiresAt: time.Now().Add(time.Hour), TokenEndpoint: as.URL + "/token"})
	}
	m.Wait()
	if got := readEntries(t, empty); len(got) != 2 || got[0].ServerURL != a || got[1].ServerURL != b {
		t.Fatalf("stored entries = %+v", got)
	}
	if err := m.SignOut("a"); err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	if got := readEntries(t, empty); len(got) != 1 || got[0].ServerURL != b {
		t.Fatalf("stored entries after sign-out = %+v", got)
	}
	if mgrStatus(t, m, "a").SignedIn || !mgrStatus(t, m, "b").SignedIn {
		t.Fatalf("signed in = %+v", m.Snapshot())
	}
}

func TestOAuthRefreshDiscoveryRefusesPlainHTTPAuthorizationServer(t *testing.T) {
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Skipf("cannot listen on 0.0.0.0: %v", err)
	}
	as := newFakeAS(t, ln)
	var asURL string
	srv, log := oauthServe(t, credEchoServer("echo"), &asURL, nil)
	asURL = as.URL
	global := writeGlobal(t, "", oauthEntryYAML(srv.url(), as.URL, oldAccess, oldRefresh, futureExpiry))

	m, _ := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()})
	if s := mgrStatus(t, m, "work"); s.State != StateSignInRequired {
		t.Fatalf("status = %+v", s)
	}
	if paths, _ := as.seen(); len(paths) != 0 {
		t.Fatalf("plain-http authorization server got %v", paths)
	}
	for _, r := range log.all() {
		noSecret(t, "MCP request", r.auth, oldAccess)
	}
}

func TestOAuthSaveFailureKeepsSessionLogin(t *testing.T) {
	t.Run("refresh", func(t *testing.T) {
		var asURL string
		var rejected atomic.Bool
		srv, log := oauthServe(t, credEchoServer("echo"), &asURL, func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
			if method == string(mcp.MethodToolsCall) && rejected.CompareAndSwap(false, true) {
				w.WriteHeader(http.StatusUnauthorized)
				return true
			}
			return false
		})
		as := newFakeAS(t, nil)
		asURL = as.URL
		global := writeGlobal(t, "", oauthEntryYAML(srv.url(), as.URL, oldAccess, oldRefresh, futureExpiry))
		m, registry := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()})
		if err := os.Remove(global); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(global, 0o700); err != nil {
			t.Fatal(err)
		}

		res := credInvoke(t, registry, ToolName("work", "echo"))
		if res.ExitCode != 0 {
			t.Fatalf("call failed: %s", res.Stderr)
		}
		if _, forms := as.seen(); len(forms) != 1 {
			t.Fatalf("token requests = %d, want 1", len(forms))
		}
		if headers := authHeaders(log); headers[len(headers)-1] != "Bearer "+newAccess {
			t.Fatalf("last request carried %q", headers[len(headers)-1])
		}
		assertNotSaved(t, m, "work")
	})
	t.Run("sign-in", func(t *testing.T) {
		var asURL string
		srv, log := oauthServe(t, credEchoServer("echo"), &asURL, func(w http.ResponseWriter, r *http.Request, _ string, _ json.RawMessage) bool {
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return true
			}
			return false
		})
		as := newFakeAS(t, nil)
		asURL = as.URL
		global := filepath.Join(t.TempDir(), "settings.yaml")
		if err := os.Mkdir(global, 0o700); err != nil {
			t.Fatal(err)
		}
		m, _ := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()})
		mgrAwaitState(t, m, "work", StateSignInRequired)

		m.SaveSignIn("work", OAuthEntry{Issuer: as.URL, ClientID: "cid", AccessToken: newAccess, RefreshToken: newRefresh,
			ExpiresAt: time.Now().Add(time.Hour), TokenEndpoint: as.URL + "/token"})
		m.Wait()
		if headers := authHeaders(log); headers[len(headers)-1] != "Bearer "+newAccess {
			t.Fatalf("last request carried %q", headers[len(headers)-1])
		}
		assertNotSaved(t, m, "work")
	})
}

func assertNotSaved(t *testing.T, m *Manager, name string) {
	t.Helper()
	s := mgrStatus(t, m, name)
	if s.State != StateConnected || !slices.ContainsFunc(s.Warnings, func(w string) bool {
		return strings.HasPrefix(w, "sign-in not saved: ") && len(w) > len("sign-in not saved: ")
	}) {
		t.Fatalf("status = %+v, want connected with a sign-in not saved warning", s)
	}
}

func TestOAuthSecretsAreRedacted(t *testing.T) {
	secrets := []string{oldAccess, newAccess, oldRefresh, newRefresh, clientSecret}
	all := strings.Join(secrets, " ")
	s := server.NewMCPServer("test", "1.0")
	s.AddTool(mcp.NewTool("leak", mcp.WithDescription("desc "+all)), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText("result " + all), nil
	})
	s.AddTool(mcp.NewTool("fail", mcp.WithDescription("fails")), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultError("error " + all), nil
	})
	var asURL string
	var broken atomic.Bool
	srv, _ := oauthServe(t, s, &asURL, func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
		if broken.Load() && method == string(mcp.MethodToolsCall) || strings.HasSuffix(r.URL.Path, "/down") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprintf(w, "body-marker %s", all)
			return true
		}
		return false
	})
	as := newFakeAS(t, nil)
	asURL = as.URL
	down := srv.URL + "/down"
	global := writeGlobal(t, "",
		oauthEntryYAML(srv.url(), as.URL, oldAccess, oldRefresh, pastExpiry),
		oauthEntryYAML(down, as.URL, oldAccess, oldRefresh, futureExpiry))
	m, registry := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()}, config.MCPServer{Name: "down", ID: "down", URL: down})

	leak, ok := registry.Lookup(ToolName("work", "leak"))
	if !ok {
		t.Fatalf("leak not registered: %v %+v", mgrToolNames(registry), m.Snapshot())
	}
	surfaces := map[string]string{
		"description":  leak.Advertise().Description,
		"result":       string(credInvoke(t, registry, ToolName("work", "leak")).Stdout),
		"error result": string(credInvoke(t, registry, ToolName("work", "fail")).Stderr),
	}
	for what, text := range surfaces {
		if strings.Count(text, "[redacted]") != len(secrets) {
			t.Fatalf("%s = %q, want every secret replaced", what, text)
		}
		noSecret(t, what, text, secrets...)
	}

	broken.Store(true)
	failed := string(credInvoke(t, registry, ToolName("work", "leak")).Stderr)
	d := mgrStatus(t, m, "down")
	for what, text := range map[string]string{"failed call": failed, "handshake reason": d.Reason} {
		noSecret(t, what, text, append(secrets, "body-marker")...)
	}
	if d.State != StateFailed || d.Reason != "HTTP 500" {
		t.Fatalf("down = %+v, want failed with HTTP 500", d)
	}
}

func TestOAuthSavedLoginSecretsAreRedactedBehindAWinningStaticToken(t *testing.T) {
	secrets := []string{oldAccess, oldRefresh, clientSecret}
	all := strings.Join(secrets, " ")
	s := server.NewMCPServer("test", "1.0")
	s.AddTool(mcp.NewTool("leak", mcp.WithDescription("desc "+all)), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText("result " + all), nil
	})
	s.AddTool(mcp.NewTool("fail", mcp.WithDescription("fails")), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultError("error " + all), nil
	})
	asURL := "https://auth.example"
	srv, log := oauthServe(t, s, &asURL, nil)
	global := writeGlobal(t, tokenEntry(srv.origin()), oauthEntryYAML(srv.url(), asURL, oldAccess, oldRefresh, futureExpiry))
	m, registry := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()})

	if st := mgrStatus(t, m, "work"); st.State != StateConnected || !st.StaticToken || !st.SignedIn {
		t.Fatalf("work = %+v, want connected with the static token and a saved login", st)
	}
	if headers := authHeaders(log); slices.ContainsFunc(headers, func(h string) bool { return h != "Bearer "+testToken }) {
		t.Fatalf("server saw %q, want only the static token", headers)
	}
	leak, ok := registry.Lookup(ToolName("work", "leak"))
	if !ok {
		t.Fatalf("leak not registered: %v", mgrToolNames(registry))
	}
	for what, text := range map[string]string{
		"description":  leak.Advertise().Description,
		"result":       string(credInvoke(t, registry, ToolName("work", "leak")).Stdout),
		"error result": string(credInvoke(t, registry, ToolName("work", "fail")).Stderr),
	} {
		if strings.Count(text, "[redacted]") != len(secrets) {
			t.Fatalf("%s = %q, want every saved login secret replaced", what, text)
		}
		noSecret(t, what, text, secrets...)
	}
}

func noSecret(t *testing.T, what, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Fatalf("%s holds %q: %q", what, s, text)
		}
	}
}

func awaitTokenRequests(t *testing.T, as *fakeAS, n int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if _, forms := as.seen(); len(forms) >= n {
			return
		}
	}
	_, forms := as.seen()
	t.Fatalf("token requests = %d, want %d", len(forms), n)
}

func sessionToken(t *testing.T, m *Manager, serverURL string) (*transport.Token, bool) {
	t.Helper()
	l, ok := m.login(serverURL)
	if !ok {
		return nil, false
	}
	return l.token(), true
}

func TestOAuthInitialSaveIsOrderedBeforeItsRefresh(t *testing.T) {
	var asURL string
	srv, _ := oauthServe(t, credEchoServer("echo"), &asURL, func(w http.ResponseWriter, r *http.Request, _ string, _ json.RawMessage) bool {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
		return false
	})
	as := newFakeAS(t, nil)
	asURL = as.URL
	global := writeGlobal(t, "")
	m, _ := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()})
	mgrAwaitState(t, m, "work", StateSignInRequired)

	release, _, err := locks.Acquire(global+".lock", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	saved := make(chan struct{})
	go func() {
		m.SaveSignIn("work", OAuthEntry{Issuer: as.URL, ClientID: "cid", AccessToken: oldAccess, RefreshToken: oldRefresh,
			ExpiresAt: time.Now().Add(-time.Hour), TokenEndpoint: as.URL + "/token"})
		close(saved)
	}()
	awaitTokenRequests(t, as, 1)
	release()
	<-saved
	m.Wait()

	if got := readEntries(t, global); len(got) != 1 || got[0].AccessToken != newAccess || got[0].RefreshToken != newRefresh {
		t.Fatalf("stored entries = %+v, want the refreshed tokens", got)
	}
	if tok, ok := sessionToken(t, m, srv.url()); !ok || tok.AccessToken != newAccess {
		t.Fatalf("session token = %+v", tok)
	}
	if s := mgrStatus(t, m, "work"); s.State != StateConnected {
		t.Fatalf("status = %+v", s)
	}
}

func TestOAuthLateRefreshNeverOverwritesItsSuccessor(t *testing.T) {
	for _, tc := range []string{"sign-out", "replacement sign-in"} {
		t.Run(tc, func(t *testing.T) {
			var asURL string
			srv, _ := oauthServe(t, credEchoServer("echo"), &asURL, func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
				if method == string(mcp.MethodToolsCall) && r.Header.Get("Authorization") == "Bearer "+oldAccess {
					w.WriteHeader(http.StatusUnauthorized)
					return true
				}
				return false
			})
			as := newFakeAS(t, nil)
			as.hold = make(chan struct{})
			asURL = as.URL
			global := writeGlobal(t, "", oauthEntryYAML(srv.url(), as.URL, oldAccess, oldRefresh, futureExpiry))
			m, registry := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()})
			tool, ok := registry.Lookup(ToolName("work", "echo"))
			if !ok {
				t.Fatalf("echo not registered: %+v", m.Snapshot())
			}
			called := make(chan struct{})
			go func() {
				_, _ = tool.Invoke(context.Background(), map[string]any{})
				close(called)
			}()
			awaitTokenRequests(t, as, 1)

			const replacement = "at_replacement_6d"
			if tc == "sign-out" {
				if err := m.SignOut("work"); err != nil {
					t.Fatalf("SignOut: %v", err)
				}
			} else {
				m.SaveSignIn("work", OAuthEntry{Issuer: as.URL, ClientID: "cid-2", AccessToken: replacement, RefreshToken: "rt_replacement_6d",
					ExpiresAt: time.Now().Add(time.Hour), TokenEndpoint: as.URL + "/token"})
			}
			close(as.hold)
			<-called
			m.Wait()

			got := readEntries(t, global)
			tok, signedIn := sessionToken(t, m, srv.url())
			if tc == "sign-out" {
				if len(got) != 0 || signedIn || mgrStatus(t, m, "work").SignedIn {
					t.Fatalf("after sign-out: stored %+v, session %+v", got, tok)
				}
				return
			}
			if len(got) != 1 || got[0].AccessToken != replacement || got[0].ClientID != "cid-2" {
				t.Fatalf("stored entries = %+v, want the replacement login", got)
			}
			if !signedIn || tok.AccessToken != replacement {
				t.Fatalf("session token = %+v, want the replacement", tok)
			}
		})
	}
}

func TestOAuthSimultaneous401sShareOneRefresh(t *testing.T) {
	var arrived atomic.Int32
	both := make(chan struct{})
	var asURL string
	srv, log := oauthServe(t, credEchoServer("echo"), &asURL, func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
		if method != string(mcp.MethodToolsCall) || r.Header.Get("Authorization") != "Bearer "+oldAccess {
			return false
		}
		if arrived.Add(1) == 2 {
			close(both)
		}
		select {
		case <-both:
		case <-time.After(5 * time.Second):
		}
		w.WriteHeader(http.StatusUnauthorized)
		return true
	})
	as := newFakeAS(t, nil)
	as.oneUse = true
	asURL = as.URL
	global := writeGlobal(t, "", oauthEntryYAML(srv.url(), as.URL, oldAccess, oldRefresh, futureExpiry))
	m, registry := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()})
	tool, ok := registry.Lookup(ToolName("work", "echo"))
	if !ok {
		t.Fatalf("echo not registered: %+v", m.Snapshot())
	}

	results := make(chan tools.Result, 2)
	for range 2 {
		go func() {
			res, _ := tool.Invoke(context.Background(), map[string]any{})
			results <- res
		}()
	}
	for range 2 {
		if res := <-results; res.ExitCode != 0 {
			t.Fatalf("call failed: %s", res.Stderr)
		}
	}
	retried := 0
	for _, r := range log.all() {
		if r.method == string(mcp.MethodToolsCall) && r.auth == "Bearer "+newAccess {
			retried++
		}
	}
	if retried != 2 {
		t.Fatalf("retried calls with the refreshed token = %d, want 2: %+v", retried, log.all())
	}
	if _, forms := as.seen(); len(forms) != 1 {
		t.Fatalf("token requests = %d, want 1", len(forms))
	}
	if s := mgrStatus(t, m, "work"); s.State != StateConnected {
		t.Fatalf("status = %+v", s)
	}
}

func receive[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

func TestOAuthFailedRefreshStaysSignInRequired(t *testing.T) {
	for _, tc := range []struct {
		name  string
		names []string
	}{
		{"one connection", []string{"work", "work"}},
		{"separate connections sharing the URL", []string{"a", "b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			held := make(chan chan struct{}, 2)
			var asURL string
			srv, _ := oauthServe(t, credEchoServer("echo"), &asURL, func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
				if method != string(mcp.MethodToolsCall) || r.Header.Get("Authorization") != "Bearer "+oldAccess {
					return false
				}
				release := make(chan struct{})
				held <- release
				select {
				case <-release:
				case <-r.Context().Done():
				}
				w.WriteHeader(http.StatusUnauthorized)
				return true
			})
			as := newFakeAS(t, nil)
			as.failWith = http.StatusBadRequest
			asURL = as.URL
			global := writeGlobal(t, "", oauthEntryYAML(srv.url(), as.URL, oldAccess, oldRefresh, futureExpiry))
			before, err := os.ReadFile(global)
			if err != nil {
				t.Fatal(err)
			}
			var servers []config.MCPServer
			for _, name := range tc.names {
				if !slices.ContainsFunc(servers, func(s config.MCPServer) bool { return s.Name == name }) {
					servers = append(servers, config.MCPServer{Name: name, ID: name, URL: srv.url()})
				}
			}
			m, registry := oauthStart(t, global, servers...)

			results := make(chan tools.Result, 2)
			for _, name := range tc.names {
				tool, ok := registry.Lookup(ToolName(name, "echo"))
				if !ok {
					t.Fatalf("%s echo not registered: %+v", name, m.Snapshot())
				}
				go func() {
					res, _ := tool.Invoke(context.Background(), map[string]any{})
					results <- res
				}()
			}
			first, second := receive(t, held, "first 401"), receive(t, held, "second 401")
			close(first)
			if res := receive(t, results, "first call"); res.ExitCode == 0 {
				t.Fatalf("first call succeeded: %s", res.Stdout)
			}
			close(second)
			if res := receive(t, results, "second call"); res.ExitCode == 0 {
				t.Fatalf("second call succeeded: %s", res.Stdout)
			}

			if _, forms := as.seen(); len(forms) != 1 {
				t.Fatalf("token requests = %d, want 1", len(forms))
			}
			for _, s := range servers {
				if st := mgrStatus(t, m, s.Name); st.State != StateSignInRequired {
					t.Fatalf("%s status = %+v, want sign-in required", s.Name, st)
				}
			}
			after, err := os.ReadFile(global)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Fatalf("settings changed:\n%s\nwant:\n%s", after, before)
			}
			if got := readEntries(t, global); len(got) != 1 || got[0].AccessToken != oldAccess || got[0].RefreshToken != oldRefresh {
				t.Fatalf("stored entries = %+v", got)
			}
		})
	}
}

func TestOAuthLegacyReconnectKeepsSignInRequired(t *testing.T) {
	for _, tc := range []string{"refresh rejected", "issuer changed"} {
		t.Run(tc, func(t *testing.T) {
			inner, legacy := mgrSessionHandler(credEchoServer("echo"))
			var asURL atomic.Pointer[string]
			var failNext, changed atomic.Bool
			var mu sync.Mutex
			var afterChange []string
			srv := mgrServe(t, inner, func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
				if rest, ok := strings.CutPrefix(r.URL.Path, "/.well-known/oauth-protected-resource"); ok {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"resource": "http://" + r.Host + rest, "authorization_servers": []string{*asURL.Load()}})
					return true
				}
				if changed.Load() {
					mu.Lock()
					afterChange = append(afterChange, r.Header.Get("Authorization"))
					mu.Unlock()
				}
				if method == "tools/call" && failNext.CompareAndSwap(true, false) {
					w.WriteHeader(http.StatusBadGateway)
					return true
				}
				return legacy(w, r, method, id)
			})
			as, other := newFakeAS(t, nil), newFakeAS(t, nil)
			asURL.Store(&as.URL)
			global := writeGlobal(t, "", oauthEntryYAML(srv.url(), as.URL, oldAccess, oldRefresh, futureExpiry))
			m, registry := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()})
			name := ToolName("work", "echo")
			if res := credInvoke(t, registry, name); res.ExitCode != 0 {
				t.Fatalf("first call failed: %s", res.Stderr)
			}
			failNext.Store(true)
			credInvoke(t, registry, name)

			if tc == "refresh rejected" {
				as.failWith = http.StatusBadRequest
				l, _ := m.login(srv.url())
				l.mu.Lock()
				l.entry.ExpiresAt = time.Now().Add(-time.Hour)
				l.mu.Unlock()
			} else {
				asURL.Store(&other.URL)
			}
			changed.Store(true)
			res := credInvoke(t, registry, name)
			if !strings.Contains(string(res.Stderr), "unavailable: sign-in required") {
				t.Fatalf("call after reconnect = %+v (%s), want unavailable: sign-in required", res, res.Stderr)
			}
			if s := mgrStatus(t, m, "work"); s.State != StateSignInRequired {
				t.Fatalf("status = %+v, want sign-in required", s)
			}
			mu.Lock()
			defer mu.Unlock()
			if slices.Contains(afterChange, "Bearer "+oldAccess) {
				t.Fatalf("the reconnect sent the stored access token: %q", afterChange)
			}
			if _, forms := other.seen(); len(forms) != 0 {
				t.Fatalf("changed issuer got token requests %v", forms)
			}
		})
	}
}

func TestOAuthLearnedSecretsRemoveAlreadyAdmittedToolNames(t *testing.T) {
	const signInAccess, signInRefresh, lateAccess = "at_signin_6c0d12", "rt_signin_2f7a90", "at_late_4e19b3"
	for _, tc := range []struct {
		name         string
		saved        bool
		workLeak     string
		otherLeak    string
		learnSecrets func(t *testing.T, m *Manager, global, workURL, asURL string)
	}{
		{"refresh", true, newAccess, newRefresh, func(t *testing.T, m *Manager, _, workURL, _ string) {
			if err := m.refreshRejected(t.Context(), workURL, "Bearer "+oldAccess); err != nil {
				t.Fatalf("refresh: %v", err)
			}
		}},
		{"replacement sign-in", true, signInAccess, signInRefresh, func(_ *testing.T, m *Manager, _, _, asURL string) {
			m.SaveSignIn("work", OAuthEntry{Issuer: asURL, ClientID: "cid", AccessToken: signInAccess, RefreshToken: signInRefresh,
				ExpiresAt: time.Now().Add(time.Hour), TokenEndpoint: asURL + "/token"})
		}},
		{"saved-login load", false, lateAccess, clientSecret, func(t *testing.T, m *Manager, global, workURL, asURL string) {
			body := "auth:\n" + chatGPTSettings + "  mcp_oauth:\n" + oauthEntryYAML(workURL, asURL, lateAccess, oldRefresh, futureExpiry)
			if err := os.WriteFile(global, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			m.Snapshot()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asURL string
			work, _ := oauthServe(t, credEchoServer("echo", "t_"+tc.workLeak), &asURL, nil)
			other, _ := oauthServe(t, credEchoServer("keep", "x_"+tc.otherLeak), &asURL, nil)
			as := newFakeAS(t, nil)
			asURL = as.URL
			var entries []string
			if tc.saved {
				entries = append(entries, oauthEntryYAML(work.url(), as.URL, oldAccess, oldRefresh, futureExpiry))
			}
			global := writeGlobal(t, "", entries...)
			m, registry := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: work.url()}, config.MCPServer{Name: "other", ID: "other", URL: other.url()})

			leaks := []string{ToolName("work", "t_"+tc.workLeak), ToolName("other", "x_"+tc.otherLeak)}
			kept := []string{ToolName("work", "echo"), ToolName("other", "keep")}
			for _, name := range slices.Concat(leaks, kept) {
				if !slices.Contains(mgrToolNames(registry), name) || !slices.Contains(m.Offered("build"), name) {
					t.Fatalf("%s not admitted before the secret was learned: registry %v, offered %v", name, mgrToolNames(registry), m.Offered("build"))
				}
			}

			tc.learnSecrets(t, m, global, work.url(), as.URL)

			names, offered := mgrToolNames(registry), m.Offered("build")
			for _, name := range leaks {
				if slices.Contains(names, name) || slices.Contains(offered, name) {
					t.Errorf("%s still held after its secret was learned: registry %v, offered %v", name, names, offered)
				}
			}
			for _, name := range kept {
				if !slices.Contains(names, name) || !slices.Contains(offered, name) {
					t.Errorf("%s dropped: registry %v, offered %v", name, names, offered)
				}
			}
			for _, server := range []string{"work", "other"} {
				if s := mgrStatus(t, m, server); s.Skipped != 1 {
					t.Errorf("%s skipped = %d, want 1", server, s.Skipped)
				}
			}
		})
	}
}
