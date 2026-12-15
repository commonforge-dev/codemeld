package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/goccy/go-yaml"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/mcphost"
	"codemeld.dev/codemeld/internal/tools"
	"codemeld.dev/codemeld/internal/trust"
	"codemeld.dev/codemeld/internal/tui"
)

type signInRequest struct{ path, method, auth string }

type signInMCPServer struct {
	*httptest.Server
	as          string
	requireAuth atomic.Bool

	mu   sync.Mutex
	reqs []signInRequest
	hold func(auth string)
}

func newSignInMCPServer(t *testing.T, as string, requireAuth bool) *signInMCPServer {
	t.Helper()
	s := server.NewMCPServer("test", "1.0")
	s.AddTool(mcp.NewTool("echo", mcp.WithDescription("echoes")), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText("ok"), nil
	})
	inner := server.NewStreamableHTTPServer(s)
	srv := &signInMCPServer{as: as}
	srv.requireAuth.Store(requireAuth)
	srv.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/.well-known/oauth-protected-resource"); ok {
			signInJSON(w, http.StatusOK, map[string]any{"resource": "http://" + r.Host + rest, "authorization_servers": []string{srv.as}})
			return
		}
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var msg struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &msg)
		srv.mu.Lock()
		srv.reqs = append(srv.reqs, signInRequest{path: r.URL.Path, method: msg.Method, auth: r.Header.Get("Authorization")})
		var hold func(string)
		if msg.Method == "initialize" || msg.Method == string(mcp.MethodServerDiscover) {
			hold, srv.hold = srv.hold, nil
		}
		srv.mu.Unlock()
		if hold != nil {
			hold(r.Header.Get("Authorization"))
		}
		if srv.requireAuth.Load() && r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (s *signInMCPServer) count(path, method string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.reqs {
		if r.path == path && r.method == method {
			n++
		}
	}
	return n
}

func (s *signInMCPServer) holdNextHandshake(t *testing.T) (held <-chan string, release func()) {
	got, gate := make(chan string, 1), make(chan struct{})
	s.mu.Lock()
	s.hold = func(auth string) {
		got <- auth
		<-gate
	}
	s.mu.Unlock()
	release = sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	return got, release
}

func (s *signInMCPServer) lastCallAuth(t *testing.T, path string) string {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range slices.Backward(s.reqs) {
		if r.path == path && r.method == "tools/call" {
			return r.auth
		}
	}
	t.Fatalf("no tools/call reached %s", path)
	return ""
}

func signInJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func newSignInAuthServer(t *testing.T) *httptest.Server {
	t.Helper()
	return newSignInAuthServerWith(t, nil)
}

func newSignInAuthServerWith(t *testing.T, override func(as string, w http.ResponseWriter, r *http.Request) bool) *httptest.Server {
	t.Helper()
	var issued atomic.Int32
	var as *httptest.Server
	as = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if override != nil && override(as.URL, w, r) {
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/.well-known/oauth-authorization-server"):
			signInJSON(w, http.StatusOK, map[string]any{"issuer": as.URL, "authorization_endpoint": as.URL + "/authorize",
				"token_endpoint": as.URL + "/token", "registration_endpoint": as.URL + "/register",
				"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"}})
		case r.URL.Path == "/register":
			signInJSON(w, http.StatusCreated, map[string]any{"client_id": "dcr-client"})
		case r.URL.Path == "/authorize":
			q := r.URL.Query()
			http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {"code-1"}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
		case r.URL.Path == "/token":
			signInJSON(w, http.StatusOK, map[string]any{"access_token": fmt.Sprintf("access-%d", issued.Add(1)), "token_type": "Bearer",
				"refresh_token": "refresh-1", "expires_in": 3600})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(as.Close)
	return as
}

func playBrowser(t *testing.T, authURL string) {
	t.Helper()
	resp, err := http.Get(authURL)
	if err != nil {
		t.Errorf("browser: %v", err)
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("browser ended at %s with %d", resp.Request.URL, resp.StatusCode)
	}
}

func storedLogins(t *testing.T, path string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Auth struct {
			MCPOAuth []map[string]any `yaml:"mcp_oauth"`
		} `yaml:"auth"`
	}
	if err := yaml.Unmarshal(b, &root); err != nil {
		t.Fatalf("parse %s: %v\n%s", path, err, b)
	}
	return root.Auth.MCPOAuth
}

func storedServerURLs(t *testing.T, path string) []string {
	t.Helper()
	var out []string
	for _, e := range storedLogins(t, path) {
		u, _ := e["server_url"].(string)
		out = append(out, u)
	}
	slices.Sort(out)
	return out
}

func awaitOnApp(t *testing.T, app *tui.App, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		ok := false
		app.RunOnEventLoopForTest(func() { ok = cond() })
		if ok {
			return
		}
		if time.Now().After(deadline) {
			var page, screen string
			app.RunOnEventLoopForTest(func() { page, screen = app.MCPPageTextForTest(), app.MCPSignInTextForTest() })
			t.Fatalf("%s did not happen; page:\n%s\nsign-in screen:\n%s", what, page, screen)
		}
	}
}

var signInPortLine = regexp.MustCompile(`The browser must reach this machine's 127\.0\.0\.1:(\d+)\.`)

func openSignInScreen(t *testing.T, app *tui.App) (authURL, port string) {
	t.Helper()
	pressed := false
	app.RunOnEventLoopForTest(func() { pressed = app.PressMCPKeyForTest("docs", 's') })
	if !pressed {
		t.Fatal("the sign-in key did nothing on docs")
	}
	var text string
	awaitOnApp(t, app, "the sign-in URL", func() bool {
		text = app.MCPSignInTextForTest()
		return strings.Contains(text, "Waiting for the browser")
	})
	m := signInPortLine.FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("no port line in %q", text)
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "http") {
			return line, m[1]
		}
	}
	t.Fatalf("no URL in %q", text)
	return "", ""
}

func TestMCPSignInFromThePageSavesTheLoginAndConnects(t *testing.T) {
	as := newSignInAuthServer(t)
	docs := newSignInMCPServer(t, as.URL, true)
	docsURL := docs.URL + "/mcp"
	home, project := t.TempDir(), t.TempDir()
	approveMCPServer(t, home, project, "docs", docsURL)
	result := mcpTUIResult(t, home, project, map[string]string{"docs": docsURL}, "docs")
	result.TrustDecision = trust.Decision{Trusted: true, Root: project}
	global := SettingsPath(home)

	apps := make(chan *tui.App, 1)
	t.Cleanup(swapRunApp(func(a *tui.App) error {
		a.SetScreenFactoryForTest(func() (tcell.Screen, error) { return tcell.NewSimulationScreen("UTF-8"), nil })
		apps <- a
		return a.Run()
	}))
	finished := make(chan error, 1)
	go func() { finished <- StartTUI(context.Background(), result, io.Discard) }()
	var app *tui.App
	select {
	case app = <-apps:
	case err := <-finished:
		t.Fatalf("StartTUI returned before running the app: %v", err)
	}
	stop := sync.OnceValue(func() error {
		app.Stop()
		return <-finished
	})
	t.Cleanup(func() { _ = stop() })

	app.RunOnEventLoopForTest(func() {
		if !app.SubmitInput("/mcp") {
			t.Errorf("/mcp rejected; notice %q", app.NoticeText())
		}
	})
	awaitOnApp(t, app, "docs showing sign-in required", func() bool {
		return strings.Contains(app.MCPPageTextForTest(), "   sign-in required\n")
	})

	_, port := openSignInScreen(t, app)
	app.RunOnEventLoopForTest(app.HandleEsc)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second)
		if err != nil {
			break
		}
		_ = conn.Close()
		if time.Now().After(deadline) {
			t.Fatalf("callback port %s still accepts connections after Esc", port)
		}
	}
	if got := storedLogins(t, global); len(got) != 0 {
		t.Fatalf("Esc left logins %v", got)
	}
	app.RunOnEventLoopForTest(func() {
		if app.MCPSignInTextForTest() != "" || !strings.Contains(app.MCPPageTextForTest(), "docs   ") {
			t.Errorf("after Esc: sign-in screen %q, page %q; want the page back", app.MCPSignInTextForTest(), app.MCPPageTextForTest())
		}
	})

	authURL, _ := openSignInScreen(t, app)
	playBrowser(t, authURL)
	awaitOnApp(t, app, "docs connected after sign-in", func() bool {
		return app.MCPSignInTextForTest() == "" && strings.Contains(app.MCPPageTextForTest(), "   connected\n")
	})

	logins := storedLogins(t, global)
	if len(logins) != 1 || logins[0]["server_url"] != docsURL {
		t.Fatalf("stored logins = %v, want one for %s", logins, docsURL)
	}
	info, err := os.Stat(global)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("%s mode = %#o, want 0600", global, info.Mode().Perm())
	}
	if err := stop(); err != nil {
		t.Fatalf("StartTUI: %v", err)
	}
}

type signInFixture struct {
	home, root, global string
	registry           *tools.Registry
	manager            *mcphost.Manager
	page               mcpPage
}

func newSignInFixture(t *testing.T, global string, servers map[string]string, order ...string) *signInFixture {
	t.Helper()
	f := &signInFixture{home: t.TempDir(), root: t.TempDir(), global: global, registry: tools.NewRegistry()}
	list := make([]any, 0, len(order))
	for _, name := range order {
		list = append(list, map[string]any{"name": name, "id": name, "url": servers[name]})
	}
	composed, err := config.Compose(map[string]any{}, map[string]any{"mcp_servers": list})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := config.NewCache(composed, f.root, []string{global})
	if err != nil {
		t.Fatal(err)
	}
	f.manager = mcphost.NewManager(mcphost.ManagerConfig{ProjectRoot: f.root, Cache: cache, ApprovalStore: mcpapproval.StorePath(f.home), Registry: f.registry})
	t.Cleanup(f.manager.Close)
	f.page = newMCPPage(f.home, cache, true, f.manager)
	return f
}

func (f *signInFixture) start() {
	f.manager.Start(context.Background())
	f.manager.Wait()
}

func (f *signInFixture) approve(t *testing.T, name, url string, paused bool) {
	t.Helper()
	seedMCPStore(t, f.home, mcpapproval.Entry{ProjectRoot: f.root, ID: name, Decision: "approved", Modes: []string{"build"}, URL: url, Paused: paused})
}

func (f *signInFixture) signIn(t *testing.T, name string) error {
	t.Helper()
	err := f.page.signIn(t.Context(), name, func(p tui.MCPSignInPrompt) { go playBrowser(t, p.AuthorizationURL) }, func() bool { return true })
	f.manager.Wait()
	return err
}

func (f *signInFixture) signOut(t *testing.T, name string) {
	t.Helper()
	if err := f.page.signOut(name); err != nil {
		t.Fatalf("sign out of %s: %v", name, err)
	}
	f.manager.Wait()
}

func (f *signInFixture) call(t *testing.T, tool string) {
	t.Helper()
	tl, ok := f.registry.Lookup(tool)
	if !ok {
		t.Fatalf("%s is not registered", tool)
	}
	res, err := tl.Invoke(context.Background(), nil)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("%s = %+v (%s), %v", tool, res, res.Stderr, err)
	}
}

func (f *signInFixture) state(t *testing.T, name string) mcphost.ServerStatus {
	t.Helper()
	return mcpManageStatus(t, f.manager, name)
}

func oauthLoginYAML(serverURL, issuer, access string) string {
	return "    - server_url: \"" + serverURL + "\"\n" +
		"      issuer: \"" + issuer + "\"\n" +
		"      client_id: cid\n" +
		"      access_token: " + access + "\n" +
		"      refresh_token: refresh-0\n" +
		"      expires_at: \"2099-01-01T00:00:00Z\"\n" +
		"      token_endpoint: \"" + issuer + "/token\"\n"
}

func TestMCPSignInAndOutReconnectAConnectedServer(t *testing.T) {
	as := newSignInAuthServer(t)
	srv := newSignInMCPServer(t, as.URL, false)
	urls := map[string]string{"a": srv.URL + "/a", "b": srv.URL + "/b", "c": srv.URL + "/c", "d": srv.URL + "/d"}
	global := filepath.Join(t.TempDir(), "settings.yaml")
	body := "auth:\n  mcp_oauth:\n" + oauthLoginYAML(urls["a"], as.URL, "old-a") + oauthLoginYAML(urls["b"], as.URL, "old-b") +
		oauthLoginYAML(urls["c"], as.URL, "old-c")
	if err := os.WriteFile(global, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	f := newSignInFixture(t, global, urls, "a", "b", "c", "d")
	f.approve(t, "a", urls["a"], false)
	f.approve(t, "b", urls["b"], false)
	f.approve(t, "c", urls["c"], true)
	f.start()
	for name, want := range map[string]mcphost.State{"a": mcphost.StateConnected, "b": mcphost.StateConnected, "c": mcphost.StatePaused, "d": mcphost.StateNotApproved} {
		if s := f.state(t, name); s.State != want {
			t.Fatalf("%s = %+v, want %s", name, s, want)
		}
	}
	f.call(t, "mcp__a__echo")
	if got := srv.lastCallAuth(t, "/a"); got != "Bearer old-a" {
		t.Fatalf("first call carried %q, want the stored token", got)
	}

	f.signOut(t, "a")
	if got, want := storedServerURLs(t, global), []string{urls["b"], urls["c"]}; !slices.Equal(got, want) {
		t.Fatalf("stored logins after signing out of a = %v, want %v", got, want)
	}
	if s := f.state(t, "a"); s.State != mcphost.StateConnected || s.SignedIn {
		t.Fatalf("a after sign-out = %+v, want connected and not signed in", s)
	}
	f.call(t, "mcp__a__echo")
	if got := srv.lastCallAuth(t, "/a"); got != "" {
		t.Fatalf("call after sign-out carried %q, want no Authorization header", got)
	}

	if err := f.signIn(t, "a"); err != nil {
		t.Fatalf("sign in to a: %v", err)
	}
	f.call(t, "mcp__a__echo")
	if got := srv.lastCallAuth(t, "/a"); got != "Bearer access-1" {
		t.Fatalf("call after signing in again carried %q, want the new token", got)
	}

	for _, name := range []string{"c", "d"} {
		path, before, state := "/"+name, srv.count("/"+name, "initialize"), f.state(t, name).State
		if err := f.signIn(t, name); err != nil {
			t.Fatalf("sign in to %s: %v", name, err)
		}
		f.signOut(t, name)
		if got := srv.count(path, "initialize"); got != before {
			t.Fatalf("%s got %d new handshakes from sign-in and sign-out, want none", name, got-before)
		}
		if s := f.state(t, name); s.State != state {
			t.Fatalf("%s = %+v, want still %s", name, s, state)
		}
	}
}

func TestMCPSignInSaveFailureKeepsTheSessionLogin(t *testing.T) {
	as := newSignInAuthServer(t)
	srv := newSignInMCPServer(t, as.URL, true)
	global := filepath.Join(t.TempDir(), "settings.yaml")
	if err := os.Mkdir(global, 0o700); err != nil {
		t.Fatal(err)
	}
	urls := map[string]string{"docs": srv.URL + "/mcp"}
	f := newSignInFixture(t, global, urls, "docs")
	f.approve(t, "docs", urls["docs"], false)
	f.start()
	if s := f.state(t, "docs"); s.State != mcphost.StateSignInRequired {
		t.Fatalf("docs = %+v, want sign-in required", s)
	}

	if err := f.signIn(t, "docs"); err != nil {
		t.Fatalf("sign in: %v", err)
	}
	if s := f.state(t, "docs"); s.State != mcphost.StateConnected {
		t.Fatalf("docs after sign-in = %+v, want connected", s)
	}
	rows := f.page.view().Rows
	if len(rows) != 1 || !slices.ContainsFunc(rows[0].Warnings, func(w string) bool {
		return strings.HasPrefix(w, "sign-in not saved: ") && len(w) > len("sign-in not saved: ")
	}) {
		t.Fatalf("rows = %+v, want docs warning sign-in not saved: <reason>", rows)
	}
}

func TestMCPSignInCancelledAfterOAuthCompletesCommitsNothing(t *testing.T) {
	for _, tc := range []string{"cancelled alone", "another attempt before release"} {
		t.Run(tc, func(t *testing.T) {
			as := newSignInAuthServer(t)
			srv := newSignInMCPServer(t, as.URL, true)
			global := filepath.Join(t.TempDir(), "settings.yaml")
			urls := map[string]string{"docs": srv.URL + "/mcp"}
			f := newSignInFixture(t, global, urls, "docs")
			f.approve(t, "docs", urls["docs"], false)
			f.start()

			var attempts atomic.Int32
			held, release := make(chan mcphost.Login, 1), make(chan struct{})
			old := mcpSignIn
			mcpSignIn = func(ctx context.Context, cfg mcphost.SignInConfig) (mcphost.Login, error) {
				login, err := mcphost.SignIn(ctx, cfg)
				if attempts.Add(1) == 1 {
					held <- login
					<-release
				}
				return login, err
			}
			t.Cleanup(func() { mcpSignIn = old })

			ctx, cancel := context.WithCancel(t.Context())
			var cancelled atomic.Bool
			done := make(chan error, 1)
			go func() {
				done <- f.page.signIn(ctx, "docs", func(p tui.MCPSignInPrompt) { go playBrowser(t, p.AuthorizationURL) },
					func() bool { return !cancelled.Load() })
			}()
			first := <-held
			if first.AccessToken == "" {
				t.Fatal("the held attempt did not complete OAuth")
			}
			cancelled.Store(true)
			cancel()
			handshakes := srv.count("/mcp", "initialize")
			if tc == "another attempt before release" {
				if err := f.signIn(t, "docs"); err != nil {
					t.Fatalf("second sign-in: %v", err)
				}
				handshakes = srv.count("/mcp", "initialize")
			}
			close(release)
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled attempt = %v, want context.Canceled", err)
			}
			f.manager.Wait()

			if got := srv.count("/mcp", "initialize"); got != handshakes {
				t.Fatalf("the cancelled attempt reconnected: %d new handshakes", got-handshakes)
			}
			srv.mu.Lock()
			for _, r := range srv.reqs {
				if r.auth == "Bearer "+first.AccessToken {
					t.Errorf("%s %s carried the cancelled attempt's token", r.path, r.method)
				}
			}
			srv.mu.Unlock()
			logins := storedLogins(t, global)
			if tc == "cancelled alone" {
				if len(logins) != 0 || f.state(t, "docs").State != mcphost.StateSignInRequired {
					t.Fatalf("after cancel: logins %v, docs %+v", logins, f.state(t, "docs"))
				}
				return
			}
			if len(logins) != 1 || logins[0]["access_token"] == first.AccessToken {
				t.Fatalf("stored logins = %v, want only the second attempt's", logins)
			}
		})
	}
}

func TestMCPSignOutWithAFailedDeleteSendsNoCredential(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	as := newSignInAuthServer(t)
	srv := newSignInMCPServer(t, as.URL, false)
	dir := t.TempDir()
	global := filepath.Join(dir, "settings.yaml")
	urls := map[string]string{"a": srv.URL + "/a"}
	if err := os.WriteFile(global, []byte("auth:\n  mcp_oauth:\n"+oauthLoginYAML(urls["a"], as.URL, "old-a")), 0o600); err != nil {
		t.Fatal(err)
	}
	f := newSignInFixture(t, global, urls, "a")
	f.approve(t, "a", urls["a"], false)
	f.start()
	f.call(t, "mcp__a__echo")
	if got := srv.lastCallAuth(t, "/a"); got != "Bearer old-a" {
		t.Fatalf("first call carried %q, want the stored token", got)
	}

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	srv.mu.Lock()
	before := len(srv.reqs)
	srv.mu.Unlock()
	if err := f.page.signOut("a"); err == nil {
		t.Fatal("sign-out reported success although the entry could not be deleted")
	}
	f.manager.Wait()
	if got := storedServerURLs(t, global); !slices.Equal(got, []string{urls["a"]}) {
		t.Fatalf("stored logins = %v, want the undeleted entry still readable", got)
	}
	f.call(t, "mcp__a__echo")
	f.call(t, "mcp__a__echo")
	srv.mu.Lock()
	defer srv.mu.Unlock()
	for _, r := range srv.reqs[before:] {
		if r.auth != "" {
			t.Fatalf("%s %s after sign-out carried %q", r.path, r.method, r.auth)
		}
	}
	if s := f.state(t, "a"); s.SignedIn {
		t.Fatalf("a after sign-out = %+v, want not signed in", s)
	}
}

func TestMCPSignInAndOutDoNotReconnectAServerRevokedElsewhere(t *testing.T) {
	revoke := func(store, root, name string) error { return mcpapproval.Remove(store, root, name) }
	pause := func(store, root, name string) error { return mcpapproval.SetPaused(store, root, name, true) }
	for _, tc := range []struct {
		name      string
		signedIn  bool
		resumed   bool
		elsewhere func(store, root, name string) error
		signOut   bool
		want      mcphost.State
	}{
		{"connected, revoked elsewhere, sign out", true, false, revoke, true, mcphost.StateNotApproved},
		{"connected, paused elsewhere, sign in", true, false, pause, false, mcphost.StatePaused},
		{"sign-in required, revoked elsewhere, sign in", false, false, revoke, false, mcphost.StateNotApproved},
		{"sign-in required, paused elsewhere, sign in", false, false, pause, false, mcphost.StatePaused},
		{"connected, unchanged, sign in", true, false, nil, false, mcphost.StateConnected},
		{"resumed and connected, paused elsewhere, sign in", true, true, pause, false, mcphost.StatePaused},
		{"resumed and connected, paused elsewhere, sign out", true, true, pause, true, mcphost.StatePaused},
		{"resume pending at sign-in required, paused elsewhere, sign in", false, true, pause, false, mcphost.StatePaused},
		{"resume pending at sign-in required, paused elsewhere, sign out", false, true, pause, true, mcphost.StatePaused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			as := newSignInAuthServer(t)
			srv := newSignInMCPServer(t, as.URL, !tc.signedIn)
			urls := map[string]string{"s": srv.URL + "/s"}
			global := filepath.Join(t.TempDir(), "settings.yaml")
			if tc.signedIn {
				if err := os.WriteFile(global, []byte("auth:\n  mcp_oauth:\n"+oauthLoginYAML(urls["s"], as.URL, "old-s")), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			f := newSignInFixture(t, global, urls, "s")
			f.approve(t, "s", urls["s"], false)
			f.start()
			start := mcphost.StateSignInRequired
			if tc.signedIn {
				start = mcphost.StateConnected
				f.call(t, "mcp__s__echo")
			}
			if s := f.state(t, "s"); s.State != start {
				t.Fatalf("s at start = %+v, want %s", s, start)
			}
			if tc.resumed {
				if msg := f.page.pause("s"); msg != "s paused" {
					t.Fatalf("pause = %q", msg)
				}
				if msg := f.page.resume("s"); msg != "s resumed" {
					t.Fatalf("resume = %q", msg)
				}
				f.manager.Wait()
				if s := f.state(t, "s"); s.State != start {
					t.Fatalf("s after resume = %+v, want %s", s, start)
				}
			}

			if tc.elsewhere != nil {
				if err := tc.elsewhere(mcpapproval.StorePath(f.home), f.root, "s"); err != nil {
					t.Fatal(err)
				}
			}
			srv.mu.Lock()
			before := len(srv.reqs)
			srv.mu.Unlock()
			if tc.signOut {
				f.signOut(t, "s")
			} else if err := f.signIn(t, "s"); err != nil {
				t.Fatalf("sign in: %v", err)
			}
			if s := f.state(t, "s"); s.State != tc.want {
				t.Fatalf("s after the change = %+v, want %s", s, tc.want)
			}

			srv.mu.Lock()
			after := slices.Clone(srv.reqs[before:])
			srv.mu.Unlock()
			var handshakes []string
			for _, r := range after {
				if r.method == "initialize" || r.method == string(mcp.MethodServerDiscover) {
					handshakes = append(handshakes, r.auth)
				}
			}
			if tc.elsewhere == nil {
				if !slices.Equal(handshakes, []string{"Bearer access-1"}) {
					t.Fatalf("handshakes after sign-in carried %q, want one with the new token", handshakes)
				}
				f.call(t, "mcp__s__echo")
				if got := srv.lastCallAuth(t, "/s"); got != "Bearer access-1" {
					t.Fatalf("call after sign-in carried %q, want the new token", got)
				}
				return
			}
			if len(handshakes) != 0 {
				t.Fatalf("%d handshakes after the server was changed elsewhere, want none", len(handshakes))
			}
			for _, r := range after {
				if r.auth != "" {
					t.Errorf("%s %q after the server was changed elsewhere carried %q", r.path, r.method, r.auth)
				}
			}
		})
	}
}

func TestMCPSignInErrorsRedactTheSavedLoginSecrets(t *testing.T) {
	const refresh, secret = "old-refresh-r3", "old-secret-r3"
	echo := "echo " + refresh + " " + secret
	setup := func(t *testing.T, row mcphost.State, override func(as string, w http.ResponseWriter, r *http.Request) bool) *signInFixture {
		as := newSignInAuthServerWith(t, override)
		srv := newSignInMCPServer(t, as.URL, false)
		urls := map[string]string{"s": srv.URL + "/s"}
		global := filepath.Join(t.TempDir(), "settings.yaml")
		login := strings.Replace(oauthLoginYAML(urls["s"], as.URL, "old-access-r3"), "refresh-0", refresh, 1) + "      client_secret: " + secret + "\n"
		if err := os.WriteFile(global, []byte("auth:\n  mcp_oauth:\n"+login), 0o600); err != nil {
			t.Fatal(err)
		}
		f := newSignInFixture(t, global, urls, "s")
		if row != mcphost.StateNotApproved {
			f.approve(t, "s", urls["s"], row == mcphost.StatePaused)
		}
		f.start()
		if s := f.state(t, "s"); s.State != row || !s.SignedIn {
			t.Fatalf("s at start = %+v, want %s with the saved login", s, row)
		}
		return f
	}
	oauthFailure := func(path string, status int) func(string, http.ResponseWriter, *http.Request) bool {
		return func(_ string, w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != path {
				return false
			}
			signInJSON(w, status, map[string]any{"error": "invalid_request", "error_description": echo})
			return true
		}
	}
	for _, tc := range []struct {
		name     string
		override func(as string, w http.ResponseWriter, r *http.Request) bool
	}{
		{"discovery", func(as string, w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/.well-known/oauth-authorization-server") {
				return false
			}
			signInJSON(w, http.StatusOK, map[string]any{"issuer": as, "authorization_endpoint": "http://example.com/" + refresh + "/" + secret,
				"token_endpoint": as + "/token", "registration_endpoint": as + "/register",
				"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"}})
			return true
		}},
		{"registration", oauthFailure("/register", http.StatusBadRequest)},
		{"callback", func(_ string, w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/authorize" {
				return false
			}
			q := r.URL.Query()
			http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"error": {"access_denied"}, "error_description": {echo}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
			return true
		}},
		{"token", oauthFailure("/token", http.StatusBadRequest)},
	} {
		for _, row := range []mcphost.State{mcphost.StateConnected, mcphost.StatePaused, mcphost.StateNotApproved} {
			t.Run(tc.name+" "+string(row), func(t *testing.T) {
				f := setup(t, row, tc.override)
				err := f.signIn(t, "s")
				if err == nil || !strings.Contains(err.Error(), "[redacted]") || strings.Contains(err.Error(), refresh) || strings.Contains(err.Error(), secret) {
					t.Fatalf("sign-in error = %v, want the saved login's refresh token and client secret redacted", err)
				}
			})
		}
	}
	t.Run("cancelled", func(t *testing.T) {
		f := setup(t, mcphost.StateConnected, nil)
		ctx, cancel := context.WithCancel(t.Context())
		if err := f.page.signIn(ctx, "s", func(tui.MCPSignInPrompt) { cancel() }, func() bool { return true }); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled sign-in = %v, want context.Canceled", err)
		}
	})
}

func TestMCPSignInAfterAResumeNeedsSignInConnects(t *testing.T) {
	as := newSignInAuthServer(t)
	srv := newSignInMCPServer(t, as.URL, false)
	urls := map[string]string{"s": srv.URL + "/s"}
	f := newSignInFixture(t, filepath.Join(t.TempDir(), "settings.yaml"), urls, "s")
	f.approve(t, "s", urls["s"], false)
	f.start()
	f.call(t, "mcp__s__echo")
	if msg := f.page.pause("s"); msg != "s paused" {
		t.Fatalf("pause = %q", msg)
	}
	srv.requireAuth.Store(true)
	if msg := f.page.resume("s"); msg != "s resumed" {
		t.Fatalf("resume = %q", msg)
	}
	f.manager.Wait()
	if s := f.state(t, "s"); s.State != mcphost.StateSignInRequired {
		t.Fatalf("s after resume = %+v, want sign-in required", s)
	}
	if err := f.signIn(t, "s"); err != nil {
		t.Fatalf("sign in: %v", err)
	}
	if s := f.state(t, "s"); s.State != mcphost.StateConnected {
		t.Fatalf("s after sign-in = %+v, want connected", s)
	}
	f.call(t, "mcp__s__echo")
	if got := srv.lastCallAuth(t, "/s"); got != "Bearer access-1" {
		t.Fatalf("call after sign-in carried %q, want the new token", got)
	}
}

func TestMCPSignOutDuringAResumeHandshakeConnectsWithoutTheLogin(t *testing.T) {
	as := newSignInAuthServer(t)
	srv := newSignInMCPServer(t, as.URL, false)
	urls := map[string]string{"s": srv.URL + "/s"}
	global := filepath.Join(t.TempDir(), "settings.yaml")
	if err := os.WriteFile(global, []byte("auth:\n  mcp_oauth:\n"+oauthLoginYAML(urls["s"], as.URL, "old-s")), 0o600); err != nil {
		t.Fatal(err)
	}
	f := newSignInFixture(t, global, urls, "s")
	f.approve(t, "s", urls["s"], false)
	f.start()
	if s := f.state(t, "s"); s.State != mcphost.StateConnected || !s.SignedIn {
		t.Fatalf("s at start = %+v, want connected with the saved login", s)
	}
	if msg := f.page.pause("s"); msg != "s paused" {
		t.Fatalf("pause = %q", msg)
	}
	held, release := srv.holdNextHandshake(t)
	if msg := f.page.resume("s"); msg != "s resumed" {
		t.Fatalf("resume = %q", msg)
	}
	select {
	case auth := <-held:
		if auth != "Bearer old-s" {
			t.Fatalf("resumed handshake carried %q, want the saved token", auth)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the resumed handshake never reached the server")
	}
	srv.mu.Lock()
	before := len(srv.reqs)
	srv.mu.Unlock()
	if err := f.page.signOut("s"); err != nil {
		t.Fatalf("sign out: %v", err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		srv.mu.Lock()
		ok := slices.ContainsFunc(srv.reqs[before:], func(r signInRequest) bool {
			return r.auth == "" && (r.method == "initialize" || r.method == string(mcp.MethodServerDiscover))
		})
		srv.mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no unauthenticated handshake after signing out during the held resume; s = %+v", f.state(t, "s"))
		}
	}
	release()
	f.manager.Wait()
	if s := f.state(t, "s"); s.State != mcphost.StateConnected || s.SignedIn {
		t.Fatalf("s after sign-out = %+v, want connected and not signed in", s)
	}
	f.call(t, "mcp__s__echo")
	if got := srv.lastCallAuth(t, "/s"); got != "" {
		t.Fatalf("call after sign-out carried %q, want no Authorization header", got)
	}
}

func TestMCPSignInAndOutHonorASavedChangeAfterAPageDecision(t *testing.T) {
	revoke := func(store, root, name string) error { return mcpapproval.Remove(store, root, name) }
	pause := func(store, root, name string) error { return mcpapproval.SetPaused(store, root, name, true) }
	type step struct {
		name      string
		signedIn  bool
		signOut   bool
		decision  string
		elsewhere func(store, root, name string) error
		want      mcphost.State
	}
	var cases []step
	for _, decision := range []string{"approve", "modes"} {
		for _, op := range []struct {
			name              string
			signedIn, signOut bool
		}{{"sign-in required, sign in", false, false}, {"connected, sign in", true, false}, {"connected, sign out", true, true}} {
			cases = append(cases,
				step{decision + ", revoked elsewhere, " + op.name, op.signedIn, op.signOut, decision, revoke, mcphost.StateNotApproved},
				step{decision + ", paused elsewhere, " + op.name, op.signedIn, op.signOut, decision, pause, mcphost.StatePaused})
		}
	}
	cases = append(cases,
		step{"approve, unchanged, sign in", true, false, "approve", nil, mcphost.StateConnected},
		step{"modes, unchanged, sign in", true, false, "modes", nil, mcphost.StateConnected},
		step{"approve not saved, sign in", false, false, "approve unsaved", nil, mcphost.StateConnected})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			as := newSignInAuthServer(t)
			srv := newSignInMCPServer(t, as.URL, !tc.signedIn)
			urls := map[string]string{"s": srv.URL + "/s"}
			global := filepath.Join(t.TempDir(), "settings.yaml")
			if tc.signedIn {
				if err := os.WriteFile(global, []byte("auth:\n  mcp_oauth:\n"+oauthLoginYAML(urls["s"], as.URL, "old-s")), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			f := newSignInFixture(t, global, urls, "s")
			if tc.decision == "modes" {
				f.approve(t, "s", urls["s"], false)
			}
			f.start()
			switch tc.decision {
			case "modes":
				if msg := f.page.setModes("s", []string{"build", "plan"}); msg != "s modes saved" {
					t.Fatalf("set modes = %q", msg)
				}
			case "approve unsaved":
				if os.Geteuid() == 0 {
					t.Skip("root can write a read-only folder")
				}
				folder := filepath.Dir(mcpStoreFile(f.home))
				if err := os.MkdirAll(folder, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(folder, 0o500); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(folder, 0o700) })
				if msg := f.page.answer("s", tui.MCPApprovalAnswer{Choice: "approve", Modes: []string{"build"}}); !strings.Contains(msg, "approval not saved") {
					t.Fatalf("answer = %q, want the not-saved notice", msg)
				}
			default:
				if msg := f.page.answer("s", tui.MCPApprovalAnswer{Choice: "approve", Modes: []string{"build"}}); msg != "s approved" {
					t.Fatalf("answer = %q", msg)
				}
			}
			f.manager.Wait()
			start := mcphost.StateSignInRequired
			if tc.signedIn {
				start = mcphost.StateConnected
			}
			if s := f.state(t, "s"); s.State != start {
				t.Fatalf("s after the page decision = %+v, want %s", s, start)
			}

			if tc.elsewhere != nil {
				if err := tc.elsewhere(mcpapproval.StorePath(f.home), f.root, "s"); err != nil {
					t.Fatal(err)
				}
			}
			srv.mu.Lock()
			before := len(srv.reqs)
			srv.mu.Unlock()
			if tc.signOut {
				f.signOut(t, "s")
			} else if err := f.signIn(t, "s"); err != nil {
				t.Fatalf("sign in: %v", err)
			}
			if s := f.state(t, "s"); s.State != tc.want {
				t.Fatalf("s after the change = %+v, want %s", s, tc.want)
			}

			srv.mu.Lock()
			after := slices.Clone(srv.reqs[before:])
			srv.mu.Unlock()
			var handshakes []string
			for _, r := range after {
				if r.method == "initialize" || r.method == string(mcp.MethodServerDiscover) {
					handshakes = append(handshakes, r.auth)
				}
			}
			if tc.elsewhere == nil {
				if len(handshakes) == 0 || slices.ContainsFunc(handshakes, func(a string) bool { return a != "Bearer access-1" }) {
					t.Fatalf("handshakes after sign-in carried %q, want the new token", handshakes)
				}
				f.call(t, "mcp__s__echo")
				return
			}
			if len(handshakes) != 0 {
				t.Fatalf("%d handshakes after the server was changed elsewhere, want none", len(handshakes))
			}
			for _, r := range after {
				if r.auth != "" {
					t.Errorf("%s %q after the server was changed elsewhere carried %q", r.path, r.method, r.auth)
				}
			}
		})
	}
}
