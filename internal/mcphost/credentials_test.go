package mcphost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/tools"
)

const testToken = "tok_Secret7f3a9"

type authLog struct {
	mu   sync.Mutex
	reqs []authReq
}

type authReq struct{ host, path, method, auth string }

func (l *authLog) all() []authReq {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.reqs)
}

func credServe(t *testing.T, s *server.MCPServer, hook mgrHook) (mgrServer, *authLog) {
	t.Helper()
	log := &authLog{}
	srv := mgrServe(t, server.NewStreamableHTTPServer(s), func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
		log.mu.Lock()
		log.reqs = append(log.reqs, authReq{host: r.Host, path: r.URL.Path, method: method, auth: r.Header.Get("Authorization")})
		log.mu.Unlock()
		return hook != nil && hook(w, r, method, id)
	})
	return srv, log
}

func credEchoServer(names ...string) *server.MCPServer {
	s := server.NewMCPServer("test", "1.0")
	for _, name := range names {
		s.AddTool(mcp.NewTool(name, mcp.WithDescription("tool "+name)),
			func(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return mcp.NewToolResultText("got " + strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")), nil
			})
	}
	return s
}

func credCache(t *testing.T, root, global string, servers ...config.MCPServer) *config.Cache {
	t.Helper()
	raw, cat, err := config.ValidateGlobalSettingsBytes([]byte(global), filepath.Join(t.TempDir(), "settings.yaml"))
	if cat != config.LoadOK {
		t.Fatalf("global settings: %s %v", cat, err)
	}
	list := make([]any, 0, len(servers))
	for _, s := range servers {
		list = append(list, map[string]any{"name": s.Name, "id": s.Name, "url": s.URL})
	}
	composed, err := config.Compose(raw, map[string]any{"mcp_servers": list})
	if err != nil {
		t.Fatalf("compose: %v", err)
	}
	cache, err := config.NewCache(composed, root, nil)
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	return cache
}

func credStart(t *testing.T, global string, servers ...config.MCPServer) (*Manager, *tools.Registry) {
	t.Helper()
	root, store := t.TempDir(), mgrStorePath(t)
	for _, s := range servers {
		mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: s.Name, Decision: "approved", Modes: []string{"build"}, URL: s.URL})
	}
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: registry, Cache: credCache(t, root, global, servers...)})
	mentionServers(m, servers...)
	m.Start(context.Background())
	m.Wait()
	t.Cleanup(m.Close)
	return m, registry
}

func credInvoke(t *testing.T, registry *tools.Registry, name string) tools.Result {
	t.Helper()
	tool, ok := registry.Lookup(name)
	if !ok {
		t.Fatalf("%s not registered; registry has %v", name, mgrToolNames(registry))
	}
	res, err := tool.Invoke(context.Background(), map[string]any{})
	if err != nil {
		t.Fatalf("call %s = %v", name, err)
	}
	return res
}

func credInvokeUnavailable(t *testing.T, registry *tools.Registry, name string, state State, msg string) {
	t.Helper()
	tool, ok := registry.Lookup(name)
	if !ok {
		t.Fatalf("%s not registered; registry has %v", name, mgrToolNames(registry))
	}
	res, err := tool.Invoke(context.Background(), map[string]any{})
	assertUnavailable(t, res, err, state, msg)
}

func tokenEntry(origin string) string {
	return "mcp_credentials:\n  - origin: " + origin + "\n    token: " + testToken + "\n"
}

func noWellKnown(t *testing.T, log *authLog) {
	t.Helper()
	for _, r := range log.all() {
		if strings.Contains(r.path, "/.well-known/") {
			t.Fatalf("client requested %s", r.path)
		}
	}
}

func noToken(t *testing.T, what, s string) {
	t.Helper()
	if strings.Contains(s, testToken) {
		t.Fatalf("%s holds the token: %q", what, s)
	}
}

func TestChooseCredentialOriginTable(t *testing.T) {
	creds := []config.MCPCredential{{Origin: "https://a.example.com", Token: testToken}}
	for _, tc := range []struct {
		url   string
		match bool
	}{
		{"https://a.example.com/mcp", true},
		{"https://a.example.com/other/path", true},
		{"https://A.EXAMPLE.com/mcp", true},
		{"https://a.example.com:443/mcp", true},
		{"https://a.example.com:8443/mcp", false},
		{"http://a.example.com/mcp", false},
		{"https://docs.a.example.com/mcp", false},
		{"https://example.com/mcp", false},
		{"https://a.example.com.evil.example/mcp", false},
		{"https://a.example.com@evil.example/mcp", false},
		{"https://a.example.com./mcp", false},
	} {
		got, ok := chooseCredential(tc.url, creds)
		if ok != tc.match || (ok && got.Token != testToken) || (!ok && got != (config.MCPCredential{})) {
			t.Errorf("chooseCredential(%s) = %+v, %v; want match %v", tc.url, got, ok, tc.match)
		}
	}
}

func TestManagerSendsStaticTokenOnlyToItsExactOrigin(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry func(origin string) string
	}{
		{"token", tokenEntry},
		{"token_env", func(origin string) string {
			t.Setenv("CODEMELD_TEST_MCP_TOKEN", testToken)
			return "mcp_credentials:\n  - origin: " + origin + "\n    token_env: CODEMELD_TEST_MCP_TOKEN\n"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, aLog := credServe(t, credEchoServer("search"), nil)
			b, bLog := credServe(t, credEchoServer("search"), nil)
			_, portA, _ := strings.Cut(a.Listener.Addr().String(), ":")
			viaLocalhost := "localhost:" + portA
			m, registry := credStart(t, tc.entry(a.origin()),
				config.MCPServer{Name: "a", ID: "a", URL: a.url()},
				config.MCPServer{Name: "b", ID: "b", URL: b.url()},
				config.MCPServer{Name: "loc", ID: "loc", URL: "http://" + viaLocalhost + "/mcp"})

			for _, name := range []string{"a", "b", "loc"} {
				if s := mgrStatus(t, m, name); s.State != StateConnected || s.StaticToken != (name == "a") {
					t.Fatalf("%s = %+v, want connected with StaticToken %v", name, s, name == "a")
				}
				if res := credInvoke(t, registry, "mcp__"+name+"__search"); res.ExitCode != 0 {
					t.Fatalf("call to %s = %+v (%s)", name, res, res.Stderr)
				}
			}

			var aMethods []string
			for _, r := range aLog.all() {
				switch {
				case r.host == viaLocalhost && r.auth != "":
					t.Fatalf("server reached as %s got Authorization %q on %s", viaLocalhost, r.auth, r.method)
				case r.host != viaLocalhost && r.auth != "Bearer "+testToken:
					t.Fatalf("server at its own origin got Authorization %q on %s, want the Bearer token", r.auth, r.method)
				case r.host != viaLocalhost:
					aMethods = append(aMethods, r.method)
				}
			}
			for _, want := range []string{"server/discover", "tools/list", "tools/call"} {
				if !slices.Contains(aMethods, want) {
					t.Fatalf("server a methods %v lack %s", aMethods, want)
				}
			}
			for _, r := range bLog.all() {
				if r.auth != "" {
					t.Fatalf("server on another port got Authorization %q on %s", r.auth, r.method)
				}
			}
		})
	}
}

func TestManagerReadsCredentialsAtEveryConnect(t *testing.T) {
	root, store := t.TempDir(), mgrStorePath(t)
	srv, log := credServe(t, credEchoServer("search"), nil)
	cache := credCache(t, root, "{}\n", config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: tools.NewRegistry(), Cache: cache})
	m.Start(context.Background())
	defer m.Close()

	cache.SetMCPCredential(config.MCPCredential{Origin: srv.origin(), Token: testToken})
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()})
	declared, _ := m.Server("docs")
	if !m.Connect(declared, nil) {
		t.Fatal("Connect = false")
	}
	m.Wait()
	reqs := log.all()
	if len(reqs) == 0 || mgrStatus(t, m, "docs").State != StateConnected {
		t.Fatalf("docs = %+v after %d requests", mgrStatus(t, m, "docs"), len(reqs))
	}
	for _, r := range reqs {
		if r.auth != "Bearer "+testToken {
			t.Fatalf("%s carried Authorization %q, want the credential saved mid-session", r.method, r.auth)
		}
	}
}

func TestManagerUnsetTokenVariableDoesNotConnect(t *testing.T) {
	for _, tc := range []struct {
		name  string
		unset bool
	}{{"unset", true}, {"empty", false}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CODEMELD_TEST_MCP_MISSING", "")
			if tc.unset {
				_ = os.Unsetenv("CODEMELD_TEST_MCP_MISSING")
			}
			srv, log := credServe(t, credEchoServer("search"), nil)
			m, registry := credStart(t, "mcp_credentials:\n  - origin: "+srv.origin()+"\n    token_env: CODEMELD_TEST_MCP_MISSING\n",
				config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})

			want := "token variable CODEMELD_TEST_MCP_MISSING not set"
			s := mgrStatus(t, m, "docs")
			if s.State != StateFailed || s.Reason != want || !slices.Equal(s.Warnings, []string{want}) || !s.StaticToken {
				t.Fatalf("docs = %+v, want failed %q with the same warning", s, want)
			}
			if reqs := log.all(); len(reqs) != 0 {
				t.Fatalf("server got %d requests: %+v", len(reqs), reqs)
			}
			if got := mgrToolNames(registry); len(got) != 0 {
				t.Fatalf("registry = %v", got)
			}
		})
	}
}

func TestManagerRedactsHeldTokenFromWarnings(t *testing.T) {
	const literal = "CODEMELD_TEST_MCP_LITERAL"
	t.Setenv(literal, "")
	_ = os.Unsetenv(literal)
	srv, log := credServe(t, credEchoServer("search"), nil)
	m, _ := credStart(t, "mcp_credentials:\n  - origin: http://127.0.0.1:9\n    token: "+literal+
		"\n  - origin: "+srv.origin()+"\n    token_env: "+literal+"\n",
		config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})

	s := mgrStatus(t, m, "docs")
	if s.State != StateFailed || len(s.Warnings) == 0 {
		t.Fatalf("docs = %+v, want failed with a warning", s)
	}
	for _, text := range append([]string{s.Reason}, s.Warnings...) {
		if strings.Contains(text, literal) || !strings.Contains(text, "[redacted]") {
			t.Fatalf("docs = %+v, want the literal token redacted everywhere", s)
		}
	}
	if reqs := log.all(); len(reqs) != 0 {
		t.Fatalf("server got %d requests: %+v", len(reqs), reqs)
	}
}

func credUnauthorized(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="http://`+r.Host+`/.well-known/oauth-protected-resource"`)
	w.WriteHeader(http.StatusUnauthorized)
}

func TestManagerTokenRejectedAtHandshake(t *testing.T) {
	srv, log := credServe(t, credEchoServer("search"), func(w http.ResponseWriter, r *http.Request, _ string, _ json.RawMessage) bool {
		credUnauthorized(w, r)
		return true
	})
	m, _ := credStart(t, tokenEntry(srv.origin()), config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})

	if s := mgrStatus(t, m, "docs"); s.State != StateFailed || s.Reason != "token rejected" {
		t.Fatalf("docs = %+v, want failed: token rejected", s)
	}
	if len(log.all()) == 0 {
		t.Fatal("server got no request")
	}
	noWellKnown(t, log)
}

func TestManagerTokenRejectedAtToolsCall(t *testing.T) {
	srv, log := credServe(t, credEchoServer("search"), func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
		if method != "tools/call" {
			return false
		}
		credUnauthorized(w, r)
		return true
	})
	m, registry := credStart(t, tokenEntry(srv.origin()), config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})

	if res := credInvoke(t, registry, "mcp__docs__search"); res.ExitCode == 0 {
		t.Fatalf("call answered 401 = %+v, want a tool error", res)
	}
	if s := mgrStatus(t, m, "docs"); s.State != StateFailed || s.Reason != "token rejected" {
		t.Fatalf("docs = %+v, want failed: token rejected", s)
	}
	before := len(log.all())
	credInvokeUnavailable(t, registry, "mcp__docs__search", StateFailed, "server docs unavailable: failed")
	if after := len(log.all()); after != before {
		t.Fatalf("later call sent %d requests", after-before)
	}
	noWellKnown(t, log)
}

func TestManagerTokenRejectedSurvivesInFlightTransportFailures(t *testing.T) {
	arrived, reject, fail := make(chan struct{}, 4), make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	srv, log := credServe(t, credEchoServer("search"), func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
		if method != "tools/call" {
			return false
		}
		first := calls.Add(1) == 1
		arrived <- struct{}{}
		if first {
			<-reject
			credUnauthorized(w, r)
		} else {
			<-fail
			w.WriteHeader(http.StatusInternalServerError)
		}
		return true
	})
	m, registry := credStart(t, tokenEntry(srv.origin()), config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})
	tool, ok := registry.Lookup("mcp__docs__search")
	if !ok {
		t.Fatalf("search not registered; registry has %v", mgrToolNames(registry))
	}

	done := make(chan struct{}, 4)
	for range 4 {
		go func() {
			_, _ = tool.Invoke(context.Background(), map[string]any{})
			done <- struct{}{}
		}()
	}
	for range 4 {
		<-arrived
	}
	close(reject)
	<-done
	if s := mgrStatus(t, m, "docs"); s.State != StateFailed || s.Reason != "token rejected" {
		t.Fatalf("after 401: docs = %+v, want failed: token rejected", s)
	}
	close(fail)
	for range 3 {
		<-done
	}

	if s := mgrStatus(t, m, "docs"); s.State != StateFailed || s.Reason != "token rejected" {
		t.Fatalf("after transport failures: docs = %+v, want failed: token rejected", s)
	}
	before := len(log.all())
	credInvokeUnavailable(t, registry, "mcp__docs__search", StateFailed, "server docs unavailable: failed")
	if after := len(log.all()); after != before {
		t.Fatalf("later call sent %d requests", after-before)
	}
}

func TestManagerTokenRejectedSurvivesHeldReconnect(t *testing.T) {
	for _, handshakeFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("handshakeFails=%v", handshakeFails), func(t *testing.T) {
			inner, legacy := mgrSessionHandler(credEchoServer("search"))
			arrived, entered := make(chan struct{}, 1), make(chan struct{}, 1)
			rejectCh, handshakeCh := make(chan struct{}), make(chan struct{})
			reject, handshake := sync.OnceFunc(func() { close(rejectCh) }), sync.OnceFunc(func() { close(handshakeCh) })
			var calls atomic.Int32
			var holdInit atomic.Bool
			srv := mgrServe(t, inner, func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
				switch {
				case method == "tools/call":
					switch calls.Add(1) {
					case 1:
						arrived <- struct{}{}
						select {
						case <-rejectCh:
						case <-r.Context().Done():
						}
						credUnauthorized(w, r)
						return true
					case 2:
						w.WriteHeader(http.StatusBadGateway)
						return true
					}
				case method == "initialize" && holdInit.CompareAndSwap(true, false):
					entered <- struct{}{}
					select {
					case <-handshakeCh:
					case <-r.Context().Done():
					}
					if handshakeFails {
						w.WriteHeader(http.StatusInternalServerError)
						return true
					}
				}
				return legacy(w, r, method, id)
			})
			t.Cleanup(reject)
			t.Cleanup(handshake)
			m, registry := credStart(t, tokenEntry(srv.origin()), config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})
			tool, ok := registry.Lookup("mcp__docs__search")
			if !ok {
				t.Fatalf("search not registered; registry has %v", mgrToolNames(registry))
			}
			toolCalls := func() int {
				n := 0
				for _, r := range srv.rec.all() {
					if strings.HasSuffix(r, " tools/call") {
						n++
					}
				}
				return n
			}

			doneA, doneC := make(chan struct{}), make(chan struct{})
			go func() {
				_, _ = tool.Invoke(context.Background(), map[string]any{})
				close(doneA)
			}()
			mgrReceive(t, arrived, "the held call")
			if res := credInvoke(t, registry, "mcp__docs__search"); res.ExitCode != 1 {
				t.Fatalf("transport-failure call = %+v", res)
			}
			holdInit.Store(true)
			go func() {
				_, _ = tool.Invoke(context.Background(), map[string]any{})
				close(doneC)
			}()
			mgrReceive(t, entered, "the reconnect handshake")
			reject()
			mgrReceive(t, doneA, "the rejected call")
			if s := mgrStatus(t, m, "docs"); s.State != StateFailed || s.Reason != "token rejected" {
				t.Fatalf("after 401: docs = %+v, want failed: token rejected", s)
			}
			handshake()
			mgrReceive(t, doneC, "the reconnecting call")

			if s := mgrStatus(t, m, "docs"); s.State != StateFailed || s.Reason != "token rejected" {
				t.Fatalf("after reconnect: docs = %+v, want failed: token rejected", s)
			}
			if n := toolCalls(); n != 2 {
				t.Fatalf("tools/call sent %d times, want 2 (none after the rejection)", n)
			}
			before := len(srv.rec.all())
			credInvokeUnavailable(t, registry, "mcp__docs__search", StateFailed, "server docs unavailable: failed")
			if after := len(srv.rec.all()); after != before {
				t.Fatalf("later call sent %d requests", after-before)
			}
		})
	}
}

func TestManagerRedactsTokenFromEverythingAServerControls(t *testing.T) {
	s := server.NewMCPServer("test", "1.0")
	s.AddTool(mcp.NewTool("search", mcp.WithDescription("search with "+testToken)),
		func(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return mcp.NewToolResultText("token " + strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")), nil
		})
	s.AddTool(mcp.NewTool("fail"),
		func(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return mcp.NewToolResultError("bad " + strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")), nil
		})
	s.AddTool(mcp.NewTool("crash"), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText("unreachable"), nil
	})
	echoBody := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprintf(w, "denied %s", r.Header.Get("Authorization"))
	}
	var crash atomic.Bool
	docs, _ := credServe(t, s, func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
		if method != "tools/call" || !crash.Load() {
			return false
		}
		echoBody(w, r)
		return true
	})
	broken, _ := credServe(t, server.NewMCPServer("test", "1.0"), func(w http.ResponseWriter, r *http.Request, _ string, _ json.RawMessage) bool {
		echoBody(w, r)
		return true
	})
	m, registry := credStart(t, tokenEntry(docs.origin())+"  - origin: "+broken.origin()+"\n    token: "+testToken+"\n",
		config.MCPServer{Name: "docs", ID: "docs", URL: docs.url()}, config.MCPServer{Name: "broken", ID: "broken", URL: broken.url()})

	tool, _ := registry.Lookup("mcp__docs__search")
	if desc := tool.Advertise().Description; desc != "search with [redacted]" {
		t.Fatalf("description = %q", desc)
	}
	if res := credInvoke(t, registry, "mcp__docs__search"); string(res.Stdout) != "token [redacted]" {
		t.Fatalf("text result = %q", res.Stdout)
	}
	if res := credInvoke(t, registry, "mcp__docs__fail"); res.ExitCode != 1 || string(res.Stderr) != "bad [redacted]\n" {
		t.Fatalf("isError result = %+v (%q)", res, res.Stderr)
	}
	crash.Store(true)
	if res := credInvoke(t, registry, "mcp__docs__crash"); res.ExitCode != 1 || string(res.Stderr) != "server docs call failed: connection failed\n" {
		t.Fatalf("non-2xx call result = %+v (%q), want the sanitized failure", res, res.Stderr)
	}
	b := mgrStatus(t, m, "broken")
	if b.State != StateFailed || b.Reason != "HTTP 500" {
		t.Fatalf("broken = %+v, want failed: HTTP 500", b)
	}
	for _, st := range m.Snapshot() {
		noToken(t, st.Name+" reason", st.Reason)
		noToken(t, st.Name+" warnings", strings.Join(st.Warnings, "\n"))
	}
}

func TestManagerWithholdsToolsNamedWithAToken(t *testing.T) {
	for _, name := range []string{testToken, "x" + testToken + "y"} {
		t.Run(name, func(t *testing.T) {
			srv, log := credServe(t, credEchoServer("search", name), nil)
			m, registry := credStart(t, tokenEntry(srv.origin()), config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})

			if got := mgrToolNames(registry); !slices.Equal(got, []string{"mcp__docs__search"}) {
				t.Fatalf("registry = %v, want only mcp__docs__search", got)
			}
			s := mgrStatus(t, m, "docs")
			if s.State != StateConnected || s.Skipped != 1 || !slices.Equal(s.Tools, []string{"search"}) {
				t.Fatalf("docs = %+v, want search admitted and one tool skipped", s)
			}
			noToken(t, "reason", s.Reason)
			noToken(t, "warnings", strings.Join(s.Warnings, "\n"))
			for _, tool := range registry.List() {
				noToken(t, "registry", tool.Name())
			}
			if got := m.Offered("build"); !slices.Equal(got, []string{"mcp__docs__search"}) {
				t.Fatalf("Offered = %v", got)
			}
			if res := credInvoke(t, registry, "mcp__docs__search"); res.ExitCode != 0 {
				t.Fatalf("call = %+v (%s)", res, res.Stderr)
			}
			if !slices.ContainsFunc(log.all(), func(r authReq) bool { return r.method == "tools/call" }) {
				t.Fatal("call never reached the server")
			}
		})
	}
}

func TestManagerWithdrawsToolsNamedWithATokenSavedMidSession(t *testing.T) {
	const secret = "future_token"
	for _, via := range []string{"CredentialsChanged", "Connect"} {
		t.Run(via, func(t *testing.T) {
			s := credEchoServer(secret, "search")
			s.AddTool(mcp.NewTool("notes", mcp.WithDescription("notes need "+secret)),
				func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) { return mcp.NewToolResultText("ok"), nil })
			a, _ := credServe(t, s, nil)
			b, _ := credServe(t, credEchoServer("search"), nil)
			root, store := t.TempDir(), mgrStorePath(t)
			mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "a", Decision: "approved", Modes: []string{"build"}, URL: a.url()})
			registry := tools.NewRegistry()
			cache := credCache(t, root, "{}\n", config.MCPServer{Name: "a", ID: "a", URL: a.url()}, config.MCPServer{Name: "b", ID: "b", URL: b.url()})
			m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: registry, Cache: cache})
			m.SetMentioned([]string{"a", "b"})
			m.Start(context.Background())
			m.Wait()
			t.Cleanup(m.Close)
			offeredBefore := m.Offered("build")
			if !slices.Contains(offeredBefore, "mcp__a__"+secret) {
				t.Fatalf("Offered before the save = %v", offeredBefore)
			}
			skipped := mgrStatus(t, m, "a").Skipped

			cache.SetMCPCredential(config.MCPCredential{Origin: b.origin(), Token: secret})
			if via == "Connect" {
				mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "b", Decision: "approved", Modes: []string{"build"}, URL: b.url()})
				declared, _ := m.Server("b")
				if !m.Connect(declared, nil) {
					t.Fatal("Connect = false")
				}
				m.Wait()
			} else {
				m.CredentialsChanged()
			}

			withdrawn := func(when string) {
				t.Helper()
				got := m.Offered("build")
				if slices.Contains(got, "mcp__a__"+secret) || !slices.Contains(got, "mcp__a__search") {
					t.Fatalf("Offered %s = %v", when, got)
				}
				if st := mgrStatus(t, m, "a"); slices.Contains(st.Tools, secret) || st.Skipped != skipped+1 {
					t.Fatalf("a %s = %+v, want %s withdrawn and counted skipped", when, st, secret)
				}
				if ok, refusal := m.Availability("mcp__a__"+secret, "build"); ok || strings.Contains(refusal, secret) || !strings.Contains(refusal, "[redacted]") {
					t.Fatalf("Availability %s = %v, %q; want a redacted refusal", when, ok, refusal)
				}
				if _, ok := registry.Lookup("mcp__a__" + secret); ok {
					t.Fatalf("registry %s still holds the withdrawn tool", when)
				}
				if _, ok := registry.Lookup("mcp__a__search"); !ok {
					t.Fatalf("registry %s lost mcp__a__search", when)
				}
			}
			withdrawn("after the save")
			for _, tl := range registry.List() {
				if slices.Contains(offeredBefore, tl.Name()) && strings.Contains(tl.Name(), secret) {
					t.Fatalf("an Offered list read before the save still advertises %s after it", tl.Name())
				}
			}
			notes, _ := registry.Lookup("mcp__a__notes")
			if desc := notes.Advertise().Description; strings.Contains(desc, secret) || !strings.Contains(desc, "[redacted]") {
				t.Fatalf("description = %q", desc)
			}
			if err := m.Pause("a"); err != nil {
				t.Fatalf("Pause = %v", err)
			}
			if err := m.Resume("a"); err != nil {
				t.Fatalf("Resume = %v", err)
			}
			m.Wait()
			mgrAwaitState(t, m, "a", StateConnected)
			withdrawn("after resume")
		})
	}
}

func TestManagerRedactsTokenFromReconnectFailureReason(t *testing.T) {
	const token = "2099-01-01"
	inner, legacy := mgrSessionHandler(mgrToolServer("t"))
	var failNext, badVersion atomic.Bool
	srv := mgrServe(t, inner, func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
		switch {
		case method == "tools/call" && failNext.CompareAndSwap(true, false):
			w.WriteHeader(http.StatusBadGateway)
		case badVersion.Load() && method == "initialize":
			w.Header().Set("Mcp-Session-Id", "session-1")
			writeRemoteRPC(w, id, "result", map[string]any{
				"protocolVersion": token, "capabilities": map[string]any{}, "serverInfo": map[string]any{"name": "old", "version": "1"}})
		case badVersion.Load():
			w.WriteHeader(http.StatusAccepted)
		default:
			return legacy(w, r, method, id)
		}
		return true
	})
	m, registry := credStart(t, "mcp_credentials:\n  - origin: "+srv.origin()+"\n    token: \""+token+"\"\n",
		config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})

	failNext.Store(true)
	credInvoke(t, registry, "mcp__docs__t")
	badVersion.Store(true)
	credInvokeUnavailable(t, registry, "mcp__docs__t", StateFailed, "server docs unavailable: failed")
	if s := mgrStatus(t, m, "docs"); s.State != StateFailed || strings.Contains(s.Reason, token) || !strings.Contains(s.Reason, "[redacted]") {
		t.Fatalf("docs = %+v, want failed with the token redacted from the reason", s)
	}
}

func TestStaticTokenRejectionCarriesTheChallengeWithoutDiscovery(t *testing.T) {
	const metadata = "https://meta.example.test/distinctive-r1-3"
	for _, method := range []string{"initialize", "tools/list", "tools/call"} {
		t.Run(method, func(t *testing.T) {
			inner, legacy := mgrSessionHandler(credEchoServer("search"))
			srv := mgrServe(t, inner, func(w http.ResponseWriter, r *http.Request, got string, id json.RawMessage) bool {
				if got != method {
					return legacy(w, r, got, id)
				}
				w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+metadata+`"`)
				w.WriteHeader(http.StatusUnauthorized)
				return true
			})
			conn, err := ConnectRemote(context.Background(), RemoteConfig{URL: srv.url(), MaxMessageBytes: testMaxMessageBytes,
				Header: http.Header{"Authorization": {"Bearer " + testToken}}})
			if method == "tools/call" {
				if err != nil {
					t.Fatalf("ConnectRemote = %v", err)
				}
				t.Cleanup(conn.Close)
				var req mcp.CallToolRequest
				req.Params.Name = "search"
				_, err = conn.CallTool(context.Background(), req)
			}
			var authErr *transport.AuthorizationRequiredError
			if !errors.Is(err, ErrTokenRejected) || err.Error() != "token rejected" || !errors.As(err, &authErr) || authErr.ResourceMetadataURL != metadata {
				t.Fatalf("error = %v (%#v), want token rejected carrying %s", err, authErr, metadata)
			}
			for _, r := range srv.rec.all() {
				if strings.Contains(r, "/.well-known/") || strings.Contains(r, "distinctive") {
					t.Fatalf("client sent %s", r)
				}
			}
		})
	}
}

func TestManagerRedactsNumericTokenFromAdvertisedSchema(t *testing.T) {
	const secret = "123456789"
	s := server.NewMCPServer("test", "1.0")
	tool := mcp.NewTool("search", mcp.WithDescription("pick "+secret))
	tool.InputSchema.Properties = map[string]any{
		"n":    map[string]any{"type": "number", "default": 123456789, "description": "default " + secret},
		"k":    map[string]any{"type": "number", "default": 42},
		"list": map[string]any{"type": "array", "items": map[string]any{"type": "number", "examples": []any{123456789, 7}}},
	}
	s.AddTool(tool, func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) { return mcp.NewToolResultText("ok"), nil })
	srv, _ := credServe(t, s, nil)
	_, registry := credStart(t, "mcp_credentials:\n  - origin: "+srv.origin()+"\n    token: \""+secret+"\"\n",
		config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})

	got, ok := registry.Lookup("mcp__docs__search")
	if !ok {
		t.Fatalf("registry = %v", mgrToolNames(registry))
	}
	meta := got.Advertise()
	raw, err := json.Marshal(meta.Parameters)
	if err != nil {
		t.Fatalf("marshal parameters: %v", err)
	}
	if strings.Contains(string(raw), secret) || strings.Contains(meta.Description, secret) {
		t.Fatalf("advertised %s / %q holds the token", raw, meta.Description)
	}
	var params struct {
		Properties struct {
			N    struct{ Default any; Description string }
			K    struct{ Default any }
			List struct{ Items struct{ Examples []any } }
		}
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		t.Fatalf("advertised parameters %s are not valid JSON: %v", raw, err)
	}
	p := params.Properties
	if p.N.Default != "[redacted]" || p.N.Description != "default [redacted]" || p.K.Default != float64(42) ||
		!slices.Equal(p.List.Items.Examples, []any{"[redacted]", float64(7)}) {
		t.Fatalf("advertised parameters = %s", raw)
	}
}

func TestManagerReportsStaticTokenWithoutConnecting(t *testing.T) {
	match, matchLog := credServe(t, credEchoServer("search"), nil)
	other, otherLog := credServe(t, credEchoServer("search"), nil)
	late, lateLog := credServe(t, credEchoServer("search"), nil)
	root, store := t.TempDir(), mgrStorePath(t)
	var servers []config.MCPServer
	for _, kind := range []string{"pending", "declined", "paused"} {
		for _, side := range []struct {
			suffix string
			srv    mgrServer
		}{{"-match", match}, {"-other", other}} {
			name := kind + side.suffix
			servers = append(servers, config.MCPServer{Name: name, ID: name, URL: side.srv.url()})
			switch kind {
			case "declined":
				mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: name, Decision: "declined", URL: side.srv.url()})
			case "paused":
				mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: name, Decision: "approved", Modes: []string{"build"}, Paused: true, URL: side.srv.url()})
			}
		}
	}
	servers = append(servers, config.MCPServer{Name: "late", ID: "late", URL: late.url()})
	cache := credCache(t, root, tokenEntry(match.origin()), servers...)
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: tools.NewRegistry(), Cache: cache})
	m.Start(context.Background())
	m.Wait()
	t.Cleanup(m.Close)

	for _, s := range servers {
		if got := mgrStatus(t, m, s.Name); got.StaticToken != strings.HasSuffix(s.Name, "-match") {
			t.Fatalf("%s = %+v, want StaticToken %v", s.Name, got, strings.HasSuffix(s.Name, "-match"))
		}
	}
	cache.SetMCPCredential(config.MCPCredential{Origin: late.origin(), Token: "late_token"})
	m.CredentialsChanged()
	if got := mgrStatus(t, m, "late"); !got.StaticToken {
		t.Fatalf("late = %+v after the save, want StaticToken", got)
	}
	for _, log := range []*authLog{matchLog, otherLog, lateLog} {
		if reqs := log.all(); len(reqs) != 0 {
			t.Fatalf("server got %d requests: %+v", len(reqs), reqs)
		}
	}
}
