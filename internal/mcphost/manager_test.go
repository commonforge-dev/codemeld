package mcphost

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/tools"
)

type mgrRecorder struct {
	mu       sync.Mutex
	requests []string
}

func (r *mgrRecorder) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(r.requests, s)
}

func (r *mgrRecorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.requests)
}

func (r *mgrRecorder) count() int { return len(r.all()) }

type mgrHook func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool

type mgrServer struct {
	*httptest.Server
	rec *mgrRecorder
}

func (s mgrServer) url() string    { return s.URL + "/mcp" }
func (s mgrServer) origin() string { return "http://" + s.Listener.Addr().String() }

func mgrServe(t *testing.T, inner http.Handler, hook mgrHook) mgrServer {
	t.Helper()
	rec := &mgrRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var msg struct {
			Method string          `json:"method"`
			ID     json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal(body, &msg)
		rec.add(r.Method + " " + r.URL.Path + " " + msg.Method)
		if hook != nil && hook(w, r, msg.Method, msg.ID) {
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return mgrServer{Server: srv, rec: rec}
}

func mgrToolServer(names ...string) *server.MCPServer {
	s := server.NewMCPServer("test", "1.0")
	for _, name := range names {
		s.AddTool(mcp.NewTool(name, mcp.WithDescription("tool "+name)),
			func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return mcp.NewToolResultText("ok"), nil
			})
	}
	return s
}

func mgrBigToolServer(prefix string, n, schemaBytes int) *server.MCPServer {
	s := server.NewMCPServer("test", "1.0")
	for i := range n {
		schema := fmt.Sprintf(`{"type":"object","properties":{"p":{"type":"string","description":%q}}}`, strings.Repeat("x", schemaBytes))
		s.AddTool(mcp.NewToolWithRawSchema(fmt.Sprintf("%s%d", prefix, i), "", json.RawMessage(schema)),
			func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return mcp.NewToolResultText("ok"), nil
			})
	}
	return s
}

func mgrSessionHandler(s *server.MCPServer) (http.Handler, mgrHook) {
	return server.NewStreamableHTTPServer(s, server.WithStateful(true)),
		func(w http.ResponseWriter, _ *http.Request, method string, id json.RawMessage) bool {
			if method != "server/discover" {
				return false
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"no"}}`, id)
			return true
		}
}

func mgrBlockOnce(entered chan<- struct{}, release <-chan struct{}, then mgrHook) mgrHook {
	var once sync.Once
	return func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
		once.Do(func() {
			entered <- struct{}{}
			<-release
		})
		return then != nil && then(w, r, method, id)
	}
}

func mgrCache(t *testing.T, root string, extra map[string]any, servers ...config.MCPServer) *config.Cache {
	t.Helper()
	list := make([]any, 0, len(servers))
	for _, s := range servers {
		m := map[string]any{"name": s.Name, "id": s.Name}
		if s.URL != "" {
			m["url"] = s.URL
		}
		if s.Command != "" {
			m["command"] = s.Command
		}
		if s.Args != nil {
			args := make([]any, len(s.Args))
			for i, a := range s.Args {
				args[i] = a
			}
			m["args"] = args
		}
		if s.Env != nil {
			env := map[string]any{}
			for k, v := range s.Env {
				env[k] = v
			}
			m["env"] = env
		}
		list = append(list, m)
	}
	project := map[string]any{"mcp_servers": list}
	for k, v := range extra {
		project[k] = v
	}
	composed, err := config.Compose(map[string]any{}, project)
	if err != nil {
		t.Fatalf("compose: %v", err)
	}
	cache, err := config.NewCache(composed, root, nil)
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	return cache
}

func mgrRecord(t *testing.T, store string, entries ...mcpapproval.Entry) {
	t.Helper()
	for _, e := range entries {
		if err := mcpapproval.Record(store, e); err != nil {
			t.Fatalf("record %s: %v", e.ID, err)
		}
	}
}

func mgrStorePath(t *testing.T) string {
	return filepath.Join(t.TempDir(), "approved-mcp-servers.yaml")
}

func mgrToolNames(r *tools.Registry) []string {
	var out []string
	for _, tool := range r.List() {
		if strings.HasPrefix(tool.Name(), "mcp__") {
			out = append(out, tool.Name())
		}
	}
	return out
}

func mgrStatus(t *testing.T, m *Manager, name string) ServerStatus {
	t.Helper()
	for _, s := range m.Snapshot() {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no status for %s in %+v", name, m.Snapshot())
	return ServerStatus{}
}

func mgrAwaitState(t *testing.T, m *Manager, name string, want State) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if mgrStatus(t, m, name).State == want {
			return
		}
	}
	t.Fatalf("%s never reached %s: %+v", name, want, mgrStatus(t, m, name))
}

func mgrReceive(t *testing.T, c <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestManagerStartingStates(t *testing.T) {
	approved := func(root, name, url string) mcpapproval.Entry {
		return mcpapproval.Entry{ProjectRoot: root, ID: name, Decision: "approved", Modes: []string{"build"}, URL: url}
	}
	type row struct {
		name     string
		handler  func(t *testing.T) (http.Handler, mgrHook)
		local    bool
		entry    func(root, url, script string) *mcpapproval.Entry
		session  func(config.MCPServer) (mcpapproval.Entry, string, bool)
		want     func(srv mgrServer, script string) ServerStatus
		requests bool
	}
	toolsHandler := func(*testing.T) (http.Handler, mgrHook) {
		return server.NewStreamableHTTPServer(mgrToolServer("b_tool", "a_tool", "bad.name")), nil
	}
	rows := []row{
		{
			name:    "no entry",
			handler: toolsHandler,
			want: func(srv mgrServer, _ string) ServerStatus {
				return ServerStatus{Name: "docs", ID: "docs", Source: "settings.yaml", Target: srv.url(), Remote: true, State: StateNotApproved}
			},
		},
		{
			name:    "declined",
			handler: toolsHandler,
			entry: func(root, url, _ string) *mcpapproval.Entry {
				return &mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "declined", URL: url}
			},
			want: func(srv mgrServer, _ string) ServerStatus {
				return ServerStatus{Name: "docs", ID: "docs", Source: "settings.yaml", Target: srv.url(), Remote: true, State: StateDeclined}
			},
		},
		{
			name:    "approved and paused",
			handler: toolsHandler,
			entry: func(root, url, _ string) *mcpapproval.Entry {
				e := approved(root, "docs", url)
				e.Paused = true
				return &e
			},
			want: func(srv mgrServer, _ string) ServerStatus {
				return ServerStatus{Name: "docs", ID: "docs", Source: "settings.yaml", Target: srv.url(), Remote: true, Modes: []string{"build"}, State: StatePaused}
			},
		},
		{
			name:    "approved local",
			handler: toolsHandler,
			local:   true,
			entry: func(root, _, script string) *mcpapproval.Entry {
				return &mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, Command: script}
			},
			want: func(_ mgrServer, script string) ServerStatus {
				return ServerStatus{Name: "docs", ID: "docs", Source: "settings.yaml", Target: script, Modes: []string{"build"},
					State: StateFailed, Reason: "program exited: exit status 0"}
			},
		},
		{
			name:    "approved remote",
			handler: toolsHandler,
			entry: func(root, url, _ string) *mcpapproval.Entry {
				e := approved(root, "docs", url)
				return &e
			},
			want: func(srv mgrServer, _ string) ServerStatus {
				return ServerStatus{Name: "docs", ID: "docs", Source: "settings.yaml", Target: srv.url(), Remote: true, Modes: []string{"build"},
					State: StateConnected, ToolCount: 2, Skipped: 1, Tools: []string{"a_tool", "b_tool"}}
			},
			requests: true,
		},
		{
			name:    "entry with another url",
			handler: toolsHandler,
			entry: func(root, _, _ string) *mcpapproval.Entry {
				e := approved(root, "docs", "http://127.0.0.1:1/mcp")
				return &e
			},
			want: func(srv mgrServer, _ string) ServerStatus {
				return ServerStatus{Name: "docs", ID: "docs", Source: "settings.yaml", Target: srv.url(), Remote: true, State: StateNotApproved}
			},
		},
		{
			name:    "entry for another project root",
			handler: toolsHandler,
			entry: func(_, url, _ string) *mcpapproval.Entry {
				e := approved(filepath.Join(os.TempDir(), "elsewhere"), "docs", url)
				return &e
			},
			want: func(srv mgrServer, _ string) ServerStatus {
				return ServerStatus{Name: "docs", ID: "docs", Source: "settings.yaml", Target: srv.url(), Remote: true, State: StateNotApproved}
			},
		},
		{
			name:    "session-only approval",
			handler: toolsHandler,
			session: func(s config.MCPServer) (mcpapproval.Entry, string, bool) {
				if s.Name != "docs" {
					return mcpapproval.Entry{}, "", false
				}
				return mcpapproval.Entry{ID: "docs", Decision: "approved", Modes: []string{"build", "plan"}, URL: s.URL}, "lock timeout", true
			},
			want: func(srv mgrServer, _ string) ServerStatus {
				return ServerStatus{Name: "docs", ID: "docs", Source: "settings.yaml", Target: srv.url(), Remote: true, Modes: []string{"build", "plan"},
					State: StateConnected, Warnings: []string{"approval not saved: lock timeout"}, ToolCount: 2, Skipped: 1, Tools: []string{"a_tool", "b_tool"}}
			},
			requests: true,
		},
		{
			name: "server answers 500",
			handler: func(*testing.T) (http.Handler, mgrHook) {
				return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }), nil
			},
			entry: func(root, url, _ string) *mcpapproval.Entry {
				e := approved(root, "docs", url)
				return &e
			},
			want: func(srv mgrServer, _ string) ServerStatus {
				return ServerStatus{Name: "docs", ID: "docs", Source: "settings.yaml", Target: srv.url(), Remote: true, Modes: []string{"build"},
					State: StateFailed, Reason: "HTTP 500"}
			},
			requests: true,
		},
		{
			name: "server answers 401",
			handler: func(*testing.T) (http.Handler, mgrHook) {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="http://`+r.Host+`/.well-known/oauth-protected-resource"`)
					w.WriteHeader(http.StatusUnauthorized)
				}), nil
			},
			entry: func(root, url, _ string) *mcpapproval.Entry {
				e := approved(root, "docs", url)
				return &e
			},
			want: func(srv mgrServer, _ string) ServerStatus {
				return ServerStatus{Name: "docs", ID: "docs", Source: "settings.yaml", Target: srv.url(), Remote: true, Modes: []string{"build"},
					State: StateSignInRequired}
			},
			requests: true,
		},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			root, store := t.TempDir(), mgrStorePath(t)
			inner, hook := tc.handler(t)
			srv := mgrServe(t, inner, hook)
			marker := filepath.Join(t.TempDir(), "started")
			script := filepath.Join(t.TempDir(), "serve")
			if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			declared := config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()}
			if tc.local {
				declared = config.MCPServer{Name: "docs", ID: "docs", Command: script}
			}
			if tc.entry != nil {
				mgrRecord(t, store, *tc.entry(root, srv.url(), script))
			}
			registry := tools.NewRegistry()
			m := NewManager(ManagerConfig{ProjectRoot: root, Cache: mgrCache(t, root, nil, declared), ApprovalStore: store,
				SessionApprovals: tc.session, Registry: registry})
			m.Start(context.Background())
			m.Wait()
			defer m.Close()

			if got, want := m.Snapshot(), []ServerStatus{tc.want(srv, script)}; !reflect.DeepEqual(got, want) {
				t.Fatalf("Snapshot =\n%+v\nwant\n%+v", got, want)
			}
			if n := srv.rec.count(); tc.requests != (n > 0) {
				t.Fatalf("server got %d requests %v, want any: %v", n, srv.rec.all(), tc.requests)
			}
			for _, req := range srv.rec.all() {
				if strings.Contains(req, "/.well-known/") {
					t.Fatalf("client requested %s", req)
				}
			}
			wantTools := []string(nil)
			if want := tc.want(srv, script); want.State == StateConnected {
				for _, name := range want.Tools {
					wantTools = append(wantTools, "mcp__docs__"+name)
				}
			}
			if got := mgrToolNames(registry); !slices.Equal(got, wantTools) {
				t.Fatalf("registry MCP tools = %v, want %v", got, wantTools)
			}
			if _, err := os.Stat(marker); tc.local == errors.Is(err, os.ErrNotExist) {
				t.Fatalf("local program ran = %v, want %v (marker err %v)", err == nil, tc.local, err)
			}
		})
	}
}

func TestManagerConnectsInBackgroundAndInParallel(t *testing.T) {
	root, store := t.TempDir(), mgrStorePath(t)
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	one := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("t")), mgrBlockOnce(entered, release, nil))
	two := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("t")), mgrBlockOnce(entered, release, nil))
	mgrRecord(t, store,
		mcpapproval.Entry{ProjectRoot: root, ID: "one", Decision: "approved", Modes: []string{"build"}, URL: one.url()},
		mcpapproval.Entry{ProjectRoot: root, ID: "two", Decision: "approved", Modes: []string{"build"}, URL: two.url()})
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: registry,
		Cache: mgrCache(t, root, nil, config.MCPServer{Name: "one", ID: "one", URL: one.url()}, config.MCPServer{Name: "two", ID: "two", URL: two.url()})})
	defer m.Close()

	started := make(chan struct{})
	go func() {
		m.Start(context.Background())
		close(started)
	}()
	mgrReceive(t, started, "Start to return while both handshakes are blocked")
	mgrReceive(t, entered, "the first handler")
	mgrReceive(t, entered, "the second handler before either is released")

	waited := make(chan struct{})
	go func() {
		m.Wait()
		close(waited)
	}()
	select {
	case <-waited:
		t.Fatal("Wait returned while both handshakes were blocked")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	mgrReceive(t, waited, "Wait after both handshakes finished")
	for _, s := range m.Snapshot() {
		if s.State != StateConnected {
			t.Fatalf("%s = %+v, want connected", s.Name, s)
		}
	}
	m.Close()
	m.Close()
}

func TestManagerSuccessAfterCloseIsClosedAndNotRegistered(t *testing.T) {
	root, store := t.TempDir(), mgrStorePath(t)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	inner, legacy := mgrSessionHandler(mgrToolServer("t"))
	srv := mgrServe(t, inner, mgrBlockOnce(entered, release, legacy))
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()})
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: registry,
		Cache: mgrCache(t, root, nil, config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})})
	m.Start(context.Background())
	mgrReceive(t, entered, "the handshake")

	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	close(release)
	m.Wait()

	if got := mgrToolNames(registry); len(got) != 0 {
		t.Fatalf("registry = %v after Close, want no MCP tools", got)
	}
	if !slices.ContainsFunc(srv.rec.all(), func(r string) bool { return strings.HasPrefix(r, "DELETE ") }) {
		t.Fatalf("requests = %v, want the session DELETE of the dropped connection", srv.rec.all())
	}
	m.Close()
	m.Close()
}

func TestManagerCloseCancelsHandshakeAndClosesConnections(t *testing.T) {
	root, store := t.TempDir(), mgrStorePath(t)
	inner, legacy := mgrSessionHandler(mgrToolServer("t"))
	live := mgrServe(t, inner, legacy)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	defer close(release)
	stuck := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("t")), mgrBlockOnce(entered, release, nil))
	mgrRecord(t, store,
		mcpapproval.Entry{ProjectRoot: root, ID: "live", Decision: "approved", Modes: []string{"build"}, URL: live.url()},
		mcpapproval.Entry{ProjectRoot: root, ID: "stuck", Decision: "approved", Modes: []string{"build"}, URL: stuck.url()})
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: tools.NewRegistry(),
		Cache: mgrCache(t, root, nil, config.MCPServer{Name: "live", ID: "live", URL: live.url()}, config.MCPServer{Name: "stuck", ID: "stuck", URL: stuck.url()})})
	m.Start(context.Background())
	mgrReceive(t, entered, "the stuck handshake")
	mgrAwaitState(t, m, "live", StateConnected)

	closed := make(chan struct{})
	go func() {
		m.Close()
		close(closed)
	}()
	mgrReceive(t, closed, "Close while a handshake is blocked")
	if !slices.ContainsFunc(live.rec.all(), func(r string) bool { return strings.HasPrefix(r, "DELETE ") }) {
		t.Fatalf("live requests = %v, want its session DELETE", live.rec.all())
	}
	if s := mgrStatus(t, m, "stuck"); s.State != StateFailed {
		t.Fatalf("stuck = %+v, want failed after its handshake was cancelled", s)
	}
}

func TestManagerCloseCancelsReconnectAndWaitsForCleanup(t *testing.T) {
	root, store := t.TempDir(), mgrStorePath(t)
	inner, legacy := mgrSessionHandler(mgrToolServer("t"))
	var failNext, holdNext atomic.Bool
	entered, cancelled := make(chan struct{}), make(chan struct{})
	srv := mgrServe(t, inner, func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
		switch {
		case method == "tools/call" && failNext.CompareAndSwap(true, false):
			w.WriteHeader(http.StatusBadGateway)
			return true
		case method == "initialize" && holdNext.CompareAndSwap(true, false):
			close(entered)
			<-r.Context().Done()
			close(cancelled)
			return true
		}
		return legacy(w, r, method, id)
	})
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()})
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: registry,
		Cache: mgrCache(t, root, nil, config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})})
	m.Start(context.Background())
	m.Wait()
	tool, ok := registry.Lookup("mcp__docs__t")
	if !ok {
		t.Fatalf("registry = %v, want mcp__docs__t", mgrToolNames(registry))
	}
	conn := m.servers[0].conn

	failNext.Store(true)
	if res, err := tool.Invoke(context.Background(), nil); err != nil || res.ExitCode != 1 {
		t.Fatalf("failing call = %+v, %v", res, err)
	}
	holdNext.Store(true)
	go func() { _, _ = tool.Invoke(context.Background(), nil) }()
	mgrReceive(t, entered, "the reconnect handshake")

	m.Close()
	conn.mu.Lock()
	running := conn.reconnecting != nil
	conn.mu.Unlock()
	if running {
		t.Fatal("Close returned while the reconnect was still running")
	}
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("Close left the reconnect request running")
	}
	calls := 0
	for _, r := range srv.rec.all() {
		if strings.HasSuffix(r, " tools/call") {
			calls++
		}
	}
	if calls != 1 {
		t.Fatalf("requests = %v, want only the failed tools/call", srv.rec.all())
	}
	m.Close()
}

func TestManagerStartRacesWithRegistryList(t *testing.T) {
	root, store := t.TempDir(), mgrStorePath(t)
	var servers []config.MCPServer
	for _, name := range []string{"a", "b", "c"} {
		srv := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("x", "y")), nil)
		servers = append(servers, config.MCPServer{Name: name, ID: name, URL: srv.url()})
		mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: name, Decision: "approved", Modes: []string{"build"}, URL: srv.url()})
	}
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: registry, Cache: mgrCache(t, root, nil, servers...)})
	stop := make(chan struct{})
	var listing sync.WaitGroup
	listing.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				for _, tool := range registry.List() {
					_ = tool.Advertise()
				}
				_ = m.Snapshot()
			}
		}
	})
	m.Start(context.Background())
	m.Wait()
	close(stop)
	listing.Wait()
	m.Close()
	if got := len(mgrToolNames(registry)); got != 6 {
		t.Fatalf("registered %d MCP tools, want 6", got)
	}
}

func TestManagerRegistersAdmittedToolsUnderMCPSource(t *testing.T) {
	root, store := t.TempDir(), mgrStorePath(t)
	srv := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("zeta", "alpha")), nil)
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()})
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: registry,
		Cache: mgrCache(t, root, nil, config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})})
	m.Start(context.Background())
	m.Wait()
	defer m.Close()

	if got, want := mgrToolNames(registry), []string{"mcp__docs__alpha", "mcp__docs__zeta"}; !slices.Equal(got, want) {
		t.Fatalf("registry = %v, want %v", got, want)
	}
	for _, name := range mgrToolNames(registry) {
		tool, _ := registry.Lookup(name)
		remote, target := tool.(interface{ MCPServerTarget() (bool, string) }).MCPServerTarget()
		if !remote || target != srv.origin() {
			t.Fatalf("%s MCPServerTarget = (%v, %q), want (true, %q)", name, remote, target, srv.origin())
		}
		var dup *tools.DuplicateNameError
		if err := registry.Register(tools.MCPSource, tool); !errors.As(err, &dup) || dup.SourceA != "mcp" {
			t.Fatalf("re-registering %s under the MCP source = %v, want a duplicate from source mcp", name, err)
		}
	}

	before := srv.rec.count()
	m.Connect(config.MCPServer{Name: "docs", ID: "docs", URL: srv.url(), Source: "settings.yaml"}, nil)
	m.Wait()
	if after := srv.rec.count(); after != before {
		t.Fatalf("second Connect sent %d requests: %v", after-before, srv.rec.all()[before:])
	}
	if got := len(mgrToolNames(registry)); got != 2 {
		t.Fatalf("registry has %d MCP tools after the second Connect, want 2", got)
	}
}

func TestManagerAdmitsConnectedServersInDeclaredOrder(t *testing.T) {
	big := func(server string) []mcp.Tool {
		var out []mcp.Tool
		for i := range 5 {
			out = append(out, admitSizedTool(t, server, fmt.Sprintf("t%d", i), 30000))
		}
		return out
	}
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{Registry: registry})
	m.servers = []*managedServer{
		{server: config.MCPServer{Name: "zeta", ID: "zeta", URL: "http://127.0.0.1:1/mcp"}, conn: &Conn{Tools: big("zeta")}},
		{server: config.MCPServer{Name: "alpha", ID: "alpha", URL: "http://127.0.0.1:2/mcp"}, conn: &Conn{Tools: big("alpha")}},
	}
	m.mu.Lock()
	m.admitLocked()
	m.mu.Unlock()
	zeta, alpha := m.servers[0], m.servers[1]
	if len(zeta.tools) != 5 || zeta.skipped != 0 {
		t.Fatalf("zeta (declared first) admitted %v, skipped %d; want all 5", zeta.tools, zeta.skipped)
	}
	if len(alpha.tools) >= 5 || alpha.skipped != 5-len(alpha.tools) {
		t.Fatalf("alpha (declared second) admitted %v, skipped %d; want only what the budget left", alpha.tools, alpha.skipped)
	}
}

func TestManagerEarlierConnectionGetsBudgetFirst(t *testing.T) {
	root, store := t.TempDir(), mgrStorePath(t)
	enteredFirst, enteredSecond := make(chan struct{}, 1), make(chan struct{}, 1)
	releaseFirst, releaseSecond := make(chan struct{}), make(chan struct{})
	first := mgrServe(t, server.NewStreamableHTTPServer(mgrBigToolServer("f", 5, 30000)), mgrBlockOnce(enteredFirst, releaseFirst, nil))
	second := mgrServe(t, server.NewStreamableHTTPServer(mgrBigToolServer("s", 5, 30000)), mgrBlockOnce(enteredSecond, releaseSecond, nil))
	mgrRecord(t, store,
		mcpapproval.Entry{ProjectRoot: root, ID: "first", Decision: "approved", Modes: []string{"build"}, URL: first.url()},
		mcpapproval.Entry{ProjectRoot: root, ID: "second", Decision: "approved", Modes: []string{"build"}, URL: second.url()})
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: tools.NewRegistry(),
		Cache: mgrCache(t, root, map[string]any{"sessions": map[string]any{"max_tool_output_bytes": 1 << 20}},
			config.MCPServer{Name: "first", ID: "first", URL: first.url()}, config.MCPServer{Name: "second", ID: "second", URL: second.url()})})
	m.Start(context.Background())
	defer m.Close()
	mgrReceive(t, enteredFirst, "first handshake")
	mgrReceive(t, enteredSecond, "second handshake")
	close(releaseSecond)
	mgrAwaitState(t, m, "second", StateConnected)
	close(releaseFirst)
	m.Wait()

	if s := mgrStatus(t, m, "second"); s.ToolCount != 5 || s.Skipped != 0 {
		t.Fatalf("second (connected first) = %+v, want all 5 tools", s)
	}
	if s := mgrStatus(t, m, "first"); s.State != StateConnected || s.ToolCount >= 5 || s.Skipped != 5-s.ToolCount {
		t.Fatalf("first (connected later) = %+v, want only the budget left", s)
	}
}

func TestManagerAddAddsAndReplacesServers(t *testing.T) {
	root, store := t.TempDir(), mgrStorePath(t)
	declared := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("t")), nil)
	added := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("echo")), nil)
	moved := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("t")), nil)
	unapproved := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("t")), nil)
	paused := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("t")), nil)
	mgrRecord(t, store,
		mcpapproval.Entry{ProjectRoot: root, ID: "added", Decision: "approved", Modes: []string{"build"}, URL: added.url()},
		mcpapproval.Entry{ProjectRoot: root, ID: "paused", Decision: "approved", Modes: []string{"build"}, Paused: true, URL: paused.url()})
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: registry,
		Cache: mgrCache(t, root, nil, config.MCPServer{Name: "docs", ID: "docs", URL: declared.url()})})
	m.Start(context.Background())
	defer m.Close()

	m.Add(config.MCPServer{Name: "added", ID: "added", URL: added.url(), Source: "settings.local.yaml"})
	m.Add(config.MCPServer{Name: "docs", ID: "docs", URL: moved.url(), Source: "settings.yaml"})
	m.Add(config.MCPServer{Name: "unapproved", ID: "unapproved", URL: unapproved.url()})
	m.Add(config.MCPServer{Name: "paused", ID: "paused", URL: paused.url()})
	m.Wait()

	got := m.Snapshot()
	var names []string
	for _, s := range got {
		names = append(names, s.Name)
	}
	if want := []string{"docs", "added", "unapproved", "paused"}; !slices.Equal(names, want) {
		t.Fatalf("Snapshot order = %v, want %v", names, want)
	}
	if got[0].Target != moved.url() || got[0].State != StateNotApproved {
		t.Fatalf("docs = %+v, want the replaced target %s, not approved", got[0], moved.url())
	}
	if want := (ServerStatus{Name: "added", ID: "added", Source: "settings.local.yaml", Target: added.url(), Remote: true, Modes: []string{"build"},
		State: StateConnected, ToolCount: 1, Tools: []string{"echo"}}); !reflect.DeepEqual(got[1], want) {
		t.Fatalf("added = %+v, want %+v", got[1], want)
	}
	if got[2].State != StateNotApproved || got[3].State != StatePaused {
		t.Fatalf("unapproved = %+v, paused = %+v; want not approved and paused", got[2], got[3])
	}
	if names := mgrToolNames(registry); !slices.Equal(names, []string{"mcp__added__echo"}) {
		t.Fatalf("registry = %v, want only mcp__added__echo", names)
	}
	for name, srv := range map[string]mgrServer{"declared": declared, "moved": moved, "unapproved": unapproved, "paused": paused} {
		if n := srv.rec.count(); n != 0 {
			t.Fatalf("%s server got %d requests: %v", name, n, srv.rec.all())
		}
	}
}

func TestManagerOfferedAndAvailabilityFollowTheApprovalNow(t *testing.T) {
	root, store := t.TempDir(), mgrStorePath(t)
	docs := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search", "fetch")), nil)
	broken := mgrServe(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }), nil)
	shut := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
	entry := func(modes ...string) mcpapproval.Entry {
		return mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: modes, URL: docs.url()}
	}
	mgrRecord(t, store, entry("build"),
		mcpapproval.Entry{ProjectRoot: root, ID: "broken", Decision: "approved", Modes: []string{"plan", "build", "auto_edits"}, URL: broken.url()},
		mcpapproval.Entry{ProjectRoot: root, ID: "shut", Decision: "declined", URL: shut.url()})
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: tools.NewRegistry(),
		Cache: mgrCache(t, root, nil, config.MCPServer{Name: "docs", ID: "docs", URL: docs.url()},
			config.MCPServer{Name: "broken", ID: "broken", URL: broken.url()}, config.MCPServer{Name: "shut", ID: "shut", URL: shut.url()})})
	m.SetMentioned([]string{"docs", "broken", "shut"})
	m.Start(context.Background())
	m.Wait()
	defer m.Close()

	both := []string{"mcp__docs__fetch", "mcp__docs__search"}
	check := func(step, mode string, offered []string, refusal string) {
		t.Helper()
		if got := m.Offered(mode); !slices.Equal(got, offered) {
			t.Fatalf("%s: Offered(%q) = %v, want %v", step, mode, got, offered)
		}
		ok, got := m.Availability("mcp__docs__search", mode)
		if ok != (refusal == "") || got != refusal {
			t.Fatalf("%s: Availability(mcp__docs__search, %q) = %v, %q; want refusal %q", step, mode, ok, got, refusal)
		}
	}
	check("build listed", "build", both, "")
	check("build listed", "plan", nil, "tool mcp__docs__search is not available in plan mode")
	check("build listed", "auto_edits", nil, "tool mcp__docs__search is not available in auto-edits mode")
	check("no mode pinned", "", nil, "tool mcp__docs__search is not available")

	mgrRecord(t, store, entry("plan"))
	check("re-recorded to plan", "plan", both, "")
	check("re-recorded to plan", "build", nil, "tool mcp__docs__search is not available in build mode")

	paused := entry("plan")
	paused.Paused = true
	mgrRecord(t, store, paused)
	check("paused", "plan", nil, "tool mcp__docs__search is not available")

	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "declined", URL: docs.url()})
	check("declined", "plan", nil, "tool mcp__docs__search is not available")

	if err := os.Remove(store); err != nil {
		t.Fatal(err)
	}
	check("removed", "plan", nil, "tool mcp__docs__search is not available")

	for _, name := range []string{"mcp__docs__nosuch", "mcp__ghost__search", "mcp__docs__", "mcp__docs__search ", "mcp__docs__search\x00x",
		"MCP__docs__search", "mcp__broken__search", "mcp__shut__search"} {
		if ok, got := m.Availability(name, "plan"); ok || got != "tool "+name+" is not available" {
			t.Fatalf("Availability(%q) = %v, %q; want not available", name, ok, got)
		}
	}
	var none *Manager
	if got := none.Offered("plan"); got != nil {
		t.Fatalf("nil Manager Offered = %v", got)
	}
	if ok, got := none.Availability("mcp__docs__search", "plan"); ok || got != "tool mcp__docs__search is not available" {
		t.Fatalf("nil Manager Availability = %v, %q", ok, got)
	}
}

func TestManagerFailedServerKeepsItsToolsOffered(t *testing.T) {
	root, store := t.TempDir(), mgrStorePath(t)
	var fail atomic.Bool
	docs := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), func(w http.ResponseWriter, _ *http.Request, method string, _ json.RawMessage) bool {
		if fail.Load() && method == "tools/call" {
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}
		return false
	})
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"plan"}, URL: docs.url()})
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: registry,
		Cache: mgrCache(t, root, nil, config.MCPServer{Name: "docs", ID: "docs", URL: docs.url()})})
	m.SetMentioned([]string{"docs"})
	m.Start(context.Background())
	m.Wait()
	defer m.Close()

	fail.Store(true)
	tool, _ := registry.Lookup("mcp__docs__search")
	for range 3 {
		_, _ = tool.Invoke(context.Background(), map[string]any{})
	}
	if s := mgrStatus(t, m, "docs"); s.State != StateFailed {
		t.Fatalf("docs = %+v, want failed", s)
	}
	if got := m.Offered("plan"); !slices.Equal(got, []string{"mcp__docs__search"}) {
		t.Fatalf("Offered = %v, want the failed server's tool", got)
	}
	if ok, refusal := m.Availability("mcp__docs__search", "plan"); !ok {
		t.Fatalf("Availability = %q, want ok", refusal)
	}
}

func TestManagerWithoutMatchingCredentialSendsNoAuthorizationAndAsksForSignIn(t *testing.T) {
	srv, log := credServe(t, credEchoServer("search"), func(w http.ResponseWriter, r *http.Request, _ string, _ json.RawMessage) bool {
		credUnauthorized(w, r)
		return true
	})
	m, _ := credStart(t, tokenEntry("http://127.0.0.1:1"), config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})

	if s := mgrStatus(t, m, "docs"); s.State != StateSignInRequired || s.Reason != "" || s.StaticToken {
		t.Fatalf("docs = %+v, want sign-in required without a static token", s)
	}
	reqs := log.all()
	if len(reqs) == 0 {
		t.Fatal("server got no request")
	}
	for _, r := range reqs {
		if r.auth != "" {
			t.Fatalf("%s carried Authorization %q", r.method, r.auth)
		}
	}
	noWellKnown(t, log)
}

func mentionServers(m *Manager, servers ...config.MCPServer) {
	var names []string
	for _, s := range servers {
		names = append(names, s.Name)
	}
	m.SetMentioned(names)
}

func TestManagerMentionedMatchesOnlyAtSignedWholeNames(t *testing.T) {
	root := t.TempDir()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: mgrStorePath(t),
		Cache: mgrCache(t, root, nil, config.MCPServer{Name: "cloudflare", ID: "cloudflare", URL: "http://127.0.0.1:1/mcp"})})
	m.Start(context.Background())
	defer m.Close()
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"@cloudflare list my zones", true},
		{"please use @cloudflare", true},
		{"ask\t@cloudflare now", true},
		{"ask\n@cloudflare now", true},
		{"try @cloudflare.", true},
		{"try @cloudflare, then", true},
		{"can you @cloudflare?", true},
		{"use @cloudflare-docs", false},
		{"use @cloudflares", false},
		{"use @cloudflare2", false},
		{"mail me@cloudflare.com", false},
		{"use cloudflare", false},
		{"use @Cloudflare", false},
		{"x@cloudflare and @cloudflare-docs", false},
		{"x@cloudflare and @cloudflare", true},
		{"", false},
	} {
		got := m.Mentioned([]string{tc.text})
		if want := map[bool][]string{true: {"cloudflare"}}[tc.want]; !slices.Equal(got, want) {
			t.Errorf("Mentioned(%q) = %v, want %v", tc.text, got, want)
		}
	}
	if got := m.Mentioned([]string{"use @unknown", "and @other"}); len(got) != 0 {
		t.Errorf("Mentioned(unregistered) = %v, want none", got)
	}
	if got := m.Mentioned([]string{"first message", "now @cloudflare"}); !slices.Equal(got, []string{"cloudflare"}) {
		t.Errorf("Mentioned(two messages) = %v, want [cloudflare]", got)
	}
}

func TestManagerOffersAndDispatchesOnlyMentionedServers(t *testing.T) {
	root, store := t.TempDir(), mgrStorePath(t)
	docs := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
	other := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("fetch")), nil)
	mgrRecord(t, store,
		mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: docs.url()},
		mcpapproval.Entry{ProjectRoot: root, ID: "other", Decision: "approved", Modes: []string{"build"}, URL: other.url()})
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: tools.NewRegistry(),
		Cache: mgrCache(t, root, nil, config.MCPServer{Name: "docs", ID: "docs", URL: docs.url()}, config.MCPServer{Name: "other", ID: "other", URL: other.url()})})
	m.Start(context.Background())
	m.Wait()
	defer m.Close()

	check := func(step string, offered []string, docsOK, otherOK bool) {
		t.Helper()
		if got := m.Offered("build"); !slices.Equal(got, offered) {
			t.Errorf("%s: Offered = %v, want %v", step, got, offered)
		}
		for name, want := range map[string]bool{"mcp__docs__search": docsOK, "mcp__other__fetch": otherOK} {
			ok, refusal := m.Availability(name, "build")
			wantRefusal := ""
			if !want {
				wantRefusal = "tool " + name + " is not available"
			}
			if ok != want || refusal != wantRefusal {
				t.Errorf("%s: Availability(%s) = %v, %q; want %v, %q", step, name, ok, refusal, want, wantRefusal)
			}
		}
	}
	check("before a mention", nil, false, false)
	m.SetMentioned(m.Mentioned([]string{"use docs and other"}))
	check("bare names", nil, false, false)
	m.SetMentioned(m.Mentioned([]string{"use @docs"}))
	check("after @docs", []string{"mcp__docs__search"}, true, false)
	m.SetMentioned(nil)
	check("new session", nil, false, false)
}

func TestManagerSnapshotRemoteTargetKeepsPathDropsQueryAndFragment(t *testing.T) {
	root := t.TempDir()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: mgrStorePath(t), Registry: tools.NewRegistry(),
		Cache: mgrCache(t, root, nil,
			config.MCPServer{Name: "docs", ID: "docs", URL: "https://mcp.example.com/v1/mcp?key=secret#frag"},
			config.MCPServer{Name: "local", ID: "local", Command: "markdown-navigator-mcp"})})
	m.Start(context.Background())
	defer m.Close()
	m.Wait()
	if got := mgrStatus(t, m, "docs").Target; got != "https://mcp.example.com/v1/mcp" {
		t.Fatalf("remote Target = %q, want https://mcp.example.com/v1/mcp", got)
	}
	if got := mgrStatus(t, m, "local").Target; got != "markdown-navigator-mcp" {
		t.Fatalf("local Target = %q, want markdown-navigator-mcp", got)
	}
}

func TestManagerSnapshotRemoteTargetRedactsSavedCredentialBeforeAnyConnection(t *testing.T) {
	const secret = "saved-secret-123"
	const serverURL = "https://mcp.example.com/v1/" + secret + "/mcp?key=query-secret#frag"
	cases := []struct {
		name  string
		cred  config.MCPCredential
		entry *mcpapproval.Entry
		state State
		url   string
		want  string
	}{
		{name: "not approved, token", cred: config.MCPCredential{Origin: "https://mcp.example.com", Token: secret}, state: StateNotApproved},
		{name: "not approved, token_env", cred: config.MCPCredential{Origin: "https://mcp.example.com", TokenEnv: "CODEMELD_TEST_MCP_TOKEN"}, state: StateNotApproved},
		{name: "declined", cred: config.MCPCredential{Origin: "https://mcp.example.com", Token: secret},
			entry: &mcpapproval.Entry{ID: "docs", Decision: "declined", URL: serverURL}, state: StateDeclined},
		{name: "paused, token_env", cred: config.MCPCredential{Origin: "https://mcp.example.com", TokenEnv: "CODEMELD_TEST_MCP_TOKEN"},
			entry: &mcpapproval.Entry{ID: "docs", Decision: "approved", Modes: []string{"build"}, Paused: true, URL: serverURL}, state: StatePaused},
		{name: "not approved, percent-encoded token", cred: config.MCPCredential{Origin: "https://mcp.example.com", Token: secret}, state: StateNotApproved,
			url:  "https://mcp.example.com/v1/a%20b/saved%2Dsecret-123/x" + secret + "y/mcp?key=query-secret#frag",
			want: "https://mcp.example.com/v1/a%20b/[redacted]/x[redacted]y/mcp"},
		{name: "not approved, escaped path without credential", cred: config.MCPCredential{Origin: "https://mcp.example.com", Token: secret}, state: StateNotApproved,
			url:  "https://mcp.example.com/v1/a%20b/c%2Fd/mcp?key=query-secret",
			want: "https://mcp.example.com/v1/a%20b/c%2Fd/mcp"},
		{name: "not approved, escaped slash beside encoded token", cred: config.MCPCredential{Origin: "https://mcp.example.com", Token: secret}, state: StateNotApproved,
			url:  "https://mcp.example.com/a%2Fb/saved%2Dsecret-123/mcp?key=query-secret#frag",
			want: "https://mcp.example.com/a%2Fb/[redacted]/mcp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, want := cmp.Or(tc.url, serverURL), cmp.Or(tc.want, "https://mcp.example.com/v1/[redacted]/mcp")
			t.Setenv("CODEMELD_TEST_MCP_TOKEN", secret)
			root := t.TempDir()
			store := mgrStorePath(t)
			if tc.entry != nil {
				e := *tc.entry
				e.ProjectRoot = root
				mgrRecord(t, store, e)
			}
			cache := mgrCache(t, root, nil, config.MCPServer{Name: "docs", ID: "docs", URL: u})
			cache.SetMCPCredential(tc.cred)
			m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: tools.NewRegistry(), Cache: cache})
			m.Start(context.Background())
			defer m.Close()
			m.Wait()
			s := mgrStatus(t, m, "docs")
			if s.State != tc.state {
				t.Fatalf("State = %v, want %v", s.State, tc.state)
			}
			if s.Target != want {
				t.Fatalf("Target = %q, want %q", s.Target, want)
			}
			if strings.Contains(s.Target, "secret") {
				t.Fatalf("Target %q exposes the credential", s.Target)
			}
		})
	}
}

func TestManagerRenameReadmitsTheToolsUnderTheNewNameWithTheirBudget(t *testing.T) {
	var defs []mcp.Tool
	for i := range 5 {
		defs = append(defs, admitSizedTool(t, "docs", fmt.Sprintf("t%d", i), 30000))
	}
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{Registry: registry})
	m.servers = []*managedServer{{server: config.MCPServer{Name: "docs", ID: "srv", URL: "http://127.0.0.1:1/mcp"}, conn: &Conn{Tools: defs}}}
	m.mu.Lock()
	m.admitLocked()
	m.mu.Unlock()
	for _, name := range []string{"docs2", "docs3", "docs"} {
		m.Rename("srv", name)
		var want []string
		for i := range 5 {
			want = append(want, fmt.Sprintf("mcp__%s__t%d", name, i))
		}
		if got := mgrToolNames(registry); !slices.Equal(got, want) {
			t.Fatalf("after renaming to %s: registry = %v, want %v", name, got, want)
		}
		if ms := m.servers[0]; ms.server.ID != "srv" || len(ms.tools) != 5 || ms.skipped != 0 || ms.state != StateConnected {
			t.Fatalf("after renaming to %s: id %s, tools %v, skipped %d, state %s; want id srv, connected with all 5 tools", name, ms.server.ID, ms.tools, ms.skipped, ms.state)
		}
	}
}

func TestManagerRenameKeepsARunningCallAndTheConnection(t *testing.T) {
	root, store := t.TempDir(), pauseStore(t)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	s := server.NewMCPServer("test", "1.0")
	s.AddTool(mcp.NewTool("slow"), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		entered <- struct{}{}
		<-release
		return mcp.NewToolResultText("slow result"), nil
	})
	inner, legacy := mgrSessionHandler(s)
	srv := mgrServe(t, inner, legacy)
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()})
	registry := tools.NewRegistry()
	m := pauseManager(t, root, store, registry, config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseOnce)
	m.Wait()
	tool, _ := registry.Lookup("mcp__docs__slow")
	done := make(chan tools.Result, 1)
	go func() {
		res, _ := tool.Invoke(context.Background(), nil)
		done <- res
	}()
	mgrReceive(t, entered, "the slow call")

	m.Rename("docs", "docs2")
	m.SetMentioned([]string{"docs2"})
	if got := mgrToolNames(registry); !slices.Equal(got, []string{"mcp__docs2__slow"}) {
		t.Fatalf("registry after the rename = %v, want only mcp__docs2__slow", got)
	}
	if got := m.Offered("build"); !slices.Equal(got, []string{"mcp__docs2__slow"}) {
		t.Fatalf("Offered after the rename = %v", got)
	}
	if ok, refusal := m.Availability("mcp__docs__slow", "build"); ok || refusal != "tool mcp__docs__slow is not available" {
		t.Fatalf("Availability of the old name = %v, %q; want not available", ok, refusal)
	}
	releaseOnce()
	select {
	case res := <-done:
		if res.ExitCode != 0 || string(res.Stdout) != "slow result" {
			t.Fatalf("running call = %+v; want the server's result", res)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("running call never returned")
	}
	m.Wait()
	initializes := slices.DeleteFunc(srv.rec.all(), func(r string) bool { return !strings.HasSuffix(r, " initialize") })
	if len(initializes) != 1 || pauseHasDelete(srv) {
		t.Fatalf("requests = %v, want one initialize and no session DELETE", srv.rec.all())
	}
	if st := mgrStatus(t, m, "docs2"); st.ID != "docs" || st.State != StateConnected {
		t.Fatalf("docs2 = %+v, want connected with id docs", st)
	}
}

func TestManagerRenameWhileConnectingAdmitsUnderTheNewName(t *testing.T) {
	root, store := t.TempDir(), pauseStore(t)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	srv := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), mgrBlockOnce(entered, release, nil))
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()})
	registry := tools.NewRegistry()
	m := pauseManager(t, root, store, registry, config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseOnce)
	mgrReceive(t, entered, "the handshake")

	m.Rename("docs", "docs2")
	if st := mgrStatus(t, m, "docs2"); st.State != StateConnecting {
		t.Fatalf("docs2 during the handshake = %+v, want connecting", st)
	}
	releaseOnce()
	mgrAwaitState(t, m, "docs2", StateConnected)
	if got := mgrToolNames(registry); !slices.Equal(got, []string{"mcp__docs2__search"}) {
		t.Fatalf("registry = %v, want only mcp__docs2__search", got)
	}
}

func TestManagerRenameDuringAConnectionStateChangeRecordsIt(t *testing.T) {
	store := evStore(t)
	conn := &Conn{state: StateConnected}
	ms := &managedServer{server: config.MCPServer{Name: "docs", ID: "srv", URL: "http://127.0.0.1:1/mcp"}, conn: conn}
	m := NewManager(ManagerConfig{Registry: tools.NewRegistry(), SessionStore: func() *sessions.Store { return store }})
	m.servers = []*managedServer{ms}
	m.mu.Lock()
	m.admitLocked()
	m.attachLocked(ms, conn)
	m.mu.Unlock()

	changed := make(chan struct{})
	go func() {
		defer close(changed)
		conn.mu.Lock()
		defer conn.mu.Unlock()
		conn.setStateLocked(StateFailed, "token rejected")
	}()
	m.Rename("srv", "docs2")
	<-changed

	evs := evOnDisk(t, store)
	if last := evs[len(evs)-1]; last.Server != "docs2" || last.State != "failed" || last.Reason != "token rejected" {
		t.Fatalf("events = %+v, want the last one docs2 failed with token rejected", evs)
	}
	if st, _ := conn.State(); st != StateFailed || ms.conn != conn || ms.state != StateConnected {
		t.Fatalf("docs2 connection %s, manager state %s; want failed on the same connection", st, ms.state)
	}
}

func TestManagerRenameAfterTheConnectionLeftConnectedRecordsItsState(t *testing.T) {
	for _, tc := range []struct {
		state  State
		reason string
	}{{StateFailed, "token rejected"}, {StateSignInRequired, ""}} {
		t.Run(string(tc.state), func(t *testing.T) {
			store := evStore(t)
			conn := &Conn{state: StateConnected}
			ms := &managedServer{server: config.MCPServer{Name: "docs", ID: "srv", URL: "http://127.0.0.1:1/mcp"}, conn: conn}
			m := NewManager(ManagerConfig{Registry: tools.NewRegistry(), SessionStore: func() *sessions.Store { return store }})
			m.servers = []*managedServer{ms}
			m.mu.Lock()
			m.admitLocked()
			m.attachLocked(ms, conn)
			m.mu.Unlock()
			conn.mu.Lock()
			conn.setStateLocked(tc.state, tc.reason)
			conn.mu.Unlock()

			m.Rename("srv", "docs2")

			var renamed []events.MCPServerState
			for _, ev := range evOnDisk(t, store) {
				if ev.Server == "docs2" {
					renamed = append(renamed, ev)
				}
			}
			if len(renamed) != 1 || renamed[0].State != string(tc.state) || renamed[0].Reason != tc.reason {
				t.Fatalf("docs2 events = %+v, want only %s %q", renamed, tc.state, tc.reason)
			}
			if st, _ := conn.State(); st != tc.state || ms.conn != conn || ms.state != StateConnected || ms.gen != 0 {
				t.Fatalf("docs2 connection %s, manager state %s, gen %d; want %s on the same connection with no reconnect", st, ms.state, ms.gen, tc.state)
			}
		})
	}
}
