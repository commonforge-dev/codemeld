package mcphost

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/server"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/tools"
)

func evStore(t *testing.T) *sessions.Store {
	t.Helper()
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return sessions.New(filepath.Join(t.TempDir(), "session.json"), &sessions.Session{Metadata: sessions.Metadata{
		ID: "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", Folder: "/proj", StartedAt: start, UpdatedAt: start,
		SchemaVersion: sessions.CurrentSchemaVersion,
	}})
}

func evOnDisk(t *testing.T, store *sessions.Store) []events.MCPServerState {
	t.Helper()
	if _, _, err := store.Flush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}
	data, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Unmarshal(data)
	if err != nil {
		t.Fatalf("unmarshal session: %v", err)
	}
	var out []events.MCPServerState
	for _, r := range sess.Records {
		ev, ok := r.(sessions.Event)
		if !ok || ev.Kind != events.KindMCPServerState {
			continue
		}
		if err := events.ValidatePayload(ev.Kind, ev.Payload); err != nil {
			t.Fatalf("invalid event %s: %v", ev.Payload, err)
		}
		var p events.MCPServerState
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func evFor(all []events.MCPServerState, name string) []events.MCPServerState {
	var out []events.MCPServerState
	for _, e := range all {
		if e.Server == name {
			out = append(out, e)
		}
	}
	return out
}

func evManager(t *testing.T, root, approvals string, store func() *sessions.Store, servers ...config.MCPServer) *Manager {
	t.Helper()
	m := NewManager(ManagerConfig{ProjectRoot: root, Cache: mgrCache(t, root, nil, servers...), ApprovalStore: approvals,
		Registry: tools.NewRegistry(), SessionStore: store})
	t.Cleanup(m.Close)
	m.Start(context.Background())
	return m
}

func evApproved(root, name, url string) mcpapproval.Entry {
	return mcpapproval.Entry{ProjectRoot: root, ID: name, Decision: "approved", Modes: []string{"build"}, URL: url}
}

func TestManagerStateEventsStartInDeclaredOrder(t *testing.T) {
	root, approvals, store := t.TempDir(), mgrStorePath(t), evStore(t)
	srv := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
	paused := evApproved(root, "rest", srv.url())
	paused.Paused = true
	mgrRecord(t, approvals, evApproved(root, "docs", srv.url()),
		mcpapproval.Entry{ProjectRoot: root, ID: "nope", Decision: "declined", URL: srv.url()}, paused)
	m := evManager(t, root, approvals, func() *sessions.Store { return store },
		config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()}, config.MCPServer{Name: "nope", ID: "nope", URL: srv.url()},
		config.MCPServer{Name: "ask", ID: "ask", URL: srv.url()}, config.MCPServer{Name: "rest", ID: "rest", URL: srv.url()})
	mgrAwaitState(t, m, "docs", StateConnected)

	want := []events.MCPServerState{
		{Server: "docs", Transport: "remote", State: "connecting"},
		{Server: "nope", Transport: "remote", State: "declined"},
		{Server: "ask", Transport: "remote", State: "not approved"},
		{Server: "rest", Transport: "remote", State: "paused"},
		{Server: "docs", Transport: "remote", State: "connected"},
	}
	if got := evOnDisk(t, store); !reflect.DeepEqual(got, want) {
		t.Fatalf("events on disk = %+v, want %+v", got, want)
	}
}

func TestManagerStateEventsFailuresPauseAndSignIn(t *testing.T) {
	root, approvals, store := t.TempDir(), mgrStorePath(t), evStore(t)
	docs := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
	broken := mgrServe(t, nil, func(w http.ResponseWriter, _ *http.Request, _ string, _ json.RawMessage) bool {
		w.WriteHeader(http.StatusInternalServerError)
		return true
	})
	auth := mgrServe(t, nil, func(w http.ResponseWriter, r *http.Request, _ string, _ json.RawMessage) bool {
		credUnauthorized(w, r)
		return true
	})
	local := config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: "exit-now"}}
	mgrRecord(t, approvals, evApproved(root, "docs", docs.url()), evApproved(root, "broken", broken.url()),
		evApproved(root, "auth", auth.url()),
		mcpapproval.Entry{ProjectRoot: root, ID: "lp", Decision: "approved", Modes: []string{"build"}, Command: local.Command, Env: local.Env})
	m := evManager(t, root, approvals, func() *sessions.Store { return store },
		config.MCPServer{Name: "docs", ID: "docs", URL: docs.url()}, config.MCPServer{Name: "broken", ID: "broken", URL: broken.url()},
		config.MCPServer{Name: "auth", ID: "auth", URL: auth.url()}, local)
	mgrAwaitState(t, m, "docs", StateConnected)
	if err := m.Pause("docs"); err != nil {
		t.Fatal(err)
	}
	if err := m.Resume("docs"); err != nil {
		t.Fatal(err)
	}
	mgrAwaitState(t, m, "docs", StateConnected)
	m.Wait()

	all := evOnDisk(t, store)
	wantDocs := []events.MCPServerState{
		{Server: "docs", Transport: "remote", State: "connecting"},
		{Server: "docs", Transport: "remote", State: "connected"},
		{Server: "docs", Transport: "remote", State: "paused"},
		{Server: "docs", Transport: "remote", State: "connecting"},
		{Server: "docs", Transport: "remote", State: "connected"},
	}
	if got := evFor(all, "docs"); !reflect.DeepEqual(got, wantDocs) {
		t.Fatalf("docs events = %+v, want %+v", got, wantDocs)
	}
	if got := evFor(all, "broken"); len(got) != 2 || got[1] != (events.MCPServerState{Server: "broken", Transport: "remote", State: "failed", Reason: "HTTP 500"}) {
		t.Fatalf("broken events = %+v, want connecting then failed with HTTP 500", got)
	}
	if got := evFor(all, "auth"); !reflect.DeepEqual(got, []events.MCPServerState{
		{Server: "auth", Transport: "remote", State: "connecting"},
		{Server: "auth", Transport: "remote", State: "sign-in required"},
	}) {
		t.Fatalf("auth events = %+v, want connecting then sign-in required", got)
	}
	got := evFor(all, "lp")
	if len(got) != 2 || got[0] != (events.MCPServerState{Server: "lp", Transport: "local", State: "connecting"}) ||
		got[1].Transport != "local" || got[1].State != "failed" || !strings.HasPrefix(got[1].Reason, "program exited: ") {
		t.Fatalf("lp events = %+v, want connecting then failed with the exit, both local", got)
	}
}

func TestManagerStateEventReasonIsRedactedAndCut(t *testing.T) {
	const secret = "ev-secret-0123456789"
	root, approvals, store := t.TempDir(), mgrStorePath(t), evStore(t)
	mgrRecord(t, approvals, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "declined", URL: "http://127.0.0.1:1/mcp"})
	m := evManager(t, root, approvals, func() *sessions.Store { return store }, config.MCPServer{Name: "docs", ID: "docs", URL: "http://127.0.0.1:1/mcp"})
	m.learn(secret)
	raw := "key=" + secret + " " + strings.Repeat("é", 987) + "x"
	if len(raw) != 2000 {
		t.Fatalf("test reason is %d bytes", len(raw))
	}
	m.mu.Lock()
	m.setStateLocked(m.servers[0], StateFailed, raw)
	m.mu.Unlock()

	got := evOnDisk(t, store)
	if len(got) != 2 {
		t.Fatalf("events = %+v, want declined then failed", got)
	}
	reason := got[1].Reason
	if want := "key=[redacted] " + strings.Repeat("é", 248); reason != want {
		t.Fatalf("reason (%d bytes) = %q, want %q", len(reason), reason, want)
	}
	if len(reason) > 512 || !utf8.ValidString(reason) || strings.Contains(reason, secret) {
		t.Fatalf("reason is %d bytes, valid UTF-8 %v: %q", len(reason), utf8.ValidString(reason), reason)
	}
}

func TestManagerStateEventReasonInvalidUTF8AtTheCap(t *testing.T) {
	root, approvals, store := t.TempDir(), mgrStorePath(t), evStore(t)
	mgrRecord(t, approvals, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "declined", URL: "http://127.0.0.1:1/mcp"})
	m := evManager(t, root, approvals, func() *sessions.Store { return store }, config.MCPServer{Name: "docs", ID: "docs", URL: "http://127.0.0.1:1/mcp"})
	raw := strings.Repeat("a", 511) + "\xff"

	m.mu.Lock()
	m.setStateLocked(m.servers[0], StateFailed, raw)
	m.setStateLocked(m.servers[0], StateFailed, raw)
	m.mu.Unlock()

	got := evOnDisk(t, store)
	if len(got) != 2 || got[1].State != "failed" {
		t.Fatalf("events = %+v, want declined then one failed", got)
	}
	if reason := got[1].Reason; len(reason) > 512 || !utf8.ValidString(reason) || reason != strings.Repeat("a", 511) {
		t.Fatalf("reason is %d bytes, valid UTF-8 %v: %q", len(reason), utf8.ValidString(reason), reason)
	}
}

func TestManagerStateEventsNeverAnswerWritesDeclined(t *testing.T) {
	root, approvals, store := t.TempDir(), mgrStorePath(t), evStore(t)
	srv := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
	m := evManager(t, root, approvals, func() *sessions.Store { return store }, config.MCPServer{Name: "ask", ID: "ask", URL: srv.url()})
	s, ok := m.Server("ask")
	if !ok {
		t.Fatal("ask not declared")
	}

	if !m.Connect(s, func() bool {
		return mcpapproval.Record(approvals, mcpapproval.Entry{ProjectRoot: root, ID: "ask", Decision: "declined", URL: srv.url()}) == nil
	}) {
		t.Fatal("Connect reported no pending approval")
	}
	m.Wait()

	want := []events.MCPServerState{
		{Server: "ask", Transport: "remote", State: "not approved"},
		{Server: "ask", Transport: "remote", State: "declined"},
	}
	if got := evOnDisk(t, store); !reflect.DeepEqual(got, want) {
		t.Fatalf("events on disk = %+v, want %+v", got, want)
	}
	if n := srv.rec.count(); n != 0 {
		t.Fatalf("server got %d requests: %v", n, srv.rec.all())
	}
}

func TestManagerStateEventsRepeatedStateAppendsOnce(t *testing.T) {
	root, approvals, store := t.TempDir(), mgrStorePath(t), evStore(t)
	mgrRecord(t, approvals, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "declined", URL: "http://127.0.0.1:1/mcp"})
	m := evManager(t, root, approvals, func() *sessions.Store { return store }, config.MCPServer{Name: "docs", ID: "docs", URL: "http://127.0.0.1:1/mcp"})

	m.mu.Lock()
	m.setStateLocked(m.servers[0], StateFailed, "boom")
	m.setStateLocked(m.servers[0], StateFailed, "boom")
	m.mu.Unlock()

	want := []events.MCPServerState{
		{Server: "docs", Transport: "remote", State: "declined"},
		{Server: "docs", Transport: "remote", State: "failed", Reason: "boom"},
	}
	if got := evOnDisk(t, store); !reflect.DeepEqual(got, want) {
		t.Fatalf("events on disk = %+v, want %+v", got, want)
	}
}

func TestManagerStateChangesWithoutASessionStore(t *testing.T) {
	for name, accessor := range map[string]func() *sessions.Store{"nil accessor": nil, "nil store": func() *sessions.Store { return nil }} {
		t.Run(name, func(t *testing.T) {
			root, approvals := t.TempDir(), mgrStorePath(t)
			srv := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
			mgrRecord(t, approvals, evApproved(root, "docs", srv.url()))
			m := evManager(t, root, approvals, accessor, config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})
			mgrAwaitState(t, m, "docs", StateConnected)
			if err := m.Pause("docs"); err != nil {
				t.Fatal(err)
			}
			if s := mgrStatus(t, m, "docs"); s.State != StatePaused {
				t.Fatalf("docs = %+v, want paused", s)
			}
		})
	}
}

func TestManagerStateEventsMidCallTokenRejection(t *testing.T) {
	srv, _ := credServe(t, credEchoServer("search"), func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
		if method != "tools/call" {
			return false
		}
		credUnauthorized(w, r)
		return true
	})
	root, approvals, store := t.TempDir(), mgrStorePath(t), evStore(t)
	mgrRecord(t, approvals, evApproved(root, "docs", srv.url()))
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: approvals, Registry: registry,
		Cache:        credCache(t, root, tokenEntry(srv.origin()), config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()}),
		SessionStore: func() *sessions.Store { return store }})
	t.Cleanup(m.Close)
	m.Start(context.Background())
	m.Wait()

	if res := credInvoke(t, registry, "mcp__docs__search"); res.ExitCode == 0 {
		t.Fatalf("call answered 401 = %+v, want a tool error", res)
	}
	lpAwait(t, "the failed event", func() bool {
		n := 0
		for _, r := range store.Records() {
			if ev, ok := r.(sessions.Event); ok && ev.Kind == events.KindMCPServerState {
				n++
			}
		}
		return n == 3
	})
	want := []events.MCPServerState{
		{Server: "docs", Transport: "remote", State: "connecting"},
		{Server: "docs", Transport: "remote", State: "connected"},
		{Server: "docs", Transport: "remote", State: "failed", Reason: "token rejected"},
	}
	if got := evOnDisk(t, store); !reflect.DeepEqual(got, want) {
		t.Fatalf("events on disk = %+v, want %+v", got, want)
	}
}

func TestManagerStateEventsLocalCrashAfterConnect(t *testing.T) {
	root, approvals, store := t.TempDir(), mgrStorePath(t), evStore(t)
	local := config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: "serve"}}
	mgrRecord(t, approvals, mcpapproval.Entry{ProjectRoot: root, ID: "lp", Decision: "approved", Modes: []string{"build"}, Command: local.Command, Env: local.Env})
	reg := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, Cache: mgrCache(t, root, nil, local), ApprovalStore: approvals,
		Registry: reg, SessionStore: func() *sessions.Store { return store }})
	t.Cleanup(m.Close)
	m.Start(context.Background())
	mgrAwaitState(t, m, "lp", StateConnected)

	lpCall(t, reg, map[string]any{"action": "crash"})
	lpAwait(t, "the failed event", func() bool {
		n := 0
		for _, r := range store.Records() {
			if ev, ok := r.(sessions.Event); ok && ev.Kind == events.KindMCPServerState {
				n++
			}
		}
		return n == 3
	})
	want := []events.MCPServerState{
		{Server: "lp", Transport: "local", State: "connecting"},
		{Server: "lp", Transport: "local", State: "connected"},
		{Server: "lp", Transport: "local", State: "failed", Reason: "program exited: exit status 3"},
	}
	if got := evOnDisk(t, store); !reflect.DeepEqual(got, want) {
		t.Fatalf("events on disk = %+v, want %+v", got, want)
	}
}

func evCount(store *sessions.Store) int {
	n := 0
	for _, r := range store.Records() {
		if ev, ok := r.(sessions.Event); ok && ev.Kind == events.KindMCPServerState {
			n++
		}
	}
	return n
}

func TestManagerStateEventsKeepAcceptedTransitionsAcrossPauseAndClose(t *testing.T) {
	srv, _ := credServe(t, credEchoServer("search"), func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
		if method != "tools/call" {
			return false
		}
		credUnauthorized(w, r)
		return true
	})
	root, approvals, store := t.TempDir(), mgrStorePath(t), evStore(t)
	mgrRecord(t, approvals, evApproved(root, "docs", srv.url()))
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: approvals, Registry: registry,
		Cache:        credCache(t, root, tokenEntry(srv.origin()), config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()}),
		SessionStore: func() *sessions.Store { return store }})
	t.Cleanup(m.Close)
	m.Start(context.Background())
	m.Wait()

	credInvoke(t, registry, "mcp__docs__search")
	m.mu.Lock()
	retired := m.servers[0].conn
	m.mu.Unlock()
	if err := m.Pause("docs"); err != nil {
		t.Fatal(err)
	}
	retired.mu.Lock()
	retired.setStateLocked(StateFailed, "after retirement")
	retired.mu.Unlock()
	if err := m.Resume("docs"); err != nil {
		t.Fatal(err)
	}
	mgrAwaitState(t, m, "docs", StateConnected)
	credInvoke(t, registry, "mcp__docs__search")
	m.Close()

	rejected := events.MCPServerState{Server: "docs", Transport: "remote", State: "failed", Reason: "token rejected"}
	want := []events.MCPServerState{
		{Server: "docs", Transport: "remote", State: "connecting"},
		{Server: "docs", Transport: "remote", State: "connected"},
		rejected,
		{Server: "docs", Transport: "remote", State: "paused"},
		{Server: "docs", Transport: "remote", State: "connecting"},
		{Server: "docs", Transport: "remote", State: "connected"},
		rejected,
	}
	if got := evOnDisk(t, store); !reflect.DeepEqual(got, want) {
		t.Fatalf("events on disk = %+v, want %+v", got, want)
	}
}

func TestManagerStateEventsLocalExitBeforeAttachment(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("inspects /proc")
	}
	root, approvals, store, logPath := t.TempDir(), mgrStorePath(t), evStore(t), filepath.Join(t.TempDir(), "log")
	local := config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: "exit-after-list", lpLogEnv: logPath}}
	mgrRecord(t, approvals, mcpapproval.Entry{ProjectRoot: root, ID: "lp", Decision: "approved", Modes: []string{"build"}, Command: local.Command, Env: local.Env})
	m := NewManager(ManagerConfig{ProjectRoot: root, Cache: mgrCache(t, root, nil, local), ApprovalStore: approvals,
		Registry: tools.NewRegistry(), SessionStore: func() *sessions.Store { return store }})
	t.Cleanup(m.Close)
	m.Start(context.Background())
	func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		lpAwait(t, "the program to start", func() bool { data, _ := os.ReadFile(logPath); return len(data) > 0 })
		pid := lpLogged(lpLogLines(t, logPath), "start")
		lpAwait(t, "the program to exit", func() bool { return lpProcessGone(pid) })
		time.Sleep(100 * time.Millisecond)
	}()
	lpAwait(t, "three state events", func() bool { return evCount(store) == 3 })

	want := []events.MCPServerState{
		{Server: "lp", Transport: "local", State: "connecting"},
		{Server: "lp", Transport: "local", State: "connected"},
		{Server: "lp", Transport: "local", State: "failed", Reason: "program exited: exit status 0"},
	}
	if got := evOnDisk(t, store); !reflect.DeepEqual(got, want) {
		t.Fatalf("events on disk = %+v, want %+v", got, want)
	}
}
