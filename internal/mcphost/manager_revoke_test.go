package mcphost

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/tools"
)

func revokeCalls(srv mgrServer) int {
	n := 0
	for _, r := range srv.rec.all() {
		if strings.HasSuffix(r, " tools/call") {
			n++
		}
	}
	return n
}

func revokeDispatch(t *testing.T, m *Manager, registry *tools.Registry, name, mode string) tools.Result {
	t.Helper()
	if ok, refusal := m.Availability(name, mode); !ok || !slices.Contains(m.Offered(mode), name) {
		t.Fatalf("Availability(%s, %s) = %v, %q, Offered = %v; want offered", name, mode, ok, refusal, m.Offered(mode))
	}
	tool, ok := registry.Lookup(name)
	if !ok {
		t.Fatalf("%s not registered", name)
	}
	res, err := tool.Invoke(context.Background(), nil)
	if err != nil {
		t.Fatalf("call %s = %v", name, err)
	}
	return res
}

func revokeToolServer(prop string, names ...string) *server.MCPServer {
	s := server.NewMCPServer("test", "1.0")
	for _, name := range names {
		s.AddTool(mcp.NewTool(name, mcp.WithDescription(prop+" "+name), mcp.WithString(prop)),
			func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return mcp.NewToolResultText(prop), nil
			})
	}
	return s
}

func revokeNotApproved(t *testing.T, m *Manager, registry *tools.Registry, server, tool string) {
	t.Helper()
	name, want := "mcp__"+server+"__"+tool, "server "+server+" unavailable: not approved"
	for _, mode := range allModes {
		if got := m.Offered(mode); slices.Contains(got, name) {
			t.Fatalf("Offered(%s) = %v, want %s left out", mode, got, name)
		}
		if ok, refusal := m.Availability(name, mode); ok || refusal != want {
			t.Fatalf("Availability(%s, %s) = %v, %q; want %q", name, mode, ok, refusal, want)
		}
	}
	registered, ok := registry.Lookup(name)
	if !ok {
		t.Fatalf("%s not registered", name)
	}
	if res, err := registered.Invoke(context.Background(), nil); err != nil || string(res.Stderr) != want+"\n" {
		t.Fatalf("call to %s = %+v (%s), %v; want the not approved refusal", name, res, res.Stderr, err)
	}
}

func TestManagerRevokeDisconnectsAndApprovedReconnects(t *testing.T) {
	root, store := t.TempDir(), pauseStore(t)
	srv := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
	declared := config.MCPServer{Name: "docs", URL: srv.url()}
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, Name: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()})
	registry := tools.NewRegistry()
	m := pauseManager(t, root, store, registry, declared)
	m.Wait()
	tool, ok := registry.Lookup("mcp__docs__search")
	if !ok {
		t.Fatal("docs tool not registered")
	}

	if err := m.Revoke("docs"); err != nil {
		t.Fatalf("Revoke = %v", err)
	}
	if s := mgrStatus(t, m, "docs"); s.State != StateNotApproved || len(s.Modes) != 0 {
		t.Fatalf("docs = %+v, want not approved without modes", s)
	}
	if _, found, err := mcpapproval.Previous(store, root, "docs"); err != nil || found {
		t.Fatalf("store entry after revoke: found=%v err=%v", found, err)
	}
	revokeNotApproved(t, m, registry, "docs", "search")
	if n := revokeCalls(srv); n != 0 {
		t.Fatalf("server got %d tools/call after revoke", n)
	}
	later := pauseManager(t, root, store, tools.NewRegistry(), declared)
	later.Wait()
	if s := mgrStatus(t, later, "docs"); s.State != StateNotApproved {
		t.Fatalf("manager started after revoke = %+v, want not approved", s)
	}

	m.Approved("docs", []string{"plan"}, "")
	mgrAwaitState(t, m, "docs", StateConnected)
	if got := m.Offered("plan"); !slices.Equal(got, []string{"mcp__docs__search"}) || len(m.Offered("build")) != 0 {
		t.Fatalf("Offered after approving for plan = %v / build %v", got, m.Offered("build"))
	}
	if res, err := tool.Invoke(context.Background(), nil); err != nil || string(res.Stdout) != "ok" {
		t.Fatalf("call after approval = %+v, %v; want the server's result", res, err)
	}
}

func TestManagerSetModesAppliesNowAndWarnsWhenNotSaved(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	root, store := t.TempDir(), pauseStore(t)
	srv := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
	approved := mcpapproval.Entry{ProjectRoot: root, Name: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()}
	mgrRecord(t, store, approved)
	m := pauseManager(t, root, store, tools.NewRegistry(), config.MCPServer{Name: "docs", URL: srv.url()})
	m.Wait()

	if err := m.SetModes("docs", []string{"plan"}); err != nil {
		t.Fatalf("SetModes = %v", err)
	}
	if got := pauseEntry(t, store, approved); !reflect.DeepEqual(got.Modes, []string{"plan"}) {
		t.Fatalf("stored modes = %v, want [plan]", got.Modes)
	}
	if len(m.Offered("build")) != 0 || !slices.Equal(m.Offered("plan"), []string{"mcp__docs__search"}) {
		t.Fatalf("Offered build %v plan %v, want only plan", m.Offered("build"), m.Offered("plan"))
	}

	dir := filepath.Dir(store)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	err := m.SetModes("docs", []string{"auto_edits"})
	if err == nil {
		t.Fatal("SetModes saved into a read-only store folder")
	}
	if !slices.Equal(m.Offered("auto_edits"), []string{"mcp__docs__search"}) || len(m.Offered("plan")) != 0 {
		t.Fatalf("Offered auto_edits %v plan %v, want the unsaved change applied", m.Offered("auto_edits"), m.Offered("plan"))
	}
	if s := mgrStatus(t, m, "docs"); !reflect.DeepEqual(s.Warnings, []string{"approval not saved: " + err.Error()}) || !reflect.DeepEqual(s.Modes, []string{"auto_edits"}) {
		t.Fatalf("docs = %+v, want auto_edits with the not-saved warning", s)
	}
}

func TestManagerRemoveHandsOverToTheSharedEntry(t *testing.T) {
	root, store := t.TempDir(), pauseStore(t)
	local := mgrServe(t, server.NewStreamableHTTPServer(revokeToolServer("local", "search", "old")), nil)
	shared := mgrServe(t, server.NewStreamableHTTPServer(revokeToolServer("shared", "search", "extra")), nil)
	other := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("find")), nil)
	mgrRecord(t, store,
		mcpapproval.Entry{ProjectRoot: root, Name: "docs", Decision: "approved", Modes: []string{"build"}, URL: local.url()},
		mcpapproval.Entry{ProjectRoot: root, Name: "other", Decision: "approved", Modes: []string{"build"}, URL: other.url()})
	registry := tools.NewRegistry()
	m := pauseManager(t, root, store, registry, config.MCPServer{Name: "docs", URL: local.url(), Source: "settings.local.yaml"}, config.MCPServer{Name: "other", URL: other.url()})
	m.Wait()
	if err := mcpapproval.Remove(store, root, "docs"); err != nil {
		t.Fatal(err)
	}

	m.Remove("docs", &config.MCPServer{Name: "docs", URL: shared.url(), Source: "settings.yaml"})
	snap := m.Snapshot()
	if len(snap) != 2 || snap[0].Name != "docs" || snap[0].Source != "settings.yaml" || snap[0].State != StateNotApproved || snap[0].Target != shared.url() || snap[1].Name != "other" {
		t.Fatalf("Snapshot = %+v, want the shared docs not approved in first place, then other", snap)
	}
	revokeNotApproved(t, m, registry, "docs", "search")
	m.Wait()
	if n := shared.rec.count(); n != 0 || revokeCalls(local) != 0 {
		t.Fatalf("shared server got %v before approval, local got %d calls", shared.rec.all(), revokeCalls(local))
	}

	m.Approved("docs", []string{"build"}, "")
	mgrAwaitState(t, m, "docs", StateConnected)
	tool, _ := registry.Lookup("mcp__docs__search")
	_, target := tool.(*Tool).MCPServerTarget()
	meta := tool.(*Tool).Advertise()
	props, _ := meta.Parameters["properties"].(map[string]any)
	if _, ok := props["shared"]; !ok || target != shared.origin() || meta.Description != "shared search" {
		t.Fatalf("search after the hand-over: target %q, %+v; want the shared declaration's", target, meta)
	}
	if res := revokeDispatch(t, m, registry, "mcp__docs__search", "build"); string(res.Stdout) != "shared" || revokeCalls(shared) != 1 {
		t.Fatalf("search after approving the shared entry = %+v; shared calls %d", res, revokeCalls(shared))
	}
	if res := revokeDispatch(t, m, registry, "mcp__docs__extra", "build"); string(res.Stdout) != "shared" {
		t.Fatalf("extra = %+v, want the shared server's new tool", res)
	}
	revokeNotApproved(t, m, registry, "docs", "old")
	if n := revokeCalls(local); n != 0 || revokeCalls(shared) != 2 {
		t.Fatalf("local got %d calls, shared %d; want the local tool not forwarded", n, revokeCalls(shared))
	}
	if got := slices.Sorted(slices.Values(m.Offered("build"))); !slices.Equal(got, []string{"mcp__docs__extra", "mcp__docs__search", "mcp__other__find"}) {
		t.Fatalf("Offered = %v, want docs search, extra and other find once each", got)
	}

	m.Remove("other", nil)
	if snap := m.Snapshot(); len(snap) != 1 || snap[0].Name != "docs" {
		t.Fatalf("Snapshot after removing other = %+v", snap)
	}
	revokeNotApproved(t, m, registry, "other", "find")
	if n := revokeCalls(other); n != 0 {
		t.Fatalf("removed server got %d calls", n)
	}
}

func TestManagerRevokedOrRemovedServerToolsAreNotOffered(t *testing.T) {
	for _, tc := range []struct {
		name  string
		steps []string
	}{
		{"revoke", []string{"revoke"}},
		{"remove", []string{"remove"}},
		{"remove of a local entry hiding a shared one", []string{"remove hiding shared"}},
		{"revoke then remove", []string{"revoke", "remove"}},
		{"revoke then add", []string{"revoke", "add"}},
		{"pause then revoke", []string{"pause", "revoke"}},
		{"pause then remove", []string{"pause", "remove"}},
		{"failed resume then revoke", []string{"pause", "failed resume", "revoke"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, store := t.TempDir(), pauseStore(t)
			var fail atomic.Bool
			inner, legacy := mgrSessionHandler(mgrToolServer("search"))
			srv := mgrServe(t, inner, func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
				if method == "initialize" && fail.Load() {
					w.WriteHeader(http.StatusInternalServerError)
					return true
				}
				return legacy(w, r, method, id)
			})
			mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, Name: "docs", Decision: "approved", Modes: allModes, URL: srv.url()})
			declared := config.MCPServer{Name: "docs", URL: srv.url(), Source: "settings.local.yaml"}
			registry := tools.NewRegistry()
			m := pauseManager(t, root, store, registry, declared)
			m.Wait()
			if got := m.Offered("build"); !slices.Equal(got, []string{"mcp__docs__search"}) {
				t.Fatalf("Offered before = %v", got)
			}

			for _, step := range tc.steps {
				var err error
				switch step {
				case "pause":
					err = m.Pause("docs")
				case "failed resume":
					fail.Store(true)
					err = m.Resume("docs")
					mgrAwaitState(t, m, "docs", StateFailed)
				case "revoke":
					err = m.Revoke("docs")
				case "remove":
					m.Remove("docs", nil)
				case "remove hiding shared":
					m.Remove("docs", &config.MCPServer{Name: "docs", URL: srv.url(), Source: "settings.yaml"})
				case "add":
					m.Add(declared)
				}
				if err != nil {
					t.Fatalf("%s = %v", step, err)
				}
			}
			m.Wait()
			revokeNotApproved(t, m, registry, "docs", "search")
			if n := revokeCalls(srv); n != 0 {
				t.Fatalf("server got %d tools/call", n)
			}
		})
	}
}

func budgetToolServer(prop string, n int) *server.MCPServer {
	s := server.NewMCPServer("test", "1.0")
	for i := range n {
		s.AddTool(mcp.NewTool(fmt.Sprintf("t%d", i), mcp.WithDescription(prop), mcp.WithString(prop, mcp.Description(strings.Repeat("x", 20<<10)))),
			func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return mcp.NewToolResultText(prop), nil
			})
	}
	return s
}

func TestManagerReplacementIsChargedOnlyForTheFinalInventory(t *testing.T) {
	root, store := t.TempDir(), pauseStore(t)
	local := mgrServe(t, server.NewStreamableHTTPServer(budgetToolServer("local", 8)), nil)
	shared := mgrServe(t, server.NewStreamableHTTPServer(budgetToolServer("shared", 8)), nil)
	other := mgrServe(t, server.NewStreamableHTTPServer(budgetToolServer("other", 8)), nil)
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, Name: "docs", Decision: "approved", Modes: []string{"build"}, URL: local.url()})
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: registry,
		Cache: mgrCache(t, root, map[string]any{"sessions": map[string]any{"max_tool_output_bytes": 1 << 20}},
			config.MCPServer{Name: "docs", URL: local.url(), Source: "settings.local.yaml"})})
	m.SetMentioned([]string{"docs"})
	m.Start(context.Background())
	t.Cleanup(m.Close)
	m.Wait()
	want := []string{"t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7"}
	check := func(srv mgrServer, prop string) {
		t.Helper()
		if s := mgrStatus(t, m, "docs"); !slices.Equal(s.Tools, want) || s.Skipped != 0 {
			t.Fatalf("docs = %v tools, %d skipped; want all of %v", s.Tools, s.Skipped, want)
		}
		for _, name := range want {
			tool, _ := registry.Lookup("mcp__docs__" + name)
			if _, target := tool.(*Tool).MCPServerTarget(); target != srv.origin() || tool.(*Tool).Advertise().Description != prop {
				t.Fatalf("%s target %q, %+v; want %s's", name, target, tool.(*Tool).Advertise(), prop)
			}
			if res := revokeDispatch(t, m, registry, "mcp__docs__"+name, "build"); string(res.Stdout) != prop {
				t.Fatalf("%s = %+v, want %s's result", name, res, prop)
			}
		}
	}
	check(local, "local")

	m.Remove("docs", &config.MCPServer{Name: "docs", URL: shared.url(), Source: "settings.yaml"})
	m.Approved("docs", []string{"build"}, "")
	mgrAwaitState(t, m, "docs", StateConnected)
	m.Wait()
	check(shared, "shared")

	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, Name: "docs", Decision: "approved", Modes: []string{"build"}, URL: shared.url()})
	for range 3 {
		m.Remove("docs", nil)
		m.Add(config.MCPServer{Name: "docs", URL: shared.url(), Source: "settings.yaml"})
		mgrAwaitState(t, m, "docs", StateConnected)
		m.Wait()
		check(shared, "shared")
	}

	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, Name: "other", Decision: "approved", Modes: []string{"build"}, URL: other.url()})
	m.Add(config.MCPServer{Name: "other", URL: other.url(), Source: "settings.yaml"})
	mgrAwaitState(t, m, "other", StateConnected)
	if s := mgrStatus(t, m, "other"); len(s.Tools) != 4 || s.Skipped != 4 {
		t.Fatalf("other = %v tools, %d skipped; want 4 admitted in what the docs inventory leaves", s.Tools, s.Skipped)
	}
}

func TestManagerRevealedSharedEntryIgnoresMatchingApprovals(t *testing.T) {
	for _, tc := range []struct {
		name          string
		keepStore     bool
		sessionApprov bool
	}{
		{"startup session-only approval", false, true},
		{"approval deletion failed", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, store := t.TempDir(), pauseStore(t)
			srv := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
			entry := mcpapproval.Entry{ProjectRoot: root, Name: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()}
			if tc.keepStore {
				mgrRecord(t, store, entry)
			}
			cfg := ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: tools.NewRegistry(),
				Cache: mgrCache(t, root, nil, config.MCPServer{Name: "docs", URL: srv.url(), Source: "settings.local.yaml"})}
			if tc.sessionApprov {
				cfg.SessionApprovals = func(config.MCPServer) (mcpapproval.Entry, string, bool) { return entry, "", true }
			}
			m := NewManager(cfg)
			m.Start(context.Background())
			t.Cleanup(m.Close)
			mgrAwaitState(t, m, "docs", StateConnected)
			m.Wait()
			seen := srv.rec.count()

			m.Remove("docs", &config.MCPServer{Name: "docs", URL: srv.url(), Source: "settings.yaml"})
			m.Wait()
			if s := mgrStatus(t, m, "docs"); s.State != StateNotApproved || s.Source != "settings.yaml" {
				t.Fatalf("revealed docs = %+v, want not approved", s)
			}
			for _, r := range srv.rec.all()[seen:] {
				if strings.HasSuffix(r, " initialize") {
					t.Fatalf("revealed shared entry got a handshake before approval: %v", srv.rec.all()[seen:])
				}
			}
			m.Approved("docs", []string{"build"}, "")
			mgrAwaitState(t, m, "docs", StateConnected)
		})
	}
}

func TestManagerAddAfterRemoveUsesTheNewDeclaration(t *testing.T) {
	root, store := t.TempDir(), pauseStore(t)
	before := mgrServe(t, server.NewStreamableHTTPServer(revokeToolServer("before", "search", "old")), nil)
	after := mgrServe(t, server.NewStreamableHTTPServer(revokeToolServer("after", "search", "new")), nil)
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, Name: "docs", Decision: "approved", Modes: []string{"build"}, URL: before.url()})
	registry := tools.NewRegistry()
	m := pauseManager(t, root, store, registry, config.MCPServer{Name: "docs", URL: before.url()})
	m.Wait()
	oldSearch, _ := registry.Lookup("mcp__docs__search")
	m.Remove("docs", nil)

	m.Add(config.MCPServer{Name: "docs", URL: after.url(), Source: "settings.yaml"})
	m.Wait()
	revokeNotApproved(t, m, registry, "docs", "search")
	m.Approved("docs", []string{"build"}, "")
	mgrAwaitState(t, m, "docs", StateConnected)
	m.Wait()
	if got := m.Offered("build"); !slices.Equal(got, []string{"mcp__docs__new", "mcp__docs__search"}) {
		t.Fatalf("Offered = %v, want the new declaration's tools once each", got)
	}
	if s := mgrStatus(t, m, "docs"); !slices.Equal(s.Tools, []string{"new", "search"}) || s.Target != after.url() {
		t.Fatalf("docs = %+v, want the new declaration's tools and target", s)
	}
	tool, _ := registry.Lookup("mcp__docs__search")
	if _, target := tool.(*Tool).MCPServerTarget(); target != after.origin() || tool.(*Tool).Advertise().Description != "after search" {
		t.Fatalf("search target %q, %+v; want the new declaration's", target, tool.(*Tool).Advertise())
	}
	for _, name := range []string{"search", "new"} {
		if res := revokeDispatch(t, m, registry, "mcp__docs__"+name, "build"); string(res.Stdout) != "after" {
			t.Fatalf("%s = %+v, want the new server's result", name, res)
		}
	}
	revokeNotApproved(t, m, registry, "docs", "old")
	if res, err := oldSearch.Invoke(context.Background(), nil); err != nil || string(res.Stderr) != "server docs unavailable: not approved\n" {
		t.Fatalf("call through the retired search = %+v (%s), %v; want the not approved refusal", res, res.Stderr, err)
	}
	if b, a := revokeCalls(before), revokeCalls(after); b != 0 || a != 2 {
		t.Fatalf("old server got %d calls, new server %d; want 0 and 2", b, a)
	}
}

func TestManagerLateStartupConnectKeepsPageDecisions(t *testing.T) {
	root, store := t.TempDir(), pauseStore(t)
	var hold atomic.Bool
	hold.Store(true)
	inner, legacy := mgrSessionHandler(mgrToolServer("search"))
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	srv := mgrServe(t, inner, func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
		if method == "initialize" && hold.Load() {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return true
		}
		return legacy(w, r, method, id)
	})
	declared := config.MCPServer{Name: "docs", URL: srv.url(), Source: "settings.yaml"}
	approved := mcpapproval.Entry{ProjectRoot: root, Name: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()}

	t.Run("revoke", func(t *testing.T) {
		m := pauseManager(t, root, store, tools.NewRegistry(), declared)
		mgrRecord(t, store, approved)
		m.Approved("docs", []string{"build"}, "")
		if err := m.Revoke("docs"); err != nil {
			t.Fatalf("Revoke = %v", err)
		}
		mgrRecord(t, store, approved)
		if m.Connect(declared, nil) {
			t.Fatal("Connect after a revoke reported docs still pending")
		}
		if s := mgrStatus(t, m, "docs"); s.State != StateNotApproved {
			t.Fatalf("docs = %+v, want still not approved", s)
		}
	})
	t.Run("pause not saved", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		if err := mcpapproval.Remove(store, root, "docs"); err != nil {
			t.Fatal(err)
		}
		m := pauseManager(t, root, store, tools.NewRegistry(), declared)
		mgrRecord(t, store, approved)
		m.Approved("docs", []string{"build"}, "")
		dir := filepath.Dir(store)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		if err := m.Pause("docs"); err == nil {
			t.Fatal("Pause saved into a read-only store folder")
		}
		if m.Connect(declared, nil) {
			t.Fatal("Connect after a pause reported docs still pending")
		}
		if s := mgrStatus(t, m, "docs"); s.State != StatePaused {
			t.Fatalf("docs = %+v, want still paused", s)
		}
	})
	t.Run("removed", func(t *testing.T) {
		m := pauseManager(t, root, store, tools.NewRegistry(), declared)
		m.Remove("docs", nil)
		if m.Connect(declared, nil) || len(m.Snapshot()) != 0 {
			t.Fatalf("Connect after a remove = %+v, want nothing brought back", m.Snapshot())
		}
	})
	t.Run("undecided", func(t *testing.T) {
		hold.Store(false)
		if err := mcpapproval.Remove(store, root, "docs"); err != nil {
			t.Fatal(err)
		}
		m := pauseManager(t, root, store, tools.NewRegistry(), declared)
		if !m.Connect(declared, nil) || mgrStatus(t, m, "docs").State != StateNotApproved {
			t.Fatalf("Connect before an approval = %+v, want pending and unchanged", mgrStatus(t, m, "docs"))
		}
		mgrRecord(t, store, approved)
		if !m.Connect(declared, nil) {
			t.Fatal("Connect after the startup approval reported docs not pending")
		}
		mgrAwaitState(t, m, "docs", StateConnected)
	})
}
