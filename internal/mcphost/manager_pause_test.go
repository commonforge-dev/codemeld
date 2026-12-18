package mcphost

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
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
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/tools"
)

var allModes = []string{"plan", "build", "auto_edits"}

func pauseStore(t *testing.T) string {
	return mcpapproval.StorePath(t.TempDir())
}

func pauseManager(t *testing.T, root, store string, registry *tools.Registry, servers ...config.MCPServer) *Manager {
	t.Helper()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: registry, Cache: mgrCache(t, root, nil, servers...)})
	mentionServers(m, servers...)
	m.Start(context.Background())
	t.Cleanup(m.Close)
	return m
}

func pauseEntry(t *testing.T, store string, key mcpapproval.Entry) mcpapproval.Entry {
	t.Helper()
	e, found, notice, err := mcpapproval.Lookup(store, key)
	if err != nil || notice != "" || !found {
		t.Fatalf("Lookup = %+v, %v, %q, %v", e, found, notice, err)
	}
	return e
}

func pauseCheckHidden(t *testing.T, m *Manager, server, tool string) {
	t.Helper()
	for _, mode := range allModes {
		if got := m.Offered(mode); slices.ContainsFunc(got, func(n string) bool { return strings.HasPrefix(n, "mcp__"+server+"__") }) {
			t.Fatalf("Offered(%s) = %v, want none of %s's tools", mode, got, server)
		}
		name := "mcp__" + server + "__" + tool
		if ok, refusal := m.Availability(name, mode); ok || refusal != "tool "+name+" is not available" {
			t.Fatalf("Availability(%s, %s) = %v, %q; want not available", name, mode, ok, refusal)
		}
	}
}

func pauseHasDelete(srv mgrServer) bool {
	return slices.ContainsFunc(srv.rec.all(), func(r string) bool { return strings.HasPrefix(r, "DELETE ") })
}

func TestManagerPausedAtStartIsNotConnectedOrOffered(t *testing.T) {
	root, store := t.TempDir(), pauseStore(t)
	srv := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: allModes, Paused: true, URL: srv.url()})
	m := pauseManager(t, root, store, tools.NewRegistry(), config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})
	m.Wait()

	if s := mgrStatus(t, m, "docs"); s.State != StatePaused {
		t.Fatalf("docs = %+v, want paused", s)
	}
	if n := srv.rec.count(); n != 0 {
		t.Fatalf("server got %d requests: %v", n, srv.rec.all())
	}
	pauseCheckHidden(t, m, "docs", "anything")
}

func TestManagerPauseOrRevokeFinishesRunningCallThenDisconnects(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(map[bool]string{false: "pause", true: "revoke"}[revoke], func(t *testing.T) {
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
			approved := mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"plan", "build"}, URL: srv.url()}
			mgrRecord(t, store, approved)
			registry := tools.NewRegistry()
			m := pauseManager(t, root, store, registry, config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})
			releaseOnce := sync.OnceFunc(func() { close(release) })
			t.Cleanup(releaseOnce)
			m.Wait()
			if got := m.Offered("build"); !slices.Equal(got, []string{"mcp__docs__slow"}) {
				t.Fatalf("Offered before = %v", got)
			}
			tool, _ := registry.Lookup("mcp__docs__slow")

			type outcome struct {
				res tools.Result
				err error
			}
			done := make(chan outcome, 1)
			go func() {
				res, err := tool.Invoke(context.Background(), nil)
				done <- outcome{res, err}
			}()
			mgrReceive(t, entered, "the slow call")

			if revoke {
				if err := m.Revoke("docs"); err != nil {
					t.Fatalf("Revoke = %v", err)
				}
				for _, mode := range allModes {
					if got := m.Offered(mode); len(got) != 0 {
						t.Fatalf("Offered(%s) after revoke = %v, want none", mode, got)
					}
				}
			} else {
				if err := m.Pause("docs"); err != nil {
					t.Fatalf("Pause = %v", err)
				}
				pauseCheckHidden(t, m, "docs", "slow")
				if s := mgrStatus(t, m, "docs"); s.State != StatePaused {
					t.Fatalf("docs = %+v, want paused", s)
				}
			}

			releaseOnce()
			select {
			case got := <-done:
				if got.err != nil || got.res.ExitCode != 0 || string(got.res.Stdout) != "slow result" {
					t.Fatalf("running call = %+v, %v; want the server's result", got.res, got.err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("running call never returned")
			}
			for deadline := time.Now().Add(10 * time.Second); !pauseHasDelete(srv); time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("requests = %v, want the session DELETE after the call", srv.rec.all())
				}
			}
			before := srv.rec.count()
			stopped, stoppedText := StatePaused, "server docs unavailable: paused"
			if revoke {
				stopped, stoppedText = StateNotApproved, "server docs unavailable: not approved"
			}
			res, err := tool.Invoke(context.Background(), nil)
			assertUnavailable(t, res, err, stopped, stoppedText)
			if after := srv.rec.count(); after != before {
				t.Fatalf("server got requests after close: %v", srv.rec.all()[before:])
			}

			if revoke {
				return
			}
			got := pauseEntry(t, store, approved)
			if !got.Paused || got.Decision != "approved" || !slices.Equal(got.Modes, []string{"plan", "build"}) {
				t.Fatalf("stored entry = %+v, want paused with decision and modes unchanged", got)
			}
		})
	}
}

func TestManagerResumeReconnectsAndPauseSurvivesRestart(t *testing.T) {
	root, store := t.TempDir(), pauseStore(t)
	var hold atomic.Bool
	entered, release := make(chan struct{}, 1), make(chan struct{})
	inner, legacy := mgrSessionHandler(mgrToolServer("search"))
	srv := mgrServe(t, inner, func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
		if method == "initialize" && hold.CompareAndSwap(true, false) {
			entered <- struct{}{}
			<-release
		}
		return legacy(w, r, method, id)
	})
	declared := config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()}
	approved := mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()}
	mgrRecord(t, store, approved)
	registry := tools.NewRegistry()
	m := pauseManager(t, root, store, registry, declared)
	releaseOnce := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseOnce)
	m.Wait()
	if err := m.Pause("docs"); err != nil {
		t.Fatalf("Pause = %v", err)
	}

	laterRegistry := tools.NewRegistry()
	later := pauseManager(t, root, store, laterRegistry, declared)
	later.Wait()
	if s := mgrStatus(t, later, "docs"); s.State != StatePaused {
		t.Fatalf("manager started while paused = %+v, want paused", s)
	}

	hold.Store(true)
	if err := m.Resume("docs"); err != nil {
		t.Fatalf("Resume = %v", err)
	}
	if got := pauseEntry(t, store, approved); got.Paused {
		t.Fatalf("stored entry = %+v, want not paused", got)
	}
	mgrReceive(t, entered, "the resumed handshake")
	if s := mgrStatus(t, m, "docs"); s.State != StateConnecting {
		t.Fatalf("docs during the handshake = %+v, want connecting", s)
	}
	pauseCheckHidden(t, m, "docs", "search")
	releaseOnce()
	mgrAwaitState(t, m, "docs", StateConnected)
	if got := m.Offered("build"); !slices.Equal(got, []string{"mcp__docs__search"}) {
		t.Fatalf("Offered after resume = %v", got)
	}
	tool, _ := registry.Lookup("mcp__docs__search")
	if res, err := tool.Invoke(context.Background(), nil); err != nil || string(res.Stdout) != "ok" {
		t.Fatalf("call after resume = %+v, %v; want the server's result", res, err)
	}

	if s := mgrStatus(t, later, "docs"); s.State != StatePaused {
		t.Fatalf("manager started while paused = %+v after another resumed, want still paused", s)
	}
	if err := later.Resume("docs"); err != nil {
		t.Fatalf("Resume on the later manager = %v", err)
	}
	mgrAwaitState(t, later, "docs", StateConnected)
	if got := later.Offered("build"); !slices.Equal(got, []string{"mcp__docs__search"}) {
		t.Fatalf("later Offered after resume = %v", got)
	}

	fresh := pauseManager(t, root, store, tools.NewRegistry(), declared)
	fresh.Wait()
	if s := mgrStatus(t, fresh, "docs"); s.State != StateConnected {
		t.Fatalf("manager started after resume = %+v, want connected", s)
	}
}

func TestManagerFailedResumeKeepsToolsLeftOut(t *testing.T) {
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
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: allModes, URL: srv.url()})
	m := pauseManager(t, root, store, tools.NewRegistry(), config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})
	m.Wait()
	if err := m.Pause("docs"); err != nil {
		t.Fatalf("Pause = %v", err)
	}

	fail.Store(true)
	if err := m.Resume("docs"); err != nil {
		t.Fatalf("Resume = %v", err)
	}
	mgrAwaitState(t, m, "docs", StateFailed)
	pauseCheckHidden(t, m, "docs", "search")
}

func TestManagerPauseCancelsPendingConnect(t *testing.T) {
	root, store := t.TempDir(), pauseStore(t)
	entered, cancelled := make(chan struct{}, 1), make(chan struct{})
	var seen atomic.Bool
	inner, legacy := mgrSessionHandler(mgrToolServer("search"))
	srv := mgrServe(t, inner, func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
		if method != "initialize" || !seen.CompareAndSwap(false, true) {
			return legacy(w, r, method, id)
		}
		entered <- struct{}{}
		<-r.Context().Done()
		close(cancelled)
		return true
	})
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()})
	m := pauseManager(t, root, store, tools.NewRegistry(), config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})
	mgrReceive(t, entered, "the handshake")

	if err := m.Pause("docs"); err != nil {
		t.Fatalf("Pause = %v", err)
	}
	mgrReceive(t, cancelled, "the handshake to be cancelled")
	m.Wait()
	if s := mgrStatus(t, m, "docs"); s.State != StatePaused {
		t.Fatalf("docs = %+v, want paused after the cancelled handshake", s)
	}
}

func TestManagerPauseSaveFailureStillPausesWithWarning(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	root, store := t.TempDir(), pauseStore(t)
	srv := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
	approved := mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()}
	mgrRecord(t, store, approved)
	m := pauseManager(t, root, store, tools.NewRegistry(), config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})
	m.Wait()

	dir := filepath.Dir(store)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	err := m.Pause("docs")
	if err == nil {
		t.Fatal("Pause succeeded with a read-only store folder")
	}
	s := mgrStatus(t, m, "docs")
	if s.State != StatePaused || !reflect.DeepEqual(s.Warnings, []string{"approval not saved: " + err.Error()}) {
		t.Fatalf("docs = %+v, want paused with the not-saved warning for %v", s, err)
	}
	if got := pauseEntry(t, store, approved); got.Paused {
		t.Fatalf("stored entry = %+v, want the unsaved pause absent", got)
	}
	pauseCheckHidden(t, m, "docs", "search")
}

func TestManagerChangedPausedServerIsNotApproved(t *testing.T) {
	root, store := t.TempDir(), pauseStore(t)
	srv := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, Paused: true, URL: "http://127.0.0.1:1/mcp"})
	m := pauseManager(t, root, store, tools.NewRegistry(), config.MCPServer{Name: "docs", ID: "docs", URL: srv.url()})
	m.Wait()

	if s := mgrStatus(t, m, "docs"); s.State != StateNotApproved {
		t.Fatalf("docs = %+v, want not approved", s)
	}
	if n := srv.rec.count(); n != 0 {
		t.Fatalf("server got %d requests: %v", n, srv.rec.all())
	}

	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: srv.url()})
	raw, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(srv.url())) || bytes.Contains(raw, []byte("paused")) {
		t.Fatalf("store after the new approval:\n%s\nwant the new url without paused", raw)
	}
}

func TestManagerPauseRefusesUnapprovedServers(t *testing.T) {
	root, store := t.TempDir(), pauseStore(t)
	declined := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
	unknown := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "shut", Decision: "declined", URL: declined.url()})
	m := pauseManager(t, root, store, tools.NewRegistry(),
		config.MCPServer{Name: "shut", ID: "shut", URL: declined.url()}, config.MCPServer{Name: "new", ID: "new", URL: unknown.url()})
	m.Wait()
	before, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]State{"shut": StateDeclined, "new": StateNotApproved} {
		if err := m.Pause(name); err == nil {
			t.Fatalf("Pause(%s) succeeded", name)
		}
		if s := mgrStatus(t, m, name); s.State != want {
			t.Fatalf("%s = %+v after a refused pause, want %s", name, s, want)
		}
	}
	after, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("store changed:\n%s\n->\n%s", before, after)
	}
}
