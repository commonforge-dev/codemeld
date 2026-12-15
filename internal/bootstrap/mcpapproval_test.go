package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/goccy/go-yaml"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/mcphost"
	"codemeld.dev/codemeld/internal/tools"
	"codemeld.dev/codemeld/internal/tui"
)

type storedMCPServer struct {
	ProjectRoot string            `yaml:"project_root"`
	ID          string            `yaml:"id"`
	Decision    string            `yaml:"decision"`
	Modes       []string          `yaml:"modes"`
	Paused      *bool             `yaml:"paused"`
	URL         string            `yaml:"url"`
	Command     string            `yaml:"command"`
	Args        []string          `yaml:"args"`
	Env         map[string]string `yaml:"env"`
}

func mcpStoreFile(home string) string {
	return filepath.Join(home, ".codemeld", "global", "approved-mcp-servers.yaml")
}

func readMCPStore(t *testing.T, home string) map[string]storedMCPServer {
	t.Helper()
	data, err := os.ReadFile(mcpStoreFile(home))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]storedMCPServer{}
	}
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	var doc struct {
		Version int               `yaml:"version"`
		Servers []storedMCPServer `yaml:"servers"`
	}
	if err := yaml.UnmarshalWithOptions(data, &doc, yaml.DisallowUnknownField()); err != nil {
		t.Fatalf("parse store %q: %v", data, err)
	}
	out := map[string]storedMCPServer{}
	for _, s := range doc.Servers {
		if _, dup := out[s.ID]; dup {
			t.Fatalf("store lists %s twice:\n%s", s.ID, data)
		}
		out[s.ID] = s
	}
	return out
}

func seedMCPStore(t *testing.T, home string, entries ...mcpapproval.Entry) {
	t.Helper()
	for _, e := range entries {
		if err := mcpapproval.Record(mcpStoreFile(home), e); err != nil {
			t.Fatalf("seed %s: %v", e.ID, err)
		}
	}
}

type fakeMCPAsk struct {
	mu       sync.Mutex
	requests []tui.MCPApprovalRequest
	answers  map[string][]tui.MCPApprovalAnswer
	errs     []error
}

func (f *fakeMCPAsk) ask(_ context.Context, req tui.MCPApprovalRequest) (tui.MCPApprovalAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, req)
	if len(f.errs) > 0 {
		err := f.errs[0]
		f.errs = f.errs[1:]
		return tui.MCPApprovalAnswer{}, err
	}
	queue := f.answers[req.Name]
	if len(queue) == 0 {
		return tui.MCPApprovalAnswer{Choice: "not_now"}, nil
	}
	f.answers[req.Name] = queue[1:]
	return queue[0], nil
}

func (f *fakeMCPAsk) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var names []string
	for _, r := range f.requests {
		names = append(names, r.Name)
	}
	return names
}

type noticeLog struct {
	mu    sync.Mutex
	lines []string
}

func (n *noticeLog) notice(line string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.lines = append(n.lines, line)
}

func (n *noticeLog) all() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.lines)
}

func runMCPApprovals(t *testing.T, f *fakeMCPAsk, servers []config.MCPServer, root, home string) (*mcpSessionApprovals, []string) {
	t.Helper()
	notices := &noticeLog{}
	approvals := newMCPSessionApprovals()
	stop := startMCPApprovals(context.Background(), f.ask, notices.notice, approvals, alwaysPendingMCP, servers, root, home, nil)
	stop()
	return approvals, notices.all()
}

func approve(modes ...string) tui.MCPApprovalAnswer {
	return tui.MCPApprovalAnswer{Choice: "approve", Modes: modes}
}

func alwaysPendingMCP(_ config.MCPServer, record func() bool) bool {
	if record != nil {
		record()
	}
	return true
}

func TestMCPApprovals_StartupAnswerNeverOutlivesALaterPageDecision(t *testing.T) {
	acts := []struct {
		name    string
		act     func(f *mcpManageFixture)
		removed bool
	}{
		{"approve", func(f *mcpManageFixture) { f.page.answer("docs", approve("build")) }, false},
		{"approve then revoke", func(f *mcpManageFixture) { f.page.answer("docs", approve("build")); f.page.revoke("docs") }, true},
		{"approve then remove", func(f *mcpManageFixture) { f.page.answer("docs", approve("build")); f.page.remove("docs") }, true},
	}
	for _, during := range []bool{false, true} {
		for _, tc := range acts {
			t.Run(fmt.Sprintf("%s/during commit %v", tc.name, during), func(t *testing.T) {
				docs := newMCPTestServer(t, mcpTestOptions{})
				f := newMCPManageFixture(t)
				f.write(t, f.shared, docsSettings(docs.url()))
				f.begin(t)

				asked, answer := make(chan struct{}), make(chan struct{})
				ask := func(context.Context, tui.MCPApprovalRequest) (tui.MCPApprovalAnswer, error) {
					close(asked)
					<-answer
					return approve("plan"), nil
				}
				holding, release := make(chan struct{}), make(chan struct{})
				connect := func(s config.MCPServer, record func() bool) bool {
					if record == nil {
						return f.manager.Connect(s, nil)
					}
					return f.manager.Connect(s, func() bool {
						close(holding)
						<-release
						return record()
					})
				}
				stop := startMCPApprovals(context.Background(), ask, func(string) {}, newMCPSessionApprovals(), connect, f.page.cache.MCPServers(), f.root, f.home, nil)
				<-asked
				if during {
					close(answer)
					<-holding
					done := make(chan struct{})
					go func() {
						tc.act(f)
						close(done)
					}()
					close(release)
					<-done
				} else {
					close(release)
					tc.act(f)
					close(answer)
				}
				stop()
				f.manager.Wait()

				entry, ok := readMCPStore(t, f.home)["docs"]
				switch {
				case tc.removed && ok:
					t.Fatalf("store holds %+v after the page's later decision", entry)
				case !tc.removed && (!ok || !slices.Equal(entry.Modes, []string{"build"})):
					t.Fatalf("store entry = %+v (found %v), want the page's approval for build", entry, ok)
				}
				later, _ := f.start(t, tools.NewRegistry())
				for _, s := range later.Snapshot() {
					if s.Name == "docs" && tc.removed && s.State != mcphost.StateNotApproved {
						t.Fatalf("a new session shows docs %+v, want not approved or absent", s)
					}
				}
			})
		}
	}
}

func TestStartTUI_AsksEachDeclaredMCPServerAndSavesAnswers(t *testing.T) {
	home, project, bin := t.TempDir(), t.TempDir(), t.TempDir()
	docsURL := newMCPTestServer(t, mcpTestOptions{}).url()
	program := filepath.Join(bin, "mdnav")
	if err := os.WriteFile(program, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(project, ".codemeld", "settings.yaml")
	settings := "mcp_servers:\n" +
		"  - name: docs\n" +
		"    id: docs\n" +
		"    url: " + docsURL + "\n" +
		"  - name: mdnav\n" +
		"    id: mdnav\n" +
		"    command: mdnav\n" +
		"    args: [\"--root\", \"notes\"]\n" +
		"    env:\n" +
		"      PATH: " + bin + "\n" +
		"      MDNAV_MODE: read\n"
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, []byte(settings), 0o644); err != nil {
		t.Fatal(err)
	}
	raw, _, err := config.ValidateProjectSettingsBytes([]byte(settings), settingsPath)
	if err != nil {
		t.Fatalf("validate settings: %v", err)
	}
	composed, err := config.Compose(map[string]any{}, raw)
	if err != nil {
		t.Fatalf("compose: %v", err)
	}

	apps := make(chan *tui.App, 1)
	startLoop := make(chan struct{})
	screen := tcell.NewSimulationScreen("UTF-8")
	t.Cleanup(swapRunApp(func(a *tui.App) error {
		a.SetScreenFactoryForTest(func() (tcell.Screen, error) { return screen, nil })
		apps <- a
		<-startLoop
		return a.Run()
	}))
	result := &BootstrapResult{
		Home:             home,
		LaunchDir:        project,
		ProjectRoot:      project,
		Session:          mkStore(t),
		Config:           composed,
		ConfigLayerPaths: []string{SettingsPath(home), settingsPath},
	}
	finished := make(chan error, 1)
	go func() { finished <- StartTUI(context.Background(), result, io.Discard) }()
	var app *tui.App
	select {
	case app = <-apps:
	case err := <-finished:
		t.Fatalf("StartTUI returned before running the app: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("StartTUI never ran the app")
	}

	if app.AwaitMCPApprovalForTest(200 * time.Millisecond) {
		t.Fatal("the first form mounted before the event loop started")
	}
	close(startLoop)
	if !app.AwaitMCPApprovalForTest(5 * time.Second) {
		app.Stop()
		t.Fatal("no approval form for the first server")
	}
	text := app.MCPApprovalTextForTest()
	if !strings.Contains(text, "docs") || !strings.Contains(text, docsURL) || strings.Contains(text, "mdnav") {
		t.Fatalf("first form = %q, want docs and its URL", text)
	}
	waitScreen(t, app, screen, "[x] Build", true)
	var rendered string
	onEventLoop(t, app, func() { rendered = simScreenText(screen) })
	for _, want := range []string{"[ ] Plan", "[x] Build", "[ ] Auto edits"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("first form screen missing %q:\n%s", want, rendered)
		}
	}
	if !app.AnswerMCPApprovalForTest("approve", nil) {
		t.Fatal("could not answer the docs form")
	}
	if !app.AwaitMCPApprovalForTest(5 * time.Second) {
		t.Fatal("no approval form for the second server")
	}
	text = app.MCPApprovalTextForTest()
	for _, want := range []string{"mdnav", program, "--root", "notes", "MDNAV_MODE=read", "PATH=" + bin} {
		if !strings.Contains(text, want) {
			t.Errorf("second form = %q, missing %q", text, want)
		}
	}
	if !app.AnswerMCPApprovalForTest("never", nil) {
		t.Fatal("could not answer the mdnav form")
	}
	app.Stop()
	if err := <-finished; err != nil {
		t.Fatalf("StartTUI: %v", err)
	}

	info, err := os.Stat(mcpStoreFile(home))
	if err != nil {
		t.Fatalf("store not written: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("store mode = %#o, want 0600", info.Mode().Perm())
	}
	got := readMCPStore(t, home)
	docs, mdnav := got["docs"], got["mdnav"]
	if docs.Decision != "approved" || !reflect.DeepEqual(docs.Modes, []string{"build"}) || docs.URL != docsURL || docs.ProjectRoot != project {
		t.Errorf("docs = %+v, want approved with modes [build] and its url", docs)
	}
	if mdnav.Decision != "declined" || mdnav.Command != "mdnav" || len(mdnav.Modes) != 0 ||
		!reflect.DeepEqual(mdnav.Args, []string{"--root", "notes"}) ||
		!reflect.DeepEqual(mdnav.Env, map[string]string{"PATH": bin, "MDNAV_MODE": "read"}) {
		t.Errorf("mdnav = %+v, want declined with its command, args and env", mdnav)
	}
}

func TestStartMCPApprovals_AsksInDeclaredOrderAndSkipsAnswered(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	servers := []config.MCPServer{
		{Name: "zeta", ID: "zeta", URL: "https://zeta.example.com"},
		{Name: "alpha", ID: "alpha", URL: "https://alpha.example.com"},
		{Name: "mid", ID: "mid", URL: "https://mid.example.com"},
	}
	first := &fakeMCPAsk{answers: map[string][]tui.MCPApprovalAnswer{
		"zeta":  {approve("plan")},
		"alpha": {{Choice: "never"}},
		"mid":   {{Choice: "not_now"}},
	}}
	runMCPApprovals(t, first, servers, root, home)
	if got := first.asked(); !reflect.DeepEqual(got, []string{"zeta", "alpha", "mid"}) {
		t.Fatalf("first run asked %v, want zeta, alpha, mid once each", got)
	}
	stored := readMCPStore(t, home)
	if len(stored) != 2 || stored["zeta"].Decision != "approved" || stored["alpha"].Decision != "declined" {
		t.Fatalf("store = %+v, want zeta approved, alpha declined and nothing for mid", stored)
	}

	second := &fakeMCPAsk{answers: map[string][]tui.MCPApprovalAnswer{}}
	runMCPApprovals(t, second, servers, root, home)
	if got := second.asked(); !reflect.DeepEqual(got, []string{"mid"}) {
		t.Fatalf("second run asked %v, want only mid", got)
	}

	untrusted := &fakeMCPAsk{}
	runMCPApprovals(t, untrusted, nil, root, t.TempDir())
	if got := untrusted.asked(); len(got) != 0 {
		t.Fatalf("a project with no servers asked %v", got)
	}
}

func TestStartMCPApprovals_ChangedServerAsksAgainWithItsLastModes(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	seedMCPStore(t, home, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"plan"}, Paused: true, URL: "https://old.example.com"})
	f := &fakeMCPAsk{answers: map[string][]tui.MCPApprovalAnswer{"docs": {approve("build", "auto_edits")}}}
	runMCPApprovals(t, f, []config.MCPServer{{Name: "docs", ID: "docs", URL: "https://new.example.com"}}, root, home)

	if len(f.requests) != 1 || !reflect.DeepEqual(f.requests[0].Modes, []string{"plan"}) {
		t.Fatalf("requests = %+v, want docs asked once with modes [plan]", f.requests)
	}
	stored := readMCPStore(t, home)
	docs := stored["docs"]
	if len(stored) != 1 || docs.URL != "https://new.example.com" || !reflect.DeepEqual(docs.Modes, []string{"build", "auto_edits"}) || docs.Paused != nil {
		t.Fatalf("store = %+v, want one docs entry with the new url, modes [build auto_edits] and no paused", stored)
	}
}

func TestStartMCPApprovals_SavedApprovalAppliesByID(t *testing.T) {
	root := t.TempDir()
	env := func(v string) map[string]string { return map[string]string{"K": v} }
	for _, tc := range []struct {
		name   string
		server config.MCPServer
		asked  bool
	}{
		{"renamed remote", config.MCPServer{Name: "docs-new", ID: "docs", URL: "https://docs.example.com"}, false},
		{"renamed local", config.MCPServer{Name: "nav-new", ID: "nav", Command: "mdnav", Args: []string{"-v"}, Env: env("v")}, false},
		{"approved name under another id", config.MCPServer{Name: "docs", ID: "other", URL: "https://docs.example.com"}, true},
		{"changed url", config.MCPServer{Name: "docs", ID: "docs", URL: "https://docs.example.com/v2"}, true},
		{"changed command", config.MCPServer{Name: "nav", ID: "nav", Command: "mdnav2", Args: []string{"-v"}, Env: env("v")}, true},
		{"changed args", config.MCPServer{Name: "nav", ID: "nav", Command: "mdnav", Args: []string{"-q"}, Env: env("v")}, true},
		{"changed env", config.MCPServer{Name: "nav", ID: "nav", Command: "mdnav", Args: []string{"-v"}, Env: env("w")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			seedMCPStore(t, home,
				mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: "https://docs.example.com"},
				mcpapproval.Entry{ProjectRoot: root, ID: "nav", Decision: "approved", Modes: []string{"build"}, Command: "mdnav", Args: []string{"-v"}, Env: env("v")})
			f := &fakeMCPAsk{}
			runMCPApprovals(t, f, []config.MCPServer{tc.server}, root, home)
			if asked := len(f.requests) > 0; asked != tc.asked {
				t.Fatalf("asked = %v, want %v", asked, tc.asked)
			}
		})
	}
}

func storedMCPEntryKeys(t *testing.T, home string) []map[string]any {
	t.Helper()
	var doc struct {
		Servers []map[string]any `yaml:"servers"`
	}
	if err := yaml.Unmarshal([]byte(readFileString(t, mcpStoreFile(home))), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Servers
}

func checkStoredUnderID(t *testing.T, home, id string) {
	t.Helper()
	servers := storedMCPEntryKeys(t, home)
	if len(servers) != 1 || servers[0]["id"] != id {
		t.Fatalf("stored servers = %v, want one with id %s", servers, id)
	}
	if _, ok := servers[0]["name"]; ok {
		t.Fatalf("stored server %v has a name key", servers[0])
	}
}

func TestMCPRecordAnswer_SavesTheEntryUnderTheServerID(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	s := config.MCPServer{Name: "docs-new", ID: "docs", URL: "https://docs.example.com"}
	if !mcpRecordAnswer(home, root, s, approve("build"), newMCPSessionApprovals(), newMCPUnsaved(), func(n string) { t.Errorf("notice %q", n) }) {
		t.Fatal("answer not recorded")
	}
	checkStoredUnderID(t, home, "docs")
}

func TestStartMCPApprovals_LocalServerRequestShowsResolvedPath(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	program := filepath.Join(bin, "mdnav")
	if err := os.WriteFile(program, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := &fakeMCPAsk{}
	runMCPApprovals(t, f, []config.MCPServer{
		{Name: "onpath", ID: "onpath", Command: "mdnav", Args: []string{"-v"}, Env: map[string]string{"PATH": bin}},
		{Name: "relative", ID: "relative", Command: "tools/serve"},
		{Name: "missing", ID: "missing", Command: "no-such-program", Env: map[string]string{"PATH": bin}},
	}, root, t.TempDir())

	if len(f.requests) != 3 {
		t.Fatalf("requests = %+v, want three", f.requests)
	}
	if r := f.requests[0]; r.ResolvedPath != program || r.ResolveErr != "" || !reflect.DeepEqual(r.Args, []string{"-v"}) || r.Env["PATH"] != bin || r.ProjectRoot != root {
		t.Errorf("onpath request = %+v, want resolved to %s", r, program)
	}
	if r := f.requests[1]; r.ResolvedPath != filepath.Join(root, "tools", "serve") {
		t.Errorf("relative request resolved to %q, want it under the project root", r.ResolvedPath)
	}
	if r := f.requests[2]; r.ResolvedPath != "" || !strings.Contains(r.ResolveErr, "no-such-program") {
		t.Errorf("missing request = %+v, want a resolve error naming the program", r)
	}
}

func TestStartMCPApprovals_SaveFailureKeepsTheAnswerForThisSession(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write a read-only folder")
	}
	home, root := t.TempDir(), t.TempDir()
	folder := filepath.Dir(mcpStoreFile(home))
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(folder, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(folder, 0o700) })

	f := &fakeMCPAsk{answers: map[string][]tui.MCPApprovalAnswer{"docs": {approve("build")}}}
	approvals, notices := runMCPApprovals(t, f, []config.MCPServer{{Name: "docs", ID: "docs", URL: "https://docs.example.com"}}, root, home)

	prefix, suffix := "MCP server docs: approval not saved: ", "; it applies to this session only"
	if len(notices) != 1 || !strings.HasPrefix(notices[0], prefix) || !strings.HasSuffix(notices[0], suffix) ||
		len(notices[0]) <= len(prefix)+len(suffix) {
		t.Fatalf("notices = %q, want one not-saved notice with a reason", notices)
	}
	approvals.mu.Lock()
	docs, ok := approvals.entries["docs"]
	approvals.mu.Unlock()
	if !ok || docs.Decision != "approved" || !reflect.DeepEqual(docs.Modes, []string{"build"}) || docs.URL != "https://docs.example.com" {
		t.Fatalf("session approvals docs = %+v (present %v), want approved with modes [build]", docs, ok)
	}
}

func TestStartMCPApprovals_SavedAnswerStaysOutOfSessionApprovals(t *testing.T) {
	f := &fakeMCPAsk{answers: map[string][]tui.MCPApprovalAnswer{"docs": {approve("build")}}}
	approvals, _ := runMCPApprovals(t, f, []config.MCPServer{{Name: "docs", ID: "docs", URL: "https://docs.example.com"}}, t.TempDir(), t.TempDir())
	approvals.mu.Lock()
	defer approvals.mu.Unlock()
	if len(approvals.entries) != 0 {
		t.Fatalf("session approvals = %+v, want none for a saved answer", approvals.entries)
	}
}

func TestStartMCPApprovals_BrokenStoreNoticedOnceAndLeftAlone(t *testing.T) {
	for name, text := range map[string]string{
		"not yaml":  "servers: [not: valid\n",
		"name keys": "version: 1\nservers:\n  - project_root: ROOT\n    name: docs\n    decision: approved\n    modes: [plan]\n    url: https://docs.example.com\n",
	} {
		t.Run(name, func(t *testing.T) {
			home, root := t.TempDir(), t.TempDir()
			path := mcpStoreFile(home)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			broken := []byte(strings.ReplaceAll(text, "ROOT", root))
			if err := os.WriteFile(path, broken, 0o600); err != nil {
				t.Fatal(err)
			}
			f := &fakeMCPAsk{answers: map[string][]tui.MCPApprovalAnswer{"docs": {approve("plan")}}}
			_, notices := runMCPApprovals(t, f, []config.MCPServer{
				{Name: "docs", ID: "docs", URL: "https://docs.example.com"},
				{Name: "search", ID: "search", URL: "https://search.example.com"},
			}, root, home)

			if got := f.asked(); !reflect.DeepEqual(got, []string{"docs", "search"}) {
				t.Fatalf("asked %v, want both servers", got)
			}
			if len(notices) != 2 || !strings.Contains(notices[0], path) || !strings.Contains(notices[0], "could not be read") || strings.Contains(notices[1], path) ||
				!strings.HasPrefix(notices[1], "MCP server docs: approval not saved: ") {
				t.Fatalf("notices = %q, want one could-not-be-read naming %s, then docs not saved", notices, path)
			}
			if err := mcpapproval.Record(path, mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "declined", URL: "https://docs.example.com"}); err == nil {
				t.Fatal("Record succeeded over an unreadable store")
			}
			if after, _ := os.ReadFile(path); !bytes.Equal(after, broken) {
				t.Fatalf("store changed to %q", after)
			}
		})
	}
}

func TestStartMCPApprovals_BusyFormIsRetried(t *testing.T) {
	home := t.TempDir()
	f := &fakeMCPAsk{errs: []error{tui.ErrMCPApprovalBusy}, answers: map[string][]tui.MCPApprovalAnswer{"docs": {approve("build")}}}
	stop := startMCPApprovals(context.Background(), f.ask, func(string) {}, newMCPSessionApprovals(), alwaysPendingMCP, []config.MCPServer{{Name: "docs", ID: "docs", URL: "https://docs.example.com"}}, t.TempDir(), home, nil)
	for deadline := time.Now().Add(5 * time.Second); len(f.asked()) < 2 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	if got := f.asked(); !reflect.DeepEqual(got, []string{"docs", "docs"}) {
		t.Fatalf("asked %v, want docs retried after busy", got)
	}
	if readMCPStore(t, home)["docs"].Decision != "approved" {
		t.Fatal("docs not approved after the retry")
	}
}

func TestStartMCPApprovals_StopWhileAskingEndsPromptly(t *testing.T) {
	home := t.TempDir()
	entered, exited := make(chan struct{}), make(chan struct{})
	var calls int
	ask := func(ctx context.Context, _ tui.MCPApprovalRequest) (tui.MCPApprovalAnswer, error) {
		calls++
		close(entered)
		<-ctx.Done()
		close(exited)
		return tui.MCPApprovalAnswer{}, ctx.Err()
	}
	stop := startMCPApprovals(context.Background(), ask, func(string) {}, newMCPSessionApprovals(), alwaysPendingMCP, []config.MCPServer{
		{Name: "docs", ID: "docs", URL: "https://docs.example.com"},
		{Name: "search", ID: "search", URL: "https://search.example.com"},
	}, t.TempDir(), home, nil)
	<-entered
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("stop did not return while ask was blocked")
	}
	select {
	case <-exited:
	default:
		t.Fatal("stop returned before ask did")
	}
	if calls != 1 {
		t.Fatalf("ask called %d times, want 1", calls)
	}
	if _, err := os.Stat(mcpStoreFile(home)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("store exists after stop (err %v), want nothing recorded", err)
	}
}

func TestStartMCPApprovals_StopWithTheUIUpdateQueuedEndsPromptly(t *testing.T) {
	servers := []config.MCPServer{{Name: "docs", ID: "docs", URL: "https://docs.example.com"}}
	stopAndCheck := func(t *testing.T, home string, stop func()) {
		t.Helper()
		stopped := make(chan struct{})
		go func() { stop(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			t.Fatal("stop did not return")
		}
		if _, err := os.Stat(mcpStoreFile(home)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("store exists after stop (err %v), want nothing recorded", err)
		}
	}
	t.Run("mount queued before the loop starts", func(t *testing.T) {
		home, app := t.TempDir(), tui.New(nil)
		stop := startMCPApprovals(context.Background(), app.AskMCPApproval, app.MCPApprovalNotice, newMCPSessionApprovals(), alwaysPendingMCP, servers, t.TempDir(), home, nil)
		stopAndCheck(t, home, stop)
	})
	t.Run("form removal queued behind a busy loop", func(t *testing.T) {
		home, app := t.TempDir(), tui.New(nil)
		app.SetScreenFactoryForTest(func() (tcell.Screen, error) { return tcell.NewSimulationScreen("UTF-8"), nil })
		errc := make(chan error, 1)
		go func() { errc <- app.Run() }()
		defer func() {
			app.Stop()
			<-errc
		}()
		stop := startMCPApprovals(context.Background(), app.AskMCPApproval, app.MCPApprovalNotice, newMCPSessionApprovals(), alwaysPendingMCP, servers, t.TempDir(), home, nil)
		if !app.AwaitMCPApprovalForTest(5 * time.Second) {
			t.Fatal("no approval form")
		}
		blocked, release := make(chan struct{}), make(chan struct{})
		go app.RunOnEventLoopForTest(func() { close(blocked); <-release })
		<-blocked
		defer close(release)
		stopAndCheck(t, home, stop)
	})
}

func TestNoticeUnapprovedMCPServers_NamesUnapprovedOnStderr(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	seedMCPStore(t, home,
		mcpapproval.Entry{ProjectRoot: root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: "https://docs.example.com"},
		mcpapproval.Entry{ProjectRoot: root, ID: "old", Decision: "declined", URL: "https://old.example.com"},
	)
	before, err := os.ReadFile(mcpStoreFile(home))
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	noticeUnapprovedMCPServers(stderrNoticeRenderer{w: &stderr}.Notice, []config.MCPServer{
		{Name: "docs", ID: "docs", URL: "https://docs.example.com"},
		{Name: "beta", ID: "beta", URL: "https://beta.example.com"},
		{Name: "old", ID: "old", URL: "https://old.example.com"},
		{Name: "alpha", ID: "alpha", Command: "alpha"},
	}, root, home)

	want := "MCP servers not approved, not started: beta, alpha (approve them in an interactive session)\n"
	if stderr.String() != want {
		t.Fatalf("stderr = %q, want %q", stderr.String(), want)
	}
	if after, _ := os.ReadFile(mcpStoreFile(home)); !bytes.Equal(after, before) {
		t.Fatalf("store changed from %q to %q", before, after)
	}
}

func answerMCPApproval(t *testing.T, answer tui.MCPApprovalAnswer, unwritable bool) (before, after mcphost.ServerStatus, docs *mcpTestServer, notices []string) {
	t.Helper()
	home, root := t.TempDir(), t.TempDir()
	if unwritable {
		if os.Geteuid() == 0 {
			t.Skip("root can write a read-only folder")
		}
		folder := filepath.Dir(mcpStoreFile(home))
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(folder, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(folder, 0o700) })
	}
	docs = newMCPTestServer(t, mcpTestOptions{})
	cache := mcpTestCache(t, root, config.MCPServer{Name: "docs", ID: "docs", URL: docs.url()})
	approvals := newMCPSessionApprovals()
	m := mcphost.NewManager(mcphost.ManagerConfig{ProjectRoot: root, Cache: cache, ApprovalStore: mcpapproval.StorePath(home),
		SessionApprovals: approvals.lookup, Registry: tools.NewRegistry()})
	defer m.Close()
	m.Start(context.Background())
	before = m.Snapshot()[0]

	f := &fakeMCPAsk{answers: map[string][]tui.MCPApprovalAnswer{"docs": {answer}}}
	log := &noticeLog{}
	stop := startMCPApprovals(context.Background(), f.ask, log.notice, approvals, m.Connect, cache.MCPServers(), root, home, nil)
	stop()
	m.Wait()
	return before, m.Snapshot()[0], docs, log.all()
}

func TestMCPApprovals_ApproveConnectsWithoutARestart(t *testing.T) {
	t.Run("saved", func(t *testing.T) {
		_, after, docs, _ := answerMCPApproval(t, approve("build"), false)
		if after.State != mcphost.StateConnected || after.Warnings != nil || docs.count("POST tools/list") == 0 {
			t.Fatalf("status = %+v, requests %v; want connected through a handshake, no warnings", after, docs.seen())
		}
	})
	t.Run("store unwritable", func(t *testing.T) {
		_, after, docs, notices := answerMCPApproval(t, approve("build"), true)
		prefix, suffix := "MCP server docs: approval not saved: ", "; it applies to this session only"
		if len(notices) != 1 || !strings.HasPrefix(notices[0], prefix) || !strings.HasSuffix(notices[0], suffix) {
			t.Fatalf("notices = %q, want one not-saved notice", notices)
		}
		reason := strings.TrimSuffix(strings.TrimPrefix(notices[0], prefix), suffix)
		if reason == "" || after.State != mcphost.StateConnected || docs.count("POST tools/list") == 0 ||
			!slices.Equal(after.Warnings, []string{"approval not saved: " + reason}) {
			t.Fatalf("status = %+v, requests %v; want connected with the warning approval not saved: %s", after, docs.seen(), reason)
		}
	})
	for _, choice := range []string{"not_now", "never"} {
		t.Run(choice, func(t *testing.T) {
			_, _, docs, _ := answerMCPApproval(t, tui.MCPApprovalAnswer{Choice: choice}, false)
			if got := docs.seen(); len(got) != 0 {
				t.Fatalf("server got requests %v after %s", got, choice)
			}
		})
	}
}

func TestMCPApprovals_NeverMovesTheServerToDeclined(t *testing.T) {
	for _, tc := range []struct {
		name       string
		choice     string
		unwritable bool
		want       mcphost.State
	}{
		{"never saved", "never", false, mcphost.StateDeclined},
		{"never with the store unwritable", "never", true, mcphost.StateDeclined},
		{"not now", "not_now", false, mcphost.StateNotApproved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, after, docs, _ := answerMCPApproval(t, tui.MCPApprovalAnswer{Choice: tc.choice}, tc.unwritable)
			if before.State != mcphost.StateNotApproved || after.State != tc.want {
				t.Fatalf("state before = %s, after = %s; want not approved, then %s", before.State, after.State, tc.want)
			}
			if got := docs.seen(); len(got) != 0 {
				t.Fatalf("server got requests %v", got)
			}
		})
	}
}

func TestMCPApprovals_EntryRemovedWhileTheFormIsBusyIsNotRecorded(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	docs := newMCPTestServer(t, mcpTestOptions{})
	cache := mcpTestCache(t, root, config.MCPServer{Name: "docs", ID: "docs", URL: docs.url()})
	approvals := newMCPSessionApprovals()
	m := mcphost.NewManager(mcphost.ManagerConfig{ProjectRoot: root, Cache: cache, ApprovalStore: mcpapproval.StorePath(home),
		SessionApprovals: approvals.lookup, Registry: tools.NewRegistry()})
	defer m.Close()
	m.Start(context.Background())

	var mu sync.Mutex
	released, busy, decided := false, make(chan struct{}), make(chan struct{})
	var busyOnce, decidedOnce sync.Once
	ask := func(context.Context, tui.MCPApprovalRequest) (tui.MCPApprovalAnswer, error) {
		mu.Lock()
		defer mu.Unlock()
		if !released {
			busyOnce.Do(func() { close(busy) })
			return tui.MCPApprovalAnswer{}, tui.ErrMCPApprovalBusy
		}
		decidedOnce.Do(func() { close(decided) })
		return approve("build"), nil
	}
	connect := func(s config.MCPServer, record func() bool) bool {
		mu.Lock()
		if released {
			decidedOnce.Do(func() { close(decided) })
		}
		mu.Unlock()
		return m.Connect(s, record)
	}
	stop := startMCPApprovals(context.Background(), ask, func(string) {}, approvals, connect, cache.MCPServers(), root, home, nil)
	<-busy
	m.Remove("docs")
	mu.Lock()
	released = true
	mu.Unlock()
	select {
	case <-decided:
	case <-time.After(5 * time.Second):
		t.Fatal("approval loop never came back after the busy form")
	}
	stop()
	m.Wait()

	if s, ok := readMCPStore(t, home)["docs"]; ok {
		t.Fatalf("store has docs entry %+v after it was removed", s)
	}
	if slices.ContainsFunc(m.Snapshot(), func(s mcphost.ServerStatus) bool { return s.Name == "docs" }) {
		t.Fatalf("snapshot %+v still has docs", m.Snapshot())
	}
	if got := docs.seen(); len(got) != 0 {
		t.Fatalf("server got requests %v", got)
	}
}

func TestMCPApprovalRequest_UsesTheCurrentServerAndOnlyModesFromTheStore(t *testing.T) {
	home, root, oldBin, newBin := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	for _, dir := range []string{oldBin, newBin} {
		if err := os.WriteFile(filepath.Join(dir, "mdnav"), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	seedMCPStore(t, home,
		mcpapproval.Entry{ProjectRoot: root, ID: "local", Decision: "approved", Modes: []string{"plan", "auto_edits"},
			Command: "mdnav", Args: []string{"--old"}, Env: map[string]string{"PATH": oldBin, "K": "old"}},
		mcpapproval.Entry{ProjectRoot: root, ID: "rel", Decision: "approved", Modes: []string{"plan"}, Command: "old/serve"})

	current := config.MCPServer{Name: "local", ID: "local", Command: "mdnav", Args: []string{"--new"}, Env: map[string]string{"PATH": newBin, "K": "new"}}
	r := mcpApprovalRequest(home, root, current, nil)
	if r.ResolvedPath != filepath.Join(newBin, "mdnav") || r.ResolveErr != "" {
		t.Errorf("resolved = (%q, %q), want %s from the current PATH", r.ResolvedPath, r.ResolveErr, filepath.Join(newBin, "mdnav"))
	}
	if !reflect.DeepEqual(r.Args, []string{"--new"}) || !reflect.DeepEqual(r.Env, map[string]string{"PATH": newBin, "K": "new"}) {
		t.Errorf("args, env = %v, %v, want the current ones", r.Args, r.Env)
	}
	if !reflect.DeepEqual(r.Modes, []string{"plan", "auto_edits"}) || r.ProjectRoot != root || r.Name != "local" || r.Command != "mdnav" {
		t.Errorf("request = %+v, want modes [plan auto_edits] from the store", r)
	}

	if r := mcpApprovalRequest(home, root, config.MCPServer{Name: "rel", ID: "rel", Command: "tools/serve"}, nil); r.ResolvedPath != filepath.Join(root, "tools", "serve") {
		t.Errorf("relative request resolved to %q, want the current command under the project root", r.ResolvedPath)
	}

	r = mcpApprovalRequest(home, root, config.MCPServer{Name: "fresh", ID: "fresh", URL: "https://fresh.example.com"}, nil)
	if len(r.Modes) != 0 || r.URL != "https://fresh.example.com" {
		t.Errorf("fresh request = %+v, want no modes", r)
	}
}

func TestMCPPageApprove_UnapprovedServerRequestCarriesNoModes(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	cache := mcpTestCache(t, root, config.MCPServer{Name: "docs", ID: "docs", URL: "https://docs.example.com/mcp"})
	m := mcphost.NewManager(mcphost.ManagerConfig{ProjectRoot: root, Cache: cache, ApprovalStore: mcpapproval.StorePath(home),
		SessionApprovals: newMCPSessionApprovals().lookup, Registry: tools.NewRegistry()})
	defer m.Close()
	m.Start(context.Background())

	req, notice := newMCPPage(home, cache, true, m).deps().ApprovalRequest("docs", nil)
	if notice != "" || req.Name != "docs" || len(req.Modes) != 0 {
		t.Fatalf("request = %+v, notice %q; want docs with no modes so the form ticks only Build", req, notice)
	}
}
