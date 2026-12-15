package bootstrap

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/mcphost"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/tools"
	"codemeld.dev/codemeld/internal/tui"
)

type mcpAddFixture struct {
	home, root    string
	shared, local string
	store         string
	manager       *mcphost.Manager
	page          mcpPage
}

func newMCPAddFixture(t *testing.T, trusted bool) *mcpAddFixture {
	t.Helper()
	home, root := t.TempDir(), t.TempDir()
	m := mcphost.NewManager(mcphost.ManagerConfig{ProjectRoot: root, Cache: mcpTestCache(t, root),
		ApprovalStore: mcpapproval.StorePath(home), Registry: tools.NewRegistry()})
	t.Cleanup(m.Close)
	m.Start(context.Background())
	return &mcpAddFixture{
		home: home, root: root, manager: m,
		shared: filepath.Join(root, ".codemeld", "settings.yaml"), local: filepath.Join(root, ".codemeld", "settings.local.yaml"),
		store: filepath.Join(home, ".codemeld", "global", "approved-mcp-servers.yaml"),
		page:  newMCPPage(home, mcpTestCache(t, root), trusted, m),
	}
}

func (f *mcpAddFixture) write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readMCPServers(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Servers []map[string]any `yaml:"mcp_servers"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	return raw.Servers
}

func (f *mcpAddFixture) row(name string) (mcphost.ServerStatus, bool) {
	for _, s := range f.manager.Snapshot() {
		if s.Name == name {
			return s, true
		}
	}
	return mcphost.ServerStatus{}, false
}

func (f *mcpAddFixture) approval(t *testing.T, name, url, command string, args []string, env map[string]string) (mcpapproval.Entry, bool) {
	t.Helper()
	e, found, notice, err := mcpapproval.Lookup(f.store, mcpapproval.Entry{ProjectRoot: f.root, ID: name, URL: url, Command: command, Args: args, Env: env})
	if err != nil || notice != "" {
		t.Fatalf("Lookup: %v %s", err, notice)
	}
	return e, found
}

func TestMCPAdd_RemoteServerCreatesSettingsApprovesAndConnects(t *testing.T) {
	f := newMCPAddFixture(t, true)
	docs := newMCPTestServer(t, mcpTestOptions{})
	notice := f.page.add(tui.MCPServerDraft{Name: "docs", URL: docs.url(), Modes: []string{"plan", "build"}})

	want := "docs added to " + f.shared + " and approved\ncreated " + permissions.BoundPromptFact(f.shared)
	if !strings.HasPrefix(notice, want) {
		t.Fatalf("notice = %q, want prefix %q", notice, want)
	}
	if got, want := readMCPServers(t, f.shared), []map[string]any{{"name": "docs", "id": "docs", "url": docs.url()}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("mcp_servers = %v, want %v", got, want)
	}
	data, _ := os.ReadFile(f.shared)
	if _, cat, err := config.ValidateProjectSettingsBytes(data, f.shared); cat != config.LoadOK {
		t.Fatalf("written file fails validation: %v", err)
	}
	if e, found := f.approval(t, "docs", docs.url(), "", nil, nil); !found || e.Decision != "approved" || !reflect.DeepEqual(e.Modes, []string{"plan", "build"}) {
		t.Fatalf("approval = %+v found=%v, want approved with plan, build", e, found)
	}
	f.manager.Wait()
	if s, ok := f.row("docs"); !ok || s.State != "connected" || s.Source != "settings.yaml" {
		t.Fatalf("Snapshot row = %+v ok=%v, want docs connected from settings.yaml", s, ok)
	}
}

func TestMCPAdd_LocalServerWritesAsTyped(t *testing.T) {
	f := newMCPAddFixture(t, true)
	notice := f.page.add(tui.MCPServerDraft{Local: true, Name: "git", Command: "git-mcp", Args: []string{"--stdio", " two words"},
		EnvLines: []string{"A=b=c", "EMPTY="}, Modes: []string{"build"}})

	if want := "git added to " + f.local + " and approved\ncreated " + f.local + " and its lock file " + f.local + ".lock"; !strings.HasPrefix(notice, want) {
		t.Fatalf("notice = %q, want prefix %q", notice, want)
	}
	want := []map[string]any{{"name": "git", "id": "git", "command": "git-mcp", "args": []any{"--stdio", " two words"}, "env": map[string]any{"A": "b=c", "EMPTY": ""}}}
	if got := readMCPServers(t, f.local); !reflect.DeepEqual(got, want) {
		t.Fatalf("mcp_servers = %v, want %v", got, want)
	}
	if e, found := f.approval(t, "git", "", "git-mcp", []string{"--stdio", " two words"}, map[string]string{"A": "b=c", "EMPTY": ""}); !found || e.Decision != "approved" {
		t.Fatalf("approval = %+v found=%v", e, found)
	}
	f.manager.Wait()
	if s, ok := f.row("git"); !ok || s.State != "failed" || s.Source != "settings.local.yaml" {
		t.Fatalf("Snapshot row = %+v ok=%v, want the Manager's local-server failure", s, ok)
	}
}

func TestMCPAdd_SettingsWriteFailureStopsThere(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	f := newMCPAddFixture(t, true)
	docs := newMCPTestServer(t, mcpTestOptions{})
	dir := filepath.Dir(f.shared)
	if err := os.Mkdir(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	notice := f.page.add(tui.MCPServerDraft{Name: "docs", URL: docs.url(), Modes: []string{"build"}})
	if want := "couldn't write " + f.shared + ": lock_acquire_error; nothing else was written"; notice != want {
		t.Fatalf("notice = %q, want %q", notice, want)
	}
	if _, err := os.Stat(f.store); !os.IsNotExist(err) {
		t.Fatalf("approval store exists after a failed settings write: %v", err)
	}
	if _, ok := f.row("docs"); ok {
		t.Fatal("Snapshot lists a server whose settings write failed")
	}
	f.manager.Wait()
	if got := docs.seen(); len(got) != 0 {
		t.Fatalf("server got requests %v", got)
	}
}

func TestMCPAdd_ApprovalWriteFailureKeepsTheEntry(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	f := newMCPAddFixture(t, true)
	docs := newMCPTestServer(t, mcpTestOptions{})
	dir := filepath.Dir(f.store)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	notice := f.page.add(tui.MCPServerDraft{Name: "docs", URL: docs.url(), Modes: []string{"build"}})
	if want := "docs was added to " + f.shared + ", but the approval was not saved to " + f.store + ": "; !strings.HasPrefix(notice, want) ||
		!strings.Contains(notice, "; it is asked about at the next session start") {
		t.Fatalf("notice = %q, want prefix %q", notice, want)
	}
	if got := readMCPServers(t, f.shared); len(got) != 1 || got[0]["name"] != "docs" {
		t.Fatalf("settings entry = %v, want docs kept on disk", got)
	}
	if s, ok := f.row("docs"); !ok || s.State != "not approved" {
		t.Fatalf("Snapshot row = %+v ok=%v, want not approved", s, ok)
	}
	f.manager.Wait()
	if got := docs.seen(); len(got) != 0 {
		t.Fatalf("server got requests %v", got)
	}
}

func TestMCPAdd_RefusalsWriteNothing(t *testing.T) {
	const okURL = "https://mcp.example.com/mcp"
	modes := []string{"build"}
	const (
		schemeRule = "URL: must start with https:// (http:// is accepted only for localhost, 127.0.0.1 and [::1])"
		noSource   = "Enter a URL or a program to start."
		nulLine    = "environment line 1 contains a NUL character; names and values cannot hold one"
	)
	type tc struct {
		name    string
		draft   tui.MCPServerDraft
		untrust bool
		want    string
	}
	cases := []tc{
		{"declared in settings.yaml, adding locally", tui.MCPServerDraft{Local: true, Name: "shared-one", URL: okURL, Modes: modes}, false, "`shared-one` is already declared in SHARED"},
		{"declared in settings.local.yaml, adding shared", tui.MCPServerDraft{Name: "local-one", URL: okURL, Modes: modes}, false, "`local-one` is already declared in LOCAL"},
		{"id in settings.yaml, adding locally", tui.MCPServerDraft{Local: true, Name: "shared-id", URL: okURL, Modes: modes}, false, "`shared-id` is already the id of `shared-two` in SHARED"},
		{"id in settings.local.yaml, adding shared", tui.MCPServerDraft{Name: "local-id", URL: okURL, Modes: modes}, false, "`local-id` is already the id of `local-two` in LOCAL"},
		{"empty command", tui.MCPServerDraft{Name: "srv", Modes: modes}, false, noSource},
		{"all-space command", tui.MCPServerDraft{Name: "srv", Command: "   ", Modes: modes}, false, noSource},
		{"all-space url", tui.MCPServerDraft{Name: "srv", URL: " \t ", Modes: modes}, false, noSource},
		{"env without =", tui.MCPServerDraft{Name: "srv", Command: "srv", EnvLines: []string{"NOEQUALS"}, Modes: modes}, false, "environment line 1 has no ="},
		{"env without a name", tui.MCPServerDraft{Name: "srv", Command: "srv", EnvLines: []string{"=value"}, Modes: modes}, false, "environment line 1 has no name before ="},
		{"env name twice", tui.MCPServerDraft{Name: "srv", Command: "srv", EnvLines: []string{"A=1", "A=1"}, Modes: modes}, false, "environment variable A is given twice"},
		{"env NUL in name", tui.MCPServerDraft{Name: "srv", Command: "srv", EnvLines: []string{"A\x00B=1"}, Modes: modes}, false, nulLine},
		{"env NUL in value", tui.MCPServerDraft{Name: "srv", Command: "srv", EnvLines: []string{"A=1\x002"}, Modes: modes}, false, nulLine},
		{"url with args", tui.MCPServerDraft{Name: "srv", URL: okURL, Args: []string{"a"}, Modes: modes}, false, "This server entry cannot be saved: a remote server takes only a URL; a local one takes a program with optional arguments and environment."},
		{"url port out of range", tui.MCPServerDraft{Name: "srv", URL: "https://example.com:70000/mcp", Modes: modes}, false, "URL: port must be a whole number from 1 to 65535"},
		{"url with credentials", tui.MCPServerDraft{Name: "srv", URL: "https://user:pw@example.com/mcp", Modes: modes}, false, "URL: must not contain a user name or password"},
		{"untrusted", tui.MCPServerDraft{Name: "srv", URL: okURL, Modes: modes}, true, "project settings are not loaded; nothing written"},
	}
	badNames := []string{"Docs", "-docs", "docs_1", strings.Repeat("a", 25), "dócs", "docs\n", ""}
	for _, name := range badNames {
		cases = append(cases, tc{"name " + name, tui.MCPServerDraft{Name: name, URL: okURL, Modes: modes}, false, "This name is not allowed. Use lowercase letters, digits and dashes, up to 24 characters, starting with a letter or digit."})
	}
	for _, cmd := range []string{"/opt/mcp/server ", " /opt/mcp/server", "/opt/mcp/server\t", "/opt/mcp/server\u00a0"} {
		cases = append(cases, tc{"program " + strconv.Quote(cmd), tui.MCPServerDraft{Name: "srv", Command: cmd, Args: []string{"a"}, Modes: modes}, false, "The program starts or ends with a space; remove it."})
	}
	for _, u := range []string{" " + okURL, okURL + " ", okURL + "\t"} {
		cases = append(cases, tc{"url " + strconv.Quote(u), tui.MCPServerDraft{Name: "srv", URL: u, Modes: modes}, false, "The URL starts or ends with a space; remove it."})
	}
	for _, u := range []string{"http://example.com/mcp", "http://localhost.evil.com/mcp", "http://127.0.0.2/mcp", "ftp://example.com/mcp", "https:///mcp", "example.com/mcp"} {
		cases = append(cases, tc{"url " + u, tui.MCPServerDraft{Name: "srv", URL: u, Modes: modes}, false, schemeRule})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newMCPAddFixture(t, !c.untrust)
			f.write(t, f.shared, "mcp_servers:\n  - name: shared-one\n    id: shared-one\n    url: https://shared.example.com/mcp\n  - {name: shared-two, id: shared-id, command: two}\n")
			f.write(t, f.local, "mcp_servers:\n  - name: local-one\n    id: local-one\n    url: https://local.example.com/mcp\n  - {name: local-two, id: local-id, command: two}\n")
			seedMCPStore(t, f.home, mcpapproval.Entry{ProjectRoot: f.root, ID: "shared-one", Decision: "approved", Modes: modes, URL: "https://shared.example.com/mcp"})
			before := make([][]byte, 3)
			for i, p := range []string{f.shared, f.local, f.store} {
				before[i], _ = os.ReadFile(p)
			}
			problem := f.page.check(c.draft, true)
			if problem == "" {
				t.Fatal("check accepted the draft")
			}
			notice := f.page.add(c.draft)
			if strings.Contains(notice, "added") {
				t.Fatalf("add accepted the draft: %q", notice)
			}
			if want := strings.NewReplacer("SHARED", f.shared, "LOCAL", f.local).Replace(c.want); problem != want || notice != want {
				t.Fatalf("check = %q, add = %q, want both %q", problem, notice, want)
			}
			for _, raw := range []string{"schema validation failed", "jsonschema"} {
				if strings.Contains(problem, raw) {
					t.Fatalf("check = %q, contains %q", problem, raw)
				}
			}
			if !strings.Contains(c.want, "is already ") && strings.Contains(problem, f.root) {
				t.Fatalf("check = %q, names the settings file", problem)
			}
			for i, p := range []string{f.shared, f.local, f.store} {
				if after, _ := os.ReadFile(p); string(after) != string(before[i]) {
					t.Fatalf("%s changed:\n%s", p, after)
				}
			}
			if _, ok := f.row(c.draft.Name); ok {
				t.Fatal("refused server reached the Manager")
			}
		})
	}

	f := newMCPAddFixture(t, true)
	for _, name := range badNames {
		if problem := f.page.check(tui.MCPServerDraft{Name: name, URL: okURL}, false); problem != "" {
			t.Errorf("check(%q, false) = %q, want the name skipped", name, problem)
		}
	}
	if problem := f.page.check(tui.MCPServerDraft{Name: "srv", Command: "srv", Args: []string{"a"}, EnvLines: []string{"A=b=c"}}, false); problem != "" {
		t.Errorf("valid local draft refused: %q", problem)
	}
	for _, u := range []string{"http://localhost:8080/mcp", "http://127.0.0.1/mcp", "http://[::1]:9/mcp", okURL} {
		if problem := f.page.check(tui.MCPServerDraft{Name: "srv", URL: u}, true); problem != "" {
			t.Errorf("check(%q) = %q, want accepted", u, problem)
		}
	}
}

func TestMCPAdd_ProgramAndURLSavedAsGiven(t *testing.T) {
	f := newMCPAddFixture(t, true)
	args := []string{"--root", " two  words ", "x\u00a0"}
	f.page.add(tui.MCPServerDraft{Local: true, Name: "spaced", Command: "/opt/my server/run", Args: args, Modes: []string{"build"}})
	if got, want := readMCPServers(t, f.local), []map[string]any{{"name": "spaced", "id": "spaced", "command": "/opt/my server/run", "args": []any{"--root", " two  words ", "x\u00a0"}}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("local mcp_servers = %q, want %q", got, want)
	}

	docs := newMCPTestServer(t, mcpTestOptions{})
	u := docs.url()
	f.page.add(tui.MCPServerDraft{Name: "docs", URL: u, Modes: []string{"build"}})
	if got, want := readMCPServers(t, f.shared), []map[string]any{{"name": "docs", "id": "docs", "url": u}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("shared mcp_servers = %q, want %q", got, want)
	}
	f.manager.Wait()
}

func TestMCPAdd_PrefilledDeclaredNameIsRefusedOnlyWithName(t *testing.T) {
	f := newMCPAddFixture(t, true)
	f.write(t, f.shared, "mcp_servers:\n  - name: mcp-example-com\n    id: mcp-example-com\n    url: https://other.example.com/mcp\n")
	d := tui.MCPServerDraft{Name: "mcp-example-com", URL: "https://mcp.example.com/mcp"}
	if problem := f.page.check(d, false); problem != "" {
		t.Fatalf("check(d, false) = %q, want accepted", problem)
	}
	if got, want := f.page.check(d, true), "`mcp-example-com` is already declared in "+f.shared; got != want {
		t.Fatalf("check(d, true) = %q, want %q", got, want)
	}
}
