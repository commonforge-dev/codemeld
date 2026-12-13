package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-yaml"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/trust"
	"golang.org/x/sys/unix"
)

type forgetFixture struct {
	home, root, local, store string
}

func newForgetFixture(t *testing.T, declared string, grants ...string) forgetFixture {
	t.Helper()
	f := forgetFixture{home: t.TempDir(), root: t.TempDir()}
	f.local = filepath.Join(f.root, ".codemeld", "settings.local.yaml")
	f.store = filepath.Join(f.home, ".codemeld", "global", "approved-mcp-servers.yaml")
	writeProjectSettings(t, f.root, "mcp_servers:\n  - name: "+declared+"\n    url: https://"+declared+".example/mcp\n")
	writeGrantSettings(t, f.local, grants...)
	text := readFileString(t, f.local) + "  - {kind: tool, subject: web_fetch, host_scope: example.test, grant_kind: project}\n"
	if err := os.WriteFile(f.local, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f forgetFixture) approve(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		e := mcpapproval.Entry{ProjectRoot: f.root, Name: name, Decision: "approved", Modes: []string{"build"}, URL: "https://" + name + ".example/mcp"}
		if err := mcpapproval.Record(f.store, e); err != nil {
			t.Fatal(err)
		}
	}
}

func (f forgetFixture) approved(t *testing.T, name string) bool {
	t.Helper()
	_, found, err := mcpapproval.Previous(f.store, f.root, name)
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func (f forgetFixture) diskSubjects(t *testing.T) []string {
	t.Helper()
	var doc struct {
		Permissions []struct {
			Subject string `yaml:"subject"`
		} `yaml:"permissions"`
	}
	if err := yaml.Unmarshal([]byte(readFileString(t, f.local)), &doc); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range doc.Permissions {
		out = append(out, p.Subject)
	}
	slices.Sort(out)
	return out
}

func composedSubjects(res *BootstrapResult) []string {
	var out []string
	list, _ := res.Config["permissions"].([]any)
	for _, item := range list {
		m, _ := item.(map[string]any)
		if s, ok := m["subject"].(string); ok {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

func standardForgetFixture(t *testing.T) forgetFixture {
	t.Helper()
	f := newForgetFixture(t, "bar", "mcp__foo__search", "mcp__foo__*", "mcp__bar__search", "mcp__foo-bar__search")
	f.approve(t, "foo", "bar")
	return f
}

func (f forgetFixture) freshStart(t *testing.T, trusted bool) (*BootstrapResult, string) {
	t.Helper()
	var order []string
	var stderr bytes.Buffer
	steps := recordingSteps(&order)
	steps.ResolveHome = func() (string, error) { return f.home, nil }
	steps.ResolveProjectRoot = func(string, map[string]any) (string, []string, error) { return f.root, nil, nil }
	if !trusted {
		steps.GateTrust = func(string, string, string) trust.Decision {
			return trust.Decision{Trusted: false, Reason: trust.ReasonNothingCovered, Root: f.root}
		}
	}
	steps.ComposeConfig = defaultComposeConfig
	steps.ForgetUndeclaredMCPServers = DefaultFreshSteps(io.Discard, &stderr).ForgetUndeclaredMCPServers
	res, _, err := runFreshCore(context.Background(), f.root, steps)
	if err != nil {
		t.Fatalf("runFreshCore: %v", err)
	}
	return res, stderr.String()
}

const forgetNotice = "MCP servers no longer declared, their saved permissions and approvals deleted: "

func TestForgetUndeclared_FreshStartDeletesUndeclaredGrantsAndApprovals(t *testing.T) {
	f := standardForgetFixture(t)
	res, stderr := f.freshStart(t, true)

	if got, want := f.diskSubjects(t), []string{"mcp__bar__search", "web_fetch"}; !slices.Equal(got, want) {
		t.Fatalf("subjects on disk = %v, want %v", got, want)
	}
	if f.approved(t, "foo") || !f.approved(t, "bar") {
		t.Fatalf("approvals foo=%v bar=%v, want only bar kept", f.approved(t, "foo"), f.approved(t, "bar"))
	}
	if want := forgetNotice + "foo, foo-bar\n"; stderr != want {
		t.Fatalf("stderr = %q, want %q", stderr, want)
	}
	if got, want := composedSubjects(res), []string{"mcp__bar__search", "web_fetch"}; !slices.Equal(got, want) {
		t.Fatalf("composed subjects = %v, want %v", got, want)
	}
}

func TestForgetUndeclared_ResumeStartDeletesUndeclaredGrants(t *testing.T) {
	f := standardForgetFixture(t)
	var order []string
	var stderr bytes.Buffer
	steps := recordingResumeSteps(&order)
	steps.ResolveProjectRoot = func(string, map[string]any) (string, []string, error) { return f.root, nil, nil }
	steps.ComposeConfig = defaultComposeConfig
	steps.ForgetUndeclaredMCPServers = DefaultResumeSteps(strings.NewReader(""), io.Discard, &stderr).ForgetUndeclaredMCPServers
	res, err := runResumeWithID(context.Background(), f.home, f.root, "the-id", steps)
	if err != nil {
		t.Fatalf("runResumeWithID: %v", err)
	}

	if got, want := f.diskSubjects(t), []string{"mcp__bar__search", "web_fetch"}; !slices.Equal(got, want) {
		t.Fatalf("subjects on disk = %v, want %v", got, want)
	}
	if f.approved(t, "foo") || !f.approved(t, "bar") {
		t.Fatalf("approvals foo=%v bar=%v, want only bar kept", f.approved(t, "foo"), f.approved(t, "bar"))
	}
	if got, want := composedSubjects(res), []string{"mcp__bar__search", "web_fetch"}; !slices.Equal(got, want) {
		t.Fatalf("composed subjects = %v, want %v", got, want)
	}
}

func TestForgetUndeclared_UntrustedProjectDeletesNothing(t *testing.T) {
	f := standardForgetFixture(t)
	local, store := readFileString(t, f.local), readFileString(t, f.store)
	_, stderr := f.freshStart(t, false)

	if readFileString(t, f.local) != local || readFileString(t, f.store) != store {
		t.Fatal("an untrusted start changed settings.local.yaml or the approval store")
	}
	if stderr != "" {
		t.Fatalf("stderr = %q, want nothing", stderr)
	}
}

func TestForgetUndeclared_PersistErrorAfterPublishStillRecomposes(t *testing.T) {
	f := standardForgetFixture(t)
	orig := persistSettings
	t.Cleanup(func() { persistSettings = orig })
	persistSettings = func(path, key string, v any) (config.PersistReason, fserrors.Category, error) {
		if reason, cat, err := config.Persist(path, key, v); err != nil {
			return reason, cat, err
		}
		return config.ReasonParentDirError, "", errors.New("parent directory sync failed")
	}
	res, stderr := f.freshStart(t, true)

	for _, s := range composedSubjects(res) {
		if s == "mcp__foo__search" || s == "mcp__foo__*" || s == "mcp__foo-bar__search" {
			t.Fatalf("composed permissions still hold %s: %v", s, composedSubjects(res))
		}
	}
	for _, name := range []string{"foo", "foo-bar"} {
		if !strings.Contains(stderr, "couldn't delete saved permissions of undeclared MCP server "+name+": parent directory sync failed\n") {
			t.Fatalf("stderr = %q, want the delete failure for %s", stderr, name)
		}
	}
	if strings.Count(stderr, forgetNotice) != 1 || !strings.Contains(stderr, forgetNotice+"foo\n") {
		t.Fatalf("stderr = %q, want one success notice naming only foo", stderr)
	}
}

func TestForgetUndeclared_UnreadableLocalPermissionsDeleteNothing(t *testing.T) {
	f := standardForgetFixture(t)
	local, store := readFileString(t, f.local), readFileString(t, f.store)
	var notices []string
	got := forgetUndeclaredMCPServers(f.home, f.root, map[string]any{}, map[string]any{"permissions": "not a list"},
		func(s string) { notices = append(notices, s) })

	if got {
		t.Fatal("forgetUndeclaredMCPServers = true, want false")
	}
	if len(notices) != 1 || !strings.HasPrefix(notices[0], "couldn't read saved permissions of undeclared MCP servers: ") {
		t.Fatalf("notices = %q, want the read failure only", notices)
	}
	if readFileString(t, f.local) != local || readFileString(t, f.store) != store {
		t.Fatal("settings.local.yaml or the approval store changed")
	}
}

func TestForgetUndeclared_NothingUndeclaredWritesNothing(t *testing.T) {
	f := newForgetFixture(t, "bar", "mcp__bar__search")
	f.approve(t, "bar")
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, p := range []string{f.local, f.store} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	_, stderr := f.freshStart(t, true)

	for _, p := range []string{f.local, f.store} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if !info.ModTime().Equal(old) {
			t.Fatalf("%s modified at %v, want %v", p, info.ModTime(), old)
		}
	}
	if stderr != "" {
		t.Fatalf("stderr = %q, want nothing", stderr)
	}
}

func TestForgetUndeclared_FIFOSidecarIsReportedAndStartContinues(t *testing.T) {
	f := newForgetFixture(t, "bar", "mcp__bar__search")
	f.approve(t, "bar")
	if err := os.Remove(f.store + ".lock"); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(f.store+".lock", 0o600); err != nil {
		t.Fatal(err)
	}
	before := readFileString(t, f.store)

	done := make(chan string, 1)
	go func() {
		_, stderr := f.freshStart(t, true)
		done <- stderr
	}()
	select {
	case stderr := <-done:
		if !strings.HasPrefix(stderr, "couldn't delete approvals of undeclared MCP servers: ") {
			t.Fatalf("stderr = %q, want the approval cleanup failure", stderr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("start blocked on the FIFO sidecar")
	}
	if got := readFileString(t, f.store); got != before {
		t.Fatalf("store = %q, want unchanged", got)
	}
}
