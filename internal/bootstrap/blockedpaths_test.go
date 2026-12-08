package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/filetools"
	"codemeld.dev/codemeld/internal/ids"
	"codemeld.dev/codemeld/internal/locks"
	"codemeld.dev/codemeld/internal/mode"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/securitystate"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/trust"
	"codemeld.dev/codemeld/internal/turn"
)

func mustProtectedStatePolicy(t *testing.T, home, projectRoot string, layers []securitystate.LayerSnapshot) securitystate.Policy {
	t.Helper()
	policy, err := protectedStatePolicy(home, projectRoot, layers)
	if err != nil {
		t.Fatalf("protectedStatePolicy: %v", err)
	}
	return policy
}

func TestBlockedPathsFromLayers(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	globalPath := SettingsPath(home)
	localOutside := t.TempDir()
	projectRoot := t.TempDir()
	projectPath := projectSettingsPath(projectRoot)
	localPath := config.LocalSettingsPath(projectRoot)
	if err := os.MkdirAll(filepath.Dir(localPath), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(localPath, []byte(blockedYAML(localOutside)), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	layers := func(projectIgnored bool) []securitystate.LayerSnapshot {
		return []securitystate.LayerSnapshot{
			{Kind: securitystate.LayerGlobal, Path: globalPath, Present: true, Raw: map[string]any{"blocked_paths": []any{"~/.ssh"}}},
			{Kind: securitystate.LayerProject, Path: projectPath, Present: true, Ignored: projectIgnored, Raw: map[string]any{"blocked_paths": []any{outside}}},
			{Kind: securitystate.LayerLocal, Path: localPath, Present: true, Ignored: projectIgnored, Raw: map[string]any{"blocked_paths": []any{localOutside}}},
		}
	}

	t.Run("both layers with sources", func(t *testing.T) {
		blocked, err := blockedPathsFromLayers(home, "", layers(false))
		if err != nil {
			t.Fatalf("blockedPathsFromLayers: %v", err)
		}
		for target, source := range map[string]string{
			filepath.Join(home, ".ssh", "id_rsa"): globalPath,
			filepath.Join(outside, "file"):        projectPath,
			filepath.Join(localOutside, "file"):   localPath,
		} {
			if entry, ok := blocked.Blocking(target); !ok || entry.Source != source {
				t.Fatalf("Blocking(%q) = %+v, %v; want an entry from %q", target, entry, ok, source)
			}
		}
	})

	t.Run("ignored project and local layers", func(t *testing.T) {
		blocked, err := blockedPathsFromLayers(home, "", layers(true))
		if err != nil {
			t.Fatalf("blockedPathsFromLayers: %v", err)
		}
		for _, target := range []string{filepath.Join(outside, "file"), filepath.Join(localOutside, "file")} {
			if entry, ok := blocked.Blocking(target); ok {
				t.Fatalf("Blocking(%q) = %+v, want the ignored layers to contribute nothing", target, entry)
			}
		}
		if entry, ok := blocked.Blocking(filepath.Join(home, ".ssh", "id_rsa")); !ok || entry.Source != globalPath {
			t.Fatalf("Blocking(~/.ssh/id_rsa) = %+v, %v; want the global entry still in force", entry, ok)
		}
	})

	t.Run("no layers keeps the floor", func(t *testing.T) {
		blocked, err := blockedPathsFromLayers(home, "", nil)
		if err != nil {
			t.Fatalf("blockedPathsFromLayers: %v", err)
		}
		if entry, ok := blocked.Blocking(filepath.Join(home, ".codemeld", "global", "settings.yaml")); !ok || !entry.Floor() {
			t.Fatalf("Blocking = %+v, %v; want the ~/.codemeld floor", entry, ok)
		}
	})

	t.Run("bad entry names the file and the entry", func(t *testing.T) {
		bad := []securitystate.LayerSnapshot{{Kind: securitystate.LayerGlobal, Path: globalPath, Present: true, Raw: map[string]any{"blocked_paths": []any{"relative/dir"}}}}
		_, err := blockedPathsFromLayers(home, "", bad)
		if err == nil || !strings.Contains(err.Error(), globalPath) || !strings.Contains(err.Error(), "relative/dir") {
			t.Fatalf("error = %v, want one naming %q and the entry", err, globalPath)
		}
	})
}

const blockedSecret = "TOKEN-7f3a9c"

func seedBlockedSecret(t *testing.T, root string) string {
	t.Helper()
	folder := filepath.Join(root, "vault")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", folder, err)
	}
	file := filepath.Join(folder, "token.txt")
	if err := os.WriteFile(file, []byte(blockedSecret), 0o600); err != nil {
		t.Fatalf("WriteFile(%q): %v", file, err)
	}
	return file
}

func blockedGlobalLayers(t *testing.T, home, projectRoot string, folders ...string) []securitystate.LayerSnapshot {
	t.Helper()
	writeGlobalSettings(t, home, blockedYAML(folders...), 0o600)
	global, err := defaultLoadGlobalSettings(home)
	if err != nil {
		t.Fatalf("defaultLoadGlobalSettings: %v", err)
	}
	return settingsLayerSnapshots(home, projectRoot, global, true, ConfigComposition{})
}

func requestRecordingClient(toolName, args string) (*stubTurnClient, func() string) {
	inner := toolThenContentClient(nil, toolName, args, guardRecoveryAnswer)
	var mu sync.Mutex
	var sent strings.Builder
	client := &stubTurnClient{fn: func(ctx context.Context, req provider.Request) (provider.Response, error) {
		mu.Lock()
		sent.WriteString(requestText(req))
		mu.Unlock()
		return inner.fn(ctx, req)
	}}
	return client, func() string {
		mu.Lock()
		defer mu.Unlock()
		return sent.String()
	}
}

func toolArgs(t *testing.T, args map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal tool arguments: %v", err)
	}
	return string(raw)
}

func blockedPathDenial(tool, folder, source string) events.PermissionMatched {
	return events.PermissionMatched{SubjectKind: "tool", Subject: tool, PathScope: folder, Outcome: "deny", OutcomeSource: "blocked_path", BlockedEntry: folder, BlockedEntrySource: source}
}

func TestGeneralAgentBinding_ChildReadOfAGloballyBlockedFileCarriesItsInvocationID(t *testing.T) {
	cache, home, project, active, modeActive := generalAgentFixture(t)
	store := mkStore(t)
	file := seedBlockedSecret(t, project)
	reg := generalAgentRegistry(t, cache, home, project, active, modeActive)
	guard := mustProtectedStatePolicy(t, home, cache.ProjectRoot(), blockedGlobalLayers(t, home, project, filepath.Dir(file)))
	deps := generalAgentTestBinding(active, modeActive).deps(reg, cache, func() *sessions.Store { return store }, home, project, guard)

	child := ids.NewV7()
	calls := []turn.AssembledToolCall{structuredCall("c1", filetools.ReadToolName, map[string]any{"path": file})}
	unit := deps.NewDispatcher(permissions.ModeContext{
		Mode:              string(mode.Build),
		ChildAgent:        true,
		ChildInvocationID: child,
	}).Plan(calls, 1).Units[0]
	if unit.PreRun != nil {
		if err := unit.PreRun(context.Background()); err != nil {
			t.Fatalf("PreRun error = %v", err)
		}
	}
	res, err := unit.Run(context.Background())
	if err != nil || !res.Denied || strings.Contains(res.Content, blockedSecret) {
		t.Fatalf("child read = %+v, %v; want a denial that carries none of the file", res, err)
	}

	want := blockedPathDenial(filetools.ReadToolName, filepath.Dir(file), SettingsPath(home))
	want.ChildInvocationID = child
	if matched := decodePermissionMatched(t, reloadStore(t, store)); len(matched) != 1 || matched[0] != want {
		t.Fatalf("permission_matched = %#v, want exactly one %#v", matched, want)
	}
}

func blockedYAML(paths ...string) string {
	if len(paths) == 0 {
		return "blocked_paths: []\n"
	}
	return "blocked_paths:\n  - " + strings.Join(paths, "\n  - ") + "\n"
}

func bumpSettings(path, content string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return err
	}
	later := info.ModTime().Add(time.Second)
	return os.Chtimes(path, later, later)
}

func rewriteSettings(t *testing.T, path, content string) {
	t.Helper()
	if err := bumpSettings(path, content); err != nil {
		t.Fatalf("rewrite %s: %v", path, err)
	}
}

type rereadFixture struct {
	home, project, outside, global, projectFile, localFile string
}

func newRereadFixture(t *testing.T) rereadFixture {
	t.Helper()
	f := rereadFixture{home: declaredScopeDir(t), project: declaredScopeDir(t), outside: declaredScopeDir(t)}
	f.global = SettingsPath(f.home)
	f.projectFile = projectSettingsPath(f.project)
	f.localFile = config.LocalSettingsPath(f.project)
	return f
}

func (f rereadFixture) paths(names []string) []string {
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = filepath.Join(f.outside, name)
	}
	return out
}

func (f rereadFixture) fromGlobal(names ...string) []permissions.BlockedEntry {
	return f.entries(f.global, names)
}

func (f rereadFixture) fromProject(names ...string) []permissions.BlockedEntry {
	return f.entries(f.projectFile, names)
}

func (f rereadFixture) entries(source string, names []string) []permissions.BlockedEntry {
	var out []permissions.BlockedEntry
	for _, path := range f.paths(names) {
		out = append(out, permissions.BlockedEntry{Path: path, Source: source})
	}
	return out
}

func (f rereadFixture) writeGlobal(t *testing.T, names ...string) {
	t.Helper()
	writeGlobalSettings(t, f.home, blockedYAML(f.paths(names)...), 0o600)
}

func (f rereadFixture) writeProject(t *testing.T, names ...string) {
	t.Helper()
	writeProjectSettings(t, f.project, blockedYAML(f.paths(names)...))
}

func (f rereadFixture) fromLocal(names ...string) []permissions.BlockedEntry {
	return f.entries(f.localFile, names)
}

func (f rereadFixture) writeLocal(t *testing.T, names ...string) {
	t.Helper()
	writeLocalProjectSettings(t, f.project, blockedYAML(f.paths(names)...))
}

func (f rereadFixture) editLocal(t *testing.T, names ...string) {
	t.Helper()
	rewriteSettings(t, f.localFile, blockedYAML(f.paths(names)...))
}

func (f rereadFixture) editGlobal(t *testing.T, names ...string) {
	t.Helper()
	rewriteSettings(t, f.global, blockedYAML(f.paths(names)...))
}

func (f rereadFixture) editProject(t *testing.T, names ...string) {
	t.Helper()
	rewriteSettings(t, f.projectFile, blockedYAML(f.paths(names)...))
}

func (f rereadFixture) trust(t *testing.T) {
	t.Helper()
	approveRoot(t, f.home, f.project)
}

func (f rereadFixture) layers(t *testing.T, projectTrusted bool) []securitystate.LayerSnapshot {
	t.Helper()
	global, err := defaultLoadGlobalSettings(f.home)
	if err != nil {
		t.Fatalf("defaultLoadGlobalSettings: %v", err)
	}
	var composition ConfigComposition
	if data, err := os.ReadFile(f.projectFile); err == nil {
		raw, _, err := config.ValidateProjectSettingsBytes(data, f.projectFile)
		if err != nil {
			t.Fatalf("ValidateProjectSettingsBytes: %v", err)
		}
		composition.ProjectLayer, composition.ProjectPresent = raw, true
	}
	if data, err := os.ReadFile(f.localFile); err == nil {
		raw, _, err := config.ValidateLocalSettingsBytes(data, f.localFile)
		if err != nil {
			t.Fatalf("ValidateLocalSettingsBytes: %v", err)
		}
		composition.LocalLayer, composition.LocalPresent = raw, true
	}
	return settingsLayerSnapshots(f.home, f.project, global, projectTrusted, composition)
}

func (f rereadFixture) blocked(t *testing.T, projectTrusted bool) *permissions.BlockedPaths {
	t.Helper()
	return mustProtectedStatePolicy(t, f.home, f.project, f.layers(t, projectTrusted)).Blocked
}

func requireBlockedEntries(t *testing.T, blocked *permissions.BlockedPaths, want ...[]permissions.BlockedEntry) {
	t.Helper()
	wanted := slices.Concat(want...)
	got := blocked.Entries()
	if len(got) == 0 || !got[len(got)-1].Floor() || !slices.Equal(got[:len(got)-1], wanted) {
		t.Fatalf("Entries = %+v, want %+v then the floor", got, wanted)
	}
}

func TestBlockedPathsReread_GlobalEditBeforeTheFirstCheck(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t, "a")
	layers := f.layers(t, true)
	f.editGlobal(t, "a", "b")

	requireBlockedEntries(t, mustProtectedStatePolicy(t, f.home, f.project, layers).Blocked, f.fromGlobal("a", "b"))
}

func TestBlockedPathsReread_AdditionsAndRemovals(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t, "g1")
	f.writeProject(t, "p1")
	f.trust(t)
	blocked := f.blocked(t, true)
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"))

	f.editProject(t, "p1", "p2")
	f.editGlobal(t, "g1", "g2")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1", "g2"), f.fromProject("p1", "p2"))

	f.editGlobal(t, "g2")
	f.editProject(t, "p2")
	requireBlockedEntries(t, blocked, f.fromGlobal("g2"), f.fromProject("p2"))
	if _, ok := blocked.Blocking(filepath.Join(f.outside, "g1", "k")); ok {
		t.Fatal("a removed global item is still refused")
	}
	if entry, ok := blocked.Blocking(filepath.Join(f.outside, "p2", "k")); !ok || entry != f.fromProject("p2")[0] {
		t.Fatalf("Blocking(p2/k) = %+v, %v; want the project item", entry, ok)
	}
}

func TestBlockedPathsReread_SameSizeRewrites(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t, "a")
	blocked := f.blocked(t, true)
	requireBlockedEntries(t, blocked, f.fromGlobal("a"))

	f.editGlobal(t, "b")
	requireBlockedEntries(t, blocked, f.fromGlobal("b"))

	info, err := os.Lstat(f.global)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	replacement := f.global + ".new"
	if err := os.WriteFile(replacement, []byte(blockedYAML(f.paths([]string{"c"})...)), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Chtimes(replacement, info.ModTime(), info.ModTime()); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	if err := os.Rename(replacement, f.global); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if after, err := os.Lstat(f.global); err != nil || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		t.Fatalf("replacement stat = %v, %v; want the original size and modification time", after, err)
	}
	requireBlockedEntries(t, blocked, f.fromGlobal("c"))
}

func TestBlockedPathsReread_BrokenGlobalFileKeepsTheLastValidEntries(t *testing.T) {
	cases := map[string]func(t *testing.T, f rereadFixture){
		"invalid YAML": func(t *testing.T, f rereadFixture) { rewriteSettings(t, f.global, "blocked_paths: [\n") },
		"invalid item": func(t *testing.T, f rereadFixture) { rewriteSettings(t, f.global, blockedYAML("relative/dir")) },
		"deleted": func(t *testing.T, f rereadFixture) {
			if err := os.Remove(f.global); err != nil {
				t.Fatalf("Remove: %v", err)
			}
		},
	}
	for name, breakFile := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRereadFixture(t)
			f.writeGlobal(t, "a")
			blocked := f.blocked(t, true)
			requireBlockedEntries(t, blocked, f.fromGlobal("a"))

			breakFile(t, f)
			requireBlockedEntries(t, blocked, f.fromGlobal("a"))

			f.writeGlobal(t, "b", "c")
			requireBlockedEntries(t, blocked, f.fromGlobal("b", "c"))
		})
	}
}

func TestBlockedPathsReread_HeldProjectLockDefersTheChange(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t)
	f.writeProject(t, "p1")
	f.trust(t)
	blocked := f.blocked(t, true)
	requireBlockedEntries(t, blocked, f.fromProject("p1"))

	release, reason, err := locks.TryAcquire(f.projectFile + ".lock")
	if release == nil {
		t.Fatalf("TryAcquire = %q, %v; want the lock", reason, err)
	}
	f.editProject(t, "p1", "p2")
	requireBlockedEntries(t, blocked, f.fromProject("p1"))

	release()
	requireBlockedEntries(t, blocked, f.fromProject("p1", "p2"))
}

func TestBlockedPathsReread_IgnoredProjectLayerContributesNothing(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t)
	f.writeProject(t, "p1")
	blocked := f.blocked(t, false)
	requireBlockedEntries(t, blocked)

	f.editProject(t, "p2")
	f.trust(t)
	requireBlockedEntries(t, blocked)
}

type settingsRound struct {
	edit func() error
	call declaredToolCall
}

func settingsEdit(path, content string) func() error {
	return func() error { return bumpSettings(path, content) }
}

func settingsEditingClient(t *testing.T, rounds ...settingsRound) *stubTurnClient {
	calls := make([]declaredToolCall, len(rounds))
	for i, r := range rounds {
		calls[i] = r.call
	}
	inner := declaredScopeClient(calls...)
	var round int32
	return &stubTurnClient{fn: func(ctx context.Context, req provider.Request) (provider.Response, error) {
		if i := int(atomic.AddInt32(&round, 1)) - 1; i < len(rounds) && rounds[i].edit != nil {
			if err := rounds[i].edit(); err != nil {
				t.Errorf("edit settings before round %d: %v", i+1, err)
			}
		}
		return inner.fn(ctx, req)
	}}
}

func readCall(t *testing.T, path string) declaredToolCall {
	return declaredToolCall{name: filetools.ReadToolName, args: toolArgs(t, map[string]any{"path": path})}
}

func midRunBlockedClient(t *testing.T, settings, file string) *stubTurnClient {
	read := readCall(t, file)
	return settingsEditingClient(t,
		settingsRound{call: read},
		settingsRound{edit: settingsEdit(settings, blockedYAML(filepath.Dir(file))), call: read},
		settingsRound{edit: settingsEdit(settings, blockedYAML()), call: read},
	)
}

func problemNotice(file, reason string) string {
	return "blocked_paths: " + file + " " + reason + "; reads outside the project will ask until it is fixed"
}

func fixedNotice(file string) string {
	return "blocked_paths: " + file + " can be read again"
}

func recordNotices(blocked *permissions.BlockedPaths) func() []string {
	var mu sync.Mutex
	var lines []string
	blocked.SetNotice(func(line string) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, line)
	})
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		taken := lines
		lines = nil
		return taken
	}
}

func requireDegraded(t *testing.T, blocked *permissions.BlockedPaths, notices func() []string, degraded bool, want ...string) {
	t.Helper()
	if blocked.Degraded() != degraded {
		t.Fatalf("Degraded = %v, want %v", blocked.Degraded(), degraded)
	}
	if got := notices(); !slices.Equal(got, want) {
		t.Fatalf("notices = %q, want %q", got, want)
	}
}

func TestBlockedPathsReread_ProblemsNameTheFileAndReason(t *testing.T) {
	cases := []struct {
		name      string
		reason    string
		breakFile func(t *testing.T, f rereadFixture)
	}{
		{"invalid YAML", "is not valid YAML", func(t *testing.T, f rereadFixture) { rewriteSettings(t, f.global, "blocked_paths: [\n") }},
		{"relative item", "doesn't match the settings schema", func(t *testing.T, f rereadFixture) { rewriteSettings(t, f.global, blockedYAML("relative/dir")) }},
		{"item the platform rejects", "has an invalid blocked_paths item", func(t *testing.T, f rereadFixture) {
			item := "C:/x"
			if runtime.GOOS == "windows" {
				item = "/x"
			}
			rewriteSettings(t, f.global, blockedYAML(item))
		}},
		{"unreadable file", "can't be read", func(t *testing.T, f rereadFixture) {
			if os.Geteuid() == 0 {
				t.Skip("root reads a mode 000 file")
			}
			info, err := os.Lstat(f.global)
			if err != nil {
				t.Fatalf("Lstat: %v", err)
			}
			if err := os.Chmod(f.global, 0o000); err != nil {
				t.Fatalf("Chmod: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(f.global, 0o600) })
			later := info.ModTime().Add(time.Second)
			if err := os.Chtimes(f.global, later, later); err != nil {
				t.Fatalf("Chtimes: %v", err)
			}
		}},
		{"deleted global file", "is missing", func(t *testing.T, f rereadFixture) {
			if err := os.Remove(f.global); err != nil {
				t.Fatalf("Remove: %v", err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newRereadFixture(t)
			f.writeGlobal(t, "a")
			blocked := f.blocked(t, true)
			notices := recordNotices(blocked)
			requireBlockedEntries(t, blocked, f.fromGlobal("a"))
			requireDegraded(t, blocked, notices, false)

			tc.breakFile(t, f)
			requireBlockedEntries(t, blocked, f.fromGlobal("a"))
			requireDegraded(t, blocked, notices, true, problemNotice(f.global, tc.reason))
			if _, ok := blocked.Blocking(filepath.Join(f.outside, "a", "k")); !ok {
				t.Fatal("the last valid entry is no longer refused")
			}
		})
	}
}

func TestBlockedPathsReread_HeldProjectLockIsNotAProblemUntilItIsReleased(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t)
	f.writeProject(t, "p1")
	blocked := f.blocked(t, true)
	notices := recordNotices(blocked)
	requireBlockedEntries(t, blocked, f.fromProject("p1"))

	release, reason, err := locks.TryAcquire(f.projectFile + ".lock")
	if release == nil {
		t.Fatalf("TryAcquire = %q, %v; want the lock", reason, err)
	}
	rewriteSettings(t, f.projectFile, "blocked_paths: [\n")
	requireBlockedEntries(t, blocked, f.fromProject("p1"))
	requireDegraded(t, blocked, notices, false)

	release()
	requireBlockedEntries(t, blocked, f.fromProject("p1"))
	requireDegraded(t, blocked, notices, true, problemNotice(f.projectFile, "is not valid YAML"))
}

func TestBlockedPathsReread_EachFileLeavesProblemsOnItsOwn(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t, "g1")
	f.writeProject(t, "p1")
	f.trust(t)
	blocked := f.blocked(t, true)
	notices := recordNotices(blocked)
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"))

	rewriteSettings(t, f.global, "blocked_paths: [\n")
	rewriteSettings(t, f.projectFile, "blocked_paths: [\n")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"))
	files := slices.Sorted(slices.Values([]string{f.global, f.projectFile}))
	requireDegraded(t, blocked, notices, true, problemNotice(files[0], "is not valid YAML"), problemNotice(files[1], "is not valid YAML"))

	f.editProject(t, "p2")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p2"))
	requireDegraded(t, blocked, notices, true, fixedNotice(f.projectFile))

	f.editGlobal(t, "g2")
	requireBlockedEntries(t, blocked, f.fromGlobal("g2"), f.fromProject("p2"))
	requireDegraded(t, blocked, notices, false, fixedNotice(f.global))
}

func TestBlockedPathsReread_DegradedCheckRereadsWithoutAStatChange(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t)
	blocked := f.blocked(t, true)
	requireBlockedEntries(t, blocked)

	const broken, valid = "blocked_paths: [\n\n", "blocked_paths: []\n"
	rewriteSettings(t, f.global, broken)
	requireBlockedEntries(t, blocked)
	if !blocked.Degraded() {
		t.Fatal("Degraded = false after breaking the global file")
	}

	info, err := os.Lstat(f.global)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	if err := os.WriteFile(f.global, []byte(valid), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Chtimes(f.global, info.ModTime(), info.ModTime()); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	requireBlockedEntries(t, blocked)
	if blocked.Degraded() {
		t.Fatal("Degraded = true after the file was fixed without a stat change")
	}
}

func requireMidRunBlockedReads(t *testing.T, client *stubTurnClient, store *sessions.Store, file, source string) {
	t.Helper()
	if client.callCount() != 4 {
		t.Fatalf("provider calls = %d, want 4 (three reads and a final answer)", client.callCount())
	}
	results := messagesByRole(store, "tool")
	if len(results) != 3 {
		t.Fatalf("tool messages = %d, want 3", len(results))
	}
	for i, allowed := range []bool{true, false, true} {
		if got := results[i].Content.Text(); strings.Contains(got, blockedSecret) != allowed {
			t.Fatalf("read %d = %q, want allowed=%v", i+1, got, allowed)
		}
	}
	want := blockedPathDenial(filetools.ReadToolName, filepath.Dir(file), source)
	var refused []events.PermissionMatched
	for _, m := range decodePermissionMatched(t, store) {
		if m.OutcomeSource == "blocked_path" {
			refused = append(refused, m)
		}
	}
	if len(refused) != 1 || refused[0] != want {
		t.Fatalf("blocked_path records = %#v, want exactly one %#v", refused, want)
	}
}

func TestBlockedPaths_ProjectScopeFilesContributeOnlyToAnApprovedProject(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t, "g1")
	f.writeProject(t, "p1")
	f.writeLocal(t, "l1")
	f.trust(t)

	t.Run("approved", func(t *testing.T) {
		requireBlockedEntries(t, f.blocked(t, true), f.fromGlobal("g1"), f.fromProject("p1"), f.fromLocal("l1"))

		entries, err := blockedEntriesFromLayers(f.home, f.layers(t, true))
		want := slices.Concat(f.fromGlobal("g1"), f.fromProject("p1"), f.fromLocal("l1"))
		if err != nil || !slices.Equal(entries, want) {
			t.Fatalf("blockedEntriesFromLayers = %+v, %v; want %+v", entries, err, want)
		}
	})

	t.Run("unapproved", func(t *testing.T) {
		requireBlockedEntries(t, f.blocked(t, false), f.fromGlobal("g1"))

		entries, err := blockedEntriesFromLayers(f.home, f.layers(t, false))
		if err != nil || !slices.Equal(entries, f.fromGlobal("g1")) {
			t.Fatalf("blockedEntriesFromLayers = %+v, %v; want the global layer's entry alone", entries, err)
		}

		ignored := f.layers(t, true)
		for i := range ignored {
			if ignored[i].Kind == securitystate.LayerGlobal {
				continue
			}
			if !ignored[i].Present {
				t.Fatalf("layer %+v, want a content-bearing project-scope snapshot to mark ignored", ignored[i])
			}
			ignored[i].Ignored = true
		}
		entries, err = blockedEntriesFromLayers(f.home, ignored)
		if err != nil || !slices.Equal(entries, f.fromGlobal("g1")) {
			t.Fatalf("blockedEntriesFromLayers over ignored content-bearing layers = %+v, %v; want the global layer's entry alone", entries, err)
		}
	})
}

func TestBlockedPathsReread_UnapprovedProjectEditsChangeNoEntry(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t, "g1")
	f.writeProject(t, "p1")
	f.writeLocal(t, "l1")
	blocked := f.blocked(t, false)
	notices := recordNotices(blocked)
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"))

	f.editProject(t, "p1", "p2")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"))

	f.editLocal(t, "l1", "l2")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"))

	rewriteSettings(t, f.projectFile, "blocked_paths: [\n")
	rewriteSettings(t, f.localFile, "blocked_paths: [\n")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"))
	requireDegraded(t, blocked, notices, false)

	f.editGlobal(t, "g1", "g2")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1", "g2"))
}

func TestBlockedPaths_DriftBaselineCoversProjectScopeFilesOnlyWhenApproved(t *testing.T) {
	cases := map[string]struct {
		approved bool
		want     []securitystate.LayerKind
	}{
		"unapproved": {},
		"approved":   {approved: true, want: []securitystate.LayerKind{securitystate.LayerProject, securitystate.LayerLocal}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRereadFixture(t)
			f.writeGlobal(t, "g1")
			f.writeProject(t, "p1")
			f.writeLocal(t, "l1")
			monitor := securitystate.NewMonitor(f.layers(t, tc.approved))

			grant := "permissions:\n  - kind: direct\n    subject: ls\n    path_scope: " + f.outside + "\n    grant_kind: folder\n"
			rewriteSettings(t, f.projectFile, blockedYAML(f.paths([]string{"p1"})...)+grant)
			rewriteSettings(t, f.localFile, blockedYAML(f.paths([]string{"l1"})...)+grant)

			got := monitor.Checkpoint()
			if len(got) != len(tc.want) {
				t.Fatalf("Checkpoint = %+v, want %d result(s) for %v", got, len(tc.want), tc.want)
			}
			paths := map[securitystate.LayerKind]string{securitystate.LayerProject: f.projectFile, securitystate.LayerLocal: f.localFile}
			for i, kind := range tc.want {
				if got[i].Kind != kind || got[i].Path != paths[kind] || !slices.Contains(got[i].Sections, securitystate.SectionPermissions) {
					t.Fatalf("Checkpoint[%d] = %+v, want the %s layer at %q reporting %q", i, got[i], kind, paths[kind], securitystate.SectionPermissions)
				}
			}
		})
	}
}
func TestBlockedPathsReread_LocalEditIsValidatedAsTheLocalLayer(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t, "g1")
	f.writeProject(t, "p1")
	f.writeLocal(t, "l1")
	f.trust(t)
	blocked := f.blocked(t, true)
	notices := recordNotices(blocked)
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"), f.fromLocal("l1"))

	f.editLocal(t, "l1", "l2")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"), f.fromLocal("l1", "l2"))
	requireDegraded(t, blocked, notices, false)

	f.editLocal(t, "l2")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"), f.fromLocal("l2"))
	if entry, ok := blocked.Blocking(filepath.Join(f.paths([]string{"l1"})[0], "k")); ok {
		t.Fatalf("Blocking = %+v, want the removed local entry to refuse nothing", entry)
	}
	if _, ok := blocked.Blocking(filepath.Join(f.paths([]string{"l2"})[0], "k")); !ok {
		t.Fatal("Blocking = false, want the retained local entry still refused")
	}
	requireDegraded(t, blocked, notices, false)

	rewriteSettings(t, f.localFile, blockedYAML(f.paths([]string{"l3"})...)+"agent:\n  max_concurrency: 2\n")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"), f.fromLocal("l2"))
	if _, ok := blocked.Blocking(filepath.Join(f.paths([]string{"l2"})[0], "k")); !ok {
		t.Fatal("Blocking = false, want the last valid local entry still refused after a schema-rejected rewrite")
	}
	requireDegraded(t, blocked, notices, true, problemNotice(f.localFile, "doesn't match the settings schema"))

	f.editLocal(t, "l3")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"), f.fromLocal("l3"))
	if _, ok := blocked.Blocking(filepath.Join(f.paths([]string{"l3"})[0], "k")); !ok {
		t.Fatal("Blocking = false, want the new local entry refused")
	}
	if entry, ok := blocked.Blocking(filepath.Join(f.paths([]string{"l2"})[0], "k")); ok {
		t.Fatalf("Blocking = %+v, want the replaced local entry to refuse nothing", entry)
	}
	requireDegraded(t, blocked, notices, false, fixedNotice(f.localFile))
}

func TestBlockedPathsReread_HeldLocalLockChangesNothingUntilItIsReleased(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t, "g1")
	f.writeProject(t, "p1")
	f.writeLocal(t, "l1")
	blocked := f.blocked(t, true)
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"), f.fromLocal("l1"))

	release, reason, err := locks.TryAcquire(f.localFile + ".lock")
	if release == nil {
		t.Fatalf("TryAcquire = %q, %v; want the lock", reason, err)
	}
	f.editLocal(t, "l1", "l2")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"), f.fromLocal("l1"))

	release()
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"), f.fromLocal("l1", "l2"))
}

func TestBlockedPathsReread_BrokenLocalFileKeepsTheLastValidEntries(t *testing.T) {
	cases := map[string]func(t *testing.T, f rereadFixture){
		"invalid YAML": func(t *testing.T, f rereadFixture) { rewriteSettings(t, f.localFile, "blocked_paths: [\n") },
		"invalid item": func(t *testing.T, f rereadFixture) {
			item := "C:/x"
			if runtime.GOOS == "windows" {
				item = "/x"
			}
			rewriteSettings(t, f.localFile, blockedYAML(item))
		},
	}
	for name, breakFile := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRereadFixture(t)
			f.writeGlobal(t, "g1")
			f.writeLocal(t, "l1")
			f.trust(t)
			blocked := f.blocked(t, true)
			requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromLocal("l1"))

			breakFile(t, f)
			requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromLocal("l1"))
			if !blocked.Degraded() {
				t.Fatal("Degraded = false after breaking the local file")
			}

			f.editLocal(t, "l2", "l3")
			requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromLocal("l2", "l3"))
		})
	}
}

func TestBlockedPathsReread_UnreadableLocalFileKeepsTheLastValidEntriesAndReportsAProblem(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 000 file")
	}
	f := newRereadFixture(t)
	f.writeGlobal(t, "g1")
	f.writeLocal(t, "l1")
	blocked := f.blocked(t, true)
	notices := recordNotices(blocked)
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromLocal("l1"))

	info, err := os.Lstat(f.localFile)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	if err := os.Chmod(f.localFile, 0o000); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.localFile, 0o600) })
	later := info.ModTime().Add(time.Second)
	if err := os.Chtimes(f.localFile, later, later); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}

	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromLocal("l1"))
	requireDegraded(t, blocked, notices, true, problemNotice(f.localFile, "can't be read"))
	if _, ok := blocked.Blocking(filepath.Join(f.paths([]string{"l1"})[0], "k")); !ok {
		t.Fatal("Entries from the last valid list stay refused.")
	}

	if err := os.Chmod(f.localFile, 0o600); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	f.editLocal(t, "l2")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromLocal("l2"))
	if entry, ok := blocked.Blocking(filepath.Join(f.paths([]string{"l1"})[0], "k")); ok {
		t.Fatalf("Blocking = %+v, want the replaced local entry to refuse nothing", entry)
	}
	requireDegraded(t, blocked, notices, false, fixedNotice(f.localFile))
}

func TestBlockedPathsFromLayers_UnknownLayerKindIsNeitherReadNorWatched(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t, "g1")
	f.writeLocal(t, "l1")
	f.trust(t)

	global := f.layers(t, true)[0]
	unknown := securitystate.LayerSnapshot{
		Kind:    securitystate.LayerKind("future"),
		Path:    f.localFile,
		Present: true,
		Raw:     map[string]any{"blocked_paths": []any{f.paths([]string{"l1"})[0]}},
	}
	layers := []securitystate.LayerSnapshot{global, unknown}

	blocked, err := blockedPathsFromLayers(f.home, f.project, layers)
	if err != nil {
		t.Fatalf("blockedPathsFromLayers: %v", err)
	}
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"))

	f.editLocal(t, "l1", "l2")
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"))

	entries, err := blockedEntriesFromLayers(f.home, layers)
	if err != nil || !slices.Equal(entries, f.fromGlobal("g1")) {
		t.Fatalf("blockedEntriesFromLayers = %+v, %v; want only the global layer's entry", entries, err)
	}
}

func TestBlockedPathsReread_DeletedLocalFileDropsOnlyItsEntries(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t, "g1")
	f.writeProject(t, "p1")
	f.writeLocal(t, "l1")
	f.trust(t)
	blocked := f.blocked(t, true)
	notices := recordNotices(blocked)
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"), f.fromLocal("l1"))

	if err := os.Remove(f.localFile); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"))
	requireBlockedEntries(t, blocked, f.fromGlobal("g1"), f.fromProject("p1"))
	requireDegraded(t, blocked, notices, false)
}

func within(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not return within the deadline", what)
	}
}

func checkWithin(t *testing.T, blocked *permissions.BlockedPaths) {
	t.Helper()
	within(t, "the blocked-paths reread", func() { blocked.Current() })
}

func mkfifo(t *testing.T, path string) {
	t.Helper()
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatalf("Mkfifo %s: %v", path, err)
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", dir, err)
	}
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	return names
}

func TestBlockedPathsReread_UnsafeSettingsLockFileDegradesUntilRepaired(t *testing.T) {
	layers := []struct {
		name  string
		file  func(f rereadFixture) string
		write func(t *testing.T, f rereadFixture, names ...string)
		from  func(f rereadFixture, names ...string) []permissions.BlockedEntry
	}{
		{"project", func(f rereadFixture) string { return f.projectFile }, func(t *testing.T, f rereadFixture, names ...string) { f.writeProject(t, names...) }, rereadFixture.fromProject},
		{"local", func(f rereadFixture) string { return f.localFile }, func(t *testing.T, f rereadFixture, names ...string) { f.writeLocal(t, names...) }, rereadFixture.fromLocal},
	}
	sidecars := map[string]func(t *testing.T, f rereadFixture, lock string){
		"FIFO": func(t *testing.T, _ rereadFixture, lock string) { mkfifo(t, lock) },
		"symlink to a FIFO": func(t *testing.T, f rereadFixture, lock string) {
			target := filepath.Join(f.outside, "fifo")
			mkfifo(t, target)
			if err := os.Symlink(target, lock); err != nil {
				t.Fatalf("Symlink: %v", err)
			}
		},
		"directory": func(t *testing.T, _ rereadFixture, lock string) {
			if err := os.Mkdir(lock, 0o700); err != nil {
				t.Fatalf("Mkdir: %v", err)
			}
		},
	}
	for _, layer := range layers {
		for name, makeSidecar := range sidecars {
			t.Run(layer.name+"/"+name, func(t *testing.T) {
				f := newRereadFixture(t)
				f.writeGlobal(t)
				layer.write(t, f, "a")
				blocked := f.blocked(t, true)
				notices := recordNotices(blocked)
				requireBlockedEntries(t, blocked, layer.from(f, "a"))

				file := layer.file(f)
				lock := file + ".lock"
				if err := os.Remove(lock); err != nil {
					t.Fatalf("Remove: %v", err)
				}
				makeSidecar(t, f, lock)
				rewriteSettings(t, file, blockedYAML(f.paths([]string{"a", "b"})...))
				edited, err := os.ReadFile(file)
				if err != nil {
					t.Fatalf("ReadFile: %v", err)
				}

				checkWithin(t, blocked)
				requireBlockedEntries(t, blocked, layer.from(f, "a"))
				requireDegraded(t, blocked, notices, true, problemNotice(file, "has an unsafe settings lock file"))
				checkWithin(t, blocked)
				requireDegraded(t, blocked, notices, true)
				if got, err := os.ReadFile(file); err != nil || !bytes.Equal(got, edited) {
					t.Fatalf("settings after the refused reread = %q, %v; want it unchanged", got, err)
				}

				if err := os.Remove(lock); err != nil {
					t.Fatalf("Remove: %v", err)
				}
				if err := os.WriteFile(lock, nil, 0o600); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
				requireBlockedEntries(t, blocked, layer.from(f, "a", "b"))
				requireDegraded(t, blocked, notices, false, fixedNotice(file))
			})
		}
	}
}

func TestBlockedPathsReread_UnreadableSettingsDegradeAndKeepTheEntries(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens mode 000 files and directories")
	}
	cases := []struct {
		name      string
		target    func(f rereadFixture) string
		bumpMtime bool
		alsoLocal bool
	}{
		{"settings file", func(f rereadFixture) string { return f.projectFile }, false, false},
		{".codemeld directory", func(f rereadFixture) string { return filepath.Dir(f.projectFile) }, false, true},
		{"settings lock file", func(f rereadFixture) string { return f.projectFile + ".lock" }, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newRereadFixture(t)
			f.writeGlobal(t)
			f.writeProject(t, "p1")
			if err := os.WriteFile(f.projectFile+".lock", nil, 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			blocked := f.blocked(t, true)
			notices := recordNotices(blocked)
			requireBlockedEntries(t, blocked, f.fromProject("p1"))
			requireDegraded(t, blocked, notices, false)

			target := tc.target(f)
			info, err := os.Lstat(target)
			if err != nil {
				t.Fatalf("Lstat: %v", err)
			}
			if tc.bumpMtime {
				settings, err := os.Lstat(f.projectFile)
				if err != nil {
					t.Fatalf("Lstat: %v", err)
				}
				later := settings.ModTime().Add(time.Second)
				if err := os.Chtimes(f.projectFile, later, later); err != nil {
					t.Fatalf("Chtimes: %v", err)
				}
			}
			if err := os.Chmod(target, 0o000); err != nil {
				t.Fatalf("Chmod: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(target, info.Mode().Perm()) })
			files := []string{f.projectFile}
			if tc.alsoLocal {
				files = []string{f.localFile, f.projectFile}
			}
			var problems, fixed []string
			for _, file := range files {
				problems = append(problems, problemNotice(file, "can't be read"))
				fixed = append(fixed, fixedNotice(file))
			}
			requireBlockedEntries(t, blocked, f.fromProject("p1"))
			requireDegraded(t, blocked, notices, true, problems...)

			if err := os.Chmod(target, info.Mode().Perm()); err != nil {
				t.Fatalf("Chmod: %v", err)
			}
			requireBlockedEntries(t, blocked, f.fromProject("p1"))
			requireDegraded(t, blocked, notices, false, fixed...)
		})
	}
}

func TestSameSettingsStat_ModeOnlyChangeIsAChange(t *testing.T) {
	dir := t.TempDir()
	for i := range 20 {
		path := filepath.Join(dir, strings.Repeat("s", i+1))
		if err := os.WriteFile(path, []byte("blocked_paths: []\n"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("Lstat: %v", err)
		}
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		after, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("Lstat: %v", err)
		}
		beforeCtime, _ := settingsCtime(before)
		afterCtime, _ := settingsCtime(after)
		if beforeCtime != afterCtime {
			continue
		}
		if sameSettingsStat(before, nil, after, nil) {
			t.Fatal("sameSettingsStat after a mode-only change = true, want false")
		}
		return
	}
	t.Skip("every chmod moved the change time, so a mode-only change could not be built")
}

func TestSameSettingsStat_CtimeOnlyChangeIsAChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.yaml")
	if err := os.WriteFile(path, []byte("blocked_paths: []\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	if !sameSettingsStat(before, nil, before, nil) {
		t.Fatal("sameSettingsStat(info, info) = false, want true")
	}
	time.Sleep(50 * time.Millisecond)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	after, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	if !after.ModTime().Equal(before.ModTime()) || after.Mode() != before.Mode() || after.Size() != before.Size() {
		t.Fatalf("stat after a same-mode chmod = %v %v %d, want %v %v %d", after.ModTime(), after.Mode(), after.Size(), before.ModTime(), before.Mode(), before.Size())
	}
	if sameSettingsStat(before, nil, after, nil) {
		t.Fatal("sameSettingsStat after a ctime-only change = true, want false")
	}
}

func TestUnsafeSettingsLock(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{&os.PathError{Op: "openat", Err: unix.ELOOP}, true},
		{&os.PathError{Op: "openat", Err: unix.EISDIR}, true},
		{&os.PathError{Op: "openat", Err: unix.ENXIO}, true},
		{&os.PathError{Op: "openat", Err: unix.ENODEV}, true},
		{&os.PathError{Op: "fstat", Err: unix.EINVAL}, true},
		{&os.PathError{Op: "openat", Err: unix.EACCES}, false},
		{&os.PathError{Op: "openat", Err: unix.ENOENT}, false},
		{&os.PathError{Op: "fstat", Err: unix.EIO}, false},
		{&os.PathError{Op: "flock", Err: unix.EINVAL}, false},
		{context.DeadlineExceeded, false},
		{nil, false},
	}
	for _, tc := range cases {
		if got := unsafeSettingsLock(tc.err); got != tc.want {
			t.Errorf("unsafeSettingsLock(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestBlockedPathsReread_HeldSidecarDefersPromptlyAndExcludesPersist(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t)
	f.writeProject(t, "p1")
	blocked := f.blocked(t, true)
	notices := recordNotices(blocked)
	requireBlockedEntries(t, blocked, f.fromProject("p1"))

	release, reason, err := locks.TryAcquire(f.projectFile + ".lock")
	if release == nil {
		t.Fatalf("TryAcquire = %q, %v; want the lock", reason, err)
	}
	f.editProject(t, "p1", "p2")
	checkWithin(t, blocked)
	requireBlockedEntries(t, blocked, f.fromProject("p1"))
	requireDegraded(t, blocked, notices, false)
	if reason, _, err := config.Persist(f.projectFile, "blocked_paths", []any{}); reason != config.ReasonLockTimeout {
		t.Fatalf("Persist with the sidecar held = %q, %v; want %q", reason, err, config.ReasonLockTimeout)
	}

	release()
	requireBlockedEntries(t, blocked, f.fromProject("p1", "p2"))
	requireDegraded(t, blocked, notices, false)
}

func TestBlockedPathsReread_HeldSidecarExcludesPersistWhileReading(t *testing.T) {
	cases := map[string]struct {
		file   func(rereadFixture) string
		edit   func(rereadFixture, *testing.T)
		after  func(rereadFixture) [][]permissions.BlockedEntry
	}{
		"project": {
			file: func(f rereadFixture) string { return f.projectFile },
			edit: func(f rereadFixture, t *testing.T) { f.editProject(t, "p1", "p2") },
			after: func(f rereadFixture) [][]permissions.BlockedEntry {
				return [][]permissions.BlockedEntry{f.fromProject("p1", "p2"), f.fromLocal("l1")}
			},
		},
		"local": {
			file: func(f rereadFixture) string { return f.localFile },
			edit: func(f rereadFixture, t *testing.T) { f.editLocal(t, "l1", "l2") },
			after: func(f rereadFixture) [][]permissions.BlockedEntry {
				return [][]permissions.BlockedEntry{f.fromProject("p1"), f.fromLocal("l1", "l2")}
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRereadFixture(t)
			f.writeGlobal(t)
			f.writeProject(t, "p1")
			f.writeLocal(t, "l1")
			blocked := f.blocked(t, true)
			notices := recordNotices(blocked)
			requireBlockedEntries(t, blocked, f.fromProject("p1"), f.fromLocal("l1"))

			target := tc.file(f)
			read := false
			real := readHeldSettings
			readHeldSettings = func(parent *os.File, name string) ([]byte, fs.FileInfo, error) {
				if name == filepath.Base(target) {
					read = true
					if reason, _, err := config.Persist(target, "blocked_paths", []any{}); reason != config.ReasonLockTimeout {
						t.Errorf("Persist inside the reread = %q, %v; want %q", reason, err, config.ReasonLockTimeout)
					}
				}
				return real(parent, name)
			}
			t.Cleanup(func() { readHeldSettings = real })

			tc.edit(f, t)
			requireBlockedEntries(t, blocked, tc.after(f)...)
			requireDegraded(t, blocked, notices, false)
			if !read {
				t.Fatal("the reread never read the changed file under the sidecar")
			}
			readHeldSettings = real
			if reason, _, err := config.Persist(target, "blocked_paths", config.BlockedPathAdd(f.home, f.paths([]string{"x"})[0], "")); reason != config.ReasonNone || err != nil {
				t.Fatalf("Persist after the reread = %q, %v; want %q", reason, err, config.ReasonNone)
			}
		})
	}
}

func TestBlockedPathsReread_SymlinkedSettingsFolderCreatesNothingInItsTarget(t *testing.T) {
	f := newRereadFixture(t)
	target := declaredScopeDir(t)
	if err := os.Symlink(target, filepath.Join(f.project, ".codemeld")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	f.writeGlobal(t)
	f.writeProject(t, "p1")
	f.writeLocal(t, "l1")
	blocked := f.blocked(t, true)
	notices := recordNotices(blocked)
	listing := dirNames(t, target)
	requireBlockedEntries(t, blocked, f.fromProject("p1"), f.fromLocal("l1"))

	f.editProject(t, "p1", "p2")
	requireBlockedEntries(t, blocked, f.fromProject("p1", "p2"), f.fromLocal("l1"))
	f.editLocal(t, "l2")
	requireBlockedEntries(t, blocked, f.fromProject("p1", "p2"), f.fromLocal("l2"))
	requireDegraded(t, blocked, notices, false)
	if got := dirNames(t, target); !slices.Equal(got, listing) {
		t.Fatalf("link target listing = %q, want %q", got, listing)
	}
}

func TestBlockedPathsReread_MissingOrNonDirectorySettingsFolderCreatesNothing(t *testing.T) {
	cases := map[string]func(t *testing.T, codemeld string){
		"missing": func(*testing.T, string) {},
		"regular file": func(t *testing.T, codemeld string) {
			if err := os.WriteFile(codemeld, []byte("x"), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRereadFixture(t)
			f.writeGlobal(t, "g1")
			setup(t, filepath.Join(f.project, ".codemeld"))
			blocked := f.blocked(t, true)
			notices := recordNotices(blocked)
			listing := dirNames(t, f.project)
			requireBlockedEntries(t, blocked, f.fromGlobal("g1"))

			f.editGlobal(t, "g2")
			requireBlockedEntries(t, blocked, f.fromGlobal("g2"))
			requireDegraded(t, blocked, notices, false)
			if got := dirNames(t, f.project); !slices.Equal(got, listing) {
				t.Fatalf("project listing = %q, want %q", got, listing)
			}
			if info, err := os.Lstat(filepath.Join(f.project, ".codemeld")); err == nil && info.IsDir() {
				t.Fatal("the reread created a .codemeld folder")
			}
		})
	}
}

func TestBlockedPathsReread_ReplacedSettingsFolderIsNeverReadUnderTheHeldSidecar(t *testing.T) {
	for _, restore := range []bool{false, true} {
		t.Run(map[bool]string{false: "replaced", true: "swapped and restored"}[restore], func(t *testing.T) {
			f := newRereadFixture(t)
			f.writeGlobal(t)
			f.writeProject(t, "p1")
			blocked := f.blocked(t, true)
			requireBlockedEntries(t, blocked, f.fromProject("p1"))

			dir := filepath.Dir(f.projectFile)
			original, replacement := filepath.Join(f.project, "original"), filepath.Join(f.project, "replacement")
			if err := os.Mkdir(replacement, 0o700); err != nil {
				t.Fatalf("Mkdir: %v", err)
			}
			if err := os.WriteFile(filepath.Join(replacement, "settings.yaml"), []byte(blockedYAML(f.paths([]string{"r"})...)), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			f.editProject(t, "p1", "p2")

			rename := func(from, to string) {
				if err := os.Rename(from, to); err != nil {
					t.Errorf("Rename %s: %v", from, err)
				}
			}
			swapped := false
			real := readHeldSettings
			readHeldSettings = func(parent *os.File, name string) ([]byte, fs.FileInfo, error) {
				if swapped {
					return real(parent, name)
				}
				swapped = true
				rename(dir, original)
				rename(replacement, dir)
				data, info, err := real(parent, name)
				if restore {
					rename(dir, replacement)
					rename(original, dir)
				}
				return data, info, err
			}
			t.Cleanup(func() { readHeldSettings = real })

			if !restore {
				requireBlockedEntries(t, blocked, f.fromProject("p1"))
				requireBlockedEntries(t, blocked, f.fromProject("r"))
				return
			}
			requireBlockedEntries(t, blocked, f.fromProject("p1", "p2"))
			if !swapped {
				t.Fatal("the reread never read the held folder")
			}
		})
	}
}

func TestReadSettingsAt(t *testing.T) {
	dir := declaredScopeDir(t)
	parent, err := openSettingsDir(dir)
	if err != nil {
		t.Fatalf("openSettingsDir: %v", err)
	}
	t.Cleanup(func() { _ = parent.Close() })
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	read := func(name string) (data []byte, info fs.FileInfo, err error) {
		t.Helper()
		within(t, "readSettingsAt", func() { data, info, err = readSettingsAt(parent, name) })
		return data, info, err
	}

	write("valid", []byte("blocked_paths: []\n"))
	if data, info, err := read("valid"); err != nil || string(data) != "blocked_paths: []\n" || info.Size() != int64(len(data)) {
		t.Fatalf("valid = %q, %v, %v", data, info, err)
	}
	if _, _, err := read("absent"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("absent err = %v, want not-exist", err)
	}
	mkfifo(t, filepath.Join(dir, "fifo"))
	if _, _, err := read("fifo"); !errors.Is(err, errSettingsUnreadable) {
		t.Fatalf("FIFO err = %v, want %v", err, errSettingsUnreadable)
	}
	if err := os.Symlink(filepath.Join(dir, "valid"), filepath.Join(dir, "link")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if data, _, err := read("link"); err == nil || errors.Is(err, fs.ErrNotExist) || data != nil {
		t.Fatalf("symlink = %q, %v; want a read failure", data, err)
	}
	write("oversized", bytes.Repeat([]byte("#"), maxSettingsBytes+1))
	if _, _, err := read("oversized"); !errors.Is(err, errSettingsUnreadable) {
		t.Fatalf("oversized err = %v, want %v", err, errSettingsUnreadable)
	}
	if os.Geteuid() != 0 {
		write("unreadable", nil)
		if err := os.Chmod(filepath.Join(dir, "unreadable"), 0o000); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		if _, _, err := read("unreadable"); err == nil || errors.Is(err, fs.ErrNotExist) || errors.Is(err, errSettingsChanged) {
			t.Fatalf("unreadable err = %v, want a read failure", err)
		}
	}

	mid := func(during func()) {
		real := readSettingsBytes
		readSettingsBytes = func(f *os.File, limit int64) ([]byte, error) {
			during()
			return real(f, limit)
		}
		t.Cleanup(func() { readSettingsBytes = real })
	}
	write("grows", []byte("blocked_paths: []\n"))
	mid(func() {
		file, err := os.OpenFile(filepath.Join(dir, "grows"), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Errorf("OpenFile: %v", err)
			return
		}
		defer func() { _ = file.Close() }()
		if _, err := file.WriteString("\n"); err != nil {
			t.Errorf("WriteString: %v", err)
		}
	})
	if data, _, err := read("grows"); !errors.Is(err, errSettingsChanged) || data != nil {
		t.Fatalf("growing file = %q, %v; want %v", data, err, errSettingsChanged)
	}

	write("replaced", []byte("blocked_paths: []\n"))
	write("replacement", []byte("blocked_paths: [x]"))
	mid(func() {
		if err := os.Rename(filepath.Join(dir, "replacement"), filepath.Join(dir, "replaced")); err != nil {
			t.Errorf("Rename: %v", err)
		}
	})
	if data, _, err := read("replaced"); !errors.Is(err, errSettingsChanged) || data != nil {
		t.Fatalf("atomically replaced file = %q, %v; want %v", data, err, errSettingsChanged)
	}
}

func TestRecoveryBlockedPaths_ReadsEveryAdmittedLayerAndIgnoresAnUnapprovedProject(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t, "g")
	f.writeProject(t, "p")
	f.writeLocal(t, "l")

	trusted, err := recoveryBlockedPaths(f.home, f.project, true)
	if err != nil {
		t.Fatalf("recoveryBlockedPaths(trusted): %v", err)
	}
	requireBlockedEntries(t, trusted, f.fromGlobal("g"), f.fromProject("p"), f.fromLocal("l"))

	untrusted, err := recoveryBlockedPaths(f.home, f.project, false)
	if err != nil {
		t.Fatalf("recoveryBlockedPaths(untrusted): %v", err)
	}
	requireBlockedEntries(t, untrusted, f.fromGlobal("g"))
}

func TestRecoveryBlockedPaths_PicksUpAnAdmittedLayerCreatedAfterLaunch(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t, "g")

	before, err := recoveryBlockedPaths(f.home, f.project, true)
	if err != nil {
		t.Fatalf("recoveryBlockedPaths with no project layers: %v, want a confirmed absence to be no error", err)
	}
	requireBlockedEntries(t, before, f.fromGlobal("g"))

	f.writeLocal(t, "l")
	after, err := recoveryBlockedPaths(f.home, f.project, true)
	if err != nil {
		t.Fatalf("recoveryBlockedPaths after the local layer appeared: %v", err)
	}
	requireBlockedEntries(t, after, f.fromGlobal("g"), f.fromLocal("l"))
}

func TestRecoveryBlockedPaths_FailsOnAnUnsettledSettingsRead(t *testing.T) {
	for _, tc := range []struct {
		name     string
		deferred bool
		stage    func(t *testing.T, f rereadFixture)
	}{
		{"a busy settings lock", true, func(t *testing.T, f rereadFixture) {
			parent, err := os.Open(filepath.Dir(f.localFile))
			if err != nil {
				t.Fatalf("open the settings folder: %v", err)
			}
			t.Cleanup(func() { _ = parent.Close() })
			release, _, err := locks.AcquireAt(parent, filepath.Base(f.localFile)+".lock", 0)
			if err != nil {
				t.Fatalf("take the settings lock: %v", err)
			}
			t.Cleanup(release)
		}},
		{"an unsafe settings lock", false, func(t *testing.T, f rereadFixture) {
			if err := os.Symlink(filepath.Join(f.outside, "elsewhere"), f.localFile+".lock"); err != nil {
				t.Fatalf("plant the lock symlink: %v", err)
			}
		}},
		{"a read that raced a replacement", true, func(t *testing.T, _ rereadFixture) {
			real := readHeldSettings
			readHeldSettings = func(*os.File, string) ([]byte, fs.FileInfo, error) { return nil, nil, errSettingsChanged }
			t.Cleanup(func() { readHeldSettings = real })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRereadFixture(t)
			f.writeGlobal(t, "g")
			f.writeLocal(t, "l")
			watcher := f.blocked(t, true)
			tc.stage(t, f)

			if _, err := recoveryBlockedPaths(f.home, f.project, true); err == nil {
				t.Fatalf("recoveryBlockedPaths = nil error, want the refresh to fail")
			}
			if current := watcher.Current(); current.Degraded() == tc.deferred {
				t.Fatalf("watcher degraded = %v, want %v", current.Degraded(), !tc.deferred)
			}
		})
	}
}

func TestRecoveryBlockedPaths_RequiresTheGlobalLayer(t *testing.T) {
	f := newRereadFixture(t)
	if _, err := recoveryBlockedPaths(f.home, f.project, false); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("recoveryBlockedPaths with no global settings = %v, want a missing-file failure", err)
	}
	writeGlobalSettings(t, f.home, "blocked_paths: [", 0o600)
	if _, err := recoveryBlockedPaths(f.home, f.project, false); err == nil {
		t.Fatalf("recoveryBlockedPaths with broken global settings = nil error, want a failure")
	}
}

func TestRecoveryPolicy_AnInvalidAdmittedLayerMakesTheListUnavailable(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t, "g")
	writeLocalProjectSettings(t, f.project, "blocked_paths: [")
	global, err := defaultLoadGlobalSettings(f.home)
	if err != nil {
		t.Fatalf("defaultLoadGlobalSettings: %v", err)
	}

	if policy := recoveryPolicy(f.home, f.project, global, true); policy.Blocked != nil || policy.Unavailable == "" {
		t.Fatalf("trusted policy = %+v, want the invalid local layer to make the list unavailable", policy)
	}
	policy := recoveryPolicy(f.home, f.project, global, false)
	if policy.Blocked == nil || policy.Unavailable != "" {
		t.Fatalf("untrusted policy = %+v, want the unapproved layer never read", policy)
	}
	requireBlockedEntries(t, policy.Blocked, f.fromGlobal("g"))
}

func TestRecoverChildJournals_ASymlinkedSettingsFolderHoldsRecoveryUntilItCanBeLocked(t *testing.T) {
	home, project, real := realPath(t, t.TempDir()), realPath(t, t.TempDir()), realPath(t, t.TempDir())
	writeGlobalSettings(t, home, blockedYAML(), 0o600)
	target := filepath.Join(project, "a.txt")
	if err := os.WriteFile(target, []byte("ORIGINAL\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	journal := killedChildJournal(t, home, project, target)
	record := filepath.Join(journal, "journal.json")
	settingsDir := filepath.Dir(config.LocalSettingsPath(project))
	name := filepath.Base(config.LocalSettingsPath(project))
	if err := os.WriteFile(filepath.Join(real, name), []byte(blockedYAML()), 0o600); err != nil {
		t.Fatalf("write the settings file: %v", err)
	}
	if err := os.Symlink(real, settingsDir); err != nil {
		t.Fatalf("link the settings folder: %v", err)
	}
	parent, err := os.Open(real)
	if err != nil {
		t.Fatalf("open the real settings folder: %v", err)
	}
	t.Cleanup(func() { _ = parent.Close() })
	release, _, err := locks.AcquireAt(parent, name+".lock", 0)
	if err != nil {
		t.Fatalf("take the settings lock: %v", err)
	}
	before, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("read the journal record: %v", err)
	}

	if _, err := recoveryBlockedPaths(home, project, true); err == nil {
		t.Fatalf("recoveryBlockedPaths = nil error, want a settings folder that can't be locked to be unavailable")
	}
	var stderr strings.Builder
	recoverChildJournals(home, project, map[string]any{}, trust.Decision{Trusted: true}, strings.NewReader("r\n"), &stderr, true)

	if strings.Contains(stderr.String(), "Keep, put back, or decide later?") {
		t.Fatalf("stderr = %q, want no question while the list is unavailable", stderr.String())
	}
	if after, err := os.ReadFile(record); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("journal record = %q (err=%v), want it unchanged", after, err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "CHILD\n" {
		t.Fatalf("%s = %q (err=%v), want it untouched", target, got, err)
	}

	release()
	if err := os.Remove(settingsDir); err != nil {
		t.Fatalf("remove the settings folder link: %v", err)
	}
	writeLocalProjectSettings(t, project, blockedYAML())
	stderr.Reset()
	recoverChildJournals(home, project, map[string]any{}, trust.Decision{Trusted: true}, strings.NewReader(""), &stderr, true)

	if got, err := os.ReadFile(target); err != nil || string(got) != "ORIGINAL\n" {
		t.Fatalf("%s = %q (err=%v), want a healthy launch to put it back; stderr = %q", target, got, err, stderr.String())
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatalf("stat the journal record: %v, want it removed after the retry", err)
	}
}

func liveFoldersReader(t *testing.T, f rereadFixture, layerPaths []string, home ...string) *writableFoldersReader {
	t.Helper()
	cache, err := config.NewCache(map[string]any{}, f.project, layerPaths, home...)
	if err != nil {
		t.Fatalf("config.NewCache: %v", err)
	}
	return newWritableFoldersReader(cache)
}

func admittedFoldersReader(t *testing.T, folder string) (rereadFixture, *writableFoldersReader) {
	t.Helper()
	f := newRereadFixture(t)
	f.writeGlobal(t)
	writeProjectSettings(t, f.project, writableFoldersYAML(folder))
	return f, liveFoldersReader(t, f, []string{f.global, f.projectFile}, f.home)
}

func requireLiveFolders(t *testing.T, r *writableFoldersReader, want ...string) {
	t.Helper()
	if got := r.current(); !slices.Equal(got, want) {
		t.Fatalf("live writable folders = %v, want %v", got, want)
	}
}

func countSettingsReads(t *testing.T) (reads *atomic.Int32, fail *atomic.Bool) {
	t.Helper()
	reads, fail = &atomic.Int32{}, &atomic.Bool{}
	real := readHeldSettings
	readHeldSettings = func(parent *os.File, name string) ([]byte, fs.FileInfo, error) {
		reads.Add(1)
		if fail.Load() {
			return nil, nil, errSettingsChanged
		}
		return real(parent, name)
	}
	t.Cleanup(func() { readHeldSettings = real })
	return reads, fail
}

func TestWritableFoldersReader_FailuresGrantNothingUntilValidSettingsReturn(t *testing.T) {
	rewrite := func(t *testing.T, f rereadFixture, next string) func() {
		return func() { writeProjectSettings(t, f.project, writableFoldersYAML(next)) }
	}
	cases := map[string]func(t *testing.T, f rereadFixture, next string) (restore func()){
		"malformed YAML": func(t *testing.T, f rereadFixture, next string) func() {
			rewriteSettings(t, f.projectFile, "writable_folders: [\n")
			return rewrite(t, f, next)
		},
		"schema rejection": func(t *testing.T, f rereadFixture, next string) func() {
			rewriteSettings(t, f.projectFile, "attribution: false\n"+writableFoldersYAML(next))
			return rewrite(t, f, next)
		},
		"deleted": func(t *testing.T, f rereadFixture, next string) func() {
			if err := os.Remove(f.projectFile); err != nil {
				t.Fatalf("remove: %v", err)
			}
			return rewrite(t, f, next)
		},
		"stat failure": func(t *testing.T, f rereadFixture, next string) func() {
			if os.Geteuid() == 0 {
				t.Skip("root ignores folder permissions")
			}
			dir := filepath.Dir(f.projectFile)
			if err := os.Chmod(dir, 0); err != nil {
				t.Fatalf("chmod: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
			return func() {
				if err := os.Chmod(dir, 0o755); err != nil {
					t.Fatalf("chmod: %v", err)
				}
				rewrite(t, f, next)()
			}
		},
		"held lock": func(t *testing.T, f rereadFixture, next string) func() {
			release, reason, err := locks.TryAcquire(f.projectFile + ".lock")
			if release == nil {
				t.Fatalf("TryAcquire = %q, %v; want the lock", reason, err)
			}
			t.Cleanup(release)
			rewriteSettings(t, f.projectFile, writableFoldersYAML(next))
			return release
		},
		"unsettled read": func(t *testing.T, f rereadFixture, next string) func() {
			_, fail := countSettingsReads(t)
			fail.Store(true)
			rewriteSettings(t, f.projectFile, writableFoldersYAML(next))
			return func() { fail.Store(false) }
		},
	}
	for name, breakSettings := range cases {
		t.Run(name, func(t *testing.T) {
			first, next := declaredScopeDir(t), declaredScopeDir(t)
			f, r := admittedFoldersReader(t, first)
			requireLiveFolders(t, r, first)

			restore := breakSettings(t, f, next)
			requireLiveFolders(t, r)
			requireLiveFolders(t, r)

			restore()
			requireLiveFolders(t, r, next)
		})
	}
}

func TestWritableFoldersReader_StatGatesTheReread(t *testing.T) {
	folder := declaredScopeDir(t)
	f, r := admittedFoldersReader(t, folder)
	reads, _ := countSettingsReads(t)
	step := func(state string, wantReads int32) {
		t.Helper()
		requireLiveFolders(t, r, folder)
		if got := reads.Load(); got != wantReads {
			t.Fatalf("%s: settings reads = %d, want %d", state, got, wantReads)
		}
	}
	step("first", 1)
	step("unchanged", 1)

	info, err := os.Lstat(f.projectFile)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	later := info.ModTime().Add(time.Second)
	if err := os.Chtimes(f.projectFile, later, later); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	step("mtime", 2)

	writeAt := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(writableFoldersYAML(folder)+"\n"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := os.Chtimes(path, later, later); err != nil {
			t.Fatalf("Chtimes: %v", err)
		}
	}
	writeAt(f.projectFile)
	step("size", 3)

	writeAt(f.projectFile + ".new")
	if err := os.Rename(f.projectFile+".new", f.projectFile); err != nil {
		t.Fatalf("rename: %v", err)
	}
	step("identity", 4)
}

func TestWritableFoldersReader_AFailureForcesARereadWhenThePriorMetadataReturns(t *testing.T) {
	folder := declaredScopeDir(t)
	f, r := admittedFoldersReader(t, folder)
	reads, fail := countSettingsReads(t)
	requireLiveFolders(t, r, folder)
	original, err := os.Lstat(f.projectFile)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	content := writableFoldersYAML(folder)

	fail.Store(true)
	rewriteSettings(t, f.projectFile, strings.Repeat("#", len(content)-1)+"\n")
	requireLiveFolders(t, r)
	fail.Store(false)

	if err := os.WriteFile(f.projectFile, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Chtimes(f.projectFile, original.ModTime(), original.ModTime()); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	before := reads.Load()
	requireLiveFolders(t, r, folder)
	if got := reads.Load(); got != before+1 {
		t.Fatalf("settings reads = %d, want %d: a failure must not leave a reusable success", got, before+1)
	}
}

func TestWritableFoldersReader_HoldsNoLockAfterTheObservation(t *testing.T) {
	folder := declaredScopeDir(t)
	f, r := admittedFoldersReader(t, folder)
	requireLiveFolders(t, r, folder)
	release, reason, err := locks.TryAcquire(f.projectFile + ".lock")
	if release == nil {
		t.Fatalf("TryAcquire after the read = %q, %v; want the sidecar free", reason, err)
	}
	release()

	next := declaredScopeDir(t)
	rewriteSettings(t, f.projectFile, writableFoldersYAML(next))
	requireLiveFolders(t, r, next)
}

func TestWritableFoldersReader_AFileChangedDuringTheReadGrantsNothing(t *testing.T) {
	first, next := declaredScopeDir(t), declaredScopeDir(t)
	f, r := admittedFoldersReader(t, first)
	requireLiveFolders(t, r, first)

	real := readSettingsBytes
	readSettingsBytes = func(file *os.File, limit int64) ([]byte, error) {
		readSettingsBytes = real
		if err := bumpSettings(f.projectFile, writableFoldersYAML(next, first)); err != nil {
			t.Errorf("rewrite during the read: %v", err)
		}
		return real(file, limit)
	}
	t.Cleanup(func() { readSettingsBytes = real })
	rewriteSettings(t, f.projectFile, writableFoldersYAML(next))
	requireLiveFolders(t, r)

	requireLiveFolders(t, r, next, first)
}

func TestWritableFoldersReader_AReplacedSettingsFolderDuringTheReadGrantsNothing(t *testing.T) {
	first, next := declaredScopeDir(t), declaredScopeDir(t)
	f, r := admittedFoldersReader(t, first)
	requireLiveFolders(t, r, first)

	dir := filepath.Dir(f.projectFile)
	real := readHeldSettings
	readHeldSettings = func(parent *os.File, name string) ([]byte, fs.FileInfo, error) {
		readHeldSettings = real
		if err := os.Rename(dir, dir+".old"); err != nil {
			t.Errorf("move the settings folder: %v", err)
		}
		writeProjectSettings(t, f.project, writableFoldersYAML(next))
		return real(parent, name)
	}
	t.Cleanup(func() { readHeldSettings = real })
	rewriteSettings(t, f.projectFile, writableFoldersYAML(first, next))
	requireLiveFolders(t, r)

	requireLiveFolders(t, r, next)
}

func TestWritableFoldersReader_PublishesTheMetadataOfTheFileItRead(t *testing.T) {
	first, next := declaredScopeDir(t), declaredScopeDir(t)
	f, r := admittedFoldersReader(t, first)

	real := readHeldSettings
	readHeldSettings = func(parent *os.File, name string) ([]byte, fs.FileInfo, error) {
		readHeldSettings = real
		data, info, err := real(parent, name)
		if err := bumpSettings(f.projectFile, writableFoldersYAML(next)); err != nil {
			t.Errorf("rewrite after the read: %v", err)
		}
		return data, info, err
	}
	t.Cleanup(func() { readHeldSettings = real })
	requireLiveFolders(t, r, first)

	requireLiveFolders(t, r, next)
}

func TestWritableFoldersReader_AConcurrentCallWaitsForAFailedRefreshThenRecovers(t *testing.T) {
	first, next := declaredScopeDir(t), declaredScopeDir(t)
	f, r := admittedFoldersReader(t, first)
	requireLiveFolders(t, r, first)

	entered, proceed := make(chan struct{}), make(chan struct{})
	var reads atomic.Int32
	real := readHeldSettings
	readHeldSettings = func(parent *os.File, name string) ([]byte, fs.FileInfo, error) {
		if reads.Add(1) == 1 {
			close(entered)
			<-proceed
			return nil, nil, errSettingsChanged
		}
		return real(parent, name)
	}
	t.Cleanup(func() { readHeldSettings = real })
	rewriteSettings(t, f.projectFile, writableFoldersYAML(next))

	failed, recovered := make(chan []string, 1), make(chan []string, 1)
	go func() { failed <- r.current() }()
	<-entered
	go func() { recovered <- r.current() }()
	select {
	case got := <-recovered:
		t.Fatalf("the second call returned %v while the first refresh was still reading", got)
	case <-time.After(50 * time.Millisecond):
	}
	close(proceed)

	if got := <-failed; len(got) != 0 {
		t.Fatalf("failed refresh = %v, want no folders", got)
	}
	if got := <-recovered; !slices.Equal(got, []string{next}) {
		t.Fatalf("recovered refresh = %v, want [%s] and never the stale [%s]", got, next, first)
	}
	if reads.Load() != 2 {
		t.Fatalf("settings reads = %d, want 2", reads.Load())
	}
}

func TestWritableFoldersReader_OnlyTheAdmittedProjectLayerContributes(t *testing.T) {
	cases := map[string]func(t *testing.T, f rereadFixture, folder string) *writableFoldersReader{
		"unapproved project approved later": func(t *testing.T, f rereadFixture, folder string) *writableFoldersReader {
			writeProjectSettings(t, f.project, writableFoldersYAML(folder))
			r := liveFoldersReader(t, f, []string{f.global}, f.home)
			f.trust(t)
			rewriteSettings(t, f.projectFile, writableFoldersYAML(folder, f.outside))
			return r
		},
		"settings created after a nothing-covered launch": func(t *testing.T, f rereadFixture, folder string) *writableFoldersReader {
			r := liveFoldersReader(t, f, []string{f.global}, f.home)
			writeProjectSettings(t, f.project, writableFoldersYAML(folder))
			f.trust(t)
			return r
		},
		"local layer": func(t *testing.T, f rereadFixture, folder string) *writableFoldersReader {
			writeLocalProjectSettings(t, f.project, writableFoldersYAML(folder))
			return liveFoldersReader(t, f, []string{f.global, f.localFile}, f.home)
		},
		"global layer": func(t *testing.T, f rereadFixture, folder string) *writableFoldersReader {
			writeProjectSettings(t, f.project, writableFoldersYAML())
			r := liveFoldersReader(t, f, []string{f.global, f.projectFile}, f.home)
			writeGlobalSettings(t, f.home, writableFoldersYAML(folder), 0o600)
			writeLocalProjectSettings(t, f.project, writableFoldersYAML(folder))
			return r
		},
		"absent list": func(t *testing.T, f rereadFixture, _ string) *writableFoldersReader {
			writeProjectSettings(t, f.project, blockedYAML())
			return liveFoldersReader(t, f, []string{f.global, f.projectFile}, f.home)
		},
		"empty list": func(t *testing.T, f rereadFixture, _ string) *writableFoldersReader {
			writeProjectSettings(t, f.project, writableFoldersYAML())
			return liveFoldersReader(t, f, []string{f.global, f.projectFile}, f.home)
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRereadFixture(t)
			f.writeGlobal(t)
			r := setup(t, f, declaredScopeDir(t))
			requireLiveFolders(t, r)
			requireLiveFolders(t, r)
		})
	}
}

func TestWritableFoldersReader_ParsesSilentlyWithTheLaunchHome(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t)
	inHome := filepath.Join(f.home, "work")
	if err := os.Mkdir(inHome, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	sibling := declaredScopeDir(t)
	writeProjectSettings(t, f.project, writableFoldersYAML("~/work", filepath.Join(f.project, ".codemeld", "inside"), "relative", sibling))
	t.Setenv("HOME", declaredScopeDir(t))

	read, write, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	stderr := os.Stderr
	os.Stderr = write
	t.Cleanup(func() { os.Stderr = stderr })
	r := liveFoldersReader(t, f, []string{f.global, f.projectFile}, f.home)
	requireLiveFolders(t, r, inHome, sibling)
	rewriteSettings(t, f.projectFile, writableFoldersYAML("~/work", "relative", sibling))
	requireLiveFolders(t, r, inHome, sibling)
	os.Stderr = stderr
	_ = write.Close()
	var printed bytes.Buffer
	if _, err := printed.ReadFrom(read); err != nil {
		t.Fatalf("read stderr: %v", err)
	}
	if printed.Len() != 0 {
		t.Fatalf("stderr = %q, want no notices from the live reads", printed.String())
	}

	for name, home := range map[string][]string{"omitted": nil, "empty": {""}} {
		if got := liveFoldersReader(t, f, []string{f.global, f.projectFile}, home...).current(); len(got) != 0 {
			t.Fatalf("%s launch home: live writable folders = %v, want none", name, got)
		}
	}
}

func outsideEntrySubjects(r *writableFoldersReader) []string {
	var subjects []string
	for _, e := range r.outsideSandboxEntries() {
		subjects = append(subjects, e.Subject)
	}
	return subjects
}

func outsideReader(t *testing.T, f rereadFixture, layerPaths []string, admitted bool) *writableFoldersReader {
	t.Helper()
	cache, err := config.NewCache(map[string]any{}, f.project, layerPaths, f.home)
	if err != nil {
		t.Fatalf("config.NewCache: %v", err)
	}
	cache.SetLocalAdmitted(admitted)
	return newWritableFoldersReader(cache)
}

func TestWritableFoldersReader_OutsideSandboxEntries(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t)
	writeLocalProjectSettings(t, f.project, "outside_sandbox_commands: [\"mise run check\"]\n")

	if got := outsideEntrySubjects(outsideReader(t, f, []string{f.global}, false)); got != nil {
		t.Fatalf("project not approved at launch: entries = %v, want none", got)
	}

	r := outsideReader(t, f, []string{f.global}, true)
	entries := r.outsideSandboxEntries()
	want := permissions.PermissionEntry{Kind: "direct", Subject: "mise run check", PathScope: "*", GrantKind: "global"}
	if len(entries) != 1 || entries[0] != want {
		t.Fatalf("local file with no committed settings.yaml: entries = %+v, want [%+v]", entries, want)
	}

	rewriteSettings(t, f.localFile, "outside_sandbox_commands: [\"go test :*\"]\n")
	if got := outsideEntrySubjects(r); !slices.Equal(got, []string{"go test :*"}) {
		t.Fatalf("after change: entries = %v, want the re-read [go test :*]", got)
	}
	rewriteSettings(t, f.localFile, "outside_sandbox_commands: []\n")
	if got := outsideEntrySubjects(r); got != nil {
		t.Fatalf("after removal: entries = %v, want none", got)
	}
	rewriteSettings(t, f.localFile, "outside_sandbox_commands: [\"make :*\"]\n")
	if got := outsideEntrySubjects(r); !slices.Equal(got, []string{"make :*"}) {
		t.Fatalf("after addition: entries = %v, want the re-read [make :*]", got)
	}
	rewriteSettings(t, f.localFile, "outside_sandbox_commands: [\n")
	if got := outsideEntrySubjects(r); got != nil {
		t.Fatalf("malformed file: entries = %v, want none", got)
	}
}

func TestWritableFoldersReader_AdmittedLocalLayerContributes(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t)
	projectFolder, shared, localFolder, edited := declaredScopeDir(t), declaredScopeDir(t), declaredScopeDir(t), declaredScopeDir(t)
	writeLocalProjectSettings(t, f.project, writableFoldersYAML(shared, localFolder))

	if got := outsideReader(t, f, []string{f.global}, false).current(); got != nil {
		t.Fatalf("local file not admitted: live writable folders = %v, want none", got)
	}
	requireLiveFolders(t, outsideReader(t, f, []string{f.global}, true), shared, localFolder)

	writeProjectSettings(t, f.project, writableFoldersYAML(projectFolder, shared))
	r := outsideReader(t, f, []string{f.global, f.projectFile}, true)
	requireLiveFolders(t, r, projectFolder, shared, localFolder)

	rewriteSettings(t, f.localFile, writableFoldersYAML(edited))
	requireLiveFolders(t, r, projectFolder, shared, edited)

	rewriteSettings(t, f.localFile, "writable_folders: [\n")
	requireLiveFolders(t, r, projectFolder, shared)
}

func TestWritableFoldersReader_LocalRereadIsSharedByBothReaders(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t)
	first, second := declaredScopeDir(t), declaredScopeDir(t)
	writeLocalProjectSettings(t, f.project, writableFoldersYAML(first)+"outside_sandbox_commands: [\"make :*\"]\n")
	r := outsideReader(t, f, []string{f.global}, true)

	if got := outsideEntrySubjects(r); !slices.Equal(got, []string{"make :*"}) {
		t.Fatalf("entries = %v, want [make :*]", got)
	}
	requireLiveFolders(t, r, first)

	rewriteSettings(t, f.localFile, writableFoldersYAML(second)+"outside_sandbox_commands: [\"go test :*\"]\n")
	requireLiveFolders(t, r, second)
	if got := outsideEntrySubjects(r); !slices.Equal(got, []string{"go test :*"}) {
		t.Fatalf("entries after change = %v, want [go test :*]", got)
	}

	rewriteSettings(t, f.localFile, writableFoldersYAML(first)+"outside_sandbox_commands: [\"make :*\"]\n")
	if got := outsideEntrySubjects(r); !slices.Equal(got, []string{"make :*"}) {
		t.Fatalf("entries after second change = %v, want [make :*]", got)
	}
	requireLiveFolders(t, r, first)
}

func TestWritableFoldersReader_CommittedOutsideSandboxCommandsAreIgnored(t *testing.T) {
	f := newRereadFixture(t)
	f.writeGlobal(t)
	folder := declaredScopeDir(t)
	writeProjectSettings(t, f.project, writableFoldersYAML(folder)+"outside_sandbox_commands: [\"mise run check\"]\n")

	r := outsideReader(t, f, []string{f.global, f.projectFile}, true)
	if got := outsideEntrySubjects(r); got != nil {
		t.Fatalf("entry only in the committed settings.yaml: entries = %v, want none", got)
	}
	requireLiveFolders(t, r, folder)
}

func TestNewLaunchCache_LocalAdmittedFollowsTheLaunchTrustDecision(t *testing.T) {
	decisions := []struct {
		name     string
		decision trust.Decision
		want     bool
	}{
		{"trusted", trust.Decision{Trusted: true, Reason: trust.ReasonTrusted}, true},
		{"untrusted", trust.Decision{Trusted: false, Reason: trust.ReasonNoRecord}, false},
		{"nothing covered", trust.Decision{Trusted: true, Reason: trust.ReasonNothingCovered}, false},
	}
	for _, d := range decisions {
		for _, committed := range []bool{false, true} {
			name := d.name + "/without committed settings"
			if committed {
				name = d.name + "/with committed settings"
			}
			t.Run(name, func(t *testing.T) {
				root, home := t.TempDir(), t.TempDir()
				var layerPaths []string
				if committed {
					settings := filepath.Join(root, ".codemeld", "settings.yaml")
					if err := os.MkdirAll(filepath.Dir(settings), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(settings, []byte("writable_folders: []\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					layerPaths = []string{settings}
				}
				result := &BootstrapResult{ProjectRoot: root, Home: home, ConfigLayerPaths: layerPaths, TrustDecision: d.decision}
				cache, err := newLaunchCache(result, map[string]any{})
				if err != nil {
					t.Fatalf("newLaunchCache: %v", err)
				}
				if got := cache.LocalAdmitted(); got != d.want {
					t.Fatalf("cache.LocalAdmitted() = %v, want %v", got, d.want)
				}
				if got := newWritableFoldersReader(cache).localAdmitted; got != d.want {
					t.Fatalf("reader localAdmitted = %v, want %v", got, d.want)
				}
			})
		}
	}
}
