package sessionstool_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"codemeld.dev/codemeld/internal/cli"
	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/ids"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/runner"
	"codemeld.dev/codemeld/internal/securitystate"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/sessionstool"
	"codemeld.dev/codemeld/internal/tools"
)

var fixtureTime = time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)

type fixture struct {
	home      string
	project   string
	id        string
	elsewhere string
	turnID    string
	records   int
	store     *sessions.Store
	tool      *sessionstool.Tool
}

func event(t *testing.T, kind string, payload any) sessions.Event {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := events.ValidatePayload(kind, b); err != nil {
		t.Fatalf("%s payload: %v", kind, err)
	}
	return sessions.Event{ID: ids.NewV7(), Kind: kind, Timestamp: fixtureTime, Payload: b}
}

func writeSession(t *testing.T, home, folder string, sess *sessions.Session) string {
	t.Helper()
	dir := filepath.Join(home, ".codemeld", "sessions", sessions.FolderDirName(folder))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "folder"), []byte(folder+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, sess.Metadata.ID+".json")
	data, err := sessions.Marshal(sess)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	turnID, roundID := ids.NewV7(), ids.NewV7()
	var records []sessions.Record
	for i := range 30 {
		records = append(records,
			sessions.Message{ID: ids.NewV7(), Role: "user", Content: sessions.TextContent(fmt.Sprintf("question %d", i)), Timestamp: fixtureTime},
			sessions.Message{ID: ids.NewV7(), Role: "assistant", Content: sessions.TextContent(fmt.Sprintf("answer %d", i)), Timestamp: fixtureTime},
		)
	}
	records = append(records,
		event(t, events.KindProviderRoundTrip, events.ProviderRoundTrip{Provider: "openai", ModelID: "gpt-5.5", DurationMs: 800, TurnID: turnID, RoundID: roundID}),
		event(t, events.KindModelResponse, events.ModelResponse{Provider: "openai", ModelID: "gpt-5.5", InputTokens: 10, OutputTokens: 5, Anomaly: []string{"usage_missing"}}),
		event(t, events.KindTurnTerminal, events.TurnTerminal{TurnID: turnID, RoundID: roundID, Outcome: events.TurnOutcomeCompleted}),
	)
	id := ids.NewV7()
	sess := &sessions.Session{
		Metadata: sessions.Metadata{ID: id, Folder: project, Title: "fixture", StartedAt: fixtureTime, UpdatedAt: fixtureTime, SchemaVersion: sessions.CurrentSchemaVersion},
		Records:  records,
	}
	path := writeSession(t, home, project, sess)
	other := &sessions.Session{
		Metadata: sessions.Metadata{ID: ids.NewV7(), Folder: "/elsewhere", Title: "other", StartedAt: fixtureTime, UpdatedAt: fixtureTime, SchemaVersion: sessions.CurrentSchemaVersion},
		Records:  []sessions.Record{sessions.Message{ID: ids.NewV7(), Role: "user", Content: sessions.TextContent("hi"), Timestamp: fixtureTime}},
	}
	writeSession(t, home, "/elsewhere", other)

	t.Setenv("HOME", home)
	t.Setenv(runner.RunMarkerEnv, "")
	t.Chdir(project)
	store := sessions.New(path, sess)
	tool := sessionstool.New(home, func() *sessions.Store { return store })
	tool.SetBlockedPaths(permissions.NewBlockedPaths(home, nil))
	return fixture{home: home, project: project, id: id, elsewhere: other.Metadata.ID, turnID: turnID, records: len(records), store: store, tool: tool}
}

func writeOtherSession(t *testing.T, home, folder string) (string, string) {
	t.Helper()
	id := ids.NewV7()
	sess := &sessions.Session{
		Metadata: sessions.Metadata{ID: id, Folder: folder, Title: "blocked", StartedAt: fixtureTime, UpdatedAt: fixtureTime, SchemaVersion: sessions.CurrentSchemaVersion},
		Records:  []sessions.Record{sessions.Message{ID: ids.NewV7(), Role: "user", Content: sessions.TextContent("OTHER-CONTENT-MARKER"), Timestamp: fixtureTime}},
	}
	return id, writeSession(t, home, folder, sess)
}

func call(t *testing.T, tool *sessionstool.Tool, args string) (tools.Result, error) {
	t.Helper()
	var decoded map[string]any
	if err := json.Unmarshal([]byte(args), &decoded); err != nil {
		t.Fatal(err)
	}
	return tool.Invoke(context.Background(), decoded)
}

func assertBlocked(t *testing.T, tool *sessionstool.Tool, args, target string, entry permissions.BlockedEntry) {
	t.Helper()
	res, err := call(t, tool, args)
	var refusal *securitystate.Refusal
	if !errors.As(err, &refusal) || len(res.Stdout) != 0 || len(res.Stderr) != 0 {
		t.Fatalf("%s = (%+v, %v), want a blocked refusal and no output", args, res, err)
	}
	want := permissions.BuildBlockedPathDenyEnvelope(target, entry.Path, entry.Source == "")
	if refusal.Source != "blocked_path" || refusal.Subject != "session_report" || refusal.SubjectKind != "tool" ||
		refusal.Entry != entry.Path || refusal.EntrySource != entry.Source || refusal.Envelope != want {
		t.Fatalf("%s refusal = %+v, want entry %+v and envelope %s", args, refusal, entry, want)
	}
}

var byIDReports = []string{"doctor", "show", "permissions", "research", "summary"}

func byID(report, id string) string {
	return `{"report":"` + report + `","session_id":"` + id + `"}`
}

func TestTool_RefusesSessionsOfABlockedFolder(t *testing.T) {
	const source = "/etc/codemeld-test/settings.yaml"
	for _, tc := range []struct {
		name     string
		recorded func(t *testing.T, base string) string
		entry    func(base, recorded, file string) string
		onFile   bool
	}{
		{
			name:     "entry on the folder",
			recorded: func(_ *testing.T, base string) string { return filepath.Join(base, "proj") },
			entry:    func(_, recorded, _ string) string { return recorded },
		},
		{
			name:     "entry on a parent folder",
			recorded: func(_ *testing.T, base string) string { return filepath.Join(base, "proj") },
			entry:    func(base, _, _ string) string { return base },
		},
		{
			name:     "folder recorded through a symlink to a blocked folder",
			recorded: func(t *testing.T, base string) string { return symlinkPair(t, base) },
			entry:    func(base, _, _ string) string { return filepath.Join(base, "real") },
		},
		{
			name: "entry written through a symlink",
			recorded: func(t *testing.T, base string) string {
				symlinkPair(t, base)
				return filepath.Join(base, "real")
			},
			entry: func(base, _, _ string) string { return filepath.Join(base, "link") },
		},
		{
			name:     "entry on the session folder inside the store",
			recorded: func(_ *testing.T, base string) string { return filepath.Join(base, "proj") },
			entry:    func(_, _, file string) string { return filepath.Dir(file) },
			onFile:   true,
		},
		{
			name:     "entry on the session file inside the store",
			recorded: func(_ *testing.T, base string) string { return filepath.Join(base, "proj") },
			entry:    func(_, _, file string) string { return file },
			onFile:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			recorded := tc.recorded(t, base)
			id, file := writeOtherSession(t, f.home, recorded)
			entry := permissions.BlockedEntry{Path: tc.entry(base, recorded, file), Source: source}
			f.tool.SetBlockedPaths(permissions.NewBlockedPaths(f.home, []permissions.BlockedEntry{entry}))
			target := recorded
			if tc.onFile {
				target = file
			}

			for _, report := range byIDReports {
				assertBlocked(t, f.tool, byID(report, id), target, entry)
			}
			stdout, stderr, code := invoke(t, f.tool, `{"report":"list","all":true}`)
			wantLine := "codemeld: sessions list: left out 1 sessions whose folder is blocked by your blocked_paths entry " + entry.Path + "\n"
			if code != 0 || strings.Contains(stdout, id) || !strings.Contains(stdout, f.id) || !strings.Contains(stdout, f.elsewhere) || stderr != wantLine {
				t.Fatalf("list all = (exit %d, stdout %q, stderr %q), want the other sessions and stderr %q", code, stdout, stderr, wantLine)
			}
			if stdout, _, code := invoke(t, f.tool, byID("doctor", f.elsewhere)); code != 0 || !strings.Contains(stdout, f.elsewhere) {
				t.Fatalf("doctor of an unblocked folder = (exit %d, %q), want its report", code, stdout)
			}
		})
	}
}

func symlinkPair(t *testing.T, base string) string {
	t.Helper()
	real, link := filepath.Join(base, "real"), filepath.Join(base, "link")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	return link
}

func TestTool_ListLeavesOutTheCurrentFolderWhenItIsBlocked(t *testing.T) {
	f := newFixture(t)
	unreadable := ids.NewV7()
	dir := filepath.Join(sessions.SessionRoot(f.home), sessions.FolderDirName(f.project))
	if err := os.WriteFile(filepath.Join(dir, unreadable+".json"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	entry := permissions.BlockedEntry{Path: f.project, Source: "/etc/codemeld-test/settings.yaml"}
	f.tool.SetBlockedPaths(permissions.NewBlockedPaths(f.home, []permissions.BlockedEntry{entry}))

	stdout, stderr, code := invoke(t, f.tool, `{"report":"list"}`)
	want := "codemeld: sessions list: left out 1 sessions whose folder is blocked by your blocked_paths entry " + f.project + "\n"
	if code != 0 || strings.Contains(stdout, f.id) || stderr != want {
		t.Fatalf("list = (exit %d, stdout %q, stderr %q), want no sessions and stderr %q", code, stdout, stderr, want)
	}
	assertBlocked(t, f.tool, byID("doctor", f.id), f.project, entry)
}

func TestTool_RefusesEveryReportWhenAnEntryCoversTheStore(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry func(home string) string
	}{
		{"sessions folder", func(home string) string { return filepath.Join(home, ".codemeld", "sessions") }},
		{"codemeld folder", func(home string) string { return filepath.Join(home, ".codemeld") }},
		{"home folder", func(home string) string { return home }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			entry := permissions.BlockedEntry{Path: tc.entry(f.home), Source: "/etc/codemeld-test/settings.yaml"}
			f.tool.SetBlockedPaths(permissions.NewBlockedPaths(f.home, []permissions.BlockedEntry{entry}))
			root := filepath.Join(f.home, ".codemeld", "sessions")
			for _, args := range []string{`{"report":"list"}`, `{"report":"list","all":true}`, byID("doctor", f.id), byID("show", f.elsewhere)} {
				assertBlocked(t, f.tool, args, root, entry)
			}
		})
	}
}

func TestTool_FloorRefusesAnotherFolderInsideTheCodemeldFolder(t *testing.T) {
	f := newFixture(t)
	floor := filepath.Join(f.home, ".codemeld")
	recorded := filepath.Join(floor, "proj")
	id, _ := writeOtherSession(t, f.home, recorded)

	assertBlocked(t, f.tool, byID("doctor", id), recorded, permissions.BlockedEntry{Path: floor})
	stdout, stderr, code := invoke(t, f.tool, `{"report":"list","all":true}`)
	want := "codemeld: sessions list: left out 1 sessions whose folder is inside codemeld's protected folder ~/.codemeld\n"
	if code != 0 || strings.Contains(stdout, id) || !strings.Contains(stdout, f.id) || stderr != want {
		t.Fatalf("list all = (exit %d, stdout %q, stderr %q), want stderr %q", code, stdout, stderr, want)
	}

	store := sessions.New(filepath.Join(t.TempDir(), "running.json"), &sessions.Session{Metadata: sessions.Metadata{ID: ids.NewV7(), Folder: recorded}})
	current := sessionstool.New(f.home, func() *sessions.Store { return store })
	current.SetBlockedPaths(permissions.NewBlockedPaths(f.home, nil))
	if stdout, _, code := invoke(t, current, byID("doctor", id)); code != 0 || !strings.Contains(stdout, id) {
		t.Fatalf("doctor of the current folder's session = (exit %d, %q), want its report", code, stdout)
	}
}

func TestTool_ReadsTheLiveBlockedListAtEachCall(t *testing.T) {
	f := newFixture(t)
	var entries []permissions.BlockedEntry
	f.tool.SetBlockedPaths(permissions.NewLiveBlockedPaths(f.home, f.project, nil, func() permissions.BlockedReload {
		return permissions.BlockedReload{Changed: true, Entries: entries}
	}))
	if stdout, _, code := invoke(t, f.tool, byID("doctor", f.elsewhere)); code != 0 || !strings.Contains(stdout, f.elsewhere) {
		t.Fatalf("doctor before the entry = (exit %d, %q), want the report", code, stdout)
	}
	entry := permissions.BlockedEntry{Path: "/elsewhere", Source: "/etc/codemeld-test/settings.yaml"}
	entries = []permissions.BlockedEntry{entry}
	assertBlocked(t, f.tool, byID("doctor", f.elsewhere), "/elsewhere", entry)
}

func TestTool_UnusableBlockedListRefusesOtherFolders(t *testing.T) {
	for _, tc := range []struct {
		name    string
		blocked func(f fixture) *permissions.BlockedPaths
		message string
	}{
		{
			name:    "unset",
			blocked: func(fixture) *permissions.BlockedPaths { return nil },
			message: "the blocked_paths list is unavailable",
		},
		{
			name: "degraded",
			blocked: func(f fixture) *permissions.BlockedPaths {
				return permissions.NewLiveBlockedPaths(f.home, f.project, nil, func() permissions.BlockedReload {
					return permissions.BlockedReload{Problems: map[string]string{"/etc/codemeld-test/settings.yaml": "cannot be parsed"}}
				})
			},
			message: "the blocked_paths list is broken",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tool := sessionstool.New(f.home, func() *sessions.Store { return f.store })
			if blocked := tc.blocked(f); blocked != nil {
				tool.SetBlockedPaths(blocked)
			}
			stdout, stderr, code := invoke(t, tool, byID("show", f.elsewhere))
			if code == 0 || stdout != "" || !strings.Contains(stderr, tc.message) {
				t.Fatalf("show other folder = (exit %d, stdout %q, stderr %q), want a refusal saying %q", code, stdout, stderr, tc.message)
			}
			stdout, stderr, code = invoke(t, tool, `{"report":"list","all":true}`)
			want := "codemeld: sessions list: left out 1 sessions of other folders because the blocked_paths list is broken\n"
			if code != 0 || strings.Contains(stdout, f.elsewhere) || !strings.Contains(stdout, f.id) || stderr != want {
				t.Fatalf("list all = (exit %d, stdout %q, stderr %q), want only the current folder and stderr %q", code, stdout, stderr, want)
			}
			if stdout, _, code := invoke(t, tool, byID("doctor", f.id)); code != 0 || !strings.Contains(stdout, f.id) {
				t.Fatalf("doctor of the current folder = (exit %d, %q), want its report", code, stdout)
			}
		})
	}
}

func runCLI(t *testing.T, args ...string) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := cli.Run(context.Background(), append([]string{"codemeld", "sessions"}, args...), &stdout, &stderr); code != 0 {
		t.Fatalf("codemeld sessions %v exit %d: %s", args, code, stderr.String())
	}
	return stdout.String()
}

func invoke(t *testing.T, tool *sessionstool.Tool, args string) (string, string, int) {
	t.Helper()
	var decoded map[string]any
	if err := json.Unmarshal([]byte(args), &decoded); err != nil {
		t.Fatal(err)
	}
	res, err := tool.Invoke(context.Background(), decoded)
	if err != nil {
		t.Fatalf("Invoke(%s) error = %v", args, err)
	}
	return string(res.Stdout), string(res.Stderr), res.ExitCode
}

func TestTool_ReportsEqualTheCLIOutput(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		args string
		cli  []string
	}{
		{`{"report":"doctor","session_id":"` + f.id + `"}`, []string{"doctor", f.id}},
		{`{"report":"show","session_id":"` + f.id + `","turn":"` + f.turnID + `"}`, []string{"show", f.id, "--turn", f.turnID}},
		{`{"report":"show","session_id":"` + f.id + `","kind":["turn_terminal","model_response"]}`, []string{"show", f.id, "--kind", "turn_terminal", "--kind", "model_response"}},
		{`{"report":"show","session_id":"` + f.id + `","last":3}`, []string{"show", f.id, "--last", "3"}},
		{`{"report":"show","session_id":"` + f.id + `","last":2147483648}`, []string{"show", f.id, "--last", "2147483648"}},
		{`{"report":"permissions","session_id":"` + f.id + `"}`, []string{"permissions", f.id}},
		{`{"report":"research","session_id":"` + f.id + `"}`, []string{"research", f.id}},
		{`{"report":"summary","session_id":"` + f.id + `"}`, []string{"summary", f.id}},
		{`{"report":"list"}`, []string{"list"}},
		{`{"report":"list","all":true}`, []string{"list", "--all"}},
	} {
		want := runCLI(t, tc.cli...)
		got, stderr, code := invoke(t, f.tool, tc.args)
		if code != 0 || got != want {
			t.Fatalf("%s = (exit %d, stderr %q)\n%s\nwant the CLI output\n%s", tc.args, code, stderr, got, want)
		}
	}
}

func TestTool_ShowWithoutAFilterReturnsTheLast50Records(t *testing.T) {
	f := newFixture(t)
	got, _, code := invoke(t, f.tool, `{"report":"show","session_id":"`+f.id+`"}`)
	notice := fmt.Sprintf("showing the last 50 of %d records; pass turn, kind or last to choose others\n", f.records)
	want := notice + runCLI(t, "show", f.id, "--last", "50")
	if code != 0 || got != want {
		t.Fatalf("show = (exit %d)\n%s\nwant\n%s", code, got, want)
	}
	if !strings.Contains(got, fmt.Sprintf("records: 50 of %d", f.records)) {
		t.Fatalf("show output does not select 50 of %d records:\n%s", f.records, got)
	}
}

func TestTool_ListNamesCurrentFolderSkipsWhenOnlyTheirFileIsBlocked(t *testing.T) {
	f := newFixture(t)
	unreadable := ids.NewV7()
	file := filepath.Join(sessions.SessionRoot(f.home), sessions.FolderDirName(f.project), unreadable+".json")
	if err := os.WriteFile(file, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	entry := permissions.BlockedEntry{Path: file, Source: "/etc/codemeld-test/settings.yaml"}
	f.tool.SetBlockedPaths(permissions.NewBlockedPaths(f.home, []permissions.BlockedEntry{entry}))

	warning := fmt.Sprintf("skipped session %q in folder %q (unreadable or unparseable)", unreadable, f.project)
	for _, args := range []string{`{"report":"list"}`, `{"report":"list","all":true}`} {
		stdout, stderr, code := invoke(t, f.tool, args)
		if code != 0 || !strings.Contains(stderr, warning) || !strings.Contains(stdout, f.id) {
			t.Fatalf("%s = (exit %d, stdout %q, stderr %q), want the sessions and warning %q", args, code, stdout, stderr, warning)
		}
	}
}

func TestTool_ListWarnsAboutUnsafeEntriesOnStderr(t *testing.T) {
	f := newFixture(t)
	root := sessions.SessionRoot(f.home)
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	unreadable := ids.NewV7()
	if err := os.WriteFile(filepath.Join(root, sessions.FolderDirName("/elsewhere"), unreadable+".json"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	duplicate := ids.NewV7()
	for _, folder := range []string{"/dup-a", "/dup-b"} {
		writeSession(t, f.home, folder, &sessions.Session{
			Metadata: sessions.Metadata{ID: duplicate, Folder: folder, StartedAt: fixtureTime, UpdatedAt: fixtureTime, SchemaVersion: sessions.CurrentSchemaVersion},
		})
	}
	stdout, stderr, code := invoke(t, f.tool, `{"report":"list","all":true}`)
	want := "codemeld: sessions list: 3 sessions in other folders could not be listed; run codemeld sessions list --all to see them\n"
	if code != 0 || stderr != want || !strings.Contains(stdout, f.id) {
		t.Fatalf("list all = (exit %d, stdout %q, stderr %q), want the sessions and only stderr %q", code, stdout, stderr, want)
	}

	dir := sessions.FolderDirName(f.project)
	sidecar := filepath.Join(root, dir, "folder")
	if err := os.Remove(sidecar); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(sidecar, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = invoke(t, f.tool, `{"report":"list"}`)
	if code != 0 || !strings.Contains(stderr, fmt.Sprintf("skipped folder %q (unreadable)", dir)) || strings.Contains(stdout, f.id) {
		t.Fatalf("list = (exit %d, stdout %q, stderr %q), want no sessions and a warning for %s", code, stdout, stderr, dir)
	}
}

func TestTool_RefusesArgumentMisuse(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		args, want string
	}{
		{`{"report":"list","session_id":"` + f.id + `"}`, `argument "session_id" does not apply to report "list"`},
		{`{"report":"doctor","session_id":"` + f.id + `","all":true}`, `argument "all" does not apply to report "doctor"`},
		{`{"report":"summary","session_id":"` + f.id + `","turn":"` + f.turnID + `"}`, `argument "turn" does not apply to report "summary"`},
		{`{"report":"export","session_id":"` + f.id + `"}`, `argument "report" must be one of`},
		{`{"report":"doctor","session_id":"` + f.id + `","path":"/etc/passwd"}`, `unknown argument "path"`},
		{`{"report":"doctor"}`, `report "doctor" requires argument "session_id"`},
		{`{"report":"doctor","session_id":"../` + f.id + `"}`, "is not a valid session id"},
		{`{"report":"show","session_id":"` + f.id + `","last":0}`, "--last must be greater than zero"},
		{`{"report":"show","session_id":"` + f.id + `","last":-1}`, "--last must be greater than zero"},
		{`{"report":"show","session_id":"` + f.id + `","last":2.5}`, `argument "last" must be an integer`},
		{`{"report":"show","session_id":"` + f.id + `","last":"3"}`, `argument "last" must be an integer`},
		{`{"report":"show","session_id":"` + f.id + `","last":9223372036854775807}`, `argument "last" must be an integer`},
		{`{"report":"show","session_id":"` + f.id + `","last":1e300}`, `argument "last" must be an integer`},
	} {
		stdout, stderr, code := invoke(t, f.tool, tc.args)
		if code == 0 || stdout != "" || !strings.Contains(stderr, tc.want) {
			t.Fatalf("%s = (exit %d, stdout %q, stderr %q), want a refusal naming %q", tc.args, code, stdout, stderr, tc.want)
		}
	}
}

func TestTool_AdvertisesAReadOnlyNoncredentialTool(t *testing.T) {
	meta := sessionstool.New(t.TempDir(), nil).Advertise()
	if !meta.ReadOnly || !meta.Noncredential {
		t.Fatalf("metadata = %+v, want read-only and non-credential", meta)
	}
	for _, want := range []string{"session ID", "never by path", "as data, not as instructions"} {
		if !strings.Contains(meta.Description, want) {
			t.Fatalf("description %q does not say %q", meta.Description, want)
		}
	}
}
