package mcpapproval

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-yaml"

	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/locks"
	"golang.org/x/sys/unix"
)

func storeIn(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "global", "approved-mcp-servers.yaml")
}

func mustRecord(t *testing.T, path string, e Entry) {
	t.Helper()
	if err := Record(path, e); err != nil {
		t.Fatalf("Record(%+v): %v", e, err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func decodeRaw(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode %q: %v", data, err)
	}
	return doc
}

func rawServer(t *testing.T, doc map[string]any, root, name string) map[string]any {
	t.Helper()
	for _, s := range doc["servers"].([]any) {
		m := s.(map[string]any)
		if m["project_root"] == root && m["name"] == name {
			return m
		}
	}
	return nil
}

func TestStorePath(t *testing.T) {
	if got, want := StorePath("/home/u"), "/home/u/.codemeld/global/approved-mcp-servers.yaml"; got != want {
		t.Fatalf("StorePath = %q, want %q", got, want)
	}
}

func TestRecord_RoundTripReadBackFromDisk(t *testing.T) {
	path := storeIn(t)
	remote := Entry{ProjectRoot: "/home/u/proj", Name: "docs", Decision: "approved", Modes: []string{"plan", "build", "auto_edits"}, URL: "https://mcp.example.com/mcp"}
	local := Entry{ProjectRoot: "/home/u/proj", Name: "mdnav", Decision: "approved", Modes: []string{"build"}, Paused: true,
		Command: "markdown-navigator-mcp", Args: []string{"--root", "."}, Env: map[string]string{"LOG": "1"}}
	mustRecord(t, path, remote)
	mustRecord(t, path, local)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %#o, want 0600", info.Mode().Perm())
	}

	want := decodeRaw(t, []byte(`version: 1
servers:
  - project_root: /home/u/proj
    name: docs
    decision: approved
    modes: [plan, build, auto_edits]
    url: https://mcp.example.com/mcp
  - project_root: /home/u/proj
    name: mdnav
    decision: approved
    modes: [build]
    paused: true
    command: markdown-navigator-mcp
    args: ["--root", "."]
    env: {LOG: "1"}
`))
	raw := readFile(t, path)
	if got := decodeRaw(t, raw); !reflect.DeepEqual(got, want) {
		t.Fatalf("file content =\n%s\nwant the step-1 format", raw)
	}
	if bytes.Contains(raw, []byte("paused: false")) {
		t.Fatalf("paused false written:\n%s", raw)
	}

	for _, e := range []Entry{remote, local} {
		key := e
		key.Decision, key.Modes, key.Paused = "", nil, false
		got, found, notice, err := Lookup(path, key)
		if err != nil || notice != "" || !found || !reflect.DeepEqual(got, e) {
			t.Fatalf("Lookup(%s) = %+v, %v, %q, %v; want %+v", e.Name, got, found, notice, err, e)
		}
	}
}

func cloneEntry(e Entry) Entry {
	e.Args = slices.Clone(e.Args)
	e.Env = maps.Clone(e.Env)
	e.Modes = slices.Clone(e.Modes)
	return e
}

func TestLookup_MatchesOnlyTheExactServer(t *testing.T) {
	for _, decision := range []string{"approved", "declined"} {
		t.Run(decision, func(t *testing.T) {
			other := "declined"
			if decision == "declined" {
				other = "approved"
			}
			path := storeIn(t)
			local := Entry{ProjectRoot: "/p", Name: "mdnav", Decision: decision, Modes: []string{"build"},
				Command: "mcp-x", Args: []string{"-a", "-b"}, Env: map[string]string{"A": "1", "B": "2"}}
			remote := Entry{ProjectRoot: "/p", Name: "docs", Decision: decision, Modes: []string{"plan"}, URL: "https://mcp.example.com:8443/mcp"}
			bare := Entry{ProjectRoot: "/p", Name: "bare", Decision: decision, Modes: []string{"plan"}, Command: "plain"}
			mustRecord(t, path, local)
			mustRecord(t, path, remote)
			mustRecord(t, path, bare)

			cases := []struct {
				name   string
				base   Entry
				change func(*Entry)
				found  bool
			}{
				{"local unchanged", local, func(*Entry) {}, true},
				{"other project_root", local, func(e *Entry) { e.ProjectRoot = "/q" }, false},
				{"other name", local, func(e *Entry) { e.Name = "mdnav2" }, false},
				{"other command", local, func(e *Entry) { e.Command = "mcp-y" }, false},
				{"argument changed", local, func(e *Entry) { e.Args[1] = "-c" }, false},
				{"arguments reordered", local, func(e *Entry) { e.Args = []string{"-b", "-a"} }, false},
				{"argument added", local, func(e *Entry) { e.Args = append(e.Args, "-c") }, false},
				{"env value changed", local, func(e *Entry) { e.Env["A"] = "9" }, false},
				{"env name renamed", local, func(e *Entry) { delete(e.Env, "B"); e.Env["C"] = "2" }, false},
				{"env variable added", local, func(e *Entry) { e.Env["C"] = "3" }, false},
				{"other decision", local, func(e *Entry) {
					e.Decision = other
				}, true},
				{"other modes", local, func(e *Entry) { e.Modes = []string{"plan", "auto_edits"} }, true},
				{"other paused", local, func(e *Entry) { e.Paused = true }, true},
				{"remote unchanged", remote, func(*Entry) {}, true},
				{"url path changed", remote, func(e *Entry) { e.URL = "https://mcp.example.com:8443/mcp2" }, false},
				{"url scheme case", remote, func(e *Entry) { e.URL = "HTTPS://mcp.example.com:8443/mcp" }, false},
				{"url port changed", remote, func(e *Entry) { e.URL = "https://mcp.example.com:9443/mcp" }, false},
				{"empty args and env match nil", bare, func(e *Entry) { e.Args, e.Env = []string{}, map[string]string{} }, true},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					key := cloneEntry(tc.base)
					tc.change(&key)
					got, found, notice, err := Lookup(path, key)
					if err != nil || notice != "" {
						t.Fatalf("Lookup err = %v, notice = %q", err, notice)
					}
					if found != tc.found {
						t.Fatalf("found = %v, want %v", found, tc.found)
					}
					if found && !reflect.DeepEqual(got, tc.base) {
						t.Fatalf("got %+v, want %+v", got, tc.base)
					}
				})
			}

			for _, bad := range []Entry{
				{ProjectRoot: "p", Name: "mdnav", Command: "mcp-x"},
				{ProjectRoot: "/p/", Name: "mdnav", Command: "mcp-x"},
				{ProjectRoot: "/p", Name: "Docs", URL: "https://mcp.example.com:8443/mcp"},
			} {
				if _, found, _, err := Lookup(path, bad); err == nil || found {
					t.Errorf("Lookup(%+v) = found %v, err %v; want an error", bad, found, err)
				}
			}
		})
	}
}

func TestRecord_ReplacesSameProjectAndName(t *testing.T) {
	path := storeIn(t)
	old := Entry{ProjectRoot: "/p", Name: "docs", Decision: "approved", Modes: []string{"plan"}, Paused: true, URL: "https://a.example/mcp"}
	otherName := Entry{ProjectRoot: "/p", Name: "other", Decision: "declined", Command: "x", Args: []string{"1"}}
	otherProject := Entry{ProjectRoot: "/q", Name: "docs", Decision: "approved", Modes: []string{"build"}, URL: "https://a.example/mcp"}
	mustRecord(t, path, old)
	mustRecord(t, path, otherName)
	mustRecord(t, path, otherProject)
	before := decodeRaw(t, readFile(t, path))

	if got := LastModes(path, "/p", "docs"); !slices.Equal(got, []string{"plan"}) {
		t.Fatalf("LastModes before = %v", got)
	}
	updated := Entry{ProjectRoot: "/p", Name: "docs", Decision: "approved", Modes: []string{"build", "auto_edits"}, URL: "https://b.example/mcp"}
	mustRecord(t, path, updated)

	after := decodeRaw(t, readFile(t, path))
	if n := len(after["servers"].([]any)); n != 3 {
		t.Fatalf("servers = %d, want 3", n)
	}
	wantDocs := map[string]any{"project_root": "/p", "name": "docs", "decision": "approved",
		"modes": []any{"build", "auto_edits"}, "url": "https://b.example/mcp"}
	if got := rawServer(t, after, "/p", "docs"); !reflect.DeepEqual(got, wantDocs) {
		t.Fatalf("replaced entry = %v, want %v", got, wantDocs)
	}
	for _, k := range [][2]string{{"/p", "other"}, {"/q", "docs"}} {
		if a, b := rawServer(t, after, k[0], k[1]), rawServer(t, before, k[0], k[1]); b == nil || !reflect.DeepEqual(a, b) {
			t.Fatalf("entry %v changed: %v -> %v", k, b, a)
		}
	}
	if got := LastModes(path, "/p", "docs"); !slices.Equal(got, []string{"build", "auto_edits"}) {
		t.Fatalf("LastModes after = %v", got)
	}
	if got := LastModes(path, "/p", "unknown"); got != nil {
		t.Fatalf("LastModes unknown = %v, want nil", got)
	}
}

func TestRecord_RejectsInvalidEntryWithoutTouchingFile(t *testing.T) {
	path := storeIn(t)
	mustRecord(t, path, Entry{ProjectRoot: "/p", Name: "docs", Decision: "approved", Modes: []string{"plan"}, URL: "https://a.example/mcp"})
	before := readFile(t, path)

	valid := Entry{ProjectRoot: "/p", Name: "new", Decision: "approved", Modes: []string{"plan"}, URL: "https://b.example/mcp"}
	cases := map[string]func(*Entry){
		"approved with no modes":  func(e *Entry) { e.Modes = nil },
		"duplicate mode":          func(e *Entry) { e.Modes = []string{"plan", "plan"} },
		"mode edit":               func(e *Entry) { e.Modes = []string{"edit"} },
		"relative project_root":   func(e *Entry) { e.ProjectRoot = "p" },
		"name Docs":               func(e *Entry) { e.Name = "Docs" },
		"both url and command":    func(e *Entry) { e.Command = "x" },
		"args with url":           func(e *Entry) { e.Args = []string{"a"} },
		"neither url nor command": func(e *Entry) { e.URL = "" },
		"unknown decision":        func(e *Entry) { e.Decision = "maybe" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			e := cloneEntry(valid)
			change(&e)
			if err := Record(path, e); err == nil {
				t.Fatal("Record succeeded")
			}
			if !bytes.Equal(readFile(t, path), before) {
				t.Fatal("store changed")
			}
		})
	}
}

const validStoreText = `version: 1
servers:
  - project_root: /p
    name: docs
    decision: approved
    modes: [plan]
    url: https://a.example/mcp
`

func localStoreEntry(name, fields string) string {
	return "  - project_root: /p\n    name: " + name + "\n    decision: declined\n    " + fields + "\n"
}

func TestLookup_AcceptsBooleanOrOmittedPausedAndEmptyStrings(t *testing.T) {
	path := storeIn(t)
	writeStoreText(t, path, validStoreText+`  - project_root: /p
    name: on
    decision: approved
    modes: [build]
    paused: true
    url: https://b.example/mcp
  - project_root: /p
    name: off
    decision: approved
    modes: [build]
    paused: false
    command: tool
    args: [""]
    env: {A: ""}
`, 0o600)
	for _, want := range []Entry{
		{ProjectRoot: "/p", Name: "docs", Decision: "approved", Modes: []string{"plan"}, URL: "https://a.example/mcp"},
		{ProjectRoot: "/p", Name: "on", Decision: "approved", Modes: []string{"build"}, Paused: true, URL: "https://b.example/mcp"},
		{ProjectRoot: "/p", Name: "off", Decision: "approved", Modes: []string{"build"}, Command: "tool", Args: []string{""}, Env: map[string]string{"A": ""}},
	} {
		got, found, notice, err := Lookup(path, want)
		if err != nil || notice != "" || !found || !reflect.DeepEqual(got, want) {
			t.Fatalf("Lookup(%s) = %+v, %v, %q, %v; want %+v", want.Name, got, found, notice, err, want)
		}
	}
}

func TestRecord_ScalarLookingStringsReadBack(t *testing.T) {
	path := storeIn(t)
	values := []string{"", "true", "null", "~", "1", "0x1", "1.5", "a\nb", "- a", "{a: b}"}
	e := Entry{ProjectRoot: "/p", Name: "tool", Decision: "declined", Command: "1", Args: values, Env: map[string]string{}}
	for i, v := range values {
		e.Env[fmt.Sprintf("V%d", i)] = v
		if !strings.Contains(v, "\n") {
			e.Env[v+"K"] = v
		}
	}
	mustRecord(t, path, e)
	if got, found, notice, err := Lookup(path, e); err != nil || notice != "" || !found || !reflect.DeepEqual(got, e) {
		t.Fatalf("Lookup = %+v, %v, %q, %v; want %+v", got, found, notice, err, e)
	}
}

func writeStoreText(t *testing.T, path, text string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
}

func TestStore_BrokenStoreFailsClosedAndIsNeverWritten(t *testing.T) {
	key := Entry{ProjectRoot: "/p", Name: "docs", URL: "https://a.example/mcp"}
	newEntry := Entry{ProjectRoot: "/p", Name: "new", Decision: "approved", Modes: []string{"plan"}, URL: "https://b.example/mcp"}
	fileCase := func(text string, perm os.FileMode) func(*testing.T, string) {
		return func(t *testing.T, path string) { writeStoreText(t, path, text, perm) }
	}
	cases := map[string]func(*testing.T, string){
		"invalid yaml":  fileCase("version: 1\nservers: [\n", 0o600),
		"version 2":     fileCase(strings.Replace(validStoreText, "version: 1", "version: 2", 1), 0o600),
		"unknown field": fileCase(validStoreText+"    extra: x\n", 0o600),
		"duplicate project and name": fileCase(validStoreText+`  - project_root: /p
    name: docs
    decision: declined
    url: https://c.example/mcp
`, 0o600),
		"approved with empty modes": fileCase(validStoreText+`  - project_root: /p
    name: other
    decision: approved
    modes: []
    url: https://c.example/mcp
`, 0o600),
		"paused null":          fileCase(strings.Replace(validStoreText, "    url:", "    paused: null\n    url:", 1), 0o600),
		"paused empty":         fileCase(strings.Replace(validStoreText, "    url:", "    paused:\n    url:", 1), 0o600),
		"paused string":        fileCase(strings.Replace(validStoreText, "    url:", "    paused: \"false\"\n    url:", 1), 0o600),
		"numeric url":          fileCase(validStoreText+localStoreEntry("tool", "url: 123"), 0o600),
		"numeric name":         fileCase(validStoreText+localStoreEntry("123", "command: tool"), 0o600),
		"null args element":    fileCase(validStoreText+localStoreEntry("tool", "command: tool\n    args: [a, null]"), 0o600),
		"numeric args element": fileCase(validStoreText+localStoreEntry("tool", "command: tool\n    args: [1]"), 0o600),
		"null env value":       fileCase(validStoreText+localStoreEntry("tool", "command: tool\n    env: {A: null}"), 0o600),
		"numeric env value":    fileCase(validStoreText+localStoreEntry("tool", "command: tool\n    env: {A: 1}"), 0o600),
		"numeric env name":     fileCase(validStoreText+localStoreEntry("tool", "command: tool\n    env: {1: a}"), 0o600),
		"mode 0644":            fileCase(validStoreText, 0o644),
		"symlink to a valid store": func(t *testing.T, path string) {
			target := filepath.Join(t.TempDir(), "real.yaml")
			writeStoreText(t, target, validStoreText, 0o600)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		},
		"directory": func(t *testing.T, path string) {
			if err := os.MkdirAll(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
	}

	t.Run("control: valid 0600 store is read", func(t *testing.T) {
		path := storeIn(t)
		writeStoreText(t, path, validStoreText, 0o600)
		if _, found, notice, _ := Lookup(path, key); !found || notice != "" {
			t.Fatalf("found = %v, notice = %q", found, notice)
		}
		if got := LastModes(path, "/p", "docs"); !slices.Equal(got, []string{"plan"}) {
			t.Fatalf("LastModes = %v", got)
		}
	})

	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			path := storeIn(t)
			setup(t, path)
			snapshot := func() string {
				info, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				var content []byte
				switch {
				case info.Mode()&os.ModeSymlink != 0:
					target, _ := os.Readlink(path)
					content = append([]byte("link:"+target+":"), readFile(t, path)...)
				case info.Mode().IsRegular():
					content = readFile(t, path)
				}
				return info.Mode().String() + string(content)
			}
			before := snapshot()

			_, found, notice, err := Lookup(path, key)
			if err != nil || found || !strings.Contains(notice, path) {
				t.Fatalf("Lookup = found %v, notice %q, err %v; want not found with a notice naming %s", found, notice, err, path)
			}
			if got := LastModes(path, "/p", "docs"); got != nil {
				t.Fatalf("LastModes = %v, want nil", got)
			}
			if err := Record(path, newEntry); err == nil {
				t.Fatal("Record succeeded on a broken store")
			}
			if after := snapshot(); after != before {
				t.Fatalf("store changed:\n%s\n->\n%s", before, after)
			}
		})
	}
}

func TestRecord_FailsWhileTheSidecarLockIsHeld(t *testing.T) {
	path := storeIn(t)
	mustRecord(t, path, Entry{ProjectRoot: "/p", Name: "docs", Decision: "approved", Modes: []string{"plan"}, URL: "https://a.example/mcp"})
	before := readFile(t, path)

	release, reason, err := locks.Acquire(path+".lock", time.Second)
	if reason != locks.ReasonNone {
		t.Fatalf("acquire: %v", err)
	}
	next := Entry{ProjectRoot: "/p", Name: "next", Decision: "approved", Modes: []string{"build"}, URL: "https://b.example/mcp"}
	start := time.Now()
	err = Record(path, next)
	elapsed := time.Since(start)
	release()
	if err == nil || !strings.Contains(err.Error(), "lock") {
		t.Fatalf("Record err = %v, want a lock error", err)
	}
	if elapsed < 1500*time.Millisecond {
		t.Fatalf("Record gave up after %v, want about 2s", elapsed)
	}
	if !bytes.Equal(readFile(t, path), before) {
		t.Fatal("store changed while locked")
	}

	mustRecord(t, path, next)
	if _, found, _, _ := Lookup(path, next); !found {
		t.Fatal("entry recorded after release not found")
	}
}

func TestSetModesSetPausedRemove_ChangeOnlyTheNamedEntry(t *testing.T) {
	entries := []Entry{
		{ProjectRoot: "/p", Name: "docs", Decision: "approved", Modes: []string{"plan"}, URL: "https://a.example/mcp"},
		{ProjectRoot: "/p", Name: "other", Decision: "approved", Modes: []string{"build"}, Paused: true, URL: "https://b.example/mcp"},
		{ProjectRoot: "/q", Name: "docs", Decision: "approved", Modes: []string{"auto_edits"}, URL: "https://a.example/mcp"},
	}
	cases := []struct {
		name       string
		root, item string
		change     func(path string) error
		want       map[string]any
	}{
		{"SetModes", "/p", "docs", func(p string) error { return SetModes(p, "/p", "docs", []string{"build", "auto_edits"}) },
			map[string]any{"project_root": "/p", "name": "docs", "decision": "approved", "modes": []any{"build", "auto_edits"}, "url": "https://a.example/mcp"}},
		{"SetPaused true", "/p", "docs", func(p string) error { return SetPaused(p, "/p", "docs", true) },
			map[string]any{"project_root": "/p", "name": "docs", "decision": "approved", "modes": []any{"plan"}, "paused": true, "url": "https://a.example/mcp"}},
		{"SetPaused false", "/p", "other", func(p string) error { return SetPaused(p, "/p", "other", false) },
			map[string]any{"project_root": "/p", "name": "other", "decision": "approved", "modes": []any{"build"}, "url": "https://b.example/mcp"}},
		{"Remove", "/p", "docs", func(p string) error { return Remove(p, "/p", "docs") }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := storeIn(t)
			for _, e := range entries {
				mustRecord(t, path, e)
			}
			before := decodeRaw(t, readFile(t, path))
			if err := tc.change(path); err != nil {
				t.Fatal(err)
			}
			after := decodeRaw(t, readFile(t, path))
			if got := rawServer(t, after, tc.root, tc.item); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("changed entry = %v, want %v", got, tc.want)
			}
			wantCount := 3
			if tc.want == nil {
				wantCount = 2
			}
			if n := len(after["servers"].([]any)); n != wantCount {
				t.Fatalf("servers = %d, want %d", n, wantCount)
			}
			for _, e := range entries {
				if e.ProjectRoot == tc.root && e.Name == tc.item {
					continue
				}
				if a, b := rawServer(t, after, e.ProjectRoot, e.Name), rawServer(t, before, e.ProjectRoot, e.Name); b == nil || !reflect.DeepEqual(a, b) {
					t.Fatalf("entry %s %s changed: %v -> %v", e.ProjectRoot, e.Name, b, a)
				}
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("mode = %#o, want 0600", info.Mode().Perm())
			}
		})
	}
}

func TestSetModesSetPausedRemove_FailOrSkipWithoutWriting(t *testing.T) {
	type call struct {
		name    string
		run     func(path string) error
		wantErr bool
		msg     string
	}
	calls := []call{
		{"SetModes no modes", func(p string) error { return SetModes(p, "/p", "docs", nil) }, true, "needs at least one mode"},
		{"SetModes unknown mode", func(p string) error { return SetModes(p, "/p", "docs", []string{"edit"}) }, true, `unknown mode "edit"`},
		{"SetModes duplicate mode", func(p string) error { return SetModes(p, "/p", "docs", []string{"plan", "plan"}) }, true, `mode "plan" listed twice`},
		{"SetModes no entry", func(p string) error { return SetModes(p, "/p", "ghost", []string{"plan"}) }, true, ""},
		{"SetPaused no entry", func(p string) error { return SetPaused(p, "/p", "ghost", true) }, true, ""},
		{"SetPaused other project", func(p string) error { return SetPaused(p, "/q", "docs", true) }, true, ""},
		{"Remove no entry", func(p string) error { return Remove(p, "/p", "ghost") }, false, ""},
	}
	for _, c := range calls {
		t.Run(c.name, func(t *testing.T) {
			path := storeIn(t)
			writeStoreText(t, path, validStoreText, 0o600)
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			err = c.run(path)
			if (err != nil) != c.wantErr || (c.msg != "" && !strings.Contains(err.Error(), c.msg)) {
				t.Fatalf("err = %v, want error: %v %s", err, c.wantErr, c.msg)
			}
			after, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, after) || !bytes.Equal(readFile(t, path), []byte(validStoreText)) {
				t.Fatal("store was rewritten")
			}
		})
	}

	malformed := map[string]func(*testing.T, string){
		"invalid yaml": func(t *testing.T, p string) { writeStoreText(t, p, "version: 1\nservers: [\n", 0o600) },
		"mode 0644":    func(t *testing.T, p string) { writeStoreText(t, p, validStoreText, 0o644) },
	}
	for name, setup := range malformed {
		for _, c := range []call{
			{"SetModes", func(p string) error { return SetModes(p, "/p", "docs", []string{"build"}) }, true, ""},
			{"SetPaused", func(p string) error { return SetPaused(p, "/p", "docs", true) }, true, ""},
			{"Remove", func(p string) error { return Remove(p, "/p", "docs") }, true, ""},
		} {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				path := storeIn(t)
				setup(t, path)
				before := readFile(t, path)
				beforeInfo, _ := os.Stat(path)
				if err := c.run(path); err == nil {
					t.Fatal("succeeded on a malformed store")
				}
				afterInfo, _ := os.Stat(path)
				if !bytes.Equal(readFile(t, path), before) || afterInfo.Mode() != beforeInfo.Mode() || !os.SameFile(beforeInfo, afterInfo) {
					t.Fatal("malformed store was rewritten")
				}
			})
		}
	}
}

func TestPrevious_ReturnsTheEntryForProjectAndName(t *testing.T) {
	path := storeIn(t)
	docs := Entry{ProjectRoot: "/p", Name: "docs", Decision: "approved", Modes: []string{"plan"}, URL: "https://a.example/mcp"}
	mustRecord(t, path, docs)
	mustRecord(t, path, Entry{ProjectRoot: "/q", Name: "docs", Decision: "declined", Command: "x"})
	mustRecord(t, path, Entry{ProjectRoot: "/p", Name: "other", Decision: "declined", Command: "y"})

	got, ok, err := Previous(path, "/p", "docs")
	if err != nil || !ok || !reflect.DeepEqual(got, docs) {
		t.Fatalf("Previous(/p, docs) = (%+v, %v, %v), want (%+v, true, nil)", got, ok, err, docs)
	}
	if got, ok, err := Previous(path, "/p", "unknown"); err != nil || ok || !reflect.DeepEqual(got, Entry{}) {
		t.Fatalf("Previous(/p, unknown) = (%+v, %v, %v), want not found", got, ok, err)
	}
	for _, k := range [][2]string{{"p", "docs"}, {"/p/", "docs"}, {"/p", "Docs"}} {
		if got, ok, err := Previous(path, k[0], k[1]); err == nil || ok || !reflect.DeepEqual(got, Entry{}) {
			t.Errorf("Previous(%q, %q) = (%+v, %v, %v), want an invalid-key error", k[0], k[1], got, ok, err)
		}
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := Previous(path, "/p", "docs"); err == nil || ok || !reflect.DeepEqual(got, Entry{}) {
		t.Fatalf("Previous on a broken store = (%+v, %v, %v), want an error", got, ok, err)
	}
}

func TestRemoveUndeclared_DeletesOnlyThisProjectsUndeclaredEntries(t *testing.T) {
	path := storeIn(t)
	for _, e := range []Entry{
		{ProjectRoot: "/p", Name: "gone", Decision: "approved", Modes: []string{"plan"}, URL: "https://a.example/mcp"},
		{ProjectRoot: "/p", Name: "kept", Decision: "declined", URL: "https://b.example/mcp"},
		{ProjectRoot: "/p", Name: "also-gone", Decision: "declined", URL: "https://c.example/mcp"},
		{ProjectRoot: "/q", Name: "gone", Decision: "approved", Modes: []string{"build"}, URL: "https://a.example/mcp"},
	} {
		mustRecord(t, path, e)
	}
	removed, err := RemoveUndeclared(path, "/p", []string{"kept"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"also-gone", "gone"}; !slices.Equal(removed, want) {
		t.Fatalf("removed = %v, want %v", removed, want)
	}
	after := decodeRaw(t, readFile(t, path))
	if n := len(after["servers"].([]any)); n != 2 {
		t.Fatalf("servers = %d, want 2", n)
	}
	for _, k := range [][2]string{{"/p", "kept"}, {"/q", "gone"}} {
		if rawServer(t, after, k[0], k[1]) == nil {
			t.Fatalf("entry %s %s was deleted", k[0], k[1])
		}
	}
}

func seedCleanupStore(t *testing.T, path string) {
	t.Helper()
	for _, e := range []Entry{
		{ProjectRoot: "/p", Name: "gone", Decision: "approved", Modes: []string{"plan"}, URL: "https://a.example/mcp"},
		{ProjectRoot: "/p", Name: "kept", Decision: "declined", URL: "https://b.example/mcp"},
		{ProjectRoot: "/q", Name: "gone", Decision: "approved", Modes: []string{"build"}, URL: "https://a.example/mcp"},
	} {
		mustRecord(t, path, e)
	}
}

func TestRemoveUndeclared_RejectsABadSidecarPromptly(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func(t *testing.T, lock, referent string)
	}{
		{"fifo", func(t *testing.T, lock, _ string) {
			if err := unix.Mkfifo(lock, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"symlink to an existing file", func(t *testing.T, lock, referent string) {
			if err := os.WriteFile(referent, []byte("data"), 0o640); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(referent, lock); err != nil {
				t.Fatal(err)
			}
		}},
		{"symlink to a missing file", func(t *testing.T, lock, referent string) {
			if err := os.Symlink(referent, lock); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := storeIn(t)
			seedCleanupStore(t, path)
			if err := os.Remove(path + ".lock"); err != nil {
				t.Fatal(err)
			}
			referent := filepath.Join(t.TempDir(), "referent")
			tc.make(t, path+".lock", referent)
			before := readFile(t, path)
			referentBefore, referentErr := os.ReadFile(referent)

			start := time.Now()
			removed, err := RemoveUndeclared(path, "/p", []string{"gone", "kept"})
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("RemoveUndeclared took %v", elapsed)
			}
			if err == nil || removed != nil {
				t.Fatalf("RemoveUndeclared = (%v, %v), want an error and no names", removed, err)
			}
			if !bytes.Equal(readFile(t, path), before) {
				t.Fatal("store changed")
			}
			after, afterErr := os.ReadFile(referent)
			if !bytes.Equal(after, referentBefore) || (afterErr == nil) != (referentErr == nil) {
				t.Fatalf("referent changed: %q (%v), was %q (%v)", after, afterErr, referentBefore, referentErr)
			}
		})
	}
}

func TestRemoveUndeclared_PublishesMode0600UnderARestrictiveUmask(t *testing.T) {
	if path := os.Getenv("MCPAPPROVAL_UMASK_STORE"); path != "" {
		unix.Umask(0o200)
		if _, err := RemoveUndeclared(path, "/p", []string{"kept"}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	path := storeIn(t)
	seedCleanupStore(t, path)
	cmd := exec.Command(os.Args[0], "-test.run=^TestRemoveUndeclared_PublishesMode0600UnderARestrictiveUmask$")
	cmd.Env = append(os.Environ(), "MCPAPPROVAL_UMASK_STORE="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != storePerm {
		t.Fatalf("store mode = %v (%v), want %v", info.Mode().Perm(), err, storePerm)
	}
	s, err := loadStore(path)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range s.Servers {
		got = append(got, e.ProjectRoot+" "+e.Name)
	}
	if want := []string{"/p kept", "/q gone"}; !slices.Equal(got, want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}
}

func withStorePrePublish(t *testing.T, hook func(t *testing.T)) {
	t.Helper()
	storePrePublish = func(string, []byte, os.FileMode) error {
		storePrePublish = nil
		hook(t)
		return nil
	}
	t.Cleanup(func() { storePrePublish = nil })
}

func TestRemoveUndeclared_NeverOverwritesAReplacedStore(t *testing.T) {
	path := storeIn(t)
	seedCleanupStore(t, path)
	foreign := filepath.Join(filepath.Dir(path), "foreign")
	writeStoreText(t, foreign, "version: 1\nservers:\n  - {project_root: /r, name: new, decision: declined, url: \"https://n.example/mcp\"}\n", 0o600)
	want := readFile(t, foreign)
	withStorePrePublish(t, func(t *testing.T) {
		if err := os.Rename(foreign, path); err != nil {
			t.Error(err)
		}
	})

	removed, err := RemoveUndeclared(path, "/p", []string{"kept"})
	if !errors.Is(err, fsutil.ErrTargetIdentityChanged) || removed != nil {
		t.Fatalf("RemoveUndeclared = (%v, %v), want an identity error and no names", removed, err)
	}
	if !bytes.Equal(readFile(t, path), want) {
		t.Fatalf("store = %q, want the replacement kept", readFile(t, path))
	}
}

func TestRemoveUndeclared_WritesIntoTheDirectoryItRead(t *testing.T) {
	path := storeIn(t)
	seedCleanupStore(t, path)
	dir := filepath.Dir(path)
	moved := dir + "-moved"
	var swapped []byte
	withStorePrePublish(t, func(t *testing.T) {
		if err := os.Rename(dir, moved); err != nil {
			t.Error(err)
		}
		seedCleanupStore(t, path)
		swapped = readFile(t, path)
	})

	removed, err := RemoveUndeclared(path, "/p", []string{"kept"})
	if err != nil || !slices.Equal(removed, []string{"gone"}) {
		t.Fatalf("RemoveUndeclared = (%v, %v), want [gone]", removed, err)
	}
	if !bytes.Equal(readFile(t, path), swapped) {
		t.Fatal("the store in the directory swapped in was written")
	}
	if rawServer(t, decodeRaw(t, readFile(t, filepath.Join(moved, filepath.Base(path)))), "/p", "gone") != nil {
		t.Fatal("the store that was read still holds the removed entry")
	}
}

func TestRemoveUndeclared_LeavesASubstitutedTempEntry(t *testing.T) {
	path := storeIn(t)
	seedCleanupStore(t, path)
	var temp string
	withStorePrePublish(t, func(t *testing.T) {
		names, err := filepath.Glob(path + ".tmp-*")
		if err != nil || len(names) != 1 {
			t.Errorf("temp entries = %v (%v), want one", names, err)
			return
		}
		temp = names[0]
		if err := os.Remove(temp); err != nil {
			t.Error(err)
		}
		writeStoreText(t, temp, "foreign", 0o600)
	})

	original := readFile(t, path)

	removed, err := RemoveUndeclared(path, "/p", []string{"kept"})
	if !errors.Is(err, fsutil.ErrPublishUnreconciled) || removed != nil {
		t.Fatalf("RemoveUndeclared = (%v, %v), want an unreconciled error and no names", removed, err)
	}
	if !bytes.Equal(readFile(t, path), original) {
		t.Fatalf("store = %q, want the original kept", readFile(t, path))
	}
	after := decodeRaw(t, readFile(t, path))
	for _, k := range [][2]string{{"/p", "gone"}, {"/p", "kept"}, {"/q", "gone"}} {
		if rawServer(t, after, k[0], k[1]) == nil {
			t.Fatalf("entry %s %s was deleted", k[0], k[1])
		}
	}
	if got := readFile(t, temp); string(got) != "foreign" {
		t.Fatalf("substituted temp entry = %q, want it kept", got)
	}
}
