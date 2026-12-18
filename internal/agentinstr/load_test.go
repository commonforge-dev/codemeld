// Tests for AGENTS.md discovery (global + farthest-first walk, dedup, load_order,
// size/unreadable skips, unreadable-directory continuation) and the event replay
// helper's field preservation.
package agentinstr

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/sessions"
)

// fakeFile describes a stat/read result for one path in the fake filesystem.
type fakeFile struct {
	size    int64
	content []byte
	statErr error // forces a non-not-exist stat failure when set
	readErr error // forces a readFile failure when set
}

// fakeFS installs in-memory stat/readFile/readDir seams so the walk is fully
// deterministic and never touches the real filesystem above the test inputs.
type fakeFS struct {
	files          map[string]fakeFile
	unreadableDirs map[string]bool
}

func (f *fakeFS) install(t *testing.T) {
	t.Helper()
	origStat, origLstat, origEval, origRead, origDir := stat, lstat, evalSymlinks, readFile, readDir
	t.Cleanup(func() {
		stat, lstat, evalSymlinks, readFile, readDir = origStat, origLstat, origEval, origRead, origDir
	})

	stat = func(path string) (os.FileInfo, error) {
		fl, ok := f.files[path]
		if !ok {
			return nil, &os.PathError{Op: "stat", Path: path, Err: syscall.ENOENT}
		}
		if fl.statErr != nil {
			return nil, &os.PathError{Op: "stat", Path: path, Err: fl.statErr}
		}
		return fakeInfo{name: filepath.Base(path), size: fl.size}, nil
	}
	lstat = stat
	evalSymlinks = func(path string) (string, error) {
		if _, err := stat(path); err != nil {
			return "", err
		}
		return path, nil
	}
	readFile = func(path string, _ int) ([]byte, error) {
		fl, ok := f.files[path]
		if !ok {
			return nil, &os.PathError{Op: "open", Path: path, Err: syscall.ENOENT}
		}
		if fl.readErr != nil {
			return nil, &os.PathError{Op: "open", Path: path, Err: fl.readErr}
		}
		return fl.content, nil
	}
	readDir = func(dir string) ([]os.DirEntry, error) {
		if f.unreadableDirs[dir] {
			return nil, &os.PathError{Op: "open", Path: dir, Err: syscall.EACCES}
		}
		return nil, nil
	}
}

// fakeInfo is a minimal os.FileInfo exposing the size and name the loader reads.
type fakeInfo struct {
	name string
	size int64
}

func (fi fakeInfo) Name() string       { return fi.name }
func (fi fakeInfo) Size() int64        { return fi.size }
func (fi fakeInfo) Mode() os.FileMode  { return 0o644 }
func (fi fakeInfo) ModTime() time.Time { return time.Time{} }
func (fi fakeInfo) IsDir() bool        { return false }
func (fi fakeInfo) Sys() any           { return nil }

// loaded returns a present, readable file of the given content.
func loaded(content string) fakeFile {
	return fakeFile{size: int64(len(content)), content: []byte(content)}
}

func load(t *testing.T, home, launchDir string, maxBytes int) []LoadEntry {
	t.Helper()
	got, err := LoadAgentInstructions(home, launchDir, maxBytes, Selection{}, nil, true)
	if err != nil {
		t.Fatalf("LoadAgentInstructions() error = %v", err)
	}
	return got
}

func wantEntry(t *testing.T, e LoadEntry, path, layer string, order int) {
	t.Helper()
	if e.Path != path {
		t.Errorf("Path = %q, want %q", e.Path, path)
	}
	if e.Layer != layer {
		t.Errorf("%s: Layer = %q, want %q", path, e.Layer, layer)
	}
	if e.LoadOrder != order {
		t.Errorf("%s: LoadOrder = %d, want %d", path, e.LoadOrder, order)
	}
}

func TestLoadAgentInstructions_GlobalAndWalkedMerged(t *testing.T) {
	const home = "/home/u"
	globalPath := filepath.Join(home, ".codemeld", "global", "AGENTS.md")
	fs := &fakeFS{files: map[string]fakeFile{
		globalPath:               loaded("global"),
		"/home/AGENTS.md":        loaded("home"),
		"/home/u/proj/AGENTS.md": loaded("proj"),
	}}
	fs.install(t)

	got := load(t, home, "/home/u/proj", 65536)
	if len(got) != 3 {
		t.Fatalf("got %d entries, want 3: %+v", len(got), got)
	}
	// Global first (order 1), then farthest-first walk: /home before /home/u/proj.
	wantEntry(t, got[0], globalPath, LayerGlobal, 1)
	wantEntry(t, got[1], "/home/AGENTS.md", LayerWalked, 2)
	wantEntry(t, got[2], "/home/u/proj/AGENTS.md", LayerWalked, 3)
	if string(got[2].Content) != "proj" {
		t.Errorf("walked content = %q, want %q", got[2].Content, "proj")
	}
	for _, e := range got {
		if e.Skipped {
			t.Errorf("%s unexpectedly skipped: %+v", e.Path, e)
		}
	}
}

func TestLoadAgentInstructions_GlobalAbsentSilent(t *testing.T) {
	const home = "/home/u"
	fs := &fakeFS{files: map[string]fakeFile{
		"/home/u/proj/AGENTS.md": loaded("proj"),
	}}
	fs.install(t)

	got := load(t, home, "/home/u/proj", 65536)
	if len(got) != 1 {
		t.Fatalf("got %d entries, want 1: %+v", len(got), got)
	}
	// Global absent yields no entry, and the first walked entry still starts at 2.
	wantEntry(t, got[0], "/home/u/proj/AGENTS.md", LayerWalked, 2)
}

func TestLoadAgentInstructions_OversizeSkipsSizeLimit(t *testing.T) {
	const home = "/home/u"
	fs := &fakeFS{files: map[string]fakeFile{
		"/home/u/proj/AGENTS.md": {size: 11, content: []byte("01234567890")},
	}}
	fs.install(t)

	got := load(t, home, "/home/u/proj", 10) // cap 10 < size 11
	if len(got) != 1 {
		t.Fatalf("got %d entries, want 1: %+v", len(got), got)
	}
	e := got[0]
	if !e.Skipped || e.SkipReason != SkipSizeLimit {
		t.Fatalf("Skipped=%v SkipReason=%q, want true/size_limit", e.Skipped, e.SkipReason)
	}
	if e.Content != nil {
		t.Errorf("Content = %q, want nil on size skip", e.Content)
	}
	if e.ErrorCategory != "" || e.ErrorDetail != "" {
		t.Errorf("size skip carried error fields: cat=%q detail=%q", e.ErrorCategory, e.ErrorDetail)
	}
}

func TestLoadAgentInstructions_SizeAtCapAllowed(t *testing.T) {
	const home = "/home/u"
	fs := &fakeFS{files: map[string]fakeFile{
		"/home/u/proj/AGENTS.md": {size: 10, content: []byte("0123456789")},
	}}
	fs.install(t)

	got := load(t, home, "/home/u/proj", 10) // size == cap is allowed
	if len(got) != 1 || got[0].Skipped {
		t.Fatalf("size-at-cap should load, got %+v", got)
	}
}

func TestLoadAgentInstructions_UnreadableFileSkips(t *testing.T) {
	const home = "/home/u"
	t.Run("read fails", func(t *testing.T) {
		fs := &fakeFS{files: map[string]fakeFile{
			"/home/u/proj/AGENTS.md": {size: 5, readErr: syscall.EACCES},
		}}
		fs.install(t)

		got := load(t, home, "/home/u/proj", 65536)
		if len(got) != 1 {
			t.Fatalf("got %d entries, want 1: %+v", len(got), got)
		}
		e := got[0]
		if !e.Skipped || e.SkipReason != SkipUnreadable {
			t.Fatalf("Skipped=%v SkipReason=%q, want true/unreadable", e.Skipped, e.SkipReason)
		}
		if e.ErrorCategory != fserrors.PermissionDenied {
			t.Errorf("ErrorCategory = %q, want %q", e.ErrorCategory, fserrors.PermissionDenied)
		}
		if e.ErrorDetail == "" {
			t.Error("ErrorDetail is empty on unreadable skip")
		}
	})

	t.Run("stat fails", func(t *testing.T) {
		fs := &fakeFS{files: map[string]fakeFile{
			"/home/u/proj/AGENTS.md": {statErr: syscall.EIO},
		}}
		fs.install(t)

		got := load(t, home, "/home/u/proj", 65536)
		if len(got) != 1 {
			t.Fatalf("got %d entries, want 1: %+v", len(got), got)
		}
		e := got[0]
		if !e.Skipped || e.SkipReason != SkipUnreadable {
			t.Fatalf("Skipped=%v SkipReason=%q, want true/unreadable", e.Skipped, e.SkipReason)
		}
		if e.ErrorCategory != fserrors.IOError {
			t.Errorf("ErrorCategory = %q, want %q", e.ErrorCategory, fserrors.IOError)
		}
	})
}

func TestLoadAgentInstructions_DedupGlobalAndWalked(t *testing.T) {
	const home = "/home/u"
	globalPath := filepath.Join(home, ".codemeld", "global", "AGENTS.md")
	fs := &fakeFS{files: map[string]fakeFile{
		globalPath: loaded("global"),
	}}
	fs.install(t)

	// Launch inside the global directory, so the walk's candidate for that
	// directory is exactly the global path.
	got := load(t, home, filepath.Join(home, ".codemeld", "global"), 65536)
	if len(got) != 1 {
		t.Fatalf("got %d entries, want 1 (loaded once via global): %+v", len(got), got)
	}
	wantEntry(t, got[0], globalPath, LayerGlobal, 1)
}

func TestLoadAgentInstructions_WalkReachesRootRegardlessOfBoundary(t *testing.T) {
	// The loader never consults discovery.boundary: it always walks to the
	// filesystem root. A file at the farthest ancestor (root) must be found from
	// a deep launch directory and ordered first in the walk.
	const home = "/home/u"
	fs := &fakeFS{files: map[string]fakeFile{
		"/AGENTS.md": loaded("root"),
	}}
	fs.install(t)

	got := load(t, home, "/home/u/proj/deep/nested", 65536)
	if len(got) != 1 {
		t.Fatalf("got %d entries, want 1: %+v", len(got), got)
	}
	wantEntry(t, got[0], "/AGENTS.md", LayerWalked, 2)
}

func TestLoadAgentInstructions_UnreadableDirectorySkippedAndWalkContinues(t *testing.T) {
	const home = "/home/u"
	fs := &fakeFS{
		files: map[string]fakeFile{
			"/home/AGENTS.md":        loaded("home"),
			"/home/u/proj/AGENTS.md": loaded("proj"),
			"/home/u/AGENTS.md":      loaded("should-never-be-listed"),
		},
		// /home/u is unreadable: its AGENTS.md must not appear, but the walk must
		// continue past it to /home/u/proj.
		unreadableDirs: map[string]bool{"/home/u": true},
	}
	fs.install(t)

	got := load(t, home, "/home/u/proj", 65536)
	if len(got) != 2 {
		t.Fatalf("got %d entries, want 2: %+v", len(got), got)
	}
	wantEntry(t, got[0], "/home/AGENTS.md", LayerWalked, 2)
	wantEntry(t, got[1], "/home/u/proj/AGENTS.md", LayerWalked, 3)
	for _, e := range got {
		if e.Path == "/home/u/AGENTS.md" {
			t.Errorf("unreadable directory produced a file entry: %+v", e)
		}
	}
}

func TestLoadAgentInstructions_NoHomeSkipsGlobal(t *testing.T) {
	fs := &fakeFS{files: map[string]fakeFile{
		"/home/u/proj/AGENTS.md": loaded("proj"),
	}}
	fs.install(t)

	got := load(t, "", "/home/u/proj", 65536)
	if len(got) != 1 {
		t.Fatalf("got %d entries, want 1: %+v", len(got), got)
	}
	wantEntry(t, got[0], "/home/u/proj/AGENTS.md", LayerWalked, 2)
}

// newStore builds an empty in-memory session store for replay assertions.
func newStore(t *testing.T) *sessions.Store {
	t.Helper()
	return sessions.New("unused-in-tests", &sessions.Session{
		Metadata: sessions.Metadata{
			ID:            "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
			Folder:        "/home/u/proj",
			StartedAt:     time.Date(2026, 5, 26, 10, 0, 0, 0, time.UTC),
			UpdatedAt:     time.Date(2026, 5, 26, 10, 0, 0, 0, time.UTC),
			SchemaVersion: 1,
		},
	})
}

func TestReplay_EmitsLoadedAndSkippedWithPreservedFields(t *testing.T) {
	entries := []LoadEntry{
		{Path: "/home/u/.codemeld/global/AGENTS.md", Layer: LayerGlobal, LoadOrder: 1, Content: []byte("g")},
		{Path: "/home/AGENTS.md", Layer: LayerWalked, LoadOrder: 2, Content: []byte("h")},
		{Path: "/home/u/big/AGENTS.md", Layer: LayerWalked, LoadOrder: 3, Skipped: true, SkipReason: SkipSizeLimit},
		{
			Path: "/home/u/proj/AGENTS.md", Layer: LayerWalked, LoadOrder: 4,
			Skipped: true, SkipReason: SkipUnreadable,
			ErrorCategory: fserrors.PermissionDenied, ErrorDetail: "open AGENTS.md: permission denied",
		},
	}
	store := newStore(t)
	if err := Replay(store, entries); err != nil {
		t.Fatalf("Replay() error = %v", err)
	}

	recs := store.Records()
	if len(recs) != len(entries) {
		t.Fatalf("store has %d records, want %d", len(recs), len(entries))
	}
	for i, rec := range recs {
		ev, ok := rec.(sessions.Event)
		if !ok {
			t.Fatalf("record %d is %T, want sessions.Event", i, rec)
		}
		if ev.Kind != events.KindAgentInstructionsLoaded {
			t.Errorf("record %d kind = %q, want %q", i, ev.Kind, events.KindAgentInstructionsLoaded)
		}
		// The reloaded bytes must satisfy the events load-time validator.
		if err := events.ValidatePayload(ev.Kind, ev.Payload); err != nil {
			t.Fatalf("record %d ValidatePayload() error = %v", i, err)
		}
		var got events.AgentInstructionsLoaded
		if err := json.Unmarshal(ev.Payload, &got); err != nil {
			t.Fatalf("record %d unmarshal payload: %v", i, err)
		}
		src := entries[i]
		if got.Path != src.Path || got.Layer != src.Layer || got.LoadOrder != int64(src.LoadOrder) {
			t.Errorf("record %d = %+v, want path/layer/order %q/%q/%d", i, got, src.Path, src.Layer, src.LoadOrder)
		}
		wantReason := ""
		if src.Skipped {
			wantReason = src.SkipReason
		}
		if got.SkipReason != wantReason {
			t.Errorf("record %d SkipReason = %q, want %q", i, got.SkipReason, wantReason)
		}
		if src.SkipReason == SkipUnreadable {
			if got.ErrorCategory != string(src.ErrorCategory) || got.ErrorDetail != src.ErrorDetail {
				t.Errorf("record %d error fields = %q/%q, want %q/%q", i, got.ErrorCategory, got.ErrorDetail, src.ErrorCategory, src.ErrorDetail)
			}
		} else if got.ErrorCategory != "" || got.ErrorDetail != "" {
			t.Errorf("record %d carried error fields on non-unreadable: %q/%q", i, got.ErrorCategory, got.ErrorDetail)
		}
	}
}

func TestReplay_PropagatesAppendError(t *testing.T) {
	// A walked entry with load_order 1 is rejected by the events validator
	// (walked must be >= 2), so Replay must surface that error.
	bad := []LoadEntry{{Path: "/home/u/proj/AGENTS.md", Layer: LayerWalked, LoadOrder: 1, Content: []byte("x")}}
	if err := Replay(newStore(t), bad); err == nil {
		t.Fatal("Replay() with an invalid entry did not error")
	}
}

func findByPath(t *testing.T, entries []LoadEntry, path string) LoadEntry {
	t.Helper()
	for _, e := range entries {
		if e.Path == path {
			return e
		}
	}
	t.Fatalf("no entry for %s in %+v", path, entries)
	return LoadEntry{}
}

// A candidate whose opened target is not a regular file must terminate as an unreadable
// skip: the walk may neither block in open(2) nor stream an unbounded source.
func TestLoadAgentInstructions_NonRegularCandidateIsABoundedUnreadableSkip(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{"fifo", func(t *testing.T, path string) {
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatalf("mkfifo: %v", err)
			}
		}},
		{"symlink to a directory", func(t *testing.T, path string) {
			if err := os.Symlink(t.TempDir(), path); err != nil {
				t.Fatalf("symlink: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			launchDir := t.TempDir()
			path := filepath.Join(launchDir, FileName)
			tc.setup(t, path)

			reads := 0
			restore := readLimited
			t.Cleanup(func() { readLimited = restore })
			readLimited = func(f *os.File, limit int64) ([]byte, error) {
				reads++
				return restore(f, limit)
			}

			type result struct {
				entries []LoadEntry
				err     error
			}
			done := make(chan result, 1)
			go func() {
				entries, err := LoadAgentInstructions("", launchDir, 1<<20, Selection{}, nil, true)
				done <- result{entries, err}
			}()

			select {
			case got := <-done:
				if got.err != nil {
					t.Fatalf("LoadAgentInstructions: %v", got.err)
				}
				entry := findByPath(t, got.entries, path)
				if !entry.Skipped || entry.SkipReason != SkipUnreadable {
					t.Fatalf("entry = %+v, want an %q skip", entry, SkipUnreadable)
				}
				if reads != 0 {
					t.Fatalf("readLimited called %d times, want a non-regular target rejected before any read", reads)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the walk blocked on a non-regular candidate instead of skipping it")
			}
		})
	}
}

func TestLoadAgentInstructions_UnstableLengthIsAnUnreadableSkip(t *testing.T) {
	for _, tc := range []struct {
		name string
		read func(*os.File, int64) ([]byte, error)
	}{
		{"short read", func(*os.File, int64) ([]byte, error) { return []byte("x"), nil }},
		{"overlong read", func(_ *os.File, limit int64) ([]byte, error) { return make([]byte, limit), nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			launchDir := t.TempDir()
			path := filepath.Join(launchDir, FileName)
			if err := os.WriteFile(path, []byte("# repo instructions\n"), 0o600); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			restore := readLimited
			t.Cleanup(func() { readLimited = restore })
			readLimited = tc.read

			entry := findByPath(t, load(t, "", launchDir, 1<<20), path)
			if !entry.Skipped || entry.SkipReason != SkipUnreadable {
				t.Fatalf("entry = %+v, want an %q skip", entry, SkipUnreadable)
			}
		})
	}
}

// A candidate that grows past the cap between the first stat and the open must stay a
// size_limit skip: the opened target's own snapshot is what bounds the read.
func TestLoadAgentInstructions_OverCapAfterOpenIsASizeLimitSkip(t *testing.T) {
	launchDir := t.TempDir()
	path := filepath.Join(launchDir, FileName)
	if err := os.WriteFile(path, make([]byte, 64), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	origStat := stat
	t.Cleanup(func() { stat = origStat })
	stat = func(p string) (os.FileInfo, error) {
		info, err := origStat(p)
		if err != nil || p != path {
			return info, err
		}
		return fakeInfo{name: filepath.Base(p), size: 1}, nil
	}

	reads := 0
	restore := readLimited
	t.Cleanup(func() { readLimited = restore })
	readLimited = func(f *os.File, limit int64) ([]byte, error) {
		reads++
		return restore(f, limit)
	}

	entry := findByPath(t, load(t, "", launchDir, 8), path)
	if !entry.Skipped || entry.SkipReason != SkipSizeLimit {
		t.Fatalf("entry = %+v, want a %q skip", entry, SkipSizeLimit)
	}
	if reads != 0 {
		t.Fatalf("readLimited called %d times, want an over-cap target rejected before any read", reads)
	}
}

// A dangling AGENTS.md symlink is located but unresolvable, so it is an unreadable skip
// rather than an absent candidate the filter never sees.
func TestLoadAgentInstructions_DanglingSymlinkIsAnUnreadableSkip(t *testing.T) {
	launchDir := t.TempDir()
	path := filepath.Join(launchDir, FileName)
	if err := os.Symlink(filepath.Join(launchDir, "missing-target"), path); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	reads := 0
	restore := readLimited
	t.Cleanup(func() { readLimited = restore })
	readLimited = func(f *os.File, limit int64) ([]byte, error) {
		reads++
		return restore(f, limit)
	}

	entry := findByPath(t, load(t, "", launchDir, 1<<20), path)
	if !entry.Skipped || entry.SkipReason != SkipUnreadable {
		t.Fatalf("entry = %+v, want an %q skip", entry, SkipUnreadable)
	}
	if reads != 0 {
		t.Fatalf("readLimited called %d times, want an unresolvable candidate rejected before any read", reads)
	}
}

func TestLoadAgentInstructions_RegularCandidateStillLoadsThroughTheBoundedReader(t *testing.T) {
	launchDir := t.TempDir()
	path := filepath.Join(launchDir, FileName)
	const content = "# repo instructions\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	entry := findByPath(t, load(t, "", launchDir, 1<<20), path)
	if entry.Skipped || string(entry.Content) != content {
		t.Fatalf("entry = %+v, want the file loaded with its exact bytes", entry)
	}
}

func forbidIO(t *testing.T) {
	t.Helper()
	origStat, origLstat, origEval, origRead, origDir, origOpen := stat, lstat, evalSymlinks, readFile, readDir, openCandidate
	t.Cleanup(func() {
		stat, lstat, evalSymlinks, readFile, readDir, openCandidate = origStat, origLstat, origEval, origRead, origDir, origOpen
	})
	fail := func(path string) error {
		t.Errorf("unexpected filesystem access to %s", path)
		return &os.PathError{Op: "forbidden", Path: path, Err: syscall.EPERM}
	}
	stat = func(p string) (os.FileInfo, error) { return nil, fail(p) }
	lstat = stat
	evalSymlinks = func(p string) (string, error) { return "", fail(p) }
	readFile = func(p string, _ int) ([]byte, error) { return nil, fail(p) }
	readDir = func(p string) ([]os.DirEntry, error) { return nil, fail(p) }
	openCandidate = func(p string) (*os.File, error) { return nil, fail(p) }
}

func loadSel(t *testing.T, home, launchDir string, maxBytes int, sel Selection) []LoadEntry {
	t.Helper()
	got, err := LoadAgentInstructions(home, launchDir, maxBytes, sel, nil, true)
	if err != nil {
		t.Fatalf("LoadAgentInstructions(%+v) error = %v", sel, err)
	}
	return got
}

func TestLoadAgentInstructions_InvalidSelectionErrorsBeforeAnyIO(t *testing.T) {
	for name, sel := range map[string]Selection{
		"unknown mode":           {Mode: SelectionMode(99)},
		"negative mode":          {Mode: SelectionMode(-1), Path: "/abs/AGENTS.md"},
		"explicit empty path":    {Mode: ExplicitFile},
		"explicit relative path": {Mode: ExplicitFile, Path: "rel/AGENTS.md"},
	} {
		t.Run(name, func(t *testing.T) {
			forbidIO(t)
			got, err := LoadAgentInstructions("/home/u", "/home/u/proj", 65536, sel, nil, true)
			if err == nil || got != nil {
				t.Fatalf("got %+v, %v; want nil entries and an error", got, err)
			}
		})
	}
}

func TestLoadAgentInstructions_DiscoverNoneReadsNothing(t *testing.T) {
	forbidIO(t)
	if got := loadSel(t, "/home/u", "/home/u/proj", 65536, Selection{Mode: DiscoverNone, Path: "ignored"}); len(got) != 0 {
		t.Fatalf("got %+v, want no entries", got)
	}
}

func TestLoadAgentInstructions_DiscoverAllIgnoresPath(t *testing.T) {
	const home = "/home/u"
	globalPath := filepath.Join(home, ".codemeld", "global", "AGENTS.md")
	fs := &fakeFS{files: map[string]fakeFile{
		globalPath:               loaded("global"),
		"/home/u/proj/AGENTS.md": loaded("proj"),
	}}
	fs.install(t)

	got := loadSel(t, home, "/home/u/proj", 65536, Selection{Mode: DiscoverAll, Path: "not/absolute"})
	if len(got) != 2 {
		t.Fatalf("got %d entries, want 2: %+v", len(got), got)
	}
	wantEntry(t, got[0], globalPath, LayerGlobal, 1)
	wantEntry(t, got[1], "/home/u/proj/AGENTS.md", LayerWalked, 2)
}

func TestLoadAgentInstructions_DiscoverAllButLaunchDirDropsOnlyTheLaunchFile(t *testing.T) {
	const home = "/home/u"
	globalPath := filepath.Join(home, ".codemeld", "global", "AGENTS.md")
	fs := &fakeFS{files: map[string]fakeFile{
		globalPath:               loaded("global"),
		"/home/u/AGENTS.md":      loaded("same"),
		"/home/u/proj/AGENTS.md": loaded("same"),
	}}
	fs.install(t)

	got := loadSel(t, home, "/home/u/proj", 65536, Selection{Mode: DiscoverAllButLaunchDir, Path: "not/absolute"})
	if len(got) != 2 {
		t.Fatalf("got %d entries, want 2: %+v", len(got), got)
	}
	wantEntry(t, got[0], globalPath, LayerGlobal, 1)
	wantEntry(t, got[1], "/home/u/AGENTS.md", LayerWalked, 2)
}

func TestLoadAgentInstructions_DiscoverAllButLaunchDirKeepsGlobalWhenLaunchedThere(t *testing.T) {
	const home = "/home/u"
	globalDir := filepath.Join(home, ".codemeld", "global")
	globalPath := filepath.Join(globalDir, "AGENTS.md")
	fs := &fakeFS{files: map[string]fakeFile{globalPath: loaded("global")}}
	fs.install(t)

	got := loadSel(t, home, globalDir, 65536, Selection{Mode: DiscoverAllButLaunchDir})
	if len(got) != 1 {
		t.Fatalf("got %d entries, want 1: %+v", len(got), got)
	}
	wantEntry(t, got[0], globalPath, LayerGlobal, 1)
}

func TestLoadAgentInstructions_ExplicitFileReplacesDiscovery(t *testing.T) {
	const home = "/home/u"
	globalPath := filepath.Join(home, ".codemeld", "global", "AGENTS.md")
	fs := &fakeFS{files: map[string]fakeFile{
		globalPath:               loaded("global"),
		"/home/u/proj/AGENTS.md": loaded("proj"),
		"/elsewhere/custom.md":   loaded("custom"),
		"/elsewhere/big.md":      {size: 11, content: []byte("01234567890")},
		"/elsewhere/denied.md":   {size: 5, readErr: syscall.EACCES},
		"/elsewhere/broken.md":   {statErr: syscall.EIO},
	}}
	fs.install(t)
	explicit := func(p string) []LoadEntry {
		return loadSel(t, home, "/home/u/proj", 10, Selection{Mode: ExplicitFile, Path: p})
	}

	t.Run("loaded and cleaned", func(t *testing.T) {
		got := explicit("/elsewhere/sub/../custom.md")
		if len(got) != 1 {
			t.Fatalf("got %d entries, want 1: %+v", len(got), got)
		}
		wantEntry(t, got[0], "/elsewhere/custom.md", LayerWalked, 2)
		if got[0].Skipped || string(got[0].Content) != "custom" {
			t.Fatalf("entry = %+v, want loaded verbatim", got[0])
		}
	})
	t.Run("global path is recorded as walked", func(t *testing.T) {
		got := explicit(globalPath)
		if len(got) != 1 {
			t.Fatalf("got %d entries, want 1: %+v", len(got), got)
		}
		wantEntry(t, got[0], globalPath, LayerWalked, 2)
	})
	t.Run("missing is silently absent", func(t *testing.T) {
		if got := explicit("/elsewhere/missing.md"); len(got) != 0 {
			t.Fatalf("got %+v, want no entries", got)
		}
	})
	t.Run("oversized", func(t *testing.T) {
		got := explicit("/elsewhere/big.md")
		if len(got) != 1 {
			t.Fatalf("got %d entries, want 1: %+v", len(got), got)
		}
		wantEntry(t, got[0], "/elsewhere/big.md", LayerWalked, 2)
		if !got[0].Skipped || got[0].SkipReason != SkipSizeLimit || got[0].ErrorCategory != "" || got[0].ErrorDetail != "" {
			t.Fatalf("entry = %+v, want a bare size_limit skip", got[0])
		}
	})
	for name, tc := range map[string]struct {
		path string
		cat  fserrors.Category
	}{
		"unreadable on read": {"/elsewhere/denied.md", fserrors.PermissionDenied},
		"unreadable on stat": {"/elsewhere/broken.md", fserrors.IOError},
	} {
		t.Run(name, func(t *testing.T) {
			got := explicit(tc.path)
			if len(got) != 1 {
				t.Fatalf("got %d entries, want 1: %+v", len(got), got)
			}
			wantEntry(t, got[0], tc.path, LayerWalked, 2)
			if !got[0].Skipped || got[0].SkipReason != SkipUnreadable || got[0].ErrorCategory != tc.cat || got[0].ErrorDetail == "" {
				t.Fatalf("entry = %+v, want an unreadable skip with category %q and detail", got[0], tc.cat)
			}
		})
	}
}

func TestLoadAgentInstructions_ExplicitFileKeepsSymlinkAndNonRegularSemantics(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.md")
	if err := os.WriteFile(target, []byte("linked"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	link := filepath.Join(dir, "link.md")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	fifo := filepath.Join(dir, "fifo.md")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	got := loadSel(t, "", dir, 1<<20, Selection{Mode: ExplicitFile, Path: link})
	if len(got) != 1 || got[0].Path != link || got[0].Skipped || string(got[0].Content) != "linked" {
		t.Fatalf("got %+v, want the symlink path loaded unresolved", got)
	}

	for name, path := range map[string]string{"fifo": fifo, "directory": t.TempDir()} {
		t.Run(name, func(t *testing.T) {
			done := make(chan []LoadEntry, 1)
			go func() {
				entries, _ := LoadAgentInstructions("", dir, 1<<20, Selection{Mode: ExplicitFile, Path: path}, nil, true)
				done <- entries
			}()
			select {
			case got := <-done:
				if len(got) != 1 || got[0].Path != path || got[0].Layer != LayerWalked || got[0].LoadOrder != 2 ||
					!got[0].Skipped || got[0].SkipReason != SkipUnreadable {
					t.Fatalf("got %+v, want one walked/order-2 unreadable skip", got)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("explicit non-regular candidate blocked the load")
			}
		})
	}
}

const blockedMarker = "BLOCKED-MARKER-7f3a"

type blockedFixture struct {
	base, home, secret, launch string
	blocked                    *permissions.BlockedPaths
}

func newBlockedFixture(t *testing.T) blockedFixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	f := blockedFixture{
		base:   base,
		home:   filepath.Join(base, "home"),
		secret: filepath.Join(base, "secret"),
		launch: filepath.Join(base, "proj"),
	}
	for _, d := range []string{f.home, f.secret, f.launch} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	mustWrite(t, filepath.Join(f.secret, FileName), blockedMarker)
	f.blocked = permissions.NewBlockedPaths(f.home, []permissions.BlockedEntry{{Path: f.secret, Source: "test"}})
	return f
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink %s -> %s: %v", link, target, err)
	}
}

func (f blockedFixture) load(t *testing.T, maxBytes int) []LoadEntry {
	t.Helper()
	got, err := LoadAgentInstructions(f.home, f.launch, maxBytes, Selection{}, f.blocked, true)
	if err != nil {
		t.Fatalf("LoadAgentInstructions() error = %v", err)
	}
	return got
}

func TestLoadAgentInstructions_LinkIntoBlockedPathIsSkipped(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, f blockedFixture, candidate string)
	}{
		{"link to a blocked file", func(t *testing.T, f blockedFixture, c string) {
			mustSymlink(t, filepath.Join(f.secret, FileName), c)
		}},
		{"chain of two links", func(t *testing.T, f blockedFixture, c string) {
			hop := filepath.Join(f.base, "hop")
			mustSymlink(t, filepath.Join(f.secret, FileName), hop)
			mustSymlink(t, hop, c)
		}},
		{"relative link", func(t *testing.T, f blockedFixture, c string) {
			mustSymlink(t, "../secret/"+FileName, c)
		}},
		{"link through a linked parent folder", func(t *testing.T, f blockedFixture, c string) {
			via := filepath.Join(f.base, "via")
			mustSymlink(t, f.secret, via)
			mustSymlink(t, filepath.Join(via, FileName), c)
		}},
		{"link to a blocked folder", func(t *testing.T, f blockedFixture, c string) {
			mustSymlink(t, f.secret, c)
		}},
		{"link to a fifo in the blocked folder", func(t *testing.T, f blockedFixture, c string) {
			fifo := filepath.Join(f.secret, "pipe")
			if err := syscall.Mkfifo(fifo, 0o600); err != nil {
				t.Fatalf("mkfifo: %v", err)
			}
			mustSymlink(t, fifo, c)
		}},
		{"link to an oversized blocked file", func(t *testing.T, f blockedFixture, c string) {
			big := filepath.Join(f.secret, "big.md")
			mustWrite(t, big, blockedMarker+strings.Repeat("x", 4096))
			mustSymlink(t, big, c)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBlockedFixture(t)
			candidate := filepath.Join(f.launch, FileName)
			tc.setup(t, f, candidate)

			entries := f.load(t, 1024)
			e := findByPath(t, entries, candidate)
			if !e.Skipped || e.SkipReason != SkipUnreadable || e.ErrorCategory != fserrors.PermissionDenied {
				t.Fatalf("entry = %+v, want an unreadable skip with category %q", e, fserrors.PermissionDenied)
			}
			if !strings.Contains(e.ErrorDetail, candidate) || strings.Contains(e.ErrorDetail, f.secret) {
				t.Errorf("ErrorDetail = %q, want it to name the candidate and not the target", e.ErrorDetail)
			}
			if strings.Contains(SystemPrompt(entries), blockedMarker) {
				t.Fatal("blocked marker reached the system prompt")
			}
		})
	}
}

func TestLoadAgentInstructions_FolderSwappedForLinkAfterCheckIsNotRead(t *testing.T) {
	f := newBlockedFixture(t)
	allowedDir := filepath.Join(f.base, "allowed", "sub")
	mustWrite(t, filepath.Join(allowedDir, FileName), "allowed")
	candidate := filepath.Join(f.launch, FileName)
	mustSymlink(t, filepath.Join(allowedDir, FileName), candidate)

	origOpen := openCandidate
	t.Cleanup(func() { openCandidate = origOpen })
	openCandidate = func(path string) (*os.File, error) {
		if path == filepath.Join(allowedDir, FileName) {
			if err := os.Rename(allowedDir, allowedDir+".orig"); err != nil {
				t.Fatalf("rename: %v", err)
			}
			mustSymlink(t, f.secret, allowedDir)
		}
		return origOpen(path)
	}
	reads := 0
	origRead := readLimited
	t.Cleanup(func() { readLimited = origRead })
	readLimited = func(fl *os.File, limit int64) ([]byte, error) {
		reads++
		return origRead(fl, limit)
	}

	entries := f.load(t, 1<<20)
	e := findByPath(t, entries, candidate)

	_, openErr := unix.Open(allowedDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if openErr == nil {
		t.Fatal("expected the swapped folder to refuse a no-follow open")
	}
	if !e.Skipped || e.SkipReason != SkipUnreadable || e.ErrorCategory != fserrors.CategorizeErrno(openErr) {
		t.Fatalf("entry = %+v, want an unreadable skip with category %q", e, fserrors.CategorizeErrno(openErr))
	}
	if reads != 0 {
		t.Fatalf("readLimited called %d times, want the swap refused before any read", reads)
	}
	if strings.Contains(SystemPrompt(entries), blockedMarker) {
		t.Fatal("blocked marker reached the system prompt")
	}
}

func TestLoadAgentInstructions_AllowedLinksAndGlobalStillLoad(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, f blockedFixture, candidate string) string
	}{
		{"link inside the project", func(t *testing.T, f blockedFixture, c string) string {
			mustWrite(t, filepath.Join(f.launch, "RULES.md"), "project rules")
			mustSymlink(t, "RULES.md", c)
			return "project rules"
		}},
		{"link to an unblocked outside file", func(t *testing.T, f blockedFixture, c string) string {
			outside := filepath.Join(f.base, "other", "notes.md")
			mustWrite(t, outside, "outside rules")
			mustSymlink(t, outside, c)
			return "outside rules"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBlockedFixture(t)
			candidate := filepath.Join(f.launch, FileName)
			want := tc.setup(t, f, candidate)
			e := findByPath(t, f.load(t, 1<<20), candidate)
			if e.Skipped || string(e.Content) != want {
				t.Fatalf("entry = %+v, want %q loaded", e, want)
			}
		})
	}

	t.Run("global file inside the floor", func(t *testing.T) {
		f := newBlockedFixture(t)
		global := filepath.Join(f.home, ".codemeld", "global", FileName)
		mustWrite(t, global, "global rules")
		e := findByPath(t, f.load(t, 1<<20), global)
		if e.Skipped || e.Layer != LayerGlobal || string(e.Content) != "global rules" {
			t.Fatalf("entry = %+v, want the global file loaded", e)
		}
	})
}

const linkMarker = "LINK-TARGET-MARKER-41c9"

func TestLoadAgentInstructions_WalkedLinksUnderBothValues(t *testing.T) {
	const (
		refused = "refused"
		loads   = "loads"
		denied  = "blocked skip"
		skipped = "unreadable skip"
	)
	outside := func(t *testing.T, f blockedFixture) string {
		p := filepath.Join(f.base, "other", "notes.md")
		mustWrite(t, p, "outside "+linkMarker)
		return p
	}
	for _, tc := range []struct {
		name           string
		setup          func(t *testing.T, f blockedFixture) (launch string)
		refuse, follow string
	}{
		{"link to an allowed file", func(t *testing.T, f blockedFixture) string {
			mustSymlink(t, outside(t, f), filepath.Join(f.launch, FileName))
			return f.launch
		}, refused, loads},
		{"link to a blocked file", func(t *testing.T, f blockedFixture) string {
			mustSymlink(t, filepath.Join(f.secret, FileName), filepath.Join(f.launch, FileName))
			return f.launch
		}, refused, denied},
		{"chain of two links", func(t *testing.T, f blockedFixture) string {
			hop := filepath.Join(f.base, "hop")
			mustSymlink(t, outside(t, f), hop)
			mustSymlink(t, hop, filepath.Join(f.launch, FileName))
			return f.launch
		}, refused, loads},
		{"relative link", func(t *testing.T, f blockedFixture) string {
			outside(t, f)
			mustSymlink(t, "../other/notes.md", filepath.Join(f.launch, FileName))
			return f.launch
		}, refused, loads},
		{"link to a folder", func(t *testing.T, f blockedFixture) string {
			dir := filepath.Join(f.base, "folder")
			mustWrite(t, filepath.Join(dir, "x.md"), linkMarker)
			mustSymlink(t, dir, filepath.Join(f.launch, FileName))
			return f.launch
		}, refused, skipped},
		{"dangling link", func(t *testing.T, f blockedFixture) string {
			mustSymlink(t, filepath.Join(f.base, "missing.md"), filepath.Join(f.launch, FileName))
			return f.launch
		}, refused, skipped},
		{"link to a fifo", func(t *testing.T, f blockedFixture) string {
			fifo := filepath.Join(f.base, "pipe")
			if err := syscall.Mkfifo(fifo, 0o600); err != nil {
				t.Fatalf("mkfifo: %v", err)
			}
			mustSymlink(t, fifo, filepath.Join(f.launch, FileName))
			return f.launch
		}, refused, skipped},
		{"regular file under a launch folder reached through a linked folder", func(t *testing.T, f blockedFixture) string {
			real := filepath.Join(f.base, "real")
			mustWrite(t, filepath.Join(real, FileName), "real "+linkMarker)
			via := filepath.Join(f.base, "via")
			mustSymlink(t, real, via)
			return via
		}, loads, loads},
		{"hard link to an outside file", func(t *testing.T, f blockedFixture) string {
			if err := os.Link(outside(t, f), filepath.Join(f.launch, FileName)); err != nil {
				t.Fatalf("link: %v", err)
			}
			return f.launch
		}, loads, loads},
	} {
		for _, follow := range []bool{false, true} {
			want := tc.refuse
			if follow {
				want = tc.follow
			}
			t.Run(tc.name+"/follow="+strconv.FormatBool(follow), func(t *testing.T) {
				f := newBlockedFixture(t)
				launch := tc.setup(t, f)
				candidate := filepath.Join(launch, FileName)

				type result struct {
					entries []LoadEntry
					err     error
				}
				done := make(chan result, 1)
				go func() {
					entries, err := LoadAgentInstructions(f.home, launch, 1<<20, Selection{}, f.blocked, follow)
					done <- result{entries, err}
				}()
				var got result
				select {
				case got = <-done:
				case <-time.After(10 * time.Second):
					t.Fatal("the walk blocked")
				}

				if want == refused {
					var linkErr *LinkRefusedError
					if !errors.As(got.err, &linkErr) || linkErr.Path != candidate || got.entries != nil {
						t.Fatalf("got %+v, %v; want a *LinkRefusedError naming %s", got.entries, got.err, candidate)
					}
					return
				}
				if got.err != nil {
					t.Fatalf("LoadAgentInstructions: %v", got.err)
				}
				e := findByPath(t, got.entries, candidate)
				switch want {
				case loads:
					if e.Skipped || !strings.Contains(string(e.Content), linkMarker) {
						t.Fatalf("entry = %+v, want the target loaded", e)
					}
					return
				case denied:
					if !e.Skipped || e.SkipReason != SkipUnreadable || e.ErrorCategory != fserrors.PermissionDenied {
						t.Fatalf("entry = %+v, want an unreadable skip with category %q", e, fserrors.PermissionDenied)
					}
				case skipped:
					if !e.Skipped || e.SkipReason != SkipUnreadable {
						t.Fatalf("entry = %+v, want an unreadable skip", e)
					}
				}
				if p := SystemPrompt(got.entries); strings.Contains(p, linkMarker) || strings.Contains(p, blockedMarker) {
					t.Fatal("a skipped target's marker reached the system prompt")
				}
			})
		}
	}
}

func TestLoadAgentInstructions_LinkedGlobalAndExplicitFileLoadUnderBothValues(t *testing.T) {
	for _, follow := range []bool{false, true} {
		t.Run("follow="+strconv.FormatBool(follow), func(t *testing.T) {
			f := newBlockedFixture(t)
			target := filepath.Join(f.base, "dotfiles", "rules.md")
			mustWrite(t, target, "shared "+linkMarker)
			global := filepath.Join(f.home, ".codemeld", "global", FileName)
			if err := os.MkdirAll(filepath.Dir(global), 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			mustSymlink(t, target, global)
			explicit := filepath.Join(f.base, "explicit.md")
			mustSymlink(t, target, explicit)

			for _, sel := range []Selection{{}, {Mode: ExplicitFile, Path: explicit}} {
				entries, err := LoadAgentInstructions(f.home, f.launch, 1<<20, sel, f.blocked, follow)
				if err != nil {
					t.Fatalf("LoadAgentInstructions(%+v): %v", sel, err)
				}
				if len(entries) != 1 || entries[0].Skipped || !strings.Contains(SystemPrompt(entries), linkMarker) {
					t.Fatalf("LoadAgentInstructions(%+v) = %+v, want the linked file loaded", sel, entries)
				}
			}
		})
	}
}

func TestLoadAgentInstructions_RefuseCandidateSwappedForLinkBeforeOpenIsNotRead(t *testing.T) {
	f := newBlockedFixture(t)
	candidate := filepath.Join(f.launch, FileName)
	mustWrite(t, candidate, "regular")

	swapped := false
	orig := beforeWalkedOpenat
	t.Cleanup(func() { beforeWalkedOpenat = orig })
	beforeWalkedOpenat = func(path string) {
		if path != candidate {
			return
		}
		if err := os.Remove(candidate); err != nil {
			t.Fatalf("remove: %v", err)
		}
		mustSymlink(t, filepath.Join(f.secret, FileName), candidate)
		swapped = true
	}
	reads := 0
	origRead := readLimited
	t.Cleanup(func() { readLimited = origRead })
	readLimited = func(fl *os.File, limit int64) ([]byte, error) {
		reads++
		return origRead(fl, limit)
	}

	entries, err := LoadAgentInstructions(f.home, f.launch, 1<<20, Selection{}, f.blocked, false)
	if err != nil {
		t.Fatalf("LoadAgentInstructions: %v", err)
	}
	if !swapped {
		t.Fatal("the swap seam was not reached")
	}
	e := findByPath(t, entries, candidate)
	if !e.Skipped || e.SkipReason != SkipUnreadable || e.ErrorCategory != fserrors.CategorizeErrno(syscall.ELOOP) {
		t.Fatalf("entry = %+v, want an unreadable skip from the no-follow open", e)
	}
	if reads != 0 || strings.Contains(SystemPrompt(entries), blockedMarker) {
		t.Fatalf("readLimited called %d times; want the link refused before any read", reads)
	}
}
