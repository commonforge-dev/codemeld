package sessions

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"codemeld.dev/codemeld/internal/ids"
)

func withinTimeout[T any](t *testing.T, f func() T) T {
	t.Helper()
	done := make(chan T, 1)
	go func() { done <- f() }()
	select {
	case v := <-done:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("call did not return; it blocked on a FIFO")
		panic("unreachable")
	}
}

func mkfifo(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatalf("mkfifo %s: %v", path, err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink %s: %v", link, err)
	}
}

func inspectFolder(t *testing.T, home, folder string) string {
	t.Helper()
	dir := mkdir(t, filepath.Join(home, ".codemeld", "sessions", FolderDirName(folder)))
	writeFile(t, filepath.Join(dir, "folder"), folder+"\n")
	return dir
}

func TestOpenByID_RefusesInvalidIDsBeforeOpening(t *testing.T) {
	opened := 0
	prev := openSessionRoot
	openSessionRoot = func(name string) (*os.Root, error) {
		opened++
		return prev(name)
	}
	t.Cleanup(func() { openSessionRoot = prev })

	home := t.TempDir()
	valid := ids.NewV7()
	for _, id := range []string{
		"../x",
		"/etc/passwd",
		filepath.Join(home, ".codemeld", "global", "settings.yaml"),
		"~/.codemeld/global/settings.yaml",
		"a/b",
		`a\b`,
		valid[:8] + "/" + valid[9:],
		valid[:8] + `\` + valid[9:],
		"%2e%2e",
		"%2e%2e%2f" + valid,
		" " + valid,
		valid + " ",
		strings.ToUpper(valid),
		valid + ".json",
		valid[:10] + "\x00" + valid[11:],
		valid + "\x00",
		"",
	} {
		if _, _, err := OpenByID(home, "/proj", id, nil); err == nil || !strings.Contains(err.Error(), "is not a valid session id") {
			t.Fatalf("OpenByID(%q) error = %v, want the invalid-id refusal", id, err)
		}
	}
	if opened != 0 {
		t.Fatalf("sessions root opened %d times for invalid ids, want 0", opened)
	}

	if _, _, err := OpenByID(home, "/proj", valid, nil); err == nil {
		t.Fatal("OpenByID of an absent valid id succeeded")
	}
	if opened != 1 {
		t.Fatalf("sessions root opened %d times for a valid id, want 1", opened)
	}
}

func TestOpenByID_RefusesUnsafeEntries(t *testing.T) {
	const current = "/proj/current"
	id := ids.NewV7()
	name := id + ".json"

	t.Run("symlinked session file", func(t *testing.T) {
		home := t.TempDir()
		settings := filepath.Join(mkdir(t, filepath.Join(home, ".codemeld", "global")), "settings.yaml")
		writeFile(t, settings, sessionDoc(current, ""))
		symlink(t, settings, filepath.Join(inspectFolder(t, home, current), name))
		wantRefusal(t, home, current, id)
	})
	t.Run("symlinked folder directory", func(t *testing.T) {
		home := t.TempDir()
		outside := mkdir(t, filepath.Join(t.TempDir(), "elsewhere"))
		writeFile(t, filepath.Join(outside, "folder"), current+"\n")
		writeFile(t, filepath.Join(outside, name), sessionDoc(current, ""))
		root := mkdir(t, SessionRoot(home))
		symlink(t, outside, filepath.Join(root, FolderDirName(current)))
		wantRefusal(t, home, current, id)
	})
	t.Run("directory", func(t *testing.T) {
		home := t.TempDir()
		mkdir(t, filepath.Join(inspectFolder(t, home, current), name))
		wantRefusal(t, home, current, id)
	})
	t.Run("FIFO", func(t *testing.T) {
		home := t.TempDir()
		mkfifo(t, filepath.Join(inspectFolder(t, home, current), name))
		wantRefusalErr(t, withinTimeout(t, func() error { _, _, err := OpenByID(home, current, id, nil); return err }), id)
	})
	t.Run("FIFO in another folder", func(t *testing.T) {
		home := t.TempDir()
		inspectFolder(t, home, current)
		mkfifo(t, filepath.Join(inspectFolder(t, home, "/proj/other"), name))
		wantRefusalErr(t, withinTimeout(t, func() error { _, _, err := OpenByID(home, current, id, nil); return err }), id)
	})
}

func wantRefusal(t *testing.T, home, current, id string) {
	t.Helper()
	_, _, err := OpenByID(home, current, id, nil)
	wantRefusalErr(t, err, id)
}

func wantRefusalErr(t *testing.T, err error, id string) {
	t.Helper()
	if err == nil {
		t.Fatal("OpenByID succeeded, want a refusal")
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		t.Fatalf("OpenByID error wraps %#v", pathErr)
	}
	if want := "codemeld: session " + id + " cannot be read; in a terminal, look for " + id + ".json under ~/.codemeld/sessions"; err.Error() != want {
		t.Fatalf("OpenByID error = %q, want %q", err, want)
	}
}

func TestOpenByID_VersionRefusalCarriesNoVersionError(t *testing.T) {
	const current = "/proj/current"
	home := t.TempDir()
	id := ids.NewV7()
	doc := strings.Replace(sessionDoc(current, ""), `"schema_version":1`, `"schema_version":2`, 1)
	writeFile(t, filepath.Join(inspectFolder(t, home, current), id+".json"), doc)

	_, _, err := OpenByID(home, current, id, nil)
	if err == nil {
		t.Fatal("OpenByID of a newer version succeeded, want a refusal")
	}
	var versionErr *VersionError
	if errors.As(err, &versionErr) {
		t.Fatalf("OpenByID error wraps %#v", versionErr)
	}
	if want := "codemeld: session " + id + " has a format version this build cannot read; run 'codemeld sessions doctor " + id + "' in a terminal for the reason"; err.Error() != want {
		t.Fatalf("OpenByID error = %q, want %q", err, want)
	}
}

func TestOpenByID_FindsTheSessionInTheCurrentOrOneOtherFolder(t *testing.T) {
	const current = "/proj/current"
	home := t.TempDir()
	root := SessionRoot(home)
	here := ids.NewV7()
	writeFile(t, filepath.Join(inspectFolder(t, home, current), here+".json"), sessionDoc(current, ""))
	elsewhere := ids.NewV7()
	writeFile(t, filepath.Join(inspectFolder(t, home, "/proj/other"), elsewhere+".json"), sessionDoc("/proj/other", ""))

	for _, tc := range []struct {
		id, folder string
	}{{here, current}, {elsewhere, "/proj/other"}} {
		path, sess, err := OpenByID(home, current, tc.id, nil)
		if err != nil {
			t.Fatalf("OpenByID(%s) error = %v", tc.id, err)
		}
		if want := filepath.Join(root, FolderDirName(tc.folder), tc.id+".json"); path != want || sess.Metadata.Folder != tc.folder {
			t.Fatalf("OpenByID(%s) = (%s, folder %s), want (%s, folder %s)", tc.id, path, sess.Metadata.Folder, want, tc.folder)
		}
	}

	twice := ids.NewV7()
	for _, folder := range []string{"/proj/a", "/proj/b"} {
		writeFile(t, filepath.Join(inspectFolder(t, home, folder), twice+".json"), sessionDoc(folder, ""))
	}
	_, _, err := OpenByID(home, current, twice, nil)
	if err == nil {
		t.Fatal("OpenByID of an id in two other folders succeeded, want a refusal")
	}
	if want := "codemeld: session " + twice + " is in more than one session folder, refusing to choose; in a terminal, look for " + twice + ".json under ~/.codemeld/sessions"; err.Error() != want {
		t.Fatalf("ambiguity error = %q, want %q", err, want)
	}

	writeFile(t, filepath.Join(inspectFolder(t, home, current), twice+".json"), sessionDoc(current, ""))
	if path, _, err := OpenByID(home, current, twice, nil); err != nil || path != filepath.Join(root, FolderDirName(current), twice+".json") {
		t.Fatalf("OpenByID with a current-folder copy = (%s, %v), want the current folder's file", path, err)
	}
}

func TestListSafe_MatchesTheListingsForOrdinaryFolders(t *testing.T) {
	home := t.TempDir()
	cwd, err := CanonicalizeFolder(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	here := inspectFolder(t, home, cwd)
	writeFile(t, filepath.Join(here, ids.NewV7()+".json"), listSessionDoc(cwd, "2026-05-26T12:00:00.000Z"))
	writeFile(t, filepath.Join(here, ids.NewV7()+".json"), listSessionDoc(cwd, "2026-05-27T12:00:00.000Z"))
	writeFile(t, filepath.Join(here, ids.NewV7()+".json"), "not json\n")
	writeFile(t, filepath.Join(here, "notes.txt"), "ignored")
	other := inspectFolder(t, home, "/proj/other")
	shared := ids.NewV7()
	writeFile(t, filepath.Join(other, shared+".json"), listSessionDoc("/proj/other", "2026-05-25T12:00:00.000Z"))
	writeFile(t, filepath.Join(here, shared+".json"), listSessionDoc(cwd, "2026-05-28T12:00:00.000Z"))
	mkdir(t, filepath.Join(SessionRoot(home), "no-folder-file"))

	got, gotSkips, err := ListSafe(home, cwd, false)
	if err != nil {
		t.Fatal(err)
	}
	want, wantSkipped, err := ListResumable(home, cwd)
	if err != nil {
		t.Fatal(err)
	}
	var wantSkips []ListAllSkip
	for _, s := range wantSkipped {
		wantSkips = append(wantSkips, ListAllSkip{Dir: FolderDirName(cwd), ID: s.ID, Folder: cwd})
	}
	if len(want) != 3 || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(gotSkips, wantSkips) {
		t.Fatalf("current listing = (%+v, %+v), want (%+v, %+v)", got, gotSkips, want, wantSkips)
	}

	got, gotSkips, err = ListSafe(home, cwd, true)
	if err != nil {
		t.Fatal(err)
	}
	want, wantAll, err := ListResumableAll(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(want) != 3 || len(wantAll) != 3 || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(gotSkips, wantAll) {
		t.Fatalf("all listing = (%+v, %+v), want (%+v, %+v)", got, gotSkips, want, wantAll)
	}
}

func TestListSafe_SkipsUnsafeEntriesWithoutOpeningTheirTargets(t *testing.T) {
	const current = "/proj/current"
	outside := t.TempDir()
	outsideSession := filepath.Join(outside, "target.json")
	writeFile(t, outsideSession, listSessionDoc(current, "2026-05-26T12:00:00.000Z"))
	outsideFolderFile := filepath.Join(outside, "folder")
	writeFile(t, outsideFolderFile, current+"\n")

	t.Run("candidates", func(t *testing.T) {
		home := t.TempDir()
		dir := inspectFolder(t, home, current)
		good, link, fifo := ids.NewV7(), ids.NewV7(), ids.NewV7()
		writeFile(t, filepath.Join(dir, good+".json"), listSessionDoc(current, "2026-05-26T12:00:00.000Z"))
		symlink(t, outsideSession, filepath.Join(dir, link+".json"))
		mkfifo(t, filepath.Join(dir, fifo+".json"))
		for _, all := range []bool{false, true} {
			type listing struct {
				entries []ListEntry
				skips   []ListAllSkip
				err     error
			}
			got := withinTimeout(t, func() listing {
				entries, skips, err := ListSafe(home, current, all)
				return listing{entries, skips, err}
			})
			if got.err != nil || len(got.entries) != 1 || got.entries[0].ID != good {
				t.Fatalf("ListSafe(all=%v) = (%+v, %v), want only %s", all, got.entries, got.err, good)
			}
			wantSkipped(t, got.skips, ListAllSkip{Dir: FolderDirName(current), ID: link, Folder: current}, ListAllSkip{Dir: FolderDirName(current), ID: fifo, Folder: current})
		}
	})

	for _, tc := range []struct {
		name       string
		sidecar    func(t *testing.T, path string)
		candidates bool
	}{
		{"symlinked folder file", func(t *testing.T, path string) { symlink(t, outsideFolderFile, path) }, true},
		{"symlinked folder file without candidates", func(t *testing.T, path string) { symlink(t, outsideFolderFile, path) }, false},
		{"FIFO folder file without candidates", mkfifo, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			dir := mkdir(t, filepath.Join(SessionRoot(home), FolderDirName(current)))
			tc.sidecar(t, filepath.Join(dir, "folder"))
			if tc.candidates {
				writeFile(t, filepath.Join(dir, ids.NewV7()+".json"), listSessionDoc(current, "2026-05-26T12:00:00.000Z"))
			}
			for _, all := range []bool{false, true} {
				got := listSafeWithin(t, home, current, all)
				if got.err != nil || len(got.entries) != 0 {
					t.Fatalf("ListSafe(all=%v) = (%+v, %v), want no entries", all, got.entries, got.err)
				}
				wantSkipped(t, got.skips, ListAllSkip{Dir: FolderDirName(current)})
			}
		})
	}

	t.Run("non-directory root entries", func(t *testing.T) {
		home := t.TempDir()
		root := mkdir(t, SessionRoot(home))
		writeFile(t, filepath.Join(root, "stray"), "x")
		mkfifo(t, filepath.Join(root, "pipe"))
		got := listSafeWithin(t, home, current, true)
		if got.err != nil || len(got.entries) != 0 {
			t.Fatalf("all listing = (%+v, %v), want no entries", got.entries, got.err)
		}
		wantSkipped(t, got.skips, ListAllSkip{Dir: "pipe"}, ListAllSkip{Dir: "stray"})
	})

	t.Run("directory-shaped candidate", func(t *testing.T) {
		home := t.TempDir()
		dir := inspectFolder(t, home, current)
		id := ids.NewV7()
		mkdir(t, filepath.Join(dir, id+".json"))
		for _, all := range []bool{false, true} {
			entries, skips, err := ListSafe(home, current, all)
			if err != nil || len(entries) != 0 {
				t.Fatalf("ListSafe(all=%v) = (%+v, %v), want no entries", all, entries, err)
			}
			wantSkipped(t, skips, ListAllSkip{Dir: FolderDirName(current), ID: id, Folder: current})
		}
	})

	t.Run("symlinked folder directory", func(t *testing.T) {
		home := t.TempDir()
		root := mkdir(t, SessionRoot(home))
		symlink(t, outside, filepath.Join(root, FolderDirName(current)))
		for _, all := range []bool{false, true} {
			entries, skips, err := ListSafe(home, current, all)
			if err != nil || len(entries) != 0 {
				t.Fatalf("ListSafe(all=%v) = (%+v, %v), want no entries", all, entries, err)
			}
			wantSkipped(t, skips, ListAllSkip{Dir: FolderDirName(current)})
		}
	})
}

type safeListing struct {
	entries []ListEntry
	skips   []ListAllSkip
	err     error
}

func listSafeWithin(t *testing.T, home, folder string, all bool) safeListing {
	t.Helper()
	return withinTimeout(t, func() safeListing {
		entries, skips, err := ListSafe(home, folder, all)
		return safeListing{entries, skips, err}
	})
}

func wantSkipped(t *testing.T, got []ListAllSkip, want ...ListAllSkip) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("skips = %+v, want %+v", got, want)
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			found = found || g == w
		}
		if !found {
			t.Fatalf("skips = %+v, want %+v", got, want)
		}
	}
}
