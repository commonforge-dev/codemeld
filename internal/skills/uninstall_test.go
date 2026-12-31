//go:build linux

package skills

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/locks"
)

type outcome struct {
	changed, complete bool
	err, pauseErr     error
}

func (l layout) skill(layer Layer, name string) Skill {
	root := l.g
	if layer == Project {
		root = l.p
	}
	return Skill{Name: name, Layer: layer, Folder: filepath.Join(root, name)}
}

func (l layout) anchor(layer Layer) string {
	if layer == Project {
		return l.project
	}
	return l.home
}

func (l layout) installed(t *testing.T, layer Layer, name string) Skill {
	t.Helper()
	installed := l.load(t).Installed
	i := slices.IndexFunc(installed, func(s Skill) bool { return s.Layer == layer && s.Name == name })
	if i < 0 {
		t.Fatalf("%s %s is not installed: %+v", layer, name, installed)
	}
	return installed[i]
}

func (l layout) seedPauses(t *testing.T, state string) {
	t.Helper()
	writeFile(t, l.pauseFile(), state)
	writeFile(t, l.lockFile(), "")
}

func (l layout) wantLockFree(t *testing.T) {
	t.Helper()
	release, reason, err := locks.Acquire(l.lockFile(), time.Second)
	if reason != locks.ReasonNone {
		t.Fatalf("the lock was not released: %v", err)
	}
	release()
}

func prepare(t *testing.T, l layout, s Skill) *UninstallReview {
	t.Helper()
	r, err := PrepareUninstall(l.home, l.project, s)
	if err != nil {
		t.Fatalf("PrepareUninstall(%+v): %v", s, err)
	}
	return r
}

func confirm(t *testing.T, l layout, r *UninstallReview) outcome {
	t.Helper()
	var o outcome
	o.changed, o.complete, o.err, o.pauseErr = r.Confirm()
	l.wantLockFree(t)
	wantClosed(t, r.pinned)
	return o
}

func wantClosed(t *testing.T, files []*os.File) {
	t.Helper()
	if len(files) == 0 {
		t.Fatal("nothing was opened")
	}
	for _, f := range files {
		if _, err := f.Stat(); !errors.Is(err, fs.ErrClosed) {
			t.Fatalf("%s is still open", f.Name())
		}
	}
}

func wantTree(t *testing.T, base string, want map[string]string) {
	t.Helper()
	got := treeOf(t, base)
	for path := range maps.Keys(got) {
		if got[path] != want[path] {
			t.Errorf("%s = %q, want %q", path, got[path], want[path])
		}
	}
	for path := range want {
		if _, ok := got[path]; !ok {
			t.Errorf("%s is gone", path)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}

func wantRefused(t *testing.T, o outcome) {
	t.Helper()
	if o.changed || o.complete || o.err == nil || o.pauseErr != nil {
		t.Fatalf("got %+v, want an unchanged refusal", o)
	}
}

func wantPartial(t *testing.T, o outcome) {
	t.Helper()
	if !o.changed || o.complete || o.err == nil || o.pauseErr != nil {
		t.Fatalf("got %+v, want changed and incomplete", o)
	}
}

// hookUnlink gives hook the name each entry had before it was renamed to be deleted.
func hookUnlink(t *testing.T, hook func(name string, real func() error) error) {
	t.Helper()
	was := map[string]string{}
	t.Cleanup(fsutil.SetRenameNoReplaceAtForTest(func(from int, old string, to int, name string) error {
		was[name] = old
		return unix.Renameat2(from, old, to, name, unix.RENAME_NOREPLACE)
	}))
	stub(t, &unlinkAt, func(fd int, name string, flags int) error {
		return hook(was[name], func() error { return unix.Unlinkat(fd, name, flags) })
	})
}

func claimedIn(t *testing.T, folder string) string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(folder, ".uninstalling-*"))
	if err != nil || len(found) != 1 {
		t.Fatalf("entries being deleted in %s = %q, %v; want one", folder, found, err)
	}
	return found[0]
}

func rename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Error(err)
	}
}

func bothLayers(t *testing.T, run func(t *testing.T, l layout, layer Layer)) {
	t.Helper()
	for _, layer := range []Layer{"global", "project"} {
		t.Run(string(layer), func(t *testing.T) { run(t, newLayout(t), layer) })
	}
}

func TestPrepareUninstall_ReviewChangesNothing(t *testing.T) {
	bothLayers(t, func(t *testing.T, l layout, layer Layer) {
		s := l.skill(layer, "lint")
		writeFile(t, filepath.Join(s.Folder, "SKILL.md"), valid("lint"))
		before := treeOf(t, l.base)

		r := prepare(t, l, l.installed(t, layer, "lint"))
		if r.Name != "lint" || r.Layer != layer || r.Folder != filepath.Join(l.anchor(layer), ".codemeld/skills/lint") {
			t.Fatalf("review = %q %q %q", r.Name, r.Layer, r.Folder)
		}
		wantTree(t, l.base, before)
		r.Release()
		wantClosed(t, r.pinned)
		r.Release()
		var o outcome
		o.changed, o.complete, o.err, o.pauseErr = r.Confirm()
		wantRefused(t, o)
		wantTree(t, l.base, before)

		mkdir(t, filepath.Join(l.home, ".codemeld"))
		release, reason, err := locks.Acquire(l.lockFile(), time.Second)
		if reason != locks.ReasonNone {
			t.Fatal(err)
		}
		r = prepare(t, l, s)
		release()

		if o := confirm(t, l, r); o != (outcome{changed: true, complete: true}) {
			t.Fatalf("confirm = %+v", o)
		}
		writeFile(t, filepath.Join(s.Folder, "SKILL.md"), valid("lint"))
		again := treeOf(t, l.base)
		o = confirm(t, l, r)
		wantRefused(t, o)
		if !strings.Contains(o.err.Error(), "already confirmed") {
			t.Fatalf("second confirm = %v", o.err)
		}
		wantTree(t, l.base, again)
	})
}

func TestUninstall_RemovesOnlyTheSelectedFolder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		paused  bool
		extras  bool
		other   bool
	}{
		{name: "installed", content: valid("lint")},
		{name: "manual", content: strings.Replace(valid("lint"), "---\nb", "disable-model-invocation: true\n---\nb", 1)},
		{name: "edited", content: valid("lint") + "my edit\n"},
		{name: "extra files", content: valid("lint"), extras: true},
		{name: "paused", content: valid("lint"), paused: true},
		{name: "both scopes", content: valid("lint"), paused: true, other: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				s := l.skill(layer, "lint")
				source := filepath.Join(l.base, "source")
				writeFile(t, filepath.Join(source, "SKILL.md"), tc.content)
				writeFile(t, filepath.Join(source, "deep", "keep.txt"), "keep")
				writeFile(t, filepath.Join(s.Folder, "SKILL.md"), tc.content)
				for _, sibling := range []string{"lin", "lint-extra", "zip"} {
					writeFile(t, filepath.Join(filepath.Dir(s.Folder), sibling, "SKILL.md"), valid(sibling))
				}
				if tc.other {
					writeFile(t, filepath.Join(l.g, "lint", "SKILL.md"), tc.content)
					writeFile(t, filepath.Join(l.p, "lint", "SKILL.md"), tc.content)
				}
				if tc.extras {
					writeFile(t, filepath.Join(s.Folder, "a", "b", "c.txt"), "c")
					writeFile(t, filepath.Join(s.Folder, "a", "SKILL.md.uninstalling"), "nested")
					mkdir(t, filepath.Join(s.Folder, "empty"))
					mkfifo(t, filepath.Join(s.Folder, "pipe"))
					symlink(t, source, filepath.Join(s.Folder, "folder-link"))
					symlink(t, filepath.Join(source, "SKILL.md"), filepath.Join(s.Folder, "a", "file-link"))
					symlink(t, "../lint-extra", filepath.Join(s.Folder, "sibling-link"))
					symlink(t, "/nowhere", filepath.Join(s.Folder, "dangling"))
					if err := os.Link(filepath.Join(source, "deep", "keep.txt"), filepath.Join(s.Folder, "hard-link")); err != nil {
						t.Fatal(err)
					}
				}
				state, cleared := emptyPauses, emptyPauses
				if tc.paused {
					state = `{"global":["lint","zip"],"projects":{"/other":["lint"],"` + l.project + `":["lint"]}}`
					cleared = `{"global":["zip"],"projects":{"/other":["lint"],"` + l.project + `":["lint"]}}`
					if layer == Project {
						cleared = `{"global":["lint","zip"],"projects":{"/other":["lint"]}}`
					}
				}
				l.seedPauses(t, state)
				want := treeOf(t, l.base)
				maps.DeleteFunc(want, func(path, _ string) bool {
					return path == s.Folder || strings.HasPrefix(path, s.Folder+"/")
				})
				want[l.pauseFile()] = "-rw------- " + cleared

				if o := confirm(t, l, prepare(t, l, l.installed(t, layer, "lint"))); o != (outcome{changed: true, complete: true}) {
					t.Fatalf("confirm = %+v", o)
				}
				wantTree(t, l.base, want)
			})
		})
	}
}

func TestPrepareUninstall_RejectsOtherNamesAndFolders(t *testing.T) {
	bothLayers(t, func(t *testing.T, l layout, layer Layer) {
		s := l.skill(layer, "lint")
		root := filepath.Dir(s.Folder)
		other := l.skill(map[Layer]Layer{Global: Project, Project: Global}[layer], "lint").Folder
		try := func(s Skill) {
			t.Helper()
			if r, err := PrepareUninstall(l.home, l.project, s); err == nil || r != nil {
				t.Errorf("accepted name %q, folder %q, layer %q", s.Name, s.Folder, s.Layer)
			}
		}
		for _, folder := range []string{s.Folder, other, root + "x/lint", root + "/lint-extra", s.Folder + "/lint"} {
			writeFile(t, filepath.Join(folder, "SKILL.md"), valid("lint"))
		}
		names := []string{"", ".", "..", "../lint", "/lint", "lint/", "lint/lint", "./lint", `"lint"`, "'lint'", "%6cint", "lint%2f", "Lint", "lint ", "ｌint", "lint\u200b", "lint_", strings.Repeat("a", 65)}
		for _, name := range names {
			if folder := filepath.Join(root, name); !strings.Contains(name, "/") {
				writeFile(t, filepath.Join(folder, "SKILL.md"), valid("lint"))
			}
		}
		before := treeOf(t, l.base)
		prepare(t, l, s).Release()
		for _, name := range names {
			try(Skill{Name: name, Layer: layer, Folder: s.Folder})
			try(Skill{Name: name, Layer: layer, Folder: filepath.Join(root, name)})
			try(Skill{Name: name, Layer: layer, Folder: root + "/" + name})
		}
		relative, err := filepath.Rel(l.base, s.Folder)
		if err != nil {
			t.Fatal(err)
		}
		for _, folder := range []string{"", "lint", relative, "/", root, other, root + "x/lint", root + "/lint-extra", s.Folder + "/lint", s.Folder + "/", root + "/./lint", root + "/zip/../lint", `"` + s.Folder + `"`} {
			try(Skill{Name: "lint", Layer: layer, Folder: folder})
		}
		try(Skill{Name: "lint", Layer: "other", Folder: s.Folder})
		t.Chdir(l.base)
		if _, err := PrepareUninstall("home", "project", Skill{Name: "lint", Layer: layer, Folder: relative}); err == nil {
			t.Error("accepted a relative home and project")
		}
		wantTree(t, l.base, before)
	})
}

func TestPrepareUninstall_RejectsLinkedMissingAndWrongKindParts(t *testing.T) {
	behindLink := func(part func(l layout, layer Layer) string) func(*testing.T, layout, Layer) {
		return func(t *testing.T, l layout, layer Layer) {
			path := part(l, layer)
			real := filepath.Join(l.base, "real")
			rename(t, path, real)
			symlink(t, real, path)
		}
	}
	marker := func(l layout, layer Layer) string { return filepath.Join(l.skill(layer, "lint").Folder, "SKILL.md") }
	remove := func(t *testing.T, path string) {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
	for name, setup := range map[string]func(*testing.T, layout, Layer){
		"linked anchor": behindLink(layout.anchor),
		"linked state folder": behindLink(func(l layout, layer Layer) string {
			return filepath.Join(l.anchor(layer), ".codemeld")
		}),
		"linked root":   behindLink(func(l layout, layer Layer) string { return filepath.Dir(l.skill(layer, "lint").Folder) }),
		"linked folder": behindLink(func(l layout, layer Layer) string { return l.skill(layer, "lint").Folder }),
		"folder linked inside the root": func(t *testing.T, l layout, layer Layer) {
			folder := l.skill(layer, "lint").Folder
			rename(t, folder, folder+"-real")
			symlink(t, "lint-real", folder)
		},
		"linked marker": behindLink(marker),
		"marker linked inside the folder": func(t *testing.T, l layout, layer Layer) {
			rename(t, marker(l, layer), marker(l, layer)+".real")
			symlink(t, "SKILL.md.real", marker(l, layer))
		},
		"missing root":   func(t *testing.T, l layout, layer Layer) { remove(t, filepath.Dir(l.skill(layer, "lint").Folder)) },
		"missing folder": func(t *testing.T, l layout, layer Layer) { remove(t, l.skill(layer, "lint").Folder) },
		"missing marker": func(t *testing.T, l layout, layer Layer) { remove(t, marker(l, layer)) },
		"folder is a file": func(t *testing.T, l layout, layer Layer) {
			remove(t, l.skill(layer, "lint").Folder)
			writeFile(t, l.skill(layer, "lint").Folder, "file")
		},
		"marker is a folder": func(t *testing.T, l layout, layer Layer) {
			remove(t, marker(l, layer))
			mkdir(t, marker(l, layer))
		},
		"marker is a pipe": func(t *testing.T, l layout, layer Layer) {
			remove(t, marker(l, layer))
			mkfifo(t, marker(l, layer))
		},
	} {
		t.Run(name, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				writeFile(t, filepath.Join(l.skill(layer, "lint").Folder, "SKILL.md"), valid("lint"))
				setup(t, l, layer)
				before := treeOf(t, l.base)
				var opened []*os.File
				stub(t, &openBeneath, func(dir *os.File, name string, asFolder bool) (*os.File, error) {
					f, err := openBeneathSyscall(dir, name, asFolder)
					opened = append(opened, dir)
					if err == nil {
						opened = append(opened, f)
					}
					return f, err
				})
				if r, err := PrepareUninstall(l.home, l.project, l.skill(layer, "lint")); err == nil || r != nil {
					t.Fatal("the review was accepted")
				}
				if name != "linked anchor" {
					wantClosed(t, opened)
				}
				wantTree(t, l.base, before)
			})
		})
	}
}

func TestUninstall_RefusesWhatWasSwappedAfterReview(t *testing.T) {
	parts := map[string]func(l layout, layer Layer) string{
		"anchor":       layout.anchor,
		"state folder": func(l layout, layer Layer) string { return filepath.Join(l.anchor(layer), ".codemeld") },
		"root":         func(l layout, layer Layer) string { return filepath.Dir(l.skill(layer, "lint").Folder) },
		"folder":       func(l layout, layer Layer) string { return l.skill(layer, "lint").Folder },
		"marker":       func(l layout, layer Layer) string { return filepath.Join(l.skill(layer, "lint").Folder, "SKILL.md") },
	}
	for name, part := range parts {
		for how, swap := range map[string]func(t *testing.T, path, aside string){
			"identical copy": func(t *testing.T, path, aside string) {
				rename(t, path, aside)
				if stat(t, aside).IsDir() {
					if err := os.CopyFS(path, os.DirFS(aside)); err != nil {
						t.Fatal(err)
					}
					return
				}
				writeFile(t, path, valid("lint"))
			},
			"link to the original": func(t *testing.T, path, aside string) {
				rename(t, path, aside)
				symlink(t, aside, path)
			},
			"new parent of the original": func(t *testing.T, path, aside string) {
				if name == "marker" {
					t.Skip("the marker is not a folder")
				}
				rename(t, path, aside)
				mkdir(t, path)
				entries, err := os.ReadDir(aside)
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range entries {
					rename(t, filepath.Join(aside, e.Name()), filepath.Join(path, e.Name()))
				}
			},
		} {
			t.Run(name+"/"+how, func(t *testing.T) {
				bothLayers(t, func(t *testing.T, l layout, layer Layer) {
					s := l.skill(layer, "lint")
					writeFile(t, filepath.Join(s.Folder, "SKILL.md"), valid("lint"))
					writeFile(t, filepath.Join(s.Folder, "a.txt"), "a")
					l.seedPauses(t, emptyPauses)
					r := prepare(t, l, s)
					swap(t, part(l, layer), filepath.Join(l.base, "aside"))
					before := treeOf(t, l.base)
					wantRefused(t, confirm(t, l, r))
					wantTree(t, l.base, before)
				})
			})
		}
	}
}

func TestUninstall_PutsBackAMarkerSwappedJustBeforeTheRename(t *testing.T) {
	l := newLayout(t)
	s := l.skill(Global, "lint")
	marker := filepath.Join(s.Folder, "SKILL.md")
	writeFile(t, marker, valid("lint"))
	writeFile(t, filepath.Join(s.Folder, "a.txt"), "a")
	l.seedPauses(t, emptyPauses)
	r := prepare(t, l, s)
	var swapped map[string]string
	t.Cleanup(fsutil.SetRenameNoReplaceAtForTest(func(from int, old string, to int, name string) error {
		if swapped == nil {
			rename(t, marker, filepath.Join(l.base, "aside"))
			writeFile(t, marker, "other")
			swapped = treeOf(t, l.base)
		}
		return unix.Renameat2(from, old, to, name, unix.RENAME_NOREPLACE)
	}))
	wantRefused(t, confirm(t, l, r))
	wantTree(t, l.base, swapped)
}

func TestUninstall_NeverPutsBackAnotherMarker(t *testing.T) {
	const paused = `{"global":["lint"],"projects":{}}`
	for _, tc := range []struct {
		name, at string
		replaced bool
	}{
		{"replaced after the rename", "sync", true},
		{"moved away after the rename", "sync", false},
		{"replaced before its own deletion", "claim", true},
		{"moved away before its own deletion", "claim", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLayout(t)
			s := l.skill(Global, "lint")
			writeFile(t, filepath.Join(s.Folder, "SKILL.md"), valid("lint"))
			l.seedPauses(t, paused)
			r := prepare(t, l, s)
			unfinished, aside := filepath.Join(s.Folder, "SKILL.md.uninstalling"), filepath.Join(l.base, "aside")
			want := map[string]string{s.Folder: "drwxr-xr-x"}
			done := false
			reach := func(at string) {
				if at != tc.at || done {
					return
				}
				done = true
				rename(t, unfinished, aside)
				if tc.replaced {
					writeFile(t, unfinished, "other")
					want[unfinished] = "-rw------- other"
				}
			}
			stub(t, &syncFolder, func(f *os.File) error {
				reach("sync")
				return f.Sync()
			})
			t.Cleanup(fsutil.SetRenameNoReplaceAtForTest(func(from int, old string, to int, name string) error {
				if old == "SKILL.md.uninstalling" {
					reach("claim")
				}
				return unix.Renameat2(from, old, to, name, unix.RENAME_NOREPLACE)
			}))
			o := confirm(t, l, r)
			if !done {
				t.Fatalf("%q was never reached", tc.at)
			}
			wantPartial(t, o)
			wantTree(t, s.Folder, want)
			wantFile(t, aside, valid("lint"))
			wantFile(t, l.pauseFile(), paused)
		})
	}
}

func TestUninstall_NeverPutsBackAnotherEntry(t *testing.T) {
	l, s := pausedLint(t)
	want := treeOf(t, s.Folder)
	want[filepath.Join(s.Folder, "SKILL.md.uninstalling")] = want[filepath.Join(s.Folder, "SKILL.md")]
	delete(want, filepath.Join(s.Folder, "SKILL.md"))
	delete(want, filepath.Join(s.Folder, "a.txt"))
	failure, aside := errors.New("disk failure"), filepath.Join(l.base, "aside")
	r := prepare(t, l, s)
	hookUnlink(t, func(string, func() error) error {
		claimed := claimedIn(t, s.Folder)
		rename(t, claimed, aside)
		writeFile(t, claimed, "other")
		want[claimed] = "-rw------- other"
		return failure
	})
	o := confirm(t, l, r)
	wantPartial(t, o)
	if !errors.Is(o.err, failure) {
		t.Fatalf("confirm = %v, want %v", o.err, failure)
	}
	wantTree(t, s.Folder, want)
	wantFile(t, aside, "a")
	wantFile(t, l.pauseFile(), `{"global":["lint","zip"],"projects":{}}`)
}

func TestUninstall_RefusesAReplacedFolderAboveTheOriginalAnchor(t *testing.T) {
	bothLayers(t, func(t *testing.T, l layout, layer Layer) {
		s := l.skill(layer, "lint")
		writeFile(t, filepath.Join(s.Folder, "SKILL.md"), valid("lint"))
		writeFile(t, filepath.Join(s.Folder, "a.txt"), "a")
		l.seedPauses(t, emptyPauses)
		r := prepare(t, l, s)
		before := treeOf(t, l.base)
		rename(t, l.base, l.base+"-aside")
		mkdir(t, l.base)
		for _, anchor := range []string{l.home, l.project} {
			rename(t, filepath.Join(l.base+"-aside", filepath.Base(anchor)), anchor)
		}
		o := confirm(t, l, r)
		wantRefused(t, o)
		if !strings.Contains(o.err.Error(), l.base+" was replaced") {
			t.Fatalf("confirm = %v, want the replaced folder named", o.err)
		}
		before[l.base] = stat(t, l.base).Mode().String()
		wantTree(t, l.base, before)
	})
}

func TestUninstall_KeepsWhatIsSwappedInDuringDeletion(t *testing.T) {
	const paused = `{"global":["lint"],"projects":{}}`
	for _, tc := range []struct {
		name string
		// at is "open <name>", "claim <name>" or "delete <name>"; swap runs just before that call.
		at       string
		swap     func(t *testing.T, folder, aside string)
		want     map[string]string
		complete bool
	}{
		{"link in place of a folder", "open sub", func(t *testing.T, folder, aside string) {
			rename(t, filepath.Join(folder, "sub"), aside)
			symlink(t, filepath.Join(filepath.Dir(aside), "outside"), filepath.Join(folder, "sub"))
		}, map[string]string{"lint/sub": "Lrwxrwxrwx", "aside/inner.txt": "-rw------- inner"}, false},
		{"other folder in place of a listed one", "open sub", func(t *testing.T, folder, aside string) {
			rename(t, filepath.Join(folder, "sub"), aside)
			writeFile(t, filepath.Join(folder, "sub", "other.txt"), "other")
		}, map[string]string{"lint/sub/other.txt": "-rw------- other", "aside/inner.txt": "-rw------- inner"}, false},
		{"other file in place of a listed one", "claim inner.txt", func(t *testing.T, folder, aside string) {
			inner := filepath.Join(claimedIn(t, folder), "inner.txt")
			rename(t, inner, aside)
			writeFile(t, inner, "other")
		}, map[string]string{"lint/sub/inner.txt": "-rw------- other", "aside": "-rw------- inner"}, false},
		{"other folder in place of an opened one", "claim sub", func(t *testing.T, folder, aside string) {
			rename(t, filepath.Join(folder, "sub"), aside)
			writeFile(t, filepath.Join(folder, "sub", "other.txt"), "other")
		}, map[string]string{"lint/sub/other.txt": "-rw------- other", "aside/inner.txt": "-rw------- inner"}, false},
		{"opened folder moved out of the skill", "claim inner.txt", func(t *testing.T, folder, aside string) {
			rename(t, claimedIn(t, folder), aside)
		}, map[string]string{"aside/inner.txt": "-rw------- inner"}, false},
		{"skill moved away", "claim inner.txt", func(t *testing.T, folder, aside string) {
			rename(t, folder, aside)
		}, map[string]string{"aside/sub/inner.txt": "-rw------- inner"}, false},
		{"folder put at the name of one being deleted", "delete inner.txt", func(t *testing.T, folder, aside string) {
			writeFile(t, filepath.Join(folder, "sub", "other.txt"), "other")
		}, map[string]string{"lint/sub/other.txt": "-rw------- other"}, false},
		{"empty folder put at the name of an emptied one", "delete sub", func(t *testing.T, folder, aside string) {
			mkdir(t, filepath.Join(folder, "sub"))
		}, map[string]string{"lint/sub": "drwxr-xr-x"}, false},
		{"other file in place of the marker", "claim SKILL.md.uninstalling", func(t *testing.T, folder, aside string) {
			rename(t, filepath.Join(folder, "SKILL.md.uninstalling"), aside)
			writeFile(t, filepath.Join(folder, "SKILL.md.uninstalling"), "other")
		}, map[string]string{"lint/SKILL.md.uninstalling": "-rw------- other", "aside": "-rw------- " + valid("lint")}, false},
		{"file put at the name of the checked marker", "delete SKILL.md.uninstalling", func(t *testing.T, folder, aside string) {
			writeFile(t, filepath.Join(folder, "SKILL.md.uninstalling"), "other")
		}, map[string]string{"lint/SKILL.md.uninstalling": "-rw------- other"}, false},
		{"other folder in place of the skill", "claim lint", func(t *testing.T, folder, aside string) {
			rename(t, folder, aside)
			mkdir(t, folder)
		}, map[string]string{"lint": "drwxr-xr-x", "aside": "drwxr-xr-x"}, false},
		{"folder put at the name of the checked skill", "delete lint", func(t *testing.T, folder, aside string) {
			writeFile(t, filepath.Join(folder, "SKILL.md"), "other")
		}, map[string]string{"lint/SKILL.md": "-rw------- other"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLayout(t)
			s := l.skill(Global, "lint")
			root := filepath.Dir(s.Folder)
			writeFile(t, filepath.Join(root, "outside", "inner.txt"), "outside")
			writeFile(t, filepath.Join(s.Folder, "SKILL.md"), valid("lint"))
			writeFile(t, filepath.Join(s.Folder, "a.txt"), "a")
			writeFile(t, filepath.Join(s.Folder, "sub", "inner.txt"), "inner")
			l.seedPauses(t, paused)
			r := prepare(t, l, s)

			done := false
			reach := func(at string) {
				if at == tc.at && !done {
					done = true
					tc.swap(t, s.Folder, filepath.Join(root, "aside"))
				}
			}
			was := map[string]string{}
			t.Cleanup(fsutil.SetRenameNoReplaceAtForTest(func(from int, old string, to int, name string) error {
				was[name] = old
				reach("claim " + old)
				return unix.Renameat2(from, old, to, name, unix.RENAME_NOREPLACE)
			}))
			stub(t, &unlinkAt, func(fd int, name string, flags int) error {
				reach("delete " + was[name])
				return unix.Unlinkat(fd, name, flags)
			})
			stub(t, &openBeneath, func(dir *os.File, name string, asFolder bool) (*os.File, error) {
				reach("open " + name)
				return openBeneathSyscall(dir, name, asFolder)
			})

			o := confirm(t, l, r)
			if !done {
				t.Fatalf("%q was never reached", tc.at)
			}
			if tc.complete {
				if o != (outcome{changed: true, complete: true}) {
					t.Fatalf("confirm = %+v, want complete", o)
				}
			} else {
				wantPartial(t, o)
				wantFile(t, l.pauseFile(), paused)
			}
			left := treeOf(t, root)
			for path, want := range tc.want {
				if got := left[filepath.Join(root, path)]; got != want {
					t.Errorf("%s = %q, want %q; left %q", path, got, want, left)
				}
			}
			wantFile(t, filepath.Join(root, "outside", "inner.txt"), "outside")
		})
	}
}

func TestUninstall_StopsWhenAFolderAboveTheSkillMoves(t *testing.T) {
	const marker = "SKILL.md.uninstalling"
	for part, above := range map[string]func(l layout, s Skill) string{
		"above the anchor": func(l layout, _ Skill) string { return l.base },
		"anchor":           func(l layout, _ Skill) string { return l.home },
		"state folder":     func(l layout, _ Skill) string { return filepath.Join(l.home, ".codemeld") },
		"root":             func(_ layout, s Skill) string { return filepath.Dir(s.Folder) },
	} {
		for at, left := range map[string][]string{
			"b.txt": {"", marker, "sub", "sub/b.txt", "z.txt"},
			marker:  {"", marker},
			"lint":  {""},
		} {
			for _, replaced := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/replaced=%v", part, at, replaced), func(t *testing.T) {
					l, s := pausedLint(t)
					path := above(l, s)
					aside := path + "-aside"
					before := treeOf(t, s.Folder)
					before[filepath.Join(s.Folder, marker)] = before[filepath.Join(s.Folder, "SKILL.md")]
					want := map[string]string{}
					for _, name := range left {
						want[filepath.Join(s.Folder, name)] = before[filepath.Join(s.Folder, name)]
					}
					r := prepare(t, l, s)
					done := false
					t.Cleanup(fsutil.SetRenameNoReplaceAtForTest(func(from int, old string, to int, name string) error {
						if old == at && !done {
							done = true
							rename(t, path, aside)
							if replaced {
								mkdir(t, path)
								entries, err := os.ReadDir(aside)
								if err != nil {
									t.Fatal(err)
								}
								for _, e := range entries {
									rename(t, filepath.Join(aside, e.Name()), filepath.Join(path, e.Name()))
								}
							}
						}
						return unix.Renameat2(from, old, to, name, unix.RENAME_NOREPLACE)
					}))

					var o outcome
					o.changed, o.complete, o.err, o.pauseErr = r.Confirm()
					if !done {
						t.Fatalf("%q was never reached", at)
					}
					if !replaced {
						rename(t, aside, path)
					}
					wantPartial(t, o)
					wantTree(t, s.Folder, want)
					wantFile(t, l.pauseFile(), `{"global":["lint","zip"],"projects":{}}`)
					l.wantLockFree(t)
				})
			}
		}
	}
}

func TestOpenBeneathSyscall_StopsAtLinksAndMounts(t *testing.T) {
	base := t.TempDir()
	mkdir(t, filepath.Join(base, "folder"))
	symlink(t, "folder", filepath.Join(base, "link"))
	open := func(at, name string, asFolder bool) error {
		dir, err := os.Open(at)
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		f, err := openBeneathSyscall(dir, name, asFolder)
		if err == nil {
			_ = f.Close()
		}
		return err
	}
	for _, asFolder := range []bool{true, false} {
		if err := open(base, "folder", asFolder); err != nil {
			t.Errorf("a plain folder: %v", err)
		}
		if err := open(base, "link", asFolder); !errors.Is(err, errLinked) {
			t.Errorf("a link: %v", err)
		}
		if err := open("/", "proc", asFolder); !errors.Is(err, errMounted) {
			t.Errorf("a mount: %v", err)
		}
	}
}

func TestUninstall_RefusesABindMountOnTheSameFilesystem(t *testing.T) {
	const inNamespace = "CODEMELD_TEST_BIND_MOUNT"
	if os.Getenv(inNamespace) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), inNamespace+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Skipf("cannot create an isolated mount namespace: %v", err)
		}
		err := cmd.Wait()
		switch {
		case err != nil:
			t.Fatalf("in the mount namespace: %v\n%s", err, &out)
		case strings.Contains(out.String(), "--- SKIP: "+t.Name()):
			t.Skipf("cannot create an isolated bind mount:\n%s", &out)
		case !strings.Contains(out.String(), "--- PASS: "+t.Name()):
			t.Fatalf("the test did not run in the mount namespace:\n%s", &out)
		}
		return
	}

	l, s := pausedLint(t)
	outside, bound := filepath.Join(l.base, "outside"), filepath.Join(s.Folder, "0bound")
	writeFile(t, filepath.Join(outside, "inner.txt"), "outside")
	mkdir(t, bound)
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Skipf("make mounts private: %v", err)
	}
	if err := unix.Mount(outside, bound, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("bind mount: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(bound, unix.MNT_DETACH); err != nil {
			t.Errorf("unmount: %v", err)
		}
	})
	wantFile(t, filepath.Join(bound, "inner.txt"), "outside")
	var source, target, parent unix.Stat_t
	for path, st := range map[string]*unix.Stat_t{outside: &source, bound: &target, s.Folder: &parent} {
		if err := unix.Stat(path, st); err != nil {
			t.Fatal(err)
		}
	}
	if source.Dev != target.Dev || parent.Dev != target.Dev {
		t.Fatalf("devices: source %d, target %d, skill folder %d; want the same", source.Dev, target.Dev, parent.Dev)
	}

	dir, err := os.Open(s.Folder)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	for name, open := range map[string]func() (*os.File, error){
		"openBeneath folder": func() (*os.File, error) { return openBeneath(dir, "0bound", true) },
		"openBeneath path":   func() (*os.File, error) { return openBeneath(dir, "0bound", false) },
		"pinEntry":           func() (*os.File, error) { return pinEntry(dir, "0bound") },
	} {
		f, err := open()
		if err == nil {
			_ = f.Close()
		}
		if !errors.Is(err, errMounted) {
			t.Errorf("%s = %v, want %v", name, err, errMounted)
		}
	}

	before := treeOf(t, l.base)
	o := confirm(t, l, prepare(t, l, s))
	wantRefused(t, o)
	if !errors.Is(o.err, errMounted) {
		t.Fatalf("confirm = %v, want %v", o.err, errMounted)
	}
	wantTree(t, l.base, before)
}

func TestUninstall_RefusesMountsAndFailedSafetyChecks(t *testing.T) {
	for _, failure := range []error{errMounted, unix.ENOSYS} {
		t.Run(failure.Error(), func(t *testing.T) {
			setup := func(t *testing.T) (l layout, s Skill, failAt func(path string)) {
				l = newLayout(t)
				s = l.skill(Project, "lint")
				writeFile(t, filepath.Join(s.Folder, "SKILL.md"), valid("lint"))
				writeFile(t, filepath.Join(s.Folder, "sub", "inner.txt"), "inner")
				l.seedPauses(t, emptyPauses)
				fail := ""
				stub(t, &openBeneath, func(dir *os.File, name string, asFolder bool) (*os.File, error) {
					if filepath.Join(dir.Name(), name) == fail {
						return nil, failure
					}
					return openBeneathSyscall(dir, name, asFolder)
				})
				return l, s, func(path string) { fail = path }
			}
			for _, part := range []string{"..", ".", "lint", "lint/SKILL.md"} {
				t.Run(part, func(t *testing.T) {
					l, s, failAt := setup(t)
					before := treeOf(t, l.base)
					path := filepath.Join(filepath.Dir(s.Folder), part)
					failAt(path)
					if _, err := PrepareUninstall(l.home, l.project, s); !errors.Is(err, failure) {
						t.Fatalf("review = %v, want %v", err, failure)
					}
					failAt("")
					r := prepare(t, l, s)
					failAt(path)
					o := confirm(t, l, r)
					wantRefused(t, o)
					if !errors.Is(o.err, failure) {
						t.Fatalf("confirm = %v, want %v", o.err, failure)
					}
					wantTree(t, l.base, before)
				})
			}
			t.Run("inside the skill", func(t *testing.T) {
				l, s, failAt := setup(t)
				before := treeOf(t, l.base)
				r := prepare(t, l, s)
				failAt(filepath.Join(s.Folder, "sub"))
				o := confirm(t, l, r)
				wantRefused(t, o)
				if !errors.Is(o.err, failure) {
					t.Fatalf("confirm = %v, want %v", o.err, failure)
				}
				wantTree(t, l.base, before)
			})
		})
	}
}

func TestUninstall_NeedsTheLockAndAValidState(t *testing.T) {
	isBusy := func(err error) bool { return errors.Is(err, ErrPausesBusy) && !errors.Is(err, ErrPauseState) }
	isState := func(err error) bool { return errors.Is(err, ErrPauseState) && !errors.Is(err, ErrPausesBusy) }
	isOther := func(err error) bool { return !errors.Is(err, ErrPauseState) && !errors.Is(err, ErrPausesBusy) }
	for _, tc := range []struct {
		name  string
		fault func(t *testing.T, l layout) (undo func())
		want  func(error) bool
	}{
		{"held lock", func(t *testing.T, l layout) func() {
			release, reason, err := locks.Acquire(l.lockFile(), time.Second)
			if reason != locks.ReasonNone {
				t.Fatal(err)
			}
			return release
		}, isBusy},
		{"lock error", func(t *testing.T, l layout) func() {
			if err := os.Remove(l.lockFile()); err != nil {
				t.Fatal(err)
			}
			mkdir(t, l.lockFile())
			return func() { _ = os.Remove(l.lockFile()) }
		}, isOther},
		{"corrupt state", func(t *testing.T, l layout) func() {
			writeFile(t, l.pauseFile(), `{"global":["lint"]`)
			return func() {}
		}, isState},
		{"unreadable state", func(t *testing.T, l layout) func() {
			if os.Geteuid() == 0 {
				t.Skip("root ignores file permissions")
			}
			if err := os.Chmod(l.pauseFile(), 0); err != nil {
				t.Fatal(err)
			}
			return func() {}
		}, isState},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				s := l.skill(layer, "lint")
				writeFile(t, filepath.Join(s.Folder, "SKILL.md"), valid("lint"))
				l.seedPauses(t, `{"global":["lint"],"projects":{}}`)
				r := prepare(t, l, s)
				undo := tc.fault(t, l)
				before := treeOf(t, l.base)
				hookUnlink(t, func(name string, _ func() error) error {
					t.Errorf("tried to delete %s", name)
					return errors.New("not allowed")
				})
				start := time.Now()
				var o outcome
				o.changed, o.complete, o.err, o.pauseErr = r.Confirm()
				if waited := time.Since(start); waited > time.Second {
					t.Fatalf("the lock was retried for %v", waited)
				}
				wantRefused(t, o)
				if !tc.want(o.err) {
					t.Fatalf("confirm = %v", o.err)
				}
				wantTree(t, l.base, before)
				wantClosed(t, r.pinned)
				undo()
				l.wantLockFree(t)
			})
		})
	}
}

func TestUninstall_KeepsPausesSavedAroundIt(t *testing.T) {
	bothLayers(t, func(t *testing.T, l layout, layer Layer) {
		s := l.skill(layer, "lint")
		writeFile(t, filepath.Join(s.Folder, "SKILL.md"), valid("lint"))
		mustSetPaused(t, l.home, l.project, layer, "lint", true, true)
		r := prepare(t, l, s)
		mustSetPaused(t, l.home, l.project, layer, "zip", true, true)
		saved, err := os.ReadFile(l.pauseFile())
		if err != nil {
			t.Fatal(err)
		}
		tries := 0
		hookUnlink(t, func(_ string, real func() error) error {
			tries++
			changed, err := SetPaused(l.home, l.project, Skill{Name: "deploy", Layer: layer}, true)
			if changed || !errors.Is(err, ErrPausesBusy) {
				t.Errorf("SetPaused during the deletion = %v, %v", changed, err)
			}
			wantFile(t, l.pauseFile(), string(saved))
			return real()
		})
		if o := confirm(t, l, r); o != (outcome{changed: true, complete: true}) || tries == 0 {
			t.Fatalf("confirm = %+v after %d deletions", o, tries)
		}
		if _, err := os.Lstat(s.Folder); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("the folder is still there: %v", err)
		}
		want := `{"global":["zip"],"projects":{}}`
		if layer == Project {
			want = `{"global":[],"projects":{"` + l.project + `":["zip"]}}`
		}
		wantFile(t, l.pauseFile(), want)
	})
}

func pausedLint(t *testing.T) (l layout, s Skill) {
	t.Helper()
	l = newLayout(t)
	s = l.skill(Global, "lint")
	writeFile(t, filepath.Join(s.Folder, "SKILL.md"), valid("lint"))
	writeFile(t, filepath.Join(s.Folder, "a.txt"), "a")
	writeFile(t, filepath.Join(s.Folder, "sub", "b.txt"), "b")
	writeFile(t, filepath.Join(s.Folder, "z.txt"), "z")
	l.seedPauses(t, `{"global":["lint","zip"],"projects":{}}`)
	return l, s
}

func TestUninstall_FailureBeforeTheFirstDeletionChangesNothing(t *testing.T) {
	failure := errors.New("disk failure")
	for name, fault := range map[string]func(t *testing.T){
		"rename": func(t *testing.T) {
			t.Cleanup(fsutil.SetRenameNoReplaceAtForTest(func(int, string, int, string) error { return failure }))
		},
		"folder sync": func(t *testing.T) { stub(t, &syncFolder, func(*os.File) error { return failure }) },
		"first deletion": func(t *testing.T) {
			hookUnlink(t, func(string, func() error) error { return failure })
		},
	} {
		t.Run(name, func(t *testing.T) {
			l, s := pausedLint(t)
			before := treeOf(t, l.base)
			r := prepare(t, l, s)
			fault(t)
			o := confirm(t, l, r)
			wantRefused(t, o)
			if !errors.Is(o.err, failure) {
				t.Fatalf("confirm = %v, want %v", o.err, failure)
			}
			wantTree(t, l.base, before)
			wantFile(t, filepath.Join(s.Folder, "SKILL.md"), valid("lint"))
		})
	}
}

func TestUninstall_DeletesInAnOrderThatCanBeFinishedLater(t *testing.T) {
	l, s := pausedLint(t)
	var steps []string
	stub(t, &syncFolder, func(f *os.File) error {
		steps = append(steps, "sync "+f.Name())
		return f.Sync()
	})
	hookUnlink(t, func(name string, real func() error) error {
		if len(steps) == 1 {
			if _, err := os.Lstat(filepath.Join(s.Folder, "SKILL.md")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("SKILL.md is still there at the first deletion: %v", err)
			}
			wantFile(t, filepath.Join(s.Folder, "SKILL.md.uninstalling"), valid("lint"))
		}
		err := real()
		if err == nil {
			steps = append(steps, name)
		}
		return err
	})
	if o := confirm(t, l, prepare(t, l, s)); o != (outcome{changed: true, complete: true}) {
		t.Fatalf("confirm = %+v", o)
	}
	want := []string{"sync " + s.Folder, "a.txt", "b.txt", "sub", "z.txt", "SKILL.md.uninstalling", "lint"}
	if !slices.Equal(steps, want) {
		t.Fatalf("steps = %q, want %q", steps, want)
	}
}

func TestUninstall_FinishesAPartialDeletion(t *testing.T) {
	l, s := pausedLint(t)
	failure, failing := errors.New("disk failure"), "z.txt"
	hookUnlink(t, func(name string, real func() error) error {
		if name == failing {
			return failure
		}
		return real()
	})
	const paused = `{"global":["lint","zip"],"projects":{}}`
	o := confirm(t, l, prepare(t, l, l.installed(t, Global, "lint")))
	wantPartial(t, o)
	if !errors.Is(o.err, failure) || !strings.Contains(o.err.Error(), filepath.Join(s.Folder, "z.txt")) {
		t.Fatalf("confirm = %v", o.err)
	}
	left := treeOf(t, s.Folder)
	wantLeft := map[string]string{
		s.Folder: "drwxr-xr-x",
		filepath.Join(s.Folder, "SKILL.md.uninstalling"): "-rw------- " + valid("lint"),
		filepath.Join(s.Folder, "z.txt"):                 "-rw------- z",
	}
	if !maps.Equal(left, wantLeft) {
		t.Fatalf("left %q, want %q", left, wantLeft)
	}
	wantFile(t, l.pauseFile(), paused)

	unfinished := l.installed(t, Global, "lint")
	if !unfinished.Uninstalling || !unfinished.Paused {
		t.Fatalf("listed as %+v", unfinished)
	}
	wantRefused(t, confirm(t, l, prepare(t, l, unfinished)))
	wantTree(t, s.Folder, wantLeft)
	wantFile(t, l.pauseFile(), paused)

	failing = ""
	if o := confirm(t, l, prepare(t, l, unfinished)); o != (outcome{changed: true, complete: true}) {
		t.Fatalf("second uninstall = %+v", o)
	}
	if _, err := os.Lstat(s.Folder); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the folder is still there: %v", err)
	}
	wantFile(t, l.pauseFile(), `{"global":["zip"],"projects":{}}`)
}

func TestUninstall_ReportsAFolderItCannotRemove(t *testing.T) {
	l, s := pausedLint(t)
	failure := errors.New("disk failure")
	hookUnlink(t, func(name string, real func() error) error {
		if name == "lint" {
			return failure
		}
		return real()
	})
	o := confirm(t, l, prepare(t, l, s))
	wantPartial(t, o)
	if !errors.Is(o.err, failure) || !strings.Contains(o.err.Error(), s.Folder) {
		t.Fatalf("confirm = %v, want the folder named", o.err)
	}
	wantTree(t, s.Folder, map[string]string{s.Folder: "drwxr-xr-x"})
	wantFile(t, l.pauseFile(), `{"global":["lint","zip"],"projects":{}}`)
}

func TestUninstall_FailedPauseCleanupKeepsThePause(t *testing.T) {
	l, s := pausedLint(t)
	failure := errors.New("disk failure")
	r := prepare(t, l, s)
	undo := fsutil.SetSyncFileForTest(func(*os.File) error { return failure })
	o := confirm(t, l, r)
	undo()
	if !o.changed || !o.complete || o.err != nil || !errors.Is(o.pauseErr, failure) || errors.Is(o.pauseErr, ErrPauseUnconfirmed) {
		t.Fatalf("confirm = %+v, want complete with a cleanup failure", o)
	}
	if _, err := os.Lstat(s.Folder); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the folder is still there: %v", err)
	}
	wantFile(t, l.pauseFile(), `{"global":["lint","zip"],"projects":{}}`)
	writeFile(t, filepath.Join(s.Folder, "SKILL.md"), valid("lint"))
	if set := l.load(t); len(set.Installed) != 1 || !set.Installed[0].Paused || len(set.Loaded) != 0 {
		t.Fatalf("reinstalled as %+v, want paused", set)
	}
}

func TestUninstall_RefusesWhenBothMarkersExist(t *testing.T) {
	l, s := pausedLint(t)
	taken := filepath.Join(s.Folder, "SKILL.md.uninstalling")
	writeFile(t, taken, "mine")
	before := treeOf(t, l.base)
	o := confirm(t, l, prepare(t, l, l.installed(t, Global, "lint")))
	wantRefused(t, o)
	if !strings.Contains(o.err.Error(), taken) {
		t.Fatalf("confirm = %v, want %s named", o.err, taken)
	}
	wantTree(t, l.base, before)

	s.Uninstalling = true
	if _, err := PrepareUninstall(l.home, l.project, s); err == nil {
		t.Fatal("accepted a stale unfinished uninstall of a skill that loads")
	}
	marker := filepath.Join(s.Folder, "SKILL.md")
	rename(t, marker, filepath.Join(l.base, "aside"))
	r := prepare(t, l, s)
	rename(t, filepath.Join(l.base, "aside"), marker)
	wantRefused(t, confirm(t, l, r))
	wantTree(t, l.base, before)
}

func TestUninstall_FailedRenameBackIsAPartialDeletion(t *testing.T) {
	l, s := pausedLint(t)
	want := treeOf(t, l.base)
	want[filepath.Join(s.Folder, "SKILL.md.uninstalling")] = want[filepath.Join(s.Folder, "SKILL.md")]
	want[filepath.Join(s.Folder, "SKILL.md")] = "-rw------- new"
	failure := errors.New("disk failure")
	hookUnlink(t, func(string, func() error) error {
		writeFile(t, filepath.Join(s.Folder, "SKILL.md"), "new")
		return failure
	})
	o := confirm(t, l, prepare(t, l, s))
	wantPartial(t, o)
	if !errors.Is(o.err, failure) || !errors.Is(o.err, fs.ErrExist) {
		t.Fatalf("confirm = %v, want both failures", o.err)
	}
	wantTree(t, l.base, want)
}
