//go:build linux

package skills

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/locks"
)

type publishFiles map[string]string

// publishStage takes each folder as a name that ends in a slash.
func publishStage(t *testing.T, l layout, name string, files publishFiles) PublishItem {
	t.Helper()
	root := filepath.Join(l.base, "staged", name)
	mkdir(t, root)
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range slices.Sorted(maps.Keys(files)) {
		if strings.HasSuffix(path, "/") {
			mkdir(t, filepath.Join(root, path))
		} else {
			writeFile(t, filepath.Join(root, path), files[path])
		}
	}
	return PublishItem{Name: name, StagedPath: root, Digest: publishWantDigest(files)}
}

func publishWantDigest(files publishFiles) [32]byte {
	names := map[string]string{}
	for path := range files {
		names[strings.TrimSuffix(path, "/")] = path
	}
	var all bytes.Buffer
	number := func(n int) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		all.Write(b[:])
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		if key := names[name]; strings.HasSuffix(key, "/") {
			all.WriteByte('d')
			number(len(name))
			all.WriteString(name)
		} else {
			all.WriteByte('f')
			number(len(name))
			all.WriteString(name)
			number(len(files[key]))
			all.WriteString(files[key])
		}
	}
	return sha256.Sum256(all.Bytes())
}

func publishSimple(t *testing.T, l layout, names ...string) []PublishItem {
	t.Helper()
	var items []PublishItem
	for _, name := range names {
		items = append(items, publishStage(t, l, name, publishFiles{"SKILL.md": valid(name), "sub/": "", "sub/a.txt": name}))
	}
	return items
}

func publishReview(t *testing.T, l layout, layer Layer, items []PublishItem) *Publication {
	t.Helper()
	p, err := PreparePublish(l.home, l.project, layer, items)
	if err != nil {
		t.Fatalf("PreparePublish: %v", err)
	}
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if open := publishOpenUnder(t, l.base); len(open) > 0 {
			t.Errorf("still open: %q", open)
		}
	})
	return p
}

func publishOpenUnder(t *testing.T, base string) (open []string) {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if path, err := os.Readlink("/proc/self/fd/" + e.Name()); err == nil && strings.HasPrefix(path, base) {
			open = append(open, path)
		}
	}
	return open
}

// publishWant takes "name installed", "name skipped: whole reason" or "name failed: part of the reason".
func publishWant(t *testing.T, l layout, layer Layer, got PublishResult, changed bool, want ...string) {
	t.Helper()
	if got.Changed != changed {
		t.Errorf("Changed = %v, want %v", got.Changed, changed)
	}
	if len(got.Items) != len(want) {
		t.Fatalf("items = %+v, want %q", got.Items, want)
	}
	for i, item := range got.Items {
		start, reason, _ := strings.Cut(want[i], ": ")
		name, status, _ := strings.Cut(start, " ")
		ok := item.Reason == reason
		if status == "failed" {
			ok = item.Reason != "" && strings.Contains(item.Reason, reason)
		}
		if !ok || item.Name != name || item.Status != status || item.Destination != l.skill(layer, name).Folder {
			t.Errorf("item %d = %+v, want %q", i, item, want[i])
		}
	}
}

func publishNoErrors(t *testing.T, got PublishResult) {
	t.Helper()
	if got.Err != nil || got.Fatal != nil || got.Cleanup != nil {
		t.Errorf("Err = %v, Fatal = %v, Cleanup = %v; want none", got.Err, got.Fatal, got.Cleanup)
	}
}

func publishPrivates(t *testing.T, l layout, layer Layer) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(l.anchor(layer), ".codemeld", "codemeld-skill-install-*"))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func publishGone(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is there: %v", path, err)
		}
	}
}

func publishOnRename(t *testing.T, hook func(name string, real func() error) error) {
	t.Helper()
	t.Cleanup(fsutil.SetRenameNoReplaceAtForTest(func(from int, old string, to int, name string) error {
		return hook(name, func() error { return unix.Renameat2(from, old, to, name, unix.RENAME_NOREPLACE) })
	}))
}

func publishBeforeVerify(t *testing.T, hook func(copied string)) {
	t.Helper()
	done := false
	stub(t, &openBeneath, func(dir *os.File, name string, asFolder bool) (*os.File, error) {
		if !done && !asFolder && name == "SKILL.md" && strings.Contains(dir.Name(), "codemeld-skill-install-") {
			done = true
			hook(dir.Name())
		}
		return openBeneathSyscall(dir, name, asFolder)
	})
	t.Cleanup(func() {
		if !done {
			t.Error("the copy was never verified")
		}
	})
}

func publishLockable(t *testing.T, path string) error {
	t.Helper()
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	return unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

var publishConflicts = map[string]func(t *testing.T, path string){
	"file":          func(t *testing.T, path string) { writeFile(t, path, "mine") },
	"empty folder":  mkdir,
	"folder":        func(t *testing.T, path string) { writeFile(t, filepath.Join(path, "SKILL.md"), "mine") },
	"link":          func(t *testing.T, path string) { symlink(t, "..", path) },
	"dangling link": func(t *testing.T, path string) { symlink(t, "/nowhere", path) },
}

func TestPreparePublish_ReviewChangesNothing(t *testing.T) {
	bothLayers(t, func(t *testing.T, l layout, layer Layer) {
		items := publishSimple(t, l, "zip", "lint", "deploy")
		before := treeOf(t, l.base)
		if err := publishReview(t, l, layer, items).Close(); err != nil {
			t.Fatal(err)
		}
		wantTree(t, l.base, before)

		var want []PublishTarget
		for name, conflict := range publishConflicts {
			name = strings.ReplaceAll(name, " ", "-")
			conflict(t, l.skill(layer, name).Folder)
			items = append(items, publishSimple(t, l, name)...)
		}
		for i, item := range items {
			target := PublishTarget{Name: item.Name, Destination: l.skill(layer, item.Name).Folder}
			if i > 2 {
				target.Reason = "destination exists"
			}
			want = append(want, target)
		}
		mkdir(t, filepath.Join(l.home, ".codemeld"))
		release, reason, err := locks.Acquire(l.lockFile(), time.Second)
		if reason != locks.ReasonNone {
			t.Fatal(err)
		}
		before = treeOf(t, l.base)
		p := publishReview(t, l, layer, items)
		release()
		if !slices.Equal(p.Targets, want) {
			t.Fatalf("targets = %+v, want %+v", p.Targets, want)
		}
		pinned := slices.Collect(maps.Values(p.pins))
		for range 2 {
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
		}
		wantClosed(t, pinned)
		if got := p.Commit(t.Context(), []string{"zip"}); got.Err == nil || got.Changed || got.Items != nil {
			t.Fatalf("commit after Close = %+v", got)
		}
		wantTree(t, l.base, before)
	})
}

func TestPreparePublish_RejectsBadInputs(t *testing.T) {
	name := func(name string) func(*testing.T, layout, Layer, *PublishItem) {
		return func(_ *testing.T, _ layout, _ Layer, item *PublishItem) { item.Name = name }
	}
	staged := func(change func(t *testing.T, path, aside string) string) func(*testing.T, layout, Layer, *PublishItem) {
		return func(t *testing.T, l layout, _ Layer, item *PublishItem) {
			item.StagedPath = change(t, item.StagedPath, filepath.Join(l.base, "aside"))
		}
	}
	root := func(change func(t *testing.T, l layout, layer Layer)) func(*testing.T, layout, Layer, *PublishItem) {
		return func(t *testing.T, l layout, layer Layer, _ *PublishItem) { change(t, l, layer) }
	}
	behindLink := func(t *testing.T, path, aside string) string {
		mkdir(t, path)
		rename(t, path, aside)
		symlink(t, aside, path)
		return path
	}
	openFails := func(part string, failure error) func(*testing.T, layout, Layer, *PublishItem) {
		return root(func(t *testing.T, l layout, layer Layer) {
			mkdir(t, filepath.Dir(l.skill(layer, "lint").Folder))
			stub(t, &openBeneath, func(dir *os.File, name string, asFolder bool) (*os.File, error) {
				if name == part {
					return nil, &os.PathError{Op: "open", Path: name, Err: failure}
				}
				return openBeneathSyscall(dir, name, asFolder)
			})
		})
	}
	cases := map[string]func(*testing.T, layout, Layer, *PublishItem){
		"duplicate name": name("zip"),
		"no digest":      func(_ *testing.T, _ layout, _ Layer, item *PublishItem) { item.Digest = [32]byte{} },
		"relative path":  staged(func(*testing.T, string, string) string { return "staged/lint" }),
		"empty path":     staged(func(*testing.T, string, string) string { return "" }),
		"unclean path":   staged(func(_ *testing.T, path, _ string) string { return path + "/../lint" }),
		"missing path":   staged(func(_ *testing.T, path, _ string) string { return path + "x" }),
		"path to a file": staged(func(_ *testing.T, path, _ string) string { return path + "/SKILL.md" }),
		"linked path":    staged(behindLink),
		"path under a link": staged(func(t *testing.T, path, aside string) string {
			behindLink(t, filepath.Dir(path), aside)
			return path
		}),
		"path others can open": staged(func(t *testing.T, path, _ string) string {
			if err := os.Chmod(path, 0o750); err != nil {
				t.Fatal(err)
			}
			return path
		}),
		"linked anchor": root(func(t *testing.T, l layout, layer Layer) {
			behindLink(t, l.anchor(layer), filepath.Join(l.base, "aside"))
		}),
		"linked state folder": root(func(t *testing.T, l layout, layer Layer) {
			behindLink(t, filepath.Join(l.anchor(layer), ".codemeld"), filepath.Join(l.base, "aside"))
		}),
		"linked root": root(func(t *testing.T, l layout, layer Layer) {
			behindLink(t, filepath.Dir(l.skill(layer, "lint").Folder), filepath.Join(l.base, "aside"))
		}),
		"dangling root": root(func(t *testing.T, l layout, layer Layer) {
			symlink(t, "/nowhere", filepath.Dir(l.skill(layer, "lint").Folder))
		}),
		"root is a file": root(func(t *testing.T, l layout, layer Layer) {
			writeFile(t, filepath.Dir(l.skill(layer, "lint").Folder), "file")
		}),
		"mounted state folder": openFails(".codemeld", errMounted),
		"mounted root":         openFails("skills", errMounted),
		"no safe open":         openFails("skills", unix.ENOSYS),
	}
	for _, bad := range []string{"", ".", "..", "../lint", "/lint", "lint/", "lint/lint", "./lint", `"lint"`, "'lint'", "%6cint", "lint%2f", "Lint", "lint ", "ｌint", "lint\u200b", "lint\n", "lint_", strings.Repeat("a", 65)} {
		cases["name "+bad] = name(bad)
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				items := publishSimple(t, l, "zip", "lint")
				setup(t, l, layer, &items[1])
				before := treeOf(t, l.base)
				if p, err := PreparePublish(l.home, l.project, layer, items); err == nil || p != nil {
					t.Fatal("the review was accepted")
				}
				wantTree(t, l.base, before)
				if open := publishOpenUnder(t, l.base); len(open) > 0 {
					t.Fatalf("still open: %q", open)
				}
			})
		})
	}

	l := newLayout(t)
	inState := filepath.Join(l.home, ".codemeld", "sessions")
	mkdir(t, inState)
	linkedHome := filepath.Join(l.base, "linked-home")
	symlink(t, l.home, linkedHome)
	t.Chdir(l.base)
	for _, tc := range []struct {
		home, project string
		scope         Layer
	}{
		{l.home, l.project, ""},
		{l.home, l.project, "Global"},
		{l.home, l.project, "other"},
		{"home", l.project, Global},
		{"home", l.project, Project},
		{l.home, "project", Project},
		{l.home, "", Project},
		{l.home, l.project + "/", Project},
		{l.home, inState, Project},
		{linkedHome, inState, Project},
	} {
		if p, err := PreparePublish(tc.home, tc.project, tc.scope, publishSimple(t, l, "lint")); err == nil || p != nil {
			t.Errorf("accepted %+v", tc)
		}
	}
}

func TestPublish_InstallsExactFiles(t *testing.T) {
	bothLayers(t, func(t *testing.T, l layout, layer Layer) {
		for _, rootExists := range []bool{false, true} {
			t.Run(map[bool]string{false: "missing root", true: "existing root"}[rootExists], func(t *testing.T) {
				l := newLayout(t)
				var noise strings.Builder
				for i := range 100_000 {
					noise.WriteByte(byte(i * 7 % 256))
				}
				files := publishFiles{
					"SKILL.md": valid("lint"), "a/": "", "a/c": "\x00\xff", "a-b": "sorts before a/c", "empty": "",
					"scripts/": "", "scripts/run.sh": "#!/bin/sh\ntouch ran\n", "none/": "", "none/deep/": "",
					"scripts/data.bin": noise.String(), "a/SKILL.md": "nested", " odd\nname": "x",
				}
				items := append(publishSimple(t, l, "zip"), publishStage(t, l, "lint", files))
				items = append(items, publishSimple(t, l, "deploy")...)
				staged := treeOf(t, filepath.Join(l.base, "staged"))
				state := `{"global":["lint","gone"],"projects":{"/other":["zip"]}}`
				if rootExists {
					l.seedPauses(t, state)
					writeFile(t, filepath.Join(l.skill(layer, "old").Folder, "SKILL.md"), valid("old"))
				}

				p := publishReview(t, l, layer, items)
				p.Targets[0].Destination, items[1].StagedPath = l.base, l.base
				got := p.Commit(t.Context(), []string{"lint", "zip"})
				publishNoErrors(t, got)
				publishWant(t, l, layer, got, true, "zip installed", "lint installed")
				l.wantLockFree(t)
				wantTree(t, filepath.Join(l.base, "staged"), staged)

				folder := l.skill(layer, "lint").Folder
				want := map[string]string{folder: "drwx------"}
				for path, data := range files {
					want[filepath.Join(folder, path)] = "-rw------- " + data
					if strings.HasSuffix(path, "/") {
						want[filepath.Join(folder, path)] = "drwx------"
					}
				}
				wantTree(t, folder, want)
				publishGone(t, append(publishPrivates(t, l, layer), l.skill(layer, "deploy").Folder)...)
				if !rootExists {
					publishGone(t, l.pauseFile())
					return
				}
				wantFile(t, l.pauseFile(), state)
				wantFile(t, filepath.Join(l.skill(layer, "old").Folder, "SKILL.md"), valid("old"))
				l.installed(t, layer, "lint")
			})
		}
	})
}

func publishFromFolder(t *testing.T, modes map[string]fs.FileMode) (l stageLayout, staged string, p *Publication) {
	t.Helper()
	l = newStageLayout(t)
	mkdir(t, l.project)
	l.p, l.src = filepath.Join(l.project, ".codemeld", "skills"), filepath.Join(l.src, "lint")
	writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("lint"))
	for name, mode := range modes {
		path := filepath.Join(l.src, name)
		writeFile(t, path, name)
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	s, err := StageTree(t.Context(), "lint", l.src, testReserved, stageTestMax)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	c := s.Candidates[0]
	p, err = PreparePublish(l.home, l.project, Project, []PublishItem{{Name: c.Name, StagedPath: c.StagedPath, Digest: c.Digest}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return l, c.StagedPath, p
}

func TestPublish_InstallsOnlyTheOwnerExecuteBit(t *testing.T) {
	l, staged, p := publishFromFolder(t, map[string]fs.FileMode{
		"all": 0o755, "plain": 0o644, "others": 0o611, "setuid": fs.ModeSetuid | 0o755, "widened": 0o755,
	})
	if err := os.Chmod(filepath.Join(staged, "widened"), fs.ModeSetuid|0o777); err != nil {
		t.Fatal(err)
	}
	got := p.Commit(t.Context(), []string{"lint"})
	publishNoErrors(t, got)
	publishWant(t, l.layout, Project, got, true, "lint installed")
	for file, want := range map[string]fs.FileMode{
		"SKILL.md": 0o600, "all": 0o700, "plain": 0o600, "others": 0o600, "setuid": 0o700, "widened": 0o700,
	} {
		if got := stat(t, filepath.Join(l.skill(Project, "lint").Folder, file)).Mode(); got != want {
			t.Errorf("%s has mode %v, want %v", file, got, want)
		}
	}
}

func TestPublish_RefusesAChangedExecuteBit(t *testing.T) {
	for name, tc := range map[string]struct{ reviewed, now fs.FileMode }{
		"set": {0o644, 0o700}, "removed": {0o755, 0o600},
	} {
		t.Run(name, func(t *testing.T) {
			l, staged, p := publishFromFolder(t, map[string]fs.FileMode{"run": tc.reviewed})
			if err := os.Chmod(filepath.Join(staged, "run"), tc.now); err != nil {
				t.Fatal(err)
			}
			got := p.Commit(t.Context(), []string{"lint"})
			publishNoErrors(t, got)
			publishWant(t, l.layout, Project, got, false, "lint failed: not the ones that were reviewed")
			publishGone(t, append(publishPrivates(t, l.layout, Project), l.skill(Project, "lint").Folder)...)
		})
	}
}

func TestPublish_RefusesTheWholeSelection(t *testing.T) {
	for name, names := range map[string][]string{
		"empty":       nil,
		"unknown":     {"zip", "other"},
		"path":        {"zip", "../lint"},
		"other case":  {"zip", "Lint"},
		"empty name":  {"zip", ""},
		"twice":       {"zip", "zip"},
		"ineligible":  {"zip", "taken"},
		"destination": {"zip", "/zip"},
	} {
		t.Run(name, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				writeFile(t, l.skill(layer, "taken").Folder, "mine")
				p := publishReview(t, l, layer, publishSimple(t, l, "zip", "lint", "taken"))
				p.Targets[2].Reason = ""
				before := treeOf(t, l.base)
				for _, names := range [][]string{names, {"zip"}} {
					got := p.Commit(t.Context(), names)
					if got.Err == nil || got.Changed || got.Items != nil || got.Fatal != nil || got.Cleanup != nil {
						t.Fatalf("Commit(%q) = %+v, want only Err", names, got)
					}
				}
				wantTree(t, l.base, before)
			})
		})
	}
	l := newLayout(t)
	p := publishReview(t, l, Project, publishSimple(t, l, "zip", "lint"))
	publishWant(t, l, Project, p.Commit(t.Context(), []string{"zip"}), true, "zip installed")
	before := treeOf(t, l.base)
	if got := p.Commit(t.Context(), []string{"lint"}); got.Err == nil || got.Changed || got.Items != nil {
		t.Fatalf("second commit = %+v", got)
	}
	wantTree(t, l.base, before)
}

func TestPublish_NeverTouchesAConflict(t *testing.T) {
	for name, conflict := range publishConflicts {
		for _, atRename := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "/after the review", true: "/at the rename"}[atRename], func(t *testing.T) {
				bothLayers(t, func(t *testing.T, l layout, layer Layer) {
					path := l.skill(layer, "lint").Folder
					mkdir(t, filepath.Dir(path))
					p := publishReview(t, l, layer, publishSimple(t, l, "lint", "zip"))
					var made fs.FileInfo
					place := func() {
						conflict(t, path)
						made = stat(t, path)
					}
					if !atRename {
						place()
					}
					publishOnRename(t, func(name string, real func() error) error {
						if name == "lint" && !atRename {
							t.Error("tried to rename onto a known conflict")
						}
						if name == "lint" && made == nil {
							place()
						}
						return real()
					})
					got := p.Commit(t.Context(), []string{"lint", "zip"})
					publishNoErrors(t, got)
					publishWant(t, l, layer, got, true, "lint skipped: destination exists", "zip installed")
					if !os.SameFile(made, stat(t, path)) {
						t.Error("the conflict was replaced")
					}
					if name == "folder" {
						wantTree(t, path, map[string]string{path: "drwxr-xr-x", path + "/SKILL.md": "-rw------- mine"})
					}
					publishGone(t, publishPrivates(t, l, layer)...)
				})
			})
		}
	}
}

func TestPublish_ContendersCannotReplaceEachOther(t *testing.T) {
	for range 10 {
		l := newLayout(t)
		var ready, done sync.WaitGroup
		ready.Add(2)
		publishOnRename(t, func(_ string, real func() error) error {
			ready.Done()
			ready.Wait()
			return real()
		})
		var results [2]PublishResult
		for i := range results {
			own := l
			own.home = filepath.Join(l.base, []string{"home", "home2"}[i])
			own.base = filepath.Join(l.base, []string{"one", "two"}[i])
			mkdir(t, own.home)
			p := publishReview(t, own, Project, []PublishItem{publishStage(t, own, "lint", publishFiles{"SKILL.md": valid("lint"), own.home[len(l.base)+1:]: "mine"})})
			done.Go(func() { results[i] = p.Commit(t.Context(), []string{"lint"}) })
		}
		done.Wait()
		winner, home := 0, "home"
		if results[1].Changed {
			winner, home = 1, "home2"
		}
		publishWant(t, l, Project, results[winner], true, "lint installed")
		publishWant(t, l, Project, results[1-winner], false, "lint skipped: destination exists")
		folder := l.skill(Project, "lint").Folder
		wantTree(t, folder, map[string]string{folder: "drwx------", folder + "/SKILL.md": "-rw------- " + valid("lint"), folder + "/" + home: "-rw------- mine"})
	}
}

func TestPublish_NeverFallsBackFromAFailedRename(t *testing.T) {
	for _, failure := range []error{fsutil.ErrNoReplaceUnsupported, unix.EXDEV, unix.EINVAL} {
		t.Run(failure.Error(), func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				p := publishReview(t, l, layer, publishSimple(t, l, "lint", "zip"))
				tries := 0
				publishOnRename(t, func(string, func() error) error {
					tries++
					return failure
				})
				got := p.Commit(t.Context(), []string{"lint", "zip"})
				publishNoErrors(t, got)
				publishWant(t, l, layer, got, false, "lint failed: "+failure.Error(), "zip failed: "+failure.Error())
				if tries != 2 {
					t.Errorf("tried %d renames for 2 skills", tries)
				}
				publishGone(t, append(publishPrivates(t, l, layer), l.skill(layer, "lint").Folder, l.skill(layer, "zip").Folder)...)
			})
		})
	}
}

func TestPublish_ChecksTheStagedTree(t *testing.T) {
	deep := func(levels int) publishFiles {
		files := publishFiles{}
		for i := 1; i < levels; i++ {
			files[strings.Repeat("d/", i)] = ""
		}
		files[strings.Repeat("d/", levels-1)+"file"] = "x"
		return files
	}
	many := func(n int) publishFiles {
		files := publishFiles{"many/": ""}
		for i := range n - 2 {
			files["many/"+strings.Repeat("x", i%100)+string(rune('0'+i/1000))+string(rune('0'+i/100%10))] = ""
		}
		return files
	}
	big := strings.Repeat("x", 10<<20)
	total := func(last string) publishFiles {
		return publishFiles{"1": big, "2": big, "3": big, "4": big, "5": big, "6": big, "7": last}
	}
	swapSeen := func(entry string) func(t *testing.T, folder, aside string) {
		return func(t *testing.T, folder, aside string) {
			path := filepath.Join(folder, entry)
			stub(t, &openBeneath, func(dir *os.File, name string, asFolder bool) (*os.File, error) {
				f, err := openBeneathSyscall(dir, name, asFolder)
				if _, gone := os.Lstat(aside); gone != nil && !asFolder && filepath.Join(dir.Name(), name) == path {
					rename(t, path, aside)
					if entry == "sub" {
						writeFile(t, filepath.Join(path, "a.txt"), "lint")
					} else {
						writeFile(t, path, "lint")
					}
				}
				return f, err
			})
		}
	}
	marker := len(valid("lint"))
	for _, tc := range []struct {
		name   string
		files  publishFiles
		change func(t *testing.T, folder, aside string)
		want   string
	}{
		{"link", nil, func(t *testing.T, folder, _ string) { symlink(t, "SKILL.md", filepath.Join(folder, "link")) }, "link or a mount"},
		{"link out", nil, func(t *testing.T, folder, _ string) { symlink(t, "/etc", filepath.Join(folder, "sub", "link")) }, "link or a mount"},
		{"folder swapped while read", nil, swapSeen("sub"), "replaced"},
		{"file swapped while read", nil, swapSeen("sub/a.txt"), "replaced"},
		{"mount", nil, func(t *testing.T, folder, _ string) {
			stub(t, &openBeneath, func(dir *os.File, name string, asFolder bool) (*os.File, error) {
				if dir.Name() == folder && name == "sub" {
					return nil, &os.PathError{Op: "open", Path: name, Err: errMounted}
				}
				return openBeneathSyscall(dir, name, asFolder)
			})
		}, "link or a mount"},
		{"named pipe", nil, func(t *testing.T, folder, _ string) { mkfifo(t, filepath.Join(folder, "pipe")) }, "not a regular file"},
		{"linked marker", nil, func(t *testing.T, folder, aside string) {
			rename(t, filepath.Join(folder, "SKILL.md"), aside)
			symlink(t, aside, filepath.Join(folder, "SKILL.md"))
		}, "link or a mount"},
		{"missing marker", publishFiles{"SKILL.md": "\x00none"}, nil, "no regular SKILL.md"},
		{"marker is a folder", publishFiles{"SKILL.md": "\x00none", "SKILL.md/": ""}, nil, "no regular SKILL.md"},
		{"altered", nil, func(t *testing.T, folder, _ string) { writeFile(t, filepath.Join(folder, "sub", "a.txt"), "LINT") }, "not the ones that were reviewed"},
		{"added file", nil, func(t *testing.T, folder, _ string) { writeFile(t, filepath.Join(folder, "new"), "") }, "not the ones that were reviewed"},
		{"added folder", nil, func(t *testing.T, folder, _ string) { mkdir(t, filepath.Join(folder, "new")) }, "not the ones that were reviewed"},
		{"removed file", nil, func(t *testing.T, folder, aside string) { rename(t, filepath.Join(folder, "sub", "a.txt"), aside) }, "not the ones that were reviewed"},
		{"replaced by a copy", nil, func(t *testing.T, folder, aside string) {
			rename(t, folder, aside)
			if err := os.CopyFS(folder, os.DirFS(aside)); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(folder, 0o700); err != nil {
				t.Fatal(err)
			}
		}, "replaced"},
		{"open to others", nil, func(t *testing.T, folder, _ string) {
			if err := os.Chmod(folder, 0o705); err != nil {
				t.Fatal(err)
			}
		}, "only you can open"},
		{"gone", nil, func(t *testing.T, folder, aside string) { rename(t, folder, aside) }, "no such file"},
		{"largest file", publishFiles{"big": big}, nil, ""},
		{"file too large", publishFiles{"big": big + "x"}, nil, "larger than 10 MiB"},
		{"deepest", deep(16), nil, ""},
		{"too deep", deep(17), nil, "16 folders deep"},
		{"most entries", many(10_000), nil, ""},
		{"too many entries", many(10_001), nil, "more than 10000 files"},
		{"largest total", total(strings.Repeat("x", 4<<20-marker)), nil, ""},
		{"total too large", total(strings.Repeat("x", 4<<20-marker+1)), nil, "more than 64 MiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLayout(t)
			mkdir(t, l.p)
			files := maps.Clone(tc.files)
			if files == nil {
				files = publishFiles{"sub/": "", "sub/a.txt": "lint"}
			}
			switch files["SKILL.md"] {
			case "":
				files["SKILL.md"] = valid("lint")
			default:
				delete(files, "SKILL.md")
			}
			items := append([]PublishItem{publishStage(t, l, "lint", files)}, publishSimple(t, l, "zip")...)
			p := publishReview(t, l, Project, items)
			if tc.change != nil {
				tc.change(t, items[0].StagedPath, filepath.Join(l.base, "aside"))
			}
			before := treeOf(t, filepath.Join(l.base, "staged"))
			names := []string{"lint", "zip"}
			if tc.want == "" {
				names = names[:1]
			}
			got := p.Commit(t.Context(), names)
			publishNoErrors(t, got)
			if tc.want == "" {
				publishWant(t, l, Project, got, true, "lint installed")
			} else {
				zip := "zip installed"
				if tc.name == "total too large" {
					zip = "zip failed: " + tc.want
				}
				publishWant(t, l, Project, got, zip == "zip installed", "lint failed: "+tc.want, zip)
				publishGone(t, l.skill(Project, "lint").Folder)
			}
			publishGone(t, publishPrivates(t, l, Project)...)
			wantTree(t, filepath.Join(l.base, "staged"), before)
		})
	}
}

func TestPublish_CreatesMissingFoldersSafely(t *testing.T) {
	for name, appear := range map[string]func(t *testing.T, path, outside string){
		"nothing": func(*testing.T, string, string) {},
		"folder":  func(t *testing.T, path, _ string) { mkdir(t, path) },
		"file":    func(t *testing.T, path, _ string) { writeFile(t, path, "mine") },
		"link":    func(t *testing.T, path, outside string) { symlink(t, outside, path) },
	} {
		for _, part := range []string{".codemeld", ".codemeld/skills"} {
			t.Run(part+"/"+name, func(t *testing.T) {
				l := newLayout(t)
				outside := filepath.Join(l.base, "outside")
				writeFile(t, filepath.Join(outside, "mine.txt"), "mine")
				p := publishReview(t, l, Project, publishSimple(t, l, "lint", "zip"))
				appear(t, filepath.Join(l.project, part), outside)
				got := p.Commit(t.Context(), []string{"lint", "zip"})
				if name == "nothing" || name == "folder" {
					publishNoErrors(t, got)
					publishWant(t, l, Project, got, true, "lint installed", "zip installed")
					return
				}
				publishWant(t, l, Project, got, false, "lint failed: ", "zip failed: ")
				if got.Err == nil || got.Fatal != nil || got.Cleanup != nil {
					t.Errorf("Err = %v, Fatal = %v, Cleanup = %v", got.Err, got.Fatal, got.Cleanup)
				}
				wantTree(t, outside, map[string]string{outside: "drwxr-xr-x", outside + "/mine.txt": "-rw------- mine"})
			})
		}
	}
}

func TestPublish_CreatesNothingInASwappedProject(t *testing.T) {
	l := newLayout(t)
	aside := filepath.Join(l.base, "aside")
	p := publishReview(t, l, Project, publishSimple(t, l, "lint"))
	rename(t, l.project, aside)
	mkdir(t, l.project)
	got := p.Commit(t.Context(), []string{"lint"})
	publishWant(t, l, Project, got, false, "lint failed: replaced")
	for _, folder := range []string{l.project, aside} {
		wantTree(t, folder, map[string]string{folder: "drwxr-xr-x"})
	}
}

func TestPublish_ChecksThePrivateCopy(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, copied string){
		"altered": func(t *testing.T, copied string) {
			path := filepath.Join(copied, "sub", "a.txt")
			writeFile(t, path, "LINT")
			if err := os.Chtimes(path, time.Time{}, time.Unix(1, 0)); err != nil {
				t.Fatal(err)
			}
		},
		"added": func(t *testing.T, copied string) { writeFile(t, filepath.Join(copied, "sub", "b.txt"), "") },
		"removed": func(t *testing.T, copied string) {
			if err := os.Remove(filepath.Join(copied, "sub", "a.txt")); err != nil {
				t.Fatal(err)
			}
		},
		"linked": func(t *testing.T, copied string) { symlink(t, "a.txt", filepath.Join(copied, "sub", "b.txt")) },
	} {
		t.Run(name, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				p := publishReview(t, l, layer, publishSimple(t, l, "lint", "zip"))
				publishBeforeVerify(t, func(copied string) { change(t, copied) })
				got := p.Commit(t.Context(), []string{"lint", "zip"})
				want := "not the ones that were reviewed"
				if name == "linked" {
					want = "link or a mount"
				}
				publishWant(t, l, layer, got, true, "lint failed: "+want, "zip installed")
				publishGone(t, l.skill(layer, "lint").Folder)
				private := publishPrivates(t, l, layer)
				if name == "removed" {
					publishNoErrors(t, got)
					publishGone(t, private...)
					return
				}
				kept := filepath.Join(private[0], "lint", "sub", "b.txt")
				if name == "altered" {
					kept = filepath.Join(private[0], "lint", "sub", "a.txt")
				}
				stat(t, kept)
				if got.Err != nil || got.Fatal != nil || got.Cleanup == nil || !strings.Contains(got.Cleanup.Error(), kept+" was not removed") {
					t.Errorf("Err = %v, Fatal = %v, Cleanup = %v", got.Err, got.Fatal, got.Cleanup)
				}
			})
		})
	}
}

func TestPublish_StopsAtSwappedFolders(t *testing.T) {
	parts := map[string]func(t *testing.T, l layout, layer Layer) string{
		"above the anchor": func(_ *testing.T, l layout, _ Layer) string { return filepath.Dir(l.home) },
		"anchor":           func(_ *testing.T, l layout, layer Layer) string { return l.anchor(layer) },
		"state folder":     func(_ *testing.T, l layout, layer Layer) string { return filepath.Join(l.anchor(layer), ".codemeld") },
		"root":             func(_ *testing.T, l layout, layer Layer) string { return filepath.Dir(l.skill(layer, "lint").Folder) },
		"private folder":   func(t *testing.T, l layout, layer Layer) string { return publishPrivates(t, l, layer)[0] },
		"private copy": func(t *testing.T, l layout, layer Layer) string {
			return filepath.Join(publishPrivates(t, l, layer)[0], "lint")
		},
	}
	for name, part := range parts {
		for _, when := range []string{"after the review", "before the checks", "at the rename"} {
			private := strings.HasPrefix(name, "private")
			if private && when == "after the review" {
				continue
			}
			for how, swap := range map[string]func(t *testing.T, path, aside string){
				"empty":  func(t *testing.T, path, _ string) { mkdir(t, path) },
				"folder": func(t *testing.T, path, _ string) { writeFile(t, filepath.Join(path, "SKILL.md"), "other") },
				"link":   func(t *testing.T, path, aside string) { symlink(t, aside, path) },
			} {
				t.Run(name+"/"+when+"/"+how, func(t *testing.T) {
					bothLayers(t, func(t *testing.T, l layout, layer Layer) {
						l.home, l.project = filepath.Join(l.base, "in", "home"), filepath.Join(l.base, "in", "project")
						l.g, l.p = filepath.Join(l.home, ".codemeld", "skills"), filepath.Join(l.project, ".codemeld", "skills")
						mkdir(t, l.g)
						mkdir(t, l.p)
						items := publishSimple(t, l, "lint", "zip")
						staged := treeOf(t, filepath.Join(l.base, "staged"))
						p := publishReview(t, l, layer, items)
						path, aside := "", filepath.Join(l.base, "aside")
						put := func() {
							if path != "" {
								return
							}
							path = part(t, l, layer)
							rename(t, path, aside)
							swap(t, path, aside)
						}
						switch when {
						case "after the review":
							put()
						case "before the checks":
							publishBeforeVerify(t, func(string) { put() })
						}
						publishOnRename(t, func(renamed string, real func() error) error {
							if when != "at the rename" && renamed == "lint" {
								t.Error("the skill was renamed after a swap")
							}
							put()
							return real()
						})
						got := p.Commit(t.Context(), []string{"lint", "zip"})
						lint, zip := "failed: ", "failed: "
						switch {
						case name == "private copy":
							zip = "installed"
						case name == "private folder" && when == "at the rename":
							lint = "installed"
						}
						moved := when == "at the rename"
						publishWant(t, l, layer, got, moved || zip == "installed", "lint "+lint, "zip "+zip)
						holdsPrivate := !private && name != "root" && when != "after the review"
						if (got.Err == nil) != (name == "private copy") || got.Fatal != nil || (got.Cleanup != nil) != (holdsPrivate || private && (!moved || name != "private copy")) {
							t.Errorf("Err = %v, Fatal = %v, Cleanup = %v", got.Err, got.Fatal, got.Cleanup)
						}
						published, kept := 0, false
						for path, data := range treeOf(t, l.base) {
							if strings.HasSuffix(path, "/lint/SKILL.md") && !strings.HasPrefix(path, filepath.Join(l.base, "staged")) && strings.HasSuffix(data, valid("lint")) {
								published++
							}
							if strings.HasSuffix(path, "skills/lint") && !moved {
								t.Errorf("%s was left", path)
							}
							if strings.Contains(path, "codemeld-skill-install-") && !private {
								kept = true
							}
						}
						if kept != holdsPrivate {
							t.Errorf("private folder kept = %v, want %v", kept, holdsPrivate)
						}
						if moved && name != "private copy" && published != 1 {
							t.Errorf("%d published copies survive, want 1", published)
						}
						if name == "private copy" {
							wantFile(t, filepath.Join(aside, "SKILL.md"), valid("lint"))
							if moved {
								path = l.skill(layer, "lint").Folder
							}
						}
						if how == "folder" {
							wantFile(t, filepath.Join(path, "SKILL.md"), "other")
						} else if how == "empty" {
							stat(t, path)
						} else if target, err := os.Readlink(path); err != nil || target != aside {
							t.Errorf("the link is %q, %v", target, err)
						}
						wantTree(t, filepath.Join(l.base, "staged"), staged)
					})
				})
			}
		}
	}
}

func TestPublish_NeverMovesBackWhatItCannotConfirm(t *testing.T) {
	for name, tc := range map[string]struct {
		before, after func(t *testing.T, copied, dest, aside string)
		published     func(dest, aside string) string
		other         func(dest string) string
		stops         bool
	}{
		"copy replaced before the rename": {
			before: func(t *testing.T, copied, _, aside string) {
				rename(t, copied, aside)
				writeFile(t, filepath.Join(copied, "SKILL.md"), "other")
			},
			published: func(_, aside string) string { return aside },
			other:     func(dest string) string { return dest },
		},
		"destination replaced after the rename": {
			after: func(t *testing.T, _, dest, aside string) {
				rename(t, dest, aside)
				writeFile(t, filepath.Join(dest, "SKILL.md"), "other")
			},
			published: func(_, aside string) string { return aside },
			other:     func(dest string) string { return dest },
		},
		"root replaced after the rename": {
			after: func(t *testing.T, _, dest, aside string) {
				rename(t, filepath.Dir(dest), aside)
				writeFile(t, filepath.Join(dest, "SKILL.md"), "other")
			},
			published: func(_, aside string) string { return filepath.Join(aside, "lint") },
			other:     func(dest string) string { return dest },
			stops:     true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				p := publishReview(t, l, layer, publishSimple(t, l, "lint"))
				dest, aside, renames := l.skill(layer, "lint").Folder, filepath.Join(l.base, "aside"), 0
				publishOnRename(t, func(_ string, real func() error) error {
					renames++
					copied := filepath.Join(publishPrivates(t, l, layer)[0], "lint")
					if tc.before != nil {
						tc.before(t, copied, dest, aside)
					}
					err := real()
					if tc.after != nil {
						tc.after(t, copied, dest, aside)
					}
					return err
				})
				got := p.Commit(t.Context(), []string{"lint"})
				publishWant(t, l, layer, got, true, "lint failed: could not confirm")
				if renames != 1 || (got.Err != nil) != tc.stops || got.Fatal != nil || got.Cleanup != nil {
					t.Errorf("%d renames, Err = %v, Fatal = %v, Cleanup = %v", renames, got.Err, got.Fatal, got.Cleanup)
				}
				wantFile(t, filepath.Join(tc.published(dest, aside), "SKILL.md"), valid("lint"))
				wantFile(t, filepath.Join(tc.published(dest, aside), "sub", "a.txt"), "lint")
				wantFile(t, filepath.Join(tc.other(dest), "SKILL.md"), "other")
			})
		})
	}
}

func TestPublish_RefusesScratchOthersCanOpen(t *testing.T) {
	for name, isPart := range map[string]func(dir, name string) bool{
		"private folder": func(_, name string) bool { return strings.HasPrefix(name, publishPrefix) },
		"skill copy": func(dir, name string) bool {
			return strings.HasPrefix(filepath.Base(dir), publishPrefix) && name == "lint"
		},
		"folder inside": func(dir, name string) bool { return strings.Contains(dir, publishPrefix) && name == "sub" },
	} {
		t.Run(name, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				p := publishReview(t, l, layer, publishSimple(t, l, "lint", "zip"))
				swapped := ""
				stub(t, &openBeneath, func(dir *os.File, name string, asFolder bool) (*os.File, error) {
					if swapped == "" && asFolder && isPart(dir.Name(), name) {
						swapped = filepath.Join(dir.Name(), name)
						rename(t, swapped, filepath.Join(l.base, "aside"))
						writeFile(t, filepath.Join(swapped, "keep"), "keep")
						if err := os.Chmod(swapped, 0o777); err != nil {
							t.Fatal(err)
						}
					}
					return openBeneathSyscall(dir, name, asFolder)
				})
				got := p.Commit(t.Context(), []string{"lint", "zip"})
				stops := name == "private folder"
				zip := "zip installed"
				if stops {
					zip = "zip failed: only you can open"
				}
				publishWant(t, l, layer, got, !stops, "lint failed: only you can open", zip)
				if (got.Err != nil) != stops || got.Fatal != nil || got.Cleanup == nil {
					t.Errorf("Err = %v, Fatal = %v, Cleanup = %v", got.Err, got.Fatal, got.Cleanup)
				}
				wantTree(t, swapped, map[string]string{swapped: "drwxrwxrwx", swapped + "/keep": "-rw------- keep"})
			})
		})
	}
}

func TestPublish_CleanupLeavesReplacements(t *testing.T) {
	for name, tc := range map[string]struct{ entry, mine string }{
		"folder": {"sub", "sub/mine"},
		"file":   {"sub/a.txt", "sub/a.txt"},
	} {
		t.Run(name, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				items := publishSimple(t, l, "deploy", "lint")
				staged := treeOf(t, filepath.Join(l.base, "staged"))
				p := publishReview(t, l, layer, items)
				aside, mine := filepath.Join(l.base, "aside"), ""
				stub(t, &openBeneath, func(dir *os.File, name string, asFolder bool) (*os.File, error) {
					if mine == "" && !asFolder && name == "SKILL.md" && strings.Contains(dir.Name(), publishPrefix) && filepath.Base(dir.Name()) == "lint" {
						mine = filepath.Join(dir.Name(), tc.mine)
						rename(t, filepath.Join(dir.Name(), tc.entry), aside)
						if err := os.MkdirAll(filepath.Dir(mine), 0o700); err != nil {
							t.Fatal(err)
						}
						writeFile(t, mine, "mine")
					}
					return openBeneathSyscall(dir, name, asFolder)
				})
				got := p.Commit(t.Context(), []string{"deploy", "lint"})
				publishWant(t, l, layer, got, true, "deploy installed", "lint failed: not the ones that were reviewed")
				if got.Err != nil || got.Fatal != nil || got.Cleanup == nil || !strings.Contains(got.Cleanup.Error(), "/lint/"+tc.entry+" was not removed") {
					t.Errorf("Err = %v, Fatal = %v, Cleanup = %v", got.Err, got.Fatal, got.Cleanup)
				}
				wantFile(t, mine, "mine")
				stat(t, aside)
				wantTree(t, filepath.Join(l.base, "staged"), staged)
				wantFile(t, filepath.Join(l.skill(layer, "deploy").Folder, "sub", "a.txt"), "deploy")
			})
		})
	}
}

func publishClaims(t *testing.T, before func(name string)) (last *string) {
	t.Helper()
	last = new(string)
	stub(t, &publishMoveAt, func(from int, old string, to int, claimed string) error {
		*last = old
		before(old)
		return unix.Renameat(from, old, to, claimed)
	})
	return last
}

func TestPublish_CleanupLeavesWhatReplacesACheckedEntry(t *testing.T) {
	for _, entry := range []string{"a.txt", "sub", "lint", "private folder"} {
		t.Run(entry, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				items := publishSimple(t, l, "deploy", "lint")
				items[1].Digest[0]++
				staged := treeOf(t, filepath.Join(l.base, "staged"))
				p := publishReview(t, l, layer, items)
				mine := ""
				publishClaims(t, func(name string) {
					private := publishPrivates(t, l, layer)[0]
					at := map[string]string{
						"a.txt": filepath.Join(private, "lint", "sub", "a.txt"), "sub": filepath.Join(private, "lint", "sub"),
						"lint": filepath.Join(private, "lint"), "private folder": private,
					}[entry]
					if mine != "" || name != filepath.Base(at) {
						return
					}
					mine = at
					rename(t, at, filepath.Join(l.base, "aside"))
					if entry != "a.txt" {
						mkdir(t, at)
						mine = filepath.Join(at, "mine")
					}
					writeFile(t, mine, "mine")
				})
				got := p.Commit(t.Context(), []string{"deploy", "lint"})
				publishWant(t, l, layer, got, true, "deploy installed", "lint failed: not the ones that were reviewed")
				if got.Err != nil || got.Fatal != nil || got.Cleanup == nil || !strings.Contains(got.Cleanup.Error(), "was replaced") {
					t.Errorf("Err = %v, Fatal = %v, Cleanup = %v", got.Err, got.Fatal, got.Cleanup)
				}
				wantFile(t, mine, "mine")
				stat(t, filepath.Join(l.base, "aside"))
				wantTree(t, filepath.Join(l.base, "staged"), staged)
				wantFile(t, filepath.Join(l.skill(layer, "deploy").Folder, "sub", "a.txt"), "deploy")
			})
		})
	}
}

func TestPublish_CleanupStopsWhenAFolderMoves(t *testing.T) {
	bothLayers(t, func(t *testing.T, l layout, layer Layer) {
		item := publishStage(t, l, "lint", publishFiles{"SKILL.md": valid("lint"), "sub/": "", "sub/a": "bytes", "sub/b": "bytes"})
		item.Digest[0]++
		p := publishReview(t, l, layer, []PublishItem{item})
		aside, moved := filepath.Join(l.base, "aside"), false
		claimed := publishClaims(t, func(string) {})
		stub(t, &unlinkAt, func(fd int, name string, flags int) error {
			err := unix.Unlinkat(fd, name, flags)
			if *claimed == "a" && !moved {
				moved = true
				rename(t, filepath.Join(publishPrivates(t, l, layer)[0], "lint", "sub"), aside)
			}
			return err
		})
		got := p.Commit(t.Context(), []string{"lint"})
		publishWant(t, l, layer, got, false, "lint failed: not the ones that were reviewed")
		if !moved || got.Cleanup == nil {
			t.Errorf("moved = %v, Cleanup = %v", moved, got.Cleanup)
		}
		wantFile(t, filepath.Join(aside, "b"), "bytes")
	})
}

func TestPublish_CleanupKeepsTheEntryWhenAFolderAboveItMoves(t *testing.T) {
	for _, tc := range []struct {
		moves, entry string
		flock        error
	}{
		{"..", "lint/sub/a.txt", nil},
		{"..", "lint/sub/empty", nil},
		{"..", "lint", nil},
		{"..", ".", nil},
		{"..", ".", unix.EIO},
		{".", "lint/sub/a.txt", nil},
		{".", "lint/sub/empty", nil},
		{".", "lint", nil},
		{"lint", "lint/sub/a.txt", nil},
		{"lint", "lint/sub/empty", nil},
		{"lint/sub", "lint/sub/a.txt", nil},
		{"lint/sub", "lint/sub/empty", nil},
	} {
		name := tc.entry + " while " + tc.moves + " moves"
		if tc.flock != nil {
			name += " after a failed lock"
		}
		t.Run(name, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				item := publishStage(t, l, "lint", publishFiles{"SKILL.md": valid("lint"), "sub/": "", "sub/a.txt": "bytes", "sub/empty/": ""})
				item.Digest[0]++
				p := publishReview(t, l, layer, []PublishItem{item})
				reason := "not the ones that were reviewed"
				if tc.flock != nil {
					stub(t, &publishFlock, func(int, int) error { return tc.flock })
					reason = "input/output"
				}
				moved, path, kept := filepath.Join(l.base, "moved"), "", ""
				publishClaims(t, func(name string) {
					if kept != "" {
						return
					}
					private := publishPrivates(t, l, layer)[0]
					at, from := filepath.Join(private, tc.entry), filepath.Join(private, tc.moves)
					if name == filepath.Base(at) {
						path, kept = at, moved+strings.TrimPrefix(at, from)
						rename(t, from, moved)
					}
				})
				got := p.Commit(t.Context(), []string{"lint"})
				publishWant(t, l, layer, got, false, "lint failed: "+reason)
				if kept == "" || got.Cleanup == nil || !strings.Contains(got.Cleanup.Error(), path+" was not removed") {
					t.Fatalf("kept = %q, Cleanup = %v", kept, got.Cleanup)
				}
				if filepath.Base(kept) == "a.txt" {
					wantFile(t, kept, "bytes")
				} else if !stat(t, kept).IsDir() {
					t.Errorf("%s is not a folder", kept)
				}
			})
		})
	}
}

func TestPublish_PrivateFolder(t *testing.T) {
	bothLayers(t, func(t *testing.T, l layout, layer Layer) {
		p := publishReview(t, l, layer, publishSimple(t, l, "lint", "zip"))
		var seen []string
		publishOnRename(t, func(_ string, real func() error) error {
			private := publishPrivates(t, l, layer)
			if len(private) != 1 || !regexp.MustCompile(`^codemeld-skill-install-[A-Z2-7]{26}$`).MatchString(filepath.Base(private[0])) {
				t.Fatalf("private folders = %q", private)
			}
			seen = append(seen, private[0])
			if mode := stat(t, private[0]).Mode(); mode != fs.ModeDir|0o700 {
				t.Errorf("mode = %v", mode)
			}
			if err := publishLockable(t, private[0]); !errors.Is(err, unix.EWOULDBLOCK) {
				t.Errorf("a second handle's lock gave %v", err)
			}
			set := Load(l.home, l.project, testReserved, testMax)
			if len(set.Installed) != len(seen)-1 || len(set.Skipped) != 0 || set.Fatal {
				t.Errorf("Load = %+v", set)
			}
			return real()
		})
		got := p.Commit(t.Context(), []string{"lint", "zip"})
		publishNoErrors(t, got)
		publishWant(t, l, layer, got, true, "lint installed", "zip installed")
		if len(seen) != 2 || seen[0] != seen[1] {
			t.Errorf("one commit used %q", seen)
		}
		publishGone(t, seen...)
	})
}

func TestPublish_PrivateFolderLock(t *testing.T) {
	const tries = 10
	flock := func(err error) func(*testing.T, string, func() error) error {
		return func(*testing.T, string, func() error) error { return err }
	}
	for _, tc := range []struct {
		name        string
		times       int
		lock        func(t *testing.T, private string, real func() error) error
		calls, kept int
		want        error
	}{
		{"free", 0, nil, 1, 0, nil},
		{"held by a sweep", 1, func(t *testing.T, private string, real func() error) error {
			dir, err := os.Open(private)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = dir.Close() })
			if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX); err != nil {
				t.Fatal(err)
			}
			return real()
		}, 2, 1, nil},
		{"removed just before", 1, func(t *testing.T, private string, real func() error) error {
			if err := os.Remove(private); err != nil {
				t.Fatal(err)
			}
			return real()
		}, 2, 0, nil},
		{"replaced just before", 1, func(t *testing.T, private string, real func() error) error {
			rename(t, private, private+"-aside")
			mkdir(t, private)
			return real()
		}, 2, 2, nil},
		{"interrupted", 3, flock(unix.EINTR), 4, 0, nil},
		{"unsupported ENOSYS", 1, flock(unix.ENOSYS), 1, 0, nil},
		{"unsupported ENOTSUP", 1, flock(unix.ENOTSUP), 1, 0, nil},
		{"unsupported EOPNOTSUPP", 1, flock(unix.EOPNOTSUPP), 1, 0, nil},
		{"busy nine times", tries - 1, flock(unix.EWOULDBLOCK), tries, tries - 1, nil},
		{"always busy", 100, flock(unix.EWOULDBLOCK), tries, tries, errors.New("kept removing")},
		{"no locks left", 1, flock(unix.ENOLCK), 1, 0, unix.ENOLCK},
		{"disk error", 1, flock(unix.EIO), 1, 0, unix.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				p := publishReview(t, l, layer, publishSimple(t, l, "lint", "zip"))
				calls := 0
				stub(t, &publishFlock, func(fd, how int) error {
					calls++
					if how != unix.LOCK_EX|unix.LOCK_NB {
						t.Fatalf("lock mode = %#x", how)
					}
					real := func() error { return unix.Flock(fd, how) }
					if calls > tc.times {
						return real()
					}
					private, err := os.Readlink(filepath.Join("/proc/self/fd", strconv.Itoa(fd)))
					if err != nil {
						t.Fatal(err)
					}
					return tc.lock(t, private, real)
				})
				got := p.Commit(t.Context(), []string{"lint", "zip"})
				if tc.want == nil {
					publishNoErrors(t, got)
					publishWant(t, l, layer, got, true, "lint installed", "zip installed")
				} else {
					publishWant(t, l, layer, got, false, "lint failed: "+tc.want.Error(), "zip failed: "+tc.want.Error())
					if got.Err == nil || !strings.Contains(got.Err.Error(), tc.want.Error()) || got.Fatal != nil || got.Cleanup != nil {
						t.Errorf("Err = %v, Fatal = %v, Cleanup = %v", got.Err, got.Fatal, got.Cleanup)
					}
				}
				if left := publishPrivates(t, l, layer); calls != tc.calls || len(left) != tc.kept {
					t.Errorf("%d lock calls left %q; want %d calls, %d folders", calls, left, tc.calls, tc.kept)
				}
				l.wantLockFree(t)
			})
		})
	}
}

func TestPublish_ReportsFailedCleanup(t *testing.T) {
	failure := errors.New("disk failure")
	for _, tc := range []struct {
		name  string
		fails func(t *testing.T, name string) bool
		flock error
		want  []string
		live  bool
	}{
		{"private folder", func(_ *testing.T, name string) bool { return strings.HasPrefix(name, "codemeld-skill-install-") }, nil, []string{"lint failed: reviewed", "zip installed"}, true},
		{"file of a failed skill", func(_ *testing.T, name string) bool { return name == "a.txt" }, nil, []string{"lint failed: reviewed", "zip installed"}, true},
		{"folder that could not be locked", func(*testing.T, string) bool { return true }, unix.EIO, []string{"lint failed: input/output", "zip failed: input/output"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				items := publishSimple(t, l, "lint", "zip")
				writeFile(t, filepath.Join(items[0].StagedPath, "SKILL.md"), "altered")
				p := publishReview(t, l, layer, items)
				claimed := publishClaims(t, func(string) {})
				stub(t, &unlinkAt, func(fd int, name string, flags int) error {
					if tc.fails(t, *claimed) {
						return failure
					}
					return unix.Unlinkat(fd, name, flags)
				})
				if tc.flock != nil {
					stub(t, &publishFlock, func(int, int) error { return tc.flock })
				}
				got := p.Commit(t.Context(), []string{"lint", "zip"})
				publishWant(t, l, layer, got, tc.live, tc.want...)
				private := publishPrivates(t, l, layer)
				if len(private) != 1 {
					t.Fatalf("private folders = %q", private)
				}
				if !errors.Is(got.Cleanup, failure) || !strings.Contains(got.Cleanup.Error(), private[0]) || !errors.Is(got.Err, tc.flock) || got.Fatal != nil {
					t.Errorf("Err = %v, Fatal = %v, Cleanup = %v", got.Err, got.Fatal, got.Cleanup)
				}
				if err := publishLockable(t, private[0]); err != nil {
					t.Errorf("the folder is still locked: %v", err)
				}
				if tc.live {
					l.installed(t, layer, "zip")
				}
			})
		})
	}
}

func TestPublish_NeedsTheLockAndAValidState(t *testing.T) {
	const paused = `{"global":["gone"],"projects":{}}`
	for _, tc := range []struct {
		name  string
		fault func(t *testing.T, l layout) (undo func())
		err   error
		fatal bool
	}{
		{"held lock", func(t *testing.T, l layout) func() {
			release, reason, err := locks.Acquire(l.lockFile(), time.Second)
			if reason != locks.ReasonNone {
				t.Fatal(err)
			}
			return release
		}, ErrPausesBusy, false},
		{"lock error", func(t *testing.T, l layout) func() {
			if err := os.Remove(l.lockFile()); err != nil {
				t.Fatal(err)
			}
			mkdir(t, l.lockFile())
			return func() { _ = os.Remove(l.lockFile()) }
		}, unix.EINVAL, false},
		{"corrupt state", func(t *testing.T, l layout) func() {
			writeFile(t, l.pauseFile(), `{"global":["lint"]`)
			return func() {}
		}, ErrPauseState, true},
		{"unreadable state", func(t *testing.T, l layout) func() {
			if os.Geteuid() == 0 {
				t.Skip("root ignores file permissions")
			}
			if err := os.Chmod(l.pauseFile(), 0); err != nil {
				t.Fatal(err)
			}
			return func() {}
		}, ErrPauseState, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				l.seedPauses(t, paused)
				p := publishReview(t, l, layer, publishSimple(t, l, "lint", "zip"))
				undo := tc.fault(t, l)
				before := treeOf(t, l.base)
				start := time.Now()
				got := p.Commit(t.Context(), []string{"zip", "lint"})
				if waited := time.Since(start); waited > time.Second {
					t.Errorf("the lock was retried for %v", waited)
				}
				reason := tc.err.Error()
				if tc.err == unix.EINVAL && got.Err != nil {
					reason = got.Err.Error()
				}
				publishWant(t, l, layer, got, false, "lint failed: "+reason, "zip failed: "+reason)
				is, other := got.Err, got.Fatal
				if tc.fatal {
					is, other = other, is
				}
				if is == nil || other != nil || got.Cleanup != nil || tc.err != unix.EINVAL && !errors.Is(is, tc.err) || errors.Is(is, ErrPausesBusy) != (tc.err == ErrPausesBusy) {
					t.Errorf("Err = %v, Fatal = %v, Cleanup = %v", got.Err, got.Fatal, got.Cleanup)
				}
				wantTree(t, l.base, before)
				undo()
				l.wantLockFree(t)
			})
		})
	}
}

func TestPublish_StopsWhenCancelled(t *testing.T) {
	for when, lint := range map[string]string{
		"before the lock":     "lint skipped: cancelled",
		"while copying":       "lint skipped: cancelled",
		"before the rename":   "lint skipped: cancelled",
		"after the first one": "lint installed",
	} {
		t.Run(when, func(t *testing.T) {
			bothLayers(t, func(t *testing.T, l layout, layer Layer) {
				p := publishReview(t, l, layer, publishSimple(t, l, "lint", "zip"))
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				before := treeOf(t, l.base)
				switch when {
				case "before the lock":
					cancel()
				case "after the first one":
					publishOnRename(t, func(_ string, real func() error) error {
						defer cancel()
						return real()
					})
				default:
					stub(t, &openBeneath, func(dir *os.File, name string, asFolder bool) (*os.File, error) {
						private := strings.Contains(dir.Name(), "codemeld-skill-install-")
						if name == "a.txt" && private == (when == "before the rename") {
							cancel()
						}
						return openBeneathSyscall(dir, name, asFolder)
					})
				}
				got := p.Commit(ctx, []string{"lint", "zip"})
				publishNoErrors(t, got)
				publishWant(t, l, layer, got, lint == "lint installed", lint, "zip skipped: cancelled")
				publishGone(t, append(publishPrivates(t, l, layer), l.skill(layer, "zip").Folder)...)
				if when == "before the lock" {
					wantTree(t, l.base, before)
					return
				}
				l.wantLockFree(t)
			})
		})
	}
}

func TestPublish_KeepsSuccessesWhenItStops(t *testing.T) {
	bothLayers(t, func(t *testing.T, l layout, layer Layer) {
		mkdir(t, filepath.Dir(l.skill(layer, "lint").Folder))
		p := publishReview(t, l, layer, publishSimple(t, l, "deploy", "lint", "zip"))
		root, aside := filepath.Dir(l.skill(layer, "lint").Folder), filepath.Join(l.base, "aside")
		swapped := false
		publishOnRename(t, func(name string, real func() error) error {
			if name == "lint" && !swapped {
				swapped = true
				rename(t, root, aside)
				mkdir(t, root)
			}
			return real()
		})
		got := p.Commit(t.Context(), []string{"zip", "lint", "deploy"})
		publishWant(t, l, layer, got, true, "deploy installed", "lint failed: replaced", "zip failed: replaced")
		if got.Err == nil || got.Fatal != nil || got.Cleanup != nil {
			t.Errorf("Err = %v, Fatal = %v, Cleanup = %v", got.Err, got.Fatal, got.Cleanup)
		}
		wantFile(t, filepath.Join(aside, "deploy", "SKILL.md"), valid("deploy"))
		wantFile(t, filepath.Join(aside, "lint", "SKILL.md"), valid("lint"))
		wantTree(t, root, map[string]string{root: "drwxr-xr-x"})
	})
}
