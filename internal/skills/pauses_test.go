package skills

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/locks"
)

const emptyPauses = `{"global":[],"projects":{}}`

func (l layout) state(name string) string { return filepath.Join(l.home, ".codemeld", name) }

func (l layout) pauseFile() string { return l.state("skills-paused.json") }

func (l layout) lockFile() string { return l.state("skills-paused.json.lock") }

func wantFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("%s = %q, %v; want %q", path, got, err, want)
	}
}

func stat(t *testing.T, path string) fs.FileInfo {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func stateNames(t *testing.T, l layout) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(l.home, ".codemeld"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func mustSetPaused(t *testing.T, home, root string, layer Layer, name string, paused, wantChanged bool) {
	t.Helper()
	changed, err := SetPaused(home, root, Skill{Name: name, Layer: layer}, paused)
	if err != nil || changed != wantChanged {
		t.Fatalf("SetPaused(%s, %s, %s, %v) = %v, %v; want %v, nil", root, layer, name, paused, changed, err, wantChanged)
	}
}

func wantUnsaved(t *testing.T, changed bool, err error) {
	t.Helper()
	if changed || err == nil || errors.Is(err, ErrPausesBusy) || errors.Is(err, ErrPauseState) {
		t.Fatalf("got %v, %v; want an unsaved error that is neither busy nor a state failure", changed, err)
	}
}

func isPaused(s Skill) Skill {
	s.Paused = true
	return s
}

func TestSetPaused_StoresEachScopeAsDesiredState(t *testing.T) {
	l := newLayout(t)
	skill, settings := filepath.Join(l.g, "lint", "SKILL.md"), l.state("global/settings.yaml")
	writeFile(t, skill, valid("lint"))
	writeFile(t, settings, "mode: {default: plan}\n")
	gone := l.project + "-no-longer-there"
	for _, step := range []struct {
		root    string
		layer   Layer
		name    string
		paused  bool
		changed bool
		want    string
	}{
		{l.project, Global, "lint", true, true, `{"global":["lint"],"projects":{}}`},
		{l.project, Global, "lint", true, false, `{"global":["lint"],"projects":{}}`},
		{l.project, Project, "lint", false, false, `{"global":["lint"],"projects":{}}`},
		{gone, Project, "deploy", true, true, `{"global":["lint"],"projects":{"` + gone + `":["deploy"]}}`},
		{l.project, Project, "zip", true, true, `{"global":["lint"],"projects":{"` + l.project + `":["zip"],"` + gone + `":["deploy"]}}`},
		{l.project, Project, "7zip", true, true, `{"global":["lint"],"projects":{"` + l.project + `":["7zip","zip"],"` + gone + `":["deploy"]}}`},
		{l.project, Global, "lint", false, true, `{"global":[],"projects":{"` + l.project + `":["7zip","zip"],"` + gone + `":["deploy"]}}`},
		{l.project, Project, "zip", false, true, `{"global":[],"projects":{"` + l.project + `":["7zip"],"` + gone + `":["deploy"]}}`},
		{l.project, Project, "7zip", false, true, `{"global":[],"projects":{"` + gone + `":["deploy"]}}`},
		{l.project, Project, "7zip", false, false, `{"global":[],"projects":{"` + gone + `":["deploy"]}}`},
	} {
		before, _ := os.Lstat(l.pauseFile())
		mustSetPaused(t, l.home, step.root, step.layer, step.name, step.paused, step.changed)
		wantFile(t, l.pauseFile(), step.want)
		after := stat(t, l.pauseFile())
		if after.Mode() != 0o600 {
			t.Fatalf("mode = %v, want a regular 0600 file", after.Mode())
		}
		if !step.changed && !os.SameFile(before, after) {
			t.Fatalf("%+v rewrote the file without a change", step)
		}
	}
	wantFile(t, skill, valid("lint"))
	wantFile(t, settings, "mode: {default: plan}\n")
}

func TestSetPaused_AcceptsHandEditedDuplicatesAndEmptyProjects(t *testing.T) {
	l := newLayout(t)
	stored := " {\"projects\":{\"/a\":[],\"/b\":[\"y\",\"x\",\"y\"]},\n\"global\":[\"lint\",\"b\",\"lint\"]}\n"
	writeFile(t, l.pauseFile(), stored)
	writeFile(t, filepath.Join(l.g, "lint", "SKILL.md"), valid("lint"))
	check(t, l.load(t), Set{Installed: []Skill{isPaused(globalSkill(l, "lint"))}})
	mustSetPaused(t, l.home, "/a", Global, "lint", true, false)
	wantFile(t, l.pauseFile(), stored)
	mustSetPaused(t, l.home, "/a", Global, "a", true, true)
	wantFile(t, l.pauseFile(), `{"global":["a","b","lint"],"projects":{"/b":["x","y"]}}`)
}

func TestSetPaused_LinkedProjectSharesTheKeyOfItsRealPath(t *testing.T) {
	l := newLayout(t)
	link := filepath.Join(l.base, "link")
	symlink(t, l.project, link)
	locate := func(cwd string) string {
		root, _, _, err := config.LocateProjectRoot(cwd, "launch-dir-only")
		if err != nil {
			t.Fatal(err)
		}
		return root
	}
	real, err := filepath.EvalSymlinks(l.project)
	if err != nil {
		t.Fatal(err)
	}
	mustSetPaused(t, l.home, locate(link), Project, "deploy", true, true)
	wantFile(t, l.pauseFile(), `{"global":[],"projects":{"`+real+`":["deploy"]}}`)
	mustSetPaused(t, l.home, locate(l.project), Project, "deploy", true, false)

	writeFile(t, filepath.Join(l.p, "deploy", "SKILL.md"), valid("deploy"))
	if set := Load(l.home, locate(link), testReserved, testMax); len(set.Installed) != 1 || !set.Installed[0].Paused || set.Loaded != nil {
		t.Fatalf("Load through the link = %+v, want deploy paused", set)
	}
}

func TestLoad_PausesEachScopeIndependently(t *testing.T) {
	for _, tc := range []struct {
		name, stored                string
		badProject                  bool
		globalPaused, projectPaused bool
		globalLoaded, projectLoaded bool
	}{
		{name: "none", stored: emptyPauses, projectLoaded: true},
		{name: "other project and other name", stored: `{"global":["other"],"projects":{"PROJECT/sub":["both"],"PROJECT":["other"]}}`, projectLoaded: true},
		{name: "global", stored: `{"global":["both"],"projects":{}}`, globalPaused: true, projectLoaded: true},
		{name: "project masks global", stored: `{"global":[],"projects":{"PROJECT":["both"]}}`, projectPaused: true},
		{name: "both", stored: `{"global":["both"],"projects":{"PROJECT":["both"]}}`, globalPaused: true, projectPaused: true},
		{name: "invalid paused project", stored: `{"global":[],"projects":{"PROJECT":["both"]}}`, badProject: true, globalLoaded: true},
		{name: "invalid project and paused global", stored: `{"global":["both"],"projects":{}}`, badProject: true, globalPaused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLayout(t)
			writeFile(t, l.pauseFile(), strings.ReplaceAll(tc.stored, "PROJECT", l.project))
			writeFile(t, filepath.Join(l.g, "both", "SKILL.md"), valid("both"))
			writeFile(t, filepath.Join(l.g, "solo", "SKILL.md"), valid("solo"))
			global, project, solo := globalSkill(l, "both"), projectSkill(l, "both"), globalSkill(l, "solo")
			global.Paused, project.Paused = tc.globalPaused, tc.projectPaused
			var want Set
			if tc.badProject {
				writeFile(t, filepath.Join(l.p, "both", "SKILL.md"), "no front matter")
				want = Set{Installed: []Skill{global, solo}, Skipped: []Skipped{{project.Folder, "bad_front_matter"}}}
			} else {
				writeFile(t, filepath.Join(l.p, "both", "SKILL.md"), valid("both"))
				want = Set{Installed: []Skill{project, global, solo}, Skipped: []Skipped{{global.Folder, "overridden_by_project"}}}
			}
			if tc.globalLoaded {
				want.Loaded = append(want.Loaded, global)
			}
			if tc.projectLoaded {
				want.Loaded = append(want.Loaded, project)
			}
			want.Loaded = append(want.Loaded, solo)
			check(t, l.load(t), want)
		})
	}
}

func TestPauseState_BadStateDisablesSkillsAndIsNeverOverwritten(t *testing.T) {
	content := func(data string) func(*testing.T, layout) {
		return func(t *testing.T, l layout) { writeFile(t, l.pauseFile(), data) }
	}
	name65 := strings.Repeat("a", 65)
	for _, tc := range []struct {
		name   string
		reason Reason
		seed   func(t *testing.T, l layout)
	}{
		{"empty file", "pause_state_invalid", content("")},
		{"cut short", "pause_state_invalid", content(`{"global":[],"projects":{}`)},
		{"array", "pause_state_invalid", content(`[]`)},
		{"null", "pause_state_invalid", content(`null`)},
		{"no global", "pause_state_invalid", content(`{"projects":{}}`)},
		{"no projects", "pause_state_invalid", content(`{"global":[]}`)},
		{"unknown member", "pause_state_invalid", content(`{"global":[],"projects":{},"version":1}`)},
		{"wrong case member", "pause_state_invalid", content(`{"Global":[],"projects":{}}`)},
		{"second member in another case", "pause_state_invalid", content(`{"global":[],"projects":{},"Projects":{}}`)},
		{"duplicate global", "pause_state_invalid", content(`{"global":["a"],"global":[],"projects":{}}`)},
		{"duplicate projects", "pause_state_invalid", content(`{"global":[],"projects":{},"projects":{}}`)},
		{"duplicate project", "pause_state_invalid", content(`{"global":[],"projects":{"/a":["x"],"/a":["y"]}}`)},
		{"duplicate escaped project", "pause_state_invalid", content(`{"global":[],"projects":{"/a":["x"],"/\u0061":["y"]}}`)},
		{"trailing value", "pause_state_invalid", content(emptyPauses + ` {}`)},
		{"trailing text", "pause_state_invalid", content(emptyPauses + `x`)},
		{"null global", "pause_state_invalid", content(`{"global":null,"projects":{}}`)},
		{"null projects", "pause_state_invalid", content(`{"global":[],"projects":null}`)},
		{"null project", "pause_state_invalid", content(`{"global":[],"projects":{"/a":null}}`)},
		{"null name", "pause_state_invalid", content(`{"global":[null],"projects":{}}`)},
		{"global is a string", "pause_state_invalid", content(`{"global":"a","projects":{}}`)},
		{"projects is an array", "pause_state_invalid", content(`{"global":[],"projects":[]}`)},
		{"project is an object", "pause_state_invalid", content(`{"global":[],"projects":{"/a":{}}}`)},
		{"name is a number", "pause_state_invalid", content(`{"global":[7],"projects":{}}`)},
		{"bad name", "pause_state_invalid", content(`{"global":["Lint"],"projects":{}}`)},
		{"bad project name", "pause_state_invalid", content(`{"global":[],"projects":{"/a":["../x"]}}`)},
		{"long name", "pause_state_invalid", content(`{"global":["` + name65 + `"],"projects":{}}`)},
		{"relative project", "pause_state_invalid", content(`{"global":[],"projects":{"a/b":["x"]}}`)},
		{"empty project path", "pause_state_invalid", content(`{"global":[],"projects":{"":["x"]}}`)},
		{"unclean project", "pause_state_invalid", content(`{"global":[],"projects":{"/a/../b":["x"]}}`)},
		{"project with a trailing slash", "pause_state_invalid", content(`{"global":[],"projects":{"/a/":[]}}`)},
		{"not UTF-8", "pause_state_invalid", content("{\"global\":[],\"projects\":{\"/a\xff\":[\"x\"]}}")},
		{"no permission", "pause_state_unreadable", func(t *testing.T, l layout) {
			if os.Geteuid() == 0 {
				t.Skip("root ignores file permissions")
			}
			content(emptyPauses)(t, l)
			if err := os.Chmod(l.pauseFile(), 0o200); err != nil {
				t.Fatal(err)
			}
		}},
		{"link", "pause_state_unreadable", func(t *testing.T, l layout) {
			writeFile(t, filepath.Join(l.base, "outside"), emptyPauses)
			symlink(t, filepath.Join(l.base, "outside"), l.pauseFile())
		}},
		{"dangling link", "pause_state_unreadable", func(t *testing.T, l layout) {
			symlink(t, filepath.Join(l.base, "outside"), l.pauseFile())
		}},
		{"folder", "pause_state_unreadable", func(t *testing.T, l layout) { mkdir(t, l.pauseFile()) }},
		{"named pipe", "pause_state_unreadable", func(t *testing.T, l layout) { mkfifo(t, l.pauseFile()) }},
		{"state folder link is dangling", "pause_state_unreadable", func(t *testing.T, l layout) {
			symlink(t, filepath.Join(l.base, "outside"), filepath.Join(l.home, ".codemeld"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLayout(t)
			tc.seed(t, l)
			writeFile(t, filepath.Join(l.p, "deploy", "SKILL.md"), valid("deploy"))
			before := treeOf(t, l.base)

			check(t, l.load(t), Set{
				Installed: []Skill{projectSkill(l, "deploy")},
				Skipped:   []Skipped{{l.pauseFile(), tc.reason}},
				Fatal:     true,
			})
			for _, paused := range []bool{true, false} {
				if changed, err := SetPaused(l.home, l.project, projectSkill(l, "deploy"), paused); changed || !errors.Is(err, ErrPauseState) || errors.Is(err, ErrPausesBusy) {
					t.Fatalf("SetPaused = %v, %v; want ErrPauseState", changed, err)
				}
			}
			if changed, err := withPauses(l.home, func(*pauses) error { t.Error("the edit ran on bad state"); return nil }); changed || !errors.Is(err, ErrPauseState) {
				t.Fatalf("withPauses = %v, %v; want ErrPauseState", changed, err)
			}
			after := treeOf(t, l.base)
			delete(after, l.lockFile())
			if !maps.Equal(before, after) {
				t.Fatalf("files changed from %v to %v", before, after)
			}
		})
	}
}

func treeOf(t *testing.T, base string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		tree[path] = info.Mode().String()
		if info.Mode().IsRegular() && info.Mode().Perm()&0o400 != 0 {
			data, err := os.ReadFile(path)
			tree[path] += " " + string(data)
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func TestWithPauses_CommitsOnlyAChangedSuccessfulEdit(t *testing.T) {
	l := newLayout(t)
	const stored = `{"global":["lint"],"projects":{"/a":["x"]}}`
	writeFile(t, l.pauseFile(), stored)
	writeFile(t, l.lockFile(), "")
	state, lock := stat(t, l.pauseFile()), stat(t, l.lockFile())

	failure := errors.New("cleanup failed")
	changed, err := withPauses(l.home, func(p *pauses) error {
		p.set("/a", Project, "x", false)
		return failure
	})
	if changed || err != failure {
		t.Fatalf("failed edit = %v, %v; want the edit's own error", changed, err)
	}
	changed, err = withPauses(l.home, func(p *pauses) error {
		p.set("/b", Project, "y", true)
		p.set("/b", Project, "y", false)
		return nil
	})
	if changed || err != nil {
		t.Fatalf("edit with no effect = %v, %v; want false, nil", changed, err)
	}
	wantFile(t, l.pauseFile(), stored)
	if !os.SameFile(state, stat(t, l.pauseFile())) {
		t.Fatal("an edit that must not commit rewrote the file")
	}

	runs := 0
	changed, err = withPauses(l.home, func(p *pauses) error {
		runs++
		if _, err := SetPaused(l.home, "/a", Skill{Name: "z", Layer: Global}, true); !errors.Is(err, ErrPausesBusy) {
			t.Errorf("SetPaused during an edit = %v, want the lock held", err)
		}
		p.set("/a", Project, "x", false)
		p.set("/b", Project, "y", true)
		return nil
	})
	if !changed || err != nil || runs != 1 {
		t.Fatalf("edit = %v, %v after %d runs; want one committed run", changed, err, runs)
	}
	wantFile(t, l.pauseFile(), `{"global":["lint"],"projects":{"/b":["y"]}}`)
	if !os.SameFile(lock, stat(t, l.lockFile())) {
		t.Fatal("the lock file was replaced")
	}
}

func TestSetPaused_TriesAHeldLockOnceAndReusesItsFile(t *testing.T) {
	l := newLayout(t)
	writeFile(t, l.pauseFile(), emptyPauses)
	release, reason, err := locks.Acquire(l.lockFile(), time.Second)
	if reason != locks.ReasonNone {
		t.Fatalf("hold the lock: %v", err)
	}
	defer release()
	lock := stat(t, l.lockFile())

	start := time.Now()
	changed, err := withPauses(l.home, func(*pauses) error { t.Error("the edit ran without the lock"); return nil })
	if changed || !errors.Is(err, ErrPausesBusy) || errors.Is(err, ErrPauseState) {
		t.Fatalf("held lock gave %v, %v; want ErrPausesBusy", changed, err)
	}
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("a held lock was retried for %v", waited)
	}
	wantFile(t, l.pauseFile(), emptyPauses)

	release()
	mustSetPaused(t, l.home, "/a", Global, "lint", true, true)
	mustSetPaused(t, l.home, "/a", Global, "deploy", true, true)
	if !os.SameFile(lock, stat(t, l.lockFile())) {
		t.Fatal("the lock file was replaced")
	}
}

func TestSetPaused_CompetingUpdatesLoseNothing(t *testing.T) {
	l := newLayout(t)
	limit := time.Now().Add(60 * time.Second)
	update := func(name string, paused bool) {
		for time.Now().Before(limit) {
			changed, err := SetPaused(l.home, "/a", Skill{Name: name, Layer: Global}, paused)
			if errors.Is(err, ErrPausesBusy) {
				time.Sleep(100 * time.Microsecond)
				continue
			}
			if !changed || err != nil {
				t.Errorf("SetPaused(%s, %v) = %v, %v", name, paused, changed, err)
			}
			return
		}
		t.Errorf("%s never got the lock", name)
	}
	var wg sync.WaitGroup
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		wg.Go(func() {
			for i := range 21 {
				update(name, i%2 == 0)
			}
		})
	}
	wg.Wait()
	wantFile(t, l.pauseFile(), `{"global":["a","b","c","d","e","f","g","h"],"projects":{}}`)
}

func TestSetPaused_FailedSaveKeepsTheOldStateAndReleasesTheLock(t *testing.T) {
	const stored = `{"global":["lint"],"projects":{}}`
	failure := errors.New("disk failure")
	for _, tc := range []struct {
		name  string
		fault func(t *testing.T, l layout) (undo func())
	}{
		{"temporary file", func(*testing.T, layout) func() {
			return fsutil.SetSyncFileForTest(func(*os.File) error { return failure })
		}},
		{"read-only folder", func(t *testing.T, l layout) func() {
			if os.Geteuid() == 0 {
				t.Skip("root ignores directory permissions")
			}
			dir := filepath.Dir(l.pauseFile())
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Fatal(err)
			}
			return func() { _ = os.Chmod(dir, 0o700) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLayout(t)
			writeFile(t, l.pauseFile(), stored)
			writeFile(t, l.lockFile(), "")
			writeFile(t, l.pauseFile()+".tmp-0123456789abcdef", "stale")
			names, lock := stateNames(t, l), stat(t, l.lockFile())

			undo := tc.fault(t, l)
			changed, err := SetPaused(l.home, "/a", Skill{Name: "deploy", Layer: Global}, true)
			undo()
			wantUnsaved(t, changed, err)
			wantFile(t, l.pauseFile(), stored)
			if got := stateNames(t, l); !slices.Equal(got, names) {
				t.Fatalf("the failed save left %q, want %q", got, names)
			}

			mustSetPaused(t, l.home, "/a", Global, "deploy", true, true)
			wantFile(t, l.pauseFile(), `{"global":["deploy","lint"],"projects":{}}`)
			wantFile(t, l.pauseFile()+".tmp-0123456789abcdef", "stale")
			if got := stateNames(t, l); !slices.Equal(got, names) || !os.SameFile(lock, stat(t, l.lockFile())) {
				t.Fatalf("after a retry the folder holds %q, want %q with the same lock file", got, names)
			}
		})
	}
}

func TestSetPaused_FailedFirstSaveLeavesNoState(t *testing.T) {
	l := newLayout(t)
	mkdir(t, filepath.Dir(l.pauseFile()))
	t.Cleanup(fsutil.SetSyncFileForTest(func(*os.File) error { return errors.New("disk failure") }))
	changed, err := SetPaused(l.home, "/a", Skill{Name: "lint", Layer: Global}, true)
	wantUnsaved(t, changed, err)
	if got := stateNames(t, l); !slices.Equal(got, []string{"skills-paused.json.lock"}) {
		t.Fatalf("the failed save left %q, want only the lock", got)
	}
}

func TestSetPaused_RefusesKeysTheFileCannotHold(t *testing.T) {
	l := newLayout(t)
	writeFile(t, l.pauseFile(), emptyPauses)
	for _, tc := range []struct{ root, name string }{{"/a\xff", "lint"}, {"a", "lint"}, {"/a/", "lint"}, {"/a", "Lint"}} {
		changed, err := SetPaused(l.home, tc.root, Skill{Name: tc.name, Layer: Project}, true)
		wantUnsaved(t, changed, err)
		wantFile(t, l.pauseFile(), emptyPauses)
	}
}

func TestLoad_KeepsPausesDuringASave(t *testing.T) {
	l := newLayout(t)
	writeFile(t, l.pauseFile(), `{"global":["lint"],"projects":{}}`)
	writeFile(t, filepath.Join(l.g, "deploy", "SKILL.md"), valid("deploy"))
	writeFile(t, filepath.Join(l.g, "lint", "SKILL.md"), valid("lint"))
	deploy, lint := globalSkill(l, "deploy"), isPaused(globalSkill(l, "lint"))
	var stops []string
	t.Cleanup(fsutil.SetBeforePublishRenameForTest(func() {
		stops = append(stops, "before the rename")
		check(t, l.load(t), Set{Installed: []Skill{deploy, lint}, Loaded: []Skill{deploy}})
	}))
	t.Cleanup(fsutil.SetSyncDirForTest(func(*os.File) error {
		stops = append(stops, "after the rename")
		check(t, l.load(t), Set{Installed: []Skill{isPaused(deploy), lint}})
		return nil
	}))
	mustSetPaused(t, l.home, "/a", Global, "deploy", true, true)
	if want := []string{"before the rename", "after the rename"}; !slices.Equal(stops, want) {
		t.Fatalf("the save stopped at %q, want %q", stops, want)
	}
}

func TestSetPaused_ReportsASaveWhoseFolderSyncFailed(t *testing.T) {
	failure := errors.New("disk failure")
	for _, tc := range []struct{ name, stored, want string }{
		{"existing file", `{"global":["lint"],"projects":{}}`, `{"global":["deploy","lint"],"projects":{}}`},
		{"first save", "", `{"global":["deploy"],"projects":{}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLayout(t)
			mkdir(t, filepath.Dir(l.pauseFile()))
			if tc.stored != "" {
				writeFile(t, l.pauseFile(), tc.stored)
			}
			t.Cleanup(fsutil.SetSyncDirForTest(func(*os.File) error { return failure }))
			changed, err := SetPaused(l.home, "/a", Skill{Name: "deploy", Layer: Global}, true)
			if !changed || !errors.Is(err, failure) || errors.Is(err, ErrPausesBusy) || errors.Is(err, ErrPauseState) {
				t.Fatalf("SetPaused = %v, %v; want true with only the sync failure", changed, err)
			}
			wantFile(t, l.pauseFile(), tc.want)
		})
	}
}

func TestSetPaused_LeavesOnlyThePauseFileAndAnUnwrittenLock(t *testing.T) {
	l := newLayout(t)
	writeFile(t, l.lockFile(), "kept")
	lock := stat(t, l.lockFile())
	for _, name := range []string{"lint", "deploy"} {
		mustSetPaused(t, l.home, "/a", Global, name, true, true)
		if got, want := stateNames(t, l), []string{"skills-paused.json", "skills-paused.json.lock"}; !slices.Equal(got, want) {
			t.Fatalf("after pausing %s the folder holds %q, want %q", name, got, want)
		}
	}
	wantFile(t, l.lockFile(), "kept")
	if after := stat(t, l.lockFile()); !os.SameFile(lock, after) || !after.ModTime().Equal(lock.ModTime()) {
		t.Fatal("the lock file was replaced or written to")
	}
}

func TestSetPaused_RefusesALockThatIsNotARegularFile(t *testing.T) {
	for name, seed := range map[string]func(t *testing.T, l layout, outside string){
		"link": func(t *testing.T, l layout, outside string) {
			writeFile(t, outside, "")
			symlink(t, outside, l.lockFile())
		},
		"dangling link": func(t *testing.T, l layout, outside string) { symlink(t, outside, l.lockFile()) },
		"folder":        func(t *testing.T, l layout, _ string) { mkdir(t, l.lockFile()) },
		"named pipe":    func(t *testing.T, l layout, _ string) { mkfifo(t, l.lockFile()) },
	} {
		t.Run(name, func(t *testing.T) {
			l := newLayout(t)
			writeFile(t, l.pauseFile(), emptyPauses)
			seed(t, l, filepath.Join(l.base, "outside"))
			before := treeOf(t, l.base)
			changed, err := withPauses(l.home, func(*pauses) error { t.Error("the edit ran without the lock"); return nil })
			wantUnsaved(t, changed, err)
			if after := treeOf(t, l.base); !maps.Equal(before, after) {
				t.Fatalf("files changed from %v to %v", before, after)
			}
		})
	}
}

func TestSetPaused_StateFolder(t *testing.T) {
	const saved = `{"global":["lint"],"projects":{}}`
	t.Run("created when missing", func(t *testing.T) {
		l := newLayout(t)
		mustSetPaused(t, l.home, "/a", Global, "lint", true, true)
		wantFile(t, l.pauseFile(), saved)
	})
	t.Run("cannot be created", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		l := newLayout(t)
		if err := os.Chmod(l.home, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(l.home, 0o700) })
		changed, err := SetPaused(l.home, "/a", Skill{Name: "lint", Layer: Global}, true)
		wantUnsaved(t, changed, err)
	})
	t.Run("a link put there while creating it", func(t *testing.T) {
		l := newLayout(t)
		outside := filepath.Join(l.base, "outside")
		mkdir(t, outside)
		real := openRoot
		stub(t, &openRoot, func(name string) (*os.Root, error) {
			symlink(t, outside, filepath.Join(l.home, ".codemeld"))
			return real(name)
		})
		changed, err := SetPaused(l.home, "/a", Skill{Name: "lint", Layer: Global}, true)
		wantUnsaved(t, changed, err)
		if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
			t.Fatalf("the linked folder holds %v, %v; want nothing written", entries, err)
		}
	})
	t.Run("the user's own link", func(t *testing.T) {
		l := newLayout(t)
		real := filepath.Join(l.base, "dotfiles")
		mkdir(t, real)
		symlink(t, real, filepath.Join(l.home, ".codemeld"))
		mustSetPaused(t, l.home, "/a", Global, "lint", true, true)
		wantFile(t, filepath.Join(real, "skills-paused.json"), saved)
	})
	t.Run("substituted while opening", func(t *testing.T) {
		l := newLayout(t)
		state, outside := filepath.Join(l.home, ".codemeld"), filepath.Join(l.base, "outside")
		writeFile(t, l.pauseFile(), saved)
		mkdir(t, outside)
		real := openRoot
		stub(t, &openRoot, func(name string) (*os.Root, error) {
			if name == state && stat(t, state).IsDir() {
				if err := errors.Join(os.Rename(state, state+"-aside"), os.Symlink(outside, state)); err != nil {
					t.Error(err)
				}
			}
			return real(name)
		})
		if changed, err := SetPaused(l.home, "/a", Skill{Name: "deploy", Layer: Global}, true); changed || !errors.Is(err, ErrPauseState) {
			t.Fatalf("SetPaused = %v, %v; want ErrPauseState", changed, err)
		}
		if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
			t.Fatalf("the substituted folder holds %v, %v; want nothing written", entries, err)
		}
		wantFile(t, filepath.Join(state+"-aside", "skills-paused.json"), saved)
	})
}
