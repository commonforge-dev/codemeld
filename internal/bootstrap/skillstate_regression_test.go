//go:build linux

package bootstrap

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/locks"
	"codemeld.dev/codemeld/internal/skills"
)

func (r *refreshRun) competitorLock(when string) (release func()) {
	r.t.Helper()
	release, reason, err := locks.Acquire(pauseFilePath(r.result.Home)+".lock", time.Second)
	if err != nil || reason != locks.ReasonNone {
		r.t.Fatalf("%s: another session could not take the lock: %s, %v", when, reason, err)
	}
	r.t.Cleanup(release)
	return release
}

func (r *refreshRun) wantPauseBytes(when, want string) {
	r.t.Helper()
	path := pauseFilePath(r.result.Home)
	data, err := os.ReadFile(path)
	if err != nil || string(data) != want {
		r.t.Fatalf("%s: the pause file holds %q (%v), want %q", when, data, err, want)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode() != 0o600 {
		r.t.Fatalf("%s: the pause file is %v (%v), want a regular 0600 file", when, info, err)
	}
	left, err := filepath.Glob(path + "*")
	if err != nil || !slices.Equal(slices.DeleteFunc(left, func(name string) bool { return name == path+".lock" }), []string{path}) {
		r.t.Fatalf("%s: the state folder holds %q (%v), want one pause file", when, left, err)
	}
}

func TestSkillState_ACompetitorBlocksEachActionOnceAndKeepsItsEntries(t *testing.T) {
	const busy = "another codemeld process is changing the skill pause file"
	g := startGitHub(t, putGlobalDeploy(t))
	g.setWidth(300)
	g.put("alpha", "description: A\n", "BODY-ALPHA")
	here := `"` + g.result.ProjectRoot + `":["alpha"]`
	alpha := filepath.Join(g.project, "alpha")

	pausing := func(row, action, next, status string) (func(), func(), func()) {
		name, before, _ := strings.Cut(row, " - ")
		return func() { g.open(); g.choose(row) },
			func() {
				g.press(tcell.KeyEnter)
				g.awaitDetails(action, action+" "+name+" - not saved: "+busy+"; try again", before)
			},
			func() {
				g.press(tcell.KeyEnter)
				g.awaitDetails(next, action+" "+name+" - saved", status)
				g.closeDetails()
			}
	}
	type step struct {
		name                 string
		review, refused, try func()
		theirs, after        string
		gone                 string
	}
	named := func(name string, review, refused, try func()) step {
		return step{name: name, review: review, refused: refused, try: try}
	}
	pause := func(row, action, next, status string) step {
		review, refused, try := pausing(row, action, next, status)
		return named(action+" "+row, review, refused, try)
	}
	install := named("install", func() { g.reviewInstall(skills.Project, "alpha") }, func() {
		want := []string{"Nothing was installed: " + busy + "; try again", "failed: alpha - " + alpha + " - " + busy}
		if got := g.confirmInstall(); !slices.Equal(got, want) {
			t.Fatalf("a held lock gave %q, want %q", got, want)
		}
		g.leaveResults()
	}, func() { g.install(skills.Project, "alpha") })
	uninstall := named("uninstall", func() { g.open(); g.review("alpha (project) - paused") }, func() {
		g.confirmUninstall()
		g.awaitDetails("Resume", "Uninstall alpha (project) - not deleted: "+busy+"; try again", "paused")
	}, func() {
		g.pressUninstall()
		g.awaitReview()
		g.confirmUninstall()
		g.awaitRow("Uninstall alpha (project) - deleted")
		g.closeSkills()
	})

	first := pause("deploy (global) - active", "Pause", "Resume", "paused")
	first.theirs, first.after = `{"global":["zz","aa"],"projects":{}}`, `{"global":["aa","deploy","zz"],"projects":{}}`
	second := pause("deploy (global) - paused", "Resume", "Pause", "active")
	second.theirs, second.after = `{"global":["deploy","zz"],"projects":{"/work/else":["deploy"],"/work/none":[]}}`, `{"global":["zz"],"projects":{"/work/else":["deploy"]}}`
	install.theirs, install.after = `{"global":["other"],"projects":{"/work/else":["alpha"]}}`, `{"global":["other"],"projects":{"/work/else":["alpha"]}}`
	third := pause("alpha (project) - active", "Pause", "Resume", "paused")
	third.theirs, third.after = `{"global":["alpha"],"projects":{"/work/else":["alpha","b"]}}`, `{"global":["alpha"],"projects":{`+here+`,"/work/else":["alpha","b"]}}`
	if g.result.ProjectRoot > "/work/else" {
		third.after = `{"global":["alpha"],"projects":{"/work/else":["alpha","b"],` + here + `}}`
	}
	uninstall.theirs, uninstall.after = `{"global":["alpha"],"projects":{`+here+`,"/work/else":["alpha"]}}`, `{"global":["alpha"],"projects":{"/work/else":["alpha"]}}`
	uninstall.gone = alpha

	for _, s := range []step{first, second, install, third, uninstall} {
		files := g.userFiles()
		before, _ := os.ReadFile(pauseFilePath(g.result.Home))
		s.review()
		release := g.competitorLock(s.name + " before it is confirmed")
		s.refused()
		g.awaitReleased(s.name, "/nothing")
		if after, _ := os.ReadFile(pauseFilePath(g.result.Home)); string(after) != string(before) {
			t.Fatalf("%s: a refusal changed the pause file from %q to %q", s.name, before, after)
		}
		if err := os.WriteFile(pauseFilePath(g.result.Home), []byte(s.theirs), 0o600); err != nil {
			t.Fatal(err)
		}
		release()
		g.onLoop(func() {})
		g.wantScans(s.name+" while another session holds the lock", 0)
		if got := g.userFiles(); g.refresh.reserved() || g.savedPauses() != s.theirs || !reflect.DeepEqual(got, files) {
			t.Fatalf("%s was repeated by itself after the lock was released: pauses %s, files %q", s.name, g.savedPauses(), got)
		}
		s.try()
		g.awaitReleased(s.name, "/nothing")
		g.wantScans(s.name+" tried again", 1)
		g.wantPauseBytes(s.name+" tried again", s.after)
		want := files
		switch {
		case s.gone != "":
			want = without(files, s.gone)
		case s.name == install.name:
			want = maps.Clone(files)
			maps.Copy(want, under(alpha, map[string]string{
				"SKILL.md": "---\ndescription: A\n---\nBODY-ALPHA", "extra.txt": "FILE-alpha", "scripts/deep/run.sh": "RUN-alpha\x00\xff",
			}))
		}
		if got := g.userFiles(); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s tried again: the files are %q, want %q", s.name, got, want)
		}
	}

	g.hub.release(githubGood(t))
	stalled, _ := g.stallAt(githubZIP + githubCommitA)
	g.download(githubLink)
	<-stalled
	g.competitorLock("during a download")()
	g.press(tcell.KeyEscape)
	g.awaitRow("Install - cancelled")
	g.wantNothing("a cancelled download", g.userFiles())
}

func TestSkillState_AFailedSaveKeepsTheOldBytes(t *testing.T) {
	const old = "{\"projects\": {\"/work/else\": [\"deploy\"]},\n \"global\": [\"other\", \"deploy\"]}\n"
	r := startRefresh(t, func(r *refreshRun) {
		putGlobalDeploy(t)(r)
		putSkill(t, r.global, "notes", "description: Notes\n", "BODY-NOTES")
		writePauseFile(t, r.result.Home, old)
	})
	want := r.deploySurfaces("", "", "deploy (global) - paused", "notes (global) - active")
	want.settings = []string{"notes   main model"}
	want.turn = turnSkills{lines: []string{"- notes: Notes"}, tool: true, loaded: "no skill named \"deploy\"; available skills: notes\nexit status 1"}
	files := r.userFiles()
	for _, step := range []struct{ row, action, next, status, state string }{
		{"deploy (global) - paused", "Resume", "Pause", "active", `{"global":["other"],"projects":{"/work/else":["deploy"]}}`},
		{"notes (global) - active", "Pause", "Resume", "paused", `{"global":["deploy","notes","other"],"projects":{"/work/else":["deploy"]}}`},
	} {
		name, status, _ := strings.Cut(step.row, " - ")
		restore := fsutil.SetSyncFileForTest(func(*os.File) error { return errors.New("ZZ-DISK full") })
		t.Cleanup(restore)
		r.open()
		r.choose(step.row)
		r.press(tcell.KeyEnter)
		rows := boxRows(r.await("the failed save", func(frame string) bool {
			rows := boxRows(frame, "skill")
			return len(rows) > 0 && strings.HasPrefix(rows[0], step.action+" "+name+" - not saved: ") && strings.HasSuffix(rows[0], "ZZ-DISK full")
		}), "skill")
		restore()
		if rows[3] != "Status: "+status {
			t.Fatalf("%s: the details show %q, want the status unchanged", step.action, rows)
		}
		r.closeDetails()
		r.wantScans(step.action, 0)
		r.wantPauseBytes(step.action, old)
		r.assertSurfaces(step.action, want)

		r.pick(step.row, step.action, step.next, step.status)
		r.wantPauseBytes(step.action+" again", step.state)
		writePauseFile(t, r.result.Home, old)
		r.rescan()
		r.wantScans(step.action+" undone", 1)
	}
	if got := r.userFiles(); !reflect.DeepEqual(got, files) {
		t.Fatalf("pausing changed the skills or settings from %q to %q", files, got)
	}
}

func TestSkillState_AnUninstallStopsAtSwapsAndNeverFollowsLinks(t *testing.T) {
	const row, prefix = "deploy (global) - active", "Uninstall deploy (global) - "
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "SKILL.md"), []byte("---\ndescription: Global\n---\nBODY-OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	i := startInstall(t, func(r *refreshRun) {
		putGlobalDeploy(t)(r)
		putSkill(t, r.global, "deploy-too", "description: Sibling\n", "BODY-SIBLING")
		if err := os.WriteFile(pauseFilePath(r.result.Home)+".lock", nil, 0o600); err != nil {
			t.Fatal(err)
		}
	})
	i.widen()
	folder, state := filepath.Join(i.global, "deploy"), filepath.Dir(i.global)
	marker := filepath.Join(folder, "SKILL.md")
	files, untouched := i.userFiles(), i.skillTree(outside)
	aside := filepath.Join(t.TempDir(), "aside")
	replace := func(path string, with func() error) (undo func()) {
		if err := errors.Join(os.Rename(path, aside), with()); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := errors.Join(os.RemoveAll(path), os.Rename(aside, path)); err != nil {
				t.Fatal(err)
			}
		}
	}
	copied := func(path string) func() error { return func() error { return os.CopyFS(path, os.DirFS(aside)) } }
	for _, swap := range []struct {
		name string
		path string
		with func() error
	}{
		{"another regular SKILL.md", marker, func() error { return os.WriteFile(marker, []byte(files[marker]), 0o644) }},
		{"a linked SKILL.md", marker, func() error { return os.Symlink(filepath.Join(outside, "SKILL.md"), marker) }},
		{"another folder", folder, copied(folder)},
		{"a linked folder", folder, func() error { return os.Symlink(outside, folder) }},
		{"another skills folder", i.global, copied(i.global)},
		{"a linked skills folder", i.global, func() error { return os.Symlink(aside, i.global) }},
		{"a linked folder above it", state, func() error { return os.Symlink(aside, state) }},
	} {
		i.open()
		i.review(row)
		undo := replace(swap.path, swap.with)
		held := i.skillTree(aside)
		i.confirmUninstall()
		i.await("the refusal after "+swap.name, func(frame string) bool {
			rows := boxRows(frame, "skill")
			return len(rows) > 0 && strings.HasPrefix(rows[0], prefix+"not deleted: ")
		})
		i.awaitReleased(swap.name, i.global)
		if got := i.skillTree(aside); !maps.Equal(got, held) {
			t.Fatalf("%s: the original became %q, want %q", swap.name, got, held)
		}
		undo()
		i.closeDetails()
		i.wantScans(swap.name, 0)
		if got := i.userFiles(); !reflect.DeepEqual(got, files) {
			t.Fatalf("%s: the files changed from %q to %q", swap.name, files, got)
		}
	}

	if err := errors.Join(os.Symlink(outside, filepath.Join(folder, "dir")), os.Symlink(filepath.Join(outside, "SKILL.md"), filepath.Join(folder, "file")),
		os.Symlink("../deploy-too", filepath.Join(folder, "sibling")), os.Symlink("/nowhere", filepath.Join(folder, "dangling"))); err != nil {
		t.Fatal(err)
	}
	i.open()
	i.review(row)
	i.confirmUninstall()
	i.awaitListResult("(global) - deleted")
	i.closeSkills()
	i.wantScans("the uninstall", 1)
	i.wantGone("the uninstall", folder)
	if got, want := i.userFiles(), without(files, folder); !reflect.DeepEqual(got, want) {
		t.Fatalf("the uninstall left %q, want %q", got, want)
	}
	if got := i.skillTree(outside); !maps.Equal(got, untouched) {
		t.Fatalf("the uninstall followed a link: %q became %q", untouched, got)
	}
}
