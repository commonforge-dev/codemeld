//go:build linux

package bootstrap

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/locks"
	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/skills"
	"codemeld.dev/codemeld/internal/tui"
)

const uninstallWarning = "This permanently deletes the folder, including edits and extra files. This cannot be undone."

func (r *refreshRun) widen() {
	r.t.Helper()
	r.onLoop(func() { r.screen.SetSize(700, 30) })
}

func (r *refreshRun) pressUninstall() {
	r.screen.InjectKey(tcell.KeyRune, 'u', tcell.ModNone)
}

func (r *refreshRun) review(row string) []string {
	r.t.Helper()
	r.choose(row)
	r.pressUninstall()
	return r.awaitReview()
}

func (r *refreshRun) awaitReview() []string {
	r.t.Helper()
	return boxRows(r.await("the confirmation", func(frame string) bool { return boxRows(frame, "confirm uninstall") != nil }), "confirm uninstall")
}

func (r *refreshRun) confirmUninstall() { r.press(tcell.KeyDown, tcell.KeyEnter) }

func (r *refreshRun) awaitDetailsKeys(keys string, rows ...string) {
	r.t.Helper()
	r.await("details titled "+keys+" with\n"+strings.Join(rows, "\n"), func(frame string) bool {
		got := boxRows(frame, "skill")
		return strings.Contains(frame, " skill - "+keys+" ") && len(got) >= len(rows) && slices.Equal(got[:len(rows)], rows)
	})
}

func (r *refreshRun) awaitListResult(want string) []string {
	r.t.Helper()
	return r.awaitRow("Uninstall deploy " + want)
}

func (r *refreshRun) awaitReleased(when, folder string) {
	r.t.Helper()
	for limit := time.Now().Add(5 * time.Second); r.refresh.reserved(); time.Sleep(time.Millisecond) {
		if time.Now().After(limit) {
			r.t.Fatalf("%s: still reserved", when)
		}
	}
	r.awaitClosed(when, folder)
}

func (r *refreshRun) awaitClosed(when, folder string) {
	r.t.Helper()
	for limit := time.Now().Add(5 * time.Second); len(openUnder(r.t, folder)) > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(limit) {
			r.t.Fatalf("%s: %q still open", when, openUnder(r.t, folder))
		}
	}
}

func openUnder(t *testing.T, folder string) (links []string) {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Error(err)
	}
	for _, fd := range fds {
		if link, err := os.Readlink("/proc/self/fd/" + fd.Name()); err == nil && strings.HasPrefix(link, folder) {
			links = append(links, link)
		}
	}
	return links
}

func (r *refreshRun) wantGone(when, folder string) {
	r.t.Helper()
	if _, err := os.Lstat(folder); !errors.Is(err, os.ErrNotExist) {
		r.t.Fatalf("%s: %s is still there (%v)", when, folder, err)
	}
}

func (r *refreshRun) noDeploy() wantSurfaces {
	want := r.deploySurfaces("", "")
	want.manager = []string{"Global: " + r.global, "Project: " + r.project, noSkillsRow, "Install from folder", "Install from GitHub", "Rescan skills"}
	return want
}

func without(files map[string]string, folder string) map[string]string {
	left := maps.Clone(files)
	maps.DeleteFunc(left, func(path, _ string) bool { return strings.HasPrefix(path, folder+"/") })
	return left
}

func putExtras(t *testing.T, folder string) {
	t.Helper()
	nested := filepath.Join(folder, "scripts", "deep")
	if err := errors.Join(os.MkdirAll(nested, 0o755), os.WriteFile(filepath.Join(nested, "run.sh"), []byte("echo"), 0o755),
		os.WriteFile(filepath.Join(folder, "SKILL.md"), []byte("edited by hand, no longer valid"), 0o644)); err != nil {
		t.Fatalf("edit the skill: %v", err)
	}
}

// Entries are deleted in name order, so a.txt goes before b stops the uninstall.
func blockDeletion(t *testing.T, folder string) (unblock func()) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores folder permissions")
	}
	locked := filepath.Join(folder, "b")
	if err := errors.Join(os.Mkdir(locked, 0o755), os.WriteFile(filepath.Join(locked, "kept"), nil, 0o644),
		os.WriteFile(filepath.Join(folder, "a.txt"), nil, 0o644), os.Chmod(locked, 0o500)); err != nil {
		t.Fatalf("block the deletion: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	return func() {
		if err := os.Chmod(locked, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStartTUISkillUninstallPicker_ReviewsTheFolderAndCancelChangesNothing(t *testing.T) {
	r := startRefresh(t, func(r *refreshRun) {
		root := filepath.Join(t.TempDir(), "pro[red]ject\x1b[31m\nx")
		r.result.ProjectRoot, r.result.LaunchDir = root, root
		r.project = filepath.Join(root, ".codemeld", "skills")
		putGlobalDeploy(t)(r)
		putSkill(t, r.project, "deploy", "description: Project\n", "BODY-PROJECT $ARGUMENTS")
		putExtras(t, filepath.Join(r.global, "deploy"))
		putSkill(t, r.global, "deploy", "description: Global\n", "BODY-GLOBAL $ARGUMENTS")
	})
	const active, shadowed = "deploy (project) - active", "deploy (global) - shadowed"
	shownRoot := strings.NewReplacer("\x1b", `\x1B`, "\n", `\x0A`).Replace(r.project)
	files := r.userFiles()

	r.open()
	r.onLoop(func() { r.app.SeedInput("a draft") })
	want := []string{"Name: deploy", "Scope: project", "Folder: " + shownRoot + "/deploy", uninstallWarning, "Cancel", "Uninstall"}
	if got := r.review(active); !slices.Equal(got, want) {
		t.Fatalf("the project confirmation = %q, want %q", got, want)
	}
	if !r.refresh.reserved() {
		t.Fatal("the confirmation holds no reservation")
	}
	for name, leave := range map[string][]tcell.Key{
		"Esc": {tcell.KeyEscape}, "default Enter": {tcell.KeyEnter}, "arrows back to Cancel": {tcell.KeyDown, tcell.KeyDown, tcell.KeyUp, tcell.KeyEnter},
		"Enter on the folder": {tcell.KeyUp, tcell.KeyUp, tcell.KeyEnter, tcell.KeyEscape},
	} {
		r.press(leave...)
		r.awaitDetails("Pause", "", "active")
		r.awaitReleased(name, r.project)
		if _, err := os.Lstat(pauseFilePath(r.result.Home) + ".lock"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: the pause lock file exists (%v), want no lock taken", name, err)
		}
		r.wantScans(name, 0)
		r.pressUninstall()
		r.awaitReview()
	}
	r.press(tcell.KeyEscape, tcell.KeyEscape)
	r.awaitRow(active)

	if got := r.review(shadowed); got[1] != "Scope: global" || got[2] != "Folder: "+r.global+"/deploy" {
		t.Fatalf("the global confirmation = %q, want the global folder", got)
	}
	r.onLoop(func() { r.screen.SetSize(40, 30) })
	r.await("the whole folder on a narrow screen", func(frame string) bool {
		joined := strings.Join(boxRows(frame, "confirm uninstall"), "")
		return strings.Contains(joined, "Name: deployScope: globalFolder: "+r.global+"/deployThis permanently")
	})
	r.onLoop(func() { r.screen.SetSize(30, 30) })
	tall := r.awaitReview()
	r.onLoop(func() { r.screen.SetSize(30, 5) })
	shown, seen := tall, []string{}
	for !slices.Contains(seen, tall[0]) {
		r.await("the next rows on a short screen", func(frame string) bool {
			rows := boxRows(frame, "confirm uninstall")
			if slices.Equal(rows, shown) {
				return false
			}
			shown = rows
			return true
		})
		seen = append(seen, shown...)
		r.press(tcell.KeyUp)
	}
	for _, row := range tall[:len(tall)-1] {
		if !slices.Contains(seen, row) {
			t.Fatalf("moving up on a short screen never showed %q of %q", row, tall)
		}
	}
	r.onLoop(func() { r.screen.SetSize(200, 30) })
	r.press(tcell.KeyEscape)
	r.awaitDetails("Pause", "", "shadowed")
	r.closeDetails()

	r.onLoop(func() {
		if got := r.app.InputText(); got != "a draft" {
			t.Errorf("the draft became %q", got)
		}
	})
	r.wantScans("cancelling", 0)
	r.assertPauseFile("cancelling", "")
	if got := r.userFiles(); !reflect.DeepEqual(got, files) {
		t.Fatalf("cancelling changed the files from %v to %v", files, got)
	}

	r.open()
	r.review(active)
	r.confirmUninstall()
	r.awaitListResult("(project) - deleted")
	r.wantGone("the escaped folder", filepath.Join(r.project, "deploy"))
	if got, want := r.userFiles(), without(files, filepath.Join(r.project, "deploy")); !reflect.DeepEqual(got, want) {
		t.Fatalf("the uninstall left %v, want %v", got, want)
	}
}

func TestStartTUISkillUninstallPicker_ClosingReleasesTheReview(t *testing.T) {
	const row = "deploy (global) - active"
	for name, end := range map[string]func(r *refreshRun){
		"with the confirmation open": func(r *refreshRun) { r.onLoop(r.app.BeginShutdown) },
		"before the deletion starts": func(r *refreshRun) {
			shown := func(frame string) {
				if strings.Contains(frame, "deleting…") {
					r.app.BeginShutdown()
				}
			}
			r.screen.shown.Store(&shown)
			r.confirmUninstall()
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := startRefresh(t, putGlobalDeploy(t))
			files := r.userFiles()
			r.open()
			r.review(row)
			end(r)
			r.awaitReleased(name, r.global)
			r.wantScans(name, 0)
			if got := r.userFiles(); !reflect.DeepEqual(got, files) {
				t.Fatalf("the files changed from %v to %v", files, got)
			}
		})
	}
}

func TestStartTUISkillUninstallPicker_RefusedWhileOtherWorkRuns(t *testing.T) {
	const row, prefix = "deploy (global) - active", "Uninstall deploy (global) - "
	for _, name := range []string{"turn", "tool", "child", "compaction", "operation"} {
		t.Run(name, func(t *testing.T) {
			r := startRefresh(t, putGlobalDeploy(t))
			files := r.userFiles()
			h, rounds, input, want := newHold(t), loadingRounds("deploy"), "begin", "not available while a turn is running"
			block := func(i int) {
				round := rounds[i]
				rounds[i] = func(req provider.Request) []byte {
					h.wait()
					return round(req)
				}
			}
			finish := func() { h.release(); r.turns.Wait() }
			r.open()
			switch name {
			case "turn":
				block(0)
			case "tool":
				r.toolHold.Store(h)
			case "child":
				block(2)
			case "compaction":
				block(0)
				input, want = "/compact", "not available while compaction is running"
				finish = func() {
					h.release()
					r.await("the end of compaction", func(string) bool { return !r.refresh.compact.held() })
				}
			case "operation":
				op := r.mustBegin(false)
				input, want = "", "skills are already being updated"
				finish = func() { op.abandon() }
			}
			r.script(rounds...)
			if input != "" {
				if ok, notice := r.submit(input); !ok {
					t.Fatalf("%s was rejected: %s", input, notice)
				}
				<-h.entered
			}
			r.choose(row)
			r.pressUninstall()
			r.awaitDetails("Pause", prefix+want, "active")
			finish()
			r.wantScans("while it runs", 0)
			if got := r.userFiles(); !reflect.DeepEqual(got, files) {
				t.Fatalf("a refused uninstall changed the files from %v to %v", files, got)
			}
			r.pressUninstall()
			r.awaitReview()
			r.confirmUninstall()
			r.awaitListResult("(global) - deleted")
			r.wantScans("afterwards", 1)
		})
	}
}

func TestStartTUISkillUninstallPicker_DeletesOnceAndOnlyTheReviewedFolder(t *testing.T) {
	const row, prefix, kept = "deploy (global) - active", "Uninstall deploy (global) - ", "skills are being updated; your input was kept"
	r := startRefresh(t, putGlobalDeploy(t))
	r.widen()
	folder := filepath.Join(r.global, "deploy")
	active := r.activeGlobalDeploy()

	r.open()
	r.review(row)
	if ok, notice := r.submit("hello"); ok || notice != kept {
		t.Fatalf("a turn during the confirmation: accepted = %v with %q, want %q", ok, notice, kept)
	}
	r.onLoop(func() { r.app.SeedInput("") })
	moved := folder + "-moved"
	if err := os.Rename(folder, moved); err != nil {
		t.Fatal(err)
	}
	putSkill(t, r.global, "deploy", "description: Global\n", "BODY-GLOBAL $ARGUMENTS")
	files := r.userFiles()
	r.confirmUninstall()
	r.awaitDetails("Pause", prefix+"not deleted: "+folder+" was replaced by something else", "active")
	r.closeDetails()
	r.wantScans("a swapped folder", 0)
	if got := r.userFiles(); !reflect.DeepEqual(got, files) {
		t.Fatalf("a swapped folder: the files changed from %v to %v", files, got)
	}
	dropSkills(t, moved)

	if err := errors.Join(os.Rename(folder, moved), os.Symlink(moved, folder)); err != nil {
		t.Fatal(err)
	}
	r.open()
	r.choose(row)
	r.pressUninstall()
	r.awaitDetails("Pause", prefix+"not deleted: open "+folder+": it is a link, and codemeld does not follow links to uninstall a skill", "active")
	r.awaitReleased("a linked folder", r.global)
	r.closeDetails()
	r.wantScans("a linked folder", 0)
	if err := errors.Join(os.Remove(folder), os.Rename(moved, folder)); err != nil {
		t.Fatal(err)
	}

	files = r.userFiles()
	r.open()
	r.review(row)
	release, _, err := locks.Acquire(pauseFilePath(r.result.Home)+".lock", time.Second)
	if err != nil {
		t.Fatalf("hold the lock: %v", err)
	}
	r.confirmUninstall()
	r.awaitDetails("Pause", prefix+"not deleted: another codemeld process is changing the skill pause file; try again", "active")
	release()
	r.closeDetails()
	r.assertSurfaces("after a held lock", active)
	r.wantScans("a held lock", 0)
	if got := r.userFiles(); !reflect.DeepEqual(got, files) {
		t.Fatalf("a held lock: the files changed from %v to %v", files, got)
	}

	r.widen()
	r.open()
	r.choose(row)
	h := newHold(t)
	r.scanHold.Store(h)
	r.pressUninstall()
	r.pressUninstall()
	r.awaitReview()
	r.confirmUninstall()
	<-h.entered
	r.awaitDetails("Pause", prefix+"deleting…", "active")
	putGlobalDeploy(t)(r)
	r.pressUninstall()
	r.awaitDetails("Pause", prefix+"skills are already being updated", "active")
	r.script(loadingRounds("deploy")...)
	if ok, notice := r.submit("hello"); ok || notice != kept || len(r.sent()) != 0 {
		t.Fatalf("a turn before the publication: accepted = %v with %q", ok, notice)
	}
	r.onLoop(func() { r.app.SeedInput("") })
	h.release()
	r.awaitDetails("Pause", prefix+"deleted", "active")
	r.closeDetails()
	r.wantScans("repeated keys", 1)
	if got := r.userFiles(); !reflect.DeepEqual(got, files) {
		t.Fatalf("the skill added after the deletion became %v, want %v", got, files)
	}

	r.open()
	r.choose(row)
	dropSkills(t, folder)
	if err := r.mustBegin(false).finish(true, nil); err != nil {
		t.Fatal(err)
	}
	r.wantScans("the rescan", 1)
	r.pressUninstall()
	r.awaitDetails("Pause", prefix+"this skill is no longer installed; nothing was changed", "not active")
	r.closeDetails()
	r.assertSurfaces("afterwards", r.noDeploy())
}

func TestStartTUISkillUninstallPicker_ALateResultLeavesNewerOnesAlone(t *testing.T) {
	r := startRefresh(t, func(r *refreshRun) {
		putGlobalDeploy(t)(r)
		putSkill(t, r.global, "notes", "description: Notes\n", "BODY-NOTES")
	})
	r.open()
	var finish func(string, bool)
	r.onLoop(func() {
		r.app.OfferSkillUninstall(func(s skills.Skill) (tui.SkillUninstall, error) {
			return tui.SkillUninstall{Name: s.Name, Layer: s.Layer, Folder: s.Folder, Confirm: func(done func(string, bool)) { finish = done }}, nil
		})
	})
	r.review("deploy (global) - active")
	r.confirmUninstall()
	r.awaitDetails("Pause", "Uninstall deploy (global) - deleting…", "active")
	r.press(tcell.KeyEscape)
	r.choose("notes (global) - active")
	r.press(tcell.KeyEnter)
	r.awaitDetails("Resume", "Pause notes (global) - saved", "paused")
	r.onLoop(func() { finish("too late", false) })
	r.awaitDetails("Resume", "Pause notes (global) - saved", "paused")
	r.press(tcell.KeyEscape)
	r.awaitRow("Pause notes (global) - saved")
}

func TestStartTUISkillUninstallPicker_RemovesOnlyTheChosenCopyAndItsPause(t *testing.T) {
	const elsewhere = `"/work/else":["deploy"]`
	putProjectDeploy := func(r *refreshRun) {
		putSkill(t, r.project, "deploy", "description: Project\n", "BODY-PROJECT $ARGUMENTS")
	}
	var here string
	state := func(global, projects string) string {
		return `{"global":[` + global + `],"projects":{` + projects + `}}`
	}
	r := startRefresh(t, func(r *refreshRun) {
		here = `"` + r.result.ProjectRoot + `":["deploy"]`
		putGlobalDeploy(t)(r)
		putProjectDeploy(r)
		writePauseFile(t, r.result.Home, state(`"deploy","other"`, elsewhere))
	})
	none := r.noDeploy()
	projectActive := r.deploySurfaces("Project", "BODY-PROJECT", "deploy (project) - active", "deploy (global) - shadowed, paused")
	r.assertSurfaces("at launch", projectActive)
	history := r.sent()[4].Messages[1:]
	for _, step := range []struct {
		name, row, scope string
		root             string
		before           func()
		state            string
		want             wantSurfaces
	}{
		{"edited project copy over a paused global", "deploy (project) - active", "project", r.project, nil,
			state(`"deploy","other"`, elsewhere), r.deploySurfaces("", "", "deploy (global) - paused")},
		{"paused project copy over a global", "deploy (project) - paused", "project", r.project, func() {
			putProjectDeploy(r)
			writePauseFile(t, r.result.Home, state(`"other"`, here+","+elsewhere))
		}, state(`"other"`, elsewhere), r.activeGlobalDeploy()},
		{"shadowed paused global copy", "deploy (global) - shadowed, paused", "global", r.global, func() {
			putProjectDeploy(r)
			writePauseFile(t, r.result.Home, state(`"deploy","other"`, elsewhere))
		}, state(`"other"`, elsewhere), r.deploySurfaces("Project", "BODY-PROJECT", "deploy (project) - active")},
		{"last copy", "deploy (project) - active", "project", r.project, nil, state(`"other"`, elsewhere), none},
	} {
		if step.before != nil {
			step.before()
			r.rescan()
			r.wantScans(step.name+", rescan", 1)
		}
		folder := filepath.Join(step.root, "deploy")
		putExtras(t, folder)
		files := r.userFiles()
		records, saved := slices.Clone(r.result.Session.Records()), readSessionFile(t, r.result.Session.Path()).Records
		r.unlocked.Store(0)
		r.open()
		r.onLoop(func() { r.app.SeedInput("a draft") })
		r.review(step.row)
		r.confirmUninstall()
		rows := r.awaitListResult("(" + step.scope + ") - deleted")
		if slices.ContainsFunc(rows, func(row string) bool { return strings.HasPrefix(row, "deploy ("+step.scope+")") }) {
			t.Fatalf("%s: the list still shows the deleted copy: %q", step.name, rows)
		}
		r.closeSkills()
		r.onLoop(func() {
			if got := r.app.InputText(); got != "a draft" {
				t.Errorf("%s: the draft became %q", step.name, got)
			}
			r.app.SeedInput("")
		})
		r.wantScans(step.name, 1)
		if got := r.unlocked.Load(); got != 1 {
			t.Fatalf("%s: %d scans found the pause file unlocked, want 1", step.name, got)
		}
		r.wantGone(step.name, folder)
		if got, want := r.userFiles(), without(files, folder); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: the files are %v, want %v", step.name, got, want)
		}
		r.assertPauseFile(step.name, step.state)
		r.assertOnlySkillsCommandAdded(step.name+" in memory", records, r.result.Session.Records())
		r.assertOnlySkillsCommandAdded(step.name+" on disk", saved, readSessionFile(t, r.result.Session.Path()).Records)
		r.assertSurfaces(step.name, step.want)
		sent := r.sent()
		assertSkillSchema(t, step.name+", parent", sent[0], step.want.turn.tool)
		assertSkillSchema(t, step.name+", child", sent[2], step.want.turn.tool)
		if got := sent[0].Messages[1:]; len(got) <= len(history) || !reflect.DeepEqual(got[:len(history)], history) {
			t.Fatalf("%s: the next request rewrote the conversation sent before", step.name)
		}
		history = sent[4].Messages[1:]
	}
}

func TestStartTUISkillUninstallPicker_ReportsWhatFailedAndWhatIsOnDisk(t *testing.T) {
	const row, prefix, paused = "deploy (global) - active", "Uninstall deploy (global) - ", `{"global":["deploy"],"projects":{}}`
	r := startRefresh(t, putGlobalDeploy(t))
	folder, state := filepath.Join(r.global, "deploy"), pauseFilePath(r.result.Home)
	active := r.activeGlobalDeploy()
	files := r.userFiles()
	var sent []provider.Request
	assert := func(when string, want wantSurfaces) {
		t.Helper()
		r.assertSurfaces(when, want)
		sent = append(sent, r.sent()...)
	}
	start := func(row string) {
		t.Helper()
		r.widen()
		r.open()
		r.review(row)
		r.confirmUninstall()
	}
	repair := func(when string) {
		t.Helper()
		putGlobalDeploy(t)(r)
		dropSkills(t, state)
		r.rescan()
		r.wantScans(when+" repaired", 1)
		assert(when+" repaired", active)
	}
	none := r.noDeploy()

	restore := fsutil.SetRenameNoReplaceAtForTest(func(int, string, int, string) error { return errors.New("ZZ-DISK [red]full[-]\x1b[31m") })
	t.Cleanup(restore)
	start(row)
	r.awaitDetails("Pause", prefix+"not deleted: rename "+folder+`/SKILL.md SKILL.md.uninstalling: ZZ-DISK [red]full[-]\x1B[31m`, "active")
	restore()
	r.closeDetails()
	r.wantScans("a failure before any change", 0)
	if got := r.userFiles(); !reflect.DeepEqual(got, files) {
		t.Fatalf("a failure before any change left %v, want %v", got, files)
	}
	assert("a failure before any change", active)

	writePauseFile(t, r.result.Home, paused)
	r.rescan()
	r.wantScans("the pause", 1)
	restoreSync := fsutil.SetSyncFileForTest(func(*os.File) error { return errors.New("ZZ-DISK full") })
	t.Cleanup(restoreSync)
	start("deploy (global) - paused")
	r.await("the failed cleanup", func(frame string) bool {
		rows := boxRows(frame, "skills")
		return len(rows) > 2 && strings.HasPrefix(rows[2], prefix+"deleted, but its pause could not be removed and applies again if the skill is reinstalled: ") &&
			strings.HasSuffix(rows[2], "ZZ-DISK full")
	})
	restoreSync()
	r.closeSkills()
	r.wantScans("a failed cleanup", 1)
	r.wantGone("a failed cleanup", folder)
	r.assertPauseFile("a failed cleanup", paused)
	assert("a failed cleanup", none)
	putGlobalDeploy(t)(r)
	r.rescan()
	r.wantScans("a reinstall", 1)
	assert("a reinstall", r.deploySurfaces("", "", "deploy (global) - paused"))
	repair("a failed cleanup")

	if err := os.Chmod(r.global, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(r.global, 0o755) })
	if os.Geteuid() != 0 {
		start(row)
		r.awaitListResult("(global) - partly done, and deleted files cannot be restored: remove " + folder +
			": permission denied; delete the folder by hand: " + folder)
		r.closeSkills()
		r.wantScans("a folder that is emptied but stays", 1)
		if entries, err := os.ReadDir(folder); err != nil || len(entries) != 0 {
			t.Fatalf("the folder holds %v (%v), want it empty", entries, err)
		}
		assert("a folder that is emptied but stays", none)
	}
	if err := os.Chmod(r.global, 0o755); err != nil {
		t.Fatal(err)
	}
	repair("a folder that is emptied but stays")

	r.widen()
	r.open()
	r.review(row)
	const corrupt = `{"global":["ZZ-SECRET"],"projects":{}}`
	writePauseFile(t, r.result.Home, corrupt)
	r.confirmUninstall()
	r.awaitDetails("Pause", prefix+"not deleted; skills are not active: "+pauseFatal, "not active")
	r.press(tcell.KeyEscape)
	r.awaitRow("No skills are active: " + pauseFatal)
	r.closeSkills()
	r.wantScans("a corrupt pause file", 0)
	if data, err := os.ReadFile(state); err != nil || string(data) != corrupt {
		t.Fatalf("the corrupt pause file became %q (%v)", data, err)
	}
	if got := r.userFiles(); !reflect.DeepEqual(got, files) {
		t.Fatalf("a corrupt pause file: the files are %v, want %v", got, files)
	}
	assert("a corrupt pause file", r.disabledDeploy(pauseFatal, "deploy (global)"))
	repair("a corrupt pause file")

	const clash = `the skill commands could not be built: registry: duplicate canonical name "help"`
	alter := func(set *skills.Set) {
		set.Loaded = append(set.Loaded, skills.Skill{Name: "help", Description: "ZZ-CLASH", Layer: skills.Global, Body: "BODY-CLASH"})
	}
	r.alter.Store(&alter)
	start(row)
	r.awaitListResult("(global) - deleted; the change was saved, but skills are not active: " + clash)
	r.closeSkills()
	r.wantScans("a failed activation", 1)
	r.wantGone("a failed activation", folder)
	disabled := none
	disabled.manager = slices.Insert(slices.Clone(none.manager), 2, "No skills are active: "+clash)
	assert("a failed activation", disabled)
	repair("a failed activation")

	var transcript string
	r.onLoop(func() { transcript = r.app.TranscriptText() })
	assertNoPauseText(t, r.result, sent, transcript)
	requests, err := json.Marshal(sent)
	if err != nil {
		t.Fatal(err)
	}
	session, err := os.ReadFile(r.result.Session.Path())
	if err != nil {
		t.Fatal(err)
	}
	for where, text := range map[string]string{"model requests": string(requests), "session": string(session), "transcript": transcript} {
		for _, private := range []string{"ZZ-", "Uninstall deploy", "SKILL.md.uninstalling", "deleted", "partly done", "skills are not active", "duplicate canonical name"} {
			if strings.Contains(text, private) {
				t.Errorf("the %s holds %q from the skills manager", where, private)
			}
		}
	}
}

func TestStartTUISkillUninstallPicker_ShowsAndFinishesAnUnfinishedUninstall(t *testing.T) {
	const unfinished, global = "deploy (project) - Uninstall not finished", "deploy (global) - active"
	var here string
	r := startRefresh(t, func(r *refreshRun) {
		here = `"` + r.result.ProjectRoot + `":["deploy"]`
		putGlobalDeploy(t)(r)
		putSkill(t, r.project, "deploy", "description: Project\n", "BODY-PROJECT $ARGUMENTS")
		writePauseFile(t, r.result.Home, `{"global":[],"projects":{`+here+`}}`)
	})
	folder := filepath.Join(r.project, "deploy")
	unblock := blockDeletion(t, folder)
	details := []string{"Name: deploy", "Scope: project", "Status: Uninstall not finished", "File: " + folder + "/SKILL.md.uninstalling"}
	r.widen()
	r.open()
	r.review("deploy (project) - paused")
	r.confirmUninstall()
	partial := "Uninstall deploy (project) - partly done, and deleted files cannot be restored: remove " + folder +
		"/b/kept: permission denied; use Uninstall again to finish"
	r.awaitDetailsKeys("u: Uninstall", append([]string{partial}, details...)...)
	if frame := r.screen.latest(); strings.Contains(frame, "Resume") || strings.Contains(frame, "Pause") {
		t.Fatalf("the details offer more than Uninstall:\n%s", frame)
	}
	r.press(tcell.KeyEnter)
	r.closeDetails()
	r.wantScans("a partial deletion", 1)
	r.wantGone("a partial deletion", filepath.Join(folder, "a.txt"))
	r.wantGone("a partial deletion", filepath.Join(folder, "SKILL.md"))
	r.assertPauseFile("a partial deletion", `{"global":[],"projects":{`+here+`}}`)

	withGlobal := func(run *refreshRun) wantSurfaces {
		want := run.activeGlobalDeploy()
		want.manager = append(want.manager[:5:5], unfinished, global)
		return want
	}
	r.assertSurfaces("a partial deletion", withGlobal(r))
	r.pick(global, "Pause", "Resume", "paused")
	r.assertSurfaces("a paused global", r.deploySurfaces("", "", unfinished, "deploy (global) - paused"))
	r.pick("deploy (global) - paused", "Resume", "Pause", "active")
	r.app.Stop()

	again := startRefresh(t, func(next *refreshRun) {
		next.result.Home, next.global, next.settings = r.result.Home, r.global, r.settings
		next.result.ProjectRoot, next.result.LaunchDir, next.project = r.result.ProjectRoot, r.result.LaunchDir, r.project
	})
	again.assertSurfaces("after a restart", withGlobal(again))
	unblock()
	again.widen()
	again.open()
	again.choose(unfinished)
	again.awaitDetailsKeys("u: Uninstall", details...)
	again.pressUninstall()
	again.awaitReview()
	again.confirmUninstall()
	again.awaitListResult("(project) - deleted")
	again.closeSkills()
	again.wantScans("finishing it", 1)
	again.wantGone("finishing it", folder)
	again.assertPauseFile("finishing it", `{"global":[],"projects":{}}`)
	again.assertSurfaces("finishing it", again.activeGlobalDeploy())

	h := newHold(t)
	again.scanHold.Store(h)
	again.open()
	again.pressRescan()
	<-h.entered
	again.choose(global)
	marker := filepath.Join(again.global, "deploy", "SKILL.md")
	if err := os.Rename(marker, marker+".uninstalling"); err != nil {
		t.Fatal(err)
	}
	h.release()
	again.awaitDetailsKeys("u: Uninstall", "Name: deploy", "Scope: global", "Status: Uninstall not finished", "File: "+marker+".uninstalling")
}

func TestStartTUISkillUninstallPicker_SaysWhenThePauseRemovalMayNotSurvivePowerLoss(t *testing.T) {
	const unconfirmed = "the skill's pause was removed, but codemeld could not confirm it was written to the disk. It may come back if the computer loses power."
	r := startRefresh(t, func(r *refreshRun) {
		putGlobalDeploy(t)(r)
		writePauseFile(t, r.result.Home, `{"global":["deploy"],"projects":{}}`)
	})
	r.widen()
	state, err := os.Stat(filepath.Dir(pauseFilePath(r.result.Home)))
	if err != nil {
		t.Fatal(err)
	}
	r.open()
	r.review("deploy (global) - paused")
	restore := fsutil.SetSyncDirForTest(func(dir *os.File) error {
		if info, err := dir.Stat(); err != nil || os.SameFile(info, state) {
			return errors.Join(err, errors.New("disk failure"))
		}
		return dir.Sync()
	})
	t.Cleanup(restore)
	r.confirmUninstall()
	r.awaitListResult("(global) - deleted; " + unconfirmed)
	restore()
	r.closeSkills()
	r.wantScans("the uninstall", 1)
	r.wantGone("the uninstall", filepath.Join(r.global, "deploy"))
	r.assertPauseFile("the uninstall", `{"global":[],"projects":{}}`)
}

const uninstallFinishing = "codemeld: finishing the skill uninstall before exiting; press Ctrl+C to stop it\n"

func holdRemoval(t *testing.T) *hold {
	t.Helper()
	h, remove := newHold(t), removeSkill
	swapVar(t, &removeSkill, func(review *skills.UninstallReview) (bool, bool, error, error) {
		h.wait()
		return remove(review)
	})
	return h
}

func startHostileUninstall(t *testing.T, seed func(folder string)) (r *refreshRun, quoted string) {
	t.Helper()
	r = startRefresh(t, func(r *refreshRun) {
		root := filepath.Join(t.TempDir(), "pro\x1b[31m\nx")
		r.result.ProjectRoot, r.result.LaunchDir = root, root
		r.project = filepath.Join(root, ".codemeld", "skills")
		putSkill(t, r.project, "deploy", "description: Project\n", "BODY-PROJECT $ARGUMENTS")
		seed(filepath.Join(r.project, "deploy"))
	})
	r.open()
	r.review("deploy (project) - active")
	r.confirmUninstall()
	return r, `"` + strings.NewReplacer("\x1b", `\x1b`, "\n", `\n`).Replace(r.project) + `/deploy"`
}

func TestStartTUIQuit_WaitsForAConfirmedUninstall(t *testing.T) {
	for _, limit := range []time.Duration{skillQuitLimit, 3 * time.Millisecond} {
		for _, name := range []string{"/exit", "SIGTERM"} {
			t.Run(name+" with a limit of "+limit.String(), func(t *testing.T) {
				swapVar(t, &skillQuitLimit, limit)
				h := holdRemoval(t)
				r := startRefresh(t, func(r *refreshRun) {
					putGlobalDeploy(t)(r)
					writePauseFile(t, r.result.Home, `{"global":["deploy","other"],"projects":{}}`)
				})
				t.Cleanup(h.release)
				var folder error
				var saved string
				r.onExit = func() {
					_, folder = os.Lstat(filepath.Join(r.global, "deploy"))
					saved = r.savedPauses()
				}
				r.open()
				r.review("deploy (global) - paused")
				r.confirmUninstall()
				<-h.entered

				want := exitState{0, uninstallFinishing + r.hint(), ""}
				if name == "SIGTERM" {
					want = exitState{143, "", uninstallFinishing}
					r.handler <- syscall.SIGTERM
				} else {
					r.submitExit()
				}
				r.awaitQuitWait()
				var second bytes.Buffer
				waited := make(chan struct{})
				go func() { defer close(waited); r.refresh.quit(&second) }()
				r.wantNoExit()
				select {
				case <-waited:
					t.Fatal("a second exit path did not wait for the first")
				default:
				}
				h.release()
				r.wantExit(want)
				if !errors.Is(folder, os.ErrNotExist) || saved != `{"global":["other"],"projects":{}}` {
					t.Fatalf("at exit the skill folder gave %v and the pause file held %s", folder, saved)
				}
				<-waited
				if second.Len() != 0 {
					t.Fatalf("a second exit path printed %q", second.String())
				}
			})
		}
	}
}

func TestStartTUIQuit_ReportsAPartialUninstall(t *testing.T) {
	for _, during := range []bool{true, false} {
		name := "failing while codemeld waits"
		if !during {
			name = "failing between the shutdown and the wait"
		}
		t.Run(name, func(t *testing.T) {
			h := holdRemoval(t)
			r, quoted := startHostileUninstall(t, func(folder string) { blockDeletion(t, folder) })
			t.Cleanup(h.release)
			<-h.entered
			partial := "codemeld: the skill uninstall did not finish; part of " + quoted + " remains\n"
			if during {
				r.submitExit()
				r.awaitQuitWait()
				h.release()
				r.wantExit(exitState{0, uninstallFinishing + partial + r.hint(), ""})
			} else {
				r.onLoop(r.app.BeginShutdown)
				h.release()
				r.awaitReleased("the uninstall", r.project)
				var out bytes.Buffer
				r.refresh.quit(&out)
				if out.String() != partial {
					t.Fatalf("quitting printed %q, want %q", out.String(), partial)
				}
			}
			r.wantGone("a partial deletion", filepath.Join(r.project, "deploy", "a.txt"))
		})
	}
}

func TestStartTUIQuit_SaysNothingAboutAPartialUninstallAlreadyShown(t *testing.T) {
	r := startRefresh(t, func(r *refreshRun) {
		putGlobalDeploy(t)(r)
		blockDeletion(t, filepath.Join(r.global, "deploy"))
	})
	r.open()
	r.review("deploy (global) - active")
	r.confirmUninstall()
	r.await("the partial result", func(frame string) bool { return strings.Contains(frame, "partly done") })
	r.submitExit()
	r.wantExit(exitState{0, r.hint(), ""})
}

func TestStartTUIQuit_ASignalStopsTheWaitForAnUninstall(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second syscall.Signal
	}{
		{"SIGINT after /exit", 0, syscall.SIGINT},
		{"SIGTERM after /exit", 0, syscall.SIGTERM},
		{"SIGINT after SIGTERM", syscall.SIGTERM, syscall.SIGINT},
		{"SIGHUP after /exit", 0, syscall.SIGHUP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := holdRemoval(t)
			r, quoted := startHostileUninstall(t, func(string) {})
			t.Cleanup(h.release)
			<-h.entered
			stopped := "codemeld: the skill uninstall was stopped; part of " + quoted + " may remain; if it is still listed in /skills, uninstall it again\n"
			want := exitState{0, uninstallFinishing + stopped + r.hint(), ""}
			if tc.first != 0 {
				want = exitState{143, "", uninstallFinishing + stopped}
				r.handler <- tc.first
			} else {
				r.submitExit()
			}
			sigs := r.awaitQuitWait()
			sigs <- tc.second
			if tc.second == syscall.SIGHUP {
				want.stdout = uninstallFinishing + r.hint()
				for limit := time.Now().Add(5 * time.Second); len(sigs) > 0; time.Sleep(time.Millisecond) {
					if time.Now().After(limit) {
						t.Fatal("the wait never took SIGHUP")
					}
				}
				r.wantNoExit()
				h.release()
			}
			r.wantExit(want)
		})
	}
}

func TestStartTUIQuit_AnOpenUninstallReviewDeletesNothingAfterQuitting(t *testing.T) {
	r := startRefresh(t, putGlobalDeploy(t))
	files := r.userFiles()
	r.open()
	r.review("deploy (global) - active")
	var out bytes.Buffer
	r.refresh.quit(&out)
	if out.Len() != 0 {
		t.Fatalf("quitting with the review open printed %q", out.String())
	}
	r.confirmUninstall()
	r.awaitDetails("Pause", "Uninstall deploy (global) -", "active")
	if got := r.userFiles(); !reflect.DeepEqual(got, files) {
		t.Fatalf("an uninstall confirmed after quitting changed the files from %v to %v", files, got)
	}
}
