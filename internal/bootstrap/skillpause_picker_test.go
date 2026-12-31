package bootstrap

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/locks"
	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/skills"
	"codemeld.dev/codemeld/internal/tui"
)

const pauseFatal = "the skill pause file could not be read or is not valid; no skills are loaded until it is fixed or removed"

func (r *refreshRun) choose(row string) {
	r.t.Helper()
	rows := r.awaitRow(row)
	r.press(tcell.KeyHome)
	for range slices.Index(rows, row) {
		r.press(tcell.KeyDown)
	}
	r.press(tcell.KeyEnter)
	r.await("the details of "+row, func(frame string) bool { return boxRows(frame, "skill") != nil })
}

func (r *refreshRun) awaitDetails(action, result, status string) {
	r.t.Helper()
	r.await("details offering "+action+" with "+result+" and status "+status, func(frame string) bool {
		rows := boxRows(frame, "skill")
		if len(rows) == 0 || !strings.Contains(frame, " skill - Enter: "+action+" ") {
			return false
		}
		if result != "" {
			if rows[0] != result {
				return false
			}
			rows = rows[1:]
		}
		return strings.HasPrefix(rows[0], "Name: ") && rows[2] == "Status: "+status
	})
}

func (r *refreshRun) closeDetails() {
	r.t.Helper()
	r.press(tcell.KeyEscape)
	r.awaitRow("Global: " + r.global)
	r.closeSkills()
}

func (r *refreshRun) pick(row, action, next, status string) {
	r.t.Helper()
	name, _, _ := strings.Cut(row, " - ")
	records, saved := r.result.Session.Records(), readSessionFile(r.t, r.result.Session.Path()).Records
	r.unlocked.Store(0)
	r.open()
	r.onLoop(func() { r.app.SeedInput("a draft") })
	r.choose(row)
	r.press(tcell.KeyEnter)
	r.awaitDetails(next, action+" "+name+" - saved", status)
	r.press(tcell.KeyEscape)
	r.awaitRow(name + " - " + status)
	r.awaitRow(action + " " + name + " - saved")
	r.closeSkills()
	var draft string
	r.onLoop(func() { draft = r.app.InputText(); r.app.SeedInput("") })
	if draft != "a draft" {
		r.t.Fatalf("%s %s: the draft became %q", action, name, draft)
	}
	r.wantScans(action+" "+name, 1)
	if got := r.unlocked.Load(); got != 1 {
		r.t.Fatalf("%s %s: %d scans found the pause file unlocked, want 1", action, name, got)
	}
	r.assertOnlySkillsCommandAdded(action+" "+name+" in memory", records, r.result.Session.Records())
	r.assertOnlySkillsCommandAdded(action+" "+name+" on disk", saved, readSessionFile(r.t, r.result.Session.Path()).Records)
}

func (r *refreshRun) assertOnlySkillsCommandAdded(when string, before, after []sessions.Record) {
	r.t.Helper()
	if len(before) == 0 || len(after) != len(before)+1 || !reflect.DeepEqual(after[:len(before)], before) {
		r.t.Fatalf("%s: %d session records became %d, want the earlier ones unchanged and one more", when, len(before), len(after))
	}
	if got, ok := after[len(before)].(sessions.Event); !ok || got.Kind != events.KindSlashCommand {
		r.t.Fatalf("%s: the new session record is %+v, want the /skills command", when, after[len(before)])
	}
}

func assertSkillSchema(t *testing.T, when string, req provider.Request, offered bool) {
	t.Helper()
	const schema = `{"type":"object","properties":{"name":{"type":"string"},"file":{"type":"string"}},"required":["name"],"additionalProperties":false}`
	var got, want []any
	for _, tool := range req.Tools {
		if tool.Name != "skill" {
			continue
		}
		data, err := json.Marshal(tool.Parameters)
		var parameters map[string]any
		if err := errors.Join(err, json.Unmarshal(data, &parameters)); err != nil {
			t.Fatalf("%s: read the skill schema: %v", when, err)
		}
		properties, _ := parameters["properties"].(map[string]any)
		for _, property := range properties {
			if fields, ok := property.(map[string]any); ok {
				delete(fields, "description")
			}
		}
		got = append(got, parameters)
	}
	if offered {
		var parameters any
		if err := json.Unmarshal([]byte(schema), &parameters); err != nil {
			t.Fatal(err)
		}
		want = []any{parameters}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: skill schemas = %v, want %v", when, got, want)
	}
}

func (r *refreshRun) assertPauseFile(when, want string) {
	r.t.Helper()
	data, err := os.ReadFile(pauseFilePath(r.result.Home))
	if want == "" {
		if !errors.Is(err, fs.ErrNotExist) {
			r.t.Fatalf("%s: the pause file holds %q (%v), want none", when, data, err)
		}
		return
	}
	var got, expected any
	if err := errors.Join(err, json.Unmarshal(data, &got), json.Unmarshal([]byte(want), &expected)); err != nil {
		r.t.Fatalf("%s: read the pause file: %v", when, err)
	}
	if !reflect.DeepEqual(got, expected) {
		r.t.Fatalf("%s: the pause file holds %s, want %s", when, data, want)
	}
}

func (r *refreshRun) userFiles() map[string]string {
	r.t.Helper()
	files := map[string]string{}
	add := func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		files[path] = string(data)
		return err
	}
	for _, root := range []string{r.global, r.project, r.settings} {
		if err := filepath.WalkDir(root, add); err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.t.Fatalf("read %s: %v", root, err)
		}
	}
	return files
}

func (r *refreshRun) deploySurfaces(description, body string, rows ...string) wantSurfaces {
	want := wantSurfaces{
		manager: append([]string{"Global: " + r.global, "Project: " + r.project, "Install from folder", "Install from GitHub", "Rescan skills"}, rows...),
		tab:     "/dep", settings: []string{"(no global skills)"}, turn: turnSkills{loaded: noSkillTool},
	}
	if body != "" {
		want.tab, want.sent = "/deploy ", body+" to prod"
		want.turn = turnSkills{lines: []string{"- deploy: " + description}, tool: true, loaded: body}
	}
	return want
}

func (r *refreshRun) disabledDeploy(why, row string) wantSurfaces {
	want := r.deploySurfaces("", "")
	want.manager = []string{"Global: " + r.global, "Project: " + r.project, "No skills are active: " + why, "Install from folder", "Install from GitHub", "Rescan skills", row}
	return want
}

func (r *refreshRun) activeGlobalDeploy() wantSurfaces {
	want := r.deploySurfaces("Global", "BODY-GLOBAL", "deploy (global) - active")
	want.settings = []string{"deploy   main model"}
	return want
}

func putGlobalDeploy(t *testing.T) func(r *refreshRun) {
	return func(r *refreshRun) {
		putSkill(t, r.global, "deploy", "description: Global\n", "BODY-GLOBAL $ARGUMENTS")
	}
}

func TestStartTUISkillPausePicker_ChangesOnlyTheSelectedCopy(t *testing.T) {
	const elsewhere = `"/work/else":["deploy"]`
	r := startRefresh(t, func(r *refreshRun) {
		putGlobalDeploy(t)(r)
		putSkill(t, r.project, "deploy", "description: Project\n", "BODY-PROJECT $ARGUMENTS")
		writePauseFile(t, r.result.Home, `{"global":["other"],"projects":{`+elsewhere+`}}`)
	})
	here := `"` + r.result.ProjectRoot + `":["deploy"]`
	state := func(global, projects string) string {
		return `{"global":[` + global + `],"projects":{` + projects + `}}`
	}
	files := r.userFiles()
	r.assertSurfaces("at launch", r.deploySurfaces("Project", "BODY-PROJECT", "deploy (project) - active", "deploy (global) - shadowed"))
	history := r.sent()[4].Messages[1:]
	for _, step := range []struct {
		row, action, next, status string
		state                     string
		want                      wantSurfaces
	}{
		{"deploy (project) - active", "Pause", "Resume", "paused", state(`"other"`, here+","+elsewhere),
			r.deploySurfaces("", "", "deploy (project) - paused", "deploy (global) - shadowed")},
		{"deploy (global) - shadowed", "Pause", "Resume", "shadowed, paused", state(`"deploy","other"`, here+","+elsewhere),
			r.deploySurfaces("", "", "deploy (project) - paused", "deploy (global) - shadowed, paused")},
		{"deploy (global) - shadowed, paused", "Resume", "Pause", "shadowed", state(`"other"`, here+","+elsewhere),
			r.deploySurfaces("", "", "deploy (project) - paused", "deploy (global) - shadowed")},
		{"deploy (project) - paused", "Resume", "Pause", "active", state(`"other"`, elsewhere),
			r.deploySurfaces("Project", "BODY-PROJECT", "deploy (project) - active", "deploy (global) - shadowed")},
		{"deploy (global) - shadowed", "Pause", "Resume", "shadowed, paused", state(`"deploy","other"`, elsewhere),
			r.deploySurfaces("Project", "BODY-PROJECT", "deploy (project) - active", "deploy (global) - shadowed, paused")},
		{"deploy (project) - active", "Pause", "Resume", "paused", state(`"deploy","other"`, here+","+elsewhere),
			r.deploySurfaces("", "", "deploy (project) - paused", "deploy (global) - shadowed, paused")},
	} {
		when := step.action + " " + step.row
		r.pick(step.row, step.action, step.next, step.status)
		r.assertPauseFile(when, step.state)
		r.assertSurfaces(when, step.want)
		sent := r.sent()
		assertSkillSchema(t, when+", parent", sent[0], step.want.turn.tool)
		assertSkillSchema(t, when+", child", sent[2], step.want.turn.tool)
		if got := sent[0].Messages[1:]; len(got) <= len(history) || !reflect.DeepEqual(got[:len(history)], history) {
			t.Fatalf("%s: the next request rewrote the conversation sent before", when)
		}
		history = sent[4].Messages[1:]
		if got := r.userFiles(); !reflect.DeepEqual(got, files) {
			t.Fatalf("%s: skill or settings files changed from %v to %v", when, files, got)
		}
	}
	r.app.Stop()

	restart := func(project string) *refreshRun {
		return startRefresh(t, func(next *refreshRun) {
			next.result.Home, next.global, next.settings = r.result.Home, r.global, r.settings
			next.result.ProjectRoot, next.result.LaunchDir = project, project
			next.project = filepath.Join(project, ".codemeld", "skills")
		})
	}
	again := restart(r.result.ProjectRoot)
	again.assertSurfaces("after a restart", again.deploySurfaces("", "", "deploy (project) - paused", "deploy (global) - shadowed, paused"))
	again.app.Stop()

	other := t.TempDir()
	putSkill(t, filepath.Join(other, ".codemeld", "skills"), "deploy", "description: Other\n", "BODY-OTHER $ARGUMENTS")
	elsewhereRun := restart(other)
	elsewhereRun.assertSurfaces("another project", elsewhereRun.deploySurfaces("Other", "BODY-OTHER", "deploy (project) - active", "deploy (global) - shadowed, paused"))
}

func TestStartTUISkillPausePicker_ScansOnlyAfterAChange(t *testing.T) {
	r := startRefresh(t, putGlobalDeploy(t))
	active := r.activeGlobalDeploy()
	const row, prefix = "deploy (global) - active", "Pause deploy (global) - "
	unchanged := func(when, state string) {
		t.Helper()
		r.wantScans(when, 0)
		r.assertPauseFile(when, state)
		r.assertSurfaces(when, active)
	}

	r.open()
	r.onLoop(func() { r.app.SeedInput("a draft") })
	r.choose(row)
	r.awaitDetails("Pause", "", "active")
	r.closeDetails()
	r.onLoop(func() {
		if got := r.app.InputText(); got != "a draft" {
			t.Errorf("Esc left the draft as %q", got)
		}
		r.app.SeedInput("")
	})
	unchanged("Esc", "")

	lock := pauseFilePath(r.result.Home) + ".lock"
	release, _, err := locks.Acquire(lock, time.Second)
	if err != nil {
		t.Fatalf("hold the lock: %v", err)
	}
	r.open()
	r.choose(row)
	r.press(tcell.KeyEnter)
	r.awaitDetails("Pause", prefix+"not saved: another codemeld process is changing the skill pause file; try again", "active")
	release()
	r.closeDetails()
	unchanged("held lock", "")

	restore := fsutil.SetSyncFileForTest(func(*os.File) error { return errors.New("ZZ-DISK [red]full[-]\x1b[31m\nnow") })
	r.open()
	r.choose(row)
	r.press(tcell.KeyEnter)
	frame := r.await("the failed save", func(frame string) bool {
		rows := boxRows(frame, "skill")
		return len(rows) > 0 && strings.HasPrefix(rows[0], prefix+"not saved: save the skill pause file: ")
	})
	restore()
	if got := boxRows(frame, "skill")[0]; !strings.HasSuffix(got, `ZZ-DISK [red]full[-]\x1B[31m\x0Anow`) {
		t.Fatalf("the failed save shows %q, want its text literally", got)
	}
	r.press(tcell.KeyEscape)
	r.await("the failed save in the list", func(frame string) bool {
		return slices.ContainsFunc(boxRows(frame, "skills"), func(row string) bool { return strings.HasSuffix(row, `[red]full[-]\x1B[31m\x0Anow`) })
	})
	r.closeSkills()
	unchanged("failed write", "")

	const paused = `{"global":["deploy"],"projects":{}}`
	writePauseFile(t, r.result.Home, paused)
	r.open()
	r.choose(row)
	r.press(tcell.KeyEnter)
	r.awaitDetails("Pause", prefix+"already saved; use Rescan skills to update the list", "active")
	r.closeDetails()
	unchanged("already paused by another session", paused)
	writePauseFile(t, r.result.Home, `{"global":[],"projects":{}}`)

	installed := r.result.Skills.Installed[0]
	for name, edit := range map[string]func(*skills.Skill){
		"folder": func(s *skills.Skill) { s.Folder += "-old" },
		"scope":  func(s *skills.Skill) { s.Layer = skills.Project },
		"name":   func(s *skills.Skill) { s.Name = "deplo" },
	} {
		stale := installed
		edit(&stale)
		var err error
		r.onLoop(func() { err = r.refresh.setPaused(stale, true, func(error) {}) })
		if got := errorText(err); got != "this skill is no longer installed; nothing was changed" || r.refresh.reserved() {
			t.Fatalf("a selection with another %s = %q, want it refused", name, got)
		}
	}

	h := newHold(t)
	r.scanHold.Store(h)
	r.open()
	r.pressRescan()
	<-h.entered
	r.choose(row)
	r.press(tcell.KeyEnter)
	r.awaitDetails("Pause", prefix+"skills are already being updated", "active")
	dropSkills(t, r.global)
	h.release()
	r.await("the publication", func(string) bool { return !r.refresh.reserved() })
	r.wantScans("the rescan", 1)
	r.press(tcell.KeyEnter)
	r.awaitDetails("Pause", prefix+"this skill is no longer installed; nothing was changed", "not active")
	r.closeDetails()
	r.wantScans("a stale row", 0)
	r.assertPauseFile("a stale row", `{"global":[],"projects":{}}`)

	putGlobalDeploy(t)(r)
	r.rescan()
	r.wantScans("the restored skill", 1)
	dropSkills(t, r.global)
	r.open()
	r.choose(row)
	r.press(tcell.KeyEnter)
	r.awaitDetails("Pause", prefix+"saved; this skill is no longer installed", "not active")
	r.closeDetails()
	r.wantScans("a skill removed since the scan", 1)
	r.assertPauseFile("a skill removed since the scan", paused)
}

func TestStartTUISkillPausePicker_SaysWhenASaveMayNotSurvivePowerLoss(t *testing.T) {
	const unconfirmed = ", but codemeld could not confirm it was written to the disk. It may be lost if the computer loses power."
	r := startRefresh(t, putGlobalDeploy(t))
	state, err := os.Stat(filepath.Dir(pauseFilePath(r.result.Home)))
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		row, action, outcome, next, status, state string
		want                                      wantSurfaces
	}{
		{"deploy (global) - active", "Pause", "paused", "Resume", "paused", `{"global":["deploy"],"projects":{}}`,
			r.deploySurfaces("", "", "deploy (global) - paused")},
		{"deploy (global) - paused", "Resume", "resumed", "Pause", "active", `{"global":[],"projects":{}}`, r.activeGlobalDeploy()},
	} {
		r.open()
		r.choose(step.row)
		restore := fsutil.SetSyncDirForTest(func(dir *os.File) error {
			if info, err := dir.Stat(); err != nil || os.SameFile(info, state) {
				return errors.Join(err, errors.New("disk failure"))
			}
			return dir.Sync()
		})
		t.Cleanup(restore)
		r.press(tcell.KeyEnter)
		r.awaitDetails(step.next, step.action+" deploy (global) - "+step.outcome+unconfirmed, step.status)
		restore()
		r.closeDetails()
		r.wantScans(step.action, 1)
		r.assertPauseFile(step.action, step.state)
		r.assertSurfaces(step.action, step.want)
	}
}

func TestStartTUISkillPausePicker_OpenDetailsFollowARescan(t *testing.T) {
	r := startRefresh(t, putGlobalDeploy(t))
	h := newHold(t)
	r.scanHold.Store(h)
	r.open()
	r.pressRescan()
	<-h.entered
	r.choose("deploy (global) - active")
	r.awaitDetails("Pause", "", "active")
	writePauseFile(t, r.result.Home, `{"global":["deploy"],"projects":{}}`)
	h.release()
	r.awaitDetails("Resume", "", "paused")
	r.wantScans("the rescan", 1)
	r.await("the end of the rescan", func(string) bool { return !r.refresh.reserved() })
	r.press(tcell.KeyEnter)
	r.awaitDetails("Pause", "Resume deploy (global) - saved", "active")
	r.closeDetails()
	r.wantScans("the resume", 1)
	r.assertPauseFile("the resume", `{"global":[],"projects":{}}`)
	r.assertSurfaces("the resume", r.activeGlobalDeploy())
}

func TestStartTUISkillPausePicker_RefusedWhileOtherWorkRuns(t *testing.T) {
	const row, prefix = "deploy (global) - active", "Pause deploy (global) - "
	for _, name := range []string{"turn", "tool", "child", "compaction", "operation"} {
		t.Run(name, func(t *testing.T) {
			r := startRefresh(t, putGlobalDeploy(t))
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
				finish = func() {
					if err := op.finish(false, nil); err != nil {
						t.Fatalf("finish: %v", err)
					}
				}
			}
			r.script(rounds...)
			if input != "" {
				if ok, notice := r.submit(input); !ok {
					t.Fatalf("%s was rejected: %s", input, notice)
				}
				<-h.entered
			}
			r.choose(row)
			r.press(tcell.KeyEnter)
			r.awaitDetails("Pause", prefix+want, "active")
			r.wantScans("while it runs", 0)
			r.assertPauseFile("while it runs", "")
			finish()
			if input == "begin" {
				seen := turnSkills{lines: []string{"- deploy: Global"}, tool: true, loaded: "BODY-GLOBAL"}
				if parent, child := observedSkills(t, r.sent()); !reflect.DeepEqual(parent, seen) || !reflect.DeepEqual(child, seen) {
					t.Fatalf("the running turn saw %+v and child %+v, want %+v", parent, child, seen)
				}
			}
			r.press(tcell.KeyEnter)
			r.awaitDetails("Resume", prefix+"saved", "paused")
			r.wantScans("afterwards", 1)
			r.closeDetails()
			r.assertSurfaces("afterwards", r.deploySurfaces("", "", "deploy (global) - paused"))
		})
	}
}

func TestStartTUISkillPausePicker_NothingStartsUntilItIsPublished(t *testing.T) {
	const kept = "skills are being updated; your input was kept"
	child := tui.ChildModel{Provider: "openai", ID: "gpt-6", Effort: "xhigh"}
	for _, stage := range []string{"saving", "scanning"} {
		for name, submit := range map[string]func(r *refreshRun) bool{
			"turn":  func(r *refreshRun) bool { return r.app.SubmitInput("hello") },
			"child": func(r *refreshRun) bool { return r.app.SubmitLiteralChild("hello", child, "") },
		} {
			t.Run(stage+"/"+name, func(t *testing.T) {
				r := startRefresh(t, putGlobalDeploy(t))
				try := func() (accepted bool) {
					r.onLoop(func() { accepted = submit(r) })
					return accepted
				}
				h := newHold(t)
				r.open()
				r.choose("deploy (global) - active")
				if stage == "scanning" {
					r.scanHold.Store(h)
				} else {
					t.Cleanup(fsutil.SetSyncFileForTest(func(f *os.File) error {
						if strings.Contains(f.Name(), "skills-paused") {
							h.wait()
						}
						return f.Sync()
					}))
				}
				r.press(tcell.KeyEnter)
				<-h.entered
				r.awaitDetails("Pause", "Pause deploy (global) - saving…", "active")
				r.press(tcell.KeyEnter)
				r.awaitDetails("Pause", "Pause deploy (global) - skills are already being updated", "active")
				r.press(tcell.KeyEscape)
				r.pressRescan()
				r.awaitRow("Rescan skills - skills are already being updated")
				r.closeSkills()

				r.script(loadingRounds("deploy")...)
				if try() {
					t.Fatal("a turn started before the change was published")
				}
				var notice string
				r.onLoop(func() { notice = r.app.NoticeText() })
				if ok, compact := r.submit("/compact"); ok || compact != kept || notice != kept || len(r.sent()) != 0 {
					t.Fatalf("notices = %q and %q after %d provider rounds, want %q twice and none", notice, compact, len(r.sent()), kept)
				}

				started := make(chan bool)
				go func() {
					for range 100000 {
						if try() {
							started <- true
							return
						}
					}
					started <- false
				}()
				h.release()
				if !<-started {
					t.Fatal("no turn started after the publication")
				}
				r.turns.Wait()
				want := turnSkills{loaded: noSkillTool}
				if parent, child := observedSkills(t, r.sent()); !reflect.DeepEqual(parent, want) || !reflect.DeepEqual(child, want) {
					t.Fatalf("parent saw %+v and child %+v, want no skills", parent, child)
				}
				r.wantScans("the pause", 1)
				if got, want := r.managerRows(), r.deploySurfaces("", "", "deploy (global) - paused").manager; !slices.Equal(got, want) {
					t.Fatalf("a list opened later = %q, want %q without the earlier result", got, want)
				}
			})
		}
	}
}

func TestStartTUISkillPausePicker_KeepsTheRulesOfOtherSkills(t *testing.T) {
	r := startRefresh(t, func(r *refreshRun) {
		seedReviewModel(t, r.settings, reviewSkillSHA256)
		writeSkillBody(t, r.global, "review", reviewSkillBody)
		for _, name := range []string{"help", "new", "7zip"} {
			putSkill(t, r.global, name, "description: About "+name+"\n", "BODY-NAMED")
		}
		putSkill(t, r.project, "manual", "description: By hand\ndisable-model-invocation: true\n", "BODY-MANUAL do $ARGUMENTS now")
	})
	files := r.userFiles()
	tab := func(typed, want string) {
		t.Helper()
		var got string
		r.onLoop(func() { got, _ = r.app.PressTab(typed) })
		if got != want {
			t.Fatalf("Tab completed %s to %q, want %q", typed, got, want)
		}
	}
	unknown := func(input, command string) {
		t.Helper()
		if ok, notice := r.submit(input); ok || !strings.HasPrefix(notice, "unknown command: "+command) {
			t.Fatalf("%s accepted = %v with notice %q, want an unknown command", input, ok, notice)
		}
	}
	lookups := func(name string) (replies []string) {
		t.Helper()
		reqs := r.turn("look", callTool("skill", `{"name":"`+name+`"}`), callTool("skill", `{"name":"`+name+`","file":"extra.txt"}`),
			callTool("skill", `{"name":"`+name+`","file":"SKILL.md"}`), finalReply("done"))
		for _, req := range reqs[1:] {
			replies = append(replies, lastToolText(req))
		}
		return replies
	}
	hidden := func(name string) {
		t.Helper()
		for _, reply := range lookups(name) {
			if !strings.HasPrefix(reply, `no skill named "`+name+`"`) {
				t.Fatalf("a paused %s returned %q beside active skills", name, reply)
			}
		}
	}
	prompt := func(want ...string) {
		t.Helper()
		if got := promptSkillLines(r.turn("hello", finalReply("ok"))[0].Messages[0].Content); !slices.Equal(got, want) {
			t.Fatalf("prompt lists %q, want %q", got, want)
		}
	}
	manual := func() {
		t.Helper()
		if got := lastUserContent(r.turn("/manual the  thing", finalReply("ok"))[0]); got != "BODY-MANUAL do the thing now" {
			t.Fatalf("/manual sent %q, want its expanded body", got)
		}
		if got := lookups("manual"); !strings.HasPrefix(got[0], `automatic loading of skill "manual" is disabled`) || got[1] != "FILE-manual" || !strings.Contains(got[2], "BODY-MANUAL") {
			t.Fatalf("manual lookups = %q, want file reads only", got)
		}
	}

	besideOthers := func(when, loaded string, lines ...string) {
		t.Helper()
		reqs := r.turn("look around", loadingRounds("review")...)
		assertSkillSchema(t, when+", parent", reqs[0], true)
		assertSkillSchema(t, when+", child", reqs[2], true)
		parent, child := observedSkills(t, reqs)
		if !slices.Equal(parent.lines, lines) || !strings.HasPrefix(parent.loaded, loaded) || !reflect.DeepEqual(child, parent) {
			t.Fatalf("%s: parent saw %+v and child %+v, want lines %q and a reply starting %q", when, parent, child, lines, loaded)
		}
	}
	besideOthers("before any pause", "Skill folder: ", "- 7zip: About 7zip", "- review: Skill review")

	r.pick("review (global) - active", "Pause", "Resume", "paused")
	besideOthers("review paused", `no skill named "review"`, "- 7zip: About 7zip")
	if got, want := r.settingsRows(), []string{"7zip   main model", "review   openai/gpt-6 at xhigh (skill not installed)"}; !slices.Equal(got, want) {
		t.Fatalf("child model settings = %q, want %q", got, want)
	}
	tab("/rev", "/rev")
	unknown("/review", "/review")
	hidden("review")
	prompt("- 7zip: About 7zip")
	manual()

	r.pick("review (global) - paused", "Resume", "Pause", "active")
	besideOthers("review resumed", "Skill folder: ", "- 7zip: About 7zip", "- review: Skill review")
	if got, want := r.settingsRows(), []string{"7zip   main model", "review   openai/gpt-6 at xhigh"}; !slices.Equal(got, want) {
		t.Fatalf("child model settings = %q, want %q", got, want)
	}
	r.turn("/review", delegatingTurnRounds()...)
	const plain = "openai/gpt-5.5/high chosen=false"
	assertChildStarts(t, r.result.Session, plain, plain, plain, "openai/gpt-6/xhigh chosen=true")

	r.pick("manual (project) - active", "Pause", "Resume", "paused")
	tab("/man", "/man")
	unknown("/manual now", "/manual")
	hidden("manual")
	r.pick("7zip (global) - active", "Pause", "Resume", "paused")
	hidden("7zip")
	prompt("- review: Skill review")
	r.pick("7zip (global) - paused", "Resume", "Pause", "active")
	r.pick("manual (project) - paused", "Resume", "Pause", "active")
	tab("/man", "/manual ")
	tab("/7", "/7")
	prompt("- 7zip: About 7zip", "- review: Skill review")
	manual()
	if got, want := r.managerRows(), []string{
		"Global: " + r.global, "Project: " + r.project, "Install from folder", "Install from GitHub", "Rescan skills",
		"7zip (global) - active", "manual (project) - active", "review (global) - active", "Not loaded",
		"  " + r.global + "/help", "    /help is a built-in command; rename the skill folder and its name",
		"  " + r.global + "/new", "    /new is a built-in command; rename the skill folder and its name",
	}; !slices.Equal(got, want) {
		t.Fatalf("manager =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := r.userFiles(); !reflect.DeepEqual(got, files) {
		t.Fatalf("skill or settings files changed from %v to %v", files, got)
	}

	h := newHold(t)
	r.scanHold.Store(h)
	r.open()
	r.choose("7zip (global) - active")
	r.press(tcell.KeyEnter)
	<-h.entered
	r.press(tcell.KeyEscape)
	r.choose("manual (project) - active")
	h.release()
	waitTitleBackgroundDone(t)
	r.onLoop(func() {})
	r.awaitDetails("Pause", "", "active")
	if got := boxRows(r.screen.latest(), "skill")[0]; got != "Name: manual" {
		t.Fatalf("the open details show %q after another skill was paused, want them left alone", got)
	}
	r.press(tcell.KeyEscape)
	r.awaitRow("Pause 7zip (global) - saved")
}

func TestStartTUISkillPausePicker_FatalErrorsDisableEveryRouteUntilRescanned(t *testing.T) {
	const prefix = "Pause deploy (global) - "
	r := startRefresh(t, putGlobalDeploy(t))
	active := r.activeGlobalDeploy()
	state := pauseFilePath(r.result.Home)
	var sent []provider.Request
	assert := func(when string, want wantSurfaces) {
		t.Helper()
		r.assertSurfaces(when, want)
		sent = append(sent, r.sent()...)
	}
	assert("at launch", active)

	for _, fault := range []struct {
		name    string
		breakIt func()
	}{
		{"invalid", func() { writePauseFile(t, r.result.Home, `{"global":["ZZ-SECRET"],"projects":{}}`) }},
		{"unreadable", func() {
			if err := errors.Join(os.RemoveAll(state), os.Mkdir(state, 0o755)); err != nil {
				t.Fatalf("replace the pause file with a folder: %v", err)
			}
		}},
	} {
		fault.breakIt()
		before, _ := os.ReadFile(state)
		r.open()
		r.choose("deploy (global) - active")
		r.press(tcell.KeyEnter)
		r.awaitDetails("Pause", prefix+"skills are not active: "+pauseFatal, "not active")
		r.press(tcell.KeyEscape)
		r.awaitRow("No skills are active: " + pauseFatal)
		r.closeSkills()
		r.wantScans(fault.name, 0)
		if after, _ := os.ReadFile(state); string(after) != string(before) {
			t.Fatalf("%s: the pause file changed from %q to %q", fault.name, before, after)
		}
		assert(fault.name, r.disabledDeploy(pauseFatal, "deploy (global)"))

		if err := os.RemoveAll(state); err != nil {
			t.Fatalf("remove the pause file: %v", err)
		}
		r.rescan()
		r.wantScans(fault.name+" repaired", 1)
		assert(fault.name+" repaired", active)
	}

	const clash = `the skill commands could not be built: registry: duplicate canonical name "help"`
	alter := func(set *skills.Set) {
		set.Loaded = append(set.Loaded, skills.Skill{Name: "help", Description: "ZZ-CLASH", Layer: skills.Global, Body: "BODY-CLASH"})
	}
	r.alter.Store(&alter)
	r.open()
	r.choose("deploy (global) - active")
	r.press(tcell.KeyEnter)
	r.awaitDetails("Resume", prefix+"the change was saved, but skills are not active: "+clash, "paused")
	r.closeDetails()
	r.wantScans("a failed activation", 1)
	r.assertPauseFile("a failed activation", `{"global":["deploy"],"projects":{}}`)
	assert("a failed activation", r.disabledDeploy(clash, "deploy (global) - paused"))
	r.open()
	r.choose("deploy (global) - paused")
	r.press(tcell.KeyEnter)
	r.awaitDetails("Pause", "Resume deploy (global) - saved", "active")
	r.press(tcell.KeyEscape)
	r.awaitRow("Resume deploy (global) - saved")
	r.pressRescan()
	r.await("a rescan that clears the earlier result", func(frame string) bool {
		rows := boxRows(frame, "skills")
		return slices.Contains(rows, "Rescan skills - list updated") && !slices.Contains(rows, "Resume deploy (global) - saved")
	})
	r.closeSkills()
	assert("recovered", active)

	var transcript string
	r.onLoop(func() { transcript = r.app.TranscriptText() })
	assertNoPauseText(t, r.result, sent, transcript)
	requests, err := json.Marshal(sent)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	session, err := os.ReadFile(r.result.Session.Path())
	if err != nil {
		t.Fatalf("read session: %v", err)
	}
	for where, text := range map[string]string{"model requests": string(requests), "session": string(session), "transcript": transcript} {
		for _, private := range []string{"ZZ-", "Pause deploy", "Resume deploy", "skills are not active", " - saved", "duplicate canonical name"} {
			if strings.Contains(text, private) {
				t.Errorf("the %s holds %q from the skills manager", where, private)
			}
		}
	}
}
