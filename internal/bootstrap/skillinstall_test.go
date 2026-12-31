//go:build linux

package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/locks"
	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/skills"
)

const (
	installBox      = "install from folder"
	chooseBox       = "install - Space: select"
	confirmBox      = "confirm install"
	resultsBox      = "install results"
	installPrefix   = "codemeld-skill-install-"
	untrustedNotice = "Instructions and bundled scripts are untrusted."
)

type installRun struct {
	*refreshRun
	temp, source string
}

func startInstall(t *testing.T, seed func(r *refreshRun)) *installRun {
	t.Helper()
	i := &installRun{temp: t.TempDir()}
	t.Setenv("TMPDIR", i.temp)
	i.refreshRun = startRefresh(t, seed)
	i.source = filepath.Join(i.result.Home, "s")
	i.setWidth(200)
	return i
}

func (i *installRun) put(name, header, body string) map[string]string {
	i.t.Helper()
	putSkill(i.t, i.source, name, header, body)
	nested := filepath.Join(i.source, name, "scripts", "deep")
	if err := errors.Join(os.MkdirAll(nested, 0o755), os.WriteFile(filepath.Join(nested, "run.sh"), []byte("RUN-"+name+"\x00\xff"), 0o755)); err != nil {
		i.t.Fatal(err)
	}
	return map[string]string{
		"SKILL.md": "---\n" + header + "---\n" + body, "extra.txt": "FILE-" + name, "scripts/deep/run.sh": "RUN-" + name + "\x00\xff",
	}
}

func under(folder string, files map[string]string) map[string]string {
	placed := map[string]string{}
	for name, data := range files {
		placed[filepath.Join(folder, name)] = data
	}
	return placed
}

func (i *installRun) typeText(text string) {
	for _, c := range text {
		i.screen.InjectKey(tcell.KeyRune, c, tcell.ModNone)
	}
}

func (i *installRun) setWidth(width int) {
	i.t.Helper()
	i.onLoop(func() { i.screen.SetSize(width, 26) })
}

func (i *installRun) paste(text string) {
	if text == "" {
		return
	}
	post := func(event tcell.Event) {
		for i.screen.PostEvent(event) != nil {
			time.Sleep(time.Millisecond)
		}
	}
	post(tcell.NewEventPaste(true))
	i.typeText(text)
	post(tcell.NewEventPaste(false))
}

func (i *installRun) box(title string, rows ...string) []string {
	i.t.Helper()
	return boxRows(i.await("the "+title+" box with\n"+strings.Join(rows, "\n"), func(frame string) bool {
		got := boxRows(frame, title)
		return got != nil && !slices.ContainsFunc(rows, func(row string) bool { return !slices.Contains(got, row) })
	}), title)
}

func (i *installRun) pressRow(title, row string, key func()) {
	i.t.Helper()
	at := slices.Index(i.box(title, row), row)
	i.press(tcell.KeyHome)
	for range at {
		i.press(tcell.KeyDown)
	}
	key()
}

func (i *installRun) openPath() {
	i.t.Helper()
	if boxRows(i.screen.latest(), "skills") == nil {
		i.awaitReleased("the earlier operation", "/nothing")
		i.open()
	}
	i.pressRow("skills", "Install from folder", func() { i.press(tcell.KeyEnter) })
	i.box(installBox)
}

func (i *installRun) read(input string) {
	i.t.Helper()
	i.openPath()
	i.paste(input)
	i.press(tcell.KeyEnter)
}

func (i *installRun) toggle(names ...string) {
	i.t.Helper()
	for _, name := range names {
		i.pressRow(chooseBox, "[ ] "+name+" ("+name+")", func() { i.typeText(" ") })
		i.box(chooseBox, "[x] "+name+" ("+name+")")
	}
}

func (i *installRun) reviewInstall(scope skills.Layer, names ...string) {
	i.t.Helper()
	i.read("~/s")
	i.box(chooseBox, "Source: "+i.source, "Scope: project - "+i.project)
	if scope == skills.Global {
		i.typeText("s")
		i.box(chooseBox, "Scope: global - "+i.global)
	}
	i.toggle(names...)
	i.press(tcell.KeyEnter)
	want := []string{"Scope: " + string(scope)}
	for _, name := range names {
		want = append(want, "Install to: "+filepath.Join(i.root(scope), name))
	}
	includes := "Includes 1 executable file."
	if len(names) > 1 {
		includes = fmt.Sprintf("Includes %d executable files.", len(names))
	}
	i.awaitBox(confirmBox, append(want, includes, untrustedNotice, "Cancel", "Install")...)
}

func (i *installRun) root(scope skills.Layer) string {
	if scope == skills.Global {
		return i.global
	}
	return i.project
}

func (i *installRun) confirmInstall() []string {
	i.t.Helper()
	i.press(tcell.KeyDown, tcell.KeyEnter)
	return i.results()
}

func (i *installRun) results() []string {
	i.t.Helper()
	return boxRows(i.await("the results", func(frame string) bool {
		rows := boxRows(frame, resultsBox)
		return rows != nil && !slices.Equal(rows, []string{"installing…"})
	}), resultsBox)
}

func (i *installRun) leaveResults() {
	i.t.Helper()
	i.press(tcell.KeyEscape)
	i.box("skills")
	i.closeSkills()
}

func (i *installRun) install(scope skills.Layer, names ...string) {
	i.t.Helper()
	i.reviewInstall(scope, names...)
	rows := i.confirmInstall()
	for _, name := range names {
		if want := "installed: " + name + " - " + filepath.Join(i.root(scope), name); !slices.Contains(rows, want) {
			i.t.Fatalf("installing %q reported %q, want %q", names, rows, want)
		}
	}
	i.leaveResults()
}

func (i *installRun) escapeAll() {
	i.t.Helper()
	i.press(tcell.KeyEscape, tcell.KeyEscape, tcell.KeyEscape)
	i.typeText("x")
	i.await("the key after the last Esc", func(frame string) bool { return strings.Contains(frame, "› x") })
	i.onLoop(func() { i.app.SeedInput("") })
}

func (i *installRun) leftovers() []string {
	i.t.Helper()
	var found []string
	for _, dir := range []string{i.temp, filepath.Dir(i.global), filepath.Dir(i.project)} {
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			i.t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), installPrefix) {
				found = append(found, filepath.Join(dir, entry.Name()))
			}
		}
	}
	return found
}

func (i *installRun) wantReleased(when string) {
	i.t.Helper()
	i.awaitReleased(when, i.global)
	i.wantCleaned(when)
}

func (i *installRun) wantCleaned(when string) {
	i.t.Helper()
	i.awaitClosed(when, i.global)
	i.awaitClosed(when, i.project)
	i.awaitClosed(when, filepath.Join(i.temp, installPrefix))
	if got := i.leftovers(); len(got) != 0 {
		i.t.Fatalf("%s left %q", when, got)
	}
}

func (i *installRun) wantUserFiles(when string, want ...map[string]string) {
	i.t.Helper()
	all := map[string]string{}
	for _, files := range want {
		maps.Copy(all, files)
	}
	if got := i.userFiles(); !reflect.DeepEqual(got, all) {
		i.t.Fatalf("%s: the files are %q, want %q", when, got, all)
	}
}

func onInstallRename(t *testing.T, hook func(name string, rename func() error) error) {
	t.Helper()
	t.Cleanup(fsutil.SetRenameNoReplaceAtForTest(func(from int, name string, to int, target string) error {
		return hook(target, func() error { return unix.Renameat2(from, name, to, target, unix.RENAME_NOREPLACE) })
	}))
}

func needsUser(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores folder permissions")
	}
}

func TestStartTUIInstallFromFolder(t *testing.T) {
	i := startInstall(t, func(r *refreshRun) {
		r.result.Config["agent_instructions"] = map[string]any{"max_file_bytes": 4096}
		putSkill(t, r.result.Home, "big", "description: Big\n", strings.Repeat("x", 4096))
	})
	home, project := i.result.Home, i.result.ProjectRoot
	deploy := i.put("deploy", "description: Project\n", "BODY-PROJECT $ARGUMENTS")
	i.put("notes", "description: Notes\n", "BODY-NOTES")
	if err := errors.Join(os.WriteFile(filepath.Join(project, "file"), nil, 0o644), os.Mkdir(filepath.Join(project, "empty"), 0o755)); err != nil {
		t.Fatal(err)
	}
	before := i.userFiles()

	for input, problem := range map[string]string{
		"":                                  "the folder path is empty",
		"/nowhere/[red]at-all":              "openat /nowhere/[red]at-all: no such file or directory",
		"$HOME/$(touch ran)":                "openat " + project + "/$HOME/$(touch ran): no such file or directory",
		"~/missing":                         "openat " + home + "/missing: no such file or directory",
		"file":                              "openat " + project + "/file: not a directory",
		"~someone/skills":                   "openat " + project + "/~someone/skills: no such file or directory",
		filepath.Join(project, "file", "x"): "openat " + project + "/file/x: not a directory",
	} {
		i.read(input)
		i.box(installBox, "Nothing was installed: "+problem)
		i.press(tcell.KeyEscape)
		i.box("skills", "Install - Nothing was installed: "+problem)
		i.closeSkills()
		i.wantReleased(input)
	}
	i.read("~/big")
	i.box(installBox, "Nothing was installed: "+home+"/big/SKILL.md is larger than 4096 bytes")
	i.press(tcell.KeyEscape)
	i.box("skills")
	i.closeSkills()
	dropSkills(t, filepath.Join(home, "big"))
	for input, source := range map[string]string{
		i.source: i.source, "empty": project + "/empty", "./empty/../empty/": project + "/empty", "~": home,
	} {
		i.read(input)
		rows := i.box(chooseBox, "Source: "+source, "Scope: project - "+i.project)
		if empty := slices.Contains(rows, "No skills found."); empty != (source != i.source && source != home) {
			t.Fatalf("%s listed\n%s", input, strings.Join(rows, "\n"))
		}
		i.press(tcell.KeyEscape)
		i.box(installBox, "Folder: "+input)
		i.press(tcell.KeyEscape)
		i.box("skills")
		i.closeSkills()
		i.wantReleased(input)
	}
	i.wantScans("nothing was installed", 0)
	i.wantUserFiles("nothing was installed", before)
	if _, err := os.Lstat(filepath.Dir(i.project)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a cancelled install made %s (%v)", filepath.Dir(i.project), err)
	}

	i.assertSurfaces("at launch", i.noDeploy())
	history := i.sent()[4].Messages[1:]
	records := slices.Clone(i.result.Session.Records())
	i.open()
	i.onLoop(func() { i.app.SeedInput("a draft") })
	i.reviewInstall(skills.Project, "deploy")
	dest := filepath.Join(i.project, "deploy")
	want := []string{"installed: deploy - " + dest, "skipped: notes - " + filepath.Join(i.project, "notes") + " - not selected"}
	if got := i.confirmInstall(); !slices.Equal(got, want) {
		t.Fatalf("the results = %q, want %q", got, want)
	}
	i.leaveResults()
	i.onLoop(func() {
		if got := i.app.InputText(); got != "a draft" {
			t.Errorf("the draft became %q", got)
		}
		i.app.SeedInput("")
	})
	i.wantReleased("the install")
	i.wantScans("the install", 1)
	i.wantUserFiles("the install", before, under(dest, deploy))
	i.assertOnlySkillsCommandAdded("the install", records, i.result.Session.Records())
	i.assertSurfaces("the first skill", i.deploySurfaces("Project", "BODY-PROJECT", "deploy (project) - active"))
	sent := i.sent()
	assertSkillSchema(t, "the first skill, parent", sent[0], true)
	assertSkillSchema(t, "the first skill, child", sent[2], true)
	if got := sent[0].Messages[1:]; len(got) <= len(history) || !reflect.DeepEqual(got[:len(history)], history) {
		t.Fatal("the next request rewrote the conversation sent before")
	}

	i.reviewInstall(skills.Global, "deploy", "notes")
	i.confirmInstall()
	i.leaveResults()
	i.wantScans("installing from a list with skills", 1)
	both := i.deploySurfaces("Project", "BODY-PROJECT", "deploy (project) - active", "deploy (global) - shadowed", "notes (global) - active")
	if got := i.managerRows(); !slices.Equal(got, both.manager) {
		t.Fatalf("the list = %q, want %q", got, both.manager)
	}
	var transcript string
	i.onLoop(func() { transcript = i.app.TranscriptText() })
	i.assertPrivate(append(sent, i.turn("done", finalReply("ok"))...), transcript)
}

func TestStartTUISkillInstall_ReportsAFolderItCannotRead(t *testing.T) {
	needsUser(t)
	i := startInstall(t, nil)
	locked := filepath.Join(i.result.Home, "locked")
	if err := os.Mkdir(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	problem := "Nothing was installed: openat " + locked + ": permission denied"
	i.read("~/locked")
	i.box(installBox, problem)
	i.press(tcell.KeyEscape)
	i.box("skills", "Install - "+problem)
	i.closeSkills()
	i.wantReleased("an unreadable folder")
	i.wantScans("an unreadable folder", 0)
}

func (i *installRun) assertPrivate(sent []provider.Request, transcript string) {
	i.t.Helper()
	requests, err := json.Marshal(sent)
	if err != nil {
		i.t.Fatal(err)
	}
	session, err := os.ReadFile(i.result.Session.Path())
	if err != nil {
		i.t.Fatal(err)
	}
	for where, text := range map[string]string{"model requests": string(requests), "session": string(session), "transcript": transcript} {
		for _, private := range []string{i.source, "Nothing was installed", "Install from folder", "not selected", "installed: ", untrustedNotice, "Cleanup failed", "ZZ-"} {
			if strings.Contains(text, private) {
				i.t.Errorf("the %s holds %q from the skills manager", where, private)
			}
		}
	}
}

func TestStartTUISkillInstall_RefusedWhileOtherWorkRuns(t *testing.T) {
	for _, name := range []string{"turn", "tool", "child", "compaction", "operation"} {
		t.Run(name, func(t *testing.T) {
			i := startInstall(t, putGlobalDeploy(t))
			i.put("notes", "description: Notes\n", "BODY-NOTES")
			files := i.userFiles()
			h, rounds, input, want := newHold(t), loadingRounds("deploy"), "begin", "not available while a turn is running"
			block := func(n int) {
				round := rounds[n]
				rounds[n] = func(req provider.Request) []byte {
					h.wait()
					return round(req)
				}
			}
			finish := func() { h.release(); i.turns.Wait() }
			switch name {
			case "turn":
				block(0)
			case "tool":
				i.toolHold.Store(h)
			case "child":
				block(2)
			case "compaction":
				block(0)
				input, want = "/compact", "not available while compaction is running"
				finish = func() {
					h.release()
					i.await("the end of compaction", func(string) bool { return !i.refresh.compact.held() })
				}
			}
			i.open()
			if name == "operation" {
				op := i.mustBegin(false)
				input, want = "", "skills are already being updated"
				finish = func() { op.abandon() }
			}
			i.script(rounds...)
			if input != "" {
				if ok, notice := i.submit(input); !ok {
					t.Fatalf("%s was rejected: %s", input, notice)
				}
				<-h.entered
			}
			i.read("~/s")
			i.box(installBox, "Folder: ~/s", want)
			if got := i.leftovers(); len(got) != 0 {
				t.Fatalf("a refused install staged %q", got)
			}
			finish()
			i.wantScans("while it runs", 0)
			i.wantUserFiles("while it runs", files)

			i.press(tcell.KeyEnter)
			i.toggle("notes")
			i.press(tcell.KeyEnter)
			i.box(confirmBox)
			i.confirmInstall()
			i.wantScans("afterwards", 1)
			i.wantReleased("afterwards")
		})
	}
}

func TestStartTUISkillInstall_CancellingChangesNothingAndTurnsWait(t *testing.T) {
	const kept = "skills are being updated; your input was kept"
	i := startInstall(t, putGlobalDeploy(t))
	i.put("alpha", "description: A\n", "BODY-ALPHA")
	i.put("beta", "description: B\n", "BODY-BETA")
	files := i.userFiles()
	refused := func(when string) {
		t.Helper()
		if ok, notice := i.submit("hello"); ok || notice != kept || len(i.sent()) != 0 {
			t.Fatalf("a turn %s: accepted = %v with %q", when, ok, notice)
		}
		i.onLoop(func() { i.app.SeedInput("") })
	}
	unchanged := func(when string) {
		t.Helper()
		i.wantReleased(when)
		i.wantScans(when, 0)
		i.wantUserFiles(when, files)
		if _, err := os.Lstat(pauseFilePath(i.result.Home) + ".lock"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: the pause lock file exists (%v), want no lock taken", when, err)
		}
	}

	i.reviewInstall(skills.Project, "alpha")
	refused("during the confirmation")
	i.press(tcell.KeyEnter)
	i.box("skills")
	i.closeSkills()
	unchanged("Enter on the default Cancel")

	i.reviewInstall(skills.Global, "alpha", "beta")
	i.press(tcell.KeyEscape)
	i.box(chooseBox, "[x] alpha (alpha)", "[x] beta (beta)")
	i.press(tcell.KeyEscape)
	i.box(installBox, "Folder: ~/s")
	unchanged("Esc out of the selection")
	i.press(tcell.KeyEnter)
	i.box(chooseBox, "[ ] alpha (alpha)", "[ ] beta (beta)")
	i.escapeAll()
	unchanged("Esc out of everything")

	for range 5 {
		i.read("~/s")
		i.press(tcell.KeyEnter, tcell.KeyEnter)
		i.escapeAll()
		i.wantReleased("Esc racing the read")
	}
	unchanged("Esc racing the read")

	i.reviewInstall(skills.Project, "alpha", "beta")
	h := newHold(t)
	i.scanHold.Store(h)
	i.press(tcell.KeyDown, tcell.KeyEnter, tcell.KeyEnter, tcell.KeyEnter)
	<-h.entered
	i.awaitBox(resultsBox, "installing…")
	refused("before the publication")
	h.release()
	i.results()
	i.leaveResults()
	i.wantReleased("repeated Enter")
	i.wantScans("repeated Enter", 1)
}

func TestSkillInstall_CancelledWorkIsCleanedUpByItsOwner(t *testing.T) {
	i := startInstall(t, nil)
	i.put("alpha", "description: A\n", "BODY-ALPHA")
	files := i.userFiles()
	install := &skillInstall{refresh: i.refresh}
	stage := func() (*skillOperation, *skills.Stage) {
		t.Helper()
		s, err := skills.StageFolder(context.Background(), i.result.Home, i.result.ProjectRoot, i.source, nil, 1<<16)
		if err != nil {
			t.Fatal(err)
		}
		op := i.mustBegin(false)
		op.cleanUpWith(s)
		return op, s
	}
	reviewOf := func(op *skillOperation, s *skills.Stage) *installReview {
		v := &installReview{install: install, op: op}
		for _, c := range s.Candidates {
			v.items = append(v.items, skills.PublishItem{Name: c.Name, StagedPath: c.StagedPath, Digest: c.Digest})
		}
		return v
	}

	reported := make(chan []string, 1)
	i.onLoop(func() {
		cancel, err := install.fromFolder(i.source, func(problems []string) { reported <- problems })
		if err != nil {
			t.Error(err)
			return
		}
		cancel()
	})
	if got := <-reported; len(got) != 0 {
		t.Fatalf("a cancelled read reported %q", got)
	}
	i.wantReleased("a read cancelled before it started")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if install.handOff(ctx, func() { t.Error("a cancelled read reached the review") }) {
		t.Fatal("a cancelled read was accepted")
	}
	accepted := 0
	if !install.handOff(context.Background(), func() { accepted++ }) || accepted != 1 {
		t.Fatalf("a finished read was accepted %d times", accepted)
	}

	v := reviewOf(stage())
	outcomes := make(chan []skills.PublishOutcome, 1)
	i.onLoop(func() {
		if _, err := v.targets(skills.Project); err != nil {
			t.Error(err)
			return
		}
		cancel := v.confirm([]string{"alpha"}, func(items []skills.PublishOutcome, problems []string) {
			if len(problems) != 0 {
				t.Errorf("a cancelled install reported %q", problems)
			}
			outcomes <- items
		})
		cancel()
	})
	want := []skills.PublishOutcome{{Name: "alpha", Destination: filepath.Join(i.project, "alpha"), Status: "skipped", Reason: "cancelled"}}
	if got := <-outcomes; !slices.Equal(got, want) {
		t.Fatalf("a cancelled install reported %+v, want %+v", got, want)
	}
	i.wantReleased("an install cancelled before a change")
	if _, err := v.targets(skills.Global); errorText(err) != "this install was already confirmed or cancelled" || v.take() {
		t.Fatalf("a finished review computed new destinations (%v) or was taken twice", err)
	}

	v = reviewOf(stage())
	var opened []*skills.Publication
	done := make(chan []string, 1)
	i.onLoop(func() {
		for _, scope := range []skills.Layer{skills.Project, skills.Global} {
			if _, err := v.targets(scope); err != nil {
				t.Error(err)
			}
			opened = append(opened, v.op.publication)
		}
		v.cancel(func(problems []string) { done <- problems })
	})
	if got := <-done; len(got) != 0 {
		t.Fatalf("a cancelled review reported %q", got)
	}
	for n, publication := range opened {
		if got := errorText(publication.Commit(context.Background(), []string{"alpha"}).Err); got != "this install was already confirmed or cancelled" {
			t.Fatalf("publication %d is still open: %q", n, got)
		}
	}
	i.wantReleased("a cancelled review")
	i.wantScans("cancelled work", 0)
	i.wantUserFiles("cancelled work", files)

	next := i.mustBegin(false)
	v.cancel(func([]string) {})
	waitTitleBackgroundDone(t)
	if !i.refresh.reserved() {
		t.Fatal("a stale cancel released the operation that followed it")
	}
	next.abandon()
}

func TestStartTUISkillInstall_ClosingReleasesTheReview(t *testing.T) {
	for name, end := range map[string]func(i *installRun){
		"with the selection open": func(i *installRun) {
			i.read("~/s")
			i.box(chooseBox)
			i.onLoop(i.app.BeginShutdown)
		},
		"before the read starts": func(i *installRun) {
			i.closeOn("reading…")
			i.read("~/s")
		},
		"before the install starts": func(i *installRun) {
			i.reviewInstall(skills.Project, "alpha")
			i.closeOn("installing…")
			i.press(tcell.KeyDown, tcell.KeyEnter)
		},
	} {
		t.Run(name, func(t *testing.T) {
			i := startInstall(t, nil)
			i.put("alpha", "description: A\n", "BODY-ALPHA")
			files := i.userFiles()
			end(i)
			<-i.app.Done()
			i.refresh.quit(io.Discard)
			i.wantCleaned(name)
			i.wantScans(name, 0)
			i.wantUserFiles(name, files)
		})
	}
}

func (i *installRun) closeOn(text string) {
	shown := func(frame string) {
		if strings.Contains(frame, text) {
			i.app.BeginShutdown()
		}
	}
	i.screen.shown.Store(&shown)
}

func TestStartTUISkillInstall_InstallsExactlyWhatWasReviewed(t *testing.T) {
	const pauses = `{"global":["beta","other"],"projects":{"/work/else":["alpha"]}}`
	for _, scope := range []skills.Layer{skills.Project, skills.Global} {
		t.Run(string(scope), func(t *testing.T) {
			i := startInstall(t, func(r *refreshRun) {
				putSkill(t, r.global, "kept", "description: Kept\n", "BODY-KEPT")
				putSkill(t, r.project, "kept", "description: Kept\n", "BODY-KEPT")
				writePauseFile(t, r.result.Home, pauses)
			})
			root := i.root(scope)
			dest := func(name string) string { return filepath.Join(root, name) }
			alpha := i.put("alpha", "description: A\n", "BODY-ALPHA")
			i.put("beta", "description: B\n", "BODY-BETA")
			delta := i.put("delta", "description: D\n", "BODY-DELTA")
			i.put("epsilon", "description: E\n", "BODY-EPSILON")
			i.put("help", "description: H\n", "BODY-HELP")
			i.put("kept", "description: New\n", "BODY-NEW")
			i.put("zeta", "description: Z\n", "BODY-ZETA")
			putSkill(t, filepath.Join(i.source, "zz"), "twin", "description: T\n", "BODY")
			putSkill(t, filepath.Join(i.source, "zzz"), "twin", "description: T\n", "BODY")
			before := i.userFiles()

			i.reviewInstall(scope, "alpha", "beta", "delta", "epsilon")
			if err := errors.Join(os.WriteFile(filepath.Join(i.source, "alpha", "SKILL.md"), []byte("changed"), 0o644), os.RemoveAll(filepath.Join(i.source, "delta"))); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("nowhere", dest("beta")); err != nil {
				t.Fatal(err)
			}
			onInstallRename(t, func(name string, rename func() error) error {
				if name == "epsilon" {
					return errors.New("ZZ-DISK [red]full\x1b[31m")
				}
				return rename()
			})
			want := []string{
				"installed: alpha - " + dest("alpha"), "skipped: beta - " + dest("beta") + " - destination exists", "installed: delta - " + dest("delta"),
				"failed: epsilon - " + dest("epsilon") + " - rename ", "skipped: help - help - /help is a built-in command; rename the skill folder and its name",
				"skipped: kept - " + dest("kept") + " - destination exists", "skipped: zeta - " + dest("zeta") + " - not selected",
				"skipped: twin - zz/twin - duplicate name", "skipped: twin - zzz/twin - duplicate name",
			}
			i.setWidth(560)
			got := i.confirmInstall()
			if len(got) != len(want) {
				t.Fatalf("the results = %q, want %q", got, want)
			}
			for n := range want {
				if got[n] != want[n] && (n != 3 || !strings.HasPrefix(got[n], want[n]) || !strings.HasSuffix(got[n], `ZZ-DISK [red]full\x1B[31m`)) {
					t.Fatalf("result %d = %q, want %q", n, got[n], want[n])
				}
			}
			i.leaveResults()
			i.wantReleased("the install")
			i.wantScans("the install", 1)
			if got := i.unlocked.Load(); got != 1 {
				t.Fatalf("%d scans found the pause file unlocked, want 1", got)
			}
			if target, err := os.Readlink(dest("beta")); err != nil || target != "nowhere" {
				t.Fatalf("the racing destination became %q (%v)", target, err)
			}
			if err := os.Remove(dest("beta")); err != nil {
				t.Fatal(err)
			}
			i.wantUserFiles("the install", before, under(dest("alpha"), alpha), under(dest("delta"), delta))
			i.assertPauseFile("the install", pauses)
		})
	}
}

func TestStartTUISkillInstall_BusyAndCancelledCommits(t *testing.T) {
	i := startInstall(t, putGlobalDeploy(t))
	i.setWidth(420)
	alpha := i.put("alpha", "description: A\n", "BODY-ALPHA")
	i.put("beta", "description: B\n", "BODY-BETA")
	before := i.userFiles()
	dest := func(name string) string { return filepath.Join(i.project, name) }

	i.reviewInstall(skills.Project, "alpha")
	release, _, err := locks.Acquire(pauseFilePath(i.result.Home)+".lock", time.Second)
	if err != nil {
		t.Fatalf("hold the lock: %v", err)
	}
	const busy = "another codemeld process is changing the skill pause file"
	want := []string{"Nothing was installed: " + busy + "; try again", "failed: alpha - " + dest("alpha") + " - " + busy, "skipped: beta - " + dest("beta") + " - not selected"}
	if got := i.confirmInstall(); !slices.Equal(got, want) {
		t.Fatalf("a held lock gave %q, want %q", got, want)
	}
	release()
	i.leaveResults()
	i.wantReleased("a held lock")
	i.wantScans("a held lock", 0)
	i.wantUserFiles("a held lock", before)

	i.reviewInstall(skills.Project, "alpha", "beta")
	h := newHold(t)
	onInstallRename(t, func(name string, rename func() error) error {
		if name == "alpha" {
			h.wait()
		}
		return rename()
	})
	i.press(tcell.KeyDown, tcell.KeyEnter)
	<-h.entered
	i.press(tcell.KeyEscape)
	i.awaitRow("Install - cancelling…")
	if !i.refresh.reserved() {
		t.Fatal("dismissing the install released it before it ended")
	}
	h.release()
	i.awaitRow("Install - installed: alpha - " + dest("alpha") + "; skipped: beta - " + dest("beta") + " - cancelled")
	i.awaitRow("alpha (project) - active")
	i.closeSkills()
	i.wantReleased("a cancelled install")
	i.wantScans("a cancelled install", 1)
	i.wantUserFiles("a cancelled install", before, under(dest("alpha"), alpha))
}

func TestStartTUISkillInstall_RemovesLeftoversOfOtherRuns(t *testing.T) {
	const id = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	i := startInstall(t, nil)
	i.put("alpha", "description: A\n", "BODY-ALPHA")
	parents := []string{i.temp, filepath.Dir(i.global), filepath.Dir(i.project)}
	other := strings.Repeat("Z", 26)
	var gone, kept []string
	for _, parent := range parents {
		leftover, held := filepath.Join(parent, installPrefix+id), filepath.Join(parent, installPrefix+other)
		file, link, alike := filepath.Join(parent, installPrefix+strings.Repeat("F", 26)), filepath.Join(parent, installPrefix+strings.Repeat("L", 26)), filepath.Join(parent, installPrefix+"short")
		if err := errors.Join(os.MkdirAll(filepath.Join(leftover, "sub"), 0o700), os.WriteFile(filepath.Join(leftover, "sub", "f"), nil, 0o600),
			os.Mkdir(held, 0o700), os.WriteFile(file, nil, 0o600), os.Symlink(alike, link), os.Mkdir(alike, 0o700)); err != nil {
			t.Fatal(err)
		}
		lock, err := os.Open(held)
		if err == nil {
			t.Cleanup(func() { _ = lock.Close() })
			err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		}
		if err != nil {
			t.Fatal(err)
		}
		gone, kept = append(gone, leftover), append(kept, held, file, link, alike)
	}
	check := func(when string) {
		t.Helper()
		for _, path := range gone {
			i.wantGone(when, path)
		}
		for _, path := range kept {
			if _, err := os.Lstat(path); err != nil {
				t.Fatalf("%s: %s is gone: %v", when, path, err)
			}
		}
	}
	i.read("~/s")
	i.box(chooseBox)
	check("when the review opens")
	i.toggle("alpha")
	i.press(tcell.KeyEnter)
	i.box(confirmBox)
	if got, want := i.confirmInstall(), []string{"installed: alpha - " + filepath.Join(i.project, "alpha")}; !slices.Equal(got, want) {
		t.Fatalf("the results = %q, want %q", got, want)
	}
	i.leaveResults()
	check("after the install")
}

func TestStartTUISkillInstall_ShowsWhatItCannotCleanUp(t *testing.T) {
	needsUser(t)
	i := startInstall(t, nil)
	i.put("alpha", "description: A\n", "BODY-ALPHA")
	i.setWidth(560)
	stuck := filepath.Join(i.temp, installPrefix+strings.Repeat("A", 26))
	inner := filepath.Join(stuck, "sub")
	if err := errors.Join(os.MkdirAll(inner, 0o700), os.WriteFile(filepath.Join(inner, "f"), nil, 0o600), os.Chmod(inner, 0o500)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = errors.Join(os.Chmod(i.temp, 0o700), os.Chmod(inner, 0o700)) })
	unswept := "Cleanup failed: remove the temporary folder " + stuck + ": remove " + inner + "/f: permission denied"

	i.read("missing")
	i.box(installBox, "Nothing was installed: openat "+i.result.ProjectRoot+"/missing: no such file or directory", unswept)
	i.press(tcell.KeyEscape)
	i.box("skills")

	i.reviewInstall(skills.Project, "alpha")
	i.press(tcell.KeyEnter)
	i.awaitRow("Install - " + unswept)
	i.closeSkills()
	if _, err := os.Lstat(filepath.Dir(i.project)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a cancelled install made %s (%v)", filepath.Dir(i.project), err)
	}

	i.read("~/s")
	i.box(chooseBox)
	i.press(tcell.KeyEscape)
	i.box(installBox, "Folder: ~/s", unswept)
	i.press(tcell.KeyEscape)
	i.awaitRow("Install - " + unswept)

	i.reviewInstall(skills.Project, "alpha")
	installed := "installed: alpha - " + filepath.Join(i.project, "alpha")
	if got, want := i.confirmInstall(), []string{unswept, installed}; !slices.Equal(got, want) {
		t.Fatalf("the results = %q, want %q", got, want)
	}
	i.leaveResults()
	i.wantScans("an install beside a leftover", 1)

	if err := errors.Join(os.Chmod(inner, 0o700), os.RemoveAll(stuck), os.RemoveAll(i.project)); err != nil {
		t.Fatal(err)
	}
	for _, confirm := range []bool{false, true} {
		i.reviewInstall(skills.Project, "alpha")
		mine := i.leftovers()
		if len(mine) != 1 {
			t.Fatalf("the review holds %q, want one folder and none of the earlier problems", mine)
		}
		if err := os.Chmod(i.temp, 0o500); err != nil {
			t.Fatal(err)
		}
		unclosed := "Cleanup failed: remove the temporary folder " + mine[0] + ": remove " + mine[0] + ": permission denied"
		if confirm {
			if got, want := i.confirmInstall(), []string{unclosed, installed}; !slices.Equal(got, want) {
				t.Fatalf("the results = %q, want %q", got, want)
			}
		} else {
			i.press(tcell.KeyEnter)
			i.awaitRow("Install - " + unclosed)
			i.closeSkills()
		}
		if err := os.Chmod(i.temp, 0o700); err != nil {
			t.Fatal(err)
		}
		i.awaitReleased("a failed cleanup", i.temp)
	}
}

func TestStartTUISkillInstall_EveryRouteFollowsTheNewSkills(t *testing.T) {
	i := startInstall(t, func(r *refreshRun) {
		putGlobalDeploy(t)(r)
		if _, _, err := config.SetSkillChildModel(r.settings, config.SkillChildModel{
			Skill: "deploy", SHA256: skillDigest("BODY-GLOBAL $ARGUMENTS"), Provider: "openai", ID: "gpt-6", Effort: "xhigh",
		}); err != nil {
			t.Fatalf("save the child model: %v", err)
		}
	})
	i.put("deploy", "description: Project\n", "BODY-PROJECT $ARGUMENTS")
	history := []provider.Message{}
	var starts []string
	assert := func(when string, want wantSurfaces, childModelUsed bool) {
		t.Helper()
		row, start, child := "deploy   openai/gpt-6 at xhigh (skill not installed)", "openai/gpt-5.5/high chosen=false", "gpt-5.5/high"
		if childModelUsed {
			row, start, child = "deploy   openai/gpt-6 at xhigh", "openai/gpt-6/xhigh chosen=true", "gpt-6/xhigh"
		}
		want.settings = []string{row}
		i.assertSurfaces(when, want)
		sent := i.sent()
		for n, model := range []string{"gpt-5.5/high", "gpt-5.5/high", child, child, "gpt-5.5/high"} {
			if got := sent[n].Model + "/" + sent[n].Effort; got != model {
				t.Fatalf("%s: request %d ran on %s, want %s", when, n, got, model)
			}
		}
		starts = append(starts, start)
		assertChildStarts(t, i.result.Session, starts...)
		assertSkillSchema(t, when+", parent", sent[0], want.turn.tool)
		assertSkillSchema(t, when+", child", sent[2], want.turn.tool)
		if got := sent[0].Messages[1:]; len(got) <= len(history) || !reflect.DeepEqual(got[:len(history)], history) {
			t.Fatalf("%s: the next request rewrote the conversation sent before", when)
		}
		history = sent[4].Messages[1:]
	}

	assert("at launch", i.activeGlobalDeploy(), true)
	i.install(skills.Project, "deploy")
	assert("a project copy", i.deploySurfaces("Project", "BODY-PROJECT", "deploy (project) - active", "deploy (global) - shadowed"), false)

	dropSkills(t, filepath.Join(i.project, "deploy"))
	pauses := `{"global":[],"projects":{"` + i.result.ProjectRoot + `":["deploy"]}}`
	writePauseFile(t, i.result.Home, pauses)
	i.rescan()
	assert("the removed copy", i.activeGlobalDeploy(), true)
	i.install(skills.Project, "deploy")
	i.assertPauseFile("a paused reinstall", pauses)
	assert("a paused reinstall", i.deploySurfaces("", "", "deploy (project) - paused", "deploy (global) - shadowed"), false)

	i.put("7zip", "description: Zips\n", "BODY-ZIP")
	i.put("manual", "description: By hand\ndisable-model-invocation: true\n", "BODY-MANUAL do $ARGUMENTS now")
	i.install(skills.Global, "7zip", "manual")
	for typed, want := range map[string]string{"/7": "/7", "/man": "/manual "} {
		var tab string
		i.onLoop(func() { tab, _ = i.app.PressTab(typed) })
		if tab != want {
			t.Fatalf("Tab completed %s to %q, want %q", typed, tab, want)
		}
	}
	reqs := i.turn("/manual the  thing", callTool("skill", `{"name":"manual"}`), callTool("skill", `{"name":"7zip"}`), finalReply("done"))
	if got := lastUserContent(reqs[0]); got != "BODY-MANUAL do the thing now" {
		t.Fatalf("/manual sent %q, want its expanded body", got)
	}
	if got := promptSkillLines(reqs[0].Messages[0].Content); !slices.Equal(got, []string{"- 7zip: Zips"}) {
		t.Fatalf("the prompt lists %q", got)
	}
	if manual, zip := lastToolText(reqs[1]), toolReply(reqs[2]); !strings.HasPrefix(manual, `automatic loading of skill "manual" is disabled`) || zip != "BODY-ZIP" {
		t.Fatalf("the skill tool returned %q and %q", manual, zip)
	}
}

func TestStartTUISkillInstall_FatalErrorsDisableEveryRouteUntilRescanned(t *testing.T) {
	i := startInstall(t, putGlobalDeploy(t))
	i.setWidth(320)
	notes := i.put("notes", "description: Notes\n", "BODY-NOTES")
	dest := filepath.Join(i.project, "notes")
	before, active := i.userFiles(), i.activeGlobalDeploy()
	var sent []provider.Request
	assert := func(when string, want wantSurfaces) {
		t.Helper()
		i.assertSurfaces(when, want)
		sent = append(sent, i.sent()...)
	}

	i.reviewInstall(skills.Project, "notes")
	const corrupt = `{"global":["ZZ-SECRET"],"projects":{}}`
	writePauseFile(t, i.result.Home, corrupt)
	want := []string{"Nothing was installed; skills are not active: " + pauseFatal, "failed: notes - " + dest + " - " + pauseFatal}
	if got := i.confirmInstall(); !slices.Equal(got, want) {
		t.Fatalf("a corrupt pause file gave %q, want %q", got, want)
	}
	i.leaveResults()
	i.wantReleased("a corrupt pause file")
	i.wantScans("a corrupt pause file", 0)
	i.wantUserFiles("a corrupt pause file", before)
	if data, err := os.ReadFile(pauseFilePath(i.result.Home)); err != nil || string(data) != corrupt {
		t.Fatalf("the corrupt pause file became %q (%v)", data, err)
	}
	assert("a corrupt pause file", i.disabledDeploy(pauseFatal, "deploy (global)"))
	dropSkills(t, pauseFilePath(i.result.Home))
	i.rescan()
	i.wantScans("the repair", 1)
	assert("the repair", active)

	const clash = `the skill commands could not be built: registry: duplicate canonical name "help"`
	alter := func(set *skills.Set) {
		set.Loaded = append(set.Loaded, skills.Skill{Name: "help", Description: "ZZ-CLASH", Layer: skills.Global, Body: "BODY-CLASH"})
	}
	i.reviewInstall(skills.Project, "notes")
	i.alter.Store(&alter)
	want = []string{"Installed but activation failed: " + clash, "installed: notes - " + dest}
	if got := i.confirmInstall(); !slices.Equal(got, want) {
		t.Fatalf("a failed activation gave %q, want %q", got, want)
	}
	i.leaveResults()
	i.wantReleased("a failed activation")
	i.wantScans("a failed activation", 1)
	i.wantUserFiles("a failed activation", before, under(dest, notes))
	disabled := i.disabledDeploy(clash, "deploy (global)")
	disabled.manager = append(disabled.manager, "notes (project)")
	assert("a failed activation", disabled)
	i.rescan()
	if got, want := i.managerRows()[5:], []string{"deploy (global) - active", "notes (project) - active"}; !slices.Equal(got, want) {
		t.Fatalf("after the rescan the list = %q, want %q", got, want)
	}

	var transcript string
	i.onLoop(func() { transcript = i.app.TranscriptText() })
	assertNoPauseText(t, i.result, sent, transcript)
	i.assertPrivate(sent, transcript)
}

func TestStartTUISkillInstall_ALinkedProjectStillAllowsTheGlobalScope(t *testing.T) {
	i := startInstall(t, func(r *refreshRun) {
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(r.result.ProjectRoot, link); err != nil {
			t.Fatal(err)
		}
		r.result.ProjectRoot = link
		r.project = filepath.Join(link, ".codemeld", "skills")
	})
	i.put("alpha", "description: A\n", "BODY-ALPHA")
	i.read("~/s")
	i.box(chooseBox, "Skills cannot be installed in this scope: openat "+i.result.ProjectRoot+": not a directory", "    alpha (alpha)")
	i.typeText("s")
	i.box(chooseBox, "Scope: global - "+i.global)
	i.toggle("alpha")
	i.press(tcell.KeyEnter)
	i.box(confirmBox)
	if got, want := i.confirmInstall(), []string{"installed: alpha - " + filepath.Join(i.global, "alpha")}; !slices.Equal(got, want) {
		t.Fatalf("the results = %q, want %q", got, want)
	}
}

const installUnclean = "codemeld: the skill install did not finish cleaning up; a temporary folder may remain\n"

func holdStaging(t *testing.T) *hold {
	t.Helper()
	h, stage := newHold(t), stageSkills
	swapVar(t, &stageSkills, func(ctx context.Context, home, projectRoot, input string, reserved map[string]bool, maxFileBytes int) (*skills.Stage, error) {
		staged, err := stage(ctx, home, projectRoot, input, reserved, maxFileBytes)
		h.wait()
		return staged, err
	})
	return h
}

func holdCommit(t *testing.T) *hold {
	t.Helper()
	h, commit := newHold(t), commitSkills
	swapVar(t, &commitSkills, func(p *skills.Publication, _ context.Context, names []string) skills.PublishResult {
		h.wait()
		return commit(p, context.Background(), names)
	})
	return h
}

func (i *installRun) confirmWithoutWaiting() { i.press(tcell.KeyDown, tcell.KeyEnter) }

func (i *installRun) skillTree(folder string) map[string]string {
	i.t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(folder, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(folder, path)
		if err != nil || entry.IsDir() {
			tree[name] = "a folder"
			return err
		}
		data, err := os.ReadFile(path)
		tree[name] = "a file: " + string(data)
		return err
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		i.t.Fatal(err)
	}
	return tree
}

func TestStartTUIQuit_CancelsAndCleansUpAnInstall(t *testing.T) {
	for _, during := range []string{"staging", "review", "commit"} {
		t.Run(during, func(t *testing.T) {
			var h *hold
			if during == "staging" {
				h = holdStaging(t)
			}
			i := startInstall(t, nil)
			alpha := i.put("alpha", "description: A\n", "BODY-ALPHA")
			beta := i.put("beta", "description: B\n", "BODY-BETA")
			i.put("gamma", "description: G\n", "BODY-GAMMA")
			want := i.userFiles()
			var files map[string]string
			var left []string
			trees, wantTrees := map[string]map[string]string{}, map[string]map[string]string{"alpha": {}, "beta": {}, "gamma": {}}
			i.onExit = func() {
				files, left = i.userFiles(), i.leftovers()
				for name := range wantTrees {
					trees[name] = i.skillTree(filepath.Join(i.project, name))
				}
			}
			switch during {
			case "staging":
				t.Cleanup(h.release)
				i.read("~/s")
				<-h.entered
				if len(i.leftovers()) != 1 {
					t.Fatalf("the held staging made %q, want one folder", i.leftovers())
				}
			case "review":
				i.reviewInstall(skills.Project, "alpha", "beta", "gamma")
			case "commit":
				h = newHold(t)
				onInstallRename(t, func(name string, rename func() error) error {
					if name == "beta" {
						h.wait()
					}
					return rename()
				})
				i.reviewInstall(skills.Project, "alpha", "beta", "gamma")
				i.confirmWithoutWaiting()
				<-h.entered
				maps.Copy(want, under(filepath.Join(i.project, "alpha"), alpha))
				maps.Copy(want, under(filepath.Join(i.project, "beta"), beta))
				for _, name := range []string{"alpha", "beta"} {
					wantTrees[name] = i.skillTree(filepath.Join(i.source, name))
				}
			}
			i.submitExit()
			i.awaitQuitWait()
			if h != nil {
				i.wantNoExit()
				h.release()
			}
			i.wantExit(exitState{0, i.hint(), ""})
			if !reflect.DeepEqual(files, want) || len(left) != 0 {
				t.Fatalf("at exit the files are %q beside %q, want %q alone", files, left, want)
			}
			if !reflect.DeepEqual(trees, wantTrees) {
				t.Fatalf("at exit the skill folders are %q, want %q", trees, wantTrees)
			}
			i.wantCleaned("quitting")
		})
	}
}

func TestStartTUIQuit_ADismissedInstallIsCleanedUpOnce(t *testing.T) {
	h, closeReal := newHold(t), closeStage
	var closes atomic.Int32
	swapVar(t, &closeStage, func(stage *skills.Stage) error {
		if closes.Add(1) == 1 {
			h.wait()
		}
		return closeReal(stage)
	})
	i := startInstall(t, nil)
	t.Cleanup(h.release)
	i.put("alpha", "description: A\n", "BODY-ALPHA")
	files := i.userFiles()
	i.reviewInstall(skills.Project, "alpha")
	i.press(tcell.KeyEnter)
	<-h.entered
	i.handler <- syscall.SIGTERM
	i.awaitQuitWait()
	i.wantNoExit()
	h.release()
	i.wantExit(exitState{143, "", ""})
	if got := closes.Load(); got != 1 {
		t.Fatalf("the cleanup ran %d times, want once", got)
	}
	i.wantCleaned("quitting")
	i.wantUserFiles("quitting", files)
}

func TestStartTUIQuit_LeavesAnInstallThatDoesNotStop(t *testing.T) {
	for _, name := range []string{"at the limit", "on SIGINT"} {
		t.Run(name, func(t *testing.T) {
			if name == "at the limit" {
				swapVar(t, &skillQuitLimit, 20*time.Millisecond)
			}
			h := holdCommit(t)
			i := startInstall(t, nil)
			t.Cleanup(h.release)
			i.put("alpha", "description: A\n", "BODY-ALPHA")
			i.reviewInstall(skills.Project, "alpha")
			i.confirmWithoutWaiting()
			<-h.entered
			begun := time.Now()
			i.submitExit()
			sigs := i.awaitQuitWait()
			if name == "on SIGINT" {
				sigs <- syscall.SIGINT
			}
			i.wantExit(exitState{0, installUnclean + i.hint(), ""})
			if took := time.Since(begun); took >= 5*time.Second {
				t.Fatalf("the exit took %s, want less than the usual limit", took)
			}
		})
	}
}

func TestStartTUIQuit_SaysWhenAnInstallCannotBeCleanedUp(t *testing.T) {
	failure := errors.New("disk failure")
	for _, failing := range []string{"stage", "read", "commit", "sweep"} {
		t.Run(failing, func(t *testing.T) {
			want, entered := installUnclean, make(chan struct{})
			switch failing {
			case "stage":
				closeReal := closeStage
				swapVar(t, &closeStage, func(stage *skills.Stage) error { return errors.Join(closeReal(stage), failure) })
			case "read":
				swapVar(t, &stageSkills, func(ctx context.Context, _, _, _ string, _ map[string]bool, _ int) (*skills.Stage, error) {
					close(entered)
					<-ctx.Done()
					return nil, errors.Join(ctx.Err(), failure)
				})
			case "commit":
				swapVar(t, &commitSkills, func(_ *skills.Publication, ctx context.Context, _ []string) skills.PublishResult {
					close(entered)
					<-ctx.Done()
					return skills.PublishResult{Cleanup: failure}
				})
			case "sweep":
				needsUser(t)
				want = ""
			}
			i := startInstall(t, nil)
			i.put("alpha", "description: A\n", "BODY-ALPHA")
			switch failing {
			case "read":
				i.read("~/s")
				<-entered
			case "sweep":
				inner := filepath.Join(i.temp, installPrefix+strings.Repeat("A", 26), "sub")
				if err := errors.Join(os.MkdirAll(inner, 0o700), os.WriteFile(filepath.Join(inner, "f"), nil, 0o600), os.Chmod(inner, 0o500)); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(inner, 0o700) })
				i.read("~/s")
				i.box(chooseBox)
			default:
				i.reviewInstall(skills.Project, "alpha")
				if failing == "commit" {
					i.confirmWithoutWaiting()
					<-entered
				}
			}
			i.submitExit()
			i.wantExit(exitState{0, want + i.hint(), ""})
		})
	}
}

func TestSkillInstall_QuittingCancelsTheWorkItself(t *testing.T) {
	for _, during := range []string{"staging", "commit"} {
		t.Run(during, func(t *testing.T) {
			entered := make(chan struct{})
			if during == "staging" {
				swapVar(t, &stageSkills, func(ctx context.Context, _, _, _ string, _ map[string]bool, _ int) (*skills.Stage, error) {
					close(entered)
					<-ctx.Done()
					return nil, ctx.Err()
				})
			} else {
				commit := commitSkills
				swapVar(t, &commitSkills, func(p *skills.Publication, ctx context.Context, names []string) skills.PublishResult {
					close(entered)
					<-ctx.Done()
					return commit(p, ctx, names)
				})
			}
			i := startInstall(t, nil)
			i.put("alpha", "description: A\n", "BODY-ALPHA")
			files := i.userFiles()
			if during == "staging" {
				i.read("~/s")
			} else {
				i.reviewInstall(skills.Project, "alpha")
				i.confirmWithoutWaiting()
			}
			<-entered
			var out strings.Builder
			i.refresh.quit(&out)
			if out.Len() != 0 {
				t.Fatalf("quitting printed %q", out.String())
			}
			i.wantCleaned("quitting")
			i.wantUserFiles("quitting", files)
		})
	}
}

func TestSkillInstall_ClosesWhatAScopeChangePreparedAfterQuitting(t *testing.T) {
	i := startInstall(t, nil)
	i.put("alpha", "description: A\n", "BODY-ALPHA")
	i.read("~/s")
	i.box(chooseBox)
	i.refresh.mu.Lock()
	i.refresh.quitting = true
	op := i.refresh.current.Load()
	i.refresh.mu.Unlock()
	i.onLoop(func() {
		v := &installReview{install: &skillInstall{refresh: i.refresh}, op: op}
		if targets, err := v.targets(skills.Global); errorText(err) != "codemeld is closing" {
			t.Errorf("a scope change after quitting gave %v, %v", targets, err)
		}
		if open := openUnder(t, i.result.Home); len(open) != 0 {
			t.Errorf("a scope change after quitting left %q open", open)
		}
	})
	i.refresh.quit(io.Discard)
	i.wantCleaned("quitting")
}
