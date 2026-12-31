package tui

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/skills"
)

const (
	installRow      = "Install from folder"
	untrustedRow    = "Instructions and bundled scripts are untrusted."
	installGlobal   = "/h/skills"
	installProject  = "/p/skills"
	nothingSelected = "Select at least one skill with Space first."
)

type installFixture struct {
	*skillFixture
	p         *skillsPicker
	busy      error
	inputs    []string
	stops     int
	failed    func([]string)
	conflicts map[string]string
	refused   map[skills.Layer]error
	scopes    []skills.Layer
	cancelled int
	cleaned   func([]string)
	confirmed [][]string
	finish    func([]skills.PublishOutcome, []string)
}

func newInstallFixture(t *testing.T, installed ...skills.Skill) *installFixture {
	t.Helper()
	f := &installFixture{
		skillFixture: newSkillsPickerFixture(t, skills.Set{Installed: installed}, SkillsView{GlobalRoot: installGlobal, ProjectRoot: installProject}),
		conflicts:    map[string]string{}, refused: map[skills.Layer]error{},
	}
	f.open()
	return f
}

func (f *installFixture) open() {
	f.t.Helper()
	f.p = f.openSkills()
	f.a.OfferSkillInstall(func(input string, failed func([]string)) (func(), error) {
		if f.busy != nil {
			return nil, f.busy
		}
		f.inputs, f.failed = append(f.inputs, input), failed
		return func() { f.stops++ }, nil
	})
	f.p.list.SetCurrentItem(slices.Index(f.p.rows, installFolderRow))
}

func (f *installFixture) typeText(text string) {
	for _, r := range text {
		sendFocusedKey(f.a, tcell.NewEventKey(tcell.KeyRune, r, tcell.ModNone))
	}
}

func (f *installFixture) review(source, commit string, candidates ...skills.Candidate) {
	f.t.Helper()
	f.press(tcell.KeyEnter)
	f.typeText("some folder")
	f.press(tcell.KeyEnter)
	f.a.ReviewSkillInstall(SkillInstall{
		Source: source, Commit: commit, Candidates: candidates,
		Targets: func(scope skills.Layer) ([]skills.PublishTarget, error) {
			f.scopes = append(f.scopes, scope)
			if err := f.refused[scope]; err != nil {
				return nil, err
			}
			root := installProject
			if scope == skills.Global {
				root = installGlobal
			}
			var targets []skills.PublishTarget
			for _, c := range slices.Backward(candidates) {
				if c.Reason == "" {
					path := root + "/" + c.Name
					targets = append(targets, skills.PublishTarget{Name: c.Name, Destination: path, Reason: f.conflicts[path]})
				}
			}
			return targets, nil
		},
		Cancel: func(done func([]string)) { f.cancelled++; f.cleaned = done },
		Confirm: func(names []string, done func([]skills.PublishOutcome, []string)) func() {
			f.confirmed, f.finish = append(f.confirmed, names), done
			return func() { f.stops++ }
		},
	})
}

func (f *installFixture) wantPage(when, page string, focus tview.Primitive) {
	f.t.Helper()
	if name, _ := f.a.pages.GetFrontPage(); name != page || f.a.app.GetFocus() != focus {
		f.t.Fatalf("%s: page %q with focus on %T, want %q on %T", when, name, f.a.app.GetFocus(), page, focus)
	}
}

func (f *installFixture) moveTo(row string) {
	f.t.Helper()
	for range f.p.install.list.GetItemCount() {
		if text, _ := f.p.install.list.GetItemText(f.p.install.list.GetCurrentItem()); text == row {
			return
		}
		f.press(tcell.KeyDown)
	}
	f.t.Fatalf("the arrows never reached %q in\n%s", row, strings.Join(f.drawnRows(skillsInstallSelectPage), "\n"))
}

func stagedSkill(name, relative string, files ...string) skills.Candidate {
	return skills.Candidate{Name: name, RelativePath: relative, Description: "Does " + name, Files: append([]string{"SKILL.md"}, files...)}
}

func invalidSkill(name, relative, reason string) skills.Candidate {
	c := stagedSkill(name, relative)
	c.Reason = reason
	return c
}

func TestSkillInstall_PathEntryKeepsTheDraftAndShowsProblemsLiterally(t *testing.T) {
	f := newInstallFixture(t)
	f.a.input.SetText("draft")
	records := len(f.store.Records())
	f.press(tcell.KeyEnter)
	field := f.p.install.field
	f.wantPage("after choosing the row", skillsInstallPage, field)
	const typed = "~/my [red]skills"
	f.typeText(typed)

	f.busy = errors.New("not available while a turn is running")
	f.press(tcell.KeyEnter)
	wantRows(t, "a busy start", f.drawnRows(skillsInstallPage), "Folder: "+typed, "not available while a turn is running")
	f.busy = nil
	f.press(tcell.KeyEnter, tcell.KeyEnter)
	wantRows(t, "while reading", f.drawnRows(skillsInstallPage), "Folder: "+typed, "reading…")
	if !slices.Equal(f.inputs, []string{typed}) {
		t.Fatalf("started with %q, want the raw path once", f.inputs)
	}
	f.failed([]string{"open /x\n\x1b[31m[red]: not a directory", "Cleanup failed: /tmp/[::b]left"})
	wantRows(t, "after a failure", f.drawnRows(skillsInstallPage), "Folder: "+typed,
		`open /x\x0A\x1B[31m[red]: not a directory`, "Cleanup failed: /tmp/[::b]left")
	f.wantPage("after a failure", skillsInstallPage, field)
	f.press(tcell.KeyEnter)
	if len(f.inputs) != 2 {
		t.Fatalf("a retry started %d reads in total, want 2", len(f.inputs))
	}
	if strings.Contains(strings.Join(f.drawnRows(skillsPickerPage), "\n"), "Cleanup failed") {
		t.Fatal("a retry left the earlier problem in the list")
	}
	words := make([]string, 40)
	for i := range words {
		words[i] = fmt.Sprintf("word%02d", i)
	}
	f.failed([]string{strings.Join(words, " ")})
	var seen string
	for range 60 {
		lines, _ := drawnLines(t, f.a.pages.GetPage(skillsInstallPage), 24, 6)
		seen += strings.Join(lines, "\n")
		f.press(tcell.KeyDown)
	}
	for _, word := range words {
		if !strings.Contains(seen, word) {
			t.Fatalf("the arrows never showed %s of a long problem on a narrow screen", word)
		}
	}

	f.press(tcell.KeyEscape)
	f.wantPage("Esc from the path", skillsPickerPage, f.p.list)
	if f.p.selected != installFolderRow || f.stops != 0 {
		t.Fatalf("Esc left %+v selected and stopped %d reads, want the install row and none", f.p.selected, f.stops)
	}
	f.press(tcell.KeyEscape)
	if got := f.a.input.GetText(); got != "draft" || f.a.panelOpen || f.a.app.GetFocus() != f.a.input {
		t.Fatalf("after closing: input %q, panelOpen %v, focus %T", got, f.a.panelOpen, f.a.app.GetFocus())
	}
	if len(f.sent)+len(f.plain) != 0 || len(f.store.Records()) != records || strings.Contains(f.a.TranscriptText(), "my [red]") {
		t.Fatalf("sent %q %q, %d records (want %d), transcript %q", f.sent, f.plain, len(f.store.Records()), records, f.a.TranscriptText())
	}
}

func TestSkillInstall_SelectsReviewsAndInstallsACollection(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	f := newInstallFixture(t)
	f.conflicts[installProject+"/taken"] = "destination exists"
	f.review("/src/collection", commit,
		stagedSkill("alpha", "a/alpha", "scripts/run.sh"), invalidSkill("bad", "a/bad", "description is missing or blank"),
		stagedSkill("beta", "b/beta"), invalidSkill("twin", "x/twin", "duplicate name"), invalidSkill("twin", "y/twin", "duplicate name"),
		stagedSkill("taken", "z/taken"), stagedSkill("zeta", "z/zeta"))
	head := []string{"Source: /src/collection", "Commit: " + commit}
	page := func(scope string, more ...string) []string { return slices.Concat(head, []string{scope}, more) }
	projectScope, globalScope := "Scope: project - /p/skills", "Scope: global - /h/skills"
	rows := []string{
		"[ ] alpha (a/alpha)", "    bad (a/bad) - invalid: description is missing or blank", "[ ] beta (b/beta)",
		"    twin (x/twin) - invalid: duplicate name", "    twin (y/twin) - invalid: duplicate name",
		"    taken (z/taken) - conflict: destination exists", "[ ] zeta (z/zeta)",
	}
	alphaFacts := []string{"Name: alpha", "Path: a/alpha", "Description: Does alpha", "Destination: /p/skills/alpha", "Files:", "  SKILL.md", "  scripts/run.sh"}
	wantRows(t, "the project selection", f.drawnRows(skillsInstallSelectPage), page(projectScope, append(slices.Clone(rows), alphaFacts...)...)...)

	f.press(tcell.KeyEnter)
	if f.a.pages.HasPage(skillsInstallConfirmPage) || !slices.Contains(f.drawnRows(skillsInstallSelectPage), nothingSelected) {
		t.Fatal("Enter with nothing selected did not ask for a selection")
	}
	for _, blocked := range []string{rows[1], rows[3], rows[4], rows[5], "Source: /src/collection"} {
		f.moveTo(blocked)
		f.typeText(" ")
		if got := f.p.install.chosen(); len(got) != 0 {
			t.Fatalf("Space on %q selected %q", blocked, got)
		}
	}
	f.moveTo(rows[5])
	if got := f.drawnRows(skillsInstallSelectPage); !slices.Contains(got, "Not selectable: conflict: destination exists") || !slices.Contains(got, "Destination: /p/skills/taken") {
		t.Fatalf("the conflicting row shows\n%s", strings.Join(got, "\n"))
	}
	f.moveTo(rows[6])
	f.typeText(" ")
	f.moveTo(rows[0])
	f.typeText("   ")
	if got := f.p.install.chosen(); !slices.Equal(got, []string{"alpha", "zeta"}) {
		t.Fatalf("selected %q, want alpha and zeta", got)
	}

	f.typeText("s")
	cleared := slices.Clone(rows)
	cleared[5] = "[ ] taken (z/taken)"
	globalFacts := slices.Clone(alphaFacts)
	globalFacts[3] = "Destination: /h/skills/alpha"
	wantRows(t, "the global selection", f.drawnRows(skillsInstallSelectPage), page(globalScope, append(cleared, globalFacts...)...)...)
	f.typeText(" ")
	f.typeText("s")
	if got := f.p.install.chosen(); len(got) != 0 {
		t.Fatalf("switching the scope kept %q selected", got)
	}
	if want := []skills.Layer{skills.Project, skills.Global, skills.Project}; !slices.Equal(f.scopes, want) {
		t.Fatalf("computed the destinations for %q, want %q", f.scopes, want)
	}

	f.typeText(" ")
	f.moveTo(rows[6])
	f.typeText(" ")
	f.press(tcell.KeyEnter)
	confirm := []string{"Scope: project", "Install to: /p/skills/alpha", "Install to: /p/skills/zeta", untrustedRow, "Cancel", "Install"}
	wantRows(t, "the confirmation", f.drawnRows(skillsInstallConfirmPage), confirm...)
	f.press(tcell.KeyEscape)
	f.wantPage("Esc from the confirmation", skillsInstallSelectPage, f.p.install.list)
	if c, _ := f.p.install.candidate(f.p.install.list.GetCurrentItem()); c.Name != "zeta" || !slices.Equal(f.p.install.chosen(), []string{"alpha", "zeta"}) || f.cancelled != 0 {
		t.Fatalf("Esc left %q current with %q selected and %d cancels", c.Name, f.p.install.chosen(), f.cancelled)
	}

	f.press(tcell.KeyEnter, tcell.KeyDown, tcell.KeyEnter)
	if want := [][]string{{"alpha", "zeta"}}; !reflect.DeepEqual(f.confirmed, want) {
		t.Fatalf("confirmed %q, want %q", f.confirmed, want)
	}
	wantRows(t, "the results while installing", f.drawnRows(skillsInstallResultPage), "installing…")
	f.press(tcell.KeyEnter)
	f.finish([]skills.PublishOutcome{
		{Name: "alpha", Status: "installed"}, {Name: "zeta", Status: "failed", Reason: "disk \x1b[31m[red]full"},
	}, []string{"Cleanup failed: /tmp/[red]left"})
	wantRows(t, "the results", f.drawnRows(skillsInstallResultPage), "Cleanup failed: /tmp/[red]left",
		"installed: alpha - /p/skills/alpha", "skipped: bad - a/bad - description is missing or blank", "skipped: beta - /p/skills/beta - not selected",
		"skipped: twin - x/twin - duplicate name", "skipped: twin - y/twin - duplicate name",
		"skipped: taken - /p/skills/taken - destination exists", `failed: zeta - /p/skills/zeta - disk \x1B[31m[red]full`)
	f.press(tcell.KeyEscape)
	f.wantPage("Esc from the results", skillsPickerPage, f.p.list)
	if f.stops != 0 || f.cancelled != 0 || len(f.confirmed) != 1 {
		t.Fatalf("stopped %d, cancelled %d, confirmed %d; want only one confirm", f.stops, f.cancelled, len(f.confirmed))
	}
}

func TestSkillInstall_ShowsWhichFilesAreExecutable(t *testing.T) {
	alpha, beta := stagedSkill("alpha", "a", "notes.txt", "scripts/run.sh"), stagedSkill("beta", "b", "x.sh", "y.sh")
	alpha.Executable, beta.Executable = []string{"scripts/run.sh"}, []string{"SKILL.md", "y.sh"}
	f := newInstallFixture(t)
	f.review("/src", "", alpha, beta, stagedSkill("gamma", "g"))
	for row, want := range map[string][]string{
		"[ ] alpha (a)": {"  SKILL.md", "  notes.txt", "  scripts/run.sh (executable)"},
		"[ ] beta (b)":  {"  SKILL.md (executable)", "  x.sh", "  y.sh (executable)"},
		"[ ] gamma (g)": {"  SKILL.md"},
	} {
		f.p.install.list.SetCurrentItem(0)
		f.moveTo(row)
		rows := f.drawnRows(skillsInstallSelectPage)
		wantRows(t, "the files of "+row, rows[slices.Index(rows, "Files:")+1:], want...)
	}
	for _, step := range []struct {
		toggle, includes string
		selected         []string
	}{
		{"[ ] gamma (g)", "", []string{"gamma"}},
		{"[ ] alpha (a)", "Includes 1 executable file.", []string{"alpha", "gamma"}},
		{"[ ] beta (b)", "Includes 3 executable files.", []string{"alpha", "beta", "gamma"}},
	} {
		f.p.install.list.SetCurrentItem(0)
		f.moveTo(step.toggle)
		f.typeText(" ")
		f.press(tcell.KeyEnter)
		want := []string{"Scope: project"}
		for _, name := range step.selected {
			want = append(want, "Install to: /p/skills/"+name)
		}
		if step.includes != "" {
			want = append(want, step.includes)
		}
		wantRows(t, "the confirmation", f.drawnRows(skillsInstallConfirmPage), append(want, untrustedRow, "Cancel", "Install")...)
		f.press(tcell.KeyEscape)
	}
}

func TestSkillInstall_CancelIsTheDefaultAndEscGoesBackOneLevel(t *testing.T) {
	f := newInstallFixture(t)
	f.review("/src/alpha", "", stagedSkill("alpha", "."))
	if got := f.drawnRows(skillsInstallSelectPage); got[1] != "Scope: project - /p/skills" || got[2] != "[ ] alpha (.)" {
		t.Fatalf("a single skill without a commit shows\n%s", strings.Join(got, "\n"))
	}
	field := f.p.install.field
	f.press(tcell.KeyEscape)
	f.wantPage("Esc from the selection", skillsInstallPage, field)
	if f.cancelled != 1 || field.GetText() != "some folder" {
		t.Fatalf("Esc cancelled %d reviews and left %q, want 1 and the typed path", f.cancelled, field.GetText())
	}
	f.cleaned([]string{"Cleanup failed: /tmp/left"})
	wantRows(t, "the path after a failed cleanup", f.drawnRows(skillsInstallPage), "Folder: some folder", "Cleanup failed: /tmp/left")
	f.press(tcell.KeyEscape)
	if got := f.drawnRows(skillsPickerPage); !slices.Contains(got, "Install - Cleanup failed: /tmp/left") {
		t.Fatalf("the list lost the failed cleanup:\n%s", strings.Join(got, "\n"))
	}

	f.review("/src/alpha", "", stagedSkill("alpha", "."))
	f.typeText(" ")
	f.press(tcell.KeyEnter, tcell.KeyEnter)
	f.wantPage("Enter on the default Cancel", skillsPickerPage, f.p.list)
	if f.cancelled != 2 || len(f.confirmed) != 0 {
		t.Fatalf("Cancel cancelled %d reviews and confirmed %q, want 2 and none", f.cancelled, f.confirmed)
	}
	f.cleaned([]string{"Cleanup failed: /tmp/again"})
	if got := f.drawnRows(skillsPickerPage); !slices.Contains(got, "Install - Cleanup failed: /tmp/again") {
		t.Fatalf("the list does not show the failed cleanup:\n%s", strings.Join(got, "\n"))
	}
}

func TestSkillInstall_ExplainsWhatTheInstalledCopiesChange(t *testing.T) {
	installed := func(layer skills.Layer, paused, unfinished bool) []skills.Skill {
		return []skills.Skill{{Name: "alpha", Layer: layer, Folder: "/there/alpha", Paused: paused, Uninstalling: unfinished}}
	}
	const row, taken = "[ ] alpha (.)", "    alpha (.) - conflict: destination exists"
	for _, tc := range []struct {
		name             string
		installed        []skills.Skill
		candidates       []skills.Candidate
		conflict         string
		refused          error
		project, global  []string
		projectSelection []string
	}{
		{name: "nothing installed", project: []string{row}, global: []string{row}, projectSelection: []string{"alpha"}},
		{name: "a global copy", installed: installed(skills.Global, false, false), conflict: installGlobal + "/alpha",
			project: []string{row, "Shadowing: hides the global copy in this project: /there/alpha"}, global: []string{taken}, projectSelection: []string{"alpha"}},
		{name: "a project copy", installed: installed(skills.Project, false, false), conflict: installProject + "/alpha",
			project: []string{taken}, global: []string{row, "Shadowing: hidden in this project by its own copy: /there/alpha"}},
		{name: "a paused project copy still masks", installed: installed(skills.Project, true, false), conflict: installProject + "/alpha",
			project: []string{taken}, global: []string{row, "Shadowing: hidden in this project by its own paused copy: /there/alpha"}},
		{name: "an invalid project copy masks nothing", conflict: installProject + "/alpha", project: []string{taken}, global: []string{row}},
		{name: "an unfinished uninstall masks nothing", installed: installed(skills.Project, false, true), conflict: installProject + "/alpha",
			project: []string{taken}, global: []string{row}},
		{name: "a scope that cannot be used", refused: errors.New("open /p: it is a [red]link\x1b"),
			project: []string{`Skills cannot be installed in this scope: open /p: it is a [red]link\x1B`, "    alpha (.)"}, global: []string{row}},
		{name: "an empty folder", candidates: []skills.Candidate{}, project: []string{"No skills found."}, global: []string{"No skills found."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInstallFixture(t, tc.installed...)
			f.conflicts[tc.conflict] = "destination exists"
			if tc.refused != nil {
				f.refused[skills.Project] = tc.refused
			}
			if tc.candidates == nil {
				tc.candidates = []skills.Candidate{stagedSkill("alpha", ".")}
			}
			f.review("/src", "", tc.candidates...)
			for scope, want := range map[string][]string{"project": tc.project, "global": tc.global} {
				if string(f.p.install.scope) != scope {
					f.typeText("s")
				}
				got := f.drawnRows(skillsInstallSelectPage)
				var shadowing int
				for _, line := range got {
					if strings.HasPrefix(line, "Shadowing: ") {
						shadowing++
					}
				}
				for _, line := range want {
					if !slices.Contains(got, line) {
						t.Fatalf("%s lacks %q:\n%s", scope, line, strings.Join(got, "\n"))
					}
					if strings.HasPrefix(line, "Shadowing: ") {
						shadowing--
					}
				}
				if shadowing != 0 {
					t.Fatalf("%s explains shadowing wrongly:\n%s", scope, strings.Join(got, "\n"))
				}
			}
			if f.p.install.scope != skills.Project {
				f.typeText("s")
			}
			f.typeText(" ")
			if got := f.p.install.chosen(); !slices.Equal(got, tc.projectSelection) {
				t.Fatalf("Space selected %q in the project, want %q", got, tc.projectSelection)
			}
			f.press(tcell.KeyEnter)
			if got := f.a.pages.HasPage(skillsInstallConfirmPage); got != (len(tc.projectSelection) > 0) {
				t.Fatalf("Enter opened the confirmation = %v with %q selected", got, tc.projectSelection)
			}
		})
	}
}

func TestSkillInstall_HostileTextStaysLiteralAndKeepsRawIdentity(t *testing.T) {
	const raw = "al\x1b[31m[red]pha\n"
	const shown = `al\x1B[31m[red]pha\x0A`
	c := skills.Candidate{Name: raw, RelativePath: "dir/" + raw, Description: "Does\n\t[yellow]it\x1b[-]\u202e", Files: []string{"a\r[::b]"}}
	f := newInstallFixture(t)
	f.review("/src/"+raw, "c\x07[red]", c)
	want := []string{
		"Source: /src/" + shown, `Commit: c\x07[red]`, "Scope: project - /p/skills", "[ ] " + shown + " (dir/" + shown + ")",
		"Name: " + shown, "Path: dir/" + shown, `Description: Does\x0A\x09[yellow]it\x1B[-]\u202E`, "Destination: /p/skills/" + shown, "Files:", `  a\x0D[::b]`,
	}
	wantRows(t, "the selection", f.drawnRows(skillsInstallSelectPage), want...)
	f.typeText(" ")
	f.press(tcell.KeyEnter)
	wantRows(t, "the confirmation", f.drawnRows(skillsInstallConfirmPage), "Scope: project", "Install to: /p/skills/"+shown, untrustedRow, "Cancel", "Install")
	f.press(tcell.KeyDown, tcell.KeyEnter)
	if want := [][]string{{raw}}; !reflect.DeepEqual(f.confirmed, want) {
		t.Fatalf("confirmed %q, want the raw name %q", f.confirmed, want)
	}
	f.finish(nil, []string{"Install stopped: [red]\x1b"})
	wantRows(t, "the results", f.drawnRows(skillsInstallResultPage), `Install stopped: [red]\x1B`, "failed: "+shown+" - /p/skills/"+shown+" - nothing was installed")
}

func TestSkillInstall_KeysReachEveryValueOnANarrowScreen(t *testing.T) {
	numbered := func(prefix string) []string {
		out := make([]string, 30)
		for i := range out {
			out[i] = fmt.Sprintf("%s%02d", prefix, i)
		}
		return out
	}
	source, files, dir := numbered("source"), numbered("file"), numbered("dir")
	c := stagedSkill("alpha", strings.Join(dir, " "), files...)
	f := newInstallFixture(t)
	f.review(strings.Join(source, " "), "", c)
	walk := func(page string, key tcell.Key, want []string) {
		t.Helper()
		var seen string
		for range 120 {
			lines, _ := drawnLines(t, f.a.pages.GetPage(page), 28, 12)
			seen += strings.Join(lines, "\n")
			f.press(key)
		}
		for _, word := range want {
			if !strings.Contains(seen, word) {
				t.Fatalf("pressing %s never showed %q", tcell.KeyNames[key], word)
			}
		}
	}
	walk(skillsInstallSelectPage, tcell.KeyPgDn, append(slices.Clone(files), dir...))
	walk(skillsInstallSelectPage, tcell.KeyDown, dir)
	walk(skillsInstallSelectPage, tcell.KeyUp, source)

	pane := f.p.install.facts
	click := tcell.NewEventMouse(3, 9, tcell.Button1, tcell.ModNone)
	f.a.pages.GetPage(skillsInstallSelectPage).MouseHandler()(tview.MouseLeftDown, click, func(p tview.Primitive) { f.a.app.SetFocus(p) })
	if x, y, w, h := pane.GetRect(); !pane.InRect(3, 9) || f.a.app.GetFocus() != f.p.install.list {
		t.Fatalf("a click on the details at %d,%d %dx%d moved the focus to %T", x, y, w, h, f.a.app.GetFocus())
	}

	parts := append(numbered("dest"), numbered("more")...)
	long := "/p/" + strings.Join(parts, "/")
	f.p.install.targets["alpha"] = skills.PublishTarget{Name: "alpha", Destination: long}
	f.p.install.list.SetCurrentItem(slices.Index(f.p.install.rows, 0))
	f.typeText(" ")
	f.press(tcell.KeyEnter)
	joined := ""
	for range 60 {
		lines, _ := drawnLines(t, f.a.pages.GetPage(skillsInstallConfirmPage), 28, 8)
		for _, line := range lines[1:7] {
			joined += strings.Trim(line, "║ ")
		}
		f.press(tcell.KeyUp)
	}
	for _, part := range parts {
		if !strings.Contains(joined, part) {
			t.Fatalf("the arrows never showed %s of a long destination", part)
		}
	}
}

func TestSkillInstall_LateResultsNeverReopenOrOverwriteAView(t *testing.T) {
	list := func(f *installFixture) string { return strings.Join(f.drawnRows(skillsPickerPage), "\n") }
	t.Run("dismissed while reading", func(t *testing.T) {
		f := newInstallFixture(t)
		f.press(tcell.KeyEnter)
		f.typeText("x")
		f.press(tcell.KeyEnter, tcell.KeyEscape)
		f.wantPage("Esc while reading", skillsPickerPage, f.p.list)
		if f.stops != 1 || !strings.Contains(list(f), "Install - cancelling…") {
			t.Fatalf("Esc stopped %d reads with the list\n%s", f.stops, list(f))
		}
		f.failed(nil)
		if !strings.Contains(list(f), "Install - cancelled") {
			t.Fatalf("the ended read left\n%s", list(f))
		}
		f.wantPage("after the read ended", skillsPickerPage, f.p.list)
		cancelled := 0
		f.a.ReviewSkillInstall(SkillInstall{Cancel: func(func([]string)) { cancelled++ }})
		if f.wantPage("a review nobody waits for", skillsPickerPage, f.p.list); cancelled != 1 {
			t.Fatalf("a review nobody waits for was cancelled %d times, want 1", cancelled)
		}
	})
	t.Run("dismissed while installing", func(t *testing.T) {
		f := newInstallFixture(t)
		f.review("/src", "", stagedSkill("alpha", "."))
		f.typeText(" ")
		f.press(tcell.KeyEnter, tcell.KeyDown, tcell.KeyEnter, tcell.KeyEscape)
		f.wantPage("Esc while installing", skillsPickerPage, f.p.list)
		if f.stops != 1 || !strings.Contains(list(f), "Install - cancelling…") {
			t.Fatalf("Esc stopped %d installs with the list\n%s", f.stops, list(f))
		}
		f.finish([]skills.PublishOutcome{{Name: "alpha", Status: "skipped", Reason: "cancelled"}}, []string{"Cleanup failed: /tmp/left"})
		if want := "Install - Cleanup failed: /tmp/left; skipped: alpha - /p/skills/alpha - cancelled"; !strings.Contains(list(f), want) {
			t.Fatalf("the list lacks %q:\n%s", want, list(f))
		}
		f.wantPage("after the install ended", skillsPickerPage, f.p.list)
	})
	t.Run("another list", func(t *testing.T) {
		f := newInstallFixture(t)
		f.press(tcell.KeyEnter)
		f.typeText("x")
		f.press(tcell.KeyEnter, tcell.KeyEscape, tcell.KeyEscape)
		late := f.failed
		f.open()
		before := list(f)
		late([]string{"too late"})
		if after := list(f); after != before {
			t.Fatalf("a late failure changed another list from\n%s\nto\n%s", before, after)
		}
	})
	t.Run("a newer action", func(t *testing.T) {
		f := newInstallFixture(t)
		f.review("/src", "", stagedSkill("alpha", "."))
		f.press(tcell.KeyEscape)
		late := f.cleaned
		f.press(tcell.KeyEnter)
		late([]string{"too late"})
		wantRows(t, "the newer read", f.drawnRows(skillsInstallPage), "Folder: some folder", "reading…")
	})
}
