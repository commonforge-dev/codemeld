package tui

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"

	"codemeld.dev/codemeld/internal/skills"
)

const replacedReason = "the project has its own skill with that name. To use both, rename the folder ~/.codemeld/skills/deploy and its name line."

func newSkillsPickerFixture(t *testing.T, set skills.Set, view SkillsView, registered ...skills.Skill) *skillFixture {
	t.Helper()
	f := newSkillFixture(t)
	cmds, _ := SkillCommands(registered, SkillDeps{Submit: f.a.SubmitLiteral, ReplaceEcho: f.a.ReplaceNextEcho})
	handler := NewSkillsHandler(func() (skills.Set, SkillsView) { return set, view }, func(set skills.Set, view SkillsView, reg *Registry) {
		f.a.OpenSkillsPicker(set, view, reg, "", func() error { return nil }, nil)
	})
	f.reg = MustNewRegistry(append(BuildRegistry(map[string]HandlerFunc{"skills": handler}).Commands(), cmds...))
	f.a.SetRegistry(f.reg)
	f.a.SetSubmit(NewSubmitFunc(f.reg, f.a, nil))
	return f
}

func (f *skillFixture) openSkills() *skillsPicker {
	f.t.Helper()
	if !f.a.SubmitInput("/skills") {
		f.t.Fatal("/skills was rejected")
	}
	p, ok := f.a.pages.GetPage(skillsPickerPage).(*skillsPicker)
	if !ok || !f.a.panelOpen || f.a.app.GetFocus() != p.list {
		f.t.Fatalf("/skills did not open a focused picker (page %v, panelOpen %v)", ok, f.a.panelOpen)
	}
	return p
}

func (f *skillFixture) press(keys ...tcell.Key) {
	for _, k := range keys {
		if ev := f.a.handleGlobalKey(tcell.NewEventKey(k, 0, tcell.ModNone)); ev != nil {
			sendFocusedKey(f.a, ev)
		}
	}
}

func (f *skillFixture) drawnRows(page string) []string {
	f.t.Helper()
	screen := drawPrimitive(f.t, f.a.pages.GetPage(page), 200, 30)
	findReverseVideoRows(f.t, screen)
	cells, width, height := screen.GetContents()
	var rows []string
	for y := 1; y < height-1; y++ {
		var b strings.Builder
		for x := 1; x < width-1; x++ {
			b.WriteString(string(cells[y*width+x].Runes))
		}
		if row := strings.TrimRight(b.String(), " "); row != "" {
			rows = append(rows, row)
		}
	}
	return rows
}

func wantRows(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("%s =\n%s\nwant\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSkillsPicker_InspectsEachCopyByItsOwnIdentity(t *testing.T) {
	projectDeploy := skills.Skill{Name: "deploy", Description: "Project deploy", Layer: skills.Project, Folder: "/p/skills/deploy", Body: "SECRET-BODY"}
	globalDeploy := skills.Skill{Name: "deploy", Description: "Global deploy", Layer: skills.Global, Folder: "/h/skills/deploy", Body: "SECRET-BODY"}
	idleNotes := skills.Skill{Name: "notes", Description: "Idle notes", Layer: skills.Global, Folder: "/h/a/notes", Body: "SECRET-BODY", ModelInvocable: true}
	activeNotes := skills.Skill{Name: "notes", Description: "Active notes", Layer: skills.Global, Folder: "/h/b/notes", Body: "SECRET-BODY", ModelInvocable: true}
	f := newSkillsPickerFixture(t, skills.Set{
		Installed: []skills.Skill{projectDeploy, globalDeploy, idleNotes, activeNotes},
		Loaded:    []skills.Skill{projectDeploy, activeNotes},
		Skipped:   []skills.Skipped{{Path: "/h/skills/deploy", Reason: skills.OverriddenByProject}},
	}, SkillsView{
		GlobalRoot: "/h/skills", ProjectRoot: "/p/skills",
		Skipped: []SkippedSkill{{Path: "/h/skills/deploy", Reason: replacedReason}},
	}, activeNotes)
	p := f.openSkills()
	f.a.input.SetText("draft")
	records := len(f.store.Records())
	list := []string{
		"Global: /h/skills", "Project: /p/skills", "Install from folder", "Install from GitHub", "Rescan skills",
		"deploy (project) - active", "deploy (global) - shadowed", "notes (global)", "notes (global) - active",
	}
	wantRows(t, "list", f.drawnRows(skillsPickerPage), list...)

	for i, tc := range []struct {
		id      skillID
		details []string
	}{
		{skillID{skills.Project, "deploy", "/p/skills/deploy"}, []string{
			"Name: deploy", "Scope: project", "Status: active", "Description: Project deploy",
			"File: /p/skills/deploy/SKILL.md", "cannot be started by the model or a slash command",
		}},
		{skillID{skills.Global, "deploy", "/h/skills/deploy"}, []string{
			"Name: deploy", "Scope: global", "Status: shadowed", "Reason: " + replacedReason, "Description: Global deploy",
			"File: /h/skills/deploy/SKILL.md", "slash command only",
		}},
		{skillID{skills.Global, "notes", "/h/a/notes"}, []string{
			"Name: notes", "Scope: global", "Status: not active", "Description: Idle notes", "File: /h/a/notes/SKILL.md",
		}},
		{skillID{skills.Global, "notes", "/h/b/notes"}, []string{
			"Name: notes", "Scope: global", "Status: active", "Description: Active notes", "File: /h/b/notes/SKILL.md",
		}},
	} {
		if i > 0 {
			f.press(tcell.KeyDown)
		}
		f.press(tcell.KeyEnter)
		if p.selected != tc.id {
			t.Fatalf("selected = %+v, want %+v", p.selected, tc.id)
		}
		wantRows(t, "details", f.drawnRows(skillsDetailsPage), tc.details...)
		f.press(tcell.KeyEscape)
		if f.a.pages.HasPage(skillsDetailsPage) || !f.a.panelOpen || f.a.app.GetFocus() != p.list || p.selected != tc.id {
			t.Fatalf("after Esc from details: panelOpen %v, selected %+v; want the list focused on %+v", f.a.panelOpen, p.selected, tc.id)
		}
	}

	f.press(tcell.KeyEscape)
	if f.a.panelOpen || f.a.pages.HasPage(skillsPickerPage) || f.a.app.GetFocus() != f.a.input {
		t.Fatalf("panelOpen %v, focus %T; want the picker closed and the input focused", f.a.panelOpen, f.a.app.GetFocus())
	}
	if got := f.a.input.GetText(); got != "draft" {
		t.Fatalf("input = %q after closing, want %q", got, "draft")
	}
	if len(f.sent)+len(f.plain) != 0 || len(f.store.Records()) != records || strings.Contains(f.a.TranscriptText(), "deploy") {
		t.Fatalf("sent %q %q, records %d (want %d), transcript %q; browsing must leave no trace", f.sent, f.plain, len(f.store.Records()), records, f.a.TranscriptText())
	}
	if want := []slashRecord{{name: "skills", outcome: "success"}}; !slices.Equal(f.slashCommands(), want) {
		t.Fatalf("slash_command events = %+v, want %+v", f.slashCommands(), want)
	}

	f.a.ShowPanel("help")
	f.press(tcell.KeyEscape)
	if f.a.panelOpen {
		t.Fatal("Esc did not close the ordinary help panel")
	}
}

func TestSkillsPicker_AnOlderActionNeverReplacesTheStatusOfANewerOne(t *testing.T) {
	s := skills.Skill{Name: "notes", Description: "d", Layer: skills.Global, Folder: "/h/notes", ModelInvocable: true}
	f := newSkillsPickerFixture(t, skills.Set{Installed: []skills.Skill{s}, Loaded: []skills.Skill{s}}, SkillsView{}, s)
	p := f.openSkills()
	var done []func(error)
	refusal := error(nil)
	p.setPaused = func(_ skills.Skill, _ bool, finished func(error)) error {
		if refusal == nil {
			done = append(done, finished)
		}
		return refusal
	}
	result := func(when, want string) {
		t.Helper()
		if got := f.drawnRows(skillsDetailsPage)[0]; got != "Pause notes (global) - "+want {
			t.Fatalf("%s the details show %q, want %q", when, got, want)
		}
	}
	f.press(tcell.KeyEnter, tcell.KeyEnter, tcell.KeyEnter)
	done[0](errors.New("not saved"))
	result("after the first action ended late", "saving…")

	refusal = errors.New("skills are already being updated")
	f.press(tcell.KeyEnter)
	result("after a refused action", "skills are already being updated")
	done[1](errors.New("not saved either"))
	result("after the running action ended", "not saved either")
}

func TestSkillsPicker_Restrictions(t *testing.T) {
	const slashOnly, modelOnly, neither = "slash command only", "cannot be started by a slash command", "cannot be started by the model or a slash command"
	for _, tc := range []struct {
		name          string
		model, active bool
		registered    bool
		want          string
	}{
		{"deploy", true, true, true, "File: /h/x/SKILL.md"},
		{"deploy", false, true, true, slashOnly},
		{"deploy", true, true, false, modelOnly},
		{"deploy", false, true, false, neither},
		{"deploy", true, false, false, "File: /h/x/SKILL.md"},
		{"deploy", false, false, false, slashOnly},
		{"7zip", true, true, true, modelOnly},
		{"7zip", false, true, true, neither},
		{"7zip", true, false, false, modelOnly},
		{"7zip", false, false, false, neither},
	} {
		t.Run(fmt.Sprintf("%s/model=%v/active=%v/registered=%v", tc.name, tc.model, tc.active, tc.registered), func(t *testing.T) {
			s := skills.Skill{Name: tc.name, Description: "d", Layer: skills.Global, Folder: "/h/x", ModelInvocable: tc.model}
			set := skills.Set{Installed: []skills.Skill{s}}
			if tc.active {
				set.Loaded = set.Installed
			}
			var registered []skills.Skill
			if tc.registered {
				registered = set.Installed
			}
			f := newSkillsPickerFixture(t, set, SkillsView{}, registered...)
			f.openSkills()
			f.press(tcell.KeyEnter)
			rows := f.drawnRows(skillsDetailsPage)
			if got := rows[len(rows)-1]; got != tc.want {
				t.Fatalf("last details line = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSkillsPicker_EmptyFatalAndSkippedRows(t *testing.T) {
	f := newSkillsPickerFixture(t, skills.Set{}, SkillsView{GlobalRoot: "/h/skills", ProjectRoot: "/p/skills"})
	f.openSkills()
	f.press(tcell.KeyUp, tcell.KeyEnter)
	if f.a.pages.HasPage(skillsDetailsPage) {
		t.Fatal("Enter opened details with nothing installed")
	}
	wantRows(t, "empty list", f.drawnRows(skillsPickerPage),
		"Global: /h/skills", "Project: /p/skills",
		"No skills are installed. Skills live in ~/.codemeld/skills (every project) and .codemeld/skills (this project).",
		"Install from folder",
		"Install from GitHub",
		"Rescan skills")

	f = newSkillsPickerFixture(t, skills.Set{
		Installed: []skills.Skill{{Name: "notes", Layer: skills.Project, Folder: "/p/skills/notes"}},
		Skipped:   []skills.Skipped{{Path: "/p/skills/bad", Reason: skills.BadName}, {Path: "/h/skills", Reason: skills.Unreadable}},
		Fatal:     true,
	}, SkillsView{
		GlobalRoot: "/h/skills", ProjectRoot: "/p/skills",
		Skipped: []SkippedSkill{{Path: "/p/skills/bad", Reason: "bad name"}, {Path: "/h/skills", Reason: "unreadable root"}},
	})
	p := f.openSkills()
	wantRows(t, "fatal list", f.drawnRows(skillsPickerPage),
		"Global: /h/skills", "Project: /p/skills",
		"No skills are active because a skills folder could not be loaded. See Not loaded.",
		"Install from folder",
		"Install from GitHub",
		"Rescan skills",
		"notes (project)",
		"Not loaded", "  /p/skills/bad", "    bad name", "  /h/skills", "    unreadable root")
	if want := (skillID{skills.Project, "notes", "/p/skills/notes"}); p.selected != want {
		t.Fatalf("selected on open = %+v, want %+v", p.selected, want)
	}
}

func TestSkillsPicker_HostileTextStaysOnItsRowAndKeepsRawIdentity(t *testing.T) {
	folder := "/h\n\x1b[31m/[yellow]\u2028x\u202e/skills/deploy"
	s := skills.Skill{Name: "deploy", Description: "Deploys\n[yellow]the app[-]\x1b[2J to [::b]prod", Layer: skills.Global, Folder: folder, ModelInvocable: true}
	f := newSkillsPickerFixture(t, skills.Set{
		Installed: []skills.Skill{s},
		Loaded:    []skills.Skill{s},
		Skipped:   []skills.Skipped{{Path: "/p\r[yellow]/bad\tdir", Reason: skills.BadName}},
	}, SkillsView{
		GlobalRoot: "/h\n[yellow]/skills", ProjectRoot: "/p\x1b\u2029[::r]/skills",
		Skipped: []SkippedSkill{{Path: "/p\r[yellow]/bad\tdir", Reason: "bad\n[yellow]reason"}},
	}, s)
	p := f.openSkills()
	wantRows(t, "list", f.drawnRows(skillsPickerPage),
		`Global: /h\x0A[yellow]/skills`, `Project: /p\x1B[::r]/skills`,
		"Install from folder",
		"Install from GitHub",
		"Rescan skills",
		"deploy (global) - active",
		"Not loaded", `  /p\x0D[yellow]/bad\x09dir`, `    bad\x0A[yellow]reason`)
	if p.selected.folder != folder {
		t.Fatalf("selected folder = %q, want the raw %q", p.selected.folder, folder)
	}
	f.press(tcell.KeyEnter)
	wantRows(t, "details", f.drawnRows(skillsDetailsPage),
		"Name: deploy", "Scope: global", "Status: active",
		"Description: Deploys [yellow]the app[-][2J to [::b]prod",
		`File: /h\x0A\x1B[31m/[yellow]x\u202E/skills/deploy/SKILL.md`)
}

func TestSkillsPicker_KeysReachEveryLineOfLongRowsInAShortBox(t *testing.T) {
	words := func(prefix string) []string {
		out := make([]string, 36)
		for i := range out {
			out[i] = fmt.Sprintf("%s%02d", prefix, i)
		}
		return out
	}
	global, project, path, reason := words("global"), words("project"), words("path"), words("reason")
	s := skills.Skill{Name: "notes", Description: "d", Layer: skills.Global, Folder: "/h/notes", ModelInvocable: true}
	f := newSkillsPickerFixture(t, skills.Set{Installed: []skills.Skill{s}, Loaded: []skills.Skill{s}}, SkillsView{
		GlobalRoot: strings.Join(global, " "), ProjectRoot: strings.Join(project, " "),
		Skipped: []SkippedSkill{{Path: strings.Join(path, " "), Reason: strings.Join(reason, " ")}},
	}, s)
	p := f.openSkills()
	walk := func(key tcell.Key, until string, want ...[]string) {
		t.Helper()
		var seen string
		for range 200 {
			lines, _ := drawnLines(t, f.a.pages.GetPage(skillsPickerPage), 32, 5)
			shown := strings.Join(lines, "\n")
			seen += shown
			if strings.Contains(shown, until) {
				break
			}
			f.press(key)
		}
		for _, word := range append(slices.Concat(want...), until) {
			if !strings.Contains(seen, word) {
				t.Fatalf("pressing %s never showed %q", tcell.KeyNames[key], word)
			}
		}
	}
	if rows := p.list.wrapped(30); len(rows[0]) <= 6 || len(rows[len(rows)-1]) <= 6 {
		t.Fatalf("long rows wrap to %d and %d lines, want more than twice the 3-line box", len(rows[0]), len(rows[len(rows)-1]))
	}

	walk(tcell.KeyDown, "reason35", path, reason)
	f.press(tcell.KeyEnter)
	if f.a.pages.HasPage(skillsDetailsPage) {
		t.Fatal("Enter opened details on a skipped entry")
	}
	walk(tcell.KeyUp, "Global:", reason, path, project, global)
	walk(tcell.KeyPgDn, "global35", global)
	walk(tcell.KeyPgUp, "Global:", global)

	walk(tcell.KeyDown, "notes (global)", global, project)
	if p.selected != skillIDOf(s) {
		t.Fatalf("selected = %+v, want %+v", p.selected, skillIDOf(s))
	}
	f.press(tcell.KeyEnter)
	if !f.a.pages.HasPage(skillsDetailsPage) {
		t.Fatal("Enter did not open the skill's details")
	}
	f.press(tcell.KeyEscape, tcell.KeyEscape)
	if f.a.panelOpen {
		t.Fatal("Esc did not close the picker")
	}
}

type orderingHost struct {
	*fakeHost
	steps []string
}

func (h *orderingHost) FlushActive() error {
	h.steps = append(h.steps, fmt.Sprintf("flush with %d events", len(h.events())))
	return nil
}

func TestSkillsHandler_AppendsAndFlushesBeforeOpeningThePicker(t *testing.T) {
	host := &orderingHost{fakeHost: newFakeHost()}
	opened := 0
	handler := NewSkillsHandler(func() (skills.Set, SkillsView) { return skills.Set{}, SkillsView{} },
		func(skills.Set, SkillsView, *Registry) {
			opened++
			host.steps = append(host.steps, "open")
		})
	reg := BuildRegistry(map[string]HandlerFunc{"skills": handler})
	if res := reg.DispatchSlashInput("/skills", host); res.Status != StatusHandled || res.Err != nil {
		t.Fatalf("dispatch /skills = %+v, want handled without error", res)
	}
	if want := []string{"flush with 1 events", "open"}; !slices.Equal(host.steps, want) {
		t.Fatalf("steps = %q, want %q", host.steps, want)
	}
	if p := decodeSlash(t, host.events()[0]); p.Name != "skills" || p.Outcome != "success" || len(p.Args) != 0 {
		t.Fatalf("event = %+v, want skills success with no args", p)
	}

	opened = 0
	if err := handler(&appendFailContext{}, nil); err == nil || err.Error() != "append refused" || opened != 0 {
		t.Fatalf("handler error = %v, opened %d times; want the append error and no picker", err, opened)
	}
	if NewSubmitFunc(reg, newFlushErrHost(errors.New("disk full")), nil)("/skills") || opened != 0 {
		t.Fatalf("picker opened %d times after a failed flush, want /skills refused and no picker", opened)
	}
}
