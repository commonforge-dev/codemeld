package tui

import (
	"fmt"
	"slices"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/skills"
)

const (
	skillsInstallPage        = "skills-install"
	skillsDownloadPage       = "skills-download"
	skillsInstallSelectPage  = "skills-install-select"
	skillsInstallConfirmPage = "skills-install-confirm"
	skillsInstallResultPage  = "skills-install-result"
)

// The caller must call exactly one of Cancel and Confirm, once.
type SkillInstall struct {
	Source, Commit string
	Candidates     []skills.Candidate
	Targets        func(scope skills.Layer) ([]skills.PublishTarget, error)
	Cancel         func(done func(problems []string))
	Confirm        func(names []string, done func(items []skills.PublishOutcome, problems []string)) (cancel func())
}

// InstallSkillFolder ends in a call to either ReviewSkillInstall or failed. A cancelled one passes
// failed only what could not be cleaned up.
type InstallSkillFolder func(input string, failed func(problems []string)) (cancel func(), err error)

// InstallSkillGitHub ends like InstallSkillFolder.
type InstallSkillGitHub func(request skills.GitHubRequest, consent skills.GitHubConsent, failed func(problems []string)) (cancel func(), err error)

// quietText is text that a click scrolls or selects without taking the keyboard from the page.
type quietText struct{ *tview.TextView }

func newQuietText() quietText {
	return quietText{tview.NewTextView().SetWordWrap(true).SetTextColor(tcell.ColorDefault)}
}

func (q quietText) MouseHandler() func(tview.MouseAction, *tcell.EventMouse, func(tview.Primitive)) (bool, tview.Primitive) {
	return func(action tview.MouseAction, event *tcell.EventMouse, _ func(tview.Primitive)) (bool, tview.Primitive) {
		return q.TextView.MouseHandler()(action, event, func(tview.Primitive) {})
	}
}

type skillInstaller struct {
	SkillInstall
	action   int
	stop     func()
	field    *tview.InputField
	note     quietText
	list     *wrapList
	facts    quietText
	rows     []int
	scope    skills.Layer
	targets  map[string]skills.PublishTarget
	refused  string
	hint     string
	selected map[string]bool
}

func (a *App) OfferSkillInstall(install InstallSkillFolder) {
	if p, ok := a.pages.GetPage(skillsPickerPage).(*skillsPicker); ok {
		p.installFolder = install
	}
}

func (a *App) OfferSkillDownload(install InstallSkillGitHub) {
	if p, ok := a.pages.GetPage(skillsPickerPage).(*skillsPicker); ok {
		p.installGitHub = install
	}
}

func (a *App) openSkillInstall(p *skillsPicker, label, title string, enter func(f *skillInstaller)) {
	f := &skillInstaller{field: tview.NewInputField(), note: newQuietText()}
	p.install = f
	f.field.SetLabel(label)
	f.field.SetLabelStyle(tcell.StyleDefault)
	f.field.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		switch ev.Key() {
		case tcell.KeyEnter:
			enter(f)
			return nil
		case tcell.KeyUp, tcell.KeyDown, tcell.KeyPgUp, tcell.KeyPgDn:
			f.note.InputHandler()(ev, func(tview.Primitive) {})
			return nil
		}
		return ev
	})
	body := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(f.field, 1, 0, true).
		AddItem(f.note, 0, 1, false)
	body.SetBorder(true)
	body.SetTitle(title)
	a.pages.AddPage(skillsInstallPage, wrapOverlayPage(body), true, true)
	a.app.SetFocus(f.field)
}

func (a *App) readSkillFolder(p *skillsPicker, f *skillInstaller) {
	if f.stop != nil {
		return
	}
	p.startInstall(f, "reading…", func(failed func([]string)) (func(), error) {
		return p.installFolder(f.field.GetText(), failed)
	})
}

func (a *App) openSkillDownload(p *skillsPicker, f *skillInstaller) {
	if f.stop != nil {
		return
	}
	request, err := skills.ParseGitHubSource(f.field.GetText())
	if err != nil {
		f.note.SetText(skillShown(err.Error()))
		return
	}
	d := request.Disclosure()
	requested := "Root folder of the default branch"
	if d.Tree != "" {
		requested = "Branch, tag or commit, then folder: " + d.Tree
	}
	confirm := newWrapList()
	confirm.SetUseStyleTags(false, false)
	confirm.SetWrapAround(false)
	for _, fact := range append([]string{
		"Repository: " + d.Owner + "/" + d.Repo, requested, "Connects to: " + strings.Join(d.Hosts, " and "),
	}, d.Warnings...) {
		confirm.AddItem(skillShown(fact), "", 0, nil)
	}
	confirm.AddItem("Cancel", "", 0, func() { a.dismissSkillInstall(p) })
	confirm.AddItem("Download", "", 0, func() {
		a.closeSkillDownload(f)
		p.startInstall(f, "downloading…", func(failed func([]string)) (func(), error) {
			return p.installGitHub(request, request.Consent(true), failed)
		})
	})
	confirm.SetCurrentItem(-2)
	confirm.SetInputCapture(confirm.scrollLongRow)
	confirm.SetBorder(true)
	confirm.SetTitle(" confirm download ")
	f.note.SetText("")
	a.pages.AddPage(skillsDownloadPage, wrapOverlayPage(confirm), true, true)
	a.app.SetFocus(confirm)
}

func (a *App) closeSkillDownload(f *skillInstaller) {
	a.pages.RemovePage(skillsDownloadPage)
	a.app.SetFocus(f.field)
}

func (p *skillsPicker) startInstall(f *skillInstaller, progress string, start func(failed func(problems []string)) (cancel func(), err error)) {
	action := p.action + 1
	stop, err := start(func(problems []string) {
		f.stop = nil
		if len(problems) == 0 {
			problems = []string{"cancelled"}
		}
		if p.action == action {
			p.reportInstall(f, problems)
		}
	})
	if err != nil {
		f.note.SetText(skillShown(err.Error()))
		return
	}
	p.action, f.action, f.stop, p.result = action, action, stop, ""
	p.refill()
	f.note.SetText(progress)
}

func (p *skillsPicker) reportInstall(f *skillInstaller, lines []string) {
	p.result = "Install - " + strings.Join(lines, "; ")
	p.refill()
	f.note.SetText(shownLines(lines)).ScrollToBeginning()
}

func shownLines(lines []string) string {
	shown := make([]string, len(lines))
	for i, line := range lines {
		shown[i] = skillShown(line)
	}
	return strings.Join(shown, "\n")
}

func (a *App) ReviewSkillInstall(review SkillInstall) {
	p, ok := a.pages.GetPage(skillsPickerPage).(*skillsPicker)
	if !ok || p.install == nil {
		review.Cancel(func([]string) {})
		return
	}
	f := p.install
	f.SkillInstall, f.stop = review, nil
	f.list, f.facts = newWrapList(), newQuietText()
	f.note.SetText("")
	f.list.SetUseStyleTags(false, false)
	f.list.SetChangedFunc(func(i int, _, _ string, _ rune) { f.showFacts(p, i) })
	f.list.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		switch ev.Key() {
		case tcell.KeyEnter:
			a.openSkillInstallConfirm(p, f)
			return nil
		case tcell.KeyPgUp, tcell.KeyPgDn:
			f.facts.InputHandler()(ev, func(tview.Primitive) {})
			return nil
		case tcell.KeyRune:
			f.pressRune(p, ev.Rune())
			return nil
		}
		return f.list.scrollLongRow(ev)
	})
	f.setScope(p, skills.Project)
	f.list.SetCurrentItem(max(0, slices.Index(f.rows, 0)))
	body := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(f.list, 0, 1, true).
		AddItem(nil, 1, 0, false).
		AddItem(f.facts, 0, 1, false)
	body.SetBorder(true)
	body.SetTitle(" install - Space: select · s: scope · Enter: review · PgUp/PgDn: details ")
	a.pages.AddPage(skillsInstallSelectPage, wrapOverlayPage(body), true, true)
	a.app.SetFocus(f.list)
}

func (f *skillInstaller) pressRune(p *skillsPicker, r rune) {
	switch r {
	case ' ':
		c, ok := f.candidate(f.list.GetCurrentItem())
		if !ok || !f.eligible(c) {
			return
		}
		f.hint = ""
		f.selected[c.Name] = !f.selected[c.Name]
		f.fill(p)
	case 's':
		scope := skills.Global
		if f.scope == skills.Global {
			scope = skills.Project
		}
		f.setScope(p, scope)
	}
}

func (f *skillInstaller) setScope(p *skillsPicker, scope skills.Layer) {
	f.scope, f.selected, f.targets, f.refused, f.hint = scope, map[string]bool{}, map[string]skills.PublishTarget{}, "", ""
	targets, err := f.Targets(scope)
	if err != nil {
		f.refused = "Skills cannot be installed in this scope: " + err.Error()
	}
	for _, t := range targets {
		f.targets[t.Name] = t
	}
	f.fill(p)
}

func (f *skillInstaller) candidate(i int) (skills.Candidate, bool) {
	if i >= len(f.rows) || f.rows[i] < 0 {
		return skills.Candidate{}, false
	}
	return f.Candidates[f.rows[i]], true
}

func (f *skillInstaller) eligible(c skills.Candidate) bool {
	target, ok := f.targets[c.Name]
	return ok && c.Reason == "" && target.Reason == ""
}

func (f *skillInstaller) chosen() []string {
	var names []string
	for _, c := range f.Candidates {
		if f.selected[c.Name] {
			names = append(names, c.Name)
		}
	}
	return names
}

func (f *skillInstaller) fill(p *skillsPicker) {
	current := -1
	if i := f.list.GetCurrentItem(); i < len(f.rows) {
		current = f.rows[i]
	}
	root := p.view.ProjectRoot
	if f.scope == skills.Global {
		root = p.view.GlobalRoot
	}
	f.rows = nil
	f.list.Clear()
	add := func(text string, candidate int) {
		f.rows = append(f.rows, candidate)
		f.list.AddItem(skillShown(text), "", 0, nil)
	}
	add("Source: "+f.Source, -1)
	if f.Commit != "" {
		add("Commit: "+f.Commit, -1)
	}
	add("Scope: "+string(f.scope)+" - "+root, -1)
	for _, text := range []string{f.refused, f.hint} {
		if text != "" {
			add(text, -1)
		}
	}
	if len(f.Candidates) == 0 {
		add("No skills found.", -1)
	}
	for i, c := range f.Candidates {
		mark := "    "
		switch {
		case f.selected[c.Name]:
			mark = "[x] "
		case f.eligible(c):
			mark = "[ ] "
		}
		row := mark + c.Name + " (" + c.RelativePath + ")"
		if problem := f.problem(c); problem != "" {
			row += " - " + problem
		}
		add(row, i)
	}
	f.list.SetCurrentItem(slices.Index(f.rows, current))
	f.showFacts(p, f.list.GetCurrentItem())
}

func (f *skillInstaller) problem(c skills.Candidate) string {
	if c.Reason != "" {
		return "invalid: " + c.Reason
	}
	if reason := f.targets[c.Name].Reason; reason != "" {
		return "conflict: " + reason
	}
	return ""
}

func (f *skillInstaller) showFacts(p *skillsPicker, i int) {
	c, ok := f.candidate(i)
	if !ok {
		f.facts.SetText("")
		return
	}
	lines := []string{"Name: " + c.Name, "Path: " + c.RelativePath}
	if c.Description != "" {
		lines = append(lines, "Description: "+c.Description)
	}
	if target, ok := f.targets[c.Name]; ok {
		lines = append(lines, "Destination: "+target.Destination)
	}
	if problem := f.problem(c); problem != "" {
		lines = append(lines, "Not selectable: "+problem)
	}
	if effect := f.shadowing(p, c); effect != "" {
		lines = append(lines, "Shadowing: "+effect)
	}
	lines = append(lines, "Files:")
	for _, file := range c.Files {
		line := "  " + file
		if _, ok := slices.BinarySearch(c.Executable, file); ok {
			line += " (executable)"
		}
		lines = append(lines, line)
	}
	f.facts.SetText(shownLines(lines)).ScrollToBeginning()
}

func (f *skillInstaller) shadowing(p *skillsPicker, c skills.Candidate) string {
	if c.Reason != "" {
		return ""
	}
	for _, s := range p.set.Installed {
		if s.Name != c.Name || s.Layer == f.scope || s.Uninstalling {
			continue
		}
		if f.scope == skills.Project {
			return "hides the global copy in this project: " + s.Folder
		}
		state := ""
		if s.Paused {
			state = "paused "
		}
		return "hidden in this project by its own " + state + "copy: " + s.Folder
	}
	return ""
}

func (a *App) openSkillInstallConfirm(p *skillsPicker, f *skillInstaller) {
	names := f.chosen()
	if len(names) == 0 {
		f.hint = "Select at least one skill with Space first."
		f.fill(p)
		return
	}
	confirm := newWrapList()
	confirm.SetUseStyleTags(false, false)
	confirm.SetWrapAround(false)
	confirm.AddItem("Scope: "+string(f.scope), "", 0, nil)
	for _, name := range names {
		confirm.AddItem("Install to: "+skillShown(f.targets[name].Destination), "", 0, nil)
	}
	executable := 0
	for _, c := range f.Candidates {
		if f.selected[c.Name] {
			executable += len(c.Executable)
		}
	}
	switch executable {
	case 0:
	case 1:
		confirm.AddItem("Includes 1 executable file.", "", 0, nil)
	default:
		confirm.AddItem(fmt.Sprintf("Includes %d executable files.", executable), "", 0, nil)
	}
	confirm.AddItem("Instructions and bundled scripts are untrusted.", "", 0, nil)
	confirm.AddItem("Cancel", "", 0, func() {
		a.closeSkillInstall(p)
		a.cancelSkillInstall(p, f)
	})
	confirm.AddItem("Install", "", 0, func() { a.installSkills(p, f, names) })
	confirm.SetCurrentItem(-2)
	confirm.SetInputCapture(confirm.scrollLongRow)
	confirm.SetBorder(true)
	confirm.SetTitle(" confirm install ")
	a.pages.AddPage(skillsInstallConfirmPage, wrapOverlayPage(confirm), true, true)
	a.app.SetFocus(confirm)
}

func (a *App) cancelSkillInstall(p *skillsPicker, f *skillInstaller) {
	action := f.action
	f.Cancel(func(problems []string) {
		if p.action == action && len(problems) > 0 {
			p.reportInstall(f, problems)
		}
	})
}

func (a *App) closeSkillInstall(p *skillsPicker) {
	for _, page := range []string{skillsInstallResultPage, skillsInstallConfirmPage, skillsInstallSelectPage, skillsInstallPage} {
		a.pages.RemovePage(page)
	}
	p.install = nil
	a.app.SetFocus(p.list)
}

func (a *App) installSkills(p *skillsPicker, f *skillInstaller, names []string) {
	a.closeSkillInstall(p)
	p.install = f
	results := newWrapList()
	results.SetUseStyleTags(false, false)
	results.SetInputCapture(results.scrollLongRow)
	results.AddItem("installing…", "", 0, nil)
	results.SetBorder(true)
	results.SetTitle(" install results - Esc: back ")
	a.pages.AddPage(skillsInstallResultPage, wrapOverlayPage(results), true, true)
	a.app.SetFocus(results)
	f.stop = f.Confirm(names, func(items []skills.PublishOutcome, problems []string) {
		f.stop = nil
		lines := append(problems, f.outcomes(items)...)
		if p.install != f {
			if p.action == f.action {
				p.reportInstall(f, lines)
			}
			return
		}
		results.Clear()
		for _, line := range lines {
			results.AddItem(skillShown(line), "", 0, nil)
		}
	})
}

func (f *skillInstaller) outcomes(items []skills.PublishOutcome) []string {
	var lines []string
	for _, c := range f.Candidates {
		target := f.targets[c.Name]
		status, where, reason := "skipped", target.Destination, "not selected"
		i := slices.IndexFunc(items, func(o skills.PublishOutcome) bool { return o.Name == c.Name })
		switch {
		case c.Reason != "":
			where, reason = c.RelativePath, c.Reason
		case i >= 0:
			status, reason = items[i].Status, items[i].Reason
		case target.Reason != "":
			reason = target.Reason
		case f.selected[c.Name]:
			status, reason = "failed", "nothing was installed"
		}
		line := status + ": " + c.Name + " - " + where
		if reason != "" {
			line += " - " + reason
		}
		lines = append(lines, line)
	}
	return lines
}

func (a *App) dismissSkillInstall(p *skillsPicker) bool {
	f := p.install
	if f == nil {
		return false
	}
	switch {
	case a.pages.HasPage(skillsDownloadPage):
		a.closeSkillDownload(f)
	case a.pages.HasPage(skillsInstallConfirmPage):
		a.pages.RemovePage(skillsInstallConfirmPage)
		a.app.SetFocus(f.list)
	case a.pages.HasPage(skillsInstallSelectPage):
		a.pages.RemovePage(skillsInstallSelectPage)
		a.app.SetFocus(f.field)
		a.cancelSkillInstall(p, f)
	default:
		if f.stop != nil {
			f.stop()
			p.result = "Install - cancelling…"
			p.refill()
		}
		a.closeSkillInstall(p)
	}
	return true
}
