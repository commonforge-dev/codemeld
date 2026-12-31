package tui

import (
	"cmp"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/skills"
)

const (
	skillsPickerPage    = "skills-picker"
	skillsDetailsPage   = "skills-details"
	skillsUninstallPage = "skills-uninstall"
)

type skillID struct {
	layer  skills.Layer
	name   string
	folder string
}

var (
	rescanRow        = skillID{layer: "rescan"}
	installFolderRow = skillID{layer: "install-folder"}
	installGitHubRow = skillID{layer: "install-github"}
)

func skillIDOf(s skills.Skill) skillID { return skillID{s.Layer, s.Name, s.Folder} }

type skillsPicker struct {
	*overlayBackground
	list            *wrapList
	prev            tview.Primitive
	set             skills.Set
	view            SkillsView
	reg             *Registry
	failure         string
	rescan          func() error
	setPaused       SetSkillPaused
	reviewUninstall ReviewSkillUninstall
	cancelUninstall func()
	installFolder   InstallSkillFolder
	installGitHub   InstallSkillGitHub
	install         *skillInstaller
	progress        string
	result          string
	rows            []skillID
	selected        skillID
	details         *tview.TextView
	shown           skills.Skill
	outcome         string
	action          int
}

type SetSkillPaused func(installation skills.Skill, paused bool, done func(error)) error

// The caller must call exactly one of Cancel and Confirm, once.
type SkillUninstall struct {
	Name    string
	Layer   skills.Layer
	Folder  string
	Cancel  func()
	Confirm func(done func(outcome string, partial bool))
}

type ReviewSkillUninstall func(installation skills.Skill) (SkillUninstall, error)

func (a *App) OpenSkillsPicker(set skills.Set, view SkillsView, reg *Registry, failure string, rescan func() error, setPaused SetSkillPaused) {
	if a.anyOverlayOpen() {
		return
	}
	p := &skillsPicker{list: newWrapList(), prev: a.app.GetFocus(), set: set, view: view, reg: reg, failure: failure, rescan: rescan, setPaused: setPaused}
	p.list.SetUseStyleTags(false, false)
	p.list.SetMainTextStyle(tcell.StyleDefault)
	p.list.SetChangedFunc(func(i int, _, _ string, _ rune) { p.selected = p.rows[i] })
	p.list.SetSelectedFunc(func(int, string, string, rune) {
		switch p.selected {
		case rescanRow:
			p.startRescan()
		case installFolderRow:
			a.openSkillInstall(p, "Folder: ", " install from folder ", func(f *skillInstaller) { a.readSkillFolder(p, f) })
		case installGitHubRow:
			a.openSkillInstall(p, "Link: ", " install from GitHub ", func(f *skillInstaller) { a.openSkillDownload(p, f) })
		default:
			a.openSkillDetails(p)
		}
	})
	p.list.SetInputCapture(p.list.scrollLongRow)
	p.fill()
	body := tview.NewFlex().AddItem(p.list, 0, 1, true)
	body.SetBorder(true)
	body.SetTitle(" skills ")
	p.overlayBackground = wrapOverlayPage(body)

	a.panelOpen = true
	a.pages.AddPage(skillsPickerPage, p, true, true)
	a.app.SetFocus(p.list)
}

func (a *App) OfferSkillUninstall(review ReviewSkillUninstall) {
	if p, ok := a.pages.GetPage(skillsPickerPage).(*skillsPicker); ok {
		p.reviewUninstall = review
	}
}

func (a *App) RefreshSkillsPicker(set skills.Set, view SkillsView, reg *Registry, failure string) {
	p, ok := a.pages.GetPage(skillsPickerPage).(*skillsPicker)
	if !ok {
		return
	}
	p.set, p.view, p.reg, p.failure, p.progress = set, view, reg, failure, "list updated"
	p.refill()
	if now, ok := p.installed(skillIDOf(p.shown)); ok && (now.Paused != p.shown.Paused || now.Uninstalling != p.shown.Uninstalling) && a.pages.HasPage(skillsDetailsPage) {
		p.showDetails(now, p.outcome)
	}
}

func (p *skillsPicker) refill() {
	selected := p.selected
	p.rows = nil
	p.list.Clear()
	p.fill()
	if i := slices.Index(p.rows, selected); i >= 0 && selected != (skillID{}) {
		p.list.SetCurrentItem(i)
	}
}

func (p *skillsPicker) startRescan() {
	p.showProgress("scanning…")
	if err := p.rescan(); err != nil {
		p.showProgress(err.Error())
	}
}

func (p *skillsPicker) showProgress(text string) {
	p.progress, p.result = text, ""
	p.refill()
}

func (p *skillsPicker) rescanText() string {
	if p.progress == "" {
		return "Rescan skills"
	}
	return "Rescan skills - " + skillShown(p.progress)
}

func (w *wrapList) scrollLongRow(ev *tcell.EventKey) *tcell.EventKey {
	_, _, width, height := w.GetInnerRect()
	rows, current := w.wrapped(width), w.GetCurrentItem()
	if len(rows[current]) <= height {
		return ev
	}
	above := w.offset
	for _, row := range rows[:current] {
		above -= len(row)
	}
	below := len(rows[current]) - height - above
	step := 1
	if ev.Key() == tcell.KeyPgUp || ev.Key() == tcell.KeyPgDn {
		step = height
	}
	switch ev.Key() {
	case tcell.KeyUp, tcell.KeyPgUp:
		if above > 0 {
			w.offset -= min(step, above)
			return nil
		}
	case tcell.KeyDown, tcell.KeyTab, tcell.KeyPgDn:
		if below > 0 {
			w.offset += min(step, below)
			return nil
		}
	}
	return ev
}

func (a *App) dismissSkillsPicker() bool {
	p, ok := a.pages.GetPage(skillsPickerPage).(*skillsPicker)
	if !ok {
		return false
	}
	if a.dismissSkillInstall(p) {
		return true
	}
	if a.pages.HasPage(skillsUninstallPage) {
		a.closeSkillUninstall(p)
		p.cancelUninstall()
		return true
	}
	if a.pages.HasPage(skillsDetailsPage) {
		a.closeSkillDetails(p)
		return true
	}
	a.panelOpen = false
	a.closeOverlayPage(skillsPickerPage, &p.prev)
	return true
}

func (a *App) closeSkillDetails(p *skillsPicker) {
	a.pages.RemovePage(skillsDetailsPage)
	a.app.SetFocus(p.list)
}

func (a *App) closeSkillUninstall(p *skillsPicker) {
	a.pages.RemovePage(skillsUninstallPage)
	a.app.SetFocus(p.details)
}

func (p *skillsPicker) installed(id skillID) (skills.Skill, bool) {
	i := slices.IndexFunc(p.set.Installed, func(s skills.Skill) bool { return skillIDOf(s) == id })
	if i < 0 {
		return skills.Skill{}, false
	}
	return p.set.Installed[i], true
}

func (a *App) openSkillDetails(p *skillsPicker) {
	s, ok := p.installed(p.selected)
	if !ok {
		return
	}
	p.details = tview.NewTextView().SetWordWrap(true).SetTextColor(tcell.ColorDefault)
	p.details.SetBorder(true)
	p.details.SetDoneFunc(func(key tcell.Key) {
		if key == tcell.KeyEnter && !p.shown.Uninstalling {
			p.togglePause()
		}
	})
	p.details.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() == tcell.KeyRune && ev.Rune() == 'u' {
			a.openSkillUninstall(p)
			return nil
		}
		return ev
	})
	p.showDetails(s, "")
	a.pages.AddPage(skillsDetailsPage, wrapOverlayPage(p.details), true, true)
	a.app.SetFocus(p.details)
}

func (p *skillsPicker) showDetails(s skills.Skill, result string) {
	p.shown, p.outcome = s, result
	text := p.describe(s)
	if result != "" {
		text = skillShown(result) + "\n" + text
	}
	p.details.SetTitle(" skill - " + skillKeys(s) + " ")
	p.details.SetText(text).ScrollToBeginning()
}

func skillKeys(s skills.Skill) string {
	if s.Uninstalling {
		return "u: Uninstall"
	}
	return "Enter: " + pauseAction(s) + " · u: Uninstall"
}

func pauseAction(s skills.Skill) string {
	if s.Paused {
		return "Resume"
	}
	return "Pause"
}

func (p *skillsPicker) togglePause() {
	target := p.shown
	id, want := skillIDOf(target), !target.Paused
	report := func(outcome string) { p.report(pauseAction(target), target, outcome) }
	action := p.action + 1
	err := p.setPaused(target, want, func(err error) {
		if p.action != action {
			return
		}
		now, ok := p.installed(id)
		switch {
		case err != nil:
			report(err.Error())
		case !ok:
			report("saved; this skill is no longer installed")
		case now.Paused != want:
			report("already saved; use Rescan skills to update the list")
		default:
			report("saved")
		}
	})
	if err != nil {
		report(err.Error())
		return
	}
	p.action = action
	report("saving…")
}

func (p *skillsPicker) report(action string, target skills.Skill, outcome string) {
	p.result = action + " " + target.Name + " (" + string(target.Layer) + ") - " + outcome
	p.refill()
	if skillIDOf(p.shown) != skillIDOf(target) {
		return
	}
	now, ok := p.installed(skillIDOf(target))
	if !ok {
		now = p.shown
	}
	p.showDetails(now, p.result)
}

func (a *App) openSkillUninstall(p *skillsPicker) {
	target := p.shown
	review, err := p.reviewUninstall(target)
	if err != nil {
		p.report("Uninstall", target, err.Error())
		return
	}
	p.cancelUninstall = review.Cancel
	confirm := newWrapList()
	confirm.SetUseStyleTags(false, false)
	confirm.SetWrapAround(false)
	for _, fact := range []string{
		"Name: " + skillShown(review.Name),
		"Scope: " + string(review.Layer),
		"Folder: " + skillShown(review.Folder),
		"This permanently deletes the folder, including edits and extra files. This cannot be undone.",
	} {
		confirm.AddItem(fact, "", 0, nil)
	}
	confirm.AddItem("Cancel", "", 0, func() { a.dismissSkillsPicker() })
	confirm.AddItem("Uninstall", "", 0, func() { a.uninstallSkill(p, target, review) })
	confirm.SetCurrentItem(-2)
	confirm.SetInputCapture(confirm.scrollLongRow)
	confirm.SetBorder(true)
	confirm.SetTitle(" confirm uninstall ")
	a.pages.AddPage(skillsUninstallPage, wrapOverlayPage(confirm), true, true)
	a.app.SetFocus(confirm)
}

func (a *App) uninstallSkill(p *skillsPicker, target skills.Skill, review SkillUninstall) {
	a.closeSkillUninstall(p)
	p.action++
	action := p.action
	p.report("Uninstall", target, "deleting…")
	review.Confirm(func(outcome string, partial bool) {
		_, listed := p.installed(skillIDOf(target))
		switch {
		case partial && listed:
			outcome += "; use Uninstall again to finish"
		case partial:
			outcome += "; delete the folder by hand: " + target.Folder
		}
		if !listed && skillIDOf(p.shown) == skillIDOf(target) && p.details.HasFocus() {
			a.closeSkillDetails(p)
		}
		if p.action == action {
			p.report("Uninstall", target, outcome)
		}
	})
}

func skillShown(v string) string { return forcedBreaks.Replace(mcpShown(v)) }

func (p *skillsPicker) addRow(text string, id skillID) {
	p.rows = append(p.rows, id)
	p.list.AddItem(text, "", 0, nil)
}

func (p *skillsPicker) fill() {
	p.addRow("Global: "+skillShown(p.view.GlobalRoot), skillID{})
	p.addRow("Project: "+skillShown(p.view.ProjectRoot), skillID{})
	if p.result != "" {
		p.addRow(skillShown(p.result), skillID{})
	}
	if p.failure != "" {
		p.addRow("No skills are active: "+skillShown(p.failure), skillID{})
	} else if p.set.Fatal {
		p.addRow("No skills are active because a skills folder could not be loaded. See Not loaded.", skillID{})
	}
	if len(p.set.Installed) == 0 {
		p.addRow("No skills are installed. Skills live in ~/.codemeld/skills (every project) and .codemeld/skills (this project).", skillID{})
	}
	first := len(p.rows)
	p.addRow("Install from folder", installFolderRow)
	p.addRow("Install from GitHub", installGitHubRow)
	p.addRow(p.rescanText(), rescanRow)
	for _, s := range p.set.Installed {
		row := skillShown(s.Name) + " (" + string(s.Layer) + ")"
		if status := p.status(s); status != "" {
			row += " - " + status
		}
		p.addRow(row, skillIDOf(s))
	}
	heading := "Not loaded"
	for _, s := range p.view.Skipped {
		if p.overridden(s) {
			continue
		}
		if heading != "" {
			p.addRow(heading, skillID{})
			heading = ""
		}
		p.addRow("  "+skillShown(s.Path), skillID{})
		p.addRow("    "+skillShown(s.Reason), skillID{})
	}
	if len(p.set.Installed) > 0 {
		first += 3
	}
	p.list.SetCurrentItem(first)
}

func (p *skillsPicker) overridden(s SkippedSkill) bool {
	return slices.Contains(p.set.Skipped, skills.Skipped{Path: s.Path, Reason: skills.OverriddenByProject})
}

func (p *skillsPicker) active(s skills.Skill) bool {
	return slices.ContainsFunc(p.set.Loaded, func(l skills.Skill) bool { return skillIDOf(l) == skillIDOf(s) })
}

func (p *skillsPicker) shadowed(s skills.Skill) bool {
	return !p.active(s) && s.Layer == skills.Global && slices.ContainsFunc(p.set.Installed, func(o skills.Skill) bool {
		return o.Layer == skills.Project && o.Name == s.Name && !o.Uninstalling
	})
}

func (p *skillsPicker) status(s skills.Skill) string {
	if s.Uninstalling {
		return "Uninstall not finished"
	}
	if p.active(s) {
		return "active"
	}
	var states []string
	if p.shadowed(s) {
		states = append(states, "shadowed")
	}
	if s.Paused {
		states = append(states, "paused")
	}
	return strings.Join(states, ", ")
}

func (p *skillsPicker) describe(s skills.Skill) string {
	lines := []string{
		"Name: " + skillShown(s.Name),
		"Scope: " + string(s.Layer),
		"Status: " + cmp.Or(p.status(s), "not active"),
	}
	if s.Uninstalling {
		return strings.Join(append(lines, "File: "+skillShown(filepath.Join(s.Folder, "SKILL.md.uninstalling"))), "\n")
	}
	if p.shadowed(s) {
		for _, k := range p.view.Skipped {
			if k.Path == s.Folder && p.overridden(k) {
				lines = append(lines, "Reason: "+skillShown(k.Reason))
			}
		}
	}
	lines = append(lines,
		"Description: "+skillShown(skillDescription(s.Description)),
		"File: "+skillShown(filepath.Join(s.Folder, "SKILL.md")),
	)
	if r := p.restriction(s); r != "" {
		lines = append(lines, r)
	}
	return strings.Join(lines, "\n")
}

func (p *skillsPicker) restriction(s skills.Skill) string {
	slash := namePattern.MatchString(s.Name)
	if p.active(s) {
		_, slash = p.reg.byName[s.Name]
	}
	switch {
	case s.ModelInvocable && slash:
		return ""
	case slash:
		return "slash command only"
	case s.ModelInvocable:
		return "cannot be started by a slash command"
	}
	return "cannot be started by the model or a slash command"
}
