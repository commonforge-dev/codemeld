package tui

import (
	"slices"
	"strconv"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/fserrors"
)

const (
	settingsIgnoredProjectsPage = "settings-ignored-projects"
	ignoredProjectsRowLabel     = "ignored projects"
	ignoredProjectsInfoLine     = "codemeld does not ask to approve these projects; remove one to be asked at its next launch"
	ignoredProjectsFooter       = "remove r   esc back"
	ignoredProjectsEmptyRow     = "(no ignored projects)"
)

type IgnoredProjectRow struct {
	Root    string
	Current bool
}

type IgnoredProjectSettings struct {
	List   func() ([]IgnoredProjectRow, string)
	Remove func(root string) string
}

type ignoredProjectsPage struct {
	list *wrapList
	seam IgnoredProjectSettings
	rows []IgnoredProjectRow
}

func ignoredProjectsRowValue(seam IgnoredProjectSettings) string {
	rows, unreadable := seam.List()
	if unreadable != "" {
		return "unreadable ›"
	}
	return strconv.Itoa(len(rows)) + " ignored ›"
}

func (pp *settingsPickerSession) currentProjectIgnored() bool {
	if pp.session.IgnoredProjects.List == nil {
		return false
	}
	rows, _ := pp.session.IgnoredProjects.List()
	return slices.ContainsFunc(rows, func(r IgnoredProjectRow) bool { return r.Current })
}

func (a *App) openIgnoredProjects() {
	pp := a.settingsPicker
	if pp == nil || pp.session.IgnoredProjects.List == nil {
		return
	}
	page := &ignoredProjectsPage{list: newWrapList(), seam: pp.session.IgnoredProjects}
	page.list.SetUseStyleTags(false, false)
	page.list.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() != tcell.KeyRune || ev.Rune() != 'r' {
			return ev
		}
		a.showIgnoredProjectRemove(page)
		return nil
	})
	body := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(tview.NewTextView().SetWordWrap(true).SetText(ignoredProjectsInfoLine), 2, 0, false).
		AddItem(page.list, 0, 1, true).
		AddItem(tview.NewTextView().SetText(ignoredProjectsFooter), 1, 0, false)
	body.SetBorder(true)
	body.SetTitle(" ignored projects ")
	pp.ignored = page
	page.fill()
	a.pages.AddPage(settingsIgnoredProjectsPage, wrapOverlayPage(body), true, true)
	a.app.SetFocus(page.list)
}

func (p *ignoredProjectsPage) fill() {
	rows, unreadable := p.seam.List()
	p.list.Clear()
	p.rows = nil
	switch {
	case unreadable != "":
		p.list.AddItem("  list unreadable: "+fserrors.CollapseControls(unreadable)+"; every project is asked about", "", 0, nil)
	case len(rows) == 0:
		p.list.AddItem(ignoredProjectsEmptyRow, "", 0, nil)
	default:
		p.rows = rows
		for _, r := range rows {
			line := "  " + fserrors.CollapseControls(r.Root)
			if r.Current {
				line += " — this project"
			}
			p.list.AddItem(line, "", 0, nil)
		}
	}
}

func (a *App) showIgnoredProjectRemove(page *ignoredProjectsPage) {
	i := page.list.GetCurrentItem()
	if page.seam.Remove == nil || i < 0 || i >= len(page.rows) {
		return
	}
	root := page.rows[i].Root
	text := "Stop ignoring this project?\n\n" + shareConfirmFact(root) + "\n\ncodemeld asks whether to approve it at its next launch."
	a.confirmSettingsRemove(text, func() string { return page.seam.Remove(root) })
}

func (a *App) dismissIgnoredProjectsPage() bool {
	pp := a.settingsPicker
	if pp == nil || pp.ignored == nil {
		return false
	}
	a.pages.RemovePage(settingsIgnoredProjectsPage)
	pp.ignored = nil
	a.renderSettingsTab()
	if tab, i := pp.rowPlace(settingsRowIgnoredProjects); tab == pp.activeTab {
		pp.list.SetCurrentItem(i)
		a.updateRowHelp(i)
	}
	a.app.SetFocus(pp.list)
	return true
}

func (a *App) RemoveIgnoredProjectForTest(root string) bool {
	pp := a.settingsPicker
	if pp == nil || pp.session.IgnoredProjects.List == nil {
		return false
	}
	if pp.ignored == nil {
		_, i := pp.rowPlace(settingsRowIgnoredProjects)
		pp.activeTab = permTabIndexSettings
		a.renderSettingsTab()
		pp.list.SetCurrentItem(i)
		a.settingsPickerKeys(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	}
	page := pp.ignored
	if page == nil {
		return false
	}
	i := slices.IndexFunc(page.rows, func(r IgnoredProjectRow) bool { return r.Root == root })
	if i < 0 {
		return false
	}
	page.list.SetCurrentItem(i)
	page.list.InputHandler()(tcell.NewEventKey(tcell.KeyRune, 'r', tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
	if !a.pages.HasPage(settingsDeletePage) {
		return false
	}
	a.app.GetFocus().InputHandler()(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
	return true
}

func (a *App) IgnoredProjectsPageRowsForTest() []string {
	pp := a.settingsPicker
	if pp == nil || pp.ignored == nil {
		return nil
	}
	l := pp.ignored.list
	rows := make([]string, l.GetItemCount())
	for i := range rows {
		rows[i], _ = l.GetItemText(i)
	}
	return rows
}
