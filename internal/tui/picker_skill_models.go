package tui

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/fserrors"
)

const (
	settingsSkillModelsPage = "settings-skill-models"
	skillModelsRowLabel     = "Skill child agent models"
	skillModelsInfoLine     = "Child agents a skill starts when you type its command use the model set here; without one they use the main model"
	skillModelsFooter       = "set enter   clear r   esc back"
	skillModelsEmptyRow     = "(no global skills)"
)

type SkillModelRow struct {
	Skill, Model     string
	Stale, Installed bool
}

type SkillModelSettings struct {
	List  func() ([]SkillModelRow, string)
	Set   func(skill, text string) string
	Clear func(skill string) string
}

type skillModelsPage struct {
	list *wrapList
	seam SkillModelSettings
	rows []SkillModelRow
}

func skillModelsRowValue(seam SkillModelSettings) string {
	rows, unreadable := seam.List()
	if unreadable != "" {
		return "unreadable"
	}
	n := 0
	for _, r := range rows {
		if r.Model != "" {
			n++
		}
	}
	if n == 0 {
		return "none"
	}
	return strconv.Itoa(n) + " set"
}

func skillModelLine(r SkillModelRow) string {
	value := r.Model
	switch {
	case value == "":
		value = "main model"
	case !r.Installed:
		value += " (skill not installed)"
	case r.Stale:
		value += " (skill changed; not applied)"
	}
	return renderSettingsRow(fserrors.CollapseControls(r.Skill), fserrors.CollapseControls(value))
}

func (a *App) openSkillModels() {
	pp := a.settingsPicker
	if pp == nil || pp.session.SkillModels.List == nil {
		return
	}
	page := &skillModelsPage{list: newWrapList(), seam: pp.session.SkillModels}
	page.list.SetUseStyleTags(false, false)
	page.list.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		switch {
		case ev.Key() == tcell.KeyEnter, ev.Key() == tcell.KeyRune && ev.Rune() == 'e':
			a.showSkillModelEditor(page)
		case ev.Key() == tcell.KeyRune && ev.Rune() == 'r':
			a.showSkillModelClear(page)
		default:
			return ev
		}
		return nil
	})
	body := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(tview.NewTextView().SetWordWrap(true).SetText(skillModelsInfoLine), 2, 0, false).
		AddItem(page.list, 0, 1, true).
		AddItem(tview.NewTextView().SetText(skillModelsFooter), 1, 0, false)
	body.SetBorder(true)
	body.SetTitle(" skill child agent models ")
	pp.skillModels = page
	page.fill()
	a.pages.AddPage(settingsSkillModelsPage, wrapOverlayPage(body), true, true)
	a.app.SetFocus(page.list)
}

func (p *skillModelsPage) fill() {
	rows, unreadable := p.seam.List()
	p.list.Clear()
	p.rows = nil
	switch {
	case unreadable != "":
		p.list.AddItem(fserrors.CollapseControls(unreadable), "", 0, nil)
	case len(rows) == 0:
		p.list.AddItem(skillModelsEmptyRow, "", 0, nil)
	default:
		slices.SortStableFunc(rows, func(x, y SkillModelRow) int {
			if x.Installed != y.Installed {
				if x.Installed {
					return -1
				}
				return 1
			}
			return cmp.Compare(x.Skill, y.Skill)
		})
		p.rows = rows
		for _, r := range rows {
			p.list.AddItem(skillModelLine(r), "", 0, nil)
		}
	}
}

func (p *skillModelsPage) current() (SkillModelRow, bool) {
	i := p.list.GetCurrentItem()
	if i < 0 || i >= len(p.rows) {
		return SkillModelRow{}, false
	}
	return p.rows[i], true
}

func (a *App) showSkillModelEditor(page *skillModelsPage) {
	row, ok := page.current()
	if !ok || !row.Installed {
		return
	}
	field := newMaxPriceField("model ", strings.Replace(row.Model, " at ", " ", 1))
	field.SetDoneFunc(func(key tcell.Key) {
		if key != tcell.KeyEnter {
			return
		}
		a.cancelSettingsDelete()
		prev := page.list.GetCurrentItem()
		a.Notice(fserrors.CollapseControls(page.seam.Set(row.Skill, field.GetText())))
		page.fill()
		page.list.SetCurrentItem(min(prev, page.list.GetItemCount()-1))
	})
	a.showSettingsFieldDialog(" child agent model for "+row.Skill+" ", field, tview.NewTextView().SetText("provider/id effort"))
}

func (a *App) showSkillModelClear(page *skillModelsPage) {
	row, ok := page.current()
	if !ok || row.Model == "" {
		return
	}
	text := "Clear this skill's child agent model?\n\n" + shareConfirmFact(skillModelLine(row)) + "\n\nIt is removed from your global settings file."
	a.confirmSettingsRemove(text, func() string { return fserrors.CollapseControls(page.seam.Clear(row.Skill)) })
}

func (a *App) dismissSkillModelsPage() bool {
	pp := a.settingsPicker
	if pp == nil || pp.skillModels == nil {
		return false
	}
	a.pages.RemovePage(settingsSkillModelsPage)
	pp.skillModels = nil
	a.renderSettingsTab()
	if tab, i := pp.rowPlace(settingsRowSkillModels); tab == pp.activeTab {
		pp.list.SetCurrentItem(i)
		a.updateRowHelp(i)
	}
	a.app.SetFocus(pp.list)
	return true
}

func (a *App) skillModelsPageForTest() *skillModelsPage {
	pp := a.settingsPicker
	if pp == nil || pp.session.SkillModels.List == nil {
		return nil
	}
	if pp.skillModels == nil {
		a.pressEnterOnSettingsRowForTest(settingsRowSkillModels)
	}
	return pp.skillModels
}

func (a *App) pressSkillModelKeyForTest(skill string, ev *tcell.EventKey) bool {
	page := a.skillModelsPageForTest()
	if page == nil {
		return false
	}
	i := slices.IndexFunc(page.rows, func(r SkillModelRow) bool { return r.Skill == skill })
	if i < 0 {
		return false
	}
	page.list.SetCurrentItem(i)
	page.list.InputHandler()(ev, func(p tview.Primitive) { a.app.SetFocus(p) })
	return a.pages.HasPage(settingsDeletePage)
}

func (a *App) SkillModelsPageRowsForTest() []string {
	page := a.skillModelsPageForTest()
	if page == nil {
		return nil
	}
	rows := make([]string, page.list.GetItemCount())
	for i := range rows {
		rows[i], _ = page.list.GetItemText(i)
	}
	return rows
}

func (a *App) SetSkillChildModelForTest(skill, text string) string {
	enter := tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone)
	if !a.pressSkillModelKeyForTest(skill, enter) {
		return ""
	}
	field, ok := a.app.GetFocus().(*tview.InputField)
	if !ok {
		return ""
	}
	field.SetText(text)
	field.InputHandler()(enter, func(p tview.Primitive) { a.app.SetFocus(p) })
	return a.NoticeText()
}

func (a *App) ClearSkillChildModelForTest(skill string, confirm bool) string {
	if !a.pressSkillModelKeyForTest(skill, tcell.NewEventKey(tcell.KeyRune, 'r', tcell.ModNone)) {
		return ""
	}
	key := tcell.KeyEscape
	if confirm {
		key = tcell.KeyEnter
	}
	a.app.GetFocus().InputHandler()(tcell.NewEventKey(key, 0, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
	return a.NoticeText()
}
