package tui

import (
	"slices"
	"strconv"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/fserrors"
)

const (
	settingsHiddenEnvPage = "settings-hidden-env"
	hiddenEnvRowLabel     = "hidden environment variables"
	hiddenEnvInfoLine     = "Values are never shown. Changes apply the next time codemeld starts."
	hiddenEnvFooter       = "filter /   move ↑/↓   esc back"
	hiddenEnvEditFooter   = "hide h   unhide u   " + hiddenEnvFooter
	hiddenEnvModelWarning = "Unhidden variables reach commands that run without asking, and their output can reach the model."
	hiddenEnvEmptyRow     = "(no environment variables)"
)

type HiddenEnvRow struct {
	Name, Rule           string
	Hidden, LaunchHidden bool
	Locked               string
}

type HiddenEnvSettings struct {
	Rows         func() []HiddenEnvRow
	Hide, Unhide func(name string) string
}

type hiddenEnvPage struct {
	list   *wrapList
	filter *tview.InputField
	help   *tview.TextView
	all    []HiddenEnvRow
	shown  []HiddenEnvRow
}

func hiddenEnvRowValue(rows []HiddenEnvRow) string {
	n := 0
	for _, r := range rows {
		if r.Hidden {
			n++
		}
	}
	return strconv.Itoa(n) + " hidden ›"
}

func hiddenEnvLine(r HiddenEnvRow) string {
	line := "shown   " + fserrors.CollapseControls(r.Name)
	if r.Hidden {
		line = "hidden  " + fserrors.CollapseControls(r.Name)
	}
	if r.Rule != "" {
		line += "  (" + fserrors.CollapseControls(r.Rule) + ")"
	}
	if r.Hidden != r.LaunchHidden {
		line += " (next launch)"
	}
	return line
}

func hiddenEnvHelp(r HiddenEnvRow) string {
	rule := fserrors.CollapseControls(r.Rule)
	if entry, ok := strings.CutPrefix(rule, "show: "); ok {
		return "shown by your show entry " + entry
	}
	if entry, ok := strings.CutPrefix(rule, "hide: "); ok {
		return "hidden by your hide entry " + entry
	}
	switch {
	case rule == "always passed":
		return "codemeld always passes this variable"
	case rule == "credential in value":
		return "hidden because the value holds a URL with a password"
	case r.Hidden:
		return "hidden by the built-in pattern " + rule
	}
	return "no rule hides this variable"
}

func (a *App) openHiddenEnv() {
	pp := a.settingsPicker
	if pp == nil || pp.session.HiddenEnv.Rows == nil {
		return
	}
	seam := pp.session.HiddenEnv
	editable := seam.Hide != nil && seam.Unhide != nil
	page := &hiddenEnvPage{list: newWrapList(), filter: tview.NewInputField(), help: tview.NewTextView(), all: sortedHiddenEnvRows(seam.Rows())}
	page.list.SetUseStyleTags(false, false)
	page.list.SetChangedFunc(func(i int, _, _ string, _ rune) { page.updateHelp(i) })
	page.list.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() != tcell.KeyRune {
			return ev
		}
		switch r := ev.Rune(); {
		case r == '/':
			a.app.SetFocus(page.filter)
		case editable && (r == 'h' || r == 'u'):
			page.act(a, r == 'h', seam)
		default:
			return ev
		}
		return nil
	})
	page.filter.SetLabel(modelFilterLabel)
	page.filter.SetLabelStyle(tcell.StyleDefault.Foreground(tcell.ColorDefault).Background(tcell.ColorDefault))
	page.filter.SetChangedFunc(page.fill)
	page.filter.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		switch ev.Key() {
		case tcell.KeyUp, tcell.KeyDown, tcell.KeyPgUp, tcell.KeyPgDn:
			page.list.InputHandler()(ev, func(tview.Primitive) {})
			return nil
		case tcell.KeyEnter:
			a.app.SetFocus(page.list)
			return nil
		}
		return ev
	})
	info, infoHeight, footer := hiddenEnvInfoLine, 1, hiddenEnvFooter
	if editable {
		info, infoHeight, footer = info+"\n"+hiddenEnvModelWarning, 3, hiddenEnvEditFooter
	}
	body := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(tview.NewTextView().SetWordWrap(true).SetText(info), infoHeight, 0, false).
		AddItem(page.filter, 1, 0, false).
		AddItem(page.list, 0, 1, true).
		AddItem(page.help.SetWordWrap(true), 3, 0, false).
		AddItem(tview.NewTextView().SetText(footer), 1, 0, false)
	body.SetBorder(true)
	body.SetTitle(" hidden environment variables ")
	pp.hiddenEnv = page
	page.fill("")
	a.pages.AddPage(settingsHiddenEnvPage, wrapOverlayPage(body), true, true)
	a.app.SetFocus(page.list)
}

func sortedHiddenEnvRows(rows []HiddenEnvRow) []HiddenEnvRow {
	rows = slices.Clone(rows)
	slices.SortFunc(rows, func(x, y HiddenEnvRow) int {
		if x.Hidden != y.Hidden {
			if x.Hidden {
				return -1
			}
			return 1
		}
		return strings.Compare(x.Name, y.Name)
	})
	return rows
}

func (p *hiddenEnvPage) act(a *App, hide bool, seam HiddenEnvSettings) {
	i := p.list.GetCurrentItem()
	if i < 0 || i >= len(p.shown) {
		return
	}
	row := p.shown[i]
	switch {
	case row.Locked != "":
		p.help.SetText(fserrors.CollapseControls(row.Locked))
		return
	case row.Hidden && hide:
		p.help.SetText("already hidden")
		return
	case !row.Hidden && !hide:
		p.help.SetText("already shown")
		return
	}
	edit := seam.Unhide
	if hide {
		edit = seam.Hide
	}
	notice := fserrors.CollapseControls(edit(row.Name))
	a.Notice(notice)
	p.all = sortedHiddenEnvRows(seam.Rows())
	p.fill(p.filter.GetText())
	if j := slices.IndexFunc(p.shown, func(r HiddenEnvRow) bool { return r.Name == row.Name }); j >= 0 {
		p.list.SetCurrentItem(j)
	}
	p.help.SetText(notice)
}

func (p *hiddenEnvPage) fill(text string) {
	text = strings.ToLower(text)
	p.list.Clear()
	p.shown = nil
	for _, r := range p.all {
		if strings.Contains(strings.ToLower(r.Name), text) {
			p.shown = append(p.shown, r)
			p.list.AddItem(hiddenEnvLine(r), "", 0, nil)
		}
	}
	if len(p.shown) == 0 {
		p.list.AddItem(hiddenEnvEmptyRow, "", 0, nil)
	}
	p.updateHelp(p.list.GetCurrentItem())
}

func (p *hiddenEnvPage) updateHelp(i int) {
	text := ""
	if i >= 0 && i < len(p.shown) {
		text = hiddenEnvHelp(p.shown[i])
	}
	p.help.SetText(text)
}

func (a *App) dismissHiddenEnvPage() bool {
	pp := a.settingsPicker
	if pp == nil || pp.hiddenEnv == nil {
		return false
	}
	a.pages.RemovePage(settingsHiddenEnvPage)
	pp.hiddenEnv = nil
	a.renderSettingsTab()
	if tab, i := settingsRowPlace(pp.deps, settingsRowHiddenEnv); tab == pp.activeTab {
		pp.list.SetCurrentItem(i)
		a.updateRowHelp(i)
	}
	a.app.SetFocus(pp.list)
	return true
}

func (a *App) HiddenEnvRowsForTest() []string {
	pp := a.settingsPicker
	if pp == nil || pp.session.HiddenEnv.Rows == nil {
		return nil
	}
	if pp.hiddenEnv == nil {
		a.pressEnterOnSettingsRowForTest(settingsRowHiddenEnv)
	}
	if pp.hiddenEnv == nil {
		return nil
	}
	l := pp.hiddenEnv.list
	rows := make([]string, l.GetItemCount())
	for i := range rows {
		rows[i], _ = l.GetItemText(i)
	}
	return rows
}

func (a *App) HiddenEnvSettingsForTest() HiddenEnvSettings {
	if pp := a.settingsPicker; pp != nil {
		return pp.session.HiddenEnv
	}
	return HiddenEnvSettings{}
}
