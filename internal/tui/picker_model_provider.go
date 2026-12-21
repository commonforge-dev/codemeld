package tui

import (
	"slices"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

const modelViewChooserPage = "model-picker-view"

type modelView struct {
	label     string
	provider  string
	favorites bool
}

var (
	allProvidersView = modelView{label: "All providers"}
	favoritesView    = modelView{label: "Favorites", favorites: true}
)

func (v modelView) same(o modelView) bool {
	return v.provider == o.provider && v.favorites == o.favorites
}

func modelViewFilterLabel(v modelView) string { return "filter [" + v.label + "]: " }

func modelViewOptions(rows []ProviderModel) []modelView {
	var providers []ProviderModel
	for _, r := range rows {
		if !slices.ContainsFunc(providers, func(p ProviderModel) bool { return p.Provider == r.Provider }) {
			providers = append(providers, r)
		}
	}
	slices.SortFunc(providers, compareProviderRows)
	out := []modelView{allProvidersView, favoritesView}
	for _, p := range providers {
		out = append(out, modelView{label: providerHeaderLabel(p), provider: p.Provider})
	}
	return out
}

type modelRowKey struct {
	provider string
	modelID  string
	alias    bool
}

func (s *modelPickerSession) keyAt(row int) modelRowKey {
	r := s.rows[s.dataByRow[row]]
	return modelRowKey{provider: r.Provider, modelID: r.ModelID, alias: s.aliasRows[row]}
}

func (s *modelPickerSession) tableRowFor(k modelRowKey) int {
	for row := range s.dataByRow {
		if s.dataIndex(row) >= 0 && s.keyAt(row) == k {
			return row
		}
	}
	return -1
}

func (s *modelPickerSession) firstVisibleRow() int {
	return slices.IndexFunc(s.dataByRow, func(di int) bool { return di >= 0 })
}

func (a *App) showModelRows(prefer ...modelRowKey) {
	sess := a.modelPicker
	sess.repopulateTable()
	row := -1
	for _, k := range prefer {
		if row = sess.tableRowFor(k); row >= 0 {
			break
		}
	}
	if row < 0 {
		row = sess.firstVisibleRow()
	}
	if row < 0 {
		sess.supported = nil
		sess.effort = ""
		a.renderModelEffort()
		return
	}
	sess.table.Select(row, 0)
	a.keepModelHeaderVisible(row)
	a.refreshHighlightedModel(sess.dataIndex(row))
}

type modelViewChooser struct {
	options   []modelView
	visible   []int
	field     *tview.InputField
	table     *tview.Table
	prevFocus tview.Primitive
}

func (a *App) openModelViewChooser() {
	sess := a.modelPicker
	if sess == nil || sess.chooser != nil {
		return
	}
	ch := &modelViewChooser{
		options:   modelViewOptions(sess.rows),
		field:     tview.NewInputField(),
		table:     tview.NewTable(),
		prevFocus: a.app.GetFocus(),
	}
	ch.table.SetSelectable(true, false)
	applyPickerTableColors(ch.table)
	ch.table.SetMouseCapture(func(tview.MouseAction, *tcell.EventMouse) (tview.MouseAction, *tcell.EventMouse) {
		return tview.MouseConsumed, nil
	})
	ch.field.SetLabel(modelFilterLabel)
	ch.field.SetLabelStyle(tcell.StyleDefault.Foreground(tcell.ColorDefault).Background(tcell.ColorDefault))
	ch.filter("")
	if i := slices.IndexFunc(ch.options, sess.view.same); i >= 0 {
		ch.table.Select(i, 0)
	}
	ch.field.SetChangedFunc(ch.filter)
	ch.field.SetInputCapture(a.modelViewChooserKeys)
	sess.chooser = ch

	body := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(ch.field, 1, 0, true).
		AddItem(ch.table, 0, 1, false)
	body.SetBorder(true)
	body.SetTitle(" view ")
	a.pages.AddPage(modelViewChooserPage, wrapOverlayPage(centeredModal(body)), true, true)
	a.app.SetFocus(ch.field)
}

func (ch *modelViewChooser) filter(query string) {
	q := strings.ToLower(query)
	ch.visible = ch.visible[:0]
	ch.table.Clear()
	for i, o := range ch.options {
		if strings.Contains(strings.ToLower(o.label), q) || strings.Contains(strings.ToLower(o.provider), q) {
			ch.table.SetCell(len(ch.visible), 0, tview.NewTableCell(o.label).SetExpansion(1))
			ch.visible = append(ch.visible, i)
		}
	}
	ch.table.Select(0, 0)
}

func (a *App) modelViewChooserKeys(ev *tcell.EventKey) *tcell.EventKey {
	sess := a.modelPicker
	if sess == nil || sess.chooser == nil {
		return ev
	}
	ch := sess.chooser
	row, _ := ch.table.GetSelection()
	switch ev.Key() {
	case tcell.KeyUp:
		if row > 0 {
			ch.table.Select(row-1, 0)
		}
	case tcell.KeyDown:
		if row+1 < len(ch.visible) {
			ch.table.Select(row+1, 0)
		}
	case tcell.KeyEnter:
		if row >= 0 && row < len(ch.visible) {
			a.applyModelView(ch.options[ch.visible[row]])
		}
	default:
		return ev
	}
	return nil
}

func (a *App) applyModelView(v modelView) {
	sess := a.modelPicker
	row, _ := sess.table.GetSelection()
	var prefer []modelRowKey
	if sess.dataIndex(row) >= 0 {
		prefer = append(prefer, sess.keyAt(row))
	}
	a.closeModelViewChooser()
	sess.view = v
	sess.field.SetLabel(modelViewFilterLabel(v))
	a.showModelRows(prefer...)
}

func (a *App) closeModelViewChooser() bool {
	sess := a.modelPicker
	if sess == nil || sess.chooser == nil {
		return false
	}
	prev := sess.chooser.prevFocus
	sess.chooser = nil
	a.closeOverlayPage(modelViewChooserPage, &prev)
	return true
}
