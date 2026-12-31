package tui

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/provider"
)

// settingsPickerPage is the Pages name the overlay is mounted under while open;
// settingsDeletePage is the revoke-confirmation modal layered above it, removed when
// the confirm is answered or cancelled while the overlay itself stays mounted.
const (
	settingsPickerPage   = "settings-picker"
	settingsDeletePage   = "settings-delete"
	settingsWritablePage = "settings-writable"
)

// permGlobalScope is the path_scope value a global (non-folder) grant carries; the
// permissions package enforces path_scope == "*" iff grant_kind == "global", so it also
// tells folder grants from global ones. permKindTool is the subject-kind discriminator for
// structured-tool grants (capability or legacy concrete tool). Both mirror the permissions
// package's on-disk vocabulary, which does not export them.
const (
	permGlobalScope = "*"
	permKindTool    = "tool"
)

const (
	permTabPermissions   = "permissions"
	permTabSettings      = "settings"
	permTabIndexSettings = 1
	permTabCount         = 2
)

// settingsFooterHint is the one-row key legend below the list.
const (
	settingsFooterHint       = "revoke r   toggle enter   esc back"
	settingsShareFooterHint  = "revoke r   share s   toggle enter   esc back"
	settingsTabFooterHint    = "tab switch   search /   change enter   esc close"
	permissionsTabFooterHint = "tab switch   open enter   esc close"
)

const (
	writableInfoLine = "sandboxed commands may write here; the folders page covers file tools only"
	writableAddLine  = "+ add writable folder (a: settings.yaml, l: settings.local.yaml)"
	writableFooter   = "add a   add local l   remove r   esc back"
	writableEmptyRow = "(no writable folders)"
	outsideHeaderRow = "run outside the sandbox: these commands skip the sandbox; Build still asks, Auto edits does not"
)

const discoveryLaunchDirOnly = "launch-dir-only"

const (
	openRouterNoticePrefix = "openrouter "
	attributionRowLabel    = "attribution"
	dataCollectionRowLabel = "data collection"
	sortRowLabel           = "sort"
	maxPriceRowLabel       = "max price"
	modelsRowLabel         = "models"
	retentionRowLabel      = "session retention (days)"
	writableRowLabel       = "writable folders"
	mcpRowLabel            = "MCP servers"
	concurrencyRowLabel    = "agent max concurrency"
	projectModeRowLabel    = "default mode and lock"
)

const (
	settingsRowAttribution = iota
	settingsRowDataCollection
	settingsRowSort
	settingsRowModels
	settingsRowRetention
	settingsRowMCP
	settingsRowHiddenEnv
	settingsRowConcurrency
	settingsRowIgnoredProjects
	settingsRowSkillModels
	settingsRowProjectMode
	settingsRowCount
)

const (
	permissionsRowCommands = settingsRowCount + iota
	permissionsRowFolders
	permissionsRowHosts
	permissionsRowWritable
)

const noPermissionsArea = 0

var permissionsAreaLabels = map[int]string{
	permissionsRowCommands: "commands and tools",
	permissionsRowFolders:  "folders",
	permissionsRowHosts:    "project hosts",
}

const (
	dataCollectionAllow = "allow"
	sortDefault         = "default"
	sortBestValue       = "best_value"
)

const settingsEmptyRow = "(no grants)"

const settingsNoMatchRow = "(no matching settings)"

type settingsPickerSession struct {
	global       []PermissionRow
	folders      []PermissionRow
	hosts        []PermissionRow
	activeTab    int
	area         int
	tabBar       *tview.TextView
	body         *tview.Flex
	search       *tview.InputField
	list         *wrapList
	shown        []int
	help         *tview.TextView
	footer       *tview.TextView
	deps         SettingsDeps
	maxPrice     *maxPriceEditor
	models       *openRouterModelsTable
	session      SessionSettings
	retention    *tview.InputField
	concurrency  *tview.InputField
	target       *tview.DropDown
	writable     WritableFoldersView
	writableList *wrapList
	outside      WritableFoldersView
	mcp          *mcpPage
	hiddenEnv    *hiddenEnvPage
	ignored      *ignoredProjectsPage
	skillModels  *skillModelsPage
}

type maxPriceEditor struct {
	model              string
	prompt, completion *tview.InputField
	levels             *tview.InputField
	mode               *tview.DropDown
	offers             []provider.OpenRouterHostOffer
	hosts              provider.OpenRouterHostsState
	offeredText        string
	underCapsText      string
	throughputText     string
	levelsHelp         *tview.TextView
	offered, underCaps *tview.TextView
	throughput         *tview.TextView
	modeHelp, errView  *tview.TextView
	form, rows, frame  *tview.Flex
}

type OpenRouterSettings struct {
	Attribution       func() bool
	SetAttribution    func(bool) error
	DataCollection    func() string
	SetDataCollection func(string) error
	Sort              func() string
	SetSort           func(string) error
	MaxPrice          func(model string) (provider.MaxPrice, bool)
	MaxPrices         func() map[string]provider.MaxPrice
	SetMaxPrice       func(model string, p provider.MaxPrice) error
	Quantizations     func() map[string]provider.Quantization
	SetQuantization   func(model string, q provider.Quantization) error
	ClearQuantization func(model string) error
	Models            func() []string
	ActiveModel       func() (providerID, modelID string)
	HostQuantizations func(model string, fetched func()) ([]provider.OpenRouterHostOffer, provider.OpenRouterHostsState)
}

type SessionSettings struct {
	RetentionDays          func() int
	SetRetentionDays       func(int) error
	HiddenEnv              HiddenEnvSettings
	ProjectSettingsPath    string
	AgentMaxConcurrency    func() (n int, source string)
	SetAgentMaxConcurrency func(n int, project bool) (shadowed bool, err error)
	IgnoredProjects        IgnoredProjectSettings
	SkillModels            SkillModelSettings
	ProjectMode            ProjectModeSettings
}

type ProjectModeSettings struct {
	Default, DefaultSource  string
	Locked                  bool
	LockedSource            string
	DefaultFile, LockedFile string
	SetDefault              func(mode string, local bool) string
	SetLocked               func(locked, local bool) string
}

type settingsPicker struct {
	app      *App
	settings OpenRouterSettings
	session  SessionSettings
}

func NewSettingsPicker(app *App, settings OpenRouterSettings, session SessionSettings) SettingsPicker {
	return settingsPicker{app: app, settings: settings, session: session}
}

func WithProjectMode(picker SettingsPicker, mode ProjectModeSettings) SettingsPicker {
	p, ok := picker.(settingsPicker)
	if !ok {
		return picker
	}
	p.session.ProjectMode = mode
	return p
}

func (p settingsPicker) Present(rows []PermissionRow, deps SettingsDeps) {
	p.app.openRouterSettings = p.settings
	p.app.openSettingsPicker(rows, deps, p.session)
}

func (a *App) openSettingsPicker(rows []PermissionRow, deps SettingsDeps, session SessionSettings) {
	pp := &settingsPickerSession{deps: deps, session: session}
	pp.global, pp.folders, pp.hosts = splitPermissionGrants(rows)
	a.settingsPicker = pp
	a.settingsPickerOpen = true
	a.settingsPickerPrev = a.app.GetFocus()

	pp.tabBar = tview.NewTextView()
	pp.tabBar.SetDynamicColors(true)

	pp.list = newWrapList()
	// Grant subjects/paths are user-controlled (commands, folder paths) and can contain
	// literal "[tag]" text; disable style-tag parsing so rows render exactly as granted.
	pp.list.SetUseStyleTags(false, false)
	pp.list.SetInputCapture(a.settingsPickerKeys)
	// tview calls the changed func before it moves the cursor, so the index argument is the
	// only reliable source for the row now under it.
	pp.list.SetChangedFunc(func(i int, _, _ string, _ rune) {
		pp.updateFooter(i)
		a.updateRowHelp(i)
	})

	pp.search = tview.NewInputField()
	pp.search.SetLabel(modelFilterLabel)
	pp.search.SetLabelStyle(tcell.StyleDefault.Foreground(tcell.ColorDefault).Background(tcell.ColorDefault))
	pp.search.SetChangedFunc(func(string) { a.renderSettingsTab() })
	pp.search.SetInputCapture(a.settingsSearchKeys)

	pp.help = tview.NewTextView()

	pp.footer = tview.NewTextView()
	pp.footer.SetDynamicColors(false)

	body := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(pp.tabBar, 1, 0, false).
		AddItem(tview.NewBox(), 1, 0, false).
		AddItem(pp.search, 0, 0, false).
		AddItem(pp.list, 0, 1, true).
		AddItem(pp.help, 1, 0, false).
		AddItem(pp.footer, 1, 0, false)
	body.SetBorder(true)
	body.SetTitle(" settings ")
	body.SetMouseCapture(func(action tview.MouseAction, event *tcell.EventMouse) (tview.MouseAction, *tcell.EventMouse) {
		if action == tview.MouseLeftDown && body.InRect(event.Position()) {
			a.app.SetFocus(pp.list)
			return tview.MouseConsumed, nil
		}
		return action, event
	})

	pp.body = body
	pp.activeTab = deps.tab
	a.renderSettingsTab()
	a.pages.AddPage(settingsPickerPage, wrapOverlayPage(body), true, true)
	a.app.SetFocus(pp.list)
	if deps.mcpDirect {
		a.openMCPPage()
	}
}

// Backtab is consumed by the app-level capture for mode cycling.
func (a *App) settingsPickerKeys(ev *tcell.EventKey) *tcell.EventKey {
	switch ev.Key() {
	case tcell.KeyTab, tcell.KeyRight:
		a.stepSettingsTab(1)
		return nil
	case tcell.KeyLeft:
		a.stepSettingsTab(-1)
		return nil
	case tcell.KeyEnter:
		if pp := a.settingsPicker; pp != nil && pp.area == noPermissionsArea {
			if id, ok := pp.shownRow(pp.list.GetCurrentItem()); ok {
				a.actOnSettingsRow(id)
			}
			return nil
		}
	case tcell.KeyRune:
		switch ev.Rune() {
		case 'r':
			a.showSettingsDelete()
			return nil
		case 's':
			a.showSettingsShare()
			return nil
		case '/':
			if pp := a.settingsPicker; pp != nil && pp.activeTab == permTabIndexSettings {
				a.app.SetFocus(pp.search)
			}
			return nil
		}
	}
	return ev
}

func (a *App) settingsSearchKeys(ev *tcell.EventKey) *tcell.EventKey {
	pp := a.settingsPicker
	if pp == nil {
		return ev
	}
	switch ev.Key() {
	case tcell.KeyUp, tcell.KeyDown, tcell.KeyPgUp, tcell.KeyPgDn:
		pp.list.InputHandler()(ev, func(tview.Primitive) {})
		return nil
	case tcell.KeyEnter:
		a.app.SetFocus(pp.list)
		return nil
	case tcell.KeyTab:
		a.stepSettingsTab(1)
		return nil
	}
	return ev
}

func (a *App) clearSettingsSearch() bool {
	pp := a.settingsPicker
	if pp == nil || pp.search.GetText() == "" {
		return false
	}
	id, ok := pp.shownRow(pp.list.GetCurrentItem())
	pp.search.SetText("")
	if ok {
		pp.selectSettingsRow(id)
	}
	a.app.SetFocus(pp.list)
	return true
}

func (a *App) attributionOn() bool {
	if a.openRouterSettings.Attribution == nil {
		return true
	}
	return a.openRouterSettings.Attribution()
}

func (a *App) dataCollection() string {
	if a.openRouterSettings.DataCollection == nil {
		return dataCollectionAllow
	}
	return a.openRouterSettings.DataCollection()
}

func (a *App) routingSort() string {
	if a.openRouterSettings.Sort == nil {
		return sortDefault
	}
	return a.openRouterSettings.Sort()
}

type settingsRow struct {
	id           int
	label, value string
}

func (pp *settingsPickerSession) hasSettingsRow(id int) bool {
	switch id {
	case settingsRowMCP:
		return pp.deps.MCP.View != nil
	case settingsRowHiddenEnv:
		return pp.session.HiddenEnv.Rows != nil
	case settingsRowConcurrency:
		return pp.session.AgentMaxConcurrency != nil
	case settingsRowIgnoredProjects:
		return pp.session.IgnoredProjects.List != nil
	case settingsRowSkillModels:
		return pp.session.SkillModels.List != nil
	case settingsRowProjectMode:
		return pp.session.ProjectMode.SetDefault != nil
	}
	return true
}

func (a *App) settingsTabRows() []settingsRow {
	pp := a.settingsPicker
	if pp == nil {
		return nil
	}
	var rows []settingsRow
	for id := range settingsRowCount {
		if !pp.hasSettingsRow(id) {
			continue
		}
		row := settingsRow{id: id}
		switch id {
		case settingsRowAttribution:
			row.label, row.value = openRouterNoticePrefix+attributionRowLabel, "off"
			if a.attributionOn() {
				row.value = "on"
			}
		case settingsRowDataCollection:
			row.label, row.value = openRouterNoticePrefix+dataCollectionRowLabel, a.dataCollection()
		case settingsRowSort:
			row.label, row.value = openRouterNoticePrefix+sortRowLabel, renderSortValue(a.routingSort())
		case settingsRowModels:
			row.label, row.value = openRouterNoticePrefix+modelsRowLabel, strconv.Itoa(len(a.openRouterModelRows()))+" configured ›"
		case settingsRowRetention:
			row.label, row.value = retentionRowLabel, a.retentionRowValue()
		case settingsRowMCP:
			row.label, row.value = mcpRowLabel, strconv.Itoa(len(pp.deps.MCP.View().Rows))+" configured ›"
		case settingsRowHiddenEnv:
			row.label, row.value = hiddenEnvRowLabel, hiddenEnvRowValue(pp.session.HiddenEnv.Rows())
		case settingsRowConcurrency:
			n, source := pp.session.AgentMaxConcurrency()
			row.label, row.value = concurrencyRowLabel, strconv.Itoa(n)+" ("+source+")"
		case settingsRowIgnoredProjects:
			row.label, row.value = ignoredProjectsRowLabel, ignoredProjectsRowValue(pp.session.IgnoredProjects)
		case settingsRowSkillModels:
			row.label, row.value = skillModelsRowLabel, skillModelsRowValue(pp.session.SkillModels)+" ›"
		case settingsRowProjectMode:
			row.label, row.value = projectModeRowLabel, projectModeRowValue(pp.session.ProjectMode)
		}
		rows = append(rows, row)
	}
	return rows
}

func (pp *settingsPickerSession) permissionsTabRows() []settingsRow {
	grants := func(id int, rows []PermissionRow) settingsRow {
		return settingsRow{id: id, label: permissionsAreaLabels[id], value: strconv.Itoa(len(rows)) + " grants ›"}
	}
	rows := []settingsRow{
		grants(permissionsRowCommands, pp.global),
		grants(permissionsRowFolders, pp.folders),
		grants(permissionsRowHosts, pp.hosts),
	}
	if pp.deps.Writable.List != nil {
		rows = append(rows, settingsRow{id: permissionsRowWritable, label: writableRowLabel, value: writableRowValue(pp.deps.Writable.List())})
	}
	return rows
}

func renderSettingsRows(rows []settingsRow) []string {
	width := 0
	for _, row := range rows {
		width = max(width, len(row.label))
	}
	lines := make([]string, len(rows))
	for i, row := range rows {
		lines[i] = renderSettingsRow(fmt.Sprintf("%-*s", width, row.label), row.value)
	}
	return lines
}

func writableRowValue(v WritableFoldersView) string {
	if v.Unreadable != "" {
		return "unreadable ›"
	}
	return strconv.Itoa(len(v.Rows)) + " listed ›"
}

func settingsRowPlace(deps SettingsDeps, id int) (tab, index int) {
	return (&settingsPickerSession{deps: deps}).rowPlace(id)
}

func (pp *settingsPickerSession) rowPlace(id int) (tab, index int) {
	for other := range id {
		if pp.hasSettingsRow(other) {
			index++
		}
	}
	return permTabIndexSettings, index
}

func (pp *settingsPickerSession) shownRow(i int) (int, bool) {
	if i < 0 || i >= len(pp.shown) {
		return 0, false
	}
	return pp.shown[i], true
}

func (pp *settingsPickerSession) selectSettingsRow(id int) {
	if i := slices.Index(pp.shown, id); i >= 0 {
		pp.list.SetCurrentItem(i)
	}
}

func (a *App) retentionRowValue() string {
	pp := a.settingsPicker
	if pp == nil || pp.session.RetentionDays == nil {
		return "default"
	}
	return strconv.Itoa(pp.session.RetentionDays())
}

func (a *App) maxPriceModel() string {
	if a.openRouterSettings.ActiveModel == nil {
		return ""
	}
	providerID, modelID := a.openRouterSettings.ActiveModel()
	if providerID != "openrouter" {
		return ""
	}
	return modelID
}

func (a *App) maxPrice(model string) (provider.MaxPrice, bool) {
	if a.openRouterSettings.MaxPrice == nil {
		return provider.MaxPrice{}, false
	}
	return a.openRouterSettings.MaxPrice(model)
}

func renderPrice(v float64, set bool) string {
	if !set {
		return "none"
	}
	return "$" + priceText(v, set)
}

func priceText(v float64, set bool) string {
	if !set {
		return ""
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// The repaint re-reads the seam rather than assuming the requested value, so a failed
// write leaves the row at its on-disk state. This runs on the event loop (the picker's
// input capture), so the notice must go through App.Notice, not the background sink.
func (a *App) actOnSettingsRow(row int) {
	switch row {
	case settingsRowModels, settingsRowMCP, settingsRowHiddenEnv, settingsRowIgnoredProjects, settingsRowSkillModels:
		a.clearSettingsSearch()
	}
	s := a.openRouterSettings
	var label string
	var write func() error
	switch row {
	case settingsRowAttribution:
		if s.SetAttribution == nil {
			return
		}
		label, write = attributionRowLabel, func() error { return s.SetAttribution(!a.attributionOn()) }
	case settingsRowDataCollection:
		if s.SetDataCollection == nil {
			return
		}
		next := "deny"
		if a.dataCollection() == "deny" {
			next = dataCollectionAllow
		}
		label, write = dataCollectionRowLabel, func() error { return s.SetDataCollection(next) }
	case settingsRowSort:
		if s.SetSort == nil {
			return
		}
		label, write = sortRowLabel, func() error { return s.SetSort(nextRoutingSort(a.routingSort())) }
	case settingsRowModels:
		a.openOpenRouterModels()
		return
	case settingsRowRetention:
		a.showRetentionEditor()
		return
	case permissionsRowCommands, permissionsRowFolders, permissionsRowHosts:
		a.settingsPicker.area = row
		a.renderSettingsTab()
		return
	case permissionsRowWritable:
		a.openWritableFolders()
		return
	case settingsRowMCP:
		a.openMCPPage()
		return
	case settingsRowHiddenEnv:
		a.openHiddenEnv()
		return
	case settingsRowConcurrency:
		a.showConcurrencyEditor()
		return
	case settingsRowIgnoredProjects:
		a.openIgnoredProjects()
		return
	case settingsRowSkillModels:
		a.openSkillModels()
		return
	case settingsRowProjectMode:
		a.openProjectMode()
		return
	default:
		return
	}
	a.writeSettingsRow(row, openRouterNoticePrefix+label, write)
}

func (a *App) writeSettingsRow(row int, label string, write func() error) {
	if err := write(); err != nil {
		a.Notice(renderSettingFailedNotice(label, err))
	}
	a.renderSettingsTab()
	if pp := a.settingsPicker; pp != nil {
		pp.selectSettingsRow(row)
	}
}

const (
	quantizationsLabel   = "quantizations"
	levelsHelpText       = "Quantizations to try, first to last; codemeld moves on when no provider serves one. Blank: any."
	modeHelpText         = "If no provider serves selected levels: Preferred accepts any quantization, Required stops with an error."
	openRouterEditFooter = "save enter   next field tab   mode \u2190/\u2192   esc back"
)

var quantizationModes = []string{"Preferred", "Required"}

func (a *App) showMaxPriceEditor(model string) {
	pp := a.settingsPicker
	if pp == nil {
		return
	}
	current, _ := a.maxPrice(model)
	quant, hasQuant := a.quantization(model)
	mode := 0
	if hasQuant && quant.Mode == "required" {
		mode = 1
	}
	ed := &maxPriceEditor{
		model:      model,
		prompt:     newMaxPriceField("Input per million  $ ", priceText(current.Prompt, current.HasPrompt)),
		completion: newMaxPriceField("Output per million $ ", priceText(current.Completion, current.HasCompletion)),
		levels:     newMaxPriceField("Quantization levels  ", strings.Join(quant.Levels, " ")),
		levelsHelp: newEditorHelp(),
		offered:    newEditorHelp(),
		underCaps:  newEditorHelp(),
		throughput: newEditorHelp(),
		modeHelp:   newEditorHelp(),
		errView:    tview.NewTextView(),
	}
	var move func(from tview.Primitive, step int)
	ed.mode = newDropDown(a.app, "Quantization mode    ", quantizationModes, mode, map[tcell.Key]func(){
		tcell.KeyEnter: func() { a.submitMaxPrice(ed) },
		tcell.KeyTab:   func() { move(ed.mode, 1) },
		tcell.KeyDown:  func() { move(ed.mode, 1) },
		tcell.KeyUp:    func() { move(ed.mode, -1) },
	})
	ed.mode.SetSelectedFunc(func(string, int) { ed.renderUnderCaps() })
	ed.errView.SetWordWrap(true)
	pp.maxPrice = ed
	a.loadHostOffers(pp, ed)

	order := []tview.Primitive{ed.prompt, ed.completion, ed.levels, ed.mode}
	move = func(from tview.Primitive, step int) {
		i := slices.Index(order, from)
		a.app.SetFocus(order[(i+step+len(order))%len(order)])
	}
	for _, field := range []*tview.InputField{ed.prompt, ed.completion, ed.levels} {
		field.SetChangedFunc(func(string) { ed.renderUnderCaps() })
	}
	for _, field := range []*tview.InputField{ed.prompt, ed.completion, ed.levels} {
		field.SetDoneFunc(func(key tcell.Key) {
			if key == tcell.KeyEnter {
				a.submitMaxPrice(ed)
			}
		})
		field.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
			switch ev.Key() {
			case tcell.KeyTab, tcell.KeyDown:
				move(field, 1)
				return nil
			case tcell.KeyUp:
				move(field, -1)
				return nil
			}
			return ev
		})
	}
	footer := tview.NewTextView().SetText(openRouterEditFooter)
	ed.form = tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(ed.prompt, 1, 0, true).
		AddItem(ed.completion, 1, 0, false).
		AddItem(ed.underCaps, 1, 0, false).
		AddItem(ed.throughput, 1, 0, false).
		AddItem(nil, 1, 0, false).
		AddItem(ed.levels, 1, 0, false).
		AddItem(ed.levelsHelp, 1, 0, false).
		AddItem(ed.offered, 1, 0, false).
		AddItem(nil, 1, 0, false).
		AddItem(ed.mode, 1, 0, false).
		AddItem(ed.modeHelp, 1, 0, false).
		AddItem(ed.errView, 1, 0, false).
		AddItem(footer, 1, 0, false)
	ed.form.SetBorder(true)
	ed.form.SetTitle(" " + tview.Escape(openRouterNoticePrefix+"model settings ("+model+")") + " ")
	ed.rows = tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(nil, 0, 1, false).
		AddItem(ed.form, 1, 0, true).
		AddItem(nil, 0, 1, false)
	ed.frame = tview.NewFlex().
		AddItem(ed.rows, 0, 1, true)
	ed.frame.SetDrawFunc(func(_ tcell.Screen, x, y, width, height int) (int, int, int, int) {
		ed.fit(width, height)
		return x, y, width, height
	})
	a.pages.AddPage(openRouterModelsEditPage, swallowMouse{wrapOverlayPage(ed.frame)}, true, true)
	a.app.SetFocus(ed.prompt)
}

func (ed *maxPriceEditor) fit(screenWidth, screenHeight int) {
	inner := max(screenWidth-2, 1)
	levelsHelp := setEditorHelp(ed.levelsHelp, levelsHelpText, inner)
	offered := setEditorHelp(ed.offered, ed.offeredText, inner)
	underCaps := setEditorHelp(ed.underCaps, ed.underCapsText, inner)
	throughput := setEditorHelp(ed.throughput, ed.throughputText, inner)
	modeHelp := setEditorHelp(ed.modeHelp, modeHelpText, inner)
	errLines := 1
	if text := ed.errView.GetText(false); text != "" {
		errLines = max(len(tview.WordWrap(text, inner)), 1)
	}
	ed.form.ResizeItem(ed.levelsHelp, levelsHelp, 0)
	ed.form.ResizeItem(ed.offered, offered, 0)
	ed.form.ResizeItem(ed.underCaps, underCaps, 0)
	ed.form.ResizeItem(ed.throughput, throughput, 0)
	ed.form.ResizeItem(ed.modeHelp, modeHelp, 0)
	ed.form.ResizeItem(ed.errView, errLines, 0)
	ed.rows.ResizeItem(ed.form, min(2+4+2+levelsHelp+offered+underCaps+throughput+modeHelp+errLines+1, screenHeight), 0)
}

func newEditorHelp() *tview.TextView {
	return tview.NewTextView().SetTextStyle(tcell.StyleDefault.Dim(true))
}

func setEditorHelp(view *tview.TextView, text string, inner int) int {
	lines := tview.WordWrap(text, max(inner-2, 1))
	for i := range lines {
		lines[i] = "  " + lines[i]
	}
	view.SetText(strings.Join(lines, "\n"))
	return len(lines)
}

func (a *App) loadHostOffers(pp *settingsPickerSession, ed *maxPriceEditor) {
	ed.offers, ed.hosts = nil, provider.OpenRouterHostsFailed
	if a.openRouterSettings.HostQuantizations != nil {
		ed.offers, ed.hosts = a.openRouterSettings.HostQuantizations(ed.model, func() { a.redrawOfferedLevels(pp, ed) })
	}
	ed.offeredText = renderOfferedLevels(ed.offers, ed.hosts)
	ed.renderUnderCaps()
}

func (a *App) redrawOfferedLevels(pp *settingsPickerSession, ed *maxPriceEditor) {
	a.streamUpdate(func() {
		if a.settingsPicker != pp || pp.maxPrice != ed {
			return
		}
		a.loadHostOffers(pp, ed)
	})
}

func hostsStateText(state provider.OpenRouterHostsState) string {
	switch state {
	case provider.OpenRouterHostsPending:
		return "checking providers\u2026"
	case provider.OpenRouterHostsFailed:
		return "provider list unavailable"
	}
	return ""
}

func renderOfferedLevels(offers []provider.OpenRouterHostOffer, state provider.OpenRouterHostsState) string {
	if text := hostsStateText(state); text != "" {
		return text
	}
	if len(offers) == 0 {
		return "Total providers per level: none"
	}
	counts := map[string]int{}
	for _, o := range offers {
		counts[o.Quantization]++
	}
	return fserrors.CollapseControls("Total providers per level: " + levelCounts(counts))
}

func (ed *maxPriceEditor) renderUnderCaps() {
	var required []string
	if _, mode := ed.mode.GetCurrentOption(); mode == "Required" {
		required = strings.Fields(ed.levels.GetText())
	}
	ed.underCapsText, ed.throughputText = renderUnderCaps(ed.offers, ed.hosts, ed.prompt.GetText(), ed.completion.GetText(), required)
}

func renderUnderCaps(offers []provider.OpenRouterHostOffer, state provider.OpenRouterHostsState, promptText, completionText string, required []string) (underCaps, throughput string) {
	if text := hostsStateText(state); text != "" {
		return text, text
	}
	prompt, hasPrompt, err := parsePriceField("input", promptText)
	var completion float64
	var hasCompletion bool
	if err == nil {
		completion, hasCompletion, err = parsePriceField("output", completionText)
	}
	if err != nil {
		return "Providers under caps: enter a valid price", "Throughput under caps: enter a valid price"
	}
	counts := map[string]int{}
	n := 0
	var tps []float64
	for _, o := range offers {
		if (!hasPrompt || o.Priced && o.PromptPerM <= prompt) && (!hasCompletion || o.Priced && o.CompletionPerM <= completion) && matchesRequiredLevel(required, o.Quantization) {
			counts[o.Quantization]++
			n++
			if o.HasThroughput {
				tps = append(tps, math.Round(o.P50Throughput))
			}
		}
	}
	underCaps = "Providers under caps: " + strconv.Itoa(n) + " of " + strconv.Itoa(len(offers))
	if n > 0 {
		underCaps += " (" + levelCounts(counts) + ")"
	}
	throughput = "Throughput under caps: no data"
	if len(tps) > 0 {
		lo, hi := slices.Min(tps), slices.Max(tps)
		throughput = "Throughput under caps: " + strconv.FormatFloat(lo, 'f', 0, 64)
		if hi != lo {
			throughput += "\u2013" + strconv.FormatFloat(hi, 'f', 0, 64)
		}
		throughput += " tps"
	}
	return fserrors.CollapseControls(underCaps), throughput
}

func matchesRequiredLevel(levels []string, quantization string) bool {
	if len(levels) == 0 {
		return true
	}
	for _, level := range levels {
		if level == "unknown" && quantization == "" || provider.OpenRouterQuantizationMatches(level, quantization) {
			return true
		}
	}
	return false
}

func levelCounts(counts map[string]int) string {
	var parts []string
	for _, level := range slices.Sorted(maps.Keys(counts)) {
		if level != "" {
			parts = append(parts, level+" "+strconv.Itoa(counts[level]))
		}
	}
	if n := counts[""]; n > 0 {
		parts = append(parts, "unspecified "+strconv.Itoa(n))
	}
	return strings.Join(parts, ", ")
}

func (a *App) quantization(model string) (provider.Quantization, bool) {
	if a.openRouterSettings.Quantizations == nil {
		return provider.Quantization{}, false
	}
	q, ok := a.openRouterSettings.Quantizations()[model]
	return q, ok
}

func newMaxPriceField(label, text string) *tview.InputField {
	field := tview.NewInputField()
	field.SetLabel(label)
	field.SetLabelStyle(tcell.StyleDefault.Foreground(tcell.ColorDefault).Background(tcell.ColorDefault))
	field.SetText(text)
	return field
}

func (a *App) submitMaxPrice(ed *maxPriceEditor) {
	var p provider.MaxPrice
	var err error
	if p.Prompt, p.HasPrompt, err = parsePriceField("input", ed.prompt.GetText()); err == nil {
		p.Completion, p.HasCompletion, err = parsePriceField("output", ed.completion.GetText())
	}
	_, mode := ed.mode.GetCurrentOption()
	q := provider.Quantization{Levels: strings.Fields(ed.levels.GetText()), Mode: strings.ToLower(mode)}
	if err == nil && len(q.Levels) > 0 {
		if err = provider.ValidateQuantizationLevels(q.Levels); err != nil {
			err = fmt.Errorf("levels: %w", err)
		}
	}
	if err != nil {
		ed.errView.SetText(fserrors.CollapseControls(err.Error()))
		return
	}

	s := a.openRouterSettings
	capsWritten := false
	if current, _ := a.maxPrice(ed.model); p != current {
		if err := s.SetMaxPrice(ed.model, p); err != nil {
			a.Notice(renderSettingFailedNotice(openRouterNoticePrefix+maxPriceRowLabel, err))
			a.finishOpenRouterModelsChild("")
			return
		}
		capsWritten = true
	}
	current, has := a.quantization(ed.model)
	switch {
	case len(q.Levels) == 0 && has:
		err = s.ClearQuantization(ed.model)
	case len(q.Levels) > 0 && (!has || current.Mode != q.Mode || !slices.Equal(current.Levels, q.Levels)):
		err = s.SetQuantization(ed.model, q)
	}
	if err != nil {
		a.Notice(quantizationFailedNotice(err, capsWritten, "saved"))
		a.finishOpenRouterModelsChild("")
		return
	}
	a.finishOpenRouterModelsChild(ed.model)
}

func quantizationFailedNotice(err error, capsWritten bool, done string) string {
	notice := renderSettingFailedNotice(openRouterNoticePrefix+quantizationsLabel, err)
	if capsWritten {
		notice += "; the price caps were " + done
	}
	return notice
}

func (a *App) showRetentionEditor() {
	pp := a.settingsPicker
	if pp == nil || pp.session.RetentionDays == nil || pp.session.SetRetentionDays == nil {
		return
	}
	field := newMaxPriceField("days ", strconv.Itoa(pp.session.RetentionDays()))
	pp.retention = field
	field.SetDoneFunc(func(key tcell.Key) {
		if key == tcell.KeyEnter {
			a.submitRetention(field.GetText())
		}
	})
	a.showSettingsFieldDialog(" "+retentionRowLabel+" ", field)
}

// The Box filler is what clears the dialog's interior: a Flex leaves its own cells undrawn.
func (a *App) showSettingsFieldDialog(title string, field *tview.InputField, extra ...tview.Primitive) {
	form := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(field, 1, 0, true)
	for _, p := range extra {
		form.AddItem(p, 1, 0, false)
	}
	form.AddItem(tview.NewBox(), 0, 1, false)
	form.SetBorder(true)
	form.SetTitle(title)
	frame := tview.NewFlex().
		AddItem(nil, 0, 3, false).
		AddItem(tview.NewFlex().SetDirection(tview.FlexRow).
			AddItem(nil, 0, 1, false).
			AddItem(form, 5, 0, true).
			AddItem(nil, 0, 1, false), 0, 4, true).
		AddItem(nil, 0, 3, false)
	a.pages.AddPage(settingsDeletePage, frame, true, true)
	a.app.SetFocus(field)
}

func (a *App) submitRetention(text string) {
	a.cancelSettingsDelete()
	pp := a.settingsPicker
	if pp == nil {
		return
	}
	text = strings.TrimSpace(text)
	days, err := strconv.Atoi(text)
	if err != nil || days < 1 {
		a.Notice(renderSettingFailedNotice(retentionRowLabel, fmt.Errorf("%q is not a whole number of at least 1", text)))
		return
	}
	write := func() {
		a.writeSettingsRow(settingsRowRetention, retentionRowLabel, func() error { return pp.session.SetRetentionDays(days) })
	}
	if days >= pp.session.RetentionDays() {
		write()
		return
	}
	a.showSettingsConfirm(retentionConfirmText(days), "Lower", func() {
		write()
		a.refocusSettingsList()
	})
}

var concurrencyTargets = []string{"Global", "This project"}

func (a *App) showConcurrencyEditor() {
	pp := a.settingsPicker
	if pp == nil || pp.session.AgentMaxConcurrency == nil || pp.session.SetAgentMaxConcurrency == nil {
		return
	}
	n, source := pp.session.AgentMaxConcurrency()
	targets, current := concurrencyTargets[:1], 0
	if pp.session.ProjectSettingsPath != "" {
		targets = concurrencyTargets
		if source == "project" {
			current = 1
		}
	}
	field := newMaxPriceField("value  ", strconv.Itoa(n))
	var target *tview.DropDown
	submit := func() {
		i, _ := target.GetCurrentOption()
		a.submitConcurrency(field.GetText(), i == 1)
	}
	toField := func() { a.app.SetFocus(field) }
	target = newDropDown(a.app, "target ", targets, current, map[tcell.Key]func(){
		tcell.KeyEnter:   submit,
		tcell.KeyTab:     toField,
		tcell.KeyBacktab: toField,
		tcell.KeyUp:      toField,
	})
	field.SetDoneFunc(func(key tcell.Key) {
		switch key {
		case tcell.KeyEnter:
			submit()
		case tcell.KeyTab, tcell.KeyBacktab:
			a.app.SetFocus(target)
		}
	})
	pp.concurrency, pp.target = field, target
	a.showSettingsFieldDialog(" "+concurrencyRowLabel+" ", field, target)
}

func (a *App) submitConcurrency(text string, project bool) {
	a.cancelSettingsDelete()
	pp := a.settingsPicker
	if pp == nil {
		return
	}
	text = strings.TrimSpace(text)
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 {
		a.Notice(renderSettingFailedNotice(concurrencyRowLabel, fmt.Errorf("%q is not a whole number of at least 1", text)))
		return
	}
	var shadowed bool
	a.writeSettingsRow(settingsRowConcurrency, concurrencyRowLabel, func() (err error) {
		shadowed, err = pp.session.SetAgentMaxConcurrency(n, project)
		return err
	})
	if shadowed {
		current, _ := pp.session.AgentMaxConcurrency()
		a.Notice("updated the global settings file; " + fserrors.CollapseControls(pp.session.ProjectSettingsPath) + " sets " + concurrencyRowLabel + " to " + strconv.Itoa(current) + ", which this session keeps using")
	}
}

const (
	projectModeInfoLine     = "changes apply at the next launch; settings.local.yaml wins over settings.yaml"
	projectModeFooter       = "save shared a   save local l   esc back"
	projectModeLocalFooter  = "save local l   esc back"
	projectModeConfirmWhere = "It is written to the project's .codemeld/settings.yaml, for everyone who pulls and approves the repository, and applies at the next launch."
)

var projectModeChoices = []struct {
	label, mode string
	locked      bool
}{
	{label: "start in plan", mode: modeKeyPlan},
	{label: "start in build", mode: modeKeyBuild},
	{label: "start in auto-edits", mode: modeKeyAutoEdits},
	{label: "lock the mode", locked: true},
	{label: "do not lock the mode"},
}

func projectModeLockLabel(m ProjectModeSettings) string {
	if m.Locked {
		return "locked"
	}
	return "not locked"
}

func projectModeRowValue(m ProjectModeSettings) string {
	return modeLabel(m.Default) + " (" + m.DefaultSource + "), " + projectModeLockLabel(m) + " (" + m.LockedSource + ") ›"
}

func projectModeSourcesText(m ProjectModeSettings) string {
	line := func(value, source, file string) string {
		if file == "" {
			return value + ": " + source + ", set in no file"
		}
		return value + ": " + source + ", " + file
	}
	return "now " + line(modeLabel(m.Default), m.DefaultSource, m.DefaultFile) +
		"\nnow " + line(projectModeLockLabel(m), m.LockedSource, m.LockedFile)
}

func (a *App) openProjectMode() {
	pp := a.settingsPicker
	list := newWrapList()
	for _, c := range projectModeChoices {
		list.AddItem(c.label, "", 0, nil)
	}
	list.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() != tcell.KeyRune {
			return ev
		}
		choice := projectModeChoices[list.GetCurrentItem()]
		save := func(local bool) {
			if choice.mode != "" {
				a.Notice(pp.session.ProjectMode.SetDefault(choice.mode, local))
			} else {
				a.Notice(pp.session.ProjectMode.SetLocked(choice.locked, local))
			}
			a.cancelSettingsDelete()
		}
		switch ev.Rune() {
		case 'a':
			if pp.deps.Approved {
				a.showSettingsConfirm("Save for the team: "+choice.label+"?\n\n"+projectModeConfirmWhere, "Save", func() { save(false) })
			}
		case 'l':
			save(true)
		default:
			return ev
		}
		return nil
	})
	footer := projectModeLocalFooter
	if pp.deps.Approved {
		footer = projectModeFooter
	}
	body := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(tview.NewTextView().SetText(projectModeInfoLine), 1, 0, false).
		AddItem(list, len(projectModeChoices)+1, 0, true).
		AddItem(tview.NewTextView().SetText(projectModeSourcesText(pp.session.ProjectMode)), 0, 1, false).
		AddItem(tview.NewTextView().SetText(footer), 1, 0, false)
	body.SetBorder(true)
	body.SetTitle(" " + projectModeRowLabel + " ")
	a.pages.AddPage(settingsDeletePage, wrapOverlayPage(body), true, true)
	a.app.SetFocus(list)
}

func retentionConfirmText(days int) string {
	return "Sessions not updated in the last " + strconv.Itoa(days) + " days become eligible for automatic deletion at the next fresh interactive launch. Resuming a session does not start pruning."
}

func parsePriceField(name, text string) (float64, bool, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, false, nil
	}
	v, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false, fmt.Errorf("%s %q is not a number of at least 0", name, text)
	}
	return v, true, nil
}

func nextRoutingSort(current string) string {
	switch current {
	case sortDefault:
		return "throughput"
	case "throughput":
		return sortBestValue
	}
	return sortDefault
}

func renderSortValue(v string) string {
	if v == sortBestValue {
		return "best value"
	}
	return v
}

func sortHelp(v string) string {
	switch v {
	case sortDefault:
		return "OpenRouter's normal routing: healthy providers, cheaper ones picked more often"
	case "throughput":
		return "Fastest providers first, whatever the price"
	case sortBestValue:
		return "Fastest at typical speed or better, within 20% of the cheapest at that speed"
	}
	return "Set in the settings file; Enter switches to default"
}

func (a *App) updateRowHelp(i int) {
	pp := a.settingsPicker
	if pp == nil || pp.help == nil {
		return
	}
	text := ""
	if id, ok := pp.shownRow(i); ok {
		text = a.settingsRowHelp(id)
	}
	pp.help.SetText(text)
}

func (a *App) settingsRowHelp(id int) string {
	switch id {
	case settingsRowAttribution:
		return "Identify codemeld to OpenRouter on chat requests (app URL, name, categories)"
	case settingsRowDataCollection:
		return "allow: may use providers that store or train on prompts; deny: avoid them"
	case settingsRowSort:
		return sortHelp(a.routingSort())
	case settingsRowModels:
		return "Price caps and quantizations, per OpenRouter model; Enter edits them"
	case settingsRowRetention:
		return "Idle days before auto-deletion; pruning runs at a fresh launch, not on resume"
	case permissionsRowCommands:
		return "Allowed commands and tools, and commands run unsandboxed; Enter manages them"
	case permissionsRowFolders:
		return "Grants that apply to one folder and what is below it; Enter manages them"
	case permissionsRowHosts:
		return "Hosts you allowed network tools to reach; Enter manages them"
	case permissionsRowWritable:
		return "Extra folders that sandboxed commands may write to; Enter manages them"
	case settingsRowMCP:
		return "Servers this project declares, their state and tools; Enter opens the MCP page"
	case settingsRowHiddenEnv:
		return "Names codemeld hides from commands that run without asking; Enter lists them"
	case settingsRowConcurrency:
		return "Max tool calls and reads run at once in a turn; 1 runs them one at a time"
	case settingsRowIgnoredProjects:
		return "Projects you chose not to be asked about; Enter lists them"
	case settingsRowSkillModels:
		return "Model and effort for a skill's child agents when you type its command"
	case settingsRowProjectMode:
		return "Mode codemeld starts in, and whether it is locked; Enter changes them"
	}
	return ""
}

func renderSettingFailedNotice(label string, err error) string {
	return "couldn't change the " + label + " setting: " + fserrors.CollapseControls(err.Error())
}

func (a *App) stepSettingsTab(delta int) {
	pp := a.settingsPicker
	if pp == nil || pp.area != noPermissionsArea {
		return
	}
	a.clearSettingsSearch()
	pp.activeTab = ((pp.activeTab+delta)%permTabCount + permTabCount) % permTabCount
	a.renderSettingsTab()
	a.app.SetFocus(pp.list)
}

func (a *App) closePermissionsArea() bool {
	pp := a.settingsPicker
	if pp == nil || pp.area == noPermissionsArea {
		return false
	}
	row := pp.area
	pp.area = noPermissionsArea
	a.renderSettingsTab()
	pp.selectSettingsRow(row)
	return true
}

func (a *App) renderSettingsTab() {
	pp := a.settingsPicker
	if pp == nil {
		return
	}
	bar := settingsTabBar(pp.activeTab)
	if pp.area != noPermissionsArea {
		bar = settingsActiveTab(permTabPermissions + " › " + permissionsAreaLabels[pp.area])
	}
	pp.tabBar.SetText(bar)
	pp.list.Clear()
	pp.shown = nil
	searchHeight := 0
	switch rows := pp.activeRows(); {
	case pp.activeTab == permTabIndexSettings:
		searchHeight = 1
		pp.addSettingsRows(a.settingsTabRows())
	case pp.area == noPermissionsArea:
		pp.addSettingsRows(pp.permissionsTabRows())
	case len(rows) == 0:
		pp.list.AddItem(settingsEmptyRow, "", 0, nil)
	default:
		for _, row := range rows {
			pp.list.AddItem(renderPermissionRow(row), "", 0, nil)
		}
	}
	pp.body.ResizeItem(pp.search, searchHeight, 0)
	if pp.outsideSection() {
		pp.addOutsideRows()
	}
	a.updateRowHelp(pp.list.GetCurrentItem())
}

func (pp *settingsPickerSession) addSettingsRows(rows []settingsRow) {
	text := strings.ToLower(pp.search.GetText())
	for i, line := range renderSettingsRows(rows) {
		if strings.Contains(strings.ToLower(rows[i].label), text) {
			pp.shown = append(pp.shown, rows[i].id)
			pp.list.AddItem(line, "", 0, nil)
		}
	}
	if len(pp.shown) == 0 {
		pp.list.AddItem(settingsNoMatchRow, "", 0, nil)
	}
}

func (pp *settingsPickerSession) updateFooter(i int) {
	if pp.footer == nil {
		return
	}
	hint := settingsFooterHint
	if pp.activeTab == permTabIndexSettings {
		hint = settingsTabFooterHint
	} else if pp.area == noPermissionsArea {
		hint = permissionsTabFooterHint
	} else if row, ok := pp.rowAt(i); ok && pp.shareable(row) {
		hint = settingsShareFooterHint
	}
	pp.footer.SetText(hint)
}

func (pp *settingsPickerSession) shareable(row PermissionRow) bool {
	return pp.deps.Share != nil && pp.deps.Approved && row.Layer == permissions.LayerLocal && !permissions.IsMCPSubject(row.Entry.Subject)
}

// dismissSettingsPicker removes the overlay and restores focus to whatever held it when
// the picker opened (the input area in production). The input buffer is never touched. It
// is idempotent and nils the per-open state.
func (a *App) dismissSettingsPicker() {
	if !a.settingsPickerOpen {
		return
	}
	a.settingsPickerOpen = false
	a.pages.RemovePage(settingsDeletePage)
	a.pages.RemovePage(settingsWritablePage)
	a.pages.RemovePage(settingsMCPPage)
	a.pages.RemovePage(settingsMCPDetailPage)
	a.pages.RemovePage(settingsHiddenEnvPage)
	a.pages.RemovePage(settingsIgnoredProjectsPage)
	a.pages.RemovePage(settingsSkillModelsPage)
	for _, page := range openRouterModelsPages {
		a.pages.RemovePage(page)
	}
	a.closeOverlayPage(settingsPickerPage, &a.settingsPickerPrev)
	a.settingsPicker = nil
}

func splitPermissionGrants(rows []PermissionRow) (global, folders, hosts []PermissionRow) {
	for _, row := range rows {
		switch {
		case permissionIsHostGrant(row.Entry):
			hosts = append(hosts, row)
		case permissionIsFolderGrant(row.Entry):
			folders = append(folders, row)
		default:
			global = append(global, row)
		}
	}
	sortPermissionRows(global)
	sortPermissionRows(folders)
	sortPermissionRows(hosts)
	return global, folders, hosts
}

func sortPermissionRows(rows []PermissionRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := strings.ToLower(renderPermissionEntry(rows[i])), strings.ToLower(renderPermissionEntry(rows[j]))
		if a != b {
			return a < b
		}
		if rows[i].Layer != rows[j].Layer {
			return rows[i].Layer < rows[j].Layer
		}
		return rows[i].Path < rows[j].Path
	})
}

func samePermissionRow(a, b PermissionRow) bool {
	return a.Layer == b.Layer && a.Path == b.Path && a.Entry.DedupKey() == b.Entry.DedupKey()
}

// Returning no grants when no area is open is what keeps revoke and cursor restore inert
// there, without each of them re-testing the area.
func (pp *settingsPickerSession) activeRows() []PermissionRow {
	switch pp.area {
	case permissionsRowCommands:
		return pp.global
	case permissionsRowFolders:
		return pp.folders
	case permissionsRowHosts:
		return pp.hosts
	}
	return nil
}

func (a *App) settingsList() (*settingsPickerSession, *wrapList) {
	pp := a.settingsPicker
	if pp == nil || pp.list == nil {
		return nil, nil
	}
	return pp, pp.list
}

func (a *App) settingsHighlightedRow() (PermissionRow, bool) {
	pp, list := a.settingsList()
	if pp == nil {
		return PermissionRow{}, false
	}
	return pp.rowAt(list.GetCurrentItem())
}

func (pp *settingsPickerSession) rowAt(i int) (PermissionRow, bool) {
	rows := pp.activeRows()
	if i < 0 || i >= len(rows) {
		return PermissionRow{}, false
	}
	return rows[i], true
}

// showSettingsDelete layers a revoke confirmation over the overlay for the highlighted
// grant: Revoke calls the injected seam then refreshes; Cancel leaves everything untouched.
// ESC is not captured on the modal — the settingsPicker roster dismissal cancels the confirm
// while the overlay stays open (see overlays.go). It is inert when no revoke seam is wired or
// no grant is highlighted, so an empty area's placeholder can never be revoked.
func (a *App) showSettingsDelete() {
	pp := a.settingsPicker
	if pp == nil {
		return
	}
	if entry, ok := pp.outsideEntryAt(pp.list.GetCurrentItem()); ok {
		a.showOutsideRemove(entry)
		return
	}
	if pp.deps.Revoke == nil {
		return
	}
	row, ok := a.settingsHighlightedRow()
	if !ok {
		return
	}
	text, action := revokeConfirmText(row)
	a.showSettingsConfirm(text, action, func() { a.applySettingsRevoke(row) })
}

func (a *App) openWritableFolders() {
	pp := a.settingsPicker
	if pp == nil || pp.deps.Writable.List == nil {
		return
	}
	pp.writableList = newWrapList()
	pp.writableList.SetUseStyleTags(false, false)
	pp.writableList.SetInputCapture(a.writableFoldersKeys)
	body := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(tview.NewTextView().SetText(writableInfoLine), 1, 0, false).
		AddItem(pp.writableList, 0, 1, true).
		AddItem(tview.NewTextView().SetText(writableAddLine), 1, 0, false).
		AddItem(tview.NewTextView().SetText(writableFooter), 1, 0, false)
	body.SetBorder(true)
	body.SetTitle(" writable folders ")
	pp.addWritableRows()
	a.pages.AddPage(settingsWritablePage, wrapOverlayPage(body), true, true)
	a.app.SetFocus(pp.writableList)
}

func (a *App) writableFoldersKeys(ev *tcell.EventKey) *tcell.EventKey {
	pp := a.settingsPicker
	if pp == nil || ev.Key() != tcell.KeyRune {
		return ev
	}
	switch ev.Rune() {
	case 'a':
		a.showWritableAdd(false)
	case 'l':
		a.showWritableAdd(true)
	case 'r':
		if row, ok := pp.writableRowAt(pp.writableList.GetCurrentItem()); ok {
			a.showWritableRemove(row)
		}
	default:
		return ev
	}
	return nil
}

func (a *App) dismissWritableFoldersPage() bool {
	pp := a.settingsPicker
	if pp == nil || pp.writableList == nil {
		return false
	}
	a.pages.RemovePage(settingsWritablePage)
	pp.writableList = nil
	a.renderSettingsTab()
	pp.selectSettingsRow(permissionsRowWritable)
	a.app.SetFocus(pp.list)
	return true
}

func (pp *settingsPickerSession) writableRowAt(i int) (WritableFolderRow, bool) {
	if pp.writableList == nil || pp.writable.Unreadable != "" || i < 0 || i >= len(pp.writable.Rows) {
		return WritableFolderRow{}, false
	}
	return pp.writable.Rows[i], true
}

func (pp *settingsPickerSession) addWritableRows() {
	pp.writable = pp.deps.Writable.List()
	ignored := pp.currentProjectIgnored()
	pp.writableList.Clear()
	switch {
	case pp.writable.Unreadable != "":
		pp.writableList.AddItem("  settings unreadable: "+fserrors.CollapseControls(pp.writable.Unreadable), "", 0, nil)
	case len(pp.writable.Rows) == 0:
		pp.writableList.AddItem(writableEmptyRow, "", 0, nil)
	default:
		for _, row := range pp.writable.Rows {
			text := "  " + fserrors.CollapseControls(row.Entry)
			if strings.Contains(row.Entry, "$") && row.Resolved != "" {
				text += " (resolves to " + fserrors.CollapseControls(row.Resolved) + ")"
			}
			if row.Local {
				text += " (settings.local.yaml)"
			} else {
				text += " (settings.yaml)"
			}
			pp.writableList.AddItem(text+" — "+writableFolderStatus(pp.writable, row, ignored), "", 0, nil)
		}
	}
}

func writableFolderStatus(v WritableFoldersView, row WritableFolderRow, ignored bool) string {
	switch {
	case row.Local && !v.LocalAdmitted, !row.Local && !v.LayerAdmitted:
		if ignored {
			return "not active this launch; this project is on your ignored list (settings tab, ignored projects)"
		}
		return "not active this launch; restart and approve project settings"
	case row.Invalid != "":
		return "invalid: " + fserrors.CollapseControls(row.Invalid)
	case !v.Sandboxed:
		return "inactive: sandbox unavailable"
	case v.Degraded:
		return "inactive: settings degraded"
	case v.Mode == modeKeyPlan:
		return "inactive in Plan"
	case v.Mode == modeKeyAutoEdits:
		return "active in Auto edits"
	}
	return "active for sandboxed Build commands, approval still required"
}

func (a *App) showWritableAdd(local bool) {
	pp := a.settingsPicker
	if pp == nil || pp.deps.Writable.Add == nil {
		return
	}
	field := newMaxPriceField("path ", "")
	field.SetDoneFunc(func(key tcell.Key) {
		if key == tcell.KeyEnter {
			a.submitWritableAdd(field.GetText(), local)
		}
	})
	title := " add writable folder (settings.yaml) "
	if local {
		title = " add writable folder (settings.local.yaml) "
	}
	a.showSettingsFieldDialog(title, field)
}

func (a *App) submitWritableAdd(text string, local bool) {
	a.cancelSettingsDelete()
	pp := a.settingsPicker
	if pp == nil || pp.writableList == nil {
		return
	}
	prev := pp.writableList.GetCurrentItem()
	a.Notice(pp.deps.Writable.Add(text, local))
	pp.addWritableRows()
	for j, row := range pp.writable.Rows {
		if row.Entry == text && row.Local == local && pp.writable.Unreadable == "" {
			pp.writableList.SetCurrentItem(j)
			return
		}
	}
	pp.writableList.SetCurrentItem(min(prev, pp.writableList.GetItemCount()-1))
}

func (a *App) showWritableRemove(row WritableFolderRow) {
	pp := a.settingsPicker
	if pp.deps.Writable.Remove == nil {
		return
	}
	where := "It is removed from the project's .codemeld/settings.yaml for everyone who pulls the repository."
	if row.Local {
		where = "It is removed from your .codemeld/settings.local.yaml on this machine; the project's .codemeld/settings.yaml is not changed."
	}
	text := "Remove this writable folder?\n\n" + shareConfirmFact(row.Entry) + "\n\n" + where
	a.confirmSettingsRemove(text, func() string { return pp.deps.Writable.Remove(row) })
}

func (pp *settingsPickerSession) outsideSection() bool {
	return pp.area == permissionsRowCommands && pp.deps.Outside.List != nil
}

func (pp *settingsPickerSession) outsideEntryAt(i int) (string, bool) {
	if !pp.outsideSection() || pp.outside.Unreadable != "" {
		return "", false
	}
	j := i - (max(len(pp.global), 1) + 1)
	if j < 0 || j >= len(pp.outside.Rows) {
		return "", false
	}
	return pp.outside.Rows[j].Entry, true
}

func (pp *settingsPickerSession) addOutsideRows() {
	pp.outside.Rows, pp.outside.Unreadable = pp.deps.Outside.List()
	pp.list.AddItem(outsideHeaderRow, "", 0, nil)
	if pp.outside.Unreadable != "" {
		pp.list.AddItem("  settings unreadable: "+fserrors.CollapseControls(pp.outside.Unreadable), "", 0, nil)
		return
	}
	for _, row := range pp.outside.Rows {
		text := "  " + fserrors.CollapseControls(row.Entry)
		if row.Invalid != "" {
			text += " — invalid: " + fserrors.CollapseControls(row.Invalid)
		}
		pp.list.AddItem(text, "", 0, nil)
	}
}

func (a *App) showOutsideRemove(entry string) {
	pp := a.settingsPicker
	if pp.deps.Outside.Remove == nil {
		return
	}
	text := "Remove this command from outside_sandbox_commands?\n\n" + shareConfirmFact(entry) +
		"\n\nIt is removed from your .codemeld/settings.local.yaml, so its next run in Build is sandboxed."
	a.confirmSettingsRemove(text, func() string { return pp.deps.Outside.Remove(entry) })
}

func (a *App) confirmSettingsRemove(text string, remove func() string) {
	pp := a.settingsPicker
	a.showSettingsConfirm(text, "Remove", func() {
		list, repaint := pp.list, a.renderSettingsTab
		switch {
		case pp.ignored != nil:
			list, repaint = pp.ignored.list, pp.ignored.fill
		case pp.skillModels != nil:
			list, repaint = pp.skillModels.list, pp.skillModels.fill
		case pp.writableList != nil:
			list, repaint = pp.writableList, pp.addWritableRows
		}
		prev := list.GetCurrentItem()
		a.Notice(remove())
		repaint()
		list.SetCurrentItem(min(prev, list.GetItemCount()-1))
		a.refocusSettingsList()
	})
}

func revokeConfirmText(row PermissionRow) (text, action string) {
	if row.Layer != permissions.LayerProject {
		return "Revoke this grant?\n\n" + tview.Escape(renderPermissionRow(row)), "Revoke"
	}
	return "Remove this shared grant?\n\n" + shareConfirmFact(renderPermissionEntry(row)) +
		"\n\nIt is removed from " + shareConfirmFact(row.Path) +
		" for everyone who pulls the repository.", "Remove"
}

func (a *App) showSettingsShare() {
	pp := a.settingsPicker
	if pp == nil {
		return
	}
	row, ok := a.settingsHighlightedRow()
	if !ok || !pp.shareable(row) {
		return
	}
	a.showSettingsConfirm(shareConfirmText(row, a.refProjectRoot()), "Share", func() { a.applySettingsShare(row) })
}

// shareConfirmText escapes every fact because tview.Modal parses style tags.
func shareConfirmText(row PermissionRow, projectRoot string) string {
	e := row.Entry
	var b strings.Builder
	b.WriteString("Share this grant with the team?\n\n")
	b.WriteString(shareConfirmFact(renderPermissionEntry(row)))
	switch {
	case permissionIsHostGrant(e):
		b.WriteString("\n\nIt authorizes network access to " + shareConfirmFact(e.HostScope) + ".")
	case permissionIsFolderGrant(e):
		b.WriteString("\n\nIt covers the folder " + shareConfirmFact(e.PathScope) + ".")
		if projectRoot == "" || !permissions.IsDescendantOrEqual(e.PathScope, projectRoot) {
			b.WriteString(" That folder is outside this project.")
		}
	}
	b.WriteString("\n\nEveryone who approves this repository receives it.")
	return b.String()
}

func shareConfirmFact(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			fmt.Fprintf(&b, "\\x%02X", r)
			continue
		}
		b.WriteRune(r)
	}
	return tview.Escape(b.String())
}

func (a *App) showSettingsConfirm(text, action string, apply func()) {
	a.showConfirmPage(settingsDeletePage, text, action, apply, a.refocusSettingsList)
}

func (a *App) showConfirmPage(page, text, action string, apply, cancel func()) {
	modal := tview.NewModal().
		SetText(text).
		AddButtons([]string{action, "Cancel"}).
		SetDoneFunc(func(_ int, label string) {
			a.pages.RemovePage(page)
			if label == action {
				apply()
				return
			}
			cancel()
		})
	// The terminal-default theme flattens PrimaryTextColor and ContrastBackgroundColor both to
	// ColorDefault, which collapses tview.Modal's focused-button background (PrimaryTextColor)
	// onto its unfocused-button background (ContrastBackgroundColor) — so in a real terminal the
	// selected action is indistinguishable and looks unmovable. Draw the focused button in
	// reverse video, the same terminal-agnostic highlight the menu lists use, so
	// the active choice reads on both light and dark backgrounds.
	modal.SetButtonActivatedStyle(tcell.StyleDefault.Reverse(true))
	// tview.Modal only moves between buttons on Tab/Backtab; the app-level capture consumes
	// Backtab for mode cycling and arrows are inert on modal buttons, so ←/→ (and ↑/↓) would
	// otherwise never switch buttons. Route them to the Tab/Backtab the button row understands
	// so the destructive confirmation is navigable with the arrow keys a user reaches for.
	modal.SetInputCapture(permissionsDeleteKeys)
	a.pages.AddPage(page, modal, true, true)
	a.app.SetFocus(modal)
}

// permissionsDeleteKeys maps the arrow keys a user reaches for on the revoke confirmation onto
// the Tab/Backtab that tview.Modal's button row actually navigates on: →/↓ advance to the next
// button, ←/↑ step back. Enter (activate) and every other key pass through unchanged; ESC never
// reaches here — the app-level capture routes it to the central dismiss path first.
func permissionsDeleteKeys(ev *tcell.EventKey) *tcell.EventKey {
	switch ev.Key() {
	case tcell.KeyLeft, tcell.KeyUp:
		return tcell.NewEventKey(tcell.KeyBacktab, 0, tcell.ModNone)
	case tcell.KeyRight, tcell.KeyDown:
		return tcell.NewEventKey(tcell.KeyTab, 0, tcell.ModNone)
	}
	return ev
}

// applySettingsRevoke revokes entry through the seam and re-reads the live grants. The
// seam owns file/cache removal and surfaces its own skip/failure notice, so this makes no
// row decision of its own: a successful revoke drops the row via the refreshed list, and a
// skipped one leaves it (the live grant is still there).
func (a *App) applySettingsRevoke(row PermissionRow) {
	pp := a.settingsPicker
	if pp == nil {
		return
	}
	prev := 0
	if pp.list != nil {
		prev = pp.list.GetCurrentItem()
	}
	if pp.deps.Revoke != nil {
		pp.deps.Revoke(row)
	}
	a.refreshSettingsRows()
	a.restoreSettingsCursor(prev, row)
	a.refocusSettingsList()
}

// This runs on the event loop, so the notice must go through App.Notice, not the background sink.
func (a *App) applySettingsShare(row PermissionRow) {
	pp := a.settingsPicker
	if pp == nil || !pp.shareable(row) {
		return
	}
	prev := pp.list.GetCurrentItem()
	a.Notice(renderShareOutcome(pp.deps.Share(row), pp.deps.Boundary))
	a.refreshSettingsRows()
	a.restoreSettingsCursor(prev, row)
	a.refocusSettingsList()
}

// renderShareOutcome joins the marker and failure notices because the notice area holds one
// message and both must reach the user.
func renderShareOutcome(res ShareResult, boundary string) string {
	if res.Refused {
		return RenderShareRefusedNotice()
	}
	if res.SharedErr != nil {
		return RenderShareFailedNotice(res.SharedPath, res.SharedErr.Error())
	}
	var lines []string
	if res.SharedCreated {
		path := permissions.BoundPromptFact(res.SharedPath)
		if boundary == discoveryLaunchDirOnly {
			lines = append(lines, RenderCrossModeMarkerNotice(path))
		} else {
			lines = append(lines, RenderProjectRootMarkerNotice(path))
		}
	}
	if res.LocalErr != nil {
		lines = append(lines, RenderShareLocalRemovalFailedNotice(res.SharedPath, res.LocalPath, res.LocalErr.Error(), res.SharedSkipped))
	}
	return strings.Join(lines, "\n")
}

func (a *App) restoreSettingsCursor(prev int, row PermissionRow) {
	pp, list := a.settingsList()
	if pp == nil {
		return
	}
	rows := pp.activeRows()
	if len(rows) == 0 {
		return
	}
	want := prev - 1
	for _, r := range rows {
		if samePermissionRow(r, row) {
			want = prev
			break
		}
	}
	if want < 0 {
		want = 0
	}
	if want >= len(rows) {
		want = len(rows) - 1
	}
	list.SetCurrentItem(want)
}

// refreshSettingsRows re-sources the grants from the live list and repaints the active
// tab, so the row set matches what the revoke seam actually removed.
func (a *App) refreshSettingsRows() {
	pp := a.settingsPicker
	if pp == nil || pp.deps.Rows == nil {
		return
	}
	pp.global, pp.folders, pp.hosts = splitPermissionGrants(pp.deps.Rows())
	a.renderSettingsTab()
}

func (a *App) refocusSettingsList() {
	pp, list := a.settingsList()
	switch {
	case pp != nil && pp.mcp != nil:
		list = pp.mcp.list
	case pp != nil && pp.writableList != nil:
		list = pp.writableList
	case pp != nil && pp.ignored != nil:
		list = pp.ignored.list
	case pp != nil && pp.skillModels != nil:
		list = pp.skillModels.list
	}
	if list != nil {
		a.app.SetFocus(list)
	}
}

// cancelSettingsDelete removes the revoke-confirmation modal and refocuses the list
// without revoking anything. The central ESC path calls it so ESC cancels the confirm
// rather than dismissing the whole overlay.
func (a *App) cancelSettingsDelete() {
	a.pages.RemovePage(settingsDeletePage)
	a.refocusSettingsList()
}

// RevokeHighlightedPermissionForTest revokes the highlighted grant exactly as the confirm's
// Revoke button does — a seam for bootstrap tests that drive the real revoke without a
// terminal. It returns false when the overlay is closed or the highlighted row backs no grant.
func (a *App) RevokeHighlightedPermissionForTest() bool {
	row, ok := a.settingsHighlightedRow()
	if !ok {
		return false
	}
	a.applySettingsRevoke(row)
	return true
}

func (a *App) SelectPermissionForTest(entry permissions.PermissionEntry) bool {
	pp := a.settingsPicker
	if pp == nil {
		return false
	}
	switch {
	case permissionIsHostGrant(entry):
		pp.area = permissionsRowHosts
	case permissionIsFolderGrant(entry):
		pp.area = permissionsRowFolders
	default:
		pp.area = permissionsRowCommands
	}
	pp.activeTab = 0
	a.renderSettingsTab()
	for i, candidate := range pp.activeRows() {
		if candidate.Entry.DedupKey() == entry.DedupKey() {
			pp.list.SetCurrentItem(i)
			return true
		}
	}
	return false
}

func (a *App) ToggleAttributionForTest() string {
	return a.pressEnterOnSettingsRowForTest(settingsRowAttribution)
}

func (a *App) ToggleDataCollectionForTest() string {
	return a.pressEnterOnSettingsRowForTest(settingsRowDataCollection)
}

func (a *App) StepSortForTest() string {
	return a.pressEnterOnSettingsRowForTest(settingsRowSort)
}

func (a *App) ShowSettingsTabForTest() bool {
	pp := a.settingsPicker
	if pp == nil {
		return false
	}
	pp.activeTab, pp.area = permTabIndexSettings, noPermissionsArea
	a.renderSettingsTab()
	return true
}

func (a *App) SortRowForTest() string {
	pp := a.settingsPicker
	tab, i := settingsRowPlace(SettingsDeps{}, settingsRowSort)
	if pp == nil || pp.activeTab != tab {
		return ""
	}
	main, _ := pp.list.GetItemText(i)
	return main
}

func (a *App) SetRetentionForTest(text string, confirm bool) string {
	a.pressEnterOnSettingsRowForTest(settingsRowRetention)
	if pp := a.settingsPicker; pp != nil && pp.retention != nil && a.pages.HasPage(settingsDeletePage) {
		pp.retention.SetText(text)
		pp.retention.InputHandler()(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
		if a.pages.HasPage(settingsDeletePage) {
			key := tcell.KeyEscape
			if confirm {
				key = tcell.KeyEnter
			}
			if h := a.app.GetFocus().InputHandler(); h != nil {
				h(tcell.NewEventKey(key, 0, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
			}
		}
	}
	return a.settingsRowTextForTest(settingsRowRetention)
}

func (a *App) pressEnterOnSettingsRowForTest(row int) string {
	pp := a.settingsPicker
	if pp == nil {
		return ""
	}
	tab, i := pp.rowPlace(row)
	pp.activeTab, pp.area = tab, noPermissionsArea
	a.renderSettingsTab()
	pp.list.SetCurrentItem(i)
	a.settingsPickerKeys(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	return a.settingsRowTextForTest(row)
}

func (a *App) settingsRowTextForTest(row int) string {
	pp := a.settingsPicker
	if pp == nil {
		return ""
	}
	_, i := pp.rowPlace(row)
	return renderSettingsRows(a.settingsTabRows())[i]
}

func renderSettingsRow(label, value string) string {
	return label + "   " + value
}

func settingsTabBar(activeTab int) string {
	labels := []string{permTabPermissions, permTabSettings}
	if activeTab < 0 || activeTab >= len(labels) {
		activeTab = 0
	}
	for i, label := range labels {
		if i == activeTab {
			labels[i] = settingsActiveTab(label)
		} else {
			labels[i] = "[" + chromeOnFillText + ":" + statusSegmentBody1 + ":]" + label + "[-:-:-]"
		}
	}
	return strings.Join(labels, " │ ")
}

func settingsActiveTab(label string) string {
	return "[" + chromeOnFillText + ":" + accentTealHex + ":b]" + label + "[-:-:-]"
}

func permissionIsFolderGrant(e permissions.PermissionEntry) bool {
	return e.PathScope != "" && e.PathScope != permGlobalScope
}

func permissionIsHostGrant(e permissions.PermissionEntry) bool {
	return e.HostScope != ""
}

func renderPermissionRow(row PermissionRow) string {
	label := renderPermissionEntry(row)
	if row.Layer == "" {
		return label
	}
	return label + " — " + row.Path + " [" + string(row.Layer) + "]"
}

func renderPermissionEntry(row PermissionRow) string {
	e := row.Entry
	if permissionIsHostGrant(e) {
		return "allow the " + e.Subject + " tool — " + e.HostScope
	}
	return permissionSubjectPhrase(e, row.MCPServerName) + " — " + permissionScopePhrase(e)
}

// permissionSubjectPhrase renders the "what" of a grant. A capability tool subject
// (write / read*) renders through the shared CapabilityCoveragePhrase so the wording and
// member list cannot drift from the matcher's source of truth; a legacy concrete tool
// subject (create, edit, grep, glob, list, tree, read, file_count) names the tool so old
// grants stay understandable; a direct/literal subject is the command line itself.
func permissionSubjectPhrase(e permissions.PermissionEntry, mcpName string) string {
	if e.Kind == permKindTool {
		if id := permissions.MCPServerOf(e.Subject); id != "" && mcpName != "" && mcpName != id {
			server := mcpName + " (" + id + ")"
			if tool := strings.TrimPrefix(e.Subject, "mcp__"+id+"__"); tool != "*" {
				return "allow the " + tool + " tool of " + server
			}
			return "allow every tool of " + server
		}
		if phrase := CapabilityCoveragePhrase(e.Subject); phrase != "" {
			return "allow " + phrase
		}
		return "allow the " + e.Subject + " tool"
	}
	if readable, ok := permissions.DirectHomeSubjectReadable(e.Subject); ok {
		return "run " + readable
	}
	if readable, ok := permissions.CompoundSubjectReadable(e.Subject); ok {
		return "run " + readable
	}
	return "run " + e.Subject
}

// permissionScopePhrase renders the "where" of a grant: the folder path for a folder-scoped
// grant, or "globally" for a global one.
func permissionScopePhrase(e permissions.PermissionEntry) string {
	if permissions.IsMCPSubject(e.Subject) {
		return "in this project"
	}
	if !permissionIsFolderGrant(e) {
		return "globally"
	}
	return "in " + e.PathScope
}
