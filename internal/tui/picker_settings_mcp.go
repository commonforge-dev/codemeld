package tui

import (
	"context"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/fserrors"
)

const (
	settingsMCPPage       = "settings-mcp"
	settingsMCPDetailPage = "settings-mcp-detail"
	settingsMCPModesPage  = "settings-mcp-modes"
	settingsMCPRenamePage = "settings-mcp-rename"
)

const (
	mcpUntrustedRow   = "project settings are not loaded: this project is not trusted"
	mcpEmptyRow       = "(no MCP servers declared)"
	mcpFooterBack     = "details enter   esc back"
	mcpFooterClose    = "details enter   esc close"
	mcpFooterAdd      = "add a   "
	mcpPlanInfoPrefix = "Plan ticked: "
)

type MCPServerRow struct {
	Name, ID, Source     string
	Target               string
	Remote               bool
	StaticToken          bool
	SignedIn             bool
	Modes                []string
	State, Reason        string
	Warnings             []string
	ToolCount, Skipped   int
	Tools                []string
	StderrTail           string
	Files                []string
}

type MCPPageView struct {
	Rows          []MCPServerRow
	Untrusted     bool
	ApprovalStore string
	SharedFile    string
	LocalFile     string
}

type MCPPageDeps struct {
	View               func() MCPPageView
	Check              func(d MCPServerDraft, withName bool) string
	ExistingCredential func(url string) (origin, tokenEnv string, found bool)
	Add                func(MCPServerDraft) string
	SetModes           func(id string, modes []string) string
	Rename             func(id, name string) string
	ApprovalRequest    func(id string, grants []PermissionRow) (MCPApprovalRequest, string)
	Answer             func(id string, ans MCPApprovalAnswer) string
	Revoke             func(id string) string
	Pause              func(id string) string
	Resume             func(id string) string
	Remove             func(id string) string
	SignIn             func(ctx context.Context, id string, onReady func(MCPSignInPrompt), commit func() bool) error
	SignOut            func(id string) error
}

type mcpPage struct {
	view   MCPPageView
	info   *tview.TextView
	list   *wrapList
	footer *tview.TextView
	detail *tview.TextView
	add    *mcpAddFlow
	modes  *mcpModesField
	rename *tview.InputField
	signIn *mcpSignIn
}

func (a *App) openMCPPage() {
	pp := a.settingsPicker
	if pp == nil || pp.deps.MCP.View == nil {
		return
	}
	pg := &mcpPage{info: tview.NewTextView().SetWordWrap(true), list: newWrapList(), footer: tview.NewTextView()}
	pg.list.SetUseStyleTags(false, false)
	pg.list.SetInputCapture(a.mcpPageKeys)
	pg.list.SetChangedFunc(func(i int, _, _ string, _ rune) { pp.renderMCPFooter(i) })
	pp.mcp = pg
	body := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(pg.info, 1, 0, false).
		AddItem(pg.list, 0, 1, true).
		AddItem(pg.footer, 1, 0, false)
	body.SetBorder(true)
	body.SetTitle(" MCP servers ")
	body.SetDrawFunc(func(_ tcell.Screen, x, y, width, height int) (int, int, int, int) {
		if !reflect.DeepEqual(pp.deps.MCP.View(), pg.view) {
			pp.reselectMCPRow(pg.highlightedName())
		}
		body.ResizeItem(pg.info, len(tview.WordWrap(pg.info.GetText(false), max(1, width-2))), 0)
		return x + 1, y + 1, max(0, width-2), max(0, height-2)
	})
	pp.renderMCPRows()
	a.pages.AddPage(settingsMCPPage, wrapOverlayPage(body), true, true)
	a.app.SetFocus(pg.list)
}

func (pp *settingsPickerSession) renderMCPRows() {
	pg := pp.mcp
	pg.view = pp.deps.MCP.View()
	defer func() { pp.renderMCPFooter(pg.list.GetCurrentItem()) }()
	pg.list.Clear()
	pg.info.SetText("")
	switch {
	case pg.view.Untrusted:
		pg.list.AddItem(mcpUntrustedRow, "", 0, nil)
		return
	case len(pg.view.Rows) == 0:
		pg.list.AddItem(mcpEmptyRow, "", 0, nil)
		return
	}
	width := 0
	for _, row := range pg.view.Rows {
		width = max(width, len(fserrors.CollapseControls(row.Name)))
	}
	for _, row := range pg.view.Rows {
		if slices.Contains(row.Modes, modeKeyPlan) {
			pg.info.SetText(mcpPlanInfoPrefix + mcpPlanWarning)
		}
		pg.list.AddItem(renderMCPRow(row, width), "", 0, nil)
	}
}

func (pp *settingsPickerSession) renderMCPFooter(current int) {
	pg := pp.mcp
	d := pp.deps.MCP
	footer := mcpFooterBack
	if pp.deps.mcpDirect {
		footer = mcpFooterClose
	}
	var keys []string
	if pp.mcpCanAdd() {
		keys = append(keys, mcpFooterAdd)
	}
	if row, ok := pg.rowAt(current); ok {
		approved := mcpApproved(row)
		if approved && d.SetModes != nil {
			keys = append(keys, "modes m   ")
		}
		switch {
		case approved && d.Revoke != nil:
			keys = append(keys, "revoke y   ")
		case !approved && d.ApprovalRequest != nil && d.Answer != nil:
			keys = append(keys, "approve y   ")
		}
		switch {
		case row.State == mcpStatePaused && d.Resume != nil:
			keys = append(keys, "resume p   ")
		case approved && row.State != mcpStatePaused && d.Pause != nil:
			keys = append(keys, "pause p   ")
		}
		if mcpCanSignIn(row) && d.SignIn != nil {
			keys = append(keys, "sign in s   ")
		}
		if row.SignedIn && d.SignOut != nil {
			keys = append(keys, "sign out o   ")
		}
		if d.Rename != nil {
			keys = append(keys, "rename n   ")
		}
		if d.Remove != nil {
			keys = append(keys, "remove r   ")
		}
	}
	pg.footer.SetText(strings.Join(keys, "") + footer)
}

const mcpStatePaused = "paused"

func mcpApproved(row MCPServerRow) bool {
	return row.State != "not approved" && row.State != "declined"
}

func mcpCanSignIn(row MCPServerRow) bool {
	return row.Remote && !row.StaticToken && (row.State == "sign-in required" || row.State == "connecting" || row.SignedIn)
}

func renderMCPRow(row MCPServerRow, width int) string {
	c := fserrors.CollapseControls
	name := c(row.Name)
	text := name + strings.Repeat(" ", width-len(name)) + "   " + c(mcpStateText(row))
	if len(row.Warnings) > 0 {
		text += " (warnings)"
	}
	return text
}

func renderMCPModes(modes []string) string {
	var labels []string
	for _, m := range mcpModes {
		if slices.Contains(modes, m.value) {
			labels = append(labels, m.label)
		}
	}
	if len(labels) == 0 {
		return "none"
	}
	return strings.Join(labels, ", ")
}

func mcpStateText(row MCPServerRow) string {
	if row.State == "failed" {
		return "failed: " + row.Reason
	}
	return row.State
}

func (a *App) mcpPageKeys(ev *tcell.EventKey) *tcell.EventKey {
	pp := a.settingsPicker
	switch {
	case pp == nil || pp.mcp == nil:
		return ev
	case ev.Key() == tcell.KeyEnter:
		a.openMCPDetail(pp.mcp.list.GetCurrentItem())
		return nil
	case ev.Key() == tcell.KeyRune && ev.Rune() == 'a' && pp.mcpCanAdd():
		a.openMCPAdd()
		return nil
	case ev.Key() == tcell.KeyRune && a.mcpRowKey(ev.Rune()):
		return nil
	}
	return ev
}

func (a *App) mcpRowKey(key rune) bool {
	pp := a.settingsPicker
	selected := pp.mcp.highlightedName()
	if selected == "" {
		return false
	}
	pp.reselectMCPRow(selected)
	row, ok := pp.mcp.rowAt(pp.mcp.list.GetCurrentItem())
	if !ok || row.ID != selected {
		return false
	}
	d := pp.deps.MCP
	approved := mcpApproved(row)
	name := "`" + shareConfirmFact(row.Name) + "`"
	switch {
	case key == 'm' && approved && d.SetModes != nil:
		a.openMCPModes(row)
	case key == 'y' && !approved && d.ApprovalRequest != nil && d.Answer != nil:
		var grants []PermissionRow
		if pp.deps.Rows != nil {
			grants = pp.deps.Rows()
		}
		req, notice := d.ApprovalRequest(row.ID, grants)
		if notice != "" {
			a.mcpAfter(row.ID, notice)
			return true
		}
		a.openMCPApprovalForm(req, func(ans MCPApprovalAnswer) { a.mcpAfter(row.ID, d.Answer(row.ID, ans)) })
	case key == 'y' && approved && d.Revoke != nil:
		text := "Revoke approval for " + name + "?\n\nIt is disconnected now, its tools answer \"server " + name +
			" unavailable: not approved\" for the rest of this session, and you are asked about it again at the next session start."
		a.showSettingsConfirm(text, "Revoke", func() { a.mcpAfter(row.ID, d.Revoke(row.ID)) })
	case key == 'p' && row.State == mcpStatePaused && d.Resume != nil:
		a.mcpAfter(row.ID, d.Resume(row.ID))
	case key == 'p' && approved && row.State != mcpStatePaused && d.Pause != nil:
		a.mcpAfter(row.ID, d.Pause(row.ID))
	case key == 's' && mcpCanSignIn(row) && d.SignIn != nil:
		a.openMCPSignIn(row.ID, row.Name)
	case key == 'o' && row.SignedIn && d.SignOut != nil:
		notice := row.Name + " signed out"
		if err := d.SignOut(row.ID); err != nil {
			notice = "couldn't sign out of " + row.Name + ": " + fserrors.CollapseControls(err.Error())
		}
		a.mcpAfter(row.ID, notice)
	case key == 'n' && d.Rename != nil:
		a.openMCPRename(row)
	case key == 'r' && d.Remove != nil:
		a.showSettingsConfirm(mcpRemoveText(row, name), "Remove", func() { a.mcpAfter(row.ID, d.Remove(row.ID)) })
	default:
		return false
	}
	return true
}

func mcpRemoveText(row MCPServerRow, name string) string {
	text := "Remove " + name + " from the project's .codemeld/settings.yaml?\n\nIt is removed for everyone who pulls the change."
	if row.Source == "settings.local.yaml" {
		text = "Remove " + name + " from your .codemeld/settings.local.yaml?"
	}
	return text + "\n\nYour approval is deleted and the server is disconnected; its saved tool permissions are deleted; any credential stays in place."
}

func (a *App) openMCPModes(row MCPServerRow) {
	pp := a.settingsPicker
	pg := pp.mcp
	field := newMCPModesField(row.Modes, nil)
	save := tview.NewButton("Save").SetSelectedFunc(func() {
		modes := field.Modes()
		a.closeMCPModes()
		a.mcpAfter(row.ID, pp.deps.MCP.SetModes(row.ID, modes))
	})
	save.SetActivatedStyle(tcell.StyleDefault.Reverse(true))
	tab := func(to tview.Primitive) func(*tcell.EventKey) *tcell.EventKey {
		return func(ev *tcell.EventKey) *tcell.EventKey {
			if ev.Key() == tcell.KeyTab {
				a.app.SetFocus(to)
				return nil
			}
			return ev
		}
	}
	field.SetInputCapture(tab(save))
	save.SetInputCapture(tab(field))
	body := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(field, 0, 1, true).
		AddItem(tview.NewFlex().AddItem(save, 6, 0, false).AddItem(tview.NewBox(), 0, 1, false), 1, 0, false)
	body.SetBorder(true)
	body.SetTitle(" Modes ")
	pg.modes = field
	a.pages.AddPage(settingsMCPModesPage, wrapOverlayPage(body), true, true)
	a.app.SetFocus(field)
}

func (a *App) closeMCPModes() {
	pg := a.settingsPicker.mcp
	a.pages.RemovePage(settingsMCPModesPage)
	pg.modes = nil
	a.app.SetFocus(pg.list)
}

func (a *App) openMCPRename(row MCPServerRow) {
	pg := a.settingsPicker.mcp
	field := mcpAddUnderlined(tview.NewInputField().SetLabel("name ").SetText(row.Name))
	field.SetDoneFunc(func(key tcell.Key) {
		if key == tcell.KeyEnter {
			name := field.GetText()
			a.closeMCPRename()
			a.mcpAfter(row.ID, a.settingsPicker.deps.MCP.Rename(row.ID, name))
		}
	})
	body := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(field, 1, 0, true).
		AddItem(tview.NewTextView().SetWordWrap(true).SetText(MCPNameRule), 0, 1, false)
	body.SetBorder(true)
	body.SetTitle(" Rename ")
	pg.rename = field
	a.pages.AddPage(settingsMCPRenamePage, wrapOverlayPage(body), true, true)
	a.app.SetFocus(field)
}

func (a *App) closeMCPRename() {
	pg := a.settingsPicker.mcp
	a.pages.RemovePage(settingsMCPRenamePage)
	pg.rename = nil
	a.app.SetFocus(pg.list)
}

func (a *App) mcpAfter(id, notice string) {
	if notice != "" {
		a.Notice(notice)
	}
	pp := a.settingsPicker
	if pp == nil || pp.mcp == nil {
		return
	}
	pp.reselectMCPRow(id)
	a.app.SetFocus(pp.mcp.list)
}

func (pp *settingsPickerSession) reselectMCPRow(id string) {
	pg := pp.mcp
	prev := pg.view.Rows
	pp.renderMCPRows()
	pg.list.SetCurrentItem(0)
	if id == "" || pg.view.Untrusted {
		return
	}
	ids := []string{id}
	if p := slices.IndexFunc(prev, func(r MCPServerRow) bool { return r.ID == id }); p >= 0 {
		for _, r := range prev[p+1:] {
			ids = append(ids, r.ID)
		}
		for j := p - 1; j >= 0; j-- {
			ids = append(ids, prev[j].ID)
		}
	}
	for _, want := range ids {
		if i := slices.IndexFunc(pg.view.Rows, func(r MCPServerRow) bool { return r.ID == want }); i >= 0 {
			pg.list.SetCurrentItem(i)
			return
		}
	}
}

func (pg *mcpPage) highlightedName() string {
	row, _ := pg.rowAt(pg.list.GetCurrentItem())
	return row.ID
}

func (pg *mcpPage) rowAt(i int) (MCPServerRow, bool) {
	if pg.view.Untrusted || i < 0 || i >= len(pg.view.Rows) {
		return MCPServerRow{}, false
	}
	return pg.view.Rows[i], true
}

func (a *App) openMCPDetail(i int) bool {
	pp := a.settingsPicker
	if pp == nil || pp.mcp == nil {
		return false
	}
	row, ok := pp.mcp.rowAt(i)
	if !ok {
		return false
	}
	pp.mcp.list.SetCurrentItem(i)
	detail := tview.NewTextView().SetText(renderMCPDetail(row, pp.mcp.view.ApprovalStore))
	detail.SetBorder(true)
	detail.SetTitle(" MCP server ")
	pp.mcp.detail = detail
	a.pages.AddPage(settingsMCPDetailPage, wrapOverlayPage(detail), true, true)
	a.app.SetFocus(detail)
	return true
}

func renderMCPDetail(row MCPServerRow, approvalStore string) string {
	c := fserrors.CollapseControls
	address := "url: "
	if !row.Remote {
		address = "command: "
	}
	lines := []string{
		c(row.Name),
		"id: " + c(row.ID),
		"status: " + c(mcpStateText(row)),
		"declared in: " + c(row.Source),
		address + c(row.Target),
		"modes: " + renderMCPModes(row.Modes),
	}
	if len(row.Warnings) > 0 {
		lines = append(lines, "warnings:")
	}
	for _, w := range row.Warnings {
		lines = append(lines, "  "+c(w))
	}
	lines = append(lines, "tools: "+strconv.Itoa(row.ToolCount)+", "+strconv.Itoa(row.Skipped)+" skipped")
	if len(row.Tools) == 0 {
		lines = append(lines, "  (no tools)")
	}
	for _, tool := range row.Tools {
		lines = append(lines, "  "+c(tool))
	}
	if row.Reason != "" {
		lines = append(lines, "last failure: "+c(row.Reason))
	}
	if !row.Remote && row.StderrTail != "" {
		lines = append(lines, "stderr (last lines):")
		for _, line := range strings.Split(strings.TrimRight(row.StderrTail, "\n"), "\n") {
			lines = append(lines, "  "+c(line))
		}
	}
	lines = append(lines, "approvals: "+c(approvalStore))
	for _, path := range row.Files {
		lines = append(lines, "declared in: "+c(path))
	}
	return strings.Join(lines, "\n")
}

func (a *App) dismissMCPLayer() bool {
	pp := a.settingsPicker
	if pp == nil || pp.mcp == nil {
		return false
	}
	pg := pp.mcp
	if pg.signIn != nil {
		if pg.signIn.tryCancel() {
			a.closeMCPSignIn()
		}
		return true
	}
	if pg.add != nil {
		a.mcpAddEsc()
		return true
	}
	if pg.modes != nil {
		a.closeMCPModes()
		return true
	}
	if pg.rename != nil {
		a.closeMCPRename()
		return true
	}
	if pg.detail != nil {
		a.pages.RemovePage(settingsMCPDetailPage)
		pg.detail = nil
		pp.reselectMCPRow(pg.highlightedName())
		a.app.SetFocus(pg.list)
		return true
	}
	if pp.deps.mcpDirect {
		a.dismissSettingsPicker()
		return true
	}
	a.pages.RemovePage(settingsMCPPage)
	pp.mcp = nil
	if pp.deps.Rows != nil {
		pp.global, pp.folders, pp.hosts = splitPermissionGrants(pp.deps.Rows())
	}
	a.renderSettingsTab()
	if tab, i := settingsRowPlace(pp.deps, settingsRowMCP); tab == pp.activeTab {
		pp.list.SetCurrentItem(i)
		a.updateRowHelp(i)
	}
	a.app.SetFocus(pp.list)
	return true
}

func (a *App) MCPPageTextForTest() string {
	pp := a.settingsPicker
	if pp == nil || pp.mcp == nil {
		return ""
	}
	list := pp.mcp.list
	lines := []string{pp.mcp.info.GetText(false)}
	for i := range list.GetItemCount() {
		main, _ := list.GetItemText(i)
		lines = append(lines, main)
	}
	return strings.Join(append(lines, pp.mcp.footer.GetText(false)), "\n")
}

func (a *App) OpenMCPRowForTest() bool {
	pp := a.settingsPicker
	if pp == nil || pp.deps.MCP.View == nil {
		return false
	}
	a.pressEnterOnSettingsRowForTest(settingsRowMCP)
	return pp.mcp != nil
}

func (a *App) MCPRowDetailForTest(i int) string {
	pp := a.settingsPicker
	if !a.openMCPDetail(i) {
		return ""
	}
	return pp.mcp.detail.GetText(false)
}
