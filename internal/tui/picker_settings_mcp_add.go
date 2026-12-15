package tui

import (
	"slices"
	"strings"
	"unicode"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/fserrors"
)

const settingsMCPAddPage = "settings-mcp-add"

const MCPNameRule = "Use lowercase letters, digits and dashes, up to 24 characters, starting with a letter or digit."

const MCPURLRule = "Use a URL starting with https:// (http:// only for localhost, 127.0.0.1 or [::1])."

const (
	mcpAddJustYouChoice = "just you (settings.local.yaml)"
	mcpAddTeamChoice    = "team (settings.yaml, everyone who pulls it is asked to approve)"
)

const (
	mcpAddStepForm    = "form"
	mcpAddStepSummary = "summary"
)

var mcpAddFieldStyle = tcell.StyleDefault.Underline(true)

type MCPServerDraft struct {
	Local              bool
	Name, URL, Command string
	Args               []string
	EnvLines           []string
	Modes              []string
	Token, TokenEnv    string
	BrowserSignIn      bool
}

type mcpAddFlow struct {
	draft              MCPServerDraft
	step               string
	back               func()
	form               *tview.Form
	body               *tview.Flex
	name, url, command *tview.InputField
	env                *tview.TextArea
	runs               *mcpAddNote
	problem            *tview.TextView
	kind, saveTo       *tview.DropDown
	modes              *mcpAddModesItem
	next               *tview.Button
	field              *tview.InputField
	choices            *wrapList
	msg                *tview.TextView

	origin         string
	cred           mcpAddCredentialInput
	keepCredential bool
}

type mcpAddCredentialInput struct {
	choice, existingChoice, replaceChoice int
	token, tokenEnv                       string
}

type mcpAddInput struct{ *tview.InputField }

func (f mcpAddInput) SetFormAttributes(labelWidth int, labelColor, bgColor, fieldTextColor, fieldBgColor tcell.Color) tview.FormItem {
	f.InputField.SetFormAttributes(labelWidth, labelColor, bgColor, fieldTextColor, fieldBgColor)
	f.SetFieldStyle(mcpAddFieldStyle)
	return f
}

type mcpAddArea struct{ *tview.TextArea }

func (f mcpAddArea) SetFormAttributes(labelWidth int, labelColor, bgColor, fieldTextColor, fieldBgColor tcell.Color) tview.FormItem {
	f.TextArea.SetFormAttributes(labelWidth, labelColor, bgColor, fieldTextColor, fieldBgColor)
	f.SetTextStyle(mcpAddFieldStyle)
	return f
}

type mcpAddNote struct {
	*tview.TextView
	form    *tview.Form
	fullRow bool
}

func (n *mcpAddNote) SetFormAttributes(labelWidth int, labelColor, bgColor, fieldTextColor, fieldBgColor tcell.Color) tview.FormItem {
	if n.fullRow {
		labelWidth = 0
	}
	n.TextView.SetFormAttributes(labelWidth, labelColor, bgColor, fieldTextColor, fieldBgColor)
	return n
}

func (n *mcpAddNote) GetFieldHeight() int {
	_, _, width, _ := n.form.GetInnerRect()
	if !n.fullRow {
		width -= mcpAddLabelColumn(n.form)
	}
	return max(1, len(tview.WordWrap(n.GetText(false), max(1, width))))
}

func mcpAddLabelColumn(form *tview.Form) int {
	width := 0
	for i := range form.GetFormItemCount() {
		width = max(width, tview.TaggedStringWidth(form.GetFormItem(i).GetLabel()))
	}
	return width + 1
}

type mcpAddModesItem struct {
	*mcpModesField
	form       *tview.Form
	labelWidth int
	finished   func(tcell.Key)
}

func (m *mcpAddModesItem) GetLabel() string { return "modes" }

func (m *mcpAddModesItem) SetFormAttributes(labelWidth int, _, _, _, _ tcell.Color) tview.FormItem {
	m.labelWidth = labelWidth
	return m
}

func (m *mcpAddModesItem) GetFieldWidth() int { return 0 }

func (m *mcpAddModesItem) GetFieldHeight() int {
	_, _, width, _ := m.form.GetInnerRect()
	return m.height(max(1, width-mcpAddLabelColumn(m.form)))
}

func (m *mcpAddModesItem) SetFinishedFunc(handler func(tcell.Key)) tview.FormItem {
	m.finished = handler
	return m
}

func (m *mcpAddModesItem) SetDisabled(bool) tview.FormItem { return m }

func (m *mcpAddModesItem) Draw(screen tcell.Screen) {
	x, y, width, height := m.GetRect()
	tview.Print(screen, m.GetLabel(), x, y, m.labelWidth, tview.AlignLeft, tcell.ColorDefault)
	m.SetRect(x+m.labelWidth, y, max(0, width-m.labelWidth), height)
	m.mcpModesField.Draw(screen)
	m.SetRect(x, y, width, height)
}

func (m *mcpAddModesItem) InputHandler() func(*tcell.EventKey, func(tview.Primitive)) {
	inner := m.mcpModesField.InputHandler()
	return func(ev *tcell.EventKey, setFocus func(tview.Primitive)) {
		if (ev.Key() == tcell.KeyTab || ev.Key() == tcell.KeyBacktab) && m.finished != nil {
			m.finished(ev.Key())
			return
		}
		inner(ev, setFocus)
	}
}

func mcpAddLines(text string) []string {
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func splitMCPCommandLine(line string) ([]string, string) {
	line = strings.TrimRight(line, "\r\n")
	if strings.ContainsAny(line, "\r\n") {
		return nil, "the command line must be one line"
	}
	var words []string
	var word []rune
	inWord := false
	var quote rune
	rs := []rune(line)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case quote == 0 && (r == ' ' || r == '\t'):
			if inWord {
				words = append(words, string(word))
				word, inWord = nil, false
			}
		case quote == 0 && (r == '"' || r == '\''):
			quote, inWord = r, true
		case r == quote:
			quote = 0
		case quote == '"' && r == '\\' && i+1 < len(rs) && (rs[i+1] == '"' || rs[i+1] == '\\'):
			i++
			word = append(word, rs[i])
		default:
			word, inWord = append(word, r), true
		}
	}
	if quote != 0 {
		return nil, "unmatched quote in the command line"
	}
	if inWord {
		words = append(words, string(word))
	}
	if len(words) == 0 || strings.TrimSpace(words[0]) == "" {
		return nil, "Enter the whole command, for example: npx -y @modelcontextprotocol/server-everything"
	}
	return words, ""
}

func mcpRunsLine(line string) string {
	words, problem := splitMCPCommandLine(line)
	if problem != "" {
		return problem
	}
	text := "runs: " + words[0]
	for _, arg := range words[1:] {
		text += " [" + arg + "]"
	}
	return text
}

func (pp *settingsPickerSession) mcpCanAdd() bool {
	return pp.mcp != nil && !pp.mcp.view.Untrusted && pp.deps.MCP.Add != nil
}

func (pp *settingsPickerSession) mcpCheck(withName bool) string {
	if pp.deps.MCP.Check == nil {
		return ""
	}
	return fserrors.CollapseControls(pp.deps.MCP.Check(pp.mcp.add.draft, withName))
}

func mcpAddUnderlined(field *tview.InputField) *tview.InputField {
	mcpAddInput{field}.SetFormAttributes(0, tcell.ColorDefault, tcell.ColorReset, tcell.ColorDefault, tcell.ColorDefault)
	return field
}

func (a *App) openMCPAdd() {
	fl := &mcpAddFlow{
		name:    tview.NewInputField().SetLabel("name"),
		url:     tview.NewInputField().SetLabel("URL"),
		command: tview.NewInputField().SetLabel("command line"),
		env:     tview.NewTextArea().SetSize(3, 0),
		problem: tview.NewTextView().SetWordWrap(true),
		kind:    newDropDown(a.app, "type", []string{"Remote", "Local"}, 0, nil),
		saveTo:  newDropDown(a.app, "save to", []string{mcpAddJustYouChoice, mcpAddTeamChoice}, 0, nil),
		form:    tview.NewForm().SetItemPadding(0),
	}
	fl.runs = fl.note(mcpRunsLine(""), false)
	fl.modes = &mcpAddModesItem{mcpModesField: newMCPModesField(nil, nil), form: fl.form}
	a.settingsPicker.mcp.add = fl
	fl.name.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() == tcell.KeyRune && ev.Modifiers()&tcell.ModAlt == 0 {
			return tcell.NewEventKey(tcell.KeyRune, unicode.ToLower(ev.Rune()), ev.Modifiers())
		}
		return ev
	})
	fl.command.SetChangedFunc(func(text string) { fl.runs.SetText(mcpRunsLine(text)) })
	fl.kind.SetSelectedFunc(func(string, int) {
		fl.layoutForm()
		if fl.kind.HasFocus() {
			fl.form.SetFocus(2)
		}
	})
	// tview fills an empty field with its style only when the field background differs from the form's.
	fl.form.SetBackgroundColor(tcell.ColorReset)
	fl.form.SetBorderPadding(0, 0, 1, 1)
	fl.form.SetButtonActivatedStyle(tcell.StyleDefault.Reverse(true))
	fl.form.AddButton("Next", a.mcpAddNext).AddButton("Cancel", a.endMCPAdd)
	fl.next = fl.form.GetButton(0)
	fl.layoutForm()
	fl.body = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(mcpAddClippedForm{fl.form}, 0, 1, true).
		AddItem(fl.problem, 0, 0, false)
	a.showMCPAddForm()
}

func (fl *mcpAddFlow) remote() bool {
	i, _ := fl.kind.GetCurrentOption()
	return i == 0
}

func (fl *mcpAddFlow) note(text string, fullRow bool) *mcpAddNote {
	view := tview.NewTextView().SetScrollable(false).SetWordWrap(true).SetText(text)
	return &mcpAddNote{TextView: view, form: fl.form, fullRow: fullRow}
}

func (fl *mcpAddFlow) layoutForm() {
	fl.form.Clear(false)
	fl.form.AddFormItem(mcpAddInput{fl.name}).AddFormItem(fl.note(MCPNameRule, false)).AddFormItem(fl.kind)
	if fl.remote() {
		fl.form.AddFormItem(mcpAddInput{fl.url})
	} else {
		fl.form.AddFormItem(mcpAddInput{fl.command}).AddFormItem(fl.runs).
			AddFormItem(fl.note("environment, NAME=value per line", true)).AddFormItem(mcpAddArea{fl.env})
	}
	fl.form.AddFormItem(fl.modes).AddFormItem(fl.saveTo)
}

func (a *App) showMCPAddForm() {
	fl := a.settingsPicker.mcp.add
	fl.step, fl.back = mcpAddStepForm, a.endMCPAdd
	fl.body.SetBorder(true)
	fl.body.SetTitle(" Add MCP server ")
	a.pages.AddPage(settingsMCPAddPage, wrapOverlayPage(mcpAddBody{fl.body, fl.problem}), true, true)
	a.app.SetFocus(fl.form)
}

type mcpAddBody struct {
	*tview.Flex
	problem *tview.TextView
}

func (b mcpAddBody) Draw(screen tcell.Screen) {
	_, _, width, _ := b.GetInnerRect()
	text := b.problem.GetText(false)
	lines := 0
	if text != "" {
		lines = len(tview.WordWrap(text, max(1, width)))
	}
	b.ResizeItem(b.problem, lines, 0)
	b.Flex.Draw(screen)
}

// tview.Form draws a scrolled multi-row item at its full height, past the form's top edge.
type mcpAddClippedForm struct{ *tview.Form }

func (f mcpAddClippedForm) Draw(screen tcell.Screen) {
	_, y, _, height := f.GetRect()
	f.Form.Draw(mcpAddRows{Screen: screen, top: y, bottom: y + height})
}

type mcpAddRows struct {
	tcell.Screen
	top, bottom int
}

func (s mcpAddRows) SetContent(x, y int, primary rune, combining []rune, style tcell.Style) {
	if y >= s.top && y < s.bottom {
		s.Screen.SetContent(x, y, primary, combining, style)
	}
}

func (a *App) mcpAddEsc() {
	a.settingsPicker.mcp.add.back()
}

func (a *App) mcpAddNext() {
	pp := a.settingsPicker
	fl := pp.mcp.add
	fl.problem.SetText("")
	name := strings.ToLower(fl.name.GetText())
	if name != fl.name.GetText() {
		fl.name.SetText(name)
	}
	saveTo, _ := fl.saveTo.GetCurrentOption()
	fl.draft = MCPServerDraft{Local: saveTo == 0, Name: name, Modes: fl.modes.Modes()}
	if fl.remote() {
		if strings.TrimSpace(fl.url.GetText()) == "" {
			fl.problem.SetText(MCPURLRule)
			return
		}
		fl.draft.URL = fl.url.GetText()
	} else {
		words, problem := splitMCPCommandLine(fl.command.GetText())
		if problem != "" {
			fl.problem.SetText(problem)
			return
		}
		fl.draft.Command, fl.draft.Args, fl.draft.EnvLines = words[0], words[1:], mcpAddLines(fl.env.GetText())
	}
	if problem := pp.mcpCheck(true); problem != "" {
		fl.problem.SetText(problem)
		return
	}
	if fl.remote() {
		a.showMCPAddCredential()
		return
	}
	a.showMCPAddSummary()
}

func (a *App) endMCPAdd() {
	pg := a.settingsPicker.mcp
	a.pages.RemovePage(settingsMCPAddPage)
	pg.add = nil
	a.app.SetFocus(pg.list)
}

func (a *App) mountMCPAdd(step, title string, height int, body *tview.Flex, focus tview.Primitive) {
	a.settingsPicker.mcp.add.step = step
	body.SetBorder(true)
	body.SetTitle(title)
	frame := tview.NewFlex().
		AddItem(nil, 0, 1, false).
		AddItem(tview.NewFlex().SetDirection(tview.FlexRow).
			AddItem(nil, 0, 1, false).
			AddItem(body, height, 0, true).
			AddItem(nil, 0, 1, false), 0, 4, true).
		AddItem(nil, 0, 1, false)
	a.pages.AddPage(settingsMCPAddPage, frame, true, true)
	a.app.SetFocus(focus)
}

func (a *App) showMCPAddLine(step, title, label, value string, submit func(string) string) {
	fl := a.settingsPicker.mcp.add
	msg := tview.NewTextView().SetWordWrap(true)
	field := mcpAddUnderlined(tview.NewInputField().SetLabel(label).SetText(value))
	field.SetDoneFunc(func(key tcell.Key) {
		if key == tcell.KeyEnter {
			if problem := submit(field.GetText()); problem != "" {
				msg.SetText(problem)
			}
		}
	})
	fl.field, fl.msg = field, msg
	body := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(field, 1, 0, true).
		AddItem(msg, 0, 1, false)
	a.mountMCPAdd(step, title, 7, body, field)
}

func mcpAddSummary(d MCPServerDraft, file, credential string) string {
	f := shareConfirmFact
	lines := []string{"name: " + f(d.Name)}
	if d.URL != "" {
		lines = append(lines, "url: "+f(d.URL))
		if credential != "" {
			lines = append(lines, credential)
		}
	} else {
		lines = append(lines, "command: "+f(d.Command))
		lines = append(lines, mcpAddListLines("args:", d.Args)...)
		lines = append(lines, mcpAddListLines("env:", d.EnvLines)...)
	}
	lines = append(lines, "modes: "+renderMCPModes(d.Modes), "file: "+f(file))
	if slices.Contains(d.Modes, modeKeyPlan) {
		lines = append(lines, mcpPlanWarning)
	}
	return strings.Join(lines, "\n")
}

func mcpAddListLines(label string, values []string) []string {
	if len(values) == 0 {
		return []string{label + " none"}
	}
	lines := []string{label}
	for _, v := range values {
		lines = append(lines, "  "+shareConfirmFact(v))
	}
	return lines
}

func (a *App) showMCPAddSummary() {
	pp := a.settingsPicker
	pg := pp.mcp
	d := pg.add.draft
	file := pg.view.SharedFile
	if d.Local {
		file = pg.view.LocalFile
	}
	pg.add.step = mcpAddStepSummary
	pg.add.back = a.showMCPAddForm
	if d.URL != "" {
		pg.add.back = a.showMCPAddCredential
	}
	a.showConfirmPage(settingsMCPAddPage, mcpAddSummary(d, file, pg.add.credentialSummary()), "Confirm", func() {
		pg.add = nil
		id := pg.highlightedName()
		a.Notice(pp.deps.MCP.Add(d))
		if slices.ContainsFunc(pp.deps.MCP.View().Rows, func(r MCPServerRow) bool { return r.ID == d.Name }) {
			id = d.Name
		}
		pp.reselectMCPRow(id)
		a.app.SetFocus(pg.list)
		if row, ok := pg.rowAt(pg.list.GetCurrentItem()); ok && row.ID == d.Name && d.BrowserSignIn && mcpApproved(row) && mcpCanSignIn(row) && pp.deps.MCP.SignIn != nil {
			a.openMCPSignIn(row.ID, row.Name)
		}
	}, a.endMCPAdd)
}
