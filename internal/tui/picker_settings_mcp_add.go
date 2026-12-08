package tui

import (
	"net/url"
	"path"
	"regexp"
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
	mcpAddRemoteChoice     = "Remote (URL)"
	mcpAddLocalChoice      = "Local (program)"
	mcpAddSharedFileChoice = "settings.yaml — shared with the team; everyone who pulls it is asked to approve this server"
	mcpAddLocalFileChoice  = "settings.local.yaml — just you"
)

const (
	mcpAddStepKind    = "kind"
	mcpAddStepURL     = "url"
	mcpAddStepCommand = "command"
	mcpAddStepName    = "name"
	mcpAddStepModes   = "modes"
	mcpAddStepFile    = "file"
	mcpAddStepSummary = "summary"
)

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
	draft     MCPServerDraft
	step      string
	field     *tview.InputField
	command   *tview.InputField
	args, env *tview.TextArea
	next      *tview.Button
	modes     *mcpModesField
	choices   *wrapList
	msg       *tview.TextView

	origin         string
	keepCredential bool
}

var mcpNameJunk = regexp.MustCompile(`[^a-z0-9-]+`)

func mcpNamePrefill(source string, remote bool) string {
	source = strings.TrimSpace(source)
	if remote {
		u, err := url.Parse(source)
		if err != nil {
			return "server"
		}
		source = u.Hostname()
	} else {
		source = path.Base(source)
	}
	name := strings.TrimLeft(mcpNameJunk.ReplaceAllString(strings.ToLower(source), "-"), "-")
	name = strings.TrimRight(name[:min(len(name), 24)], "-")
	if name == "" {
		return "server"
	}
	return name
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

func (pp *settingsPickerSession) mcpCanAdd() bool {
	return pp.mcp != nil && !pp.mcp.view.Untrusted && pp.deps.MCP.Add != nil
}

func (pp *settingsPickerSession) mcpCheck(withName bool) string {
	if pp.deps.MCP.Check == nil {
		return ""
	}
	return fserrors.CollapseControls(pp.deps.MCP.Check(pp.mcp.add.draft, withName))
}

func (a *App) openMCPAdd() {
	a.settingsPicker.mcp.add = &mcpAddFlow{}
	a.showMCPAddChoices(mcpAddStepKind, " Add MCP server ", []string{mcpAddRemoteChoice, mcpAddLocalChoice}, func(i int) {
		if i == 0 {
			a.showMCPAddURL()
			return
		}
		a.showMCPAddCommand()
	})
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

func (a *App) showMCPAddChoices(step, title string, choices []string, pick func(int)) {
	fl := a.settingsPicker.mcp.add
	fl.choices = newWrapList()
	fl.choices.SetUseStyleTags(false, false)
	for i, choice := range choices {
		fl.choices.AddItem(choice, "", 0, func() { pick(i) })
	}
	body := tview.NewFlex().SetDirection(tview.FlexRow).AddItem(fl.choices, 0, 1, true)
	a.mountMCPAdd(step, title, 8, body, fl.choices)
}

func (a *App) showMCPAddLine(step, title, label, value string, submit func(string) string) {
	fl := a.settingsPicker.mcp.add
	msg := tview.NewTextView().SetWordWrap(true)
	field := tview.NewInputField().SetLabel(label).SetText(value)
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

func (a *App) showMCPAddURL() {
	pp := a.settingsPicker
	a.showMCPAddLine(mcpAddStepURL, " Remote server URL ", "URL ", "", func(text string) string {
		if strings.TrimSpace(text) == "" {
			return MCPURLRule
		}
		fl := pp.mcp.add
		fl.draft.URL, fl.draft.Name = text, mcpNamePrefill(text, true)
		if problem := pp.mcpCheck(false); problem != "" {
			return problem
		}
		a.showMCPAddName()
		return ""
	})
}

func (a *App) showMCPAddCommand() {
	pp := a.settingsPicker
	fl := pp.mcp.add
	fl.command = tview.NewInputField().SetLabel("command ")
	fl.args = tview.NewTextArea().SetLabel("arguments, one per line ").SetSize(3, 0)
	fl.env = tview.NewTextArea().SetLabel("environment, NAME=value per line ").SetSize(3, 0)
	fl.msg = tview.NewTextView().SetWordWrap(true)
	form := tview.NewForm().AddFormItem(fl.command).AddFormItem(fl.args).AddFormItem(fl.env)
	form.SetButtonActivatedStyle(tcell.StyleDefault.Reverse(true))
	form.AddButton("Next", func() {
		if strings.TrimSpace(fl.command.GetText()) == "" {
			fl.msg.SetText("Enter the program to start.")
			return
		}
		fl.draft.Command, fl.draft.Name = fl.command.GetText(), mcpNamePrefill(fl.command.GetText(), false)
		fl.draft.Args, fl.draft.EnvLines = mcpAddLines(fl.args.GetText()), mcpAddLines(fl.env.GetText())
		if problem := pp.mcpCheck(false); problem != "" {
			fl.msg.SetText(problem)
			return
		}
		a.showMCPAddName()
	})
	fl.next = form.GetButton(0)
	body := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(form, 0, 1, true).
		AddItem(fl.msg, 2, 0, false)
	a.mountMCPAdd(mcpAddStepCommand, " Local server program ", 16, body, form)
}

func (a *App) showMCPAddName() {
	pp := a.settingsPicker
	a.showMCPAddLine(mcpAddStepName, " Server name ", "name ", pp.mcp.add.draft.Name, func(text string) string {
		name := strings.ToLower(text)
		if name != text {
			pp.mcp.add.field.SetText(name)
		}
		pp.mcp.add.draft.Name = name
		if problem := pp.mcpCheck(true); problem != "" {
			return problem
		}
		if pp.mcp.add.draft.URL != "" {
			a.showMCPAddCredential()
			return ""
		}
		a.showMCPAddModes()
		return ""
	})
	fl := pp.mcp.add
	fl.msg.SetText(MCPNameRule)
	fl.field.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() == tcell.KeyRune && ev.Modifiers()&tcell.ModAlt == 0 {
			return tcell.NewEventKey(tcell.KeyRune, unicode.ToLower(ev.Rune()), ev.Modifiers())
		}
		return ev
	})
}

func (a *App) showMCPAddModes() {
	fl := a.settingsPicker.mcp.add
	fl.modes = newMCPModesField(nil, nil)
	fl.next = tview.NewButton("Next").SetSelectedFunc(func() {
		fl.draft.Modes = fl.modes.Modes()
		a.showMCPAddFile()
	})
	fl.next.SetActivatedStyle(tcell.StyleDefault.Reverse(true))
	tab := func(to tview.Primitive) func(*tcell.EventKey) *tcell.EventKey {
		return func(ev *tcell.EventKey) *tcell.EventKey {
			if ev.Key() == tcell.KeyTab {
				a.app.SetFocus(to)
				return nil
			}
			return ev
		}
	}
	fl.modes.SetInputCapture(tab(fl.next))
	fl.next.SetInputCapture(tab(fl.modes))
	body := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(fl.modes, 0, 1, true).
		AddItem(tview.NewFlex().AddItem(fl.next, 6, 0, false).AddItem(tview.NewBox(), 0, 1, false), 1, 0, false)
	a.mountMCPAdd(mcpAddStepModes, " Modes ", 10, body, fl.modes)
}

func (a *App) showMCPAddFile() {
	a.showMCPAddChoices(mcpAddStepFile, " Where to save ", []string{mcpAddSharedFileChoice, mcpAddLocalFileChoice}, func(i int) {
		a.settingsPicker.mcp.add.draft.Local = i == 1
		a.showMCPAddSummary()
	})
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
	a.showConfirmPage(settingsMCPAddPage, mcpAddSummary(d, file, pg.add.credentialSummary()), "Confirm", func() {
		pg.add = nil
		a.Notice(pp.deps.MCP.Add(d))
		pp.renderMCPRows()
		signIn := false
		for i, row := range pg.view.Rows {
			if row.Name == d.Name {
				pg.list.SetCurrentItem(i)
				signIn = d.BrowserSignIn && mcpApproved(row) && mcpCanSignIn(row) && pp.deps.MCP.SignIn != nil
			}
		}
		a.app.SetFocus(pg.list)
		if signIn {
			a.openMCPSignIn(d.Name)
		}
	}, a.endMCPAdd)
}
