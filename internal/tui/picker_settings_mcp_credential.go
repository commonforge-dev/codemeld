package tui

import (
	"strings"

	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/config"
)

const mcpAddStepCredential = "credential"

const (
	mcpCredentialNone    = "no credential"
	mcpCredentialBrowser = "browser sign-in"
	mcpCredentialToken   = "token"
	mcpCredentialEnv     = "token from environment variable"
	mcpCredentialKeep    = "keep"
	mcpCredentialReplace = "replace"
	mcpCredentialTitle   = " How it signs in "
)

func (a *App) showMCPAddCredential() {
	pp := a.settingsPicker
	fl := pp.mcp.add
	url := strings.TrimSpace(fl.draft.URL)
	fl.draft.Token, fl.draft.TokenEnv, fl.draft.BrowserSignIn, fl.keepCredential = "", "", false, false
	origin, _ := config.MCPOrigin(url)
	existingOrigin, tokenEnv, found := "", "", false
	if pp.deps.MCP.ExistingCredential != nil {
		existingOrigin, tokenEnv, found = pp.deps.MCP.ExistingCredential(url)
	}
	if found {
		origin = existingOrigin
	}
	if origin != fl.origin {
		fl.origin, fl.cred = origin, mcpAddCredentialInput{}
	}
	if found {
		existing := origin + ": token"
		if tokenEnv != "" {
			existing = origin + ": token from " + tokenEnv
		}
		existing += "\na token for " + origin + " is stored in global settings; codemeld uses it, so browser sign-in does not apply"
		var replace func()
		replace = func() {
			a.showMCPAddCredentialChoices(existing, []string{mcpCredentialToken, mcpCredentialEnv}, &fl.cred.replaceChoice, a.showMCPAddCredential, func(i int) {
				a.showMCPAddCredentialValue(i == 1, replace)
			})
		}
		a.showMCPAddCredentialChoices(existing, []string{mcpCredentialKeep, mcpCredentialReplace}, &fl.cred.existingChoice, a.showMCPAddForm, func(i int) {
			if i == 0 {
				fl.keepCredential = true
				a.showMCPAddSummary()
				return
			}
			replace()
		})
		return
	}
	a.showMCPAddCredentialChoices("", []string{mcpCredentialNone, mcpCredentialBrowser, mcpCredentialToken, mcpCredentialEnv}, &fl.cred.choice, a.showMCPAddForm, func(i int) {
		if i < 2 {
			fl.draft.BrowserSignIn = i == 1
			a.showMCPAddSummary()
			return
		}
		a.showMCPAddCredentialValue(i == 3, a.showMCPAddCredential)
	})
}

func (a *App) showMCPAddCredentialChoices(existing string, choices []string, selected *int, back func(), pick func(int)) {
	fl := a.settingsPicker.mcp.add
	fl.back = back
	fl.choices = newWrapList()
	fl.choices.SetUseStyleTags(false, false)
	for i, choice := range choices {
		fl.choices.AddItem(choice, "", 0, func() {
			*selected = i
			pick(i)
		})
	}
	fl.choices.SetCurrentItem(*selected)
	body := tview.NewFlex().SetDirection(tview.FlexRow)
	height := 8
	if existing != "" {
		body.AddItem(tview.NewTextView().SetWordWrap(true).SetText(existing), 4, 0, false)
		height = 12
	}
	body.AddItem(fl.choices, 0, 1, true)
	a.mountMCPAdd(mcpAddStepCredential, mcpCredentialTitle, height, body, fl.choices)
}

func (a *App) showMCPAddCredentialValue(fromEnv bool, back func()) {
	fl := a.settingsPicker.mcp.add
	fl.back = back
	label, typed := "token ", &fl.cred.token
	if fromEnv {
		label, typed = "variable name ", &fl.cred.tokenEnv
	}
	a.showMCPAddLine(mcpAddStepCredential, mcpCredentialTitle, label, *typed, func(text string) string {
		cred := config.MCPCredential{Origin: fl.origin, Token: text}
		if fromEnv {
			cred = config.MCPCredential{Origin: fl.origin, TokenEnv: text}
		}
		if err := config.ValidateMCPCredential(cred); err != nil {
			return err.Error()
		}
		fl.draft.Token, fl.draft.TokenEnv = cred.Token, cred.TokenEnv
		a.showMCPAddSummary()
		return ""
	})
	fl.field.SetChangedFunc(func(text string) { *typed = text })
	if !fromEnv {
		fl.field.SetMaskCharacter('*')
	}
}

func (fl *mcpAddFlow) credentialSummary() string {
	f := shareConfirmFact
	switch {
	case fl.draft.Token != "":
		return "credential: token for " + f(fl.origin) + " (hidden)"
	case fl.draft.TokenEnv != "":
		return "credential: token from " + f(fl.draft.TokenEnv) + " for " + f(fl.origin)
	case fl.keepCredential:
		return "credential: keep existing for " + f(fl.origin)
	case fl.draft.BrowserSignIn:
		return "credential: none\nsign-in: browser, starts after the server is added"
	}
	return "credential: none"
}
