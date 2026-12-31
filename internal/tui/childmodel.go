package tui

import (
	"reflect"
	"slices"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/provider"
)

const (
	childModelPage         = "child-model-confirm"
	childModelUseButton    = 0
	childModelCancelButton = 1
)

type ChildModel struct {
	Provider, ID, Effort string
}

type childModelState struct {
	catalog func() provider.Catalog
	choice  *ChildModel
	notice  string
	open    bool
}

func (a *App) SetChildModelCatalog(f func() provider.Catalog) { a.child.catalog = f }

func (a *App) ChildModelChoice() (ChildModel, bool) {
	if a.child.choice == nil {
		return ChildModel{}, false
	}
	return *a.child.choice, true
}

func recognizeChildModel(text string, cat provider.Catalog) (ChildModel, bool) {
	tokens := strings.Fields(text)
	var m ChildModel
	for i, t := range tokens {
		t = strings.TrimRight(strings.TrimLeft(t, "`'\"([{<"), "`'\".,;:!?)]}>")
		tokens[i] = t
		name, id, _ := strings.Cut(t, "/")
		if entry, _ := cat.Entry(name); !slices.Contains(entry.Models, id) {
			continue
		}
		named := ChildModel{Provider: name, ID: id}
		if m != (ChildModel{}) && m != named {
			return ChildModel{}, false
		}
		m = named
	}
	if m == (ChildModel{}) {
		return ChildModel{}, false
	}
	efforts := append(cat.SupportedEffort(m.Provider, m.ID), provider.EffortNoReasoning)
	for _, t := range tokens {
		for _, effort := range efforts {
			if !strings.EqualFold(t, effort) {
				continue
			}
			if m.Effort != "" && m.Effort != effort {
				return ChildModel{}, false
			}
			m.Effort = effort
		}
	}
	if m.Effort == "" {
		return ChildModel{}, false
	}
	return m, true
}

func (a *App) childModelNamed(text string) (ChildModel, bool) {
	if a.child.catalog == nil || ParseSlashInput(text).Kind != KindNotASlashCommand {
		return ChildModel{}, false
	}
	return recognizeChildModel(text, a.child.catalog())
}

func (a *App) openChildModelConfirm(p outgoingPrompt, m ChildModel) {
	if a.anyOverlayOpen() {
		return
	}
	draft := a.input.snapshotDraft()
	text := "Run this turn's child agents on\n\n" + shareConfirmFact(m.Provider+"/"+m.ID) +
		"\n\nat effort " + shareConfirmFact(m.Effort) + "?"
	a.child.open = true
	a.showConfirmPage(childModelPage, text, "Use for child agents", func() {
		a.closeChildModelConfirm()
		if !reflect.DeepEqual(a.input.snapshotDraft(), draft) {
			return
		}
		a.sendPrompt(p, &m)
	}, a.closeChildModelConfirm)
}

func (a *App) closeChildModelConfirm() {
	a.child.open = false
	a.pages.RemovePage(childModelPage)
	a.app.SetFocus(a.input)
}

func (a *App) submitWithChildModel(p outgoingPrompt, m *ChildModel) bool {
	a.child.choice = m
	defer func() { a.child.choice = nil }()
	return a.submit(p.text, p.parts...)
}

func (a *App) SubmitLiteralChild(text string, child ChildModel, notice string) bool {
	return a.submitWithNotice(&child, notice, func() bool { return a.SubmitLiteral(text) })
}

func (a *App) submitWithNotice(child *ChildModel, notice string, submit func() bool) bool {
	a.child.choice, a.child.notice = child, notice
	defer func() { a.child.choice, a.child.notice = nil, "" }()
	held := len(a.queued)
	accepted := submit()
	if accepted && notice != "" && len(a.queued) <= held {
		a.Notice(notice)
	}
	return accepted
}

func (a *App) ConfirmChildModelForTest(use bool) bool {
	modal, ok := a.pages.GetPage(childModelPage).(*tview.Modal)
	if !ok {
		return false
	}
	button := childModelCancelButton
	if use {
		button = childModelUseButton
	}
	modal.SetFocus(button)
	a.app.SetFocus(modal)
	a.app.GetFocus().InputHandler()(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
	return true
}
