package tui

import (
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"

	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/sessions"
)

const childModelPrompt = "launch subagents using model openai/gpt-6 at effort xhigh"

func childModelEntry(id string, efforts ...string) provider.DiscoveredConfiguredModel {
	return provider.DiscoveredConfiguredModel{ID: id, Capabilities: map[string]any{
		"supportsReasoningEffort": true,
		"reasoningEffortOptions":  efforts,
	}}
}

func childModelCatalog(openai ...provider.DiscoveredConfiguredModel) provider.Catalog {
	return provider.BuildCatalog(
		map[string]provider.ProviderEntry{"openai": {}, "openrouter": {}}, nil,
		map[string][]provider.DiscoveredConfiguredModel{
			"openai":     openai,
			"openrouter": {childModelEntry("anthropic/claude-x", "medium")},
		})
}

func standardChildModelCatalog() provider.Catalog {
	return childModelCatalog(childModelEntry("gpt-5.5", "low", "medium", "high"), childModelEntry("gpt-6", "high", "xhigh"))
}

func TestRecognizeChildModel(t *testing.T) {
	standard := standardChildModelCatalog()
	upper := childModelCatalog(childModelEntry("gpt-6", "HIGH"))
	ambiguous := childModelCatalog(childModelEntry("gpt-6", "HIGH", "high"))
	none := ChildModel{}
	for _, tc := range []struct {
		name string
		cat  provider.Catalog
		text string
		want ChildModel
	}{
		{"model id holding a slash", standard, "launch subagents using model openrouter/anthropic/claude-x at effort medium", ChildModel{"openrouter", "anthropic/claude-x", "medium"}},
		{"trailing punctuation", standard, "use openai/gpt-6, effort xhigh.", ChildModel{"openai", "gpt-6", "xhigh"}},
		{"backquotes and effort case", standard, "`openai/gpt-6` at High", ChildModel{"openai", "gpt-6", "high"}},
		{"repeated effort", standard, "openai/gpt-6 xhigh, really xhigh", ChildModel{"openai", "gpt-6", "xhigh"}},
		{"no-reasoning", standard, "openai/gpt-6 at no-reasoning", ChildModel{"openai", "gpt-6", "no-reasoning"}},
		{"advertised spelling", upper, "openai/gpt-6 at High", ChildModel{"openai", "gpt-6", "HIGH"}},
		{"no effort", standard, "use openai/gpt-6", none},
		{"no model", standard, "effort high", none},
		{"no model, no-reasoning", standard, "answer at no-reasoning", none},
		{"unknown provider", standard, "foo/gpt-6 high", none},
		{"unknown id", standard, "openai/gpt-9 high", none},
		{"unknown provider, no-reasoning", standard, "foo/gpt-6 at no-reasoning", none},
		{"unknown id, no-reasoning", standard, "openai/gpt-9 at no-reasoning", none},
		{"effort of another model", standard, "openai/gpt-6 at effort low", none},
		{"two models", standard, "openai/gpt-6 or openai/gpt-5.5 at high", none},
		{"two efforts", standard, "openai/gpt-6 high or xhigh", none},
		{"no provider", standard, "gpt-6 at effort high", none},
		{"provider case", standard, "OpenAI/gpt-6 high", none},
		{"ambiguous effort", ambiguous, "openai/gpt-6 at high", none},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := recognizeChildModel(tc.text, tc.cat)
			if got != tc.want || ok != (tc.want != none) {
				t.Errorf("recognizeChildModel(%q) = %+v, %v; want %+v", tc.text, got, ok, tc.want)
			}
		})
	}
}

type childModelCall struct {
	text   string
	parts  int
	choice ChildModel
	chosen bool
}

type childModelFixture struct {
	a      *App
	accept bool
	calls  []childModelCall
}

func newChildModelFixture() *childModelFixture {
	f := &childModelFixture{a: New(nil), accept: true}
	f.a.SetSubmit(func(text string, parts ...sessions.ContentPart) bool {
		choice, chosen := f.a.ChildModelChoice()
		f.calls = append(f.calls, childModelCall{text, len(parts), choice, chosen})
		return f.accept
	})
	f.a.SetChildModelCatalog(standardChildModelCatalog)
	return f
}

func (f *childModelFixture) wantOpen(t *testing.T) {
	t.Helper()
	if !f.a.child.open || !f.a.pages.HasPage("child-model-confirm") {
		t.Fatal("the child model confirmation is not open")
	}
	if len(f.calls) != 0 {
		t.Fatalf("submit calls before the confirmation is answered = %+v, want none", f.calls)
	}
}

func (f *childModelFixture) wantClosed(t *testing.T) {
	t.Helper()
	if f.a.child.open || f.a.anyOverlayOpen() || f.a.pages.HasPage("child-model-confirm") {
		t.Error("the child model confirmation is still open")
	}
	if f.a.app.GetFocus() != f.a.input {
		t.Error("focus did not return to the input")
	}
	if choice, ok := f.a.ChildModelChoice(); ok {
		t.Errorf("ChildModelChoice() = %+v after the answer, want none", choice)
	}
}

func (f *childModelFixture) wantCalls(t *testing.T, want ...childModelCall) {
	t.Helper()
	if !reflect.DeepEqual(f.calls, want) {
		t.Errorf("submit calls = %+v, want %+v", f.calls, want)
	}
}

func (f *childModelFixture) wantHistory(t *testing.T, want ...string) {
	t.Helper()
	if !equalStrings(f.a.history.entries, want) {
		t.Errorf("history = %q, want %q", f.a.history.entries, want)
	}
}

func (f *childModelFixture) confirm(t *testing.T, use bool) {
	t.Helper()
	if !f.a.ConfirmChildModelForTest(use) {
		t.Fatal("ConfirmChildModelForTest found no open confirmation")
	}
}

func (f *childModelFixture) pressEsc(*testing.T) {
	f.a.handleGlobalKey(tcell.NewEventKey(tcell.KeyEscape, 0, tcell.ModNone))
}

func TestChildModelConfirm_UseSendsOnceWithTheChoice(t *testing.T) {
	f := newChildModelFixture()
	if f.a.SubmitInput(childModelPrompt) {
		t.Error("SubmitInput reported an accepted submit before the confirmation")
	}
	f.wantOpen(t)
	f.wantHistory(t)
	shown := screenText(drawPrimitive(t, f.a.pages.GetPage("child-model-confirm"), 100, 30))
	for _, want := range []string{"Run this turn's child agents on", "openai/gpt-6", "at effort xhigh?", "Use for child agents", "Cancel"} {
		if !strings.Contains(shown, want) {
			t.Errorf("confirmation does not show %q", want)
		}
	}

	f.confirm(t, true)

	f.wantCalls(t, childModelCall{childModelPrompt, 0, ChildModel{"openai", "gpt-6", "xhigh"}, true})
	f.wantClosed(t)
	f.wantHistory(t, childModelPrompt)
	if got := f.a.input.GetText(); got != "" {
		t.Errorf("input = %q, want empty", got)
	}
	if f.a.ConfirmChildModelForTest(true) {
		t.Error("ConfirmChildModelForTest answered a closed confirmation")
	}
}

func TestChildModelConfirm_CancelKeepsTheDraft(t *testing.T) {
	for name, cancel := range map[string]func(*childModelFixture, *testing.T){
		"button": func(f *childModelFixture, t *testing.T) { f.confirm(t, false) },
		"esc":    (*childModelFixture).pressEsc,
	} {
		t.Run(name+"/text", func(t *testing.T) {
			f := newChildModelFixture()
			f.a.SubmitInput(childModelPrompt)
			f.wantOpen(t)
			cancel(f, t)
			f.wantCalls(t)
			f.wantClosed(t)
			f.wantHistory(t)
			if got := f.a.input.GetText(); got != childModelPrompt {
				t.Errorf("input = %q, want the prompt kept", got)
			}
		})
		t.Run(name+"/file reference and image", func(t *testing.T) {
			f := newChildModelFixture()
			f.fillRichDraft()
			f.a.SubmitCurrent()
			f.wantOpen(t)
			cancel(f, t)
			f.wantCalls(t)
			f.wantClosed(t)
			f.wantHistory(t)
			text := f.a.input.GetText()
			if want := childModelPrompt + " @main.go [shot.png]"; text != want {
				t.Errorf("input = %q, want %q", text, want)
			}
			if refs := f.a.input.liveFileRefs(text); len(refs) != 1 || refs[0].placeholder != "@main.go" {
				t.Errorf("live file references = %+v, want @main.go", refs)
			}
			if atts := f.a.input.imageAttachments(); len(atts) != 1 || atts[0].name != "shot.png" {
				t.Errorf("live images = %+v, want shot.png", atts)
			}
		})
	}
}

func (f *childModelFixture) fillRichDraft() {
	in := f.a.input
	in.SetText(childModelPrompt + " ")
	in.addFileRef(len(in.GetText()), len(in.GetText()), "@main.go")
	in.Replace(len(in.GetText()), len(in.GetText()), " ")
	in.Select(len(in.GetText()), len(in.GetText()))
	in.addAttachment(testImageAttachment("shot.png", 12), "shot.png")
}

func TestChildModelConfirm_UseSendsFileReferenceAndImage(t *testing.T) {
	f := newChildModelFixture()
	f.fillRichDraft()
	f.a.SubmitCurrent()
	f.wantOpen(t)

	f.confirm(t, true)

	f.wantCalls(t, childModelCall{childModelPrompt + " main.go", 1, ChildModel{"openai", "gpt-6", "xhigh"}, true})
	f.wantHistory(t, childModelPrompt+" @main.go")
	f.a.input.recall(childModelPrompt + " @main.go")
	if refs := f.a.input.fileRefs; len(refs) != 1 || refs[0].placeholder != "@main.go" {
		t.Errorf("recalled file references = %+v, want @main.go", refs)
	}
}

func TestChildModelConfirm_UseReportsRejectedImages(t *testing.T) {
	f := newChildModelFixture()
	root := t.TempDir()
	f.a.statusLineState = &statusStateFake{projectRoot: root}
	f.a.SetHome(t.TempDir())
	writeFile(t, filepath.Join(root, "shot.png"), pngMagic+"data")
	blockImages(f.a, root, "shot.png")
	f.a.SubmitInput(childModelPrompt + " on shot.png")
	f.wantOpen(t)

	f.confirm(t, true)

	f.wantCalls(t, childModelCall{childModelPrompt + " on shot.png", 0, ChildModel{"openai", "gpt-6", "xhigh"}, true})
	if got := f.a.NoticeText(); got != "cannot attach shot.png: path is blocked" {
		t.Errorf("notice = %q, want the rejected image reported", got)
	}
}

func TestChildModelConfirm_ClearedDraftIsNotSent(t *testing.T) {
	f := newChildModelFixture()
	f.a.SubmitInput(childModelPrompt)
	f.wantOpen(t)
	f.a.handleGlobalKey(tcell.NewEventKey(tcell.KeyCtrlC, 0, tcell.ModNone))
	if got := f.a.input.GetText(); got != "" {
		t.Fatalf("input after Ctrl-C = %q, want empty", got)
	}

	f.confirm(t, true)

	f.wantCalls(t)
	f.wantClosed(t)
	f.wantHistory(t)
	if got := f.a.input.GetText(); got != "" {
		t.Errorf("input = %q, want it left empty", got)
	}
}

func TestChildModelConfirm_SecondEnterDoesNotReplaceIt(t *testing.T) {
	f := newChildModelFixture()
	f.a.SubmitInput(childModelPrompt)
	f.wantOpen(t)
	f.a.SubmitInput("use openai/gpt-5.5 at low")
	f.wantOpen(t)

	f.confirm(t, true)

	f.wantCalls(t)
	f.wantClosed(t)
	if got := f.a.input.GetText(); got != "use openai/gpt-5.5 at low" {
		t.Errorf("input = %q, want the edited draft kept", got)
	}
}

func TestChildModelConfirm_RejectedSubmitKeepsTheText(t *testing.T) {
	f := newChildModelFixture()
	f.accept = false
	f.a.SubmitInput(childModelPrompt)
	f.wantOpen(t)

	f.confirm(t, true)

	f.wantCalls(t, childModelCall{childModelPrompt, 0, ChildModel{"openai", "gpt-6", "xhigh"}, true})
	f.wantClosed(t)
	if got := f.a.input.GetText(); got != childModelPrompt {
		t.Errorf("input = %q, want the rejected prompt kept", got)
	}
}

func TestChildModelConfirm_NotShown(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		catalog    func() provider.Catalog
	}{
		{"unrecognized text", "summarize this file", standardChildModelCatalog},
		{"slash command", "/skills openai/gpt-6 xhigh", standardChildModelCatalog},
		{"no catalog", childModelPrompt, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChildModelFixture()
			f.a.SetChildModelCatalog(tc.catalog)
			if !f.a.SubmitInput(tc.text) {
				t.Error("SubmitInput = false, want an immediate accepted submit")
			}
			f.wantCalls(t, childModelCall{text: tc.text})
			f.wantHistory(t, tc.text)
			if f.a.child.open || f.a.ConfirmChildModelForTest(true) {
				t.Error("a confirmation opened")
			}
		})
	}
}

func TestChildModelConfirm_PathLedPromptIsNotACommand(t *testing.T) {
	f := newChildModelFixture()
	f.a.SubmitInput("/srv/app.go review with openai/gpt-6 xhigh")
	f.wantOpen(t)
}

func TestChildModelConfirm_AcceptedFollowupStillAsks(t *testing.T) {
	f := newChildModelFixture()
	f.a.SuggestFollowup("run children", childModelPrompt)
	pressKey(f.a.input, tcell.KeyTab)
	if got := f.a.input.GetText(); got != childModelPrompt {
		t.Fatalf("input after Tab = %q, want the suggestion", got)
	}
	pressKey(f.a.input, tcell.KeyEnter)
	f.wantOpen(t)

	f.confirm(t, true)

	f.wantCalls(t, childModelCall{childModelPrompt, 0, ChildModel{"openai", "gpt-6", "xhigh"}, true})
}

func wantChildNotices(t *testing.T, a *App, shown uint64, text string) {
	t.Helper()
	if got := a.NoticeSeq(); got != shown || a.NoticeText() != text {
		t.Errorf("notices shown = %d, last %q; want %d, last %q", got, a.NoticeText(), shown, text)
	}
	if a.child.choice != nil || a.child.notice != "" {
		t.Errorf("child model state = %+v, %q after the call, want both cleared", a.child.choice, a.child.notice)
	}
}

func TestSubmitLiteralChild_SetsTheChoiceForTheCallOnly(t *testing.T) {
	for _, tc := range []struct {
		accept bool
		shown  uint64
		notice string
	}{
		{true, 1, "runs on gpt-6"},
		{false, 0, ""},
	} {
		t.Run(fmt.Sprintf("accept=%v", tc.accept), func(t *testing.T) {
			f := newChildModelFixture()
			f.accept = tc.accept
			f.a.SetLiteralPrompt(PromptEntrypoint(f.a.submit))
			f.a.SetSubmit(nil)

			if got := f.a.SubmitLiteralChild("skill body", ChildModel{"openai", "gpt-6", "xhigh"}, "runs on gpt-6"); got != tc.accept {
				t.Errorf("SubmitLiteralChild = %v, want %v", got, tc.accept)
			}

			f.wantCalls(t, childModelCall{"skill body", 0, ChildModel{"openai", "gpt-6", "xhigh"}, true})
			wantChildNotices(t, f.a, tc.shown, tc.notice)
		})
	}
}

func TestSubmitLiteralChild_HeldPromptKeepsTheChoiceUntilRelease(t *testing.T) {
	f := newChildModelFixture()
	entry := PromptEntrypoint(f.a.submit)
	f.a.SetLiteralPrompt(func(text string, parts ...sessions.ContentPart) bool {
		f.a.EnqueuePrompt(text, parts...)
		return true
	})
	if !f.a.SubmitLiteralChild("skill body", ChildModel{"openai", "gpt-6", "xhigh"}, "runs on gpt-6") {
		t.Fatal("held skill body rejected")
	}
	f.wantCalls(t)
	wantChildNotices(t, f.a, 0, "")

	f.a.SetLiteralPrompt(entry)
	f.a.SetSubmit(func(text string, _ ...sessions.ContentPart) bool {
		t.Errorf("held skill body %q went through the plain submit", text)
		return true
	})
	f.a.TurnEnded(turnOutcomeCompleted)

	f.wantCalls(t, childModelCall{"skill body", 0, ChildModel{"openai", "gpt-6", "xhigh"}, true})
	wantChildNotices(t, f.a, 1, "runs on gpt-6")
}
