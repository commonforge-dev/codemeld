package tui

import (
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

type fakeSkillModels struct {
	rows       []SkillModelRow
	unreadable string
	set        [][2]string
	cleared    []string
}

func (f *fakeSkillModels) seam() SkillModelSettings {
	return SkillModelSettings{
		List: func() ([]SkillModelRow, string) { return slices.Clone(f.rows), f.unreadable },
		Set: func(skill, text string) string {
			f.set = append(f.set, [2]string{skill, text})
			for i := range f.rows {
				if f.rows[i].Skill == skill {
					f.rows[i].Model, f.rows[i].Stale = "saved-by-set", false
				}
			}
			return "set " + skill
		},
		Clear: func(skill string) string {
			f.cleared = append(f.cleared, skill)
			f.rows = slices.DeleteFunc(f.rows, func(r SkillModelRow) bool { return r.Skill == skill && !r.Installed })
			for i := range f.rows {
				if f.rows[i].Skill == skill {
					f.rows[i].Model, f.rows[i].Stale = "", false
				}
			}
			return "cleared " + skill
		},
	}
}

func everySkillModel() *fakeSkillModels {
	return &fakeSkillModels{rows: []SkillModelRow{
		{Skill: "absent", Model: "openai/gpt-6 at low"},
		{Skill: "review", Model: "openai/gpt-6 at xhigh", Installed: true},
		{Skill: "plan", Installed: true},
		{Skill: "ship", Model: "openai/gpt-5.5 at high", Stale: true, Installed: true},
	}}
}

func openSkillModelsPage(t *testing.T, a *App, f *fakeSkillModels) *skillModelsPage {
	t.Helper()
	a.openSettingsPicker(nil, SettingsDeps{tab: permTabIndexSettings}, SessionSettings{
		IgnoredProjects: twoIgnoredProjects().seam(),
		SkillModels:     f.seam(),
	})
	pressEnterOnRow(t, a, 6)
	page := a.settingsPicker.skillModels
	if !a.pages.HasPage(settingsSkillModelsPage) || page == nil || a.app.GetFocus() != page.list {
		t.Fatal("Enter on the skill child agent models row did not open and focus the page")
	}
	return page
}

func assertSkillModelRows(t *testing.T, page *skillModelsPage, want ...string) {
	t.Helper()
	got := listItems(page.list, func(i int) string { s, _ := page.list.GetItemText(i); return s })
	if !slices.Equal(got, want) {
		t.Fatalf("page rows = %q, want %q", got, want)
	}
}

func TestSkillModels_SettingsRowCountsSettings(t *testing.T) {
	for _, tc := range []struct {
		name string
		seam SkillModelSettings
		want []string
	}{
		{name: "two set", want: defaultSettingsRows(retentionDefaultRow, "Skill child agent models     2 set ›"), seam: (&fakeSkillModels{rows: []SkillModelRow{
			{Skill: "plan", Installed: true},
			{Skill: "review", Model: "openai/gpt-6 at xhigh", Installed: true},
			{Skill: "ship", Model: "openai/gpt-6 at low", Installed: true},
		}}).seam()},
		{name: "none", want: defaultSettingsRows(retentionDefaultRow, "Skill child agent models     none ›"), seam: (&fakeSkillModels{rows: []SkillModelRow{{Skill: "plan", Installed: true}}}).seam()},
		{name: "unreadable", want: defaultSettingsRows(retentionDefaultRow, "Skill child agent models     unreadable ›"), seam: (&fakeSkillModels{unreadable: "bad yaml"}).seam()},
		{name: "no seam", want: defaultSettingsRows()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			a.openSettingsPicker(nil, SettingsDeps{tab: permTabIndexSettings}, SessionSettings{SkillModels: tc.seam})
			assertRows(t, a, permTabIndexSettings, tc.want)
			if tc.seam.List == nil {
				return
			}
			a.settingsPicker.list.SetCurrentItem(5)
			if got, want := a.settingsPicker.help.GetText(false), "Model and effort for a skill's child agents when you type its command"; got != want {
				t.Errorf("help on the row = %q, want %q", got, want)
			}
		})
	}
}

func TestSkillModels_PageListsInstalledSkillsThenOtherSettings(t *testing.T) {
	a := New(nil)
	page := openSkillModelsPage(t, a, everySkillModel())
	assertSkillModelRows(t, page,
		"plan   main model",
		"review   openai/gpt-6 at xhigh",
		"ship   openai/gpt-5.5 at high (skill changed; not applied)",
		"absent   openai/gpt-6 at low (skill not installed)",
	)
}

func TestSkillModels_PlaceholderRowsBackNoSkill(t *testing.T) {
	for _, tc := range []struct {
		name string
		fake *fakeSkillModels
		want string
	}{
		{name: "empty", fake: &fakeSkillModels{}, want: "(no global skills)"},
		{name: "unreadable", fake: &fakeSkillModels{unreadable: "/h/settings.yaml cannot be read:\nbad", rows: everySkillModel().rows}, want: "/h/settings.yaml cannot be read: bad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			assertSkillModelRows(t, openSkillModelsPage(t, a, tc.fake), tc.want)
			pageRune(a, 'e')
			pageRune(a, 'r')
			if a.pages.HasPage(settingsDeletePage) {
				t.Fatal("a key on the placeholder row opened a dialog")
			}
		})
	}
}

func TestSkillModels_EditorSetsTheTypedModel(t *testing.T) {
	for _, tc := range []struct {
		name    string
		key     *tcell.EventKey
		row     int
		skill   string
		prefill string
		rows    []string
	}{
		{name: "enter on an unset skill", key: tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), row: 0, skill: "plan", rows: []string{
			"plan   saved-by-set",
			"review   openai/gpt-6 at xhigh",
			"ship   openai/gpt-5.5 at high (skill changed; not applied)",
			"absent   openai/gpt-6 at low (skill not installed)",
		}},
		{name: "e on a set skill", key: tcell.NewEventKey(tcell.KeyRune, 'e', tcell.ModNone), row: 1, skill: "review", prefill: "openai/gpt-6 xhigh", rows: []string{
			"plan   main model",
			"review   saved-by-set",
			"ship   openai/gpt-5.5 at high (skill changed; not applied)",
			"absent   openai/gpt-6 at low (skill not installed)",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := everySkillModel()
			a := New(nil)
			page := openSkillModelsPage(t, a, f)
			page.list.SetCurrentItem(tc.row)
			sendFocusedKey(a, tc.key)
			field, ok := a.app.GetFocus().(*tview.InputField)
			if !ok {
				t.Fatal("the key opened no model field")
			}
			if got := field.GetText(); got != tc.prefill {
				t.Fatalf("prefilled text = %q, want %q", got, tc.prefill)
			}
			_, screen := drawSettings(t, a, ' ')
			for _, want := range []string{" child agent model for " + tc.skill + " ", "provider/id effort"} {
				if !strings.Contains(strings.Join(screen, "\n"), want) {
					t.Errorf("the dialog does not show %q:\n%s", want, strings.Join(screen, "\n"))
				}
			}
			field.SetText("")
			for _, r := range "openai/gpt-6 xhigh" {
				pageRune(a, r)
			}
			sendFocusedKey(a, tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
			if want := [][2]string{{tc.skill, "openai/gpt-6 xhigh"}}; !slices.Equal(f.set, want) {
				t.Fatalf("Set calls = %q, want %q", f.set, want)
			}
			if got, want := a.NoticeText(), "set "+tc.skill; got != want {
				t.Errorf("notice = %q, want %q", got, want)
			}
			assertSkillModelRows(t, page, tc.rows...)
			if a.pages.HasPage(settingsDeletePage) || a.app.GetFocus() != page.list || page.list.GetCurrentItem() != tc.row {
				t.Fatal("after Enter the dialog is open or the page list is not focused on the edited row")
			}
		})
	}
}

func TestSkillModels_UninstalledSkillHasNoEditor(t *testing.T) {
	a := New(nil)
	page := openSkillModelsPage(t, a, everySkillModel())
	page.list.SetCurrentItem(3)
	sendFocusedKey(a, tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	if a.pages.HasPage(settingsDeletePage) {
		t.Fatal("Enter on a skill that is not installed opened the model field")
	}
}

func TestSkillModels_CancelledEditorReturnsToThePage(t *testing.T) {
	f := everySkillModel()
	a := New(nil)
	page := openSkillModelsPage(t, a, f)
	sendFocusedKey(a, tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	if !a.pages.HasPage(settingsDeletePage) {
		t.Fatal("Enter opened no model field")
	}
	a.HandleEsc()
	if a.pages.HasPage(settingsDeletePage) || !a.pages.HasPage(settingsSkillModelsPage) || a.app.GetFocus() != page.list || len(f.set) != 0 {
		t.Fatal("Esc from the model field did not return to the page list unchanged")
	}
}

func TestSkillModels_ClearAsksFirst(t *testing.T) {
	for _, tc := range []struct {
		name    string
		confirm bool
		cleared []string
		rows    []string
	}{
		{name: "confirm", confirm: true, cleared: []string{"ship"}, rows: []string{
			"plan   main model",
			"review   openai/gpt-6 at xhigh",
			"ship   main model",
			"absent   openai/gpt-6 at low (skill not installed)",
		}},
		{name: "cancel", rows: []string{
			"plan   main model",
			"review   openai/gpt-6 at xhigh",
			"ship   openai/gpt-5.5 at high (skill changed; not applied)",
			"absent   openai/gpt-6 at low (skill not installed)",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := everySkillModel()
			a := New(nil)
			page := openSkillModelsPage(t, a, f)
			page.list.SetCurrentItem(2)
			pageRune(a, 'r')
			modal, ok := a.pages.GetPage(settingsDeletePage).(*tview.Modal)
			if !ok || len(f.cleared) != 0 {
				t.Fatalf("r opened a confirmation = %v, Clear calls = %q; want a confirmation before any call", ok, f.cleared)
			}
			text := withoutSpaces(modalScreenText(t, modal))
			for _, want := range []string{"Clear this skill's child agent model?", "ship   openai/gpt-5.5 at high (skill changed; not applied)", "It is removed from your global settings file."} {
				if !strings.Contains(text, withoutSpaces(want)) {
					t.Errorf("confirmation does not show %q: %s", want, text)
				}
			}
			if tc.confirm {
				keyModal(a, modal, tcell.KeyEnter)
				if got := a.NoticeText(); got != "cleared ship" {
					t.Errorf("notice = %q, want the clear result", got)
				}
			} else {
				keyModal(a, modal, tcell.KeyTab, tcell.KeyEnter)
			}
			if !slices.Equal(f.cleared, tc.cleared) {
				t.Fatalf("Clear calls = %q, want %q", f.cleared, tc.cleared)
			}
			assertSkillModelRows(t, page, tc.rows...)
			if a.pages.HasPage(settingsDeletePage) || a.app.GetFocus() != page.list || page.list.GetCurrentItem() != 2 {
				t.Fatal("after the answer the confirmation is open or the page list is not focused on the row")
			}
		})
	}
}

func TestSkillModels_ClearOnAnUnsetRowOpensNothing(t *testing.T) {
	a := New(nil)
	openSkillModelsPage(t, a, everySkillModel())
	pageRune(a, 'r')
	if a.pages.HasPage(settingsDeletePage) {
		t.Fatal("r on an unset skill opened a confirmation")
	}
}

func TestSkillModels_EscGoesBackOneLevelAtATime(t *testing.T) {
	a := New(nil)
	openSkillModelsPage(t, a, everySkillModel())
	pp := a.settingsPicker
	a.HandleEsc()
	if a.pages.HasPage(settingsSkillModelsPage) || pp.skillModels != nil {
		t.Fatal("Esc left the page open")
	}
	if !a.settingsPickerOpen || pp.activeTab != permTabIndexSettings || pp.list.GetCurrentItem() != 6 || a.app.GetFocus() != pp.list {
		t.Fatalf("after Esc: open=%v tab=%d cursor=%d, want the settings tab with the cursor on the row", a.settingsPickerOpen, pp.activeTab, pp.list.GetCurrentItem())
	}
	a.HandleEsc()
	if a.settingsPickerOpen || a.pages.HasPage(settingsPickerPage) {
		t.Fatal("a second Esc did not close /settings")
	}
}

func TestSkillModels_ClosingSettingsRemovesThePage(t *testing.T) {
	a := New(nil)
	openSkillModelsPage(t, a, everySkillModel())
	a.dismissSettingsPicker()
	if a.pages.HasPage(settingsSkillModelsPage) {
		t.Fatal("closing /settings left the page mounted")
	}
}
