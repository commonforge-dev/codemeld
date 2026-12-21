package tui

import (
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

type fakeIgnoredProjects struct {
	rows       []IgnoredProjectRow
	unreadable string
	removed    []string
}

func (f *fakeIgnoredProjects) seam() IgnoredProjectSettings {
	return IgnoredProjectSettings{
		List: func() ([]IgnoredProjectRow, string) { return slices.Clone(f.rows), f.unreadable },
		Remove: func(root string) string {
			f.removed = append(f.removed, root)
			f.rows = slices.DeleteFunc(f.rows, func(r IgnoredProjectRow) bool { return r.Root == root })
			return "removed " + root
		},
	}
}

func twoIgnoredProjects() *fakeIgnoredProjects {
	return &fakeIgnoredProjects{rows: []IgnoredProjectRow{{Root: "/src/here", Current: true}, {Root: "/src/other"}}}
}

func openIgnoredSettings(a *App, f *fakeIgnoredProjects) {
	a.openSettingsPicker(nil, SettingsDeps{tab: permTabIndexSettings}, SessionSettings{IgnoredProjects: f.seam()})
}

func openIgnoredPage(t *testing.T, a *App, f *fakeIgnoredProjects) *ignoredProjectsPage {
	t.Helper()
	openIgnoredSettings(a, f)
	pressEnterOnRow(t, a, 1)
	page := a.settingsPicker.ignored
	if !a.pages.HasPage(settingsIgnoredProjectsPage) || page == nil {
		t.Fatal("Enter on the ignored projects row opened no page")
	}
	if a.app.GetFocus() != page.list {
		t.Fatal("the ignored projects list is not focused")
	}
	return page
}

func ignoredPageRows(page *ignoredProjectsPage) []string {
	return listItems(page.list, func(i int) string { s, _ := page.list.GetItemText(i); return s })
}

func TestIgnoredProjects_SettingsRowCountsAndOpensThePage(t *testing.T) {
	for _, tc := range []struct {
		name string
		fake *fakeIgnoredProjects
		want string
	}{
		{name: "two", fake: twoIgnoredProjects(), want: "ignored projects   2 ignored ›"},
		{name: "unreadable", fake: &fakeIgnoredProjects{unreadable: "bad yaml"}, want: "ignored projects   unreadable ›"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			openIgnoredSettings(a, tc.fake)
			assertRows(t, a, permTabIndexSettings, []string{"session retention (days)   default", tc.want})
			a.settingsPicker.list.SetCurrentItem(1)
			if got, want := a.settingsPicker.help.GetText(false), "Projects you chose not to be asked about; Enter lists them"; got != want {
				t.Errorf("help on the row = %q, want %q", got, want)
			}
			pressEnterOnRow(t, a, 1)
			if !a.pages.HasPage(settingsIgnoredProjectsPage) || a.settingsPicker.ignored == nil {
				t.Fatal("Enter on the row opened no page")
			}
		})
	}
}

func TestIgnoredProjects_RowAbsentWithoutTheSeam(t *testing.T) {
	a := New(nil)
	a.openSettingsPicker(nil, SettingsDeps{tab: permTabIndexSettings}, SessionSettings{})
	assertRows(t, a, permTabIndexSettings, []string{"session retention (days)   default"})
}

func TestIgnoredProjects_RowFollowsTheConcurrencyRow(t *testing.T) {
	a := New(nil)
	a.openSettingsPicker(nil, SettingsDeps{tab: permTabIndexSettings}, SessionSettings{
		AgentMaxConcurrency: func() (int, string) { return 4, "default" },
		IgnoredProjects:     twoIgnoredProjects().seam(),
	})
	assertRows(t, a, permTabIndexSettings, []string{
		"session retention (days)   default",
		"agent max concurrency   4 (default)",
		"ignored projects   2 ignored ›",
	})
	pressEnterOnRow(t, a, 2)
	if a.settingsPicker.ignored == nil {
		t.Fatal("Enter on the last row did not open the ignored projects page")
	}
}

func TestIgnoredProjects_PageMarksTheCurrentProject(t *testing.T) {
	a := New(nil)
	page := openIgnoredPage(t, a, twoIgnoredProjects())
	want := []string{"  /src/here — this project", "  /src/other"}
	if got := ignoredPageRows(page); !slices.Equal(got, want) {
		t.Fatalf("page rows = %q, want %q", got, want)
	}
	_, screen := drawSettings(t, a, ' ')
	text := strings.Join(screen, "\n")
	for _, line := range append([]string{" ignored projects ", "remove r   esc back"}, want...) {
		if !strings.Contains(text, line) {
			t.Errorf("page does not show %q:\n%s", line, text)
		}
	}
	info := "codemeld does not ask to approve these projects; remove one to be asked at its next launch"
	if !strings.Contains(withoutSpaces(text), withoutSpaces(info)) {
		t.Errorf("page does not show the info line:\n%s", text)
	}
	if strings.Contains(text, "session retention") {
		t.Errorf("settings tab rows show through the page:\n%s", text)
	}
}

func TestIgnoredProjects_PlaceholderRowsBackNoEntry(t *testing.T) {
	for _, tc := range []struct {
		name string
		fake *fakeIgnoredProjects
		want string
	}{
		{name: "empty", fake: &fakeIgnoredProjects{}, want: "(no ignored projects)"},
		{name: "unreadable", fake: &fakeIgnoredProjects{unreadable: "/h/ignored-projects.yaml\nbad", rows: []IgnoredProjectRow{{Root: "/p"}}}, want: "  list unreadable: /h/ignored-projects.yaml bad; every project is asked about"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			page := openIgnoredPage(t, a, tc.fake)
			if got := ignoredPageRows(page); !slices.Equal(got, []string{tc.want}) {
				t.Fatalf("page rows = %q, want [%q]", got, tc.want)
			}
			pageRune(a, 'r')
			if a.pages.HasPage(settingsDeletePage) || len(tc.fake.removed) != 0 {
				t.Fatalf("r on the %s row opened a confirm or removed %q", tc.name, tc.fake.removed)
			}
		})
	}
}

func TestIgnoredProjects_RemoveAsksThenRemovesTheRow(t *testing.T) {
	f := twoIgnoredProjects()
	a := New(nil)
	page := openIgnoredPage(t, a, f)
	page.list.SetCurrentItem(1)
	pageRune(a, 'r')
	modal, ok := a.pages.GetPage(settingsDeletePage).(*tview.Modal)
	if !ok {
		t.Fatal("r on a project row opened no confirmation")
	}
	if len(f.removed) != 0 {
		t.Fatalf("Remove ran before the confirm: %q", f.removed)
	}
	_, rows := drawSettings(t, a, ' ')
	text := withoutSpaces(strings.Join(rows, ""))
	for _, want := range []string{"Stop ignoring this project?", "/src/other", "codemeld asks whether to approve it at its next launch."} {
		if !strings.Contains(text, withoutSpaces(want)) {
			t.Errorf("confirmation does not show %q: %s", want, text)
		}
	}
	keyModal(a, modal, tcell.KeyEnter)
	if !slices.Equal(f.removed, []string{"/src/other"}) {
		t.Fatalf("Remove received %q, want [/src/other]", f.removed)
	}
	if got := a.NoticeText(); got != "removed /src/other" {
		t.Errorf("notice = %q, want the remove result", got)
	}
	if got := ignoredPageRows(page); !slices.Equal(got, []string{"  /src/here — this project"}) {
		t.Fatalf("page rows after remove = %q", got)
	}
	if page.list.GetCurrentItem() != 0 || a.app.GetFocus() != page.list || a.pages.HasPage(settingsDeletePage) {
		t.Fatal("after remove the confirm is open or the page list is not focused on the remaining row")
	}
}

func TestIgnoredProjects_EscGoesBackOneLevelAtATime(t *testing.T) {
	f := twoIgnoredProjects()
	a := New(nil)
	page := openIgnoredPage(t, a, f)
	pp := a.settingsPicker

	pageRune(a, 'r')
	if !a.pages.HasPage(settingsDeletePage) {
		t.Fatal("r opened no remove confirm")
	}
	a.HandleEsc()
	if a.pages.HasPage(settingsDeletePage) || !a.pages.HasPage(settingsIgnoredProjectsPage) || a.app.GetFocus() != page.list || len(f.removed) != 0 {
		t.Fatal("Esc from the remove confirm did not return to the page list unchanged")
	}

	a.HandleEsc()
	if a.pages.HasPage(settingsIgnoredProjectsPage) || pp.ignored != nil {
		t.Fatal("Esc from the page left it open")
	}
	if !a.settingsPickerOpen || pp.activeTab != permTabIndexSettings || pp.list.GetCurrentItem() != 1 || a.app.GetFocus() != pp.list {
		t.Fatalf("after Esc from the page: open=%v tab=%d cursor=%d, want the settings tab with the cursor on the row", a.settingsPickerOpen, pp.activeTab, pp.list.GetCurrentItem())
	}

	a.HandleEsc()
	if a.settingsPickerOpen || a.pages.HasPage(settingsPickerPage) {
		t.Fatal("a second Esc did not close /settings")
	}
}

func TestIgnoredProjects_PageKeepsTheSettingsTab(t *testing.T) {
	a := New(nil)
	openIgnoredPage(t, a, twoIgnoredProjects())
	for _, key := range []tcell.Key{tcell.KeyTab, tcell.KeyLeft, tcell.KeyRight} {
		sendFocusedKey(a, tcell.NewEventKey(key, 0, tcell.ModNone))
		if a.settingsPicker.activeTab != permTabIndexSettings || !a.pages.HasPage(settingsIgnoredProjectsPage) {
			t.Fatalf("%s on the page switched the tab or closed the page", tcell.KeyNames[key])
		}
	}
}

func TestIgnoredProjects_DismissRemovesThePage(t *testing.T) {
	a := New(nil)
	openIgnoredPage(t, a, twoIgnoredProjects())
	a.dismissSettingsPicker()
	if a.pages.HasPage(settingsIgnoredProjectsPage) {
		t.Fatal("closing /settings left the ignored projects page mounted")
	}
}
