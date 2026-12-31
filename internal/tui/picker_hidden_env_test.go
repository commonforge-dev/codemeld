package tui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func hiddenEnvFixture() []HiddenEnvRow {
	return []HiddenEnvRow{
		{Name: "PATH", Rule: "always passed"},
		{Name: "tokenizer_home"},
		{Name: "GH_HOST", Rule: "show: GH_HOST"},
		{Name: "GITHUB_TOKEN", Rule: "*TOKEN*", Hidden: true, LaunchHidden: true},
		{Name: "MYAPP_PW2", Rule: "hide: MYAPP_PW2", Hidden: true, LaunchHidden: true},
		{Name: "DB_URL", Rule: "credential in value", Hidden: true, LaunchHidden: true},
	}
}

func openHiddenEnvSettings(a *App, rows []HiddenEnvRow) {
	openHiddenEnvSeam(a, HiddenEnvSettings{Rows: func() []HiddenEnvRow { return rows }})
}

func openHiddenEnvSeam(a *App, seam HiddenEnvSettings) {
	a.openSettingsPicker(nil, SettingsDeps{tab: permTabIndexSettings}, SessionSettings{HiddenEnv: seam})
}

func openHiddenEnvPage(t *testing.T, a *App, rows []HiddenEnvRow) *hiddenEnvPage {
	t.Helper()
	return openHiddenEnvSeamPage(t, a, HiddenEnvSettings{Rows: func() []HiddenEnvRow { return rows }})
}

func openHiddenEnvSeamPage(t *testing.T, a *App, seam HiddenEnvSettings) *hiddenEnvPage {
	t.Helper()
	openHiddenEnvSeam(a, seam)
	pressEnterOnRow(t, a, 5)
	page := a.settingsPicker.hiddenEnv
	if !a.pages.HasPage(settingsHiddenEnvPage) || page == nil {
		t.Fatal("Enter on the hidden environment variables row opened no page")
	}
	if a.app.GetFocus() != page.list {
		t.Fatal("the hidden environment variables list is not focused")
	}
	return page
}

func hiddenEnvPageRows(page *hiddenEnvPage) []string {
	return listItems(page.list, func(i int) string { s, _ := page.list.GetItemText(i); return s })
}

func TestHiddenEnv_SettingsRowCountsHiddenAndOpensThePage(t *testing.T) {
	a := New(nil)
	openHiddenEnvSettings(a, []HiddenEnvRow{
		{Name: "A_TOKEN", Rule: "*TOKEN*", Hidden: true},
		{Name: "EDITOR"},
		{Name: "B_KEY", Rule: "*KEY*", Hidden: true},
	})
	assertRows(t, a, permTabIndexSettings, []string{
		"openrouter attribution         on",
		"openrouter data collection     allow",
		"openrouter sort                default",
		"openrouter models              0 configured ›",
		"session retention (days)       default",
		"hidden environment variables   2 hidden ›",
	})
	a.settingsPicker.list.SetCurrentItem(5)
	if got, want := a.settingsPicker.help.GetText(false), "Names codemeld hides from commands that run without asking; Enter lists them"; got != want {
		t.Errorf("help on the row = %q, want %q", got, want)
	}
	pressEnterOnRow(t, a, 5)
	if !a.pages.HasPage(settingsHiddenEnvPage) || a.settingsPicker.hiddenEnv == nil {
		t.Fatal("Enter on the row opened no page")
	}
}

func TestHiddenEnv_PageListsHiddenFirstWithTheirRules(t *testing.T) {
	a := New(nil)
	page := openHiddenEnvPage(t, a, hiddenEnvFixture())
	want := []string{
		"hidden  DB_URL  (credential in value)",
		"hidden  GITHUB_TOKEN  (*TOKEN*)",
		"hidden  MYAPP_PW2  (hide: MYAPP_PW2)",
		"shown   GH_HOST  (show: GH_HOST)",
		"shown   PATH  (always passed)",
		"shown   tokenizer_home",
	}
	if got := hiddenEnvPageRows(page); !slices.Equal(got, want) {
		t.Fatalf("page rows = %q, want %q", got, want)
	}
	_, screen := drawSettings(t, a, ' ')
	text := strings.Join(screen, "\n")
	for _, line := range append([]string{
		"hidden environment variables",
		"Values are never shown. Changes apply the next time codemeld starts.",
		"filter: ",
		"filter /   move ↑/↓   esc back",
	}, want...) {
		if !strings.Contains(text, line) {
			t.Errorf("page does not show %q:\n%s", line, text)
		}
	}
	if strings.Contains(text, "session retention") {
		t.Errorf("settings tab rows show through the page:\n%s", text)
	}
}

func TestHiddenEnv_PageShowsAPlaceholderWithNoRows(t *testing.T) {
	a := New(nil)
	page := openHiddenEnvPage(t, a, nil)
	if got := hiddenEnvPageRows(page); !slices.Equal(got, []string{"(no environment variables)"}) {
		t.Fatalf("page rows = %q, want the placeholder", got)
	}
}

func TestHiddenEnv_FilterNarrowsByNameIgnoringCase(t *testing.T) {
	a := New(nil)
	page := openHiddenEnvPage(t, a, hiddenEnvFixture())
	pageRune(a, '/')
	if a.app.GetFocus() != page.filter {
		t.Fatal("/ did not focus the filter")
	}
	for _, r := range "tok" {
		pageRune(a, r)
	}
	want := []string{"hidden  GITHUB_TOKEN  (*TOKEN*)", "shown   tokenizer_home"}
	if got := hiddenEnvPageRows(page); !slices.Equal(got, want) {
		t.Fatalf("rows after filtering tok = %q, want %q", got, want)
	}
	sendFocusedKey(a, tcell.NewEventKey(tcell.KeyDown, 0, tcell.ModNone))
	if got := page.list.GetCurrentItem(); got != 1 {
		t.Fatalf("Down in the filter left the cursor on %d, want 1", got)
	}
	sendFocusedKey(a, tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	if a.app.GetFocus() != page.list {
		t.Fatal("Enter in the filter did not return focus to the list")
	}
}

func TestHiddenEnv_HelpLineFollowsTheHighlightedRow(t *testing.T) {
	a := New(nil)
	page := openHiddenEnvPage(t, a, hiddenEnvFixture())
	want := []string{
		"hidden because the value holds a URL with a password",
		"hidden by the built-in pattern *TOKEN*",
		"hidden by your hide entry MYAPP_PW2",
		"shown by your show entry GH_HOST",
		"codemeld always passes this variable",
		"no rule hides this variable",
	}
	for i, w := range want {
		if i > 0 {
			sendFocusedKey(a, tcell.NewEventKey(tcell.KeyDown, 0, tcell.ModNone))
		}
		if got := page.help.GetText(false); got != w {
			t.Errorf("help on row %d = %q, want %q", i, got, w)
		}
	}
}

func TestHiddenEnv_EscGoesBackToTheRowThenClosesSettings(t *testing.T) {
	a := New(nil)
	openHiddenEnvPage(t, a, hiddenEnvFixture())
	pp := a.settingsPicker
	a.HandleEsc()
	if a.pages.HasPage(settingsHiddenEnvPage) || pp.hiddenEnv != nil {
		t.Fatal("Esc left the page open")
	}
	if !a.settingsPickerOpen || pp.activeTab != permTabIndexSettings || pp.list.GetCurrentItem() != 5 || a.app.GetFocus() != pp.list {
		t.Fatalf("after Esc: open=%v tab=%d cursor=%d, want the settings tab with the cursor on the row", a.settingsPickerOpen, pp.activeTab, pp.list.GetCurrentItem())
	}
	a.HandleEsc()
	if a.settingsPickerOpen || a.pages.HasPage(settingsPickerPage) {
		t.Fatal("a second Esc did not close /settings")
	}
}

func TestHiddenEnv_PageDownReachesTheLastOfManyRows(t *testing.T) {
	var rows []HiddenEnvRow
	for i := range 150 {
		rows = append(rows, HiddenEnvRow{Name: fmt.Sprintf("VAR_%03d", i)})
	}
	for _, fromFilter := range []bool{false, true} {
		t.Run(fmt.Sprintf("from filter %t", fromFilter), func(t *testing.T) {
			a := New(nil)
			page := openHiddenEnvPage(t, a, rows)
			if fromFilter {
				pageRune(a, '/')
			}
			for range 30 {
				drawSettings(t, a, ' ')
				sendFocusedKey(a, tcell.NewEventKey(tcell.KeyPgDn, 0, tcell.ModNone))
			}
			if got := page.list.GetCurrentItem(); got != 149 {
				t.Fatalf("cursor after PgDn = %d, want 149", got)
			}
			if _, screen := drawSettings(t, a, ' '); !strings.Contains(strings.Join(screen, "\n"), "shown   VAR_149") {
				t.Fatalf("the last row is not on screen:\n%s", strings.Join(screen, "\n"))
			}
		})
	}
}

type fakeHiddenEnv struct {
	rows    []HiddenEnvRow
	calls   []string
	notice  string
	failing bool
}

func (f *fakeHiddenEnv) seam() HiddenEnvSettings {
	edit := func(verb string, hidden bool) func(string) string {
		return func(name string) string {
			f.calls = append(f.calls, verb+" "+name)
			for i := range f.rows {
				if f.rows[i].Name == name && !f.failing {
					f.rows[i].Hidden = hidden
				}
			}
			if f.notice != "" {
				return f.notice
			}
			return name + " " + verb
		}
	}
	return HiddenEnvSettings{
		Rows:   func() []HiddenEnvRow { return slices.Clone(f.rows) },
		Hide:   edit("hide", true),
		Unhide: edit("unhide", false),
	}
}

func openFakeHiddenEnvPage(t *testing.T, a *App, rows []HiddenEnvRow) (*hiddenEnvPage, *fakeHiddenEnv) {
	t.Helper()
	fake := &fakeHiddenEnv{rows: rows}
	return openHiddenEnvSeamPage(t, a, fake.seam()), fake
}

func selectHiddenEnvRow(t *testing.T, page *hiddenEnvPage, name string) {
	t.Helper()
	i := slices.IndexFunc(page.shown, func(r HiddenEnvRow) bool { return r.Name == name })
	if i < 0 {
		t.Fatalf("no row %s on the page", name)
	}
	page.list.SetCurrentItem(i)
}

func TestHiddenEnv_KeysCallTheSeamWithoutConfirmation(t *testing.T) {
	for _, tc := range []struct {
		key        rune
		name, call string
		line       string
	}{
		{'u', "GITHUB_TOKEN", "unhide GITHUB_TOKEN", "shown   GITHUB_TOKEN  (*TOKEN*) (next launch)"},
		{'h', "tokenizer_home", "hide tokenizer_home", "hidden  tokenizer_home (next launch)"},
	} {
		t.Run(string(tc.key), func(t *testing.T) {
			a := New(nil)
			page, fake := openFakeHiddenEnvPage(t, a, hiddenEnvFixture())
			pages := a.pages.GetPageCount()
			selectHiddenEnvRow(t, page, tc.name)
			pageRune(a, tc.key)
			if !slices.Equal(fake.calls, []string{tc.call}) {
				t.Fatalf("seam calls = %q, want %q", fake.calls, tc.call)
			}
			if got, want := a.transcript.notice, tc.name+" "+tc.call[:strings.IndexByte(tc.call, ' ')]; got != want {
				t.Errorf("notice = %q, want %q", got, want)
			}
			if a.pages.GetPageCount() != pages || a.app.GetFocus() != page.list || a.settingsPicker.hiddenEnv != page {
				t.Fatal("the key mounted another page or moved focus off the list")
			}
			if got, _ := page.list.GetItemText(page.list.GetCurrentItem()); got != tc.line {
				t.Errorf("highlighted row after the key = %q, want %q", got, tc.line)
			}
		})
	}
}

func TestHiddenEnv_EditableFooterAndInfoLine(t *testing.T) {
	a := New(nil)
	openFakeHiddenEnvPage(t, a, hiddenEnvFixture())
	_, screen := drawSettings(t, a, ' ')
	text := strings.Join(screen, "\n")
	if !strings.Contains(text, "hide h   unhide u   filter /   move ↑/↓   esc back") {
		t.Errorf("footer does not show the keys:\n%s", text)
	}
	if warning := "Unhidden variables reach commands that run without asking, and their output can reach the model."; !strings.Contains(hiddenEnvWords(screen), warning) {
		t.Errorf("info line does not show %q:\n%s", warning, text)
	}
}

func hiddenEnvWords(lines []string) string {
	var words []string
	for _, line := range lines {
		words = append(words, strings.Fields(strings.Trim(line, "║ "))...)
	}
	return strings.Join(words, " ")
}

func hiddenEnvHelpArea(t *testing.T, a *App) string {
	t.Helper()
	_, screen := drawSettings(t, a, ' ')
	footer := slices.IndexFunc(screen, func(line string) bool { return strings.Contains(line, "esc back") })
	if footer < 3 {
		t.Fatalf("no footer under a 3-row help area:\n%s", strings.Join(screen, "\n"))
	}
	return squeeze(hiddenEnvWords(screen[footer-3 : footer]))
}

func squeeze(s string) string { return strings.Join(strings.Fields(s), "") }

func TestHiddenEnv_KeysOnRowsWithoutAnActionCallNothing(t *testing.T) {
	const (
		passed    = "codemeld always passes this variable"
		badName   = "the hidden_env setting holds only letters, digits and _, so this name cannot be added"
		showEntry = "shown by your show entry TOKENIZER_*; edit it in the global settings file to hide this name"
	)
	rows := append(hiddenEnvFixture(),
		HiddenEnvRow{Name: "A.B", Locked: badName},
		HiddenEnvRow{Name: "TOKENIZER_KEY", Rule: "show: TOKENIZER_*", Locked: showEntry},
	)
	rows[0].Locked = passed
	for _, tc := range []struct {
		name string
		key  rune
		help string
	}{
		{"PATH", 'h', passed},
		{"PATH", 'u', passed},
		{"A.B", 'h', badName},
		{"A.B", 'u', badName},
		{"TOKENIZER_KEY", 'h', showEntry},
		{"TOKENIZER_KEY", 'u', showEntry},
		{"GITHUB_TOKEN", 'h', "already hidden"},
		{"GH_HOST", 'u', "already shown"},
	} {
		t.Run(tc.name+" "+string(tc.key), func(t *testing.T) {
			a := New(nil)
			page, fake := openFakeHiddenEnvPage(t, a, slices.Clone(rows))
			selectHiddenEnvRow(t, page, tc.name)
			pageRune(a, tc.key)
			if len(fake.calls) != 0 {
				t.Fatalf("seam calls = %q, want none", fake.calls)
			}
			if got := hiddenEnvHelpArea(t, a); got != squeeze(tc.help) {
				t.Errorf("rendered help area = %q, want %q", got, tc.help)
			}
		})
	}
}

func TestHiddenEnv_ActionFeedbackShowsOnThePageKeepingFilterAndCursor(t *testing.T) {
	for _, tc := range []struct {
		name, notice string
		failing      bool
		line         string
	}{
		{"success", "GITHUB_TOKEN will be shown from the next launch (confinement.hidden_env in /home/u/.codemeld/global/settings.yaml)", false, "shown   GITHUB_TOKEN  (*TOKEN*) (next launch)"},
		{"failure", "couldn't change confinement.hidden_env: lock_timeout", true, "hidden  GITHUB_TOKEN  (*TOKEN*)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			fake := &fakeHiddenEnv{rows: hiddenEnvFixture(), notice: tc.notice, failing: tc.failing}
			page := openHiddenEnvSeamPage(t, a, fake.seam())
			pageRune(a, '/')
			pageRune(a, 'h')
			sendFocusedKey(a, tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
			selectHiddenEnvRow(t, page, "GITHUB_TOKEN")
			pageRune(a, 'u')
			if !slices.Equal(fake.calls, []string{"unhide GITHUB_TOKEN"}) {
				t.Fatalf("seam calls = %q, want one unhide", fake.calls)
			}
			if !a.pages.HasPage(settingsHiddenEnvPage) || a.settingsPicker.hiddenEnv != page || a.app.GetFocus() != page.list {
				t.Fatal("the page closed or lost focus after the key")
			}
			if got := a.transcript.notice; got != tc.notice {
				t.Errorf("notice = %q, want %q", got, tc.notice)
			}
			if got := hiddenEnvHelpArea(t, a); got != squeeze(tc.notice) {
				t.Errorf("rendered help area = %q, want %q", got, tc.notice)
			}
			_, screen := drawSettings(t, a, ' ')
			if !slices.ContainsFunc(screen, func(line string) bool { return strings.Contains(line, modelFilterLabel+"h ") }) {
				t.Errorf("the filter text h is gone:\n%s", strings.Join(screen, "\n"))
			}
			if got, _ := page.list.GetItemText(page.list.GetCurrentItem()); got != tc.line {
				t.Errorf("highlighted row = %q, want %q", got, tc.line)
			}
			if !slices.ContainsFunc(screen, func(line string) bool { return strings.Contains(line, tc.line) }) {
				t.Errorf("the highlighted row %q is not on screen:\n%s", tc.line, strings.Join(screen, "\n"))
			}
		})
	}
}

func TestHiddenEnv_LettersInTheFilterOnlyFilter(t *testing.T) {
	a := New(nil)
	page, fake := openFakeHiddenEnvPage(t, a, hiddenEnvFixture())
	pageRune(a, '/')
	pageRune(a, 'h')
	pageRune(a, 'u')
	if len(fake.calls) != 0 {
		t.Fatalf("seam calls = %q, want none", fake.calls)
	}
	if got, want := hiddenEnvPageRows(page), []string{"hidden  GITHUB_TOKEN  (*TOKEN*)"}; !slices.Equal(got, want) {
		t.Fatalf("rows after typing hu = %q, want %q", got, want)
	}
}
