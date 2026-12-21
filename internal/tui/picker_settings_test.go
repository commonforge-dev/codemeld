package tui

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/provider"
)

type fakePermissionLister struct{ entries []permissions.PermissionEntry }

func (l *fakePermissionLister) List() []permissions.PermissionEntry { return l.entries }

// fakeSettingsPicker records what it was shown without opening a real overlay. To pin
// crash-safe ordering it snapshots, at Present time, the host's flush count and recorded
// slash_command count — both must already be 1 when the overlay opens.
type fakeSettingsPicker struct {
	host              *fakeHost
	presented         [][]PermissionRow
	deps              SettingsDeps
	flushesAtPresent  int
	slashEvtAtPresent int
}

func (p *fakeSettingsPicker) Present(rows []PermissionRow, deps SettingsDeps) {
	if p.host != nil {
		p.flushesAtPresent = p.host.flushes
		p.slashEvtAtPresent = len(p.host.events())
	}
	p.presented = append(p.presented, rows)
	p.deps = deps
}

func openEntryPicker(a *App, entries []permissions.PermissionEntry, revoke func(permissions.PermissionEntry), relist func() []permissions.PermissionEntry) {
	var deps SettingsDeps
	if revoke != nil {
		deps.Revoke = func(row PermissionRow) { revoke(row.Entry) }
	}
	if relist != nil {
		deps.Rows = func() []PermissionRow { return unlayeredPermissionRows(relist()) }
	}
	a.openSettingsPicker(unlayeredPermissionRows(entries), deps, SessionSettings{})
}

func highlightedEntry(a *App) (permissions.PermissionEntry, bool) {
	row, ok := a.settingsHighlightedRow()
	return row.Entry, ok
}

func newSettingsRegistry(t *testing.T, deps SettingsDeps) *Registry {
	t.Helper()
	r, err := NewRegistry([]Command{
		{
			Name:        "settings",
			Description: "Show and change settings and stored permission grants",
			ArgSig:      ArgNone,
			Phase:       PhaseOne,
			Handler:     NewSettingsHandler(deps),
		},
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return r
}

// TestSettingsHandler_FlushesSuccessBeforeOpening pins the crash-safe ordering: the
// picker-open slash_command{success} is recorded and flushed before the overlay opens.
func TestSettingsHandler_FlushesSuccessBeforeOpening(t *testing.T) {
	host := newFakeHost()
	lister := &fakePermissionLister{entries: []permissions.PermissionEntry{
		{Kind: "tool", Subject: permissions.CapabilityWrite, PathScope: "*", GrantKind: "global"},
	}}
	picker := &fakeSettingsPicker{host: host}
	revoked := 0
	deps := SettingsDeps{Lister: lister, Picker: picker, Revoke: func(PermissionRow) { revoked++ }}
	reg := newSettingsRegistry(t, deps)

	res := reg.DispatchSlashInput("/settings", host)
	if res.Status != StatusHandled || res.Err != nil {
		t.Fatalf("dispatch /settings = %+v, want Handled/nil-err", res)
	}
	if len(picker.presented) != 1 || len(picker.presented[0]) != 1 {
		t.Fatalf("picker presented %v, want one call with the one grant", picker.presented)
	}
	// The handler forwards the injected revoke seam (not a fake/double) to the overlay.
	if picker.deps.Revoke == nil {
		t.Fatal("handler did not forward the revoke action to the picker")
	}
	picker.deps.Revoke(PermissionRow{})
	if revoked != 1 {
		t.Errorf("forwarded revoke invoked deps.Revoke %d times, want 1", revoked)
	}
	if evs := host.events(); len(evs) != 1 || decodeSlash(t, evs[0]).Outcome != "success" {
		t.Fatalf("slash_command events = %v, want one success", evs)
	}
	// The ordering assertion: both were already recorded when the overlay opened, so moving
	// Present() above FlushActive/AppendSlashCommand in the handler fails this test.
	if picker.flushesAtPresent != 1 {
		t.Errorf("flushes at Present time = %d, want 1 (success flushed before opening)", picker.flushesAtPresent)
	}
	if picker.slashEvtAtPresent != 1 {
		t.Errorf("slash_command events at Present time = %d, want 1 (success recorded before opening)", picker.slashEvtAtPresent)
	}
}

func TestRenderPermissionEntry(t *testing.T) {
	cases := []struct {
		name string
		e    permissions.PermissionEntry
		want string
	}{
		{
			name: "capability write, global",
			e:    permissions.PermissionEntry{Kind: "tool", Subject: permissions.CapabilityWrite, PathScope: "*", GrantKind: "global"},
			want: "allow writing (create + edit) — globally",
		},
		{
			name: "capability write_tree, folder",
			e:    permissions.PermissionEntry{Kind: "tool", Subject: permissions.CapabilityWriteTree, PathScope: "/home/me/project", GrantKind: "folder"},
			want: "allow creating and editing files and folders (create + edit + mkdir) — in /home/me/project",
		},
		{
			name: "capability read, folder",
			e:    permissions.PermissionEntry{Kind: "tool", Subject: permissions.CapabilityRead, PathScope: "/home/me/project", GrantKind: "folder"},
			want: "allow reading/searching (read + grep + glob + list + tree + file_count) — in /home/me/project",
		},
		{
			name: "legacy concrete tool subject",
			e:    permissions.PermissionEntry{Kind: "tool", Subject: "grep", PathScope: "*", GrantKind: "global"},
			want: "allow the grep tool — globally",
		},
		{
			name: "literal command, folder",
			e:    permissions.PermissionEntry{Kind: "literal", Subject: "npm test", PathScope: "/srv/app", GrantKind: "folder"},
			want: "run npm test — in /srv/app",
		},
		{
			name: "direct command, global",
			e:    permissions.PermissionEntry{Kind: "direct", Subject: "ls", PathScope: "*", GrantKind: "global"},
			want: "run ls — globally",
		},
		{
			name: "project host, web_fetch",
			e:    permissions.PermissionEntry{Kind: "tool", Subject: "web_fetch", HostScope: "example.com", GrantKind: "project"},
			want: "allow the web_fetch tool — example.com",
		},
		{
			name: "project host, web_search",
			e:    permissions.PermissionEntry{Kind: "tool", Subject: "web_search", HostScope: "docs.example.org", GrantKind: "project"},
			want: "allow the web_search tool — docs.example.org",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := renderPermissionEntry(PermissionRow{Entry: tc.e}); got != tc.want {
				t.Errorf("renderPermissionEntry() = %q, want %q", got, tc.want)
			}
		})
	}
}

func homeStateEnvelope(t *testing.T, scope string, expanding, literal []int) string {
	t.Helper()
	payload, err := json.Marshal(struct {
		Subject   string `json:"subject"`
		Expanding []int  `json:"expanding"`
		Literal   []int  `json:"literal"`
	}{scope, expanding, literal})
	if err != nil {
		t.Fatalf("marshal direct-home payload: %v", err)
	}
	return "'direct-home/v1 " + base64.RawURLEncoding.EncodeToString(payload)
}

func TestRenderPermissionEntry_HomeStateDirectGrants(t *testing.T) {
	envWrap := func(assignments []string, clear bool, subject string) string {
		t.Helper()
		encoded, err := permissions.EncodeDirectEnvSubject(assignments, clear, subject)
		if err != nil {
			t.Fatalf("EncodeDirectEnvSubject: %v", err)
		}
		return encoded
	}
	underScope := func(tokens []string, boundary string, tail bool) string {
		t.Helper()
		encoded, err := permissions.EncodeDirectUnderSubject(tokens, 2, boundary, tail)
		if err != nil {
			t.Fatalf("EncodeDirectUnderSubject: %v", err)
		}
		return encoded
	}
	const exact = "mv x '~/target'"
	malformed := "'direct-home/v1 !!not-base64"
	uncovered := homeStateEnvelope(t, exact, []int{}, []int{})
	missingLiteral := "'direct-home/v1 " + base64.RawURLEncoding.EncodeToString([]byte(`{"subject":"mv x '~/target'","expanding":[2]}`))
	legacyEnv := envWrap([]string{"FOO=a"}, false, exact)
	cases := []struct {
		name, subject, want string
	}{
		{name: "expanding exact", subject: homeStateEnvelope(t, exact, []int{2}, []int{}), want: "run mv x ~/target"},
		{name: "literal exact", subject: homeStateEnvelope(t, exact, []int{}, []int{2}), want: "run mv x '~/target'"},
		{
			name:    "mixed states with a quoted remainder",
			subject: homeStateEnvelope(t, "cp '~' '$HOME/a b' '$HOME'", []int{2, 3}, []int{1}),
			want:    "run cp '~' $HOME/'a b' $HOME",
		},
		{name: "expanding home folder with a trailing slash", subject: homeStateEnvelope(t, "ls '~/'", []int{1}, []int{}), want: "run ls ~/"},
		{
			name:    "assignments wrap the home state",
			subject: envWrap([]string{"FOO=a b", "BAR=2"}, false, homeStateEnvelope(t, exact, []int{2}, []int{})),
			want:    "run FOO='a b' BAR=2 mv x ~/target",
		},
		{
			name:    "a cleared environment wraps the home state",
			subject: envWrap([]string{"PATH=/usr/bin"}, true, homeStateEnvelope(t, exact, []int{}, []int{2})),
			want:    "run env -i PATH=/usr/bin mv x '~/target'",
		},
		{name: "expanding prefix", subject: homeStateEnvelope(t, "mv x '~/target' :*", []int{2}, []int{}), want: "run mv x ~/target :*"},
		{name: "literal prefix", subject: homeStateEnvelope(t, "mv x '~/target' :*", []int{}, []int{2}), want: "run mv x '~/target' :*"},
		{
			name:    "expanding containment fixed argument",
			subject: homeStateEnvelope(t, underScope([]string{"mv", "$HOME", "/srv/data/f"}, "/srv/data", false), []int{1}, []int{}),
			want:    "run mv $HOME :under=/srv/data",
		},
		{
			name: "literal containment fixed argument with a tail wildcard under a cleared environment",
			subject: envWrap([]string{"PATH=/usr/bin"}, true,
				homeStateEnvelope(t, underScope([]string{"mv", "$HOME", "/srv/data/f", "y"}, "/srv/data", true), []int{}, []int{1})),
			want: "run env -i PATH=/usr/bin mv '$HOME' :under=/srv/data :*",
		},
		{name: "malformed envelope", subject: malformed, want: "run " + malformed},
		{name: "envelope missing a pinned position's state", subject: uncovered, want: "run " + uncovered},
		{name: "envelope missing its literal field", subject: missingLiteral, want: "run " + missingLiteral},
		{name: "legacy plain subject", subject: exact, want: "run " + exact},
		{name: "legacy env-wrapped subject", subject: legacyEnv, want: "run " + legacyEnv},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := permissions.PermissionEntry{Kind: "direct", Subject: tc.subject, PathScope: "/srv/app", GrantKind: "folder"}
			if got, want := renderPermissionEntry(PermissionRow{Entry: e}), tc.want+" — in /srv/app"; got != want {
				t.Errorf("renderPermissionEntry() = %q, want %q", got, want)
			}
		})
	}
}

func TestRenderPermissionEntry_HomeStateCompoundGrants(t *testing.T) {
	literalTilde := permissions.ShellQuote(homeStateEnvelope(t, "cat '~/f'", []int{}, []int{1}))
	cases := []struct {
		name, subject, want string
	}{
		{name: "wrapped literal home pin", subject: "compound/v2 W " + literalTilde + " ; echo done", want: "run sh -c: cat '~/f' ; echo done"},
		{
			name:    "bare chain with a pinned prefix in a later stage",
			subject: "compound/v2 B go build ./... && " + permissions.ShellQuote(homeStateEnvelope(t, "cat '$HOME' :*", []int{}, []int{1})),
			want:    "run go build ./... && cat '$HOME' :*",
		},
		{
			name:    "stored expanding state",
			subject: "compound/v2 W " + permissions.ShellQuote(homeStateEnvelope(t, "cat '~/f'", []int{1}, []int{})) + " | wc -l",
			want:    "run sh -c: cat ~/f | wc -l",
		},
		{name: "legacy home pin", subject: "compound/v1 W cat '~/f' ; echo done", want: "run compound/v1 W cat '~/f' ; echo done"},
		{name: "legacy chain", subject: "compound/v1 W cat :* ; echo done", want: "run compound/v1 W cat :* ; echo done"},
		{name: "home form without state", subject: "compound/v2 W cat x ; echo done", want: "run compound/v2 W cat x ; echo done"},
		{
			name:    "envelope missing a position's state",
			subject: "compound/v2 W " + permissions.ShellQuote(homeStateEnvelope(t, "cat '~/f'", []int{}, []int{})) + " ; echo done",
			want:    "run compound/v2 W " + permissions.ShellQuote(homeStateEnvelope(t, "cat '~/f'", []int{}, []int{})) + " ; echo done",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := permissions.PermissionEntry{Kind: "literal", Subject: tc.subject, PathScope: "/srv/app", GrantKind: "folder"}
			if got, want := renderPermissionEntry(PermissionRow{Entry: e}), tc.want+" — in /srv/app"; got != want {
				t.Errorf("renderPermissionEntry() = %q, want %q", got, want)
			}
		})
	}
}

// permissionsFixture is a mix of global and folder grants, legacy and capability subjects.
func permissionsFixture() []permissions.PermissionEntry {
	return []permissions.PermissionEntry{
		{Kind: "tool", Subject: permissions.CapabilityWrite, PathScope: "*", GrantKind: "global"},
		{Kind: "tool", Subject: "grep", PathScope: "*", GrantKind: "global"},
		{Kind: "tool", Subject: permissions.CapabilityRead, PathScope: "/home/me/project", GrantKind: "folder"},
		{Kind: "literal", Subject: "npm test", PathScope: "/home/me/project", GrantKind: "folder"},
	}
}

func permissionsHostFixture() []permissions.PermissionEntry {
	return append(permissionsFixture(),
		permissions.PermissionEntry{Kind: "tool", Subject: "web_fetch", HostScope: "example.com", GrantKind: "project"},
		permissions.PermissionEntry{Kind: "tool", Subject: "web_fetch", HostScope: "docs.example.org", GrantKind: "project"},
		permissions.PermissionEntry{Kind: "tool", Subject: "web_search", HostScope: "example.com", GrantKind: "project"},
	)
}

func listItems(l interface{ GetItemCount() int }, get func(int) string) []string {
	out := make([]string, l.GetItemCount())
	for i := range out {
		out[i] = get(i)
	}
	return out
}

func TestSettingsTabBar_DrawsEveryTabAsItsOwnChip(t *testing.T) {
	labels := []string{"commands / tool grants", "folders", "project hosts", "openrouter", "settings"}
	for active := range permTabCount {
		chips := make([]string, len(labels))
		for i, label := range labels {
			chips[i] = "[" + chromeOnFillText + ":" + statusSegmentBody1 + ":]" + label + "[-:-:-]"
			if i == active {
				chips[i] = "[" + chromeOnFillText + ":" + accentTealHex + ":b]" + label + "[-:-:-]"
			}
		}
		if got, want := settingsTabBar(active), strings.Join(chips, " │ "); got != want {
			t.Errorf("tab bar with tab %d active = %q, want %q", active, got, want)
		}
	}
}

func TestSettingsTabBar_FitsOneRowOfAnEightyColumnOverlay(t *testing.T) {
	plain := strings.Join([]string{permTabGlobal, permTabFolders, permTabHosts, permTabOpenRouter, permTabSettings}, " │ ")
	for active := range permTabCount {
		if got := tview.TaggedStringWidth(settingsTabBar(active)); got != 72 {
			t.Errorf("tab bar width with tab %d active = %d cells, want 72", active, got)
		}
	}

	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	screen.SetSize(80, 24)
	a := New(nil)
	openEntryPicker(a, permissionsFixture(), nil, nil)
	for active := range permTabCount {
		a.settingsPicker.activeTab = active
		a.renderSettingsTab()
		a.pages.SetRect(0, 0, 80, 24)
		a.pages.Draw(screen)
		screen.Show()
		rows := screenRows(screen)
		if !strings.Contains(rows[1], plain) {
			t.Errorf("tab %d active: tab bar row = %q, want all five tabs %q unclipped", active, rows[1], plain)
		}
		if strings.Contains(rows[2], permTabSettings) {
			t.Errorf("tab %d active: row below the tab bar = %q, want no wrapped tab text", active, rows[2])
		}
	}
}

func TestSettingsPicker_TabsListReadably(t *testing.T) {
	a := New(nil)
	openEntryPicker(a, permissionsFixture(), nil, nil)

	pp := a.settingsPicker
	if pp == nil {
		t.Fatal("settingsPicker nil after open")
	}
	if !a.anyOverlayOpen() {
		t.Error("anyOverlayOpen() = false while the permissions overlay is open")
	}

	get := func(i int) string { s, _ := pp.list.GetItemText(i); return s }

	// Global tab: the two globally-scoped grants, capability and legacy, both readable.
	globalRows := listItems(pp.list, get)
	wantGlobal := []string{
		"allow the grep tool — globally",
		"allow writing (create + edit) — globally",
	}
	if len(globalRows) != len(wantGlobal) {
		t.Fatalf("global tab rows = %v, want %v", globalRows, wantGlobal)
	}
	for i, w := range wantGlobal {
		if globalRows[i] != w {
			t.Errorf("global row %d = %q, want %q", i, globalRows[i], w)
		}
	}

	// Switch to the folders tab and check its two folder-scoped grants.
	a.stepSettingsTab(1)
	if pp.activeTab != permTabIndexFolders {
		t.Fatalf("activeTab = %d after toggle, want %d", pp.activeTab, permTabIndexFolders)
	}
	folderRows := listItems(pp.list, get)
	wantFolders := []string{
		"allow reading/searching (read + grep + glob + list + tree + file_count) — in /home/me/project",
		"run npm test — in /home/me/project",
	}
	if len(folderRows) != len(wantFolders) {
		t.Fatalf("folders tab rows = %v, want %v", folderRows, wantFolders)
	}
	for i, w := range wantFolders {
		if folderRows[i] != w {
			t.Errorf("folder row %d = %q, want %q", i, folderRows[i], w)
		}
	}
}

func permissionsRowsOnTab(a *App) []string {
	pp := a.settingsPicker
	return listItems(pp.list, func(i int) string { s, _ := pp.list.GetItemText(i); return s })
}

func TestSettingsPicker_HostTabListsToolAndHost(t *testing.T) {
	a := New(nil)
	openEntryPicker(a, permissionsHostFixture(), nil, nil)
	pp := a.settingsPicker

	wantGlobal := []string{
		"allow the grep tool — globally",
		"allow writing (create + edit) — globally",
	}
	wantFolders := []string{
		"allow reading/searching (read + grep + glob + list + tree + file_count) — in /home/me/project",
		"run npm test — in /home/me/project",
	}
	wantHosts := []string{
		"allow the web_fetch tool — docs.example.org",
		"allow the web_fetch tool — example.com",
		"allow the web_search tool — example.com",
	}

	for _, tc := range []struct {
		tab  int
		want []string
	}{
		{tab: 0, want: wantGlobal},
		{tab: permTabIndexFolders, want: wantFolders},
		{tab: permTabIndexHosts, want: wantHosts},
	} {
		if pp.activeTab != tc.tab {
			t.Fatalf("activeTab = %d, want %d", pp.activeTab, tc.tab)
		}
		got := permissionsRowsOnTab(a)
		if len(got) != len(tc.want) {
			t.Fatalf("tab %d rows = %v, want %v", tc.tab, got, tc.want)
		}
		for i, w := range tc.want {
			if got[i] != w {
				t.Errorf("tab %d row %d = %q, want %q", tc.tab, i, got[i], w)
			}
		}
		a.stepSettingsTab(1)
	}
	if pp.activeTab != permTabIndexOpenRouter {
		t.Fatalf("activeTab after the grant tabs = %d, want the openrouter tab %d", pp.activeTab, permTabIndexOpenRouter)
	}
	a.stepSettingsTab(1)
	if pp.activeTab != permTabIndexSettings {
		t.Fatalf("activeTab after the openrouter tab = %d, want the settings tab %d", pp.activeTab, permTabIndexSettings)
	}
	a.stepSettingsTab(1)
	if pp.activeTab != 0 {
		t.Errorf("activeTab after cycling all tabs = %d, want 0", pp.activeTab)
	}

	for _, row := range wantHosts {
		for _, banned := range []string{"globally", " in /", "*", "create + edit", "folder"} {
			if strings.Contains(row, banned) {
				t.Errorf("host row %q contains path/capability text %q", row, banned)
			}
		}
	}
}

func permissionsUnorderedFixture() []permissions.PermissionEntry {
	return []permissions.PermissionEntry{
		{Kind: "literal", Subject: "apt update", PathScope: "*", GrantKind: "global"},
		{Kind: "tool", Subject: "grep", PathScope: "*", GrantKind: "global"},
		{Kind: "literal", Subject: "zsh lint", PathScope: "*", GrantKind: "global"},
		{Kind: "literal", Subject: "make build", PathScope: "/home/me/alpha", GrantKind: "folder"},
		{Kind: "tool", Subject: "grep", PathScope: "/home/me/zeta", GrantKind: "folder"},
		{Kind: "literal", Subject: "Make test", PathScope: "/home/me/beta", GrantKind: "folder"},
		{Kind: "tool", Subject: "web_fetch", HostScope: "alpha.example.com", GrantKind: "project"},
		{Kind: "tool", Subject: "web_search", HostScope: "zeta.example.com", GrantKind: "project"},
		{Kind: "tool", Subject: "web_fetch", HostScope: "zulu.example.com", GrantKind: "project"},
	}
}

func wantUnorderedRowsByTab() [][]string {
	return [][]string{
		{
			"allow the grep tool — globally",
			"run apt update — globally",
			"run zsh lint — globally",
		},
		{
			"allow the grep tool — in /home/me/zeta",
			"run make build — in /home/me/alpha",
			"run Make test — in /home/me/beta",
		},
		{
			"allow the web_fetch tool — alpha.example.com",
			"allow the web_fetch tool — zulu.example.com",
			"allow the web_search tool — zeta.example.com",
		},
	}
}

func assertRows(t *testing.T, a *App, tab int, want []string) {
	t.Helper()
	got := permissionsRowsOnTab(a)
	if len(got) != len(want) {
		t.Fatalf("tab %d rows = %v, want %v", tab, got, want)
	}
	for i, w := range want {
		if got[i] != w {
			t.Errorf("tab %d row %d = %q, want %q", tab, i, got[i], w)
		}
	}
}

func TestSettingsPicker_TabsAreAlphabetical(t *testing.T) {
	a := New(nil)
	openEntryPicker(a, permissionsUnorderedFixture(), nil, nil)

	for tab, want := range wantUnorderedRowsByTab() {
		if a.settingsPicker.activeTab != tab {
			t.Fatalf("activeTab = %d, want %d", a.settingsPicker.activeTab, tab)
		}
		assertRows(t, a, tab, want)
		a.stepSettingsTab(1)
	}
}

func TestSettingsPicker_SortedRevokeKeepsRowIdentity(t *testing.T) {
	a := New(nil)
	grants := permissionsUnorderedFixture()
	revoke, relist, calls := removingRevoke(&grants)
	openEntryPicker(a, relist(), revoke, relist)

	a.stepSettingsTab(1)
	a.stepSettingsTab(1)
	a.settingsPicker.list.SetCurrentItem(1)
	entry, ok := highlightedEntry(a)
	if !ok {
		t.Fatal("no highlighted grant on the hosts tab")
	}
	if entry.Subject != "web_fetch" || entry.HostScope != "zulu.example.com" {
		t.Fatalf("highlighted host grant = %+v, want web_fetch/zulu.example.com", entry)
	}
	a.applySettingsRevoke(PermissionRow{Entry: entry})

	if len(*calls) != 1 || (*calls)[0].DedupKey() != entry.DedupKey() {
		t.Fatalf("revoke calls = %+v, want one for the highlighted host grant %+v", *calls, entry)
	}
	assertRows(t, a, permTabIndexHosts, []string{
		"allow the web_fetch tool — alpha.example.com",
		"allow the web_search tool — zeta.example.com",
	})
	a.stepSettingsTab(1)
	a.stepSettingsTab(1)
	a.stepSettingsTab(1)
	assertRows(t, a, 0, wantUnorderedRowsByTab()[0])
	a.stepSettingsTab(1)
	assertRows(t, a, permTabIndexFolders, wantUnorderedRowsByTab()[1])
}

func TestSplitPermissionGrants_EqualRowsKeepSourceOrder(t *testing.T) {
	first := permissions.PermissionEntry{Kind: "literal", Subject: "npm test", PathScope: "*", GrantKind: "global", ArgumentHash: "aaa"}
	second := first
	second.ArgumentHash = "bbb"
	global, _, _ := splitPermissionGrants(unlayeredPermissionRows([]permissions.PermissionEntry{first, second}))
	if len(global) != 2 {
		t.Fatalf("global grants = %+v, want both entries", global)
	}
	if global[0].Entry.ArgumentHash != first.ArgumentHash || global[1].Entry.ArgumentHash != second.ArgumentHash {
		t.Errorf("equal-row order = %q,%q, want %q,%q", global[0].Entry.ArgumentHash, global[1].Entry.ArgumentHash, first.ArgumentHash, second.ArgumentHash)
	}
}

func TestSettingsPicker_EmptyHostTabIsPlaceholderAndInert(t *testing.T) {
	a := New(nil)
	fixture := permissionsFixture()
	calls := 0
	openEntryPicker(a, fixture, func(permissions.PermissionEntry) { calls++ }, func() []permissions.PermissionEntry { return fixture })

	a.stepSettingsTab(1)
	a.stepSettingsTab(1)
	if a.settingsPicker.activeTab != permTabIndexHosts {
		t.Fatalf("activeTab = %d, want the hosts tab %d", a.settingsPicker.activeTab, permTabIndexHosts)
	}
	if rows := permissionsRowsOnTab(a); len(rows) != 1 || rows[0] != settingsEmptyRow {
		t.Fatalf("empty hosts tab rows = %v, want just %q", rows, settingsEmptyRow)
	}
	if _, ok := highlightedEntry(a); ok {
		t.Error("placeholder row on the empty hosts tab backs a grant, want none")
	}
	a.showSettingsDelete()
	if a.pages.HasPage(settingsDeletePage) {
		t.Error("revoke confirm shown for the empty hosts tab placeholder")
	}
	if calls != 0 {
		t.Errorf("revoke seam called %d times on an empty hosts tab, want 0", calls)
	}
}

func TestSettingsPicker_RevokeHostRemovesOnlyThatEntry(t *testing.T) {
	a := New(nil)
	grants := permissionsHostFixture()
	revoke, relist, calls := removingRevoke(&grants)
	openEntryPicker(a, relist(), revoke, relist)

	a.stepSettingsTab(1)
	a.stepSettingsTab(1)
	a.settingsPicker.list.SetCurrentItem(0)
	entry, ok := highlightedEntry(a)
	if !ok {
		t.Fatal("no highlighted grant on the hosts tab")
	}
	if entry.Subject != "web_fetch" || entry.HostScope != "docs.example.org" {
		t.Fatalf("highlighted host grant = %+v, want web_fetch/docs.example.org", entry)
	}
	a.applySettingsRevoke(PermissionRow{Entry: entry})

	if len(*calls) != 1 || (*calls)[0].DedupKey() != entry.DedupKey() {
		t.Fatalf("revoke calls = %+v, want one for the highlighted host grant %+v", *calls, entry)
	}
	wantHosts := []string{
		"allow the web_fetch tool — example.com",
		"allow the web_search tool — example.com",
	}
	got := permissionsRowsOnTab(a)
	if len(got) != len(wantHosts) {
		t.Fatalf("hosts rows after revoke = %v, want %v", got, wantHosts)
	}
	for i, w := range wantHosts {
		if got[i] != w {
			t.Errorf("hosts row %d after revoke = %q, want %q", i, got[i], w)
		}
	}
	a.stepSettingsTab(1)
	a.stepSettingsTab(1)
	a.stepSettingsTab(1)
	if rows := permissionsRowsOnTab(a); len(rows) != 2 {
		t.Errorf("global rows after a host revoke = %v, want both path grants kept", rows)
	}
	a.stepSettingsTab(1)
	if rows := permissionsRowsOnTab(a); len(rows) != 2 {
		t.Errorf("folder rows after a host revoke = %v, want both path grants kept", rows)
	}
}

func TestSettingsPicker_HostRevokeSkipKeepsRow(t *testing.T) {
	a := New(nil)
	fixture := permissionsHostFixture()
	calls := 0
	openEntryPicker(a, fixture, func(permissions.PermissionEntry) { calls++ }, func() []permissions.PermissionEntry { return fixture })

	a.stepSettingsTab(1)
	a.stepSettingsTab(1)
	entry, _ := highlightedEntry(a)
	a.applySettingsRevoke(PermissionRow{Entry: entry})

	if calls != 1 {
		t.Fatalf("revoke seam called %d times, want 1", calls)
	}
	if rows := permissionsRowsOnTab(a); len(rows) != 3 {
		t.Fatalf("hosts rows after a skipped revoke = %v, want all three kept", rows)
	}
}

func TestSettingsPicker_TabKeysNavigateBothDirections(t *testing.T) {
	a := New(nil)
	openEntryPicker(a, permissionsUnorderedFixture(), nil, nil)

	for _, tc := range []struct {
		key  tcell.Key
		want int
	}{
		{key: tcell.KeyTab, want: permTabIndexFolders},
		{key: tcell.KeyRight, want: permTabIndexHosts},
		{key: tcell.KeyRight, want: permTabIndexOpenRouter},
		{key: tcell.KeyTab, want: permTabIndexSettings},
		{key: tcell.KeyRight, want: 0},
		{key: tcell.KeyLeft, want: permTabIndexSettings},
		{key: tcell.KeyLeft, want: permTabIndexOpenRouter},
		{key: tcell.KeyLeft, want: permTabIndexHosts},
		{key: tcell.KeyLeft, want: permTabIndexFolders},
		{key: tcell.KeyLeft, want: 0},
	} {
		if ev := a.settingsPickerKeys(tcell.NewEventKey(tc.key, 0, tcell.ModNone)); ev != nil {
			t.Fatalf("key %v reached the list, want it consumed by the picker", tc.key)
		}
		if got := a.settingsPicker.activeTab; got != tc.want {
			t.Fatalf("activeTab after %v = %d, want %d", tc.key, got, tc.want)
		}
		switch tc.want {
		case permTabIndexOpenRouter:
			assertRows(t, a, tc.want, []string{"attribution   on", "data collection   allow", "sort   default", modelsEmptyRow})
			continue
		case permTabIndexSettings:
			assertRows(t, a, tc.want, []string{retentionDefaultRow})
			continue
		}
		assertRows(t, a, tc.want, wantUnorderedRowsByTab()[tc.want])
	}
}

func TestOpenRouterAndSettingsCommands_OpenTheRealPickerOnTheirTab(t *testing.T) {
	a := New(nil)
	picker := NewSettingsPicker(a, (&fakeOpenRouterSettings{on: true, dc: "allow", sort: "default"}).seam(), (&fakeRetention{days: 30}).seam())
	grants := permissionsUnorderedFixture()
	reg := newSettingsAndOpenRouterRegistry(SettingsDeps{Lister: &fakePermissionLister{entries: grants}, Picker: picker})
	openRouterRows := []string{"attribution   on", "data collection   allow", "sort   default", modelsEmptyRow}
	dispatch := func(input string) {
		t.Helper()
		if res := reg.DispatchSlashInput(input, newFakeHost()); res.Status != StatusHandled || res.Err != nil {
			t.Fatalf("dispatch %s = %+v, want Handled/nil-err", input, res)
		}
		if !a.settingsPickerOpen {
			t.Fatalf("%s did not open the settings overlay", input)
		}
	}

	dispatch("/openrouter")
	if got := a.settingsPicker.activeTab; got != permTabIndexOpenRouter {
		t.Fatalf("/openrouter activeTab = %d, want %d", got, permTabIndexOpenRouter)
	}
	assertRows(t, a, permTabIndexOpenRouter, openRouterRows)
	if got := a.settingsPicker.list.GetCurrentItem(); got != 0 {
		t.Fatalf("/openrouter selected row %d, want 0", got)
	}
	a.dismissSettingsPicker()

	dispatch("/settings")
	if got := a.settingsPicker.activeTab; got != 0 {
		t.Fatalf("/settings after /openrouter activeTab = %d, want 0", got)
	}
	assertRows(t, a, 0, wantUnorderedRowsByTab()[0])
	for range permTabIndexOpenRouter {
		a.settingsPickerKeys(tcell.NewEventKey(tcell.KeyTab, 0, tcell.ModNone))
	}
	if got := a.settingsPicker.activeTab; got != permTabIndexOpenRouter {
		t.Fatalf("Tab from /settings reached tab %d, want %d", got, permTabIndexOpenRouter)
	}
	assertRows(t, a, permTabIndexOpenRouter, openRouterRows)
}

func TestSettingsPicker_RevokeKeepsNearestSelection(t *testing.T) {
	for _, tc := range []struct {
		name       string
		tab        int
		start      int
		wantCursor int
		wantRow    string
	}{
		{name: "global middle", tab: 0, start: 1, wantCursor: 0, wantRow: "allow the grep tool — globally"},
		{name: "global first", tab: 0, start: 0, wantCursor: 0, wantRow: "run apt update — globally"},
		{name: "global last", tab: 0, start: 2, wantCursor: 1, wantRow: "run apt update — globally"},
		{name: "folders middle", tab: permTabIndexFolders, start: 1, wantCursor: 0, wantRow: "allow the grep tool — in /home/me/zeta"},
		{name: "hosts first", tab: permTabIndexHosts, start: 0, wantCursor: 0, wantRow: "allow the web_fetch tool — zulu.example.com"},
		{name: "hosts last", tab: permTabIndexHosts, start: 2, wantCursor: 1, wantRow: "allow the web_fetch tool — zulu.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			grants := permissionsUnorderedFixture()
			revoke, relist, calls := removingRevoke(&grants)
			openEntryPicker(a, relist(), revoke, relist)
			for i := 0; i < tc.tab; i++ {
				a.stepSettingsTab(1)
			}
			pp := a.settingsPicker
			pp.list.SetCurrentItem(tc.start)
			entry, ok := highlightedEntry(a)
			if !ok {
				t.Fatalf("no highlighted grant at row %d on tab %d", tc.start, tc.tab)
			}

			a.applySettingsRevoke(PermissionRow{Entry: entry})

			if len(*calls) != 1 || (*calls)[0].DedupKey() != entry.DedupKey() {
				t.Fatalf("revoke calls = %+v, want one for %+v", *calls, entry)
			}
			if got := pp.list.GetCurrentItem(); got != tc.wantCursor {
				t.Fatalf("cursor after revoke = %d, want %d (rows %v)", got, tc.wantCursor, permissionsRowsOnTab(a))
			}
			selected, ok := highlightedEntry(a)
			if !ok {
				t.Fatal("no highlighted grant after revoke")
			}
			if got := renderPermissionEntry(PermissionRow{Entry: selected}); got != tc.wantRow {
				t.Errorf("highlighted grant after revoke = %q, want %q", got, tc.wantRow)
			}
			if row, _ := pp.list.GetItemText(pp.list.GetCurrentItem()); row != tc.wantRow {
				t.Errorf("row under the cursor = %q, want %q (highlighted entry must match the rendered row)", row, tc.wantRow)
			}
		})
	}
}

func TestSettingsPicker_RevokeOnlyRowLeavesInertPlaceholder(t *testing.T) {
	a := New(nil)
	grants := []permissions.PermissionEntry{{Kind: "literal", Subject: "apt update", PathScope: "*", GrantKind: "global"}}
	revoke, relist, calls := removingRevoke(&grants)
	openEntryPicker(a, relist(), revoke, relist)

	entry, ok := highlightedEntry(a)
	if !ok {
		t.Fatal("no highlighted grant on the one-row global tab")
	}
	a.applySettingsRevoke(PermissionRow{Entry: entry})

	if rows := permissionsRowsOnTab(a); len(rows) != 1 || rows[0] != settingsEmptyRow {
		t.Fatalf("rows after revoking the only grant = %v, want just %q", rows, settingsEmptyRow)
	}
	if _, ok := highlightedEntry(a); ok {
		t.Error("placeholder backs a grant after the only row was revoked, want none")
	}
	if a.RevokeHighlightedPermissionForTest() {
		t.Error("placeholder row was revocable, want the revoke refused")
	}
	a.showSettingsDelete()
	if a.pages.HasPage(settingsDeletePage) {
		t.Error("revoke confirm shown for the placeholder row")
	}
	if len(*calls) != 1 {
		t.Errorf("revoke seam called %d times, want 1", len(*calls))
	}
}

func TestSettingsPicker_SkippedRevokeKeepsSelection(t *testing.T) {
	a := New(nil)
	fixture := permissionsUnorderedFixture()
	calls := 0
	openEntryPicker(a, fixture, func(permissions.PermissionEntry) { calls++ }, func() []permissions.PermissionEntry { return fixture })

	pp := a.settingsPicker
	pp.list.SetCurrentItem(2)
	entry, _ := highlightedEntry(a)
	a.applySettingsRevoke(PermissionRow{Entry: entry})

	if calls != 1 {
		t.Fatalf("revoke seam called %d times, want 1", calls)
	}
	if got := pp.list.GetCurrentItem(); got != 2 {
		t.Errorf("cursor after a skipped revoke = %d, want 2 (unchanged)", got)
	}
	selected, ok := highlightedEntry(a)
	if !ok || selected.DedupKey() != entry.DedupKey() {
		t.Errorf("highlighted grant after a skipped revoke = %+v (ok=%v), want %+v", selected, ok, entry)
	}
	if rows := permissionsRowsOnTab(a); len(rows) != 3 {
		t.Errorf("rows after a skipped revoke = %v, want all three kept", rows)
	}
	if a.app.GetFocus() != pp.list {
		t.Error("focus left the permissions list after a skipped revoke")
	}
}

// TestSettingsPicker_NoStyleTagParsing confirms the list does not parse tview style tags,
// so grant subjects/paths containing literal "[tag]" text render exactly as granted.
func TestSettingsPicker_NoStyleTagParsing(t *testing.T) {
	a := New(nil)
	openEntryPicker(a, permissionsFixture(), nil, nil)

	pp := a.settingsPicker
	if pp == nil {
		t.Fatal("settingsPicker nil after open")
	}
	if main, secondary := pp.list.GetUseStyleTags(); main || secondary {
		t.Errorf("GetUseStyleTags() = (%v, %v), want (false, false)", main, secondary)
	}
}

func TestSettingsPicker_BorderTitleIsSettings(t *testing.T) {
	a := New(nil)
	openEntryPicker(a, permissionsFixture(), nil, nil)

	bg, ok := a.pages.GetPage(settingsPickerPage).(*overlayBackground)
	if !ok {
		t.Fatalf("page %q = %T, want *overlayBackground", settingsPickerPage, a.pages.GetPage(settingsPickerPage))
	}
	flex, ok := bg.inner.(*tview.Flex)
	if !ok {
		t.Fatalf("overlay inner = %T, want *tview.Flex", bg.inner)
	}
	if got := flex.GetTitle(); got != " settings " {
		t.Errorf("border title = %q, want %q", got, " settings ")
	}
}

// TestSettingsPicker_EmptyTabShowsPlaceholder confirms a tab with no grants renders the
// placeholder rather than an empty list.
func TestSettingsPicker_EmptyTabShowsPlaceholder(t *testing.T) {
	a := New(nil)
	openEntryPicker(a, nil, nil, nil)
	pp := a.settingsPicker
	if got := pp.list.GetItemCount(); got != 1 {
		t.Fatalf("empty global tab item count = %d, want 1 placeholder", got)
	}
	if s, _ := pp.list.GetItemText(0); s != settingsEmptyRow {
		t.Errorf("placeholder = %q, want %q", s, settingsEmptyRow)
	}
}

// TestSettingsPicker_EscDismissesAndRestoresFocus drives the real app-level ESC capture:
// ESC dismisses the overlay through the central path and returns focus to the input.
func TestSettingsPicker_EscDismissesAndRestoresFocus(t *testing.T) {
	a := New(nil)

	screen := tcell.NewSimulationScreen("UTF-8")
	a.app.SetScreen(screen)
	errc := make(chan error, 1)
	go func() { errc <- a.app.Run() }()

	hasPicker := func() bool {
		open := false
		a.app.QueueUpdate(func() { open = a.pages.HasPage(settingsPickerPage) })
		return open
	}
	waitPicker := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for hasPicker() != want {
			if time.Now().After(deadline) {
				a.app.Stop()
				t.Fatalf("permissions picker page present=%v not reached within 2s", want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	// Focus the input first so the restore target is deterministic, then open the overlay.
	a.app.QueueUpdate(func() {
		a.app.SetFocus(a.input)
		openEntryPicker(a, permissionsFixture(), nil, nil)
	})
	waitPicker(true)

	screen.InjectKey(tcell.KeyEscape, 0, tcell.ModNone)
	waitPicker(false)

	focusInput := make(chan bool, 1)
	a.app.QueueUpdate(func() { focusInput <- a.app.GetFocus() == a.input && !a.anyOverlayOpen() })
	if !<-focusInput {
		a.app.Stop()
		t.Fatal("after ESC: focus not restored to input or overlay still open")
	}

	a.app.Stop()
	if err := <-errc; err != nil {
		t.Fatalf("app.Run returned error: %v", err)
	}
}

// TestSettingsPicker_RevokeSkipNoticeNoDeadlockOnEventLoop guards the deadlock the
// /settings revoke path is wired to avoid. The confirm's Revoke button runs
// applySettingsRevoke on the tview event-loop goroutine; the revoke seam surfaces its
// skip/failure notice from inside that call. If the seam renders through a background sink
// (NoticeFromBackground → QueueUpdateDraw), the loop blocks waiting on itself and the confirm
// hangs. Production passes the app's on-loop-safe Notice sink instead. This drives the seam's
// skip arm on a live loop and fails via the watchdog if the revoke hangs; it also asserts the
// notice is visible, the row is kept (a skip removes nothing), and focus returns to the list.
func TestSettingsPicker_RevokeSkipNoticeNoDeadlockOnEventLoop(t *testing.T) {
	a := New(nil)
	fixture := permissionsFixture()
	// The list shows the active (global) tab; a skip removes nothing, so its row count is unchanged.
	globalGrants, _, _ := splitPermissionGrants(unlayeredPermissionRows(fixture))
	wantRows := len(globalGrants)
	skipText := RenderRevokeSkipNotice("/home/me/project/.codemeld/settings.yaml", PermissionRow{})
	// Model production RevokeGrant(entry, app)'s skip arm: surface the notice through the
	// on-loop Notice sink and remove nothing (relist unchanged), so the row is kept.
	revoke := func(permissions.PermissionEntry) { a.Notice(skipText) }
	relist := func() []permissions.PermissionEntry { return fixture }

	screen := tcell.NewSimulationScreen("UTF-8")
	a.app.SetScreen(screen)
	errc := make(chan error, 1)
	go func() { errc <- a.app.Run() }()

	opened := make(chan struct{})
	a.app.QueueUpdate(func() {
		a.app.SetFocus(a.input)
		openEntryPicker(a, fixture, revoke, relist)
		close(opened)
	})
	select {
	case <-opened:
	case <-time.After(2 * time.Second):
		a.app.Stop()
		t.Fatal("overlay did not open within 2s")
	}

	type outcome struct {
		notice      string
		rows        int
		focusOnList bool
	}
	// Run the revoke on the loop goroutine, exactly as the confirm's Revoke button does. A
	// deadlocked notice sink never sends on done, so the watchdog fails fast and clearly.
	done := make(chan outcome, 1)
	a.app.QueueUpdate(func() {
		entry, _ := highlightedEntry(a)
		a.applySettingsRevoke(PermissionRow{Entry: entry})
		done <- outcome{
			notice:      a.TranscriptText(),
			rows:        a.settingsPicker.list.GetItemCount(),
			focusOnList: a.app.GetFocus() == a.settingsPicker.list,
		}
	})
	select {
	case out := <-done:
		if !strings.Contains(out.notice, "can't revoke — no matching grant in") {
			t.Errorf("skip notice not surfaced; transcript = %q", out.notice)
		}
		if out.rows != wantRows {
			t.Errorf("rows after a skipped revoke = %d, want %d (nothing removed)", out.rows, wantRows)
		}
		if !out.focusOnList {
			t.Error("focus did not return to the permissions list after revoke")
		}
	case <-time.After(2 * time.Second):
		a.app.Stop()
		t.Fatal("revoke on the event loop hung — the /settings notice sink is not event-loop safe")
	}

	a.app.Stop()
	if err := <-errc; err != nil {
		t.Fatalf("app.Run returned error: %v", err)
	}
}

// removingRevoke returns a revoke func that drops the entry from the shared grants slice
// (modeling the seam removing it from the live source) and records the calls, plus a relist
// closure over the same slice.
func removingRevoke(grants *[]permissions.PermissionEntry) (func(permissions.PermissionEntry), func() []permissions.PermissionEntry, *[]permissions.PermissionEntry) {
	var calls []permissions.PermissionEntry
	revoke := func(e permissions.PermissionEntry) {
		calls = append(calls, e)
		var next []permissions.PermissionEntry
		for _, g := range *grants {
			if g.DedupKey() != e.DedupKey() {
				next = append(next, g)
			}
		}
		*grants = next
	}
	relist := func() []permissions.PermissionEntry { return *grants }
	return revoke, relist, &calls
}

func globalRows(t *testing.T, a *App) []string {
	t.Helper()
	pp := a.settingsPicker
	get := func(i int) string { s, _ := pp.list.GetItemText(i); return s }
	return listItems(pp.list, get)
}

// TestSettingsPicker_RevokeRefreshesFromLiveList confirms a confirmed revoke calls the
// seam with the highlighted grant and rebuilds the rows from the live list, so the removed
// grant's row disappears while unrelated grants remain.
func TestSettingsPicker_RevokeRefreshesFromLiveList(t *testing.T) {
	a := New(nil)
	grants := permissionsFixture()
	revoke, relist, calls := removingRevoke(&grants)
	openEntryPicker(a, relist(), revoke, relist)

	entry, ok := highlightedEntry(a)
	if !ok {
		t.Fatal("no highlighted grant on the global tab")
	}
	a.applySettingsRevoke(PermissionRow{Entry: entry})

	if len(*calls) != 1 || (*calls)[0].DedupKey() != entry.DedupKey() {
		t.Fatalf("revoke calls = %+v, want one for the highlighted grant %+v", *calls, entry)
	}
	rows := globalRows(t, a)
	if len(rows) != 1 || rows[0] != "allow writing (create + edit) — globally" {
		t.Errorf("global rows after revoke = %v, want just the surviving writing grant", rows)
	}
}

// TestSettingsPicker_RevokeSkipKeepsRow models a seam skip (composed-only/non-writable):
// the seam removes nothing from the live list, so after refresh the row is still present.
func TestSettingsPicker_RevokeSkipKeepsRow(t *testing.T) {
	a := New(nil)
	fixture := permissionsFixture()
	calls := 0
	revoke := func(permissions.PermissionEntry) { calls++ } // seam skips: live list unchanged
	relist := func() []permissions.PermissionEntry { return fixture }
	openEntryPicker(a, fixture, revoke, relist)

	entry, _ := highlightedEntry(a)
	a.applySettingsRevoke(PermissionRow{Entry: entry})

	if calls != 1 {
		t.Fatalf("revoke seam called %d times, want 1", calls)
	}
	if rows := globalRows(t, a); len(rows) != 2 {
		t.Fatalf("global rows after a skipped revoke = %v, want both kept", rows)
	}
}

// TestSettingsPicker_RevokeCancelNoWrite confirms opening the confirm and cancelling it
// performs no revoke, removes no row, and leaves the overlay itself open.
func TestSettingsPicker_RevokeCancelNoWrite(t *testing.T) {
	a := New(nil)
	calls := 0
	revoke := func(permissions.PermissionEntry) { calls++ }
	fixture := permissionsFixture()
	relist := func() []permissions.PermissionEntry { return fixture }
	openEntryPicker(a, fixture, revoke, relist)

	a.showSettingsDelete()
	if !a.pages.HasPage(settingsDeletePage) {
		t.Fatal("revoke confirm not shown after showSettingsDelete")
	}
	a.cancelSettingsDelete()

	if a.pages.HasPage(settingsDeletePage) {
		t.Error("revoke confirm still present after cancel")
	}
	if calls != 0 {
		t.Errorf("cancel performed %d revokes, want 0", calls)
	}
	if !a.settingsPickerOpen {
		t.Error("cancel dismissed the whole overlay, want only the confirm cancelled")
	}
	if n := a.settingsPicker.list.GetItemCount(); n != 2 {
		t.Errorf("rows after cancel = %d, want 2 (nothing removed)", n)
	}
}

func TestSettingsPicker_NoRevokeSeamIsInert(t *testing.T) {
	a := New(nil)
	openEntryPicker(a, permissionsFixture(), nil, nil)
	a.showSettingsDelete()
	if a.pages.HasPage(settingsDeletePage) {
		t.Error("revoke confirm shown with no revoke seam wired, want the overlay read-only")
	}
}

// TestSettingsPicker_DeleteConfirmOwnsEsc drives the real app-level ESC capture: r opens
// the confirm, the first ESC cancels only the confirm (the overlay stays open), and the
// second ESC dismisses the overlay and restores input focus — no revoke fires on either ESC.
func TestSettingsPicker_DeleteConfirmOwnsEsc(t *testing.T) {
	a := New(nil)
	calls := 0
	revoke := func(permissions.PermissionEntry) { calls++ }
	fixture := permissionsFixture()
	relist := func() []permissions.PermissionEntry { return fixture }

	screen := tcell.NewSimulationScreen("UTF-8")
	a.app.SetScreen(screen)
	errc := make(chan error, 1)
	go func() { errc <- a.app.Run() }()

	hasPage := func(name string) bool {
		open := false
		a.app.QueueUpdate(func() { open = a.pages.HasPage(name) })
		return open
	}
	waitPage := func(name string, want bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for hasPage(name) != want {
			if time.Now().After(deadline) {
				a.app.Stop()
				t.Fatalf("page %q present=%v not reached within 2s", name, want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	a.app.QueueUpdate(func() {
		a.app.SetFocus(a.input)
		openEntryPicker(a, fixture, revoke, relist)
	})
	waitPage(settingsPickerPage, true)

	screen.InjectKey(tcell.KeyRune, 'r', tcell.ModNone)
	waitPage(settingsDeletePage, true)

	// First ESC: cancels only the confirm; the overlay is still up.
	screen.InjectKey(tcell.KeyEscape, 0, tcell.ModNone)
	waitPage(settingsDeletePage, false)
	if !hasPage(settingsPickerPage) {
		a.app.Stop()
		t.Fatal("first ESC dismissed the whole overlay, want only the confirm cancelled")
	}

	// Second ESC: dismisses the overlay and restores input focus.
	screen.InjectKey(tcell.KeyEscape, 0, tcell.ModNone)
	waitPage(settingsPickerPage, false)

	done := make(chan bool, 1)
	a.app.QueueUpdate(func() { done <- a.app.GetFocus() == a.input && calls == 0 })
	if !<-done {
		a.app.Stop()
		t.Fatal("after ESC-ESC: focus not restored to input, or a revoke fired")
	}
	a.app.Stop()
	if err := <-errc; err != nil {
		t.Fatalf("app.Run returned error: %v", err)
	}
}

// TestSettingsPicker_RevokeConfirmButtonRevokes drives the real key path end to end: r
// opens the confirm, Enter activates the default Revoke button, the seam is called for the
// highlighted grant, and its row is gone after the refresh.
func TestSettingsPicker_RevokeConfirmButtonRevokes(t *testing.T) {
	a := New(nil)
	grants := permissionsFixture()
	revoke, relist, calls := removingRevoke(&grants)

	screen := tcell.NewSimulationScreen("UTF-8")
	a.app.SetScreen(screen)
	errc := make(chan error, 1)
	go func() { errc <- a.app.Run() }()

	hasPage := func(name string) bool {
		open := false
		a.app.QueueUpdate(func() { open = a.pages.HasPage(name) })
		return open
	}
	waitPage := func(name string, want bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for hasPage(name) != want {
			if time.Now().After(deadline) {
				a.app.Stop()
				t.Fatalf("page %q present=%v not reached within 2s", name, want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	a.app.QueueUpdate(func() {
		a.app.SetFocus(a.input)
		openEntryPicker(a, relist(), revoke, relist)
	})
	waitPage(settingsPickerPage, true)

	screen.InjectKey(tcell.KeyRune, 'r', tcell.ModNone)
	waitPage(settingsDeletePage, true)
	// Enter activates the focused (first) button, "Revoke".
	screen.InjectKey(tcell.KeyEnter, 0, tcell.ModNone)
	waitPage(settingsDeletePage, false)

	done := make(chan bool, 1)
	a.app.QueueUpdate(func() {
		removed := true
		for i := 0; i < a.settingsPicker.list.GetItemCount(); i++ {
			if s, _ := a.settingsPicker.list.GetItemText(i); strings.Contains(s, "grep") {
				removed = false
			}
		}
		done <- len(*calls) == 1 && removed
	})
	if !<-done {
		a.app.Stop()
		t.Fatalf("Revoke button did not call the seam once and remove the row (calls=%v)", *calls)
	}
	a.app.Stop()
	if err := <-errc; err != nil {
		t.Fatalf("app.Run returned error: %v", err)
	}
}

// TestSettingsPicker_RevokeConfirmArrowSelectsCancel pins the arrow→button key routing that
// makes the confirmation navigable in a real terminal: the modal opens focused on the default
// "Revoke", → moves the selection to "Cancel", and Enter then activates Cancel — so no revoke
// fires, the highlighted row stays, and the overlay remains open. Without permissionsDeleteKeys
// the arrow is inert, Enter would activate Revoke, and this fails. (The reverse-video highlight
// itself is a visual property left to the required real-terminal gate.)
func TestSettingsPicker_RevokeConfirmArrowSelectsCancel(t *testing.T) {
	a := New(nil)
	grants := permissionsFixture()
	revoke, relist, calls := removingRevoke(&grants)

	screen := tcell.NewSimulationScreen("UTF-8")
	a.app.SetScreen(screen)
	errc := make(chan error, 1)
	go func() { errc <- a.app.Run() }()

	hasPage := func(name string) bool {
		open := false
		a.app.QueueUpdate(func() { open = a.pages.HasPage(name) })
		return open
	}
	waitPage := func(name string, want bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for hasPage(name) != want {
			if time.Now().After(deadline) {
				a.app.Stop()
				t.Fatalf("page %q present=%v not reached within 2s", name, want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	a.app.QueueUpdate(func() {
		a.app.SetFocus(a.input)
		openEntryPicker(a, relist(), revoke, relist)
	})
	waitPage(settingsPickerPage, true)

	screen.InjectKey(tcell.KeyRune, 'r', tcell.ModNone)
	waitPage(settingsDeletePage, true)
	// → moves the selection from Revoke to Cancel; Enter then activates the now-focused Cancel.
	screen.InjectKey(tcell.KeyRight, 0, tcell.ModNone)
	screen.InjectKey(tcell.KeyEnter, 0, tcell.ModNone)
	waitPage(settingsDeletePage, false)

	done := make(chan bool, 1)
	a.app.QueueUpdate(func() {
		done <- len(*calls) == 0 && a.settingsPickerOpen && a.settingsPicker.list.GetItemCount() == 2
	})
	if !<-done {
		a.app.Stop()
		t.Fatalf("arrow did not move selection to Cancel: revoke fired or overlay/rows changed (calls=%v)", *calls)
	}
	a.app.Stop()
	if err := <-errc; err != nil {
		t.Fatalf("app.Run returned error: %v", err)
	}
}

func TestSettingsPicker_DismissRemovesConfirmChildBeforeRestoringFocus(t *testing.T) {
	a := New(nil)
	captured := tview.NewBox()
	a.app.SetFocus(captured)

	grants := permissionsFixture()
	revoke, relist, _ := removingRevoke(&grants)
	openEntryPicker(a, relist(), revoke, relist)
	a.showSettingsDelete()
	if !a.pages.HasPage(settingsDeletePage) {
		t.Fatal("revoke confirmation not mounted; the teardown ordering is untested")
	}

	a.dismissSettingsPicker()

	if a.pages.HasPage(settingsDeletePage) {
		t.Error("revoke confirmation still mounted after dismissal")
	}
	if a.pages.HasPage(settingsPickerPage) {
		t.Error("permissions overlay still mounted after dismissal")
	}
	if a.app.GetFocus() != captured {
		t.Errorf("focus = %T, want the primitive captured at open", a.app.GetFocus())
	}
	if a.settingsPickerOpen || a.settingsPicker != nil || a.settingsPickerPrev != nil {
		t.Error("per-open picker state not cleared by dismissal")
	}

	other := tview.NewBox()
	a.app.SetFocus(other)
	a.dismissSettingsPicker()
	if a.app.GetFocus() != other {
		t.Errorf("repeated dismissal moved focus to %T; it must be inert", a.app.GetFocus())
	}
}

func TestSettingsPicker_DismissWithNoCapturedFocusFallsBackToInput(t *testing.T) {
	a := New(nil)
	openEntryPicker(a, permissionsFixture(), nil, nil)
	a.settingsPickerPrev = nil

	a.dismissSettingsPicker()

	if a.app.GetFocus() != a.input {
		t.Errorf("focus = %T, want the input area when nothing was captured", a.app.GetFocus())
	}
}

type fakeOpenRouterSettings struct {
	on                          bool
	dc, sort                    string
	activeProvider, activeModel string
	prices                      map[string]provider.MaxPrice
	quants                      map[string]provider.Quantization
	models                      []string
	err                         error
	quantErr                    error
	wrote                       []string
}

const (
	modelsEmptyRow      = "models: 0 configured"
	retentionDefaultRow = "session retention (days)   default"
)

func maxPriceWrite(model string, p provider.MaxPrice) string {
	return fmt.Sprintf("max_price[%s]=%+v", model, p)
}

func quantWrite(model string, q provider.Quantization) string {
	return fmt.Sprintf("quantizations[%s]=%+v", model, q)
}

func quantClear(model string) string {
	return "quantizations[" + model + "] cleared"
}

func (f *fakeOpenRouterSettings) record(write string, apply func()) error {
	f.wrote = append(f.wrote, write)
	if f.err != nil {
		return f.err
	}
	apply()
	return nil
}

func (f *fakeOpenRouterSettings) recordQuant(write string, apply func()) error {
	if f.quantErr != nil {
		f.wrote = append(f.wrote, write)
		return f.quantErr
	}
	return f.record(write, apply)
}

func (f *fakeOpenRouterSettings) seam() OpenRouterSettings {
	return OpenRouterSettings{
		Attribution: func() bool { return f.on },
		SetAttribution: func(v bool) error {
			return f.record(fmt.Sprintf("attribution=%t", v), func() { f.on = v })
		},
		DataCollection: func() string { return f.dc },
		SetDataCollection: func(v string) error {
			return f.record("data_collection="+v, func() { f.dc = v })
		},
		Sort: func() string { return f.sort },
		SetSort: func(v string) error {
			return f.record("sort="+v, func() { f.sort = v })
		},
		MaxPrice: func(model string) (provider.MaxPrice, bool) {
			p, ok := f.prices[model]
			return p, ok
		},
		MaxPrices: func() map[string]provider.MaxPrice { return maps.Clone(f.prices) },
		Models:    func() []string { return f.models },
		SetMaxPrice: func(model string, p provider.MaxPrice) error {
			return f.record(maxPriceWrite(model, p), func() {
				if !p.HasPrompt && !p.HasCompletion {
					delete(f.prices, model)
					return
				}
				if f.prices == nil {
					f.prices = map[string]provider.MaxPrice{}
				}
				f.prices[model] = p
			})
		},
		Quantizations: func() map[string]provider.Quantization { return maps.Clone(f.quants) },
		SetQuantization: func(model string, q provider.Quantization) error {
			return f.recordQuant(quantWrite(model, q), func() {
				if f.quants == nil {
					f.quants = map[string]provider.Quantization{}
				}
				f.quants[model] = q
			})
		},
		ClearQuantization: func(model string) error {
			return f.recordQuant(quantClear(model), func() { delete(f.quants, model) })
		},
		ActiveModel: func() (string, string) { return f.activeProvider, f.activeModel },
	}
}

func openSettingsTab(a *App, f *fakeOpenRouterSettings) {
	if f != nil {
		a.openRouterSettings = f.seam()
	}
	openEntryPicker(a, permissionsFixture(), nil, nil)
	a.settingsPicker.activeTab = permTabIndexOpenRouter
	a.renderSettingsTab()
}

func pressEnter(t *testing.T, a *App) {
	t.Helper()
	if ev := a.settingsPickerKeys(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone)); ev != nil {
		t.Fatal("Enter reached the list, want it consumed by the settings tab")
	}
}

func pressEnterOnRow(t *testing.T, a *App, row int) {
	t.Helper()
	a.settingsPicker.list.SetCurrentItem(row)
	pressEnter(t, a)
	if got := a.settingsPicker.list.GetCurrentItem(); got != row {
		t.Fatalf("cursor after Enter on row %d = %d, want it to stay on the acted row", row, got)
	}
}

func TestSettingsPicker_SettingsTabShowsLiveValues(t *testing.T) {
	for _, tc := range []struct {
		fake fakeOpenRouterSettings
		want []string
	}{
		{
			fake: fakeOpenRouterSettings{on: true, dc: "allow", sort: "default"},
			want: []string{"attribution   on", "data collection   allow", "sort   default", modelsEmptyRow},
		},
		{
			fake: fakeOpenRouterSettings{on: false, dc: "deny", sort: "latency"},
			want: []string{"attribution   off", "data collection   deny", "sort   latency", modelsEmptyRow},
		},
	} {
		a := New(nil)
		openSettingsTab(a, &tc.fake)
		assertRows(t, a, permTabIndexOpenRouter, tc.want)
	}
}

func TestSettingsPicker_SettingsTabWithoutSeamShowsDefaultsAndIsInert(t *testing.T) {
	a := New(nil)
	openSettingsTab(a, nil)
	want := []string{"attribution   on", "data collection   allow", "sort   default", modelsEmptyRow}
	assertRows(t, a, permTabIndexOpenRouter, want)

	for row := range want {
		pressEnterOnRow(t, a, row)
	}
	assertRows(t, a, permTabIndexOpenRouter, want)
	if a.NoticeText() != "" {
		t.Errorf("notice = %q, want none for an inert toggle", a.NoticeText())
	}
}

func TestSettingsPicker_EnterActsOnlyOnHighlightedRow(t *testing.T) {
	for row, want := range []string{"attribution=false", "data_collection=deny", "sort=throughput"} {
		a := New(nil)
		f := &fakeOpenRouterSettings{on: true, dc: "allow", sort: "default"}
		openSettingsTab(a, f)
		pressEnterOnRow(t, a, row)
		if len(f.wrote) != 1 || f.wrote[0] != want {
			t.Errorf("Enter on row %d wrote %v, want only %q", row, f.wrote, want)
		}
	}
}

func TestSettingsPicker_EnterTogglesAttributionThroughTheSeam(t *testing.T) {
	a := New(nil)
	f := &fakeOpenRouterSettings{on: true, dc: "allow", sort: "default"}
	openSettingsTab(a, f)

	pressEnter(t, a)
	if rows := permissionsRowsOnTab(a); rows[0] != "attribution   off" {
		t.Errorf("row after opting out = %q, want it off", rows[0])
	}
	if a.NoticeText() != "" {
		t.Errorf("notice = %q, want none on a successful toggle", a.NoticeText())
	}

	pressEnter(t, a)
	if rows := permissionsRowsOnTab(a); rows[0] != "attribution   on" {
		t.Errorf("row after opting back in = %q, want it on", rows[0])
	}
	if want := []string{"attribution=false", "attribution=true"}; !slices.Equal(f.wrote, want) {
		t.Fatalf("writes = %v, want %v", f.wrote, want)
	}

	for _, tab := range []int{0, permTabIndexFolders, permTabIndexHosts} {
		a.settingsPicker.activeTab = tab
		a.renderSettingsTab()
		if ev := a.settingsPickerKeys(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone)); ev == nil {
			t.Errorf("Enter consumed on grant tab %d, want it to reach the list", tab)
		}
	}
	if len(f.wrote) != 2 {
		t.Errorf("writes = %v, want Enter on a grant tab to write nothing", f.wrote)
	}
}

func TestSettingsPicker_DataCollectionFlipsAndWritesExplicitAllow(t *testing.T) {
	a := New(nil)
	f := &fakeOpenRouterSettings{on: true, dc: "allow", sort: "default"}
	openSettingsTab(a, f)

	for _, want := range []string{"deny", "allow"} {
		pressEnterOnRow(t, a, settingsRowDataCollection)
		if rows := permissionsRowsOnTab(a); rows[settingsRowDataCollection] != "data collection   "+want {
			t.Errorf("data collection row = %q, want %q", rows[settingsRowDataCollection], want)
		}
	}
	if want := []string{"data_collection=deny", "data_collection=allow"}; !slices.Equal(f.wrote, want) {
		t.Fatalf("writes = %v, want %v", f.wrote, want)
	}
}

func TestSettingsPicker_SortCyclesBackToDefault(t *testing.T) {
	a := New(nil)
	f := &fakeOpenRouterSettings{on: true, dc: "allow", sort: "default", activeProvider: "openrouter", activeModel: maxPriceModelID}
	openSettingsTab(a, f)

	for _, want := range []struct{ row, help string }{
		{"throughput", sortHelpThroughput},
		{"best value", sortHelpBestValue},
		{"default", sortHelpDefault},
	} {
		pressEnterOnRow(t, a, settingsRowSort)
		if rows := permissionsRowsOnTab(a); rows[settingsRowSort] != "sort   "+want.row {
			t.Errorf("sort row = %q, want %q", rows[settingsRowSort], want.row)
		}
		if got := permissionsHelp(a); got != want.help {
			t.Errorf("help after Enter to %s = %q, want %q", want.row, got, want.help)
		}
	}
	if want := []string{"sort=throughput", "sort=best_value", "sort=default"}; !slices.Equal(f.wrote, want) {
		t.Fatalf("writes = %v, want %v", f.wrote, want)
	}
}

const (
	sortHelpDefault    = "OpenRouter's normal routing: healthy providers, cheaper ones picked more often"
	sortHelpThroughput = "Fastest providers first, whatever the price"
	sortHelpBestValue  = "Fastest at typical speed or better, within 20% of the cheapest at that speed"
	sortHelpOther      = "Set in the settings file; Enter switches to default"
)

func permissionsHelp(a *App) string {
	return a.settingsPicker.help.GetText(false)
}

func TestSettingsPicker_SortRowShowsEachModeWithItsHelp(t *testing.T) {
	for _, tc := range []struct{ stored, row, help string }{
		{"default", "default", sortHelpDefault},
		{"throughput", "throughput", sortHelpThroughput},
		{"best_value", "best value", sortHelpBestValue},
		{"latency", "latency", sortHelpOther},
	} {
		a := New(nil)
		openSettingsTab(a, &fakeOpenRouterSettings{on: true, dc: "allow", sort: tc.stored, activeProvider: "openrouter", activeModel: maxPriceModelID})
		a.settingsPicker.list.SetCurrentItem(settingsRowSort)
		if rows := permissionsRowsOnTab(a); rows[settingsRowSort] != "sort   "+tc.row {
			t.Errorf("stored %s: sort row = %q, want %q", tc.stored, rows[settingsRowSort], tc.row)
		}
		if got := permissionsHelp(a); got != tc.help {
			t.Errorf("stored %s: help = %q, want %q", tc.stored, got, tc.help)
		}
	}
}

func TestSettingsPicker_HandSetLatencySortEnterGoesToDefault(t *testing.T) {
	a := New(nil)
	f := &fakeOpenRouterSettings{on: true, dc: "allow", sort: "latency"}
	openSettingsTab(a, f)

	pressEnterOnRow(t, a, settingsRowSort)

	if rows := permissionsRowsOnTab(a); rows[settingsRowSort] != "sort   default" {
		t.Errorf("sort row = %q, want default", rows[settingsRowSort])
	}
	if got := permissionsHelp(a); got != sortHelpDefault {
		t.Errorf("help = %q, want %q", got, sortHelpDefault)
	}
	if want := []string{"sort=default"}; !slices.Equal(f.wrote, want) {
		t.Fatalf("writes = %v, want %v", f.wrote, want)
	}
}

func TestSettingsPicker_HelpOnlyOnTheOpenRouterAndSettingsTabs(t *testing.T) {
	a := New(nil)
	a.openRouterSettings = (&fakeOpenRouterSettings{on: true, dc: "allow", sort: "throughput"}).seam()
	openEntryPicker(a, permissionsUnorderedFixture(), nil, nil)
	moveCursor := func(key tcell.Key) {
		a.settingsPicker.list.InputHandler()(tcell.NewEventKey(key, 0, tcell.ModNone), func(tview.Primitive) {})
	}
	want := func(tab, row int) string {
		if id, ok := settingsRowID(a.settingsPicker.deps, tab, row); ok {
			return rowHelpWant(id, sortHelpThroughput)
		}
		return ""
	}

	for tab := range permTabCount {
		if got := a.settingsPicker.activeTab; got != tab {
			t.Fatalf("activeTab = %d, want %d", got, tab)
		}
		for _, key := range []tcell.Key{tcell.KeyDown, tcell.KeyDown, tcell.KeyDown, tcell.KeyUp} {
			moveCursor(key)
			row := a.settingsPicker.list.GetCurrentItem()
			if got, w := permissionsHelp(a), want(tab, row); got != w {
				t.Errorf("help on tab %d row %d = %q, want %q", tab, row, got, w)
			}
		}
		if tab == permTabIndexOpenRouter && a.settingsPicker.list.GetCurrentItem() != settingsRowSort {
			t.Fatalf("openrouter cursor = %d, want the walk to end on the sort row", a.settingsPicker.list.GetCurrentItem())
		}
		a.settingsPickerKeys(tcell.NewEventKey(tcell.KeyTab, 0, tcell.ModNone))
		next := a.settingsPicker.activeTab
		if got, w := permissionsHelp(a), want(next, a.settingsPicker.list.GetCurrentItem()); got != w {
			t.Errorf("help after switching from tab %d to %d = %q, want %q", tab, next, got, w)
		}
	}
}

const (
	helpAttribution    = "Identify codemeld to OpenRouter on chat requests (app URL, name, categories)"
	helpDataCollection = "allow: may use providers that store or train on prompts; deny: avoid them"
	helpModels         = "Price caps and quantizations, per OpenRouter model; Enter edits them"
	helpRetention      = "Idle days before auto-deletion; pruning runs at a fresh launch, not on resume"
	helpConcurrency    = "Max tool calls and reads run at once in a turn; 1 runs them one at a time"
)

func rowHelpWant(id int, sortText string) string {
	return map[int]string{
		settingsRowAttribution:    helpAttribution,
		settingsRowDataCollection: helpDataCollection,
		settingsRowSort:           sortText,
		settingsRowModels:         helpModels,
		settingsRowRetention:      helpRetention,
		settingsRowConcurrency:    helpConcurrency,
	}[id]
}

var sortHelpVariants = []struct{ stored, help string }{
	{"default", sortHelpDefault},
	{"throughput", sortHelpThroughput},
	{"best_value", sortHelpBestValue},
	{"latency", sortHelpOther},
}

func openSettingsPickerOnTab(a *App, sort string, tab int) {
	NewSettingsPicker(a, (&fakeOpenRouterSettings{on: true, dc: "allow", sort: sort}).seam(), (&fakeRetention{days: 30}).seam()).
		Present(unlayeredPermissionRows(permissionsFixture()), SettingsDeps{})
	a.settingsPicker.activeTab = tab
	a.renderSettingsTab()
}

func TestSettingsPicker_EveryListedSettingsRowHasHelp(t *testing.T) {
	for _, tab := range []int{permTabIndexOpenRouter, permTabIndexSettings} {
		a := New(nil)
		openSettingsPickerOnTab(a, "default", tab)
		n := a.settingsPicker.list.GetItemCount()
		if n == 0 {
			t.Fatalf("tab %d lists no rows", tab)
		}
		for i := range n {
			a.settingsPicker.list.SetCurrentItem(i)
			a.updateRowHelp(i)
			if got := permissionsHelp(a); got == "" {
				t.Errorf("tab %d row %d: help is empty", tab, i)
			}
		}
	}
}

func TestSettingsPicker_RowHelpWording(t *testing.T) {
	type place struct{ tab, row int }
	type helpCase struct {
		sort string
		at   place
		want string
	}
	cases := []helpCase{
		{"default", place{permTabIndexOpenRouter, 0}, helpAttribution},
		{"default", place{permTabIndexOpenRouter, 1}, helpDataCollection},
		{"default", place{permTabIndexOpenRouter, 3}, helpModels},
		{"default", place{permTabIndexSettings, 0}, helpRetention},
	}
	for _, v := range sortHelpVariants {
		cases = append(cases, helpCase{v.stored, place{permTabIndexOpenRouter, 2}, v.help})
	}
	shown := map[place]string{}
	for _, tc := range cases {
		a := New(nil)
		openSettingsPickerOnTab(a, tc.sort, tc.at.tab)
		a.settingsPicker.list.SetCurrentItem(tc.at.row)
		a.updateRowHelp(tc.at.row)
		got := permissionsHelp(a)
		if got != tc.want {
			t.Errorf("sort %s, tab %d row %d: help = %q, want %q", tc.sort, tc.at.tab, tc.at.row, got, tc.want)
		}
		shown[tc.at] = got
	}
	if or, st := shown[place{permTabIndexOpenRouter, 0}], shown[place{permTabIndexSettings, 0}]; or == st {
		t.Errorf("openrouter row 0 and settings row 0 both show help %q, want each its own", or)
	}
}

func TestSettingsPicker_ModelsHelpIsTheSameWithOrWithoutAnOpenRouterModel(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*App)
	}{
		{"active openrouter model", func(a *App) {
			a.openRouterSettings = maxPriceSettings(nil).seam()
		}},
		{"no active model seam", func(a *App) {
			a.openRouterSettings = maxPriceSettings(nil).seam()
			a.openRouterSettings.ActiveModel = nil
		}},
		{"empty active model", func(a *App) {
			a.openRouterSettings = (&fakeOpenRouterSettings{on: true, dc: "allow", sort: "default"}).seam()
		}},
		{"non-openrouter provider", func(a *App) {
			a.openRouterSettings = (&fakeOpenRouterSettings{on: true, dc: "allow", sort: "default", activeProvider: "anthropic", activeModel: "claude"}).seam()
		}},
	} {
		a := New(nil)
		tc.setup(a)
		openEntryPicker(a, permissionsFixture(), nil, nil)
		a.settingsPicker.activeTab = permTabIndexOpenRouter
		a.renderSettingsTab()
		_, i := settingsRowPlace(SettingsDeps{}, settingsRowModels)
		a.settingsPicker.list.SetCurrentItem(i)
		a.updateRowHelp(i)
		if got := permissionsHelp(a); got != helpModels {
			t.Errorf("%s: models help = %q, want %q", tc.name, got, helpModels)
		}
	}
}

func TestSettingsPicker_RowHelpFitsTheHelpRowOfAnEightyColumnOverlay(t *testing.T) {
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	screen.SetSize(80, 24)
	check := func(sort string, id int, want string) {
		t.Helper()
		tab, i := settingsRowPlace(SettingsDeps{}, id)
		a := New(nil)
		openSettingsPickerOnTab(a, sort, tab)
		a.settingsPicker.list.SetCurrentItem(i)
		a.updateRowHelp(i)
		a.pages.SetRect(0, 0, 80, 24)
		a.pages.Draw(screen)
		screen.Show()
		rows := screenRows(screen)
		help := []rune(rows[21])
		if got := strings.TrimRight(string(help[1:79]), " "); got != want {
			t.Errorf("sort %s, row %d: help row = %q, want the whole help %q", sort, id, string(help), want)
		}
	}
	for _, id := range []int{settingsRowAttribution, settingsRowDataCollection, settingsRowModels, settingsRowRetention} {
		check("default", id, rowHelpWant(id, ""))
	}
	for _, v := range sortHelpVariants {
		check(v.stored, settingsRowSort, v.help)
	}
}

func TestSettingsPicker_FailedSettingWriteKeepsRowsAndNotifies(t *testing.T) {
	stored := []string{"attribution   on", "data collection   allow", "sort   default", modelsEmptyRow}
	for row, label := range []string{"attribution", "data collection", "sort"} {
		a := New(nil)
		f := &fakeOpenRouterSettings{on: true, dc: "allow", sort: "default", err: errors.New("write_error: no\nspace left")}
		openSettingsTab(a, f)

		pressEnterOnRow(t, a, row)

		if len(f.wrote) != 1 {
			t.Fatalf("row %d writes = %v, want exactly one attempt", row, f.wrote)
		}
		assertRows(t, a, permTabIndexOpenRouter, stored)
		if want := "couldn't change the openrouter " + label + " setting: write_error: no space left"; a.NoticeText() != want {
			t.Errorf("notice = %q, want %q", a.NoticeText(), want)
		}
	}
}

func TestSettingsPicker_RevokeAndShareKeysAreInertOnNonGrantTabs(t *testing.T) {
	for _, tab := range []int{permTabIndexOpenRouter, permTabIndexSettings} {
		for _, key := range []rune{'r', 's'} {
			var revoked, shared []PermissionRow
			a := New(nil)
			a.openRouterSettings = (&fakeOpenRouterSettings{on: true, dc: "allow", sort: "default"}).seam()
			a.openSettingsPicker(layeredRowsFixture(), SettingsDeps{
				Rows:     layeredRowsFixture,
				Revoke:   func(row PermissionRow) { revoked = append(revoked, row) },
				Share:    func(row PermissionRow) ShareResult { shared = append(shared, row); return ShareResult{} },
				Approved: true,
			}, SessionSettings{})
			a.settingsPicker.activeTab = tab
			a.renderSettingsTab()

			if ev := a.settingsPickerKeys(tcell.NewEventKey(tcell.KeyRune, key, tcell.ModNone)); ev != nil {
				t.Fatalf("tab %d: %c reached the list, want the picker to consume it", tab, key)
			}
			if a.pages.HasPage(settingsDeletePage) {
				t.Errorf("tab %d: %c opened a confirmation", tab, key)
			}
			if len(revoked) != 0 || len(shared) != 0 {
				t.Errorf("tab %d: %c called revoke %v / share %v", tab, key, revoked, shared)
			}
		}
	}
}

const maxPriceModelID = "meta-llama/llama-3.3-70b-instruct:free"

func maxPriceSettings(prices map[string]provider.MaxPrice) *fakeOpenRouterSettings {
	return &fakeOpenRouterSettings{on: true, dc: "allow", sort: "default", activeProvider: "openrouter", activeModel: maxPriceModelID, prices: prices}
}

func TestSettingsPicker_ModelsRowCountsTheCapsAndQuantizationsUnion(t *testing.T) {
	capA := provider.MaxPrice{Prompt: 1, HasPrompt: true}
	quant := provider.Quantization{Levels: []string{"fp8"}, Mode: "preferred"}
	for _, tc := range []struct {
		prices map[string]provider.MaxPrice
		quants map[string]provider.Quantization
		want   string
	}{
		{nil, nil, "models: 0 configured"},
		{map[string]provider.MaxPrice{"a/x": capA}, nil, "models: 1 configured"},
		{nil, map[string]provider.Quantization{"hand/edited": quant}, "models: 1 configured"},
		{map[string]provider.MaxPrice{"a/x": capA, "b/y": capA}, map[string]provider.Quantization{"a/x": quant, "c/z": quant}, "models: 3 configured"},
	} {
		a := New(nil)
		f := maxPriceSettings(tc.prices)
		f.quants = tc.quants
		openSettingsTab(a, f)
		if got := permissionsRowsOnTab(a)[settingsRowModels]; got != tc.want {
			t.Errorf("models row = %q, want %q", got, tc.want)
		}
	}
}

func modelDialogText(t *testing.T, a *App, width, height int) (string, []string) {
	t.Helper()
	ed := a.settingsPicker.maxPrice
	screen := drawPrimitive(t, a.pages, width, height)
	x, y, w, h := ed.form.GetRect()
	if x < 0 || y < 0 || x+w > width || y+h > height {
		t.Fatalf("dialog rect %d,%d %dx%d leaves the %dx%d screen", x, y, w, h, width, height)
	}
	cells, sw, _ := screen.GetContents()
	var lines []string
	for row := y + 1; row < y+h-1; row++ {
		var b strings.Builder
		for col := x + 1; col < x+w-1; col++ {
			if r := cells[row*sw+col].Runes; len(r) > 0 {
				b.WriteString(string(r))
			} else {
				b.WriteByte(' ')
			}
		}
		lines = append(lines, strings.TrimRight(b.String(), " "))
	}
	return strings.Join(strings.Fields(strings.Join(lines, " ")), " "), lines
}

func TestSettingsPicker_ModelDialogFitsEightyColumnsWithNoteAndError(t *testing.T) {
	const levelsHelp = "Quantizations to try, first to last; codemeld moves on when no provider serves one. Blank: any."
	const modeHelp = "If no provider serves selected levels: Preferred accepts any quantization, Required stops with an error."
	const msg = `levels: unknown level "fp9", expected one of int4, int8, fp4, mxfp4, nvfp4, fp6, fp8, mxfp8, fp16, bf16, fp32, unknown`
	a := New(nil)
	f := maxPriceSettings(map[string]provider.MaxPrice{maxPriceModelID: {Prompt: 1, HasPrompt: true}})
	openSettingsTab(a, f)
	pressEnterOnRow(t, a, settingsRowModels)
	tableKey(a, keyEv(tcell.KeyEnter))
	ed := a.settingsPicker.maxPrice
	if ed == nil {
		t.Fatal("Enter on the table opened no dialog")
	}

	text, lines := modelDialogText(t, a, 80, 24)
	if !strings.Contains(text, levelsHelp) || !strings.Contains(text, modeHelp) {
		t.Fatalf("dialog does not show both help lines in full:\n%s", strings.Join(lines, "\n"))
	}
	for i, prefix := range []string{"Input per million  $ 1", "Output per million $", "  provider list unavailable", "  provider list unavailable", "", "Quantization levels", "  Quantizations to try"} {
		if !strings.HasPrefix(lines[i], prefix) {
			t.Errorf("dialog line %d = %q, want it to start with %q", i, lines[i], prefix)
		}
	}

	ed.levels.SetText("fp9")
	sendFieldKey(a, ed.levels, tcell.KeyEnter)
	if len(f.wrote) != 0 || !a.pages.HasPage(openRouterModelsEditPage) {
		t.Fatalf("invalid levels wrote %v or closed the dialog", f.wrote)
	}
	text, lines = modelDialogText(t, a, 80, 24)
	if !strings.Contains(text, modeHelp+" "+msg) {
		t.Fatalf("dialog does not show the mode help and the whole error:\n%s", strings.Join(lines, "\n"))
	}
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, "save enter") {
		t.Errorf("last dialog line = %q, want the key footer still visible", last)
	}
}

func TestSettingsPicker_ModelDialogLayout(t *testing.T) {
	const model = "deepseek/deepseek-v4.1-flash-1017"
	want := []string{
		"Input per million  $ 0.3",
		"Output per million $ 1",
		"  Providers under caps: 39 of 39 (fp4 4, fp8 16, mxfp4 2, unknown 17)",
		"  Throughput under caps: no data",
		"",
		"Quantization levels  fp8 fp4 mxfp4",
		"  Quantizations to try, first to last; codemeld moves on when no provider serves one. Blank: any.",
		"  Total providers per level: fp4 4, fp8 16, mxfp4 2, unknown 17",
		"",
		"Quantization mode    ‹ Preferred ›",
		"  If no provider serves selected levels: Preferred accepts any quantization, Required stops with an",
		"  error.",
		"",
		"save enter   next field tab   mode \u2190/\u2192   esc back",
	}
	a := New(nil)
	f := maxPriceSettings(map[string]provider.MaxPrice{model: {Prompt: 0.3, HasPrompt: true, Completion: 1, HasCompletion: true}})
	f.quants = map[string]provider.Quantization{model: {Levels: []string{"fp8", "fp4", "mxfp4"}, Mode: "preferred"}}
	openSettingsTab(a, f)
	q := &fakeHostQuantizations{offers: countedOffers(map[string]int{"fp4": 4, "fp8": 16, "mxfp4": 2, "unknown": 17}), state: provider.OpenRouterHostsReady}
	a.openRouterSettings.HostQuantizations = q.query
	pressEnterOnRow(t, a, settingsRowModels)
	ed := openEditor(t, a, model)

	_, lines := modelDialogText(t, a, 103, 30)
	if !slices.Equal(lines, want) {
		t.Fatalf("dialog lines:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}

	screen := drawPrimitive(t, a.pages, 103, 30)
	cells, sw, _ := screen.GetContents()
	x, y, _, _ := ed.form.GetRect()
	for i, line := range want {
		_, _, attrs := cells[(y+1+i)*sw+x+3].Style.Decompose()
		if dim := attrs&tcell.AttrDim != 0; dim != strings.HasPrefix(line, "  ") {
			t.Errorf("dialog line %d %q drawn dim = %v", i, line, dim)
		}
	}
}

func TestSettingsPicker_ModelDialogCountsProvidersUnderCaps(t *testing.T) {
	offers := []provider.OpenRouterHostOffer{
		{Quantization: "fp8", PromptPerM: 0.2, CompletionPerM: 0.8, Priced: true},
		{Quantization: "fp8", PromptPerM: 0.5, CompletionPerM: 2, Priced: true},
		{Quantization: "fp4", PromptPerM: 0.1, CompletionPerM: 0.3, Priced: true},
		{Quantization: "", PromptPerM: 0.3, CompletionPerM: 1, Priced: true},
		{Quantization: "fp4"},
	}
	for _, tc := range []struct {
		name, prompt, completion string
		state                    provider.OpenRouterHostsState
		want                     string
	}{
		{"both caps blank", "", "", provider.OpenRouterHostsReady, "Providers under caps: 5 of 5 (fp4 2, fp8 2, unspecified 1)"},
		{"input cap only", "0.3", "", provider.OpenRouterHostsReady, "Providers under caps: 3 of 5 (fp4 1, fp8 1, unspecified 1)"},
		{"output cap only", "", "1", provider.OpenRouterHostsReady, "Providers under caps: 3 of 5 (fp4 1, fp8 1, unspecified 1)"},
		{"both caps", "0.3", "0.8", provider.OpenRouterHostsReady, "Providers under caps: 2 of 5 (fp4 1, fp8 1)"},
		{"cap below every price", "0.05", "", provider.OpenRouterHostsReady, "Providers under caps: 0 of 5"},
		{"invalid input cap", "abc", "1", provider.OpenRouterHostsReady, "Providers under caps: enter a valid price"},
		{"invalid output cap", "0.3", "-1", provider.OpenRouterHostsReady, "Providers under caps: enter a valid price"},
		{"pending", "0.3", "", provider.OpenRouterHostsPending, "checking providers…"},
		{"failed", "0.3", "", provider.OpenRouterHostsFailed, "provider list unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			f := maxPriceSettings(map[string]provider.MaxPrice{maxPriceModelID: {}})
			openSettingsTab(a, f)
			a.openRouterSettings.HostQuantizations = (&fakeHostQuantizations{offers: offers, state: tc.state}).query
			pressEnterOnRow(t, a, settingsRowModels)
			ed := openEditor(t, a, maxPriceModelID)
			ed.prompt.SetText(tc.prompt)
			ed.completion.SetText(tc.completion)
			if got := ed.underCapsText; got != tc.want {
				t.Errorf("under-caps line = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("typing into a cap updates the line without saving", func(t *testing.T) {
		a := New(nil)
		f := maxPriceSettings(map[string]provider.MaxPrice{maxPriceModelID: {Prompt: 0.3, HasPrompt: true}})
		openSettingsTab(a, f)
		a.openRouterSettings.HostQuantizations = (&fakeHostQuantizations{offers: offers, state: provider.OpenRouterHostsReady}).query
		pressEnterOnRow(t, a, settingsRowModels)
		ed := openEditor(t, a, maxPriceModelID)
		if text, _ := modelDialogText(t, a, 100, 30); !strings.Contains(text, "Providers under caps: 3 of 5 (fp4 1, fp8 1, unspecified 1)") {
			t.Fatalf("dialog before typing:\n%s", text)
		}
		for _, r := range "0.8" {
			ed.completion.InputHandler()(runeKey(r), func(p tview.Primitive) { a.app.SetFocus(p) })
		}
		if text, _ := modelDialogText(t, a, 100, 30); !strings.Contains(text, "Providers under caps: 2 of 5 (fp4 1, fp8 1)") {
			t.Errorf("dialog after typing an output cap:\n%s", text)
		}
		if len(f.wrote) != 0 || a.settingsPicker.maxPrice != ed {
			t.Errorf("typing wrote %v or closed the dialog", f.wrote)
		}
	})
}

var requiredModeOffers = []provider.OpenRouterHostOffer{
	{Quantization: "fp8", PromptPerM: 0.1, CompletionPerM: 0.1, Priced: true},
	{Quantization: "mxfp8", PromptPerM: 0.1, CompletionPerM: 0.1, Priced: true},
	{Quantization: "fp4", PromptPerM: 0.1, CompletionPerM: 0.1, Priced: true},
	{Quantization: "mxfp4", PromptPerM: 0.1, CompletionPerM: 0.1, Priced: true},
	{Quantization: "nvfp4", PromptPerM: 0.1, CompletionPerM: 0.1, Priced: true},
	{Quantization: "unknown", PromptPerM: 0.1, CompletionPerM: 0.1, Priced: true},
	{Quantization: "", PromptPerM: 0.1, CompletionPerM: 0.1, Priced: true},
	{Quantization: "bf16", PromptPerM: 0.1, CompletionPerM: 0.1, Priced: true},
	{Quantization: "fp8", PromptPerM: 5, CompletionPerM: 5, Priced: true},
}

func openRequiredModeEditor(t *testing.T, a *App, quant provider.Quantization) *maxPriceEditor {
	t.Helper()
	f := maxPriceSettings(map[string]provider.MaxPrice{maxPriceModelID: {Prompt: 1, HasPrompt: true}})
	f.quants = map[string]provider.Quantization{maxPriceModelID: quant}
	openSettingsTab(a, f)
	a.openRouterSettings.HostQuantizations = (&fakeHostQuantizations{offers: requiredModeOffers, state: provider.OpenRouterHostsReady}).query
	pressEnterOnRow(t, a, settingsRowModels)
	return openEditor(t, a, maxPriceModelID)
}

func TestSettingsPicker_ModelDialogRequiredModeCountsOnlyListedLevels(t *testing.T) {
	const all = "Providers under caps: 8 of 9 (bf16 1, fp4 1, fp8 1, mxfp4 1, mxfp8 1, nvfp4 1, unknown 1, unspecified 1)"
	for _, tc := range []struct {
		name, mode, levels, want string
	}{
		{"required listed levels", "Required", "fp8 fp4 mxfp4", "Providers under caps: 5 of 9 (fp4 1, fp8 1, mxfp4 1, mxfp8 1, nvfp4 1)"},
		{"required with unknown listed", "Required", "fp8 unknown", "Providers under caps: 4 of 9 (fp8 1, mxfp8 1, unknown 1, unspecified 1)"},
		{"required unlisted level", "Required", "fp9", "Providers under caps: 0 of 9"},
		{"required blank levels", "Required", "  ", all},
		{"preferred", "Preferred", "fp8 fp4 mxfp4", all},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			ed := openRequiredModeEditor(t, a, provider.Quantization{Levels: []string{"bf16"}, Mode: strings.ToLower(tc.mode)})
			ed.levels.SetText(tc.levels)
			if got := ed.underCapsText; got != tc.want {
				t.Errorf("under-caps line = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSettingsPicker_ModelDialogUnderCapsFollowsModeAndLevels(t *testing.T) {
	a := New(nil)
	ed := openRequiredModeEditor(t, a, provider.Quantization{Levels: []string{"fp8"}, Mode: "preferred"})
	expect := func(want string) {
		t.Helper()
		if text, lines := modelDialogText(t, a, 120, 30); !strings.Contains(text, want) {
			t.Fatalf("dialog does not show %q:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	expect("Providers under caps: 8 of 9 (bf16 1, fp4 1, fp8 1, mxfp4 1, mxfp8 1, nvfp4 1, unknown 1, unspecified 1)")

	a.app.SetFocus(ed.mode)
	sendFocusedKey(a, keyEv(tcell.KeyRight))
	expect("Providers under caps: 2 of 9 (fp8 1, mxfp8 1)")

	a.app.SetFocus(ed.levels)
	for _, r := range " fp4" {
		sendFocusedKey(a, runeKey(r))
	}
	if ed.levels.GetText() != "fp8 fp4" {
		t.Fatalf("levels field = %q after typing", ed.levels.GetText())
	}
	expect("Providers under caps: 5 of 9 (fp4 1, fp8 1, mxfp4 1, mxfp8 1, nvfp4 1)")

	a.app.SetFocus(ed.mode)
	sendFocusedKey(a, runeKey(' '))
	expect("Providers under caps: 8 of 9 (bf16 1, fp4 1, fp8 1, mxfp4 1, mxfp8 1, nvfp4 1, unknown 1, unspecified 1)")
}

var throughputOffers = []provider.OpenRouterHostOffer{
	{Quantization: "fp8", PromptPerM: 0.1, CompletionPerM: 0.2, Priced: true, P50Throughput: 40.4, HasThroughput: true},
	{Quantization: "fp8", PromptPerM: 0.2, CompletionPerM: 0.3, Priced: true, P50Throughput: 120.6, HasThroughput: true},
	{Quantization: "fp4", PromptPerM: 1, CompletionPerM: 2, Priced: true, P50Throughput: 300, HasThroughput: true},
	{Quantization: "", PromptPerM: 0.1, CompletionPerM: 0.1, Priced: true},
	{Quantization: "fp8", P50Throughput: 900, HasThroughput: true},
}

func TestRenderUnderCaps_Throughput(t *testing.T) {
	for _, tc := range []struct {
		name, prompt, completion string
		offers                   []provider.OpenRouterHostOffer
		state                    provider.OpenRouterHostsState
		required                 []string
		want                     string
	}{
		{"range with no caps", "", "", throughputOffers, provider.OpenRouterHostsReady, nil, "Throughput under caps: 40\u2013900 tps"},
		{"offers above a cap excluded", "0.5", "", throughputOffers, provider.OpenRouterHostsReady, nil, "Throughput under caps: 40\u2013121 tps"},
		{"single offer", "0.15", "", throughputOffers, provider.OpenRouterHostsReady, nil, "Throughput under caps: 40 tps"},
		{"single value after rounding", "", "", []provider.OpenRouterHostOffer{
			{Quantization: "fp8", P50Throughput: 39.6, HasThroughput: true},
			{Quantization: "fp8", P50Throughput: 40.4, HasThroughput: true},
		}, provider.OpenRouterHostsReady, nil, "Throughput under caps: 40 tps"},
		{"required level filter", "", "", throughputOffers, provider.OpenRouterHostsReady, []string{"fp4"}, "Throughput under caps: 300 tps"},
		{"no throughput data", "0.1", "0.1", throughputOffers, provider.OpenRouterHostsReady, nil, "Throughput under caps: no data"},
		{"invalid cap", "abc", "", throughputOffers, provider.OpenRouterHostsReady, nil, "Throughput under caps: enter a valid price"},
		{"pending", "", "", nil, provider.OpenRouterHostsPending, nil, "checking providers\u2026"},
		{"failed", "", "", nil, provider.OpenRouterHostsFailed, nil, "provider list unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, got := renderUnderCaps(tc.offers, tc.state, tc.prompt, tc.completion, tc.required); got != tc.want {
				t.Errorf("throughput line = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSettingsPicker_ModelDialogThroughputLineFollowsCaps(t *testing.T) {
	a := New(nil)
	openSettingsTab(a, maxPriceSettings(map[string]provider.MaxPrice{maxPriceModelID: {}}))
	a.openRouterSettings.HostQuantizations = (&fakeHostQuantizations{offers: throughputOffers, state: provider.OpenRouterHostsReady}).query
	pressEnterOnRow(t, a, settingsRowModels)
	ed := openEditor(t, a, maxPriceModelID)
	expect := func(want string) {
		t.Helper()
		_, lines := modelDialogText(t, a, 100, 30)
		i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "  Providers under caps:") })
		if i < 0 || i+1 >= len(lines) || lines[i+1] != want {
			t.Fatalf("line below the under-caps line is not %q:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	expect("  Throughput under caps: 40\u2013900 tps")
	for _, r := range "0.5" {
		ed.prompt.InputHandler()(runeKey(r), func(p tview.Primitive) { a.app.SetFocus(p) })
	}
	expect("  Throughput under caps: 40\u2013121 tps")
}

func TestSettingsPicker_ModelDialogModeValueReversedOnlyWhileFocused(t *testing.T) {
	a := New(nil)
	openSettingsTab(a, maxPriceSettings(map[string]provider.MaxPrice{maxPriceModelID: {}}))
	pressEnterOnRow(t, a, settingsRowModels)
	ed := openEditor(t, a, maxPriceModelID)
	modeValueReversed := func() bool {
		t.Helper()
		screen := drawPrimitive(t, a.pages, 100, 30)
		cells, sw, _ := screen.GetContents()
		x, y, _, _ := ed.mode.GetRect()
		cell := cells[y*sw+x+utf8.RuneCountInString("Quantization mode    ‹ ")]
		if string(cell.Runes) != "P" {
			t.Fatalf("mode value cell = %q, want the first letter of Preferred", string(cell.Runes))
		}
		_, _, attrs := cell.Style.Decompose()
		return attrs&tcell.AttrReverse != 0
	}
	if modeValueReversed() {
		t.Fatal("mode value drawn reversed before it has focus")
	}
	a.app.SetFocus(ed.mode)
	if !modeValueReversed() {
		t.Fatal("focused mode value not drawn reversed")
	}
	sendFocusedKey(a, keyEv(tcell.KeyTab))
	if a.app.GetFocus() != ed.prompt {
		t.Fatal("tab did not move focus off the mode")
	}
	if modeValueReversed() {
		t.Error("mode value still drawn reversed after focus left it")
	}
}

func TestSettingsPicker_ModelDialogTakesTheScreenWidth(t *testing.T) {
	for _, width := range []int{80, 160} {
		a := New(nil)
		openSettingsTab(a, maxPriceSettings(map[string]provider.MaxPrice{maxPriceModelID: {Prompt: 1, HasPrompt: true}}))
		pressEnterOnRow(t, a, settingsRowModels)
		tableKey(a, keyEv(tcell.KeyEnter))
		ed := a.settingsPicker.maxPrice
		if ed == nil {
			t.Fatal("Enter on the table opened no dialog")
		}
		drawPrimitive(t, a.pages, width, 24)
		if _, _, w, _ := ed.form.GetRect(); w != width {
			t.Errorf("dialog width = %d on a %d-column screen, want %d", w, width, width)
		}
	}
}

func sendFieldKey(a *App, field *tview.InputField, key tcell.Key) {
	field.InputHandler()(tcell.NewEventKey(key, 0, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
}

func settingsEditorTitle(t *testing.T, a *App, page string) string {
	t.Helper()
	flex, ok := a.pages.GetPage(page).(*tview.Flex)
	if !ok {
		t.Fatal("no editor open")
	}
	return flex.GetItem(1).(*tview.Flex).GetItem(1).(*tview.Flex).GetTitle()
}

func TestSettingsPicker_RetentionEditorKeepsItsTitle(t *testing.T) {
	b := New(nil)
	openRetentionTab(t, b, &fakeRetention{days: 30})
	pressEnterOnRow(t, b, 0)
	if got, want := settingsEditorTitle(t, b, settingsDeletePage), " session retention (days) "; got != want {
		t.Errorf("retention editor title = %q, want %q", got, want)
	}
}

type fakeRetention struct {
	days  int
	err   error
	wrote []int
}

func (f *fakeRetention) seam() SessionSettings {
	return SessionSettings{
		RetentionDays: func() int { return f.days },
		SetRetentionDays: func(days int) error {
			f.wrote = append(f.wrote, days)
			if f.err != nil {
				return f.err
			}
			f.days = days
			return nil
		},
	}
}

func openRetentionTab(t *testing.T, a *App, f *fakeRetention) {
	t.Helper()
	NewSettingsPicker(a, OpenRouterSettings{}, f.seam()).Present(unlayeredPermissionRows(permissionsFixture()), SettingsDeps{})
	a.stepSettingsTab(-1)
	if a.settingsPicker.activeTab != permTabIndexSettings {
		t.Fatalf("active tab = %d, want the settings tab", a.settingsPicker.activeTab)
	}
}

func retentionRow(a *App) string {
	return permissionsRowsOnTab(a)[0]
}

func submitRetentionEditor(t *testing.T, a *App, text string) {
	t.Helper()
	pressEnterOnRow(t, a, 0)
	field := a.settingsPicker.retention
	if !a.pages.HasPage(settingsDeletePage) || field == nil || a.app.GetFocus() != field {
		t.Fatal("Enter on the retention row opened no focused editor")
	}
	field.SetText(text)
	sendFieldKey(a, field, tcell.KeyEnter)
}

func answerRetentionConfirm(t *testing.T, a *App, key tcell.Key) {
	t.Helper()
	modal, ok := a.pages.GetPage(settingsDeletePage).(*tview.Modal)
	if !ok {
		t.Fatal("no confirmation open")
	}
	modal.InputHandler()(tcell.NewEventKey(key, 0, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
}

func TestSettingsPicker_SettingsTabListsOnlyRetention(t *testing.T) {
	a := New(nil)
	openRetentionTab(t, a, &fakeRetention{days: 30})
	assertRows(t, a, permTabIndexSettings, []string{"session retention (days)   30"})
}

func TestSettingsPicker_EnterOnRetentionNeverTogglesAttribution(t *testing.T) {
	a := New(nil)
	or := &fakeOpenRouterSettings{on: true, dc: "allow", sort: "default"}
	f := &fakeRetention{days: 30}
	NewSettingsPicker(a, or.seam(), f.seam()).Present(unlayeredPermissionRows(permissionsFixture()), SettingsDeps{})
	a.stepSettingsTab(-1)

	pressEnterOnRow(t, a, 0)
	if !a.pages.HasPage(settingsDeletePage) || a.settingsPicker.retention == nil {
		t.Fatal("Enter on the retention row opened no retention editor")
	}
	if len(or.wrote) != 0 || len(f.wrote) != 0 {
		t.Errorf("Enter on the retention row wrote %v / %v, want nothing before submit", or.wrote, f.wrote)
	}
	a.cancelSettingsDelete()
	submitRetentionEditor(t, a, "45")
	if len(or.wrote) != 0 || !slices.Equal(f.wrote, []int{45}) {
		t.Errorf("writes = %v / %v, want only retention 45", or.wrote, f.wrote)
	}
	assertRows(t, a, permTabIndexSettings, []string{"session retention (days)   45"})
}

func TestSettingsPicker_RetentionEditorRaisesWithoutConfirm(t *testing.T) {
	for _, text := range []string{"45", " 30 "} {
		a := New(nil)
		f := &fakeRetention{days: 30}
		openRetentionTab(t, a, f)

		pressEnterOnRow(t, a, 0)
		if got := a.settingsPicker.retention.GetText(); got != "30" {
			t.Fatalf("editor text = %q, want the current value", got)
		}
		a.cancelSettingsDelete()
		submitRetentionEditor(t, a, text)

		want := strings.TrimSpace(text)
		if len(f.wrote) != 1 || strconv.Itoa(f.wrote[0]) != want {
			t.Fatalf("%q writes = %v, want one write of %s", text, f.wrote, want)
		}
		if a.pages.HasPage(settingsDeletePage) {
			t.Fatalf("%q left a page open, want no confirmation when not lowering", text)
		}
		if got := retentionRow(a); got != "session retention (days)   "+want {
			t.Errorf("retention row = %q, want %s", got, want)
		}
		if a.app.GetFocus() != a.settingsPicker.list || a.settingsPicker.list.GetCurrentItem() != 0 {
			t.Error("submit did not return focus to the retention row")
		}
		if a.NoticeText() != "" {
			t.Errorf("notice = %q, want none", a.NoticeText())
		}
	}
}

func TestSettingsPicker_RetentionEditorRejectsInvalidInput(t *testing.T) {
	for _, text := range []string{"abc", "0", "-1", "", "1.5", "9223372036854775808"} {
		a := New(nil)
		f := &fakeRetention{days: 30}
		openRetentionTab(t, a, f)

		submitRetentionEditor(t, a, text)

		if len(f.wrote) != 0 {
			t.Errorf("%q writes = %v, want none", text, f.wrote)
		}
		if a.pages.HasPage(settingsDeletePage) {
			t.Errorf("%q left a page open", text)
		}
		if want := fmt.Sprintf("couldn't change the session retention (days) setting: %q is not a whole number of at least 1", text); a.NoticeText() != want {
			t.Errorf("notice = %q, want %q", a.NoticeText(), want)
		}
		if got := retentionRow(a); got != "session retention (days)   30" {
			t.Errorf("retention row = %q, want it unchanged", got)
		}
	}
}

func TestSettingsPicker_RetentionLoweringAsksFirst(t *testing.T) {
	a := New(nil)
	f := &fakeRetention{days: 30}
	openRetentionTab(t, a, f)

	submitRetentionEditor(t, a, "14")
	if len(f.wrote) != 0 {
		t.Fatalf("writes before confirmation = %v, want none", f.wrote)
	}
	answerRetentionConfirm(t, a, tcell.KeyEscape)
	if len(f.wrote) != 0 || a.pages.HasPage(settingsDeletePage) {
		t.Fatalf("cancel wrote %v or left the confirmation open", f.wrote)
	}
	if got := retentionRow(a); got != "session retention (days)   30" {
		t.Errorf("retention row after cancel = %q, want it unchanged", got)
	}
	if a.app.GetFocus() != a.settingsPicker.list {
		t.Error("cancel did not refocus the settings list")
	}

	submitRetentionEditor(t, a, "14")
	answerRetentionConfirm(t, a, tcell.KeyEnter)
	if !slices.Equal(f.wrote, []int{14}) {
		t.Fatalf("writes after confirming = %v, want [14]", f.wrote)
	}
	if a.pages.HasPage(settingsDeletePage) {
		t.Fatal("confirming left the confirmation open")
	}
	if got := retentionRow(a); got != "session retention (days)   14" {
		t.Errorf("retention row after confirming = %q, want 14", got)
	}
	if a.app.GetFocus() != a.settingsPicker.list || a.settingsPicker.list.GetCurrentItem() != 0 {
		t.Error("confirming did not return focus to the retention row")
	}
}

func TestRetentionConfirmText(t *testing.T) {
	want := "Sessions not updated in the last 14 days become eligible for automatic deletion at the next fresh interactive launch. Resuming a session does not start pruning."
	if got := retentionConfirmText(14); got != want {
		t.Errorf("retentionConfirmText(14) = %q, want %q", got, want)
	}
}

func TestSettingsPicker_RetentionFailedWriteKeepsRowAndNotifies(t *testing.T) {
	a := New(nil)
	f := &fakeRetention{days: 30, err: errors.New("write_error: no\nspace left")}
	openRetentionTab(t, a, f)

	submitRetentionEditor(t, a, "60")

	if !slices.Equal(f.wrote, []int{60}) {
		t.Fatalf("writes = %v, want exactly one attempt", f.wrote)
	}
	if got := retentionRow(a); got != "session retention (days)   30" {
		t.Errorf("retention row = %q, want the getter's value", got)
	}
	if want := "couldn't change the session retention (days) setting: write_error: no space left"; a.NoticeText() != want {
		t.Errorf("notice = %q, want %q", a.NoticeText(), want)
	}
}

func TestSettingsFooterHint_NamesTheToggleKey(t *testing.T) {
	for _, want := range []string{"tab switch", "revoke r", "toggle enter", "esc close"} {
		if !strings.Contains(settingsFooterHint, want) {
			t.Errorf("footer hint = %q, want it to mention %q", settingsFooterHint, want)
		}
	}
}

const (
	shareLocalPath   = "/proj/.codemeld/settings.local.yaml"
	shareProjectPath = "/proj/.codemeld/settings.yaml"
	shareGlobalPath  = "/home/me/.codemeld/global/settings.yaml"
)

var (
	shareFolderGrant  = permissions.PermissionEntry{Kind: "tool", Subject: permissions.CapabilityRead, PathScope: "/proj", GrantKind: "folder"}
	shareHostGrant    = permissions.PermissionEntry{Kind: "tool", Subject: "web_fetch", HostScope: "docs.example.com", GrantKind: "project"}
	shareGlobalGrant  = permissions.PermissionEntry{Kind: "tool", Subject: "grep", PathScope: "*", GrantKind: "global"}
	shareSessionGrant = permissions.PermissionEntry{Kind: "literal", Subject: "npm test", PathScope: "/proj", GrantKind: "session"}

	localFolderRow   = PermissionRow{Entry: shareFolderGrant, Layer: permissions.LayerLocal, Path: shareLocalPath}
	projectFolderRow = PermissionRow{Entry: shareFolderGrant, Layer: permissions.LayerProject, Path: shareProjectPath}
	localHostRow     = PermissionRow{Entry: shareHostGrant, Layer: permissions.LayerLocal, Path: shareLocalPath}
	globalRow        = PermissionRow{Entry: shareGlobalGrant, Layer: permissions.LayerGlobal, Path: shareGlobalPath}
	sessionRow       = PermissionRow{Entry: shareSessionGrant}
	localMCPRow      = PermissionRow{Entry: permissions.PermissionEntry{Kind: "tool", Subject: "mcp__docs__*", GrantKind: "project"}, Layer: permissions.LayerLocal, Path: shareLocalPath}
)

func layeredRowsFixture() []PermissionRow {
	return []PermissionRow{localFolderRow, projectFolderRow, localHostRow, globalRow, sessionRow}
}

func selectPermissionRow(t *testing.T, a *App, row PermissionRow) {
	t.Helper()
	if !a.SelectPermissionForTest(row.Entry) {
		t.Fatalf("no tab lists %+v", row.Entry)
	}
	for i, r := range a.settingsPicker.activeRows() {
		if samePermissionRow(r, row) {
			a.settingsPicker.list.SetCurrentItem(i)
			return
		}
	}
	t.Fatalf("row %+v not listed", row)
}

func TestSettingsPicker_RowsShowLayerKindAndPath(t *testing.T) {
	a := New(nil)
	var revoked []PermissionRow
	a.openSettingsPicker(layeredRowsFixture(), SettingsDeps{
		Rows:   layeredRowsFixture,
		Revoke: func(row PermissionRow) { revoked = append(revoked, row) },
	}, SessionSettings{})

	read := "allow reading/searching (read + grep + glob + list + tree + file_count) — in /proj"
	for _, tc := range []struct {
		tab  int
		want []string
	}{
		{tab: 0, want: []string{"allow the grep tool — globally — " + shareGlobalPath + " [global]"}},
		{tab: permTabIndexFolders, want: []string{
			read + " — " + shareLocalPath + " [local]",
			read + " — " + shareProjectPath + " [project]",
			"run npm test — in /proj",
		}},
		{tab: permTabIndexHosts, want: []string{"allow the web_fetch tool — docs.example.com — " + shareLocalPath + " [local]"}},
	} {
		a.settingsPicker.activeTab = tc.tab
		a.renderSettingsTab()
		assertRows(t, a, tc.tab, tc.want)
	}

	selectPermissionRow(t, a, sessionRow)
	a.applySettingsRevoke(sessionRow)
	if len(revoked) != 1 || revoked[0] != sessionRow {
		t.Fatalf("revoked %+v, want the unlayered session row %+v", revoked, sessionRow)
	}
}

func TestSettingsPicker_ShareOfferedOnlyOnApprovedLocalRow(t *testing.T) {
	share := func(PermissionRow) ShareResult { return ShareResult{} }
	for _, tc := range []struct {
		name     string
		rows     []PermissionRow
		tab      int
		selected *PermissionRow
		approved bool
		share    func(PermissionRow) ShareResult
		offered  bool
	}{
		{name: "approved local folder row", rows: layeredRowsFixture(), selected: &localFolderRow, approved: true, share: share, offered: true},
		{name: "approved local host row", rows: layeredRowsFixture(), selected: &localHostRow, approved: true, share: share, offered: true},
		{name: "project row", rows: layeredRowsFixture(), selected: &projectFolderRow, approved: true, share: share},
		{name: "approved local MCP row", rows: append(layeredRowsFixture(), localMCPRow), selected: &localMCPRow, approved: true, share: share},
		{name: "global row", rows: layeredRowsFixture(), selected: &globalRow, approved: true, share: share},
		{name: "unlayered session row", rows: layeredRowsFixture(), selected: &sessionRow, approved: true, share: share},
		{name: "empty tab placeholder", rows: []PermissionRow{localFolderRow}, tab: permTabIndexHosts, approved: true, share: share},
		{name: "openrouter tab", rows: layeredRowsFixture(), tab: permTabIndexOpenRouter, approved: true, share: share},
		{name: "settings tab", rows: layeredRowsFixture(), tab: permTabIndexSettings, approved: true, share: share},
		{name: "local row without an explicit approval", rows: layeredRowsFixture(), selected: &localFolderRow, share: share},
		{name: "local row with no share seam", rows: layeredRowsFixture(), selected: &localFolderRow, approved: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sharedFile := filepath.Join(t.TempDir(), "settings.yaml")
			const seed = "permissions: []\n"
			if err := os.WriteFile(sharedFile, []byte(seed), 0o600); err != nil {
				t.Fatal(err)
			}
			var shared []PermissionRow
			var seam func(PermissionRow) ShareResult
			if tc.share != nil {
				seam = func(row PermissionRow) ShareResult {
					shared = append(shared, row)
					if err := os.WriteFile(sharedFile, []byte("permissions: [shared]\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					return tc.share(row)
				}
			}
			a := New(nil)
			a.openSettingsPicker(tc.rows, SettingsDeps{
				Rows: func() []PermissionRow { return tc.rows }, Share: seam, Approved: tc.approved, Boundary: "project-root",
			}, SessionSettings{})
			if tc.selected != nil {
				selectPermissionRow(t, a, *tc.selected)
			} else {
				a.settingsPicker.activeTab = tc.tab
				a.renderSettingsTab()
			}

			wantHint := settingsFooterHint
			if tc.offered {
				wantHint = settingsShareFooterHint
			}
			if got := a.settingsPicker.footer.GetText(false); got != wantHint {
				t.Fatalf("footer = %q, want %q", got, wantHint)
			}

			if ev := a.settingsPickerKeys(tcell.NewEventKey(tcell.KeyRune, 's', tcell.ModNone)); ev != nil {
				t.Fatal("s reached the list, want the picker to consume it")
			}
			if got := a.pages.HasPage(settingsDeletePage); got != tc.offered {
				t.Fatalf("share confirmation shown = %v, want %v", got, tc.offered)
			}
			a.cancelSettingsDelete()
			if len(shared) != 0 {
				t.Fatalf("share seam called %+v before any confirmation", shared)
			}
			if got, err := os.ReadFile(sharedFile); err != nil || string(got) != seed {
				t.Fatalf("settings.yaml = %q (err %v), want it unchanged", got, err)
			}
		})
	}
}

func TestRenderPermissionEntry_MCPGrantReadsInThisProject(t *testing.T) {
	got := renderPermissionEntry(localMCPRow)
	if want := "allow the mcp__docs__* tool — in this project"; got != want {
		t.Fatalf("renderPermissionEntry() = %q, want %q", got, want)
	}
}

func TestRenderPermissionRow_MCPServerNameShownBesideID(t *testing.T) {
	for _, tc := range []struct {
		subject, name, want string
	}{
		{"mcp__srv__search", "docs", "allow the search tool of docs (srv) — in this project"},
		{"mcp__srv__*", "docs", "allow every tool of docs (srv) — in this project"},
		{"mcp__srv__search", "srv", "allow the mcp__srv__search tool — in this project"},
		{"mcp__srv__*", "srv", "allow the mcp__srv__* tool — in this project"},
		{"mcp__srv__search", "", "allow the mcp__srv__search tool — in this project"},
		{"mcp__srv__*", "", "allow the mcp__srv__* tool — in this project"},
	} {
		t.Run(tc.subject+"/"+tc.name, func(t *testing.T) {
			row := PermissionRow{Entry: permissions.PermissionEntry{Kind: "tool", Subject: tc.subject, GrantKind: "project"}, MCPServerName: tc.name}
			if got := renderPermissionRow(row); got != tc.want {
				t.Fatalf("renderPermissionRow() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSettingsPicker_MCPRowsSortAndConfirmByServerName(t *testing.T) {
	zeta := PermissionRow{Entry: permissions.PermissionEntry{Kind: "tool", Subject: "mcp__aaa__*", GrantKind: "project"}, Layer: permissions.LayerLocal, Path: shareLocalPath, MCPServerName: "zeta"}
	alpha := PermissionRow{Entry: permissions.PermissionEntry{Kind: "tool", Subject: "mcp__zzz__*", GrantKind: "project"}, Layer: permissions.LayerLocal, Path: shareLocalPath, MCPServerName: "alpha"}
	rows := []PermissionRow{zeta, alpha}
	sortPermissionRows(rows)
	if rows[0].MCPServerName != "alpha" {
		t.Fatalf("sorted rows = %+v, want alpha (zzz) first", rows)
	}
	if text, _ := revokeConfirmText(alpha); !strings.Contains(text, "allow every tool of alpha (zzz)") {
		t.Fatalf("revoke confirmation = %q, want the server name and id", text)
	}
	if text := shareConfirmText(alpha, "/proj"); !strings.Contains(text, "allow every tool of alpha (zzz)") {
		t.Fatalf("share confirmation = %q, want the server name and id", text)
	}
	alpha.Layer = permissions.LayerProject
	if text, _ := revokeConfirmText(alpha); !strings.Contains(text, "allow every tool of alpha (zzz)") {
		t.Fatalf("shared revoke confirmation = %q, want the server name and id", text)
	}
}

func TestSettingsPicker_RenameOnMCPPageRefreshesPermissionRows(t *testing.T) {
	a := New(nil)
	name := "docs"
	deps := mcpTestDeps(a, fixedMCPView(mcpKeysView()), false)
	deps.Rows = func() []PermissionRow {
		return []PermissionRow{{Entry: permissions.PermissionEntry{Kind: "tool", Subject: "mcp__d1__*", GrantKind: "project"}, Layer: permissions.LayerLocal, Path: shareLocalPath, MCPServerName: name}}
	}
	deps.MCP.Rename = func(_, newName string) string {
		name = newName
		return ""
	}
	openSettingsForMCP(t, a, deps)
	if !a.OpenMCPRowForTest() {
		t.Fatal("the MCP page did not open")
	}
	mcpKeysSelect(a, "docs")
	mcpKeysPress(a, 'n')
	a.settingsPicker.mcp.rename.SetText("docs2")
	sendFocusedKey(a, keyEv(tcell.KeyEnter))
	a.HandleEsc()

	pp := a.settingsPicker
	if pp == nil || pp.mcp != nil {
		t.Fatal("Esc did not return from the MCP page to /settings")
	}
	pp.activeTab = 0
	a.renderSettingsTab()
	pp.list.SetCurrentItem(0)
	if got, _ := pp.list.GetItemText(0); !strings.HasPrefix(got, "allow every tool of docs2 (d1) — in this project") {
		t.Fatalf("permission row = %q, want docs2 (d1)", got)
	}
	row, ok := a.settingsHighlightedRow()
	if !ok {
		t.Fatal("no highlighted permission row")
	}
	if text, _ := revokeConfirmText(row); !strings.Contains(text, "docs2 (d1)") {
		t.Fatalf("revoke confirmation = %q, want docs2 (d1)", text)
	}
	if text := shareConfirmText(row, "/proj"); !strings.Contains(text, "docs2 (d1)") {
		t.Fatalf("share confirmation = %q, want docs2 (d1)", text)
	}
}

func TestSettingsPicker_FooterFollowsTheCursor(t *testing.T) {
	a := New(nil)
	a.openSettingsPicker(layeredRowsFixture(), SettingsDeps{
		Share: func(PermissionRow) ShareResult { return ShareResult{} }, Approved: true,
	}, SessionSettings{})
	a.stepSettingsTab(1)
	footer := a.settingsPicker.footer
	for _, tc := range []struct {
		row  int
		want string
	}{
		{row: 1, want: settingsFooterHint},
		{row: 0, want: settingsShareFooterHint},
		{row: 2, want: settingsFooterHint},
	} {
		a.settingsPicker.list.SetCurrentItem(tc.row)
		if got := footer.GetText(false); got != tc.want {
			t.Errorf("footer on folder row %d = %q, want %q", tc.row, got, tc.want)
		}
	}
}

func TestShareConfirmText(t *testing.T) {
	const everyone = "Everyone who approves this repository receives it."
	const outside = "That folder is outside this project."
	inside := permissions.PermissionEntry{Kind: "literal", Subject: "npm test", PathScope: "/proj/web", GrantKind: "folder"}
	far := permissions.PermissionEntry{Kind: "literal", Subject: "npm test", PathScope: "/srv/other", GrantKind: "folder"}
	tagged := permissions.PermissionEntry{Kind: "literal", Subject: "npm test", PathScope: "/proj/[red]x", GrantKind: "folder"}
	long := "/proj/" + strings.Repeat("a", 130)
	longOne := permissions.PermissionEntry{Kind: "literal", Subject: "npm test", PathScope: long + "/one", GrantKind: "folder"}
	longTwo := permissions.PermissionEntry{Kind: "literal", Subject: "npm test", PathScope: long + "/two", GrantKind: "folder"}
	longHost := strings.Repeat("h", 130) + ".example.com"
	hostOne := permissions.PermissionEntry{Kind: "tool", Subject: "web_fetch", HostScope: longHost + ".one", GrantKind: "project"}
	hostTwo := permissions.PermissionEntry{Kind: "tool", Subject: "web_fetch", HostScope: longHost + ".two", GrantKind: "project"}
	newline := permissions.PermissionEntry{Kind: "literal", Subject: "npm test", PathScope: "/proj/a\nb", GrantKind: "folder"}
	for _, tc := range []struct {
		name    string
		entry   permissions.PermissionEntry
		root    string
		want    []string
		notWant []string
	}{
		{name: "folder inside the project", entry: inside, root: "/proj", want: []string{"run npm test — in /proj/web", "It covers the folder /proj/web.", everyone}, notWant: []string{outside, "network"}},
		{name: "folder outside the project", entry: far, root: "/proj", want: []string{"It covers the folder /srv/other. " + outside, everyone}},
		{name: "folder with no known project root", entry: inside, root: "", want: []string{outside}},
		{name: "host grant", entry: shareHostGrant, root: "/proj", want: []string{"It authorizes network access to docs.example.com.", everyone}, notWant: []string{"covers the folder", outside}},
		{name: "style tags stay literal", entry: tagged, root: "/proj", want: []string{"It covers the folder /proj/[red[]x."}},
		{name: "long folder path one", entry: longOne, root: "/proj", want: []string{"It covers the folder " + long + "/one."}, notWant: []string{"…"}},
		{name: "long folder path two", entry: longTwo, root: "/proj", want: []string{"It covers the folder " + long + "/two."}, notWant: []string{"…"}},
		{name: "long host one", entry: hostOne, root: "/proj", want: []string{"It authorizes network access to " + longHost + ".one."}, notWant: []string{"…"}},
		{name: "long host two", entry: hostTwo, root: "/proj", want: []string{"It authorizes network access to " + longHost + ".two."}, notWant: []string{"…"}},
		{name: "control runes are escaped", entry: newline, root: "/proj", want: []string{`It covers the folder /proj/a\x0Ab.`}, notWant: []string{"/proj/a\nb"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := shareConfirmText(PermissionRow{Entry: tc.entry}, tc.root)
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("confirmation = %q, want it to contain %q", got, w)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(got, w) {
					t.Errorf("confirmation = %q, want no %q", got, w)
				}
			}
		})
	}
}

func TestSettingsPicker_ShareConfirmCancelWritesNothingAndConfirmShares(t *testing.T) {
	dir := t.TempDir()
	localFile, sharedFile := filepath.Join(dir, "settings.local.yaml"), filepath.Join(dir, "settings.yaml")
	for _, f := range []string{localFile, sharedFile} {
		if err := os.WriteFile(f, []byte("permissions: []\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := func() string {
		l, _ := os.ReadFile(localFile)
		s, _ := os.ReadFile(sharedFile)
		return string(l) + "|" + string(s)
	}
	before := snapshot()
	var shared []PermissionRow
	deps := SettingsDeps{
		Rows: layeredRowsFixture,
		Share: func(row PermissionRow) ShareResult {
			shared = append(shared, row)
			if err := os.WriteFile(sharedFile, []byte("permissions: [shared]\n"), 0o600); err != nil {
				t.Error(err)
			}
			return ShareResult{SharedPath: sharedFile, LocalPath: localFile}
		},
		Approved: true,
	}

	a := New(nil)
	screen := tcell.NewSimulationScreen("UTF-8")
	a.app.SetScreen(screen)
	errc := make(chan error, 1)
	go func() { errc <- a.app.Run() }()
	onLoop := func(fn func()) {
		done := make(chan struct{})
		a.app.QueueUpdate(func() { fn(); close(done) })
		<-done
	}
	waitPage := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			var open bool
			onLoop(func() { open = a.pages.HasPage(settingsDeletePage) })
			if open == want {
				return
			}
			if time.Now().After(deadline) {
				a.app.Stop()
				t.Fatalf("confirmation present=%v not reached within 2s", want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	onLoop(func() {
		a.openSettingsPicker(layeredRowsFixture(), deps, SessionSettings{})
		selectPermissionRow(t, a, localFolderRow)
	})
	screen.InjectKey(tcell.KeyRune, 's', tcell.ModNone)
	waitPage(true)
	var confirm string
	var sharedBeforeConfirm int
	onLoop(func() {
		if modal, ok := a.pages.GetPage(settingsDeletePage).(*tview.Modal); ok {
			confirm = strings.Join(strings.Fields(strings.ReplaceAll(modalScreenText(t, modal), "║", " ")), " ")
		}
		sharedBeforeConfirm = len(shared)
	})
	for _, want := range []string{"It covers the folder /proj.", "Everyone who approves this repository receives it."} {
		if !strings.Contains(confirm, want) || sharedBeforeConfirm != 0 || snapshot() != before {
			a.app.Stop()
			t.Fatalf("confirmation = %q with %d share calls, files changed %v; want %q shown before any write", confirm, sharedBeforeConfirm, snapshot() != before, want)
		}
	}
	screen.InjectKey(tcell.KeyRight, 0, tcell.ModNone)
	screen.InjectKey(tcell.KeyEnter, 0, tcell.ModNone)
	waitPage(false)
	var stillOpen bool
	onLoop(func() { stillOpen = a.settingsPickerOpen })
	if len(shared) != 0 || snapshot() != before || !stillOpen {
		a.app.Stop()
		t.Fatalf("Cancel: shared %+v, files changed %v, overlay open %v; want nothing written and the overlay kept", shared, snapshot() != before, stillOpen)
	}

	screen.InjectKey(tcell.KeyRune, 's', tcell.ModNone)
	waitPage(true)
	screen.InjectKey(tcell.KeyEnter, 0, tcell.ModNone)
	waitPage(false)
	var got []PermissionRow
	onLoop(func() { got = shared })
	if len(got) != 1 || got[0] != localFolderRow {
		a.app.Stop()
		t.Fatalf("Share: seam calls %+v, want one for the selected local row", got)
	}
	a.app.Stop()
	if err := <-errc; err != nil {
		t.Fatalf("app.Run returned error: %v", err)
	}
}

func TestSettingsPicker_ShareOutcomeNotices(t *testing.T) {
	marker := permissions.BoundPromptFact(shareProjectPath)
	localFailure := RenderShareLocalRemovalFailedNotice(shareProjectPath, shareLocalPath, "read-only file system", false)
	read := "allow reading/searching (read + grep + glob + list + tree + file_count) — in /proj"
	localLabel := read + " — " + shareLocalPath + " [local]"
	projectLabel := read + " — " + shareProjectPath + " [project]"
	paths := ShareResult{SharedPath: shareProjectPath, LocalPath: shareLocalPath}
	with := func(mod func(*ShareResult)) ShareResult { r := paths; mod(&r); return r }
	both := []PermissionRow{localFolderRow, projectFolderRow}
	for _, tc := range []struct {
		name       string
		res        ShareResult
		boundary   string
		after      []PermissionRow
		wantNotice string
		wantRows   []string
	}{
		{name: "clean share into an existing file", res: paths, boundary: "launch-dir-only", after: []PermissionRow{projectFolderRow}, wantRows: []string{projectLabel}},
		{name: "refused", res: ShareResult{Refused: true}, wantNotice: RenderShareRefusedNotice(), wantRows: []string{localLabel}},
		{
			name: "shared write failed", res: with(func(r *ShareResult) { r.SharedErr = errors.New("permission denied") }),
			wantNotice: RenderShareFailedNotice(shareProjectPath, "permission denied"), wantRows: []string{localLabel},
		},
		{
			name: "local removal failed after the shared write", res: with(func(r *ShareResult) { r.LocalErr = errors.New("read-only file system") }),
			after: both, wantNotice: localFailure, wantRows: []string{localLabel, projectLabel},
		},
		{
			name: "local removal failed after a skipped shared write",
			res: with(func(r *ShareResult) {
				r.SharedSkipped = true
				r.LocalErr = errors.New("read-only file system")
			}),
			after: both, wantNotice: RenderShareLocalRemovalFailedNotice(shareProjectPath, shareLocalPath, "read-only file system", true),
			wantRows: []string{localLabel, projectLabel},
		},
		{
			name: "created under launch-dir-only", res: with(func(r *ShareResult) { r.SharedCreated = true }), boundary: "launch-dir-only",
			after: []PermissionRow{projectFolderRow}, wantNotice: RenderCrossModeMarkerNotice(marker), wantRows: []string{projectLabel},
		},
		{
			name: "created under project-root", res: with(func(r *ShareResult) { r.SharedCreated = true }), boundary: "project-root",
			after: []PermissionRow{projectFolderRow}, wantNotice: RenderProjectRootMarkerNotice(marker), wantRows: []string{projectLabel},
		},
		{
			name: "created and local removal failed",
			res: with(func(r *ShareResult) {
				r.SharedCreated = true
				r.LocalErr = errors.New("read-only file system")
			}),
			boundary: "project-root", after: both,
			wantNotice: RenderProjectRootMarkerNotice(marker) + "\n" + localFailure, wantRows: []string{localLabel, projectLabel},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := []PermissionRow{localFolderRow}
			var shared []PermissionRow
			a := New(nil)
			a.openSettingsPicker(current, SettingsDeps{
				Rows: func() []PermissionRow { return current },
				Share: func(row PermissionRow) ShareResult {
					shared = append(shared, row)
					if tc.after != nil {
						current = tc.after
					}
					return tc.res
				},
				Approved: true,
				Boundary: tc.boundary,
			}, SessionSettings{})
			a.stepSettingsTab(1)

			a.applySettingsShare(localFolderRow)

			if len(shared) != 1 || shared[0] != localFolderRow {
				t.Fatalf("share seam calls %+v, want one for the local row", shared)
			}
			if got := a.NoticeText(); got != tc.wantNotice {
				t.Errorf("notice = %q\nwant     %q", got, tc.wantNotice)
			}
			assertRows(t, a, permTabIndexFolders, tc.wantRows)
		})
	}
}

func TestSettingsPicker_ShareRetryClearsEarlierFailureNotice(t *testing.T) {
	read := "allow reading/searching (read + grep + glob + list + tree + file_count) — in /proj"
	current := []PermissionRow{localFolderRow}
	results := []ShareResult{
		{SharedPath: shareProjectPath, LocalPath: shareLocalPath, LocalErr: errors.New("read-only file system")},
		{SharedPath: shareProjectPath, LocalPath: shareLocalPath, SharedSkipped: true},
	}
	afters := [][]PermissionRow{{localFolderRow, projectFolderRow}, {projectFolderRow}}
	calls := 0
	a := New(nil)
	a.openSettingsPicker(current, SettingsDeps{
		Rows: func() []PermissionRow { return current },
		Share: func(PermissionRow) ShareResult {
			res := results[calls]
			current = afters[calls]
			calls++
			return res
		},
		Approved: true,
	}, SessionSettings{})
	a.stepSettingsTab(1)

	a.applySettingsShare(localFolderRow)
	if want := RenderShareLocalRemovalFailedNotice(shareProjectPath, shareLocalPath, "read-only file system", false); a.NoticeText() != want {
		t.Fatalf("after failed share notice = %q, want %q", a.NoticeText(), want)
	}

	a.applySettingsShare(localFolderRow)
	if got := a.NoticeText(); got != "" {
		t.Errorf("after successful retry notice = %q, want it cleared", got)
	}
	assertRows(t, a, permTabIndexFolders, []string{read + " — " + shareProjectPath + " [project]"})
}

func TestRevokeConfirmText(t *testing.T) {
	text, action := revokeConfirmText(projectFolderRow)
	for _, w := range []string{"Remove this shared grant?", "It is removed from " + shareProjectPath + " for everyone who pulls the repository."} {
		if !strings.Contains(text, w) {
			t.Errorf("project confirmation = %q, want it to contain %q", text, w)
		}
	}
	if action != "Remove" {
		t.Errorf("project confirmation action = %q, want Remove", action)
	}
	for _, row := range []PermissionRow{localFolderRow, globalRow, sessionRow} {
		text, action := revokeConfirmText(row)
		if want := "Revoke this grant?\n\n" + tview.Escape(renderPermissionRow(row)); text != want || action != "Revoke" {
			t.Errorf("confirmation for %+v = (%q, %q), want (%q, Revoke)", row, text, action, want)
		}
	}
}

func TestSettingsPicker_ProjectRowRevokeCancelKeepsFileAndRow(t *testing.T) {
	sharedFile := filepath.Join(t.TempDir(), "settings.yaml")
	const content = "# team\npermissions:\n  - kind: tool\n    subject: read\n"
	if err := os.WriteFile(sharedFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	row := PermissionRow{Entry: shareFolderGrant, Layer: permissions.LayerProject, Path: sharedFile}
	rows := []PermissionRow{localFolderRow, row}
	var revoked []PermissionRow
	a := New(nil)
	a.openSettingsPicker(rows, SettingsDeps{
		Rows: func() []PermissionRow { return rows },
		Revoke: func(r PermissionRow) {
			revoked = append(revoked, r)
			rows = rows[:1]
		},
	}, SessionSettings{})
	selectPermissionRow(t, a, row)

	if ev := a.settingsPickerKeys(tcell.NewEventKey(tcell.KeyRune, 'r', tcell.ModNone)); ev != nil {
		t.Fatal("r reached the list, want the picker to consume it")
	}
	if !a.pages.HasPage(settingsDeletePage) {
		t.Fatal("r did not open the confirmation on a project row")
	}
	a.cancelSettingsDelete()

	if got, err := os.ReadFile(sharedFile); err != nil || string(got) != content {
		t.Fatalf("shared file after cancel = %q, %v; want it byte-identical", got, err)
	}
	if len(revoked) != 0 {
		t.Fatalf("cancel revoked %+v", revoked)
	}
	read := "allow reading/searching (read + grep + glob + list + tree + file_count) — in /proj"
	assertRows(t, a, permTabIndexFolders, []string{read + " — " + shareLocalPath + " [local]", read + " — " + sharedFile + " [project]"})

	a.applySettingsRevoke(row)
	if len(revoked) != 1 || revoked[0] != row {
		t.Fatalf("revoked %+v, want the project row", revoked)
	}
	assertRows(t, a, permTabIndexFolders, []string{read + " — " + shareLocalPath + " [local]"})
}

type writableFake struct {
	view    WritableFoldersView
	added   []WritableFolderRow
	removed []WritableFolderRow
}

func openWritableFolders(a *App, grants []PermissionRow, f *writableFake, mod func(*SettingsDeps)) {
	deps := SettingsDeps{Rows: func() []PermissionRow { return grants }, Writable: WritableFolderDeps{
		List: func() WritableFoldersView { return f.view },
		Add: func(entry string, local bool) string {
			row := WritableFolderRow{Entry: entry, Local: local}
			f.added = append(f.added, row)
			f.view.Rows = append(slices.Clone(f.view.Rows), row)
			return "added " + entry
		},
		Remove: func(row WritableFolderRow) string {
			f.removed = append(f.removed, row)
			f.view.Rows = slices.DeleteFunc(slices.Clone(f.view.Rows), func(r WritableFolderRow) bool { return r == row })
			return "removed " + row.Entry
		},
	}}
	deps.tab = permTabIndexSettings
	if mod != nil {
		mod(&deps)
	}
	a.openSettingsPicker(grants, deps, SessionSettings{})
}

func openWritablePage(t *testing.T, a *App, f *writableFake) {
	t.Helper()
	openWritableFolders(a, nil, f, nil)
	pressEnterOnRow(t, a, 1)
	if !a.pages.HasPage(settingsWritablePage) || a.settingsPicker.writableList == nil {
		t.Fatal("Enter on the writable folders row opened no page")
	}
	if a.app.GetFocus() != a.settingsPicker.writableList {
		t.Fatal("the writable folders page list is not focused")
	}
}

func writablePageRows(a *App) []string {
	list := a.settingsPicker.writableList
	return listItems(list, func(i int) string { s, _ := list.GetItemText(i); return s })
}

func pageRune(a *App, r rune) {
	sendFocusedKey(a, tcell.NewEventKey(tcell.KeyRune, r, tcell.ModNone))
}

func TestSettingsPicker_WritableRowOnTheSettingsTab(t *testing.T) {
	for _, tc := range []struct {
		name string
		view WritableFoldersView
		want string
	}{
		{name: "two entries", view: WritableFoldersView{Rows: []WritableFolderRow{{Entry: "/a"}, {Entry: "/a", Local: true}}}, want: "writable folders   2 listed ›"},
		{name: "none", want: "writable folders   0 listed ›"},
		{name: "unreadable", view: WritableFoldersView{Unreadable: "bad yaml"}, want: "writable folders   unreadable ›"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			openWritableFolders(a, nil, &writableFake{view: tc.view}, nil)
			assertRows(t, a, permTabIndexSettings, []string{"session retention (days)   default", tc.want})
			a.settingsPicker.list.SetCurrentItem(1)
			want := "Folders outside the project that sandboxed commands may write; Enter manages them"
			if got := a.settingsPicker.help.GetText(false); got != want {
				t.Errorf("help on the writable folders row = %q, want %q", got, want)
			}
		})
	}
}

func TestSettingsPicker_WritablePageShowsStatusPerRow(t *testing.T) {
	active := WritableFoldersView{Sandboxed: true, LayerAdmitted: true, LocalAdmitted: true}
	cases := []struct {
		name string
		mode string
		row  WritableFolderRow
		want string
	}{
		{name: "auto edits", mode: "auto_edits", row: WritableFolderRow{Entry: "/ssdtmp/tmp"}, want: "  /ssdtmp/tmp (settings.yaml) — active in Auto edits"},
		{name: "build", mode: "build", row: WritableFolderRow{Entry: "/ssdtmp/tmp"}, want: "  /ssdtmp/tmp (settings.yaml) — active for sandboxed Build commands, approval still required"},
		{name: "plan", mode: "plan", row: WritableFolderRow{Entry: "/ssdtmp/tmp"}, want: "  /ssdtmp/tmp (settings.yaml) — inactive in Plan"},
		{name: "variable", mode: "auto_edits", row: WritableFolderRow{Entry: "$GOCACHE", Resolved: "/ssd2tmp/go-build"}, want: "  $GOCACHE (resolves to /ssd2tmp/go-build) (settings.yaml) — active in Auto edits"},
		{name: "literal with resolved folder", mode: "auto_edits", row: WritableFolderRow{Entry: "/ssdtmp/tmp", Resolved: "/ssdtmp/tmp"}, want: "  /ssdtmp/tmp (settings.yaml) — active in Auto edits"},
		{name: "local", mode: "auto_edits", row: WritableFolderRow{Entry: "/ssdtmp/tmp", Local: true}, want: "  /ssdtmp/tmp (settings.local.yaml) — active in Auto edits"},
		{name: "invalid", mode: "auto_edits", row: WritableFolderRow{Entry: "rel", Invalid: `writable_folders: entry "rel": must be an absolute path or start with ~/`}, want: `  rel (settings.yaml) — invalid: writable_folders: entry "rel": must be an absolute path or start with ~/`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &writableFake{view: active}
			f.view.Mode, f.view.Rows = tc.mode, []WritableFolderRow{tc.row}
			a := New(nil)
			openWritablePage(t, a, f)
			if got := writablePageRows(a); !slices.Equal(got, []string{tc.want}) {
				t.Fatalf("page rows = %q, want [%q]", got, tc.want)
			}
		})
	}
}

func TestSettingsPicker_WritablePageLocalRowFollowsLocalAdmission(t *testing.T) {
	f := &writableFake{view: WritableFoldersView{Mode: "auto_edits", Sandboxed: true, LayerAdmitted: true, Rows: []WritableFolderRow{
		{Entry: "/p"}, {Entry: "/l", Local: true},
	}}}
	a := New(nil)
	openWritablePage(t, a, f)
	want := []string{
		"  /p (settings.yaml) — active in Auto edits",
		"  /l (settings.local.yaml) — not active this launch; restart and approve project settings"}
	if got := writablePageRows(a); !slices.Equal(got, want) {
		t.Fatalf("page rows = %q, want %q", got, want)
	}
}

func TestSettingsPicker_WritablePageNamesTheIgnoredListForAnIgnoredProject(t *testing.T) {
	for _, tc := range []struct {
		name    string
		current bool
		want    string
	}{
		{name: "ignored", current: true, want: "  /p (settings.yaml) — not active this launch; this project is on your ignored list (settings tab, ignored projects)"},
		{name: "another project ignored", want: "  /p (settings.yaml) — not active this launch; restart and approve project settings"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &writableFake{view: WritableFoldersView{Mode: "auto_edits", Sandboxed: true, Rows: []WritableFolderRow{{Entry: "/p"}}}}
			ignored := IgnoredProjectSettings{List: func() ([]IgnoredProjectRow, string) {
				return []IgnoredProjectRow{{Root: "/src/x", Current: tc.current}}, ""
			}}
			a := New(nil)
			deps := SettingsDeps{tab: permTabIndexSettings, Writable: WritableFolderDeps{List: func() WritableFoldersView { return f.view }}}
			a.openSettingsPicker(nil, deps, SessionSettings{IgnoredProjects: ignored})
			pressEnterOnRow(t, a, 1)
			if got := writablePageRows(a); !slices.Equal(got, []string{tc.want}) {
				t.Fatalf("page rows = %q, want [%q]", got, tc.want)
			}
		})
	}
}

func TestSettingsPicker_WritablePagePlaceholderRowsBackNoEntry(t *testing.T) {
	for _, tc := range []struct {
		name string
		view WritableFoldersView
		want string
	}{
		{name: "empty", want: "(no writable folders)"},
		{name: "unreadable", view: WritableFoldersView{Unreadable: "settings.yaml: bad\nyaml", Rows: []WritableFolderRow{{Entry: "/p"}}}, want: "  settings unreadable: settings.yaml: bad yaml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &writableFake{view: tc.view}
			a := New(nil)
			openWritablePage(t, a, f)
			if got := writablePageRows(a); !slices.Equal(got, []string{tc.want}) {
				t.Fatalf("page rows = %q, want [%q]", got, tc.want)
			}
			pageRune(a, 'r')
			if a.pages.HasPage(settingsDeletePage) || len(f.removed) != 0 {
				t.Fatalf("r on the %s row opened a confirm or removed %+v", tc.name, f.removed)
			}
		})
	}
}

func TestSettingsPicker_WritablePageDrawsItsLinesWithManyEntries(t *testing.T) {
	f := &writableFake{}
	for i := range 40 {
		f.view.Rows = append(f.view.Rows, WritableFolderRow{Entry: fmt.Sprintf("/data/d%02d", i)})
	}
	a := New(nil)
	openWritablePage(t, a, f)
	_, rows := drawSettings(t, a, ' ')
	screen := strings.Join(rows, "\n")
	if strings.Contains(screen, "/data/d39") {
		t.Fatal("the last entry is on screen; want more rows than fit so the list must scroll")
	}
	for _, want := range []string{
		"writable folders",
		"sandboxed commands may write here; folder grants cover file tools only",
		"  /data/d00 (settings.yaml)",
		"+ add writable folder (a: settings.yaml, l: settings.local.yaml)",
		"add a   add local l   remove r   esc back",
	} {
		if !strings.Contains(screen, want) {
			t.Errorf("page does not show %q:\n%s", want, screen)
		}
	}
	if strings.Contains(screen, "session retention") {
		t.Errorf("settings tab rows show through the page:\n%s", screen)
	}
}

func TestSettingsPicker_WritableAddSubmitsTheEntryAsTyped(t *testing.T) {
	for _, typed := range []string{"/data/output ", " /data/output", ""} {
		t.Run(strconv.Quote(typed), func(t *testing.T) {
			f := &writableFake{view: WritableFoldersView{Rows: []WritableFolderRow{{Entry: "/existing"}}}}
			a := New(nil)
			openWritablePage(t, a, f)
			pageRune(a, 'a')
			field, ok := a.app.GetFocus().(*tview.InputField)
			if !ok {
				t.Fatal("a opened no focused path field")
			}
			field.SetText(typed)
			sendFieldKey(a, field, tcell.KeyEnter)

			if want := []WritableFolderRow{{Entry: typed}}; !slices.Equal(f.added, want) {
				t.Fatalf("Add received %+v, want exactly %+v", f.added, want)
			}
		})
	}
}

func TestSettingsPicker_WritableAddSelectsTheNewEntry(t *testing.T) {
	for _, tc := range []struct {
		key        rune
		title, row string
	}{
		{key: 'a', title: " add writable folder (settings.yaml) ", row: "  /b (settings.yaml) — "},
		{key: 'l', title: " add writable folder (settings.local.yaml) ", row: "  /b (settings.local.yaml) — "},
	} {
		t.Run(string(tc.key), func(t *testing.T) {
			f := &writableFake{view: WritableFoldersView{Rows: []WritableFolderRow{{Entry: "/a"}, {Entry: "/b", Local: tc.key == 'a'}}}}
			a := New(nil)
			openWritablePage(t, a, f)
			pageRune(a, tc.key)
			if got := addDialogTitle(t, a); got != tc.title {
				t.Fatalf("dialog title = %q, want %q", got, tc.title)
			}
			field := a.app.GetFocus().(*tview.InputField)
			field.SetText("/b")
			sendFieldKey(a, field, tcell.KeyEnter)

			list := a.settingsPicker.writableList
			if got, _ := list.GetItemText(list.GetCurrentItem()); !strings.HasPrefix(got, tc.row) {
				t.Fatalf("selected row after add = %q, want prefix %q", got, tc.row)
			}
			if a.app.GetFocus() != list || a.pages.HasPage(settingsDeletePage) {
				t.Fatal("after the add the page list is not focused, or the dialog is still open")
			}
		})
	}
}

func TestSettingsPicker_WritableRemoveConfirmsWithTheRowsFile(t *testing.T) {
	project := "It is removed from the project's .codemeld/settings.yaml for everyone who pulls the repository."
	local := "It is removed from your .codemeld/settings.local.yaml on this machine; the project's .codemeld/settings.yaml is not changed."
	for _, tc := range []struct {
		name        string
		row         int
		want, other string
		removed     WritableFolderRow
		left        []string
	}{
		{name: "project", row: 0, want: project, other: local, removed: WritableFolderRow{Entry: "/p"}, left: []string{"  /l (settings.local.yaml) — "}},
		{name: "local", row: 1, want: local, other: project, removed: WritableFolderRow{Entry: "/l", Local: true}, left: []string{"  /p (settings.yaml) — "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &writableFake{view: WritableFoldersView{Rows: []WritableFolderRow{{Entry: "/p"}, {Entry: "/l", Local: true}}}}
			a := New(nil)
			openWritablePage(t, a, f)
			a.settingsPicker.writableList.SetCurrentItem(tc.row)
			pageRune(a, 'r')
			modal, ok := a.pages.GetPage(settingsDeletePage).(*tview.Modal)
			if !ok {
				t.Fatal("r on a writable row opened no confirmation")
			}
			_, rows := drawSettings(t, a, ' ')
			if text := withoutSpaces(strings.Join(rows, "")); !strings.Contains(text, withoutSpaces(tc.want)) || strings.Contains(text, withoutSpaces(tc.other)) {
				t.Fatalf("confirmation = %q, want it to contain %q only", text, tc.want)
			}
			keyModal(a, modal, tcell.KeyEnter)

			if want := []WritableFolderRow{tc.removed}; !slices.Equal(f.removed, want) {
				t.Fatalf("Remove received %+v, want %+v", f.removed, want)
			}
			got := writablePageRows(a)
			if len(got) != 1 || !strings.HasPrefix(got[0], tc.left[0]) {
				t.Fatalf("page rows after remove = %q, want one row starting %q", got, tc.left[0])
			}
			list := a.settingsPicker.writableList
			if list.GetCurrentItem() != 0 || a.app.GetFocus() != list {
				t.Fatalf("after remove cursor = %d, focus on page list = %v", list.GetCurrentItem(), a.app.GetFocus() == list)
			}
			if got := a.NoticeText(); got != "removed "+tc.removed.Entry {
				t.Errorf("notice = %q, want the remove result", got)
			}
		})
	}
}

func TestSettingsPicker_WritablePageEscGoesBackOneLevelAtATime(t *testing.T) {
	f := &writableFake{view: WritableFoldersView{Rows: []WritableFolderRow{{Entry: "/p"}}}}
	a := New(nil)
	openWritablePage(t, a, f)
	pp := a.settingsPicker
	list := pp.writableList

	pageRune(a, 'a')
	if !a.pages.HasPage(settingsDeletePage) {
		t.Fatal("a opened no add dialog")
	}
	a.HandleEsc()
	if a.pages.HasPage(settingsDeletePage) || !a.pages.HasPage(settingsWritablePage) || a.app.GetFocus() != list {
		t.Fatal("Esc from the add dialog did not return to the page list")
	}

	pageRune(a, 'r')
	if !a.pages.HasPage(settingsDeletePage) {
		t.Fatal("r opened no remove confirm")
	}
	a.HandleEsc()
	if a.pages.HasPage(settingsDeletePage) || !a.pages.HasPage(settingsWritablePage) || a.app.GetFocus() != list || len(f.removed) != 0 {
		t.Fatal("Esc from the remove confirm did not return to the page list unchanged")
	}

	f.view.Rows = append(f.view.Rows, WritableFolderRow{Entry: "/q", Local: true})
	a.HandleEsc()
	if a.pages.HasPage(settingsWritablePage) || pp.writableList != nil {
		t.Fatal("Esc from the page left it open")
	}
	if !a.settingsPickerOpen || pp.activeTab != permTabIndexSettings || pp.list.GetCurrentItem() != 1 || a.app.GetFocus() != pp.list {
		t.Fatalf("after Esc from the page: open=%v tab=%d cursor=%d, want the settings tab with the cursor on the writable row", a.settingsPickerOpen, pp.activeTab, pp.list.GetCurrentItem())
	}
	if got := permissionsRowsOnTab(a)[1]; got != "writable folders   2 listed ›" {
		t.Fatalf("writable row after the page closed = %q, want the current count", got)
	}

	a.HandleEsc()
	if a.settingsPickerOpen || a.pages.HasPage(settingsPickerPage) {
		t.Fatal("a second Esc did not close /settings")
	}
}

func TestSettingsPicker_WritablePageKeepsTheSettingsTab(t *testing.T) {
	a := New(nil)
	openWritablePage(t, a, &writableFake{view: WritableFoldersView{Rows: []WritableFolderRow{{Entry: "/p"}}}})
	for _, key := range []tcell.Key{tcell.KeyTab, tcell.KeyLeft, tcell.KeyRight} {
		sendFocusedKey(a, tcell.NewEventKey(key, 0, tcell.ModNone))
		if a.settingsPicker.activeTab != permTabIndexSettings || !a.pages.HasPage(settingsWritablePage) {
			t.Fatalf("%s on the page switched the tab or closed the page", tcell.KeyNames[key])
		}
	}
}

func TestSettingsPicker_DismissRemovesTheWritablePage(t *testing.T) {
	a := New(nil)
	openWritablePage(t, a, &writableFake{})
	a.dismissSettingsPicker()
	if a.pages.HasPage(settingsWritablePage) {
		t.Fatal("closing /settings left the writable folders page mounted")
	}
}

func TestSettingsPicker_FoldersTabShowsOnlyFolderGrants(t *testing.T) {
	f := &writableFake{view: WritableFoldersView{Rows: []WritableFolderRow{{Entry: "/existing"}}}}
	var revoked []PermissionRow
	a := New(nil)
	openWritableFolders(a, layeredRowsFixture(), f, func(d *SettingsDeps) {
		d.Share = func(PermissionRow) ShareResult { return ShareResult{} }
		d.Approved = true
		d.Revoke = func(row PermissionRow) { revoked = append(revoked, row) }
		d.tab = permTabIndexFolders
	})
	pp := a.settingsPicker

	if got := permissionsRowsOnTab(a); len(got) != len(pp.folders) {
		t.Fatalf("folders tab rows = %q, want only the %d folder grants", got, len(pp.folders))
	}
	_, rows := drawSettings(t, a, ' ')
	if screen := strings.Join(rows, "\n"); strings.Contains(screen, "writable") || strings.Contains(screen, "/existing") {
		t.Fatalf("folders tab shows the writable section:\n%s", screen)
	}
	for _, tc := range []struct {
		row  PermissionRow
		want string
	}{
		{row: projectFolderRow, want: settingsFooterHint},
		{row: localFolderRow, want: settingsShareFooterHint},
	} {
		selectPermissionRow(t, a, tc.row)
		if got := pp.footer.GetText(false); got != tc.want {
			t.Errorf("footer on %s row = %q, want %q", tc.row.Layer, got, tc.want)
		}
	}
	for _, tab := range []int{0, permTabIndexFolders, permTabIndexHosts, permTabIndexOpenRouter, permTabIndexSettings} {
		pp.activeTab = tab
		a.renderSettingsTab()
		for _, r := range []rune{'a', 'l'} {
			pressSettingsKey(a, r)
			if a.pages.HasPage(settingsDeletePage) || a.pages.HasPage(settingsWritablePage) {
				t.Fatalf("%c on tab %d opened a dialog or page", r, tab)
			}
		}
	}
	if len(f.added) != 0 {
		t.Fatalf("Add called with %+v", f.added)
	}

	selectPermissionRow(t, a, localFolderRow)
	pressSettingsKey(a, 's')
	if _, ok := a.pages.GetPage(settingsDeletePage).(*tview.Modal); !ok {
		t.Fatal("s on a local folder grant opened no share confirm")
	}
	a.cancelSettingsDelete()
	pressSettingsKey(a, 'r')
	modal, ok := a.pages.GetPage(settingsDeletePage).(*tview.Modal)
	if !ok {
		t.Fatal("r on a folder grant opened no revoke confirm")
	}
	keyModal(a, modal, tcell.KeyEnter)
	if len(revoked) != 1 || !samePermissionRow(revoked[0], localFolderRow) {
		t.Fatalf("Revoke received %+v, want the local folder grant", revoked)
	}
}

func TestSettingsPicker_AddDialogIsOpaque(t *testing.T) {
	a := New(nil)
	openWritablePage(t, a, &writableFake{})
	pageRune(a, 'a')
	assertSettingsDialogOpaque(t, a)
}

func pressSettingsKey(a *App, r rune) *tcell.EventKey {
	return a.settingsPickerKeys(tcell.NewEventKey(tcell.KeyRune, r, tcell.ModNone))
}

func addDialogTitle(t *testing.T, a *App) string {
	t.Helper()
	frame, ok := a.pages.GetPage(settingsDeletePage).(*tview.Flex)
	if !ok {
		t.Fatal("no dialog open")
	}
	return frame.GetItem(1).(*tview.Flex).GetItem(1).(*tview.Flex).GetTitle()
}

func withoutSpaces(s string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("║", "", "│", "").Replace(s)), "")
}

func drawSettings(t *testing.T, a *App, fill rune) (tcell.SimulationScreen, []string) {
	t.Helper()
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	screen.SetSize(80, 24)
	for y := range 24 {
		for x := range 80 {
			screen.SetContent(x, y, fill, nil, tcell.StyleDefault)
		}
	}
	a.pages.SetRect(0, 0, 80, 24)
	a.pages.Draw(screen)
	screen.Show()
	return screen, screenRows(screen)
}

func assertSettingsDialogOpaque(t *testing.T, a *App) {
	t.Helper()
	screen, _ := drawSettings(t, a, ' ')
	frame, ok := a.pages.GetPage(settingsDeletePage).(*tview.Flex)
	if !ok {
		t.Fatal("no dialog open")
	}
	for y := range 24 {
		for x := range 80 {
			screen.SetContent(x, y, 'X', nil, tcell.StyleDefault)
		}
	}
	frame.Draw(screen)
	screen.Show()
	rows := screenRows(screen)
	form := frame.GetItem(1).(*tview.Flex).GetItem(1).(*tview.Flex)
	x, y, w, h := form.GetRect()
	if h < 4 {
		t.Fatalf("dialog height = %d, want room for a row below the field", h)
	}
	for row := y + 2; row < y+h-1; row++ {
		line := []rune(rows[row])
		for col := x + 1; col < x+w-1; col++ {
			if line[col] != ' ' {
				t.Fatalf("dialog cell (%d,%d) = %q, want blank; row %q", col, row, line[col], rows[row])
			}
		}
	}
}

func TestSettingsPicker_RetentionDialogIsOpaque(t *testing.T) {
	a := New(nil)
	openRetentionTab(t, a, &fakeRetention{days: 30})
	pressEnterOnRow(t, a, 0)
	assertSettingsDialogOpaque(t, a)
}

const wantOutsideHeader = "run outside the sandbox (Build): these commands skip the sandbox; each still needs its approval"

var outsideGrep = PermissionRow{Entry: permissions.PermissionEntry{Kind: "tool", Subject: "grep", PathScope: "*", GrantKind: "global"}}

func openOutsideCommands(a *App, grants []PermissionRow, rows *[]WritableFolderRow, unreadable string, removed *[]string) {
	deps := SettingsDeps{
		Rows:   func() []PermissionRow { return grants },
		Revoke: func(PermissionRow) {},
		Outside: OutsideCommandDeps{
			List: func() ([]WritableFolderRow, string) { return *rows, unreadable },
			Remove: func(entry string) string {
				*removed = append(*removed, entry)
				*rows = slices.DeleteFunc(*rows, func(r WritableFolderRow) bool { return r.Entry == entry })
				return entry + " removed from outside_sandbox_commands"
			},
		},
	}
	a.openSettingsPicker(grants, deps, SessionSettings{})
}

func TestSettingsPicker_CommandsTabListsOutsideCommands(t *testing.T) {
	rows := []WritableFolderRow{{Entry: "mise run check"}, {Entry: "bad\n\tentry", Invalid: "subject\nhas a newline"}}
	cases := []struct {
		name       string
		grants     []PermissionRow
		unreadable string
		want       []string
	}{
		{name: "after the grants", grants: []PermissionRow{outsideGrep}, want: []string{
			"allow the grep tool — globally", wantOutsideHeader, "  mise run check", "  bad entry — invalid: subject has a newline"}},
		{name: "no grants", want: []string{settingsEmptyRow, wantOutsideHeader, "  mise run check", "  bad entry — invalid: subject has a newline"}},
		{name: "unreadable", unreadable: "settings.local.yaml: bad yaml", want: []string{settingsEmptyRow, wantOutsideHeader, "  settings unreadable: settings.local.yaml: bad yaml"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var removed []string
			listed := slices.Clone(rows)
			a := New(nil)
			openOutsideCommands(a, tc.grants, &listed, tc.unreadable, &removed)

			if got := permissionsRowsOnTab(a); !slices.Equal(got, tc.want) {
				t.Fatalf("commands tab rows = %q, want %q", got, tc.want)
			}
			a.stepSettingsTab(1)
			if got := permissionsRowsOnTab(a); slices.Contains(got, wantOutsideHeader) {
				t.Fatalf("folders tab rows = %q, want no outside-sandbox section", got)
			}
		})
	}
}

func TestSettingsPicker_OutsideRemoveConfirmsThenRemovesTheSelectedEntry(t *testing.T) {
	var removed []string
	rows := []WritableFolderRow{{Entry: "mise run check"}, {Entry: "go test :*", Invalid: "unused"}}
	a := New(nil)
	openOutsideCommands(a, []PermissionRow{outsideGrep}, &rows, "", &removed)
	a.settingsPicker.list.SetCurrentItem(3)

	if ev := pressSettingsKey(a, 'r'); ev != nil {
		t.Fatal("r reached the list, want the picker to consume it")
	}
	modal, ok := a.pages.GetPage(settingsDeletePage).(*tview.Modal)
	if !ok {
		t.Fatal("r on an outside-sandbox entry opened no confirmation")
	}
	if len(removed) != 0 {
		t.Fatalf("Remove called before confirming: %q", removed)
	}
	keyModal(a, modal, tcell.KeyEnter)

	if !slices.Equal(removed, []string{"go test :*"}) {
		t.Fatalf("Remove received %q, want [go test :*]", removed)
	}
	if got := a.NoticeText(); got != "go test :* removed from outside_sandbox_commands" {
		t.Errorf("notice = %q, want the result line", got)
	}
	want := []string{"allow the grep tool — globally", wantOutsideHeader, "  mise run check"}
	if got := permissionsRowsOnTab(a); !slices.Equal(got, want) {
		t.Fatalf("rows after remove = %q, want %q", got, want)
	}
}

func TestSettingsPicker_OutsideRemoveIgnoresGrantHeaderAndUnreadableRows(t *testing.T) {
	for _, tc := range []struct {
		name       string
		unreadable string
		row        int
	}{
		{name: "grant row", row: 0},
		{name: "header row", row: 1},
		{name: "unreadable row", unreadable: "bad yaml", row: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var removed []string
			rows := []WritableFolderRow{{Entry: "mise run check"}}
			a := New(nil)
			openOutsideCommands(a, []PermissionRow{outsideGrep}, &rows, tc.unreadable, &removed)
			a.settingsPicker.list.SetCurrentItem(tc.row)
			pressSettingsKey(a, 'r')
			if modal, ok := a.pages.GetPage(settingsDeletePage).(*tview.Modal); ok {
				keyModal(a, modal, tcell.KeyEnter)
			}
			if len(removed) != 0 {
				t.Fatalf("Remove called with %q on the %s", removed, tc.name)
			}
		})
	}
}

func overlayText(s tcell.SimulationScreen) string {
	rows := screenRows(s)
	for i, row := range rows {
		rows[i] = strings.TrimSpace(strings.NewReplacer("│", "", "║", "").Replace(row))
	}
	return strings.Join(rows, " ")
}

func clickPages(a *App, x, y int) {
	ev := tcell.NewEventMouse(x, y, tcell.Button1, tcell.ModNone)
	for _, action := range []tview.MouseAction{tview.MouseLeftDown, tview.MouseLeftUp, tview.MouseLeftClick} {
		a.pages.MouseHandler()(action, ev, func(p tview.Primitive) { a.app.SetFocus(p) })
	}
}

func clickListRow(t *testing.T, a *App, list *wrapList, row int) {
	t.Helper()
	drawPrimitive(t, a.pages, 80, 24)
	x, y, _, _ := list.GetInnerRect()
	clickPages(a, x+1, y+row)
}

func TestSettingsPicker_LongGrantWrapsWholeAt80x24(t *testing.T) {
	const subject = "go test ./internal/permissions/broker/sandbox -run TestLandlockDeniesWritesOutsideTheProjectRoot -count=1 [red]alert"
	a := New(nil)
	openEntryPicker(a, []permissions.PermissionEntry{{Kind: "literal", Subject: subject, PathScope: "*", GrantKind: "global"}}, nil, nil)
	if got := overlayText(drawPrimitive(t, a.pages, 80, 24)); !strings.Contains(got, subject) {
		t.Fatalf("screen does not show the whole subject %q:\n%s", subject, got)
	}
}

func TestSettingsPicker_ClickOnARowChangesNothing(t *testing.T) {
	for _, tc := range []struct {
		name           string
		open           func(a *App)
		current, other int
	}{
		{"folders footer", func(a *App) {
			a.openSettingsPicker(layeredRowsFixture(), SettingsDeps{
				Share: func(PermissionRow) ShareResult { return ShareResult{} }, Approved: true,
			}, SessionSettings{})
			a.stepSettingsTab(1)
		}, 1, 0},
		{"openrouter help", func(a *App) { openSettingsPickerOnTab(a, "default", permTabIndexOpenRouter) }, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			tc.open(a)
			pp := a.settingsPicker
			pp.list.SetCurrentItem(tc.current)
			footer, help := pp.footer.GetText(false), permissionsHelp(a)
			clickListRow(t, a, pp.list, tc.other)
			if got := pp.list.GetCurrentItem(); got != tc.current {
				t.Errorf("current row = %d after a click on row %d, want %d", got, tc.other, tc.current)
			}
			if got := pp.footer.GetText(false); got != footer {
				t.Errorf("footer = %q after the click, want %q", got, footer)
			}
			if got := permissionsHelp(a); got != help {
				t.Errorf("row help = %q after the click, want %q", got, help)
			}
		})
	}
}

func TestSettingsPicker_ClickOnTheFooterKeepsKeysOnTheList(t *testing.T) {
	a := New(nil)
	a.openSettingsPicker(layeredRowsFixture(), SettingsDeps{
		Share: func(PermissionRow) ShareResult { return ShareResult{} }, Approved: true,
	}, SessionSettings{})
	a.stepSettingsTab(1)
	pp := a.settingsPicker
	pp.list.SetCurrentItem(0)
	before := pp.footer.GetText(false)

	drawPrimitive(t, a.pages, 80, 24)
	x, y, _, _ := pp.footer.GetRect()
	clickPages(a, x+1, y)
	a.app.GetFocus().InputHandler()(tcell.NewEventKey(tcell.KeyDown, 0, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })

	if got := pp.list.GetCurrentItem(); got != 1 {
		t.Errorf("current row = %d after Down, want 1", got)
	}
	if got := pp.footer.GetText(false); got == before {
		t.Errorf("footer stayed %q after Down onto a row with a different footer", got)
	}
}

type concurrencyWrite struct {
	n       int
	project bool
}

type fakeConcurrency struct {
	n           int
	source      string
	projectPath string
	shadow      bool
	wrote       []concurrencyWrite
}

func (f *fakeConcurrency) seam() SessionSettings {
	return SessionSettings{
		ProjectSettingsPath: f.projectPath,
		AgentMaxConcurrency: func() (int, string) { return f.n, f.source },
		SetAgentMaxConcurrency: func(n int, project bool) (bool, error) {
			f.wrote = append(f.wrote, concurrencyWrite{n, project})
			if f.shadow {
				return true, nil
			}
			f.n, f.source = n, "global"
			if project {
				f.source = "project"
			}
			return false, nil
		},
	}
}

func openConcurrencyTab(t *testing.T, a *App, session SessionSettings) {
	t.Helper()
	NewSettingsPicker(a, OpenRouterSettings{}, session).Present(unlayeredPermissionRows(permissionsFixture()), SettingsDeps{})
	a.stepSettingsTab(-1)
	if a.settingsPicker.activeTab != permTabIndexSettings {
		t.Fatalf("active tab = %d, want the settings tab", a.settingsPicker.activeTab)
	}
}

func openConcurrencyEditor(t *testing.T, a *App, row int) (*tview.InputField, *tview.DropDown) {
	t.Helper()
	pressEnterOnRow(t, a, row)
	pp := a.settingsPicker
	if !a.pages.HasPage(settingsDeletePage) || pp.concurrency == nil || pp.target == nil || a.app.GetFocus() != pp.concurrency {
		t.Fatal("Enter on the concurrency row opened no focused editor")
	}
	return pp.concurrency, pp.target
}

func TestSettingsPicker_ConcurrencyRowShowsValueSourceAndHelp(t *testing.T) {
	for _, source := range []string{"default", "global", "project"} {
		a := New(nil)
		openConcurrencyTab(t, a, (&fakeConcurrency{n: 6, source: source}).seam())
		assertRows(t, a, permTabIndexSettings, []string{"session retention (days)   default", "agent max concurrency   6 (" + source + ")"})
		a.settingsPicker.list.SetCurrentItem(1)
		a.updateRowHelp(1)
		if got := permissionsHelp(a); got != rowHelpWant(settingsRowConcurrency, "") {
			t.Errorf("help = %q, want %q", got, helpConcurrency)
		}
	}
}

func TestSettingsPicker_ConcurrencyRowFollowsHiddenEnvRow(t *testing.T) {
	a := New(nil)
	f := &fakeConcurrency{n: 3, source: "default"}
	session := f.seam()
	session.HiddenEnv.Rows = func() []HiddenEnvRow { return nil }
	openConcurrencyTab(t, a, session)
	rows := permissionsRowsOnTab(a)
	if len(rows) != 3 || rows[2] != "agent max concurrency   3 (default)" {
		t.Fatalf("rows = %v, want the concurrency row after the hidden env row", rows)
	}
	field, _ := openConcurrencyEditor(t, a, 2)
	field.SetText("2")
	sendFieldKey(a, field, tcell.KeyEnter)
	if want := []concurrencyWrite{{2, false}}; !slices.Equal(f.wrote, want) {
		t.Errorf("writes = %v, want %v", f.wrote, want)
	}
}

func TestSettingsPicker_ConcurrencyEditorRejectsInvalidInput(t *testing.T) {
	for _, text := range []string{"0", "abc", ""} {
		a := New(nil)
		f := &fakeConcurrency{n: 3, source: "default", projectPath: "/p/.codemeld/settings.yaml"}
		openConcurrencyTab(t, a, f.seam())
		field, _ := openConcurrencyEditor(t, a, 1)
		field.SetText(text)
		sendFieldKey(a, field, tcell.KeyEnter)
		if len(f.wrote) != 0 {
			t.Errorf("%q wrote %v, want no setter call", text, f.wrote)
		}
		if got := a.NoticeText(); !strings.HasPrefix(got, "couldn't change the agent max concurrency setting: ") {
			t.Errorf("%q notice = %q, want the failed-setting notice", text, got)
		}
		if got := permissionsRowsOnTab(a)[1]; got != "agent max concurrency   3 (default)" {
			t.Errorf("%q row = %q, want unchanged", text, got)
		}
	}
}

func TestSettingsPicker_ConcurrencyEditorTargets(t *testing.T) {
	const projectPath = "/p/.codemeld/settings.yaml"
	for _, tc := range []struct {
		name, source, projectPath string
		wantOptions               []string
		wantCurrent               string
	}{
		{"project supplies", "project", projectPath, []string{"Global", "This project"}, "This project"},
		{"global supplies", "global", projectPath, []string{"Global", "This project"}, "Global"},
		{"default", "default", projectPath, []string{"Global", "This project"}, "Global"},
		{"no project layer", "global", "", []string{"Global"}, "Global"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			openConcurrencyTab(t, a, (&fakeConcurrency{n: 4, source: tc.source, projectPath: tc.projectPath}).seam())
			_, target := openConcurrencyEditor(t, a, 1)
			var options []string
			for i := range target.GetOptionCount() {
				target.SetCurrentOption(i)
				_, label := target.GetCurrentOption()
				options = append(options, label)
			}
			a.cancelSettingsDelete()
			_, target = openConcurrencyEditor(t, a, 1)
			if !slices.Equal(options, tc.wantOptions) {
				t.Errorf("targets = %v, want %v", options, tc.wantOptions)
			}
			if _, got := target.GetCurrentOption(); got != tc.wantCurrent {
				t.Errorf("editor starts on %q, want %q", got, tc.wantCurrent)
			}
		})
	}
}

func TestSettingsPicker_ConcurrencyEditorWritesTheChosenTarget(t *testing.T) {
	a := New(nil)
	f := &fakeConcurrency{n: 3, source: "default", projectPath: "/p/.codemeld/settings.yaml"}
	openConcurrencyTab(t, a, f.seam())
	field, target := openConcurrencyEditor(t, a, 1)
	field.SetText(" 2 ")
	sendFieldKey(a, field, tcell.KeyTab)
	if a.app.GetFocus() != target {
		t.Fatal("Tab in the value field did not move to the target choice")
	}
	target.InputHandler()(tcell.NewEventKey(tcell.KeyRight, 0, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
	target.InputHandler()(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), func(p tview.Primitive) { a.app.SetFocus(p) })
	if want := []concurrencyWrite{{2, true}}; !slices.Equal(f.wrote, want) {
		t.Fatalf("writes = %v, want %v", f.wrote, want)
	}
	if a.pages.HasPage(settingsDeletePage) {
		t.Error("editor still open after submit")
	}
	if got := permissionsRowsOnTab(a)[1]; got != "agent max concurrency   2 (project)" {
		t.Errorf("row = %q", got)
	}
	if a.NoticeText() != "" {
		t.Errorf("notice = %q, want none", a.NoticeText())
	}
}

func TestSettingsPicker_ConcurrencyShadowedGlobalWriteNotifies(t *testing.T) {
	a := New(nil)
	f := &fakeConcurrency{n: 6, source: "project", projectPath: "/p/.codemeld/settings.yaml", shadow: true}
	openConcurrencyTab(t, a, f.seam())
	field, target := openConcurrencyEditor(t, a, 1)
	target.SetCurrentOption(0)
	field.SetText("2")
	sendFieldKey(a, field, tcell.KeyEnter)
	if want := []concurrencyWrite{{2, false}}; !slices.Equal(f.wrote, want) {
		t.Fatalf("writes = %v, want %v", f.wrote, want)
	}
	want := "updated the global settings file; /p/.codemeld/settings.yaml sets agent max concurrency to 6, which this session keeps using"
	if got := a.NoticeText(); got != want {
		t.Errorf("notice = %q, want %q", got, want)
	}
	if got := permissionsRowsOnTab(a)[1]; got != "agent max concurrency   6 (project)" {
		t.Errorf("row = %q, want the project value unchanged", got)
	}
}
