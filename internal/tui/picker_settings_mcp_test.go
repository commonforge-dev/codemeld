package tui

import (
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/permissions"
)

const mcpTestPlanWarning = "its tools can run in Plan mode; Plan mode cannot check what they do"

var mcpTestGrant = PermissionRow{Entry: permissions.PermissionEntry{Kind: "direct", Subject: "ls", PathScope: "*", GrantKind: "global"}}

func mcpTestDeps(a *App, view func() MCPPageView, writable bool) SettingsDeps {
	deps := SettingsDeps{
		Picker: NewSettingsPicker(a, OpenRouterSettings{}, SessionSettings{}),
		Rows:   func() []PermissionRow { return []PermissionRow{mcpTestGrant} },
		MCP:    MCPPageDeps{View: view},
	}
	if writable {
		deps.Writable.List = func() WritableFoldersView { return WritableFoldersView{} }
	}
	return deps
}

func openSettingsForMCP(t *testing.T, a *App, deps SettingsDeps) {
	t.Helper()
	if res := newSettingsRegistry(t, deps).DispatchSlashInput("/settings", newFakeHost()); res.Status != StatusHandled || res.Err != nil {
		t.Fatalf("dispatch /settings = %+v", res)
	}
	a.ShowSettingsTabForTest()
}

func openMCPDirect(t *testing.T, a *App, view func() MCPPageView) {
	t.Helper()
	r, err := NewRegistry([]Command{{Name: "mcp", Description: "MCP servers", ArgSig: ArgNone, Phase: PhaseOne, Handler: NewMCPHandler(mcpTestDeps(a, view, false))}})
	if err != nil {
		t.Fatal(err)
	}
	if res := r.DispatchSlashInput("/mcp", newFakeHost()); res.Status != StatusHandled || res.Err != nil {
		t.Fatalf("dispatch /mcp = %+v", res)
	}
}

func fixedMCPView(v MCPPageView) func() MCPPageView {
	return func() MCPPageView { return v }
}

func twoMCPRows() MCPPageView {
	return MCPPageView{ApprovalStore: "/home/u/.codemeld/approved-mcp-servers.yaml", Rows: []MCPServerRow{
		{Name: "docs", ID: "d1", Source: "settings.yaml", Target: "https://docs.example.com", Remote: true, Modes: []string{"build"}, State: "connected", ToolCount: 2},
		{Name: "git", ID: "g1", Source: "settings.local.yaml", Target: "git-mcp --stdio", Modes: []string{"build"}, State: "paused"},
	}}
}

func mcpPageLines(a *App) []string {
	return strings.Split(a.MCPPageTextForTest(), "\n")
}

func TestMCPPage_SettingsRowPlaceAndValue(t *testing.T) {
	for _, tc := range []struct {
		name     string
		writable bool
		mcp      bool
		want     []string
	}{
		{"with writable", true, true, []string{"session retention (days)   default", "writable folders   0 listed ›", "MCP servers   2 configured ›"}},
		{"without writable", false, true, []string{"session retention (days)   default", "MCP servers   2 configured ›"}},
		{"without MCP deps", true, false, []string{"session retention (days)   default", "writable folders   0 listed ›"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			var view func() MCPPageView
			if tc.mcp {
				view = fixedMCPView(twoMCPRows())
			}
			openSettingsForMCP(t, a, mcpTestDeps(a, view, tc.writable))
			got := permissionsRowsOnTab(a)
			if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Fatalf("settings tab rows = %q, want %q", got, tc.want)
			}
			if !tc.mcp {
				return
			}
			last := len(tc.want) - 1
			a.settingsPicker.list.SetCurrentItem(last)
			a.updateRowHelp(last)
			if got := permissionsHelp(a); got != "Servers this project declares, their state and tools; Enter opens the MCP page" {
				t.Fatalf("MCP row help = %q", got)
			}
			pressEnterOnRow(t, a, last)
			if a.MCPPageTextForTest() == "" || a.pages.HasPage(settingsWritablePage) {
				t.Fatal("Enter on the MCP row did not open the MCP page")
			}
		})
	}
}

func TestMCPPage_EscReturnsToTheMCPRow(t *testing.T) {
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, fixedMCPView(twoMCPRows()), true))
	if !a.OpenMCPRowForTest() {
		t.Fatal("OpenMCPRowForTest opened no page")
	}
	if !a.pages.HasPage(settingsMCPPage) || a.app.GetFocus() != a.settingsPicker.mcp.list {
		t.Fatal("the MCP page is not mounted with its list focused")
	}
	if got := mcpPageLines(a); got[len(got)-1] != "details enter   esc back" {
		t.Fatalf("footer = %q, want esc back", got[len(got)-1])
	}
	a.HandleEsc()
	pp := a.settingsPicker
	if a.pages.HasPage(settingsMCPPage) || a.MCPPageTextForTest() != "" {
		t.Fatal("Esc left the MCP page open")
	}
	if !a.settingsPickerOpen || pp.activeTab != permTabIndexSettings || pp.list.GetCurrentItem() != 2 || a.app.GetFocus() != pp.list {
		t.Fatalf("after Esc: open=%v tab=%d cursor=%d, want the settings tab on the MCP row", a.settingsPickerOpen, pp.activeTab, pp.list.GetCurrentItem())
	}
}

func TestMCPPage_RowsShowOnlyNameAndStatus(t *testing.T) {
	view := MCPPageView{Rows: []MCPServerRow{
		{Name: "alpha", Source: "settings.yaml", Target: "https://a.example.com", Remote: true, Modes: []string{"build", "auto_edits"}, State: "connected", ToolCount: 3, Skipped: 1},
		{Name: "b", Source: "settings.local.yaml", Target: "b-server --stdio", Modes: []string{"auto_edits"}, State: "connecting"},
		{Name: "c", Source: "settings.yaml", Target: "c-server", Modes: []string{"build"}, State: "failed", Reason: "exit status 1"},
		{Name: "d", Source: "settings.yaml", Target: "d-server", State: "not approved"},
		{Name: "e", Source: "settings.yaml", Target: "e-server", State: "declined"},
		{Name: "f", Source: "settings.yaml", Target: "f-server", Modes: []string{"build"}, State: "paused", Warnings: []string{"token variable F_TOKEN not set"}},
		{Name: "github-tools", Source: "settings.yaml", Target: "https://g.example.com", Remote: true, Modes: []string{"build"}, State: "sign-in required",
			Warnings: []string{"sign-in not saved: disk full", "approval not saved: read-only"}},
	}}
	want := []string{
		"",
		"alpha          connected",
		"b              connecting",
		"c              failed: exit status 1",
		"d              not approved",
		"e              declined",
		"f              paused (warnings)",
		"github-tools   sign-in required (warnings)",
		"details enter   esc back",
	}
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, fixedMCPView(view), false))
	a.OpenMCPRowForTest()
	got := mcpPageLines(a)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("page lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := a.MCPRowDetailForTest(2); !strings.Contains(got, "\nstatus: failed: exit status 1\n") {
		t.Fatalf("failed row details:\n%s\nwant status: failed: exit status 1", got)
	}
	if got := a.MCPRowDetailForTest(6); !strings.Contains(got, "\nwarnings:\n  sign-in not saved: disk full\n  approval not saved: read-only\n") {
		t.Fatalf("warning row details:\n%s\nwant each warning on its own line", got)
	}
}

func TestMCPPage_EmptyViewShowsPlaceholder(t *testing.T) {
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, fixedMCPView(MCPPageView{}), false))
	a.OpenMCPRowForTest()
	if got := mcpPageLines(a); len(got) != 3 || got[1] != "(no MCP servers declared)" {
		t.Fatalf("page lines = %q, want the placeholder row", got)
	}
	if a.MCPRowDetailForTest(0) != "" {
		t.Fatal("the placeholder row opened details")
	}
}

func TestMCPPage_PlanDisclosure(t *testing.T) {
	plan := MCPPageView{Rows: []MCPServerRow{
		{Name: "a", Source: "settings.yaml", Target: "a", Modes: []string{"build"}, State: "connected"},
		{Name: "b", Source: "settings.yaml", Target: "b", Modes: []string{"plan", "build"}, State: "connected"},
	}}
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, fixedMCPView(plan), false))
	a.OpenMCPRowForTest()
	lines := mcpPageLines(a)
	if lines[0] != "Plan ticked: "+mcpTestPlanWarning {
		t.Fatalf("info line = %q, want the Plan disclosure", lines[0])
	}
	if lines[1] != "a   connected" || lines[2] != "b   connected" {
		t.Fatalf("rows = %q, want name and status only", lines[1:3])
	}
	if got := a.MCPRowDetailForTest(1); !strings.Contains(got, "\nmodes: Plan, Build\n") {
		t.Fatalf("plan row details:\n%s\nwant modes: Plan, Build", got)
	}

	b := New(nil)
	plan.Rows = plan.Rows[:1]
	openSettingsForMCP(t, b, mcpTestDeps(b, fixedMCPView(plan), false))
	b.OpenMCPRowForTest()
	if got := b.MCPPageTextForTest(); strings.Contains(got, mcpTestPlanWarning) {
		t.Fatalf("page without a Plan row shows the disclosure:\n%s", got)
	}
}

func TestMCPPage_DetailsAndEscKeepTheRow(t *testing.T) {
	view := MCPPageView{ApprovalStore: "/home/u/.codemeld/approved-mcp-servers.yaml", Rows: []MCPServerRow{
		{Name: "remote", Source: "settings.yaml", Target: "https://r.example.com/v1/mcp", Remote: true, State: "failed", Reason: "401", StderrTail: "should not show", Files: []string{"/p/.codemeld/settings.yaml"}},
		{Name: "local", ID: "l1", Source: "settings.local.yaml", Target: "srv --stdio", Modes: []string{"build"}, State: "failed", Reason: "exit status 2", ToolCount: 2, Skipped: 1,
			Warnings: []string{"token variable L_TOKEN not set"},
			Tools: []string{"search", "fetch"}, StderrTail: "boom\nmore\n", Files: []string{"/p/.codemeld/settings.yaml", "/p/.codemeld/settings.local.yaml"}},
	}}
	reads := 0
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, func() MCPPageView { reads++; return view }, false))
	a.OpenMCPRowForTest()

	want := strings.Join([]string{
		"local",
		"id: l1",
		"status: failed: exit status 2",
		"declared in: settings.local.yaml",
		"command: srv --stdio",
		"modes: Build",
		"warnings:",
		"  token variable L_TOKEN not set",
		"tools: 2, 1 skipped",
		"  search",
		"  fetch",
		"last failure: exit status 2",
		"stderr (last lines):",
		"  boom",
		"  more",
		"approvals: /home/u/.codemeld/approved-mcp-servers.yaml",
		"declared in: /p/.codemeld/settings.yaml",
		"declared in: /p/.codemeld/settings.local.yaml",
	}, "\n")
	if got := a.MCPRowDetailForTest(1); got != want {
		t.Fatalf("local details:\n%s\nwant:\n%s", got, want)
	}
	pg := a.settingsPicker.mcp
	if !a.pages.HasPage(settingsMCPDetailPage) || a.app.GetFocus() != pg.detail {
		t.Fatal("details page not mounted and focused")
	}
	before := reads
	a.HandleEsc()
	if a.pages.HasPage(settingsMCPDetailPage) || !a.pages.HasPage(settingsMCPPage) || a.app.GetFocus() != pg.list || pg.list.GetCurrentItem() != 1 {
		t.Fatalf("Esc from details: cursor=%d, want the page with row 1 highlighted and focused", pg.list.GetCurrentItem())
	}
	if reads <= before {
		t.Fatal("returning from details did not read the view again")
	}

	got := a.MCPRowDetailForTest(0)
	if strings.Contains(got, "stderr") || strings.Contains(got, "should not show") {
		t.Fatalf("remote details show a stderr block:\n%s", got)
	}
	if !strings.Contains(got, "\nurl: https://r.example.com/v1/mcp\n") || !strings.Contains(got, "(no tools)") || !strings.Contains(got, "last failure: 401") {
		t.Fatalf("remote details:\n%s", got)
	}
}

func TestMCPPage_EnterOpensDetails(t *testing.T) {
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, fixedMCPView(twoMCPRows()), false))
	a.OpenMCPRowForTest()
	a.settingsPicker.mcp.list.SetCurrentItem(1)
	sendFocusedKey(a, tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	if pg := a.settingsPicker.mcp; pg.detail == nil || !strings.HasPrefix(pg.detail.GetText(false), "git\nid: g1\nstatus: paused\n") {
		t.Fatal("Enter on row 1 did not open its details")
	}
}

func TestMCPPage_DetailsShowTheID(t *testing.T) {
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, fixedMCPView(twoMCPRows()), false))
	a.OpenMCPRowForTest()
	if got := a.MCPRowDetailForTest(0); !strings.HasPrefix(got, "docs\nid: d1\nstatus: connected\n") {
		t.Fatalf("docs details:\n%s\nwant id: d1 under the name", got)
	}
}

func TestMCPPage_UntrustedShowsNoRowsAndNoAdd(t *testing.T) {
	view := twoMCPRows()
	view.Untrusted = true
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, fixedMCPView(view), false))
	a.OpenMCPRowForTest()
	want := "\nproject settings are not loaded: this project is not trusted\ndetails enter   esc back"
	if got := a.MCPPageTextForTest(); got != want {
		t.Fatalf("untrusted page = %q, want %q", got, want)
	}
	if a.MCPRowDetailForTest(0) != "" {
		t.Fatal("the untrusted line opened details")
	}
}

func TestMCPPage_HostileTextRendersLiterally(t *testing.T) {
	const hostile = "x[red]y\x1b[2J\nz"
	const collapsed = "x[red]y\x1b[2J z"
	view := MCPPageView{ApprovalStore: "/a", Rows: []MCPServerRow{{
		Name: hostile, Source: "settings.yaml", Target: hostile, State: "failed", Reason: hostile,
		Tools: []string{hostile}, ToolCount: 1, StderrTail: hostile, Warnings: []string{hostile},
	}}}
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, fixedMCPView(view), false))
	a.OpenMCPRowForTest()
	wantRow := collapsed + "   failed: " + collapsed + " (warnings)"
	if got := mcpPageLines(a)[1]; got != wantRow {
		t.Fatalf("row = %q, want %q", got, wantRow)
	}
	if screen := overlayText(drawPrimitive(t, a.pages, 200, 24)); !strings.Contains(screen, "x[red]y") {
		t.Fatalf("page screen does not show the literal tag:\n%s", screen)
	}

	detail := a.MCPRowDetailForTest(0)
	for _, want := range []string{"status: failed: " + collapsed, "command: " + collapsed, "  " + collapsed, "last failure: " + collapsed, "stderr (last lines):\n  x[red]y\x1b[2J\n  z"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("details missing %q:\n%s", want, detail)
		}
	}
	if screen := overlayText(drawPrimitive(t, a.pages, 200, 24)); !strings.Contains(screen, "last failure: x[red]y") {
		t.Fatalf("details screen does not show the literal tag:\n%s", screen)
	}
}

func TestMCPPage_DirectOpenAndOneEscCloses(t *testing.T) {
	a := New(nil)
	openMCPDirect(t, a, fixedMCPView(twoMCPRows()))
	lines := mcpPageLines(a)
	if lines[len(lines)-1] != "details enter   esc close" {
		t.Fatalf("direct footer = %q, want esc close", lines[len(lines)-1])
	}
	if a.app.GetFocus() != a.settingsPicker.mcp.list || a.settingsPicker.activeTab != permTabIndexSettings {
		t.Fatal("the direct page list is not focused over the settings tab")
	}
	if a.SettingsOverlayText() == "" {
		t.Fatal("overlay not open under the direct page")
	}

	a.MCPRowDetailForTest(0)
	a.HandleEsc()
	if a.MCPPageTextForTest() == "" || !a.settingsPickerOpen {
		t.Fatal("Esc from details closed the direct page, want it back on the page")
	}

	a.HandleEsc()
	if a.MCPPageTextForTest() != "" || a.SettingsOverlayText() != "" || a.settingsPickerOpen {
		t.Fatal("one Esc on the direct page left the page or the overlay open")
	}
	for _, page := range []string{settingsPickerPage, settingsMCPPage, settingsMCPDetailPage} {
		if a.pages.HasPage(page) {
			t.Fatalf("page %s still mounted", page)
		}
	}
}

func TestMCPPage_ConfirmCancelRefocusesTheMCPList(t *testing.T) {
	a := New(nil)
	openMCPDirect(t, a, fixedMCPView(twoMCPRows()))
	a.showSettingsConfirm("sure?", "Do", func() {})
	if a.app.GetFocus() == a.settingsPicker.mcp.list {
		t.Fatal("the confirm did not take focus")
	}
	a.HandleEsc()
	if a.pages.HasPage(settingsDeletePage) || a.app.GetFocus() != a.settingsPicker.mcp.list {
		t.Fatal("cancelling the confirm did not give focus back to the MCP list")
	}
}

func TestMCPPage_DismissRemovesTheMCPPages(t *testing.T) {
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, fixedMCPView(twoMCPRows()), false))
	a.OpenMCPRowForTest()
	a.MCPRowDetailForTest(0)
	a.dismissSettingsPicker()
	if a.pages.HasPage(settingsMCPPage) || a.pages.HasPage(settingsMCPDetailPage) {
		t.Fatal("closing /settings left an MCP page mounted")
	}
}

func drawnMCPPage(t *testing.T, a *App, width, height int) string {
	t.Helper()
	return strings.Join(strings.Fields(overlayText(drawPrimitive(t, a.pages, width, height))), " ")
}

func TestMCPPage_PlanDisclosureFitsTheRenderedWidth(t *testing.T) {
	view := MCPPageView{Rows: []MCPServerRow{{Name: "b", Source: "settings.yaml", Target: "b", Modes: []string{"plan"}, State: "connected"}}}
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, fixedMCPView(view), false))
	a.OpenMCPRowForTest()
	for _, width := range []int{80, 40, 80, 24} {
		if got := drawnMCPPage(t, a, width, 24); !strings.Contains(got, "Plan ticked: "+mcpTestPlanWarning) || !strings.Contains(got, "b connected") {
			t.Fatalf("at width %d the page drew %q, want the whole Plan disclosure and the row", width, got)
		}
	}
}

func TestMCPPage_TallRowScrollsToItsTailAndKeepsNavigation(t *testing.T) {
	view := MCPPageView{Rows: []MCPServerRow{
		{Name: "tall", Source: "settings.yaml", Target: "https://tall.example.com/" + strings.Repeat("segment/", 12), Remote: true, Modes: []string{"build"},
			State: "failed", Reason: strings.Repeat("handshake refused ", 6), ToolCount: 3, Skipped: 1, Warnings: []string{"token variable T_TOKEN not set", "final warning here"}},
		{Name: "next", Source: "settings.yaml", Target: "n", Modes: []string{"build"}, State: "connected"},
	}}
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, fixedMCPView(view), false))
	a.OpenMCPRowForTest()
	list := a.settingsPicker.mcp.list
	const width, height = 12, 6
	if got := drawnMCPPage(t, a, width, height); !strings.Contains(got, "tall") || strings.Contains(got, "(warnings)") {
		t.Fatalf("first draw = %q, want the tall row's head without its tail", got)
	}
	x, y, _, _ := list.GetInnerRect()
	var got string
	for range 30 {
		list.MouseHandler()(tview.MouseScrollDown, tcell.NewEventMouse(x, y, tcell.ButtonNone, tcell.ModNone), func(tview.Primitive) {})
		got = drawnMCPPage(t, a, width, height)
	}
	if !strings.Contains(got, "(warnings)") || list.GetCurrentItem() != 0 {
		t.Fatalf("after scrolling, row %d drew %q, want the tall row's tail", list.GetCurrentItem(), got)
	}
	if strings.Contains(got, "next") {
		t.Fatalf("scrolling past the tall row's tail drew the next row: %q", got)
	}
	list.InputHandler()(tcell.NewEventKey(tcell.KeyDown, 0, tcell.ModNone), func(tview.Primitive) {})
	if got := drawnMCPPage(t, a, width, height); list.GetCurrentItem() != 1 || !strings.Contains(got, "next connected") {
		t.Fatalf("Down selected row %d and drew %q, want the next row", list.GetCurrentItem(), got)
	}
}

func TestMCPPage_RowShowsTheFailureReason(t *testing.T) {
	for _, tc := range []struct {
		name string
		row  MCPServerRow
		want string
	}{
		{"failed with reason", MCPServerRow{Name: "srv", State: "failed", Reason: "timed out after 15 seconds"}, "srv   failed: timed out after 15 seconds"},
		{"failed without reason", MCPServerRow{Name: "srv", State: "failed"}, "srv   failed: "},
		{"failed with warnings", MCPServerRow{Name: "srv", State: "failed", Reason: "program exited: exit status 1", Warnings: []string{"w"}}, "srv   failed: program exited: exit status 1 (warnings)"},
		{"control characters", MCPServerRow{Name: "srv", State: "failed", Reason: "a\nb\r\rc\t\td  e\x1bf"}, "srv   failed: a b c d e\x1bf"},
		{"connected", MCPServerRow{Name: "srv", State: "connected", Reason: "ignored"}, "srv   connected"},
		{"paused", MCPServerRow{Name: "srv", State: "paused"}, "srv   paused"},
		{"sign-in required", MCPServerRow{Name: "srv", State: "sign-in required"}, "srv   sign-in required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := renderMCPRow(tc.row, 3); got != tc.want {
				t.Fatalf("row = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMCPPage_LongFailureReasonWrapsWithinItsRow(t *testing.T) {
	const reason = "handshake refused by the remote peer after protocol negotiation ended badly"
	view := MCPPageView{Rows: []MCPServerRow{{Name: "svc", Source: "settings.yaml", Target: "svc", Modes: []string{"build"}, State: "failed", Reason: reason}}}
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, fixedMCPView(view), false))
	a.OpenMCPRowForTest()
	screen := drawPrimitive(t, a.pages, 40, 24)
	if got := strings.Join(strings.Fields(overlayText(screen)), " "); !strings.Contains(got, "svc failed: "+reason) {
		t.Fatalf("page drew %q, want the whole reason", got)
	}
	first, last := -1, -1
	for i, row := range screenRows(screen) {
		if first < 0 && strings.Contains(row, "svc") {
			first = i
		}
		if strings.Contains(row, "badly") {
			last = i
		}
	}
	if first < 0 || last <= first {
		t.Fatalf("name on line %d, reason end on line %d, want the reason end on a later line", first, last)
	}
}

func TestMCPPage_EscFromDetailsKeepsTheServerAfterAReorder(t *testing.T) {
	view := twoMCPRows()
	a := New(nil)
	deps := mcpTestDeps(a, func() MCPPageView { return view }, false)
	deps.MCP.Pause = func(string) string { return "" }
	deps.MCP.Resume = func(string) string { return "" }
	openSettingsForMCP(t, a, deps)
	a.OpenMCPRowForTest()
	a.MCPRowDetailForTest(1)
	view.Rows = []MCPServerRow{view.Rows[1], view.Rows[0]}
	a.HandleEsc()
	pg := a.settingsPicker.mcp
	if got := pg.highlightedName(); got != "g1" {
		t.Fatalf("Esc from g1's details highlighted %q, want g1", got)
	}
	if got, want := mcpPageLines(a)[3], "resume p   details enter   esc back"; got != want {
		t.Fatalf("footer = %q, want g1's %q", got, want)
	}
}

func TestMCPPage_DrawKeepsTheServerAfterAReorder(t *testing.T) {
	view := twoMCPRows()
	a := New(nil)
	openSettingsForMCP(t, a, mcpTestDeps(a, func() MCPPageView { return view }, false))
	a.OpenMCPRowForTest()
	view.Rows = []MCPServerRow{view.Rows[1], view.Rows[0]}
	drawnMCPPage(t, a, 80, 24)
	if pg := a.settingsPicker.mcp; pg.highlightedName() != "d1" || pg.list.GetCurrentItem() != 1 {
		t.Fatalf("after the reorder row %d (%q) is highlighted, want d1 at row 1", pg.list.GetCurrentItem(), pg.highlightedName())
	}
}

func TestMCPPage_DrawAfterTheServerIsGone(t *testing.T) {
	rows := map[string]MCPServerRow{}
	for _, id := range []string{"a1", "b1", "c1", "d1", "e1"} {
		rows[id] = MCPServerRow{Name: id[:1], ID: id, Source: "settings.yaml", Target: "t", State: "connected"}
	}
	pick := func(ids ...string) MCPPageView {
		v := MCPPageView{}
		for _, id := range ids {
			v.Rows = append(v.Rows, rows[id])
		}
		return v
	}
	for _, tc := range []struct {
		name, highlight string
		after           []string
		want            string
	}{
		{"the server that followed it", "b1", []string{"a1", "e1", "d1"}, "d1"},
		{"last row: the nearest earlier server", "e1", []string{"c1", "b1", "a1"}, "c1"},
		{"no server left: the placeholder", "c1", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := pick("a1", "b1", "c1", "d1", "e1")
			a := New(nil)
			openSettingsForMCP(t, a, mcpTestDeps(a, func() MCPPageView { return view }, false))
			a.OpenMCPRowForTest()
			pg := a.settingsPicker.mcp
			pg.list.SetCurrentItem(slices.IndexFunc(view.Rows, func(r MCPServerRow) bool { return r.ID == tc.highlight }))
			view = pick(tc.after...)
			drawnMCPPage(t, a, 80, 24)
			if got := pg.highlightedName(); got != tc.want || (tc.want == "" && pg.list.GetCurrentItem() != 0) {
				t.Fatalf("row %d (%q) is highlighted, want %q", pg.list.GetCurrentItem(), got, tc.want)
			}
		})
	}
}
