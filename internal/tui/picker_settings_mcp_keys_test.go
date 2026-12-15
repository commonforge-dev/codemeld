package tui

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

type mcpKeyCalls struct {
	calls  []string
	modes  []string
	grants []PermissionRow
	answer MCPApprovalAnswer
}

func mcpKeysView() MCPPageView {
	return MCPPageView{Rows: []MCPServerRow{
		{Name: "docs", ID: "d1", Source: "settings.yaml", Target: "https://docs.example.com", Remote: true, Modes: []string{"build"}, State: "connected"},
		{Name: "git", ID: "g1", Source: "settings.local.yaml", Target: "git-mcp", Modes: []string{"build"}, State: "paused"},
		{Name: "web", ID: "w1", Source: "settings.yaml", Target: "https://web.example.com", Remote: true, State: "declined"},
		{Name: "new", ID: "n1", Source: "settings.yaml", Target: "https://new.example.com", Remote: true, State: "not approved"},
		{Name: "mine", ID: "m1", Source: "settings.local.yaml", Target: "https://mine.example.com", Remote: true, Modes: []string{"build"}, State: "connected"},
	}}
}

func openMCPKeysPage(t *testing.T) (*App, *mcpKeyCalls) {
	t.Helper()
	a := New(nil)
	c := &mcpKeyCalls{}
	deps := mcpTestDeps(a, fixedMCPView(mcpKeysView()), false)
	record := func(call string) string {
		c.calls = append(c.calls, call)
		return ""
	}
	deps.MCP.SetModes = func(id string, modes []string) string {
		c.modes = modes
		return record("modes " + id)
	}
	deps.MCP.ApprovalRequest = func(id string, grants []PermissionRow) (MCPApprovalRequest, string) {
		c.grants = grants
		record("request " + id)
		rows := mcpKeysView().Rows
		name := rows[slices.IndexFunc(rows, func(r MCPServerRow) bool { return r.ID == id })].Name
		return MCPApprovalRequest{ProjectRoot: "/p", Name: name, URL: "https://" + name + ".example.com/mcp", Modes: []string{"build"}}, ""
	}
	deps.MCP.Answer = func(id string, ans MCPApprovalAnswer) string {
		c.answer = ans
		return record("answer " + id)
	}
	deps.MCP.Revoke = func(id string) string { return record("revoke " + id) }
	deps.MCP.Pause = func(id string) string { return record("pause " + id) }
	deps.MCP.Resume = func(id string) string { return record("resume " + id) }
	deps.MCP.Remove = func(id string) string { return record("remove " + id) }
	openSettingsForMCP(t, a, deps)
	if !a.OpenMCPRowForTest() {
		t.Fatal("the MCP page did not open")
	}
	return a, c
}

func mcpKeysSelect(a *App, name string) {
	pg := a.settingsPicker.mcp
	pg.list.SetCurrentItem(slices.IndexFunc(pg.view.Rows, func(r MCPServerRow) bool { return r.Name == name }))
}

func mcpKeysPress(a *App, r rune) {
	sendFocusedKey(a, tcell.NewEventKey(tcell.KeyRune, r, tcell.ModNone))
}

func mcpKeysConfirmText(t *testing.T, a *App) string {
	t.Helper()
	page := a.pages.GetPage(settingsDeletePage)
	if page == nil {
		t.Fatal("no confirmation open")
	}
	return strings.Join(strings.Fields(overlayText(drawPrimitive(t, page, 200, 40))), " ")
}

func mcpKeysFooter(a *App) string {
	lines := mcpPageLines(a)
	return lines[len(lines)-1]
}

func TestMCPKeys_ModesOpensTickedBoxesAndSavesTheNewSet(t *testing.T) {
	a, c := openMCPKeysPage(t)
	mcpKeysSelect(a, "new")
	mcpKeysPress(a, 'm')
	if a.settingsPicker.mcp.modes != nil || a.pages.HasPage(settingsMCPModesPage) || len(c.calls) != 0 {
		t.Fatalf("m on a not approved row opened the modes or called %v", c.calls)
	}

	mcpKeysSelect(a, "docs")
	mcpKeysPress(a, 'm')
	field := a.settingsPicker.mcp.modes
	if field == nil || !a.pages.HasPage(settingsMCPModesPage) || a.app.GetFocus() != field {
		t.Fatal("m on an approved row did not open focused tick boxes")
	}
	if got := field.Modes(); !reflect.DeepEqual(got, []string{"build"}) {
		t.Fatalf("pre-ticked modes = %v, want the row's [build]", got)
	}
	sendFocusedKey(a, keyEv(tcell.KeyEnter))
	sendFocusedKey(a, keyEv(tcell.KeyTab))
	sendFocusedKey(a, keyEv(tcell.KeyEnter))
	if !reflect.DeepEqual(c.calls, []string{"modes d1"}) || !reflect.DeepEqual(c.modes, []string{"plan", "build"}) {
		t.Fatalf("calls = %v with modes %v, want SetModes(d1, [plan build])", c.calls, c.modes)
	}
	pg := a.settingsPicker.mcp
	if pg.modes != nil || a.pages.HasPage(settingsMCPModesPage) || a.app.GetFocus() != pg.list || pg.list.GetCurrentItem() != 0 {
		t.Fatal("saving did not return to the page with docs highlighted")
	}
}

func TestMCPKeys_ApproveOpensThePromptAndPassesTheAnswer(t *testing.T) {
	a, c := openMCPKeysPage(t)
	mcpKeysSelect(a, "web")
	mcpKeysPress(a, 'y')
	if !reflect.DeepEqual(c.calls, []string{"request w1"}) || !reflect.DeepEqual(c.grants, []PermissionRow{mcpTestGrant}) {
		t.Fatalf("calls = %v grants = %v, want ApprovalRequest(w1) with the picker's grant rows", c.calls, c.grants)
	}
	form := a.mcpApproval
	if form == nil || !a.mcpApprovalOpen || !strings.Contains(form.text, "Server: web") {
		t.Fatal("y on a declined row did not show the approval prompt for web")
	}
	form.field.setModes([]string{"plan", "build"})
	form.approve.InputHandler()(keyEv(tcell.KeyEnter), func(p tview.Primitive) { a.app.SetFocus(p) })
	want := MCPApprovalAnswer{Choice: "approve", Modes: []string{"plan", "build"}}
	if !reflect.DeepEqual(c.calls, []string{"request w1", "answer w1"}) || !reflect.DeepEqual(c.answer, want) {
		t.Fatalf("calls = %v answer = %+v, want Answer(w1, %+v)", c.calls, c.answer, want)
	}
	pg := a.settingsPicker.mcp
	if a.mcpApprovalOpen || !a.pages.HasPage(settingsMCPPage) || a.app.GetFocus() != pg.list || pg.list.GetCurrentItem() != 2 {
		t.Fatal("answering did not close the prompt and return to the page on web")
	}
}

func TestMCPKeys_EscOnTheApprovalPromptKeepsThePage(t *testing.T) {
	a, c := openMCPKeysPage(t)
	mcpKeysSelect(a, "new")
	mcpKeysPress(a, 'y')
	if !a.mcpApprovalOpen {
		t.Fatal("y on a not approved row did not show the approval prompt")
	}
	a.HandleEsc()
	if a.mcpApprovalOpen || a.pages.HasPage(mcpApprovalPage) {
		t.Fatal("Esc left the approval prompt open")
	}
	if c.answer.Choice != "not_now" {
		t.Fatalf("Esc answered %+v, want not now", c.answer)
	}
	if !a.settingsPickerOpen || a.settingsPicker.mcp == nil || !a.pages.HasPage(settingsMCPPage) || a.app.GetFocus() != a.settingsPicker.mcp.list {
		t.Fatal("Esc on the prompt closed the MCP page")
	}
}

func TestMCPKeys_RevokeAsksFirst(t *testing.T) {
	a, c := openMCPKeysPage(t)
	mcpKeysSelect(a, "docs")
	mcpKeysPress(a, 'y')
	want := "Revoke approval for `docs`? It is disconnected now, its tools answer \"server `docs` unavailable: not approved\" for the rest of this session, and you are asked about it again at the next session start."
	if got := mcpKeysConfirmText(t, a); !strings.Contains(got, want) {
		t.Fatalf("confirmation = %q, want %q", got, want)
	}
	a.HandleEsc()
	if len(c.calls) != 0 || a.pages.HasPage(settingsDeletePage) {
		t.Fatalf("cancelled revoke called %v", c.calls)
	}
	mcpKeysPress(a, 'y')
	sendFocusedKey(a, keyEv(tcell.KeyEnter))
	if !reflect.DeepEqual(c.calls, []string{"revoke d1"}) {
		t.Fatalf("calls = %v, want Revoke(d1) after confirming", c.calls)
	}
}

func TestMCPKeys_PauseAndResume(t *testing.T) {
	a, c := openMCPKeysPage(t)
	mcpKeysSelect(a, "docs")
	mcpKeysPress(a, 'p')
	mcpKeysSelect(a, "git")
	mcpKeysPress(a, 'p')
	mcpKeysSelect(a, "web")
	mcpKeysPress(a, 'p')
	if want := []string{"pause d1", "resume g1"}; !reflect.DeepEqual(c.calls, want) {
		t.Fatalf("calls = %v, want %v", c.calls, want)
	}
}

func TestMCPKeys_ActionReselectsTheRowByID(t *testing.T) {
	a, c := openMCPKeysPage(t)
	pp := a.settingsPicker
	view := mcpKeysView()
	view.Rows[0].Name = "renamed"
	view.Rows[0], view.Rows[1] = view.Rows[1], view.Rows[0]
	pp.deps.MCP.Pause = func(id string) string {
		pp.deps.MCP.View = fixedMCPView(view)
		c.calls = append(c.calls, "pause "+id)
		return ""
	}
	mcpKeysSelect(a, "docs")
	mcpKeysPress(a, 'p')
	if !reflect.DeepEqual(c.calls, []string{"pause d1"}) || pp.mcp.list.GetCurrentItem() != 1 {
		t.Fatalf("calls = %v, cursor = %d; want Pause(d1) and the renamed d1 row highlighted at 1", c.calls, pp.mcp.list.GetCurrentItem())
	}
}

func TestMCPKeys_FooterFollowsTheRow(t *testing.T) {
	a, _ := openMCPKeysPage(t)
	for _, tc := range []struct{ name, want string }{
		{"docs", "modes m   revoke y   pause p   remove r   details enter   esc back"},
		{"git", "modes m   revoke y   resume p   remove r   details enter   esc back"},
		{"web", "approve y   remove r   details enter   esc back"},
		{"new", "approve y   remove r   details enter   esc back"},
	} {
		mcpKeysSelect(a, tc.name)
		if got := mcpKeysFooter(a); got != tc.want {
			t.Fatalf("footer on %s = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestMCPKeys_RemoveConfirmations(t *testing.T) {
	const kept = "Your approval is deleted and the server is disconnected; its saved tool permissions are deleted; any credential stays in place."
	for _, tc := range []struct {
		name, id     string
		want, absent []string
	}{
		{"docs", "d1", []string{"Remove `docs` from the project's .codemeld/settings.yaml? It is removed for everyone who pulls the change. " + kept}, nil},
		{"git", "g1", []string{"Remove `git` from your .codemeld/settings.local.yaml? " + kept}, []string{"comes back", "everyone who pulls"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, c := openMCPKeysPage(t)
			mcpKeysSelect(a, tc.name)
			mcpKeysPress(a, 'r')
			got := mcpKeysConfirmText(t, a)
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Fatalf("confirmation = %q, want %q", got, want)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(got, absent) {
					t.Fatalf("confirmation = %q, should not say %q", got, absent)
				}
			}
			sendFocusedKey(a, keyEv(tcell.KeyTab))
			sendFocusedKey(a, keyEv(tcell.KeyEnter))
			if len(c.calls) != 0 || a.pages.HasPage(settingsDeletePage) {
				t.Fatalf("Cancel called %v", c.calls)
			}
			mcpKeysPress(a, 'r')
			sendFocusedKey(a, keyEv(tcell.KeyEnter))
			if !reflect.DeepEqual(c.calls, []string{"remove " + tc.id}) {
				t.Fatalf("calls = %v, want Remove(%s) after confirming", c.calls, tc.id)
			}
		})
	}
}

func TestMCPKeys_ActOnTheCurrentStateAfterTheRowConnects(t *testing.T) {
	a, c := openMCPKeysPage(t)
	mcpKeysSelect(a, "new")
	pp := a.settingsPicker
	view := mcpKeysView()
	view.Rows[3].State = "connected"
	pp.deps.MCP.View = fixedMCPView(view)

	drawPrimitive(t, a.pages, 200, 40)
	if got, want := mcpKeysFooter(a), "modes m   revoke y   pause p   remove r   details enter   esc back"; got != want {
		t.Fatalf("footer after connecting = %q, want %q", got, want)
	}
	pp.mcp.view = mcpKeysView()
	mcpKeysPress(a, 'y')
	if a.mcpApprovalOpen || !strings.Contains(mcpKeysConfirmText(t, a), "Revoke approval for `new`?") {
		t.Fatal("y on a row that connected after opening did not ask to revoke")
	}
	a.HandleEsc()
	pp.mcp.view = mcpKeysView()
	mcpKeysPress(a, 'm')
	if pp.mcp.modes == nil {
		t.Fatal("m on a row that connected after opening did not open the modes")
	}
	a.HandleEsc()
	pp.mcp.view = mcpKeysView()
	mcpKeysPress(a, 'p')
	if !reflect.DeepEqual(c.calls, []string{"pause n1"}) {
		t.Fatalf("calls = %v, want Pause(n1)", c.calls)
	}
}

func TestMCPKeys_RenameAsksForTheNameAndKeepsTheRowByID(t *testing.T) {
	a, c := openMCPKeysPage(t)
	pp := a.settingsPicker
	var renamed []string
	pp.deps.MCP.Rename = func(id, name string) string {
		renamed = append(renamed, id+" "+name)
		view := mcpKeysView()
		view.Rows[1].Name = name
		view.Rows[0], view.Rows[1] = view.Rows[1], view.Rows[0]
		pp.deps.MCP.View = fixedMCPView(view)
		return ""
	}
	for _, tc := range []struct{ name, want string }{
		{"new", "approve y   rename n   remove r   details enter   esc back"},
		{"docs", "modes m   revoke y   pause p   rename n   remove r   details enter   esc back"},
	} {
		mcpKeysSelect(a, tc.name)
		if got := mcpKeysFooter(a); got != tc.want {
			t.Fatalf("footer on %s = %q, want %q", tc.name, got, tc.want)
		}
	}

	mcpKeysSelect(a, "git")
	mcpKeysPress(a, 'n')
	field := pp.mcp.rename
	if field == nil || a.app.GetFocus() != field || field.GetText() != "git" {
		t.Fatal("n did not open a focused name input holding git")
	}
	const rule = "Use lowercase letters, digits and dashes, up to 24 characters, starting with a letter or digit."
	if text := strings.Join(strings.Fields(overlayText(drawPrimitive(t, a.pages.GetPage(settingsMCPRenamePage), 200, 20))), " "); !strings.Contains(text, rule) {
		t.Fatalf("rename input = %q, want the name rule %q", text, rule)
	}
	a.HandleEsc()
	if len(renamed) != 0 || pp.mcp.rename != nil || a.pages.HasPage(settingsMCPRenamePage) || a.app.GetFocus() != pp.mcp.list {
		t.Fatalf("Esc left the input open or renamed %v", renamed)
	}

	mcpKeysPress(a, 'n')
	pp.mcp.rename.SetText("tools")
	sendFocusedKey(a, keyEv(tcell.KeyEnter))
	if !reflect.DeepEqual(renamed, []string{"g1 tools"}) || len(c.calls) != 0 {
		t.Fatalf("renamed = %v, calls = %v; want Rename(g1, tools) only", renamed, c.calls)
	}
	if pp.mcp.rename != nil || a.pages.HasPage(settingsMCPRenamePage) || a.app.GetFocus() != pp.mcp.list || pp.mcp.list.GetCurrentItem() != 0 {
		t.Fatalf("after Enter: cursor = %d; want the input closed and the renamed g1 row highlighted at 0", pp.mcp.list.GetCurrentItem())
	}
}

func TestMCPKeys_RemoveHighlightsTheServerThatFollowed(t *testing.T) {
	a, _ := openMCPKeysPage(t)
	pp := a.settingsPicker
	pp.deps.MCP.Remove = func(string) string {
		rows := mcpKeysView().Rows
		pp.deps.MCP.View = fixedMCPView(MCPPageView{Rows: []MCPServerRow{rows[4], rows[3], rows[0], rows[2]}})
		return ""
	}
	mcpKeysSelect(a, "git")
	mcpKeysPress(a, 'r')
	sendFocusedKey(a, keyEv(tcell.KeyEnter))
	if got := pp.mcp.highlightedName(); got != "w1" {
		t.Fatalf("after removing g1 the highlight is on %q, want w1, the server that followed it", got)
	}
}
