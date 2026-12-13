package bootstrap

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/mcphost"
	"codemeld.dev/codemeld/internal/mode"
	"codemeld.dev/codemeld/internal/model"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/tools"
	"codemeld.dev/codemeld/internal/tui"
)

type mcpManageFixture struct {
	home, root    string
	shared, local string
	registry      *tools.Registry
	manager       *mcphost.Manager
	page          mcpPage
	auth          *productionAuthorizer
}

func newMCPManageFixture(t *testing.T) *mcpManageFixture {
	t.Helper()
	home, root := t.TempDir(), t.TempDir()
	return &mcpManageFixture{home: home, root: root, shared: projectSettingsPath(root), local: config.LocalSettingsPath(root)}
}

func (f *mcpManageFixture) write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f *mcpManageFixture) approve(t *testing.T, name, url string, modes ...string) {
	t.Helper()
	seedMCPStore(t, f.home, mcpapproval.Entry{ProjectRoot: f.root, Name: name, Decision: "approved", Modes: modes, URL: url})
}

func (f *mcpManageFixture) begin(t *testing.T) {
	t.Helper()
	f.registry = tools.NewRegistry()
	var cache *config.Cache
	f.manager, cache = f.start(t, f.registry)
	f.page = newMCPPage(f.home, cache, true, f.manager)
	auth, _, _, _ := revokeAuthorizer(t, f.root, f.home)
	for _, row := range loadedGrantRows(t, f.home, f.root) {
		auth.grants.addRow(row)
	}
	f.auth = auth
	f.page.grants = auth.grants.LayeredPermissions
	f.page.revokeGrant = auth.RevokeRow
}

func (f *mcpManageFixture) start(t *testing.T, registry *tools.Registry) (*mcphost.Manager, *config.Cache) {
	t.Helper()
	project, _, err := readAdmittedProjectSettingsLayer(f.root)
	if err != nil {
		t.Fatal(err)
	}
	local, _, err := readAdmittedLocalSettingsLayer(f.root)
	if err != nil {
		t.Fatal(err)
	}
	composed, err := config.Compose(map[string]any{}, project, local)
	if err != nil {
		t.Fatal(err)
	}
	cache, err := config.NewCache(composed, f.root, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := mcphost.NewManager(mcphost.ManagerConfig{ProjectRoot: f.root, Cache: cache, ApprovalStore: mcpapproval.StorePath(f.home), Registry: registry})
	var names []string
	for _, s := range cache.MCPServers() {
		names = append(names, s.Name)
	}
	m.SetMentioned(names)
	t.Cleanup(m.Close)
	m.Start(context.Background())
	m.Wait()
	return m, cache
}

func mcpManageStatus(t *testing.T, m *mcphost.Manager, name string) mcphost.ServerStatus {
	t.Helper()
	for _, s := range m.Snapshot() {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no %s in %+v", name, m.Snapshot())
	return mcphost.ServerStatus{}
}

func (f *mcpManageFixture) call(t *testing.T, tool string) tools.Result {
	t.Helper()
	tl, ok := f.registry.Lookup(tool)
	if !ok {
		t.Fatalf("%s is not registered", tool)
	}
	res, err := tl.Invoke(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func offersMCPTool(offered []string, server string) bool {
	return slices.ContainsFunc(offered, func(n string) bool { return strings.HasPrefix(n, "mcp__"+server+"__") })
}

func docsSettings(url string) string {
	return "mcp_servers:\n  - name: docs\n    url: " + url + "\n"
}

func TestMCPManage_SetModesSavesAndChangesWhatIsOffered(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(docs.url()))
	f.approve(t, "docs", docs.url(), "plan", "build")
	f.begin(t)

	if notice := f.page.setModes("docs", []string{"build"}); strings.Contains(notice, "not saved") {
		t.Fatalf("notice = %q", notice)
	}
	if got := readMCPStore(t, f.home)["docs"]; !reflect.DeepEqual(got.Modes, []string{"build"}) {
		t.Fatalf("store entry = %+v, want modes [build]", got)
	}
	if offersMCPTool(f.manager.Offered("plan"), "docs") || !offersMCPTool(f.manager.Offered("build"), "docs") {
		t.Fatalf("Offered plan %v build %v, want docs tools only in build", f.manager.Offered("plan"), f.manager.Offered("build"))
	}
}

func TestMCPManage_ApproveAChangedServerCarriesTheGrantNote(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(docs.url()))
	writeGrantSettings(t, f.local, "mcp__docs__*")
	f.approve(t, "docs", "https://a.example.com/mcp", "plan")
	f.begin(t)
	if s := mcpManageStatus(t, f.manager, "docs"); s.State != mcphost.StateNotApproved {
		t.Fatalf("docs = %+v, want not approved", s)
	}

	req, notice := f.page.approvalRequest("docs", loadedGrantRows(t, f.home, f.root))
	if want := "a saved grant for every tool of `docs` will apply to this server"; notice != "" || req.GrantsNote != want || req.URL != docs.url() {
		t.Fatalf("request = %+v, notice %q; want URL %s and note %q", req, notice, docs.url(), want)
	}

	f.page.answer("docs", tui.MCPApprovalAnswer{Choice: "approve", Modes: []string{"plan", "build"}})
	if got := readMCPStore(t, f.home)["docs"]; got.Decision != "approved" || !reflect.DeepEqual(got.Modes, []string{"plan", "build"}) || got.URL != docs.url() {
		t.Fatalf("store entry = %+v, want approved for plan, build at the new URL", got)
	}
	f.manager.Wait()
	if s := mcpManageStatus(t, f.manager, "docs"); s.State != mcphost.StateConnected {
		t.Fatalf("docs = %+v, want connected", s)
	}
}

func TestMCPManage_RevokeDeletesTheApprovalAndRefusesCalls(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(docs.url()))
	f.approve(t, "docs", docs.url(), "build")
	f.begin(t)

	if notice := f.page.revoke("docs"); strings.Contains(notice, "not saved") {
		t.Fatalf("notice = %q", notice)
	}
	if _, ok := readMCPStore(t, f.home)["docs"]; ok {
		t.Fatal("the store still holds the docs approval")
	}
	if s := mcpManageStatus(t, f.manager, "docs"); s.State != mcphost.StateNotApproved {
		t.Fatalf("docs = %+v, want not approved", s)
	}
	if res := f.call(t, "mcp__docs__echo"); string(res.Stderr) != "server docs unavailable: not approved\n" {
		t.Fatalf("call after revoke = %+v (%s)", res, res.Stderr)
	}
	if n := docs.count("POST tools/call"); n != 0 {
		t.Fatalf("server got %d tools/call", n)
	}
	later, _ := f.start(t, tools.NewRegistry())
	if s := mcpManageStatus(t, later, "docs"); s.State != mcphost.StateNotApproved {
		t.Fatalf("a new session shows docs %+v, want not approved", s)
	}
}

func TestMCPManage_RevokeDuringATurnDropsTheToolsFromTheNextProviderRequest(t *testing.T) {
	var turns sync.WaitGroup
	defer swapGoTurn(waitableGoTurn(&turns))()
	client := &roundsClient{toolRounds: 1}
	defer swapTurnProviderClient(func(provider.ClientConfig) provider.Client { return client })()
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(docs.url()))
	f.approve(t, "docs", docs.url(), "build")
	f.begin(t)
	disp := newSteppedToolDispatcher()
	ctl := refreshTurnController(t, providerCache(t, t.TempDir()), turnSelection("openai", "gpt-5.5", model.EffortDefault),
		mode.NewActiveState(mode.Build, mode.SourceDefault), f.registry, f.manager, disp)

	if err := ctl.dispatch(mkStore(t), time.Time{}); err != nil {
		t.Fatalf("dispatch error = %v", err)
	}
	disp.awaitCall(t)
	if names := client.request(t, 0); !slices.Contains(names, "mcp__docs__echo") {
		t.Fatalf("request 1 advertised %v, want mcp__docs__echo", names)
	}
	if notice := f.page.deps().Revoke("docs"); notice != "docs approval revoked" {
		t.Fatalf("revoke notice = %q", notice)
	}
	disp.release <- struct{}{}
	turns.Wait()
	if names := client.request(t, 1); offersMCPTool(names, "docs") {
		t.Fatalf("request 2 advertised %v, want none of docs's tools", names)
	}
}

func TestMCPManage_PauseIsSavedAndResumeReconnects(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(docs.url()))
	f.approve(t, "docs", docs.url(), "build")
	f.begin(t)

	f.page.pause("docs")
	if got := readMCPStore(t, f.home)["docs"]; got.Paused == nil || !*got.Paused {
		t.Fatalf("store entry = %+v, want paused: true", got)
	}
	if offersMCPTool(f.manager.Offered("build"), "docs") {
		t.Fatal("a paused server's tools are still offered")
	}
	f.manager.Wait()
	before := len(docs.seen())
	later, _ := f.start(t, tools.NewRegistry())
	if s := mcpManageStatus(t, later, "docs"); s.State != mcphost.StatePaused || len(docs.seen()) != before {
		t.Fatalf("after a restart docs = %+v with requests %v, want paused and nothing sent", s, docs.seen()[before:])
	}

	f.page.resume("docs")
	f.manager.Wait()
	if s := mcpManageStatus(t, f.manager, "docs"); s.State != mcphost.StateConnected || !offersMCPTool(f.manager.Offered("build"), "docs") {
		t.Fatalf("after resume docs = %+v, want connected and offered", s)
	}
}

func TestMCPManage_RemoveASharedServer(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, "# team servers\nmcp_servers:\n  - name: docs\n    url: "+docs.url()+"\n  - name: keep\n    url: https://keep.example.com/mcp\n")
	writeGrantSettings(t, f.local, "mcp__docs__*")
	f.write(t, SettingsPath(f.home), "# global\npermissions:\n  - {kind: tool, subject: \"mcp__docs__echo\", grant_kind: global}\n")
	f.approve(t, "docs", docs.url(), "build")
	f.begin(t)
	global := readFileString(t, SettingsPath(f.home))

	notice := f.page.remove("docs")
	if want := "docs removed from " + f.shared + "; 1 saved tool permission deleted"; notice != want {
		t.Fatalf("notice = %q, want %q", notice, want)
	}
	if got := readMCPServers(t, f.shared); !reflect.DeepEqual(got, []map[string]any{{"name": "keep", "url": "https://keep.example.com/mcp"}}) {
		t.Fatalf("settings.yaml servers = %v, want only keep", got)
	}
	if _, ok := readMCPStore(t, f.home)["docs"]; ok {
		t.Fatal("the store still holds the docs approval")
	}
	if strings.Contains(readFileString(t, f.local), "mcp__docs__") || readFileString(t, SettingsPath(f.home)) != global {
		t.Fatalf("settings.local.yaml = %q, want no docs grant; global file changed: %v", readFileString(t, f.local), readFileString(t, SettingsPath(f.home)) != global)
	}
	if slices.ContainsFunc(f.manager.Snapshot(), func(s mcphost.ServerStatus) bool { return s.Name == "docs" }) {
		t.Fatal("docs is still listed")
	}
	if res := f.call(t, "mcp__docs__echo"); string(res.Stderr) != "server docs unavailable: not approved\n" || docs.count("POST tools/call") != 0 {
		t.Fatalf("call after remove = %+v (%s), tools/call %d", res, res.Stderr, docs.count("POST tools/call"))
	}
}

func TestMCPManage_RemoveALocalEntryBringsBackTheSharedOne(t *testing.T) {
	mine := newMCPTestServer(t, mcpTestOptions{})
	team := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(team.url()))
	f.write(t, f.local, docsSettings(mine.url()))
	f.approve(t, "docs", mine.url(), "build")
	f.begin(t)
	if rows := f.page.view().Rows; len(rows) != 1 || !rows[0].Shadows || rows[0].Source != "settings.local.yaml" {
		t.Fatalf("rows = %+v, want the local docs row marked as hiding the shared one", rows)
	}
	shared := readFileString(t, f.shared)

	f.page.remove("docs")
	if readFileString(t, f.shared) != shared {
		t.Fatal("removing the local entry changed settings.yaml")
	}
	if got := readMCPServers(t, f.local); len(got) != 0 {
		t.Fatalf("settings.local.yaml servers = %v, want none", got)
	}
	rows := f.page.view().Rows
	if len(rows) != 1 || rows[0].Source != "settings.yaml" || rows[0].Target != team.url() || rows[0].State != "not approved" || rows[0].Shadows {
		t.Fatalf("rows = %+v, want the shared docs, not approved", rows)
	}
	if _, found, err := mcpapproval.Previous(mcpapproval.StorePath(f.home), f.root, "docs"); found || err != nil {
		t.Fatalf("store entry for docs: found=%v err=%v", found, err)
	}
	f.manager.Wait()
	if got := team.seen(); len(got) != 0 {
		t.Fatalf("shared server got %v before approval", got)
	}

	f.page.answer("docs", tui.MCPApprovalAnswer{Choice: "approve", Modes: []string{"build"}})
	f.manager.Wait()
	if s := mcpManageStatus(t, f.manager, "docs"); s.State != mcphost.StateConnected || len(team.seen()) == 0 {
		t.Fatalf("after approving docs = %+v, shared requests %v; want connected to the shared server", s, team.seen())
	}
}

func fooGrantProject(t *testing.T, url string) *mcpManageFixture {
	t.Helper()
	f := newMCPManageFixture(t)
	f.write(t, f.shared, "mcp_servers:\n  - name: foo\n    url: "+url+"\n")
	writeGrantSettings(t, f.local, "mcp__foo__search", "mcp__foo__*", "mcp__foo-bar__search")
	f.write(t, f.local, readFileString(t, f.local)+`  - {kind: tool, subject: "read_file", path_scope: "`+f.root+`", grant_kind: folder}`+"\n")
	f.approve(t, "foo", url, "build")
	return f
}

func TestMCPManage_RemoveDeletesTheServersToolPermissions(t *testing.T) {
	foo := newMCPTestServer(t, mcpTestOptions{})
	f := fooGrantProject(t, foo.url())
	f.begin(t)
	f.auth.grants.AppendPermission(permissions.PermissionEntry{Kind: "tool", Subject: "mcp__foo__fetch", GrantKind: "session"})

	notice := f.page.remove("foo")
	if want := "foo removed from " + f.shared + "; 3 saved tool permissions deleted"; notice != want {
		t.Fatalf("notice = %q, want %q", notice, want)
	}
	local := readFileString(t, f.local)
	for _, gone := range []string{`"mcp__foo__search"`, `"mcp__foo__*"`} {
		if strings.Contains(local, gone) {
			t.Fatalf("settings.local.yaml still holds %s:\n%s", gone, local)
		}
	}
	for _, kept := range []string{`"mcp__foo-bar__search"`, `"read_file"`} {
		if !strings.Contains(local, kept) {
			t.Fatalf("settings.local.yaml lost %s:\n%s", kept, local)
		}
	}
	for _, row := range f.auth.grants.LayeredPermissions() {
		if strings.HasPrefix(row.Entry.Subject, "mcp__foo__") {
			t.Fatalf("live rows still hold %+v", row)
		}
	}
}

func TestMCPManage_RemoveWithoutGrantsKeepsTheNotice(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(docs.url()))
	f.approve(t, "docs", docs.url(), "build")
	f.begin(t)

	if notice, want := f.page.remove("docs"), "docs removed from "+f.shared; notice != want {
		t.Fatalf("notice = %q, want %q", notice, want)
	}
}

func TestMCPManage_RemoveReportsAFailedPermissionDelete(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(docs.url()))
	writeGrantSettings(t, f.local, "mcp__docs__search")
	f.approve(t, "docs", docs.url(), "build")
	f.begin(t)
	dir := filepath.Dir(f.local)
	beforeRevokeRowPersist = func() {
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { beforeRevokeRowPersist = nil; _ = os.Chmod(dir, 0o755) })

	notice := f.page.remove("docs")
	want := "docs removed from " + f.shared + "; 1 saved tool permission deleted; revoke failed — could not remove the grant from " + f.local + ": "
	if !strings.HasPrefix(notice, want) || len(notice) == len(want) {
		t.Fatalf("notice = %q, want prefix %q and a reason", notice, want)
	}
	if got := readMCPServers(t, f.shared); len(got) != 0 {
		t.Fatalf("settings.yaml servers = %v, want none", got)
	}
	if !strings.Contains(readFileString(t, f.local), `"mcp__docs__search"`) {
		t.Fatal("the saved grant was deleted from disk")
	}
	if !slices.ContainsFunc(f.auth.grants.LayeredPermissions(), func(r tui.PermissionRow) bool { return r.Entry.Subject == "mcp__docs__search" }) {
		t.Fatal("the live grant was dropped")
	}
}

func TestMCPManage_RemoveWithAReadOnlyFolderChangesNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(docs.url()))
	writeGrantSettings(t, f.local, "mcp__docs__search", "mcp__docs__*")
	f.approve(t, "docs", docs.url(), "build")
	f.begin(t)
	local := readFileString(t, f.local)
	f.page.revokeGrant = func(row tui.PermissionRow, _ tui.NoticeRenderer) { t.Errorf("revoked %+v after the settings write failed", row) }
	dir := filepath.Dir(f.shared)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	notice := f.page.remove("docs")
	if !strings.HasPrefix(notice, "couldn't write "+f.shared+": ") || !strings.HasSuffix(notice, "; nothing else was changed") || len(notice) == len("couldn't write "+f.shared+": ; nothing else was changed") {
		t.Fatalf("notice = %q, want the file and its reason", notice)
	}
	if _, ok := readMCPStore(t, f.home)["docs"]; !ok {
		t.Fatal("the store approval was deleted")
	}
	if got := readFileString(t, f.local); got != local {
		t.Fatalf("settings.local.yaml = %q, want unchanged %q", got, local)
	}
	if s := mcpManageStatus(t, f.manager, "docs"); s.State != mcphost.StateConnected {
		t.Fatalf("docs = %+v, want still connected", s)
	}
}

func lockMCPStoreFolder(t *testing.T, home string) (unlock func()) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root can write a read-only folder")
	}
	folder := filepath.Dir(mcpStoreFile(home))
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(folder, 0o500); err != nil {
		t.Fatal(err)
	}
	unlock = func() { _ = os.Chmod(folder, 0o700) }
	t.Cleanup(unlock)
	return unlock
}

func finishWithMCPRetry(t *testing.T, u *mcpUnsaved, exitCode int, hint string) string {
	t.Helper()
	var buf bytes.Buffer
	code := -1
	defer swapExitProcess(func(c int) { code = c })()
	exitController{stop: func() {}, stdout: &buf, retryMCP: u.retry}.Finish(exitCode, hint)
	if code != exitCode {
		t.Fatalf("exit code = %d, want %d", code, exitCode)
	}
	return buf.String()
}

func checkMCPUnsavedLine(t *testing.T, out, store, change, consequence, rest string) {
	t.Helper()
	line, after, _ := strings.Cut(out, "\n")
	prefix, suffix := `MCP server "docs": `+change+" not saved to "+store+" (", "); "+consequence
	if !strings.HasPrefix(line, prefix) || !strings.HasSuffix(line, suffix) || !strings.Contains(line, "permission denied") || after != rest {
		t.Fatalf("output = %q, want %q<reason>%q then %q", out, prefix, suffix, rest)
	}
}

type mcpUnsavedCase struct {
	name, change, consequence string
	settings, seed            bool
	seedPaused                bool
	act                       func(t *testing.T, f *mcpManageFixture) *mcpUnsaved
	check                     func(t *testing.T, f *mcpManageFixture, got storedMCPServer, found bool)
}

func mcpUnsavedCases(url func() string) []mcpUnsavedCase {
	never := tui.MCPApprovalAnswer{Choice: "never"}
	startup := func(ans tui.MCPApprovalAnswer) func(*testing.T, *mcpManageFixture) *mcpUnsaved {
		return func(t *testing.T, f *mcpManageFixture) *mcpUnsaved {
			ask := &fakeMCPAsk{answers: map[string][]tui.MCPApprovalAnswer{"docs": {ans}}}
			approvals, _ := runMCPApprovals(t, ask, []config.MCPServer{{Name: "docs", URL: url()}}, f.root, f.home)
			return approvals.unsaved
		}
	}
	page := func(do func(p mcpPage)) func(*testing.T, *mcpManageFixture) *mcpUnsaved {
		return func(_ *testing.T, f *mcpManageFixture) *mcpUnsaved {
			do(f.page)
			return f.page.unsaved
		}
	}
	approved := func(modes []string, paused bool) func(*testing.T, *mcpManageFixture, storedMCPServer, bool) {
		return func(t *testing.T, _ *mcpManageFixture, got storedMCPServer, found bool) {
			t.Helper()
			if !found || got.Decision != "approved" || !reflect.DeepEqual(got.Modes, modes) || got.URL != url() || (got.Paused != nil && *got.Paused) != paused {
				t.Fatalf("store entry = %+v (found %v), want approved for %v, paused %v", got, found, modes, paused)
			}
		}
	}
	declined := func(t *testing.T, _ *mcpManageFixture, got storedMCPServer, found bool) {
		t.Helper()
		if !found || got.Decision != "declined" || got.URL != url() {
			t.Fatalf("store entry = %+v (found %v), want declined", got, found)
		}
	}
	absent := func(t *testing.T, _ *mcpManageFixture, got storedMCPServer, found bool) {
		t.Helper()
		if found {
			t.Fatalf("store entry = %+v, want none", got)
		}
	}
	askAgain := "nothing was saved, so codemeld will ask again next session"
	return []mcpUnsavedCase{
		{name: "session-start approve", change: "approval", consequence: askAgain, act: startup(approve("build")), check: approved([]string{"build"}, false)},
		{name: "session-start decline", change: "decline", consequence: askAgain, act: startup(never), check: declined},
		{name: "page approve", change: "approval", consequence: askAgain, settings: true,
			act: page(func(p mcpPage) { p.answer("docs", approve("build")) }), check: approved([]string{"build"}, false)},
		{name: "page decline", change: "decline", consequence: askAgain, settings: true,
			act: page(func(p mcpPage) { p.answer("docs", never) }), check: declined},
		{name: "page add", change: "approval", consequence: askAgain,
			act: page(func(p mcpPage) { p.add(tui.MCPServerDraft{Name: "docs", URL: url(), Modes: []string{"build"}}) }),
			check: func(t *testing.T, f *mcpManageFixture, got storedMCPServer, found bool) {
				absent(t, f, got, found)
				if s := mcpManageStatus(t, f.manager, "docs"); s.State != mcphost.StateNotApproved {
					t.Fatalf("docs = %+v, want not approved", s)
				}
			}},
		{name: "page remove", change: "removal of its approval", consequence: "its approval is still saved and applies again if the same server is added back",
			settings: true, seed: true, act: page(func(p mcpPage) { p.remove("docs") }), check: absent},
		{name: "revoke", change: "revoke", consequence: "its approval is still saved, so it will connect without asking next session",
			settings: true, seed: true, act: page(func(p mcpPage) { p.revoke("docs") }), check: absent},
		{name: "modes change", change: "modes change", consequence: "its earlier modes are still saved and apply next session",
			settings: true, seed: true, act: page(func(p mcpPage) { p.setModes("docs", []string{"plan"}) }), check: approved([]string{"plan"}, false)},
		{name: "pause", change: "pause", consequence: "it is still saved as running, so it will connect next session",
			settings: true, seed: true, act: page(func(p mcpPage) { p.pause("docs") }), check: approved([]string{"build"}, true)},
		{name: "resume", change: "resume", consequence: "it is still saved as paused, so it stays paused next session",
			settings: true, seed: true, seedPaused: true, act: page(func(p mcpPage) { p.resume("docs") }), check: approved([]string{"build"}, false)},
	}
}

func (c mcpUnsavedCase) setUp(t *testing.T, url string) (*mcpManageFixture, func()) {
	t.Helper()
	f := newMCPManageFixture(t)
	if c.settings {
		f.write(t, f.shared, docsSettings(url))
	}
	if c.seed {
		seedMCPStore(t, f.home, mcpapproval.Entry{ProjectRoot: f.root, Name: "docs", Decision: "approved", Modes: []string{"build"}, URL: url, Paused: c.seedPaused})
	}
	f.begin(t)
	return f, lockMCPStoreFolder(t, f.home)
}

func TestMCPUnsaved_ExitRetryWritesTheIntendedState(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	for _, c := range mcpUnsavedCases(docs.url) {
		t.Run(c.name, func(t *testing.T) {
			f, unlock := c.setUp(t, docs.url())
			u := c.act(t, f)
			f.manager.Wait()
			unlock()
			out := finishWithMCPRetry(t, u, 0, "hint")
			if c.name == "page add" {
				checkMCPUnsavedLine(t, out, mcpStoreFile(f.home), c.change, c.consequence, "hint\n")
			} else if out != "hint\n" {
				t.Fatalf("output = %q, want only the hint", out)
			}
			got, found := readMCPStore(t, f.home)["docs"]
			c.check(t, f, got, found)
		})
	}
}

func TestMCPUnsaved_ExitRetryThatFailsPrintsALineBeforeTheHint(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	for _, c := range mcpUnsavedCases(docs.url) {
		for _, exit := range []struct {
			code       int
			hint, rest string
		}{{0, "hint", "hint\n"}, {1, "", ""}} {
			t.Run(fmt.Sprintf("%s exit %d", c.name, exit.code), func(t *testing.T) {
				f, _ := c.setUp(t, docs.url())
				u := c.act(t, f)
				f.manager.Wait()
				checkMCPUnsavedLine(t, finishWithMCPRetry(t, u, exit.code, exit.hint), mcpStoreFile(f.home), c.change, c.consequence, exit.rest)
			})
		}
	}
}

func mcpRowWarnings(t *testing.T, p mcpPage, name string) []string {
	t.Helper()
	for _, r := range p.view().Rows {
		if r.Name == name {
			return r.Warnings
		}
	}
	t.Fatalf("no %s row in %+v", name, p.view().Rows)
	return nil
}

func TestMCPUnsaved_RowWarningClearsAfterALaterSave(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	for _, c := range []struct {
		name         string
		seed, paused bool
		fail, later  func(p mcpPage)
	}{
		{"revoke", true, false, func(p mcpPage) { p.revoke("docs") }, func(p mcpPage) { p.answer("docs", approve("build")) }},
		{"modes change", true, false, func(p mcpPage) { p.setModes("docs", []string{"plan"}) }, func(p mcpPage) { p.setModes("docs", []string{"plan"}) }},
		{"pause", true, false, func(p mcpPage) { p.pause("docs") }, func(p mcpPage) { p.resume("docs") }},
		{"resume", true, true, func(p mcpPage) { p.resume("docs") }, func(p mcpPage) { p.pause("docs") }},
		{"page approve", false, false, func(p mcpPage) { p.answer("docs", approve("build")) }, func(p mcpPage) { p.answer("docs", approve("build")) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, unlock := mcpUnsavedCase{settings: true, seed: c.seed, seedPaused: c.paused}.setUp(t, docs.url())
			c.fail(f.page)
			f.manager.Wait()
			warnings := mcpRowWarnings(t, f.page, "docs")
			if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "approval not saved: mcpapproval: ") || !strings.Contains(warnings[0], "permission denied") {
				t.Fatalf("warnings after the failed save = %q, want one approval-not-saved warning with its reason", warnings)
			}
			unlock()
			c.later(f.page)
			f.manager.Wait()
			if warnings := mcpRowWarnings(t, f.page, "docs"); len(warnings) != 0 {
				t.Fatalf("warnings after a later save = %q, want none", warnings)
			}
			if out := finishWithMCPRetry(t, f.page.unsaved, 0, "hint"); out != "hint\n" {
				t.Fatalf("output = %q, want only the hint", out)
			}
		})
	}
}

func TestMCPUnsaved_EachServerGetsOneLineNamingItsLastFailedChange(t *testing.T) {
	docs, wiki := newMCPTestServer(t, mcpTestOptions{}), newMCPTestServer(t, mcpTestOptions{})
	for _, retrySaves := range []bool{false, true} {
		t.Run(fmt.Sprintf("retry saves %v", retrySaves), func(t *testing.T) {
			f := newMCPManageFixture(t)
			f.write(t, f.shared, "mcp_servers:\n  - name: docs\n    url: "+docs.url()+"\n  - name: wiki\n    url: "+wiki.url()+"\n")
			f.approve(t, "docs", docs.url(), "build")
			f.approve(t, "wiki", wiki.url(), "build")
			f.begin(t)
			unlock := lockMCPStoreFolder(t, f.home)
			f.page.setModes("docs", []string{"plan"})
			f.page.pause("docs")
			f.page.revoke("wiki")
			f.manager.Wait()
			if retrySaves {
				unlock()
			}
			out := finishWithMCPRetry(t, f.page.unsaved, 0, "hint")
			if retrySaves {
				store := readMCPStore(t, f.home)
				_, wikiFound := store["wiki"]
				if got := store["docs"]; out != "hint\n" || wikiFound || got.Paused == nil || !*got.Paused || !reflect.DeepEqual(got.Modes, []string{"plan"}) {
					t.Fatalf("output %q, store %+v; want only the hint, docs paused for [plan] and wiki gone", out, store)
				}
				return
			}
			lines := strings.Split(out, "\n")
			if len(lines) != 4 || !strings.HasPrefix(lines[0], `MCP server "docs": pause not saved to `) ||
				!strings.HasPrefix(lines[1], `MCP server "wiki": revoke not saved to `) || lines[2] != "hint" {
				t.Fatalf("output = %q, want the docs pause line, the wiki revoke line, then the hint", out)
			}
		})
	}
}

func TestMCPUnsaved_RefusedChangeOnAnUnapprovedServerIsNotRetried(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(docs.url()))
	f.begin(t)
	f.page.pause("docs")
	f.page.setModes("docs", []string{"build"})
	if out := finishWithMCPRetry(t, f.page.unsaved, 0, "hint"); out != "hint\n" {
		t.Fatalf("output = %q, want only the hint", out)
	}
	if got, found := readMCPStore(t, f.home)["docs"]; found {
		t.Fatalf("store entry = %+v, want none for a server never approved", got)
	}
}
