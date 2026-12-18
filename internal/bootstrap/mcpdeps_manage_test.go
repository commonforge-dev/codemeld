package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/fsutil"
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
	globals       []string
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
	seedMCPStore(t, f.home, mcpapproval.Entry{ProjectRoot: f.root, ID: name, Decision: "approved", Modes: modes, URL: url})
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
	cache, err := config.NewCache(composed, f.root, f.globals)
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

func (f *mcpManageFixture) callNotApproved(t *testing.T, tool string) {
	t.Helper()
	tl, ok := f.registry.Lookup(tool)
	if !ok {
		t.Fatalf("%s is not registered", tool)
	}
	res, err := tl.Invoke(context.Background(), nil)
	var unavailable *mcphost.UnavailableError
	if !errors.As(err, &unavailable) || unavailable.State != mcphost.StateNotApproved || err.Error() != "server docs unavailable: not approved" {
		t.Fatalf("call %s = %+v, %v; want server docs unavailable: not approved", tool, res, err)
	}
}

func offersMCPTool(offered []string, server string) bool {
	return slices.ContainsFunc(offered, func(n string) bool { return strings.HasPrefix(n, "mcp__"+server+"__") })
}

func docsSettings(url string) string {
	return "mcp_servers:\n  - name: docs\n    id: docs\n    url: " + url + "\n"
}

func TestMCPManage_ActionsChangeTheApprovalUnderTheServerID(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, "mcp_servers:\n  - name: docs-new\n    id: docs\n    url: "+docs.url()+"\n")
	f.approve(t, "docs", docs.url(), "build")
	f.begin(t)
	if st := mcpManageStatus(t, f.manager, "docs-new"); st.State != mcphost.StateConnected || st.ID != "docs" {
		t.Fatalf("docs-new = %+v, want connected with id docs from the approval saved for id docs", st)
	}
	stored := func() (storedMCPServer, bool) {
		got, found := readMCPStore(t, f.home)["docs"]
		return got, found
	}
	steps := []struct {
		act   func() string
		want  string
		check func(storedMCPServer, bool) bool
	}{
		{func() string { return f.page.pause("docs") }, "docs-new paused",
			func(e storedMCPServer, ok bool) bool { return ok && e.Paused != nil && *e.Paused }},
		{func() string { return f.page.resume("docs") }, "docs-new resumed",
			func(e storedMCPServer, ok bool) bool { return ok && e.Paused == nil }},
		{func() string { return f.page.setModes("docs", []string{"plan"}) }, "docs-new modes saved",
			func(e storedMCPServer, ok bool) bool { return ok && slices.Equal(e.Modes, []string{"plan"}) }},
		{func() string { return f.page.revoke("docs") }, "docs-new approval revoked",
			func(_ storedMCPServer, ok bool) bool { return !ok }},
		{func() string { return f.page.answer("docs", approve("build")) }, "docs-new approved",
			func(e storedMCPServer, ok bool) bool {
				return ok && e.Decision == "approved" && slices.Equal(e.Modes, []string{"build"})
			}},
		{func() string { return f.page.remove("docs") }, "docs-new removed from " + f.shared,
			func(_ storedMCPServer, ok bool) bool { return !ok }},
	}
	for i, step := range steps {
		if got := step.act(); got != step.want {
			t.Fatalf("step %d: notice = %q, want %q", i, got, step.want)
		}
		f.manager.Wait()
		if e, ok := stored(); !step.check(e, ok) {
			t.Fatalf("step %d: stored docs = %+v (present %v)", i, e, ok)
		}
		if i == 4 {
			checkStoredUnderID(t, f.home, "docs")
		}
	}
}

func TestMCPManage_PageActionsAddressTheServerByID(t *testing.T) {
	for _, name := range []string{"docs", "docs2"} {
		t.Run(name, func(t *testing.T) { checkMCPPageActionsByID(t, name) })
	}
}

func checkMCPPageActionsByID(t *testing.T, name string) {
	as := newSignInAuthServer(t)
	srv := newSignInMCPServer(t, as.URL, false)
	docsURL, wikiURL := srv.URL+"/docs", srv.URL+"/wiki"
	f := newMCPManageFixture(t)
	f.globals = []string{filepath.Join(t.TempDir(), "settings.yaml")}
	f.write(t, f.globals[0], "auth:\n  mcp_oauth:\n"+oauthLoginYAML(docsURL, as.URL, "old-docs")+oauthLoginYAML(wikiURL, as.URL, "old-wiki"))
	f.write(t, f.shared, "mcp_servers:\n  - name: docs\n    id: d1\n    url: "+docsURL+"\n  - name: wiki\n    id: w1\n    url: "+wikiURL+"\n")
	writeGrantSettings(t, f.local, "mcp__d1__echo", "mcp__w1__echo")
	f.approve(t, "d1", docsURL, "build")
	f.approve(t, "w1", wikiURL, "build")
	f.begin(t)

	logins := func() map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, e := range storedLogins(t, f.globals[0]) {
			out[e["server_url"].(string)] = e
		}
		return out
	}
	wikiStatus, wikiApproval, wikiLogin := mcpManageStatus(t, f.manager, "wiki"), readMCPStore(t, f.home)["w1"], logins()[wikiURL]
	if wikiStatus.State != mcphost.StateConnected || !wikiStatus.SignedIn || wikiApproval.Decision != "approved" || wikiLogin == nil {
		t.Fatalf("wiki = %+v, approval %+v, login %v; want connected, signed in and approved", wikiStatus, wikiApproval, wikiLogin)
	}
	if name != "docs" {
		if got, want := f.page.rename("d1", name), "docs renamed to "+name+" in "+f.shared; got != want {
			t.Fatalf("rename notice = %q, want %q", got, want)
		}
	}
	settings := readFileString(t, f.shared)
	if i := slices.IndexFunc(f.page.view().Rows, func(r tui.MCPServerRow) bool { return r.Name == name }); i < 0 || f.page.view().Rows[i].ID != "d1" {
		t.Fatalf("view rows = %+v, want %s with id d1", f.page.view().Rows, name)
	}
	docs := func() mcphost.ServerStatus { return mcpManageStatus(t, f.manager, name) }
	docsApproval := func() (storedMCPServer, bool) {
		e, ok := readMCPStore(t, f.home)["d1"]
		return e, ok
	}
	unchanged := func(step string, settingsToo bool) {
		t.Helper()
		f.manager.Wait()
		if got := mcpManageStatus(t, f.manager, "wiki"); !reflect.DeepEqual(got, wikiStatus) {
			t.Fatalf("%s: wiki = %+v, want %+v", step, got, wikiStatus)
		}
		if got := readMCPStore(t, f.home)["w1"]; !reflect.DeepEqual(got, wikiApproval) {
			t.Fatalf("%s: wiki approval = %+v, want %+v", step, got, wikiApproval)
		}
		if got := logins()[wikiURL]; !reflect.DeepEqual(got, wikiLogin) {
			t.Fatalf("%s: wiki login = %v, want %v", step, got, wikiLogin)
		}
		if got := readFileString(t, f.shared); settingsToo && got != settings {
			t.Fatalf("%s: settings.yaml = %q, want %q", step, got, settings)
		}
	}

	if got := f.page.setModes("d1", []string{"plan"}); got != name+" modes saved" {
		t.Fatalf("modes notice = %q", got)
	}
	if e, _ := docsApproval(); !slices.Equal(e.Modes, []string{"plan"}) || !slices.Equal(docs().Modes, []string{"plan"}) {
		t.Fatalf("after modes: docs approval %+v, docs %+v; want plan", e, docs())
	}
	unchanged("modes", true)

	if got := f.page.pause("d1"); got != name+" paused" {
		t.Fatalf("pause notice = %q", got)
	}
	if e, _ := docsApproval(); e.Paused == nil || !*e.Paused || docs().State != mcphost.StatePaused {
		t.Fatalf("after pause: docs approval %+v, docs %+v; want paused", e, docs())
	}
	unchanged("pause", true)

	if got := f.page.resume("d1"); got != name+" resumed" {
		t.Fatalf("resume notice = %q", got)
	}
	f.manager.Wait()
	if e, _ := docsApproval(); e.Paused != nil || docs().State != mcphost.StateConnected {
		t.Fatalf("after resume: docs approval %+v, docs %+v; want connected and not paused", e, docs())
	}
	unchanged("resume", true)

	if got := f.page.revoke("d1"); got != name+" approval revoked" {
		t.Fatalf("revoke notice = %q", got)
	}
	if _, ok := docsApproval(); ok || docs().State != mcphost.StateNotApproved {
		t.Fatalf("after revoke: docs approval present %v, docs %+v; want gone and not approved", ok, docs())
	}
	unchanged("revoke", true)

	if req, notice := f.page.approvalRequest("d1", nil); notice != "" || req.Name != name || req.URL != docsURL {
		t.Fatalf("approval request = %+v, notice %q; want %s at %s", req, notice, name, docsURL)
	}
	if got := f.page.answer("d1", approve("build")); got != name+" approved" {
		t.Fatalf("approve notice = %q", got)
	}
	f.manager.Wait()
	if e, _ := docsApproval(); e.Decision != "approved" || !slices.Equal(e.Modes, []string{"build"}) || docs().State != mcphost.StateConnected {
		t.Fatalf("after approve: docs approval %+v, docs %+v; want approved for build and connected", e, docs())
	}
	unchanged("approve", true)

	approved, _ := docsApproval()
	if err := f.page.signOut("d1"); err != nil {
		t.Fatalf("sign out: %v", err)
	}
	if _, ok := logins()[docsURL]; ok || docs().SignedIn {
		t.Fatalf("after sign-out: docs login present %v, docs %+v; want gone and signed out", ok, docs())
	}
	if e, _ := docsApproval(); !reflect.DeepEqual(e, approved) {
		t.Fatalf("after sign-out: docs approval %+v, want %+v", e, approved)
	}
	unchanged("sign out", true)

	if err := f.page.signIn(t.Context(), "d1", func(p tui.MCPSignInPrompt) { go playBrowser(t, p.AuthorizationURL) }, func() bool { return true }); err != nil {
		t.Fatalf("sign in: %v", err)
	}
	f.manager.Wait()
	if e := logins()[docsURL]; e == nil || e["access_token"] != "access-1" || !docs().SignedIn {
		t.Fatalf("after sign-in: docs login %v, docs %+v; want the new token and signed in", e, docs())
	}
	if e, _ := docsApproval(); !reflect.DeepEqual(e, approved) {
		t.Fatalf("after sign-in: docs approval %+v, want %+v", e, approved)
	}
	unchanged("sign in", true)

	docsLogin := logins()[docsURL]
	if got, want := f.page.remove("d1"), name+" removed from "+f.shared+"; 1 saved tool permission deleted"; got != want {
		t.Fatalf("remove notice = %q, want %q", got, want)
	}
	if _, ok := docsApproval(); ok || slices.ContainsFunc(f.manager.Snapshot(), func(s mcphost.ServerStatus) bool { return s.ID == "d1" }) {
		t.Fatalf("after remove: docs approval present %v, manager %+v; want both gone", ok, f.manager.Snapshot())
	}
	if got := readMCPServers(t, f.shared); !reflect.DeepEqual(got, []map[string]any{{"name": "wiki", "id": "w1", "url": wikiURL}}) {
		t.Fatalf("settings.yaml servers = %v, want only wiki", got)
	}
	if local := readFileString(t, f.local); strings.Contains(local, "mcp__d1__") || !strings.Contains(local, `"mcp__w1__echo"`) {
		t.Fatalf("settings.local.yaml = %q, want the d1 grant gone and the w1 grant kept", local)
	}
	if got := logins()[docsURL]; !reflect.DeepEqual(got, docsLogin) {
		t.Fatalf("after remove: docs login = %v, want kept as %v", got, docsLogin)
	}
	unchanged("remove", false)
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
	f.callNotApproved(t, "mcp__docs__echo")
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
	f.write(t, f.shared, "# team servers\nmcp_servers:\n  - name: docs\n    id: docs\n    url: "+docs.url()+"\n  - name: keep\n    id: keep\n    url: https://keep.example.com/mcp\n")
	writeGrantSettings(t, f.local, "mcp__docs__*")
	f.write(t, SettingsPath(f.home), "# global\npermissions:\n  - {kind: tool, subject: \"mcp__docs__echo\", grant_kind: global}\n")
	f.approve(t, "docs", docs.url(), "build")
	f.begin(t)
	global := readFileString(t, SettingsPath(f.home))

	notice := f.page.remove("docs")
	if want := "docs removed from " + f.shared + "; 1 saved tool permission deleted"; notice != want {
		t.Fatalf("notice = %q, want %q", notice, want)
	}
	if got := readMCPServers(t, f.shared); !reflect.DeepEqual(got, []map[string]any{{"name": "keep", "id": "keep", "url": "https://keep.example.com/mcp"}}) {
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
	f.callNotApproved(t, "mcp__docs__echo")
	if n := docs.count("POST tools/call"); n != 0 {
		t.Fatalf("server got %d tools/call after remove", n)
	}
}

func fooGrantProject(t *testing.T, url string) *mcpManageFixture {
	t.Helper()
	f := newMCPManageFixture(t)
	f.write(t, f.shared, "mcp_servers:\n  - name: foo\n    id: foo\n    url: "+url+"\n")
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
	if want := "foo removed from " + f.shared + "; 2 saved tool permissions deleted; 1 session tool permission removed"; notice != want {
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

func TestMCPManage_RemoveDeletesGrantsByServerID(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, "mcp_servers:\n  - name: docs\n    id: srv\n    url: "+docs.url()+"\n")
	writeGrantSettings(t, f.local, "mcp__srv__search", "mcp__srv__*", "mcp__docs__search")
	f.approve(t, "srv", docs.url(), "build")
	f.begin(t)
	f.auth.grants.AppendPermission(permissions.PermissionEntry{Kind: "tool", Subject: "mcp__srv__fetch", GrantKind: "session"})

	if notice, want := f.page.remove("srv"), "docs removed from "+f.shared+"; 2 saved tool permissions deleted; 1 session tool permission removed"; notice != want {
		t.Fatalf("notice = %q, want %q", notice, want)
	}
	local := readFileString(t, f.local)
	if strings.Contains(local, "mcp__srv__") || !strings.Contains(local, `"mcp__docs__search"`) {
		t.Fatalf("settings.local.yaml = %q, want the mcp__srv__ grants gone and mcp__docs__search kept", local)
	}
	for _, row := range f.auth.grants.LayeredPermissions() {
		if strings.HasPrefix(row.Entry.Subject, "mcp__srv__") {
			t.Fatalf("live rows still hold %+v", row)
		}
	}
}

func TestMCPManage_RemoveCountsASessionOnlyGrantApart(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(docs.url()))
	f.approve(t, "docs", docs.url(), "build")
	f.begin(t)
	f.auth.grants.AppendPermission(permissions.PermissionEntry{Kind: "tool", Subject: "mcp__docs__fetch", GrantKind: "session"})

	if notice, want := f.page.remove("docs"), "docs removed from "+f.shared+"; 1 session tool permission removed"; notice != want {
		t.Fatalf("notice = %q, want %q", notice, want)
	}
	for _, row := range f.auth.grants.LayeredPermissions() {
		if strings.HasPrefix(row.Entry.Subject, "mcp__docs__") {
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
	want := "docs removed from " + f.shared + "; revoke failed — could not remove the grant from " + f.local + ": "
	if !strings.HasPrefix(notice, want) || len(notice) == len(want) || strings.Contains(notice, "deleted") {
		t.Fatalf("notice = %q, want prefix %q, a reason and no deleted count", notice, want)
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

func TestMCPManage_RemoveCountsOnlyTheDeletedPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(docs.url()))
	writeGrantSettings(t, f.local, "mcp__docs__search", "mcp__docs__*")
	f.approve(t, "docs", docs.url(), "build")
	f.begin(t)
	dir := filepath.Dir(f.local)
	calls := 0
	beforeRevokeRowPersist = func() {
		if calls++; calls == 2 {
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(func() { beforeRevokeRowPersist = nil; _ = os.Chmod(dir, 0o755) })

	notice := f.page.remove("docs")
	want := "docs removed from " + f.shared + "; 1 saved tool permission deleted; revoke failed — could not remove the grant from " + f.local + ": "
	if !strings.HasPrefix(notice, want) || len(notice) == len(want) {
		t.Fatalf("notice = %q, want prefix %q and a reason", notice, want)
	}
}

func TestMCPManage_RemoveDoesNotCountASkippedPermission(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(docs.url()))
	writeGrantSettings(t, f.local, "mcp__docs__search")
	f.approve(t, "docs", docs.url(), "build")
	f.begin(t)
	f.write(t, f.local, "permissions: []\n")

	notice := f.page.remove("docs")
	if want := "docs removed from " + f.shared + "; " + tui.RenderRevokeSkipNotice(f.local, tui.PermissionRow{}); notice != want {
		t.Fatalf("notice = %q, want %q", notice, want)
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
	f.page.revokeGrant = func(row tui.PermissionRow, _ tui.NoticeRenderer) bool {
		t.Errorf("revoked %+v after the settings write failed", row)
		return false
	}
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
			approvals, _ := runMCPApprovals(t, ask, []config.MCPServer{{Name: "docs", ID: "docs", URL: url()}}, f.root, f.home)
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
		seedMCPStore(t, f.home, mcpapproval.Entry{ProjectRoot: f.root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: url, Paused: c.seedPaused})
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
			f.write(t, f.shared, "mcp_servers:\n  - name: docs\n    id: docs\n    url: "+docs.url()+"\n  - name: wiki\n    id: wiki\n    url: "+wiki.url()+"\n")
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

func TestMCPManage_RenameRefusalsWriteNothing(t *testing.T) {
	f := newMCPManageFixture(t)
	f.write(t, f.shared, "mcp_servers:\n  - name: docs\n    id: srv\n    url: https://docs.example.com/mcp\n  - name: web\n    id: w1\n    url: https://web.example.com/mcp\n")
	f.write(t, f.local, "mcp_servers:\n  - name: mine\n    id: m1\n    url: https://mine.example.com/mcp\n")
	f.begin(t)
	shared, local := readFileString(t, f.shared), readFileString(t, f.local)
	const notAllowed = "This name is not allowed. Use lowercase letters, digits and dashes, up to 24 characters, starting with a letter or digit."
	for _, tc := range []struct{ to, want string }{
		{"docs_2", notAllowed},
		{strings.Repeat("d", 25), notAllowed},
		{"web", "`web` is already declared in " + f.shared},
		{"w1", "`w1` is already the id of `web` in " + f.shared},
		{"mine", "`mine` is already declared in " + f.local},
		{"m1", "`m1` is already the id of `mine` in " + f.local},
	} {
		if got := f.page.rename("srv", tc.to); got != tc.want {
			t.Fatalf("rename to %q = %q, want %q", tc.to, got, tc.want)
		}
		if readFileString(t, f.shared) != shared || readFileString(t, f.local) != local {
			t.Fatalf("rename to %q changed a settings file", tc.to)
		}
		if s, _ := f.manager.Server("srv"); s.Name != "docs" {
			t.Fatalf("rename to %q changed this session's name to %q", tc.to, s.Name)
		}
	}
	if got, want := f.page.rename("srv", "srv"), "docs renamed to srv in "+f.shared; got != want {
		t.Fatalf("rename to its own id = %q, want %q", got, want)
	}
	if got := readMCPServers(t, f.shared)[0]; got["name"] != "srv" || got["id"] != "srv" {
		t.Fatalf("renamed entry = %v, want name srv and id srv", got)
	}
}

func TestMCPManage_RemoveAfterARenameOnDiskRemovesTheEntryWithTheID(t *testing.T) {
	f := newMCPManageFixture(t)
	f.write(t, f.shared, "mcp_servers:\n  - name: docs\n    id: srv\n    url: https://docs.example.com/mcp\n")
	f.begin(t)
	f.write(t, f.shared, "mcp_servers:\n  - name: docs2\n    id: srv\n    url: https://docs.example.com/mcp\n  - name: docs\n    id: d2\n    url: https://other.example.com/mcp\n")

	if got, want := f.page.remove("srv"), "docs removed from "+f.shared; got != want {
		t.Fatalf("remove notice = %q, want %q", got, want)
	}
	if got := readMCPServers(t, f.shared); !reflect.DeepEqual(got, []map[string]any{{"name": "docs", "id": "d2", "url": "https://other.example.com/mcp"}}) {
		t.Fatalf("settings.yaml servers = %v, want only docs with id d2", got)
	}
}

func TestMCPManage_RenameWhoseDirectorySyncFailsKeepsTheSessionName(t *testing.T) {
	f := newMCPManageFixture(t)
	f.write(t, f.shared, "mcp_servers:\n  - name: docs\n    id: srv\n    url: https://docs.example.com/mcp\n")
	f.begin(t)
	t.Cleanup(fsutil.SetSyncDirForTest(func(*os.File) error { return errors.New("sync failed") }))

	got := f.page.rename("srv", "docs2")
	if want := "couldn't confirm the write to " + f.shared + ": parent_dir_error; this session's name was not changed; the file may have changed"; got != want {
		t.Fatalf("notice = %q, want %q", got, want)
	}
	if got := readMCPServers(t, f.shared); len(got) != 1 || got[0]["name"] != "docs2" || got[0]["id"] != "srv" {
		t.Fatalf("settings.yaml servers = %v, want the renamed entry", got)
	}
	if s, _ := f.manager.Server("srv"); s.Name != "docs" {
		t.Fatalf("session name = %q, want docs", s.Name)
	}
}

func TestMCPManage_RenameAndAddRefuseANameStillUsedInThisSession(t *testing.T) {
	f := newMCPManageFixture(t)
	f.write(t, f.shared, "mcp_servers:\n  - name: docs\n    id: srv\n    url: https://docs.example.com/mcp\n  - name: web\n    id: w1\n    url: https://web.example.com/mcp\n")
	f.begin(t)
	f.write(t, f.shared, "mcp_servers:\n  - name: docs2\n    id: srv\n    url: https://docs.example.com/mcp\n  - name: web\n    id: w1\n    url: https://web.example.com/mcp\n")
	shared := readFileString(t, f.shared)
	const want = "`docs` is still used by a server in this session; restart codemeld to pick up the settings files"

	if got := f.page.rename("w1", "docs"); got != want {
		t.Fatalf("rename notice = %q, want %q", got, want)
	}
	if got := f.page.add(tui.MCPServerDraft{Name: "docs", URL: "https://other.example.com/mcp", Modes: []string{"build"}}); got != want {
		t.Fatalf("add notice = %q, want %q", got, want)
	}
	if readFileString(t, f.shared) != shared {
		t.Fatal("a refused rename or add changed settings.yaml")
	}
	if _, err := os.Stat(f.local); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused rename or add touched settings.local.yaml: %v", err)
	}
	for id, name := range map[string]string{"srv": "docs", "w1": "web"} {
		if s, _ := f.manager.Server(id); s.Name != name {
			t.Fatalf("session name of %s = %q, want %q", id, s.Name, name)
		}
	}
	if len(f.manager.Snapshot()) != 2 {
		t.Fatalf("servers = %+v, want only srv and w1", f.manager.Snapshot())
	}
}

func TestMCPManage_RenameWaitsForAnotherMCPServerChange(t *testing.T) {
	f := newMCPManageFixture(t)
	f.write(t, f.shared, "mcp_servers:\n  - name: docs\n    id: srv\n    url: https://docs.example.com/mcp\n")
	f.write(t, f.local, "mcp_servers:\n  - name: mine\n    id: m1\n    url: https://mine.example.com/mcp\n")
	f.begin(t)
	shared, local := readFileString(t, f.shared), readFileString(t, f.local)
	orig := mcpNamesLockTimeout
	mcpNamesLockTimeout = 50 * time.Millisecond
	const busy = "another codemeld is changing the MCP servers of this project; nothing written"
	t.Cleanup(func() { mcpNamesLockTimeout = orig })

	holder, err := os.Open(f.root)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(holder.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if got := f.page.rename("m1", "docs2"); got != busy {
		t.Fatalf("rename while another change holds the lock = %q", got)
	}
	if got := f.page.add(tui.MCPServerDraft{Name: "docs2", URL: "https://other.example.com/mcp", Modes: []string{"build"}}); got != busy {
		t.Fatalf("add while another change holds the lock = %q", got)
	}
	if readFileString(t, f.shared) != shared || readFileString(t, f.local) != local {
		t.Fatal("a rename or add waiting for the lock changed a settings file")
	}
	_ = holder.Close()

	if got, want := f.page.rename("srv", "docs2"), "docs renamed to docs2 in "+f.shared; got != want {
		t.Fatalf("rename after release = %q, want %q", got, want)
	}
	if readFileString(t, f.local) != local {
		t.Fatal("renaming the shared entry changed settings.local.yaml")
	}
}
