package bootstrap

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/dispatch"
	"codemeld.dev/codemeld/internal/filetools"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/mcphost"
	"codemeld.dev/codemeld/internal/mode"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/securitystate"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/tools"
	"codemeld.dev/codemeld/internal/turn"
)

type mcpModesFixture struct {
	docs     *mcpTestServer
	home     string
	root     string
	cache    *config.Cache
	registry *tools.Registry
	mgr      *mcphost.Manager
	session  *sessions.Store
}

func newMCPModesFixture(t *testing.T, o mcpTestOptions, decision string, modes ...string) *mcpModesFixture {
	t.Helper()
	o.tool = "search"
	f := &mcpModesFixture{docs: newMCPTestServer(t, o), home: t.TempDir(), root: t.TempDir(), session: mkStore(t)}
	seedMCPStore(t, f.home, mcpapproval.Entry{ProjectRoot: f.root, ID: "docs", Decision: decision, Modes: modes, URL: f.docs.url()})
	f.cache = mcpTestCache(t, f.root, config.MCPServer{Name: "docs", ID: "docs", URL: f.docs.url()})
	reg, err := (&toolRegistryFactory{active: nil}).realize(f.cache, func() *sessions.Store { return f.session }, f.home, f.root, securitystate.Policy{})
	if err != nil {
		t.Fatalf("realize: %v", err)
	}
	f.registry = reg
	f.mgr = mcphost.NewManager(mcphost.ManagerConfig{ProjectRoot: f.root, Cache: f.cache, ApprovalStore: mcpapproval.StorePath(f.home), Registry: reg})
	f.mgr.SetMentioned([]string{"docs"})
	f.mgr.Start(context.Background())
	f.mgr.Wait()
	t.Cleanup(f.mgr.Close)
	return f
}

func (f *mcpModesFixture) approve(t *testing.T, paused bool, modes ...string) {
	t.Helper()
	seedMCPStore(t, f.home, mcpapproval.Entry{ProjectRoot: f.root, ID: "docs", Decision: "approved", Modes: modes, Paused: paused, URL: f.docs.url()})
}

func (f *mcpModesFixture) dispatcher(auth dispatch.Authorizer, modeName string) *productionToolDispatcher {
	d := newProductionToolDispatcher(f.registry, &fakeDispatchRunner{}, auth, f.home, f.root, func() *sessions.Store { return f.session }, 65536, securitystate.Policy{})
	d.mcp = f.mgr
	d.confinement = &confinement{mode: func() string { return modeName }}
	return d
}

func (f *mcpModesFixture) toolCalls() int { return f.docs.count("POST tools/call") }

func mcpCall(name string) turn.AssembledToolCall {
	return turn.AssembledToolCall{ID: "c1", Name: name, Arguments: "{}"}
}

func permissionKinds(store *sessions.Store) []string {
	var out []string
	for _, kind := range eventKinds(store.Records()) {
		if strings.HasPrefix(kind, "permission_") {
			out = append(out, kind)
		}
	}
	return out
}

func TestAdvertisedTools_MCPToolsFollowTheServerModes(t *testing.T) {
	all := []string{"plan", "build", "auto_edits"}
	rows := []struct {
		modes   []string
		in      mode.Mode
		offered bool
	}{
		{[]string{"plan"}, mode.Plan, true},
		{[]string{"plan"}, mode.Build, false},
		{[]string{"build", "auto_edits"}, mode.Plan, false},
		{[]string{"build", "auto_edits"}, mode.AutoEdits, true},
		{all, mode.Plan, true},
		{all, mode.Build, true},
		{all, mode.AutoEdits, true},
	}
	for _, tc := range rows {
		t.Run(strings.Join(tc.modes, "+")+" in "+string(tc.in), func(t *testing.T) {
			f := newMCPModesFixture(t, mcpTestOptions{}, "approved", tc.modes...)
			names := toolNames(advertisedTools(f.registry, tc.in, f.mgr))
			if got := slices.Contains(names, "mcp__docs__search"); got != tc.offered {
				t.Fatalf("advertised %v, want mcp__docs__search offered: %v", names, tc.offered)
			}
			if !slices.Contains(names, filetools.ReadToolName) {
				t.Fatalf("advertised %v, want the built-in read tool", names)
			}
			if tc.in == mode.Plan && (slices.Contains(names, filetools.EditToolName) || slices.Contains(names, filetools.CreateToolName)) {
				t.Fatalf("Plan advertised %v, want edit and create hidden", names)
			}
			for _, m := range []mode.Mode{mode.Plan, mode.Build, mode.AutoEdits} {
				if names := toolNames(advertisedTools(f.registry, m, nil)); slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, "mcp__") }) {
					t.Fatalf("nil Manager in %s advertised %v, want no MCP tool", m, names)
				}
			}
		})
	}
}

func TestProductionDispatcher_MCPCallOutsideTheServerModesIsRefusedBeforeAnyPrompt(t *testing.T) {
	rows := []struct {
		name      string
		o         mcpTestOptions
		decision  string
		modes     []string
		in        string
		call      string
		after     func(t *testing.T, f *mcpModesFixture)
		noManager bool
		want      string
	}{
		{name: "build only in plan", modes: []string{"build"}, in: "plan", call: "mcp__docs__search",
			want: "tool mcp__docs__search is not available in plan mode"},
		{name: "plan and build in auto edits", modes: []string{"plan", "build"}, in: "auto_edits", call: "mcp__docs__search",
			want: "tool mcp__docs__search is not available in auto-edits mode"},
		{name: "unknown tool", call: "mcp__docs__nosuch", want: "tool mcp__docs__nosuch is not available"},
		{name: "unknown server", call: "mcp__ghost__search", want: "tool mcp__ghost__search is not available"},
		{name: "empty tool name", call: "mcp__docs__", want: "tool mcp__docs__ is not available"},
		{name: "trailing space", call: "mcp__docs__search ", want: "tool mcp__docs__search  is not available"},
		{name: "embedded NUL", call: "mcp__docs__search\x00x", want: "tool mcp__docs__search\x00x is not available"},
		{name: "declined server", decision: "declined", call: "mcp__docs__search", want: "tool mcp__docs__search is not available"},
		{name: "approval removed after connecting", call: "mcp__docs__search", want: "tool mcp__docs__search is not available",
			after: func(t *testing.T, f *mcpModesFixture) {
				if err := os.Remove(mcpapproval.StorePath(f.home)); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "paused after connecting", call: "mcp__docs__search", want: "tool mcp__docs__search is not available",
			after: func(t *testing.T, f *mcpModesFixture) {
				f.approve(t, true, "plan", "build", "auto_edits")
				if names := toolNames(advertisedTools(f.registry, mode.Plan, f.mgr)); slices.Contains(names, "mcp__docs__search") {
					t.Fatalf("paused server advertised %v", names)
				}
			}},
		{name: "failed at connect", o: mcpTestOptions{status: http.StatusInternalServerError}, call: "mcp__docs__search",
			want: "tool mcp__docs__search is not available"},
		{name: "dispatcher with no manager", noManager: true, call: "mcp__docs__search", want: "tool mcp__docs__search is not available"},
		{name: "server not mentioned in the session", call: "mcp__docs__search", want: "tool mcp__docs__search is not available",
			after: func(t *testing.T, f *mcpModesFixture) { f.mgr.SetMentioned(nil) }},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			decision, modes, in := tc.decision, tc.modes, tc.in
			if decision == "" {
				decision = "approved"
			}
			if decision == "approved" && modes == nil {
				modes = []string{"plan", "build", "auto_edits"}
			}
			if in == "" {
				in = "plan"
			}
			f := newMCPModesFixture(t, tc.o, decision, modes...)
			if tc.after != nil {
				tc.after(t, f)
			}
			auth := &recordingAuthorizer{decision: allow()}
			d := f.dispatcher(auth, in)
			if tc.noManager {
				d.mcp = nil
			}
			res, err := d.Dispatch(context.Background(), mcpCall(tc.call))
			if err != nil || res.Content != tc.want {
				t.Fatalf("Dispatch = %q, %v; want %q", res.Content, err, tc.want)
			}
			if n := auth.callCount(); n != 0 {
				t.Fatalf("authorizer calls = %d, want 0", n)
			}
			if kinds := permissionKinds(f.session); len(kinds) != 0 {
				t.Fatalf("permission events = %v, want none", kinds)
			}
			if n := f.toolCalls(); n != 0 {
				t.Fatalf("server tools/call = %d, want 0", n)
			}
		})
	}

	t.Run("upper-case prefix keeps the unknown-tool error", func(t *testing.T) {
		f := newMCPModesFixture(t, mcpTestOptions{}, "approved", "plan")
		auth := &recordingAuthorizer{decision: allow()}
		res, err := f.dispatcher(auth, "plan").Dispatch(context.Background(), mcpCall("MCP__docs__search"))
		if err != nil || res.Content != "no_such_tool: MCP__docs__search" {
			t.Fatalf("Dispatch = %q, %v; want the unknown-tool error", res.Content, err)
		}
		if auth.callCount() != 0 || f.toolCalls() != 0 {
			t.Fatalf("authorizer calls = %d, tools/call = %d; want 0 and 0", auth.callCount(), f.toolCalls())
		}
	})
}

func TestProductionDispatcher_MCPModeMembershipNeverAllowsByItself(t *testing.T) {
	t.Run("deny answer", func(t *testing.T) {
		f := newMCPModesFixture(t, mcpTestOptions{}, "approved", "build")
		auth := &recordingAuthorizer{decision: deny(permissions.BuildDenyEnvelope("nope"))}
		if _, err := f.dispatcher(auth, "build").Dispatch(context.Background(), mcpCall("mcp__docs__search")); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if auth.callCount() != 1 || f.toolCalls() != 0 {
			t.Fatalf("authorizer calls = %d, tools/call = %d; want 1 and 0", auth.callCount(), f.toolCalls())
		}
	})
	t.Run("allow once", func(t *testing.T) {
		f := newMCPModesFixture(t, mcpTestOptions{}, "approved", "build")
		auth := &recordingAuthorizer{decision: allow()}
		if _, err := f.dispatcher(auth, "build").Dispatch(context.Background(), mcpCall("mcp__docs__search")); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if auth.callCount() != 1 || f.toolCalls() != 1 {
			t.Fatalf("authorizer calls = %d, tools/call = %d; want 1 and 1", auth.callCount(), f.toolCalls())
		}
	})
	t.Run("plan listed still reaches the authorizer", func(t *testing.T) {
		f := newMCPModesFixture(t, mcpTestOptions{}, "approved", "plan")
		auth := &recordingAuthorizer{decision: allow()}
		if _, err := f.dispatcher(auth, "plan").Dispatch(context.Background(), mcpCall("mcp__docs__search")); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if auth.callCount() != 1 || f.toolCalls() != 1 {
			t.Fatalf("authorizer calls = %d, tools/call = %d; want 1 and 1", auth.callCount(), f.toolCalls())
		}
	})
	t.Run("failed mid-session", func(t *testing.T) {
		f := newMCPModesFixture(t, mcpTestOptions{}, "approved", "build")
		auth := &recordingAuthorizer{decision: allow()}
		d := f.dispatcher(auth, "build")
		f.docs.failing.Store(true)
		for range 3 {
			if _, err := d.Dispatch(context.Background(), mcpCall("mcp__docs__search")); err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
		}
		if s := f.mgr.Snapshot(); s[0].State != mcphost.StateFailed {
			t.Fatalf("docs = %+v, want failed", s[0])
		}
		if names := toolNames(advertisedTools(f.registry, mode.Build, f.mgr)); !slices.Contains(names, "mcp__docs__search") {
			t.Fatalf("advertised %v, want the failed server's tool still offered", names)
		}
		res, err := d.Dispatch(context.Background(), mcpCall("mcp__docs__search"))
		if err != nil || !strings.Contains(res.Content, "server docs unavailable: failed") || res.Refused != "server docs unavailable: failed" {
			t.Fatalf("Dispatch = %+v, %v; want server docs unavailable: failed, refused", res, err)
		}
		if auth.callCount() != 3 || f.toolCalls() != 3 {
			t.Fatalf("authorizer calls = %d, tools/call = %d; want 3 and 3", auth.callCount(), f.toolCalls())
		}
	})
}

func TestProductionDispatcher_PlanRefusesAnMCPCallBetweenReadsOutsideEveryGroup(t *testing.T) {
	project, home := readToolsProject(t), t.TempDir()
	docs := newMCPTestServer(t, mcpTestOptions{tool: "search"})
	seedMCPStore(t, home, mcpapproval.Entry{ProjectRoot: project, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: docs.url()})
	cache := mcpTestCache(t, project, config.MCPServer{Name: "docs", ID: "docs", URL: docs.url()})
	h := newReadToolsHarness(t, project, home, mode.Plan, cache)
	mgr := mcphost.NewManager(mcphost.ManagerConfig{ProjectRoot: project, Cache: cache, ApprovalStore: mcpapproval.StorePath(home), Registry: h.dispatcher.registry})
	mgr.SetMentioned([]string{"docs"})
	mgr.Start(context.Background())
	mgr.Wait()
	t.Cleanup(mgr.Close)
	h.dispatcher.mcp = mgr
	h.dispatcher.confinement = &confinement{mode: func() string { return "plan" }}

	calls := []turn.AssembledToolCall{
		structuredCall("c1", filetools.ReadToolName, map[string]any{"path": "main.go"}),
		{ID: "c2", Name: "mcp__docs__search", Arguments: "{}"},
		structuredCall("c3", filetools.ReadToolName, map[string]any{"path": "main.go"}),
	}
	if _, ok := h.dispatcher.prepareForAuthGroup(context.Background(), calls[1]); ok {
		t.Fatal("prepareForAuthGroup admitted the MCP call to an authorization group")
	}
	plan := h.dispatcher.Plan(calls, 3)
	var results []string
	for _, u := range plan.Units {
		if u.PreRun != nil {
			if err := u.PreRun(context.Background()); err != nil {
				t.Fatalf("PreRun %s: %v", u.Call.ID, err)
			}
		}
		res, err := u.Run(context.Background())
		if err != nil {
			t.Fatalf("Run %s: %v", u.Call.ID, err)
		}
		results = append(results, res.Content)
	}
	if results[1] != "tool mcp__docs__search is not available in plan mode" {
		t.Fatalf("MCP result = %q, want the plan-mode refusal", results[1])
	}
	if !strings.Contains(results[0], "package main") || !strings.Contains(results[2], "package main") {
		t.Fatalf("read results = %q, %q; want main.go", results[0], results[2])
	}
	if *h.gateCalls != 0 || docs.count("POST tools/call") != 0 {
		t.Fatalf("prompts = %d, tools/call = %d; want 0 and 0", *h.gateCalls, docs.count("POST tools/call"))
	}
}

func TestToolAdvertiser_MCPModesChangeTakesEffectOnTheNextList(t *testing.T) {
	f := newMCPModesFixture(t, mcpTestOptions{}, "approved", "build")
	advertise := newToolAdvertiser(f.registry, mode.NewActiveState(mode.Plan, mode.SourceDefault), f.mgr)

	if names := toolNames(advertise()); slices.Contains(names, "mcp__docs__search") {
		t.Fatalf("before the change advertised %v", names)
	}
	if ok, _ := f.mgr.Availability("mcp__docs__search", "plan"); ok {
		t.Fatal("before the change Availability allowed plan")
	}
	f.approve(t, false, "plan")
	if names := toolNames(advertise()); !slices.Contains(names, "mcp__docs__search") {
		t.Fatalf("after the change advertised %v, want mcp__docs__search", names)
	}
	if ok, refusal := f.mgr.Availability("mcp__docs__search", "plan"); !ok {
		t.Fatalf("after the change Availability = %q, want ok", refusal)
	}
}

func TestProductionDispatcher_ToolNamedWithATokenSavedLaterIsWithdrawnAndRefusedRedacted(t *testing.T) {
	const secret = "search"
	f := newMCPModesFixture(t, mcpTestOptions{}, "approved", "plan")
	if names := toolNames(advertisedTools(f.registry, mode.Plan, f.mgr)); !slices.Contains(names, "mcp__docs__"+secret) {
		t.Fatalf("before the save advertised %v", names)
	}
	f.cache.SetMCPCredential(config.MCPCredential{Origin: "https://other.example.com", Token: secret})
	f.mgr.CredentialsChanged()

	if names := toolNames(advertisedTools(f.registry, mode.Plan, f.mgr)); slices.Contains(names, "mcp__docs__"+secret) {
		t.Fatalf("after the save advertised %v", names)
	}
	if _, ok := f.registry.Lookup("mcp__docs__" + secret); ok {
		t.Fatal("registry still holds the withdrawn tool")
	}
	auth := &recordingAuthorizer{decision: allow()}
	res, err := f.dispatcher(auth, "plan").Dispatch(context.Background(), mcpCall("mcp__docs__"+secret))
	if want := "tool mcp__docs__[redacted] is not available"; err != nil || res.Content != want {
		t.Fatalf("Dispatch = %q, %v; want %q", res.Content, err, want)
	}
	if n := f.toolCalls(); n != 0 {
		t.Fatalf("server tools/call = %d, want 0", n)
	}
}

func TestGeneralAgentBinding_ChildDispatcherRefusesMCPTools(t *testing.T) {
	f := newMCPModesFixture(t, mcpTestOptions{}, "approved", "plan", "build", "auto_edits")
	deps := generalAgentBinding{parent: &parentTurnHolder{}, notices: &recordingNotices{}}.deps(f.registry, f.cache,
		func() *sessions.Store { return f.session }, f.home, f.root, securitystate.Policy{})
	child := deps.NewDispatcher(permissions.ModeContext{Mode: "build", ChildAgent: true, ChildInvocationID: "child"})
	res, err := child.Dispatch(context.Background(), mcpCall("mcp__docs__search"))
	if err != nil || res.Content != "tool mcp__docs__search is not available" {
		t.Fatalf("child Dispatch = %q, %v; want not available", res.Content, err)
	}
	if f.toolCalls() != 0 {
		t.Fatalf("server tools/call = %d, want 0", f.toolCalls())
	}
}

func TestRunHeadless_GeneralAgentChildIsOfferedNoMCPTool(t *testing.T) {
	dir, home := declaredScopeDir(t), t.TempDir()
	docs := newMCPTestServer(t, mcpTestOptions{tool: "search"})
	writeMCPProject(t, dir, map[string]string{"docs": docs.url()}, "docs")
	seedMCPStore(t, home, mcpapproval.Entry{ProjectRoot: dir, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: docs.url()})

	var mu sync.Mutex
	var requests []provider.Request
	var round int32
	client := &stubTurnClient{title: streamedTitle("t"), fn: func(_ context.Context, req provider.Request) (provider.Response, error) {
		mu.Lock()
		requests = append(requests, req)
		mu.Unlock()
		switch atomic.AddInt32(&round, 1) {
		case 1:
			return provider.Response{Stream: newStream(toolCallsChunk(toolFrag(0, "call_1", "general_agent", `{"instructions":"do it","files":["allowed.txt"]}`)))}, nil
		case 2:
			return provider.Response{Stream: newStream(toolCallsChunk(toolFrag(0, "call_c1", "mcp__docs__search", `{}`)))}, nil
		}
		return provider.Response{Stream: newStream(contentChunk("done"), finishChunk("stop"))}, nil
	}}
	defer swapTurnProviderClient(func(provider.ClientConfig) provider.Client { return client })()
	store := storeAt(t, filepath.Join(t.TempDir(), "session.json"), "01890000-0000-7000-8000-0000000000f2", dir)
	var stderr bytes.Buffer
	driver := NewHeadlessDriver("delegate to @docs", &bytes.Buffer{}, &stderr)
	driver.SetDeclaredFileScopes([]string{"allowed.txt"}, nil)
	if _, err := RunHeadless(context.Background(), dir, mcpHeadlessSteps(t, dir, home, store, headlessProviderConfig()), driver); err != nil {
		t.Fatalf("RunHeadless: %v (stderr %q)", err, stderr.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(requests) < 3 {
		t.Fatalf("provider requests = %d, want the parent's call and the child's two rounds", len(requests))
	}
	if names := toolNames(requests[0].Tools); !slices.Contains(names, "mcp__docs__search") {
		t.Fatalf("parent tools = %v, want mcp__docs__search", names)
	}
	if names := toolNames(requests[1].Tools); len(names) == 0 || slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, "mcp__") }) {
		t.Fatalf("child tools = %v, want a list with no MCP tool", names)
	}
	var childTool []string
	for _, m := range requests[2].Messages {
		if m.Role == "tool" {
			childTool = append(childTool, m.Content)
		}
	}
	if want := []string{`tool "mcp__docs__search" is not available to a child agent`}; !slices.Equal(childTool, want) {
		t.Fatalf("child tool messages = %q, want %q", childTool, want)
	}
	if n := docs.count("POST tools/call"); n != 0 {
		t.Fatalf("server tools/call = %d, want 0", n)
	}
}

func TestRunHeadless_PlanOffersAndAllowsMCPToolsOnlyWhenTheServerListsPlan(t *testing.T) {
	t.Run("build only", func(t *testing.T) {
		dir, home := t.TempDir(), t.TempDir()
		docs := newMCPTestServer(t, mcpTestOptions{tool: "search"})
		writeMCPProject(t, dir, map[string]string{"docs": docs.url()}, "docs")
		seedMCPStore(t, home, mcpapproval.Entry{ProjectRoot: dir, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: docs.url()})

		run := runMCPHeadlessIn(t, dir, home, nil, "1\n", mode.Plan, "mcp__docs__search", `{}`)

		if len(run.rounds) == 0 || slices.Contains(run.rounds[0], "mcp__docs__search") {
			t.Fatalf("provider request tools = %v, want mcp__docs__search absent", run.rounds)
		}
		if want := []string{"tool mcp__docs__search is not available in plan mode"}; !slices.Equal(run.texts, want) {
			t.Fatalf("tool messages = %q, want %q", run.texts, want)
		}
		if strings.Contains(run.stderr, "Server: docs") || docs.count("POST tools/call") != 0 {
			t.Fatalf("stderr = %q, tools/call = %d; want no prompt and no call", run.stderr, docs.count("POST tools/call"))
		}
	})
	t.Run("plan listed", func(t *testing.T) {
		dir, home := t.TempDir(), t.TempDir()
		docs := newMCPTestServer(t, mcpTestOptions{tool: "search"})
		writeMCPProject(t, dir, map[string]string{"docs": docs.url()}, "docs")
		seedMCPStore(t, home, mcpapproval.Entry{ProjectRoot: dir, ID: "docs", Decision: "approved", Modes: []string{"plan"}, URL: docs.url()})

		run := runMCPHeadlessIn(t, dir, home, nil, "1\n", mode.Plan, "mcp__docs__search", `{"text":"hi"}`)

		if len(run.rounds) == 0 || !slices.Contains(run.rounds[0], "mcp__docs__search") {
			t.Fatalf("provider request tools = %v, want mcp__docs__search", run.rounds)
		}
		if !strings.Contains(run.stderr, "Server: docs") {
			t.Fatalf("stderr = %q, want the terminal prompt naming docs", run.stderr)
		}
		if got := docs.calls(); len(got) != 1 {
			t.Fatalf("server tools/call = %v, want one after the user allowed it", got)
		}
	})
}
