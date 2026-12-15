package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/mcphost"
	"codemeld.dev/codemeld/internal/mode"
	"codemeld.dev/codemeld/internal/model"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/securitystate"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/tools"
	"codemeld.dev/codemeld/internal/tui"
	"codemeld.dev/codemeld/internal/turn"
)

type mcpTestOptions struct {
	tool      string
	extraTool string
	session   bool
	status    int
	entered   chan<- struct{}
	release   <-chan struct{}
	text      func(args map[string]any) string
	handler   server.ToolHandlerFunc
	onDelete  func()
}

type mcpTestServer struct {
	*httptest.Server
	failing  atomic.Bool
	mu       sync.Mutex
	requests []string
	answered []string
	args     []map[string]any
}

func newMCPTestServer(t *testing.T, o mcpTestOptions) *mcpTestServer {
	t.Helper()
	s := server.NewMCPServer("test", "1.0")
	if o.tool == "" {
		o.tool = "echo"
	}
	if o.handler == nil {
		o.handler = func(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			if o.text != nil {
				return mcp.NewToolResultText(o.text(args)), nil
			}
			return mcp.NewToolResultText(fmt.Sprintf("echo: %v", args["text"])), nil
		}
	}
	s.AddTool(mcp.NewTool(o.tool, mcp.WithDescription("echoes"), mcp.WithString("text")), o.handler)
	if o.extraTool != "" {
		s.AddTool(mcp.NewTool(o.extraTool, mcp.WithDescription("extra")),
			func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return mcp.NewToolResultText(o.extraTool), nil
			})
	}
	inner := server.NewStreamableHTTPServer(s, server.WithStateful(o.session))
	ts := &mcpTestServer{}
	var once sync.Once
	ts.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var msg struct {
			Method string          `json:"method"`
			ID     json.RawMessage `json:"id"`
			Params struct {
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &msg)
		ts.mu.Lock()
		ts.requests = append(ts.requests, strings.TrimSpace(r.Method+" "+msg.Method))
		if msg.Method == "tools/call" {
			ts.args = append(ts.args, msg.Params.Arguments)
		}
		ts.mu.Unlock()
		if o.entered != nil {
			once.Do(func() {
				o.entered <- struct{}{}
				<-o.release
			})
		}
		switch {
		case o.status != 0:
			w.WriteHeader(o.status)
			return
		case ts.failing.Load() && msg.Method == "tools/call":
			w.WriteHeader(http.StatusInternalServerError)
			return
		case o.session && msg.Method == "server/discover":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"no"}}`, msg.ID)
			return
		case r.Method == http.MethodDelete && o.onDelete != nil:
			o.onDelete()
		}
		inner.ServeHTTP(w, r)
		ts.mu.Lock()
		ts.answered = append(ts.answered, msg.Method)
		ts.mu.Unlock()
	}))
	t.Cleanup(ts.Close)
	return ts
}

func (s *mcpTestServer) url() string { return s.URL + "/mcp" }

func (s *mcpTestServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

func (s *mcpTestServer) count(request string) int {
	n := 0
	for _, r := range s.seen() {
		if r == request {
			n++
		}
	}
	return n
}

func (s *mcpTestServer) calls() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.args)
}

func (s *mcpTestServer) awaitAnswered(t *testing.T, method string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		s.mu.Lock()
		done := slices.Contains(s.answered, method)
		s.mu.Unlock()
		if done {
			return
		}
	}
	t.Fatalf("server never answered %s; requests %v", method, s.seen())
}

func writeMCPProject(t *testing.T, dir string, servers map[string]string, order ...string) string {
	t.Helper()
	settings := "mcp_servers:\n"
	for _, name := range order {
		settings += "  - name: " + name + "\n    id: " + name + "\n    url: " + servers[name] + "\n"
	}
	path := filepath.Join(dir, ".codemeld", "settings.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(settings), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func approveMCPServer(t *testing.T, home, root, name, url string) {
	t.Helper()
	seedMCPStore(t, home, mcpapproval.Entry{ProjectRoot: root, ID: name, Decision: "approved", Modes: []string{"build"}, URL: url})
}

func mcpTestCache(t *testing.T, root string, servers ...config.MCPServer) *config.Cache {
	t.Helper()
	list := make([]any, 0, len(servers))
	for _, s := range servers {
		list = append(list, map[string]any{"name": s.Name, "id": s.Name, "url": s.URL})
	}
	composed, err := config.Compose(map[string]any{}, map[string]any{"mcp_servers": list})
	if err != nil {
		t.Fatalf("compose: %v", err)
	}
	cache, err := config.NewCache(composed, root, nil)
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	return cache
}

func mcpHeadlessSteps(t *testing.T, dir, home string, store *sessions.Store, global map[string]any) FreshSteps {
	t.Helper()
	seedOpenAIDiscovered(t, SettingsPath(home), "gpt-5.5")
	var order []string
	steps := recordingSteps(&order)
	steps.ResolveHome = func() (string, error) { return home, nil }
	steps.ResolveProjectRoot = func(string, map[string]any) (string, []string, error) { return dir, nil, nil }
	steps.ComposeConfig = func(map[string]any, string) (ConfigComposition, error) {
		return defaultComposeConfig(global, dir)
	}
	steps.BuildToolRegistry = func(any) (any, error) { return &toolRegistryFactory{active: nil}, nil }
	steps.DetermineModel = func(map[string]any, map[string]any, string, []string) (any, bool, error) {
		return model.NewActiveState(&model.Selection{Provider: "openai", ID: "gpt-5.5", Effort: model.EffortDefault}, model.SourceProject), false, nil
	}
	steps.EnsureFreshSession = func(string, string) (*sessions.Store, error) { return store, nil }
	steps.InitMode = func(context.Context, *sessions.Store, map[string]any, string, []string) (any, error) {
		return mode.NewActiveState(mode.Build, mode.SourceDefault), nil
	}
	return steps
}

func diskToolTexts(t *testing.T, path string) []string {
	t.Helper()
	var out []string
	for _, m := range messagesByRole(sessions.New(path, readSessionFile(t, path)), "tool") {
		out = append(out, m.Content.Text())
	}
	return out
}

type mcpHeadlessRun struct {
	rounds [][]string
	stderr string
	texts  []string
	denied []DeniedCall
}

func runMCPHeadless(t *testing.T, dir, home string, global map[string]any, answer string, args string) mcpHeadlessRun {
	t.Helper()
	return runMCPHeadlessIn(t, dir, home, global, answer, mode.Build, "mcp__docs__echo", args)
}

func runMCPHeadlessIn(t *testing.T, dir, home string, global map[string]any, answer string, m mode.Mode, tool, args string) mcpHeadlessRun {
	t.Helper()
	return runMCPHeadlessPrompt(t, "use @docs", dir, home, global, answer, m, tool, args)
}

func runMCPHeadlessPrompt(t *testing.T, prompt, dir, home string, global map[string]any, answer string, m mode.Mode, tool, args string) mcpHeadlessRun {
	t.Helper()
	store := storeAt(t, filepath.Join(t.TempDir(), "session.json"), "01890000-0000-7000-8000-0000000000f1", dir)
	return runMCPHeadlessOn(t, store, prompt, dir, home, global, answer, m, tool, args)
}

func runMCPHeadlessOn(t *testing.T, store *sessions.Store, prompt, dir, home string, global map[string]any, answer string, m mode.Mode, tool, args string) mcpHeadlessRun {
	t.Helper()
	if global == nil {
		global = headlessProviderConfig()
	}
	var run mcpHeadlessRun
	client := toolThenContentClient(&run.rounds, tool, args, "done")
	defer swapTurnProviderClient(func(provider.ClientConfig) provider.Client { return client })()
	var stderr bytes.Buffer
	driver := NewHeadlessDriver(prompt, &bytes.Buffer{}, &stderr)
	if answer != "" {
		driver.EnablePromptForApproval(strings.NewReader(answer))
	}
	steps := mcpHeadlessSteps(t, dir, home, store, global)
	steps.InitMode = func(context.Context, *sessions.Store, map[string]any, string, []string) (any, error) {
		return mode.NewActiveState(m, mode.SourceDefault), nil
	}
	denied, err := RunHeadless(context.Background(), dir, steps, driver)
	if err != nil {
		t.Fatalf("RunHeadless: %v (stderr %q)", err, stderr.String())
	}
	run.stderr, run.texts, run.denied = stderr.String(), diskToolTexts(t, store.Path()), denied
	return run
}

func TestRunHeadless_ApprovedMCPServerToolIsOfferedAndReachesTheServerAfterTheUserAllows(t *testing.T) {
	dir, home := t.TempDir(), t.TempDir()
	docs, other := newMCPTestServer(t, mcpTestOptions{}), newMCPTestServer(t, mcpTestOptions{})
	writeMCPProject(t, dir, map[string]string{"docs": docs.url(), "other": other.url()}, "docs", "other")
	approveMCPServer(t, home, dir, "docs", docs.url())

	run := runMCPHeadless(t, dir, home, nil, "1\n", `{"text":"hi"}`)

	if len(run.rounds) == 0 || !slices.Contains(run.rounds[0], "mcp__docs__echo") {
		t.Fatalf("first provider request tools = %v, want mcp__docs__echo", run.rounds)
	}
	if !strings.Contains(run.stderr, "Server: docs") {
		t.Fatalf("stderr = %q, want the permission prompt naming docs", run.stderr)
	}
	if got := docs.calls(); !reflect.DeepEqual(got, []map[string]any{{"text": "hi"}}) {
		t.Fatalf("server tools/call arguments = %v, want one call with the model's arguments", got)
	}
	if len(run.texts) != 1 || !strings.Contains(run.texts[0], "echo: hi") {
		t.Fatalf("session tool messages on disk = %q, want the server's text", run.texts)
	}
	if got := other.seen(); len(got) != 0 {
		t.Fatalf("unapproved server got requests %v", got)
	}
}

func TestRunHeadless_MCPServerWithoutAnAtMentionIsNeitherOfferedNorCalled(t *testing.T) {
	dir, home := t.TempDir(), t.TempDir()
	docs := newMCPTestServer(t, mcpTestOptions{})
	writeMCPProject(t, dir, map[string]string{"docs": docs.url()}, "docs")
	approveMCPServer(t, home, dir, "docs", docs.url())

	run := runMCPHeadlessPrompt(t, "use docs", dir, home, nil, "1\n", mode.Build, "mcp__docs__echo", `{"text":"hi"}`)

	if len(run.rounds) == 0 || slices.Contains(run.rounds[0], "mcp__docs__echo") {
		t.Fatalf("first provider request tools = %v, want no mcp__docs__echo", run.rounds)
	}
	if want := []string{"tool mcp__docs__echo is not available"}; !slices.Equal(run.texts, want) {
		t.Fatalf("session tool messages on disk = %q, want %q", run.texts, want)
	}
	if got := docs.calls(); len(got) != 0 {
		t.Fatalf("server tools/call arguments = %v, want none", got)
	}
}

func TestRunHeadless_ResumedSessionMentionDoesNotCountForTheNewPrompt(t *testing.T) {
	dir, home := t.TempDir(), t.TempDir()
	docs := newMCPTestServer(t, mcpTestOptions{})
	writeMCPProject(t, dir, map[string]string{"docs": docs.url()}, "docs")
	approveMCPServer(t, home, dir, "docs", docs.url())
	earlier := storeAt(t, filepath.Join(t.TempDir(), "session.json"), "01890000-0000-7000-8000-0000000000f2", dir)
	appendMessage(earlier, "user", sessions.TextContent("use @docs"))
	appendMessage(earlier, "assistant", sessions.TextContent("done"))
	if _, _, err := earlier.Flush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}
	resumed := sessions.New(earlier.Path(), readSessionFile(t, earlier.Path()))

	run := runMCPHeadlessOn(t, resumed, "and once more", dir, home, nil, "1\n", mode.Build, "mcp__docs__echo", `{"text":"hi"}`)

	if len(run.rounds) == 0 || slices.Contains(run.rounds[0], "mcp__docs__echo") {
		t.Fatalf("first provider request tools = %v, want no mcp__docs__echo", run.rounds)
	}
	if want := []string{"tool mcp__docs__echo is not available"}; !slices.Equal(run.texts, want) {
		t.Fatalf("session tool messages on disk = %q, want %q", run.texts, want)
	}
	if got := docs.calls(); len(got) != 0 {
		t.Fatalf("server tools/call arguments = %v, want none", got)
	}
}

func TestRunHeadless_MCPResultIsCutAtTheConfiguredOutputCap(t *testing.T) {
	const outputCap = 100000
	dir, home := t.TempDir(), t.TempDir()
	big := strings.Repeat("a", outputCap*3/2)
	docs := newMCPTestServer(t, mcpTestOptions{text: func(map[string]any) string { return big }})
	writeMCPProject(t, dir, map[string]string{"docs": docs.url()}, "docs")
	approveMCPServer(t, home, dir, "docs", docs.url())
	global := headlessProviderConfig()
	global["sessions"] = map[string]any{"max_tool_output_bytes": outputCap}

	run := runMCPHeadless(t, dir, home, global, "1\n", `{"text":"hi"}`)

	if docs.count("POST tools/call") != 1 || len(run.texts) != 1 {
		t.Fatalf("tools/call = %d, tool messages = %d; want one each", docs.count("POST tools/call"), len(run.texts))
	}
	text := run.texts[0]
	if !strings.Contains(text, strings.Repeat("a", 1000)) || strings.Contains(text, big) || len(text) > outputCap+1024 {
		t.Fatalf("tool message is %d bytes (prefix %q), want the server text cut near %d", len(text), text[:min(len(text), 120)], outputCap)
	}
}

func TestRunHeadless_MCPCallWithoutApprovalPromptIsDenied(t *testing.T) {
	dir, home := t.TempDir(), t.TempDir()
	docs := newMCPTestServer(t, mcpTestOptions{})
	writeMCPProject(t, dir, map[string]string{"docs": docs.url()}, "docs")
	approveMCPServer(t, home, dir, "docs", docs.url())

	run := runMCPHeadless(t, dir, home, nil, "", `{"text":"hi"}`)

	if len(run.denied) != 1 || run.denied[0].Subject != "mcp__docs__echo" {
		t.Fatalf("denied = %+v, want mcp__docs__echo", run.denied)
	}
	if n := docs.count("POST tools/call"); n != 0 {
		t.Fatalf("server got %d tools/call requests, want none", n)
	}
}

func TestRunHeadless_FailedMCPServerIsNamedOnceOnStderr(t *testing.T) {
	dir, home := t.TempDir(), t.TempDir()
	broken := newMCPTestServer(t, mcpTestOptions{status: http.StatusInternalServerError})
	docs := newMCPTestServer(t, mcpTestOptions{})
	writeMCPProject(t, dir, map[string]string{"broken": broken.url(), "docs": docs.url()}, "broken", "docs")
	approveMCPServer(t, home, dir, "broken", broken.url())
	approveMCPServer(t, home, dir, "docs", docs.url())

	run := runMCPHeadless(t, dir, home, nil, "", `{"text":"hi"}`)

	var lines []string
	for _, line := range strings.Split(run.stderr, "\n") {
		if strings.HasPrefix(line, "MCP server ") {
			lines = append(lines, line)
		}
	}
	if want := []string{"MCP server broken: failed: HTTP 500"}; !slices.Equal(lines, want) {
		t.Fatalf("MCP stderr lines = %q, want %q (full stderr %q)", lines, want, run.stderr)
	}
	if strings.Contains(run.stderr, broken.URL) {
		t.Fatalf("stderr names the failing server's URL: %q", run.stderr)
	}
	if len(run.rounds) == 0 || !slices.Contains(run.rounds[0], "mcp__docs__echo") || slices.ContainsFunc(run.rounds[0], func(n string) bool {
		return strings.HasPrefix(n, "mcp__broken__")
	}) {
		t.Fatalf("first provider request tools = %v, want docs' tools only", run.rounds)
	}
}

type idMCPProject struct {
	*mcpManageFixture
	docs    *mcpTestServer
	id      string
	answer  func(tui.PromptRequest) tui.PromptDecision
	prompts int
}

func newIDMCPProject(t *testing.T, grants ...string) *idMCPProject {
	t.Helper()
	return newIDMCPProjectFor(t, "srv", mcpTestOptions{tool: "search", extraTool: "other"}, grants...)
}

func newIDMCPProjectFor(t *testing.T, id string, o mcpTestOptions, grants ...string) *idMCPProject {
	t.Helper()
	p := &idMCPProject{mcpManageFixture: newMCPManageFixture(t), docs: newMCPTestServer(t, o), id: id}
	if len(grants) > 0 {
		writeGrantSettings(t, p.local, grants...)
	}
	p.approve(t, id, p.docs.url(), "build")
	return p
}

func (p *idMCPProject) session(t *testing.T, name string) *productionToolDispatcher {
	t.Helper()
	p.write(t, p.shared, "mcp_servers:\n  - name: "+name+"\n    id: "+p.id+"\n    url: "+p.docs.url()+"\n")
	registry := tools.NewRegistry()
	manager, cache := p.start(t, registry)
	p.manager, p.page = manager, newMCPPage(p.home, cache, true, manager)
	app := tui.New(nil)
	store := mkStore(t)
	app.SetActiveStore(store)
	show := func(req tui.PromptRequest) (tui.PromptDecision, error) {
		p.prompts++
		return p.answer(req), nil
	}
	auth := newProductionAuthorizer(app, cache, permissions.NewTurnCache(), newPromptGateBuilder(show), p.home, p.root, mode.NewActiveState(mode.Build, mode.SourceDefault))
	d := newProductionToolDispatcher(registry, &fakeDispatchRunner{}, auth, p.home, p.root, func() *sessions.Store { return store }, 65536, securitystate.Policy{})
	d.mcp = manager
	d.confinement = &confinement{mode: func() string { return "build" }}
	return d
}

func (p *idMCPProject) call(t *testing.T, d *productionToolDispatcher, tool string) {
	t.Helper()
	if _, err := d.Dispatch(context.Background(), turn.AssembledToolCall{ID: "c1", Name: tool, Arguments: "{}"}); err != nil {
		t.Fatalf("Dispatch %s: %v", tool, err)
	}
}

func TestMCPToolGrants_SavedUnderTheServerIDAndKeptAcrossARename(t *testing.T) {
	p := newIDMCPProject(t)
	p.answer = func(req tui.PromptRequest) tui.PromptDecision {
		if strings.HasSuffix(req.Subject, "__other") {
			return tui.PromptDecision{Option: tui.OptionAllowServer, StoredSubject: "mcp__" + req.MCPServerID + "__*"}
		}
		return tui.PromptDecision{Option: tui.OptionAllowProject}
	}
	d := p.session(t, "docs")
	for _, tool := range []string{"mcp__docs__search", "mcp__docs__search", "mcp__docs__other", "mcp__docs__other"} {
		p.call(t, d, tool)
	}
	if p.prompts != 2 || p.docs.count("POST tools/call") != 4 {
		t.Fatalf("prompts = %d, tools/call = %d; want 2 and 4", p.prompts, p.docs.count("POST tools/call"))
	}
	want := []any{
		map[string]any{"kind": "tool", "subject": "mcp__srv__search", "grant_kind": "project"},
		map[string]any{"kind": "tool", "subject": "mcp__srv__*", "grant_kind": "project"},
	}
	if got := localMCPEntries(t, p.root); !reflect.DeepEqual(got, want) {
		t.Fatalf("settings.local.yaml permissions = %#v, want %#v", got, want)
	}

	writeGrantSettings(t, p.local, "mcp__srv__search")
	renamed := p.session(t, "docs2")
	p.call(t, renamed, "mcp__docs2__search")
	if p.prompts != 2 || p.docs.count("POST tools/call") != 5 {
		t.Fatalf("after the rename: prompts = %d, tools/call = %d; want 2 and 5", p.prompts, p.docs.count("POST tools/call"))
	}
}

func TestMCPToolGrants_AnIDSubjectLongerThanTheToolNameIsMatchedAndSaved(t *testing.T) {
	const tool = "abcdefghijklmnopqrstuvwxyzabcdefghijklmn"
	for _, id := range []string{"abcdefghijklmnopq", "abcdefghijklmnopqrstuvwx"} {
		subject := "mcp__" + id + "__" + tool
		t.Run(fmt.Sprintf("%d-byte subject", len(subject)), func(t *testing.T) {
			t.Run("a saved server wildcard covers the call", func(t *testing.T) {
				p := newIDMCPProjectFor(t, id, mcpTestOptions{tool: tool}, "mcp__"+id+"__*")
				p.answer = func(tui.PromptRequest) tui.PromptDecision { return tui.PromptDecision{Option: tui.OptionDeny} }
				p.call(t, p.session(t, "a"), "mcp__a__"+tool)
				if p.prompts != 0 || p.docs.count("POST tools/call") != 1 {
					t.Fatalf("prompts = %d, tools/call = %d; want 0 and 1", p.prompts, p.docs.count("POST tools/call"))
				}
			})
			t.Run("allow this tool saves the whole subject", func(t *testing.T) {
				p := newIDMCPProjectFor(t, id, mcpTestOptions{tool: tool})
				p.answer = func(tui.PromptRequest) tui.PromptDecision { return tui.PromptDecision{Option: tui.OptionAllowProject} }
				p.call(t, p.session(t, "a"), "mcp__a__"+tool)
				want := []any{map[string]any{"kind": "tool", "subject": subject, "grant_kind": "project"}}
				if got := localMCPEntries(t, p.root); !reflect.DeepEqual(got, want) {
					t.Fatalf("settings.local.yaml permissions = %#v, want %#v", got, want)
				}
				p.call(t, p.session(t, "a"), "mcp__a__"+tool)
				if p.prompts != 1 || p.docs.count("POST tools/call") != 2 {
					t.Fatalf("prompts = %d, tools/call = %d; want 1 and 2", p.prompts, p.docs.count("POST tools/call"))
				}
			})
		})
	}
}

func TestMCPToolGrants_ANameGrantDoesNotCoverAServerWithAnotherID(t *testing.T) {
	t.Run("the TUI asks", func(t *testing.T) {
		p := newIDMCPProject(t, "mcp__docs__*")
		p.answer = func(tui.PromptRequest) tui.PromptDecision { return tui.PromptDecision{Option: tui.OptionDeny} }
		p.call(t, p.session(t, "docs"), "mcp__docs__search")
		if p.prompts != 1 || p.docs.count("POST tools/call") != 0 {
			t.Fatalf("prompts = %d, tools/call = %d; want 1 and 0", p.prompts, p.docs.count("POST tools/call"))
		}
	})
	t.Run("a headless run denies", func(t *testing.T) {
		dir, home := t.TempDir(), t.TempDir()
		docs := newMCPTestServer(t, mcpTestOptions{tool: "search"})
		if err := os.MkdirAll(filepath.Join(dir, ".codemeld"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(projectSettingsPath(dir), []byte("mcp_servers:\n  - name: docs\n    id: srv\n    url: "+docs.url()+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		writeGrantSettings(t, config.LocalSettingsPath(dir), "mcp__docs__*")
		approveMCPServer(t, home, dir, "srv", docs.url())
		run := runMCPHeadlessIn(t, dir, home, nil, "", mode.Build, "mcp__docs__search", "{}")
		if len(run.denied) != 1 || docs.count("POST tools/call") != 0 {
			t.Fatalf("denied = %+v, tools/call = %d; want one denial and no call", run.denied, docs.count("POST tools/call"))
		}
	})
}

func TestMCPRename_KeepsTheApprovalGrantsAndConnectionInTheSameSession(t *testing.T) {
	p := newIDMCPProject(t, "mcp__srv__*")
	p.answer = func(tui.PromptRequest) tui.PromptDecision { return tui.PromptDecision{Option: tui.OptionDeny} }
	d := p.session(t, "docs")
	commented := "# team servers\nmcp_servers: # managed\n  # the docs server\n  - name: docs # renamed here\n    id: srv\n    url: " + p.docs.url() + "\n"
	p.write(t, p.shared, commented)
	approvals, local := readFileString(t, mcpapproval.StorePath(p.home)), readFileString(t, p.local)
	initializes := p.docs.count("POST initialize")

	if got, want := p.page.deps().Rename("srv", "docs2"), "docs renamed to docs2 in "+p.shared; got != want {
		t.Fatalf("rename notice = %q, want %q", got, want)
	}
	if got, want := readFileString(t, p.shared), strings.Replace(commented, "name: docs #", "name: docs2 #", 1); got != want {
		t.Fatalf("settings.yaml =\n%s\nwant\n%s", got, want)
	}
	if readFileString(t, mcpapproval.StorePath(p.home)) != approvals || readFileString(t, p.local) != local {
		t.Fatal("the rename changed the approval file or settings.local.yaml")
	}
	p.manager.SetMentioned(p.manager.Mentioned([]string{"use @docs2"}))
	if got := p.manager.Offered("build"); !slices.Equal(got, []string{"mcp__docs2__other", "mcp__docs2__search"}) {
		t.Fatalf("Offered after mentioning @docs2 = %v", got)
	}

	res, err := d.Dispatch(context.Background(), turn.AssembledToolCall{ID: "old", Name: "mcp__docs__search", Arguments: "{}"})
	if err != nil || res.Content != "tool mcp__docs__search is not available" {
		t.Fatalf("old-name call = %q, %v; want not available", res.Content, err)
	}
	p.call(t, d, "mcp__docs2__search")
	if p.prompts != 0 || p.docs.count("POST tools/call") != 1 || p.docs.count("POST initialize") != initializes {
		t.Fatalf("prompts = %d, tools/call = %d, initialize %d -> %d; want no prompt, one call and no reconnect",
			p.prompts, p.docs.count("POST tools/call"), initializes, p.docs.count("POST initialize"))
	}
	calls := readDiskMCPRecords(t, d.active()).calls
	if len(calls) != 2 || calls[0].Server != "docs" || calls[0].Tool != "search" || calls[0].Outcome != "unavailable" || calls[1].Server != "docs2" || calls[1].Outcome != "ok" {
		t.Fatalf("mcp_tool_call events = %+v, want docs/search unavailable then docs2/search ok", calls)
	}
	if st := mcpManageStatus(t, p.manager, "docs2"); st.ID != "srv" || st.State != mcphost.StateConnected {
		t.Fatalf("docs2 = %+v, want connected with id srv", st)
	}
}

func mcpTUIResult(t *testing.T, home, project string, servers map[string]string, order ...string) *BootstrapResult {
	t.Helper()
	path := writeMCPProject(t, project, servers, order...)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := config.ValidateProjectSettingsBytes(data, path)
	if err != nil {
		t.Fatalf("validate settings: %v", err)
	}
	composed, err := config.Compose(map[string]any{}, raw)
	if err != nil {
		t.Fatalf("compose: %v", err)
	}
	return &BootstrapResult{
		Home:             home,
		LaunchDir:        project,
		ProjectRoot:      project,
		Session:          mkStore(t),
		Config:           composed,
		ConfigLayerPaths: []string{SettingsPath(home), path},
	}
}

func TestStartTUI_MCPConnectsInTheBackgroundAndClosesWhenStartTUIReturns(t *testing.T) {
	home, project := t.TempDir(), t.TempDir()
	entered, release := make(chan struct{}, 1), make(chan struct{})
	docs := newMCPTestServer(t, mcpTestOptions{session: true, entered: entered, release: release})
	approveMCPServer(t, home, project, "docs", docs.url())
	result := mcpTUIResult(t, home, project, map[string]string{"docs": docs.url()}, "docs")
	free := sync.OnceFunc(func() { close(release) })

	reached := make(chan struct{})
	t.Cleanup(swapRunApp(func(*tui.App) error {
		close(reached)
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Error("the handshake never reached the server")
		}
		free()
		docs.awaitAnswered(t, "tools/list")
		return nil
	}))
	t.Cleanup(free)
	finished := make(chan error, 1)
	go func() { finished <- StartTUI(context.Background(), result, io.Discard) }()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		t.Fatal("StartTUI did not reach the app while the MCP handshake was blocked")
	}
	if err := <-finished; err != nil {
		t.Fatalf("StartTUI: %v", err)
	}
	if n := docs.count("DELETE"); n != 1 {
		t.Fatalf("server requests = %v, want one session DELETE after StartTUI returned", docs.seen())
	}
}

func TestToolAdvertiser_LateMCPServerJoinsTheNextList(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	entered, release := make(chan struct{}, 1), make(chan struct{})
	docs := newMCPTestServer(t, mcpTestOptions{entered: entered, release: release})
	free := sync.OnceFunc(func() { close(release) })
	t.Cleanup(free)
	approveMCPServer(t, home, root, "docs", docs.url())
	registry := tools.NewRegistry()
	m := mcphost.NewManager(mcphost.ManagerConfig{ProjectRoot: root, Cache: mcpTestCache(t, root, config.MCPServer{Name: "docs", ID: "docs", URL: docs.url()}),
		ApprovalStore: mcpapproval.StorePath(home), Registry: registry})
	m.SetMentioned([]string{"docs"})
	defer m.Close()
	advertise := newToolAdvertiser(registry, mode.NewActiveState(mode.Build, mode.SourceDefault), m)

	m.Start(context.Background())
	<-entered
	if names := toolNames(advertise()); slices.Contains(names, "mcp__docs__echo") {
		t.Fatalf("tools before the server connected = %v", names)
	}
	free()
	m.Wait()
	if names := toolNames(advertise()); !slices.Contains(names, "mcp__docs__echo") {
		t.Fatalf("tools after the server connected = %v, want mcp__docs__echo", names)
	}
}

func TestStartTUI_ExitClosesMCPConnectionsBeforeTheFinalFlush(t *testing.T) {
	home, project := t.TempDir(), t.TempDir()
	var result *BootstrapResult
	exitOnDisk := func() bool {
		data, err := os.ReadFile(result.Session.Path())
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		sess, err := sessions.Unmarshal(data)
		if err != nil {
			t.Errorf("parse session: %v", err)
			return false
		}
		return slices.ContainsFunc(diskSlashCommands(t, sess), func(c events.SlashCommand) bool { return c.Name == "exit" })
	}
	var mu sync.Mutex
	var flushedBeforeDelete []bool
	docs := newMCPTestServer(t, mcpTestOptions{session: true, onDelete: func() {
		mu.Lock()
		defer mu.Unlock()
		flushedBeforeDelete = append(flushedBeforeDelete, exitOnDisk())
	}})
	approveMCPServer(t, home, project, "docs", docs.url())
	result = mcpTUIResult(t, home, project, map[string]string{"docs": docs.url()}, "docs")

	code, deletesAtExit := -1, -1
	defer swapExitProcess(func(c int) {
		code, deletesAtExit = c, docs.count("DELETE")
	})()
	t.Cleanup(swapRunApp(func(a *tui.App) error {
		docs.awaitAnswered(t, "tools/list")
		a.SubmitInput("/exit")
		return nil
	}))
	if err := StartTUI(context.Background(), result, io.Discard); err != nil {
		t.Fatalf("StartTUI: %v", err)
	}
	if code != 0 || deletesAtExit != 1 {
		t.Fatalf("exit code = %d, session DELETEs at exit = %d; want 0 and 1", code, deletesAtExit)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(flushedBeforeDelete, []bool{false}) || !exitOnDisk() {
		t.Fatalf("exit record on disk at DELETE = %v, after exit = %v; want the DELETE before the final flush", flushedBeforeDelete, exitOnDisk())
	}
	if n := docs.count("DELETE"); n != 1 {
		t.Fatalf("DELETEs after StartTUI returned = %d, want 1 (the deferred Close must do nothing more)", n)
	}
}

func TestConnectedMCPServerNames_ListsOnlyConnectedRowsInPageOrder(t *testing.T) {
	view := func() tui.MCPPageView {
		return tui.MCPPageView{Rows: []tui.MCPServerRow{
			{Name: "zeta", State: "connected"},
			{Name: "paused", State: "paused"},
			{Name: "alpha", State: "connected"},
			{Name: "pending", State: "not approved"},
			{Name: "broken", State: "failed"},
			{Name: "signin", State: "sign-in required"},
			{Name: "starting", State: "connecting"},
		}}
	}
	if got, want := connectedMCPServerNames(view)(), []string{"zeta", "alpha"}; !slices.Equal(got, want) {
		t.Fatalf("names = %v, want %v", got, want)
	}
}

func TestStartTUI_MCPToolsReachTheModelOnlyAfterAnAtMention(t *testing.T) {
	var turns sync.WaitGroup
	defer swapGoTurn(waitableGoTurn(&turns))()
	var mu sync.Mutex
	var requests [][]string
	client := &stubTurnClient{fn: func(_ context.Context, req provider.Request) (provider.Response, error) {
		if !isTitleRequest(req) {
			mu.Lock()
			requests = append(requests, toolNames(req.Tools))
			mu.Unlock()
		}
		return provider.Response{Stream: newStream(contentChunk("ok"), finishChunk("stop"))}, nil
	}}
	defer swapTurnProviderClient(func(provider.ClientConfig) provider.Client { return client })()

	home, project := t.TempDir(), t.TempDir()
	docs := newMCPTestServer(t, mcpTestOptions{})
	approveMCPServer(t, home, project, "docs", docs.url())
	result := mcpTUIResult(t, home, project, map[string]string{"docs": docs.url()}, "docs")
	result.Model = selectedState()
	result.Config["provider"] = modesProviderConfig()["provider"]
	result.ToolRegistry = &toolRegistryFactory{active: nil}

	offered := func(a *tui.App, input string) bool {
		t.Helper()
		if !a.SubmitInput(input) {
			t.Fatalf("SubmitInput(%q) rejected", input)
		}
		turns.Wait()
		mu.Lock()
		defer mu.Unlock()
		return len(requests) > 0 && slices.Contains(requests[len(requests)-1], "mcp__docs__echo")
	}
	t.Cleanup(swapRunApp(func(a *tui.App) error {
		deadline := time.Now().Add(10 * time.Second)
		for !slices.ContainsFunc(kindEvents(t, a.ActiveStore(), "mcp_server_state"), func(ev sessions.Event) bool {
			return strings.Contains(string(ev.Payload), `"state":"connected"`)
		}) {
			if time.Now().After(deadline) {
				t.Fatal("docs never connected")
			}
			time.Sleep(5 * time.Millisecond)
		}
		if offered(a, "use docs") {
			t.Error("a bare server name offered mcp__docs__echo")
		}
		if !offered(a, "now use @docs") {
			t.Error("the mentioning message did not offer mcp__docs__echo")
		}
		if offered(a, "and once more") {
			t.Error("a later message without @docs offered mcp__docs__echo")
		}
		if !a.SubmitInput("/clear") {
			t.Fatal("/clear rejected")
		}
		if offered(a, "and once more") {
			t.Error("the session after /clear offered mcp__docs__echo")
		}
		return nil
	}))
	if err := StartTUI(context.Background(), result, io.Discard); err != nil {
		t.Fatalf("StartTUI: %v", err)
	}
}

type elicitAnswerSeen struct {
	Action  string         `json:"action"`
	Content map[string]any `json:"content"`
}

func elicitingTool(form mcp.ElicitationParams, seen func(elicitAnswerSeen)) server.ToolHandlerFunc {
	return func(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if len(req.Params.InputResponses) == 0 {
			return server.NewInputRequestBuilder("st-1").Elicit("e1", form).ToolResult(), nil
		}
		raw, _ := json.Marshal(req.Params.InputResponses["e1"])
		var ans elicitAnswerSeen
		_ = json.Unmarshal(raw, &ans)
		seen(ans)
		return mcp.NewToolResultText("settings saved"), nil
	}
}

func deployForm() mcp.ElicitationParams {
	return mcp.ElicitationParams{Message: "Deploy settings", RequestedSchema: map[string]any{
		"type": "object",
		"properties": map[string]any{
			"api_token":     map[string]any{"type": "string"},
			"replica_count": map[string]any{"type": "integer"},
		},
		"required": []any{"api_token", "replica_count"},
	}}
}

var (
	elicitAnswerToken  = regexp.MustCompile(`(^|[^0-9A-Za-z])42([^0-9A-Za-z]|$)`)
	sessionMetadataKey = regexp.MustCompile(`^(id|timestamp|count|attempt|bytes)$|_(id|ms|bytes|tokens|chars|len|at)$`)
)

func elicitAnswerLeak(rec sessions.Record) string {
	switch rec := rec.(type) {
	case sessions.Event:
		var v any
		if err := json.Unmarshal(rec.Payload, &v); err != nil {
			return fmt.Sprintf("%s payload does not decode: %v", rec.Kind, err)
		}
		return elicitAnswerIn(v, rec.Kind)
	case sessions.Message:
		if text := rec.Content.Text(); elicitAnswerToken.MatchString(text) || strings.Contains(text, "api_token") || strings.Contains(text, "replica_count") {
			return fmt.Sprintf("%s message %q", rec.Role, text)
		}
	}
	return ""
}

func elicitAnswerIn(v any, path string) string {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			if k == "api_token" || k == "replica_count" {
				return path + "." + k
			}
			if sessionMetadataKey.MatchString(k) {
				continue
			}
			if p := elicitAnswerIn(x, path+"."+k); p != "" {
				return p
			}
		}
	case []any:
		for _, x := range v {
			if p := elicitAnswerIn(x, path+"[]"); p != "" {
				return p
			}
		}
	case float64:
		if v == 42 {
			return path
		}
	case string:
		if elicitAnswerToken.MatchString(v) {
			return path
		}
	}
	return ""
}

func TestElicitAnswerLeak_RejectsAnswerValuesButNotMetadata(t *testing.T) {
	event := func(payload string) sessions.Record {
		return sessions.Event{Kind: "mcp_tool_call", Payload: json.RawMessage(payload)}
	}
	message := func(text string) sessions.Record {
		return sessions.Message{ID: "msg-42", Role: "tool", ToolCallID: "42", Content: sessions.TextContent(text)}
	}
	for _, rec := range []sessions.Record{
		event(`{"elicitations":[{"mode":"form","action":"accept","content":{"value":42}}]}`),
		event(`{"elicitations":[{"mode":"form","action":"accept"}],"answer":[42]}`),
		event(`{"text":"saved replicas 42"}`),
		event(`{"content":{"api_token":"x"}}`),
		message("settings saved with 42 replicas"),
		message(`{"value":42}`),
	} {
		if elicitAnswerLeak(rec) == "" {
			t.Errorf("checker accepted %+v", rec)
		}
	}
	for _, rec := range []sessions.Record{
		event(`{"server":"docs","tool_call_id":"call_42","duration_ms":42,"result_bytes":42,"timestamp":"2026-12-08T10:42:42Z","elicitations":[{"mode":"form","action":"accept"}]}`),
		event(`{"turn_id":"42","input_tokens":42,"count":42,"attempt":42}`),
		message("settings saved"),
	} {
		if got := elicitAnswerLeak(rec); got != "" {
			t.Errorf("checker rejected metadata in %+v at %s", rec, got)
		}
	}
}

func TestInteractiveMCPElicitation_ValuesReachOnlyTheServer(t *testing.T) {
	var mu sync.Mutex
	var got []elicitAnswerSeen
	f := newMCPModesFixture(t, mcpTestOptions{handler: elicitingTool(deployForm(), func(a elicitAnswerSeen) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, a)
	})}, "approved", "build")
	app, screen := startLiveTUI(t)
	d := f.dispatcher(&recordingAuthorizer{decision: allow()}, "build")
	d.setElicit(app.AskMCPElicitation)

	var turns sync.WaitGroup
	defer swapGoTurn(waitableGoTurn(&turns))()
	var round int32
	client := &stubTurnClient{fn: func(context.Context, provider.Request) (provider.Response, error) {
		if atomic.AddInt32(&round, 1) == 1 {
			return provider.Response{Stream: newStream(toolCallsChunk(toolFrag(0, "call_elicit", "mcp__docs__search", "{}")))}, nil
		}
		return provider.Response{Stream: newStream(contentChunk("done"), finishChunk("stop"))}, nil
	}}
	defer swapTurnProviderClient(func(provider.ClientConfig) provider.Client { return client })()
	ctl := newTurnController(context.Background(), &recordingSurface{}, providerCache(t, t.TempDir()),
		turnSelection("openai", "gpt-5.5", model.EffortDefault), nil, nil)
	ctl.setToolDispatcher(d)
	if err := ctl.dispatch(f.session, time.Time{}); err != nil {
		t.Fatalf("dispatch: %v", err)
	}

	if !app.AwaitMCPElicitForTest(10 * time.Second) {
		t.Fatal("the elicitation dialog never opened")
	}
	waitScreen(t, app, screen, "Server docs asks:", true)
	if !app.SetMCPElicitFieldForTest("api_token", "s3cr3t-value") || !app.SetMCPElicitFieldForTest("replica_count", "42") || !app.PressMCPElicitButtonForTest("Accept") {
		t.Fatal("could not fill and accept the dialog")
	}
	finished := make(chan struct{})
	go func() { turns.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("the turn did not finish after Accept")
	}

	mu.Lock()
	want := []elicitAnswerSeen{{Action: "accept", Content: map[string]any{"api_token": "s3cr3t-value", "replica_count": 42.0}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("server received %+v, want %+v", got, want)
	}
	mu.Unlock()

	if _, _, err := f.session.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	raw, err := os.ReadFile(f.session.Path())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("s3cr3t-value")) {
		t.Fatal("the session file contains the submitted text value")
	}
	sess, _, err := sessions.OpenSession(f.session.Path())
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	var calls []string
	var result *sessions.Message
	for _, rec := range sess.Records {
		switch rec := rec.(type) {
		case sessions.Event:
			if rec.Kind == "mcp_tool_call" {
				calls = append(calls, string(rec.Payload))
			}
		case sessions.Message:
			if rec.Role == "tool" && rec.ToolCallID == "call_elicit" {
				result = &rec
			}
		}
	}
	if result == nil || !strings.Contains(result.Content.Text(), "settings saved") {
		t.Fatalf("session on disk has tool result %+v, want the server text for call_elicit", result)
	}
	if len(calls) != 1 || !strings.Contains(calls[0], `"elicitations":[{"mode":"form","action":"accept"}]`) {
		t.Fatalf("mcp_tool_call payloads = %q, want one with the form/accept elicitation", calls)
	}
	for _, rec := range sess.Records {
		if leak := elicitAnswerLeak(rec); leak != "" {
			t.Errorf("session on disk carries an answer value at %s", leak)
		}
	}
}
