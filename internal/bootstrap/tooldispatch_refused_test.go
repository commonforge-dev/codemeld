package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"

	"codemeld.dev/codemeld/internal/dispatch"
	"codemeld.dev/codemeld/internal/filetools"
	"codemeld.dev/codemeld/internal/mcphost"
	"codemeld.dev/codemeld/internal/mode"
	"codemeld.dev/codemeld/internal/provider"
	cmdrunner "codemeld.dev/codemeld/internal/runner"
	"codemeld.dev/codemeld/internal/securitystate"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/tools"
	"codemeld.dev/codemeld/internal/turn"
)

const outsideRootReason = "target's parent directory is outside the project root"

func refusedDispatcher(t *testing.T, auth dispatch.Authorizer, run *fakeDispatchRunner) *productionToolDispatcher {
	t.Helper()
	project, home := readToolsProject(t), t.TempDir()
	cache := mcpTestCache(t, project)
	store := mkStore(t)
	reg, err := (&toolRegistryFactory{active: nil}).realize(cache, func() *sessions.Store { return store }, home, project, securitystate.Policy{})
	if err != nil {
		t.Fatalf("realize: %v", err)
	}
	search, ok := reg.Lookup(webSearchToolName)
	if !ok {
		t.Fatal("web_search is not registered")
	}
	search.(*webResearchTool).search = &stubSearchBackend{err: errors.New("exa: the search request failed")}
	if run == nil {
		run = &fakeDispatchRunner{}
	}
	d := newProductionToolDispatcher(reg, run, auth, home, project, func() *sessions.Store { return store }, cache.MaxToolOutputBytes(), securitystate.Policy{})
	d.fetchClient = &http.Client{}
	return d
}

func rawCall(name, arguments string) turn.AssembledToolCall {
	return turn.AssembledToolCall{ID: "c1", Name: name, Arguments: arguments}
}

func TestProductionDispatcher_PreRunRefusalsSetRefused(t *testing.T) {
	cases := []struct {
		name        string
		call        turn.AssembledToolCall
		wantContent string
		wantRefused string
	}{
		{"read outside the project", structuredCall("c1", filetools.ReadToolName, map[string]any{"path": "../outside.txt"}),
			"read target rejected: " + outsideRootReason, outsideRootReason},
		{"unknown tool", rawCall("nosuch", "{}"), "no_such_tool: nosuch", "no such tool"},
		{"undecodable structured arguments", rawCall(filetools.ReadToolName, "{not json"), "", ""},
		{"undecodable bash arguments", rawCall(bashToolName, "{not json"), "", ""},
		{"web_fetch without url", rawCall(webFetchToolName, "{}"), `invalid tool arguments: missing "url"`, `invalid tool arguments: missing "url"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth := &recordingAuthorizer{decision: allow()}
			res, err := refusedDispatcher(t, auth, nil).Dispatch(context.Background(), tc.call)
			if err != nil {
				t.Fatalf("Dispatch error = %v", err)
			}
			if tc.wantContent == "" {
				if !strings.HasPrefix(res.Content, "invalid ") || res.Refused != res.Content {
					t.Fatalf("result = %+v, want the decode error as both content and refusal", res)
				}
				return
			}
			if res.Content != tc.wantContent || res.Refused != tc.wantRefused {
				t.Fatalf("result = {Content %q, Refused %q}, want {%q, %q}", res.Content, res.Refused, tc.wantContent, tc.wantRefused)
			}
		})
	}
}

func TestProductionDispatcher_ReadArgumentsCheckedBeforeAuthorization(t *testing.T) {
	cases := []struct {
		name        string
		call        turn.AssembledToolCall
		wantContent string
		wantRefused string
	}{
		{"read offset 0", structuredCall("c1", filetools.ReadToolName, map[string]any{"path": "main.go", "offset": 0}),
			"read target rejected: offset must be >= 1, got 0", "offset must be >= 1, got 0"},
		{"read extra argument", structuredCall("c1", filetools.ReadToolName, map[string]any{"path": "main.go", "foo": 1}),
			"", `unexpected argument "foo"; only path, offset, and limit are accepted`},
		{"grep negative context", structuredCall("c1", filetools.GrepToolName, map[string]any{"pattern": "x", "context": -1}),
			"", "context must be >= 0, got -1"},
		{"read_image blank path", structuredCall("c1", filetools.ReadImageToolName, map[string]any{"path": " "}),
			"", "path must be non-empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth := &recordingAuthorizer{decision: allow()}
			res, err := refusedDispatcher(t, auth, nil).Dispatch(context.Background(), tc.call)
			if err != nil {
				t.Fatalf("Dispatch error = %v", err)
			}
			if res.Refused != tc.wantRefused || (tc.wantContent != "" && res.Content != tc.wantContent) {
				t.Fatalf("result = {Content %q, Refused %q}, want {%q, %q}", res.Content, res.Refused, tc.wantContent, tc.wantRefused)
			}
			if strings.HasSuffix(res.Content, "exit status 1") {
				t.Fatalf("content = %q, want no ran-and-failed exit line", res.Content)
			}
			if auth.callCount() != 0 {
				t.Fatalf("authorizer calls = %d, want 0", auth.callCount())
			}
		})
	}
}

func TestProductionDispatcher_CallsThatRanLeaveRefusedEmpty(t *testing.T) {
	cases := []struct {
		name string
		call turn.AssembledToolCall
		run  *fakeDispatchRunner
		want func(turn.ToolResult) bool
	}{
		{"successful read", structuredCall("c1", filetools.ReadToolName, map[string]any{"path": "main.go"}), nil,
			func(r turn.ToolResult) bool { return strings.Contains(r.Content, "package main") }},
		{"missing file", structuredCall("c1", filetools.ReadToolName, map[string]any{"path": "missing.txt"}), nil,
			func(r turn.ToolResult) bool { return strings.HasSuffix(r.Content, "exit status 1") }},
		{"bash exits 1", bashCall("c1", "false"), &fakeDispatchRunner{result: cmdrunner.RunResult{ExitCode: 1}},
			func(r turn.ToolResult) bool { return strings.HasSuffix(r.Content, "exit status 1") }},
		{"web_search backend error", rawCall(webSearchToolName, `{"query":"codemeld"}`), nil,
			func(r turn.ToolResult) bool {
				return r.Content == "exa: the search request failed" && r.Notice == r.Content
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := refusedDispatcher(t, &recordingAuthorizer{decision: allow()}, tc.run).Dispatch(context.Background(), tc.call)
			if err != nil {
				t.Fatalf("Dispatch error = %v", err)
			}
			if res.Refused != "" || !tc.want(res) {
				t.Fatalf("result = %+v, want the ran result with no refusal", res)
			}
		})
	}
}

func TestProductionDispatcher_RefusedIsBounded(t *testing.T) {
	name := strings.Repeat("é", 250) + "\n\t" + strings.Repeat("x", 248)
	if n := utf8.RuneCountInString(name); n != 500 {
		t.Fatalf("name has %d runes, want 500", n)
	}
	res, err := refusedDispatcher(t, &recordingAuthorizer{decision: allow()}, nil).Dispatch(context.Background(), rawCall(name, "{}"))
	if err != nil || res.Refused != "no such tool" {
		t.Fatalf("Dispatch = %+v, %v; want Refused %q", res, err, "no such tool")
	}

	long := strings.Repeat("ab\ncd\r\tef ", 50)
	if n := utf8.RuneCountInString(long); n != 500 {
		t.Fatalf("error text has %d runes, want 500", n)
	}
	d := refusedDispatcher(t, &recordingAuthorizer{decision: allow()}, nil)
	res, err = d.adapt(tools.Result{}, &dispatch.MalformedCommandError{Err: errors.New(long)}, false)
	if err != nil {
		t.Fatalf("adapt error = %v", err)
	}
	if strings.ContainsAny(res.Refused, "\n\r\t") {
		t.Fatalf("Refused = %q, want one line", res.Refused)
	}
	body, ok := strings.CutSuffix(res.Refused, "…")
	if !ok || utf8.RuneCountInString(body) > 200 || !strings.HasPrefix(body, "ab cd ef ab cd ef") {
		t.Fatalf("Refused = %q (%d runes), want at most 200 runes of the collapsed text plus …", res.Refused, utf8.RuneCountInString(res.Refused))
	}
	if res.Content != long {
		t.Fatalf("Content changed: %q", res.Content)
	}
}

type refusedTestCaller struct {
	res   *mcp.CallToolResult
	err   error
	calls int32
}

func (c *refusedTestCaller) CallTool(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	atomic.AddInt32(&c.calls, 1)
	return c.res, c.err
}

type refusedStateCaller struct {
	refusedTestCaller
	state mcphost.State
}

func (c *refusedStateCaller) State() (mcphost.State, string) { return c.state, "" }

func TestProductionDispatcher_MCPRefusals(t *testing.T) {
	const unavailable = "server docs unavailable: failed"
	isErr := &mcp.CallToolResult{Content: []mcp.Content{mcp.NewTextContent("bad")}, IsError: true}
	cases := []struct {
		name        string
		caller      mcphost.Caller
		calls       func() int32
		wantRefused string
		wantContent func(string) bool
		wantAuth    int
		wantCalls   int32
	}{
		{name: "caller returns unavailable", wantRefused: unavailable, wantAuth: 1, wantCalls: 1,
			wantContent: func(c string) bool { return c == unavailable }},
		{name: "state already failed", wantRefused: unavailable, wantAuth: 0, wantCalls: 0,
			wantContent: func(c string) bool { return c == unavailable }},
		{name: "state connected", wantAuth: 1, wantCalls: 1,
			wantContent: func(c string) bool { return c == "ok" }},
		{name: "transport error", wantAuth: 1, wantCalls: 1,
			wantContent: func(c string) bool { return strings.HasSuffix(c, "exit status 1") }},
		{name: "isError result", wantAuth: 1, wantCalls: 1,
			wantContent: func(c string) bool { return strings.HasSuffix(c, "exit status 1") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var counter *refusedTestCaller
			var caller mcphost.Caller
			switch tc.name {
			case "caller returns unavailable":
				counter = &refusedTestCaller{err: &mcphost.UnavailableError{State: mcphost.StateFailed}}
				caller = counter
			case "state already failed":
				sc := &refusedStateCaller{refusedTestCaller: refusedTestCaller{res: textResult("ok")}, state: mcphost.StateFailed}
				counter, caller = &sc.refusedTestCaller, sc
			case "state connected":
				sc := &refusedStateCaller{refusedTestCaller: refusedTestCaller{res: textResult("ok")}, state: mcphost.StateConnected}
				counter, caller = &sc.refusedTestCaller, sc
			case "transport error":
				counter = &refusedTestCaller{err: transport.NewError(errors.New("boom"))}
				caller = counter
			case "isError result":
				counter = &refusedTestCaller{res: isErr}
				caller = counter
			}
			f := newMCPModesFixture(t, mcpTestOptions{}, "approved", "build")
			f.registry.Replace(tools.MCPSource, mcphost.NewTool("docs", true, "https://mcp.example.com", mcp.Tool{Name: "search"}, caller, nil))
			auth := &recordingAuthorizer{decision: allow()}
			res, err := f.dispatcher(auth, "build").Dispatch(context.Background(), mcpCall("mcp__docs__search"))
			if err != nil {
				t.Fatalf("Dispatch error = %v", err)
			}
			if res.Refused != tc.wantRefused || !tc.wantContent(res.Content) {
				t.Fatalf("result = {Content %q, Refused %q}, want Refused %q", res.Content, res.Refused, tc.wantRefused)
			}
			if auth.callCount() != tc.wantAuth || atomic.LoadInt32(&counter.calls) != tc.wantCalls {
				t.Fatalf("authorizer calls = %d, CallTool calls = %d; want %d and %d", auth.callCount(), counter.calls, tc.wantAuth, tc.wantCalls)
			}
		})
	}
}

func textResult(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{mcp.NewTextContent(s)}}
}

func TestProductionDispatcher_MCPFailedConnectionRefusedBeforeAuthorization(t *testing.T) {
	f := newMCPModesFixture(t, mcpTestOptions{}, "approved", "build")
	d := f.dispatcher(&recordingAuthorizer{decision: allow()}, "build")
	f.docs.failing.Store(true)
	for range 3 {
		if _, err := d.Dispatch(context.Background(), mcpCall("mcp__docs__search")); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
	}
	if ok, refusal := f.mgr.Availability("mcp__docs__search", "build"); !ok {
		t.Fatalf("Availability = %q, want the manager still offering the tool", refusal)
	}
	auth := &recordingAuthorizer{decision: allow()}
	res, err := f.dispatcher(auth, "build").Dispatch(context.Background(), mcpCall("mcp__docs__search"))
	if err != nil || res.Refused != "server docs unavailable: failed" {
		t.Fatalf("Dispatch = %+v, %v; want Refused server docs unavailable: failed", res, err)
	}
	if auth.callCount() != 0 {
		t.Fatalf("authorizer calls = %d, want 0", auth.callCount())
	}
}

func TestProductionDispatcher_MCPAvailabilityRejectionSetsRefused(t *testing.T) {
	f := newMCPModesFixture(t, mcpTestOptions{}, "approved", "plan")
	auth := &recordingAuthorizer{decision: allow()}
	res, err := f.dispatcher(auth, "build").Dispatch(context.Background(), mcpCall("mcp__docs__search"))
	if err != nil || res.Content == "" || res.Refused != res.Content {
		t.Fatalf("Dispatch = %+v, %v; want the availability refusal as content and Refused", res, err)
	}
	if auth.callCount() != 0 || f.toolCalls() != 0 {
		t.Fatalf("authorizer calls = %d, tools/call = %d; want 0 and 0", auth.callCount(), f.toolCalls())
	}
}

func TestRunHeadless_RefusedReadsPrintRefusedLines(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("keep\n"), 0o644); err != nil {
		t.Fatalf("seed notes.txt: %v", err)
	}
	var round int32
	client := &stubTurnClient{fn: func(context.Context, provider.Request) (provider.Response, error) {
		switch atomic.AddInt32(&round, 1) {
		case 1:
			return provider.Response{Stream: newStream(toolCallsChunk(toolFrag(0, "call_1", filetools.ReadToolName, `{"path":"../outside.txt"}`)))}, nil
		case 2:
			return provider.Response{Stream: newStream(toolCallsChunk(toolFrag(0, "call_2", filetools.ReadToolName, `{"path":"notes.txt","offset":0}`)))}, nil
		}
		return provider.Response{Stream: newStream(contentChunk("all done"), finishChunk("stop"))}, nil
	}}
	defer swapTurnProviderClient(func(provider.ClientConfig) provider.Client { return client })()

	var stdout, stderr bytes.Buffer
	driver := NewHeadlessDriver("read my notes", &stdout, &stderr)
	result := headlessResult(t, dir, mode.NewActiveState(mode.Build, mode.SourceDefault))
	if err := driver.Run(context.Background(), result); err != nil {
		t.Fatalf("driver.Run: %v", err)
	}
	var refused []string
	for _, line := range strings.Split(stderr.String(), "\n") {
		if strings.HasPrefix(line, "Refused") {
			refused = append(refused, line)
		}
	}
	want := []string{
		"Refused Read ../outside.txt: " + outsideRootReason,
		"Refused Read notes.txt: offset must be >= 1, got 0",
	}
	if len(refused) != len(want) || refused[0] != want[0] || refused[1] != want[1] {
		t.Fatalf("Refused lines = %q, want %q (stderr %q)", refused, want, stderr.String())
	}
	toolMsgs := messagesByRole(reloadStore(t, result.Session), "tool")
	if len(toolMsgs) != 2 ||
		toolMsgs[0].Content.Text() != "read target rejected: "+outsideRootReason ||
		toolMsgs[1].Content.Text() != "read target rejected: offset must be >= 1, got 0" {
		t.Fatalf("tool messages = %+v, want both rejection texts", toolMsgs)
	}
	if !strings.Contains(stdout.String(), "all done") {
		t.Fatalf("stdout = %q, want the final answer", stdout.String())
	}
}
