package mcphost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/tools"
)

type fakeCaller struct {
	reqs []mcp.CallToolRequest
	res  *mcp.CallToolResult
	err  error
	fn   func(ctx context.Context) (*mcp.CallToolResult, error)
}

func (f *fakeCaller) CallTool(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	f.reqs = append(f.reqs, req)
	if f.fn != nil {
		return f.fn(ctx)
	}
	return f.res, f.err
}

func searchDef() mcp.Tool {
	return mcp.NewTool("search", mcp.WithDescription("find docs"), mcp.WithReadOnlyHintAnnotation(true))
}

func invokeFake(t *testing.T, f *fakeCaller, r *Redactor) (tools.Result, error) {
	t.Helper()
	return NewTool("docs", true, "https://mcp.example.com", searchDef(), f, r).
		Invoke(context.Background(), map[string]any{"q": "x"})
}

func toolErr(msg string) tools.Result {
	return tools.Result{ExitCode: 1, Stderr: []byte(msg + "\n")}
}

func assertResult(t *testing.T, got tools.Result, err error, want tools.Result) {
	t.Helper()
	if err != nil {
		t.Fatalf("Invoke error = %v, want nil", err)
	}
	if got.ExitCode != want.ExitCode || string(got.Stdout) != string(want.Stdout) || string(got.Stderr) != string(want.Stderr) {
		t.Fatalf("Invoke = {exit %d, stdout %q, stderr %q}, want {exit %d, stdout %q, stderr %q}",
			got.ExitCode, got.Stdout, got.Stderr, want.ExitCode, want.Stdout, want.Stderr)
	}
}

func textRes(texts ...string) *mcp.CallToolResult {
	res := &mcp.CallToolResult{}
	for _, s := range texts {
		res.Content = append(res.Content, mcp.NewTextContent(s))
	}
	return res
}

func embeddedText(s string) mcp.Content {
	return mcp.NewEmbeddedResource(mcp.TextResourceContents{URI: "res://a", Text: s})
}

func TestInvokeResultMapping(t *testing.T) {
	cases := []struct {
		name string
		res  *mcp.CallToolResult
		want tools.Result
	}{
		{"two text items", textRes("a", "b"), tools.Result{Stdout: []byte("a\nb")}},
		{"text and embedded text resource", &mcp.CallToolResult{Content: []mcp.Content{
			mcp.NewTextContent("a"), embeddedText("res-text"),
		}}, tools.Result{Stdout: []byte("a\nres-text")}},
		{"non-text items omitted in order", &mcp.CallToolResult{Content: []mcp.Content{
			mcp.NewImageContent("aW1n", "image/png"),
			mcp.NewAudioContent("YXVk", "audio/wav"),
			mcp.NewResourceLink("res://l", "l", "", ""),
			mcp.NewEmbeddedResource(mcp.BlobResourceContents{URI: "res://b", Blob: "YmxvYg=="}),
		}}, tools.Result{Stdout: []byte("[image content omitted]\n[audio content omitted]\n[resource_link content omitted]\n[resource content omitted]")}},
		{"isError", &mcp.CallToolResult{Content: []mcp.Content{mcp.NewTextContent("bad")}, IsError: true}, toolErr("bad")},
		{"empty success", &mcp.CallToolResult{}, tools.Result{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := invokeFake(t, &fakeCaller{res: tc.res}, nil)
			assertResult(t, got, err, tc.want)
		})
	}
}

func TestInvokeRefusals(t *testing.T) {
	cases := []struct {
		name string
		res  *mcp.CallToolResult
		err  error
		want string
	}{
		{"input requested", &mcp.CallToolResult{
			Result:               mcp.Result{ResultType: mcp.ResultTypeInputRequired},
			MultiRoundTripResult: mcp.MultiRoundTripResult{InputRequests: mcp.InputRequests{"q1": {Method: mcp.MethodListRoots, Roots: &mcp.ListRootsParams{}}}},
		}, nil, "server docs asked for user input during the call, which codemeld does not support yet; nothing was sent back"},
		{"elicitation with roots", &mcp.CallToolResult{
			Result: mcp.Result{ResultType: mcp.ResultTypeInputRequired},
			MultiRoundTripResult: mcp.MultiRoundTripResult{InputRequests: mcp.InputRequests{
				"e1": mcp.NewElicitationInputRequest(elicitNameForm()), "q1": mcp.NewRootsInputRequest(),
			}},
		}, nil, "server docs asked for user input during the call, which codemeld does not support yet; nothing was sent back"},
		{"retry later", &mcp.CallToolResult{
			Result:               mcp.Result{ResultType: mcp.ResultTypeInputRequired},
			MultiRoundTripResult: mcp.MultiRoundTripResult{InputRequests: mcp.InputRequests{}, RequestState: "s"},
		}, nil, "server docs is busy; try again"},
		{"background task", &mcp.CallToolResult{Result: mcp.Result{ResultType: "task"}}, nil,
			"server docs started a background task, which codemeld does not support yet"},
		{"missing capability", nil, mcp.MissingRequiredClientCapabilityError{Capability: "elicitation"},
			"server docs needs the MCP capability elicitation, which codemeld does not support yet"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeCaller{res: tc.res, err: tc.err}
			got, err := invokeFake(t, f, nil)
			assertResult(t, got, err, toolErr(tc.want))
			if len(f.reqs) != 1 {
				t.Fatalf("recorded %d requests, want 1", len(f.reqs))
			}
		})
	}
	t.Run("unavailable", func(t *testing.T) {
		f := &fakeCaller{err: fmt.Errorf("wrapped: %w", &UnavailableError{State: StateSignInRequired})}
		got, err := invokeFake(t, f, nil)
		assertUnavailable(t, got, err, StateSignInRequired, "server docs unavailable: sign-in required")
		if len(f.reqs) != 1 {
			t.Fatalf("recorded %d requests, want 1", len(f.reqs))
		}
	})
}

func assertUnavailable(t *testing.T, got tools.Result, err error, state State, msg string) {
	t.Helper()
	var unavailable *UnavailableError
	if !errors.As(err, &unavailable) || unavailable.State != state || err.Error() != msg {
		t.Fatalf("Invoke = %+v, %v; want an *UnavailableError with state %q and text %q", got, err, state, msg)
	}
}

func TestInvokeTransportFailuresAreSanitized(t *testing.T) {
	leaky := transport.NewError(errors.New(`Post "https://h.example/mcp?key=abc": Authorization: Bearer tok; body <html>`))
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"connection", leaky, "server docs call failed: connection failed"},
		{"too large", transport.NewError(fmt.Errorf("read: %w", transport.ErrMessageTooLarge)), "server docs call failed: response too large"},
		{"session", transport.NewError(fmt.Errorf("post: %w", transport.ErrSessionTerminated)), "server docs call failed: session expired"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := invokeFake(t, &fakeCaller{err: tc.err}, nil)
			assertResult(t, got, err, toolErr(tc.want))
			for _, leak := range []string{"key=", "Bearer", "h.example", "<html>"} {
				if strings.Contains(string(got.Stderr), leak) {
					t.Fatalf("Stderr %q leaks %q", got.Stderr, leak)
				}
			}
		})
	}
}

func blockingCaller() *fakeCaller {
	return &fakeCaller{fn: func(ctx context.Context) (*mcp.CallToolResult, error) {
		<-ctx.Done()
		return nil, transport.NewError(ctx.Err())
	}}
}

func TestInvokeTimeout(t *testing.T) {
	saved := callTimeout
	callTimeout = 50 * time.Millisecond
	t.Cleanup(func() { callTimeout = saved })
	got, err := invokeFake(t, blockingCaller(), nil)
	assertResult(t, got, err, toolErr("server docs call failed: timed out after 120 seconds"))
}

func TestInvokeParentCancelReturnsContextError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	_, err := NewTool("docs", true, "https://mcp.example.com", searchDef(), blockingCaller(), nil).Invoke(ctx, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Invoke error = %v, want context.Canceled", err)
	}
}

func TestInvokeJSONRPCError(t *testing.T) {
	rpcErr := (&mcp.JSONRPCErrorDetails{Code: mcp.INVALID_PARAMS, Message: "invalid params"}).AsError()
	got, err := invokeFake(t, &fakeCaller{err: rpcErr}, nil)
	assertResult(t, got, err, toolErr("server docs returned an error: "+rpcErr.Error()))
}

func TestInvokeRedactsServerText(t *testing.T) {
	r := NewRedactor("s3cr3t")
	r.Add("tok-2")
	cases := []struct {
		name string
		f    *fakeCaller
		want tools.Result
	}{
		{"success text", &fakeCaller{res: textRes("a s3cr3t b tok-2")}, tools.Result{Stdout: []byte("a [redacted] b [redacted]")}},
		{"isError text", &fakeCaller{res: &mcp.CallToolResult{Content: []mcp.Content{mcp.NewTextContent("bad s3cr3t")}, IsError: true}},
			toolErr("bad [redacted]")},
		{"embedded resource text", &fakeCaller{res: &mcp.CallToolResult{Content: []mcp.Content{embeddedText("r tok-2")}}},
			tools.Result{Stdout: []byte("r [redacted]")}},
		{"JSON-RPC error message", &fakeCaller{err: errors.New("denied for s3cr3t")},
			toolErr("server docs returned an error: denied for [redacted]")},
		{"missing capability name", &fakeCaller{err: mcp.MissingRequiredClientCapabilityError{Capability: "tok-2"}},
			toolErr("server docs needs the MCP capability [redacted], which codemeld does not support yet")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := invokeFake(t, tc.f, r)
			assertResult(t, got, err, tc.want)
		})
	}
}

func TestToolSurface(t *testing.T) {
	def := searchDef()
	def.InputSchema = mcp.ToolInputSchema{
		Type:             "object",
		Properties:       map[string]any{"q": map[string]any{"$ref": "#/$defs/query"}},
		Defs:             map[string]any{"query": map[string]any{"type": "string"}},
		AdditionalFields: map[string]any{"x-unmodeled": "kept"},
	}
	f := &fakeCaller{res: textRes("ok")}
	tool := NewTool("docs", true, "https://mcp.example.com", def, f, nil)

	if got := tool.Name(); got != "mcp__docs__search" {
		t.Fatalf("Name = %q", got)
	}
	if got := tool.SubjectKind(); got != "tool" {
		t.Fatalf("SubjectKind = %q", got)
	}
	if got := tool.Server(); got != "docs" {
		t.Fatalf("Server = %q", got)
	}
	if remote, target := tool.MCPServerTarget(); !remote || target != "https://mcp.example.com" {
		t.Fatalf("MCPServerTarget = (%v, %q)", remote, target)
	}
	if remote, target := NewTool("mdnav", false, "markdown-navigator-mcp", def, f, nil).MCPServerTarget(); remote || target != "markdown-navigator-mcp" {
		t.Fatalf("local MCPServerTarget = (%v, %q)", remote, target)
	}

	meta := tool.Advertise()
	if def.Annotations.ReadOnlyHint == nil || !*def.Annotations.ReadOnlyHint {
		t.Fatal("fixture lost its readOnlyHint")
	}
	if meta.ReadOnly || meta.Noncredential {
		t.Fatalf("Advertise ReadOnly=%v Noncredential=%v, want both false", meta.ReadOnly, meta.Noncredential)
	}
	if meta.Description != "find docs" {
		t.Fatalf("Description = %q", meta.Description)
	}
	wantParams := map[string]any{
		"type":        "object",
		"required":    []any{},
		"properties":  map[string]any{"q": map[string]any{"$ref": "#/$defs/query"}},
		"$defs":       map[string]any{"query": map[string]any{"type": "string"}},
		"x-unmodeled": "kept",
	}
	if !reflect.DeepEqual(meta.Parameters, wantParams) {
		t.Fatalf("Parameters = %#v, want %#v", meta.Parameters, wantParams)
	}

	args := map[string]any{"q": "hello"}
	if _, err := tool.Invoke(context.Background(), args); err != nil {
		t.Fatal(err)
	}
	if len(f.reqs) != 1 || f.reqs[0].Params.Name != "search" || !reflect.DeepEqual(f.reqs[0].Params.Arguments, args) {
		t.Fatalf("requests = %#v", f.reqs)
	}
}

func TestPermissionSubjectUsesServerID(t *testing.T) {
	root, store := t.TempDir(), mgrStorePath(t)
	srv := mgrServe(t, server.NewStreamableHTTPServer(mgrToolServer("search")), nil)
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: "srv", Decision: "approved", Modes: []string{"build"}, URL: srv.url()})
	registry := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, ApprovalStore: store, Registry: registry,
		Cache: mgrCache(t, root, map[string]any{"mcp_servers": []any{map[string]any{"name": "docs", "id": "srv", "url": srv.url()}}})})
	m.Start(context.Background())
	m.Wait()
	defer m.Close()

	admitted, ok := registry.Lookup("mcp__docs__search")
	if !ok {
		t.Fatalf("registry = %v, want mcp__docs__search", mgrToolNames(registry))
	}
	if got := admitted.(*Tool).PermissionSubject(); got != "mcp__srv__search" {
		t.Fatalf("admitted PermissionSubject = %q, want mcp__srv__search", got)
	}
	if got := NewTool("docs", true, "https://mcp.example.com", searchDef(), &fakeCaller{}, nil).PermissionSubject(); got != "mcp__docs__search" {
		t.Fatalf("fake-caller PermissionSubject = %q, want the tool name", got)
	}
}

func TestAdvertiseRedactsNestedSchemaText(t *testing.T) {
	def := searchDef()
	def.InputSchema = mcp.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{"q": map[string]any{
			"type":        "object",
			"description": "pass s3cr3t here",
			"properties": map[string]any{"inner": map[string]any{
				"type":     "string",
				"default":  "s3cr3t",
				"examples": []any{"a s3cr3t b", 7},
			}},
		}},
		Defs: map[string]any{"query": map[string]any{"description": "s3cr3t"}},
	}
	params := NewTool("docs", true, "https://mcp.example.com", def, &fakeCaller{}, NewRedactor("s3cr3t")).Advertise().Parameters
	inner := params["properties"].(map[string]any)["q"].(map[string]any)["properties"].(map[string]any)["inner"].(map[string]any)
	if !reflect.DeepEqual(inner, map[string]any{"type": "string", "default": "[redacted]", "examples": []any{"a [redacted] b", float64(7)}}) {
		t.Fatalf("inner = %#v", inner)
	}
	if got := fmt.Sprint(params); strings.Contains(got, "s3cr3t") || strings.Count(got, "[redacted]") != 4 {
		t.Fatalf("Parameters = %s, want every s3cr3t redacted", got)
	}
}

func TestInvokeThroughInProcessServer(t *testing.T) {
	srv := server.NewMCPServer("fixture", "1.0.0", server.WithToolCapabilities(true))
	srv.AddTool(mcp.NewTool("search"), func(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		switch req.GetArguments()["case"] {
		case "embedded":
			return &mcp.CallToolResult{Content: []mcp.Content{mcp.NewTextContent("a"), embeddedText("res-text")}}, nil
		case "error":
			return &mcp.CallToolResult{Content: []mcp.Content{mcp.NewTextContent("bad")}, IsError: true}, nil
		default:
			return textRes("a", "b"), nil
		}
	})
	c, err := client.NewInProcessClient(srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	var init mcp.InitializeRequest
	init.Params.ProtocolVersion = mcp.LATEST_PROTOCOL_VERSION
	init.Params.ClientInfo = mcp.Implementation{Name: "test", Version: "1"}
	if _, err := c.Initialize(t.Context(), init); err != nil {
		t.Fatal(err)
	}

	tool := NewTool("docs", true, "https://mcp.example.com", mcp.NewTool("search"), c, nil)
	cases := []struct {
		arg  string
		want tools.Result
	}{
		{"text", tools.Result{Stdout: []byte("a\nb")}},
		{"embedded", tools.Result{Stdout: []byte("a\nres-text")}},
		{"error", toolErr("bad")},
	}
	for _, tc := range cases {
		t.Run(tc.arg, func(t *testing.T) {
			got, err := tool.Invoke(t.Context(), map[string]any{"case": tc.arg})
			assertResult(t, got, err, tc.want)
		})
	}
}

func TestInvokeFillsCallReport(t *testing.T) {
	saved := callTimeout
	callTimeout = 50 * time.Millisecond
	t.Cleanup(func() { callTimeout = saved })
	slowThen := func(res *mcp.CallToolResult, err error) *fakeCaller {
		return &fakeCaller{fn: func(context.Context) (*mcp.CallToolResult, error) {
			time.Sleep(5 * time.Millisecond)
			return res, err
		}}
	}
	cases := []struct {
		name    string
		caller  Caller
		outcome string
		minDur  time.Duration
		maxDur  time.Duration
	}{
		{"ok", slowThen(textRes("fine"), nil), "ok", 5 * time.Millisecond, time.Minute},
		{"isError", slowThen(&mcp.CallToolResult{Content: []mcp.Content{mcp.NewTextContent("bad")}, IsError: true}, nil), "tool_error", 5 * time.Millisecond, time.Minute},
		{"input required", slowThen(&mcp.CallToolResult{
			Result:               mcp.Result{ResultType: mcp.ResultTypeInputRequired},
			MultiRoundTripResult: mcp.MultiRoundTripResult{InputRequests: mcp.InputRequests{"q1": {Method: mcp.MethodListRoots, Roots: &mcp.ListRootsParams{}}}},
		}, nil), "tool_error", 5 * time.Millisecond, time.Minute},
		{"timeout", blockingCaller(), "timeout", 50 * time.Millisecond, time.Minute},
		{"failed server", slowThen(nil, &UnavailableError{State: StateFailed}), "unavailable", 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var report CallReport
			ctx := WithCallReport(context.Background(), &report)
			_, err := NewTool("docs", true, "https://mcp.example.com", searchDef(), tc.caller, nil).Invoke(ctx, nil)
			if tc.outcome == "unavailable" {
				var unavailable *UnavailableError
				if !errors.As(err, &unavailable) {
					t.Fatalf("Invoke: %v, want an *UnavailableError", err)
				}
			} else if err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if report.Outcome != tc.outcome || report.Duration < tc.minDur || report.Duration > tc.maxDur {
				t.Fatalf("report = %+v, want outcome %q and duration in [%v, %v]", report, tc.outcome, tc.minDur, tc.maxDur)
			}
		})
	}
}

func TestInvokeReportsServerClosedMidCallAsTransportError(t *testing.T) {
	f, conn := newFlakyServer(t, false)
	f.answerNext("tools/call", func(w http.ResponseWriter, _ *http.Request, _ json.RawMessage) {
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			_ = c.Close()
		}
	})
	var report CallReport
	res, methods, err := f.invoke(t, WithCallReport(context.Background(), &report), conn)
	if err != nil || res.ExitCode != 1 {
		t.Fatalf("Invoke = %+v, %v; want an in-band failure", res, err)
	}
	if !slices.Contains(methods, "tools/call") {
		t.Fatalf("requests = %v, want tools/call sent", methods)
	}
	if report.Outcome != "transport_error" {
		t.Fatalf("report = %+v, want transport_error", report)
	}
}

func TestCallReportExcludesReconnectHandshake(t *testing.T) {
	const hold = 300 * time.Millisecond
	s := server.NewMCPServer("test", "1.0")
	s.AddTool(mcp.NewTool("echo"), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText("ok"), nil
	})
	var current, forgotten atomic.Value
	var holdInit atomic.Bool
	held, release := make(chan struct{}), make(chan struct{})
	hook := func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
		if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
			if forgotten.Load() == sid {
				w.WriteHeader(http.StatusNotFound)
				return true
			}
			current.Store(sid)
		}
		if method == "initialize" && holdInit.CompareAndSwap(true, false) {
			close(held)
			<-release
		}
		return false
	}
	conn := mustDialRemote(t, serveRemote(t, interceptRPC(legacy2025Handler(s, nil), nil, hook)).URL)
	tool := NewTool("docs", true, "https://mcp.example.com", mcp.NewTool("echo"), conn, nil)
	invoke := func(report *CallReport) (tools.Result, error) {
		return tool.Invoke(WithCallReport(context.Background(), report), nil)
	}

	if _, err := invoke(&CallReport{}); err != nil {
		t.Fatal(err)
	}
	forgotten.Store(current.Load())
	if res, err := invoke(&CallReport{}); err != nil || res.ExitCode != 1 {
		t.Fatalf("expired call = %+v, %v; want a tool error", res, err)
	}

	holdInit.Store(true)
	reports := make([]CallReport, 2)
	results := make([]tools.Result, 2)
	var wg sync.WaitGroup
	wg.Go(func() { results[0], _ = invoke(&reports[0]) })
	<-held
	wg.Go(func() { results[1], _ = invoke(&reports[1]) })
	time.Sleep(hold)
	close(release)
	wg.Wait()
	for i, r := range reports {
		if r.Outcome != "ok" || string(results[i].Stdout) != "ok" || r.Duration <= 0 || r.Duration >= hold {
			t.Fatalf("caller %d: report %+v, result %+v; want ok with a duration under %v", i, r, results[i], hold)
		}
	}
}

func inputRequired(params mcp.ElicitationParams) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Result:               mcp.Result{ResultType: mcp.ResultTypeInputRequired},
		MultiRoundTripResult: mcp.MultiRoundTripResult{InputRequests: mcp.InputRequests{"e1": mcp.NewElicitationInputRequest(params)}, RequestState: "s1"},
	}
}

func TestInvokeStopsAfterTenInputRounds(t *testing.T) {
	f := &fakeCaller{res: inputRequired(elicitNameForm())}
	got, err := invokeFake(t, f, nil)
	if err != nil || got.ExitCode != 1 || !strings.HasSuffix(string(got.Stderr), "\nserver docs kept asking for input; stopped after 10 rounds\n") {
		t.Fatalf("Invoke = exit %d, stderr %q, %v", got.ExitCode, got.Stderr, err)
	}
	if len(f.reqs) != 11 {
		t.Fatalf("sent %d requests, want 11", len(f.reqs))
	}
}

func TestElicitationUnsupportedRequestsAreDeclined(t *testing.T) {
	const (
		cannotShow = "codemeld: server docs asked for input with a form codemeld cannot show; declined\n"
		link       = "codemeld: server docs asked you to open a link codemeld cannot show; declined\n"
	)
	form := func(prop map[string]any) mcp.ElicitationParams {
		return mcp.ElicitationParams{Message: "m", RequestedSchema: map[string]any{"type": "object", "properties": map[string]any{"p": prop}}}
	}
	tests := []struct {
		name   string
		params mcp.ElicitationParams
		mode   string
		note   string
	}{
		{"link without a site", mcp.ElicitationParams{Mode: "url", Message: "m", ElicitationID: "id", URL: "mailto:a@example.com"}, "url", link},
		{"link without a URL", mcp.ElicitationParams{Mode: "url", Message: "m", ElicitationID: "id"}, "url", link},
		{"nested object property", form(map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}}}), "form", cannotShow},
		{"array property", form(map[string]any{"type": "array", "items": map[string]any{"type": "string"}}), "form", cannotShow},
		{"array without items", form(map[string]any{"type": "array"}), "form", cannotShow},
		{"array of numbers", form(map[string]any{"type": "array", "items": map[string]any{"type": "number", "enum": []any{1, 2}}}), "form", cannotShow},
		{"array with a non-string enum", form(map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []any{1}}}), "form", cannotShow},
		{"array with a non-string const", form(map[string]any{"type": "array", "items": map[string]any{"anyOf": []any{map[string]any{"const": 1}}}}), "form", cannotShow},
		{"array of objects", form(map[string]any{"type": "array", "items": map[string]any{"type": "object"}}), "form", cannotShow},
		{"unknown format", form(map[string]any{"type": "string", "format": "ipv4"}), "form", cannotShow},
		{"unknown format on enum", form(map[string]any{"type": "string", "enum": []any{"10.0.0.1"}, "format": "ipv4"}), "form", cannotShow},
		{"unknown format on oneOf", form(map[string]any{"type": "string", "oneOf": []any{map[string]any{"const": "10.0.0.1", "title": "Home"}}, "format": "ipv4"}), "form", cannotShow},
		{"unknown type", form(map[string]any{"type": "color"}), "form", cannotShow},
		{"missing requestedSchema", mcp.ElicitationParams{Message: "m"}, "form", cannotShow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeCaller{}
			f.fn = func(context.Context) (*mcp.CallToolResult, error) {
				if len(f.reqs) == 1 {
					return inputRequired(tt.params), nil
				}
				return textRes("done"), nil
			}
			var report CallReport
			ctx := WithElicitor(WithCallReport(context.Background(), &report), func(context.Context, ElicitRequest) (ElicitAnswer, error) {
				t.Error("elicitor called for an unsupported request")
				return ElicitAnswer{Action: "accept"}, nil
			})
			got, err := NewTool("docs", true, "https://mcp.example.com", searchDef(), f, nil).Invoke(ctx, nil)
			assertResult(t, got, err, tools.Result{Stdout: []byte(tt.note + "done")})
			if len(f.reqs) != 2 {
				t.Fatalf("sent %d requests, want 2", len(f.reqs))
			}
			retry := f.reqs[1].Params
			if answer := retry.InputResponses["e1"].Elicitation; answer == nil || answer.Action != "decline" || answer.Content != nil || retry.RequestState != "s1" {
				t.Fatalf("retry = %+v, want a decline for e1 and request state s1", retry)
			}
			if want := []Elicitation{{Mode: tt.mode, Action: "decline"}}; !reflect.DeepEqual(report.Elicitations, want) {
				t.Fatalf("elicitations = %+v, want %+v", report.Elicitations, want)
			}
		})
	}
}

func TestElicitationAnswers(t *testing.T) {
	const asked = "codemeld: server docs asked "
	expired, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	tests := []struct {
		name   string
		ctx    context.Context
		answer ElicitAnswer
		err    error
		action string
		note   string
	}{
		{"accepted", context.Background(), ElicitAnswer{Action: "accept", Values: map[string]any{"name": "x-typed-value"}}, nil, "accept",
			asked + "the user for input (form); the user accepted\n"},
		{"declined with values", context.Background(), ElicitAnswer{Action: "decline", Values: map[string]any{"name": "x-typed-value"}}, nil, "decline",
			asked + "the user for input (form); the user declined\n"},
		{"cancelled", context.Background(), ElicitAnswer{Action: "cancel"}, nil, "cancel", asked + "the user for input (form); the user cancelled\n"},
		{"dialog busy", context.Background(), ElicitAnswer{}, fmt.Errorf("tui: %w", ErrElicitBusy), "cancel",
			asked + "for input (form); could not be shown: another dialog is open\n"},
		{"other error", context.Background(), ElicitAnswer{}, errors.New("closed"), "cancel", asked + "the user for input (form); the user cancelled\n"},
		{"server time limit", expired, ElicitAnswer{}, context.DeadlineExceeded, "cancel", asked + "for input (form); the server's time limit was reached\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := &CallReport{}
			st := &callState{server: "docs", report: report}
			var seen ElicitRequest
			ctx := WithElicitor(context.WithValue(tt.ctx, callStateKey{}, st), func(_ context.Context, req ElicitRequest) (ElicitAnswer, error) {
				seen = req
				return tt.answer, tt.err
			})
			res := answerElicitation(ctx, elicitNameForm())
			if string(res.Action) != tt.action {
				t.Fatalf("action = %q, want %q", res.Action, tt.action)
			}
			if wantContent := tt.action == "accept"; (res.Content != nil) != wantContent {
				t.Fatalf("content = %v, want present only on accept", res.Content)
			}
			if seen.Server != "docs" || seen.Message != "your name?" || seen.Mode != "form" || seen.URL != "" || len(seen.Fields) != 1 {
				t.Fatalf("elicitor saw %+v", seen)
			}
			if notes := st.finish(); notes != tt.note {
				t.Fatalf("notes = %q, want %q", notes, tt.note)
			}
			if want := []Elicitation{{Mode: "form", Action: tt.action}}; !reflect.DeepEqual(report.Elicitations, want) {
				t.Fatalf("elicitations = %+v, want %+v", report.Elicitations, want)
			}
		})
	}
}

func TestElicitationFields(t *testing.T) {
	f64 := func(v float64) *float64 { return &v }
	i := func(v int) *int { return &v }
	schema := map[string]any{
		"type":     "object",
		"required": []any{"email", "size"},
		"properties": map[string]any{
			"email":  map[string]any{"type": "string", "title": "Email", "description": "work address", "format": "email", "minLength": 3, "maxLength": 80},
			"count":  map[string]any{"type": "integer", "minimum": 1, "maximum": 9, "default": 2},
			"ratio":  map[string]any{"type": "number", "minimum": 0.5},
			"ok":     map[string]any{"type": "boolean", "default": true},
			"size":   map[string]any{"type": "string", "enum": []any{"s", "l"}},
			"color":  map[string]any{"type": "string", "oneOf": []any{map[string]any{"const": "r", "title": "Red"}, map[string]any{"const": "g", "title": "Green"}}},
			"legacy": map[string]any{"type": "string", "enum": []any{"a", "b"}, "enumNames": []any{"Alpha", "Beta"}},
			"day":    map[string]any{"type": "string", "enum": []any{"2026-01-01"}, "format": "date"},
			"inbox":  map[string]any{"type": "string", "oneOf": []any{map[string]any{"const": "a@example.com", "title": "Work"}}, "format": "email"},
			"untitledMultipleSelectEnum": map[string]any{"type": "array", "minItems": 1, "maxItems": 3,
				"items": map[string]any{"type": "string", "enum": []any{"Guitar", "Piano", "Violin", "Drums", "Bass"}}, "default": []any{"Guitar"}},
			"titledMultipleSelectEnum": map[string]any{"type": "array", "minItems": 1, "maxItems": 3,
				"items": map[string]any{"anyOf": []any{
					map[string]any{"const": "fish-1", "title": "Tuna"}, map[string]any{"const": "fish-2", "title": "Salmon"}, map[string]any{"const": "fish-3", "title": "Trout"}}},
				"default": []any{"fish-1"}},
		},
	}
	raw, err := json.Marshal(schema)
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	got, ok := elicitFields(mcp.ElicitationParams{RequestedSchema: decoded})
	if !ok {
		t.Fatal("schema refused")
	}
	want := []ElicitField{
		{Name: "color", Kind: "enum", Options: []ElicitOption{{Value: "r", Title: "Red"}, {Value: "g", Title: "Green"}}},
		{Name: "count", Kind: "integer", Default: float64(2), Min: f64(1), Max: f64(9)},
		{Name: "day", Kind: "enum", Format: "date", Options: []ElicitOption{{Value: "2026-01-01", Title: "2026-01-01"}}},
		{Name: "email", Title: "Email", Description: "work address", Kind: "string", Format: "email", MinLength: i(3), MaxLength: i(80), Required: true},
		{Name: "inbox", Kind: "enum", Format: "email", Options: []ElicitOption{{Value: "a@example.com", Title: "Work"}}},
		{Name: "legacy", Kind: "enum", Options: []ElicitOption{{Value: "a", Title: "Alpha"}, {Value: "b", Title: "Beta"}}},
		{Name: "ok", Kind: "boolean", Default: true},
		{Name: "ratio", Kind: "number", Min: f64(0.5)},
		{Name: "size", Kind: "enum", Options: []ElicitOption{{Value: "s", Title: "s"}, {Value: "l", Title: "l"}}, Required: true},
		{Name: "titledMultipleSelectEnum", Kind: "multiselect", Default: []any{"fish-1"}, MinItems: i(1), MaxItems: i(3),
			Options: []ElicitOption{{Value: "fish-1", Title: "Tuna"}, {Value: "fish-2", Title: "Salmon"}, {Value: "fish-3", Title: "Trout"}}},
		{Name: "untitledMultipleSelectEnum", Kind: "multiselect", Default: []any{"Guitar"}, MinItems: i(1), MaxItems: i(3),
			Options: []ElicitOption{{Value: "Guitar", Title: "Guitar"}, {Value: "Piano", Title: "Piano"}, {Value: "Violin", Title: "Violin"}, {Value: "Drums", Title: "Drums"}, {Value: "Bass", Title: "Bass"}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("fields =\n%+v\nwant\n%+v", got, want)
	}
}

func TestPausableTimerTeardownIsTerminal(t *testing.T) {
	newTimer := func() *pausableTimer {
		p := &pausableTimer{left: time.Hour, started: time.Now()}
		p.timer = time.AfterFunc(time.Hour, func() {})
		return p
	}
	p := newTimer()
	resume := p.pause()
	p.stop()
	resume()
	if p.timer.Stop() {
		t.Fatal("resume after teardown rearmed the timer")
	}

	p = newTimer()
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.pause()()
		}()
	}
	p.stop()
	wg.Wait()
	if p.timer.Stop() {
		t.Fatal("a resume racing teardown rearmed the timer")
	}
}
