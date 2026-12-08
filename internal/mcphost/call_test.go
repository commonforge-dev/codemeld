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
		{"retry later", &mcp.CallToolResult{
			Result:               mcp.Result{ResultType: mcp.ResultTypeInputRequired},
			MultiRoundTripResult: mcp.MultiRoundTripResult{InputRequests: mcp.InputRequests{}, RequestState: "s"},
		}, nil, "server docs is busy; try again"},
		{"background task", &mcp.CallToolResult{Result: mcp.Result{ResultType: "task"}}, nil,
			"server docs started a background task, which codemeld does not support yet"},
		{"missing capability", nil, mcp.MissingRequiredClientCapabilityError{Capability: "elicitation"},
			"server docs needs the MCP capability elicitation, which codemeld does not support yet"},
		{"unavailable", nil, fmt.Errorf("wrapped: %w", &UnavailableError{State: StateSignInRequired}),
			"server docs unavailable: sign-in required"},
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
			if _, err := NewTool("docs", true, "https://mcp.example.com", searchDef(), tc.caller, nil).Invoke(ctx, nil); err != nil {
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
