package mcphost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/tools"
)

const testMaxMessageBytes = 8192

type rpcHook func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool

type rpcRecorder struct {
	mu      sync.Mutex
	methods []string
	bodies  map[string][]byte
}

func (rec *rpcRecorder) add(method string, body []byte) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.methods = append(rec.methods, method)
	if rec.bodies == nil {
		rec.bodies = map[string][]byte{}
	}
	rec.bodies[method] = body
}

func (rec *rpcRecorder) seen() []string {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return slices.Clone(rec.methods)
}

func (rec *rpcRecorder) body(method string) []byte {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return rec.bodies[method]
}

func interceptRPC(inner http.Handler, rec *rpcRecorder, hook rpcHook) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct {
			Method string          `json:"method"`
			ID     json.RawMessage `json:"id"`
		}
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			_ = json.Unmarshal(body, &msg)
			if rec != nil {
				rec.add(msg.Method, body)
			}
		}
		if hook != nil && hook(w, r, msg.Method, msg.ID) {
			return
		}
		inner.ServeHTTP(w, r)
	})
}

func writeRemoteRPC(w http.ResponseWriter, id json.RawMessage, field string, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, field: value})
}

func writeRemoteRPCError(w http.ResponseWriter, id json.RawMessage, code int, data any) {
	writeRemoteRPC(w, id, "error", map[string]any{"code": code, "message": "refused", "data": data})
}

func newRemoteToolServer(opts ...server.ServerOption) *server.MCPServer {
	s := server.NewMCPServer("test", "1.0", opts...)
	s.AddTool(mcp.NewTool("echo", mcp.WithDescription("echoes")),
		func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return mcp.NewToolResultText("ok"), nil
		})
	return s
}

func modern2026Handler(s *server.MCPServer) http.Handler {
	return server.NewStreamableHTTPServer(s)
}

func legacy2025Handler(s *server.MCPServer, rec *rpcRecorder) http.Handler {
	return interceptRPC(server.NewStreamableHTTPServer(s, server.WithStateful(true)), rec,
		func(w http.ResponseWriter, _ *http.Request, method string, id json.RawMessage) bool {
			if method != "server/discover" {
				return false
			}
			writeRemoteRPCError(w, id, -32601, nil)
			return true
		})
}

func serveRemote(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func dialRemote(t *testing.T, url string) (*Conn, error) {
	t.Helper()
	conn, err := ConnectRemote(context.Background(), RemoteConfig{URL: url, MaxMessageBytes: testMaxMessageBytes})
	if conn != nil {
		t.Cleanup(conn.Close)
	}
	return conn, err
}

func mustDialRemote(t *testing.T, url string) *Conn {
	t.Helper()
	conn, err := dialRemote(t, url)
	if err != nil {
		t.Fatalf("ConnectRemote: %v", err)
	}
	return conn
}

func paddedToolsList(id json.RawMessage, size int) string {
	head := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"tools":[],"pad":"`, id)
	tail := `"}}`
	return head + strings.Repeat("x", size-len(head)-len(tail)) + tail
}

func TestConnectRemoteProtocolFallback(t *testing.T) {
	tests := []struct {
		name        string
		handler     func(rec *rpcRecorder) http.Handler
		wantVersion string
		wantSeen    []string
	}{
		{
			name: "2026 server",
			handler: func(rec *rpcRecorder) http.Handler {
				return interceptRPC(modern2026Handler(newRemoteToolServer()), rec, nil)
			},
			wantVersion: "2026-07-28",
			wantSeen:    []string{"server/discover", "tools/list"},
		},
		{
			name:        "2025-11-25 server",
			handler:     func(rec *rpcRecorder) http.Handler { return legacy2025Handler(newRemoteToolServer(), rec) },
			wantVersion: "2025-11-25",
			wantSeen:    []string{"server/discover", "initialize", "notifications/initialized", "tools/list"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &rpcRecorder{}
			conn := mustDialRemote(t, serveRemote(t, tt.handler(rec)).URL)
			if got := conn.ProtocolVersion(); got != tt.wantVersion {
				t.Fatalf("ProtocolVersion = %q, want %q", got, tt.wantVersion)
			}
			if got := rec.seen(); !slices.Equal(got, tt.wantSeen) {
				t.Fatalf("server saw %v, want %v", got, tt.wantSeen)
			}
			if got := admittedNames(conn.Tools); !slices.Equal(got, []string{"echo"}) {
				t.Fatalf("Tools = %v", got)
			}
		})
	}
}

const unsafeVersion = "https://evil.example/cb?token=s3cr3t\x1b[31m"

func TestConnectRemoteRefusesUnsupportedVersions(t *testing.T) {
	const ours = "; codemeld supports 2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26"
	initializeAnswer := func(version string, deleted *atomic.Bool) rpcHook {
		return func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
			switch {
			case r.Method == http.MethodDelete:
				deleted.Store(true)
			case method == "server/discover":
				writeRemoteRPCError(w, id, -32601, nil)
			case method == "initialize":
				w.Header().Set("Mcp-Session-Id", "session-1")
				writeRemoteRPC(w, id, "result", map[string]any{
					"protocolVersion": version,
					"capabilities":    map[string]any{},
					"serverInfo":      map[string]any{"name": "old", "version": "1"},
				})
			default:
				w.WriteHeader(http.StatusAccepted)
			}
			return true
		}
	}
	tests := []struct {
		name       string
		hook       func(deleted *atomic.Bool) rpcHook
		want       string
		wantDelete bool
	}{
		{
			name: "discover lists only 2024-11-05",
			hook: func(*atomic.Bool) rpcHook {
				return func(w http.ResponseWriter, _ *http.Request, _ string, id json.RawMessage) bool {
					writeRemoteRPCError(w, id, -32022, map[string]any{"supported": []string{"2024-11-05"}, "requested": "2026-07-28"})
					return true
				}
			},
			want: "server supports MCP 2024-11-05" + ours,
		},
		{
			name:       "initialize answers 2024-11-05",
			hook:       func(d *atomic.Bool) rpcHook { return initializeAnswer("2024-11-05", d) },
			want:       "server supports MCP 2024-11-05" + ours,
			wantDelete: true,
		},
		{
			name:       "initialize answers 2099-01-01",
			hook:       func(d *atomic.Bool) rpcHook { return initializeAnswer("2099-01-01", d) },
			want:       "server supports MCP 2099-01-01" + ours,
			wantDelete: true,
		},
		{
			name: "discover lists only an unknown version",
			hook: func(*atomic.Bool) rpcHook {
				return func(w http.ResponseWriter, _ *http.Request, _ string, id json.RawMessage) bool {
					writeRemoteRPC(w, id, "result", map[string]any{"supportedVersions": []string{"2099-01-01"}, "capabilities": map[string]any{}})
					return true
				}
			},
			want: "server supports MCP unknown" + ours,
		},
		{
			name: "initialize connection dropped after discover",
			hook: func(*atomic.Bool) rpcHook {
				return func(w http.ResponseWriter, _ *http.Request, method string, id json.RawMessage) bool {
					if method == "server/discover" {
						writeRemoteRPCError(w, id, -32601, nil)
						return true
					}
					if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
						_ = conn.Close()
					}
					return true
				}
			},
			want: "connection failed",
		},
		{
			name:       "initialize answers no version",
			hook:       func(d *atomic.Bool) rpcHook { return initializeAnswer("", d) },
			want:       "server supports MCP unknown" + ours,
			wantDelete: true,
		},
		{
			name:       "initialize answers an unsafe version",
			hook:       func(d *atomic.Bool) rpcHook { return initializeAnswer(unsafeVersion, d) },
			want:       "server supports MCP unknown" + ours,
			wantDelete: true,
		},
		{
			name: "discover lists unsafe versions",
			hook: func(*atomic.Bool) rpcHook {
				return func(w http.ResponseWriter, _ *http.Request, _ string, id json.RawMessage) bool {
					writeRemoteRPCError(w, id, -32022, map[string]any{"supported": []string{unsafeVersion, "2024-11-05", "\x1b]0;x\x07"}, "requested": "2026-07-28"})
					return true
				}
			},
			want: "server supports MCP 2024-11-05" + ours,
		},
		{
			name: "initialize refuses with an unsafe requested version",
			hook: func(*atomic.Bool) rpcHook {
				return func(w http.ResponseWriter, _ *http.Request, method string, id json.RawMessage) bool {
					if method == "server/discover" {
						writeRemoteRPCError(w, id, -32601, nil)
					} else {
						writeRemoteRPCError(w, id, -32022, map[string]any{"requested": unsafeVersion})
					}
					return true
				}
			},
			want: "server supports MCP unknown" + ours,
		},
		{
			name: "discover retry lists only an unknown version",
			hook: func(*atomic.Bool) rpcHook {
				var discovers atomic.Int32
				return func(w http.ResponseWriter, _ *http.Request, _ string, id json.RawMessage) bool {
					if discovers.Add(1) == 1 {
						writeRemoteRPCError(w, id, -32022, map[string]any{"supported": []string{"2026-07-28"}, "requested": "2026-07-28"})
					} else {
						writeRemoteRPC(w, id, "result", map[string]any{"supportedVersions": []string{"2099-01-01"}, "capabilities": map[string]any{}})
					}
					return true
				}
			},
			want: "server supports MCP unknown" + ours,
		},
		{
			name: "discover retry answers a JSON-RPC error",
			hook: func(*atomic.Bool) rpcHook {
				var discovers atomic.Int32
				return func(w http.ResponseWriter, _ *http.Request, _ string, id json.RawMessage) bool {
					if discovers.Add(1) == 1 {
						writeRemoteRPCError(w, id, -32022, map[string]any{"supported": []string{"2026-07-28"}, "requested": "2026-07-28"})
					} else {
						writeRemoteRPCError(w, id, -32000, nil)
					}
					return true
				}
			},
			want: "connection failed",
		},
		{
			name: "discover retry answers an undecodable result",
			hook: func(*atomic.Bool) rpcHook {
				var discovers atomic.Int32
				return func(w http.ResponseWriter, _ *http.Request, _ string, id json.RawMessage) bool {
					if discovers.Add(1) == 1 {
						writeRemoteRPCError(w, id, -32022, map[string]any{"supported": []string{"2026-07-28"}, "requested": "2026-07-28"})
					} else {
						writeRemoteRPC(w, id, "result", map[string]any{"supportedVersions": "2026-07-28", "capabilities": map[string]any{}})
					}
					return true
				}
			},
			want: "connection failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var deleted atomic.Bool
			srv := serveRemote(t, interceptRPC(nil, nil, tt.hook(&deleted)))
			conn, err := dialRemote(t, srv.URL)
			if conn != nil || err == nil {
				t.Fatalf("ConnectRemote = %v, %v; want failure", conn, err)
			}
			if err.Error() != tt.want {
				t.Fatalf("error = %q, want %q", err.Error(), tt.want)
			}
			if deleted.Load() != tt.wantDelete {
				t.Fatalf("session closed with DELETE = %v, want %v", deleted.Load(), tt.wantDelete)
			}
		})
	}
}

func TestConnectRemoteDeclaresElicitation(t *testing.T) {
	const want = `{"elicitation":{"form":{},"url":{}}}`
	rec := &rpcRecorder{}
	mustDialRemote(t, serveRemote(t, legacy2025Handler(newRemoteToolServer(), rec)).URL)
	var legacy struct {
		Params struct {
			Capabilities json.RawMessage `json:"capabilities"`
		} `json:"params"`
	}
	if err := json.Unmarshal(rec.body("initialize"), &legacy); err != nil {
		t.Fatal(err)
	}
	if string(legacy.Params.Capabilities) != want {
		t.Fatalf("initialize capabilities = %s, want %s", legacy.Params.Capabilities, want)
	}

	rec = &rpcRecorder{}
	conn := mustDialRemote(t, serveRemote(t, interceptRPC(modern2026Handler(newRemoteToolServer()), rec, nil)).URL)
	if res, err := NewTool("docs", true, "https://mcp.example.com", mcp.NewTool("echo"), conn, nil).Invoke(context.Background(), nil); err != nil || res.ExitCode != 0 {
		t.Fatalf("Invoke = %+v, %v", res, err)
	}
	var modern struct {
		Params struct {
			Meta map[string]json.RawMessage `json:"_meta"`
		} `json:"params"`
	}
	if err := json.Unmarshal(rec.body("tools/call"), &modern); err != nil {
		t.Fatal(err)
	}
	if got := string(modern.Params.Meta["io.modelcontextprotocol/clientCapabilities"]); got != want {
		t.Fatalf("tools/call _meta capabilities = %s, want %s", got, want)
	}
}

func elicitNameForm() mcp.ElicitationParams {
	return mcp.ElicitationParams{Message: "your name?", RequestedSchema: map[string]any{
		"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}}, "required": []any{"name"},
	}}
}

func newElicitingServer() *server.MCPServer {
	s := server.NewMCPServer("test", "1.0")
	s.AddTool(mcp.NewTool("ask"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if !server.IsModernRequest(ctx) {
			res, err := s.RequestElicitation(ctx, mcp.ElicitationRequest{Params: elicitNameForm()})
			if err != nil {
				return mcp.NewToolResultError("elicitation failed: " + err.Error()), nil
			}
			raw, _ := json.Marshal(res.ElicitationResponse)
			return mcp.NewToolResultText(string(raw)), nil
		}
		if len(req.Params.InputResponses) == 0 {
			return server.NewInputRequestBuilder("st-1").Elicit("e1", elicitNameForm()).ToolResult(), nil
		}
		raw, _ := json.Marshal(req.Params.InputResponses["e1"])
		return mcp.NewToolResultText(req.Params.RequestState + " " + string(raw)), nil
	})
	return s
}

func TestConnElicitationReachesServer(t *testing.T) {
	saved := callTimeout
	callTimeout = 200 * time.Millisecond
	t.Cleanup(func() { callTimeout = saved })
	acceptLate := func(context.Context, ElicitRequest) (ElicitAnswer, error) {
		time.Sleep(400 * time.Millisecond)
		return ElicitAnswer{Action: "accept", Values: map[string]any{"name": "x-typed-value"}}, nil
	}
	const (
		unavailable = "codemeld: server docs asked for input (form); declined: prompts are not available in this run\n"
		accepted    = "codemeld: server docs asked the user for input (form); the user accepted\n"
	)
	tests := []struct {
		name     string
		handler  http.Handler
		version  string
		elicitor func(context.Context, ElicitRequest) (ElicitAnswer, error)
		action   string
		stdout   string
	}{
		{"2026 without a prompt", modern2026Handler(newElicitingServer()), "2026-07-28", nil, "unavailable",
			unavailable + `st-1 {"action":"decline"}`},
		{"2026 accepted after the call timeout", modern2026Handler(newElicitingServer()), "2026-07-28", acceptLate, "accept",
			accepted + `st-1 {"action":"accept","content":{"name":"x-typed-value"}}`},
		{"2025 without a prompt", legacy2025Handler(newElicitingServer(), nil), "2025-11-25", nil, "unavailable",
			unavailable + `{"action":"decline"}`},
		{"2025 accepted after the call timeout", legacy2025Handler(newElicitingServer(), nil), "2025-11-25", acceptLate, "accept",
			accepted + `{"action":"accept","content":{"name":"x-typed-value"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := mustDialRemote(t, serveRemote(t, tt.handler).URL)
			if conn.ProtocolVersion() != tt.version {
				t.Fatalf("ProtocolVersion = %q, want %q", conn.ProtocolVersion(), tt.version)
			}
			var report CallReport
			ctx := WithCallReport(context.Background(), &report)
			if tt.elicitor != nil {
				ctx = WithElicitor(ctx, tt.elicitor)
			}
			got, err := NewTool("docs", true, "https://mcp.example.com", mcp.NewTool("ask"), conn, nil).Invoke(ctx, nil)
			assertResult(t, got, err, tools.Result{Stdout: []byte(tt.stdout)})
			want := []Elicitation{{Mode: "form", Action: tt.action}}
			if report.Outcome != "ok" || !reflect.DeepEqual(report.Elicitations, want) {
				t.Fatalf("report = %+v, want outcome ok and elicitations %+v", report, want)
			}
		})
	}
}

func linkParams() mcp.ElicitationParams {
	return mcp.ElicitationParams{Mode: "url", Message: "Connect your account.", ElicitationID: "el-1", URL: "https://mcp.example.com/connect?s=1"}
}

func newLinkElicitingServer() *server.MCPServer {
	s := server.NewMCPServer("test", "1.0")
	s.AddTool(mcp.NewTool("connect"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if !server.IsModernRequest(ctx) {
			res, err := s.RequestElicitation(ctx, mcp.ElicitationRequest{Params: linkParams()})
			if err != nil {
				return mcp.NewToolResultError("elicitation failed: " + err.Error()), nil
			}
			raw, _ := json.Marshal(res.ElicitationResponse)
			return mcp.NewToolResultText(string(raw)), nil
		}
		if len(req.Params.InputResponses) == 0 {
			return server.NewInputRequestBuilder("st-1").Elicit("e1", linkParams()).ToolResult(), nil
		}
		raw, _ := json.Marshal(req.Params.InputResponses["e1"])
		return mcp.NewToolResultText(req.Params.RequestState + " " + string(raw)), nil
	})
	return s
}

func TestConnLinkElicitationReachesServer(t *testing.T) {
	const (
		unavailable = "codemeld: server docs asked you to open a link; declined: prompts are not available in this run\n"
		accepted    = "codemeld: server docs asked the user for input (link); the user accepted\n"
		cancelled   = "codemeld: server docs asked the user for input (link); the user cancelled\n"
	)
	eras := []struct {
		name, version, state string
		handler              func() http.Handler
	}{
		{"2026", "2026-07-28", "st-1 ", func() http.Handler { return modern2026Handler(newLinkElicitingServer()) }},
		{"2025", "2025-11-25", "", func() http.Handler { return legacy2025Handler(newLinkElicitingServer(), nil) }},
	}
	answers := []struct {
		name   string
		answer *ElicitAnswer
		action string
		note   string
		body   string
	}{
		{"without a prompt", nil, "unavailable", unavailable, `{"action":"decline"}`},
		{"done", &ElicitAnswer{Action: "accept", Values: map[string]any{"name": "x-typed-value"}}, "accept", accepted, `{"action":"accept"}`},
		{"esc", &ElicitAnswer{Action: "cancel"}, "cancel", cancelled, `{"action":"cancel"}`},
	}
	for _, era := range eras {
		for _, a := range answers {
			t.Run(era.name+" "+a.name, func(t *testing.T) {
				conn := mustDialRemote(t, serveRemote(t, era.handler()).URL)
				if conn.ProtocolVersion() != era.version {
					t.Fatalf("ProtocolVersion = %q, want %q", conn.ProtocolVersion(), era.version)
				}
				var report CallReport
				var seen []ElicitRequest
				ctx := WithCallReport(context.Background(), &report)
				if a.answer != nil {
					ctx = WithElicitor(ctx, func(_ context.Context, req ElicitRequest) (ElicitAnswer, error) {
						seen = append(seen, req)
						return *a.answer, nil
					})
				}
				got, err := NewTool("docs", true, "https://mcp.example.com", mcp.NewTool("connect"), conn, nil).Invoke(ctx, nil)
				assertResult(t, got, err, tools.Result{Stdout: []byte(a.note + era.state + a.body)})
				if a.answer != nil {
					want := []ElicitRequest{{Server: "docs", Message: "Connect your account.", Mode: "url", URL: "https://mcp.example.com/connect?s=1"}}
					if !reflect.DeepEqual(seen, want) {
						t.Fatalf("elicitor saw %+v, want %+v", seen, want)
					}
				}
				want := []Elicitation{{Mode: "url", Action: a.action}}
				if report.Outcome != "ok" || !reflect.DeepEqual(report.Elicitations, want) {
					t.Fatalf("report = %+v, want outcome ok and elicitations %+v", report, want)
				}
			})
		}
	}
}

func TestConnLinkRequiredErrorShowsTheLinkWithoutRetrying(t *testing.T) {
	calls := 0
	var mu sync.Mutex
	s := server.NewMCPServer("test", "1.0")
	s.AddTool(mcp.NewTool("connect"), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		return nil, mcp.URLElicitationRequiredError{Elicitations: []mcp.ElicitationParams{linkParams()}}
	})
	conn := mustDialRemote(t, serveRemote(t, legacy2025Handler(s, nil)).URL)
	tool := NewTool("docs", true, "https://mcp.example.com", mcp.NewTool("connect"), conn, nil)
	tests := []struct {
		name   string
		answer *ElicitAnswer
		action string
		stderr string
	}{
		{"done", &ElicitAnswer{Action: "accept"}, "accept",
			"codemeld: server docs asked the user for input (link); the user accepted\n" +
				"server docs needs you to open a link before this tool can run; ask again once you have finished\n"},
		{"without a prompt", nil, "unavailable",
			"server docs needs you to open a link before this tool can run, which is not possible in this run\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mu.Lock()
			calls = 0
			mu.Unlock()
			var report CallReport
			var seen []ElicitRequest
			ctx := WithCallReport(context.Background(), &report)
			if tt.answer != nil {
				ctx = WithElicitor(ctx, func(_ context.Context, req ElicitRequest) (ElicitAnswer, error) {
					seen = append(seen, req)
					return *tt.answer, nil
				})
			}
			got, err := tool.Invoke(ctx, nil)
			assertResult(t, got, err, tools.Result{ExitCode: 1, Stderr: []byte(tt.stderr)})
			if tt.answer != nil {
				want := []ElicitRequest{{Server: "docs", Message: "Connect your account.", Mode: "url", URL: "https://mcp.example.com/connect?s=1"}}
				if !reflect.DeepEqual(seen, want) {
					t.Fatalf("elicitor saw %+v, want %+v", seen, want)
				}
			}
			if want := []Elicitation{{Mode: "url", Action: tt.action}}; report.Outcome != "tool_error" || !reflect.DeepEqual(report.Elicitations, want) {
				t.Fatalf("report = %+v, want outcome tool_error and elicitations %+v", report, want)
			}
			mu.Lock()
			defer mu.Unlock()
			if calls != 1 {
				t.Fatalf("server saw %d calls, want 1", calls)
			}
		})
	}
}

var rawElicitCases = map[string]mcp.ElicitationParams{
	"omitted requestedSchema": {Message: "m"},
	"null requestedSchema":    {Message: "m", RequestedSchema: json.RawMessage("null")},
	"unknown mode":            {Mode: "voice", Message: "m", RequestedSchema: elicitNameForm().RequestedSchema},
	"object schema":           elicitNameForm(),
	"server-everything multi-select": {Message: "m", RequestedSchema: json.RawMessage(`{"type":"object","properties":{` +
		`"untitledMultipleSelectEnum":{"type":"array","minItems":1,"maxItems":3,"items":{"type":"string","enum":["Guitar","Piano","Violin","Drums","Bass"]},"default":["Guitar"]},` +
		`"titledMultipleSelectEnum":{"type":"array","minItems":1,"maxItems":3,"items":{"anyOf":[{"const":"fish-1","title":"Tuna"},{"const":"fish-2","title":"Salmon"},{"const":"fish-3","title":"Trout"}]},"default":["fish-1"]}}}`)},
}

// The session sends params as given; MCPServer.RequestElicitation would refuse the invalid ones before sending.
func requestRawElicitation(ctx context.Context, params mcp.ElicitationParams) *mcp.CallToolResult {
	session, ok := server.ClientSessionFromContext(ctx).(server.SessionWithElicitation)
	if !ok {
		return mcp.NewToolResultError("session cannot elicit")
	}
	res, err := session.RequestElicitation(ctx, mcp.ElicitationRequest{Params: params})
	if err != nil {
		return mcp.NewToolResultError("elicitation failed: " + err.Error())
	}
	raw, _ := json.Marshal(res.ElicitationResponse)
	return mcp.NewToolResultText(string(raw))
}

func assertRawElicitation(t *testing.T, srv, name string, invoke func(context.Context) (tools.Result, error)) {
	t.Helper()
	calls := 0
	var report CallReport
	multi := name == "server-everything multi-select"
	ctx := WithElicitor(WithCallReport(context.Background(), &report), func(_ context.Context, req ElicitRequest) (ElicitAnswer, error) {
		calls++
		if multi {
			if len(req.Fields) != 2 || req.Fields[0].Kind != "multiselect" || req.Fields[1].Kind != "multiselect" {
				t.Errorf("fields = %+v, want two multiselect fields", req.Fields)
			}
			return ElicitAnswer{Action: "accept", Values: map[string]any{
				"untitledMultipleSelectEnum": []string{"Guitar", "Drums"}, "titledMultipleSelectEnum": []string{"fish-2"}}}, nil
		}
		return ElicitAnswer{Action: "accept", Values: map[string]any{"name": "x-typed-value"}}, nil
	})
	got, err := invoke(ctx)
	accepted := "codemeld: server " + srv + " asked the user for input (form); the user accepted\n"
	want, action, wantCalls := "codemeld: server "+srv+" asked for input with a form codemeld cannot show; declined\n"+`{"action":"decline"}`, "decline", 0
	switch {
	case name == "object schema":
		want, action, wantCalls = accepted+`{"action":"accept","content":{"name":"x-typed-value"}}`, "accept", 1
	case multi:
		want, action, wantCalls = accepted+`{"action":"accept","content":{"titledMultipleSelectEnum":["fish-2"],"untitledMultipleSelectEnum":["Guitar","Drums"]}}`, "accept", 1
	}
	if err != nil || got.ExitCode != 0 || string(got.Stdout) != want {
		t.Fatalf("Invoke = exit %d, stdout %q, stderr %q, %v; want stdout %q", got.ExitCode, got.Stdout, got.Stderr, err, want)
	}
	if calls != wantCalls {
		t.Fatalf("elicitor called %d times, want %d", calls, wantCalls)
	}
	if want := []Elicitation{{Mode: "form", Action: action}}; !reflect.DeepEqual(report.Elicitations, want) {
		t.Fatalf("elicitations = %+v, want %+v", report.Elicitations, want)
	}
}

func TestConnLegacyRawElicitation(t *testing.T) {
	s := server.NewMCPServer("test", "1.0")
	s.AddTool(mcp.NewTool("raw", mcp.WithString("case")), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return requestRawElicitation(ctx, rawElicitCases[req.GetString("case", "")]), nil
	})
	conn := mustDialRemote(t, serveRemote(t, legacy2025Handler(s, nil)).URL)
	tool := NewTool("docs", true, "https://mcp.example.com", mcp.NewTool("raw"), conn, nil)
	for name := range rawElicitCases {
		t.Run(name, func(t *testing.T) {
			assertRawElicitation(t, "docs", name, func(ctx context.Context) (tools.Result, error) {
				return tool.Invoke(ctx, map[string]any{"case": name})
			})
		})
	}
}

func assertCancelledWhenCallEnds(t *testing.T, srv string, opened func(), invoke func(context.Context) (tools.Result, error)) {
	t.Helper()
	var report CallReport
	ctx := WithElicitor(WithCallReport(context.Background(), &report), func(ctx context.Context, _ ElicitRequest) (ElicitAnswer, error) {
		opened()
		<-ctx.Done()
		return ElicitAnswer{}, ctx.Err()
	})
	got, err := invoke(ctx)
	want := "codemeld: server " + srv + " asked the user for input (form); the user cancelled\ndone"
	if err != nil || got.ExitCode != 0 || string(got.Stdout) != want {
		t.Fatalf("Invoke = exit %d, stdout %q, stderr %q, %v; want stdout %q", got.ExitCode, got.Stdout, got.Stderr, err, want)
	}
	if want := []Elicitation{{Mode: "form", Action: "cancel"}}; report.Outcome != "ok" || !reflect.DeepEqual(report.Elicitations, want) {
		t.Fatalf("report = %+v, want outcome ok and elicitations %+v", report, want)
	}
}

func TestConnLegacyElicitationOpenWhenCallEnds(t *testing.T) {
	opened := make(chan struct{})
	s := server.NewMCPServer("test", "1.0")
	s.AddTool(mcp.NewTool("hold"), func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		go requestRawElicitation(ctx, elicitNameForm())
		<-opened
		return mcp.NewToolResultText("done"), nil
	})
	conn := mustDialRemote(t, serveRemote(t, legacy2025Handler(s, nil)).URL)
	assertCancelledWhenCallEnds(t, "docs", func() { close(opened) }, func(ctx context.Context) (tools.Result, error) {
		return NewTool("docs", true, "https://mcp.example.com", mcp.NewTool("hold"), conn, nil).Invoke(ctx, nil)
	})
}

func TestConnectRemoteFollowsToolPages(t *testing.T) {
	s := newRemoteToolServer(server.WithPaginationLimit(2))
	for _, name := range []string{"p1", "p2", "p3", "p4"} {
		s.AddTool(mcp.NewTool(name), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return mcp.NewToolResultText("ok"), nil
		})
	}
	rec := &rpcRecorder{}
	conn := mustDialRemote(t, serveRemote(t, interceptRPC(modern2026Handler(s), rec, nil)).URL)
	got := admittedNames(conn.Tools)
	slices.Sort(got)
	if !slices.Equal(got, []string{"echo", "p1", "p2", "p3", "p4"}) {
		t.Fatalf("Tools = %v", got)
	}
	pages := 0
	for _, m := range rec.seen() {
		if m == "tools/list" {
			pages++
		}
	}
	if pages != 3 {
		t.Fatalf("tools/list requests = %d, want 3", pages)
	}
}

func TestConnectRemoteTimesOut(t *testing.T) {
	previous := handshakeTimeout
	handshakeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = previous })

	srv := serveRemote(t, interceptRPC(modern2026Handler(newRemoteToolServer()), nil,
		func(_ http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
			if method != "tools/list" {
				return false
			}
			<-r.Context().Done()
			return true
		}))
	start := time.Now()
	_, err := dialRemote(t, srv.URL)
	if err == nil || err.Error() != "timed out after 15 seconds" {
		t.Fatalf("error = %v, want timed out after 15 seconds", err)
	}
	if elapsed := time.Since(start); elapsed > 16*time.Second {
		t.Fatalf("returned after %v", elapsed)
	}
}

func TestConnectRemoteFailedHandshakeCleanup(t *testing.T) {
	previous := handshakeTimeout
	handshakeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = previous })

	type handler = func(http.ResponseWriter, *http.Request, json.RawMessage)
	block := func(_ http.ResponseWriter, r *http.Request, _ json.RawMessage) { <-r.Context().Done() }
	status := func(code int) handler {
		return func(w http.ResponseWriter, _ *http.Request, _ json.RawMessage) { w.WriteHeader(code) }
	}
	unknownMethod := func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) { writeRemoteRPCError(w, id, -32601, nil) }
	rpcError := func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) { writeRemoteRPCError(w, id, -32000, nil) }
	tests := []struct {
		name      string
		discover  handler
		toolsList handler
		del       handler
		want      string
	}{
		{"tools/list and DELETE hang", unknownMethod, block, block, "timed out after 15 seconds"},
		{"DELETE answers another status", unknownMethod, status(http.StatusInternalServerError), status(http.StatusNotFound), "HTTP 500"},
		{"DELETE hangs past the deadline", unknownMethod, status(http.StatusInternalServerError), block, "HTTP 500"},
		{"recovered discovery status", status(http.StatusNotFound), rpcError, status(http.StatusNotFound), "connection failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var live atomic.Int32
			hook := func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
				live.Add(1)
				defer live.Add(-1)
				switch {
				case r.Method == http.MethodDelete:
					tt.del(w, r, id)
				case method == "server/discover":
					tt.discover(w, r, id)
				case method == "initialize":
					w.Header().Set("Mcp-Session-Id", "session-1")
					writeRemoteRPC(w, id, "result", map[string]any{
						"protocolVersion": "2025-11-25",
						"capabilities":    map[string]any{"tools": map[string]any{}},
						"serverInfo":      map[string]any{"name": "old", "version": "1"},
					})
				case method == "tools/list":
					tt.toolsList(w, r, id)
				default:
					w.WriteHeader(http.StatusAccepted)
				}
				return true
			}
			srv := serveRemote(t, interceptRPC(nil, nil, hook))
			start := time.Now()
			_, err := dialRemote(t, srv.URL)
			if elapsed := time.Since(start); elapsed > handshakeTimeout+time.Second {
				t.Fatalf("returned after %v, want within the handshake deadline", elapsed)
			}
			if err == nil || err.Error() != tt.want {
				t.Fatalf("error = %v, want %s", err, tt.want)
			}
			for deadline := time.Now().Add(time.Second); live.Load() != 0; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("%d requests still live after ConnectRemote returned", live.Load())
				}
			}
		})
	}
}

func TestConnectRemoteNamesFailedNotificationStatus(t *testing.T) {
	var listed, deleted atomic.Bool
	hook := func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
		switch {
		case r.Method == http.MethodDelete:
			deleted.Store(r.Header.Get("Mcp-Session-Id") == "session-1")
			w.WriteHeader(http.StatusNotFound)
		case method == "server/discover":
			writeRemoteRPCError(w, id, -32601, nil)
		case method == "initialize":
			w.Header().Set("Mcp-Session-Id", "session-1")
			writeRemoteRPC(w, id, "result", map[string]any{
				"protocolVersion": "2025-11-25",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "old", "version": "1"},
			})
		case method == "notifications/initialized":
			w.WriteHeader(http.StatusInternalServerError)
		case method == "tools/list":
			listed.Store(true)
			writeRemoteRPC(w, id, "result", map[string]any{"tools": []any{}})
		default:
			w.WriteHeader(http.StatusAccepted)
		}
		return true
	}
	srv := serveRemote(t, interceptRPC(nil, nil, hook))
	_, err := dialRemote(t, srv.URL)
	if err == nil || err.Error() != "HTTP 500" {
		t.Fatalf("error = %v, want HTTP 500", err)
	}
	if listed.Load() {
		t.Fatal("tools/list sent after notifications/initialized failed")
	}
	if !deleted.Load() {
		t.Fatal("session not closed with DELETE")
	}
}

func TestConnectRemoteNamesFailedResumeStatus(t *testing.T) {
	var resumed, deleted atomic.Bool
	hook := func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
		switch {
		case r.Method == http.MethodDelete:
			deleted.Store(r.Header.Get("Mcp-Session-Id") == "session-1")
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet:
			resumed.Store(r.Header.Get("Last-Event-ID") == "cursor-1")
			w.WriteHeader(http.StatusInternalServerError)
		case method == "server/discover":
			writeRemoteRPCError(w, id, -32601, nil)
		case method == "initialize":
			w.Header().Set("Mcp-Session-Id", "session-1")
			writeRemoteRPC(w, id, "result", map[string]any{
				"protocolVersion": "2025-11-25",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "old", "version": "1"},
			})
		case method == "tools/list":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "id: cursor-1\nretry: 10\n\n")
		default:
			w.WriteHeader(http.StatusAccepted)
		}
		return true
	}
	srv := serveRemote(t, interceptRPC(nil, nil, hook))
	_, err := dialRemote(t, srv.URL)
	if !resumed.Load() {
		t.Fatal("tools/list stream never resumed with Last-Event-ID")
	}
	if err == nil || err.Error() != "HTTP 500" {
		t.Fatalf("error = %v, want HTTP 500", err)
	}
	if !deleted.Load() {
		t.Fatal("session not closed with DELETE")
	}
}

func TestConnectRemoteIgnoresServerRequestReplyStatus(t *testing.T) {
	replied := make(chan struct{})
	var once sync.Once
	hook := func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
		switch {
		case r.Method == http.MethodPost && method == "" && len(id) > 0:
			once.Do(func() { close(replied) })
			w.WriteHeader(http.StatusInternalServerError)
		case method == "tools/list":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, `event: message`+"\n"+`data: {"jsonrpc":"2.0","id":"srv-1","method":"sampling/createMessage","params":{"messages":[],"maxTokens":1}}`+"\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-replied:
			case <-r.Context().Done():
				return true
			}
			_, _ = fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32000,\"message\":\"refused\"}}\n\n", id)
		default:
			return false
		}
		return true
	}
	srv := serveRemote(t, interceptRPC(legacy2025Handler(newRemoteToolServer(), nil), nil, hook))
	_, err := dialRemote(t, srv.URL)
	select {
	case <-replied:
	default:
		t.Fatal("client never replied to the server request")
	}
	if err == nil || err.Error() != "connection failed" {
		t.Fatalf("error = %v, want connection failed", err)
	}
}

func TestConnectRemoteDropsInstructions(t *testing.T) {
	const marker = "INSTR-MARKER"
	handlers := map[string]http.Handler{
		"2026": modern2026Handler(newRemoteToolServer(server.WithInstructions(marker))),
		"2025": legacy2025Handler(newRemoteToolServer(server.WithInstructions(marker)), nil),
	}
	for name, h := range handlers {
		t.Run(name, func(t *testing.T) {
			conn := mustDialRemote(t, serveRemote(t, h).URL)
			admitted := Admit("srv", conn.Tools, NewBudget(), noRedact)
			for _, s := range []string{fmt.Sprintf("%#v", conn.Tools), conn.ProtocolVersion(), fmt.Sprintf("%#v", conn), fmt.Sprintf("%#v", admitted)} {
				if strings.Contains(s, marker) {
					t.Fatalf("instructions leaked: %s", s)
				}
			}
		})
	}
}

func TestConnectRemoteToolOrderIgnoresServerOrder(t *testing.T) {
	orders := [][]string{{"a", "B", "c"}, {"c", "a", "B"}}
	var calls atomic.Int32
	srv := serveRemote(t, interceptRPC(modern2026Handler(newRemoteToolServer()), nil,
		func(w http.ResponseWriter, _ *http.Request, method string, id json.RawMessage) bool {
			if method != "tools/list" {
				return false
			}
			var tools []map[string]any
			for _, n := range orders[calls.Add(1)-1] {
				tools = append(tools, map[string]any{"name": n, "inputSchema": map[string]any{"type": "object"}})
			}
			writeRemoteRPC(w, id, "result", map[string]any{"tools": tools})
			return true
		}))
	first := Admit("srv", mustDialRemote(t, srv.URL).Tools, NewBudget(), noRedact)
	second := Admit("srv", mustDialRemote(t, srv.URL).Tools, NewBudget(), noRedact)
	if !reflect.DeepEqual(first.Tools, second.Tools) {
		t.Fatalf("admitted tools differ: %v vs %v", admittedNames(first.Tools), admittedNames(second.Tools))
	}
	if got := admittedNames(first.Tools); !slices.Equal(got, []string{"B", "a", "c"}) {
		t.Fatalf("admitted order %v, want [B a c]", got)
	}
}

func TestConnectRemoteSignInRequired(t *testing.T) {
	var srvURL string
	var wellKnown atomic.Int32
	srv := serveRemote(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/") {
			wellKnown.Add(1)
		}
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+srvURL+`/.well-known/oauth-protected-resource"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	srvURL = srv.URL
	_, err := dialRemote(t, srv.URL)
	if !errors.Is(err, ErrSignInRequired) || err.Error() != "sign-in required" {
		t.Fatalf("error = %v, want sign-in required", err)
	}
	var authErr *transport.AuthorizationRequiredError
	if !errors.As(err, &authErr) || authErr.ResourceMetadataURL != srvURL+"/.well-known/oauth-protected-resource" {
		t.Fatalf("error does not carry the resource metadata URL: %#v", authErr)
	}
	if wellKnown.Load() != 0 {
		t.Fatalf("client sent %d requests to /.well-known/", wellKnown.Load())
	}
}

func TestConnectRemoteRefusesOversizedResponses(t *testing.T) {
	tests := []struct {
		name  string
		write func(w http.ResponseWriter, id json.RawMessage)
	}{
		{name: "json body", write: func(w http.ResponseWriter, id json.RawMessage) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, paddedToolsList(id, testMaxMessageBytes+1))
		}},
		{name: "event stream", write: func(w http.ResponseWriter, id json.RawMessage) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: message\ndata: "+paddedToolsList(id, testMaxMessageBytes+1)+"\n\n")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := serveRemote(t, interceptRPC(modern2026Handler(newRemoteToolServer()), nil,
				func(w http.ResponseWriter, _ *http.Request, method string, id json.RawMessage) bool {
					if method != "tools/list" {
						return false
					}
					tt.write(w, id)
					return true
				}))
			_, err := dialRemote(t, srv.URL)
			if err == nil || err.Error() != "response too large" {
				t.Fatalf("error = %v, want response too large", err)
			}
		})
	}
}

func TestConnectRemoteBoundsWholeJSONBody(t *testing.T) {
	tests := []struct {
		name    string
		size    int
		wantErr string
	}{
		{name: "at bound", size: testMaxMessageBytes},
		{name: "over bound", size: testMaxMessageBytes + 1, wantErr: "response too large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := serveRemote(t, interceptRPC(modern2026Handler(newRemoteToolServer()), nil,
				func(w http.ResponseWriter, _ *http.Request, method string, id json.RawMessage) bool {
					if method != "tools/list" {
						return false
					}
					result := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"tools":[]}}`, id)
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, result+strings.Repeat(" ", tt.size-len(result)))
					return true
				}))
			_, err := dialRemote(t, srv.URL)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("error = %v, want success", err)
			}
			if tt.wantErr != "" && (err == nil || err.Error() != tt.wantErr) {
				t.Fatalf("error = %v, want %s", err, tt.wantErr)
			}
		})
	}
}

func TestConnectRemoteReadsEventStreamAsItArrives(t *testing.T) {
	done := make(chan struct{})
	srv := serveRemote(t, interceptRPC(modern2026Handler(newRemoteToolServer()), nil,
		func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
			if method != "tools/list" {
				return false
			}
			w.Header().Set("Content-Type", "text/event-stream")
			result := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"streamed","inputSchema":{"type":"object"}}]}}`, id)
			_, _ = io.WriteString(w, "event: message\ndata: "+result+"\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-done:
			case <-r.Context().Done():
			}
			return true
		}))
	t.Cleanup(func() { close(done) })
	start := time.Now()
	conn := mustDialRemote(t, srv.URL)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("connected after %v; the stream was buffered", elapsed)
	}
	if got := admittedNames(conn.Tools); !slices.Equal(got, []string{"streamed"}) {
		t.Fatalf("Tools = %v", got)
	}
}

func TestConnectRemoteRefusesCrossOriginRedirect(t *testing.T) {
	var other atomic.Int32
	target := serveRemote(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { other.Add(1) }))
	srv := serveRemote(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	_, err := dialRemote(t, srv.URL)
	if err == nil || err.Error() != "redirect to another origin refused" {
		t.Fatalf("error = %v, want redirect to another origin refused", err)
	}
	if other.Load() != 0 {
		t.Fatalf("second server received %d requests", other.Load())
	}
}

func TestConnectRemoteNamesHTTPStatus(t *testing.T) {
	srv := serveRemote(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(bytes.Repeat([]byte("e"), 1<<20))
	}))
	_, err := dialRemote(t, srv.URL)
	if err == nil || err.Error() != "HTTP 500" {
		t.Fatalf("error = %v, want HTTP 500", err)
	}
}

type remoteRoundTripFunc func(*http.Request) (*http.Response, error)

func (f remoteRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStatusTransportLimitsOnlyErrorBodies(t *testing.T) {
	const challenge = `Bearer resource_metadata="https://example.test/.well-known/oauth-protected-resource"`
	big := strings.Repeat("b", 1<<20)
	tests := []struct {
		name       string
		status     int
		max        int64
		wantBytes  int
		wantStatus int
	}{
		{name: "500", status: 500, max: 1 << 30, wantBytes: 65536, wantStatus: 500},
		{name: "500 under a smaller configured bound", status: 500, max: 3000, wantBytes: 3000, wantStatus: 500},
		{name: "401", status: 401, max: 1 << 30, wantBytes: 65536},
		{name: "401 under a smaller configured bound", status: 401, max: 3000, wantBytes: 3000},
		{name: "200 event stream", status: 200, max: 3000, wantBytes: 1 << 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt := streamTransport{&statusTransport{max: tt.max, base: remoteRoundTripFunc(func(*http.Request) (*http.Response, error) {
				h := http.Header{}
				h.Set("WWW-Authenticate", challenge)
				if tt.status == 200 {
					h.Set("Content-Type", "text/event-stream")
				}
				return &http.Response{StatusCode: tt.status, Header: h, Body: io.NopCloser(strings.NewReader(big))}, nil
			})}}
			s := &callStatus{}
			req := httptest.NewRequest(http.MethodPost, "https://example.test/mcp", nil)
			resp, err := rt.RoundTrip(req.WithContext(context.WithValue(req.Context(), callStatusKey{}, s)))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if len(body) != tt.wantBytes {
				t.Fatalf("read %d body bytes, want %d", len(body), tt.wantBytes)
			}
			if resp.StatusCode != tt.status || resp.Header.Get("WWW-Authenticate") != challenge {
				t.Fatalf("response changed: status %d, WWW-Authenticate %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
			}
			if got := s.get(); got != tt.wantStatus {
				t.Fatalf("recorded status %d, want %d", got, tt.wantStatus)
			}
		})
	}
}

func TestConnectRemoteWritesNothingToDefaultLogger(t *testing.T) {
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	srv := httptest.NewServer(legacy2025Handler(newRemoteToolServer(), nil))
	conn, err := ConnectRemote(context.Background(), RemoteConfig{URL: srv.URL, MaxMessageBytes: testMaxMessageBytes})
	if err != nil {
		t.Fatal(err)
	}
	srv.Close()
	conn.Close()

	oversized := serveRemote(t, interceptRPC(modern2026Handler(newRemoteToolServer()), nil,
		func(w http.ResponseWriter, _ *http.Request, method string, id json.RawMessage) bool {
			if method != "tools/list" {
				return false
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: message\ndata: "+paddedToolsList(id, testMaxMessageBytes+1)+"\n\n")
			return true
		}))
	if _, err := dialRemote(t, oversized.URL); err == nil {
		t.Fatal("oversized connect succeeded")
	}

	if buf.Len() != 0 {
		t.Fatalf("default logger received: %s", buf.String())
	}
}

func TestConnectRemoteRefusesUnboundedMessages(t *testing.T) {
	if _, err := ConnectRemote(context.Background(), RemoteConfig{URL: "http://127.0.0.1:1", MaxMessageBytes: 0}); err == nil {
		t.Fatal("MaxMessageBytes 0 accepted")
	}
}

type answer func(w http.ResponseWriter, r *http.Request, id json.RawMessage)

func withStatus(code int) answer {
	return func(w http.ResponseWriter, _ *http.Request, _ json.RawMessage) { w.WriteHeader(code) }
}

type flakyServer struct {
	rec      rpcRecorder
	toolRuns atomic.Int32

	mu        sync.Mutex
	session   string
	forgotten map[string]bool
	next      map[string][]answer
}

func newFlakyServer(t *testing.T, legacy bool) (*flakyServer, *Conn) {
	t.Helper()
	f := &flakyServer{forgotten: map[string]bool{}, next: map[string][]answer{}}
	s := server.NewMCPServer("test", "1.0")
	s.AddTool(mcp.NewTool("echo"), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		f.toolRuns.Add(1)
		return mcp.NewToolResultText("ok"), nil
	})
	var inner http.Handler = server.NewStreamableHTTPServer(s)
	if legacy {
		inner = legacy2025Handler(s, nil)
	}
	srv := serveRemote(t, interceptRPC(inner, &f.rec, f.hook))
	return f, mustDialRemote(t, srv.URL)
}

func (f *flakyServer) hook(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
	f.mu.Lock()
	if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
		if f.forgotten[sid] {
			f.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return true
		}
		f.session = sid
	}
	var a answer
	if q := f.next[method]; len(q) > 0 {
		a, f.next[method] = q[0], q[1:]
	}
	f.mu.Unlock()
	if a == nil {
		return false
	}
	a(w, r, id)
	return true
}

func (f *flakyServer) forgetSession() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgotten[f.session] = true
}

func (f *flakyServer) answerNext(method string, a answer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next[method] = append(f.next[method], a)
}

func (f *flakyServer) invoke(t *testing.T, ctx context.Context, conn *Conn) (tools.Result, []string, error) {
	t.Helper()
	before := len(f.rec.seen())
	res, err := NewTool("docs", true, "https://mcp.example.com", mcp.NewTool("echo"), conn, nil).Invoke(ctx, nil)
	return res, f.rec.seen()[before:], err
}

func assertState(t *testing.T, conn *Conn, want State, wantReason string) {
	t.Helper()
	if got, reason := conn.State(); got != want || reason != wantReason {
		t.Fatalf("State = (%q, %q), want (%q, %q)", got, reason, want, wantReason)
	}
}

func assertMethods(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("requests for this call = %v, want %v", got, want)
	}
}

var reconnectThenCall = []string{"initialize", "notifications/initialized", "tools/call"}

func TestConnExpiredSessionReconnectsOnceWithoutReplay(t *testing.T) {
	f, conn := newFlakyServer(t, true)
	firstTools := slices.Clone(conn.Tools)
	for round := 1; round <= 2; round++ {
		f.forgetSession()
		runs := f.toolRuns.Load()

		got, methods, err := f.invoke(t, context.Background(), conn)
		assertResult(t, got, err, toolErr("server docs call failed: session expired"))
		assertMethods(t, methods, "tools/call")
		if f.toolRuns.Load() != runs {
			t.Fatalf("round %d: tool ran on the expired call", round)
		}
		assertState(t, conn, StateConnected, "")

		got, methods, err = f.invoke(t, context.Background(), conn)
		assertResult(t, got, err, tools.Result{Stdout: []byte("ok")})
		assertMethods(t, methods, reconnectThenCall...)
		if f.toolRuns.Load() != runs+1 {
			t.Fatalf("round %d: tool ran %d times, want 1", round, f.toolRuns.Load()-runs)
		}
		if !reflect.DeepEqual(conn.Tools, firstTools) {
			t.Fatalf("Tools changed: %v", admittedNames(conn.Tools))
		}
		assertState(t, conn, StateConnected, "")
	}
}

func TestConnSessionTransportErrorReconnectsBeforeNextCall(t *testing.T) {
	f, conn := newFlakyServer(t, true)
	f.answerNext("tools/call", withStatus(http.StatusBadGateway))

	got, methods, err := f.invoke(t, context.Background(), conn)
	assertResult(t, got, err, toolErr("server docs call failed: connection failed"))
	assertMethods(t, methods, "tools/call")
	if f.toolRuns.Load() != 0 {
		t.Fatalf("tool ran %d times", f.toolRuns.Load())
	}

	got, methods, err = f.invoke(t, context.Background(), conn)
	assertResult(t, got, err, tools.Result{Stdout: []byte("ok")})
	assertMethods(t, methods, reconnectThenCall...)
}

func TestConnFailedReconnectMarksServerFailed(t *testing.T) {
	f, conn := newFlakyServer(t, true)
	f.forgetSession()
	got, _, err := f.invoke(t, context.Background(), conn)
	assertResult(t, got, err, toolErr("server docs call failed: session expired"))

	f.answerNext("initialize", withStatus(http.StatusInternalServerError))
	got, methods, err := f.invoke(t, context.Background(), conn)
	assertUnavailable(t, got, err, StateFailed, "server docs unavailable: failed")
	assertMethods(t, methods, "initialize")
	assertState(t, conn, StateFailed, "HTTP 500")

	got, methods, err = f.invoke(t, context.Background(), conn)
	assertUnavailable(t, got, err, StateFailed, "server docs unavailable: failed")
	assertMethods(t, methods)
}

func TestConnClosedNeverReconnects(t *testing.T) {
	f, conn := newFlakyServer(t, true)
	f.forgetSession()
	_, _, _ = f.invoke(t, context.Background(), conn)

	conn.Close()
	_, methods, _ := f.invoke(t, context.Background(), conn)
	assertMethods(t, methods)
}

func TestConnCancelledReconnectKeepsState(t *testing.T) {
	f, conn := newFlakyServer(t, true)
	f.forgetSession()
	got, _, err := f.invoke(t, context.Background(), conn)
	assertResult(t, got, err, toolErr("server docs call failed: session expired"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.answerNext("initialize", func(_ http.ResponseWriter, r *http.Request, _ json.RawMessage) {
		cancel()
		<-r.Context().Done()
	})
	_, methods, err := f.invoke(t, ctx, conn)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Invoke error = %v, want context.Canceled", err)
	}
	assertMethods(t, methods, "initialize")
	assertState(t, conn, StateConnected, "")

	got, methods, err = f.invoke(t, context.Background(), conn)
	assertResult(t, got, err, tools.Result{Stdout: []byte("ok")})
	assertMethods(t, methods, reconnectThenCall...)
}

func TestConnCancelledWaiterLeavesWhileAnotherCallReconnects(t *testing.T) {
	var rec rpcRecorder
	var failNext, holdNext atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	srv := serveRemote(t, interceptRPC(legacy2025Handler(newRemoteToolServer(), nil), &rec,
		func(w http.ResponseWriter, _ *http.Request, method string, _ json.RawMessage) bool {
			switch {
			case method == "tools/call" && failNext.CompareAndSwap(true, false):
				w.WriteHeader(http.StatusBadGateway)
				return true
			case method == "initialize" && holdNext.CompareAndSwap(true, false):
				close(entered)
				<-release
			}
			return false
		}))
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	conn := mustDialRemote(t, srv.URL)
	tool := NewTool("docs", true, "https://mcp.example.com", mcp.NewTool("echo"), conn, nil)
	toolCalls := func() int {
		n := 0
		for _, m := range rec.seen() {
			if m == "tools/call" {
				n++
			}
		}
		return n
	}

	failNext.Store(true)
	got, err := tool.Invoke(context.Background(), nil)
	assertResult(t, got, err, toolErr("server docs call failed: connection failed"))

	holdNext.Store(true)
	type outcome struct {
		res tools.Result
		err error
	}
	first := make(chan outcome, 1)
	go func() {
		res, err := tool.Invoke(context.Background(), nil)
		first <- outcome{res, err}
	}()
	mgrReceive(t, entered, "the first call's reconnect")

	ctx, cancel := context.WithCancel(context.Background())
	second := make(chan error, 1)
	go func() {
		_, err := tool.Invoke(ctx, nil)
		second <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-second:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled call error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled call waited for the other call's reconnect")
	}
	if n := toolCalls(); n != 1 {
		t.Fatalf("tools/call sent %d times before the reconnect finished, want 1", n)
	}

	releaseOnce.Do(func() { close(release) })
	o := <-first
	assertResult(t, o.res, o.err, tools.Result{Stdout: []byte("ok")})
	if n := toolCalls(); n != 2 {
		t.Fatalf("tools/call sent %d times, want 2", n)
	}
	assertState(t, conn, StateConnected, "")
}

type flagCancelledContext struct {
	context.Context
	cancelled atomic.Bool
}

func (c *flagCancelledContext) Err() error {
	if c.cancelled.Load() {
		return context.Canceled
	}
	return nil
}

func TestConnCancelledAfterReconnectHandshakeKeepsOldClient(t *testing.T) {
	var rec rpcRecorder
	var failNext, cancelOnHandshake atomic.Bool
	ctx := &flagCancelledContext{Context: context.Background()}
	var mu sync.Mutex
	var freshSession string
	var deleted []string
	srv := serveRemote(t, interceptRPC(legacy2025Handler(newRemoteToolServer(), nil), &rec,
		func(w http.ResponseWriter, r *http.Request, method string, _ json.RawMessage) bool {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case r.Method == http.MethodDelete:
				deleted = append(deleted, r.Header.Get("Mcp-Session-Id"))
			case method == "tools/call" && failNext.CompareAndSwap(true, false):
				w.WriteHeader(http.StatusBadGateway)
				return true
			case method == "notifications/initialized" && cancelOnHandshake.CompareAndSwap(true, false):
				freshSession = r.Header.Get("Mcp-Session-Id")
				ctx.cancelled.Store(true)
			}
			return false
		}))
	conn := mustDialRemote(t, srv.URL)
	tool := NewTool("docs", true, "https://mcp.example.com", mcp.NewTool("echo"), conn, nil)

	failNext.Store(true)
	got, err := tool.Invoke(context.Background(), nil)
	assertResult(t, got, err, toolErr("server docs call failed: connection failed"))

	cancelOnHandshake.Store(true)
	before := len(rec.seen())
	var req mcp.CallToolRequest
	req.Params.Name = "echo"
	if _, err := conn.CallTool(ctx, req); !errors.Is(err, context.Canceled) {
		t.Fatalf("CallTool error = %v, want context.Canceled", err)
	}
	assertMethods(t, rec.seen()[before:], "initialize", "notifications/initialized")
	mu.Lock()
	if freshSession == "" || !slices.Equal(deleted, []string{freshSession}) {
		t.Fatalf("DELETE sent for %v, want only the fresh session %q", deleted, freshSession)
	}
	mu.Unlock()
	assertState(t, conn, StateConnected, "")

	before = len(rec.seen())
	got, err = tool.Invoke(context.Background(), nil)
	assertResult(t, got, err, tools.Result{Stdout: []byte("ok")})
	assertMethods(t, rec.seen()[before:], reconnectThenCall...)
}

func TestConnReconnectPastCallerDeadlineMarksServerFailed(t *testing.T) {
	f, conn := newFlakyServer(t, true)
	f.forgetSession()
	got, _, err := f.invoke(t, context.Background(), conn)
	assertResult(t, got, err, toolErr("server docs call failed: session expired"))

	f.answerNext("initialize", func(_ http.ResponseWriter, r *http.Request, _ json.RawMessage) {
		<-r.Context().Done()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	before := len(f.rec.seen())
	var req mcp.CallToolRequest
	req.Params.Name = "echo"
	_, err = conn.CallTool(ctx, req)
	var unavailable *UnavailableError
	if !errors.As(err, &unavailable) || unavailable.State != StateFailed {
		t.Fatalf("CallTool error = %v, want unavailable: failed", err)
	}
	assertMethods(t, f.rec.seen()[before:], "initialize")
	assertState(t, conn, StateFailed, "timed out after 15 seconds")

	got, methods, err := f.invoke(t, context.Background(), conn)
	assertUnavailable(t, got, err, StateFailed, "server docs unavailable: failed")
	assertMethods(t, methods)
}

func TestConnStatelessFailsAfterThreeConsecutiveTransportFailures(t *testing.T) {
	const connFailed = "server docs call failed: connection failed\n"
	status500 := withStatus(http.StatusInternalServerError)
	isErrorResult := func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) {
		writeRemoteRPC(w, id, "result", map[string]any{"content": []any{map[string]any{"type": "text", "text": "bad"}}, "isError": true})
	}
	rpcError := func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) {
		writeRemoteRPCError(w, id, -32602, nil)
	}
	type step struct {
		answer  answer
		stdout  string
		stderr  string
		prefix  bool
		cancels bool
	}
	fail := step{answer: status500, stderr: connFailed}
	ok := step{stdout: "ok"}
	tests := []struct {
		name       string
		steps      []step
		wantFailed bool
	}{
		{"three failures", []step{fail, fail, fail}, true},
		{"success resets", []step{fail, fail, ok, fail, fail}, false},
		{"isError result resets", []step{fail, fail, {answer: isErrorResult, stderr: "bad\n"}, fail, fail}, false},
		{"JSON-RPC error resets", []step{fail, fail, {answer: rpcError, stderr: "server docs returned an error: ", prefix: true}, fail, fail}, false},
		{"cancelled call neither counts nor resets", []step{fail, {cancels: true}, fail, fail}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, conn := newFlakyServer(t, false)
			if conn.ProtocolVersion() != "2026-07-28" {
				t.Fatalf("ProtocolVersion = %q", conn.ProtocolVersion())
			}
			for i, s := range tt.steps {
				ctx, cancel := context.WithCancel(context.Background())
				a := s.answer
				if s.cancels {
					a = func(_ http.ResponseWriter, r *http.Request, _ json.RawMessage) {
						cancel()
						<-r.Context().Done()
					}
				}
				f.answerNext("tools/call", a)
				got, methods, err := f.invoke(t, ctx, conn)
				cancel()
				assertMethods(t, methods, "tools/call")
				switch {
				case s.cancels:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("step %d: error = %v, want context.Canceled", i, err)
					}
				case s.prefix:
					if err != nil || got.ExitCode != 1 || !strings.HasPrefix(string(got.Stderr), s.stderr) {
						t.Fatalf("step %d: Invoke = %+v, %v", i, got, err)
					}
				case s.stderr != "":
					assertResult(t, got, err, tools.Result{ExitCode: 1, Stderr: []byte(s.stderr)})
				default:
					assertResult(t, got, err, tools.Result{Stdout: []byte(s.stdout)})
				}
				if i < len(tt.steps)-1 || !tt.wantFailed {
					assertState(t, conn, StateConnected, "")
				}
			}
			if !tt.wantFailed {
				return
			}
			assertState(t, conn, StateFailed, "3 consecutive transport failures")
			got, methods, err := f.invoke(t, context.Background(), conn)
			assertUnavailable(t, got, err, StateFailed, "server docs unavailable: failed")
			assertMethods(t, methods)
		})
	}
}

func serveTLSOAuth(t *testing.T, wellKnown http.HandlerFunc) (*httptest.Server, *authLog) {
	t.Helper()
	log := &authLog{}
	inner := server.NewStreamableHTTPServer(credEchoServer("echo"))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.mu.Lock()
		log.reqs = append(log.reqs, authReq{host: r.Host, path: r.URL.Path, auth: r.Header.Get("Authorization")})
		log.mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/.well-known/") {
			wellKnown(w, r)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	previous := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = previous })
	return srv, log
}

func TestOAuthHTTPSServerRefusesPlainHTTPLoopbackEndpoints(t *testing.T) {
	for _, tc := range []struct {
		name      string
		tokenOnly bool
		expires   string
	}{
		{"authorization server metadata", false, futureExpiry},
		{"token endpoint on refresh", true, pastExpiry},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plain := newFakeAS(t, nil)
			srv, log := serveTLSOAuth(t, func(w http.ResponseWriter, r *http.Request) {
				self := "https://" + r.Host
				issuer := plain.URL
				if tc.tokenOnly {
					issuer = self
				}
				switch {
				case strings.HasPrefix(r.URL.Path, "/.well-known/oauth-protected-resource"):
					writeJSON(w, http.StatusOK, map[string]any{"resource": self + "/mcp", "authorization_servers": []string{issuer}})
				case tc.tokenOnly && r.URL.Path == "/.well-known/oauth-authorization-server":
					writeJSON(w, http.StatusOK, map[string]any{"issuer": self, "authorization_endpoint": self + "/authorize",
						"token_endpoint": plain.URL + "/token", "response_types_supported": []string{"code"}})
				default:
					http.NotFound(w, r)
				}
			})
			issuer := plain.URL
			if tc.tokenOnly {
				issuer = srv.URL
			}
			global := writeGlobal(t, "", oauthEntryYAML(srv.URL+"/mcp", issuer, oldAccess, oldRefresh, tc.expires))

			m, _ := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.URL + "/mcp"})
			if s := mgrStatus(t, m, "work"); s.State != StateSignInRequired {
				t.Fatalf("status = %+v, want sign-in required", s)
			}
			if paths, _ := plain.seen(); len(paths) != 0 {
				t.Fatalf("plain-http loopback listener got %v", paths)
			}
			for _, r := range log.all() {
				if r.auth != "" {
					t.Fatalf("%s got Authorization %q", r.path, r.auth)
				}
			}
			if got := readEntries(t, global); len(got) != 1 || got[0].AccessToken != oldAccess {
				t.Fatalf("stored entries = %+v", got)
			}
		})
	}
}

func TestOAuthBoundsUntypedAuthorizationResponses(t *testing.T) {
	const metadata, token = "/.well-known/oauth-authorization-server", "/token"
	for _, path := range []string{metadata, token} {
		for _, contentType := range []string{"", "text/plain", "text/event-stream"} {
			for _, size := range []int{3000, 3001} {
				t.Run(fmt.Sprintf("%s %q %d", path, contentType, size), func(t *testing.T) {
					var tokens atomic.Int32
					as := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						self := "http://" + r.Host
						var body map[string]any
						switch r.URL.Path {
						case metadata:
							body = map[string]any{"issuer": self, "authorization_endpoint": self + "/authorize",
								"token_endpoint": self + "/token", "response_types_supported": []string{"code"}}
						case token:
							tokens.Add(1)
							body = map[string]any{"access_token": newAccess, "token_type": "Bearer", "refresh_token": newRefresh, "expires_in": 3600}
						default:
							http.NotFound(w, r)
							return
						}
						b, _ := json.Marshal(body)
						w.Header().Set("Content-Type", "application/json")
						if r.URL.Path == path {
							b = append(b, strings.Repeat(" ", size-len(b))...)
							w.Header()["Content-Type"] = nil
							if contentType != "" {
								w.Header().Set("Content-Type", contentType)
							}
						}
						_, _ = w.Write(b)
					}))
					t.Cleanup(as.Close)
					asURL := as.URL
					srv, log := oauthServe(t, credEchoServer("echo"), &asURL, nil)
					expires, want, wantTokens := futureExpiry, oldAccess, int32(0)
					if path == token {
						expires, want, wantTokens = pastExpiry, newAccess, 1
					}
					global := writeGlobal(t, "sessions:\n  max_tool_output_bytes: 1500\n",
						oauthEntryYAML(srv.url(), as.URL, oldAccess, oldRefresh, expires))

					m, _ := oauthStart(t, global, config.MCPServer{Name: "work", ID: "work", URL: srv.url()})
					s := mgrStatus(t, m, "work")
					headers := authHeaders(log)
					if n := tokens.Load(); n != wantTokens {
						t.Fatalf("token requests = %d, want %d", n, wantTokens)
					}
					stored := readEntries(t, global)
					if size == 3000 {
						if s.State != StateConnected || len(headers) == 0 || slices.ContainsFunc(headers, func(h string) bool { return h != "Bearer "+want }) {
							t.Fatalf("status = %+v, MCP server saw %q, want connected with %s", s, headers, want)
						}
						if len(stored) != 1 || stored[0].AccessToken != want {
							t.Fatalf("stored entries = %+v", stored)
						}
						return
					}
					if s.State == StateConnected || slices.ContainsFunc(headers, func(h string) bool { return h != "" }) {
						t.Fatalf("status = %+v, MCP server saw %q, want not connected and no Authorization", s, headers)
					}
					if len(stored) != 1 || stored[0].AccessToken != oldAccess {
						t.Fatalf("stored entries = %+v", stored)
					}
				})
			}
		}
	}
}

func regionalTool(annotated bool) map[string]any {
	region := map[string]any{"type": "string"}
	if annotated {
		region["x-mcp-header"] = "Region"
	}
	return map[string]any{"name": "regional", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"region": region}}}
}

type paramHeaderServer struct {
	mu    sync.Mutex
	calls []http.Header
}

func serveParamHeaders(t *testing.T, legacy bool, pages ...[]map[string]any) (*paramHeaderServer, *Conn) {
	t.Helper()
	p := &paramHeaderServer{}
	s := server.NewMCPServer("test", "1.0")
	inner := modern2026Handler(s)
	if legacy {
		inner = legacy2025Handler(s, nil)
	}
	srv := serveRemote(t, interceptRPC(inner, nil, func(w http.ResponseWriter, r *http.Request, method string, id json.RawMessage) bool {
		switch method {
		case "tools/list":
			var body struct {
				Params struct {
					Cursor string `json:"cursor"`
				} `json:"params"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			page, _ := strconv.Atoi(body.Params.Cursor)
			result := map[string]any{"tools": pages[page]}
			if page+1 < len(pages) {
				result["nextCursor"] = strconv.Itoa(page + 1)
			}
			writeRemoteRPC(w, id, "result", result)
		case "tools/call":
			p.mu.Lock()
			p.calls = append(p.calls, r.Header.Clone())
			p.mu.Unlock()
			writeRemoteRPC(w, id, "result", map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}})
		default:
			return false
		}
		return true
	}))
	return p, mustDialRemote(t, srv.URL)
}

func (p *paramHeaderServer) call(t *testing.T, conn *Conn) http.Header {
	t.Helper()
	p.mu.Lock()
	before := len(p.calls)
	p.mu.Unlock()
	var req mcp.CallToolRequest
	req.Params.Name = "regional"
	req.Params.Arguments = map[string]any{"region": "eu"}
	if _, err := conn.CallTool(context.Background(), req); err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.calls) != before+1 {
		t.Fatalf("tools/call requests = %d, want 1", len(p.calls)-before)
	}
	return p.calls[before]
}

func paramHeaders(h http.Header) map[string]string {
	got := map[string]string{}
	for name, values := range h {
		if strings.HasPrefix(strings.ToLower(name), "mcp-param-") {
			got[name] = strings.Join(values, ",")
		}
	}
	return got
}

func TestConnParamHeadersComeFromKeptDuplicate(t *testing.T) {
	plain, annotated := regionalTool(false), regionalTool(true)
	region := map[string]string{"Mcp-Param-Region": "eu"}
	tests := []struct {
		name  string
		pages [][]map[string]any
		want  map[string]string
	}{
		{name: "same page, kept without annotation", pages: [][]map[string]any{{plain, annotated}}, want: map[string]string{}},
		{name: "same page, kept annotated", pages: [][]map[string]any{{annotated, plain}}, want: region},
		{name: "across pages, kept without annotation", pages: [][]map[string]any{{plain}, {annotated}}, want: map[string]string{}},
		{name: "across pages, kept annotated", pages: [][]map[string]any{{annotated}, {plain}}, want: region},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, conn := serveParamHeaders(t, false, tt.pages...)
			if len(conn.Tools) != 2 {
				t.Fatalf("Tools = %v, want both duplicates", admittedNames(conn.Tools))
			}
			if got := paramHeaders(p.call(t, conn)); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Mcp-Param headers = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestConnParamHeadersSurviveReconnect(t *testing.T) {
	p, conn := serveParamHeaders(t, false, []map[string]any{regionalTool(true)})
	want := map[string]string{"Mcp-Param-Region": "eu"}
	if got := paramHeaders(p.call(t, conn)); !reflect.DeepEqual(got, want) {
		t.Fatalf("before reconnect: Mcp-Param headers = %v, want %v", got, want)
	}
	conn.mu.Lock()
	conn.reconnect = true
	old := conn.client
	conn.mu.Unlock()
	got := paramHeaders(p.call(t, conn))
	conn.mu.Lock()
	redialed := conn.client != old
	conn.mu.Unlock()
	if !redialed {
		t.Fatal("call did not redial")
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("after reconnect: Mcp-Param headers = %v, want %v", got, want)
	}
}

func TestConnParamHeadersOnlyForKeptTools(t *testing.T) {
	p, conn := serveParamHeaders(t, false, []map[string]any{regionalTool(true)})
	conn.Tools = nil
	if got := paramHeaders(p.call(t, conn)); len(got) != 0 {
		t.Fatalf("Mcp-Param headers = %v, want none", got)
	}
}

func TestConnParamHeadersLegacyUnchanged(t *testing.T) {
	p, conn := serveParamHeaders(t, true, []map[string]any{regionalTool(true)})
	h := p.call(t, conn)
	if got := paramHeaders(h); len(got) != 0 || h.Get("Mcp-Method") != "" {
		t.Fatalf("legacy tools/call headers: Mcp-Param %v, Mcp-Method %q; want neither", got, h.Get("Mcp-Method"))
	}
}

func TestStatusTransportKeepsParamHeadersOfOtherRequests(t *testing.T) {
	for _, method := range []string{"", "tools/list"} {
		t.Run("Mcp-Method "+method, func(t *testing.T) {
			var sent http.Header
			rt := streamTransport{&statusTransport{max: 1 << 20, base: remoteRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				sent = r.Header.Clone()
				return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
			})}}
			req := httptest.NewRequest(http.MethodPost, "https://example.test/mcp", nil)
			req = req.WithContext(context.WithValue(req.Context(), paramHeadersKey{}, map[string]string{"Mcp-Param-Region": "eu"}))
			if method != "" {
				req.Header.Set("Mcp-Method", method)
			}
			req.Header.Set("Mcp-Param-Tenant", "acme")
			want := req.Header.Clone()
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if !reflect.DeepEqual(sent, want) {
				t.Fatalf("sent headers %v, want %v", sent, want)
			}
		})
	}
}
