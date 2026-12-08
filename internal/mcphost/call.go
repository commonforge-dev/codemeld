package mcphost

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"

	"codemeld.dev/codemeld/internal/tools"
)

var callTimeout = 120 * time.Second

type Caller interface {
	CallTool(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error)
}

type Tool struct {
	server   string
	remote   bool
	target   string
	def      mcp.Tool
	params   map[string]any
	caller   Caller
	redactor *Redactor
}

func NewTool(server string, remote bool, target string, def mcp.Tool, c Caller, r *Redactor) *Tool {
	var params map[string]any
	if raw, err := json.Marshal(def.InputSchema); err == nil {
		_ = json.Unmarshal(raw, &params)
	}
	return &Tool{server: server, remote: remote, target: target, def: def, params: params, caller: c, redactor: r}
}

func (t *Tool) Name() string { return "mcp__" + t.server + "__" + t.def.Name }

func (t *Tool) SubjectKind() string { return "tool" }

func (t *Tool) Server() string { return t.server }

func (t *Tool) MCPServerTarget() (remote bool, target string) { return t.remote, t.target }

func (t *Tool) Advertise() tools.Metadata {
	params, _ := redactJSON(t.redactor, t.params).(map[string]any)
	return tools.Metadata{Description: t.redactor.Redact(t.def.Description), Parameters: params}
}

func redactJSON(r *Redactor, v any) any {
	switch v := v.(type) {
	case string:
		return r.Redact(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			out[r.Redact(k)] = redactJSON(r, e)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = redactJSON(r, e)
		}
		return out
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return v
		}
		if s := r.Redact(string(raw)); s != string(raw) {
			return s
		}
		return v
	}
}

type CallReport struct {
	Outcome  string
	Duration time.Duration
	sent     time.Time
}

func markSent(ctx context.Context) {
	if r, _ := ctx.Value(callReportKey{}).(*CallReport); r != nil {
		r.sent = time.Now()
	}
}

type callReportKey struct{}

func WithCallReport(ctx context.Context, r *CallReport) context.Context {
	return context.WithValue(ctx, callReportKey{}, r)
}

func (t *Tool) Invoke(ctx context.Context, args map[string]any) (tools.Result, error) {
	report, _ := ctx.Value(callReportKey{}).(*CallReport)
	if report == nil {
		report = &CallReport{}
	}
	callCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var req mcp.CallToolRequest
	req.Params.Name = t.def.Name
	req.Params.Arguments = args
	report.sent = time.Now()
	res, err := t.caller.CallTool(callCtx, req)
	report.Duration = time.Since(report.sent)

	name := t.server
	if err != nil {
		report.Outcome = "transport_error"
		var capErr mcp.MissingRequiredClientCapabilityError
		if errors.As(err, &capErr) {
			report.Outcome = "tool_error"
			return t.fail("server " + name + " needs the MCP capability " + capErr.Capability + ", which codemeld does not support yet")
		}
		if ctx.Err() != nil {
			return tools.Result{}, ctx.Err()
		}
		var unavailable *UnavailableError
		if errors.As(err, &unavailable) {
			report.Outcome, report.Duration = "unavailable", 0
			return t.fail("server " + name + " unavailable: " + string(unavailable.State))
		}
		if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			report.Outcome = "timeout"
		}
		var transportErr *transport.Error
		if errors.As(err, &transportErr) {
			return t.fail("server " + name + " call failed: " + transportReason(err))
		}
		return t.fail("server " + name + " returned an error: " + err.Error())
	}
	report.Outcome = "tool_error"
	if res.NeedsInput() {
		if len(res.InputRequests) > 0 {
			return t.fail("server " + name + " asked for user input during the call, which codemeld does not support yet; nothing was sent back")
		}
		return t.fail("server " + name + " is busy; try again")
	}
	if res.ResultType == "task" {
		return t.fail("server " + name + " started a background task, which codemeld does not support yet")
	}
	text := contentText(res.Content)
	if res.IsError {
		return t.fail(text)
	}
	report.Outcome = "ok"
	return tools.Result{Stdout: []byte(t.redactor.Redact(text))}, nil
}

func (t *Tool) fail(msg string) (tools.Result, error) {
	return tools.Result{ExitCode: 1, Stderr: []byte(t.redactor.Redact(msg) + "\n")}, nil
}

func transportReason(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out after 120 seconds"
	case errors.Is(err, transport.ErrMessageTooLarge):
		return "response too large"
	case errors.Is(err, transport.ErrSessionTerminated):
		return "session expired"
	default:
		return "connection failed"
	}
}

func contentText(items []mcp.Content) string {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		switch c := item.(type) {
		case mcp.TextContent:
			parts = append(parts, c.Text)
		case mcp.EmbeddedResource:
			if r, ok := c.Resource.(mcp.TextResourceContents); ok {
				parts = append(parts, r.Text)
			} else {
				parts = append(parts, "[resource content omitted]")
			}
		case mcp.ImageContent:
			parts = append(parts, "[image content omitted]")
		case mcp.AudioContent:
			parts = append(parts, "[audio content omitted]")
		case mcp.ResourceLink:
			parts = append(parts, "[resource_link content omitted]")
		default:
			parts = append(parts, "["+wireType(item)+" content omitted]")
		}
	}
	return strings.Join(parts, "\n")
}

func wireType(item mcp.Content) string {
	var v struct {
		Type string `json:"type"`
	}
	raw, _ := json.Marshal(item)
	_ = json.Unmarshal(raw, &v)
	return v.Type
}
