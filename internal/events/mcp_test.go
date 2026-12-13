package events

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"codemeld.dev/codemeld/internal/sessions"
)

func TestMCPToolCall_RoundTripsThroughAppend(t *testing.T) {
	want := MCPToolCall{Server: "docs", Tool: "search", ToolCallID: "call_1", DurationMs: 42, Outcome: "ok", ResultBytes: 17}
	store := sessions.New(filepath.Join(t.TempDir(), "session.json"), newSession())
	rec, err := Append(store, want)
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	ev := rec.(sessions.Event)
	if ev.Kind != "mcp_tool_call" {
		t.Fatalf("kind = %q, want mcp_tool_call", ev.Kind)
	}
	if err := ValidatePayload(ev.Kind, ev.Payload); err != nil {
		t.Fatalf("ValidatePayload: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(ev.Payload, &fields); err != nil {
		t.Fatal(err)
	}
	wantFields := map[string]any{"server": "docs", "tool": "search", "tool_call_id": "call_1", "duration_ms": 42.0, "outcome": "ok", "result_bytes": 17.0}
	if _, ok := fields["elicitations"]; ok || len(fields) != len(wantFields) {
		t.Fatalf("payload = %s, want exactly %v", ev.Payload, wantFields)
	}
	for k, v := range wantFields {
		if fields[k] != v {
			t.Fatalf("payload %s = %v, want %v", k, fields[k], v)
		}
	}
}

func mcpToolCallJSON(over map[string]any, drop ...string) json.RawMessage {
	fields := map[string]any{"server": "docs", "tool": "search", "tool_call_id": "call_1", "duration_ms": 0, "outcome": "ok", "result_bytes": 0}
	for k, v := range over {
		fields[k] = v
	}
	for _, k := range drop {
		delete(fields, k)
	}
	raw, _ := json.Marshal(fields)
	return raw
}

func TestMCPToolCall_Validation(t *testing.T) {
	for _, outcome := range []string{"ok", "tool_error", "transport_error", "timeout", "unavailable", "mode_refused"} {
		if err := ValidatePayload("mcp_tool_call", mcpToolCallJSON(map[string]any{"outcome": outcome})); err != nil {
			t.Errorf("outcome %q rejected: %v", outcome, err)
		}
	}
	for _, mode := range []string{"form", "url"} {
		for _, action := range []string{"accept", "decline", "cancel", "unavailable"} {
			raw := mcpToolCallJSON(map[string]any{"elicitations": []any{map[string]any{"mode": mode, "action": action}}})
			if err := ValidatePayload("mcp_tool_call", raw); err != nil {
				t.Errorf("elicitation %s/%s rejected: %v", mode, action, err)
			}
		}
	}
	rejected := map[string]json.RawMessage{
		"unknown outcome":     mcpToolCallJSON(map[string]any{"outcome": "cancelled"}),
		"negative duration":   mcpToolCallJSON(map[string]any{"duration_ms": -1}),
		"negative bytes":      mcpToolCallJSON(map[string]any{"result_bytes": -1}),
		"empty server":        mcpToolCallJSON(map[string]any{"server": ""}),
		"empty tool":          mcpToolCallJSON(map[string]any{"tool": ""}),
		"empty tool_call_id":  mcpToolCallJSON(map[string]any{"tool_call_id": ""}),
		"missing duration_ms": mcpToolCallJSON(nil, "duration_ms"),
	}
	rejected["unknown elicitation mode"] = mcpToolCallJSON(map[string]any{"elicitations": []any{
		map[string]any{"mode": "form", "action": "accept"}, map[string]any{"mode": "link", "action": "accept"}}})
	rejected["unknown elicitation action"] = mcpToolCallJSON(map[string]any{"elicitations": []any{map[string]any{"mode": "form", "action": "ignore"}}})
	for name, raw := range rejected {
		if err := ValidatePayload("mcp_tool_call", raw); err == nil {
			t.Errorf("%s accepted: %s", name, raw)
		}
	}
}

func mcpServerStateJSON(state, transport, reason string) json.RawMessage {
	raw, _ := json.Marshal(map[string]any{"server": "docs", "transport": transport, "state": state, "reason": reason})
	return raw
}

func TestMCPServerState_Validation(t *testing.T) {
	for _, state := range []string{"connected", "connecting", "failed", "not approved", "declined", "paused", "sign-in required"} {
		for _, transport := range []string{"remote", "local"} {
			if err := ValidatePayload("mcp_server_state", mcpServerStateJSON(state, transport, "")); err != nil {
				t.Errorf("state %q transport %q rejected: %v", state, transport, err)
			}
		}
	}
	if err := ValidatePayload("mcp_server_state", mcpServerStateJSON("failed", "remote", strings.Repeat("x", 512))); err != nil {
		t.Errorf("512-byte reason rejected: %v", err)
	}
	rejected := map[string]json.RawMessage{
		"unknown state":         mcpServerStateJSON("broken", "remote", ""),
		"unknown transport":     mcpServerStateJSON("connected", "stdio", ""),
		"reason when connected": mcpServerStateJSON("connected", "remote", "boom"),
		"513-byte reason":       mcpServerStateJSON("failed", "remote", strings.Repeat("x", 513)),
	}
	for name, raw := range rejected {
		if err := ValidatePayload("mcp_server_state", raw); err == nil {
			t.Errorf("%s accepted: %s", name, raw)
		}
	}
}
