package events

import "fmt"

const maxMCPReasonBytes = 512

var (
	mcpCallOutcomes = set("ok", "tool_error", "transport_error", "timeout", "unavailable", "mode_refused")
	mcpTransports   = set("remote", "local")
	mcpElicitModes  = set("form", "url")
	mcpElicitActs   = set("accept", "decline", "cancel", "unavailable")
	mcpServerStates = set("connected", "connecting", "failed", "not approved", "declined", "paused", "sign-in required")
)

type MCPToolCall struct {
	Server      string `json:"server"`
	Tool        string `json:"tool"`
	ToolCallID  string `json:"tool_call_id"`
	DurationMs  int64  `json:"duration_ms"`
	Outcome     string `json:"outcome"`
	ResultBytes int64  `json:"result_bytes"`

	Elicitations []MCPElicitation `json:"elicitations,omitempty"`
}

type MCPElicitation struct {
	Mode   string `json:"mode"`
	Action string `json:"action"`
}

func (MCPToolCall) Kind() string { return KindMCPToolCall }
func (p MCPToolCall) validate() error {
	const k = KindMCPToolCall
	if err := required(k, "server", p.Server); err != nil {
		return err
	}
	if err := required(k, "tool", p.Tool); err != nil {
		return err
	}
	if err := required(k, "tool_call_id", p.ToolCallID); err != nil {
		return err
	}
	if err := nonNegative(k, "duration_ms", p.DurationMs); err != nil {
		return err
	}
	if err := nonNegative(k, "result_bytes", p.ResultBytes); err != nil {
		return err
	}
	for _, e := range p.Elicitations {
		if err := enum(k, "elicitations.mode", e.Mode, mcpElicitModes); err != nil {
			return err
		}
		if err := enum(k, "elicitations.action", e.Action, mcpElicitActs); err != nil {
			return err
		}
	}
	return enum(k, "outcome", p.Outcome, mcpCallOutcomes)
}

type MCPServerState struct {
	Server    string `json:"server"`
	Transport string `json:"transport"`
	State     string `json:"state"`
	Reason    string `json:"reason"`
}

func (MCPServerState) Kind() string { return KindMCPServerState }
func (p MCPServerState) validate() error {
	const k = KindMCPServerState
	if err := required(k, "server", p.Server); err != nil {
		return err
	}
	if err := enum(k, "transport", p.Transport, mcpTransports); err != nil {
		return err
	}
	if err := enum(k, "state", p.State, mcpServerStates); err != nil {
		return err
	}
	if p.Reason != "" && p.State != "failed" {
		return fmt.Errorf("%s.reason: must be empty unless state is failed, got state %q", k, p.State)
	}
	if len(p.Reason) > maxMCPReasonBytes {
		return fmt.Errorf("%s.reason: %d bytes exceeds the %d-byte limit", k, len(p.Reason), maxMCPReasonBytes)
	}
	return nil
}
