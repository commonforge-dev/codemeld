package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/mcphost"
	"codemeld.dev/codemeld/internal/mode"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/securitystate"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/tui"
	"codemeld.dev/codemeld/internal/turn"
)

type diskMCPRecords struct {
	kinds []string
	calls []events.MCPToolCall
}

func readDiskMCPRecords(t *testing.T, store *sessions.Store) diskMCPRecords {
	t.Helper()
	if _, _, err := store.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	sess, _, err := sessions.OpenSession(store.Path())
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	if err := sessions.ValidateEventPayloads(sess.Records, events.ValidatePayload); err != nil {
		t.Fatalf("ValidateEventPayloads: %v", err)
	}
	var out diskMCPRecords
	for _, rec := range sess.Records {
		ev, ok := rec.(sessions.Event)
		if !ok {
			continue
		}
		out.kinds = append(out.kinds, ev.Kind)
		if ev.Kind != "mcp_tool_call" {
			continue
		}
		var p events.MCPToolCall
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			t.Fatalf("decode mcp_tool_call: %v", err)
		}
		out.calls = append(out.calls, p)
	}
	return out
}

func onlyMCPCall(t *testing.T, store *sessions.Store) events.MCPToolCall {
	t.Helper()
	got := readDiskMCPRecords(t, store).calls
	if len(got) != 1 {
		t.Fatalf("mcp_tool_call events on disk = %+v, want exactly one", got)
	}
	return got[0]
}

func TestProductionDispatcher_AllowedMCPCallWritesOneOKEvent(t *testing.T) {
	f := newMCPModesFixture(t, mcpTestOptions{text: func(map[string]any) string { return "found 3 pages" }}, "approved", "build")
	call := turn.AssembledToolCall{ID: "call_ok_7", Name: "mcp__docs__search", Arguments: "{}"}
	res, err := f.dispatcher(&recordingAuthorizer{decision: allow()}, "build").Dispatch(context.Background(), call)
	if err != nil || res.Content != "found 3 pages" {
		t.Fatalf("Dispatch = %q, %v; want the server text", res.Content, err)
	}
	got := onlyMCPCall(t, f.session)
	want := events.MCPToolCall{Server: "docs", Tool: "search", ToolCallID: "call_ok_7", DurationMs: got.DurationMs, Outcome: "ok", ResultBytes: int64(len("found 3 pages"))}
	if !reflect.DeepEqual(got, want) || got.DurationMs < 0 {
		t.Fatalf("mcp_tool_call = %+v, want %+v with duration_ms >= 0", got, want)
	}
}

func TestProductionDispatcher_MCPEventRecordsTheCappedResultLength(t *testing.T) {
	const outputCap = 200
	big := strings.Repeat("a", 5000)
	f := newMCPModesFixture(t, mcpTestOptions{text: func(map[string]any) string { return big }}, "approved", "build")
	d := newProductionToolDispatcher(f.registry, &fakeDispatchRunner{}, &recordingAuthorizer{decision: allow()}, f.home, f.root, func() *sessions.Store { return f.session }, outputCap, securitystate.Policy{})
	d.mcp = f.mgr
	d.confinement = &confinement{mode: func() string { return "build" }}
	res, err := d.Dispatch(context.Background(), mcpCall("mcp__docs__search"))
	if err != nil || len(res.Content) >= len(big) {
		t.Fatalf("Dispatch = %d bytes, %v; want the result cut below %d bytes", len(res.Content), err, len(big))
	}
	if got := onlyMCPCall(t, f.session); got.ResultBytes != int64(len(res.Content)) || got.Outcome != "ok" {
		t.Fatalf("mcp_tool_call = %+v, want result_bytes %d (the capped content) and ok", got, len(res.Content))
	}
}

func TestProductionDispatcher_RefusedMCPCallsWriteTheirOutcome(t *testing.T) {
	rows := []struct {
		name    string
		o       mcpTestOptions
		modes   []string
		in      string
		call    string
		after   func(t *testing.T, f *mcpModesFixture)
		server  string
		tool    string
		outcome string
	}{
		{name: "unlisted mode", modes: []string{"build"}, in: "plan", call: "mcp__docs__search", server: "docs", tool: "search", outcome: "mode_refused"},
		{name: "paused server", call: "mcp__docs__search", server: "docs", tool: "search", outcome: "unavailable",
			after: func(t *testing.T, f *mcpModesFixture) { f.approve(t, true, "plan", "build", "auto_edits") }},
		{name: "not offered", call: "mcp__docs__nosuch", server: "docs", tool: "nosuch", outcome: "unavailable"},
		{name: "failed at connect", o: mcpTestOptions{status: http.StatusInternalServerError}, call: "mcp__docs__search", server: "docs", tool: "search", outcome: "unavailable"},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			modes, in := tc.modes, tc.in
			if modes == nil {
				modes = []string{"plan", "build", "auto_edits"}
			}
			if in == "" {
				in = "build"
			}
			f := newMCPModesFixture(t, tc.o, "approved", modes...)
			if tc.after != nil {
				tc.after(t, f)
			}
			call := turn.AssembledToolCall{ID: "call_r1", Name: tc.call, Arguments: "{}"}
			res, err := f.dispatcher(&recordingAuthorizer{decision: allow()}, in).Dispatch(context.Background(), call)
			if err != nil || !strings.HasPrefix(res.Content, "tool "+tc.call+" is not available") {
				t.Fatalf("Dispatch = %q, %v; want a not-available refusal", res.Content, err)
			}
			want := events.MCPToolCall{Server: tc.server, Tool: tc.tool, ToolCallID: "call_r1", DurationMs: 0, Outcome: tc.outcome, ResultBytes: int64(len(res.Content))}
			if got := onlyMCPCall(t, f.session); !reflect.DeepEqual(got, want) {
				t.Fatalf("mcp_tool_call = %+v, want %+v", got, want)
			}
		})
	}
}

func TestProductionDispatcher_MCPCallToAServerThatFailedMidSessionWritesUnavailable(t *testing.T) {
	f := newMCPModesFixture(t, mcpTestOptions{}, "approved", "build")
	d := f.dispatcher(&recordingAuthorizer{decision: allow()}, "build")
	f.docs.failing.Store(true)
	for range 3 {
		if _, err := d.Dispatch(context.Background(), mcpCall("mcp__docs__search")); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
	}
	res, err := d.Dispatch(context.Background(), turn.AssembledToolCall{ID: "call_failed", Name: "mcp__docs__search", Arguments: "{}"})
	if err != nil || !strings.Contains(res.Content, "server docs unavailable: failed") {
		t.Fatalf("Dispatch = %q, %v; want server docs unavailable: failed", res.Content, err)
	}
	calls := readDiskMCPRecords(t, f.session).calls
	if len(calls) != 4 {
		t.Fatalf("mcp_tool_call events = %+v, want one per call", calls)
	}
	want := events.MCPToolCall{Server: "docs", Tool: "search", ToolCallID: "call_failed", DurationMs: 0, Outcome: "unavailable", ResultBytes: int64(len(res.Content))}
	if got := calls[3]; !reflect.DeepEqual(got, want) {
		t.Fatalf("last mcp_tool_call = %+v, want %+v", got, want)
	}
	for _, c := range calls[:3] {
		if c.Outcome != "transport_error" {
			t.Fatalf("calls that reached the failing server = %+v, want transport_error", calls[:3])
		}
	}
}

func TestProductionDispatcher_MCPCallDeniedAtThePromptWritesNoMCPEvent(t *testing.T) {
	f := newMCPModesFixture(t, mcpTestOptions{}, "approved", "build")
	app := tui.New(nil)
	app.SetActiveStore(f.session)
	prompts := 0
	gate := func(tui.PromptRequest) (tui.PromptDecision, error) {
		prompts++
		return tui.PromptDecision{Option: tui.OptionDeny, DenyEnvelope: permissions.BuildDenyEnvelope("no")}, nil
	}
	auth := newProductionAuthorizer(app, f.cache, permissions.NewTurnCache(), newPromptGateBuilder(gate), f.home, f.root, mode.NewActiveState(mode.Build, mode.SourceConfig))
	res, err := f.dispatcher(auth, "build").Dispatch(context.Background(), mcpCall("mcp__docs__search"))
	if err != nil || !res.Denied {
		t.Fatalf("Dispatch = %+v, %v; want a denial", res, err)
	}
	if prompts != 1 || f.toolCalls() != 0 {
		t.Fatalf("prompts = %d, tools/call = %d; want 1 and 0", prompts, f.toolCalls())
	}
	disk := readDiskMCPRecords(t, f.session)
	if len(disk.calls) != 0 {
		t.Fatalf("mcp_tool_call events = %+v, want none for a denied call", disk.calls)
	}
	if !slices.ContainsFunc(disk.kinds, func(k string) bool { return strings.HasPrefix(k, "permission_") }) {
		t.Fatalf("event kinds on disk = %v, want the permission events", disk.kinds)
	}
}

func TestProductionDispatcher_MCPEventAppendFailureLeavesTheResultUnchanged(t *testing.T) {
	f := newMCPModesFixture(t, mcpTestOptions{text: func(map[string]any) string { return "found" }}, "approved", "build")
	d := f.dispatcher(&recordingAuthorizer{decision: allow()}, "build")
	d.active = func() *sessions.Store { return nil }
	res, err := d.Dispatch(context.Background(), mcpCall("mcp__docs__search"))
	if err != nil || res.Content != "found" {
		t.Fatalf("Dispatch = %+v, %v; want the server text and nil error", res, err)
	}
	res, err = d.Dispatch(context.Background(), mcpCall("mcp__docs__nosuch"))
	if err != nil || res.Content != "tool mcp__docs__nosuch is not available" {
		t.Fatalf("refused Dispatch = %+v, %v; want the refusal and nil error", res, err)
	}
}

func TestSessionWithoutMCPEventsLoadsUnchanged(t *testing.T) {
	store := mkStore(t)
	if _, err := events.Append(store, events.TurnLatency{Provider: "openai", ModelID: "gpt-5.5", DurationMs: 12}); err != nil {
		t.Fatal(err)
	}
	disk := readDiskMCPRecords(t, store)
	if !slices.Equal(disk.kinds, []string{"turn_latency"}) || len(disk.calls) != 0 {
		t.Fatalf("loaded kinds = %v, calls = %v; want only turn_latency", disk.kinds, disk.calls)
	}
}

func TestProductionDispatcher_ElicitorReceivesTheRequestUnchanged(t *testing.T) {
	one, nine, three, two, four := 1.0, 9.0, 3, 2, 4
	var got []tui.MCPElicitRequest
	d := &productionToolDispatcher{}
	d.setElicit(func(_ context.Context, req tui.MCPElicitRequest) (tui.MCPElicitAnswer, error) {
		got = append(got, req)
		return tui.MCPElicitAnswer{Action: "accept", Values: map[string]any{"region": "eu"}}, nil
	})
	ans, err := d.askElicitation(context.Background(), mcphost.ElicitRequest{
		Server: "docs", Message: "Sign in to continue", Mode: "url", URL: "https://auth.example.test/consent?id=7",
		Fields: []mcphost.ElicitField{
			{Name: "region", Title: "Region", Description: "where", Kind: "enum", Default: "eu", Required: true,
				Options: []mcphost.ElicitOption{{Value: "eu", Title: "Europe"}, {Value: "us", Title: "US"}}},
			{Name: "count", Kind: "integer", Min: &one, Max: &nine, MinLength: &three, MaxLength: &three},
			{Name: "fish", Kind: "multiselect", Default: []any{"tuna"}, MinItems: &two, MaxItems: &four,
				Options: []mcphost.ElicitOption{{Value: "tuna", Title: "Tuna"}, {Value: "trout"}}},
		},
	})
	want := []tui.MCPElicitRequest{{
		Server: "docs", Message: "Sign in to continue", Mode: "url", URL: "https://auth.example.test/consent?id=7",
		Fields: []tui.MCPElicitField{
			{Name: "region", Title: "Region", Description: "where", Kind: "enum", Default: "eu", Required: true,
				Options: []tui.MCPElicitOption{{Value: "eu", Title: "Europe"}, {Value: "us", Title: "US"}}},
			{Name: "count", Kind: "integer", Min: &one, Max: &nine, MinLength: &three, MaxLength: &three},
			{Name: "fish", Kind: "multiselect", Default: []any{"tuna"}, MinItems: &two, MaxItems: &four,
				Options: []tui.MCPElicitOption{{Value: "tuna", Title: "Tuna"}, {Value: "trout"}}},
		},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("elicitor got %+v, want %+v", got, want)
	}
	if err != nil || !reflect.DeepEqual(ans, mcphost.ElicitAnswer{Action: "accept", Values: map[string]any{"region": "eu"}}) {
		t.Fatalf("answer = %+v, %v; want the dialog's answer", ans, err)
	}
}

func TestProductionDispatcher_BusyDialogMapsToTheMCPBusyError(t *testing.T) {
	d := &productionToolDispatcher{}
	d.setElicit(func(context.Context, tui.MCPElicitRequest) (tui.MCPElicitAnswer, error) {
		return tui.MCPElicitAnswer{}, tui.ErrMCPElicitBusy
	})
	if _, err := d.askElicitation(context.Background(), mcphost.ElicitRequest{Server: "docs", Mode: "form"}); !errors.Is(err, mcphost.ErrElicitBusy) {
		t.Fatalf("err = %v, want mcphost.ErrElicitBusy", err)
	}
}

func TestProductionDispatcher_MCPElicitationWithoutAPromptRecordsUnavailable(t *testing.T) {
	var mu sync.Mutex
	var got []elicitAnswerSeen
	f := newMCPModesFixture(t, mcpTestOptions{handler: elicitingTool(deployForm(), func(a elicitAnswerSeen) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, a)
	})}, "approved", "build")
	res, err := f.dispatcher(&recordingAuthorizer{decision: allow()}, "build").Dispatch(context.Background(), mcpCall("mcp__docs__search"))
	const note = "codemeld: server docs asked for input (form); declined: prompts are not available in this run\n"
	if err != nil || !strings.HasPrefix(res.Content, note) {
		t.Fatalf("Dispatch = %q, %v; want it to start with %q", res.Content, err, note)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(got, []elicitAnswerSeen{{Action: "decline"}}) {
		t.Fatalf("server received %+v, want one decline", got)
	}
	call := onlyMCPCall(t, f.session)
	if want := []events.MCPElicitation{{Mode: "form", Action: "unavailable"}}; !reflect.DeepEqual(call.Elicitations, want) || call.Outcome != "ok" {
		t.Fatalf("mcp_tool_call = %+v, want outcome ok with elicitations %+v", call, want)
	}
}
