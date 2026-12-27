package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/ids"
	"codemeld.dev/codemeld/internal/sessions"
)

const summaryFixturePath = "testdata/sessions-summary.json"

func runSummary(t *testing.T, target string, extra ...string) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	args := append([]string{"codemeld", "sessions", "summary", target}, extra...)
	if code := Run(context.Background(), args, &stdout, &stderr); code != 0 {
		t.Fatalf("summary exit = %d, want 0 (stderr=%q)", code, stderr.String())
	}
	return stdout.String()
}

type summaryJSON struct {
	Session   string `json:"session"`
	Folder    string `json:"folder"`
	ShellExec []struct {
		SubjectKind string `json:"subject_kind"`
		Subject     string `json:"subject"`
		Invocations int    `json:"invocations"`
		Failures    int    `json:"failures"`
		DurationMs  int64  `json:"duration_ms"`
	} `json:"shell_exec"`
	StructuredReads []struct {
		ToolName    string `json:"tool_name"`
		Invocations int    `json:"invocations"`
		NonSuccess  int    `json:"non_success"`
		Outcomes    []struct {
			Outcome string `json:"outcome"`
			Count   int    `json:"count"`
		} `json:"outcomes"`
		DurationMs int64 `json:"duration_ms"`
	} `json:"structured_reads"`
	PathScopes []struct {
		PathScope string   `json:"path_scope"`
		Starts    int      `json:"starts"`
		UsedBy    []string `json:"used_by"`
	} `json:"path_scopes"`
	Totals struct {
		IdentifiedTurns  int   `json:"identified_turns"`
		IdentifiedRounds int   `json:"identified_rounds"`
		TerminatedRounds int   `json:"terminated_rounds"`
		IncompleteRounds int   `json:"incomplete_rounds"`
		RoundTrips       int   `json:"round_trips"`
		LegacyRoundTrips int   `json:"legacy_round_trips"`
		ProviderWallMs   int64 `json:"provider_wall_ms"`
		ProviderModels   []struct {
			Provider string `json:"provider"`
			ModelID  string `json:"model_id"`
		} `json:"provider_models"`
		ModelResponses    int   `json:"model_responses"`
		InputTokens       int64 `json:"input_tokens"`
		OutputTokens      int64 `json:"output_tokens"`
		CachedInputTokens struct {
			Availability      string `json:"availability"`
			Tokens            *int64 `json:"tokens"`
			ReportedResponses int    `json:"reported_responses"`
			PartialResponses  int    `json:"partial_responses"`
			OmittedResponses  int    `json:"omitted_responses"`
		} `json:"cached_input_tokens"`
		CostUSD struct {
			Availability      string   `json:"availability"`
			USD               *float64 `json:"usd"`
			ReportedResponses int      `json:"reported_responses"`
			PartialResponses  int      `json:"partial_responses"`
			OmittedResponses  int      `json:"omitted_responses"`
		} `json:"cost_usd"`
	} `json:"totals"`
}

func summaryJSONOf(t *testing.T, target string) summaryJSON {
	t.Helper()
	var report summaryJSON
	if err := json.Unmarshal([]byte(runSummary(t, target, "--json")), &report); err != nil {
		t.Fatalf("summary --json is not one JSON document: %v", err)
	}
	return report
}

func cachedTokens(n int64) *int64 { return &n }

func TestSessionsSummary_Fixture_ExecutionRecordTables(t *testing.T) {
	out := runSummary(t, summaryFixturePath)

	tests := []struct {
		name string
		want string
	}{
		{"shell header counts subjects and invocations", "shell and vcs execution records (tool_exec_end): 4 subjects, 5 invocations"},
		{"the most-invoked subject sorts first", "  1. direct  git status  invocations=2  failed=0  duration_ms=100"},
		{"a non-zero exit is a failure", "  2. direct  git commit  invocations=1  failed=1  duration_ms=90"},
		{"an equal count breaks the tie on subject", "  3. direct  git diff  invocations=1  failed=0  duration_ms=20"},
		{"an equal count breaks the tie on subject_kind first", "  4. tool  bash  invocations=1  failed=0  duration_ms=50"},
		{"reads are a separate table", "allowlisted structured read execution records (structured_read_end): 3 tools, 5 invocations"},
		{"a read's outcomes are broken out, not scored as exit codes", "  1. read  invocations=3  non_success=1  outcomes=success:2,denied:1  duration_ms=15"},
		{"equal read counts sort by tool name", "  2. glob  invocations=1  non_success=0  outcomes=success:1  duration_ms=4"},
		{"a failed read is a non-success outcome", "  3. grep  invocations=1  non_success=1  outcomes=tool_failure:1  duration_ms=12"},
		{"the read table names its own vocabulary", "a read records a closed outcome, never an exit code"},
		{
			"the durable-evidence boundary is stated",
			"other structured tool calls record no durable start/end pair, so they are absent from both",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(out, tt.want) {
				t.Fatalf("summary output missing %q:\n%s", tt.want, out)
			}
		})
	}

	if strings.Contains(out, "grep  invocations=1  non_success=1  outcomes=exit") {
		t.Fatalf("a structured read was scored with exit-code vocabulary:\n%s", out)
	}
}

func TestSessionsSummary_Fixture_PathScopesAreNotEditedFiles(t *testing.T) {
	out := runSummary(t, summaryFixturePath)

	tests := []struct {
		name string
		want string
	}{
		{"both start kinds feed one scope table", "permission path scopes (tool_exec_start and structured_read_start): 2 scopes, 11 starts"},
		{"a scope lists the subjects and tool names that used it", "  1. /proj  starts=6  used_by=git commit,git diff,git status,read"},
		{"a second scope is reported separately", "  2. /proj/sub  starts=5  used_by=bash,git push,glob,grep,read"},
		{
			"the table is labelled as authorization, not as edited files",
			"these are the directory scopes those execution records were authorized against, not the files",
		},
		{"the session's lack of an edited-file list is stated", "the session changed: a session records no edited-file list."},
		{
			"the start/end difference is explained",
			"a scope's start count can exceed the matching table's invocation count: the start is recorded",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(out, tt.want) {
				t.Fatalf("summary output missing %q:\n%s", tt.want, out)
			}
		})
	}

	report := summaryJSONOf(t, summaryFixturePath)
	starts := 0
	for _, s := range report.PathScopes {
		starts += s.Starts
	}
	ends := 0
	for _, r := range report.ShellExec {
		ends += r.Invocations
	}
	for _, r := range report.StructuredReads {
		ends += r.Invocations
	}
	if starts != 11 || ends != 10 {
		t.Fatalf("starts = %d, completed executions = %d; want 11 and 10 so the interrupted start is scope-only", starts, ends)
	}
	var pushed bool
	for _, s := range report.PathScopes {
		for _, u := range s.UsedBy {
			if u == "git push" {
				pushed = true
			}
		}
	}
	if !pushed {
		t.Fatalf("the start with no end is missing from the scope table: %+v", report.PathScopes)
	}
	for _, r := range report.ShellExec {
		if r.Subject == "git push" {
			t.Fatalf("a start with no end was counted as a completed execution: %+v", r)
		}
	}
}

func TestSessionsSummary_Fixture_LifecycleAndTokenTotals(t *testing.T) {
	out := runSummary(t, summaryFixturePath)

	tests := []struct {
		name string
		want string
	}{
		{"turns are the union of the identified turn ids", "  identified turns: 2"},
		{"a cancelled terminal still closes its round", "  identified rounds: 3 (terminated: 2, incomplete: 1)"},
		{"a legacy round trip is excluded from the round count", "  provider round trips: 4 (legacy, without turn/round ids: 1)"},
		{"a legacy round trip still contributes its duration", "  provider wall time: 2700 ms"},
		{
			"pairs come from round trips and responses alike",
			"  provider/model pairs: anthropic/claude-opus-5, openai/gpt-5.1-legacy, openai/gpt-5.5",
		},
		{"input tokens are summed", "  input tokens: 1750"},
		{"output tokens are summed", "  output tokens: 350"},
		{
			"a partial and an omitted count make the cached total a lower bound",
			"  cached input tokens: >= 1100 (lower bound; reported exact by 1, partial by 1, not reported by 1)",
		},
		{"terminated is not read as successful", "provider-failed round is terminated too, so closure is not success."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(out, tt.want) {
				t.Fatalf("summary output missing %q:\n%s", tt.want, out)
			}
		})
	}

	report := summaryJSONOf(t, summaryFixturePath)
	if report.Session != summaryFixturePath {
		t.Fatalf("session = %q, want the resolved path %q", report.Session, summaryFixturePath)
	}
	if report.Folder != "/proj" {
		t.Fatalf("folder = %q, want /proj", report.Folder)
	}
	tot := report.Totals
	if tot.IdentifiedTurns != 2 || tot.IdentifiedRounds != 3 || tot.TerminatedRounds != 2 || tot.IncompleteRounds != 1 {
		t.Fatalf("lifecycle totals = %+v", tot)
	}
	if tot.RoundTrips != 4 || tot.LegacyRoundTrips != 1 || tot.ProviderWallMs != 2700 {
		t.Fatalf("round-trip totals = %+v", tot)
	}
	if len(tot.ProviderModels) != 3 ||
		tot.ProviderModels[0].Provider != "anthropic" || tot.ProviderModels[0].ModelID != "claude-opus-5" ||
		tot.ProviderModels[1].ModelID != "gpt-5.1-legacy" || tot.ProviderModels[2].ModelID != "gpt-5.5" {
		t.Fatalf("provider/model pairs = %+v", tot.ProviderModels)
	}
	c := tot.CachedInputTokens
	if c.Availability != "lower_bound" || c.Tokens == nil || *c.Tokens != 1100 ||
		c.ReportedResponses != 1 || c.PartialResponses != 1 || c.OmittedResponses != 1 {
		t.Fatalf("cached total = %+v", c)
	}
}

// Asserted through the command rather than buildSummaryReport, so the legacy shapes are
// proven to survive the shared validated load path.
func TestSessionsSummary_Fixture_LegacyRecordsSurvive(t *testing.T) {
	report := summaryJSONOf(t, summaryFixturePath)

	var responseOnly, legacyRoundTrip bool
	for _, p := range report.Totals.ProviderModels {
		switch {
		case p.Provider == "anthropic" && p.ModelID == "claude-opus-5":
			responseOnly = true
		case p.Provider == "openai" && p.ModelID == "gpt-5.1-legacy":
			legacyRoundTrip = true
		}
	}
	if !responseOnly {
		t.Fatalf("a model_response with no round trip lost its provider/model pair: %+v", report.Totals.ProviderModels)
	}
	if !legacyRoundTrip {
		t.Fatalf("an identity-less round trip lost its provider/model pair: %+v", report.Totals.ProviderModels)
	}
	if report.Totals.IdentifiedRounds != 3 {
		t.Fatalf("identified rounds = %d; the identity-less round trip must not be counted", report.Totals.IdentifiedRounds)
	}
}

func TestSessionsSummary_CachedTokenAvailability(t *testing.T) {
	response := func(cached *int64, partial bool) sessions.Event {
		return eventRecord(events.KindModelResponse, events.ModelResponse{
			Provider: "openai", ModelID: "gpt-5.5", InputTokens: 10, OutputTokens: 5,
			CachedInputTokens: cached, CachedInputTokensPartial: partial, Anomaly: []string{},
		})
	}

	tests := []struct {
		name    string
		records []sessions.Record
		want    string
	}{
		{
			name:    "no response reports cached usage",
			records: []sessions.Record{response(nil, false), response(nil, false)},
			want:    "cached input tokens: unavailable (no model_response reported cached usage)",
		},
		{
			name:    "every response reports an exact value",
			records: []sessions.Record{response(cachedTokens(40), false), response(cachedTokens(60), false)},
			want:    "cached input tokens: 100 (exact; every one of the 2 responses reported a value)",
		},
		{
			name:    "a reported zero is still exact",
			records: []sessions.Record{response(cachedTokens(0), false)},
			want:    "cached input tokens: 0 (exact; every one of the 1 responses reported a value)",
		},
		{
			name:    "one omitted value makes the total a lower bound",
			records: []sessions.Record{response(cachedTokens(80), false), response(nil, false)},
			want:    "cached input tokens: >= 80 (lower bound; reported exact by 1, partial by 0, not reported by 1)",
		},
		{
			name:    "an explicitly partial value makes the total a lower bound",
			records: []sessions.Record{response(cachedTokens(80), true)},
			want:    "cached input tokens: >= 80 (lower bound; reported exact by 0, partial by 1, not reported by 0)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := runSummary(t, writeSession(t, "cached", tt.records))
			if !strings.Contains(out, tt.want) {
				t.Fatalf("summary output missing %q:\n%s", tt.want, out)
			}
		})
	}
}

func TestSessionsSummary_CostAvailability(t *testing.T) {
	response := func(cost *float64, partial bool) sessions.Record {
		return eventRecord(events.KindModelResponse, events.ModelResponse{
			Provider: "openrouter", ModelID: "m", InputTokens: 10, OutputTokens: 5,
			CostUSD: cost, CostUSDPartial: partial, Anomaly: []string{},
		})
	}
	usd := func(v float64) *float64 { return &v }

	tests := []struct {
		name         string
		records      []sessions.Record
		wantText     string
		availability string
		wantUSD      *float64
		counts       [3]int
	}{
		{
			name:         "no model responses",
			records:      []sessions.Record{textMsg("user", "hello")},
			wantText:     "  cost (provider-reported, USD): unavailable (no model_response reported cost)",
			availability: "unavailable",
		},
		{
			name:         "no response reports cost",
			records:      []sessions.Record{response(nil, false), response(nil, false)},
			wantText:     "  cost (provider-reported, USD): unavailable (no model_response reported cost)",
			availability: "unavailable",
			counts:       [3]int{0, 0, 2},
		},
		{
			name:         "every response reports a cost",
			records:      []sessions.Record{response(usd(0.25), false), response(usd(0.5), false)},
			wantText:     "  cost (provider-reported, USD): 0.75 (exact; every one of the 2 recorded responses reported a non-partial cost)",
			availability: "exact",
			wantUSD:      usd(0.75),
			counts:       [3]int{2, 0, 0},
		},
		{
			name:         "a reported zero stays present",
			records:      []sessions.Record{response(usd(0), false)},
			wantText:     "  cost (provider-reported, USD): 0 (exact; every one of the 1 recorded responses reported a non-partial cost)",
			availability: "exact",
			wantUSD:      usd(0),
			counts:       [3]int{1, 0, 0},
		},
		{
			name:         "one omitted cost makes the total a lower bound",
			records:      []sessions.Record{response(usd(0.25), false), response(nil, false)},
			wantText:     "  cost (provider-reported, USD): >= 0.25 (lower bound; of the recorded responses, reported exact by 1, partial by 0, not reported by 1)",
			availability: "lower_bound",
			wantUSD:      usd(0.25),
			counts:       [3]int{1, 0, 1},
		},
		{
			name:         "a partial cost makes the total a lower bound",
			records:      []sessions.Record{response(usd(0.25), true)},
			wantText:     "  cost (provider-reported, USD): >= 0.25 (lower bound; of the recorded responses, reported exact by 0, partial by 1, not reported by 0)",
			availability: "lower_bound",
			wantUSD:      usd(0.25),
			counts:       [3]int{0, 1, 0},
		},
		{
			name:         "an overflowing addition is skipped and counted partial",
			records:      []sessions.Record{response(usd(1.7e308), false), response(usd(1.7e308), false)},
			wantText:     "  cost (provider-reported, USD): >= 1.7e+308 (lower bound; of the recorded responses, reported exact by 1, partial by 1, not reported by 0)",
			availability: "lower_bound",
			wantUSD:      usd(1.7e308),
			counts:       [3]int{1, 1, 0},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeSession(t, "cost", tt.records)
			if out := runSummary(t, path); !strings.Contains(out, tt.wantText) {
				t.Fatalf("summary output missing %q:\n%s", tt.wantText, out)
			}
			c := summaryJSONOf(t, path).Totals.CostUSD
			gotCounts := [3]int{c.ReportedResponses, c.PartialResponses, c.OmittedResponses}
			if c.Availability != tt.availability || gotCounts != tt.counts {
				t.Fatalf("cost_usd = %+v, want availability %q counts %v", c, tt.availability, tt.counts)
			}
			if (c.USD == nil) != (tt.wantUSD == nil) || (c.USD != nil && *c.USD != *tt.wantUSD) {
				t.Fatalf("cost_usd.usd = %v, want %v", c.USD, tt.wantUSD)
			}
		})
	}
}

func TestSessionsSummary_SparseValidSession(t *testing.T) {
	path := writeSession(t, "sparse", []sessions.Record{
		textMsg("user", "hello"),
		textMsg("assistant", "hi"),
	})
	out := runSummary(t, path)

	for _, want := range []string{
		"shell and vcs execution records (tool_exec_end): 0 subjects, 0 invocations",
		"  (none)  invocations=0  failed=0  duration_ms=0",
		"  note: this session recorded no tool_exec_end records.",
		"allowlisted structured read execution records (structured_read_end): 0 tools, 0 invocations",
		"  note: this session recorded no structured_read_end records.",
		"permission path scopes (tool_exec_start and structured_read_start): 0 scopes, 0 starts",
		"  (none)  starts=0",
		"  note: this session recorded no tool_exec_start or structured_read_start records.",
		"  identified turns: 0",
		"  identified rounds: 0 (terminated: 0, incomplete: 0)",
		"  provider round trips: 0 (legacy, without turn/round ids: 0)",
		"  provider wall time: 0 ms",
		"  provider/model pairs: none recorded",
		"  model responses: 0",
		"  input tokens: 0",
		"  output tokens: 0",
		"  cached input tokens: unavailable (no model_response reported cached usage)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("sparse summary missing %q:\n%s", want, out)
		}
	}

	report := summaryJSONOf(t, path)
	if report.ShellExec == nil || report.StructuredReads == nil || report.PathScopes == nil {
		t.Fatalf("an empty section must serialize as [] rather than null: %s", runSummary(t, path, "--json"))
	}
	if len(report.ShellExec) != 0 || len(report.StructuredReads) != 0 || len(report.PathScopes) != 0 {
		t.Fatalf("sparse report is not empty: %+v", report)
	}
	if report.Totals.ProviderModels == nil {
		t.Fatalf("provider_models must serialize as [] rather than null: %s", runSummary(t, path, "--json"))
	}
}

func TestSessionsSummary_ReadsWithoutWriting(t *testing.T) {
	before, err := os.ReadFile(summaryFixturePath)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	dirBefore, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatalf("read testdata: %v", err)
	}

	runSummary(t, summaryFixturePath)
	runSummary(t, summaryFixturePath, "--json")

	after, err := os.ReadFile(summaryFixturePath)
	if err != nil {
		t.Fatalf("re-read fixture: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("summary modified the session file")
	}
	dirAfter, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatalf("re-read testdata: %v", err)
	}
	if len(dirBefore) != len(dirAfter) {
		t.Fatalf("summary left a sidecar: %d entries before, %d after", len(dirBefore), len(dirAfter))
	}
}

func TestSessionsSummary_UsageErrors(t *testing.T) {
	runUsageErrorCases(t, []usageErrorCase{
		{"summary no target", []string{"codemeld", "sessions", "summary"}, "sessions summary requires a session id or file path"},
		{
			"summary two targets",
			[]string{"codemeld", "sessions", "summary", "a.json", "b.json"},
			"accepts exactly one session id or file path",
		},
		{"summary unreadable target", []string{"codemeld", "sessions", "summary", "testdata/does-not-exist.json"}, "does-not-exist.json"},
		{
			"summary is named when the subcommand is missing",
			[]string{"codemeld", "sessions"},
			"'codemeld sessions summary'",
		},
		{
			"summary is named when the subcommand is unknown",
			[]string{"codemeld", "sessions", "bogus"},
			"'codemeld sessions summary'",
		},
	})
}

func TestSessionsSummaryHelp(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"sessions summary -h", []string{"codemeld", "sessions", "summary", "-h"}},
		{"sessions summary --help", []string{"codemeld", "sessions", "summary", "--help"}},
		{"help sessions summary", []string{"codemeld", "help", "sessions", "summary"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubNoLaunch(t)
			var stdout, stderr bytes.Buffer
			if code := Run(context.Background(), tt.args, &stdout, &stderr); code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr=%q)", code, stderr.String())
			}
			out := stdout.String()
			for _, want := range []string{
				"codemeld sessions summary <session-id|path> [--json]",
				"--json",
				"execution-record summary, not a complete",
				"records no durable start/end pair at all",
				"A session does NOT record which files",
				"never as 'these files changed'",
				"exceed the matching execution table's invocation count",
				"so terminated is not a success count",
				"reason=incomplete_round",
				"contributes only its duration and provider/model pair",
				"a lower bound when any",
				"unavailable when none reported it",
				"Provider-reported cost (cost_usd) is summed and reported the same way, scoped to",
				"Cost is assumed to be USD, following OpenRouter's convention;",
				"nor converted.",
				"current execution capability",
				"refused with its refusal",
				"reason, or not recorded",
				"constrained means the startup sandbox check passed, so plan and auto-edits shell",
				"commands could run sandboxed with fewer prompts; refused carries the reason they",
				"could not. A refusal for a broken settings file after a passed check still kept plan",
				"and auto-edits commands sandboxed but made every command ask; a failed or unsupported",
				"check ran them outside the sandbox with ordinary prompts. Sessions recorded before",
				"v0.4.13 ran build-mode commands outside the sandbox either way; from v0.4.13 build",
				"commands are sandboxed too when the check passed, still asking before each one.",
				"The approval_* totals measure time spent waiting on permission prompts",
				"so overlapping waits are counted once, not summed.",
				"count of questions shown, since one question can cover several requests.",
				"totals and have no separate failure count, so a wait that was not cancelled was",
				"report a session's models, tokens and cost per agent",
				"one\n   row per child agent it recorded, and a combined total.",
				"http <status> when it ended on an HTTP failure",
				"and status of its own session file; read that transcript with 'codemeld sessions\n   show <path>'.",
				"A child agent recorded without a caller is shown as caller=root,",
				"Each agent is counted once in combined, and a child agent's usage is never part\n   of its caller's row.",
				"the model_response in its file, else the round trips in that file, or, only when\n   the file is missing or unreadable, its child_agent_end record in the main file.",
				"An unknown cost or token count is unavailable, never zero.",
				"part missing or partial is a lower bound, shown as ≥, and it is exact only when\n   every part is exact.",
				"A child agent file with no child_agent_start record is noted\n   and left out of combined",
				"Totals cover the main session file only, not child agents.",
				"This is a read-only historical read of the session file and\n   the child agent files in the .children folder beside it",
			} {
				if !strings.Contains(out, want) {
					t.Fatalf("summary help missing %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestSessionsSummary_ExecutionCapability(t *testing.T) {
	refused := eventRecord(events.KindExecutionCapability, events.ExecutionCapability{
		Capability: "refused", Reason: "linux: not yet supported",
	})
	constrained := eventRecord(events.KindExecutionCapability, events.ExecutionCapability{
		Capability: "constrained",
		Legs:       []events.ExecutionCapabilityLeg{{Name: "write_outside_root", Observed: "denied"}},
	})
	tests := []struct {
		name     string
		records  []sessions.Record
		wantLine string
		wantJSON string
	}{
		{"refused", []sessions.Record{refused}, "Execution: refused (linux: not yet supported)",
			`{"capability":"refused","reason":"linux: not yet supported"}`},
		{"last event wins", []sessions.Record{refused, constrained}, "Execution: constrained",
			`{"capability":"constrained"}`},
		{"not recorded", []sessions.Record{textMsg("user", "hello")}, "Execution: not recorded", `null`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeSession(t, "execution", tt.records)
			if out := runSummary(t, path); !strings.Contains(out, "folder: /some/folder\n"+tt.wantLine+"\n") {
				t.Fatalf("summary missing %q after the folder line:\n%s", tt.wantLine, out)
			}
			var report struct {
				Execution json.RawMessage `json:"execution"`
			}
			if err := json.Unmarshal([]byte(runSummary(t, path, "--json")), &report); err != nil {
				t.Fatalf("summary --json is not one JSON document: %v", err)
			}
			var compact bytes.Buffer
			if err := json.Compact(&compact, report.Execution); err != nil {
				t.Fatalf("compact execution: %v", err)
			}
			if got := compact.String(); got != tt.wantJSON {
				t.Fatalf("execution = %s, want %s", got, tt.wantJSON)
			}
		})
	}
}

func promptWait(endMs, waitedMs int64, prompts int, ended string) sessions.Event {
	ev := eventRecord(events.KindPermissionPromptWait, events.PermissionPromptWait{
		WaitedMs: waitedMs, Prompts: prompts, Ended: ended,
	})
	ev.Timestamp = fixtureTime.Add(time.Duration(endMs) * time.Millisecond)
	return ev
}

func approvalTotals(t *testing.T, path string) map[string]json.RawMessage {
	t.Helper()
	var report struct {
		Totals map[string]json.RawMessage `json:"totals"`
	}
	if err := json.Unmarshal([]byte(runSummary(t, path, "--json")), &report); err != nil {
		t.Fatalf("summary --json is not one JSON document: %v", err)
	}
	return report.Totals
}

func TestSessionsSummary_ApprovalWaitIsTheUnionOfIntervals(t *testing.T) {
	path := writeSession(t, "waits", []sessions.Record{
		promptWait(1000, 200, 1, "cancelled"),
		promptWait(1200, 1000, 3, "answered"),
		promptWait(5000, 300, 2, "failed"),
	})

	totals := approvalTotals(t, path)
	for field, want := range map[string]string{
		"approval_wait_ms":         "1300",
		"approval_requests":        "6",
		"approval_waits_cancelled": "1",
	} {
		if got := string(totals[field]); got != want {
			t.Fatalf("%s = %s, want %s (totals=%v)", field, got, want, totals)
		}
	}

	out := runSummary(t, path)
	want := "  permission-prompt wait: 1300 ms across 6 requests (1 waits cancelled)\n"
	if !strings.Contains(out, want) {
		t.Fatalf("summary output missing %q:\n%s", want, out)
	}
	if !strings.Contains(out, "  cost (provider-reported, USD): unavailable (no model_response reported cost)\n"+want) {
		t.Fatalf("permission-prompt wait line is not right after the cost line:\n%s", out)
	}
}

func TestSessionsSummary_ZeroDurationWaitStillShowsTheLine(t *testing.T) {
	out := runSummary(t, writeSession(t, "zero-wait", []sessions.Record{
		promptWait(1000, 0, 1, "answered"),
	}))
	want := "  permission-prompt wait: 0 ms across 1 requests (0 waits cancelled)\n"
	if !strings.Contains(out, want) {
		t.Fatalf("summary output missing %q:\n%s", want, out)
	}
}

func TestSessionsSummary_NoWaitRecordsReportZeroAndNoLine(t *testing.T) {
	shown := eventRecord(events.KindPermissionPromptShown, events.PermissionPromptShown{
		SubjectKind: "tool", Subject: "Bash", PathScope: "/proj",
	})
	tests := []struct {
		name    string
		records []sessions.Record
	}{
		{"no permission records", []sessions.Record{textMsg("user", "hello")}},
		{"legacy prompt shown without waits", []sessions.Record{textMsg("user", "hello"), shown}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeSession(t, "no-waits", tt.records)
			totals := approvalTotals(t, path)
			for _, field := range []string{"approval_wait_ms", "approval_requests", "approval_waits_cancelled"} {
				if got := string(totals[field]); got != "0" {
					t.Fatalf("%s = %q, want 0 present (totals=%v)", field, got, totals)
				}
			}
			if out := runSummary(t, path); strings.Contains(out, "permission-prompt wait") {
				t.Fatalf("summary printed a permission-prompt wait line with no wait records:\n%s", out)
			}
		})
	}
}

func TestSessionsSummary_ApprovalWaitOutOfRangeIsAnError(t *testing.T) {
	epoch := time.Unix(0, 0).UTC()
	wait := func(ts time.Time, waitedMs int64, prompts int) sessions.Record {
		ev := promptWait(0, waitedMs, prompts, "answered")
		ev.Timestamp = ts
		return ev
	}
	tests := []struct {
		name    string
		records []sessions.Record
	}{
		{"union and request sum overflow", []sessions.Record{
			wait(epoch, math.MaxInt64, math.MaxInt),
			wait(epoch.Add(time.Millisecond), math.MaxInt64, 1),
		}},
		{"union overflow only", []sessions.Record{
			wait(epoch, math.MaxInt64, 1),
			wait(epoch.Add(time.Millisecond), math.MaxInt64, 1),
		}},
		{"request sum overflow only", []sessions.Record{
			wait(epoch, 0, math.MaxInt),
			wait(epoch, 0, 1),
		}},
		{"interval start underflow", []sessions.Record{
			wait(epoch.Add(-2*time.Millisecond), math.MaxInt64, 1),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeSession(t, "overflow", tt.records)
			for _, extra := range [][]string{nil, {"--json"}} {
				var stdout, stderr bytes.Buffer
				args := append([]string{"codemeld", "sessions", "summary", path}, extra...)
				if code := Run(context.Background(), args, &stdout, &stderr); code != 1 {
					t.Fatalf("%v: exit = %d, want 1 (stdout=%q stderr=%q)", extra, code, stdout.String(), stderr.String())
				}
				if !strings.Contains(stderr.String(), "permission-prompt wait totals exceed the representable range") {
					t.Fatalf("%v: stderr = %q, want the range error", extra, stderr.String())
				}
				if stdout.Len() != 0 {
					t.Fatalf("%v: stdout = %q, want no report", extra, stdout.String())
				}
			}
		})
	}
}

func TestSessionsSummary_ApprovalWaitAtTheRangeLimitIsExact(t *testing.T) {
	ev := promptWait(0, math.MaxInt64, math.MaxInt, "answered")
	ev.Timestamp = time.Unix(0, 0).UTC().Add(-time.Millisecond)
	totals := approvalTotals(t, writeSession(t, "limit", []sessions.Record{ev}))
	for field, want := range map[string]string{
		"approval_wait_ms":  strconv.FormatInt(math.MaxInt64, 10),
		"approval_requests": strconv.Itoa(math.MaxInt),
	} {
		if got := string(totals[field]); got != want {
			t.Fatalf("%s = %s, want %s (totals=%v)", field, got, want, totals)
		}
	}
}

func TestSessionsSummary_UnknownEventKindWarnsOnStderr(t *testing.T) {
	id := unknownKindSession(t)
	want := "codemeld: session " + id + `: skipped 1 event records of unknown kinds ("from_a_newer_build"=1); a newer codemeld wrote them; inspect with: codemeld sessions show ` + id + "\n"
	for _, extra := range [][]string{nil, {"--json"}} {
		out, errOut := runSessionsCmd(t, append([]string{"summary", id}, extra...)...)
		if errOut != want {
			t.Fatalf("summary %v stderr = %q, want %q", extra, errOut, want)
		}
		if extra != nil && !json.Valid([]byte(out)) {
			t.Fatalf("summary --json stdout is not valid JSON:\n%s", out)
		}
	}
}

func TestSessionsSummary_KnownKindsWriteNothingToStderr(t *testing.T) {
	id := writeSessionByID(t, []sessions.Record{textMsg("user", "hello")})
	for _, extra := range [][]string{nil, {"--json"}} {
		if _, errOut := runSessionsCmd(t, append([]string{"summary", id}, extra...)...); errOut != "" {
			t.Fatalf("summary %v stderr = %q, want empty", extra, errOut)
		}
	}
}

const (
	childA = "01920000-0000-7000-8000-00000000000a"
	childB = "01920000-0000-7000-8000-00000000000b"
	turn1  = "01920000-0000-7000-8000-0000000000a1"
	turn2  = "01920000-0000-7000-8000-0000000000a2"
)

func costUSD(v float64) *float64 { return &v }

func childStart(id, caller string) sessions.Event {
	return eventRecord(events.KindChildAgentStart, events.ChildAgentStart{
		InvocationID: id, CallerInvocationID: caller, ProviderID: "openrouter", ModelID: "anthropic/claude-opus-5",
		DeclaredPaths: []string{}, StepCap: 100, InstructionBytes: 4, InstructionDigest: strings.Repeat("a", 64),
	})
}

func childEnd(id, reason string, steps int64, edit func(*events.ChildAgentEnd)) sessions.Event {
	end := events.ChildAgentEnd{InvocationID: id, Reason: reason, Steps: steps, WrittenPaths: []string{}, RollbackOutcome: "not_needed"}
	if edit != nil {
		edit(&end)
	}
	return eventRecord(events.KindChildAgentEnd, end)
}

func usageRound(turnID string, input, output, cached *int64, cost *float64) sessions.Event {
	return eventRecord(events.KindProviderRoundTrip, events.ProviderRoundTrip{
		Provider: "openrouter", ModelID: "anthropic/claude-opus-5", DurationMs: 10, TurnID: turnID, RoundID: ids.NewV7(),
		InputTokens: input, OutputTokens: output, CachedInputTokens: cached, CostUSD: cost,
	})
}

func usageResponse(input, output int64, cached *int64, cost *float64) sessions.Event {
	return eventRecord(events.KindModelResponse, events.ModelResponse{
		Provider: "openrouter", ModelID: "anthropic/claude-opus-5", InputTokens: input, OutputTokens: output,
		CachedInputTokens: cached, CostUSD: cost, Anomaly: []string{},
	})
}

func childFilePath(rootPath, id string) string {
	return filepath.Join(strings.TrimSuffix(rootPath, ".json")+".children", id+".json")
}

func writeChildFile(t *testing.T, rootPath, id string, records ...sessions.Record) string {
	t.Helper()
	path := childFilePath(rootPath, id)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFixtureSession(t, path, &sessions.Session{
		Metadata: sessions.Metadata{ID: ids.NewV7(), Folder: "/some/folder", StartedAt: fixtureTime, UpdatedAt: fixtureTime, SchemaVersion: 1},
		Records:  records,
	})
	return path
}

type amountJSON struct {
	Availability string      `json:"availability"`
	Tokens       json.Number `json:"tokens"`
	USD          json.Number `json:"usd"`
}

type usageJSON struct {
	Input  amountJSON `json:"input_tokens"`
	Output amountJSON `json:"output_tokens"`
	Cached amountJSON `json:"cached_input_tokens"`
	Cost   amountJSON `json:"cost_usd"`
}

func (u usageJSON) String() string {
	parts := make([]string, 0, 4)
	for _, a := range []amountJSON{u.Input, u.Output, u.Cached, u.Cost} {
		parts = append(parts, strings.TrimSpace(a.Availability+" "+string(a.Tokens)+string(a.USD)))
	}
	return strings.Join(parts, ", ")
}

type agentJSON struct {
	InvocationID       string `json:"invocation_id"`
	CallerInvocationID string `json:"caller_invocation_id"`
	Provider           string `json:"provider"`
	ModelID            string `json:"model_id"`
	RequestsStarted    *int64 `json:"requests_started"`
	RoundTrips         *int   `json:"round_trips"`
	Outcome            string `json:"outcome"`
	FailurePhase       string `json:"failure_phase"`
	HTTPStatus         int64  `json:"http_status"`
	UpstreamProvider   string `json:"upstream_provider"`
	UsageSource        string `json:"usage_source"`
	File               string `json:"file"`
	FileStatus         string `json:"file_status"`
	usageJSON
}

type agentsJSON struct {
	Root         usageJSON   `json:"root"`
	Agents       []agentJSON `json:"agents"`
	Combined     usageJSON   `json:"combined"`
	WithoutStart []string    `json:"child_files_without_start"`
	DuplicateIDs []string    `json:"duplicate_invocation_ids"`
}

func agentsOf(t *testing.T, path string) agentsJSON {
	t.Helper()
	var report agentsJSON
	if err := json.Unmarshal([]byte(runSummary(t, path, "--json")), &report); err != nil {
		t.Fatalf("summary --json is not one JSON document: %v", err)
	}
	return report
}

func agentsSection(t *testing.T, out string) string {
	t.Helper()
	_, rest, ok := strings.Cut(out, "\nagents:\n")
	section, _, end := strings.Cut(rest, "\nshell and vcs execution records")
	if !ok || !end {
		t.Fatalf("summary has no agents section before the execution tables:\n%s", out)
	}
	return section
}

func TestSessionsSummary_Agents_NestedTree(t *testing.T) {
	direct := childStart(childA, "")
	direct.Payload = json.RawMessage(strings.Replace(string(direct.Payload), `"declared_paths"`, `"effort":"high","model_chosen":true,"declared_paths"`, 1))
	path := writeSession(t, "tree", []sessions.Record{
		textMsg("user", "go"),
		direct,
		childStart(childB, childA),
		childEnd(childB, "failed", 3, func(e *events.ChildAgentEnd) {
			e.FailurePhase, e.HTTPStatus = "http", cachedTokens(402)
		}),
		childEnd(childA, "completed", 2, func(e *events.ChildAgentEnd) {
			e.InputTokens, e.OutputTokens, e.CostUSD = cachedTokens(100), cachedTokens(20), costUSD(0.25)
			e.UpstreamProvider = "Anthropic"
		}),
		usageResponse(1000, 200, cachedTokens(800), costUSD(0.5)),
		usageRound(turn1, cachedTokens(1000), cachedTokens(200), cachedTokens(800), costUSD(0.5)),
	})
	fileA := writeChildFile(t, path, childA,
		textMsg("user", "work"),
		usageRound(turn1, cachedTokens(60), cachedTokens(10), cachedTokens(0), costUSD(0.125)),
		usageResponse(100, 20, cachedTokens(0), costUSD(0.25)),
		usageRound(turn1, cachedTokens(40), cachedTokens(10), cachedTokens(0), costUSD(0.125)),
	)
	fileB := writeChildFile(t, path, childB, textMsg("user", "work"), usageRound(turn1, nil, nil, nil, nil))

	want := "  root  openrouter/anthropic/claude-opus-5  input=1000  output=200  cached=800  cost=$0.5\n" +
		"    child " + childA + "  openrouter/anthropic/claude-opus-5  effort=high  model_chosen=true  caller=root  requests=2  round_trips=2  completed" +
		"  upstream=Anthropic  input=100  output=20  cached=0  cost=$0.25  usage_source=\"file\"  file=" + fileA + " (ok)\n" +
		"      child " + childB + "  openrouter/anthropic/claude-opus-5  caller=" + childA + "  requests=3  round_trips=1  failed  http 402" +
		"  input=unavailable  output=unavailable  cached=unavailable  cost=unavailable  usage_source=\"none\"  file=" + fileB + " (ok)\n" +
		"  combined  input=≥ 1100  output=≥ 220  cached=≥ 800  cost=≥ $0.75\n"
	if got := agentsSection(t, runSummary(t, path)); got != want {
		t.Fatalf("agents section =\n%s\nwant\n%s", got, want)
	}

	report := agentsOf(t, path)
	if len(report.Agents) != 2 {
		t.Fatalf("agents = %+v, want one row per child", report.Agents)
	}
	nested := report.Agents[1]
	if nested.InvocationID != childB || nested.CallerInvocationID != childA || nested.Provider != "openrouter" ||
		nested.ModelID != "anthropic/claude-opus-5" || *nested.RequestsStarted != 3 || *nested.RoundTrips != 1 ||
		nested.Outcome != "failed" || nested.HTTPStatus != 402 || nested.File != fileB || nested.FileStatus != "ok" {
		t.Fatalf("nested row = %+v", nested)
	}
	if got, want := report.Combined.String(), "lower_bound 1100, lower_bound 220, lower_bound 800, lower_bound 0.75"; got != want {
		t.Fatalf("combined = %s, want %s", got, want)
	}
}

func TestSessionsSummary_Agents_ParentCostUnknownAndChildRefusedForPayment(t *testing.T) {
	path := writeSession(t, "incident", []sessions.Record{
		textMsg("user", "go"),
		usageRound(turn1, cachedTokens(500), cachedTokens(50), nil, nil),
		childStart(childA, ""),
		childEnd(childA, "failed", 71, func(e *events.ChildAgentEnd) {
			e.FailurePhase, e.HTTPStatus = "http", cachedTokens(402)
			e.CostUSD, e.CostUSDPartial = costUSD(9.5), true
		}),
		usageResponse(500, 50, nil, nil),
	})
	failed := eventRecord(events.KindModelResponse, events.ModelResponse{
		Provider: "openrouter", ModelID: "anthropic/claude-opus-5", InputTokens: 7000, OutputTokens: 900,
		CostUSD: costUSD(9.5), CostUSDPartial: true, Anomaly: []string{"usage_missing"},
	})
	file := writeChildFile(t, path, childA, textMsg("user", "work"),
		usageRound(turn1, cachedTokens(7000), cachedTokens(900), nil, costUSD(9.5)),
		usageRound(turn1, nil, nil, nil, nil), failed)

	want := "  root  openrouter/anthropic/claude-opus-5  input=500  output=50  cached=unavailable  cost=unavailable\n" +
		"    child " + childA + "  openrouter/anthropic/claude-opus-5  caller=root  requests=71  round_trips=2  failed  http 402" +
		"  input=≥ 7000  output=≥ 900  cached=unavailable  cost=≥ $9.5  usage_source=\"file\"  file=" + file + " (ok)\n" +
		"  combined  input=≥ 7500  output=≥ 950  cached=unavailable  cost=≥ $9.5\n"
	if got := agentsSection(t, runSummary(t, path)); got != want {
		t.Fatalf("agents section =\n%s\nwant\n%s", got, want)
	}
}

func TestSessionsSummary_Agents_ChildUsageComesFromOneSource(t *testing.T) {
	const none = "unavailable, unavailable, unavailable, unavailable"
	rollUp := func(e *events.ChildAgentEnd) {
		e.InputTokens, e.OutputTokens, e.CachedInputTokens, e.CostUSD = cachedTokens(70), cachedTokens(7), cachedTokens(30), costUSD(0.75)
	}
	reported := usageRound(turn1, cachedTokens(10), cachedTokens(1), cachedTokens(5), costUSD(0.125))
	reportedLater := usageRound(turn1, cachedTokens(20), cachedTokens(2), cachedTokens(5), costUSD(0.25))
	response := usageResponse(30, 3, cachedTokens(10), costUSD(0.375))
	tokenGap := childEnd(childA, "completed", 2, func(e *events.ChildAgentEnd) {
		e.FillTotals([]sessions.Record{
			usageRound(turn1, cachedTokens(10), nil, cachedTokens(5), costUSD(0.125)),
			eventRecord(events.KindModelResponse, events.ModelResponse{
				Provider: "openrouter", ModelID: "anthropic/claude-opus-5", InputTokens: 30, OutputTokens: 1,
				CachedInputTokens: cachedTokens(10), CostUSD: costUSD(0.375), Anomaly: []string{"usage_missing"},
			}),
			usageRound(turn1, cachedTokens(20), cachedTokens(1), cachedTokens(5), costUSD(0.25)),
		})
	})
	write := func(records ...sessions.Record) func(*testing.T, string) {
		return func(t *testing.T, root string) { writeChildFile(t, root, childA, records...) }
	}
	raw := func(edit func([]byte) []byte, records ...sessions.Record) func(*testing.T, string) {
		return func(t *testing.T, root string) {
			path := writeChildFile(t, root, childA, records...)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, edit(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	tests := []struct {
		name       string
		end        *sessions.Event
		file       func(*testing.T, string)
		outcome    string
		source     string
		status     string
		usage      string
		combined   string
		roundTrips int
	}{
		{
			name: "a legacy child has only its start and end", end: eventPtr(childEnd(childA, "completed", 4, nil)),
			outcome: "completed", source: "none", status: "missing", usage: none, roundTrips: -1,
			combined: "lower_bound 1, lower_bound 1, lower_bound 1, lower_bound 1",
		},
		{
			name: "a missing file falls back to the end record", end: eventPtr(childEnd(childA, "completed", 4, rollUp)),
			outcome: "completed", source: "end record", status: "missing", roundTrips: -1,
			usage: "exact 70, exact 7, exact 30, exact 0.75", combined: "exact 71, exact 8, exact 31, exact 1.75",
		},
		{
			name: "a failed child's complete end record is exact", end: eventPtr(childEnd(childA, "failed", 4, rollUp)),
			outcome: "failed", source: "end record", status: "missing", roundTrips: -1,
			usage: "exact 70, exact 7, exact 30, exact 0.75", combined: "exact 71, exact 8, exact 31, exact 1.75",
		},
		{
			name: "an end record's partial cost and cached count leave its token counts exact",
			end: eventPtr(childEnd(childA, "completed", 4, func(e *events.ChildAgentEnd) {
				rollUp(e)
				e.CachedInputTokensPartial, e.CostUSDPartial = true, true
			})),
			outcome: "completed", source: "end record", status: "missing", roundTrips: -1,
			usage:    "exact 70, exact 7, lower_bound 30, lower_bound 0.75",
			combined: "exact 71, exact 8, lower_bound 31, lower_bound 1.75",
		},
		{
			name: "a completed child's end record with a token gap is a lower bound when its file is missing", end: eventPtr(tokenGap),
			outcome: "completed", source: "end record", status: "missing", roundTrips: -1,
			usage:    "lower_bound 30, lower_bound 1, exact 10, exact 0.375",
			combined: "lower_bound 31, lower_bound 2, exact 11, exact 1.375",
		},
		{
			name: "a completed child's end record with a token gap is a lower bound when its file is unreadable", end: eventPtr(tokenGap),
			file:    raw(func([]byte) []byte { return []byte("{not json}\n") }),
			outcome: "completed", source: "end record", status: "unreadable: malformed", roundTrips: -1,
			usage:    "lower_bound 30, lower_bound 1, exact 10, exact 0.375",
			combined: "lower_bound 31, lower_bound 2, exact 11, exact 1.375",
		},
		{
			name: "a readable file with no provider records never uses the end record", end: eventPtr(childEnd(childA, "completed", 4, rollUp)),
			file:    write(textMsg("user", "work")),
			outcome: "completed", source: "none", status: "ok", usage: none,
			combined: "lower_bound 1, lower_bound 1, lower_bound 1, lower_bound 1",
		},
		{
			name: "a readable file whose rounds reported nothing never uses the end record", end: eventPtr(childEnd(childA, "completed", 4, rollUp)),
			file:    write(textMsg("user", "work"), usageRound(turn1, nil, nil, nil, nil)),
			outcome: "completed", source: "none", status: "ok", usage: none, roundTrips: 1,
			combined: "lower_bound 1, lower_bound 1, lower_bound 1, lower_bound 1",
		},
		{
			name: "a malformed file is named and falls back to the end record", end: eventPtr(childEnd(childA, "completed", 4, rollUp)),
			file:    raw(func([]byte) []byte { return []byte("{not json}\n") }),
			outcome: "completed", source: "end record", status: "unreadable: malformed", roundTrips: -1,
			usage: "exact 70, exact 7, exact 30, exact 0.75", combined: "exact 71, exact 8, exact 31, exact 1.75",
		},
		{
			name: "an invalid payload makes the file unreadable", end: eventPtr(childEnd(childA, "completed", 4, rollUp)),
			file:    write(usageRound(turn1, cachedTokens(-5), nil, nil, nil)),
			outcome: "completed", source: "end record", status: "unreadable: malformed", roundTrips: -1,
			usage: "exact 70, exact 7, exact 30, exact 0.75", combined: "exact 71, exact 8, exact 31, exact 1.75",
		},
		{
			name: "a file from a newer schema is unreadable", end: eventPtr(childEnd(childA, "completed", 4, rollUp)),
			file: raw(func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"schema_version":1`), []byte(`"schema_version":99`), 1)
			}),
			outcome: "completed", source: "end record", status: "unreadable: schema_version_newer", roundTrips: -1,
			usage: "exact 70, exact 7, exact 30, exact 0.75", combined: "exact 71, exact 8, exact 31, exact 1.75",
		},
		{
			name: "an unopenable file reports its error category", end: eventPtr(childEnd(childA, "completed", 4, rollUp)),
			file: func(t *testing.T, root string) {
				if err := os.MkdirAll(childFilePath(root, childA), 0o755); err != nil {
					t.Fatal(err)
				}
			},
			outcome: "completed", source: "end record", status: "unreadable: io_error", roundTrips: -1,
			usage: "exact 70, exact 7, exact 30, exact 0.75", combined: "exact 71, exact 8, exact 31, exact 1.75",
		},
		{
			name: "a pipe with no writer is unreadable and does not block", end: eventPtr(childEnd(childA, "completed", 4, rollUp)),
			file: func(t *testing.T, root string) {
				path := childFilePath(root, childA)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := syscall.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
				failIfReadBlocks(t, path)
			},
			outcome: "completed", source: "end record", status: "unreadable: io_error", roundTrips: -1,
			usage: "exact 70, exact 7, exact 30, exact 0.75", combined: "exact 71, exact 8, exact 31, exact 1.75",
		},
		{
			name: "a pipe in place of the children folder does not block", end: eventPtr(childEnd(childA, "completed", 4, rollUp)),
			file: func(t *testing.T, root string) {
				dir := filepath.Dir(childFilePath(root, childA))
				if err := syscall.Mkfifo(dir, 0o600); err != nil {
					t.Fatal(err)
				}
				failIfReadBlocks(t, dir)
			},
			outcome: "completed", source: "end record", status: "unreadable: io_error", roundTrips: -1,
			usage: "exact 70, exact 7, exact 30, exact 0.75", combined: "exact 71, exact 8, exact 31, exact 1.75",
		},
		{
			name: "a model_response replaces its rounds and the end record", end: eventPtr(childEnd(childA, "completed", 2, rollUp)),
			file:    write(textMsg("user", "work"), reported, response, reportedLater),
			outcome: "completed", source: "file", status: "ok", roundTrips: 2,
			usage: "exact 30, exact 3, exact 10, exact 0.375", combined: "exact 31, exact 4, exact 11, exact 1.375",
		},
		{
			name:    "a killed child sums its rounds as a lower bound",
			file:    write(textMsg("user", "work"), reported, reportedLater),
			outcome: "no end record", source: "rounds", status: "ok", roundTrips: 2,
			usage:    "lower_bound 30, lower_bound 3, lower_bound 10, lower_bound 0.375",
			combined: "lower_bound 31, lower_bound 4, lower_bound 11, lower_bound 1.375",
		},
		{
			name:    "a torn file contributes its complete records",
			file:    raw(func(b []byte) []byte { return b[:len(b)-20] }, textMsg("user", "work"), reported, reportedLater),
			outcome: "no end record", source: "rounds", status: "ok", roundTrips: 1,
			usage:    "lower_bound 10, lower_bound 1, lower_bound 5, lower_bound 0.125",
			combined: "lower_bound 11, lower_bound 2, lower_bound 6, lower_bound 1.125",
		},
		{
			name: "a count the provider never reported is not a zero", end: eventPtr(childEnd(childA, "completed", 1, nil)),
			file: write(textMsg("user", "work"), eventRecord(events.KindModelResponse, events.ModelResponse{
				Provider: "openrouter", ModelID: "anthropic/claude-opus-5", OutputTokens: 9, Anomaly: []string{"usage_missing"},
			})),
			outcome: "completed", source: "file", status: "ok",
			usage:    "unavailable, lower_bound 9, unavailable, unavailable",
			combined: "lower_bound 1, lower_bound 10, lower_bound 1, lower_bound 1",
		},
		{
			name: "a reported zero stays known when the other count is missing", end: eventPtr(childEnd(childA, "completed", 1, nil)),
			file: write(textMsg("user", "work"), eventRecord(events.KindModelResponse, events.ModelResponse{
				Provider: "openrouter", ModelID: "anthropic/claude-opus-5", Anomaly: []string{"usage_missing"},
			}), usageRound(turn1, cachedTokens(0), nil, nil, nil)),
			outcome: "completed", source: "file", status: "ok", roundTrips: 1,
			usage:    "lower_bound 0, unavailable, unavailable, unavailable",
			combined: "lower_bound 1, lower_bound 1, lower_bound 1, lower_bound 1",
		},
		{
			name: "a reported zero is exact", end: eventPtr(childEnd(childA, "completed", 1, nil)),
			file:    write(textMsg("user", "work"), usageResponse(0, 0, cachedTokens(0), costUSD(0))),
			outcome: "completed", source: "file", status: "ok",
			usage: "exact 0, exact 0, exact 0, exact 0", combined: "exact 1, exact 1, exact 1, exact 1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			records := []sessions.Record{textMsg("user", "go"), childStart(childA, "")}
			if tt.end != nil {
				records = append(records, *tt.end)
			}
			path := writeSession(t, "source", append(records, usageResponse(1, 1, cachedTokens(1), costUSD(1))))
			if tt.file != nil {
				tt.file(t, path)
			}
			report := agentsOf(t, path)
			if len(report.Agents) != 1 {
				t.Fatalf("agents = %+v, want one row", report.Agents)
			}
			row := report.Agents[0]
			if row.Outcome != tt.outcome || row.UsageSource != tt.source || row.FileStatus != tt.status || row.File != childFilePath(path, childA) {
				t.Fatalf("row = %+v, want outcome %q source %q status %q", row, tt.outcome, tt.source, tt.status)
			}
			if (row.RequestsStarted == nil) != (tt.end == nil) {
				t.Fatalf("requests_started = %v, want it only with an end record", row.RequestsStarted)
			}
			roundTrips := -1
			if row.RoundTrips != nil {
				roundTrips = *row.RoundTrips
			}
			if roundTrips != tt.roundTrips {
				t.Fatalf("round_trips = %d, want %d (-1 is absent)", roundTrips, tt.roundTrips)
			}
			if got := row.String(); got != tt.usage {
				t.Fatalf("usage = %s, want %s", got, tt.usage)
			}
			if got := report.Combined.String(); got != tt.combined {
				t.Fatalf("combined = %s, want %s", got, tt.combined)
			}
			if section := agentsSection(t, runSummary(t, path)); !strings.Contains(section, childFilePath(path, childA)+" ("+tt.status+")\n") {
				t.Fatalf("the child row does not name its file and status %q:\n%s", tt.status, section)
			}
		})
	}
}

func eventPtr(ev sessions.Event) *sessions.Event { return &ev }

func failIfReadBlocks(t *testing.T, pipe string) {
	t.Helper()
	done, stopped := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(done); <-stopped })
	go func() {
		defer close(stopped)
		select {
		case <-done:
			return
		case <-time.After(2 * time.Second):
			t.Errorf("reading %s blocked", pipe)
		}
		for {
			if w, err := os.OpenFile(pipe, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
				_ = w.Close()
			}
			select {
			case <-done:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()
}

func TestSessionsSummary_RootTurnsAreCountedOnce(t *testing.T) {
	round := func(turnID string, input int64, cost float64) sessions.Record {
		return usageRound(turnID, cachedTokens(input), cachedTokens(1), cachedTokens(2), costUSD(cost))
	}
	response := usageResponse(100, 10, cachedTokens(20), costUSD(1))

	tests := []struct {
		name    string
		records []sessions.Record
		root    string
		totals  string
	}{
		{
			name:    "a completed turn records its last round after the response",
			records: []sessions.Record{textMsg("user", "a"), round(turn1, 40, 0.5), response, round(turn1, 60, 0.5), terminalEvent(turn1, ids.NewV7(), "completed", "", false)},
			root:    "exact 100, exact 10, exact 20, exact 1", totals: "100 10 exact [1 0 0]",
		},
		{
			name:    "a killed turn adds its rounds as a lower bound",
			records: []sessions.Record{textMsg("user", "a"), round(turn1, 40, 0.5), round(turn1, 60, 0.25)},
			root:    "lower_bound 100, lower_bound 2, lower_bound 4, lower_bound 0.75", totals: "100 2 lower_bound [0 2 0]",
		},
		{
			name: "a killed turn before a completed one-round turn",
			records: []sessions.Record{
				textMsg("user", "a"), round(turn1, 40, 0.5), round(turn1, 60, 0.25),
				textMsg("user", "b"), response, round(turn2, 100, 1), terminalEvent(turn2, ids.NewV7(), "completed", "", false),
			},
			root: "lower_bound 200, lower_bound 12, lower_bound 24, lower_bound 1.75", totals: "200 12 lower_bound [1 2 0]",
		},
		{
			name: "a message sent mid-turn does not split the turn",
			records: []sessions.Record{
				textMsg("user", "a"), round(turn1, 40, 0.5), textMsg("user", "also"), response, round(turn1, 60, 0.5),
			},
			root: "exact 100, exact 10, exact 20, exact 1", totals: "100 10 exact [1 0 0]",
		},
		{
			name: "a response after a mid-turn message with no round covers the round before it",
			records: []sessions.Record{
				textMsg("user", "a"), round(turn1, 40, 0.5), textMsg("user", "also"), response,
			},
			root: "exact 100, exact 10, exact 20, exact 1", totals: "100 10 exact [1 0 0]",
		},
		{
			name: "a killed turn in a file without per-round usage leaves the totals as they were",
			records: []sessions.Record{
				textMsg("user", "a"), roundTripEvent(turn1, ids.NewV7()), textMsg("user", "b"), response, roundTripEvent(turn2, ids.NewV7()),
			},
			root: "lower_bound 100, lower_bound 10, lower_bound 20, lower_bound 1", totals: "100 10 exact [1 0 0]",
		},
		{
			name: "a killed turn that reported nothing is a gap once rounds carry usage",
			records: []sessions.Record{
				textMsg("user", "a"), roundTripEvent(turn1, ids.NewV7()), textMsg("user", "b"), response, round(turn2, 100, 1),
			},
			root: "lower_bound 100, lower_bound 10, lower_bound 20, lower_bound 1", totals: "100 10 lower_bound [1 0 1]",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeSession(t, "turns", tt.records)
			report := agentsOf(t, path)
			if got := report.Root.String(); got != tt.root {
				t.Fatalf("root = %s, want %s", got, tt.root)
			}
			if got := report.Combined.String(); got != tt.root {
				t.Fatalf("combined = %s, want the root alone %s", got, tt.root)
			}
			tot := summaryJSONOf(t, path).Totals
			c := tot.CostUSD
			got := fmt.Sprintf("%d %d %s [%d %d %d]", tot.InputTokens, tot.OutputTokens, c.Availability, c.ReportedResponses, c.PartialResponses, c.OmittedResponses)
			if got != tt.totals {
				t.Fatalf("totals = %s, want %s", got, tt.totals)
			}
		})
	}
}

func TestSessionsSummary_Agents_RootOnly(t *testing.T) {
	out := runSummary(t, summaryFixturePath)
	want := "session: " + summaryFixturePath + "\nfolder: /proj\nExecution: not recorded\n\nagents:\n" +
		"  root  anthropic/claude-opus-5, openai/gpt-5.1-legacy, openai/gpt-5.5  input=1750  output=350  cached=≥ 1100  cost=unavailable\n" +
		"  combined  input=1750  output=350  cached=≥ 1100  cost=unavailable\n" +
		"\nshell and vcs execution records (tool_exec_end): 4 subjects, 5 invocations\n"
	if !strings.HasPrefix(out, want) {
		t.Fatalf("summary starts\n%s\nwant\n%s", out[:min(len(out), len(want))], want)
	}

	var report map[string]json.RawMessage
	if err := json.Unmarshal([]byte(runSummary(t, summaryFixturePath, "--json")), &report); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"agents": `[]`, "child_files_without_start": `[]`, "duplicate_invocation_ids": `[]`,
		"totals": `{"identified_turns":2,"identified_rounds":3,"terminated_rounds":2,"incomplete_rounds":1,` +
			`"round_trips":4,"legacy_round_trips":1,"provider_wall_ms":2700,"provider_models":[` +
			`{"provider":"anthropic","model_id":"claude-opus-5"},{"provider":"openai","model_id":"gpt-5.1-legacy"},` +
			`{"provider":"openai","model_id":"gpt-5.5"}],"model_responses":3,"input_tokens":1750,"output_tokens":350,` +
			`"cached_input_tokens":{"availability":"lower_bound","tokens":1100,"reported_responses":1,"partial_responses":1,"omitted_responses":1},` +
			`"cost_usd":{"availability":"unavailable","reported_responses":0,"partial_responses":0,"omitted_responses":3},` +
			`"approval_wait_ms":0,"approval_requests":0,"approval_waits_cancelled":0}`,
	} {
		var compact bytes.Buffer
		if err := json.Compact(&compact, report[key]); err != nil {
			t.Fatal(err)
		}
		if got := compact.String(); got != want {
			t.Fatalf("%s = %s, want %s", key, got, want)
		}
	}
}

func TestSessionsSummary_Agents_CombinedCost(t *testing.T) {
	interleaved := func(root *float64) []sessions.Record {
		return []sessions.Record{
			textMsg("user", "go"), childStart(childA, ""), childStart(childB, ""),
			childEnd(childB, "completed", 1, nil), childEnd(childA, "completed", 1, nil),
			usageResponse(1, 1, nil, root),
		}
	}
	tests := []struct {
		name        string
		root, a, b  *float64
		wantA, want string
	}{
		{"every part exact, one a reported zero", costUSD(0.5), costUSD(0.25), costUSD(0), "cost=$0.25", "cost=$0.75"},
		{"decimal sums show no float noise", costUSD(0.1), costUSD(0.2), costUSD(0), "cost=$0.2", "cost=$0.3"},
		{"an unknown root cost", nil, costUSD(0.25), costUSD(0.5), "cost=$0.25", "cost=≥ $0.75"},
		{"nothing reported a cost", nil, nil, nil, "cost=unavailable", "cost=unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeSession(t, "combined", interleaved(tt.root))
			writeChildFile(t, path, childA, textMsg("user", "a"), usageResponse(1, 1, nil, tt.a))
			writeChildFile(t, path, childB, textMsg("user", "b"), usageResponse(1, 1, nil, tt.b))
			lines := strings.Split(agentsSection(t, runSummary(t, path)), "\n")
			if len(lines) != 5 || !strings.Contains(lines[1], childA) || !strings.Contains(lines[1], tt.wantA+"  ") {
				t.Fatalf("agents = %q, want child %s second with %s", lines, childA, tt.wantA)
			}
			if want := "  combined  input=3  output=3  cached=unavailable  " + tt.want; lines[3] != want {
				t.Fatalf("combined line = %q, want %q", lines[3], want)
			}
		})
	}
}

func TestSessionsSummary_Agents_TokenSumsBeyondInt64AreLowerBounds(t *testing.T) {
	all := func(tokens int64) sessions.Record {
		return usageResponse(tokens, tokens, cachedTokens(tokens), costUSD(0.25))
	}
	tests := []struct {
		name         string
		root         []sessions.Record
		child        int64
		wantRoot     string
		wantCombined string
	}{
		{"a sum at the limit is exact", []sessions.Record{all(math.MaxInt64 - 1)}, 1, "9223372036854775806", "9223372036854775807"},
		{"a child past the limit", []sessions.Record{all(math.MaxInt64)}, 1, "9223372036854775807", "≥ 9223372036854775807"},
		{"a small root and a child at the limit", []sessions.Record{all(1)}, math.MaxInt64, "1", "≥ 9223372036854775807"},
		{"one file past the limit", []sessions.Record{all(math.MaxInt64), all(1)}, 1, "≥ 9223372036854775807", "≥ 9223372036854775807"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeSession(t, "limit", append([]sessions.Record{textMsg("user", "go"), childStart(childA, "")}, tt.root...))
			writeChildFile(t, path, childA, textMsg("user", "work"), all(tt.child))
			report := agentsOf(t, path)
			section := agentsSection(t, runSummary(t, path))
			for _, row := range []struct {
				label, tokens string
				usage         usageJSON
			}{{"root  openrouter/anthropic/claude-opus-5", tt.wantRoot, report.Root}, {"combined", tt.wantCombined, report.Combined}} {
				if want := fmt.Sprintf("  %s  input=%[2]s  output=%[2]s  cached=%[2]s  cost=$", row.label, row.tokens); !strings.Contains(section, want) {
					t.Errorf("agents section missing %q:\n%s", want, section)
				}
				want := amountJSON{Availability: "exact", Tokens: json.Number(row.tokens)}
				if tokens, ok := strings.CutPrefix(row.tokens, "≥ "); ok {
					want = amountJSON{Availability: "lower_bound", Tokens: json.Number(tokens)}
				}
				if row.usage.Input != want || row.usage.Output != want || row.usage.Cached != want {
					t.Errorf("%s = %s, want every token count %+v", row.label, row.usage, want)
				}
			}
		})
	}
}

func TestSessionsSummary_Agents_UpstreamProviderComesFromEveryCompleteRecord(t *testing.T) {
	response := func(upstream string) sessions.Record {
		return eventRecord(events.KindModelResponse, events.ModelResponse{
			Provider: "openrouter", ModelID: "anthropic/claude-opus-5", InputTokens: 1, OutputTokens: 1, Anomaly: []string{}, UpstreamProvider: upstream,
		})
	}
	round := func(upstream string) sessions.Record {
		return eventRecord(events.KindProviderRoundTrip, events.ProviderRoundTrip{
			Provider: "openrouter", ModelID: "anthropic/claude-opus-5", DurationMs: 10, TurnID: turn1, RoundID: ids.NewV7(), UpstreamProvider: upstream,
		})
	}
	tests := []struct {
		name    string
		records []sessions.Record
		torn    bool
		want    string
	}{
		{"a response before a torn final round", []sessions.Record{response("Anthropic"), round("Anthropic")}, true, "Anthropic"},
		{"a response alone", []sessions.Record{response("Anthropic")}, false, "Anthropic"},
		{"a later round without a provider", []sessions.Record{response("Anthropic"), round("")}, false, "Anthropic"},
		{"a round before a response without a provider", []sessions.Record{round("Bedrock"), response("")}, false, "Bedrock"},
		{"the latest named provider", []sessions.Record{round("Bedrock"), response("Anthropic")}, false, "Anthropic"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeSession(t, "upstream", []sessions.Record{textMsg("user", "go"), childStart(childA, "")})
			file := writeChildFile(t, path, childA, append([]sessions.Record{textMsg("user", "work")}, tt.records...)...)
			if tt.torn {
				info, err := os.Stat(file)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Truncate(file, info.Size()-20); err != nil {
					t.Fatal(err)
				}
			}
			row := agentsOf(t, path).Agents[0]
			if row.UpstreamProvider != tt.want || row.FileStatus != "ok" {
				t.Fatalf("row = %+v, want upstream provider %q from a readable file", row, tt.want)
			}
			if tt.torn && *row.RoundTrips != 0 {
				t.Fatalf("round_trips = %d, want the torn round left out", *row.RoundTrips)
			}
			if section := agentsSection(t, runSummary(t, path)); !strings.Contains(section, "  upstream="+tt.want+"  ") {
				t.Fatalf("agents section missing upstream %q:\n%s", tt.want, section)
			}
		})
	}
}

func TestSessionsSummary_Agents_UnmatchedFileAndRepeatedStart(t *testing.T) {
	path := writeSession(t, "odd", []sessions.Record{
		textMsg("user", "go"), childStart(childA, ""), childStart(childA, ""), childStart(childA, ""),
		childEnd(childA, "completed", 1, nil), usageResponse(1, 1, nil, costUSD(0.5)),
	})
	writeChildFile(t, path, childA, textMsg("user", "a"), usageResponse(1, 1, nil, costUSD(0.25)))
	stray := writeChildFile(t, path, "stray\x1b[2J", textMsg("user", "b"), usageResponse(1, 1, nil, costUSD(8)))

	report := agentsOf(t, path)
	if len(report.Agents) != 1 || len(report.DuplicateIDs) != 1 || report.DuplicateIDs[0] != childA {
		t.Fatalf("agents = %+v duplicates = %q, want one row and one repeated id", report.Agents, report.DuplicateIDs)
	}
	if len(report.WithoutStart) != 1 || report.WithoutStart[0] != stray {
		t.Fatalf("files without a start = %q, want %q", report.WithoutStart, stray)
	}
	section := agentsSection(t, runSummary(t, path))
	for _, want := range []string{
		"  combined  input=≥ 2  output=≥ 2  cached=unavailable  cost=≥ $0.75\n",
		"  note: child agent " + childA + " has more than one child_agent_start record; it is counted once.\n",
		"  note: child agent file " + strings.ReplaceAll(stray, "\x1b", `\x1B`) + " has no child_agent_start record; its usage is not in combined.\n",
	} {
		if !strings.Contains(section, want) {
			t.Fatalf("agents section missing %q:\n%s", want, section)
		}
	}
}

func TestSessionsSummary_Agents_RecordedTextCannotWriteTerminalControls(t *testing.T) {
	start := childStart(childA, "")
	start.Payload = json.RawMessage(strings.NewReplacer(
		`"openrouter"`, `"p\u001b[1m"`, `"anthropic/claude-opus-5"`, `"m\nroot"`, `"declared_paths"`, `"effort":"e\u001b","declared_paths"`,
	).Replace(string(start.Payload)))
	path := writeSession(t, "controls", []sessions.Record{
		textMsg("user", "go"), start,
		childEnd(childA, "completed", 1, func(e *events.ChildAgentEnd) { e.UpstreamProvider = "u\x1b" }),
		eventRecord(events.KindModelResponse, events.ModelResponse{Provider: "r\x1b", ModelID: "x", Anomaly: []string{}}),
	})
	section := agentsSection(t, runSummary(t, path))
	if strings.Contains(section, "\x1b") || strings.Count(section, "\n") != 3 {
		t.Fatalf("recorded text reached the terminal unescaped: %q", section)
	}
	for _, want := range []string{`root  r\x1B/x`, `p\x1B[1m/m\x0Aroot  effort=e\x1B`, `upstream=u\x1B`} {
		if !strings.Contains(section, want) {
			t.Fatalf("agents section missing %q: %q", want, section)
		}
	}
}

func TestSessionsSummary_Agents_CallersThatCannotBeParentsKeepTheirRows(t *testing.T) {
	path := writeSession(t, "cycle", []sessions.Record{textMsg("user", "go"), childStart(childA, childB), childStart(childB, childA)})
	section := agentsSection(t, runSummary(t, path))
	for _, want := range []string{"\n    child " + childA + "  ", "\n      child " + childB + "  ", "caller=" + childB, "requests=unknown  round_trips=unknown  no end record"} {
		if !strings.Contains(section, want) {
			t.Fatalf("agents section missing %q:\n%s", want, section)
		}
	}
}

func TestSessionsSummary_Agents_FailureShownOnlyWhenTheChildEndedOnIt(t *testing.T) {
	tests := []struct {
		name, reason, phase string
		status              *int64
		want, wantPhase     string
	}{
		{"failed on an HTTP refusal", "failed", "http", cachedTokens(402), "failed  http 402  input", "http"},
		{"failed before any status", "failed", "dial", nil, "failed  failure_phase=dial  input", "dial"},
		{"completed after an HTTP failure", "completed", "http", cachedTokens(429), "completed  input", ""},
		{"cancelled after an HTTP failure", "cancelled", "http", cachedTokens(429), "cancelled  input", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeSession(t, "failure", []sessions.Record{
				textMsg("user", "go"), childStart(childA, ""),
				childEnd(childA, tt.reason, 1, func(e *events.ChildAgentEnd) { e.FailurePhase, e.HTTPStatus = tt.phase, tt.status }),
			})
			if section := agentsSection(t, runSummary(t, path)); !strings.Contains(section, tt.want) {
				t.Fatalf("agents section missing %q:\n%s", tt.want, section)
			}
			if row := agentsOf(t, path).Agents[0]; row.FailurePhase != tt.wantPhase || (row.HTTPStatus != 0) != (tt.wantPhase == "http") {
				t.Fatalf("row = %+v, want failure phase %q", row, tt.wantPhase)
			}
		})
	}
}
