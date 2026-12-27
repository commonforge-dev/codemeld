package sessionreport

import (
	"encoding/json"
	"errors"
	"math"
	"sort"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/sessions"
)

const (
	cachedUnavailable = "unavailable"
	cachedExact       = "exact"
	cachedLowerBound  = "lower_bound"
)

const structuredReadSuccess = "success"

const promptWaitCancelled = "cancelled"

type shellExecRow struct {
	SubjectKind string `json:"subject_kind"`
	Subject     string `json:"subject"`
	Invocations int    `json:"invocations"`
	Failures    int    `json:"failures"`
	DurationMs  int64  `json:"duration_ms"`
}

type outcomeCount struct {
	Outcome string `json:"outcome"`
	Count   int    `json:"count"`
}

type structuredReadRow struct {
	ToolName    string         `json:"tool_name"`
	Invocations int            `json:"invocations"`
	NonSuccess  int            `json:"non_success"`
	Outcomes    []outcomeCount `json:"outcomes"`
	DurationMs  int64          `json:"duration_ms"`
}

type pathScopeRow struct {
	PathScope string   `json:"path_scope"`
	Starts    int      `json:"starts"`
	UsedBy    []string `json:"used_by"`
}

type providerModelPair struct {
	Provider string `json:"provider"`
	ModelID  string `json:"model_id"`
}

type cachedTokenTotal struct {
	Availability      string `json:"availability"`
	Tokens            *int64 `json:"tokens,omitempty"`
	ReportedResponses int    `json:"reported_responses"`
	PartialResponses  int    `json:"partial_responses"`
	OmittedResponses  int    `json:"omitted_responses"`
}

type costTotal struct {
	Availability      string   `json:"availability"`
	USD               *float64 `json:"usd,omitempty"`
	ReportedResponses int      `json:"reported_responses"`
	PartialResponses  int      `json:"partial_responses"`
	OmittedResponses  int      `json:"omitted_responses"`
}

type summaryTotals struct {
	IdentifiedTurns   int                 `json:"identified_turns"`
	IdentifiedRounds  int                 `json:"identified_rounds"`
	TerminatedRounds  int                 `json:"terminated_rounds"`
	IncompleteRounds  int                 `json:"incomplete_rounds"`
	RoundTrips        int                 `json:"round_trips"`
	LegacyRoundTrips  int                 `json:"legacy_round_trips"`
	ProviderWallMs    int64               `json:"provider_wall_ms"`
	ProviderModels    []providerModelPair `json:"provider_models"`
	ModelResponses    int                 `json:"model_responses"`
	InputTokens       int64               `json:"input_tokens"`
	OutputTokens      int64               `json:"output_tokens"`
	CachedInputTokens cachedTokenTotal    `json:"cached_input_tokens"`
	CostUSD           costTotal           `json:"cost_usd"`

	ApprovalWaitMs         int64 `json:"approval_wait_ms"`
	ApprovalRequests       int   `json:"approval_requests"`
	ApprovalWaitsCancelled int   `json:"approval_waits_cancelled"`
	approvalWaitEvents     int
}

type executionRow struct {
	Capability string `json:"capability"`
	Reason     string `json:"reason,omitempty"`
}

type summaryReport struct {
	Session   string        `json:"session"`
	Folder    string        `json:"folder"`
	Execution *executionRow `json:"execution"`

	Root                   agentUsage `json:"root"`
	Agents                 []agentRow `json:"agents"`
	Combined               agentUsage `json:"combined"`
	ChildFilesWithoutStart []string   `json:"child_files_without_start"`
	DuplicateInvocationIDs []string   `json:"duplicate_invocation_ids"`

	ShellExec       []shellExecRow      `json:"shell_exec"`
	StructuredReads []structuredReadRow `json:"structured_reads"`
	PathScopes      []pathScopeRow      `json:"path_scopes"`
	Totals          summaryTotals       `json:"totals"`
}

type waitInterval struct {
	start, end int64
}

type execKey struct {
	subjectKind string
	subject     string
}

type shellExecAgg struct {
	invocations int
	failures    int
	durationMs  int64
}

type structuredReadAgg struct {
	invocations int
	nonSuccess  int
	durationMs  int64
	outcomes    map[string]int
}

type pathScopeAgg struct {
	starts int
	usedBy map[string]bool
}

type cachedAccumulator struct {
	tokens   int64
	reported int
	partial  int
	omitted  int
}

func (c *cachedAccumulator) add(tokens *int64, partial bool) {
	if tokens == nil {
		c.omitted++
		return
	}
	if *tokens > math.MaxInt64-c.tokens {
		c.tokens = math.MaxInt64
		c.partial++
		return
	}
	c.tokens += *tokens
	if partial {
		c.partial++
		return
	}
	c.reported++
}

func (c *cachedAccumulator) total() cachedTokenTotal {
	t := cachedTokenTotal{
		ReportedResponses: c.reported,
		PartialResponses:  c.partial,
		OmittedResponses:  c.omitted,
	}
	if c.reported == 0 && c.partial == 0 {
		t.Availability = cachedUnavailable
		return t
	}
	tokens := c.tokens
	t.Tokens = &tokens
	if c.partial == 0 && c.omitted == 0 {
		t.Availability = cachedExact
		return t
	}
	t.Availability = cachedLowerBound
	return t
}

type costAccumulator struct {
	usd      float64
	reported int
	partial  int
	omitted  int
}

func (c *costAccumulator) add(usd *float64, partial bool) {
	if usd == nil {
		c.omitted++
		return
	}
	if math.IsInf(c.usd+*usd, 0) {
		c.partial++
		return
	}
	c.usd += *usd
	if partial {
		c.partial++
		return
	}
	c.reported++
}

func (c *costAccumulator) total() costTotal {
	t := costTotal{
		ReportedResponses: c.reported,
		PartialResponses:  c.partial,
		OmittedResponses:  c.omitted,
	}
	if c.reported == 0 && c.partial == 0 {
		t.Availability = cachedUnavailable
		return t
	}
	usd := c.usd
	t.USD = &usd
	if c.partial == 0 && c.omitted == 0 {
		t.Availability = cachedExact
		return t
	}
	t.Availability = cachedLowerBound
	return t
}

func BuildSummaryReport(path string, sess *sessions.Session) (summaryReport, error) {
	return BuildCheckedSummaryReport(path, sess, func(string, string) error { return nil })
}

func BuildCheckedSummaryReport(path string, sess *sessions.Session, check func(folder, file string) error) (summaryReport, error) {
	shell := map[execKey]*shellExecAgg{}
	reads := map[string]*structuredReadAgg{}
	scopes := map[string]*pathScopeAgg{}
	pairs := map[providerModelPair]bool{}
	turnIDs := map[string]bool{}
	roundIDs := map[RoundKey]bool{}
	totals := summaryTotals{}
	var execution *executionRow
	var waits []waitInterval

	for _, rec := range sess.Records {
		ev, ok := rec.(sessions.Event)
		if !ok {
			continue
		}
		switch ev.Kind {
		case events.KindToolExecEnd:
			var p events.ToolExecEnd
			if json.Unmarshal(ev.Payload, &p) != nil {
				continue
			}
			key := execKey{p.SubjectKind, p.Subject}
			agg := shell[key]
			if agg == nil {
				agg = &shellExecAgg{}
				shell[key] = agg
			}
			agg.invocations++
			agg.durationMs += p.DurationMs
			if p.ExitCode != 0 {
				agg.failures++
			}
		case events.KindStructuredReadEnd:
			var p events.StructuredReadEnd
			if json.Unmarshal(ev.Payload, &p) != nil {
				continue
			}
			agg := reads[p.ToolName]
			if agg == nil {
				agg = &structuredReadAgg{outcomes: map[string]int{}}
				reads[p.ToolName] = agg
			}
			agg.invocations++
			agg.durationMs += p.DurationMs
			agg.outcomes[p.Outcome]++
			if p.Outcome != structuredReadSuccess {
				agg.nonSuccess++
			}
		case events.KindToolExecStart:
			var p events.ToolExecStart
			if json.Unmarshal(ev.Payload, &p) != nil {
				continue
			}
			addScopeStart(scopes, p.PathScope, p.Subject)
		case events.KindStructuredReadStart:
			var p events.StructuredReadStart
			if json.Unmarshal(ev.Payload, &p) != nil {
				continue
			}
			addScopeStart(scopes, p.PathScope, p.ToolName)
		case events.KindProviderRoundTrip:
			var p events.ProviderRoundTrip
			if json.Unmarshal(ev.Payload, &p) != nil {
				continue
			}
			totals.RoundTrips++
			totals.ProviderWallMs += p.DurationMs
			pairs[providerModelPair{p.Provider, p.ModelID}] = true
			if p.TurnID == "" || p.RoundID == "" {
				totals.LegacyRoundTrips++
				continue
			}
			turnIDs[p.TurnID] = true
			roundIDs[RoundKey{TurnID: p.TurnID, RoundID: p.RoundID}] = true
		case events.KindTurnTerminal:
			var p events.TurnTerminal
			if json.Unmarshal(ev.Payload, &p) != nil {
				continue
			}
			if p.TurnID != "" {
				turnIDs[p.TurnID] = true
			}
		case events.KindModelResponse:
			var p events.ModelResponse
			if json.Unmarshal(ev.Payload, &p) != nil {
				continue
			}
			totals.ModelResponses++
			pairs[providerModelPair{p.Provider, p.ModelID}] = true
		case events.KindExecutionCapability:
			var p events.ExecutionCapability
			if json.Unmarshal(ev.Payload, &p) != nil {
				continue
			}
			execution = &executionRow{Capability: p.Capability, Reason: p.Reason}
		case events.KindPermissionPromptWait:
			var p events.PermissionPromptWait
			if json.Unmarshal(ev.Payload, &p) != nil {
				continue
			}
			end := ev.Timestamp.UnixMilli()
			if end < math.MinInt64+p.WaitedMs {
				return summaryReport{}, errApprovalWaitRange
			}
			waits = append(waits, waitInterval{start: end - p.WaitedMs, end: end})
			if totals.ApprovalRequests > math.MaxInt-p.Prompts {
				return summaryReport{}, errApprovalWaitRange
			}
			totals.ApprovalRequests += p.Prompts
			if p.Ended == promptWaitCancelled {
				totals.ApprovalWaitsCancelled++
			}
		}
	}

	terminated := TerminatedRounds(sess)
	for key := range roundIDs {
		if terminated[key] {
			totals.TerminatedRounds++
		}
	}
	totals.IdentifiedTurns = len(turnIDs)
	totals.IdentifiedRounds = len(roundIDs)
	totals.IncompleteRounds = totals.IdentifiedRounds - totals.TerminatedRounds
	totals.ProviderModels = sortedProviderModels(pairs)
	usage := readStreamUsage(sess.Records)
	cached, cost := usage.cached, usage.cost
	if !usage.roundUsage {
		// A session recorded before rounds carried usage keeps totals scoped to its responses.
		cached.omitted -= usage.uncoveredRounds
		cost.omitted -= usage.uncoveredRounds
	}
	totals.InputTokens = usage.input.tokens
	totals.OutputTokens = usage.output.tokens
	totals.CachedInputTokens = cached.total()
	totals.CostUSD = cost.total()
	waitMs, ok := unionMs(waits)
	if !ok {
		return summaryReport{}, errApprovalWaitRange
	}
	totals.ApprovalWaitMs = waitMs
	totals.approvalWaitEvents = len(waits)

	root := usage.amounts()
	children, err := readChildAgents(path, sess, check)
	if err != nil {
		return summaryReport{}, err
	}
	return summaryReport{
		Session:                path,
		Folder:                 sess.Metadata.Folder,
		Execution:              execution,
		Root:                   root,
		Agents:                 children.rows,
		Combined:               combinedUsage(root, children),
		ChildFilesWithoutStart: children.unmatchedFiles,
		DuplicateInvocationIDs: children.duplicateIDs,
		ShellExec:              shellExecRows(shell),
		StructuredReads:        structuredReadRows(reads),
		PathScopes:             pathScopeRows(scopes),
		Totals:                 totals,
	}, nil
}

var errApprovalWaitRange = errors.New("permission-prompt wait totals exceed the representable range")

func unionMs(spans []waitInterval) (int64, bool) {
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var total, covered int64
	for i, s := range spans {
		var add int64
		switch {
		case i == 0 || s.start > covered:
			add = s.end - s.start
		case s.end > covered:
			add = s.end - covered
		default:
			continue
		}
		if total > math.MaxInt64-add {
			return 0, false
		}
		total += add
		covered = s.end
	}
	return total, true
}

func addScopeStart(scopes map[string]*pathScopeAgg, scope, usedBy string) {
	agg := scopes[scope]
	if agg == nil {
		agg = &pathScopeAgg{usedBy: map[string]bool{}}
		scopes[scope] = agg
	}
	agg.starts++
	agg.usedBy[usedBy] = true
}

func shellExecRows(shell map[execKey]*shellExecAgg) []shellExecRow {
	rows := make([]shellExecRow, 0, len(shell))
	for key, agg := range shell {
		rows = append(rows, shellExecRow{
			SubjectKind: key.subjectKind,
			Subject:     key.subject,
			Invocations: agg.invocations,
			Failures:    agg.failures,
			DurationMs:  agg.durationMs,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Invocations != b.Invocations {
			return a.Invocations > b.Invocations
		}
		if a.SubjectKind != b.SubjectKind {
			return a.SubjectKind < b.SubjectKind
		}
		return a.Subject < b.Subject
	})
	return rows
}

func structuredReadRows(reads map[string]*structuredReadAgg) []structuredReadRow {
	rows := make([]structuredReadRow, 0, len(reads))
	for tool, agg := range reads {
		rows = append(rows, structuredReadRow{
			ToolName:    tool,
			Invocations: agg.invocations,
			NonSuccess:  agg.nonSuccess,
			Outcomes:    outcomeCounts(agg.outcomes),
			DurationMs:  agg.durationMs,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Invocations != b.Invocations {
			return a.Invocations > b.Invocations
		}
		return a.ToolName < b.ToolName
	})
	return rows
}

func outcomeCounts(counts map[string]int) []outcomeCount {
	out := make([]outcomeCount, 0, len(counts))
	for outcome, n := range counts {
		out = append(out, outcomeCount{Outcome: outcome, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Outcome < out[j].Outcome
	})
	return out
}

func pathScopeRows(scopes map[string]*pathScopeAgg) []pathScopeRow {
	rows := make([]pathScopeRow, 0, len(scopes))
	for scope, agg := range scopes {
		usedBy := make([]string, 0, len(agg.usedBy))
		for s := range agg.usedBy {
			usedBy = append(usedBy, s)
		}
		sort.Strings(usedBy)
		rows = append(rows, pathScopeRow{PathScope: scope, Starts: agg.starts, UsedBy: usedBy})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Starts != rows[j].Starts {
			return rows[i].Starts > rows[j].Starts
		}
		return rows[i].PathScope < rows[j].PathScope
	})
	return rows
}

func sortedProviderModels(pairs map[providerModelPair]bool) []providerModelPair {
	out := make([]providerModelPair, 0, len(pairs))
	for p := range pairs {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Provider != out[j].Provider {
			return out[i].Provider < out[j].Provider
		}
		return out[i].ModelID < out[j].ModelID
	})
	return out
}
