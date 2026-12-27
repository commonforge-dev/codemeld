package sessionreport

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"codemeld.dev/codemeld/internal/permissions"
)

func RenderSummaryHuman(w io.Writer, r summaryReport) {
	_, _ = fmt.Fprintf(w, "session: %s\n", r.Session)
	_, _ = fmt.Fprintf(w, "folder: %s\n", r.Folder)
	_, _ = fmt.Fprintf(w, "Execution: %s\n", formatExecution(r.Execution))
	renderAgents(w, r)
	renderShellExec(w, r.ShellExec)
	renderStructuredReads(w, r.StructuredReads)
	_, _ = fmt.Fprintln(w, "\nother structured tool calls record no durable start/end pair, so they are absent from both")
	_, _ = fmt.Fprintln(w, "tables rather than counted as zero.")
	renderPathScopes(w, r.PathScopes)
	renderSummaryTotals(w, r.Totals)
}

func renderAgents(w io.Writer, r summaryReport) {
	esc := permissions.SingleLineControlEscape
	_, _ = fmt.Fprintln(w, "\nagents:")
	_, _ = fmt.Fprintf(w, "  root  %s  %s\n", esc(formatProviderModels(r.Totals.ProviderModels)), formatAgentUsage(r.Root))
	children := map[string][]agentRow{}
	listed := map[string]bool{}
	for _, row := range r.Agents {
		// A caller starts before the child it calls, so an unlisted or later caller is no parent.
		parent := ""
		if listed[row.CallerInvocationID] {
			parent = row.CallerInvocationID
		}
		children[parent] = append(children[parent], row)
		listed[row.InvocationID] = true
	}
	renderChildAgents(w, children, "", "    ")
	_, _ = fmt.Fprintf(w, "  combined  %s\n", formatAgentUsage(r.Combined))
	for _, id := range r.DuplicateInvocationIDs {
		_, _ = fmt.Fprintf(w, "  note: child agent %s has more than one child_agent_start record; it is counted once.\n", id)
	}
	for _, file := range r.ChildFilesWithoutStart {
		_, _ = fmt.Fprintf(w, "  note: child agent file %s has no child_agent_start record; its usage is not in combined.\n", esc(file))
	}
}

func renderChildAgents(w io.Writer, children map[string][]agentRow, parent, indent string) {
	esc := permissions.SingleLineControlEscape
	for _, row := range children[parent] {
		line := fmt.Sprintf("%schild %s  %s/%s", indent, row.InvocationID, esc(row.Provider), esc(row.ModelID))
		if row.Effort != "" {
			line += "  effort=" + esc(row.Effort)
		}
		if row.ModelChosen {
			line += "  model_chosen=true"
		}
		caller, requests, roundTrips := "root", "unknown", "unknown"
		if row.CallerInvocationID != "" {
			caller = row.CallerInvocationID
		}
		if row.RequestsStarted != nil {
			requests = strconv.FormatInt(*row.RequestsStarted, 10)
		}
		if row.RoundTrips != nil {
			roundTrips = strconv.Itoa(*row.RoundTrips)
		}
		line += fmt.Sprintf("  caller=%s  requests=%s  round_trips=%s  %s", caller, requests, roundTrips, row.Outcome)
		if row.FailurePhase == "http" && row.HTTPStatus != nil {
			line += fmt.Sprintf("  http %d", *row.HTTPStatus)
		} else if row.FailurePhase != "" {
			line += "  failure_phase=" + row.FailurePhase
		}
		if row.UpstreamProvider != "" {
			line += "  upstream=" + esc(row.UpstreamProvider)
		}
		_, _ = fmt.Fprintf(w, "%s  %s  usage_source=%q  file=%s (%s)\n",
			line, formatAgentUsage(row.agentUsage), row.UsageSource, esc(row.File), row.FileStatus)
		renderChildAgents(w, children, row.InvocationID, indent+"  ")
	}
}

func formatAgentUsage(u agentUsage) string {
	cost := "unavailable"
	if u.CostUSD.USD != nil {
		cost = lowerBoundMark(u.CostUSD.Availability) + "$" + strconv.FormatFloat(*u.CostUSD.USD, 'g', 12, 64)
	}
	return fmt.Sprintf("input=%s  output=%s  cached=%s  cost=%s",
		formatTokens(u.InputTokens), formatTokens(u.OutputTokens), formatTokens(u.CachedInputTokens), cost)
}

func formatTokens(t tokenAmount) string {
	if t.Tokens == nil {
		return "unavailable"
	}
	return lowerBoundMark(t.Availability) + strconv.FormatInt(*t.Tokens, 10)
}

func lowerBoundMark(availability string) string {
	if availability == cachedLowerBound {
		return "≥ "
	}
	return ""
}

func formatExecution(e *executionRow) string {
	if e == nil {
		return "not recorded"
	}
	if e.Reason != "" {
		return fmt.Sprintf("%s (%s)", e.Capability, e.Reason)
	}
	return e.Capability
}

func renderShellExec(w io.Writer, rows []shellExecRow) {
	invocations, failures, duration := 0, 0, int64(0)
	for _, row := range rows {
		invocations += row.Invocations
		failures += row.Failures
		duration += row.DurationMs
	}
	_, _ = fmt.Fprintf(w, "\nshell and vcs execution records (tool_exec_end): %d subjects, %d invocations\n", len(rows), invocations)
	if len(rows) == 0 {
		_, _ = fmt.Fprintln(w, "  (none)  invocations=0  failed=0  duration_ms=0")
		_, _ = fmt.Fprintln(w, "  note: this session recorded no tool_exec_end records.")
		return
	}
	for i, row := range rows {
		_, _ = fmt.Fprintf(w, "  %d. %s  %s  invocations=%d  failed=%d  duration_ms=%d\n",
			i+1, row.SubjectKind, row.Subject, row.Invocations, row.Failures, row.DurationMs)
	}
	_, _ = fmt.Fprintf(w, "  totals: invocations=%d  failed=%d  duration_ms=%d (failed means a non-zero exit code)\n",
		invocations, failures, duration)
}

func renderStructuredReads(w io.Writer, rows []structuredReadRow) {
	invocations, nonSuccess, duration := 0, 0, int64(0)
	for _, row := range rows {
		invocations += row.Invocations
		nonSuccess += row.NonSuccess
		duration += row.DurationMs
	}
	_, _ = fmt.Fprintf(w, "\nallowlisted structured read execution records (structured_read_end): %d tools, %d invocations\n",
		len(rows), invocations)
	if len(rows) == 0 {
		_, _ = fmt.Fprintln(w, "  (none)  invocations=0  non_success=0  duration_ms=0")
		_, _ = fmt.Fprintln(w, "  note: this session recorded no structured_read_end records.")
		return
	}
	for i, row := range rows {
		_, _ = fmt.Fprintf(w, "  %d. %s  invocations=%d  non_success=%d  outcomes=%s  duration_ms=%d\n",
			i+1, row.ToolName, row.Invocations, row.NonSuccess, formatOutcomes(row.Outcomes), row.DurationMs)
	}
	_, _ = fmt.Fprintf(w, "  totals: invocations=%d  non_success=%d  duration_ms=%d (a read records a closed outcome, never an exit code)\n",
		invocations, nonSuccess, duration)
}

func formatOutcomes(outcomes []outcomeCount) string {
	parts := make([]string, 0, len(outcomes))
	for _, o := range outcomes {
		parts = append(parts, fmt.Sprintf("%s:%d", o.Outcome, o.Count))
	}
	return strings.Join(parts, ",")
}

func renderPathScopes(w io.Writer, rows []pathScopeRow) {
	starts := 0
	for _, row := range rows {
		starts += row.Starts
	}
	_, _ = fmt.Fprintf(w, "\npermission path scopes (tool_exec_start and structured_read_start): %d scopes, %d starts\n",
		len(rows), starts)
	_, _ = fmt.Fprintln(w, "these are the directory scopes those execution records were authorized against, not the files")
	_, _ = fmt.Fprintln(w, "the session changed: a session records no edited-file list.")
	if len(rows) == 0 {
		_, _ = fmt.Fprintln(w, "  (none)  starts=0")
		_, _ = fmt.Fprintln(w, "  note: this session recorded no tool_exec_start or structured_read_start records.")
		return
	}
	for i, row := range rows {
		_, _ = fmt.Fprintf(w, "  %d. %s  starts=%d  used_by=%s\n", i+1, row.PathScope, row.Starts, strings.Join(row.UsedBy, ","))
	}
	_, _ = fmt.Fprintln(w, "  a scope's start count can exceed the matching table's invocation count: the start is recorded")
	_, _ = fmt.Fprintln(w, "  before the call runs, so a process that stopped mid-call leaves a start with no end.")
}

func renderSummaryTotals(w io.Writer, t summaryTotals) {
	_, _ = fmt.Fprintln(w, "\ntotals:")
	_, _ = fmt.Fprintf(w, "  identified turns: %d\n", t.IdentifiedTurns)
	_, _ = fmt.Fprintf(w, "  identified rounds: %d (terminated: %d, incomplete: %d)\n",
		t.IdentifiedRounds, t.TerminatedRounds, t.IncompleteRounds)
	_, _ = fmt.Fprintf(w, "  provider round trips: %d (legacy, without turn/round ids: %d)\n", t.RoundTrips, t.LegacyRoundTrips)
	_, _ = fmt.Fprintf(w, "  provider wall time: %d ms\n", t.ProviderWallMs)
	_, _ = fmt.Fprintf(w, "  provider/model pairs: %s\n", formatProviderModels(t.ProviderModels))
	_, _ = fmt.Fprintf(w, "  model responses: %d\n", t.ModelResponses)
	_, _ = fmt.Fprintf(w, "  input tokens: %d\n", t.InputTokens)
	_, _ = fmt.Fprintf(w, "  output tokens: %d\n", t.OutputTokens)
	_, _ = fmt.Fprintf(w, "  cached input tokens: %s\n", formatCached(t.CachedInputTokens))
	_, _ = fmt.Fprintf(w, "  cost (provider-reported, USD): %s\n", formatCost(t.CostUSD))
	if t.approvalWaitEvents > 0 {
		_, _ = fmt.Fprintf(w, "  permission-prompt wait: %d ms across %d requests (%d waits cancelled)\n",
			t.ApprovalWaitMs, t.ApprovalRequests, t.ApprovalWaitsCancelled)
	}
	_, _ = fmt.Fprintln(w, "\na terminated round is one a turn_terminal closed, whatever that outcome was — a cancelled or")
	_, _ = fmt.Fprintln(w, "provider-failed round is terminated too, so closure is not success. An incomplete round recorded")
	_, _ = fmt.Fprintln(w, "its timing and never recorded how it ended; sessions doctor reports the same rounds as")
	_, _ = fmt.Fprintln(w, "reason=incomplete_round. Legacy round trips carrying neither id are counted in neither, and")
	_, _ = fmt.Fprintln(w, "contribute only their duration and provider/model pair.")
}

func formatProviderModels(pairs []providerModelPair) string {
	if len(pairs) == 0 {
		return "none recorded"
	}
	parts := make([]string, 0, len(pairs))
	for _, p := range pairs {
		parts = append(parts, p.Provider+"/"+p.ModelID)
	}
	return strings.Join(parts, ", ")
}

func formatCached(c cachedTokenTotal) string {
	switch c.Availability {
	case cachedUnavailable:
		return "unavailable (no model_response reported cached usage)"
	case cachedExact:
		return fmt.Sprintf("%d (exact; every one of the %d responses reported a value)", *c.Tokens, c.ReportedResponses)
	default:
		return fmt.Sprintf(">= %d (lower bound; reported exact by %d, partial by %d, not reported by %d)",
			*c.Tokens, c.ReportedResponses, c.PartialResponses, c.OmittedResponses)
	}
}

func formatCost(c costTotal) string {
	switch c.Availability {
	case cachedUnavailable:
		return "unavailable (no model_response reported cost)"
	case cachedExact:
		return fmt.Sprintf("%s (exact; every one of the %d recorded responses reported a non-partial cost)",
			strconv.FormatFloat(*c.USD, 'g', -1, 64), c.ReportedResponses)
	default:
		return fmt.Sprintf(">= %s (lower bound; of the recorded responses, reported exact by %d, partial by %d, not reported by %d)",
			strconv.FormatFloat(*c.USD, 'g', -1, 64), c.ReportedResponses, c.PartialResponses, c.OmittedResponses)
	}
}
