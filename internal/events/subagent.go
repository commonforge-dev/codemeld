// Child-agent lifecycle payloads and their emitters: one start/end pair per
// delegate call, linked by a stable invocation id, recorded in the parent's own
// session so a reader can see what was delegated, what it changed, and how it ended.
package events

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"codemeld.dev/codemeld/internal/sessions"
)

// Terminal reasons for a child agent, mirroring internal/subagent's Reason values.
const (
	ChildAgentReasonCompleted = "completed"
	ChildAgentReasonCancelled = "cancelled"
	ChildAgentReasonStepCap   = "step_cap"
	ChildAgentReasonFailed    = "failed"
)

const (
	ChildRollbackNotNeeded   = "not_needed"
	ChildRollbackRolledBack  = "rolled_back"
	ChildRollbackUnrecovered = "unrecovered"
)

const (
	ChildToolNotAvailable  = "not_available"
	ChildToolReadOnlyChild = "read_only_child"
)

const (
	ChildStartDispatchUnavailable = "dispatch_unavailable"
	ChildStartInvalidArguments    = "invalid_arguments"
	ChildStartDenied              = "denied"
	ChildStartCancelled           = "cancelled"
	ChildStartNoModel             = "no_model"
	ChildStartModelUnusable       = "model_unusable"
	ChildStartNotRecorded         = "not_recorded"
	ChildStartSessionFileFailed   = "session_file_failed"
	ChildStartJournalFailed       = "journal_failed"
	ChildStartDispatchError       = "dispatch_error"
)

var childToolRefusalReasons = set(ChildToolNotAvailable, ChildToolReadOnlyChild)

var childStartFailureReasons = set(
	ChildStartDispatchUnavailable,
	ChildStartInvalidArguments,
	ChildStartDenied,
	ChildStartCancelled,
	ChildStartNoModel,
	ChildStartModelUnusable,
	ChildStartNotRecorded,
	ChildStartSessionFileFailed,
	ChildStartJournalFailed,
	ChildStartDispatchError,
)

const (
	invalidChildToolName = "invalid_name"
	maxChildCallIDBytes  = 256
)

var childToolNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)

var childAgentReasons = set(
	ChildAgentReasonCompleted,
	ChildAgentReasonCancelled,
	ChildAgentReasonStepCap,
	ChildAgentReasonFailed,
)

var childRollbackOutcomes = set(
	ChildRollbackNotNeeded,
	ChildRollbackRolledBack,
	ChildRollbackUnrecovered,
)

// maxChildDeclaredPaths matches the declared-scope limit internal/subagent's journal refuses
// past, so an over-limit declaration fails here before any snapshot is taken. Written paths get
// their own, larger limit because one declared directory can hold many files.
const (
	maxChildDeclaredPaths = 32
	maxChildWrittenPaths  = 256
	maxChildDeletedPaths  = 256
	// maxChildMovePairs is the most pairs maxChildDeclaredPaths endpoints can form when no path is both
	// a source and a destination.
	maxChildMovePairs = (maxChildDeclaredPaths / 2) * (maxChildDeclaredPaths / 2)
)

type ChildMovePair struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

// ChildAgentStart records a child agent about to run. The instruction is reduced to its
// length and digest so the record stays bounded and carries no delegated text.
type ChildAgentStart struct {
	InvocationID      string   `json:"invocation_id"`
	ProviderID        string   `json:"provider_id"`
	ModelID           string   `json:"model_id"`
	Effort            string   `json:"effort,omitempty"`
	ModelChosen       bool     `json:"model_chosen,omitempty"`
	DeclaredPaths     []string `json:"declared_paths"`
	StepCap           int64    `json:"step_cap"`
	InstructionBytes  int64    `json:"instruction_bytes"`
	InstructionDigest string   `json:"instruction_digest"`

	DeclaredDeletePaths []string        `json:"declared_delete_paths,omitempty"`
	DeclaredMovePairs   []ChildMovePair `json:"declared_move_pairs,omitempty"`
	DeclaredDirs        []string        `json:"declared_dirs,omitempty"`

	CallerInvocationID string `json:"caller_invocation_id,omitempty"`
}

func (ChildAgentStart) Kind() string { return KindChildAgentStart }

func (p ChildAgentStart) validate() error {
	const k = KindChildAgentStart
	if err := validV7(k, "invocation_id", p.InvocationID); err != nil {
		return err
	}
	if err := optionalV7(k, "caller_invocation_id", p.CallerInvocationID); err != nil {
		return err
	}
	if err := required(k, "provider_id", p.ProviderID); err != nil {
		return err
	}
	if err := required(k, "model_id", p.ModelID); err != nil {
		return err
	}
	if err := childPathList(k, "declared_paths", p.DeclaredPaths, maxChildDeclaredPaths); err != nil {
		return err
	}
	if err := childPathList(k, "declared_delete_paths", p.DeclaredDeletePaths, maxChildDeclaredPaths); err != nil {
		return err
	}
	if err := childPairList(k, "declared_move_pairs", p.DeclaredMovePairs); err != nil {
		return err
	}
	if err := childPathList(k, "declared_dirs", p.DeclaredDirs, maxChildDeclaredPaths); err != nil {
		return err
	}
	if n := distinctPaths(p.DeclaredPaths, p.DeclaredDeletePaths, pairEndpoints(p.DeclaredMovePairs), p.DeclaredDirs); n > maxChildDeclaredPaths {
		return fmt.Errorf("%s: %d distinct paths across declared_paths, declared_delete_paths, declared_move_pairs and declared_dirs exceeds the limit of %d", k, n, maxChildDeclaredPaths)
	}
	if p.StepCap < 1 {
		return fmt.Errorf("%s.step_cap: must be >= 1, got %d", k, p.StepCap)
	}
	if p.InstructionBytes < 1 {
		return fmt.Errorf("%s.instruction_bytes: must be >= 1, got %d", k, p.InstructionBytes)
	}
	if !argumentHashRE.MatchString(p.InstructionDigest) {
		return fmt.Errorf("%s.instruction_digest: %q is not a lowercase 64-char SHA-256 hex digest", k, p.InstructionDigest)
	}
	return nil
}

// ChildAgentEnd records how a child agent ended. RollbackOutcome is a third outcome
// alongside a clean finish and a clean undo: "unrecovered" says the child's writes are
// still on disk after a failed restore, so it must never be reported as "rolled_back".
type ChildAgentEnd struct {
	InvocationID    string   `json:"invocation_id"`
	Reason          string   `json:"reason"`
	Steps           int64    `json:"steps"`
	WrittenPaths    []string `json:"written_paths"`
	RollbackOutcome string   `json:"rollback_outcome"`
	DurationMs      int64    `json:"duration_ms"`
	ReplyTruncated  bool     `json:"reply_truncated"`
	// WrittenPathsTotal is the child's true distinct-write count, present only when the list
	// above was bounded to fit the record.
	WrittenPathsTotal int64 `json:"written_paths_total,omitempty"`

	DeletedPaths      []string `json:"deleted_paths,omitempty"`
	DeletedPathsTotal int64    `json:"deleted_paths_total,omitempty"`

	// MovedPairs needs no total: a child moves only pairs it declared, so the distinct list never
	// outgrows the declaration's own limit.
	MovedPairs []ChildMovePair `json:"moved_pairs,omitempty"`

	InputTokens              *int64   `json:"input_tokens,omitempty"`
	InputTokensPartial       bool     `json:"input_tokens_partial,omitempty"`
	OutputTokens             *int64   `json:"output_tokens,omitempty"`
	OutputTokensPartial      bool     `json:"output_tokens_partial,omitempty"`
	CachedInputTokens        *int64   `json:"cached_input_tokens,omitempty"`
	CachedInputTokensPartial bool     `json:"cached_input_tokens_partial,omitempty"`
	CostUSD                  *float64 `json:"cost_usd,omitempty"`
	CostUSDPartial           bool     `json:"cost_usd_partial,omitempty"`
	UpstreamProvider         string   `json:"upstream_provider,omitempty"`
	FailurePhase             string   `json:"failure_phase,omitempty"`
	HTTPStatus               *int64   `json:"http_status,omitempty"`
}

func (ChildAgentEnd) Kind() string { return KindChildAgentEnd }

func (p ChildAgentEnd) validate() error {
	const k = KindChildAgentEnd
	if err := validV7(k, "invocation_id", p.InvocationID); err != nil {
		return err
	}
	if err := enum(k, "reason", p.Reason, childAgentReasons); err != nil {
		return err
	}
	if err := nonNegative(k, "steps", p.Steps); err != nil {
		return err
	}
	if err := childPathList(k, "written_paths", p.WrittenPaths, maxChildWrittenPaths); err != nil {
		return err
	}
	if err := childPathTotal(k, "written_paths_total", p.WrittenPathsTotal, len(p.WrittenPaths)); err != nil {
		return err
	}
	if err := childPathList(k, "deleted_paths", p.DeletedPaths, maxChildDeletedPaths); err != nil {
		return err
	}
	if err := childPathTotal(k, "deleted_paths_total", p.DeletedPathsTotal, len(p.DeletedPaths)); err != nil {
		return err
	}
	if err := childPairList(k, "moved_pairs", p.MovedPairs); err != nil {
		return err
	}
	if err := enum(k, "rollback_outcome", p.RollbackOutcome, childRollbackOutcomes); err != nil {
		return err
	}
	if err := nonNegative(k, "duration_ms", p.DurationMs); err != nil {
		return err
	}
	return p.validateTotals(k)
}

func (p ChildAgentEnd) validateTotals(k string) error {
	if err := reportedUsage(k, p.InputTokens, p.OutputTokens, p.CachedInputTokens, p.CostUSD); err != nil {
		return err
	}
	if p.InputTokensPartial && p.InputTokens == nil {
		return fmt.Errorf("%s: input_tokens_partial requires input_tokens", k)
	}
	if p.OutputTokensPartial && p.OutputTokens == nil {
		return fmt.Errorf("%s: output_tokens_partial requires output_tokens", k)
	}
	if p.CachedInputTokensPartial && p.CachedInputTokens == nil {
		return fmt.Errorf("%s: cached_input_tokens_partial requires cached_input_tokens", k)
	}
	if p.CostUSDPartial && p.CostUSD == nil {
		return fmt.Errorf("%s: cost_usd_partial requires cost_usd", k)
	}
	if p.FailurePhase != "" {
		if _, ok := providerReasons[p.FailurePhase]; !ok {
			return fmt.Errorf("%s.failure_phase: %q is not one of dial/tls/http/decode/stream_drop/empty_response/request", k, p.FailurePhase)
		}
	}
	if p.HTTPStatus != nil {
		return nonNegative(k, "http_status", *p.HTTPStatus)
	}
	return nil
}

// FillTotals takes usage from the child's model_response, or from its rounds when it has none,
// never from both.
func (p *ChildAgentEnd) FillTotals(records []sessions.Record) {
	var response *ModelResponse
	var rounds []ProviderRoundTrip
	for _, rec := range records {
		ev, ok := rec.(sessions.Event)
		if !ok {
			continue
		}
		switch ev.Kind {
		case KindModelResponse:
			var r ModelResponse
			if json.Unmarshal(ev.Payload, &r) == nil {
				response = &r
			}
		case KindProviderRoundTrip:
			var r ProviderRoundTrip
			if json.Unmarshal(ev.Payload, &r) == nil {
				rounds = append(rounds, r)
				if r.UpstreamProvider != "" {
					p.UpstreamProvider = r.UpstreamProvider
				}
			}
		case KindProviderRequestFailed:
			var r ProviderRequestFailed
			if json.Unmarshal(ev.Payload, &r) == nil {
				p.FailurePhase, p.HTTPStatus = r.Phase, r.HTTPStatus
			}
		}
	}
	missingInput, missingOutput, missingCached, missingCost := false, false, false, false
	for _, r := range rounds {
		p.InputTokens = addReported(p.InputTokens, r.InputTokens)
		p.OutputTokens = addReported(p.OutputTokens, r.OutputTokens)
		p.CachedInputTokens = addReported(p.CachedInputTokens, r.CachedInputTokens)
		p.CostUSD = addReported(p.CostUSD, r.CostUSD)
		missingInput = missingInput || r.InputTokens == nil
		missingOutput = missingOutput || r.OutputTokens == nil
		missingCached = missingCached || r.CachedInputTokens == nil
		missingCost = missingCost || r.CostUSD == nil
	}
	if response != nil {
		// model_response writes 0 for a count the provider never reported, under one anomaly for both
		// counts, so only the rounds tell that 0 from a reported one.
		missing := len(response.Anomaly) > 0
		if !missing || response.InputTokens > 0 {
			p.InputTokens = &response.InputTokens
		}
		if !missing || response.OutputTokens > 0 {
			p.OutputTokens = &response.OutputTokens
		}
		p.CachedInputTokens, p.CostUSD = response.CachedInputTokens, response.CostUSD
		missingInput, missingOutput = missing, missing
		missingCached, missingCost = response.CachedInputTokensPartial, response.CostUSDPartial
	}
	p.InputTokensPartial = missingInput && p.InputTokens != nil
	p.OutputTokensPartial = missingOutput && p.OutputTokens != nil
	p.CachedInputTokensPartial = missingCached && p.CachedInputTokens != nil
	p.CostUSDPartial = missingCost && p.CostUSD != nil
}

type ChildToolRefused struct {
	InvocationID string `json:"invocation_id"`
	ToolCallID   string `json:"tool_call_id"`
	ToolName     string `json:"tool_name"`
	Reason       string `json:"reason"`
}

func (ChildToolRefused) Kind() string { return KindChildToolRefused }

func (p ChildToolRefused) validate() error {
	const k = KindChildToolRefused
	if err := validV7(k, "invocation_id", p.InvocationID); err != nil {
		return err
	}
	if err := validChildCallID(k, p.ToolCallID); err != nil {
		return err
	}
	if !childToolNameRE.MatchString(p.ToolName) {
		return fmt.Errorf("%s.tool_name: must match %s", k, childToolNameRE)
	}
	return enum(k, "reason", p.Reason, childToolRefusalReasons)
}

type ChildAgentStartFailed struct {
	CallerInvocationID string `json:"caller_invocation_id"`
	ToolCallID         string `json:"tool_call_id"`
	Reason             string `json:"reason"`
}

func (ChildAgentStartFailed) Kind() string { return KindChildAgentStartFailed }

func (p ChildAgentStartFailed) validate() error {
	const k = KindChildAgentStartFailed
	if err := validV7(k, "caller_invocation_id", p.CallerInvocationID); err != nil {
		return err
	}
	if err := validChildCallID(k, p.ToolCallID); err != nil {
		return err
	}
	return enum(k, "reason", p.Reason, childStartFailureReasons)
}

func validChildCallID(kind, id string) error {
	if len(id) > maxChildCallIDBytes {
		return fmt.Errorf("%s.tool_call_id: %d bytes exceeds the %d-byte limit", kind, len(id), maxChildCallIDBytes)
	}
	return required(kind, "tool_call_id", id)
}

func boundChildCallID(id string) string {
	id = strings.ToValidUTF8(id, "\uFFFD")
	if len(id) <= maxChildCallIDBytes {
		return id
	}
	return strings.ToValidUTF8(id[:maxChildCallIDBytes], "")
}

func addReported[N int64 | float64](total, reported *N) *N {
	if total == nil || reported == nil {
		return cmp.Or(total, reported)
	}
	sum := *total + *reported
	return &sum
}

func childPathTotal(kind, field string, total int64, recorded int) error {
	if total != 0 && total <= int64(recorded) {
		return fmt.Errorf("%s.%s: %d does not exceed the %d recorded paths, so nothing was bounded", kind, field, total, recorded)
	}
	return nil
}

func distinctPaths(lists ...[]string) int {
	seen := make(map[string]bool)
	for _, list := range lists {
		for _, path := range list {
			seen[path] = true
		}
	}
	return len(seen)
}

func childPathList(kind, field string, paths []string, limit int) error {
	if len(paths) > limit {
		return fmt.Errorf("%s.%s: %d paths exceeds the limit of %d", kind, field, len(paths), limit)
	}
	for i, path := range paths {
		if err := absCleanPath(kind, fmt.Sprintf("%s[%d]", field, i), path); err != nil {
			return err
		}
	}
	return nil
}

func childPairList(kind, field string, pairs []ChildMovePair) error {
	if len(pairs) > maxChildMovePairs {
		return fmt.Errorf("%s.%s: %d pairs exceeds the limit of %d", kind, field, len(pairs), maxChildMovePairs)
	}
	for i, pair := range pairs {
		if err := absCleanPath(kind, fmt.Sprintf("%s[%d].source", field, i), pair.Source); err != nil {
			return err
		}
		if err := absCleanPath(kind, fmt.Sprintf("%s[%d].destination", field, i), pair.Destination); err != nil {
			return err
		}
	}
	return nil
}

func pairEndpoints(pairs []ChildMovePair) []string {
	out := make([]string, 0, 2*len(pairs))
	for _, pair := range pairs {
		out = append(out, pair.Source, pair.Destination)
	}
	return out
}

// EmitChildAgentStart commits child_agent_start to disk. It refuses a declared path outside projectRoot
// and below no writableRoots entry, so a start-commit failure — which keeps the child from
// beginning its first provider round — is also what stops a path from outside the project reaching
// the record.
func EmitChildAgentStart(ctx context.Context, store *sessions.Store, projectRoot string, payload ChildAgentStart, writableRoots ...string) error {
	if err := withinProjectRoot(KindChildAgentStart, "declared_paths", projectRoot, payload.DeclaredPaths, writableRoots); err != nil {
		return err
	}
	if err := withinProjectRoot(KindChildAgentStart, "declared_delete_paths", projectRoot, payload.DeclaredDeletePaths, nil); err != nil {
		return err
	}
	if err := withinProjectRoot(KindChildAgentStart, "declared_move_pairs", projectRoot, pairEndpoints(payload.DeclaredMovePairs), writableRoots); err != nil {
		return err
	}
	if err := withinProjectRoot(KindChildAgentStart, "declared_dirs", projectRoot, payload.DeclaredDirs, writableRoots); err != nil {
		return err
	}
	return commitChildRecord(ctx, store, payload)
}

// A terminal record that cannot be committed leaves its child_agent_start unclosed, so the one
// bound a well-behaved child can still exceed — a declared directory holding more distinct files
// than the record carries — is applied here rather than refused, exactly as EmitToolExecEnd
// bounds a stream it is handed. A path outside the project root is refused instead: the child
// ceiling should have made it impossible, so it is a confinement breach, not a size.
func EmitChildAgentEnd(ctx context.Context, store *sessions.Store, projectRoot string, payload ChildAgentEnd, writableRoots ...string) error {
	if err := withinProjectRoot(KindChildAgentEnd, "written_paths", projectRoot, payload.WrittenPaths, writableRoots); err != nil {
		return err
	}
	if err := withinProjectRoot(KindChildAgentEnd, "deleted_paths", projectRoot, payload.DeletedPaths, writableRoots); err != nil {
		return err
	}
	if err := withinProjectRoot(KindChildAgentEnd, "moved_pairs", projectRoot, pairEndpoints(payload.MovedPairs), writableRoots); err != nil {
		return err
	}
	payload.WrittenPaths, payload.WrittenPathsTotal = boundChildPaths(payload.WrittenPaths, maxChildWrittenPaths)
	payload.DeletedPaths, payload.DeletedPathsTotal = boundChildPaths(payload.DeletedPaths, maxChildDeletedPaths)
	return commitChildRecord(ctx, store, payload)
}

func EmitChildToolRefused(store *sessions.Store, payload ChildToolRefused) error {
	if !childToolNameRE.MatchString(payload.ToolName) {
		payload.ToolName = invalidChildToolName
	}
	payload.ToolCallID = boundChildCallID(payload.ToolCallID)
	_, err := Append(store, payload)
	return err
}

func EmitChildAgentStartFailed(store *sessions.Store, payload ChildAgentStartFailed) error {
	payload.ToolCallID = boundChildCallID(payload.ToolCallID)
	_, err := Append(store, payload)
	return err
}

func commitChildRecord(ctx context.Context, store *sessions.Store, payload EventPayload) error {
	rec, err := Build(payload)
	if err != nil {
		return err
	}
	_, _, err = store.CommitRecords(ctx, rec)
	return err
}

func boundChildPaths(paths []string, limit int) ([]string, int64) {
	if len(paths) <= limit {
		return paths, 0
	}
	return paths[:limit], int64(len(paths))
}

func withinProjectRoot(kind, field, projectRoot string, paths, writableRoots []string) error {
	if err := absCleanPath(kind, "project_root", projectRoot); err != nil {
		return err
	}
	prefix := projectRoot + string(filepath.Separator)
	for i, path := range paths {
		inWritable := slices.ContainsFunc(writableRoots, func(root string) bool {
			return strings.HasPrefix(path, root+string(filepath.Separator))
		})
		if path != projectRoot && !strings.HasPrefix(path, prefix) && !inWritable {
			return fmt.Errorf("%s.%s[%d]: %q is outside the project root %q", kind, field, i, path, projectRoot)
		}
	}
	return nil
}

// ChildInstructionDigest lives beside the validator that pins the digest format so a caller
// hands the instruction to nothing but this function.
func ChildInstructionDigest(instruction string) string {
	sum := sha256.Sum256([]byte(instruction))
	return hex.EncodeToString(sum[:])
}
