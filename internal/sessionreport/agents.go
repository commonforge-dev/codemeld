package sessionreport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/ids"
	"codemeld.dev/codemeld/internal/sessions"
)

const (
	usageFromFile      = "file"
	usageFromRounds    = "rounds"
	usageFromEndRecord = "end record"
	usageFromNone      = "none"

	childFileOK      = "ok"
	childFileMissing = "missing"

	outcomeNoEndRecord = "no end record"
)

type tokenAmount struct {
	Availability string `json:"availability"`
	Tokens       *int64 `json:"tokens,omitempty"`
}

type costAmount struct {
	Availability string   `json:"availability"`
	USD          *float64 `json:"usd,omitempty"`
}

type agentUsage struct {
	InputTokens       tokenAmount `json:"input_tokens"`
	OutputTokens      tokenAmount `json:"output_tokens"`
	CachedInputTokens tokenAmount `json:"cached_input_tokens"`
	CostUSD           costAmount  `json:"cost_usd"`
}

type agentRow struct {
	InvocationID       string `json:"invocation_id"`
	CallerInvocationID string `json:"caller_invocation_id,omitempty"`
	Provider           string `json:"provider"`
	ModelID            string `json:"model_id"`
	Effort             string `json:"effort,omitempty"`
	ModelChosen        bool   `json:"model_chosen"`
	RequestsStarted    *int64 `json:"requests_started,omitempty"`
	RoundTrips         *int   `json:"round_trips,omitempty"`
	Outcome            string `json:"outcome"`
	FailurePhase       string `json:"failure_phase,omitempty"`
	HTTPStatus         *int64 `json:"http_status,omitempty"`
	UpstreamProvider   string `json:"upstream_provider,omitempty"`
	agentUsage
	UsageSource string `json:"usage_source"`
	File        string `json:"file"`
	FileStatus  string `json:"file_status"`
}

type childAgents struct {
	rows           []agentRow
	unmatchedFiles []string
	duplicateIDs   []string
}

// ChildAgentPaths returns every path BuildSummaryReport reads for sess besides the session file.
func ChildAgentPaths(path string, sess *sessions.Session) []string {
	dir := sessions.ChildAgentsDir(path)
	paths := []string{dir}
	for _, rec := range sess.Records {
		if start, ok := childAgentStart(rec); ok {
			paths = append(paths, childAgentFile(dir, start.InvocationID))
		}
	}
	return paths
}

func childAgentStart(rec sessions.Record) (events.ChildAgentStart, bool) {
	var p events.ChildAgentStart
	ev, ok := rec.(sessions.Event)
	if !ok || ev.Kind != events.KindChildAgentStart || json.Unmarshal(ev.Payload, &p) != nil {
		return p, false
	}
	return p, ids.IsValidV7(p.InvocationID)
}

func childAgentFile(dir, invocationID string) string {
	return filepath.Join(dir, invocationID+".json")
}

func readChildAgents(path string, sess *sessions.Session, check func(folder, file string) error) (childAgents, error) {
	var starts []events.ChildAgentStart
	started := map[string]bool{}
	ends := map[string]*events.ChildAgentEnd{}
	out := childAgents{rows: []agentRow{}, unmatchedFiles: []string{}, duplicateIDs: []string{}}
	for _, rec := range sess.Records {
		if p, ok := childAgentStart(rec); ok {
			if !started[p.InvocationID] {
				started[p.InvocationID] = true
				starts = append(starts, p)
			} else if !slices.Contains(out.duplicateIDs, p.InvocationID) {
				out.duplicateIDs = append(out.duplicateIDs, p.InvocationID)
			}
		}
		if ev, ok := rec.(sessions.Event); ok && ev.Kind == events.KindChildAgentEnd {
			var p events.ChildAgentEnd
			if json.Unmarshal(ev.Payload, &p) == nil {
				ends[p.InvocationID] = &p
			}
		}
	}
	dir := sessions.ChildAgentsDir(path)
	for _, start := range starts {
		row, err := childAgentRow(childAgentFile(dir, start.InvocationID), start, ends[start.InvocationID], check)
		if err != nil {
			return childAgents{}, err
		}
		out.rows = append(out.rows, row)
	}
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		id, isJSON := strings.CutSuffix(entry.Name(), ".json")
		if isJSON && !started[id] {
			out.unmatchedFiles = append(out.unmatchedFiles, filepath.Join(dir, entry.Name()))
		}
	}
	return out, nil
}

func childAgentRow(file string, start events.ChildAgentStart, end *events.ChildAgentEnd, check func(folder, file string) error) (agentRow, error) {
	row := agentRow{
		InvocationID:       start.InvocationID,
		CallerInvocationID: start.CallerInvocationID,
		Provider:           start.ProviderID,
		ModelID:            start.ModelID,
		Effort:             start.Effort,
		ModelChosen:        start.ModelChosen,
		Outcome:            outcomeNoEndRecord,
		UsageSource:        usageFromNone,
		File:               file,
	}
	records, status, err := readChildFile(file, check)
	if err != nil {
		return agentRow{}, err
	}
	row.FileStatus = status
	usage := readStreamUsage(records)
	if status == childFileOK {
		row.RoundTrips = &usage.roundTrips
	}
	row.UpstreamProvider = usage.upstream
	if end != nil {
		row.RequestsStarted = &end.Steps
		row.Outcome = end.Reason
		if row.UpstreamProvider == "" {
			row.UpstreamProvider = end.UpstreamProvider
		}
		if end.Reason == events.ChildAgentReasonFailed {
			row.FailurePhase, row.HTTPStatus = end.FailurePhase, end.HTTPStatus
		}
	}
	switch {
	case usage.responses > 0:
		row.UsageSource = usageFromFile
	case usage.roundUsage:
		row.UsageSource = usageFromRounds
	case status != childFileOK && end != nil && (end.InputTokens != nil || end.OutputTokens != nil || end.CachedInputTokens != nil || end.CostUSD != nil):
		row.UsageSource = usageFromEndRecord
		usage = endRecordUsage(end)
	}
	row.agentUsage = usage.amounts()
	return row, nil
}

func endRecordUsage(end *events.ChildAgentEnd) streamUsage {
	var u streamUsage
	u.input.add(end.InputTokens, end.InputTokensPartial)
	u.output.add(end.OutputTokens, end.OutputTokensPartial)
	u.cached.add(end.CachedInputTokens, end.CachedInputTokensPartial)
	u.cost.add(end.CostUSD, end.CostUSDPartial)
	return u
}

func readChildFile(path string, check func(folder, file string) error) ([]sessions.Record, string, error) {
	var refused error
	sess, err := openChildSession(path, func(folder string) error {
		refused = check(folder, path)
		return refused
	})
	if refused != nil {
		return nil, "", refused
	}
	if err == nil {
		err = sessions.ValidateEventPayloads(sess.Records, events.ValidatePayload)
	}
	var version *sessions.VersionError
	var pathErr *fs.PathError
	switch {
	case err == nil:
		return sess.Records, childFileOK, nil
	case errors.Is(err, fs.ErrNotExist):
		return nil, childFileMissing, nil
	case errors.As(err, &version):
		return nil, "unreadable: schema_version_" + string(version.Status), nil
	case errors.As(err, &pathErr):
		return nil, "unreadable: " + string(fserrors.CategorizeErrno(err)), nil
	default:
		return nil, "unreadable: malformed", nil
	}
}

// O_NONBLOCK keeps a FIFO with no writer from blocking the open.
func openChildSession(path string, checkFolder func(folder string) error) (*sessions.Session, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "open", Path: path, Err: fsutil.ErrSnapshotNotRegular}
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	var head struct {
		Type     string `json:"type"`
		Metadata struct {
			Folder        *string         `json:"folder"`
			SchemaVersion json.RawMessage `json:"schema_version"`
		} `json:"metadata"`
	}
	line, _, _ := bytes.Cut(data, []byte("\n"))
	if err := json.Unmarshal(line, &head); err != nil {
		return nil, err
	}
	if head.Type != "metadata" {
		return nil, errors.New("the first line is not session metadata")
	}
	// A file that cannot be read further must still be refused when its folder is blocked.
	if head.Metadata.Folder != nil {
		if err := checkFolder(*head.Metadata.Folder); err != nil {
			return nil, err
		}
	}
	status, err := sessions.ClassifyVersion(head.Metadata.SchemaVersion)
	if err != nil {
		return nil, err
	}
	if status == sessions.StatusNewer || status == sessions.StatusUnparseable {
		return nil, &sessions.VersionError{Path: path, Status: status, Supported: sessions.ReaderSupportedVersion}
	}
	return sessions.Unmarshal(data)
}

func combinedUsage(root agentUsage, children childAgents) agentUsage {
	var u streamUsage
	u.addAgent(root)
	for _, row := range children.rows {
		u.addAgent(row.agentUsage)
	}
	for range children.unmatchedFiles {
		u.addAgent(agentUsage{})
	}
	return u.amounts()
}

type streamUsage struct {
	input, output, cached cachedAccumulator
	cost                  costAccumulator
	responses             int
	roundTrips            int
	uncoveredRounds       int
	roundUsage            bool
	upstream              string
}

func readStreamUsage(records []sessions.Record) streamUsage {
	var u streamUsage
	var rounds []events.ProviderRoundTrip
	covered := map[string]bool{}
	var answers []events.ModelResponse
	segment := 0
	// model_response has no turn id and can precede its turn's last round trip, so user messages
	// bound which rounds it answers.
	closeSegment := func() {
		if len(answers) > 0 {
			turns := map[string]bool{}
			for _, r := range rounds[min(segment, max(len(rounds)-1, 0)):] {
				turns[r.TurnID], covered[r.TurnID] = true, true
			}
			input, output := false, false
			for _, r := range rounds {
				input = input || turns[r.TurnID] && r.InputTokens != nil
				output = output || turns[r.TurnID] && r.OutputTokens != nil
			}
			for _, p := range answers {
				missing := len(p.Anomaly) > 0
				u.input.add(reportedCount(p.InputTokens, !missing || input), missing)
				u.output.add(reportedCount(p.OutputTokens, !missing || output), missing)
			}
		}
		segment, answers = len(rounds), nil
	}
	for _, rec := range records {
		if msg, ok := rec.(sessions.Message); ok && msg.Role == "user" {
			closeSegment()
		}
		ev, ok := rec.(sessions.Event)
		if !ok {
			continue
		}
		switch ev.Kind {
		case events.KindModelResponse:
			var p events.ModelResponse
			if json.Unmarshal(ev.Payload, &p) != nil {
				continue
			}
			answers = append(answers, p)
			u.responses++
			if p.UpstreamProvider != "" {
				u.upstream = p.UpstreamProvider
			}
			u.cached.add(p.CachedInputTokens, p.CachedInputTokensPartial)
			u.cost.add(p.CostUSD, p.CostUSDPartial)
		case events.KindProviderRoundTrip:
			var p events.ProviderRoundTrip
			if json.Unmarshal(ev.Payload, &p) != nil {
				continue
			}
			if p.TurnID == "" {
				p.TurnID = fmt.Sprintf("segment %d", segment)
			}
			if p.UpstreamProvider != "" {
				u.upstream = p.UpstreamProvider
			}
			u.roundUsage = u.roundUsage || p.InputTokens != nil || p.OutputTokens != nil || p.CachedInputTokens != nil || p.CostUSD != nil
			rounds = append(rounds, p)
		}
	}
	closeSegment()
	u.roundTrips = len(rounds)
	for _, r := range rounds {
		if covered[r.TurnID] {
			continue
		}
		u.uncoveredRounds++
		u.input.add(r.InputTokens, true)
		u.output.add(r.OutputTokens, true)
		u.cached.add(r.CachedInputTokens, true)
		u.cost.add(r.CostUSD, true)
	}
	return u
}

// model_response writes 0 for a count the provider never reported, under one anomaly for both
// counts, so only the turn's rounds tell that 0 from a reported one.
func reportedCount(tokens int64, reported bool) *int64 {
	if !reported && tokens == 0 {
		return nil
	}
	return &tokens
}

func (u *streamUsage) addAgent(a agentUsage) {
	u.input.add(a.InputTokens.Tokens, a.InputTokens.Availability != cachedExact)
	u.output.add(a.OutputTokens.Tokens, a.OutputTokens.Availability != cachedExact)
	u.cached.add(a.CachedInputTokens.Tokens, a.CachedInputTokens.Availability != cachedExact)
	u.cost.add(a.CostUSD.USD, a.CostUSD.Availability != cachedExact)
}

func (u *streamUsage) amounts() agentUsage {
	input, output, cached, cost := u.input.total(), u.output.total(), u.cached.total(), u.cost.total()
	return agentUsage{
		InputTokens:       tokenAmount{input.Availability, input.Tokens},
		OutputTokens:      tokenAmount{output.Availability, output.Tokens},
		CachedInputTokens: tokenAmount{cached.Availability, cached.Tokens},
		CostUSD:           costAmount{cost.Availability, cost.USD},
	}
}
