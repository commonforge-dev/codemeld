// Package sessionreport builds and renders the read-only session diagnostics reports.
package sessionreport

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/sessions"
)

const (
	sevError   = "error"
	sevWarning = "warning"
	sevInfo    = "info"
)

const reasonIncompleteRound = "incomplete_round"

const (
	subjectKindDirect = "direct"
	subjectKindTool   = "tool"
)

type summaryCounts struct {
	Error   int `json:"error"`
	Warning int `json:"warning"`
	Info    int `json:"info"`
}

type finding struct {
	Kind             string   `json:"kind"`
	Severity         string   `json:"severity"`
	Timestamp        string   `json:"timestamp"`
	Phase            string   `json:"phase,omitempty"`
	Reason           string   `json:"reason,omitempty"`
	Path             string   `json:"path,omitempty"`
	Folder           string   `json:"folder,omitempty"`
	Variable         string   `json:"variable,omitempty"`
	Fix              string   `json:"fix,omitempty"`
	Prediction       string   `json:"prediction,omitempty"`
	DetectionPoint   string   `json:"detection_point,omitempty"`
	Outcome          string   `json:"outcome,omitempty"`
	FailurePhase     string   `json:"failure_phase,omitempty"`
	FailureReason    string   `json:"failure_reason,omitempty"`
	FailedTool       string   `json:"failed_tool,omitempty"`
	SubjectKind      string   `json:"subject_kind,omitempty"`
	InvocationID     string   `json:"invocation_id,omitempty"`
	TurnID           string   `json:"turn_id,omitempty"`
	RoundID          string   `json:"round_id,omitempty"`
	ConfiguredEffort string   `json:"configured_effort,omitempty"`
	Source           string   `json:"source,omitempty"`
	Name             string   `json:"name,omitempty"`
	ErrorCategory    string   `json:"error_category,omitempty"`
	HTTPStatus       *int64   `json:"http_status,omitempty"`
	DurationMs       *int64   `json:"duration_ms,omitempty"`
	ExitCode         *int64   `json:"exit_code,omitempty"`
	Anomalies        []string `json:"anomalies,omitempty"`
	ErrorDetail      string   `json:"error_detail,omitempty"`
}

type doctorReport struct {
	Session  string        `json:"session"`
	Folder   string        `json:"folder"`
	Findings []finding     `json:"findings"`
	Summary  summaryCounts `json:"summary"`
}

func classifyFinding(ev sessions.Event) (sev string, isFinding bool) {
	switch ev.Kind {
	case events.KindSessionWriteFailed,
		events.KindPermissionPersistFailed,
		events.KindModelRecoveryFailed,
		events.KindModelPersistFailed,
		events.KindModelGlobalMirrorFailed,
		events.KindProviderRequestFailed,
		events.KindSecurityStateHalted:
		return sevError, true
	case events.KindTurnTerminal:
		if terminalFailed(ev.Payload) {
			return sevError, true
		}
		return "", false
	case events.KindModelEffortUnsupported, events.KindSandboxWriteRefused:
		return sevWarning, true
	case events.KindSlashCommand:
		if slashFailed(ev.Payload) {
			return sevWarning, true
		}
		return "", false
	case events.KindModelResponse:
		if len(modelAnomalies(ev.Payload)) > 0 {
			return sevWarning, true
		}
		return "", false
	case events.KindStreamInterrupted:
		return sevInfo, true
	default:
		return "", false
	}
}

// Stdout and Stderr are arbitrary captured output (keys, tokens, file contents), so they are left out of the finding.
func toolExecFinding(ev sessions.Event) (finding, bool) {
	var p events.ToolExecEnd
	if err := json.Unmarshal(ev.Payload, &p); err != nil || p.ExitCode == 0 {
		return finding{}, false
	}
	code, duration := p.ExitCode, p.DurationMs
	return finding{
		Kind:         ev.Kind,
		Severity:     sevError,
		Timestamp:    formatTimestamp(ev.Timestamp),
		FailedTool:   boundedToolName(p.SubjectKind, p.Subject),
		SubjectKind:  p.SubjectKind,
		InvocationID: p.InvocationID,
		DurationMs:   &duration,
		ExitCode:     &code,
	}, true
}

// The returned name must not carry arguments; a literal subject is an arbitrary
// `sh -c` script whose first word need not be a program, so no name is derived from it.
func boundedToolName(subjectKind, subject string) string {
	switch subjectKind {
	case subjectKindTool:
		return subject
	case subjectKindDirect:
		if fields := strings.Fields(subject); len(fields) > 0 {
			return fields[0]
		}
	}
	return ""
}

var terminalFailureOutcomes = map[string]bool{
	events.TurnOutcomeProviderFailed:     true,
	events.TurnOutcomeInvalidResponse:    true,
	events.TurnOutcomeToolAssemblyFailed: true,
	events.TurnOutcomeToolPlanInvalid:    true,
	events.TurnOutcomeDispatchFailed:     true,
	events.TurnOutcomeContinuationFailed: true,
	events.TurnOutcomeSecurityHalted:     true,
}

func terminalFailed(payload json.RawMessage) bool {
	var p events.TurnTerminal
	if err := json.Unmarshal(payload, &p); err != nil {
		return false
	}
	return terminalFailureOutcomes[p.Outcome]
}

func slashFailed(payload json.RawMessage) bool {
	var p events.SlashCommand
	if err := json.Unmarshal(payload, &p); err != nil {
		return false
	}
	return p.Outcome == "error"
}

func modelAnomalies(payload json.RawMessage) []string {
	var p events.ModelResponse
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil
	}
	return p.Anomaly
}

type RoundKey struct {
	TurnID  string
	RoundID string
}

func BuildDoctorReport(path string, sess *sessions.Session) doctorReport {
	r := doctorReport{Session: path, Folder: sess.Metadata.Folder, Findings: []finding{}}
	terminated := TerminatedRounds(sess)
	for _, rec := range sess.Records {
		ev, ok := rec.(sessions.Event)
		if !ok {
			continue
		}
		f, isFinding := findingFor(ev, terminated)
		if !isFinding {
			continue
		}
		r.Findings = append(r.Findings, f)
		switch f.Severity {
		case sevError:
			r.Summary.Error++
		case sevWarning:
			r.Summary.Warning++
		case sevInfo:
			r.Summary.Info++
		}
	}
	return r
}

func findingFor(ev sessions.Event, terminated map[RoundKey]bool) (finding, bool) {
	switch ev.Kind {
	case events.KindProviderRoundTrip:
		return incompleteRoundFinding(ev, terminated)
	case events.KindToolExecEnd:
		return toolExecFinding(ev)
	}
	sev, isFinding := classifyFinding(ev)
	if !isFinding {
		return finding{}, false
	}
	return toFinding(ev, sev), true
}

func TerminatedRounds(sess *sessions.Session) map[RoundKey]bool {
	rounds := map[RoundKey]bool{}
	for _, rec := range sess.Records {
		ev, ok := rec.(sessions.Event)
		if !ok || ev.Kind != events.KindTurnTerminal {
			continue
		}
		var p events.TurnTerminal
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			continue
		}
		rounds[RoundKey{p.TurnID, p.RoundID}] = true
	}
	return rounds
}

func incompleteRoundFinding(ev sessions.Event, terminated map[RoundKey]bool) (finding, bool) {
	var p events.ProviderRoundTrip
	if err := json.Unmarshal(ev.Payload, &p); err != nil {
		return finding{}, false
	}
	if p.TurnID == "" || p.RoundID == "" || terminated[RoundKey{p.TurnID, p.RoundID}] {
		return finding{}, false
	}
	return finding{
		Kind:      ev.Kind,
		Severity:  sevError,
		Timestamp: formatTimestamp(ev.Timestamp),
		Reason:    reasonIncompleteRound,
		TurnID:    p.TurnID,
		RoundID:   p.RoundID,
	}, true
}

// The session has already passed payload validation, so the ignored decode errors do not occur in practice.
func toFinding(ev sessions.Event, sev string) finding {
	f := finding{Kind: ev.Kind, Severity: sev, Timestamp: formatTimestamp(ev.Timestamp)}
	switch ev.Kind {
	case events.KindProviderRequestFailed:
		var p events.ProviderRequestFailed
		_ = json.Unmarshal(ev.Payload, &p)
		f.Phase, f.Reason, f.ErrorDetail, f.HTTPStatus = p.Phase, p.Reason, p.ErrorDetail, p.HTTPStatus
	case events.KindSessionWriteFailed:
		var p events.SessionWriteFailed
		_ = json.Unmarshal(ev.Payload, &p)
		f.Reason, f.ErrorCategory, f.ErrorDetail = p.Reason, p.ErrorCategory, p.ErrorDetail
	case events.KindPermissionPersistFailed:
		var p events.PermissionPersistFailed
		_ = json.Unmarshal(ev.Payload, &p)
		f.Reason, f.ErrorCategory, f.ErrorDetail = p.Reason, p.ErrorCategory, p.ErrorDetail
	case events.KindModelRecoveryFailed:
		var p events.ModelRecoveryFailed
		_ = json.Unmarshal(ev.Payload, &p)
		f.Reason, f.ErrorDetail = p.Reason, p.ErrorDetail
	case events.KindModelPersistFailed:
		var p events.ModelPersistFailed
		_ = json.Unmarshal(ev.Payload, &p)
		f.Reason, f.ErrorCategory, f.ErrorDetail = p.Reason, p.ErrorCategory, p.ErrorDetail
	case events.KindModelGlobalMirrorFailed:
		var p events.ModelGlobalMirrorFailed
		_ = json.Unmarshal(ev.Payload, &p)
		f.Reason, f.ErrorCategory, f.ErrorDetail = p.Reason, p.ErrorCategory, p.ErrorDetail
	case events.KindModelEffortUnsupported:
		var p events.ModelEffortUnsupported
		_ = json.Unmarshal(ev.Payload, &p)
		f.ConfiguredEffort = p.ConfiguredEffort
	case events.KindModelResponse:
		var p events.ModelResponse
		_ = json.Unmarshal(ev.Payload, &p)
		f.Anomalies = p.Anomaly
	case events.KindSlashCommand:
		var p events.SlashCommand
		_ = json.Unmarshal(ev.Payload, &p)
		f.Name, f.ErrorDetail = p.Name, p.ErrorDetail
	case events.KindStreamInterrupted:
		var p events.StreamInterrupted
		_ = json.Unmarshal(ev.Payload, &p)
		f.Source = p.Source
	case events.KindSecurityStateHalted:
		var p events.SecurityStateHalted
		_ = json.Unmarshal(ev.Payload, &p)
		// The settings path is the only free-form value a halt record carries, and the
		// human report is line-oriented, so it cannot forge lines of its own.
		f.Path, f.DetectionPoint = fserrors.CollapseControls(p.Path), p.DetectionPoint
	case events.KindSandboxWriteRefused:
		var p events.SandboxWriteRefused
		_ = json.Unmarshal(ev.Payload, &p)
		f.Path, f.Folder, f.Variable = fserrors.CollapseControls(p.Path), fserrors.CollapseControls(p.Folder), fserrors.CollapseControls(p.Variable)
		f.Reason, f.Prediction = fserrors.CollapseControls(p.Reason), "likely"
		if p.Folder != "" {
			f.Fix = sandboxWriteFix
		}
	case events.KindTurnTerminal:
		var p events.TurnTerminal
		_ = json.Unmarshal(ev.Payload, &p)
		f.Outcome, f.FailurePhase, f.TurnID, f.RoundID = p.Outcome, p.FailurePhase, p.TurnID, p.RoundID
		f.FailureReason, f.FailedTool = p.FailureReason, p.FailedTool
	}
	return f
}

func RenderDoctorHuman(w io.Writer, r doctorReport) {
	_, _ = fmt.Fprintf(w, "session: %s\n", r.Session)
	_, _ = fmt.Fprintf(w, "folder: %s\n", r.Folder)
	if len(r.Findings) == 0 {
		_, _ = fmt.Fprintln(w, "no errors, failures, or anomalies found")
		return
	}
	_, _ = fmt.Fprintf(w, "findings: %d (error: %d, warning: %d, info: %d)\n\n",
		len(r.Findings), r.Summary.Error, r.Summary.Warning, r.Summary.Info)
	for _, f := range r.Findings {
		line := fmt.Sprintf("  [%s] %s  %s", f.Severity, f.Kind, f.Timestamp)
		if detail := findingDetail(f); detail != "" {
			line += "  " + detail
		}
		_, _ = fmt.Fprintln(w, line)
	}
}

func findingDetail(f finding) string {
	var parts []string
	add := func(k, v string) {
		if v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	add("prediction", f.Prediction)
	add("phase", f.Phase)
	add("reason", f.Reason)
	add("path", f.Path)
	add("folder", f.Folder)
	add("variable", f.Variable)
	add("detection_point", f.DetectionPoint)
	add("outcome", f.Outcome)
	add("failure_phase", f.FailurePhase)
	add("failure_reason", f.FailureReason)
	add("failed_tool", f.FailedTool)
	add("subject_kind", f.SubjectKind)
	add("invocation_id", f.InvocationID)
	add("turn_id", f.TurnID)
	add("round_id", f.RoundID)
	add("configured_effort", f.ConfiguredEffort)
	add("source", f.Source)
	add("name", f.Name)
	add("error_category", f.ErrorCategory)
	if f.HTTPStatus != nil {
		parts = append(parts, fmt.Sprintf("http_status=%d", *f.HTTPStatus))
	}
	if f.DurationMs != nil {
		parts = append(parts, fmt.Sprintf("duration_ms=%d", *f.DurationMs))
	}
	if f.ExitCode != nil {
		parts = append(parts, fmt.Sprintf("exit_code=%d", *f.ExitCode))
	}
	if len(f.Anomalies) > 0 {
		parts = append(parts, "anomaly="+strings.Join(f.Anomalies, ","))
	}
	if f.Fix != "" {
		parts = append(parts, fmt.Sprintf("fix=%q", f.Fix))
	}
	if f.ErrorDetail != "" {
		parts = append(parts, fmt.Sprintf("error_detail=%q", f.ErrorDetail))
	}
	return strings.Join(parts, " ")
}

func RenderJSON(w io.Writer, report any) error {
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(b))
	return err
}

type listRow struct {
	Name      string `json:"name"`
	ID        string `json:"id"`
	Folder    string `json:"folder"`
	StartedAt string `json:"started_at"`
	UpdatedAt string `json:"updated_at"`
}

func RenderList(w io.Writer, entries []sessions.ListEntry, empty string, asJSON bool) error {
	rows := make([]listRow, 0, len(entries))
	for _, e := range entries {
		name := e.Title
		if name == "" {
			name = e.Preview
		}
		rows = append(rows, listRow{
			Name:      name,
			ID:        e.ID,
			Folder:    e.Folder,
			StartedAt: formatTimestamp(e.StartedAt),
			UpdatedAt: formatTimestamp(e.UpdatedAt),
		})
	}
	if asJSON {
		return RenderJSON(w, rows)
	}
	if len(rows) == 0 {
		_, err := fmt.Fprintln(w, empty)
		return err
	}
	for _, r := range rows {
		id := r.ID
		if q := strconv.Quote(id); q != `"`+id+`"` {
			id = q
		}
		if _, err := fmt.Fprintf(w, "%q  %s  folder=%q  started=%s  updated=%s\n", r.Name, id, r.Folder, r.StartedAt, r.UpdatedAt); err != nil {
			return err
		}
	}
	return nil
}
