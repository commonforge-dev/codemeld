package sessionreport

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/ids"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/sessions"
)

const tsDisplayLayout = "2006-01-02T15:04:05.000Z"

// internal/events publishes no enumeration of its Kind… constants, so the set
// --kind accepts is written out here; a CLI test pins it to that source.
var showKinds = []string{
	events.KindAgentInstructionsLoaded,
	events.KindChildAgentEnd,
	events.KindChildAgentStart,
	events.KindChildAgentStartFailed,
	events.KindChildToolRefused,
	events.KindConnectDecision,
	events.KindExecutionCapability,
	events.KindInteractionMode,
	events.KindLaunchBegan,
	events.KindMCPServerState,
	events.KindMCPToolCall,
	events.KindModelCatalogRefreshed,
	events.KindModelChanged,
	events.KindModelEffortUnsupported,
	events.KindModelGlobalMirrorFailed,
	events.KindModelPersistFailed,
	events.KindModelRecoveryFailed,
	events.KindModelResponse,
	events.KindModelTurn,
	events.KindPermissionDecision,
	events.KindPermissionMatched,
	events.KindPermissionPersistFailed,
	events.KindPermissionPromptShown,
	events.KindPermissionPromptWait,
	events.KindPermissionRevokeRequested,
	events.KindPermissionSystemOneCheck,
	events.KindProviderRequestFailed,
	events.KindProviderRequestRetry,
	events.KindProviderRequestRetrySkipped,
	events.KindProviderRoundTrip,
	events.KindProviderStreamIdle,
	events.KindQueuedPromptDiscarded,
	events.KindSandboxWriteRefused,
	events.KindSecurityStateHalted,
	events.KindSessionForked,
	events.KindSessionPruneSummary,
	events.KindSessionWriteFailed,
	events.KindSkillLoaded,
	events.KindSlashCommand,
	events.KindStreamInterrupted,
	events.KindStructuredReadEnd,
	events.KindStructuredReadRefused,
	events.KindStructuredReadStart,
	events.KindSuggestFollowupDebug,
	events.KindToolExecEnd,
	events.KindToolExecStart,
	events.KindTurnLatency,
	events.KindTurnTerminal,
}

// The …Set fields keep `--last 0` and `--turn ""` rejectable instead of
// indistinguishable from an unsupplied flag.
type ShowOptions struct {
	Kinds   []string
	Turn    string
	TurnSet bool
	Last    int
	LastSet bool
	AsJSON  bool
}

func (o ShowOptions) Filtering() bool {
	return len(o.Kinds) > 0 || o.Turn != "" || o.Last > 0
}

func (o ShowOptions) Validate() error {
	for _, k := range o.Kinds {
		if !knownEventKind(k) {
			return fmt.Errorf("codemeld: sessions show --kind %q is not a recorded event kind; valid kinds: %s", k, strings.Join(showKinds, ", "))
		}
	}
	if o.TurnSet && !ids.IsValidV7(o.Turn) {
		return fmt.Errorf("codemeld: sessions show --turn %q is not a valid turn id", o.Turn)
	}
	if o.LastSet && o.Last < 1 {
		return fmt.Errorf("codemeld: sessions show --last must be greater than zero; got %d", o.Last)
	}
	return nil
}

func knownEventKind(kind string) bool {
	for _, k := range showKinds {
		if k == kind {
			return true
		}
	}
	return false
}

// number is the record's position in the whole session, not in the selection.
type numberedRecord struct {
	number int
	record sessions.Record
}

func SelectShowRecords(records []sessions.Record, opts ShowOptions) []numberedRecord {
	first, last := 0, len(records)-1
	if opts.Turn != "" {
		var found bool
		first, last, found = turnRange(records, opts.Turn)
		if !found {
			return nil
		}
	}
	var selected []numberedRecord
	for i := first; i <= last; i++ {
		if len(opts.Kinds) > 0 && !matchesKinds(records[i], opts.Kinds) {
			continue
		}
		selected = append(selected, numberedRecord{number: i + 1, record: records[i]})
	}
	if opts.Last > 0 && len(selected) > opts.Last {
		selected = selected[len(selected)-opts.Last:]
	}
	return selected
}

func matchesKinds(rec sessions.Record, kinds []string) bool {
	ev, ok := rec.(sessions.Event)
	if !ok {
		return false
	}
	for _, k := range kinds {
		if ev.Kind == k {
			return true
		}
	}
	return false
}

// Only turn_terminal and provider_round_trip carry a turn id, so the range has to
// be reconstructed around them: it spans the turn's first through last lifecycle
// record, widened at both ends over the records that carry no id of their own.
//
// The end is the last lifecycle record rather than the last turn_terminal because
// a terminal closes one *round*, not the turn -- an agentic turn writes one per
// round, and doctor's incomplete_round finding (see incompleteRoundFinding) names
// exactly a later round that recorded its provider_round_trip and then died before
// its terminal. Stopping at the last terminal would hide that round from the reader
// doctor just sent to look at it.
func turnRange(records []sessions.Record, turnID string) (first, last int, found bool) {
	firstLifecycle, lastLifecycle := -1, -1
	for i, rec := range records {
		ev, ok := rec.(sessions.Event)
		if !ok || (ev.Kind != events.KindTurnTerminal && ev.Kind != events.KindProviderRoundTrip) {
			continue
		}
		if payloadTurnID(ev.Payload) != turnID {
			continue
		}
		if firstLifecycle < 0 {
			firstLifecycle = i
		}
		lastLifecycle = i
	}
	if firstLifecycle < 0 {
		return 0, 0, false
	}
	return turnStart(records, firstLifecycle), turnEnd(records, lastLifecycle), true
}

// turnTailKinds are the records the turn loop writes *after* the turn_terminal that
// closed a round: recordTerminal runs first and the provider_request_failed saying
// why the round failed is committed only afterwards (turn.go's deferOrCommit), with
// the retry bookkeeping around it. None of them carry a turn id, so a range ending at
// the last lifecycle record would drop the reason the turn ended -- the very thing
// doctor sends the reader to --turn to see.
//
// The set is closed on purpose. Widening the tail to every record that carries no
// turn id would sweep in whatever the user did between turns -- the slash_command and
// model_changed of a `/model` run after the turn, say -- and report it as part of a
// turn it has nothing to do with.
var turnTailKinds = map[string]bool{
	events.KindProviderRequestFailed:       true,
	events.KindProviderRequestRetry:        true,
	events.KindProviderRequestRetrySkipped: true,
}

func turnEnd(records []sessions.Record, lifecycle int) int {
	end := lifecycle
	for i := lifecycle + 1; i < len(records); i++ {
		ev, ok := records[i].(sessions.Event)
		if !ok || !turnTailKinds[ev.Kind] {
			return end
		}
		end = i
	}
	return end
}

func turnStart(records []sessions.Record, lifecycle int) int {
	for i := lifecycle - 1; i >= 0; i-- {
		if m, ok := records[i].(sessions.Message); ok && m.Role == "user" {
			return i
		}
	}
	return lifecycle
}

func payloadTurnID(payload json.RawMessage) string {
	var p struct {
		TurnID string `json:"turn_id"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return ""
	}
	return p.TurnID
}

func RenderShow(w io.Writer, path string, sess *sessions.Session, selected []numberedRecord, filtered bool) {
	_, _ = fmt.Fprintf(w, "session: %s\n", path)
	_, _ = fmt.Fprintf(w, "folder: %s\n", sess.Metadata.Folder)
	if ff := sess.Metadata.ForkedFrom; ff != nil {
		_, _ = fmt.Fprintf(w, "forked_from: session=%s record=%s\n", ff.SessionID, ff.RecordID)
	}
	if filtered {
		_, _ = fmt.Fprintf(w, "records: %d of %d\n\n", len(selected), len(sess.Records))
	} else {
		_, _ = fmt.Fprintf(w, "records: %d\n\n", len(sess.Records))
	}
	for _, sel := range selected {
		switch r := sel.record.(type) {
		case sessions.Message:
			renderMessage(w, sel.number, r)
		case sessions.Event:
			renderEvent(w, sel.number, r)
		case sessions.Compaction:
			renderCompaction(w, sel.number, r)
		}
		_, _ = fmt.Fprintln(w)
	}
}

type showReport struct {
	Session    string          `json:"session"`
	Folder     string          `json:"folder"`
	ForkedFrom *showForkOrigin `json:"forked_from,omitempty"`
	Records    int             `json:"records"`
	Selected   int             `json:"selected"`
	Filtered   bool            `json:"filtered"`
	Entries    []showEntry     `json:"entries"`
}

type showForkOrigin struct {
	SessionID string `json:"session_id"`
	RecordID  string `json:"record_id"`
}

type showEntry struct {
	Number       int                `json:"number"`
	Type         string             `json:"type"`
	ID           string             `json:"id"`
	Timestamp    string             `json:"timestamp"`
	ParentID     string             `json:"parent_id,omitempty"`
	Role         string             `json:"role,omitempty"`
	Content      *string            `json:"content,omitempty"`
	ContentParts *[]json.RawMessage `json:"content_parts,omitempty"`
	ToolCallID   string             `json:"tool_call_id,omitempty"`
	ToolCalls    []showToolCall     `json:"tool_calls,omitempty"`
	Kind         string             `json:"kind,omitempty"`
	Payload      json.RawMessage    `json:"payload,omitempty"`
	Summary      string             `json:"summary,omitempty"`
	Provider     string             `json:"provider,omitempty"`
	ModelID      string             `json:"model_id,omitempty"`
}

// sessions.Message's own marshaler preserves the provider-facing escaped
// arguments string, so a consumer gets the unescaped value only because the
// entry is rebuilt here.
type showToolCall struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Arguments    json.RawMessage `json:"arguments,omitempty"`
	RawArguments *string         `json:"raw_arguments,omitempty"`
	InvalidJSON  bool            `json:"invalid_json_arguments"`
}

func BuildShowReport(path string, sess *sessions.Session, selected []numberedRecord, filtered bool) showReport {
	report := showReport{
		Session:  path,
		Folder:   sess.Metadata.Folder,
		Records:  len(sess.Records),
		Selected: len(selected),
		Filtered: filtered,
		Entries:  make([]showEntry, 0, len(selected)),
	}
	if ff := sess.Metadata.ForkedFrom; ff != nil {
		report.ForkedFrom = &showForkOrigin{SessionID: ff.SessionID, RecordID: ff.RecordID}
	}
	for _, sel := range selected {
		report.Entries = append(report.Entries, showRecordEntry(sel))
	}
	return report
}

func showRecordEntry(sel numberedRecord) showEntry {
	switch r := sel.record.(type) {
	case sessions.Message:
		e := showEntry{
			Number: sel.number, Type: "message", ID: r.ID, Timestamp: formatTimestamp(r.Timestamp),
			ParentID: r.ParentID, Role: r.Role, ToolCallID: r.ToolCallID,
		}
		if r.Content.IsList() {
			parts := make([]json.RawMessage, 0, len(r.Content.Parts()))
			for _, p := range r.Content.Parts() {
				parts = append(parts, p.Raw)
			}
			e.ContentParts = &parts
		} else {
			text := r.Content.Text()
			e.Content = &text
		}
		for _, tc := range r.ToolCalls {
			e.ToolCalls = append(e.ToolCalls, showToolCallEntry(tc))
		}
		return e
	case sessions.Event:
		return showEntry{
			Number: sel.number, Type: "event", ID: r.ID, Timestamp: formatTimestamp(r.Timestamp),
			ParentID: r.ParentID, Kind: r.Kind, Payload: r.Payload,
		}
	case sessions.Compaction:
		return showEntry{
			Number: sel.number, Type: "compaction", ID: r.ID, Timestamp: formatTimestamp(r.Timestamp),
			ParentID: r.ParentID, Summary: r.Summary, Provider: r.Provider, ModelID: r.ModelID,
		}
	}
	return showEntry{Number: sel.number}
}

func showToolCallEntry(tc sessions.ToolCall) showToolCall {
	name, display, invalid := toolCallArguments(tc.Raw)
	if invalid {
		return showToolCall{ID: tc.ID, Name: name, RawArguments: &display, InvalidJSON: true}
	}
	return showToolCall{ID: tc.ID, Name: name, Arguments: json.RawMessage(display)}
}

func renderCompaction(w io.Writer, n int, c sessions.Compaction) {
	_, _ = fmt.Fprintf(w, "%d. compaction  %s\n", n, formatTimestamp(c.Timestamp))
	_, _ = fmt.Fprintf(w, "    generated by: provider=%s model=%s\n", c.Provider, c.ModelID)
	_, _ = fmt.Fprintf(w, "    source record: parent_id=%s\n", c.ParentID)
	_, _ = fmt.Fprintln(w, "    summary:")
	writeIndented(w, "      ", c.Summary)
}

func renderMessage(w io.Writer, n int, m sessions.Message) {
	header := fmt.Sprintf("%d. message  role=%s  %s", n, m.Role, formatTimestamp(m.Timestamp))
	if m.ToolCallID != "" {
		header += "  answers tool_call " + m.ToolCallID
	}
	_, _ = fmt.Fprintln(w, header)

	if m.Content.IsList() {
		for _, p := range m.Content.Parts() {
			_, _ = fmt.Fprintf(w, "    [content part type=%s] %s\n", p.Type, compactJSON(p.Raw))
		}
	} else if text := m.Content.Text(); text != "" {
		writeIndented(w, "    ", text)
	}

	for _, tc := range m.ToolCalls {
		name, display, invalid := toolCallArguments(tc.Raw)
		flag := ""
		if invalid {
			flag = "  [invalid JSON arguments]"
		}
		_, _ = fmt.Fprintf(w, "    tool_call %s  %s%s\n", tc.ID, name, flag)
		writeIndented(w, "      ", display)
	}
}

func renderEvent(w io.Writer, n int, e sessions.Event) {
	_, _ = fmt.Fprintf(w, "%d. event  kind=%s  %s\n", n, e.Kind, formatTimestamp(e.Timestamp))
	var d events.ConnectDecision
	if e.Kind == events.KindConnectDecision && json.Unmarshal(e.Payload, &d) == nil {
		writeIndented(w, "    ", connectDecisionText(d))
		return
	}
	var sw events.SandboxWriteRefused
	if e.Kind == events.KindSandboxWriteRefused && json.Unmarshal(e.Payload, &sw) == nil {
		writeIndented(w, "    ", sandboxWriteRefusedText(sw))
		return
	}
	if pretty, ok := prettyJSON(e.Payload); ok {
		writeIndented(w, "    ", pretty)
	} else {
		writeIndented(w, "    ", strings.TrimSpace(string(e.Payload)))
	}
}

const sandboxWriteFix = "/settings, permissions tab, writable folders, press a"

func sandboxWriteRefusedText(p events.SandboxWriteRefused) string {
	esc := permissions.SingleLineControlEscape
	line := "sandbox likely refused write: " + esc(p.Path)
	if p.Process != "" {
		line += " (" + esc(p.Process) + ")"
	}
	if p.Folder == "" {
		return line + "\nnot grantable: " + esc(cmp.Or(p.Reason, "unknown reason"))
	}
	folder := esc(p.Folder)
	if p.Variable != "" {
		folder += " (" + esc(p.Variable) + ")"
	}
	return line + "\nto allow it, add the writable folder " + folder + ": " + sandboxWriteFix
}

func connectDecisionText(d events.ConnectDecision) string {
	times := ""
	if d.Count > 1 {
		times = fmt.Sprintf(" (%d times)", d.Count)
	}
	dest := permissions.SingleLineControlEscape(d.Destination)
	if d.Decision == "allowed" {
		return fmt.Sprintf("connect %s allowed by %s%s", dest, d.Step, times)
	}
	line := fmt.Sprintf("connect %s denied: %s%s\nhow to grant: ", dest, permissions.SingleLineControlEscape(d.Reason), times)
	if strings.HasPrefix(d.Reason, "always denied: ") {
		return line + "it is always denied; no grant opens it"
	}
	if d.Destination == events.UnknownDestination {
		return line + "the destination could not be read, so no grant names it"
	}
	ap, err := netip.ParseAddrPort(d.Destination)
	tcp := err == nil && ap.Port() != 0
	if !tcp && !filepath.IsAbs(d.Destination) {
		return line + "the recorded destination is not an IP:port endpoint or an absolute socket path, so it cannot be saved as a grant"
	}
	line += "add " + dest + " to connect_grants in ~/.codemeld/global/settings.yaml or .codemeld/settings.local.yaml"
	if tcp {
		return line
	}
	return line + "; a saved grant works only for a socket outside the command's write roots, otherwise allow it when asked (in the TUI or with --prompt-for-approval)"
}

// A malformed call is returned raw with invalid set, so it is shown rather than dropped.
func toolCallArguments(raw json.RawMessage) (name, display string, invalid bool) {
	var tc struct {
		Function struct {
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"function"`
	}
	if err := json.Unmarshal(raw, &tc); err != nil {
		return "", strings.TrimSpace(string(raw)), true
	}
	pretty, ok := prettyJSON([]byte(tc.Function.Arguments))
	if !ok {
		return tc.Function.Name, tc.Function.Arguments, true
	}
	return tc.Function.Name, pretty, false
}

func prettyJSON(raw []byte) (string, bool) {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return "", false
	}
	return buf.String(), true
}

func compactJSON(raw json.RawMessage) string {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return strings.TrimSpace(string(raw))
	}
	return buf.String()
}

func writeIndented(w io.Writer, prefix, s string) {
	for _, line := range strings.Split(s, "\n") {
		_, _ = fmt.Fprintf(w, "%s%s\n", prefix, line)
	}
}

func formatTimestamp(t time.Time) string {
	return t.UTC().Format(tsDisplayLayout)
}
