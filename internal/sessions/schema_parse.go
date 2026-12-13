package sessions

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"codemeld.dev/codemeld/internal/ids"
)

func parseMetadataLine(raw json.RawMessage) (Metadata, error) {
	if !isJSONObject(raw) {
		return Metadata{}, fmt.Errorf("metadata line: must be a JSON object")
	}
	var line struct {
		Type     *string         `json:"type"`
		Metadata json.RawMessage `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &line); err != nil {
		return Metadata{}, fmt.Errorf("metadata line: %w", err)
	}
	if line.Type == nil || *line.Type != "metadata" {
		return Metadata{}, fmt.Errorf("metadata line: type must be %q", "metadata")
	}
	if len(line.Metadata) == 0 {
		return Metadata{}, fmt.Errorf("metadata: required object is missing")
	}
	return parseMetadata(line.Metadata)
}

func parseMetadata(raw json.RawMessage) (Metadata, error) {
	if !isJSONObject(raw) {
		return Metadata{}, fmt.Errorf("metadata: must be a JSON object")
	}
	var rm struct {
		ID            *string         `json:"id"`
		Folder        *string         `json:"folder"`
		StartedAt     *string         `json:"started_at"`
		UpdatedAt     *string         `json:"updated_at"`
		SchemaVersion *int            `json:"schema_version"`
		Title         *string         `json:"title"`
		TitleSource   *string         `json:"title_source"`
		ForkedFrom    json.RawMessage `json:"forked_from"`
	}
	if err := json.Unmarshal(raw, &rm); err != nil {
		return Metadata{}, fmt.Errorf("metadata: %w", err)
	}
	if rm.ID == nil {
		return Metadata{}, fmt.Errorf("metadata.id: required field is missing")
	}
	if !ids.IsValidSessionID(*rm.ID) {
		return Metadata{}, fmt.Errorf("metadata.id: %q is not a valid session id", *rm.ID)
	}
	if rm.Folder == nil {
		return Metadata{}, fmt.Errorf("metadata.folder: required field is missing")
	}
	if rm.StartedAt == nil {
		return Metadata{}, fmt.Errorf("metadata.started_at: required field is missing")
	}
	started, err := parseTimestamp(*rm.StartedAt)
	if err != nil {
		return Metadata{}, fmt.Errorf("metadata.started_at: %w", err)
	}
	if rm.UpdatedAt == nil {
		return Metadata{}, fmt.Errorf("metadata.updated_at: required field is missing")
	}
	updated, err := parseTimestamp(*rm.UpdatedAt)
	if err != nil {
		return Metadata{}, fmt.Errorf("metadata.updated_at: %w", err)
	}
	if rm.SchemaVersion == nil {
		return Metadata{}, fmt.Errorf("metadata.schema_version: required field is missing")
	}
	title := ""
	if rm.Title != nil {
		title = *rm.Title
	}
	titleSource := ""
	if rm.TitleSource != nil {
		titleSource = *rm.TitleSource
	}
	forkedFrom, err := parseForkOrigin(rm.ForkedFrom)
	if err != nil {
		return Metadata{}, err
	}
	return Metadata{
		ID:            *rm.ID,
		Folder:        *rm.Folder,
		StartedAt:     started,
		UpdatedAt:     updated,
		SchemaVersion: *rm.SchemaVersion,
		Title:         title,
		TitleSource:   titleSource,
		ForkedFrom:    forkedFrom,
	}, nil
}

func parseForkOrigin(raw json.RawMessage) (*ForkOrigin, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if !isJSONObject(trimmed) {
		return nil, fmt.Errorf("metadata.forked_from: must be a JSON object")
	}
	var wf struct {
		SessionID *string `json:"session_id"`
		RecordID  *string `json:"record_id"`
	}
	if err := json.Unmarshal(trimmed, &wf); err != nil {
		return nil, fmt.Errorf("metadata.forked_from: %w", err)
	}
	if wf.SessionID == nil {
		return nil, fmt.Errorf("metadata.forked_from.session_id: required field is missing")
	}
	if wf.RecordID == nil {
		return nil, fmt.Errorf("metadata.forked_from.record_id: required field is missing")
	}
	return &ForkOrigin{SessionID: *wf.SessionID, RecordID: *wf.RecordID}, nil
}

func parseRecord(i int, raw json.RawMessage) (Record, error) {
	if !isJSONObject(raw) {
		return nil, fmt.Errorf("records[%d]: must be a JSON object", i)
	}
	var disc struct {
		Type *string `json:"type"`
	}
	if err := json.Unmarshal(raw, &disc); err != nil {
		return nil, fmt.Errorf("records[%d].type: %w", i, err)
	}
	if disc.Type == nil {
		return nil, fmt.Errorf("records[%d]: missing required field \"type\"", i)
	}
	switch *disc.Type {
	case "message":
		return parseMessage(i, raw)
	case "event":
		return parseEvent(i, raw)
	case "compaction":
		return parseCompaction(i, raw)
	default:
		return nil, fmt.Errorf("records[%d]: unknown record type %q", i, *disc.Type)
	}
}

var validRoles = map[string]struct{}{
	"user":          {},
	"assistant":     {},
	"system":        {},
	"tool":          {},
	"model_context": {},
}

func parseMessage(i int, raw json.RawMessage) (Record, error) {
	var rm struct {
		ID         *string         `json:"id"`
		Role       *string         `json:"role"`
		Content    json.RawMessage `json:"content"`
		Timestamp  *string         `json:"timestamp"`
		ToolCalls  json.RawMessage `json:"tool_calls"`
		ToolCallID json.RawMessage `json:"tool_call_id"`
		ParentID   json.RawMessage `json:"parent_id"`
		Reasoning  json.RawMessage `json:"reasoning"`
	}
	if err := json.Unmarshal(raw, &rm); err != nil {
		return nil, fmt.Errorf("records[%d]: %w", i, err)
	}
	if rm.ID == nil {
		return nil, fmt.Errorf("records[%d].id: required field is missing", i)
	}
	if !ids.IsValidV7(*rm.ID) {
		return nil, fmt.Errorf("records[%d].id: %q is not a valid UUIDv7", i, *rm.ID)
	}
	if rm.Role == nil {
		return nil, fmt.Errorf("records[%d].role: required field is missing", i)
	}
	if _, ok := validRoles[*rm.Role]; !ok {
		return nil, fmt.Errorf("records[%d].role: %q is not one of user/assistant/system/tool/model_context", i, *rm.Role)
	}
	if rm.Timestamp == nil {
		return nil, fmt.Errorf("records[%d].timestamp: required field is missing", i)
	}
	ts, err := parseTimestamp(*rm.Timestamp)
	if err != nil {
		return nil, fmt.Errorf("records[%d].timestamp: %w", i, err)
	}
	if len(bytes.TrimSpace(rm.Content)) == 0 {
		return nil, fmt.Errorf("records[%d].content: required field is missing", i)
	}
	content, err := parseContent(i, rm.Content)
	if err != nil {
		return nil, err
	}
	if *rm.Role == "model_context" {
		if err := validateModelContextContent(i, content); err != nil {
			return nil, err
		}
	}
	parentID, err := parseParentID(i, rm.ParentID)
	if err != nil {
		return nil, err
	}
	msg := Message{ID: *rm.ID, Role: *rm.Role, Content: content, Timestamp: ts, ParentID: parentID}
	// Record sibling-field presence by JSON-key presence (an absent key leaves the
	// RawMessage empty; a present null still counts), but interpret the value only
	// on the role permitted to carry it. Parsing a disallowed-role value
	// here would surface a shape error (e.g. "tool_calls: must be a list" for a
	// present null, or a tool_call_id JSON type error) before ValidateRecordStream
	// could emit the exact "is only permitted on role: ..." sibling-field error;
	// deferring the parse lets the role-placement rule win.
	if len(bytes.TrimSpace(rm.ToolCalls)) != 0 {
		msg.toolCallsPresent = true
		if msg.Role == "assistant" {
			calls, err := parseToolCalls(i, rm.ToolCalls)
			if err != nil {
				return nil, err
			}
			msg.ToolCalls = calls
		}
	}
	// tool_call_id mirrors the tool_calls handling above: presence is tracked for
	// every role, but a present non-null value is decoded only on role: tool. A
	// present null leaves ToolCallID empty (which trips the tool-message empty
	// check); a present value on a non-tool role stays unparsed so the sibling-field
	// rule reports it.
	if trimmed := bytes.TrimSpace(rm.ToolCallID); len(trimmed) != 0 {
		msg.toolCallIDPresent = true
		if msg.Role == "tool" && !bytes.Equal(trimmed, []byte("null")) {
			if err := json.Unmarshal(trimmed, &msg.ToolCallID); err != nil {
				return nil, fmt.Errorf("records[%d].tool_call_id: %w", i, err)
			}
		}
	}
	if len(bytes.TrimSpace(rm.Reasoning)) != 0 {
		r, err := parseReasoning(i, msg.Role, rm.Reasoning)
		if err != nil {
			return nil, err
		}
		msg.Reasoning = r
	}
	return msg, nil
}

func parseReasoning(i int, role string, raw json.RawMessage) (*Reasoning, error) {
	if role != "assistant" {
		return nil, fmt.Errorf("records[%d].reasoning: is only permitted on role: assistant", i)
	}
	var r Reasoning
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("records[%d].reasoning: %w", i, err)
	}
	if r.Provider == "" || r.ModelID == "" {
		return nil, fmt.Errorf("records[%d].reasoning: provider and model_id must be non-empty strings", i)
	}
	if d := bytes.TrimSpace(r.Details); len(d) != 0 {
		var entries []json.RawMessage
		if d[0] != '[' || json.Unmarshal(d, &entries) != nil {
			return nil, fmt.Errorf("records[%d].reasoning.details: must be a list", i)
		}
		for j, e := range entries {
			if e[0] != '{' {
				return nil, fmt.Errorf("records[%d].reasoning.details[%d]: must be an object", i, j)
			}
		}
	}
	if r.Text == "" && len(r.Details) == 0 {
		return nil, fmt.Errorf("records[%d].reasoning: needs text or details", i)
	}
	return &r, nil
}

func validateModelContextContent(i int, c Content) error {
	if !c.IsList() || len(c.Parts()) == 0 {
		return fmt.Errorf("records[%d].content: model_context message must be a non-empty list of image_url parts", i)
	}
	for j, p := range c.Parts() {
		if p.Type != "image_url" {
			return fmt.Errorf("records[%d].content[%d]: model_context parts must be image_url, got %q", i, j, p.Type)
		}
	}
	return nil
}

func parseContent(i int, raw json.RawMessage) (Content, error) {
	t := bytes.TrimSpace(raw)
	switch t[0] {
	case '"':
		var s string
		if err := json.Unmarshal(t, &s); err != nil {
			return Content{}, fmt.Errorf("records[%d].content: %w", i, err)
		}
		return TextContent(s), nil
	case '[':
		var elems []json.RawMessage
		if err := json.Unmarshal(t, &elems); err != nil {
			return Content{}, fmt.Errorf("records[%d].content: %w", i, err)
		}
		parts := make([]ContentPart, 0, len(elems))
		for j, e := range elems {
			et := bytes.TrimSpace(e)
			if len(et) == 0 || et[0] != '{' {
				return Content{}, fmt.Errorf("records[%d].content[%d]: content part must be a JSON object", i, j)
			}
			var probe struct {
				Type *string `json:"type"`
			}
			if err := json.Unmarshal(e, &probe); err != nil {
				return Content{}, fmt.Errorf("records[%d].content[%d].type: %w", i, j, err)
			}
			if probe.Type == nil {
				return Content{}, fmt.Errorf("records[%d].content[%d]: content part is missing a string \"type\"", i, j)
			}
			parts = append(parts, ContentPart{Type: *probe.Type, Raw: e})
		}
		return PartsContent(parts), nil
	default:
		return Content{}, fmt.Errorf("records[%d].content: must be a string or a list of content-part objects", i)
	}
}

func parseToolCalls(i int, raw json.RawMessage) ([]ToolCall, error) {
	t := bytes.TrimSpace(raw)
	if t[0] != '[' {
		return nil, fmt.Errorf("records[%d].tool_calls: must be a list", i)
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(t, &elems); err != nil {
		return nil, fmt.Errorf("records[%d].tool_calls: %w", i, err)
	}
	calls := make([]ToolCall, 0, len(elems))
	for j, e := range elems {
		et := bytes.TrimSpace(e)
		if len(et) == 0 || et[0] != '{' {
			return nil, fmt.Errorf("records[%d].tool_calls[%d]: must be a JSON object", i, j)
		}
		var probe struct {
			ID   *string `json:"id"`
			Type *string `json:"type"`
		}
		if err := json.Unmarshal(e, &probe); err != nil {
			return nil, fmt.Errorf("records[%d].tool_calls[%d].type: %w", i, j, err)
		}
		// The type-must-be-"function" rule is enforced by
		// ValidateRecordStream, not here, so the production load path returns the
		// exact error with its record index. Parsing only preserves the
		// id and type for that validator and keeps the entry's raw JSON verbatim.
		id := ""
		if probe.ID != nil {
			id = *probe.ID
		}
		typ := ""
		if probe.Type != nil {
			typ = *probe.Type
		}
		calls = append(calls, ToolCall{ID: id, Type: typ, Raw: e})
	}
	return calls, nil
}

func parseEvent(i int, raw json.RawMessage) (Record, error) {
	var re struct {
		ID        *string         `json:"id"`
		Kind      *string         `json:"kind"`
		Timestamp *string         `json:"timestamp"`
		Payload   json.RawMessage `json:"payload"`
		ParentID  json.RawMessage `json:"parent_id"`
	}
	if err := json.Unmarshal(raw, &re); err != nil {
		return nil, fmt.Errorf("records[%d]: %w", i, err)
	}
	if re.ID == nil {
		return nil, fmt.Errorf("records[%d].id: required field is missing", i)
	}
	if !ids.IsValidV7(*re.ID) {
		return nil, fmt.Errorf("records[%d].id: %q is not a valid UUIDv7", i, *re.ID)
	}
	if re.Kind == nil {
		return nil, fmt.Errorf("records[%d].kind: required field is missing", i)
	}
	if *re.Kind == "" {
		return nil, fmt.Errorf("records[%d].kind: must be a non-empty string", i)
	}
	if re.Timestamp == nil {
		return nil, fmt.Errorf("records[%d].timestamp: required field is missing", i)
	}
	ts, err := parseTimestamp(*re.Timestamp)
	if err != nil {
		return nil, fmt.Errorf("records[%d].timestamp: %w", i, err)
	}
	if len(bytes.TrimSpace(re.Payload)) == 0 {
		return nil, fmt.Errorf("records[%d].payload: required field is missing", i)
	}
	if !isJSONObject(re.Payload) {
		return nil, fmt.Errorf("records[%d].payload: must be a JSON object", i)
	}
	parentID, err := parseParentID(i, re.ParentID)
	if err != nil {
		return nil, err
	}
	return Event{ID: *re.ID, Kind: *re.Kind, Timestamp: ts, Payload: re.Payload, ParentID: parentID, rawLine: string(raw)}, nil
}

func parseCompaction(i int, raw json.RawMessage) (Record, error) {
	var rc struct {
		ID        *string         `json:"id"`
		Timestamp *string         `json:"timestamp"`
		Summary   *string         `json:"summary"`
		Provider  *string         `json:"provider"`
		ModelID   *string         `json:"model_id"`
		ParentID  json.RawMessage `json:"parent_id"`
	}
	if err := json.Unmarshal(raw, &rc); err != nil {
		return nil, fmt.Errorf("records[%d]: %w", i, err)
	}
	if rc.ID == nil {
		return nil, fmt.Errorf("records[%d].id: required field is missing", i)
	}
	if !ids.IsValidV7(*rc.ID) {
		return nil, fmt.Errorf("records[%d].id: %q is not a valid UUIDv7", i, *rc.ID)
	}
	if rc.Timestamp == nil {
		return nil, fmt.Errorf("records[%d].timestamp: required field is missing", i)
	}
	ts, err := parseTimestamp(*rc.Timestamp)
	if err != nil {
		return nil, fmt.Errorf("records[%d].timestamp: %w", i, err)
	}
	if rc.Summary == nil {
		return nil, fmt.Errorf("records[%d].summary: required field is missing", i)
	}
	if strings.TrimSpace(*rc.Summary) == "" {
		return nil, fmt.Errorf("records[%d].summary: must be a non-empty string", i)
	}
	if rc.Provider == nil {
		return nil, fmt.Errorf("records[%d].provider: required field is missing", i)
	}
	if strings.TrimSpace(*rc.Provider) == "" {
		return nil, fmt.Errorf("records[%d].provider: must be a non-empty string", i)
	}
	if rc.ModelID == nil {
		return nil, fmt.Errorf("records[%d].model_id: required field is missing", i)
	}
	if strings.TrimSpace(*rc.ModelID) == "" {
		return nil, fmt.Errorf("records[%d].model_id: must be a non-empty string", i)
	}
	parentID, err := parseParentID(i, rc.ParentID)
	if err != nil {
		return nil, err
	}
	return Compaction{ID: *rc.ID, Timestamp: ts, Summary: *rc.Summary, Provider: *rc.Provider, ModelID: *rc.ModelID, ParentID: parentID}, nil
}

func isJSONObject(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && t[0] == '{'
}
