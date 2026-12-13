package mcphost

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"

	"codemeld.dev/codemeld/internal/tools"
)

var callTimeout = 120 * time.Second

type Caller interface {
	CallTool(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error)
}

type Tool struct {
	server   string
	remote   bool
	target   string
	def      mcp.Tool
	params   map[string]any
	caller   Caller
	redactor *Redactor
}

func NewTool(server string, remote bool, target string, def mcp.Tool, c Caller, r *Redactor) *Tool {
	var params map[string]any
	if raw, err := json.Marshal(def.InputSchema); err == nil {
		_ = json.Unmarshal(raw, &params)
	}
	return &Tool{server: server, remote: remote, target: target, def: def, params: params, caller: c, redactor: r}
}

func (t *Tool) Name() string { return "mcp__" + t.server + "__" + t.def.Name }

func (t *Tool) SubjectKind() string { return "tool" }

func (t *Tool) Server() string { return t.server }

func (t *Tool) MCPServerTarget() (remote bool, target string) { return t.remote, t.target }

func (t *Tool) Advertise() tools.Metadata {
	params, _ := redactJSON(t.redactor, t.params).(map[string]any)
	return tools.Metadata{Description: t.redactor.Redact(t.def.Description), Parameters: params}
}

func redactJSON(r *Redactor, v any) any {
	switch v := v.(type) {
	case string:
		return r.Redact(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			out[r.Redact(k)] = redactJSON(r, e)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = redactJSON(r, e)
		}
		return out
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return v
		}
		if s := r.Redact(string(raw)); s != string(raw) {
			return s
		}
		return v
	}
}

type CallReport struct {
	Outcome      string
	Duration     time.Duration
	Elicitations []Elicitation
	sent         time.Time
}

type Elicitation struct {
	Mode   string
	Action string
}

func markSent(ctx context.Context) {
	if r, _ := ctx.Value(callReportKey{}).(*CallReport); r != nil {
		r.sent = time.Now()
	}
}

type callReportKey struct{}

func WithCallReport(ctx context.Context, r *CallReport) context.Context {
	return context.WithValue(ctx, callReportKey{}, r)
}

const maxInputRounds = 10

func (t *Tool) Invoke(ctx context.Context, args map[string]any) (tools.Result, error) {
	report, _ := ctx.Value(callReportKey{}).(*CallReport)
	if report == nil {
		report = &CallReport{}
	}
	st := &callState{server: t.server, report: report}
	res, err := t.invoke(context.WithValue(ctx, callStateKey{}, st), report, args)
	notes := st.finish()
	if err != nil || notes == "" {
		return res, err
	}
	notes = t.redactor.Redact(notes)
	if res.ExitCode != 0 {
		res.Stderr = append([]byte(notes), res.Stderr...)
	} else {
		res.Stdout = append([]byte(notes), res.Stdout...)
	}
	return res, nil
}

func (t *Tool) invoke(ctx context.Context, report *CallReport, args map[string]any) (tools.Result, error) {
	var req mcp.CallToolRequest
	req.Params.Name = t.def.Name
	req.Params.Arguments = args
	name := t.server
	report.Duration = 0
	for round := 0; ; round++ {
		res, timedOut, err := t.callOnce(ctx, report, req)
		if err != nil {
			report.Outcome = "transport_error"
			var capErr mcp.MissingRequiredClientCapabilityError
			if errors.As(err, &capErr) {
				report.Outcome = "tool_error"
				return t.fail("server " + name + " needs the MCP capability " + capErr.Capability + ", which codemeld does not support yet")
			}
			if ctx.Err() != nil {
				return tools.Result{}, ctx.Err()
			}
			var linkErr mcp.URLElicitationRequiredError
			if errors.As(err, &linkErr) && len(linkErr.Elicitations) > 0 {
				report.Outcome = "tool_error"
				return t.linkRequired(ctx, linkErr.Elicitations)
			}
			var unavailable *UnavailableError
			if errors.As(err, &unavailable) {
				report.Outcome, report.Duration = "unavailable", 0
				return t.fail("server " + name + " unavailable: " + string(unavailable.State))
			}
			if timedOut {
				report.Outcome = "timeout"
				return t.fail("server " + name + " call failed: timed out after 120 seconds")
			}
			var transportErr *transport.Error
			if errors.As(err, &transportErr) {
				return t.fail("server " + name + " call failed: " + transportReason(err))
			}
			return t.fail("server " + name + " returned an error: " + err.Error())
		}
		report.Outcome = "tool_error"
		if res.NeedsInput() {
			if len(res.InputRequests) == 0 {
				return t.fail("server " + name + " is busy; try again")
			}
			for _, r := range res.InputRequests {
				if r.Method != mcp.MethodElicitationCreate {
					return t.fail("server " + name + " asked for user input during the call, which codemeld does not support yet; nothing was sent back")
				}
			}
			if round == maxInputRounds {
				return t.fail("server " + name + " kept asking for input; stopped after 10 rounds")
			}
			answers := mcp.InputResponses{}
			for _, id := range slices.Sorted(maps.Keys(res.InputRequests)) {
				var params mcp.ElicitationParams
				if p := res.InputRequests[id].Elicitation; p != nil {
					params = *p
				}
				answers[id] = mcp.NewElicitationInputResponse(answerElicitation(ctx, params))
			}
			req.Params.InputResponses, req.Params.RequestState = answers, res.RequestState
			continue
		}
		if res.ResultType == "task" {
			return t.fail("server " + name + " started a background task, which codemeld does not support yet")
		}
		text := contentText(res.Content)
		if res.IsError {
			return t.fail(text)
		}
		report.Outcome = "ok"
		return tools.Result{Stdout: []byte(t.redactor.Redact(text))}, nil
	}
}

func (t *Tool) linkRequired(ctx context.Context, links []mcp.ElicitationParams) (tools.Result, error) {
	needs := "server " + t.server + " needs you to open a link before this tool can run"
	if elicit, _ := ctx.Value(elicitorKey{}).(elicitor); elicit == nil {
		if st, _ := ctx.Value(callStateKey{}).(*callState); st != nil {
			st.record(mcp.ElicitationModeURL, "unavailable", "")
		}
		return t.fail(needs + ", which is not possible in this run")
	}
	for _, p := range links {
		p.Mode = mcp.ElicitationModeURL
		answerElicitation(ctx, p)
	}
	return t.fail(needs + "; ask again once you have finished")
}

func (t *Tool) callOnce(ctx context.Context, report *CallReport, req mcp.CallToolRequest) (*mcp.CallToolResult, bool, error) {
	callCtx, cancel := withPausableTimeout(ctx, callTimeout)
	defer cancel()
	report.sent = time.Now()
	res, err := t.caller.CallTool(callCtx, req)
	report.Duration += time.Since(report.sent)
	return res, errors.Is(context.Cause(callCtx), context.DeadlineExceeded), err
}

func (t *Tool) fail(msg string) (tools.Result, error) {
	return tools.Result{ExitCode: 1, Stderr: []byte(t.redactor.Redact(msg) + "\n")}, nil
}

func transportReason(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out after 120 seconds"
	case errors.Is(err, transport.ErrMessageTooLarge):
		return "response too large"
	case errors.Is(err, transport.ErrSessionTerminated):
		return "session expired"
	default:
		return "connection failed"
	}
}

func contentText(items []mcp.Content) string {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		switch c := item.(type) {
		case mcp.TextContent:
			parts = append(parts, c.Text)
		case mcp.EmbeddedResource:
			if r, ok := c.Resource.(mcp.TextResourceContents); ok {
				parts = append(parts, r.Text)
			} else {
				parts = append(parts, "[resource content omitted]")
			}
		case mcp.ImageContent:
			parts = append(parts, "[image content omitted]")
		case mcp.AudioContent:
			parts = append(parts, "[audio content omitted]")
		case mcp.ResourceLink:
			parts = append(parts, "[resource_link content omitted]")
		default:
			parts = append(parts, "["+wireType(item)+" content omitted]")
		}
	}
	return strings.Join(parts, "\n")
}

func wireType(item mcp.Content) string {
	var v struct {
		Type string `json:"type"`
	}
	raw, _ := json.Marshal(item)
	_ = json.Unmarshal(raw, &v)
	return v.Type
}

var ErrElicitBusy = errors.New("another dialog is open")

type ElicitRequest struct {
	Server  string
	Message string
	Mode    string
	URL     string
	Fields  []ElicitField
}

type ElicitField struct {
	Name        string
	Title       string
	Description string
	Kind        string
	Format      string
	Options     []ElicitOption
	Default     any
	Min         *float64
	Max         *float64
	MinLength   *int
	MaxLength   *int
	Required    bool
}

type ElicitOption struct {
	Value string
	Title string
}

type ElicitAnswer struct {
	Action string
	Values map[string]any
}

type elicitor func(context.Context, ElicitRequest) (ElicitAnswer, error)

type elicitorKey struct{}

func WithElicitor(ctx context.Context, f func(context.Context, ElicitRequest) (ElicitAnswer, error)) context.Context {
	return context.WithValue(ctx, elicitorKey{}, elicitor(f))
}

func elicitationCapabilities() mcp.ClientCapabilities {
	return mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapability{Form: &struct{}{}, URL: &struct{}{}}}
}

type callStateKey struct{}

type callState struct {
	server string
	report *CallReport

	mu       sync.Mutex
	notes    []string
	closed   bool
	cancels  []context.CancelFunc
	admitted sync.WaitGroup
}

func (s *callState) admit(ctx context.Context) (context.Context, func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil, false
	}
	ctx, cancel := context.WithCancel(ctx)
	s.cancels = append(s.cancels, cancel)
	s.admitted.Add(1)
	return ctx, func() {
		cancel()
		s.admitted.Done()
	}, true
}

func (s *callState) record(mode, action, note string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.report.Elicitations = append(s.report.Elicitations, Elicitation{Mode: mode, Action: action})
	if note != "" {
		s.notes = append(s.notes, "codemeld: server "+s.server+" "+note+"\n")
	}
}

func (s *callState) finish() string {
	s.mu.Lock()
	s.closed = true
	for _, cancel := range s.cancels {
		cancel()
	}
	s.mu.Unlock()
	s.admitted.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.notes, "")
}

func declined() mcp.ElicitationResult {
	return mcp.ElicitationResult{ElicitationResponse: mcp.ElicitationResponse{Action: mcp.ElicitationResponseActionDecline}}
}

func answerElicitation(ctx context.Context, p mcp.ElicitationParams) mcp.ElicitationResult {
	st, _ := ctx.Value(callStateKey{}).(*callState)
	elicit, _ := ctx.Value(elicitorKey{}).(elicitor)
	if st == nil {
		return declined()
	}
	ctx, done, ok := st.admit(ctx)
	if !ok {
		return declined()
	}
	defer done()
	mode, label := mcp.ElicitationModeForm, "form"
	if p.Mode == mcp.ElicitationModeURL {
		mode, label = mcp.ElicitationModeURL, "link"
	}
	if elicit == nil {
		if mode == mcp.ElicitationModeURL {
			st.record(mode, "unavailable", "asked you to open a link; declined: prompts are not available in this run")
		} else {
			st.record(mode, "unavailable", "asked for input (form); declined: prompts are not available in this run")
		}
		return declined()
	}
	req := ElicitRequest{Server: st.server, Message: p.Message, Mode: mode}
	if mode == mcp.ElicitationModeURL {
		if u, err := url.Parse(p.URL); err != nil || u.Host == "" {
			st.record(mode, "decline", "asked you to open a link codemeld cannot show; declined")
			return declined()
		}
		req.URL = p.URL
	} else {
		fields, ok := elicitFields(p)
		if !ok {
			st.record(mode, "decline", "asked for input with a form codemeld cannot show; declined")
			return declined()
		}
		req.Fields = fields
	}
	if pause, _ := ctx.Value(pauseKey{}).(func() func()); pause != nil {
		defer pause()()
	}
	ans, err := elicit(ctx, req)
	asked := "asked for input (" + label + "); "
	switch {
	case errors.Is(err, ErrElicitBusy):
		st.record(mode, "cancel", asked+"could not be shown: another dialog is open")
	case err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		st.record(mode, "cancel", asked+"the server's time limit was reached")
	case err == nil && ans.Action == "accept":
		st.record(mode, "accept", "asked the user for input ("+label+"); the user accepted")
		res := mcp.ElicitationResult{ElicitationResponse: mcp.ElicitationResponse{Action: mcp.ElicitationResponseActionAccept}}
		if mode == mcp.ElicitationModeForm {
			res.Content = ans.Values
		}
		return res
	case err == nil && ans.Action == "decline":
		st.record(mode, "decline", "asked the user for input ("+label+"); the user declined")
		return declined()
	default:
		st.record(mode, "cancel", "asked the user for input ("+label+"); the user cancelled")
	}
	return mcp.ElicitationResult{ElicitationResponse: mcp.ElicitationResponse{Action: mcp.ElicitationResponseActionCancel}}
}

var elicitFormats = []string{"", "email", "uri", "date", "date-time"}

func elicitFields(p mcp.ElicitationParams) ([]ElicitField, bool) {
	if p.Mode != "" && p.Mode != mcp.ElicitationModeForm {
		return nil, false
	}
	raw, err := json.Marshal(p.RequestedSchema)
	var schema struct {
		Type       string                     `json:"type"`
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err != nil || json.Unmarshal(raw, &schema) != nil || schema.Type != "object" {
		return nil, false
	}
	fields := make([]ElicitField, 0, len(schema.Properties))
	for _, name := range slices.Sorted(maps.Keys(schema.Properties)) {
		var prop struct {
			Type        string   `json:"type"`
			Title       string   `json:"title"`
			Description string   `json:"description"`
			Format      string   `json:"format"`
			Enum        []any    `json:"enum"`
			EnumNames   []string `json:"enumNames"`
			OneOf       []struct {
				Const any    `json:"const"`
				Title string `json:"title"`
			} `json:"oneOf"`
			Default   any      `json:"default"`
			Minimum   *float64 `json:"minimum"`
			Maximum   *float64 `json:"maximum"`
			MinLength *int     `json:"minLength"`
			MaxLength *int     `json:"maxLength"`
		}
		if json.Unmarshal(schema.Properties[name], &prop) != nil {
			return nil, false
		}
		f := ElicitField{Name: name, Title: prop.Title, Description: prop.Description, Kind: prop.Type, Default: prop.Default,
			Min: prop.Minimum, Max: prop.Maximum, MinLength: prop.MinLength, MaxLength: prop.MaxLength, Required: slices.Contains(schema.Required, name)}
		switch prop.Type {
		case "number", "integer", "boolean":
		case "string":
			if !slices.Contains(elicitFormats, prop.Format) {
				return nil, false
			}
			f.Format = prop.Format
			switch {
			case len(prop.Enum) > 0:
				if len(prop.EnumNames) != 0 && len(prop.EnumNames) != len(prop.Enum) {
					return nil, false
				}
				for i, v := range prop.Enum {
					value, ok := v.(string)
					if !ok {
						return nil, false
					}
					title := value
					if len(prop.EnumNames) > 0 {
						title = prop.EnumNames[i]
					}
					f.Options = append(f.Options, ElicitOption{Value: value, Title: title})
				}
				f.Kind = "enum"
			case len(prop.OneOf) > 0:
				for _, o := range prop.OneOf {
					value, ok := o.Const.(string)
					if !ok {
						return nil, false
					}
					title := o.Title
					if title == "" {
						title = value
					}
					f.Options = append(f.Options, ElicitOption{Value: value, Title: title})
				}
				f.Kind = "enum"
			}
		default:
			return nil, false
		}
		fields = append(fields, f)
	}
	return fields, true
}

type pauseKey struct{}

type pausableTimer struct {
	mu      sync.Mutex
	timer   *time.Timer
	left    time.Duration
	started time.Time
	paused  int
	stopped bool
}

func withPausableTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	p := &pausableTimer{left: d, started: time.Now()}
	p.timer = time.AfterFunc(d, func() { cancel(context.DeadlineExceeded) })
	return context.WithValue(ctx, pauseKey{}, p.pause), func() {
		p.stop()
		cancel(nil)
	}
}

func (p *pausableTimer) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	p.timer.Stop()
}

func (p *pausableTimer) pause() func() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.paused == 0 && !p.stopped {
		if p.timer.Stop() {
			p.left -= time.Since(p.started)
		} else {
			p.stopped = true
		}
	}
	p.paused++
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.paused--
		if p.paused == 0 && !p.stopped {
			p.started = time.Now()
			p.timer.Reset(p.left)
		}
	}
}
