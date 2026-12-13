package provider

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/openai/openai-go/v3/packages/ssestream"
)

// --- streaming bridge: Responses SSE events -> chat-completion chunks --------

// responsesEvent is the discriminated Responses streaming event. type selects the
// variant; the remaining fields are the union of the shapes the bridge consumes.
type responsesEvent struct {
	Type   string `json:"type"`
	Delta  string `json:"delta"`
	ItemID string `json:"item_id"`
	// Arguments is the complete function-call argument string on a
	// function_call_arguments.done event (its delta-stream counterpart uses Delta).
	Arguments string           `json:"arguments"`
	Item      *responsesItem   `json:"item"`
	Response  *responsesResult `json:"response"`
}

// responsesItem is an output item carried by output_item.added/done events. For a
// function_call item, id is the streaming correlation key (matched by later
// arguments events' item_id) and call_id is the tool-call id codemeld must echo back
// as the function_call_output's call_id.
type responsesItem struct {
	Type      string `json:"type"`
	ID        string `json:"id"`
	CallID    string `json:"call_id"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// responsesResult is the completed response object carried by response.completed
// (and the terminal failure events), holding the final usage and any error sentence.
type responsesResult struct {
	Usage *responsesUsage `json:"usage"`
	Error *responsesError `json:"error"`
}

type responsesUsage struct {
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
	TotalTokens  int64 `json:"total_tokens"`
	// Pointer so an omitted detail stays distinct from a reported zero.
	InputTokensDetails struct {
		CachedTokens *int64 `json:"cached_tokens"`
	} `json:"input_tokens_details"`
}

type responsesError struct {
	Message string `json:"message"`
}

// callState tracks one in-flight function call so streamed argument fragments
// correlate to a stable tool-call index and the id/name are emitted exactly once.
type callState struct {
	index        int64
	streamedArgs bool
}

// responsesBridge is an adapter-owned ssestream.Decoder that consumes the Responses
// SSE event stream (decoded by the wrapped raw decoder) and emits synthetic
// openai.ChatCompletionChunk JSON, so turn.Run and ToolLoop consume ChatGPT turns
// through the unchanged chat-completion stream contract: output_text deltas become
// content chunks, function-call items become tool_call deltas keyed by a stable
// index, response.completed becomes a finish chunk plus an include_usage-style usage
// chunk, and a malformed or out-of-order function-call sequence becomes a safe
// stream error rather than a partial, id-less tool call.
type responsesBridge struct {
	src    ssestream.Decoder
	redact func(string) string

	queue [][]byte // synthetic chunk payloads not yet handed to the Stream
	cur   ssestream.Event
	err   error

	calls           map[string]*callState // keyed by Responses output-item id
	nextIndex       int64
	sawFunctionCall bool
}

func newResponsesBridge(src ssestream.Decoder, redact func(string) string) *responsesBridge {
	return &responsesBridge{src: src, redact: redact, calls: map[string]*callState{}}
}

// Next advances to the next synthetic chunk, pulling and translating raw Responses
// events until at least one chunk is queued or the source ends. A translation error
// stops the stream and is surfaced through Err (turn.Run seals any partial reply and
// classifies it as a stream drop).
func (b *responsesBridge) Next() bool {
	for len(b.queue) == 0 {
		if !b.src.Next() {
			b.err = b.src.Err()
			return false
		}
		if err := b.translate(b.src.Event()); err != nil {
			b.err = err
			return false
		}
	}
	b.cur = ssestream.Event{Data: b.queue[0]}
	b.queue = b.queue[1:]
	return true
}

func (b *responsesBridge) Event() ssestream.Event { return b.cur }
func (b *responsesBridge) Close() error           { return b.src.Close() }
func (b *responsesBridge) Err() error             { return b.err }

// translate maps one raw Responses event to zero or more queued chunk payloads.
// Unhandled event types (response.created, in_progress, content_part.*,
// reasoning.*, …) and the terminal [DONE] marker produce nothing.
func (b *responsesBridge) translate(evt ssestream.Event) error {
	data := bytes.TrimSpace(evt.Data)
	if len(data) == 0 || bytes.HasPrefix(data, []byte("[DONE]")) {
		return nil
	}
	var e responsesEvent
	if err := json.Unmarshal(data, &e); err != nil {
		return fmt.Errorf("openai-chatgpt: decode Responses event: %v", b.redact(err.Error()))
	}
	switch e.Type {
	case "response.output_text.delta":
		b.enqueueContent(e.Delta)
	case "response.output_item.added":
		if e.Item != nil && e.Item.Type == "function_call" {
			return b.seedFunctionCall(e.Item)
		}
	case "response.function_call_arguments.delta":
		return b.enqueueFunctionArgs(e.ItemID, e.Delta)
	case "response.function_call_arguments.done":
		return b.completeFunctionArgs(e.ItemID, e.Arguments)
	case "response.output_item.done":
		if e.Item != nil && e.Item.Type == "function_call" {
			if err := b.seedFunctionCall(e.Item); err != nil {
				return err
			}
			return b.completeFunctionArgs(e.Item.ID, e.Item.Arguments)
		}
	case "response.completed":
		b.enqueueCompletion(e.Response)
	case "response.failed", "response.incomplete", "error":
		return b.responseError(e)
	}
	return nil
}

// enqueueContent queues an assistant content delta; an empty delta is dropped so it
// never reaches the turn loop as a no-op content choice.
func (b *responsesBridge) enqueueContent(delta string) {
	if delta == "" {
		return
	}
	b.queue = append(b.queue, marshalChunk(chunkPayload{
		Choices: []chunkChoice{{Delta: chunkDelta{Content: delta}}},
	}))
}

// seedFunctionCall registers a function-call item and emits its id+name once. The
// id and name must be present (they identify the call for tool_call_id correlation);
// a function-call announcement missing either is a protocol violation
// surfaced as a safe error rather than a partial tool call.
func (b *responsesBridge) seedFunctionCall(item *responsesItem) error {
	if _, ok := b.calls[item.ID]; ok {
		return nil
	}
	if item.CallID == "" || item.Name == "" {
		return fmt.Errorf("openai-chatgpt: function call missing call id or name for item %q", b.redact(item.ID))
	}
	st := &callState{index: b.nextIndex}
	b.nextIndex++
	b.calls[item.ID] = st
	b.sawFunctionCall = true
	b.queue = append(b.queue, marshalChunk(toolCallChunk(st.index, item.CallID, item.Name, "")))
	return nil
}

// enqueueFunctionArgs queues a streamed argument fragment for a known function call.
// Arguments for an item whose name/id were never announced cannot be assembled into
// a correlatable call, so they surface a safe protocol error.
func (b *responsesBridge) enqueueFunctionArgs(itemID, delta string) error {
	st, ok := b.calls[itemID]
	if !ok {
		return fmt.Errorf("openai-chatgpt: function-call arguments before name/id for item %q", b.redact(itemID))
	}
	if delta == "" {
		return nil
	}
	st.streamedArgs = true
	b.queue = append(b.queue, marshalChunk(toolCallChunk(st.index, "", "", delta)))
	return nil
}

// completeFunctionArgs emits the complete argument string for a function call when
// it was not already streamed incrementally (a backend that sends only the
// arguments.done / output_item.done full value and no deltas). When deltas already
// streamed, it is a no-op so arguments are never duplicated.
func (b *responsesBridge) completeFunctionArgs(itemID, arguments string) error {
	st, ok := b.calls[itemID]
	if !ok {
		return fmt.Errorf("openai-chatgpt: function-call completion before name/id for item %q", b.redact(itemID))
	}
	if st.streamedArgs || arguments == "" {
		return nil
	}
	st.streamedArgs = true
	b.queue = append(b.queue, marshalChunk(toolCallChunk(st.index, "", "", arguments)))
	return nil
}

// enqueueCompletion emits the terminal finish chunk (tool_calls when any function
// call streamed, otherwise stop) and, when the response carried usage, an
// include_usage-style usage chunk so model_response records the exact token totals
// instead of usage_missing.
func (b *responsesBridge) enqueueCompletion(resp *responsesResult) {
	finish := "stop"
	if b.sawFunctionCall {
		finish = "tool_calls"
	}
	b.queue = append(b.queue, marshalChunk(chunkPayload{
		Choices: []chunkChoice{{FinishReason: finish}},
	}))
	if resp != nil && resp.Usage != nil {
		u := &chunkUsage{
			PromptTokens:     resp.Usage.InputTokens,
			CompletionTokens: resp.Usage.OutputTokens,
			TotalTokens:      resp.Usage.TotalTokens,
		}
		if cached := resp.Usage.InputTokensDetails.CachedTokens; cached != nil {
			u.PromptTokensDetails = &chunkPromptTokensDetails{CachedTokens: *cached}
		}
		b.queue = append(b.queue, marshalChunk(chunkPayload{
			Choices: []chunkChoice{},
			Usage:   u,
		}))
	}
}

// responseError surfaces a terminal Responses failure event as a safe, redacted
// stream error: it prefers the response's error sentence and falls back to the event
// type, never echoing token/account-derived values.
func (b *responsesBridge) responseError(e responsesEvent) error {
	msg := e.Type
	if e.Response != nil && e.Response.Error != nil && e.Response.Error.Message != "" {
		msg = e.Response.Error.Message
	}
	return fmt.Errorf("openai-chatgpt: %s", b.redact(msg))
}

// --- synthetic chat-completion chunk JSON -----------------------------------

type chunkPayload struct {
	Choices []chunkChoice `json:"choices"`
	Usage   *chunkUsage   `json:"usage,omitempty"`
}

type chunkChoice struct {
	Index        int64      `json:"index"`
	Delta        chunkDelta `json:"delta"`
	FinishReason string     `json:"finish_reason,omitempty"`
}

type chunkDelta struct {
	Content   string          `json:"content,omitempty"`
	ToolCalls []chunkToolCall `json:"tool_calls,omitempty"`
}

type chunkToolCall struct {
	Index    int64             `json:"index"`
	ID       string            `json:"id,omitempty"`
	Type     string            `json:"type,omitempty"`
	Function chunkToolCallFunc `json:"function"`
}

type chunkToolCallFunc struct {
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments,omitempty"`
}

// chunkUsage mirrors openai.CompletionUsage's stream fields; the three counts are
// always emitted (no omitempty) so model.normalizeUsage sees them as present-and-valid
// rather than usage_missing. PromptTokensDetails takes the opposite default: emitting
// it for a response that carried no cached count would synthesize a false reported zero.
type chunkUsage struct {
	PromptTokens        int64                     `json:"prompt_tokens"`
	CompletionTokens    int64                     `json:"completion_tokens"`
	TotalTokens         int64                     `json:"total_tokens"`
	PromptTokensDetails *chunkPromptTokensDetails `json:"prompt_tokens_details,omitempty"`
}

type chunkPromptTokensDetails struct {
	CachedTokens int64 `json:"cached_tokens"`
}

// toolCallChunk builds a single-tool-call delta chunk at the given stable index. The
// id and name are sent only on the seed fragment (empty on argument fragments); the
// turn loop's assembleToolCalls keeps the first non-empty id and concatenates name
// and arguments across fragments, mirroring OpenAI's streamed tool-call shape.
func toolCallChunk(index int64, id, name, args string) chunkPayload {
	return chunkPayload{Choices: []chunkChoice{{Delta: chunkDelta{ToolCalls: []chunkToolCall{{
		Index:    index,
		ID:       id,
		Type:     "function",
		Function: chunkToolCallFunc{Name: name, Arguments: args},
	}}}}}}
}

// marshalChunk renders a synthetic chunk to JSON. The payload is only strings and
// ints, so marshaling cannot fail and the error is discarded.
func marshalChunk(p chunkPayload) []byte {
	b, _ := json.Marshal(p)
	return b
}
