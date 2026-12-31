// OpenAI ChatGPT (Codex) Responses API adapter: maps codemeld's provider.Request/
// Response turn contract onto the ChatGPT/Codex Responses API at the pinned,
// non-overridable origin, bridging Responses SSE events into the
// openai.ChatCompletionChunk stream the turn loop already consumes, with two-header
// auth and credential-safe HTTP errors. This adapter exception is scoped to the
// built-in openai-chatgpt provider only; Platform/OpenRouter/custom providers keep
// the chat-completions NewClient path unchanged.
package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/packages/ssestream"
)

const (
	// chatGPTCodexBaseURL is the approved origin for ChatGPT/Codex model (Responses
	// API) requests. It is adapter-owned and non-overridable: no
	// setting, environment variable, custom provider, or user base URL may redirect
	// ChatGPT credentials elsewhere. Only in-package tests substitute the unexported
	// baseURL field with a stub server.
	chatGPTCodexBaseURL = "https://chatgpt.com/backend-api/codex"
	// chatGPTResponsesPath is the Responses endpoint appended to the base URL.
	chatGPTResponsesPath = "/responses"
	// chatGPTModelsPath is the model-discovery endpoint appended to the base URL.
	chatGPTModelsPath = "/models"
	// chatGPTAccountHeader carries the stored account id alongside the bearer token.
	// Its value is a credential-derived secret for redaction.
	chatGPTAccountHeader      = "ChatGPT-Account-ID"
	chatGPTCodexClientVersion = "0.180.0"
	// chatGPTCodexOriginator is the Codex client originator/User-Agent identity the
	// discovery endpoint expects alongside the ChatGPT credentials.
	chatGPTCodexOriginator     = "codex_cli_rs"
	chatGPTCodexVersionMaxBody = 1 << 20
)

var (
	chatGPTCodexVersionURL           = "https://registry.npmjs.org/@openai/codex/latest"
	chatGPTCodexVersionLookupTimeout = 5 * time.Second
	codexVersionPattern              = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
)

// chatGPTProviderName is the display name woven into the HTTP-error surface prefix;
// it reuses the catalog's display-name constant.
const chatGPTProviderName = chatGPTDisplayName

// ChatGPTClientConfig expects an already-refreshed access token: the adapter never
// refreshes tokens itself.
type ChatGPTClientConfig struct {
	AccessToken string
	AccountID   string
	Verbosity   string
	// HTTPClient is optional and lets tests point the adapter at a stub server. It
	// changes only the transport, never the pinned origin: the request
	// URL stays chatgpt.com so a test redirects with a RoundTripper, not a base-URL
	// override. Production leaves it nil; either way the adapter wraps it in a
	// redirect-pinned copy (see pinRedirects) so credentials never follow a 3xx off
	// the approved origin.
	HTTPClient *http.Client
}

// chatGPTClient is the Responses API adapter satisfying the provider.Client turn
// contract. accessToken and accountID are the only credentials it holds; both are
// secrets scrubbed from any surfaced error text.
type chatGPTClient struct {
	accessToken string
	accountID   string
	verbosity   string
	// baseURL is the adapter-owned origin; NewChatGPTClient pins it to
	// chatGPTCodexBaseURL and only in-package tests override it.
	baseURL string
	// httpClient is redirect-pinned by pinRedirects so a 3xx from the origin cannot
	// carry the credential headers to another host.
	httpClient *http.Client
}

// NewChatGPTClient builds the ChatGPT/Codex Responses API adapter as a
// provider.Client. It pins the non-overridable approved origin and the caller
// supplies an already-loaded/refreshed access token and account id. The
// returned client speaks the Responses API and is used only for the built-in
// openai-chatgpt provider.
func NewChatGPTClient(cfg ChatGPTClientConfig) Client {
	hc := cfg.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	return &chatGPTClient{
		accessToken: cfg.AccessToken,
		accountID:   cfg.AccountID,
		verbosity:   cfg.Verbosity,
		baseURL:     chatGPTCodexBaseURL,
		httpClient:  pinRedirects(hc),
	}
}

// pinRedirects returns a shallow copy of hc whose redirect policy refuses to follow
// any 3xx response, so the ChatGPT credentials ChatCompletion attaches can never ride
// a redirect off the approved origin. The redirect response is handed
// back unfollowed (http.ErrUseLastResponse) and surfaces as a non-2xx *HTTPError; the
// Responses API answers a direct 200 SSE, so a legitimate request never redirects. The
// passed-in client (http.DefaultClient in production, a test transport otherwise) is
// copied, never mutated, so pinning is side-effect free.
func pinRedirects(hc *http.Client) *http.Client {
	pinned := *hc
	pinned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &pinned
}

// ChatCompletion issues the streaming Responses API request and returns its events
// bridged into the openai.ChatCompletionChunk stream form turn.Run consumes. The
// turn contract always streams (BuildRequest sets Stream=true), so the ChatGPT
// adapter implements only the streaming form; a non-streaming request — never issued
// in production — is refused rather than silently mapped. A non-2xx response is
// surfaced as a credential-redacted *HTTPError (path); a transport failure is
// returned verbatim for the turn layer's transport-failure classifier.
func (c *chatGPTClient) ChatCompletion(ctx context.Context, req Request) (Response, error) {
	if !req.Stream {
		return Response{}, errors.New("openai-chatgpt: non-streaming requests are not supported")
	}
	if err := validateToolNames(req); err != nil {
		return Response{}, err
	}

	responsesReq := buildResponsesRequest(req, c.verbosity)
	body, err := json.Marshal(responsesReq)
	if err != nil {
		return Response{}, fmt.Errorf("openai-chatgpt: encode request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+chatGPTResponsesPath, bytes.NewReader(body))
	if err != nil {
		return Response{}, fmt.Errorf("openai-chatgpt: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "text/event-stream")
	// The only credentials sent, and only to the pinned origin.
	httpReq.Header.Set("Authorization", "Bearer "+c.accessToken)
	httpReq.Header.Set(chatGPTAccountHeader, c.accountID)

	res, err := c.httpClient.Do(httpReq)
	if err != nil {
		// Transport/TLS failure: returned untouched so turn.Run's ClassifyRequestError
		// emits provider_request_failed{dial|tls|...}. The URL names only the pinned
		// origin and path, no credentials.
		return Response{}, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return Response{}, c.surfaceHTTPError(res)
	}
	bridge := newResponsesBridge(ssestream.NewDecoder(res), c.redact)
	return Response{Stream: ssestream.NewStream[openai.ChatCompletionChunk](bridge, nil)}, nil
}

// redact scrubs the locally held ChatGPT credentials and credential-derived values
// from text bound for an error body, surface, or notice, so a provider
// response that echoes the bearer token or account id can never leak them.
func (c *chatGPTClient) redact(s string) string {
	return redactCredentials(s, c.accessToken, c.accountID)
}

// surfaceHTTPError reads a non-2xx Responses response body, redacts locally held
// credentials, and wraps it as the same *HTTPError the chat-completions path
// produces, so turn.Run renders the friendly one-line notice and persists
// provider_request_failed identically — minus any token/account-derived value.
// A body read failure yields an empty body rather than leaking the read error.
func (c *chatGPTClient) surfaceHTTPError(res *http.Response) error {
	var body string
	if res.Body != nil {
		if raw, readErr := io.ReadAll(res.Body); readErr == nil {
			body = string(raw)
		}
		_ = res.Body.Close()
	}
	// Preserve Retry-After so the auto-retry engine can honor a 429/503's
	// requested backoff. It carries no credential-derived value, so it is not
	// redacted; the body still is.
	return newHTTPError(chatGPTProviderName, res.StatusCode, c.redact(body), res.Header.Get("Retry-After"))
}

// --- model discovery: GET /models -> sanitized cache shape ------------------

// discoverModels fetches the account's ChatGPT/Codex model list from the pinned origin
// and parses it into the sanitized cache shape — selection/capability metadata only.
// The response's prompt-bearing base_instructions and model_messages are dropped by
// construction (chatGPTModel has no field for them, so they are never unmarshaled),
// and the raw body is never retained or surfaced: a non-2xx response becomes a
// body-free *HTTPError (status and Retry-After only) and a malformed body becomes a
// redacted decode error with no body echo. The client is redirect-pinned, so the credential-bearing request
// never follows a 3xx off the origin. It performs no caching; the connect-path caller
// persists the adapted result through the injected store writer.
func (c *chatGPTClient) discoverModels(ctx context.Context, clientVersion string) (chatGPTModelCache, error) {
	reqURL := c.baseURL + chatGPTModelsPath + "?client_version=" + clientVersion
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return chatGPTModelCache{}, fmt.Errorf("openai-chatgpt: build discovery request: %w", err)
	}
	httpReq.Header.Set("Accept", "application/json")
	// The ChatGPT credentials, sent only to the pinned origin.
	httpReq.Header.Set("Authorization", "Bearer "+c.accessToken)
	httpReq.Header.Set(chatGPTAccountHeader, c.accountID)
	// Codex client identity the discovery endpoint requires alongside the credentials.
	httpReq.Header.Set("version", clientVersion)
	httpReq.Header.Set("originator", chatGPTCodexOriginator)
	httpReq.Header.Set("User-Agent", chatGPTCodexOriginator+"/"+clientVersion)

	res, err := c.httpClient.Do(httpReq)
	if err != nil {
		// Transport/TLS failure or a refused redirect surfaced by the transport: the
		// error names only the pinned origin and path, no credentials.
		return chatGPTModelCache{}, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		// A discovery non-2xx body can carry prompt-bearing base_instructions /
		// model_messages, so drop it entirely rather than redact-and-retain like the
		// Responses path — preserve only status and Retry-After, never the
		// response bytes.
		if res.Body != nil {
			_ = res.Body.Close()
		}
		return chatGPTModelCache{}, newHTTPError(chatGPTProviderName, res.StatusCode, "", res.Header.Get("Retry-After"))
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return chatGPTModelCache{}, fmt.Errorf("openai-chatgpt: read discovery response: %v", c.redact(err.Error()))
	}
	var cache chatGPTModelCache
	if err := json.Unmarshal(raw, &cache); err != nil {
		// Redact and drop the raw body: a malformed models response can carry large
		// prompt-bearing payloads that must never reach a log or error surface.
		return chatGPTModelCache{}, fmt.Errorf("openai-chatgpt: decode discovery response: %v", c.redact(err.Error()))
	}
	return cache, nil
}

// RefreshChatGPTModelCache runs ChatGPT model discovery with the given session
// credentials, adapts the sanitized result into the shared discovered-model store's
// neutral records, and hands them to write for persistence. It runs only on explicit
// login and on a forced picker refresh — never automatically on picker open, highlight,
// or `codemeld auth status`. The store writer is injected so this package need not
// import internal/config. The returned error carries only a status/path, never a
// credential or a raw or prompt-bearing response body (discoverModels drops those by
// construction).
func RefreshChatGPTModelCache(ctx context.Context, cfg ChatGPTClientConfig, savedVersion string, write func([]ChatGPTStoreModel, string) error) error {
	client, ok := NewChatGPTClient(cfg).(*chatGPTClient)
	if !ok {
		return errors.New("openai-chatgpt: discovery client construction failed")
	}
	version := HighestCodexVersion(lookupCodexVersion(ctx, cfg.HTTPClient), savedVersion, chatGPTCodexClientVersion)
	cache, err := client.discoverModels(ctx, version)
	if err != nil {
		return err
	}
	return write(chatGPTStoreModels(cache), version)
}

func lookupCodexVersion(ctx context.Context, hc *http.Client) string {
	lookup := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if hc != nil {
		lookup.Transport = hc.Transport
	}
	ctx, cancel := context.WithTimeout(ctx, chatGPTCodexVersionLookupTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, chatGPTCodexVersionURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "application/json")
	res, err := lookup.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, chatGPTCodexVersionMaxBody+1))
	if err != nil || len(raw) > chatGPTCodexVersionMaxBody {
		return ""
	}
	var latest struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &latest); err != nil {
		return ""
	}
	return latest.Version
}

func parseCodexVersion(v string) ([]int, bool) {
	if !codexVersionPattern.MatchString(v) {
		return nil, false
	}
	parts := strings.Split(v, ".")
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

func HighestCodexVersion(versions ...string) string {
	var best string
	var bestParts []int
	for _, v := range versions {
		parts, ok := parseCodexVersion(v)
		if ok && (bestParts == nil || slices.Compare(parts, bestParts) > 0) {
			best, bestParts = v, parts
		}
	}
	return best
}

// --- request mapping: provider.Request -> Responses API body ----------------

// responsesRequest is the ChatGPT/Codex Responses API request body. Only the
// fields codemeld populates are modeled; the model id is sent verbatim, system
// text is sent as instructions, and store is explicitly disabled.
type responsesRequest struct {
	Model          string              `json:"model"`
	Instructions   string              `json:"instructions"`
	Input          []responsesInput    `json:"input"`
	Tools          []responsesTool     `json:"tools,omitempty"`
	ToolChoice     string              `json:"tool_choice,omitempty"`
	Stream         bool                `json:"stream"`
	Store          bool                `json:"store"`
	Reasoning      *responsesReasoning `json:"reasoning,omitempty"`
	Text           *responsesText      `json:"text,omitempty"`
	PromptCacheKey string              `json:"prompt_cache_key,omitempty"`
}

type responsesReasoning struct {
	Effort string `json:"effort"`
}

type responsesText struct {
	Verbosity string `json:"verbosity"`
}

// responsesTool is one function tool advertised to the Responses API. The
// Responses function-tool shape is flat (name/description/parameters at the top
// level), unlike chat-completions' nested function object.
type responsesTool struct {
	Type        string         `json:"type"`
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
	// Always sent: when the key is missing, the API makes every declared argument required.
	Strict bool `json:"strict"`
}

// responsesInput is one Responses input item. It models the three shapes codemeld
// produces: a role message with content parts, an assistant function_call, and a
// function_call_output (tool result). Unused fields are omitted so each item
// serializes as exactly one shape.
type responsesInput struct {
	Type    string             `json:"type"`
	Role    string             `json:"role,omitempty"`
	Content []responsesContent `json:"content,omitempty"`
	// function_call item:
	CallID    string `json:"call_id,omitempty"`
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments,omitempty"`
	// function_call_output item:
	Output string `json:"output,omitempty"`
}

type responsesContent struct {
	Type     string  `json:"type"`
	Text     *string `json:"text,omitempty"`
	ImageURL string  `json:"image_url,omitempty"`
}

// buildResponsesRequest maps a streaming provider.Request onto the Responses API
// body, mirroring openAIClient.ChatCompletion's tool and effort handling: tools are
// advertised with automatic tool choice only when non-empty, and tool names are sent
// verbatim (they are already provider-safe and validated before this point).
func buildResponsesRequest(req Request, verbosity string) responsesRequest {
	tools := responsesToolsFromDefs(req.Tools)
	instructions, input := responsesInstructionsAndInput(req.Messages)
	out := responsesRequest{
		Model:          req.Model,
		Instructions:   instructions,
		Input:          input,
		Stream:         true,
		Store:          false,
		PromptCacheKey: req.PromptCacheKey,
	}
	if len(tools) > 0 {
		out.Tools = tools
		out.ToolChoice = "auto"
	}
	if req.Effort != "" {
		out.Reasoning = &responsesReasoning{Effort: req.Effort}
	}
	if verbosity != "" {
		out.Text = &responsesText{Verbosity: verbosity}
	}
	return out
}

// responsesToolsFromDefs maps codemeld's provider-agnostic tool definitions onto
// Responses function tools, sending name, description (only when non-empty), and
// JSON-Schema parameters (only when present) verbatim.
func responsesToolsFromDefs(defs []ToolDefinition) []responsesTool {
	out := make([]responsesTool, 0, len(defs))
	for _, d := range defs {
		out = append(out, responsesTool{
			Type:        "function",
			Name:        d.Name,
			Description: d.Description,
			Parameters:  d.Parameters,
		})
	}
	return out
}

// responsesInstructionsAndInput projects codemeld's provider messages onto the
// ChatGPT/Codex Responses request shape. System messages become top-level
// instructions because the ChatGPT backend rejects request bodies that omit that
// required field; non-system messages preserve order in input. A user message
// becomes input_text, a plain assistant message becomes output_text, assistant
// tool calls become function_call items, and tool results become
// function_call_output items keyed by call id, preserving the tool-call round-trip.
func responsesInstructionsAndInput(msgs []Message) (string, []responsesInput) {
	instructions := make([]string, 0, 1)
	out := make([]responsesInput, 0, len(msgs))
	for _, m := range msgs {
		switch m.Role {
		case "assistant":
			if m.Content != "" {
				out = append(out, roleMessage("assistant", "output_text", m.Content))
			}
			for _, tc := range m.ToolCalls {
				out = append(out, responsesInput{
					Type:      "function_call",
					CallID:    tc.ID,
					Name:      tc.Name,
					Arguments: tc.Arguments,
				})
			}
		case "tool":
			out = append(out, responsesInput{
				Type:   "function_call_output",
				CallID: m.ToolCallID,
				Output: m.Content,
			})
		case "system":
			if m.Content != "" {
				instructions = append(instructions, m.Content)
			}
		default:
			if len(m.Parts) > 0 {
				out = append(out, responsesInput{
					Type:    "message",
					Role:    "user",
					Content: userResponsesContent(m.Parts),
				})
				continue
			}
			out = append(out, roleMessage("user", "input_text", m.Content))
		}
	}
	return strings.Join(instructions, "\n\n"), out
}

func userResponsesContent(parts []ContentPart) []responsesContent {
	out := make([]responsesContent, 0, len(parts))
	for _, p := range parts {
		if p.Type == "image_url" {
			out = append(out, responsesContent{Type: "input_image", ImageURL: p.ImageURL})
			continue
		}
		text := p.Text
		out = append(out, responsesContent{Type: "input_text", Text: &text})
	}
	return out
}

// roleMessage builds a Responses role message carrying a single text content part
// of the given part type (input_text for user/system, output_text for assistant).
func roleMessage(role, partType, text string) responsesInput {
	return responsesInput{
		Type:    "message",
		Role:    role,
		Content: []responsesContent{{Type: partType, Text: &text}},
	}
}
