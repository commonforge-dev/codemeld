// Package mcphost connects codemeld to MCP servers and turns their tools into codemeld tools.
package mcphost

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"

	"codemeld.dev/codemeld/internal/config"
)

type State string

const (
	StateConnecting     State = "connecting"
	StateConnected      State = "connected"
	StateFailed         State = "failed"
	StateNotApproved    State = "not approved"
	StateDeclined       State = "declined"
	StatePaused         State = "paused"
	StateSignInRequired State = "sign-in required"
)

type RemoteConfig struct {
	URL             string
	MaxMessageBytes int64
	Header          http.Header
	OAuth           *transport.OAuthConfig
	RefreshRejected func(ctx context.Context, authorization string) error
}

var ErrSignInRequired = errors.New("sign-in required")

var ErrTokenRejected = errors.New("token rejected")

var errCrossOriginRedirect = errors.New("redirect to another origin refused")

var errInsecureURL = errors.New("request to a URL that is not https refused")

var errRefreshed = errors.New("token refreshed")

var handshakeTimeout = 15 * time.Second

var supportedVersions = []string{"2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"}

const maxErrorBodyBytes = 64 << 10

type UnavailableError struct {
	State State
}

func (e *UnavailableError) Error() string { return "unavailable: " + string(e.State) }

type Conn struct {
	cfg      RemoteConfig
	version  string
	Tools    []mcp.Tool
	Excluded int
	proc     *localProc

	mu              sync.Mutex
	client          *client.Client
	state           State
	reason          string
	reconnect       bool
	failures        int
	closed          bool
	reconnecting    chan struct{}
	cancelReconnect context.CancelFunc
	changed         func(State, string)
}

func (c *Conn) CallTool(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	cl, err := c.ready(ctx)
	if err != nil {
		return nil, err
	}
	ctx = c.withParamHeaders(withRejected(ctx), req)
	markSent(ctx)
	res, err := cl.CallTool(ctx, req)
	if err != nil && c.cfg.refreshAfter401(ctx, err) {
		res, err = cl.CallTool(ctx, req)
	}
	if oauthErr := (*transport.OAuthAuthorizationRequiredError)(nil); c.cfg.OAuth != nil && errors.As(err, &oauthErr) {
		err = signInError{err: err}
	}
	if authErr := (*transport.AuthorizationRequiredError)(nil); c.cfg.Header.Get("Authorization") != "" && errors.As(err, &authErr) {
		err = tokenRejectedError{err: authErr}
	}
	c.record(ctx, cl, err)
	return res, err
}

func (c *Conn) ready(ctx context.Context) (*client.Client, error) {
	c.mu.Lock()
	for c.reconnecting != nil && !c.closed {
		wait := c.reconnecting
		c.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		c.mu.Lock()
	}
	state, reconnect, current, closed := c.state, c.reconnect, c.client, c.closed
	if closed || state != StateConnected || !reconnect {
		c.mu.Unlock()
		switch {
		case closed:
			return nil, net.ErrClosed
		case state != StateConnected:
			return nil, &UnavailableError{State: state}
		}
		return current, nil
	}
	dctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	c.reconnecting, c.cancelReconnect = done, cancel
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.reconnecting, c.cancelReconnect = nil, nil
		c.mu.Unlock()
		cancel()
		close(done)
	}()

	fresh, _, err := dial(dctx, c.cfg, false, client.WithProtocolVersion(c.version))
	c.mu.Lock()
	closed, terminal := c.closed, c.state
	if closed || terminal != StateConnected || errors.Is(ctx.Err(), context.Canceled) {
		c.mu.Unlock()
		if fresh != nil {
			_ = fresh.Close()
		}
		switch {
		case closed:
			return nil, net.ErrClosed
		case terminal != StateConnected:
			return nil, &UnavailableError{State: terminal}
		}
		return nil, ctx.Err()
	}
	switch {
	case errors.Is(err, ErrSignInRequired):
		c.setStateLocked(StateSignInRequired, "")
	case err != nil:
		c.setStateLocked(StateFailed, err.Error())
	}
	if err != nil {
		state := c.state
		c.mu.Unlock()
		return nil, &UnavailableError{State: state}
	}
	c.client, c.reconnect = fresh, false
	c.mu.Unlock()
	_ = current.Close()
	return fresh, nil
}

func (c *Conn) record(ctx context.Context, used *client.Client, err error) {
	if c.proc != nil || errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if used != c.client || c.state != StateConnected {
		return
	}
	var transportErr *transport.Error
	switch {
	case errors.Is(err, ErrSignInRequired):
		c.setStateLocked(StateSignInRequired, "")
	case errors.Is(err, ErrTokenRejected):
		c.setStateLocked(StateFailed, err.Error())
	case !errors.As(err, &transportErr):
		c.failures = 0
	case !mcp.IsModernProtocol(c.version):
		c.reconnect = true
	default:
		c.failures++
		if c.failures >= 3 {
			c.setStateLocked(StateFailed, "3 consecutive transport failures")
		}
	}
}

func (c *Conn) ProtocolVersion() string { return c.version }

func (c *Conn) Close() {
	c.mu.Lock()
	c.closed = true
	cl, wait, cancel := c.client, c.reconnecting, c.cancelReconnect
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	_ = cl.Close()
	if wait != nil {
		<-wait
	}
	if c.proc != nil {
		c.proc.stop()
	}
}

func ConnectRemote(ctx context.Context, cfg RemoteConfig) (*Conn, error) {
	if cfg.MaxMessageBytes <= 0 {
		return nil, errors.New("message size bound must be positive")
	}
	excluded := 0
	c, tools, err := dial(ctx, cfg, true,
		client.WithInvalidToolHandler(func(context.Context, mcp.Tool, error) { excluded++ }))
	if err != nil {
		return nil, err
	}
	return &Conn{cfg: cfg, client: c, version: c.ProtocolVersion(), Tools: tools, Excluded: excluded, state: StateConnected}, nil
}

func dial(ctx context.Context, cfg RemoteConfig, listTools bool, opts ...client.ClientOption) (*client.Client, []mcp.Tool, error) {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	c, tools, err := dialOnce(ctx, cfg, listTools, true, opts...)
	if errors.Is(err, errRefreshed) {
		return dialOnce(ctx, cfg, listTools, false, opts...)
	}
	return c, tools, err
}

func newStatusClient(serverURL string, max int64, oauth bool) (*http.Client, *statusTransport) {
	rt := &statusTransport{base: http.DefaultTransport, max: max}
	if server, err := url.Parse(serverURL); err == nil {
		rt.loopback = server.Scheme == "http" && loopbackHTTP(server.Host)
	}
	if oauth {
		rt.binding = newResourceBinding(serverURL, discoveryBase(serverURL))
	}
	return &http.Client{Transport: rt, CheckRedirect: sameOriginRedirect}, rt
}

func dialOnce(ctx context.Context, cfg RemoteConfig, listTools, refresh bool, opts ...client.ClientOption) (*client.Client, []mcp.Tool, error) {
	ctx = withRejected(ctx)
	httpClient, rt := newStatusClient(cfg.URL, cfg.MaxMessageBytes, cfg.OAuth != nil)
	headers := map[string]string{}
	for k := range cfg.Header {
		headers[k] = cfg.Header.Get(k)
	}
	topts := []transport.StreamableHTTPCOption{
		transport.WithHTTPHeaders(headers),
		transport.WithHTTPBasicClient(&http.Client{Transport: streamTransport{rt}, CheckRedirect: sameOriginRedirect}),
		transport.WithHTTPLogger(slog.New(slog.DiscardHandler)),
		transport.WithHTTPMaxMessageBytes(cfg.MaxMessageBytes),
	}
	if cfg.OAuth != nil {
		oauth := *cfg.OAuth
		oauth.HTTPClient = httpClient
		topts = append(topts, transport.WithHTTPOAuth(oauth))
	}
	t, err := transport.NewStreamableHTTP(cfg.URL, topts...)
	if err != nil {
		return nil, nil, errors.New("connection failed")
	}
	hctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if cfg.OAuth != nil {
		if err := checkAuthServer(hctx, t.GetOAuthHandler(), rt); err != nil {
			return nil, nil, err
		}
	}
	dt := &discoverTransport{StreamableHTTP: t}
	c := client.NewClient(dt, append([]client.ClientOption{client.WithManualInputRoundTrips()}, opts...)...)

	tools, err := handshake(hctx, c, listTools)
	if err != nil {
		reason := failureReason(hctx, err, dt.last.Load().get(), dt.discovered.Load(), cfg.Header.Get("Authorization") != "")
		if refresh && cfg.refreshAfter401(hctx, err) {
			reason = errRefreshed
		}
		rt.bound.Store(&hctx)
		_ = c.Close()
		return nil, nil, reason
	}
	return c, tools, nil
}

func loopbackHTTP(host string) bool {
	_, err := config.MCPOrigin((&url.URL{Scheme: "http", Host: host}).String())
	return err == nil
}

type versionError struct{ server []string }

func (e versionError) Error() string {
	var safe []string
	for _, v := range e.server {
		if _, err := time.Parse(time.DateOnly, v); err == nil {
			safe = append(safe, v)
		}
	}
	server := strings.Join(safe, ", ")
	if server == "" {
		server = "unknown"
	}
	return "server supports MCP " + server + "; codemeld supports " + strings.Join(supportedVersions, ", ")
}

func handshake(ctx context.Context, c *client.Client, listTools bool) ([]mcp.Tool, error) {
	if err := c.Start(ctx); err != nil {
		return nil, err
	}
	req := mcp.InitializeRequest{}
	req.Params.ClientInfo = mcp.Implementation{Name: "codemeld"}
	if _, err := c.Initialize(ctx, req); err != nil {
		return nil, err
	}
	if v := c.ProtocolVersion(); !slices.Contains(supportedVersions, v) {
		return nil, versionError{server: []string{v}}
	}
	if !listTools {
		return nil, nil
	}
	res, err := c.ListTools(ctx, mcp.ListToolsRequest{})
	if err != nil {
		return nil, err
	}
	return res.Tools, nil
}

func failureReason(ctx context.Context, err error, status int, discovered, token bool) error {
	var unsupported mcp.UnsupportedProtocolVersionError
	var authRequired *transport.AuthorizationRequiredError
	var oauthRequired *transport.OAuthAuthorizationRequiredError
	var mismatch versionError
	switch {
	case errors.As(err, &mismatch):
		return mismatch
	case errors.As(err, &unsupported):
		return versionErrorFrom(unsupported)
	case errors.As(err, &oauthRequired), errors.Is(err, transport.ErrAuthorizationServerChanged):
		return signInError{err: err}
	case errors.As(err, &authRequired) && token:
		return tokenRejectedError{err: authRequired}
	case errors.As(err, &authRequired):
		return signInError{err: authRequired}
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return errors.New("timed out after 15 seconds")
	case errors.Is(err, transport.ErrMessageTooLarge):
		return errors.New("response too large")
	case errors.Is(err, errCrossOriginRedirect):
		return errCrossOriginRedirect
	case discovered && errors.Unwrap(err) == nil:
		// mcp-go wraps every failure after a server/discover result except "lists no modern version".
		return versionError{}
	case status != 0:
		return fmt.Errorf("HTTP %d", status)
	default:
		return errors.New("connection failed")
	}
}

func versionErrorFrom(e mcp.UnsupportedProtocolVersionError) versionError {
	if len(e.Supported) > 0 {
		return versionError{server: e.Supported}
	}
	if e.Version == "" {
		return versionError{}
	}
	return versionError{server: []string{e.Version}}
}

type signInError struct {
	err error
}

func (signInError) Error() string { return ErrSignInRequired.Error() }

func (e signInError) Is(target error) bool { return target == ErrSignInRequired }

func (e signInError) Unwrap() error { return e.err }

type tokenRejectedError struct {
	err *transport.AuthorizationRequiredError
}

func (tokenRejectedError) Error() string { return ErrTokenRejected.Error() }

func (e tokenRejectedError) Is(target error) bool { return target == ErrTokenRejected }

func (e tokenRejectedError) Unwrap() error { return e.err }

func chooseCredential(serverURL string, creds []config.MCPCredential) (config.MCPCredential, bool) {
	origin, err := config.MCPOrigin(serverURL)
	i := slices.IndexFunc(creds, func(c config.MCPCredential) bool { return err == nil && c.Origin == origin })
	if i < 0 {
		return config.MCPCredential{}, false
	}
	return creds[i], true
}

func credentialToken(c config.MCPCredential) string {
	if c.TokenEnv != "" {
		return os.Getenv(c.TokenEnv)
	}
	return c.Token
}

func remoteCredential(serverURL string, creds []config.MCPCredential) (header http.Header, failure string) {
	c, static := chooseCredential(serverURL, creds)
	token := credentialToken(c)
	switch {
	case !static:
		return nil, ""
	case token == "":
		return nil, "token variable " + c.TokenEnv + " not set"
	}
	return http.Header{"Authorization": {"Bearer " + token}}, ""
}

func sameServer(a, b config.MCPServer) bool {
	return a.Name == b.Name && a.Source == b.Source && a.URL == b.URL && a.Command == b.Command &&
		slices.Equal(a.Args, b.Args) && maps.Equal(a.Env, b.Env)
}

func target(s config.MCPServer) string {
	if s.Command != "" {
		return s.Command
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	first := via[0].URL
	if req.URL.Scheme != first.Scheme || req.URL.Host != first.Host {
		return errCrossOriginRedirect
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

type discoverTransport struct {
	*transport.StreamableHTTP
	discovered atomic.Bool
	last       atomic.Pointer[callStatus]
}

func (t *discoverTransport) SendRequest(ctx context.Context, req transport.JSONRPCRequest) (*transport.JSONRPCResponse, error) {
	s := &callStatus{}
	t.last.Store(s)
	resp, err := t.StreamableHTTP.SendRequest(context.WithValue(ctx, callStatusKey{}, s), req)
	t.discovered.Store(err == nil && resp != nil && resp.Error == nil && req.Method == string(mcp.MethodServerDiscover))
	return resp, err
}

func (t *discoverTransport) SendNotification(ctx context.Context, n mcp.JSONRPCNotification) error {
	s := &callStatus{}
	t.last.Store(s)
	return t.StreamableHTTP.SendNotification(context.WithValue(ctx, callStatusKey{}, s), n)
}

type callStatusKey struct{}

// Replies to server requests inherit the request's context, so the record locks at the request's own
// first non-redirect response; only an SSE resume GET, which continues the call, writes past it.
type callStatus struct {
	mu     sync.Mutex
	code   int
	locked bool
}

func (s *callStatus) set(code int, resume bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.locked || resume {
		s.code = code
		s.locked = code/100 != 3
	}
}

func (s *callStatus) get() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.code
}

type statusTransport struct {
	base     http.RoundTripper
	max      int64
	loopback bool
	binding  *resourceBinding
	bound    atomic.Pointer[context.Context]
	tooLarge atomic.Bool
}

func (t *statusTransport) allows(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http" && t.loopback && loopbackHTTP(u.Host))
}

// OAuth handlers parse any body as JSON, so only the MCP streamable transport may leave an event stream to mcp-go's per-message bound.
type streamTransport struct{ *statusTransport }

func (t streamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.roundTrip(req, true)
}

func (t *statusTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.roundTrip(req, false)
}

func (t *statusTransport) roundTrip(req *http.Request, stream bool) (*http.Response, error) {
	if !t.allows(req.URL.String()) {
		return nil, errInsecureURL
	}
	s, _ := req.Context().Value(callStatusKey{}).(*callStatus)
	if bound := t.bound.Load(); bound != nil {
		if err := (*bound).Err(); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithCancel(req.Context())
		context.AfterFunc(*bound, cancel)
		req = req.WithContext(ctx)
	}
	resume := req.Method == http.MethodGet && req.Header.Get("Last-Event-ID") != ""
	req = replaceParamHeaders(req)
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK && t.binding != nil && protectedResourcePath(req.URL.Path) {
		s.set(0, resume)
		return t.observeResource(req, resp)
	}
	if resp.StatusCode/100 == 2 {
		s.set(0, resume)
		return t.boundJSON(resp, stream)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		s.set(0, resume)
		if r, _ := req.Context().Value(rejectedKey{}).(*rejectedAuth); r != nil && req.Header.Get("Authorization") != "" {
			sent := req.Header.Get("Authorization")
			r.v.Store(&sent)
		}
	} else {
		s.set(resp.StatusCode, resume)
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, min(maxErrorBodyBytes, t.max)), resp.Body}
	return resp, nil
}

func (t *statusTransport) boundJSON(resp *http.Response, stream bool) (*http.Response, error) {
	if mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); stream && mediaType == "text/event-stream" {
		return resp, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, t.max+1))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > t.max {
		t.tooLarge.Store(true)
		return nil, transport.ErrMessageTooLarge
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}
