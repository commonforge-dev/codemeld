package mcphost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mark3labs/mcp-go/client/transport"
)

var (
	signInTransport http.RoundTripper = http.DefaultTransport
	signInTimeout                     = 5 * time.Minute
)

const (
	cimdClientID         = "https://codemeld.dev/oauth/client.json"
	signInRequestTimeout = 30 * time.Second
)

var (
	ErrSignInTimedOut           = errors.New("sign-in timed out")
	ErrNeedsPreregisteredClient = errors.New("this server needs a pre-registered client, which codemeld does not support yet")
	ErrNoSignInDetails          = errors.New("it publishes no sign-in details")
)

type SignInConfig struct {
	ServerURL       string
	MaxMessageBytes int64
	OnReady         func(SignInPrompt)
}

type SignInPrompt struct {
	AuthorizationURL, AuthServerOrigin string
	Port                               int
}

type Login struct {
	Issuer, ClientID, ClientSecret, AccessToken, RefreshToken string
	ExpiresAt                                                 time.Time
	TokenEndpoint                                             string
}

func SignIn(ctx context.Context, cfg SignInConfig) (Login, error) {
	server, err := url.Parse(cfg.ServerURL)
	if err != nil {
		return Login{}, err
	}
	if cfg.MaxMessageBytes <= 0 {
		return Login{}, errors.New("message size bound must be positive")
	}
	allowHTTP := server.Scheme == "http" && loopback(server)

	cb, err := listenCallback()
	if err != nil {
		return Login{}, err
	}
	defer cb.close()
	port := cb.ln.Addr().(*net.TCPAddr).Port
	oc := transport.OAuthConfig{RedirectURI: fmt.Sprintf("http://127.0.0.1:%d/callback", port)}

	d, err := discover(ctx, oc, cfg, allowHTTP)
	if err != nil {
		return Login{}, err
	}
	switch {
	case d.cimd:
		oc.ClientID = cimdClientID
		oc.CredentialsIssuer = d.md.Issuer
		if d, err = discover(ctx, oc, cfg, allowHTTP); err != nil {
			return Login{}, err
		}
	case d.md.RegistrationEndpoint != "":
		if err := d.h.RegisterClient(ctx, "codemeld"); err != nil {
			return Login{}, err
		}
	default:
		return Login{}, ErrNeedsPreregisteredClient
	}

	verifier, err := transport.GenerateCodeVerifier()
	if err != nil {
		return Login{}, err
	}
	state, err := transport.GenerateState()
	if err != nil {
		return Login{}, err
	}
	authURL, err := authorizationURL(ctx, d, state, transport.GenerateCodeChallenge(verifier))
	if err != nil {
		return Login{}, err
	}
	if err := checkURL("authorization URL", authURL, allowHTTP); err != nil {
		return Login{}, err
	}
	authEndpoint, _ := url.Parse(d.md.AuthorizationEndpoint)
	if cfg.OnReady != nil {
		cfg.OnReady(SignInPrompt{AuthorizationURL: authURL, AuthServerOrigin: authEndpoint.Scheme + "://" + authEndpoint.Host, Port: port})
	}

	timer := time.NewTimer(signInTimeout)
	defer timer.Stop()
	var res callbackResult
	select {
	case res = <-cb.got:
	case <-timer.C:
		return Login{}, ErrSignInTimedOut
	case <-ctx.Done():
		return Login{}, ctx.Err()
	}
	if res.err != nil {
		return Login{}, errors.New("the sign-in callback's query is malformed")
	}
	query := res.query

	if err := d.h.ProcessAuthorizationCallback(ctx, query, verifier); err != nil {
		r := NewRedactor(query.Get("code"), verifier, d.h.GetClientSecret())
		return Login{}, redactedError{r.Redact(err.Error()), err}
	}
	tok, err := d.store.GetToken(ctx)
	if err != nil {
		return Login{}, err
	}
	return Login{
		Issuer:        d.h.GetCredentialsIssuer(),
		ClientID:      d.h.GetClientID(),
		ClientSecret:  d.h.GetClientSecret(),
		AccessToken:   tok.AccessToken,
		RefreshToken:  tok.RefreshToken,
		ExpiresAt:     tok.ExpiresAt,
		TokenEndpoint: d.md.TokenEndpoint,
	}, nil
}

// mcp-go appends "?" and its parameters to the endpoint, which breaks an endpoint that already has a query.
func authorizationURL(ctx context.Context, d discovery, state, challenge string) (string, error) {
	raw, err := d.h.GetAuthorizationURL(ctx, state, challenge)
	if err != nil {
		return "", err
	}
	generated, ok := strings.CutPrefix(raw, d.md.AuthorizationEndpoint+"?")
	if !ok {
		return "", errors.New("authorization URL does not start with the authorization endpoint")
	}
	params, err := url.ParseQuery(generated)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(d.md.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, v := range params {
		q[k] = v
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type redactedError struct {
	msg string
	err error
}

func (e redactedError) Error() string { return e.msg }
func (e redactedError) Unwrap() error { return e.err }

type discovery struct {
	h     *transport.OAuthHandler
	store *transport.MemoryTokenStore
	md    *transport.AuthServerMetadata
	cimd  bool
}

func discover(ctx context.Context, oc transport.OAuthConfig, cfg SignInConfig, allowHTTP bool) (discovery, error) {
	rt := &signInRoundTripper{allowHTTP: allowHTTP, max: cfg.MaxMessageBytes, binding: newResourceBinding(cfg.ServerURL, cfg.ServerURL), cimd: map[string]bool{}}
	store := transport.NewMemoryTokenStore()
	oc.PKCEEnabled = true
	oc.TokenStore = store
	oc.HTTPClient = &http.Client{Timeout: signInRequestTimeout, Transport: rt, CheckRedirect: sameOriginRedirect}
	h := transport.NewOAuthHandler(oc)
	h.SetBaseURL(cfg.ServerURL)
	md, err := h.GetServerMetadata(ctx)
	if tooLarge := rt.overflow(); tooLarge != nil {
		return discovery{}, tooLarge
	}
	if err != nil {
		return discovery{}, err
	}
	if err := rt.binding.check(); err != nil {
		return discovery{}, err
	}
	for _, f := range []struct{ name, value string }{
		{"issuer", md.Issuer},
		{"authorization_endpoint", md.AuthorizationEndpoint},
		{"token_endpoint", md.TokenEndpoint},
		{"registration_endpoint", md.RegistrationEndpoint},
	} {
		if f.value == "" && f.name == "registration_endpoint" {
			continue
		}
		if err := checkURL(f.name, f.value, allowHTTP); err != nil {
			return discovery{}, err
		}
	}
	cimd, ok := rt.recorded(md.Issuer)
	if !ok {
		return discovery{}, fmt.Errorf("authorization server %s published no metadata", md.Issuer)
	}
	return discovery{h: h, store: store, md: md, cimd: cimd}, nil
}

type signInRoundTripper struct {
	allowHTTP bool
	max       int64
	binding   *resourceBinding
	mu        sync.Mutex
	cimd      map[string]bool
	tooLarge  error
}

func (t *signInRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if !allowedURL(req.URL, t.allowHTTP) {
		return nil, fmt.Errorf("refused %s: not https", withoutQuery(req.URL))
	}
	resp, err := signInTransport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, t.max+1))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > t.max {
		err := fmt.Errorf("response from %s is larger than %d bytes", withoutQuery(req.URL), t.max)
		t.mu.Lock()
		if t.tooLarge == nil {
			t.tooLarge = err
		}
		t.mu.Unlock()
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if resp.StatusCode != http.StatusOK {
		return resp, nil
	}
	t.binding.observe(req.URL.Path, body)
	if !metadataPath(req.URL.Path) {
		return resp, nil
	}
	var md struct {
		Issuer string `json:"issuer"`
		CIMD   bool   `json:"client_id_metadata_document_supported"`
	}
	if json.Unmarshal(body, &md) == nil && md.Issuer != "" {
		t.mu.Lock()
		t.cimd[md.Issuer] = md.CIMD
		t.mu.Unlock()
	}
	return resp, nil
}

func (t *signInRoundTripper) overflow() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.tooLarge
}

func (t *signInRoundTripper) recorded(issuer string) (cimd, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cimd, ok = t.cimd[issuer]
	return cimd, ok
}

// mcp-go takes the RFC 8707 resource from protected resource metadata and leaves it unset when that
// metadata is missing, so the declared value is checked before any request carries it.
type resourceBinding struct {
	want, base string
	mu         sync.Mutex
	seen       bool
	mismatch   string
}

func newResourceBinding(want, base string) *resourceBinding {
	return &resourceBinding{want: want, base: base}
}

func (b *resourceBinding) observe(path string, body []byte) {
	if !protectedResourcePath(path) {
		return
	}
	var prm struct {
		Resource string `json:"resource"`
	}
	if json.NewDecoder(bytes.NewReader(body)).Decode(&prm) != nil {
		return
	}
	resource := prm.Resource
	if resource == "" {
		resource = b.base
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seen = true
	if resource != b.want && b.mismatch == "" {
		b.mismatch = resource
	}
}

func (b *resourceBinding) check() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case !b.seen:
		return fmt.Errorf("%s doesn't offer browser sign-in: %w", b.want, ErrNoSignInDetails)
	case b.mismatch != "":
		return fmt.Errorf("protected resource metadata names resource %s, not %s", b.mismatch, b.want)
	}
	return nil
}

func protectedResourcePath(p string) bool {
	return strings.Contains(p, "/.well-known/oauth-protected-resource")
}

func metadataPath(p string) bool {
	return strings.Contains(p, "/.well-known/oauth-authorization-server") || strings.Contains(p, "/.well-known/openid-configuration")
}

func checkURL(name, raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s is not a URL", name)
	}
	if !allowedURL(u, allowHTTP) {
		return fmt.Errorf("%s %s is not https", name, withoutQuery(u))
	}
	return nil
}

func allowedURL(u *url.URL, allowHTTP bool) bool {
	return u.Host != "" && (u.Scheme == "https" || allowHTTP && u.Scheme == "http" && loopback(u))
}

func loopback(u *url.URL) bool {
	h := u.Hostname()
	return strings.EqualFold(h, "localhost") || h == "127.0.0.1" || h == "::1"
}

func withoutQuery(u *url.URL) string {
	c := *u
	c.RawQuery, c.ForceQuery, c.Fragment = "", false, ""
	return c.String()
}

type callback struct {
	ln   net.Listener
	srv  *http.Server
	got  chan callbackResult
	once sync.Once
}

type callbackResult struct {
	query url.Values
	err   error
}

func listenCallback() (*callback, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	c := &callback{ln: ln, got: make(chan callbackResult, 1)}
	c.srv = &http.Server{Handler: c, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = c.srv.Serve(ln) }()
	return c, nil
}

func (c *callback) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	first := false
	if r.Method == http.MethodGet && r.URL.Path == "/callback" {
		c.once.Do(func() { first = true })
	}
	if !first {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "You can close this tab.\n")
	_ = c.ln.Close()
	q, err := url.ParseQuery(r.URL.RawQuery)
	c.got <- callbackResult{q, err}
}

func (c *callback) close() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = c.srv.Shutdown(ctx)
	_ = c.srv.Close()
	_ = c.ln.Close()
}
