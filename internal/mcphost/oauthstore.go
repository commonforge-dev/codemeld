package mcphost

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/mark3labs/mcp-go/client/transport"

	"codemeld.dev/codemeld/internal/config"
)

type OAuthEntry struct {
	ServerURL, Issuer, ClientID, ClientSecret, AccessToken, RefreshToken string
	ExpiresAt                                                            time.Time
	TokenEndpoint                                                        string
}

func loadOAuthEntry(globalSettingsPath, serverURL string) (OAuthEntry, bool, error) {
	b, err := os.ReadFile(globalSettingsPath)
	if errors.Is(err, fs.ErrNotExist) {
		return OAuthEntry{}, false, nil
	}
	if err != nil {
		return OAuthEntry{}, false, err
	}
	var root struct {
		Auth struct {
			MCPOAuth []any `yaml:"mcp_oauth"`
		} `yaml:"auth"`
	}
	if yaml.Unmarshal(b, &root) != nil {
		return OAuthEntry{}, false, nil
	}
	for _, v := range root.Auth.MCPOAuth {
		m, ok := v.(map[string]any)
		if !ok || m["server_url"] != serverURL {
			continue
		}
		if e, ok := parseOAuthEntry(m); ok {
			return e, true, nil
		}
	}
	return OAuthEntry{}, false, nil
}

func parseOAuthEntry(m map[string]any) (OAuthEntry, bool) {
	fields := map[string]string{}
	for k, v := range m {
		s, ok := v.(string)
		if !ok {
			return OAuthEntry{}, false
		}
		fields[k] = s
	}
	for _, k := range []string{"issuer", "client_id", "access_token", "expires_at", "token_endpoint"} {
		if fields[k] == "" {
			return OAuthEntry{}, false
		}
	}
	if _, ok := fields["refresh_token"]; !ok {
		return OAuthEntry{}, false
	}
	expires, err := time.Parse(time.RFC3339, fields["expires_at"])
	if err != nil {
		return OAuthEntry{}, false
	}
	return OAuthEntry{
		ServerURL: fields["server_url"], Issuer: fields["issuer"], ClientID: fields["client_id"], ClientSecret: fields["client_secret"],
		AccessToken: fields["access_token"], RefreshToken: fields["refresh_token"], ExpiresAt: expires, TokenEndpoint: fields["token_endpoint"],
	}, true
}

var errNoGlobalSettings = errors.New("no global settings file")

func saveOAuthEntry(globalSettingsPath string, e OAuthEntry) error {
	if globalSettingsPath == "" {
		return errNoGlobalSettings
	}
	_, _, err := config.Persist(globalSettingsPath, config.KeyAuthMCPOAuth, config.MCPOAuthSet{
		ServerURL: e.ServerURL, Issuer: e.Issuer, ClientID: e.ClientID, ClientSecret: e.ClientSecret,
		AccessToken: e.AccessToken, RefreshToken: e.RefreshToken, ExpiresAt: e.ExpiresAt.UTC().Format(time.RFC3339), TokenEndpoint: e.TokenEndpoint,
	})
	return err
}

func deleteOAuthEntry(globalSettingsPath, serverURL string) error {
	if globalSettingsPath == "" {
		return errNoGlobalSettings
	}
	_, _, err := config.Persist(globalSettingsPath, config.KeyAuthMCPOAuth, config.MCPOAuthDelete{ServerURL: serverURL})
	return err
}

const (
	oauthRedirectURI = "http://127.0.0.1/callback"
	refreshTimeout   = 30 * time.Second
	refreshMargin    = 30 * time.Second
)

// One sign-in: SaveSignIn replaces it and SignOut drops it, and a refresh publishes only into the
// login it started from, so a refresh that finishes late never touches a successor. A failed refresh
// stays failed until SaveSignIn replaces the login, so its refresh token is never sent again.
type oauthLogin struct {
	url    string
	mu     sync.Mutex
	entry  OAuthEntry
	flight *refreshFlight
	failed error
}

type refreshFlight struct {
	done chan struct{}
	err  error
}

func (l *oauthLogin) snapshot() OAuthEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.entry
}

func (l *oauthLogin) token() *transport.Token {
	e := l.snapshot()
	return &transport.Token{Issuer: e.Issuer, AccessToken: e.AccessToken, RefreshToken: e.RefreshToken, ExpiresAt: e.ExpiresAt, TokenType: "Bearer"}
}

func (l *oauthLogin) refresh(ctx context.Context, m *Manager, stale func(OAuthEntry) bool) error {
	l.mu.Lock()
	if l.failed != nil {
		err := l.failed
		l.mu.Unlock()
		return err
	}
	if !stale(l.entry) {
		l.mu.Unlock()
		return nil
	}
	f := l.flight
	if f == nil {
		f = &refreshFlight{done: make(chan struct{})}
		l.flight = f
		fctx, cancel := context.WithTimeout(m.ctx, refreshTimeout)
		go func() {
			defer cancel()
			f.err = m.exchange(fctx, l)
			l.mu.Lock()
			l.flight = nil
			l.failed = f.err
			l.mu.Unlock()
			close(f.done)
		}()
	}
	l.mu.Unlock()
	select {
	case <-f.done:
		return f.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func expiring(e OAuthEntry) bool {
	return !e.ExpiresAt.IsZero() && time.Until(e.ExpiresAt) < refreshMargin
}

func (m *Manager) exchange(ctx context.Context, l *oauthLogin) error {
	e := l.snapshot()
	if e.RefreshToken == "" {
		return errors.New("no refresh token")
	}
	httpClient, rt := newStatusClient(l.url, m.maxMessageBytes(), true)
	h := transport.NewOAuthHandler(transport.OAuthConfig{ClientID: e.ClientID, ClientSecret: e.ClientSecret, CredentialsIssuer: e.Issuer,
		PKCEEnabled: true, TokenStore: loginStore{m: m, l: l}, RedirectURI: oauthRedirectURI, HTTPClient: httpClient})
	h.SetBaseURL(discoveryBase(l.url))
	if err := checkAuthServer(ctx, h, rt); err != nil {
		return err
	}
	_, err := h.RefreshToken(ctx, e.RefreshToken)
	return err
}

func (m *Manager) maxMessageBytes() int64 { return 2 * int64(m.cfg.Cache.MaxToolOutputBytes()) }

type loginStore struct {
	m *Manager
	l *oauthLogin
}

func (s loginStore) GetToken(ctx context.Context) (*transport.Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.l.token(), nil
}

func (s loginStore) SaveToken(ctx context.Context, t *transport.Token) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.m.publish(s.l, t)
	return nil
}

// Connections only read the current login; every refresh goes through oauthLogin.refresh, so
// connections sharing a URL never spend one refresh token twice.
type oauthTokenStore struct {
	m   *Manager
	url string
}

var errConnectionRefresh = errors.New("mcphost: saved sign-ins are refreshed by the manager")

func (s oauthTokenStore) GetToken(ctx context.Context) (*transport.Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l, ok := s.m.login(s.url)
	if !ok {
		return nil, transport.ErrNoToken
	}
	if err := l.refresh(ctx, s.m, expiring); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrOAuthAuthorizationRequired, err)
	}
	return l.token(), nil
}

func (s oauthTokenStore) SaveToken(context.Context, *transport.Token) error {
	return errConnectionRefresh
}

func (m *Manager) refreshRejected(ctx context.Context, serverURL, authorization string) error {
	l, ok := m.login(serverURL)
	if !ok {
		return transport.ErrNoToken
	}
	return l.refresh(ctx, m, func(e OAuthEntry) bool { return "Bearer "+e.AccessToken == authorization })
}

func (m *Manager) globalSettingsPath() string {
	if paths := m.cfg.Cache.LayerPaths(); len(paths) > 0 {
		return paths[0]
	}
	return ""
}

func (m *Manager) login(serverURL string) (*oauthLogin, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.loginLocked(serverURL)
}

func (m *Manager) loginLocked(serverURL string) (*oauthLogin, bool) {
	m.loginMu.Lock()
	defer m.loginMu.Unlock()
	if l, ok := m.logins[serverURL]; ok {
		return l, true
	}
	if m.signedOut[serverURL] {
		return nil, false
	}
	e, ok, _ := loadOAuthEntry(m.globalSettingsPath(), serverURL)
	if !ok {
		return nil, false
	}
	m.learnLocked(e.AccessToken, e.RefreshToken, e.ClientSecret)
	l := &oauthLogin{url: serverURL, entry: e}
	m.logins[serverURL] = l
	return l, true
}

func (m *Manager) loginNotSavedReason(serverURL string) string {
	m.loginMu.Lock()
	defer m.loginMu.Unlock()
	return m.loginNotSaved[serverURL]
}

func (m *Manager) publish(l *oauthLogin, t *transport.Token) {
	m.learn(t.AccessToken, t.RefreshToken)
	m.loginWriteMu.Lock()
	defer m.loginWriteMu.Unlock()
	l.mu.Lock()
	l.entry.Issuer, l.entry.AccessToken, l.entry.RefreshToken, l.entry.ExpiresAt = t.Issuer, t.AccessToken, t.RefreshToken, t.ExpiresAt
	e := l.entry
	l.mu.Unlock()
	m.loginMu.Lock()
	current := m.logins[l.url] == l
	m.loginMu.Unlock()
	if current {
		m.persistLoginLocked(e)
	}
}

func (m *Manager) persistLoginLocked(e OAuthEntry) {
	err := saveOAuthEntry(m.globalSettingsPath(), e)
	m.loginMu.Lock()
	defer m.loginMu.Unlock()
	if err != nil {
		m.loginNotSaved[e.ServerURL] = err.Error()
	} else {
		delete(m.loginNotSaved, e.ServerURL)
	}
}

func (m *Manager) SaveSignIn(name string, e OAuthEntry) {
	m.learn(e.AccessToken, e.RefreshToken, e.ClientSecret)
	m.loginWriteMu.Lock()
	defer m.loginWriteMu.Unlock()
	m.mu.Lock()
	ms := m.findLocked(name)
	if ms == nil {
		m.mu.Unlock()
		return
	}
	e.ServerURL = ms.server.URL
	m.loginMu.Lock()
	m.logins[e.ServerURL] = &oauthLogin{url: e.ServerURL, entry: e}
	delete(m.signedOut, e.ServerURL)
	m.loginMu.Unlock()
	if !m.closed && ms.state == StateSignInRequired {
		m.reconnectLocked(ms)
	}
	m.mu.Unlock()
	m.persistLoginLocked(e)
}

func (m *Manager) SignOut(name string) error {
	m.mu.Lock()
	ms := m.findLocked(name)
	m.mu.Unlock()
	if ms == nil {
		return fmt.Errorf("mcphost: no MCP server %q", name)
	}
	m.loginWriteMu.Lock()
	defer m.loginWriteMu.Unlock()
	m.loginMu.Lock()
	delete(m.logins, ms.server.URL)
	delete(m.loginNotSaved, ms.server.URL)
	m.signedOut[ms.server.URL] = true
	m.loginMu.Unlock()
	return deleteOAuthEntry(m.globalSettingsPath(), ms.server.URL)
}

// A 401 means the server did not run the request, so one retry after a refresh is not a replay.
func (cfg RemoteConfig) refreshAfter401(ctx context.Context, err error) bool {
	var required *transport.OAuthAuthorizationRequiredError
	sent := rejectedAuthorization(ctx)
	if cfg.RefreshRejected == nil || sent == "" || !errors.As(err, &required) {
		return false
	}
	return cfg.RefreshRejected(ctx, sent) == nil
}

type rejectedKey struct{}

type rejectedAuth struct{ v atomic.Pointer[string] }

func withRejected(ctx context.Context) context.Context {
	return context.WithValue(ctx, rejectedKey{}, &rejectedAuth{})
}

func rejectedAuthorization(ctx context.Context) string {
	if r, _ := ctx.Value(rejectedKey{}).(*rejectedAuth); r != nil {
		if v := r.v.Load(); v != nil {
			return *v
		}
	}
	return ""
}

func discoveryBase(serverURL string) string {
	u, err := url.Parse(serverURL)
	if err != nil {
		return serverURL
	}
	u.RawQuery, u.Fragment = "", ""
	return u.String()
}

// mcp-go checks a stored token's issuer only against an issuer it has discovered, so discovery must run first.
func checkAuthServer(ctx context.Context, h *transport.OAuthHandler, rt *statusTransport) error {
	md, err := h.GetServerMetadata(ctx)
	switch {
	case err != nil || rt.tooLarge.Load():
		return errors.New("authorization server discovery failed")
	case !rt.allows(md.Issuer) || !rt.allows(md.TokenEndpoint):
		return signInError{}
	}
	return rt.binding.check()
}

func (t *statusTransport) observeResource(req *http.Request, resp *http.Response) (*http.Response, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, t.max+1))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > t.max {
		t.tooLarge.Store(true)
		return nil, transport.ErrMessageTooLarge
	}
	t.binding.observe(req.URL.Path, body)
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}
