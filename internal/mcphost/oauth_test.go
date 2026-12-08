package mcphost

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client/transport"
)

type fakeAuth struct {
	srv         *httptest.Server
	base        string
	authServers func(call int) []string
	edit        func(m map[string]any)
	noMetadata  bool
	token       func(w http.ResponseWriter, form url.Values)
	register    func(w http.ResponseWriter)
	prmStatus   int
	resource    string
	size        func(path string) int

	mu            sync.Mutex
	prmCalls      int
	registrations []map[string]any
	tokenForms    []url.Values
}

func newFakeAuth(t *testing.T, tls bool) *fakeAuth {
	t.Helper()
	f := &fakeAuth{}
	if tls {
		f.srv = httptest.NewTLSServer(f)
	} else {
		f.srv = httptest.NewServer(f)
	}
	t.Cleanup(f.srv.Close)
	f.base = f.srv.URL
	oldTransport, oldTimeout := signInTransport, signInTimeout
	signInTransport, signInTimeout = f.srv.Client().Transport, 5*time.Second
	t.Cleanup(func() { signInTransport, signInTimeout = oldTransport, oldTimeout })
	return f
}

func (f *fakeAuth) serverURL() string { return f.base + "/mcp" }

func (f *fakeAuth) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/.well-known/oauth-protected-resource"):
		f.mu.Lock()
		f.prmCalls++
		call := f.prmCalls
		f.mu.Unlock()
		servers := []string{f.base}
		if f.authServers != nil {
			servers = f.authServers(call)
		}
		if f.prmStatus != 0 {
			http.Error(w, "no metadata", f.prmStatus)
			return
		}
		resource := f.serverURL()
		if f.resource != "" {
			resource = f.resource
		}
		f.writeSized(w, p, map[string]any{"resource": resource, "authorization_servers": servers})
	case strings.HasPrefix(p, "/.well-known/oauth-authorization-server") && !f.noMetadata:
		issuer := f.base + strings.TrimPrefix(p, "/.well-known/oauth-authorization-server")
		m := map[string]any{
			"issuer":                           issuer,
			"authorization_endpoint":           issuer + "/authorize",
			"token_endpoint":                   issuer + "/token",
			"registration_endpoint":            issuer + "/register",
			"response_types_supported":         []string{"code"},
			"code_challenge_methods_supported": []string{"S256"},
		}
		if f.edit != nil {
			f.edit(m)
		}
		f.writeSized(w, p, m)
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/register"):
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.registrations = append(f.registrations, body)
		f.mu.Unlock()
		if f.register != nil {
			f.register(w)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"client_id": "dcr-client", "client_secret": "dcr-secret"})
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/token"):
		_ = r.ParseForm()
		f.mu.Lock()
		f.tokenForms = append(f.tokenForms, r.PostForm)
		f.mu.Unlock()
		if f.token != nil {
			f.token(w, r.PostForm)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"access_token": "access-1", "refresh_token": "refresh-1", "expires_in": 3600, "token_type": "Bearer"})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeAuth) writeSized(w http.ResponseWriter, path string, v any) {
	b, _ := json.Marshal(v)
	if f.size != nil {
		if n := f.size(path); n > len(b) {
			b = append(b, strings.Repeat(" ", n-len(b))...)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func (f *fakeAuth) counts() (registrations, tokens int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.registrations), len(f.tokenForms)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func authParams(t *testing.T, p SignInPrompt) url.Values {
	t.Helper()
	u, err := url.Parse(p.AuthorizationURL)
	if err != nil {
		t.Fatalf("authorization URL: %v", err)
	}
	return u.Query()
}

func visit(p SignInPrompt, path string, q url.Values) int {
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d%s?%s", p.Port, path, q.Encode()))
	if err != nil {
		return 0
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func runSignIn(t *testing.T, serverURL string, browse func(SignInPrompt)) (Login, SignInPrompt, error) {
	t.Helper()
	return runSignInLimit(t, serverURL, testMaxMessageBytes, browse)
}

func runSignInLimit(t *testing.T, serverURL string, limit int64, browse func(SignInPrompt)) (Login, SignInPrompt, error) {
	t.Helper()
	var prompt SignInPrompt
	login, err := SignIn(t.Context(), SignInConfig{ServerURL: serverURL, MaxMessageBytes: limit, OnReady: func(p SignInPrompt) {
		prompt = p
		go browse(p)
	}})
	return login, prompt, err
}

func stateOf(p SignInPrompt) string {
	u, _ := url.Parse(p.AuthorizationURL)
	return u.Query().Get("state")
}

func validCallback(issuer string) func(SignInPrompt) {
	return func(p SignInPrompt) {
		visit(p, "/callback", url.Values{"code": {"code-1"}, "state": {stateOf(p)}, "iss": {issuer}})
	}
}

func requireFailed(t *testing.T, login Login, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("SignIn succeeded, want an error")
	}
	if (login != Login{}) {
		t.Fatalf("SignIn returned %+v with the error, want no Login", login)
	}
}

func dialFails(t *testing.T, port int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("port %d still accepts connections", port)
	}
}

func checkPKCEAndResource(t *testing.T, f *fakeAuth, p SignInPrompt, serverURL string) {
	t.Helper()
	q := authParams(t, p)
	if got := q.Get("code_challenge_method"); got != "S256" {
		t.Errorf("code_challenge_method = %q, want S256", got)
	}
	if got := q.Get("resource"); got != serverURL {
		t.Errorf("authorization resource = %q, want %q", got, serverURL)
	}
	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || redirect.Scheme != "http" || redirect.Host != fmt.Sprintf("127.0.0.1:%d", p.Port) || redirect.Path != "/callback" {
		t.Errorf("redirect_uri = %q, want http://127.0.0.1:%d/callback", q.Get("redirect_uri"), p.Port)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.tokenForms) != 1 {
		t.Fatalf("token requests = %d, want 1", len(f.tokenForms))
	}
	form := f.tokenForms[0]
	sum := sha256.Sum256([]byte(form.Get("code_verifier")))
	if form.Get("code_verifier") == "" || base64.RawURLEncoding.EncodeToString(sum[:]) != q.Get("code_challenge") {
		t.Errorf("code_verifier %q does not hash to code_challenge %q", form.Get("code_verifier"), q.Get("code_challenge"))
	}
	if got := form.Get("resource"); got != serverURL {
		t.Errorf("token resource = %q, want %q", got, serverURL)
	}
}

func TestSignInCIMD(t *testing.T) {
	f := newFakeAuth(t, true)
	f.edit = func(m map[string]any) { m["client_id_metadata_document_supported"] = true }
	var port atomic.Int64
	dialedAfterCallback := make(chan error, 1)
	f.token = func(w http.ResponseWriter, _ url.Values) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port.Load()), time.Second)
		if err == nil {
			_ = conn.Close()
		}
		dialedAfterCallback <- err
		writeJSON(w, http.StatusOK, map[string]any{"access_token": "access-1", "refresh_token": "refresh-1", "expires_in": 3600})
	}
	before := time.Now()
	login, p, err := runSignIn(t, f.serverURL(), func(p SignInPrompt) {
		port.Store(int64(p.Port))
		validCallback(f.base)(p)
	})
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	if p.Port == 0 || p.AuthServerOrigin != f.base {
		t.Errorf("OnReady prompt = %+v, want port set and origin %q", p, f.base)
	}
	if err := <-dialedAfterCallback; err == nil {
		t.Error("callback port still accepted connections after the callback")
	}
	if regs, _ := f.counts(); regs != 0 {
		t.Errorf("registration requests = %d, want 0", regs)
	}
	const cimd = "https://codemeld.dev/oauth/client.json"
	if got := authParams(t, p).Get("client_id"); got != cimd {
		t.Errorf("authorization client_id = %q, want %q", got, cimd)
	}
	if got := f.tokenForms[0].Get("client_id"); got != cimd {
		t.Errorf("token client_id = %q, want %q", got, cimd)
	}
	checkPKCEAndResource(t, f, p, f.serverURL())
	if login.Issuer != f.base || login.ClientID != cimd || login.ClientSecret != "" ||
		login.AccessToken != "access-1" || login.RefreshToken != "refresh-1" || login.TokenEndpoint != f.base+"/token" {
		t.Errorf("Login = %+v", login)
	}
	if login.ExpiresAt.Before(before.Add(3600*time.Second)) || login.ExpiresAt.After(time.Now().Add(3600*time.Second)) {
		t.Errorf("ExpiresAt = %v, want about an hour from now", login.ExpiresAt)
	}
	dialFails(t, p.Port)
}

func TestSignInDCR(t *testing.T) {
	f := newFakeAuth(t, true)
	login, p, err := runSignIn(t, f.serverURL(), validCallback(f.base))
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	f.mu.Lock()
	regs := f.registrations
	f.mu.Unlock()
	if len(regs) != 1 {
		t.Fatalf("registration requests = %d, want 1", len(regs))
	}
	want := fmt.Sprintf("http://127.0.0.1:%d/callback", p.Port)
	if regs[0]["application_type"] != "native" || fmt.Sprint(regs[0]["redirect_uris"]) != "["+want+"]" {
		t.Errorf("registration = %v, want application_type native and redirect_uris [%s]", regs[0], want)
	}
	if got := authParams(t, p).Get("client_id"); got != "dcr-client" {
		t.Errorf("authorization client_id = %q, want dcr-client", got)
	}
	if got := f.tokenForms[0].Get("client_id"); got != "dcr-client" {
		t.Errorf("token client_id = %q, want dcr-client", got)
	}
	checkPKCEAndResource(t, f, p, f.serverURL())
	if login.ClientID != "dcr-client" || login.ClientSecret != "dcr-secret" || login.Issuer != f.base {
		t.Errorf("Login = %+v", login)
	}
}

func TestSignInRejectsBadCallbacks(t *testing.T) {
	cases := map[string]struct {
		issSupported bool
		query        func(state, issuer string) url.Values
	}{
		"state mismatch with error fields": {query: func(_, issuer string) url.Values {
			return url.Values{"state": {"wrong"}, "iss": {issuer}, "error": {"access_denied"}, "error_description": {"XYZ"}}
		}},
		"iss mismatch": {query: func(state, _ string) url.Values {
			return url.Values{"code": {"code-1"}, "state": {state}, "iss": {"https://evil.example"}, "error": {"access_denied"}, "error_description": {"XYZ"}}
		}},
		"iss missing when advertised": {issSupported: true, query: func(state, _ string) url.Values {
			return url.Values{"code": {"code-1"}, "state": {state}}
		}},
		"repeated code": {query: func(state, issuer string) url.Values {
			return url.Values{"code": {"code-1", "code-2"}, "state": {state}, "iss": {issuer}}
		}},
		"repeated state": {query: func(state, issuer string) url.Values {
			return url.Values{"code": {"code-1"}, "state": {state, state}, "iss": {issuer}}
		}},
		"repeated iss": {query: func(state, issuer string) url.Values {
			return url.Values{"code": {"code-1"}, "state": {state}, "iss": {issuer, issuer}}
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeAuth(t, true)
			f.edit = func(m map[string]any) { m["authorization_response_iss_parameter_supported"] = tc.issSupported }
			login, _, err := runSignIn(t, f.serverURL(), func(p SignInPrompt) {
				visit(p, "/callback", tc.query(stateOf(p), f.base))
			})
			requireFailed(t, login, err)
			if strings.Contains(err.Error(), "XYZ") {
				t.Errorf("error %q carries the response's error_description", err)
			}
			if _, tokens := f.counts(); tokens != 0 {
				t.Errorf("token requests = %d, want 0", tokens)
			}
		})
	}
}

func TestSignInOtherPathDoesNotEndWait(t *testing.T) {
	f := newFakeAuth(t, true)
	var otherStatus atomic.Int64
	_, _, err := runSignIn(t, f.serverURL(), func(p SignInPrompt) {
		otherStatus.Store(int64(visit(p, "/other", nil)))
		validCallback(f.base)(p)
	})
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	if otherStatus.Load() != http.StatusNotFound {
		t.Errorf("/other status = %d, want 404", otherStatus.Load())
	}
}

func TestSignInRefusesHTTPDiscoveryURLs(t *testing.T) {
	newPlain := func(t *testing.T) (*httptest.Server, *atomic.Int64) {
		var hits atomic.Int64
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
		t.Cleanup(s.Close)
		return s, &hits
	}
	t.Run("authorization server", func(t *testing.T) {
		plain, hits := newPlain(t)
		f := newFakeAuth(t, true)
		f.authServers = func(int) []string { return []string{plain.URL} }
		login, p, err := runSignIn(t, f.serverURL(), validCallback(plain.URL))
		requireFailed(t, login, err)
		if (p != SignInPrompt{}) {
			t.Error("OnReady fired")
		}
		if !strings.Contains(err.Error(), plain.URL) {
			t.Errorf("error %q does not name %s", err, plain.URL)
		}
		if hits.Load() != 0 {
			t.Errorf("http server got %d requests, want 0", hits.Load())
		}
	})
	t.Run("token endpoint", func(t *testing.T) {
		plain, hits := newPlain(t)
		f := newFakeAuth(t, true)
		f.edit = func(m map[string]any) { m["token_endpoint"] = plain.URL + "/token" }
		login, p, err := runSignIn(t, f.serverURL(), validCallback(f.base))
		requireFailed(t, login, err)
		if (p != SignInPrompt{}) {
			t.Error("OnReady fired")
		}
		if !strings.Contains(err.Error(), plain.URL+"/token") {
			t.Errorf("error %q does not name %s/token", err, plain.URL)
		}
		if hits.Load() != 0 {
			t.Errorf("http server got %d requests, want 0", hits.Load())
		}
	})
	t.Run("loopback http server allowed", func(t *testing.T) {
		f := newFakeAuth(t, false)
		login, _, err := runSignIn(t, f.serverURL(), validCallback(f.base))
		if err != nil {
			t.Fatalf("SignIn: %v", err)
		}
		if login.TokenEndpoint != f.base+"/token" {
			t.Errorf("TokenEndpoint = %q, want %q", login.TokenEndpoint, f.base+"/token")
		}
	})
}

func TestSignInNeedsPreregisteredClient(t *testing.T) {
	f := newFakeAuth(t, true)
	f.edit = func(m map[string]any) { delete(m, "registration_endpoint") }
	login, _, err := runSignIn(t, f.serverURL(), func(SignInPrompt) {})
	requireFailed(t, login, err)
	if err.Error() != "this server needs a pre-registered client, which codemeld does not support yet" {
		t.Errorf("error = %q", err)
	}
}

func TestSignInIssuerChangedBetweenDiscoveries(t *testing.T) {
	f := newFakeAuth(t, true)
	f.authServers = func(call int) []string {
		if call == 1 {
			return []string{f.base + "/a"}
		}
		return []string{f.base + "/b"}
	}
	f.edit = func(m map[string]any) { m["client_id_metadata_document_supported"] = true }
	login, p, err := runSignIn(t, f.serverURL(), func(SignInPrompt) {})
	requireFailed(t, login, err)
	if !errors.Is(err, transport.ErrAuthorizationServerChanged) {
		t.Errorf("error = %v, want ErrAuthorizationServerChanged", err)
	}
	if (p != SignInPrompt{}) {
		t.Error("OnReady fired")
	}
}

func TestSignInRefusesGuessedMetadata(t *testing.T) {
	f := newFakeAuth(t, true)
	f.noMetadata = true
	login, _, err := runSignIn(t, f.serverURL(), validCallback(f.base))
	requireFailed(t, login, err)
	if regs, tokens := f.counts(); regs+tokens != 0 {
		t.Errorf("registration/token requests = %d/%d, want none", regs, tokens)
	}
}

func TestSignInCancel(t *testing.T) {
	f := newFakeAuth(t, true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var port int
	login, err := SignIn(ctx, SignInConfig{ServerURL: f.serverURL(), MaxMessageBytes: testMaxMessageBytes, OnReady: func(p SignInPrompt) {
		port = p.Port
		cancel()
	}})
	requireFailed(t, login, err)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
	dialFails(t, port)
}

func TestSignInTimeout(t *testing.T) {
	f := newFakeAuth(t, true)
	old := signInTimeout
	signInTimeout = 50 * time.Millisecond
	t.Cleanup(func() { signInTimeout = old })
	login, p, err := runSignIn(t, f.serverURL(), func(SignInPrompt) {})
	requireFailed(t, login, err)
	if !errors.Is(err, ErrSignInTimedOut) {
		t.Errorf("error = %v, want ErrSignInTimedOut", err)
	}
	dialFails(t, p.Port)
}

func TestSignInRedactsCallbackError(t *testing.T) {
	f := newFakeAuth(t, true)
	f.token = func(w http.ResponseWriter, form url.Values) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, "bad code "+form.Get("code")+" verifier "+form.Get("code_verifier"))
	}
	login, _, err := runSignIn(t, f.serverURL(), validCallback(f.base))
	requireFailed(t, login, err)
	if strings.Contains(err.Error(), "code-1") || !strings.Contains(err.Error(), "[redacted]") {
		t.Errorf("error = %q, want the code and verifier redacted", err)
	}
}

func TestSignInBoundsResponsesToTheConfiguredLimit(t *testing.T) {
	const limit = 3000
	for _, route := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server"} {
		for _, size := range []int{limit, limit + 1} {
			t.Run(fmt.Sprintf("%s %d bytes", route, size), func(t *testing.T) {
				f := newFakeAuth(t, true)
				f.size = func(p string) int {
					if strings.HasPrefix(p, route) {
						return size
					}
					return 0
				}
				login, _, err := runSignInLimit(t, f.serverURL(), limit, validCallback(f.base))
				if size == limit {
					if err != nil {
						t.Fatalf("SignIn with a %d-byte response: %v", size, err)
					}
					return
				}
				requireFailed(t, login, err)
				if !strings.Contains(err.Error(), "larger than 3000 bytes") {
					t.Errorf("error = %q, want the response named as larger than the limit", err)
				}
				if regs, tokens := f.counts(); regs+tokens != 0 {
					t.Errorf("registration/token requests = %d/%d, want none", regs, tokens)
				}
			})
		}
	}
}

func TestSignInRequiresTheExactServerURLAsResource(t *testing.T) {
	for name, edit := range map[string]func(f *fakeAuth){
		"no protected resource metadata": func(f *fakeAuth) { f.prmStatus = http.StatusNotFound },
		"origin-only resource":           func(f *fakeAuth) { f.resource = f.base },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAuth(t, true)
			edit(f)
			login, p, err := runSignIn(t, f.serverURL(), validCallback(f.base))
			requireFailed(t, login, err)
			if name == "no protected resource metadata" {
				want := f.serverURL() + " doesn't offer browser sign-in: it publishes no sign-in details"
				if err.Error() != want || !errors.Is(err, ErrNoSignInDetails) || strings.Contains(err.Error(), "bound") {
					t.Errorf("error = %q (matches ErrNoSignInDetails: %v), want %q matching it", err, errors.Is(err, ErrNoSignInDetails), want)
				}
			} else if !strings.Contains(err.Error(), "protected resource metadata") || !strings.Contains(err.Error(), f.serverURL()) {
				t.Errorf("error = %q, want it to name the protected resource metadata and %s", err, f.serverURL())
			}
			if (p != SignInPrompt{}) {
				t.Error("OnReady fired")
			}
			if regs, tokens := f.counts(); regs+tokens != 0 {
				t.Errorf("registration/token requests = %d/%d, want none", regs, tokens)
			}
		})
	}
}

func TestSignInRejectsMalformedCallbackQueries(t *testing.T) {
	valid := func(state, issuer string) string {
		return url.Values{"code": {"code-1"}, "state": {state}, "iss": {issuer}}.Encode()
	}
	cases := map[string]func(state, issuer string) string{
		"malformed repeated state": func(s, i string) string { return valid(s, i) + "&state=%ZZ" },
		"malformed repeated code":  func(s, i string) string { return valid(s, i) + "&code=%ZZ" },
		"malformed repeated iss":   func(s, i string) string { return valid(s, i) + "&iss=%ZZ" },
		"malformed escape":         func(s, i string) string { return "code=%ZZ&state=" + url.QueryEscape(s) + "&iss=" + url.QueryEscape(i) },
		"semicolon":                func(s, i string) string { return valid(s, i) + ";state=" + url.QueryEscape(s) },
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeAuth(t, true)
			login, _, err := runSignIn(t, f.serverURL(), func(p SignInPrompt) {
				resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/callback?%s", p.Port, raw(stateOf(p), f.base)))
				if err == nil {
					_ = resp.Body.Close()
				}
			})
			requireFailed(t, login, err)
			if _, tokens := f.counts(); tokens != 0 {
				t.Errorf("token requests = %d, want 0", tokens)
			}
		})
	}
}

func TestSignInBoundsErrorResponsesToTheConfiguredLimit(t *testing.T) {
	const limit = 3000
	const prefix = `{"error":"invalid_request","error_description":"marker-`
	for _, endpoint := range []string{"register", "token"} {
		for _, size := range []int{limit, limit + 1, 10000} {
			t.Run(fmt.Sprintf("%s %d bytes", endpoint, size), func(t *testing.T) {
				body := prefix + strings.Repeat("x", size-len(prefix)-2) + `"}`
				reply := func(w http.ResponseWriter) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = io.WriteString(w, body)
				}
				f := newFakeAuth(t, true)
				if endpoint == "register" {
					f.register = reply
				} else {
					f.token = func(w http.ResponseWriter, _ url.Values) { reply(w) }
				}
				login, _, err := runSignInLimit(t, f.serverURL(), limit, validCallback(f.base))
				requireFailed(t, login, err)
				if size == limit {
					if !strings.Contains(err.Error(), "invalid_request") {
						t.Errorf("error = %q, want the server's OAuth error parsed", err)
					}
					return
				}
				if !strings.Contains(err.Error(), "larger than 3000 bytes") || strings.Contains(err.Error(), "marker-") {
					t.Errorf("error = %q, want the overflow error without the error description", err)
				}
			})
		}
	}
}

func TestSignInAuthorizationURLKeepsTheEndpointQuery(t *testing.T) {
	for name, tc := range map[string]struct {
		cimd     bool
		clientID string
	}{
		"CIMD": {true, cimdClientID},
		"DCR":  {false, "dcr-client"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAuth(t, true)
			f.edit = func(m map[string]any) {
				m["authorization_endpoint"] = f.base + "/authorize?tenant=abc"
				m["client_id_metadata_document_supported"] = tc.cimd
			}
			login, p, err := runSignIn(t, f.serverURL(), validCallback(f.base))
			if err != nil {
				t.Fatalf("SignIn: %v", err)
			}
			u, err := url.Parse(p.AuthorizationURL)
			if err != nil {
				t.Fatalf("authorization URL: %v", err)
			}
			if u.Path != "/authorize" {
				t.Errorf("authorization path = %q, want /authorize", u.Path)
			}
			q := u.Query()
			if got := q["tenant"]; len(got) != 1 || got[0] != "abc" {
				t.Errorf("tenant = %q, want [abc]", got)
			}
			for k, want := range map[string]string{
				"client_id":             tc.clientID,
				"resource":              f.serverURL(),
				"redirect_uri":          fmt.Sprintf("http://127.0.0.1:%d/callback", p.Port),
				"response_type":         "code",
				"code_challenge_method": "S256",
			} {
				if got := q.Get(k); got != want {
					t.Errorf("%s = %q, want %q", k, got, want)
				}
			}
			if q.Get("state") == "" || q.Get("code_challenge") == "" {
				t.Errorf("state = %q, code_challenge = %q, want both set", q.Get("state"), q.Get("code_challenge"))
			}
			if login.AccessToken != "access-1" || login.RefreshToken != "refresh-1" || login.ClientID != tc.clientID {
				t.Errorf("Login = %+v", login)
			}
		})
	}
}
