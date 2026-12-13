package bootstrap

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"codemeld.dev/codemeld/internal/trust"
	"codemeld.dev/codemeld/internal/tui"
)

type signInEvents struct {
	mu  sync.Mutex
	log []string
}

func (e *signInEvents) add(event string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.log = append(e.log, event)
}

func (e *signInEvents) list() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.log...)
}

func TestMCPAddWithBrowserSignInSignsInAfterTheFirstConnect(t *testing.T) {
	var events signInEvents
	as := newSignInAuthServerWith(t, func(as string, w http.ResponseWriter, r *http.Request) bool {
		events.add("authorization server " + r.URL.Path)
		switch {
		case strings.HasPrefix(r.URL.Path, "/.well-known/oauth-authorization-server"):
			signInJSON(w, http.StatusOK, map[string]any{"issuer": as, "authorization_endpoint": as + "/authorize", "token_endpoint": as + "/token",
				"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"},
				"client_id_metadata_document_supported": true, "authorization_response_iss_parameter_supported": true})
		case r.URL.Path == "/authorize":
			q := r.URL.Query()
			http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {"code-1"}, "state": {q.Get("state")}, "iss": {as}}.Encode(), http.StatusFound)
		default:
			return false
		}
		return true
	})
	docs := newSignInMCPServer(t, as.URL, true)
	var front *httptest.Server
	front = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		challenged := !strings.HasPrefix(r.URL.Path, "/.well-known/") && r.Header.Get("Authorization") == ""
		if challenged {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+front.URL+`/.well-known/oauth-protected-resource/mcp"`)
		}
		docs.Config.Handler.ServeHTTP(w, r)
		if challenged {
			events.add("mcp server 401")
		}
	}))
	t.Cleanup(front.Close)
	docsURL := front.URL + "/mcp"
	held, release := docs.holdNextHandshake(t)

	home, project := t.TempDir(), t.TempDir()
	global := SettingsPath(home)
	result := &BootstrapResult{Home: home, LaunchDir: project, ProjectRoot: project, Session: mkStore(t), Config: map[string]any{},
		ConfigLayerPaths: []string{global, projectSettingsPath(project)}, TrustDecision: trust.Decision{Trusted: true, Root: project}}

	apps := make(chan *tui.App, 1)
	screen := tcell.NewSimulationScreen("UTF-8")
	t.Cleanup(swapRunApp(func(a *tui.App) error {
		a.SetScreenFactoryForTest(func() (tcell.Screen, error) { return screen, nil })
		apps <- a
		return a.Run()
	}))
	finished := make(chan error, 1)
	go func() { finished <- StartTUI(context.Background(), result, io.Discard) }()
	var app *tui.App
	select {
	case app = <-apps:
	case err := <-finished:
		t.Fatalf("StartTUI returned before running the app: %v", err)
	}
	stop := sync.OnceValue(func() error {
		app.Stop()
		return <-finished
	})
	t.Cleanup(func() { _ = stop() })

	app.RunOnEventLoopForTest(func() {
		if !app.SubmitInput("/mcp") {
			t.Errorf("/mcp rejected; notice %q", app.NoticeText())
		}
	})
	awaitOnApp(t, app, "the MCP page", func() bool { return strings.Contains(app.MCPPageTextForTest(), "add a") })
	key := func(k tcell.Key, r rune) { screen.InjectKey(k, r, tcell.ModNone) }
	key(tcell.KeyRune, 'a')
	for _, r := range "127-0-0-1" {
		key(tcell.KeyRune, r)
	}
	key(tcell.KeyTab, 0)
	key(tcell.KeyTab, 0)
	for _, r := range docsURL {
		key(tcell.KeyRune, r)
	}
	for range 3 {
		key(tcell.KeyTab, 0)
	}
	key(tcell.KeyEnter, 0)
	key(tcell.KeyDown, 0)
	key(tcell.KeyEnter, 0)
	key(tcell.KeyEnter, 0)

	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("the add flow did not connect the server")
	}
	awaitOnApp(t, app, "the sign-in screen", func() bool { return strings.HasPrefix(app.MCPSignInTextForTest(), "Starting sign-in to 127-0-0-1") })
	time.Sleep(300 * time.Millisecond)
	if got := events.list(); len(got) != 0 {
		t.Fatalf("while the first connect was in flight: %q; want no request", got)
	}
	release()

	var text string
	awaitOnApp(t, app, "the sign-in URL", func() bool {
		text = app.MCPSignInTextForTest()
		return strings.Contains(text, "Waiting for the browser")
	})
	if !strings.Contains(text, " at "+as.URL+"\n") {
		t.Fatalf("sign-in screen does not name %s:\n%s", as.URL, text)
	}
	var authURL string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, as.URL+"/authorize?") {
			authURL = line
		}
	}
	if authURL == "" {
		t.Fatalf("no sign-in URL on the screen:\n%s", text)
	}
	playBrowser(t, authURL)
	awaitOnApp(t, app, "the server connected after sign-in", func() bool {
		return app.MCPSignInTextForTest() == "" && strings.Contains(app.MCPPageTextForTest(), "\n127-0-0-1   connected\n")
	})

	if got := events.list(); got[0] != "mcp server 401" {
		t.Fatalf("events = %q; want the first connect's 401 before any authorization server request", got)
	}
	logins := storedLogins(t, global)
	if len(logins) != 1 {
		t.Fatalf("stored logins = %v, want one", logins)
	}
	e := logins[0]
	if e["server_url"] != docsURL || e["issuer"] != as.URL || e["client_id"] != "https://codemeld.dev/oauth/client.json" ||
		e["access_token"] != "access-1" || e["refresh_token"] != "refresh-1" || e["token_endpoint"] != as.URL+"/token" {
		t.Fatalf("stored login = %v", e)
	}
	if _, err := time.Parse(time.RFC3339, e["expires_at"].(string)); err != nil {
		t.Fatalf("expires_at %v: %v", e["expires_at"], err)
	}
	if err := stop(); err != nil {
		t.Fatalf("StartTUI: %v", err)
	}
}

func TestMCPAddWithBrowserSignInToServerThatNeedsNoSignIn(t *testing.T) {
	var events signInEvents
	as := newSignInAuthServerWith(t, func(_ string, _ http.ResponseWriter, r *http.Request) bool {
		events.add("authorization server " + r.URL.Path)
		return false
	})
	docs := newSignInMCPServer(t, as.URL, false)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/oauth-protected-resource") {
			http.NotFound(w, r)
			return
		}
		docs.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	held, release := docs.holdNextHandshake(t)

	home, project := t.TempDir(), t.TempDir()
	global := SettingsPath(home)
	result := &BootstrapResult{Home: home, LaunchDir: project, ProjectRoot: project, Session: mkStore(t), Config: map[string]any{},
		ConfigLayerPaths: []string{global, projectSettingsPath(project)}, TrustDecision: trust.Decision{Trusted: true, Root: project}}

	apps := make(chan *tui.App, 1)
	screen := tcell.NewSimulationScreen("UTF-8")
	t.Cleanup(swapRunApp(func(a *tui.App) error {
		a.SetScreenFactoryForTest(func() (tcell.Screen, error) { return screen, nil })
		apps <- a
		return a.Run()
	}))
	finished := make(chan error, 1)
	go func() { finished <- StartTUI(context.Background(), result, io.Discard) }()
	var app *tui.App
	select {
	case app = <-apps:
	case err := <-finished:
		t.Fatalf("StartTUI returned before running the app: %v", err)
	}
	stop := sync.OnceValue(func() error {
		app.Stop()
		return <-finished
	})
	t.Cleanup(func() { _ = stop() })

	app.RunOnEventLoopForTest(func() {
		if !app.SubmitInput("/mcp") {
			t.Errorf("/mcp rejected; notice %q", app.NoticeText())
		}
	})
	awaitOnApp(t, app, "the MCP page", func() bool { return strings.Contains(app.MCPPageTextForTest(), "add a") })
	key := func(k tcell.Key, r rune) { screen.InjectKey(k, r, tcell.ModNone) }
	key(tcell.KeyRune, 'a')
	for _, r := range "127-0-0-1" {
		key(tcell.KeyRune, r)
	}
	key(tcell.KeyTab, 0)
	key(tcell.KeyTab, 0)
	for _, r := range front.URL + "/mcp" {
		key(tcell.KeyRune, r)
	}
	for range 3 {
		key(tcell.KeyTab, 0)
	}
	key(tcell.KeyEnter, 0)
	key(tcell.KeyDown, 0)
	key(tcell.KeyEnter, 0)
	key(tcell.KeyEnter, 0)

	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("the add flow did not connect the server")
	}
	awaitOnApp(t, app, "the sign-in screen", func() bool { return strings.HasPrefix(app.MCPSignInTextForTest(), "Starting sign-in to 127-0-0-1") })
	release()

	awaitOnApp(t, app, "the sign-in screen closed with the notice", func() bool {
		return app.MCPSignInTextForTest() == "" && app.NoticeText() == "127-0-0-1 connected without sign-in" &&
			strings.Contains(app.MCPPageTextForTest(), "   connected\n")
	})
	if got := events.list(); len(got) != 0 {
		t.Fatalf("authorization server requests = %q, want none", got)
	}
	if logins := storedLogins(t, global); len(logins) != 0 {
		t.Fatalf("stored logins = %v, want none", logins)
	}
	if err := stop(); err != nil {
		t.Fatalf("StartTUI: %v", err)
	}
}
