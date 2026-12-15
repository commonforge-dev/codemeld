package tui

import (
	"context"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"codemeld.dev/codemeld/internal/fserrors"
)

const signInPort = 54321

var signInURL = "https://auth.example.com/authorize?response_type=code&client_id=https%3A%2F%2Fcodemeld.dev%2Foauth%2Fclient.json" +
	"&redirect_uri=http%3A%2F%2F127.0.0.1%3A54321%2Fcallback&state=" + strings.Repeat("s", 60) +
	"&code_challenge=" + strings.Repeat("c", 43) + "&code_challenge_method=S256&resource=https%3A%2F%2Fdocs.example.com%2Fmcp" +
	"&scope=" + strings.Repeat("read+", 30) + "end"

func signInRows() MCPPageView {
	return MCPPageView{Rows: []MCPServerRow{
		{Name: "docs", ID: "docs", Source: "settings.yaml", Target: "https://docs.example.com", Remote: true, Modes: []string{"build"}, State: "sign-in required"},
		{Name: "keyed", ID: "keyed", Source: "settings.yaml", Target: "https://keyed.example.com", Remote: true, StaticToken: true, Modes: []string{"build"}, State: "connected"},
		{Name: "git", ID: "git", Source: "settings.local.yaml", Target: "git-mcp", Modes: []string{"build"}, State: "failed"},
		{Name: "work", ID: "work", Source: "settings.yaml", Target: "https://work.example.com", Remote: true, SignedIn: true, Modes: []string{"build"}, State: "connected"},
		{Name: "slow", ID: "slow", Source: "settings.yaml", Target: "https://slow.example.com", Remote: true, Modes: []string{"build"}, State: "connecting"},
		{Name: "open", ID: "open", Source: "settings.yaml", Target: "https://open.example.com", Remote: true, Modes: []string{"build"}, State: "connected"},
		{Name: "idle", ID: "idle", Source: "settings.yaml", Target: "https://idle.example.com", Remote: true, Modes: []string{"build"}, State: "paused"},
		{Name: "parked", ID: "parked", Source: "settings.yaml", Target: "https://parked.example.com", Remote: true, SignedIn: true, Modes: []string{"build"}, State: "paused"},
		{Name: "fresh", ID: "fresh", Source: "settings.yaml", Target: "https://fresh.example.com", Remote: true, Modes: []string{"build"}, State: "not approved"},
		{Name: "broken", ID: "broken", Source: "settings.yaml", Target: "https://broken.example.com", Remote: true, Modes: []string{"build"}, State: "failed"},
	}}
}

func openSignInPage(t *testing.T, signIn func(context.Context, string, func(MCPSignInPrompt), func() bool) error, signOut func(string) error) *App {
	t.Helper()
	a := New(nil)
	deps := mcpTestDeps(a, fixedMCPView(signInRows()), false)
	deps.MCP.SignIn, deps.MCP.SignOut = signIn, signOut
	openSettingsForMCP(t, a, deps)
	if !a.OpenMCPRowForTest() {
		t.Fatal("the MCP page did not open")
	}
	return a
}

func signInScreen(t *testing.T, width int, signIn func(context.Context, string, func(MCPSignInPrompt), func() bool) error) *appHarness {
	t.Helper()
	a := openSignInPage(t, signIn, nil)
	h := newAppHarnessFor(t, a, width, 40)
	t.Cleanup(h.stop)
	h.runDraw(func() { a.PressMCPKeyForTest("docs", 's') })
	return h
}

func readySignIn(ctx context.Context, _ string, onReady func(MCPSignInPrompt), _ func() bool) error {
	onReady(MCPSignInPrompt{AuthorizationURL: signInURL, AuthServerOrigin: "https://auth.example.com", Port: signInPort})
	<-ctx.Done()
	return ctx.Err()
}

func awaitSignInText(t *testing.T, h *appHarness, want string) []string {
	t.Helper()
	waitOnLoop(t, h.a, "sign-in screen shows "+want, func() bool { return strings.Contains(h.a.MCPSignInTextForTest(), want) })
	h.runDraw(func() {})
	return screenRows(h.screen)
}

func TestMCPSignInScreenShowsOriginFullURLAndPort(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	h := signInScreen(t, 80, readySignIn)
	rows := awaitSignInText(t, h, "Waiting for the browser")
	joined := ""
	for _, r := range rows {
		joined += strings.TrimRight(r, " ")
	}
	if !strings.Contains(joined, signInURL) {
		t.Fatalf("the %d-character URL is not whole across the rows:\n%s", len(signInURL), strings.Join(rows, "\n"))
	}
	screen := strings.Join(rows, "\n")
	for _, want := range []string{"Sign in to docs at https://auth.example.com", "127.0.0.1:54321"} {
		if !strings.Contains(screen, want) {
			t.Errorf("screen lacks %q:\n%s", want, screen)
		}
	}
	if strings.Contains(screen, "ssh -L") {
		t.Errorf("screen shows an SSH forward with no SSH variables set:\n%s", screen)
	}
}

func TestMCPSignInScreenShowsSSHForwardOverSSH(t *testing.T) {
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	want := "ssh -L 54321:127.0.0.1:54321 " + host
	for _, env := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		t.Run(env, func(t *testing.T) {
			t.Setenv("SSH_CONNECTION", "")
			t.Setenv("SSH_CLIENT", "")
			t.Setenv(env, "192.0.2.10 50000 192.0.2.20 22")
			h := signInScreen(t, 200, readySignIn)
			screen := strings.Join(awaitSignInText(t, h, "Waiting for the browser"), "\n")
			if !strings.Contains(screen, want) {
				t.Fatalf("screen lacks %q:\n%s", want, screen)
			}
		})
	}
}

func TestMCPSignInScreenShowsTimeoutAndFailure(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{ErrMCPSignInTimedOut, "Sign-in timed out after 5 minutes; nothing was saved."},
		{errors.New("token exchange refused"), "Sign-in failed: token exchange refused"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			h := signInScreen(t, 120, func(context.Context, string, func(MCPSignInPrompt), func() bool) error { return tc.err })
			if screen := strings.Join(awaitSignInText(t, h, tc.want), "\n"); !strings.Contains(screen, tc.want) {
				t.Fatalf("screen lacks %q:\n%s", tc.want, screen)
			}
		})
	}
}

func TestMCPSignInSuccessClosesScreen(t *testing.T) {
	h := signInScreen(t, 120, func(_ context.Context, _ string, onReady func(MCPSignInPrompt), _ func() bool) error {
		onReady(MCPSignInPrompt{AuthorizationURL: signInURL, AuthServerOrigin: "https://auth.example.com", Port: signInPort})
		return nil
	})
	waitOnLoop(t, h.a, "sign-in screen closes", func() bool {
		return h.a.settingsPicker.mcp.signIn == nil && !h.a.pages.HasPage(settingsMCPSignInPage) && h.a.app.GetFocus() == h.a.settingsPicker.mcp.list
	})
}

func TestMCPSignInNotNeededClosesScreenWithNotice(t *testing.T) {
	h := signInScreen(t, 120, func(context.Context, string, func(MCPSignInPrompt), func() bool) error { return ErrMCPSignInNotNeeded })
	waitOnLoop(t, h.a, "sign-in screen closes with the notice", func() bool {
		return h.a.settingsPicker.mcp.signIn == nil && !h.a.pages.HasPage(settingsMCPSignInPage) &&
			h.a.app.GetFocus() == h.a.settingsPicker.mcp.list && h.a.NoticeText() == "docs connected without sign-in"
	})
}

func TestMCPSignInFromPageUsesIDAndShowsName(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		notice string
	}{
		{"signed in", nil, ""},
		{"not needed", ErrMCPSignInNotNeeded, "docs connected without sign-in"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ids, release := make(chan string, 1), make(chan struct{})
			a := New(nil)
			deps := mcpTestDeps(a, fixedMCPView(MCPPageView{Rows: []MCPServerRow{
				{Name: "docs", ID: "d1", Source: "settings.yaml", Target: "https://docs.example.com", Remote: true, Modes: []string{"build"}, State: "sign-in required"},
				{Name: "wiki", ID: "w1", Source: "settings.yaml", Target: "https://wiki.example.com", Remote: true, Modes: []string{"build"}, State: "sign-in required"},
			}}), false)
			deps.MCP.SignIn = func(_ context.Context, id string, onReady func(MCPSignInPrompt), _ func() bool) error {
				ids <- id
				onReady(MCPSignInPrompt{AuthorizationURL: signInURL, AuthServerOrigin: "https://auth.example.com", Port: signInPort})
				<-release
				return tc.err
			}
			openSettingsForMCP(t, a, deps)
			if !a.OpenMCPRowForTest() {
				t.Fatal("the MCP page did not open")
			}
			h := newAppHarnessFor(t, a, 120, 40)
			t.Cleanup(h.stop)
			var starting string
			h.runDraw(func() {
				a.PressMCPKeyForTest("docs", 's')
				starting = a.MCPSignInTextForTest()
			})
			if !strings.HasPrefix(starting, "Starting sign-in to docs…") || strings.Contains(starting, "d1") {
				t.Errorf("starting text = %q, want the name docs and not the id d1", starting)
			}
			if id := <-ids; id != "d1" {
				t.Fatalf("SignIn got %q, want the id d1", id)
			}
			awaitSignInText(t, h, "Waiting for the browser")
			if text := a.MCPSignInTextForTest(); !strings.Contains(text, "Sign in to docs at ") || strings.Contains(text, "d1") {
				t.Errorf("prompt text = %q, want the name docs and not the id d1", text)
			}
			h.runDraw(func() { a.settingsPicker.mcp.list.SetCurrentItem(1) })
			close(release)
			pg := a.settingsPicker.mcp
			waitOnLoop(t, a, "sign-in screen closes", func() bool { return pg.signIn == nil })
			var highlighted, notice string
			h.runDraw(func() {
				highlighted = pg.view.Rows[pg.list.GetCurrentItem()].Name
				notice = a.NoticeText()
			})
			if highlighted != "docs" {
				t.Errorf("highlighted row = %q, want docs", highlighted)
			}
			if tc.notice != "" && notice != tc.notice {
				t.Errorf("notice = %q, want %q", notice, tc.notice)
			}
		})
	}
}

func TestMCPSignInAndSignOutKeys(t *testing.T) {
	started := make(chan string, 10)
	var signedOut []string
	a := openSignInPage(t,
		func(ctx context.Context, name string, _ func(MCPSignInPrompt), _ func() bool) error {
			started <- name
			<-ctx.Done()
			return ctx.Err()
		},
		func(name string) error {
			signedOut = append(signedOut, name)
			return nil
		})
	for _, tc := range []struct {
		row             string
		signIn, signOut bool
	}{
		{"docs", true, false},
		{"keyed", false, false},
		{"git", false, false},
		{"work", true, true},
		{"slow", true, false},
		{"open", false, false},
		{"idle", false, false},
		{"parked", true, true},
		{"fresh", false, false},
		{"broken", false, false},
	} {
		mcpKeysSelect(a, tc.row)
		footer := mcpKeysFooter(a)
		if got := strings.Contains(footer, "sign in s"); got != tc.signIn {
			t.Errorf("%s footer %q: sign in offered = %v, want %v", tc.row, footer, got, tc.signIn)
		}
		if got := strings.Contains(footer, "sign out o"); got != tc.signOut {
			t.Errorf("%s footer %q: sign out offered = %v, want %v", tc.row, footer, got, tc.signOut)
		}
		mcpKeysPress(a, 'o')
		if got := slices.Contains(signedOut, tc.row); got != tc.signOut {
			t.Errorf("o on %s signed out = %v, want %v", tc.row, got, tc.signOut)
		}
		mcpKeysPress(a, 's')
		if got := a.settingsPicker.mcp.signIn != nil; got != tc.signIn {
			t.Fatalf("s on %s opened the sign-in screen = %v, want %v", tc.row, got, tc.signIn)
		}
		if tc.signIn {
			if name := <-started; name != tc.row {
				t.Fatalf("SignIn ran for %q, want %q", name, tc.row)
			}
			a.dismissMCPLayer()
		}
	}
}

func TestMCPSignInEscAndCommitAreOrdered(t *testing.T) {
	t.Run("Esc first", func(t *testing.T) {
		committed := make(chan bool, 1)
		escaped := make(chan struct{})
		h := signInScreen(t, 120, func(ctx context.Context, _ string, onReady func(MCPSignInPrompt), commit func() bool) error {
			onReady(MCPSignInPrompt{AuthorizationURL: signInURL, AuthServerOrigin: "https://auth.example.com", Port: signInPort})
			<-escaped
			committed <- commit()
			return nil
		})
		awaitSignInText(t, h, "Waiting for the browser")
		h.runDraw(h.a.HandleEsc)
		if h.a.settingsPicker.mcp.signIn != nil {
			t.Fatal("Esc left the sign-in screen open")
		}
		close(escaped)
		if <-committed {
			t.Fatal("commit succeeded after Esc cancelled the sign-in")
		}
	})
	t.Run("commit first", func(t *testing.T) {
		committed, finish := make(chan bool, 1), make(chan struct{})
		h := signInScreen(t, 120, func(ctx context.Context, _ string, onReady func(MCPSignInPrompt), commit func() bool) error {
			onReady(MCPSignInPrompt{AuthorizationURL: signInURL, AuthServerOrigin: "https://auth.example.com", Port: signInPort})
			committed <- commit()
			<-finish
			return nil
		})
		awaitSignInText(t, h, "Waiting for the browser")
		if !<-committed {
			t.Fatal("commit refused before any Esc")
		}
		h.runDraw(h.a.HandleEsc)
		if h.a.settingsPicker.mcp.signIn == nil {
			t.Fatal("Esc after commit closed the screen as cancelled")
		}
		close(finish)
		waitOnLoop(t, h.a, "sign-in screen closes on success", func() bool { return h.a.settingsPicker.mcp.signIn == nil })
	})
}

const (
	hostileName   = "[red]srv[:::https://evil.example/]x"
	hostileOrigin = "https://[red]auth.example.com"
	hostileURL    = "https://auth.example.com/authorize?a=[red]b&c=\"q\"&d=[:::https://evil.example/]e&f=]g&h=[x\ty]"
)

func linkTarget(url string) string {
	return strings.ReplaceAll(fserrors.CollapseControls(url), "]", "%5D")
}

func signInRaw(h *appHarness) string {
	var raw string
	h.a.app.QueueUpdate(func() { raw = h.a.settingsPicker.mcp.signIn.text.GetText(false) })
	return raw
}

func openHostileSignIn(t *testing.T, signIn func(context.Context, string, func(MCPSignInPrompt), func() bool) error) *appHarness {
	t.Helper()
	a := openSignInPage(t, signIn, nil)
	h := newAppHarnessFor(t, a, 200, 40)
	t.Cleanup(h.stop)
	h.runDraw(func() { a.openMCPSignIn("h1", hostileName) })
	return h
}

func TestMCPSignInURLIsALinkWithCopyHint(t *testing.T) {
	h := signInScreen(t, 80, readySignIn)
	awaitSignInText(t, h, "Waiting for the browser")
	text := h.a.MCPSignInTextForTest()
	if !slices.Contains(strings.Split(text, "\n"), signInURL) {
		t.Errorf("the URL is not one logical line of the screen text:\n%s", text)
	}
	for _, want := range []string{"press c to copy", "c copies the URL, Esc cancels."} {
		if !strings.Contains(text, want) {
			t.Errorf("screen text lacks %q:\n%s", want, text)
		}
	}
	if raw := signInRaw(h); !strings.Contains(raw, "[:::"+signInURL+"]") {
		t.Errorf("raw text lacks the hyperlink tag for the URL:\n%s", raw)
	}
}

func TestMCPSignInServerTextCannotInjectTags(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	t.Run("starting screen", func(t *testing.T) {
		h := openHostileSignIn(t, func(ctx context.Context, _ string, _ func(MCPSignInPrompt), _ func() bool) error {
			<-ctx.Done()
			return ctx.Err()
		})
		want := "Starting sign-in to " + hostileName + "…\n\nEsc cancels."
		if got := h.a.MCPSignInTextForTest(); got != want {
			t.Fatalf("starting screen = %q, want %q", got, want)
		}
	})
	t.Run("URL screen", func(t *testing.T) {
		h := openHostileSignIn(t, func(ctx context.Context, _ string, onReady func(MCPSignInPrompt), _ func() bool) error {
			onReady(MCPSignInPrompt{AuthorizationURL: hostileURL, AuthServerOrigin: hostileOrigin, Port: signInPort})
			<-ctx.Done()
			return ctx.Err()
		})
		awaitSignInText(t, h, "Waiting for the browser")
		lines := strings.Split(h.a.MCPSignInTextForTest(), "\n")
		if want := "Sign in to " + hostileName + " at " + hostileOrigin; lines[0] != want {
			t.Errorf("title line = %q, want %q", lines[0], want)
		}
		if want := fserrors.CollapseControls(hostileURL); lines[2] != want {
			t.Errorf("URL line = %q, want %q", lines[2], want)
		}
		if raw := signInRaw(h); !strings.Contains(raw, "[:::"+linkTarget(hostileURL)+"]") {
			t.Errorf("raw text lacks the link tag with ] encoded:\n%s", raw)
		}
	})
	t.Run("failure screen", func(t *testing.T) {
		msg := "refused [red]now[:::https://evil.example/]x"
		h := openHostileSignIn(t, func(context.Context, string, func(MCPSignInPrompt), func() bool) error { return errors.New(msg) })
		want := "Sign-in failed: " + msg + "\n\nEsc closes."
		waitOnLoop(t, h.a, "failure screen", func() bool { return strings.HasPrefix(h.a.MCPSignInTextForTest(), "Sign-in failed") })
		if got := h.a.MCPSignInTextForTest(); got != want {
			t.Fatalf("failure screen = %q, want %q", got, want)
		}
	})
}

func styleField(st tcell.Style, name string) string {
	return reflect.ValueOf(st).FieldByName(name).String()
}

func TestMCPSignInURLCellsCarryOneLink(t *testing.T) {
	for _, url := range []string{signInURL, hostileURL} {
		t.Run(url[len(url)-8:], func(t *testing.T) {
			h := signInScreen(t, 80, func(ctx context.Context, _ string, onReady func(MCPSignInPrompt), _ func() bool) error {
				onReady(MCPSignInPrompt{AuthorizationURL: url, AuthServerOrigin: "https://auth.example.com", Port: signInPort})
				<-ctx.Done()
				return ctx.Err()
			})
			awaitSignInText(t, h, "Waiting for the browser")
			cells, width, _ := h.screen.GetContents()
			var visible strings.Builder
			ids, rows := map[string]bool{}, map[int]bool{}
			for i, cell := range cells {
				link := styleField(cell.Style, "url")
				if link == "" {
					continue
				}
				if want := linkTarget(url); link != want {
					t.Fatalf("cell link = %q, want %q", link, want)
				}
				ids[styleField(cell.Style, "urlId")] = true
				rows[i/width] = true
				visible.WriteString(string(cell.Runes))
			}
			if len(rows) < 2 || len(ids) != 1 || ids[""] {
				t.Fatalf("link spans %d rows with ids %v, want several rows sharing one id", len(rows), ids)
			}
			if got := strings.TrimRight(visible.String(), " "); strings.ReplaceAll(got, " ", "") != strings.ReplaceAll(fserrors.CollapseControls(url), " ", "") {
				t.Fatalf("linked text = %q, want %q", got, fserrors.CollapseControls(url))
			}
		})
	}
	if linkTarget(signInURL) != signInURL {
		t.Fatal("an ordinary URL's link target differs from the URL")
	}
}

func TestMCPSignInCopyKey(t *testing.T) {
	for _, tc := range []struct {
		name, closed string
		err          error
	}{
		{"timed out", "Sign-in timed out", ErrMCPSignInTimedOut},
		{"failed", "Sign-in failed", errors.New("token exchange refused")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ready, finish := make(chan struct{}), make(chan struct{})
			h := signInScreen(t, 120, func(ctx context.Context, _ string, onReady func(MCPSignInPrompt), _ func() bool) error {
				<-ready
				onReady(MCPSignInPrompt{AuthorizationURL: signInURL, AuthServerOrigin: "https://auth.example.com", Port: signInPort})
				<-finish
				return tc.err
			})
			var mu sync.Mutex
			var copied []string
			h.runDraw(func() {
				h.a.input.osc52 = func(seq string) error {
					mu.Lock()
					defer mu.Unlock()
					copied = append(copied, seq)
					return nil
				}
			})
			emitted := func() []string {
				mu.Lock()
				defer mu.Unlock()
				return slices.Clone(copied)
			}
			awaitSignInText(t, h, "Starting sign-in")
			h.runDraw(func() { pressRune(h.a, 'c') })
			if got := emitted(); len(got) != 0 {
				t.Fatalf("c before the URL arrived copied %q", got)
			}
			close(ready)
			awaitSignInText(t, h, "Waiting for the browser")
			h.screen.InjectKey(tcell.KeyRune, 'c', tcell.ModNone)
			waitOnLoop(t, h.a, "the URL copy", func() bool { return len(emitted()) > 0 && h.a.NoticeText() == "Sign-in URL copied" })
			if got, want := emitted(), osc52Sequence(signInURL); len(got) != 1 || got[0] != want {
				t.Fatalf("osc52 sink = %q, want exactly one %q", got, want)
			}
			close(finish)
			awaitSignInText(t, h, tc.closed)
			h.runDraw(func() { pressRune(h.a, 'c') })
			if got := emitted(); len(got) != 1 {
				t.Fatalf("c on the %s screen copied again: %q", tc.name, got)
			}
		})
	}
}

func TestMCPSignInShutdownCancelsPendingSignIn(t *testing.T) {
	ended := make(chan error, 1)
	h := signInScreen(t, 120, func(ctx context.Context, _ string, onReady func(MCPSignInPrompt), _ func() bool) error {
		onReady(MCPSignInPrompt{AuthorizationURL: signInURL, AuthServerOrigin: "https://auth.example.com", Port: signInPort})
		<-ctx.Done()
		ended <- ctx.Err()
		return ctx.Err()
	})
	awaitSignInText(t, h, "Waiting for the browser")
	h.a.BeginShutdown()
	select {
	case err := <-ended:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("sign-in context ended with %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown left the sign-in listener open")
	}
}

func TestMCPSignInCommitAfterShutdownIsRefused(t *testing.T) {
	shutdown, committed := make(chan func()), make(chan bool, 1)
	h := signInScreen(t, 120, func(_ context.Context, _ string, onReady func(MCPSignInPrompt), commit func() bool) error {
		onReady(MCPSignInPrompt{AuthorizationURL: signInURL, AuthServerOrigin: "https://auth.example.com", Port: signInPort})
		(<-shutdown)()
		ok := commit()
		committed <- ok
		if ok {
			return nil
		}
		return context.Canceled
	})
	awaitSignInText(t, h, "Waiting for the browser")
	shutdown <- h.a.BeginShutdown
	if <-committed {
		t.Fatal("commit succeeded after shutdown began, so the login would be saved")
	}
}

func TestMCPSignInShutdownAfterCommitKeepsSignIn(t *testing.T) {
	committed, release, undone := make(chan bool, 1), make(chan struct{}), make(chan bool, 1)
	h := signInScreen(t, 120, func(ctx context.Context, _ string, onReady func(MCPSignInPrompt), commit func() bool) error {
		onReady(MCPSignInPrompt{AuthorizationURL: signInURL, AuthServerOrigin: "https://auth.example.com", Port: signInPort})
		committed <- commit()
		<-release
		undone <- ctx.Err() != nil
		return nil
	})
	awaitSignInText(t, h, "Waiting for the browser")
	if !<-committed {
		t.Fatal("commit refused before shutdown")
	}
	h.a.BeginShutdown()
	h.runDraw(func() {})
	close(release)
	if <-undone {
		t.Fatal("shutdown cancelled a sign-in that had already committed")
	}
}

func TestMCPSignInFinishEndsShutdownWatcher(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{ErrMCPSignInTimedOut, "Sign-in timed out"},
		{errors.New("token exchange refused"), "Sign-in failed"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			ctxs := make(chan context.Context, 1)
			h := signInScreen(t, 120, func(ctx context.Context, _ string, _ func(MCPSignInPrompt), _ func() bool) error {
				ctxs <- ctx
				return tc.err
			})
			awaitSignInText(t, h, tc.want)
			select {
			case <-(<-ctxs).Done():
			default:
				t.Fatal("the sign-in context outlived the finished sign-in, so its shutdown watcher is still running")
			}
		})
	}
}
