package tui

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/fserrors"
)

const settingsMCPSignInPage = "settings-mcp-signin"

var (
	ErrMCPSignInTimedOut  = errors.New("sign-in timed out")
	ErrMCPSignInNotNeeded = errors.New("sign-in not needed")
)

type MCPSignInPrompt struct {
	AuthorizationURL, AuthServerOrigin string
	Port                               int
}

type mcpSignIn struct {
	id     string
	name   string
	cancel context.CancelFunc
	text   *tview.TextView
	url    string

	mu                   sync.Mutex
	cancelled, committed bool
}

func (s *mcpSignIn) commit() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancelled {
		return false
	}
	s.committed = true
	return true
}

func (s *mcpSignIn) tryCancel() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.committed {
		return false
	}
	s.cancelled = true
	s.cancel()
	return true
}

func (a *App) openMCPSignIn(id, name string) {
	pp := a.settingsPicker
	pg := pp.mcp
	ctx, cancel := context.WithCancel(context.Background())
	s := &mcpSignIn{id: id, name: name, cancel: cancel, text: tview.NewTextView().SetWordWrap(true).SetDynamicColors(true)}
	s.text.SetText("Starting sign-in to " + escapeTags(fserrors.CollapseControls(name)) + "…\n\nEsc cancels.")
	s.text.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() != tcell.KeyRune || ev.Rune() != 'c' {
			return ev
		}
		if s.url != "" {
			if err := a.input.copyToClipboard(s.url); err != nil {
				a.Notice(copyFailedNoticePrefix + err.Error())
			} else {
				a.copyNotice("Sign-in URL copied")
			}
		}
		return nil
	})
	pg.signIn = s
	a.pages.AddPage(settingsMCPSignInPage, wrapOverlayPage(s.text), true, true)
	a.app.SetFocus(s.text)
	signIn := pp.deps.MCP.SignIn
	go func() {
		select {
		case <-a.Done():
			s.tryCancel()
		case <-ctx.Done():
		}
	}()
	go func() {
		err := signIn(ctx, id, func(p MCPSignInPrompt) {
			_ = a.onEventLoop(ctx, func() {
				if pg.signIn == s {
					s.url = p.AuthorizationURL
					s.text.SetText(renderMCPSignIn(name, p))
				}
			})
		}, func() bool {
			ok := false
			a.WhileRunning(func() { ok = s.commit() })
			return ok
		})
		cancel()
		_ = a.onEventLoop(context.Background(), func() { a.finishMCPSignIn(s, err) })
	}()
}

func renderMCPSignIn(name string, p MCPSignInPrompt) string {
	c := func(s string) string { return escapeTags(fserrors.CollapseControls(s)) }
	port := strconv.Itoa(p.Port)
	target := strings.ReplaceAll(fserrors.CollapseControls(p.AuthorizationURL), "]", "%5D")
	lines := []string{
		"Sign in to " + c(name) + " at " + c(p.AuthServerOrigin),
		// The tag ends the line above so every wrapped URL row starts from tview's cached parser state and shares one link id.
		"[:::" + target + "]",
		c(p.AuthorizationURL) + "[:::-]",
		"",
		"Click the link (Ctrl+click or Ctrl+Shift+click in most terminals) or press c to copy it, then open it in a browser. " +
			"The browser must reach this machine's 127.0.0.1:" + port + ".",
	}
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_CLIENT") != "" {
		host, _ := os.Hostname()
		lines = append(lines, "Over SSH, forward the port first: ssh -L "+port+":127.0.0.1:"+port+" "+c(host)+
			" (use the name you connect to this machine with if it differs)")
	}
	return strings.Join(append(lines, "", "Waiting for the browser… c copies the URL, Esc cancels."), "\n")
}

// tview.Escape misses URL tags like [:::x/]; a no-op [:] tag after every [ keeps it literal.
func escapeTags(s string) string {
	return strings.ReplaceAll(s, "[", "[[:]")
}

func (a *App) finishMCPSignIn(s *mcpSignIn, err error) {
	pp := a.settingsPicker
	if pp == nil || pp.mcp == nil || pp.mcp.signIn != s {
		return
	}
	switch {
	case err == nil:
		a.closeMCPSignIn()
		a.mcpAfter(s.id, "")
	case errors.Is(err, ErrMCPSignInTimedOut):
		s.url = ""
		s.text.SetText("Sign-in timed out after 5 minutes; nothing was saved.\n\nEsc closes.")
	case errors.Is(err, ErrMCPSignInNotNeeded):
		a.closeMCPSignIn()
		a.mcpAfter(s.id, fserrors.CollapseControls(s.name)+" connected without sign-in")
	default:
		s.url = ""
		s.text.SetText("Sign-in failed: " + escapeTags(fserrors.CollapseControls(err.Error())) + "\n\nEsc closes.")
	}
}

func (a *App) closeMCPSignIn() {
	pg := a.settingsPicker.mcp
	pg.signIn.cancel()
	pg.signIn = nil
	a.pages.RemovePage(settingsMCPSignInPage)
	a.app.SetFocus(pg.list)
}

func (a *App) MCPSignInTextForTest() string {
	pp := a.settingsPicker
	if pp == nil || pp.mcp == nil || pp.mcp.signIn == nil {
		return ""
	}
	return pp.mcp.signIn.text.GetText(true)
}

func (a *App) PressMCPKeyForTest(name string, key rune) bool {
	pp := a.settingsPicker
	if pp == nil || pp.mcp == nil {
		return false
	}
	i := slices.IndexFunc(pp.mcp.view.Rows, func(r MCPServerRow) bool { return r.Name == name })
	if i < 0 {
		return false
	}
	pp.mcp.list.SetCurrentItem(i)
	return a.mcpRowKey(key)
}
