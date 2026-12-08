package mcphost

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/mark3labs/mcp-go/client/transport"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/tools"
)

type ServerStatus struct {
	Name, Source, Target string
	Remote, StaticToken  bool
	SignedIn             bool
	Modes                []string
	State                State
	Reason               string
	Warnings             []string
	ToolCount, Skipped   int
	Tools                []string
	StderrTail           string
}

type ManagerConfig struct {
	ProjectRoot      string
	Cache            *config.Cache
	ApprovalStore    string
	SessionApprovals func(config.MCPServer) (entry mcpapproval.Entry, notSaved string, ok bool)
	Registry         *tools.Registry
	SessionStore     func() *sessions.Store
}

type Manager struct {
	cfg       ManagerConfig
	redactor  *Redactor
	budget    *Budget
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup

	mu        sync.Mutex
	closed    bool
	stopAfter func() bool
	servers   []*managedServer
	removed   []*managedServer
	mentioned map[string]bool
	recorded  stateLog

	loginWriteMu  sync.Mutex
	loginMu       sync.Mutex
	logins        map[string]*oauthLogin
	signedOut     map[string]bool
	loginNotSaved map[string]string
}

type managedServer struct {
	server   config.MCPServer
	modes    []string
	notSaved string
	warning  string
	state    State
	reason   string
	conn     *Conn
	proc     *localProc
	calls    *sync.WaitGroup
	gen      int
	cancel   context.CancelFunc
	paused   *bool
	session  *approval
	admitted bool
	skipped  int
	tools    []string
	sizes    map[string]int
}

type approval struct {
	entry    mcpapproval.Entry
	notSaved string
	found    bool
}

func NewManager(cfg ManagerConfig) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{cfg: cfg, redactor: NewRedactor(), budget: NewBudget(), ctx: ctx, cancel: cancel,
		logins: map[string]*oauthLogin{}, signedOut: map[string]bool{}, loginNotSaved: map[string]string{}}
}

func (m *Manager) Start(ctx context.Context) {
	servers := m.cfg.Cache.MCPServers()
	approvals := make([]approval, len(servers))
	for i, s := range servers {
		approvals[i] = m.approval(s)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.stopAfter = context.AfterFunc(ctx, m.cancel)
	for i, s := range servers {
		ms := &managedServer{server: s}
		m.servers = append(m.servers, ms)
		m.applyLocked(ms, approvals[i])
	}
}

func (m *Manager) Connect(s config.MCPServer, record func() bool) (pending bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ms := m.findLocked(s.Name)
	if m.closed || ms == nil || ms.session != nil || ms.paused != nil || ms.state != StateNotApproved || !sameServer(ms.server, s) {
		return false
	}
	if record != nil && !record() {
		return true
	}
	if a := m.approval(s); a.found {
		m.applyLocked(ms, a)
	}
	return true
}

func (m *Manager) Add(s config.MCPServer) {
	a := m.approval(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	ms := &managedServer{server: s}
	if i := slices.IndexFunc(m.servers, func(old *managedServer) bool { return old.server.Name == s.Name }); i >= 0 {
		m.retireLocked(i)
		m.servers[i] = ms
	} else {
		m.servers = append(m.servers, ms)
	}
	m.applyLocked(ms, a)
}

func (m *Manager) Wait() { m.wg.Wait() }

func (m *Manager) Close() {
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		var conns []*Conn
		for _, ms := range m.servers {
			if ms.conn != nil {
				conns = append(conns, ms.conn)
			}
		}
		if m.stopAfter != nil {
			m.stopAfter()
		}
		m.mu.Unlock()
		m.cancel()
		var wg sync.WaitGroup
		for _, c := range conns {
			wg.Go(c.Close)
		}
		wg.Wait()
		m.wg.Wait()
	})
}

func (m *Manager) Snapshot() []ServerStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ServerStatus, 0, len(m.servers))
	creds := m.protectLocked()
	signedIn := map[*managedServer]bool{}
	for _, ms := range m.servers {
		if ms.server.Command == "" {
			_, signedIn[ms] = m.loginLocked(ms.server.URL)
		}
	}
	for _, ms := range m.servers {
		s := ms.server
		_, static := chooseCredential(s.URL, creds)
		st := ServerStatus{
			Name: s.Name, Source: s.Source, Target: m.statusTarget(s), Remote: s.Command == "", StaticToken: s.Command == "" && static,
			Modes: slices.Clone(ms.modes), State: ms.state, Reason: ms.reason,
			ToolCount: len(ms.tools), Skipped: ms.skipped, Tools: slices.Clone(ms.tools), SignedIn: signedIn[ms],
		}
		if ms.notSaved != "" {
			st.Warnings = []string{m.redactor.Redact("approval not saved: " + ms.notSaved)}
		}
		if ms.warning != "" && ms.state == StateFailed {
			st.Warnings = append(st.Warnings, m.redactor.Redact(ms.warning))
		}
		if reason := m.loginNotSavedReason(s.URL); s.Command == "" && reason != "" {
			st.Warnings = append(st.Warnings, m.redactor.Redact("sign-in not saved: "+reason))
		}
		if ms.conn != nil && ms.state == StateConnected {
			st.State, st.Reason = ms.conn.State()
		}
		if ms.proc != nil && st.State == StateFailed {
			st.StderrTail = m.redactor.Redact(ms.proc.stderrTail())
		}
		st.Reason = m.redactor.Redact(st.Reason)
		out = append(out, st)
	}
	return out
}

func (m *Manager) statusTarget(s config.MCPServer) string {
	u, err := url.Parse(s.URL)
	if s.Command != "" || err != nil {
		return target(s)
	}
	esc := u.EscapedPath()
	var dec strings.Builder
	var tokens []string
	for i := 0; i < len(esc); {
		tok := esc[i : i+1]
		if esc[i] == '%' && i+3 <= len(esc) {
			tok = esc[i : i+3]
		}
		b, err := url.PathUnescape(tok)
		if err != nil {
			return m.redactor.Redact(u.Scheme + "://" + u.Host + esc)
		}
		dec.WriteByte(b[0])
		tokens = append(tokens, tok)
		i += len(tok)
	}
	plain := dec.String()
	m.redactor.mu.RLock()
	secrets := slices.Clone(m.redactor.secrets)
	m.redactor.mu.RUnlock()
	var path strings.Builder
	for i := 0; i < len(plain); {
		if j := slices.IndexFunc(secrets, func(s string) bool { return strings.HasPrefix(plain[i:], s) }); j >= 0 {
			path.WriteString("[redacted]")
			i += len(secrets[j])
			continue
		}
		path.WriteString(tokens[i])
		i++
	}
	return m.redactor.Redact(u.Scheme + "://" + u.Host + path.String())
}

func (m *Manager) registered() []managedServer {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []managedServer
	for _, ms := range slices.Concat(m.servers, m.removed) {
		if len(ms.tools) > 0 {
			out = append(out, managedServer{server: ms.server, tools: slices.Clone(ms.tools), paused: ms.paused, session: ms.session, state: ms.state})
		}
	}
	return out
}

func (m *Manager) current(ms managedServer) approval {
	var a approval
	if ms.session != nil {
		a = *ms.session
	} else {
		a = m.approval(ms.server)
	}
	if ms.paused != nil {
		a.entry.Paused = *ms.paused
	}
	return a
}

func (a approval) usable() bool {
	return a.found && a.entry.Decision == "approved" && !a.entry.Paused
}

func (m *Manager) approval(s config.MCPServer) approval {
	key := mcpapproval.Entry{ProjectRoot: m.cfg.ProjectRoot, Name: s.Name, URL: s.URL, Command: s.Command, Args: s.Args, Env: s.Env}
	if e, found, notice, err := mcpapproval.Lookup(m.cfg.ApprovalStore, key); found && notice == "" && err == nil {
		return approval{entry: e, found: true}
	}
	if m.cfg.SessionApprovals == nil {
		return approval{}
	}
	e, notSaved, ok := m.cfg.SessionApprovals(s)
	return approval{entry: e, notSaved: notSaved, found: ok}
}

func (m *Manager) connectLocked(ms *managedServer) {
	ms.proc = nil
	creds := m.protectLocked()
	if ms.server.Command != "" {
		m.connectLocalLocked(ms)
		return
	}
	header, failure := remoteCredential(ms.server.URL, creds)
	ms.warning = failure
	if failure != "" {
		m.setStateLocked(ms, StateFailed, failure)
		return
	}
	gen, ctx, cancel := m.connectingLocked(ms)
	cfg := RemoteConfig{URL: ms.server.URL, MaxMessageBytes: m.maxMessageBytes(), Header: header}
	if header == nil {
		if l, ok := m.loginLocked(ms.server.URL); ok {
			e := l.snapshot()
			url := ms.server.URL
			cfg.OAuth = &transport.OAuthConfig{ClientID: e.ClientID, ClientSecret: e.ClientSecret, CredentialsIssuer: e.Issuer,
				PKCEEnabled: true, TokenStore: oauthTokenStore{m: m, url: url}, RedirectURI: oauthRedirectURI}
			cfg.RefreshRejected = func(ctx context.Context, authorization string) error {
				return m.refreshRejected(ctx, url, authorization)
			}
		}
	}
	m.wg.Go(func() {
		defer cancel()
		conn, err := ConnectRemote(ctx, cfg)
		if conn = m.finish(ms, gen, conn, nil, err); conn != nil {
			conn.Close()
		}
	})
}

func (m *Manager) connectLocalLocked(ms *managedServer) {
	gen, ctx, cancel := m.connectingLocked(ms)
	s, root, limit := ms.server, m.cfg.ProjectRoot, m.maxMessageBytes()
	m.wg.Go(func() {
		defer cancel()
		conn, p, err := connectLocal(ctx, s, root, limit)
		if conn = m.finish(ms, gen, conn, p, err); conn != nil {
			conn.Close()
		}
	})
}

func (m *Manager) connectingLocked(ms *managedServer) (int, context.Context, context.CancelFunc) {
	m.setStateLocked(ms, StateConnecting, "")
	ms.gen++
	ctx, cancel := context.WithCancel(m.ctx)
	ms.cancel = cancel
	return ms.gen, ctx, cancel
}

func (m *Manager) finish(ms *managedServer, gen int, conn *Conn, p *localProc, err error) (drop *Conn) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if gen != ms.gen {
		return conn
	}
	ms.proc = p
	switch {
	case errors.Is(err, ErrSignInRequired):
		m.setStateLocked(ms, StateSignInRequired, "")
	case err != nil:
		m.setStateLocked(ms, StateFailed, m.redactor.Redact(err.Error()))
	case m.closed:
		return conn
	default:
		ms.conn, ms.calls = conn, &sync.WaitGroup{}
		if ms.paused != nil {
			resumed := false
			ms.paused = &resumed
		}
		if ms.admitted {
			m.setStateLocked(ms, StateConnected, "")
		}
		m.admitLocked()
		m.attachLocked(ms, conn)
	}
	return nil
}

func (m *Manager) Pause(name string) error {
	m.mu.Lock()
	ms, err := m.approvedLocked(name)
	if err != nil || ms.state == StatePaused {
		m.mu.Unlock()
		return err
	}
	paused := true
	ms.paused = &paused
	m.disconnectLocked(ms)
	m.setStateLocked(ms, StatePaused, "")
	m.mu.Unlock()
	return m.savePaused(ms, true)
}

func (m *Manager) disconnectLocked(ms *managedServer) {
	ms.gen++
	if ms.cancel != nil {
		ms.cancel()
	}
	if conn, calls := ms.conn, ms.calls; conn != nil {
		detach(conn)
		m.wg.Go(func() {
			if conn.proc == nil {
				drained := make(chan struct{})
				go func() {
					calls.Wait()
					close(drained)
				}()
				select {
				case <-drained:
				case <-m.ctx.Done():
				}
			}
			conn.Close()
		})
	}
	ms.conn, ms.calls = nil, nil
}

func (m *Manager) Resume(name string) error {
	m.mu.Lock()
	ms, err := m.approvedLocked(name)
	if err != nil || ms.state != StatePaused {
		m.mu.Unlock()
		return err
	}
	paused := true
	ms.paused = &paused
	m.connectLocked(ms)
	m.mu.Unlock()
	return m.savePaused(ms, false)
}

func (m *Manager) approvedLocked(name string) (*managedServer, error) {
	if m.closed {
		return nil, errors.New("mcphost: manager is closed")
	}
	ms := m.findLocked(name)
	if ms == nil {
		return nil, fmt.Errorf("mcphost: no MCP server %q", name)
	}
	if ms.state == StateNotApproved || ms.state == StateDeclined {
		return nil, fmt.Errorf("mcphost: MCP server %q is %s", name, ms.state)
	}
	return ms, nil
}

func (m *Manager) findLocked(name string) *managedServer {
	if i := slices.IndexFunc(m.servers, func(ms *managedServer) bool { return ms.server.Name == name }); i >= 0 {
		return m.servers[i]
	}
	return nil
}

func (m *Manager) savePaused(ms *managedServer, paused bool) error {
	return m.noteSave(ms, mcpapproval.SetPaused(m.cfg.ApprovalStore, m.cfg.ProjectRoot, ms.server.Name, paused))
}

func (m *Manager) noteSave(ms *managedServer, err error) error {
	if err != nil {
		m.mu.Lock()
		ms.notSaved = err.Error()
		m.mu.Unlock()
	}
	return err
}

func (m *Manager) Server(name string) (config.MCPServer, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ms := m.findLocked(name); ms != nil {
		return ms.server, true
	}
	return config.MCPServer{}, false
}

func (m *Manager) SetModes(name string, modes []string) error {
	m.mu.Lock()
	ms, err := m.approvedLocked(name)
	var session *approval
	var s config.MCPServer
	if err == nil {
		session, s = ms.session, ms.server
	}
	m.mu.Unlock()
	if err != nil {
		return err
	}
	var a approval
	if session != nil {
		a = *session
	} else {
		a = m.approval(s)
	}
	a.found, a.entry.Decision, a.entry.Modes, a.notSaved = true, "approved", slices.Clone(modes), ""
	err = mcpapproval.SetModes(m.cfg.ApprovalStore, m.cfg.ProjectRoot, name, modes)
	if err != nil {
		a.notSaved = err.Error()
	}
	m.mu.Lock()
	ms.session, ms.modes = &a, a.entry.Modes
	m.mu.Unlock()
	return m.noteSave(ms, err)
}

func (m *Manager) Approved(name string, modes []string, notSaved string) {
	m.decide(name, approval{found: true, notSaved: notSaved, entry: mcpapproval.Entry{Decision: "approved", Modes: slices.Clone(modes)}})
}

func (m *Manager) Declined(name string) {
	m.decide(name, approval{found: true, entry: mcpapproval.Entry{Decision: "declined"}})
}

func (m *Manager) decide(name string, a approval) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ms := m.findLocked(name)
	if ms == nil || m.closed {
		return
	}
	notSaved := ms.notSaved
	ms.session, ms.paused = &a, nil
	m.disconnectLocked(ms)
	m.applyLocked(ms, a)
	ms.notSaved = notSaved
}

func (m *Manager) Revoke(name string) error {
	m.mu.Lock()
	ms, err := m.approvedLocked(name)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	m.revokeLocked(ms)
	m.mu.Unlock()
	return m.noteSave(ms, mcpapproval.Remove(m.cfg.ApprovalStore, m.cfg.ProjectRoot, name))
}

func (m *Manager) revokeLocked(ms *managedServer) {
	ms.session, ms.modes, ms.paused = &approval{}, nil, nil
	m.disconnectLocked(ms)
	m.setStateLocked(ms, StateNotApproved, "")
}

func (m *Manager) retireLocked(i int) {
	m.revokeLocked(m.servers[i])
	m.removed = append(m.removed, m.servers[i])
}

func (m *Manager) Remove(name string, shared *config.MCPServer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := slices.IndexFunc(m.servers, func(ms *managedServer) bool { return ms.server.Name == name })
	if i < 0 || m.closed {
		return
	}
	m.retireLocked(i)
	if shared == nil {
		m.servers = slices.Delete(m.servers, i, i+1)
		return
	}
	m.servers[i] = &managedServer{server: *shared, session: &approval{}}
	m.setStateLocked(m.servers[i], StateNotApproved, "")
}

func (m *Manager) Reconnect(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ms := m.findLocked(name)
	if m.closed || ms == nil || !slices.Contains([]State{StateConnecting, StateConnected, StateSignInRequired, StateFailed}, ms.state) {
		return
	}
	m.reconnectLocked(ms)
}

// Another session may have revoked or paused the server since this one connected, approved or resumed,
// so only a session decision whose save failed overrides the saved approval here.
func (m *Manager) reconnectLocked(ms *managedServer) {
	if ms.session != nil && ms.session.notSaved == "" {
		ms.session = nil
	}
	a := m.current(managedServer{server: ms.server, session: ms.session})
	if a.entry.Paused {
		paused := true
		ms.paused = &paused
	}
	m.disconnectLocked(ms)
	if a.usable() {
		m.connectLocked(ms)
		return
	}
	m.applyLocked(ms, a)
}

func (m *Manager) RedactError(err error) error {
	return redactedError{msg: m.redactor.Redact(err.Error()), err: err}
}
