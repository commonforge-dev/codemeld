// Package bootstrap assembles codemeld's runtime dependencies.
package bootstrap

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/dispatch"
	"codemeld.dev/codemeld/internal/netproxy"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/tui"
)

// terminalDisclosure must stay presentation-only: permissions.MatchRequest carries request
// identity, tokens, and path scope, and none of these fields may reach it or matching.
type terminalDisclosure struct {
	projectRoot             string
	launchDir               string
	boundary                string
	folderSettingsPath      string
	wouldCreateSettingsFile bool
}

// terminalPrompter is the stdin/stderr permission prompt the headless authorizer binds when
// --prompt-for-approval is set. in is read one line per prompt (a bufio.Reader so a final
// line without a trailing newline still parses); out receives all prompt text so stdout stays
// model-only; gate guarantees only one prompt is ever rendered/read at a time even when the
// agent dispatches tool calls concurrently.
type terminalPrompter struct {
	source *lastErrorReader
	in     *bufio.Reader
	// outMu serializes every write to out, which is an arbitrary io.Writer with no
	// synchronization of its own: the notifier writes from its timer goroutine while the
	// prompt goroutine is rendering. render, renderScopeChoices, renderProgramConfirm and
	// notify take it; the helpers they call write to out assuming it is already held.
	outMu     sync.Mutex
	out       io.Writer
	notifyTTY bool
	after     func(d time.Duration) <-chan time.Time

	gate       *promptGate
	disclosure terminalDisclosure
	// Set by HeadlessDriver.Run from BootstrapResult.Home. The empty zero value suppresses
	// the path-containment choice, so this surface never resolves home itself.
	home string
	// projectUntrusted is !BootstrapResult.TrustDecision.Trusted, set by HeadlessDriver.Run.
	// Its false zero value means trusted, so only that production assembly can withhold the
	// project choice; nothing here may infer trust from the disclosure or the cache.
	projectUntrusted bool
	persistGrant     func(config.DomainGrant) error

	runCtx  context.Context
	readErr error
}

// bufio.Reader withholds an error that arrives with a complete line, so sourceErr carries it.
type lineRead struct {
	line      string
	err       error
	sourceErr error
}

type lastErrorReader struct {
	r   io.Reader
	err error
}

func (l *lastErrorReader) Read(b []byte) (int, error) {
	n, err := l.r.Read(b)
	l.err = err
	return n, err
}

// newTerminalPrompter builds the terminal prompt over the injected stdin and the run's stderr.
// The single-slot gate is created here, once per run, so every per-request closure Build returns
// serializes on the same permit.
func newTerminalPrompter(stdin io.Reader, stderr io.Writer) *terminalPrompter {
	source := &lastErrorReader{r: stdin}
	p := &terminalPrompter{
		source:    source,
		in:        bufio.NewReader(source),
		out:       stderr,
		notifyTTY: tui.PromptNotifyTTY(stderr),
		after:     time.After,
		gate:      newPromptGate(),
	}
	p.persistGrant = func(g config.DomainGrant) error { return persistLocalDomainGrant(p.disclosure.projectRoot, g) }
	return p
}

func (p *terminalPrompter) notify() {
	if !p.notifyTTY {
		return
	}
	p.outMu.Lock()
	defer p.outMu.Unlock()
	_, _ = io.WriteString(p.out, "\a"+tui.PromptNotifySequence())
}

// build returns the permissions.AuthorizeDeps.Prompt closure for one authorization, capturing
// the matching request (for its resolved path scope) and the dispatch display payload (the
// human-readable action/subject/body). The closure acquires the shared gate (context-aware, so
// a cancelled work unit drops its pending prompt instead of showing it), renders the request and
// the orchestrator's display-only scope-escalation signal to stderr, reads one choice, and
// releases the gate with defer so a read error never strands the permit. A direct command whose
// choice creates a grant reads its stored subject scope through the same held permit, so the
// lifetime, scope, and Program-confirm reads cannot interleave with another request's prompt.
func (p *terminalPrompter) build(req permissions.MatchRequest, disp dispatch.PromptDisplay) func(context.Context, permissions.ScopeEscalation) (permissions.PromptOutcome, error) {
	return p.buildWithReasons(req, disp, nil)
}

func (p *terminalPrompter) buildWithReasons(req permissions.MatchRequest, disp dispatch.PromptDisplay, reasons []string) func(context.Context, permissions.ScopeEscalation) (permissions.PromptOutcome, error) {
	return func(ctx context.Context, esc permissions.ScopeEscalation) (permissions.PromptOutcome, error) {
		if err := p.gate.acquire(ctx); err != nil {
			return permissions.PromptOutcome{}, err
		}
		defer p.gate.release()
		if p.readErr != nil {
			return permissions.PromptOutcome{}, p.readErr
		}
		readCtx := p.runCtx
		if readCtx == nil {
			readCtx = ctx
		}
		// One notifier for the whole closure: a direct-command grant is still blocked at
		// readDirectScope and the Program confirmation long after the first choice.
		notifier := tui.StartPromptNotifier(ctx, p.after, p.notify)
		defer notifier.Stop()
		if req.Kind == matchKindTool && permissions.IsMCPSubject(req.Subject) {
			return p.promptMCP(ctx, readCtx, req, disp)
		}
		if isWebSearchRequest(req) {
			return p.promptSearch(ctx, readCtx, req, disp)
		}
		p.render(req, disp, esc, reasons)
		host := req.Kind == matchKindHost
		outcome, err := p.readChoice(readCtx, host, (host && req.FreshConfirmation) || disp.ExceptionalAuthority != "")
		if err != nil {
			return permissions.PromptOutcome{}, err
		}
		if err := ctx.Err(); err != nil {
			return permissions.PromptOutcome{}, err
		}
		outcome = applyCapabilitySubject(req, disp, outcome)
		outcome, err = p.readDirectScope(readCtx, req, outcome)
		if err != nil {
			return permissions.PromptOutcome{}, err
		}
		if err := ctx.Err(); err != nil {
			return permissions.PromptOutcome{}, err
		}
		return outcome, nil
	}
}

func (p *terminalPrompter) askNetwork(ctx context.Context, host, port string, covered func() bool, accept func(netproxy.Decision) bool) (netproxy.Decision, error) {
	if err := p.gate.acquire(ctx); err != nil {
		return netproxy.DecisionDeny, err
	}
	defer p.gate.release()
	if err := p.runEnded(); err != nil {
		return netproxy.DecisionDeny, err
	}
	if covered() {
		return netproxy.DecisionOnce, nil
	}
	if p.readErr != nil {
		return netproxy.DecisionDeny, p.readErr
	}
	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if p.runCtx != nil {
		defer context.AfterFunc(p.runCtx, cancel)()
	}
	notifier := tui.StartPromptNotifier(readCtx, p.after, p.notify)
	defer notifier.Stop()
	p.renderNetwork(host, port)
	read, err := p.readLine(readCtx)
	if err == nil && read.err != nil && !errors.Is(read.err, io.EOF) {
		err = read.err
	}
	if err != nil {
		return netproxy.DecisionDeny, err
	}
	var d netproxy.Decision
	switch strings.ToLower(strings.TrimSpace(read.line)) {
	case "1", "allow", "allow-once", "once", "o":
		d = netproxy.DecisionOnce
	case "3", "session", "allow-session", "s":
		d = netproxy.DecisionSession
	case "2", "deny", "d":
		return netproxy.DecisionDeny, nil
	case "4", "project", "allow-project", "p":
		if p.projectUntrusted {
			return netproxy.DecisionDeny, errors.New("bootstrap: the network prompt did not offer allow in this project")
		}
		if err := p.networkLive(ctx); err != nil {
			return netproxy.DecisionDeny, err
		}
		if err := saveNetworkGrant(host, port, p.persistGrant); err != nil {
			return netproxy.DecisionDeny, err
		}
		if err := p.networkLive(ctx); err != nil {
			return netproxy.DecisionDeny, err
		}
		d = netproxy.DecisionSession
	default:
		return netproxy.DecisionDeny, errors.New("bootstrap: the network prompt answer is not one it offered")
	}
	if err := p.runEnded(); err != nil {
		return netproxy.DecisionDeny, err
	}
	accept(d)
	return d, nil
}

func (p *terminalPrompter) askConnect(ctx context.Context, dest string, covered func() bool, accept func(netproxy.Decision) bool) (netproxy.Decision, error) {
	var ended <-chan struct{}
	if p.runCtx != nil {
		ended = p.runCtx.Done()
	}
	if err := p.gate.acquireUntil(ctx, ended); err != nil {
		return netproxy.DecisionDeny, err
	}
	defer p.gate.release()
	if p.runEnded() != nil {
		return netproxy.DecisionDeny, errAppShuttingDown
	}
	if covered() {
		return netproxy.DecisionOnce, nil
	}
	if p.readErr != nil {
		return netproxy.DecisionDeny, p.readErr
	}
	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if p.runCtx != nil {
		defer context.AfterFunc(p.runCtx, cancel)()
	}
	notifier := tui.StartPromptNotifier(readCtx, p.after, p.notify)
	defer notifier.Stop()
	p.renderConnect(dest)
	read, err := p.readLine(readCtx)
	if p.runEnded() != nil {
		return netproxy.DecisionDeny, errAppShuttingDown
	}
	if err == nil && read.err != nil && !errors.Is(read.err, io.EOF) {
		err = read.err
	}
	if err != nil {
		return netproxy.DecisionDeny, err
	}
	var d netproxy.Decision
	switch strings.ToLower(strings.TrimSpace(read.line)) {
	case "1", "allow", "allow-once", "once", "o":
		d = netproxy.DecisionOnce
	case "3", "session", "allow-session", "s":
		d = netproxy.DecisionSession
	case "2", "deny", "d":
		return netproxy.DecisionDeny, nil
	default:
		return netproxy.DecisionDeny, errors.New("bootstrap: the connect prompt answer is not one it offered")
	}
	accept(d)
	return d, nil
}

func (p *terminalPrompter) renderConnect(dest string) {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	_, _ = fmt.Fprintln(p.out)
	_, _ = fmt.Fprintln(p.out, "codemeld: approval required for a connection (nothing pre-authorized it)")
	_, _ = fmt.Fprintf(p.out, "  destination: %s\n", permissions.SingleLineControlEscape(dest))
	_, _ = fmt.Fprintln(p.out, "  the command can send data to this destination")
	_, _ = fmt.Fprintln(p.out, "  [1] allow once          — allow this connection; the next connection here asks again")
	_, _ = fmt.Fprintln(p.out, "  [2] deny                — refuse this connection")
	_, _ = fmt.Fprintln(p.out, "  [3] allow this session  — allow this destination until codemeld exits")
	_, _ = fmt.Fprint(p.out, "codemeld: choose 1-3: ")
}

func (p *terminalPrompter) networkLive(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return p.runEnded()
}

func (p *terminalPrompter) runEnded() error {
	if p.runCtx == nil {
		return nil
	}
	return p.runCtx.Err()
}

func (p *terminalPrompter) renderNetwork(host, port string) {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	_, _ = fmt.Fprintln(p.out)
	_, _ = fmt.Fprintln(p.out, "codemeld: approval required for a network request (nothing pre-authorized it)")
	_, _ = fmt.Fprintf(p.out, "  host: %s\n", permissions.PromptHostFact(host))
	_, _ = fmt.Fprintf(p.out, "  port: %s\n", fact(port))
	_, _ = fmt.Fprintln(p.out, "  the command can send data to this host")
	_, _ = fmt.Fprintln(p.out, "  [1] allow once          — allow this request; the next request to this host asks again")
	_, _ = fmt.Fprintln(p.out, "  [2] deny                — refuse this request")
	_, _ = fmt.Fprintln(p.out, "  [3] allow this session  — allow this host and port until codemeld exits")
	if p.projectUntrusted {
		_, _ = fmt.Fprint(p.out, "codemeld: choose 1-3: ")
		return
	}
	_, _ = fmt.Fprintln(p.out, "  [4] allow in this project — save this host and port in this project's .codemeld/settings.local.yaml")
	_, _ = fmt.Fprint(p.out, "codemeld: choose 1-4: ")
}

func (p *terminalPrompter) readLine(ctx context.Context) (lineRead, error) {
	if err := ctx.Err(); err != nil {
		return lineRead{}, err
	}
	result := make(chan lineRead, 1)
	go func() {
		line, err := p.in.ReadString('\n')
		result <- lineRead{line: line, err: err, sourceErr: p.source.err}
	}()
	select {
	case r := <-result:
		if err := ctx.Err(); err != nil {
			return lineRead{}, err
		}
		return r, nil
	case <-ctx.Done():
		p.readErr = ctx.Err()
		return lineRead{}, p.readErr
	}
}

func applyCapabilitySubject(req permissions.MatchRequest, disp dispatch.PromptDisplay, outcome permissions.PromptOutcome) permissions.PromptOutcome {
	// A host display can carry a capability value, and a host grant must keep its own subject.
	if disp.GrantStoredSubject == "" || req.Kind != matchKindTool {
		return outcome
	}
	if outcome.Choice != permissions.PromptAllowSession && outcome.Choice != permissions.PromptAllowFolder {
		return outcome
	}
	outcome.StoredSubject = disp.GrantStoredSubject
	return outcome
}

func capabilityCoverageLine(req permissions.MatchRequest, disp dispatch.PromptDisplay) string {
	if req.Kind != matchKindTool {
		return ""
	}
	return tui.CapabilityCoverageSentence(disp.GrantStoredSubject)
}

const hostDirectHTTPDisclosure = "This is a plain http:// request. https:// is tried first and plain http:// is used only if that attempt fails."

const hostFreshConfirmationNotice = "⚠ Non-default scheme or port: this needs a one-time confirmation. Any approval you already gave this host does not apply here, and no approval is stored."

const scopeProgramWarning = "⚠ Program scope authorizes ANY invocation of this program with ANY arguments within the chosen path scope."

const scopeDestructiveProgramWarning = "WARNING - Edit capable program: this grant authorizes EVERY subcommand, including ones that permanently delete data or rewrite history."

// promptSummaryRows routes through the same permissions owner the interactive prompt uses, so
// both surfaces report identical shape counts for a request.
func promptSummaryRows(req permissions.MatchRequest, disp dispatch.PromptDisplay) []string {
	return promptSummaryFor(req, PromptDisplay{
		Action:          disp.Action,
		Subject:         disp.Subject,
		Body:            disp.Body,
		RequestedTarget: disp.RequestedTarget,
		HostRequest:     disp.HostRequest,
	}, nil).DisplayRows()
}

// visible neutralizes terminal control bytes in untrusted request text so a prompted request
// cannot conceal or reposition the summary and decision choices printed after it. The escape is
// lossless, so the complete request stays inspectable.
func visible(value string) string { return permissions.VisibleControlEscape(value) }

// fact renders one variable authorization fact under the same bounded contract as the
// interactive prompt: control bytes escaped whole and 120 code points at most, so no fact can
// add physical rows ahead of the choices. visible stays for the complete request payload only.
func fact(value string) string { return permissions.BoundPromptFact(value) }

func (p *terminalPrompter) renderSummary(rows []string) {
	for _, row := range rows {
		_, _ = fmt.Fprintf(p.out, "  %s\n", row)
	}
}

func (p *terminalPrompter) render(req permissions.MatchRequest, disp dispatch.PromptDisplay, esc permissions.ScopeEscalation, reasons []string) {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	_, _ = fmt.Fprintln(p.out)
	_, _ = fmt.Fprintln(p.out, "codemeld: approval required for a tool call (nothing pre-authorized it)")
	if req.Kind == matchKindHost {
		p.renderHost(req, disp)
		return
	}
	if disp.Action != "" {
		_, _ = fmt.Fprintf(p.out, "  %s: %s\n", tui.PromptAction(disp.Action, disp.ExceptionalAuthority), visible(disp.Subject))
	} else if disp.Subject != "" {
		_, _ = fmt.Fprintf(p.out, "  %s\n", visible(disp.Subject))
	}
	if disp.Body != "" {
		_, _ = fmt.Fprintln(p.out, visible(disp.Body))
	}
	if req.PathScope != "" {
		_, _ = fmt.Fprintf(p.out, "  path: %s\n", fact(req.PathScope))
	}
	p.renderProjectRoot(req)
	if disp.ExceptionalAuthority != "" {
		_, _ = fmt.Fprintf(p.out, "  %s\n", tui.ExceptionalNotice(disp.ExceptionalAuthority))
	} else if req.Kind == matchKindDirect || req.Kind == matchKindLiteral {
		_, _ = fmt.Fprintf(p.out, "  %s\n", tui.ShellBlockedPathsNotice)
	}
	if esc.Note != "" {
		_, _ = fmt.Fprintf(p.out, "  %s\n", fact(esc.Note))
	}
	if esc.NarrowerScope != "" {
		_, _ = fmt.Fprintf(p.out, "  ⚠ broader than a folder you already allowed: this asks for the PARENT of %s\n", fact(esc.NarrowerScope))
	}
	if rows := tui.OutsideReasonRows(reasons); rows != nil {
		p.renderSummary(rows)
	} else {
		p.renderSummary(promptSummaryRows(req, disp))
	}
	if line := capabilityCoverageLine(req, disp); line != "" {
		_, _ = fmt.Fprintf(p.out, "  %s\n", line)
	}
	if disp.ExceptionalAuthority == outsideSandboxAuthority {
		_, _ = fmt.Fprintln(p.out, "  [1] allow this once     — run the command again, once, outside the sandbox; nothing is saved")
	} else if disp.ExceptionalAuthority != "" {
		_, _ = fmt.Fprintln(p.out, "  [1] allow this once     — run this call only; nothing is remembered and a repeat asks again")
	}
	if disp.ExceptionalAuthority != "" {
		_, _ = fmt.Fprintln(p.out, "  [2] deny                — refuse this call")
		_, _ = fmt.Fprint(p.out, "codemeld: choose 1-2: ")
		return
	}
	if permissions.IsCacheableOutcome(req) && !esc.AllowOnceNotKept {
		_, _ = fmt.Fprintln(p.out, "  [1] allow in this folder for this run — run this call; the same tool, or the same command, in this folder is not asked again this run")
	} else {
		_, _ = fmt.Fprintln(p.out, "  [1] allow this once     — run this call only; nothing is remembered and a repeat asks again")
	}
	_, _ = fmt.Fprintln(p.out, "  [2] deny                — refuse this call")
	_, _ = fmt.Fprintln(p.out, "  [3] allow this session  — allow this and matching calls for the rest of the run")
	if p.projectUntrusted {
		_, _ = fmt.Fprint(p.out, "codemeld: choose 1-3 (a machine-wide/global grant is not offered here): ")
		return
	}
	_, _ = fmt.Fprintf(p.out, "  [4] allow in this project — remember this permanently in %s\n", fact(p.folderTarget()))
	if coverage := folderCoverage(req.PathScope); coverage != "" {
		_, _ = fmt.Fprintf(p.out, "      applies when run from: %s\n", coverage)
	}
	p.renderCrossModeNotice(req)
	_, _ = fmt.Fprint(p.out, "codemeld: choose 1-4 (a machine-wide/global grant is not offered here): ")
}

func (p *terminalPrompter) folderTarget() string {
	if p.disclosure.folderSettingsPath != "" {
		return p.disclosure.folderSettingsPath
	}
	return "this project's .codemeld/settings.yaml"
}

func folderCoverage(pathScope string) string {
	if pathScope == "" {
		return ""
	}
	return fact(pathScope) + " and its descendants"
}

func (p *terminalPrompter) renderProjectRoot(req permissions.MatchRequest) {
	root := p.disclosure.projectRoot
	if root == "" {
		return
	}
	if root == req.PathScope {
		_, _ = fmt.Fprintf(p.out, "  project root: %s (same as run folder)\n", fact(root))
		return
	}
	_, _ = fmt.Fprintf(p.out, "  project root: %s\n", fact(root))
	_, _ = fmt.Fprintln(p.out, "  ⚠ run folder differs from project root")
}

func (p *terminalPrompter) renderCrossModeNotice(req permissions.MatchRequest) {
	d := p.disclosure
	notice, show := tui.CrossModeMarkerNotice(d.launchDir, d.projectRoot, req.PathScope, d.boundary, d.wouldCreateSettingsFile,
		tui.OmitFolderOption(req.PathScope, d.projectRoot, false, p.projectUntrusted))
	if !show {
		return
	}
	_, _ = fmt.Fprintf(p.out, "  %s\n", notice)
}

func (p *terminalPrompter) renderHost(req permissions.MatchRequest, disp dispatch.PromptDisplay) {
	_, _ = fmt.Fprintf(p.out, "  tool: %s\n", fact(req.Subject))
	if disp.HostRequest != "" {
		_, _ = fmt.Fprintf(p.out, "  request: %s\n", visible(disp.HostRequest))
	}
	_, _ = fmt.Fprintf(p.out, "  host: %s\n", permissions.PromptHostFact(req.Host))
	if disp.DirectHTTPFallback {
		_, _ = fmt.Fprintf(p.out, "  %s\n", hostDirectHTTPDisclosure)
	}
	p.renderSummary(promptSummaryRows(req, disp))
	if req.FreshConfirmation {
		_, _ = fmt.Fprintf(p.out, "  %s\n", hostFreshConfirmationNotice)
		_, _ = fmt.Fprintln(p.out, "  [1] allow this once     — run this call only; nothing is remembered and a repeat asks again")
		_, _ = fmt.Fprintln(p.out, "  [2] deny                — refuse this call")
		_, _ = fmt.Fprint(p.out, "codemeld: choose 1-2: ")
		return
	}
	_, _ = fmt.Fprintln(p.out, "  [1] allow this host for this run — run this call; this tool is not asked again for this host this run")
	_, _ = fmt.Fprintln(p.out, "  [2] deny                — refuse this call")
	_, _ = fmt.Fprintln(p.out, "  [3] allow for this session — applies to this exact host until codemeld exits")
	if p.projectUntrusted {
		_, _ = fmt.Fprint(p.out, "codemeld: choose 1-3: ")
		return
	}
	_, _ = fmt.Fprintln(p.out, "  [4] allow in this project — saved in this project so it survives restart; applies to this exact host only")
	_, _ = fmt.Fprint(p.out, "codemeld: choose 1-4: ")
}

func (p *terminalPrompter) promptSearch(ctx, readCtx context.Context, req permissions.MatchRequest, disp dispatch.PromptDisplay) (permissions.PromptOutcome, error) {
	if req.Kind != matchKindHost || req.Host != exaSearchHost || req.FreshConfirmation || p.projectUntrusted {
		return denyOutcome(), nil
	}
	if err := p.renderSearch(req, disp); err != nil {
		return permissions.PromptOutcome{}, fmt.Errorf("bootstrap: the web_search approval prompt could not be shown: %w", err)
	}
	read, err := p.readLine(readCtx)
	if err != nil {
		return permissions.PromptOutcome{}, err
	}
	if err := ctx.Err(); err != nil {
		return permissions.PromptOutcome{}, err
	}
	if read.err == nil && read.sourceErr == nil && (read.line == tui.SearchAllowLabel+"\n" || read.line == tui.SearchAllowLabel+"\r\n") {
		return permissions.PromptOutcome{Choice: permissions.PromptAllowGlobal}, nil
	}
	return denyOutcome(), nil
}

func (p *terminalPrompter) renderSearch(req permissions.MatchRequest, disp dispatch.PromptDisplay) error {
	var b strings.Builder
	b.WriteString("\ncodemeld: approval required for a tool call (nothing pre-authorized it)\n")
	fmt.Fprintf(&b, "  tool: %s\n", fact(req.Subject))
	if disp.HostRequest != "" {
		fmt.Fprintf(&b, "  request: %s\n", visible(disp.HostRequest))
	}
	fmt.Fprintf(&b, "  host: %s\n", permissions.PromptHostFact(req.Host))
	for _, row := range promptSummaryRows(req, disp) {
		fmt.Fprintf(&b, "  %s\n", row)
	}
	fmt.Fprintf(&b, "  %s\n", tui.SearchApprovalNotice)
	fmt.Fprintf(&b, "Deny\n%s\n", tui.SearchAllowLabel)
	fmt.Fprintf(&b, "codemeld: type %s or Deny: ", tui.SearchAllowLabel)

	p.outMu.Lock()
	defer p.outMu.Unlock()
	n, err := io.WriteString(p.out, b.String())
	if err == nil && n < b.Len() {
		err = io.ErrShortWrite
	}
	return err
}

func (p *terminalPrompter) readChoice(ctx context.Context, host, fresh bool) (permissions.PromptOutcome, error) {
	read, err := p.readLine(ctx)
	if err != nil {
		return permissions.PromptOutcome{}, err
	}
	return p.choiceOf(read, host, fresh), nil
}

func (p *terminalPrompter) choiceOf(read lineRead, host, fresh bool) permissions.PromptOutcome {
	choice := strings.ToLower(strings.TrimSpace(read.line))
	if read.err != nil && choice == "" {
		return denyOutcome()
	}
	switch choice {
	case "1", "allow", "allow-once", "once", "o":
		return permissions.PromptOutcome{Choice: permissions.PromptAllowOnce}
	case "3", "session", "allow-session", "s":
		if fresh {
			return denyOutcome()
		}
		return permissions.PromptOutcome{Choice: permissions.PromptAllowSession}
	case "4", "project", "allow-project", "p":
		if fresh || p.projectUntrusted {
			return denyOutcome()
		}
		if host {
			return permissions.PromptOutcome{Choice: permissions.PromptAllowProject}
		}
		return permissions.PromptOutcome{Choice: permissions.PromptAllowFolder}
	default:
		return denyOutcome()
	}
}

func (p *terminalPrompter) readDirectScope(ctx context.Context, req permissions.MatchRequest, outcome permissions.PromptOutcome) (permissions.PromptOutcome, error) {
	if req.Kind != matchKindDirect {
		return outcome, nil
	}
	if outcome.Choice != permissions.PromptAllowSession && outcome.Choice != permissions.PromptAllowFolder {
		return outcome, nil
	}
	model, ok := permissions.NewDirectScopeModel(req.SubjectTokens, p.home)
	if !ok {
		return outcome, nil
	}
	choices := headlessScopeChoices(model)

	persisted := outcome.Choice == permissions.PromptAllowFolder
	p.renderScopeChoices(req, model, choices, persisted)
	index, ok, err := p.readIndex(ctx, len(choices))
	if err != nil {
		return permissions.PromptOutcome{}, err
	}
	if !ok {
		return denyOutcome(), nil
	}

	selected := choices[index]
	if selected.RequiresConfirmation() {
		p.renderProgramConfirm(req, model.Program, selected.Subject, persisted)
		confirmed, err := p.readConfirm(ctx)
		if err != nil {
			return permissions.PromptOutcome{}, err
		}
		if !confirmed {
			return denyOutcome(), nil
		}
	}
	outcome.StoredSubject = selected.Subject
	return outcome, nil
}

const scopePrefixNotice = "A choice ending in :* matches any command that starts with the words before :*.\nExample: go test :* matches go test -v, but not go build."

// headlessScopeChoices fixes the path choice at its widest selectable ancestor: this surface
// reads one number and cannot walk the boundary, and the immediate parent of a path that
// changes every run would be a grant good for one run.
func headlessScopeChoices(model permissions.DirectScopeModel) []permissions.DirectScopeChoice {
	row := model.PathRow()
	if row < 0 {
		return model.Choices
	}
	widest, ok := model.PathChoiceAt(len(model.Choices[row].Boundaries) - 1)
	if !ok {
		return model.Choices
	}
	choices := slices.Clone(model.Choices)
	choices[row] = widest
	return choices
}

func scopePathNotice(boundary string) string {
	return "The path choice is fixed at " + permissions.SingleLineControlEscape(boundary) +
		", the widest boundary below / and your home directory; the interactive prompt can walk that boundary with ← and →, this one reads a single number and cannot." +
		" The command's path argument is resolved and checked against that boundary at the moment permission is decided — the boundary is not an execution-time sandbox and does not confine what the program opens afterwards."
}

func (p *terminalPrompter) renderScopeChoices(req permissions.MatchRequest, model permissions.DirectScopeModel, choices []permissions.DirectScopeChoice, persisted bool) {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	_, _ = fmt.Fprintln(p.out)
	_, _ = fmt.Fprintln(p.out, "codemeld: this grant stores a command subject — choose its scope")
	_, _ = fmt.Fprintln(p.out, "  subject kind: direct-command")
	_, _ = fmt.Fprintf(p.out, "  canonical command: %s\n", permissions.SingleLineControlEscape(permissions.ExactSubject(model.Program, model.Args)))
	if req.PathScope != "" {
		_, _ = fmt.Fprintf(p.out, "  run folder: %s\n", fact(req.PathScope))
	}
	p.renderProjectRoot(req)
	if persisted {
		p.renderPersistTarget(req)
	}
	for i, c := range choices {
		_, _ = fmt.Fprintf(p.out, "  [%d] %s%s\n", i+1, permissions.SingleLineControlEscape(p.scopeLabel(model, c)), recommendedMark(i == model.Recommended))
	}
	for line := range strings.SplitSeq(scopePrefixNotice, "\n") {
		_, _ = fmt.Fprintf(p.out, "  %s\n", line)
	}
	if row := model.PathRow(); row >= 0 {
		_, _ = fmt.Fprintf(p.out, "  %s\n", scopePathNotice(choices[row].Boundaries[choices[row].Boundary]))
	}
	_, _ = fmt.Fprintf(p.out, "  %s\n", scopeProgramWarning)
	_, _ = fmt.Fprintf(p.out, "codemeld: choose 1-%d: ", len(choices))
}

// renderPersistTarget assumes renderProjectRoot has already run for this decision; it adds
// only the remaining persisted-folder facts.
func (p *terminalPrompter) renderPersistTarget(req permissions.MatchRequest) {
	_, _ = fmt.Fprintf(p.out, "  saved to: %s\n", fact(p.folderTarget()))
	if coverage := folderCoverage(req.PathScope); coverage != "" {
		_, _ = fmt.Fprintf(p.out, "  applies to: %s\n", coverage)
	}
	p.renderCrossModeNotice(req)
}

func (p *terminalPrompter) scopeLabel(model permissions.DirectScopeModel, c permissions.DirectScopeChoice) string {
	switch c.Kind {
	case permissions.DirectScopePrefix:
		return "prefix: " + c.Subject + " — fixed: " + permissions.ExactSubject(model.Program, c.Pinned) + "; any later arguments may vary"
	case permissions.DirectScopeProgram:
		return "program (advanced): " + c.Subject + " — ANY invocation of " + model.Program + " (widest)"
	case permissions.DirectScopePath:
		label := "path: " + c.Readable + " — " + permissions.ExactSubject(model.Program, c.Pinned) +
			" against any path resolving under " + c.Boundaries[c.Boundary] + ", checked when permission is decided"
		if c.TailWildcard {
			label += "; any later arguments may vary"
		}
		return label
	default:
		return "exact: " + c.Subject + " — only this exact command"
	}
}

func recommendedMark(recommended bool) string {
	if recommended {
		return " [recommended]"
	}
	return ""
}

// renderProgramConfirm is a distinct acknowledgement against the visible warning: one further
// choice, never a retype of the program name.
func (p *terminalPrompter) renderProgramConfirm(req permissions.MatchRequest, program, subject string, persisted bool) {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	_, _ = fmt.Fprintln(p.out)
	if permissions.IsDestructiveProgram(program) {
		_, _ = fmt.Fprintf(p.out, "  %s\n", scopeDestructiveProgramWarning)
	}
	_, _ = fmt.Fprintf(p.out, "  %s\n", scopeProgramWarning)
	_, _ = fmt.Fprintf(p.out, "  effective grant: %s (direct command)\n", permissions.SingleLineControlEscape(subject))
	if persisted {
		_, _ = fmt.Fprintln(p.out, "  lifetime: permanent")
		p.renderPersistTarget(req)
	} else {
		_, _ = fmt.Fprintln(p.out, "  lifetime: this session only, until codemeld exits")
		if coverage := folderCoverage(req.PathScope); coverage != "" {
			_, _ = fmt.Fprintf(p.out, "  applies to: %s\n", coverage)
		}
	}
	_, _ = fmt.Fprintln(p.out, "  [1] confirm program-wide grant")
	_, _ = fmt.Fprintln(p.out, "  [2] cancel — create no grant")
	_, _ = fmt.Fprint(p.out, "codemeld: choose 1-2: ")
}

// readIndex fails closed: anything that is not a number in 1..count, including a blank line
// and EOF, reports false rather than falling back to a scope the user did not pick.
func (p *terminalPrompter) readIndex(ctx context.Context, count int) (int, bool, error) {
	read, err := p.readLine(ctx)
	if err != nil {
		return 0, false, err
	}
	answer := strings.TrimSpace(read.line)
	if read.err != nil && answer == "" {
		return 0, false, nil
	}
	n, convErr := strconv.Atoi(answer)
	if convErr != nil || n < 1 || n > count {
		return 0, false, nil
	}
	return n - 1, true, nil
}

func (p *terminalPrompter) readConfirm(ctx context.Context) (bool, error) {
	index, ok, err := p.readIndex(ctx, 2)
	return ok && index == 0, err
}

// denyOutcome is the deny result the terminal prompt returns for an explicit deny, EOF, or
// malformed input: a PromptDeny carrying the default-reason user deny envelope so the orchestrator
// delivers a well-formed tool error to the agent.
func denyOutcome() permissions.PromptOutcome {
	return permissions.PromptOutcome{Choice: permissions.PromptDeny, DenyEnvelope: permissions.BuildDenyEnvelope("")}
}
