package mcphost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/mcpapproval"
)

var (
	stopTermAfter = 2 * time.Second
	stopKillAfter = 5 * time.Second
	exitSettle    = 500 * time.Millisecond
)

const stderrTailBytes = 2048

var inheritedEnv = []string{"PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR"}

type localProc struct {
	cmd       *exec.Cmd
	stdin     *os.File
	stdout    *os.File
	out       *boundedReader
	exited    chan struct{}
	broken    chan struct{}
	ended     chan struct{}
	signaled  atomic.Bool
	stalled   atomic.Bool
	stopOnce  sync.Once
	breakOnce sync.Once

	unsentMu sync.Mutex
	unsent   map[string]struct{}

	tailMu sync.Mutex
	tail   []byte
}

func childEnv(declared map[string]string) []string {
	var env []string
	for _, k := range inheritedEnv {
		if _, ok := declared[k]; ok {
			continue
		}
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(declared)) {
		env = append(env, k+"="+declared[k])
	}
	return env
}

func startLocal(s config.MCPServer, root string, limit int64) (*localProc, error) {
	path, err := mcpapproval.ResolveCommand(s.Command, s.Env)
	if err != nil {
		return nil, err
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		closeAll(inR, inW)
		return nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		closeAll(inR, inW, outR, outW)
		return nil, err
	}
	cmd := &exec.Cmd{
		Path: path, Args: append([]string{s.Command}, s.Args...), Dir: root, Env: childEnv(s.Env),
		Stdin: inR, Stdout: outW, Stderr: errW, SysProcAttr: &syscall.SysProcAttr{Setpgid: true},
	}
	err = cmd.Start()
	closeAll(inR, outW, errW)
	if err != nil {
		closeAll(inW, outR, errR)
		return nil, err
	}
	p := &localProc{cmd: cmd, stdin: inW, stdout: outR, exited: make(chan struct{}), broken: make(chan struct{}), ended: make(chan struct{}),
		unsent: map[string]struct{}{}, out: &boundedReader{r: outR, limit: limit, name: s.Name, done: make(chan struct{})}}
	go func() {
		_ = cmd.Wait()
		close(p.exited)
	}()
	go p.drainStderr(errR)
	return p, nil
}

func closeAll(files ...*os.File) {
	for _, f := range files {
		_ = f.Close()
	}
}

func connectLocal(ctx context.Context, s config.MCPServer, root string, limit int64) (*Conn, *localProc, error) {
	p, err := startLocal(s, root, limit)
	if err != nil {
		return nil, nil, err
	}
	excluded := 0
	c := client.NewClient(guardedIO{transport.NewIO(p.out, inputWriter{p}, nil), p}, client.WithManualInputRoundTrips(),
		client.WithInvalidToolHandler(func(context.Context, mcp.Tool, error) { excluded++ }))
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	// mcp-go checks the context only around a stdin write, so a program that stops reading would block the handshake forever.
	stopOnCancel := context.AfterFunc(hctx, p.stop)
	tools, err := handshake(hctx, c, true)
	if err == nil && !stopOnCancel() {
		err = hctx.Err()
	}
	if err != nil {
		_ = c.Close()
		return nil, p, p.failure(hctx, err)
	}
	conn := &Conn{client: c, version: c.ProtocolVersion(), Tools: tools, Excluded: excluded, state: StateConnected, proc: p}
	go p.watch(conn)
	return conn, p, nil
}

func (p *localProc) failure(ctx context.Context, err error) error {
	p.stop()
	var mismatch versionError
	var unsupported mcp.UnsupportedProtocolVersionError
	switch {
	case p.out.cause() != "":
		return errors.New(p.out.cause())
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.As(err, &mismatch), errors.As(err, &unsupported):
	case !p.signaled.Load():
		return p.exitError()
	}
	return failureReason(ctx, err, 0, false, false)
}

func (p *localProc) exitError() error {
	return errors.New("program exited: " + p.cmd.ProcessState.String())
}

// A crash ends stdout just before its exit is reaped, and an over-limit message still unread at exit outranks the exit.
func (p *localProc) watch(c *Conn) {
	lost := "program closed its output"
	select {
	case <-p.exited:
		lost = ""
	case <-p.out.done:
	case <-p.broken:
		lost = "program closed its input"
		if p.stalled.Load() {
			lost = "program stopped reading its input"
		}
	}
	close(p.ended)
	settle := time.After(exitSettle)
	if lost == "" {
		select {
		case <-p.out.done:
		case <-settle:
		}
	} else if !p.stalled.Load() {
		select {
		case <-p.exited:
			lost = ""
		case <-settle:
		}
	}
	reason := p.out.cause()
	switch {
	case reason != "":
	case lost == "":
		reason = p.exitError().Error()
	default:
		reason = lost
	}
	c.fail(reason)
	p.stop()
}

func (c *Conn) fail(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed && c.state == StateConnected {
		c.setStateLocked(StateFailed, reason)
	}
}

type inputWriter struct{ p *localProc }

func (w inputWriter) Write(b []byte) (int, error) {
	select {
	case <-w.p.ended:
		return 0, os.ErrClosed
	default:
	}
	n, err := w.p.stdin.Write(b)
	if err != nil {
		w.p.breakOnce.Do(func() { close(w.p.broken) })
		return n, err
	}
	w.p.markSent(b)
	return n, nil
}

// mcp-go checks a request's context only around its stdin write, so a context that ends before that write returns must close stdin.
type guardedIO struct {
	*transport.Stdio
	p *localProc
}

func (g guardedIO) SendRequest(ctx context.Context, req transport.JSONRPCRequest) (*transport.JSONRPCResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id, err := json.Marshal(req.ID)
	if err != nil {
		return nil, err
	}
	defer g.p.stallUnlessSent(ctx, string(id))()
	return g.Stdio.SendRequest(ctx, req)
}

func (g guardedIO) SendNotification(ctx context.Context, n mcp.JSONRPCNotification) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	defer context.AfterFunc(ctx, g.p.stall)()
	return g.Stdio.SendNotification(ctx, n)
}

func (p *localProc) stallUnlessSent(ctx context.Context, id string) func() {
	p.unsentMu.Lock()
	p.unsent[id] = struct{}{}
	p.unsentMu.Unlock()
	stop := context.AfterFunc(ctx, func() {
		p.unsentMu.Lock()
		_, pending := p.unsent[id]
		p.unsentMu.Unlock()
		if pending {
			p.stall()
		}
	})
	return func() {
		stop()
		p.unsentMu.Lock()
		delete(p.unsent, id)
		p.unsentMu.Unlock()
	}
}

func (p *localProc) markSent(frame []byte) {
	p.unsentMu.Lock()
	defer p.unsentMu.Unlock()
	if len(p.unsent) == 0 {
		return
	}
	var f struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if json.Unmarshal(frame, &f) == nil && f.Method != "" {
		delete(p.unsent, string(f.ID))
	}
}

func (p *localProc) stall() {
	p.stalled.Store(true)
	p.breakOnce.Do(func() { close(p.broken) })
	_ = p.stdin.Close()
}

func (w inputWriter) Close() error { return w.p.stdin.Close() }

func (p *localProc) stop() {
	p.stopOnce.Do(func() {
		_ = p.stdin.Close()
		start, pgid := time.Now(), p.cmd.Process.Pid
		if !groupGone(pgid, start.Add(stopTermAfter)) {
			p.signaled.Store(true)
			_ = syscall.Kill(-pgid, syscall.SIGTERM)
			if !groupGone(pgid, start.Add(stopKillAfter)) {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}
		}
		<-p.exited
		_ = p.stdout.Close()
	})
}

func groupGone(pgid int, deadline time.Time) bool {
	for {
		if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (p *localProc) drainStderr(r *os.File) {
	defer func() { _ = r.Close() }()
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		p.tailMu.Lock()
		p.tail = append(p.tail, buf[:n]...)
		if len(p.tail) > stderrTailBytes {
			p.tail = slices.Clone(p.tail[len(p.tail)-stderrTailBytes:])
		}
		p.tailMu.Unlock()
		if err != nil {
			return
		}
	}
}

func (p *localProc) stderrTail() string {
	p.tailMu.Lock()
	defer p.tailMu.Unlock()
	return string(p.tail)
}

// mcp-go logs any stdout read error other than io.EOF to slog.Default(), which writes over the TUI.
type boundedReader struct {
	r      io.Reader
	limit  int64
	name   string
	buf    []byte
	line   []byte
	ready  []byte
	eof    bool
	reason string
	done   chan struct{}
}

func (b *boundedReader) Read(p []byte) (int, error) {
	for len(b.ready) == 0 {
		if b.eof {
			return 0, io.EOF
		}
		b.fill()
	}
	n := copy(p, b.ready)
	b.ready = b.ready[n:]
	return n, nil
}

func (b *boundedReader) fill() {
	if b.buf == nil {
		b.buf = make([]byte, 32<<10)
	}
	n, err := b.r.Read(b.buf)
	data := b.buf[:n]
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		content := len(data)
		if i >= 0 {
			content = i
		}
		if int64(len(b.line)+content) > b.limit {
			b.line, b.eof = nil, true
			b.reason = fmt.Sprintf("message from %s over %d bytes", b.name, b.limit)
			close(b.done)
			return
		}
		if i < 0 {
			b.line = append(b.line, data...)
			break
		}
		b.ready = append(append(b.ready, b.line...), data[:i+1]...)
		b.line, data = b.line[:0], data[i+1:]
	}
	if err != nil {
		b.ready, b.line, b.eof = append(b.ready, b.line...), nil, true
		close(b.done)
	}
}

func (b *boundedReader) cause() string {
	select {
	case <-b.done:
		return b.reason
	default:
		return ""
	}
}
