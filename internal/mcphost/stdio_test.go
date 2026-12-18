package mcphost

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/tools"
)

const (
	lpModeEnv = "CODEMELD_MCPHOST_TEST_PROGRAM"
	lpLogEnv  = "CODEMELD_MCPHOST_TEST_LOG"
	lpHoldEnv = "CODEMELD_MCPHOST_TEST_HOLD"
	lpRunsEnv = "CODEMELD_MCPHOST_TEST_RUNS"
	lpSecret  = "lp-secret-0123456789"
)

var lpInput *os.File

func TestMain(m *testing.M) {
	if mode := os.Getenv(lpModeEnv); mode != "" {
		lpProgram(mode)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func lpLog(line string) {
	path := os.Getenv(lpLogEnv)
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line + "\n")
	_ = f.Close()
}

func lpProgram(mode string) {
	lpLog("start " + strconv.Itoa(os.Getpid()))
	switch mode {
	case "serve":
		_ = server.ServeStdio(lpServer())
	case "slow-start":
		time.Sleep(500 * time.Millisecond)
		_ = server.ServeStdio(lpServer())
	case "elicit":
		_ = server.ServeStdio(lpServer(server.WithLegacyServerInitiatedRequests())) //nolint:staticcheck // the fixture must send a 2025-11-25 server-initiated request
	case "linger":
		signal.Ignore(syscall.SIGTERM)
		fd, _ := syscall.Dup(0)
		_ = syscall.SetNonblock(fd, true)
		_ = syscall.Close(0)
		lpInput = os.NewFile(uintptr(fd), "stdin")
		_ = server.NewStdioServer(lpServer()).Listen(context.Background(), lpInput, os.Stdout)
		time.Sleep(time.Hour)
	case "exit-after-list":
		hooks := &server.Hooks{}
		hooks.AddAfterListTools(func(context.Context, any, *mcp.ListToolsRequest, *mcp.ListToolsResult) {
			go func() {
				time.Sleep(100 * time.Millisecond)
				os.Exit(0)
			}()
		})
		_ = server.ServeStdio(lpServer(server.WithHooks(hooks)))
	case "stuck-cursor", "stuck-after-list":
		lpStuckCursor(mode == "stuck-cursor")
	case "runs":
		lpRuns()
	case "ignore-term":
		signal.Ignore(syscall.SIGTERM)
		_, _ = os.Stdout.WriteString("ready\n")
		time.Sleep(time.Hour)
	case "keep-child", "exit-on-eof":
		exe, _ := os.Executable()
		child := exec.Command(exe)
		child.Env = append(os.Environ(), lpModeEnv+"=ignore-term")
		out, _ := child.StdoutPipe()
		if child.Start() != nil {
			return
		}
		_, _ = bufio.NewReader(out).ReadString('\n')
		lpLog("child " + strconv.Itoa(child.Process.Pid))
		if mode == "keep-child" {
			sig := make(chan os.Signal, 1)
			signal.Notify(sig, syscall.SIGTERM)
			go func() {
				<-sig
				lpLog("term")
			}()
		}
		_ = server.NewStdioServer(lpServer()).Listen(context.Background(), os.Stdin, os.Stdout)
		lpLog("eof")
		if mode == "keep-child" {
			time.Sleep(time.Hour)
		}
	}
}

func lpStuckCursor(cursor bool) {
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"params"`
		}
		_ = json.Unmarshal(line, &req)
		if len(req.ID) == 0 {
			continue
		}
		reply := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			reply["result"] = map[string]any{"protocolVersion": req.Params.ProtocolVersion, "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{"name": "lp", "version": "1.0"}}
		case "tools/list":
			reply["result"] = map[string]any{"tools": []any{}, "nextCursor": strings.Repeat("c", 100_000)}
			if !cursor {
				reply["result"] = map[string]any{"tools": []any{map[string]any{"name": "probe", "inputSchema": map[string]any{"type": "object"}}}}
			}
		default:
			reply["error"] = map[string]any{"code": -32601, "message": "method not found"}
		}
		raw, _ := json.Marshal(reply)
		_, _ = os.Stdout.Write(append(raw, '\n'))
		if req.Method == "tools/list" {
			lpLog("stuck")
			time.Sleep(time.Hour)
		}
	}
}

const lpLateStart = 2500 * time.Millisecond

func lpRuns() {
	data, _ := os.ReadFile(os.Getenv(lpLogEnv))
	n := strings.Count(string(data), "start ")
	runs := strings.Split(os.Getenv(lpRunsEnv), ",")
	run := runs[min(n, len(runs))-1]
	switch run {
	case "exit":
		os.Exit(n)
	case "late":
		time.Sleep(lpLateStart)
	}
	modern := run == "late" || run == "modern"
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			os.Exit(n)
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"params"`
		}
		_ = json.Unmarshal(line, &req)
		if run == "silent" || len(req.ID) == 0 || req.Method == "server/discover" && run == "ignore" {
			continue
		}
		reply := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch {
		case req.Method == "server/discover" && modern:
			reply["result"] = map[string]any{"supportedVersions": []string{"2026-07-28"}, "capabilities": map[string]any{"tools": map[string]any{}}}
		case req.Method == "initialize" && !modern:
			reply["result"] = map[string]any{"protocolVersion": req.Params.ProtocolVersion, "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{"name": "lp", "version": "1.0"}}
		case req.Method == "tools/list":
			reply["result"] = map[string]any{"tools": []any{map[string]any{"name": "probe", "inputSchema": map[string]any{"type": "object"}}}}
		default:
			reply["error"] = map[string]any{"code": -32601, "message": "method not found"}
		}
		raw, _ := json.Marshal(reply)
		_, _ = os.Stdout.Write(append(raw, '\n'))
	}
}

type lpReport struct {
	Cwd  string
	Pid  int
	Pgid int
	Env  []string
}

func lpServer(opts ...server.ServerOption) *server.MCPServer {
	s := server.NewMCPServer("lp", "1.0", opts...)
	s.AddTool(mcp.NewTool("probe", mcp.WithString("action"), mcp.WithNumber("n")),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			lpLog("call")
			if c, ok := strings.CutPrefix(req.GetString("action", ""), "raw:"); ok {
				return requestRawElicitation(ctx, rawElicitCases[c]), nil
			}
			switch req.GetString("action", "") {
			case "hold":
				go requestRawElicitation(ctx, elicitNameForm())
				for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
					if _, err := os.Stat(os.Getenv(lpHoldEnv)); err == nil {
						break
					}
				}
				return mcp.NewToolResultText("done"), nil
			case "hang":
				<-ctx.Done()
				return nil, ctx.Err()
			case "flood":
				_, _ = os.Stdout.Write(bytes.Repeat([]byte("x"), req.GetInt("n", 0)))
				<-ctx.Done()
				return nil, ctx.Err()
			case "pid":
				return mcp.NewToolResultText(strconv.Itoa(os.Getpid())), nil
			case "caps":
				var caps mcp.ClientCapabilities
				if info := server.RequestProtocolInfoFromContext(ctx); info != nil && info.ClientCapabilities != nil {
					caps = *info.ClientCapabilities
				} else if cs, ok := server.ClientSessionFromContext(ctx).(server.SessionWithClientInfo); ok {
					caps = cs.GetClientCapabilities()
				}
				raw, _ := json.Marshal(caps)
				return mcp.NewToolResultText(string(raw)), nil
			case "elicit":
				res, err := s.RequestElicitation(ctx, mcp.ElicitationRequest{Params: elicitNameForm()})
				if err != nil {
					return mcp.NewToolResultError("elicitation failed: " + err.Error()), nil
				}
				raw, _ := json.Marshal(res.ElicitationResponse)
				return mcp.NewToolResultText(string(raw)), nil
			case "secret":
				return mcp.NewToolResultText("key=" + lpSecret), nil
			case "flood-exit":
				_, _ = os.Stdout.Write(bytes.Repeat([]byte("x"), req.GetInt("n", 0)))
				os.Exit(0)
			case "close-out", "close-in":
				f := os.Stdout
				if req.GetString("action", "") == "close-in" {
					f = lpInput
				}
				go func() {
					time.Sleep(100 * time.Millisecond)
					_ = f.Close()
					lpLog("closed")
				}()
				return mcp.NewToolResultText("closing"), nil
			case "crash":
				_, _ = os.Stderr.WriteString(strings.Repeat("e", 3000) + "\nkey=" + lpSecret + "\nlast stderr line\n")
				os.Exit(3)
			}
			cwd, _ := os.Getwd()
			raw, _ := json.Marshal(lpReport{Cwd: cwd, Pid: os.Getpid(), Pgid: syscall.Getpgrp(), Env: os.Environ()})
			return mcp.NewToolResultText(string(raw)), nil
		})
	return s
}

func lpExe(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func lpManager(t *testing.T, root string, extra map[string]any, s config.MCPServer) (*Manager, *tools.Registry) {
	t.Helper()
	store := mgrStorePath(t)
	mgrRecord(t, store, mcpapproval.Entry{ProjectRoot: root, ID: s.Name, Decision: "approved", Modes: []string{"build"},
		Command: s.Command, Args: s.Args, Env: s.Env})
	reg := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, Cache: mgrCache(t, root, extra, s), ApprovalStore: store, Registry: reg})
	m.Start(context.Background())
	t.Cleanup(m.Close)
	return m, reg
}

func lpStart(t *testing.T, global string, s config.MCPServer, store *sessions.Store) (*Manager, *tools.Registry) {
	t.Helper()
	root, approvals := t.TempDir(), mgrStorePath(t)
	mgrRecord(t, approvals, mcpapproval.Entry{ProjectRoot: root, ID: s.Name, Decision: "approved", Modes: []string{"build"},
		Command: s.Command, Env: s.Env})
	raw, cat, err := config.ValidateGlobalSettingsBytes([]byte(global), filepath.Join(t.TempDir(), "settings.yaml"))
	if cat != config.LoadOK {
		t.Fatalf("global settings: %s %v", cat, err)
	}
	env := map[string]any{}
	for k, v := range s.Env {
		env[k] = v
	}
	composed, err := config.Compose(raw, map[string]any{"mcp_servers": []any{map[string]any{"name": s.Name, "id": s.Name, "command": s.Command, "env": env}}})
	if err != nil {
		t.Fatalf("compose: %v", err)
	}
	cache, err := config.NewCache(composed, root, nil)
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	reg := tools.NewRegistry()
	m := NewManager(ManagerConfig{ProjectRoot: root, Cache: cache, ApprovalStore: approvals, Registry: reg,
		SessionStore: func() *sessions.Store { return store }})
	m.Start(context.Background())
	t.Cleanup(m.Close)
	return m, reg
}

func lpLastEvent(t *testing.T, store *sessions.Store) events.MCPServerState {
	t.Helper()
	got := evOnDisk(t, store)
	if len(got) == 0 {
		t.Fatal("no state events on disk")
	}
	return got[len(got)-1]
}

func lpCall(t *testing.T, reg *tools.Registry, args map[string]any) tools.Result {
	t.Helper()
	tool, ok := reg.Lookup("mcp__lp__probe")
	if !ok {
		t.Fatalf("mcp__lp__probe not registered: %v", mgrToolNames(reg))
	}
	res, err := tool.Invoke(context.Background(), args)
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	return res
}

func lpCallUnavailable(t *testing.T, reg *tools.Registry, args map[string]any) {
	t.Helper()
	tool, ok := reg.Lookup("mcp__lp__probe")
	if !ok {
		t.Fatalf("mcp__lp__probe not registered: %v", mgrToolNames(reg))
	}
	res, err := tool.Invoke(context.Background(), args)
	assertUnavailable(t, res, err, StateFailed, "server lp unavailable: failed")
}

func lpProbe(t *testing.T, reg *tools.Registry) lpReport {
	t.Helper()
	res := lpCall(t, reg, nil)
	var r lpReport
	if err := json.Unmarshal(res.Stdout, &r); err != nil {
		t.Fatalf("probe result %+v: %v", res, err)
	}
	return r
}

func lpAwait(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func lpProcessGone(pid int) bool {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	state := strings.Fields(string(data[bytes.LastIndexByte(data, ')')+1:]))[0]
	return state == "Z" || state == "X"
}

func lpLogLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func lpLogged(lines []string, prefix string) int {
	for _, l := range lines {
		if v, ok := strings.CutPrefix(l, prefix+" "); ok {
			n, _ := strconv.Atoi(v)
			return n
		}
	}
	return 0
}

type lpSyncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lpSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lpSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestLocalServerStartsConnectsAndCalls(t *testing.T) {
	root := t.TempDir()
	exe := lpExe(t)
	m, reg := lpManager(t, root, nil, config.MCPServer{Name: "lp", ID: "lp", Command: exe, Env: map[string]string{lpModeEnv: "serve"}})
	mgrAwaitState(t, m, "lp", StateConnected)

	if got := mgrToolNames(reg); !slices.Equal(got, []string{"mcp__lp__probe"}) {
		t.Fatalf("tools = %v", got)
	}
	tool, _ := reg.Lookup("mcp__lp__probe")
	if remote, target := tool.(interface{ MCPServerTarget() (bool, string) }).MCPServerTarget(); remote || target != exe {
		t.Fatalf("MCPServerTarget = %v, %q; want false, %q", remote, target, exe)
	}
	r := lpProbe(t, reg)
	wantCwd, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	if r.Cwd != wantCwd {
		t.Fatalf("child cwd = %q, want %q", r.Cwd, wantCwd)
	}
	if r.Pgid != r.Pid || r.Pgid == syscall.Getpgrp() {
		t.Fatalf("child pgid %d, pid %d, test pgid %d: want its own group", r.Pgid, r.Pid, syscall.Getpgrp())
	}
}

func TestLocalServerElicitation(t *testing.T) {
	m, reg := lpManager(t, t.TempDir(), nil, config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: "elicit"}})
	mgrAwaitState(t, m, "lp", StateConnected)
	if got := string(lpCall(t, reg, map[string]any{"action": "caps"}).Stdout); got != `{"elicitation":{"form":{},"url":{}}}` {
		t.Fatalf("declared capabilities = %s", got)
	}
	got := lpCall(t, reg, map[string]any{"action": "elicit"})
	want := "codemeld: server lp asked for input (form); declined: prompts are not available in this run\n" + `{"action":"decline"}`
	if got.ExitCode != 0 || string(got.Stdout) != want {
		t.Fatalf("elicit = exit %d, stdout %q, stderr %q; want stdout %q", got.ExitCode, got.Stdout, got.Stderr, want)
	}
}

func TestLocalServerRawElicitation(t *testing.T) {
	m, reg := lpManager(t, t.TempDir(), nil, config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: "serve"}})
	mgrAwaitState(t, m, "lp", StateConnected)
	tool, ok := reg.Lookup("mcp__lp__probe")
	if !ok {
		t.Fatalf("mcp__lp__probe not registered: %v", mgrToolNames(reg))
	}
	for name := range rawElicitCases {
		t.Run(name, func(t *testing.T) {
			assertRawElicitation(t, "lp", name, func(ctx context.Context) (tools.Result, error) {
				return tool.Invoke(ctx, map[string]any{"action": "raw:" + name})
			})
		})
	}
}

func TestLocalServerElicitationOpenWhenCallEnds(t *testing.T) {
	hold := filepath.Join(t.TempDir(), "open")
	m, reg := lpManager(t, t.TempDir(), nil, config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: "serve", lpHoldEnv: hold}})
	mgrAwaitState(t, m, "lp", StateConnected)
	tool, ok := reg.Lookup("mcp__lp__probe")
	if !ok {
		t.Fatalf("mcp__lp__probe not registered: %v", mgrToolNames(reg))
	}
	opened := func() {
		if err := os.WriteFile(hold, nil, 0o600); err != nil {
			t.Error(err)
		}
	}
	assertCancelledWhenCallEnds(t, "lp", opened, func(ctx context.Context) (tools.Result, error) {
		return tool.Invoke(ctx, map[string]any{"action": "hold"})
	})
}

func TestLocalServerEnvironment(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	if err := os.Symlink(lpExe(t), filepath.Join(bin, "mcp-env-probe")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODEMELD_TEST_SECRET", "parent-only")
	t.Setenv("PATH", "/nonexistent-codemeld-path")
	t.Setenv("HOME", "/parent/home")
	t.Setenv("LANG", "C.UTF-8")
	t.Setenv("TMPDIR", "")
	if err := os.Unsetenv("TMPDIR"); err != nil {
		t.Fatal(err)
	}
	declared := map[string]string{lpModeEnv: "serve", "HOME": "/declared/home", "PATH": bin}
	m, reg := lpManager(t, root, nil, config.MCPServer{Name: "lp", ID: "lp", Command: "mcp-env-probe", Env: declared})
	mgrAwaitState(t, m, "lp", StateConnected)

	got := map[string]string{}
	for _, kv := range lpProbe(t, reg).Env {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = v
	}
	want := maps.Clone(declared)
	for _, k := range []string{"USER", "LANG", "LC_ALL"} {
		if v, ok := os.LookupEnv(k); ok {
			want[k] = v
		}
	}
	if _, ok := got["CODEMELD_TEST_SECRET"]; ok {
		t.Fatal("CODEMELD_TEST_SECRET reached the child")
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("child environment =\n%v\nwant\n%v", got, want)
	}
}

func TestLocalServerCommandLookup(t *testing.T) {
	t.Run("not found", func(t *testing.T) {
		root, logPath := t.TempDir(), filepath.Join(t.TempDir(), "log")
		if err := os.Symlink(lpExe(t), filepath.Join(root, "no-such-mcp-program")); err != nil {
			t.Fatal(err)
		}
		env := map[string]string{lpModeEnv: "serve", lpLogEnv: logPath, "PATH": t.TempDir()}
		m, _ := lpManager(t, root, nil, config.MCPServer{Name: "lp", ID: "lp", Command: "no-such-mcp-program", Env: env})
		mgrAwaitState(t, m, "lp", StateFailed)
		if got := mgrStatus(t, m, "lp").Reason; got != "no-such-mcp-program not found in PATH" {
			t.Fatalf("reason = %q", got)
		}
		if _, err := os.Stat(logPath); !os.IsNotExist(err) {
			t.Fatalf("a program started (log err %v)", err)
		}
	})
	t.Run("relative path with a slash is used as written", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(lpExe(t), filepath.Join(root, "bin", "lp")); err != nil {
			t.Fatal(err)
		}
		env := map[string]string{lpModeEnv: "serve", "PATH": t.TempDir()}
		m, _ := lpManager(t, root, nil, config.MCPServer{Name: "lp", ID: "lp", Command: "bin/lp", Env: env})
		mgrAwaitState(t, m, "lp", StateConnected)
	})
}

func TestLocalServerOversizeLineFailsWithoutLogging(t *testing.T) {
	logs := &lpSyncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)

	const maxToolOutput = 300
	limit := 2 * maxToolOutput
	m, reg := lpManager(t, t.TempDir(), map[string]any{"sessions": map[string]any{"max_tool_output_bytes": maxToolOutput}},
		config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: "serve"}})
	mgrAwaitState(t, m, "lp", StateConnected)
	pid, err := strconv.Atoi(string(lpCall(t, reg, map[string]any{"action": "pid"}).Stdout))
	if err != nil {
		t.Fatal(err)
	}

	if res := lpCall(t, reg, map[string]any{"action": "flood", "n": limit + 1}); res.ExitCode != 1 {
		t.Fatalf("flood call = %+v, want a tool error", res)
	}
	mgrAwaitState(t, m, "lp", StateFailed)
	if got, want := mgrStatus(t, m, "lp").Reason, "message over "+strconv.Itoa(limit)+" bytes"; got != want {
		t.Fatalf("reason = %q, want %q", got, want)
	}
	lpAwait(t, "the process group to stop", func() bool { return errors.Is(syscall.Kill(-pid, 0), syscall.ESRCH) })
	m.Close()
	if got := logs.String(); got != "" {
		t.Fatalf("slog.Default received %q", got)
	}
}

func TestLocalServerCrashStaysFailed(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "log")
	m, reg := lpManager(t, t.TempDir(), nil,
		config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: "serve", lpLogEnv: logPath}})
	m.learn(lpSecret)
	mgrAwaitState(t, m, "lp", StateConnected)

	if res := lpCall(t, reg, map[string]any{"action": "crash"}); res.ExitCode != 1 {
		t.Fatalf("crash call = %+v, want a tool error", res)
	}
	mgrAwaitState(t, m, "lp", StateFailed)
	if got := mgrStatus(t, m, "lp").Reason; got != "program exited: exit status 3" {
		t.Fatalf("reason = %q", got)
	}
	lpAwait(t, "the last stderr line", func() bool {
		return strings.HasSuffix(mgrStatus(t, m, "lp").StderrTail, "last stderr line\n")
	})
	tail := mgrStatus(t, m, "lp").StderrTail
	if len(tail) > 2048 || !strings.Contains(tail, "key=[redacted]\n") || strings.Contains(tail, lpSecret) {
		t.Fatalf("StderrTail (%d bytes) = %q", len(tail), tail)
	}
	lpCallUnavailable(t, reg, map[string]any{})
	starts := 0
	for _, l := range lpLogLines(t, logPath) {
		if strings.HasPrefix(l, "start ") {
			starts++
		}
	}
	if starts != 1 {
		t.Fatalf("program started %d times", starts)
	}
}

func TestLocalServerStopKillsItsProcessGroup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("inspects /proc")
	}
	oldTerm, oldKill := stopTermAfter, stopKillAfter
	stopTermAfter, stopKillAfter = 200*time.Millisecond, 500*time.Millisecond
	t.Cleanup(func() { stopTermAfter, stopKillAfter = oldTerm, oldKill })

	pause := func(t *testing.T, m *Manager) {
		if err := m.Pause("lp"); err != nil {
			t.Error(err)
		}
		m.Wait()
	}
	for _, tc := range []struct {
		name, mode string
		stop       func(*testing.T, *Manager)
	}{
		{"pause, program ignores stdin close", "keep-child", pause},
		{"close, program ignores stdin close", "keep-child", func(_ *testing.T, m *Manager) { m.Close() }},
		{"pause, program exits on stdin close", "exit-on-eof", pause},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := filepath.Join(t.TempDir(), "log")
			m, _ := lpManager(t, t.TempDir(), nil,
				config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: tc.mode, lpLogEnv: logPath}})
			mgrAwaitState(t, m, "lp", StateConnected)
			lines := lpLogLines(t, logPath)
			leader, child := lpLogged(lines, "start"), lpLogged(lines, "child")
			t.Cleanup(func() { _ = syscall.Kill(-leader, syscall.SIGKILL) })
			if pgid, err := syscall.Getpgid(child); err != nil || pgid != leader {
				t.Fatalf("descendant %d group = %d (%v), want %d", child, pgid, err, leader)
			}

			stopped := make(chan struct{})
			go func() {
				tc.stop(t, m)
				close(stopped)
			}()
			select {
			case <-stopped:
			case <-time.After(10 * time.Second):
				t.Fatal("stop did not return")
			}
			if _, err := os.Stat("/proc/" + strconv.Itoa(leader)); !os.IsNotExist(err) {
				t.Fatalf("program %d not reaped (%v)", leader, err)
			}
			lpAwait(t, "the descendant to exit", func() bool { return lpProcessGone(child) })
			lines = lpLogLines(t, logPath)
			eof, term := slices.Index(lines, "eof"), slices.Index(lines, "term")
			if eof < 0 || tc.mode == "keep-child" && term < eof {
				t.Fatalf("log %v: stdin must close before SIGTERM", lines)
			}
		})
	}
}

func TestLocalServerLostPipeFailsAndStops(t *testing.T) {
	oldTerm, oldKill := stopTermAfter, stopKillAfter
	stopTermAfter, stopKillAfter = 200*time.Millisecond, 3*time.Second
	t.Cleanup(func() { stopTermAfter, stopKillAfter = oldTerm, oldKill })
	for _, tc := range []struct{ action, reason string }{
		{"close-out", "program closed its output"},
		{"close-in", "program closed its input"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			logPath, store := filepath.Join(t.TempDir(), "log"), evStore(t)
			m, reg := lpStart(t, "", config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t),
				Env: map[string]string{lpModeEnv: "linger", lpLogEnv: logPath}}, store)
			mgrAwaitState(t, m, "lp", StateConnected)
			pid := lpLogged(lpLogLines(t, logPath), "start")
			t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })

			if res := lpCall(t, reg, map[string]any{"action": tc.action}); string(res.Stdout) != "closing" {
				t.Fatalf("%s call = %+v", tc.action, res)
			}
			lpAwait(t, "the program to close the pipe", func() bool { return slices.Contains(lpLogLines(t, logPath), "closed") })
			if tc.action == "close-in" {
				if res := lpCall(t, reg, nil); res.ExitCode != 1 {
					t.Fatalf("call after stdin closed = %+v, want a tool error", res)
				}
			}
			mgrAwaitState(t, m, "lp", StateFailed)
			if got := mgrStatus(t, m, "lp").Reason; got != tc.reason {
				t.Fatalf("reason = %q, want %q", got, tc.reason)
			}
			if err := syscall.Kill(-pid, 0); err != nil {
				t.Fatalf("process group already gone (%v): failure waited for cleanup", err)
			}
			calls := slices.Index(lpLogLines(t, logPath), "closed")
			lpCallUnavailable(t, reg, nil)
			if got, want := lpLastEvent(t, store), (events.MCPServerState{Server: "lp", Transport: "local", State: "failed", Reason: tc.reason}); got != want {
				t.Fatalf("last event = %+v, want %+v", got, want)
			}
			if err := syscall.Kill(-pid, 0); err != nil {
				t.Fatalf("process group gone (%v) before the checks finished", err)
			}
			if after := lpLogLines(t, logPath)[calls+1:]; slices.Contains(after, "call") {
				t.Fatalf("log after failure %v: a call reached the program", after)
			}
			lpAwait(t, "the process group to stop", func() bool { return errors.Is(syscall.Kill(-pid, 0), syscall.ESRCH) })
			starts := 0
			for _, l := range lpLogLines(t, logPath) {
				if strings.HasPrefix(l, "start ") {
					starts++
				}
			}
			if starts != 1 {
				t.Fatalf("program started %d times", starts)
			}
		})
	}
}

func TestLocalServerDisconnectDoesNotWaitForPendingCall(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("inspects /proc")
	}
	oldTerm, oldKill := stopTermAfter, stopKillAfter
	stopTermAfter, stopKillAfter = 200*time.Millisecond, 1500*time.Millisecond
	t.Cleanup(func() { stopTermAfter, stopKillAfter = oldTerm, oldKill })

	for _, tc := range []struct {
		name       string
		disconnect func(*Manager) error
	}{
		{"pause", func(m *Manager) error { return m.Pause("lp") }},
		{"revoke", func(m *Manager) error { return m.Revoke("lp") }},
		{"remove", func(m *Manager) error { m.Remove("lp"); return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := filepath.Join(t.TempDir(), "log")
			m, reg := lpManager(t, t.TempDir(), nil,
				config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: "keep-child", lpLogEnv: logPath}})
			mgrAwaitState(t, m, "lp", StateConnected)
			leader := lpLogged(lpLogLines(t, logPath), "start")
			t.Cleanup(func() { _ = syscall.Kill(-leader, syscall.SIGKILL) })

			tool, ok := reg.Lookup("mcp__lp__probe")
			if !ok {
				t.Fatal("mcp__lp__probe not registered")
			}
			ctx, cancel := context.WithCancel(context.Background())
			returned := make(chan struct{})
			go func() {
				_, _ = tool.Invoke(ctx, map[string]any{"action": "hang"})
				close(returned)
			}()
			t.Cleanup(func() {
				cancel()
				<-returned
			})
			lpAwait(t, "the pending call", func() bool { return slices.Contains(lpLogLines(t, logPath), "call") })

			if err := tc.disconnect(m); err != nil {
				t.Fatal(err)
			}
			lpAwait(t, "stdin to close and SIGTERM to follow", func() bool {
				lines := lpLogLines(t, logPath)
				eof, term := slices.Index(lines, "eof"), slices.Index(lines, "term")
				return eof >= 0 && term > eof
			})
			if _, err := os.Stat("/proc/" + strconv.Itoa(leader)); err != nil {
				t.Fatalf("program %d gone before Close (%v): nothing left for Close to wait on", leader, err)
			}
			m.Close()
			if _, err := os.Stat("/proc/" + strconv.Itoa(leader)); !os.IsNotExist(err) {
				t.Fatalf("program %d not reaped when Close returned (%v)", leader, err)
			}
		})
	}
}

func TestLocalServerBlockedHandshakeWriteStops(t *testing.T) {
	oldTerm, oldKill, oldHandshake := stopTermAfter, stopKillAfter, localHandshakeTimeout
	stopTermAfter, stopKillAfter = 200*time.Millisecond, time.Second
	t.Cleanup(func() { stopTermAfter, stopKillAfter, localHandshakeTimeout = oldTerm, oldKill, oldHandshake })

	closeWithin := func(t *testing.T, m *Manager) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			m.Close()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Manager.Close still waiting for the connecting worker")
		}
	}
	for _, tc := range []struct {
		name       string
		timeout    time.Duration
		disconnect func(*testing.T, *Manager)
	}{
		{"timeout", 500 * time.Millisecond, nil},
		{"pause", 15 * time.Second, func(t *testing.T, m *Manager) {
			if err := m.Pause("lp"); err != nil {
				t.Fatal(err)
			}
		}},
		{"revoke", 15 * time.Second, func(t *testing.T, m *Manager) {
			if err := m.Revoke("lp"); err != nil {
				t.Fatal(err)
			}
		}},
		{"remove", 15 * time.Second, func(t *testing.T, m *Manager) { m.Remove("lp") }},
		{"close", 15 * time.Second, closeWithin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			localHandshakeTimeout = tc.timeout
			logPath, store := filepath.Join(t.TempDir(), "log"), evStore(t)
			m, _ := lpStart(t, "", config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t),
				Env: map[string]string{lpModeEnv: "stuck-cursor", lpLogEnv: logPath}}, store)
			lpAwait(t, "the program to stop reading", func() bool {
				data, _ := os.ReadFile(logPath)
				return strings.Contains(string(data), "stuck")
			})
			pid := lpLogged(lpLogLines(t, logPath), "start")
			t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })

			if tc.disconnect != nil {
				time.Sleep(100 * time.Millisecond)
				tc.disconnect(t, m)
			} else {
				mgrAwaitState(t, m, "lp", StateFailed)
				if got, want := lpLastEvent(t, store), (events.MCPServerState{Server: "lp", Transport: "local", State: "failed",
					Reason: "timed out after 0.5 seconds"}); got != want {
					t.Fatalf("last event = %+v, want %+v", got, want)
				}
			}
			deadline := time.Now().Add(5 * time.Second)
			for !errors.Is(syscall.Kill(-pid, 0), syscall.ESRCH) {
				if time.Now().After(deadline) {
					t.Fatal("process group still running")
				}
				time.Sleep(10 * time.Millisecond)
			}
			closeWithin(t, m)
		})
	}
}

func TestLocalServerSlowStartGetsTheLocalLimit(t *testing.T) {
	oldRemote, oldLocal := handshakeTimeout, localHandshakeTimeout
	handshakeTimeout, localHandshakeTimeout = 100*time.Millisecond, 10*time.Second
	t.Cleanup(func() { handshakeTimeout, localHandshakeTimeout = oldRemote, oldLocal })

	m, _ := lpManager(t, t.TempDir(), nil, config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: "slow-start"}})
	mgrAwaitState(t, m, "lp", StateConnected)
}

func TestLocalServerBlockedCallWriteFailsTheServer(t *testing.T) {
	oldTerm, oldKill, oldCall := stopTermAfter, stopKillAfter, callTimeout
	stopTermAfter, stopKillAfter = 200*time.Millisecond, time.Second
	t.Cleanup(func() { stopTermAfter, stopKillAfter, callTimeout = oldTerm, oldKill, oldCall })

	within := func(t *testing.T, what string, d time.Duration, f func()) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			f()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(d):
			t.Fatalf("%s still blocked after %s", what, d)
		}
	}
	for _, tc := range []struct {
		name     string
		deadline time.Duration
	}{
		{"cancel", 120 * time.Second},
		{"deadline", 600 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			callTimeout = tc.deadline
			logPath, store := filepath.Join(t.TempDir(), "log"), evStore(t)
			m, reg := lpStart(t, "", config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t),
				Env: map[string]string{lpModeEnv: "stuck-after-list", lpLogEnv: logPath}}, store)
			mgrAwaitState(t, m, "lp", StateConnected)
			pid := lpLogged(lpLogLines(t, logPath), "start")
			t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })
			tool, ok := reg.Lookup("mcp__lp__probe")
			if !ok {
				t.Fatalf("mcp__lp__probe not registered: %v", mgrToolNames(reg))
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			big := map[string]any{"action": strings.Repeat("x", 200_000)}
			first, waiter := make(chan bool, 1), make(chan bool, 1)
			invoke := func(ctx context.Context, args map[string]any, failed chan<- bool) {
				res, err := tool.Invoke(ctx, args)
				failed <- err != nil || res.ExitCode == 1
			}
			go invoke(ctx, big, first)
			time.Sleep(200 * time.Millisecond)
			go invoke(context.Background(), nil, waiter)
			time.Sleep(200 * time.Millisecond)
			select {
			case <-first:
				t.Fatal("call returned before its write was released")
			default:
			}
			if tc.name == "cancel" {
				cancel()
			}
			for _, ch := range []chan bool{first, waiter} {
				within(t, "call", 3*time.Second, func() {
					if !<-ch {
						t.Error("call succeeded, want an error")
					}
				})
			}

			mgrAwaitState(t, m, "lp", StateFailed)
			want := events.MCPServerState{Server: "lp", Transport: "local", State: "failed", Reason: "program stopped reading its input"}
			if got := mgrStatus(t, m, "lp").Reason; got != want.Reason {
				t.Fatalf("reason = %q, want %q", got, want.Reason)
			}
			if got := lpLastEvent(t, store); got != want {
				t.Fatalf("last event = %+v, want %+v", got, want)
			}
			lpAwait(t, "the process group to stop", func() bool { return errors.Is(syscall.Kill(-pid, 0), syscall.ESRCH) })
			lpCallUnavailable(t, reg, nil)
			within(t, "Manager.Close", 5*time.Second, m.Close)
			starts := 0
			for _, l := range lpLogLines(t, logPath) {
				if strings.HasPrefix(l, "start ") {
					starts++
				}
			}
			if starts != 1 {
				t.Fatalf("program started %d times", starts)
			}
		})
	}
}

func TestLocalServerRedactsConfiguredCredentials(t *testing.T) {
	m, reg := lpStart(t, "mcp_credentials:\n  - origin: https://mcp.example.com\n    token: "+lpSecret+"\n",
		config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: "serve"}}, nil)
	mgrAwaitState(t, m, "lp", StateConnected)
	if res := lpCall(t, reg, map[string]any{"action": "secret"}); string(res.Stdout) != "key=[redacted]" {
		t.Fatalf("secret call = %+v", res)
	}
	lpCall(t, reg, map[string]any{"action": "crash"})
	mgrAwaitState(t, m, "lp", StateFailed)
	lpAwait(t, "the last stderr line", func() bool {
		return strings.HasSuffix(mgrStatus(t, m, "lp").StderrTail, "last stderr line\n")
	})
	if tail := mgrStatus(t, m, "lp").StderrTail; !strings.Contains(tail, "key=[redacted]\n") || strings.Contains(tail, lpSecret) {
		t.Fatalf("StderrTail = %q", tail)
	}
}

func TestLocalServerOversizeThenExitKeepsTheLimitReason(t *testing.T) {
	logs := &lpSyncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)

	const maxToolOutput = 300
	limit, store := 2*maxToolOutput, evStore(t)
	m, reg := lpStart(t, "sessions:\n  max_tool_output_bytes: 300\n",
		config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: "serve"}}, store)
	mgrAwaitState(t, m, "lp", StateConnected)
	pid, err := strconv.Atoi(string(lpCall(t, reg, map[string]any{"action": "pid"}).Stdout))
	if err != nil {
		t.Fatal(err)
	}

	lpCall(t, reg, map[string]any{"action": "flood-exit", "n": limit + 1})
	mgrAwaitState(t, m, "lp", StateFailed)
	want := "message over " + strconv.Itoa(limit) + " bytes"
	if got := mgrStatus(t, m, "lp").Reason; got != want {
		t.Fatalf("reason = %q, want %q", got, want)
	}
	lpAwait(t, "the process group to stop", func() bool { return errors.Is(syscall.Kill(-pid, 0), syscall.ESRCH) })
	m.Close()
	if got := lpLastEvent(t, store); got != (events.MCPServerState{Server: "lp", Transport: "local", State: "failed", Reason: want}) {
		t.Fatalf("last event = %+v", got)
	}
	if got := logs.String(); got != "" {
		t.Fatalf("slog.Default received %q", got)
	}
}

func lpConnectRuns(t *testing.T, runs string, limit time.Duration) (*Conn, int, time.Duration, error) {
	t.Helper()
	oldLimit, oldProbe, oldTerm, oldKill := localHandshakeTimeout, localProbeTimeout, stopTermAfter, stopKillAfter
	localHandshakeTimeout, localProbeTimeout, stopTermAfter, stopKillAfter = limit, time.Second, 200*time.Millisecond, 500*time.Millisecond
	t.Cleanup(func() {
		localHandshakeTimeout, localProbeTimeout, stopTermAfter, stopKillAfter = oldLimit, oldProbe, oldTerm, oldKill
	})
	logPath := filepath.Join(t.TempDir(), "log")
	s := config.MCPServer{Name: "lp", ID: "lp", Command: lpExe(t), Env: map[string]string{lpModeEnv: "runs", lpRunsEnv: runs, lpLogEnv: logPath}}
	start := time.Now()
	conn, _, err := connectLocal(context.Background(), s, t.TempDir(), 1<<20)
	elapsed := time.Since(start)
	if conn != nil {
		t.Cleanup(conn.Close)
	}
	starts := 0
	for _, l := range lpLogLines(t, logPath) {
		if strings.HasPrefix(l, "start ") {
			starts++
		}
	}
	return conn, starts, elapsed, err
}

func TestLocalServerLateProbe(t *testing.T) {
	for _, tc := range []struct {
		name, runs, version string
		starts              int
	}{
		{"2026-07-28 server late on first start connects on the restart", "late,modern", "2026-07-28", 2},
		{"legacy server answering the probe with MethodNotFound", "notfound", "2025-11-25", 1},
		{"legacy server ignoring the probe", "ignore", "2025-11-25", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, starts, _, err := lpConnectRuns(t, tc.runs, 10*time.Second)
			if err != nil {
				t.Fatalf("connectLocal: %v", err)
			}
			if conn.ProtocolVersion() != tc.version || starts != tc.starts {
				t.Fatalf("version %q, starts %d; want %q, %d", conn.ProtocolVersion(), starts, tc.version, tc.starts)
			}
		})
	}
	t.Run("restarts at most once with the last attempt's reason", func(t *testing.T) {
		_, starts, _, err := lpConnectRuns(t, "late", 10*time.Second)
		if err == nil || err.Error() != "program exited: exit status 2" || starts != 2 {
			t.Fatalf("err %v, starts %d; want program exited: exit status 2, 2", err, starts)
		}
	})
	for _, tc := range []struct {
		name, runs, reason string
		limit              time.Duration
		starts             int
	}{
		{"silent from the start is not restarted after the deadline", "silent", "timed out after 2 seconds", 2 * time.Second, 1},
		{"restart shares the first attempt's deadline", "late,silent", "timed out after 4 seconds", 4 * time.Second, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, starts, elapsed, err := lpConnectRuns(t, tc.runs, tc.limit)
			if err == nil || err.Error() != tc.reason || starts != tc.starts {
				t.Fatalf("err %v, starts %d; want %s, %d", err, starts, tc.reason, tc.starts)
			}
			if bound := tc.limit + 500*time.Millisecond + 500*time.Millisecond; elapsed > bound {
				t.Fatalf("returned after %s, want at most %s", elapsed, bound)
			}
		})
	}
	t.Run("program exiting at once is not restarted", func(t *testing.T) {
		_, starts, _, err := lpConnectRuns(t, "exit", 10*time.Second)
		if err == nil || err.Error() != "program exited: exit status 1" || starts != 1 {
			t.Fatalf("err %v, starts %d; want program exited: exit status 1, 1", err, starts)
		}
	})
}

func TestLocalServerMissingProgramIsNotRestarted(t *testing.T) {
	old := startProc
	t.Cleanup(func() { startProc = old })
	attempts := 0
	startProc = func(s config.MCPServer, root string, limit int64) (*localProc, error) {
		attempts++
		return old(s, root, limit)
	}
	s := config.MCPServer{Name: "lp", ID: "lp", Command: "no-such-mcp-program", Env: map[string]string{"PATH": t.TempDir()}}
	_, _, err := connectLocal(context.Background(), s, t.TempDir(), 1<<20)
	if err == nil || err.Error() != "no-such-mcp-program not found in PATH" || attempts != 1 {
		t.Fatalf("err %v, attempts %d; want not found, 1", err, attempts)
	}
}

func TestGuardedIOProbeDeadlineClosesBlockedWrite(t *testing.T) {
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeAll(inR, inW, outR, outW) })
	p := &localProc{stdin: inW, broken: make(chan struct{}), ended: make(chan struct{}), unsent: map[string]struct{}{}}
	g := guardedIO{transport.NewIO(outR, inputWriter{p}, nil), p, &callSet{}}
	if err := g.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	req := transport.JSONRPCRequest{JSONRPC: "2.0", ID: mcp.NewRequestId(int64(1)), Method: "server/discover",
		Params: map[string]any{"pad": strings.Repeat("x", 1<<20)}}
	done := make(chan error, 1)
	go func() {
		_, err := g.SendRequest(ctx, req)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("SendRequest succeeded, want an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked write not released by the probe deadline")
	}
	if !p.probeLate.Load() || !p.stalled.Load() {
		t.Fatalf("probeLate %v, stalled %v; want both", p.probeLate.Load(), p.stalled.Load())
	}
}
