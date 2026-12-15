// Tests for the production tui.ExitController (exitdeps.go) driven through
// the shared BuildRegistry builder: flush-success prints the resume hint and exits 0, the
// second-failure exits 1 with no hint, and SessionID reflects a live
// active-store swap.
package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/enforce"
	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/locks"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/mcphost"
	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/tui"
)

// swapExitProcess overrides the os.Exit seam and returns a restore function.
func swapExitProcess(fn func(int)) func() {
	prev := exitProcess
	exitProcess = fn
	return func() { exitProcess = prev }
}

func TestExitController_FlushSuccess_PrintsHintExitsZero(t *testing.T) {
	store := mkStore(t)
	var buf bytes.Buffer
	code := -1
	defer swapExitProcess(func(c int) { code = c })()

	ctrl := exitController{activeStore: func() *sessions.Store { return store }, stop: func() {}, ctx: context.Background(), stdout: &buf}
	reg := tui.BuildRegistry(map[string]tui.HandlerFunc{"exit": tui.NewExitHandler(ctrl)})
	host := &recordingHost{store: store}

	res := reg.DispatchSlashInput("/exit", host)
	if res.Status != tui.StatusHandled || res.Canonical != "exit" || res.Err != nil {
		t.Fatalf("dispatch result = %+v, want {handled, exit, no error}", res)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	want := tui.ResumeHint(store.SessionID())
	if got := strings.TrimSpace(buf.String()); got != want {
		t.Fatalf("stdout = %q, want resume hint %q", got, want)
	}
}

func TestExitController_SecondFlushFailure_ExitsOneNoHint(t *testing.T) {
	store := unwritableStore(t, "exit-fail", "/proj")
	var buf bytes.Buffer
	code := -1
	defer swapExitProcess(func(c int) { code = c })()

	ctrl := exitController{activeStore: func() *sessions.Store { return store }, stop: func() {}, ctx: context.Background(), stdout: &buf}
	reg := tui.BuildRegistry(map[string]tui.HandlerFunc{"exit": tui.NewExitHandler(ctrl)})
	host := &recordingHost{store: store}

	res := reg.DispatchSlashInput("/exit", host)
	if res.Status != tui.StatusHandled || res.Err == nil {
		t.Fatalf("dispatch result = %+v, want handled with the flush error surfaced", res)
	}
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (req 400a second-failure)", code)
	}
	if buf.Len() != 0 {
		t.Fatalf("stdout = %q, want empty (resume hint suppressed on the failure path)", buf.String())
	}
}

func TestExitController_SessionID_ReflectsActiveStoreSwap(t *testing.T) {
	store1 := storeAt(t, filepath.Join(t.TempDir(), "s1.json"), "sess-one", "/proj")
	store2 := storeAt(t, filepath.Join(t.TempDir(), "s2.json"), "sess-two", "/proj")
	cur := store1
	ctrl := exitController{activeStore: func() *sessions.Store { return cur }, stop: func() {}, ctx: context.Background(), stdout: io.Discard}

	if got := ctrl.SessionID(); got != "sess-one" {
		t.Fatalf("SessionID() = %q, want sess-one", got)
	}
	cur = store2
	if got := ctrl.SessionID(); got != "sess-two" {
		t.Fatalf("SessionID() after swap = %q, want sess-two (read at call time)", got)
	}
}

type recordingTurnStopper struct {
	cancels       int
	waits         int
	waitedAfter   bool
	onWaitDrained func()
}

func (s *recordingTurnStopper) Cancel() (int, bool) {
	s.cancels++
	return 7, true
}

func (s *recordingTurnStopper) WaitTurnDrained() {
	s.waits++
	s.waitedAfter = s.cancels > 0
	if s.onWaitDrained != nil {
		s.onWaitDrained()
	}
}

func diskHasAssistantMessage(sess *sessions.Session, text string) bool {
	for _, r := range sess.Records {
		if m, ok := r.(sessions.Message); ok && m.Role == "assistant" && !m.Content.IsList() && m.Content.Text() == text {
			return true
		}
	}
	return false
}

func TestExitController_CancelsAndDrainsTheTurnBeforeTheFinalFlush(t *testing.T) {
	store := mkStore(t)
	var buf bytes.Buffer
	code := -1
	defer swapExitProcess(func(c int) { code = c })()

	const unwound = "recorded while the cancelled turn unwound"
	stopper := &recordingTurnStopper{onWaitDrained: func() {
		store.Append(sessions.Message{ID: "01890000-0000-7000-8000-0000000c0021", Role: "assistant", Content: sessions.TextContent(unwound), Timestamp: testStart})
	}}
	ctrl := exitController{activeStore: func() *sessions.Store { return store }, stop: func() {}, ctx: context.Background(), stdout: &buf, turn: stopper}
	reg := tui.BuildRegistry(map[string]tui.HandlerFunc{"exit": tui.NewExitHandler(ctrl)})

	res := reg.DispatchSlashInput("/exit", &recordingHost{store: store})
	if res.Status != tui.StatusHandled || res.Err != nil {
		t.Fatalf("dispatch result = %+v, want {handled, no error}", res)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if stopper.cancels != 1 || stopper.waits != 1 {
		t.Fatalf("turn Cancel/WaitTurnDrained calls = %d/%d, want 1/1 — a clean exit must cancel the active turn and wait for it", stopper.cancels, stopper.waits)
	}
	if !stopper.waitedAfter {
		t.Fatal("WaitTurnDrained ran before Cancel; the exit path must cancel the turn first or the drain never returns")
	}
	if !diskHasAssistantMessage(readSessionFile(t, store.Path()), unwound) {
		t.Fatal("a record written while the cancelled turn unwound is missing from the flushed session; the drain must precede the clean-shutdown flush, not follow it")
	}
}

func TestStartTUI_ExitCancelsAndDrainsAnInFlightTurn(t *testing.T) {
	ctx := context.Background()
	var turns sync.WaitGroup
	defer swapGoTurn(waitableGoTurn(&turns))()

	ready := make(chan struct{})
	release := make(chan struct{})
	var turnCtx atomic.Value
	client := &stubTurnClient{fn: func(ctx context.Context, _ provider.Request) (provider.Response, error) {
		turnCtx.Store(ctx)
		return provider.Response{Stream: gatedStream(ctx, contentChunk("Hi"), ready, release)}, nil
	}}
	defer swapTurnProviderClient(func(provider.ClientConfig) provider.Client { return client })()

	store := mkStore(t)
	var stdout bytes.Buffer
	code := -1
	defer swapExitProcess(func(c int) { code = c })()

	app, restore := startCaptured(t, ctx, indicatorTurnResult(t, store), &stdout)
	defer restore()

	if !app.SubmitInput("hello") {
		t.Fatal("wired submit rejected a plain prompt; the turn entrypoint is not wired")
	}
	<-ready

	exited := make(chan struct{})
	go func() {
		defer close(exited)
		app.SubmitInput("/exit")
	}()

	select {
	case <-exited:
		t.Fatal("/exit completed while the turn was still inside its provider stream; the exit path did not wait for the turn to drain")
	case <-time.After(200 * time.Millisecond):
	}

	tctx, _ := turnCtx.Load().(context.Context)
	if tctx == nil {
		t.Fatal("no turn context was captured; the stub provider client was never called")
	}
	if tctx.Err() == nil {
		t.Fatal("the per-turn context is still live after /exit; a child agent dispatched under it would not be cancelled")
	}

	close(release)
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("/exit never completed after the drained turn returned")
	}
	turns.Wait()

	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	cmds := diskSlashCommands(t, readSessionFile(t, store.Path()))
	if len(cmds) != 1 || cmds[0].Name != "exit" || cmds[0].Outcome != "success" {
		t.Fatalf("disk slash_command = %+v, want one {exit, success} after the drained exit", cmds)
	}
}

// The sibling test above drives /exit through SubmitInput on a test goroutine with no
// event loop running, so every transcript call the draining turn makes mutates
// directly. Production /exit arrives on the tview event-loop goroutine (a key handler
// through submitCurrent) and blocks it for the whole drain, while a turn cancelled
// mid-stream still has to surface its held partial and seal the stream — calls that
// marshal back onto that same loop. This drives the real loop and holds "{" unflushed
// (a whole-message text-tool-call candidate is withheld from the sink until the reply
// is proven ordinary prose), which is the only shape that defers those two calls until
// after the cancel.
func TestStartTUI_ExitFromTheEventLoopDrainsATurnHoldingUnflushedText(t *testing.T) {
	ctx := context.Background()
	var turns sync.WaitGroup
	defer swapGoTurn(waitableGoTurn(&turns))()

	ready := make(chan struct{})
	release := make(chan struct{})
	client := &stubTurnClient{fn: func(ctx context.Context, _ provider.Request) (provider.Response, error) {
		return provider.Response{Stream: gatedStream(ctx, contentChunk("{"), ready, release)}, nil
	}}
	defer swapTurnProviderClient(func(provider.ClientConfig) provider.Client { return client })()

	store := mkStore(t)
	var stdout bytes.Buffer
	code := -1
	defer swapExitProcess(func(c int) { code = c })()

	screen := tcell.NewSimulationScreen("UTF-8")
	appC := make(chan *tui.App, 1)
	startC := make(chan error, 1)
	defer swapRunApp(func(a *tui.App) error {
		a.SetScreenFactoryForTest(func() (tcell.Screen, error) { return screen, nil })
		appC <- a
		return a.Run()
	})()
	go func() { startC <- StartTUI(ctx, indicatorTurnResult(t, store), &stdout) }()

	var app *tui.App
	select {
	case app = <-appC:
	case <-time.After(2 * time.Second):
		t.Fatal("StartTUI did not start the simulation event loop")
	}
	// /exit stops the loop itself, and tview's Run clears its screen unlocked once the
	// loop exits — a second Stop would race that read — so only stop an app a failed
	// assertion left running.
	t.Cleanup(func() {
		select {
		case err := <-startC:
			if err != nil {
				t.Errorf("StartTUI: %v", err)
			}
			return
		case <-time.After(2 * time.Second):
		}
		app.Stop()
		select {
		case err := <-startC:
			if err != nil {
				t.Errorf("StartTUI: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("StartTUI did not stop")
		}
	})

	if !submitOnEventLoop(t, app, "hello") {
		t.Fatal("wired submit rejected a plain prompt; the turn entrypoint is not wired")
	}
	<-ready

	exited := make(chan struct{})
	go func() {
		defer close(exited)
		app.RunOnEventLoopForTest(func() { app.SubmitInput("/exit") })
	}()

	select {
	case <-exited:
		t.Fatal("/exit completed while the turn was still inside its provider stream; the exit path did not wait for the turn to drain")
	case <-time.After(200 * time.Millisecond):
	}

	close(release)
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("/exit never completed: the drain blocked the event loop while the cancelled turn's held-partial flush and interrupt seal queued onto it")
	}
	turns.Wait()

	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	cmds := diskSlashCommands(t, readSessionFile(t, store.Path()))
	if len(cmds) != 1 || cmds[0].Name != "exit" || cmds[0].Outcome != "success" {
		t.Fatalf("disk slash_command = %+v, want one {exit, success} after the drained exit", cmds)
	}
}

func TestExitController_StopsDeliveryAfterTheTurnDrainsAndBeforeTheFinalFlush(t *testing.T) {
	for _, withTurn := range []bool{true, false} {
		t.Run(fmt.Sprintf("turn %v", withTurn), func(t *testing.T) {
			store := mkStore(t)
			var order []string
			ctrl := exitController{activeStore: func() *sessions.Store { return store }, stop: func() {}, ctx: context.Background(), stdout: io.Discard}
			if withTurn {
				ctrl.turn = &recordingTurnStopper{onWaitDrained: func() { order = append(order, "drained") }}
			}
			const drained = "recorded by the stop-and-drain hook"
			ctrl.stopDelivery = func() {
				order = append(order, "stop")
				store.Append(sessions.Message{ID: "01890000-0000-7000-8000-0000000c0022", Role: "assistant", Content: sessions.TextContent(drained), Timestamp: testStart})
			}

			if err := ctrl.FlushOnExit(); err != nil {
				t.Fatalf("FlushOnExit error: %v", err)
			}
			want := []string{"stop"}
			if withTurn {
				want = []string{"drained", "stop"}
			}
			if !slices.Equal(order, want) {
				t.Fatalf("order = %v, want %v", order, want)
			}
			if !diskHasAssistantMessage(readSessionFile(t, store.Path()), drained) {
				t.Fatal("a record the hook wrote is missing from the final flush")
			}
		})
	}
}

func TestStartTUI_ExitRecordsACapabilityChangeQueuedBehindADelivery(t *testing.T) {
	swapResolveExecutionCapability(t, constrainedLaunch)
	result, f := settingsFileLaunch(t)
	recorded := swapRecordedCapabilities(t)
	code := -1
	var atExit []events.ExecutionCapability
	defer swapExitProcess(func(c int) {
		code = c
		atExit = decodeDiskEvents[events.ExecutionCapability](t, readSessionFile(t, result.Session.Path()), events.KindExecutionCapability)
	})()

	started := make(chan string, 4)
	release := make(chan struct{})
	orig := deliverBlockedNotice
	t.Cleanup(func() { deliverBlockedNotice = orig })
	t.Cleanup(func() { close(release) })
	deliverBlockedNotice = func(*tui.App, string) {
		started <- "notice"
		<-release
	}

	screen := tcell.NewSimulationScreen("UTF-8")
	appC := make(chan *tui.App, 1)
	startC := make(chan error, 1)
	defer swapRunApp(func(a *tui.App) error {
		a.SetScreenFactoryForTest(func() (tcell.Screen, error) { return screen, nil })
		appC <- a
		return a.Run()
	})()
	go func() { startC <- StartTUI(context.Background(), result, io.Discard) }()
	var app *tui.App
	select {
	case app = <-appC:
	case <-time.After(5 * time.Second):
		t.Fatal("StartTUI did not start the simulation event loop")
	}
	returned := false
	t.Cleanup(func() {
		if !returned {
			app.Stop()
			<-startC
		}
	})

	requireRecordedCapability(t, recorded, enforce.Constrained)
	rewriteSettings(t, f.global, "blocked_paths: [\n")
	submitOnEventLoop(t, app, "/status")
	requireRecordedCapability(t, recorded, enforce.Refused)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the broken-file notice delivery never began")
	}

	f.editGlobal(t, "a")
	submitOnEventLoop(t, app, "/status")
	select {
	case got := <-recorded:
		t.Fatalf("recorded %+v while the delivery worker was held", got)
	default:
	}

	exited := make(chan struct{})
	go func() {
		defer close(exited)
		app.RunOnEventLoopForTest(func() { app.SubmitInput("/exit") })
	}()
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("/exit never completed: the stop-and-drain hook waited on the event loop it runs on")
	}
	select {
	case err := <-startC:
		returned = true
		if err != nil {
			t.Fatalf("StartTUI error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("StartTUI did not return after /exit; the deferred second stop must be a no-op")
	}
	if want := []events.ExecutionCapability{launchCapability(constrainedCapability), brokenCapability, constrainedCapability}; code != 0 || !reflect.DeepEqual(atExit, want) {
		t.Fatalf("exit code = %d, execution_capability on disk at process exit = %+v; want 0 and %+v", code, atExit, want)
	}
}

func TestExitController_NoFailedMCPSavesPrintsOnlyTheHint(t *testing.T) {
	var buf bytes.Buffer
	defer swapExitProcess(func(int) {})()
	exitController{stop: func() {}, stdout: &buf, retryMCP: newMCPUnsaved().retry}.Finish(0, "hint")
	if buf.String() != "hint\n" {
		t.Fatalf("stdout = %q, want only the hint", buf.String())
	}
}

func TestMCPUnsaved_RetryRunsOnce(t *testing.T) {
	u := newMCPUnsaved()
	u.failed("/store.yaml", "add", "docs", mcpapproval.Entry{ID: "docs"}, errors.New("disk full"))
	var buf bytes.Buffer
	u.retry(&buf)
	u.retry(&buf)
	want := `MCP server "docs": approval not saved to /store.yaml (disk full); nothing was saved, so codemeld will ask again next session` + "\n"
	if buf.String() != want {
		t.Fatalf("output = %q, want %q once", buf.String(), want)
	}
}

func swapExitSignals(t *testing.T) <-chan chan<- os.Signal {
	t.Helper()
	sigs := make(chan chan<- os.Signal, 1)
	prev := notifyExitSignals
	notifyExitSignals = func(c chan<- os.Signal) { sigs <- c }
	t.Cleanup(func() { notifyExitSignals = prev })
	return sigs
}

func swapExitStderr(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := exitStderr
	exitStderr = &buf
	t.Cleanup(func() { exitStderr = prev })
	return &buf
}

var exitSignalCodes = []struct {
	sig  syscall.Signal
	code int
}{{syscall.SIGTERM, 143}, {syscall.SIGHUP, 129}, {syscall.SIGINT, 130}}

func signalWithMCPRetry(t *testing.T, u *mcpUnsaved, sig syscall.Signal) (stderr string, code int) {
	t.Helper()
	sigs, buf := swapExitSignals(t), swapExitStderr(t)
	exited := make(chan int, 2)
	defer swapExitProcess(func(c int) { exited <- c })()
	stopped := false
	stopSignals := exitController{stop: func() { stopped = true }, exiting: new(atomic.Bool), retryMCP: u.retry}.handleSignals()
	(<-sigs) <- sig
	code = <-exited
	stopSignals()
	if !stopped || len(exited) != 0 {
		t.Fatalf("TUI stopped = %v, later exits = %d; want stopped and one exit", stopped, len(exited))
	}
	return buf.String(), code
}

func TestExitSignal_RetryWritesTheIntendedState(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	for _, c := range mcpUnsavedCases(docs.url) {
		for _, s := range exitSignalCodes {
			t.Run(fmt.Sprintf("%s %v", c.name, s.sig), func(t *testing.T) {
				f, unlock := c.setUp(t, docs.url())
				u := c.act(t, f)
				f.manager.Wait()
				unlock()
				out, code := signalWithMCPRetry(t, u, s.sig)
				if code != s.code {
					t.Fatalf("exit code = %d, want %d", code, s.code)
				}
				if c.name == "page add" {
					checkMCPUnsavedLine(t, out, mcpStoreFile(f.home), c.change, c.consequence, "")
				} else if out != "" {
					t.Fatalf("stderr = %q, want nothing", out)
				}
				got, found := readMCPStore(t, f.home)["docs"]
				c.check(t, f, got, found)
			})
		}
	}
}

func TestExitSignal_RetryThatFailsPrintsALineAndExitsWithTheSignalStatus(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	for _, c := range mcpUnsavedCases(docs.url) {
		for _, s := range exitSignalCodes {
			t.Run(fmt.Sprintf("%s %v", c.name, s.sig), func(t *testing.T) {
				f, _ := c.setUp(t, docs.url())
				u := c.act(t, f)
				f.manager.Wait()
				out, code := signalWithMCPRetry(t, u, s.sig)
				if code != s.code {
					t.Fatalf("exit code = %d, want %d", code, s.code)
				}
				checkMCPUnsavedLine(t, out, mcpStoreFile(f.home), c.change, c.consequence, "")
			})
		}
	}
}

func TestExitSignal_NoFailedMCPSavesPrintsNothing(t *testing.T) {
	for _, s := range exitSignalCodes {
		out, code := signalWithMCPRetry(t, newMCPUnsaved(), s.sig)
		if out != "" || code != s.code {
			t.Fatalf("%v: stderr = %q, exit code = %d; want nothing and %d", s.sig, out, code, s.code)
		}
	}
}

func TestExitSignal_DuringACleanExitRetryDoesNotRetryOrExitAgain(t *testing.T) {
	u := newMCPUnsaved()
	u.failed("/store.yaml", "add", "docs", mcpapproval.Entry{ID: "docs"}, errors.New("disk full"))
	sigs, stderr := swapExitSignals(t), swapExitStderr(t)
	var codes []int
	var mu sync.Mutex
	defer swapExitProcess(func(c int) { mu.Lock(); codes = append(codes, c); mu.Unlock() })()
	var stdout bytes.Buffer
	var retries atomic.Int32
	var sigCh chan<- os.Signal
	ctrl := exitController{stop: func() {}, stdout: &stdout, exiting: new(atomic.Bool), retryMCP: func(w io.Writer) {
		if retries.Add(1) == 1 {
			sigCh <- syscall.SIGTERM
			for deadline := time.Now().Add(5 * time.Second); len(sigCh) > 0; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Error("the signal handler never took the signal")
					break
				}
			}
		}
		u.retry(w)
	}}
	stopSignals := ctrl.handleSignals()
	sigCh = <-sigs
	ctrl.Finish(0, "hint")
	stopSignals()
	want := `MCP server "docs": approval not saved to /store.yaml (disk full); nothing was saved, so codemeld will ask again next session` + "\nhint\n"
	if retries.Load() != 1 || !reflect.DeepEqual(codes, []int{0}) || stdout.String() != want || stderr.Len() != 0 {
		t.Fatalf("retries = %d, exits = %v, stdout = %q, stderr = %q; want 1, [0], %q, nothing", retries.Load(), codes, stdout.String(), stderr.String(), want)
	}
}

func TestExitSignal_ClaimedBeforeACleanExitOwnsTheOutputAndStatus(t *testing.T) {
	u := newMCPUnsaved()
	u.failed("/store.yaml", "add", "docs", mcpapproval.Entry{ID: "docs"}, errors.New("disk full"))
	sigs, stderr := swapExitSignals(t), swapExitStderr(t)
	var codes []int
	var mu sync.Mutex
	defer swapExitProcess(func(c int) { mu.Lock(); codes = append(codes, c); mu.Unlock() })()
	claimed, release := make(chan struct{}), make(chan struct{})
	var stops atomic.Int32
	var stdout bytes.Buffer
	ctrl := exitController{stdout: &stdout, exiting: new(atomic.Bool), retryMCP: u.retry, stop: func() {
		if stops.Add(1) == 1 {
			close(claimed)
			<-release
		}
	}}
	stopSignals := ctrl.handleSignals()
	(<-sigs) <- syscall.SIGTERM
	<-claimed
	ctrl.Finish(0, "hint")
	close(release)
	stopSignals()
	want := `MCP server "docs": approval not saved to /store.yaml (disk full); nothing was saved, so codemeld will ask again next session` + "\n"
	if !reflect.DeepEqual(codes, []int{143}) || stdout.Len() != 0 || stderr.String() != want {
		t.Fatalf("exits = %v, stdout = %q, stderr = %q; want [143], nothing, %q", codes, stdout.String(), stderr.String(), want)
	}
}

func TestExitSignal_WaitsForAPageApprovalChangeInFlight(t *testing.T) {
	docs := newMCPTestServer(t, mcpTestOptions{})
	f := newMCPManageFixture(t)
	f.write(t, f.shared, docsSettings(docs.url()))
	seedMCPStore(t, f.home, mcpapproval.Entry{ProjectRoot: f.root, ID: "docs", Decision: "approved", Modes: []string{"build"}, URL: docs.url()})
	f.begin(t)
	f.manager.Wait()
	unlock, _, err := locks.Acquire(mcpStoreFile(f.home)+".lock", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	sigs, stderr := swapExitSignals(t), swapExitStderr(t)
	exited := make(chan int, 2)
	var lineAtExit string
	defer swapExitProcess(func(c int) { lineAtExit = stderr.String(); exited <- c })()
	stopSignals := exitController{stop: func() {}, exiting: new(atomic.Bool), retryMCP: f.page.unsaved.retry}.handleSignals()
	revoked := make(chan string, 1)
	go func() { revoked <- f.page.deps().Revoke("docs") }()
	for deadline := time.Now().Add(5 * time.Second); mcpManageStatus(t, f.manager, "docs").State != mcphost.StateNotApproved; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the revoke never started")
		}
	}
	(<-sigs) <- syscall.SIGTERM
	code := <-exited
	stopSignals()
	<-revoked
	prefix := `MCP server "docs": revoke not saved to ` + mcpStoreFile(f.home) + " ("
	suffix := "); its approval is still saved, so it will connect without asking next session\n"
	if code != 143 || len(exited) != 0 || !strings.HasPrefix(lineAtExit, prefix) || !strings.HasSuffix(lineAtExit, suffix) || !strings.Contains(lineAtExit, "lock store") {
		t.Fatalf("exit code = %d (later exits %d), stderr at exit = %q; want 143 once and %q<lock reason>%q", code, len(exited), lineAtExit, prefix, suffix)
	}
}

func holdMCPApprovalRecord(t *testing.T) (inFlight <-chan struct{}, release func()) {
	t.Helper()
	in, rel := make(chan struct{}), make(chan struct{})
	prev := recordMCPApproval
	recordMCPApproval = func(path string, e mcpapproval.Entry) error {
		close(in)
		<-rel
		return prev(path, e)
	}
	t.Cleanup(func() { recordMCPApproval = prev })
	return in, func() { close(rel) }
}

// With held, the save is in flight when end runs and fails only after the TUI has stopped, late
// enough that a retry not waiting for it has already run.
func startTUIWithAnApprovalSave(t *testing.T, runErr error, held bool, end func(app *tui.App)) (home string, err error) {
	t.Helper()
	home, project := t.TempDir(), t.TempDir()
	settingsPath := filepath.Join(project, ".codemeld", "settings.yaml")
	settings := docsSettings(newMCPTestServer(t, mcpTestOptions{}).url())
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, []byte(settings), 0o644); err != nil {
		t.Fatal(err)
	}
	raw, _, err := config.ValidateProjectSettingsBytes([]byte(settings), settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	composed, err := config.Compose(map[string]any{}, raw)
	if err != nil {
		t.Fatal(err)
	}
	lockMCPStoreFolder(t, home)
	var inFlight <-chan struct{}
	var release func()
	if held {
		inFlight, release = holdMCPApprovalRecord(t)
	}
	apps := make(chan *tui.App, 1)
	screen := tcell.NewSimulationScreen("UTF-8")
	t.Cleanup(swapRunApp(func(a *tui.App) error {
		a.SetScreenFactoryForTest(func() (tcell.Screen, error) { return screen, nil })
		apps <- a
		if err := a.Run(); err != nil {
			return err
		}
		return runErr
	}))
	result := &BootstrapResult{Home: home, LaunchDir: project, ProjectRoot: project, Session: mkStore(t), Config: composed,
		ConfigLayerPaths: []string{SettingsPath(home), settingsPath}}
	finished := make(chan error, 1)
	go func() { finished <- StartTUI(context.Background(), result, io.Discard) }()
	var app *tui.App
	select {
	case app = <-apps:
	case err := <-finished:
		t.Fatalf("StartTUI returned before running the app: %v", err)
	}
	if !app.AwaitMCPApprovalForTest(5*time.Second) || !app.AnswerMCPApprovalForTest("approve", nil) {
		app.Stop()
		t.Fatal("could not answer the docs approval form")
	}
	if held {
		<-inFlight
		end(app)
		<-app.Done()
		time.Sleep(50 * time.Millisecond)
		release()
	} else {
		waitScreen(t, app, screen, "approval not saved", true)
		end(app)
	}
	select {
	case err = <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("StartTUI did not return")
	}
	return home, err
}

func TestStartTUI_SignalRetriesFailedMCPSavesAndExitsWithTheSignalStatus(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprintf("save in flight %v", held), func(t *testing.T) {
			sigs, stderr := swapExitSignals(t), swapExitStderr(t)
			exited := make(chan int, 2)
			var lineAtExit string
			defer swapExitProcess(func(c int) { lineAtExit = stderr.String(); exited <- c })()
			home, err := startTUIWithAnApprovalSave(t, nil, held, func(app *tui.App) {
				select {
				case c := <-sigs:
					c <- syscall.SIGHUP
				case <-time.After(5 * time.Second):
					app.Stop()
					t.Fatal("StartTUI installed no signal handler")
				}
			})
			if err != nil {
				t.Fatalf("StartTUI: %v", err)
			}
			if code := <-exited; code != 129 || len(exited) != 0 {
				t.Fatalf("exit code = %d (later exits %d), want 129 once", code, len(exited))
			}
			checkMCPUnsavedLine(t, lineAtExit, mcpStoreFile(home), "approval", "nothing was saved, so codemeld will ask again next session", "")
		})
	}
}

func TestStartTUI_RunErrorRetriesFailedMCPSavesBeforeReturning(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprintf("save in flight %v", held), func(t *testing.T) {
			stderr := swapExitStderr(t)
			home, err := startTUIWithAnApprovalSave(t, errors.New("terminal gone"), held, func(app *tui.App) { app.Stop() })
			if err == nil || !strings.Contains(err.Error(), "terminal gone") {
				t.Fatalf("StartTUI error = %v, want the run error", err)
			}
			checkMCPUnsavedLine(t, stderr.String(), mcpStoreFile(home), "approval", "nothing was saved, so codemeld will ask again next session", "")
		})
	}
}
