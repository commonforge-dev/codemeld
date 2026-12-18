package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"codemeld.dev/codemeld/internal/dispatch"
	"codemeld.dev/codemeld/internal/enforce"
	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/ids"
	"codemeld.dev/codemeld/internal/mode"
	"codemeld.dev/codemeld/internal/model"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/provider"
	cmdrunner "codemeld.dev/codemeld/internal/runner"
	"codemeld.dev/codemeld/internal/securitystate"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/tools"
	"codemeld.dev/codemeld/internal/tui"
	"codemeld.dev/codemeld/internal/turn"
	"codemeld.dev/codemeld/internal/vcs"
)

func TestProductionDispatcher_MalformedBashArgsNoPromptNoCrash(t *testing.T) {
	cases := []struct {
		name, args, wantSub string
	}{
		{"invalid json", `{"command":`, "invalid bash arguments"},
		{"missing command", `{}`, "missing"},
		{"blank command", `{"command":"   "}`, "missing"},
		{"empty arguments", ``, "invalid bash arguments"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := &fakeDispatchRunner{}
			auth := &recordingAuthorizer{decision: allow()}
			d := dispatcherFor(t, tools.NewRegistry(), run, auth)

			res, err := d.Dispatch(context.Background(), turn.AssembledToolCall{ID: "c1", Name: "bash", Arguments: tc.args})
			if err != nil {
				t.Fatalf("Dispatch error = %v, want nil (malformed args surface in-band)", err)
			}
			if !strings.Contains(res.Content, tc.wantSub) {
				t.Fatalf("content = %q, want it to mention %q", res.Content, tc.wantSub)
			}
			if auth.callCount() != 0 {
				t.Fatalf("authorizer calls = %d, want 0 (malformed bash args must not prompt)", auth.callCount())
			}
			if run.callCount() != 0 {
				t.Fatalf("runner Exec calls = %d, want 0 (malformed bash args must not run)", run.callCount())
			}
		})
	}
}

func TestProductionDispatcher_ShellToolHintUnsetRunsShell(t *testing.T) {
	t.Setenv(EnvShellToolHint, "")
	run := &fakeDispatchRunner{}
	auth := &recordingAuthorizer{decision: allow()}
	d := dispatcherFor(t, tools.NewRegistry(), run, auth)

	res, err := d.Dispatch(context.Background(), bashCall("c1", "grep x main.go"))
	if err != nil {
		t.Fatalf("Dispatch error = %v, want nil", err)
	}
	if strings.HasPrefix(res.Content, "shell-tool hint:") {
		t.Fatalf("content = %q, want no hint while %s is unset", res.Content, EnvShellToolHint)
	}
	if run.callCount()+auth.callCount() == 0 {
		t.Fatal("grep never reached DispatchShell while the hint flag is unset")
	}
}

func TestProductionDispatcher_ShellToolHintRefusesMappedPrograms(t *testing.T) {
	t.Setenv(EnvShellToolHint, "1")
	cases := []struct {
		name, command string
		want          []string
	}{
		{"single program", "grep x main.go", []string{"grep tool instead of grep"}},
		{"pipeline names both", "grep x main.go | head -n 5", []string{"grep tool instead of grep", "read tool instead of head"}},
		{"path-qualified program", "/usr/bin/find . -name '*.go'", []string{"glob tool instead of find"}},
		{"ls", "ls internal", []string{"list tool instead of ls"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := &fakeDispatchRunner{}
			auth := &recordingAuthorizer{decision: allow()}
			d := dispatcherFor(t, tools.NewRegistry(), run, auth)

			res, err := d.Dispatch(context.Background(), bashCall("c1", tc.command))
			if err != nil {
				t.Fatalf("Dispatch error = %v, want nil (the hint is an in-band result)", err)
			}
			if !strings.HasPrefix(res.Content, "shell-tool hint:") {
				t.Fatalf("content = %q, want the shell-tool hint prefix", res.Content)
			}
			for _, want := range tc.want {
				if !strings.Contains(res.Content, want) {
					t.Errorf("content = %q, want it to say %q", res.Content, want)
				}
			}
			if res.Denied {
				t.Error("hint result marked Denied, want a plain tool result")
			}
			if run.callCount() != 0 || auth.callCount() != 0 {
				t.Fatalf("runner/authorizer calls = %d/%d, want 0/0 (a hinted command never runs or prompts)", run.callCount(), auth.callCount())
			}
			store := d.active()
			if n := len(kindEvents(t, store, events.KindToolExecStart)) + len(kindEvents(t, store, events.KindToolExecEnd)); n != 0 {
				t.Fatalf("tool_exec records = %d, want 0", n)
			}
		})
	}
}

func TestProductionDispatcher_ShellToolHintUnmappedRunsShell(t *testing.T) {
	t.Setenv(EnvShellToolHint, "1")
	for _, command := range []string{"hg status", "wc -l main.go", "sed -n 1p main.go"} {
		t.Run(command, func(t *testing.T) {
			run := &fakeDispatchRunner{}
			auth := &recordingAuthorizer{decision: allow()}
			d := dispatcherFor(t, tools.NewRegistry(), run, auth)

			res, err := d.Dispatch(context.Background(), bashCall("c1", command))
			if err != nil {
				t.Fatalf("Dispatch error = %v, want nil", err)
			}
			if strings.HasPrefix(res.Content, "shell-tool hint:") {
				t.Fatalf("content = %q, want no hint for an unmapped program", res.Content)
			}
			if run.callCount() == 0 {
				t.Fatal("runner not invoked; an unmapped program must run normally")
			}
		})
	}
}

type fakePipelineDispatchRunner struct {
	fakeDispatchRunner
	preflightErr error
	preflights   int
	pipelines    int
	gotSpecs     []cmdrunner.RunSpec
	gotCap       int
	results      []cmdrunner.PipelineResult
	pipelineErr  error
}

var _ cmdrunner.PipelineRunner = (*fakePipelineDispatchRunner)(nil)

func (f *fakePipelineDispatchRunner) PreflightPipeline(context.Context, []cmdrunner.RunSpec) error {
	f.preflights++
	return f.preflightErr
}

func (f *fakePipelineDispatchRunner) Pipeline(_ context.Context, specs []cmdrunner.RunSpec, maxCapture int) ([]cmdrunner.PipelineResult, error) {
	f.pipelines++
	f.gotSpecs = specs
	f.gotCap = maxCapture
	return f.results, f.pipelineErr
}

func pipelineStageSpecs(scope string, argvs ...[]string) []cmdrunner.RunSpec {
	specs := make([]cmdrunner.RunSpec, len(argvs))
	for i, argv := range argvs {
		specs[i] = cmdrunner.RunSpec{InvocationID: ids.NewV7(), Argv: argv, Cwd: scope}
	}
	return specs
}

func TestShellEventRunner_PipelinePairsEveryStageAndReportsTrueTotals(t *testing.T) {
	store := mkStore(t)
	scope := t.TempDir()
	specs := pipelineStageSpecs(scope, []string{"alpha", "-x"}, []string{"beta"})
	inner := &fakePipelineDispatchRunner{results: []cmdrunner.PipelineResult{
		{InvocationID: specs[0].InvocationID, Stdout: []byte("AAAA"), StdoutTotal: 12, ExitCode: 0, Duration: 7 * time.Millisecond},
		{InvocationID: specs[1].InvocationID, Stdout: []byte("BB"), StdoutTotal: 2, Stderr: []byte("ee"), StderrTotal: 2, ExitCode: 5, Duration: 3 * time.Millisecond},
	}}
	r := &shellEventRunner{inner: inner, active: func() *sessions.Store { return store }, cap: 4}

	if err := r.PreflightPipeline(context.Background(), specs); err != nil {
		t.Fatalf("PreflightPipeline error = %v, want nil", err)
	}
	if got := len(kindEvents(t, store, events.KindToolExecStart)); got != 0 {
		t.Fatalf("starts appended during preflight = %d, want 0 (nothing is emitted until the pipeline runs)", got)
	}
	results, err := r.Pipeline(context.Background(), specs)
	if err != nil {
		t.Fatalf("Pipeline error = %v, want nil", err)
	}
	if len(results) != 2 || inner.gotCap != 4 {
		t.Fatalf("inner results/cap = %d/%d, want 2 results run at the decorator's cap 4", len(results), inner.gotCap)
	}

	reloaded := reloadStore(t, store)
	starts := decodeStoreEvents[events.ToolExecStart](t, reloaded, events.KindToolExecStart)
	ends := decodeStoreEvents[events.ToolExecEnd](t, reloaded, events.KindToolExecEnd)
	if len(starts) != 2 || len(ends) != 2 {
		t.Fatalf("tool_exec events = %d start/%d end, want one pair per stage", len(starts), len(ends))
	}
	wantSubjects := []string{"alpha -x", "beta"}
	for i := range starts {
		if starts[i].InvocationID != specs[i].InvocationID || ends[i].InvocationID != specs[i].InvocationID {
			t.Fatalf("stage %d ids = %q/%q, want the dispatch-minted %q on both records", i, starts[i].InvocationID, ends[i].InvocationID, specs[i].InvocationID)
		}
		if starts[i].SubjectKind != "direct" || starts[i].Subject != wantSubjects[i] {
			t.Fatalf("stage %d start subject = %q/%q, want direct/%q", i, starts[i].SubjectKind, starts[i].Subject, wantSubjects[i])
		}
		if ends[i].SubjectKind != starts[i].SubjectKind || ends[i].Subject != starts[i].Subject {
			t.Fatalf("stage %d end subject = %q/%q, want the start's %q/%q", i, ends[i].SubjectKind, ends[i].Subject, starts[i].SubjectKind, starts[i].Subject)
		}
	}
	if ends[0].DurationMs != 7 || ends[1].DurationMs != 3 {
		t.Fatalf("stage durations = %d/%d ms, want each stage's own wall time (7/3)", ends[0].DurationMs, ends[1].DurationMs)
	}
	if ends[1].ExitCode != 5 {
		t.Fatalf("stage 1 exit code = %d, want 5", ends[1].ExitCode)
	}
	if !ends[0].Truncated || ends[0].OriginalBytes == nil || ends[0].OriginalBytes.Stdout != 12 {
		t.Fatalf("stage 0 end = %+v, want truncated with original_bytes.stdout 12 (the total read, not the retained 4)", ends[0])
	}
	if ends[1].Truncated {
		t.Fatalf("stage 1 end = %+v, want truncated false (nothing was dropped)", ends[1])
	}
}

func TestShellEventRunner_PreflightFailuresEmitNothingAndStartNothing(t *testing.T) {
	boom := errors.New("boom")
	scope := t.TempDir()
	cases := []struct {
		name        string
		inner       dispatch.Runner
		active      func(*sessions.Store) func() *sessions.Store
		wantErrIs   error
		wantErrText string
	}{
		{
			name:      "inner runner lacks the capability",
			inner:     &fakeDispatchRunner{},
			wantErrIs: dispatch.ErrPipelineUnsupported,
		},
		{
			name:      "inner preflight rejects the specs",
			inner:     &fakePipelineDispatchRunner{preflightErr: boom},
			wantErrIs: boom,
		},
		{
			name:        "no active session store",
			inner:       &fakePipelineDispatchRunner{},
			active:      func(*sessions.Store) func() *sessions.Store { return func() *sessions.Store { return nil } },
			wantErrText: "no active session store",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := mkStore(t)
			active := func() *sessions.Store { return store }
			if tc.active != nil {
				active = tc.active(store)
			}
			r := &shellEventRunner{inner: tc.inner, active: active, cap: 64}
			specs := pipelineStageSpecs(scope, []string{"alpha"}, []string{"beta"})

			err := r.PreflightPipeline(context.Background(), specs)
			if err == nil {
				t.Fatalf("PreflightPipeline error = nil, want a failure before anything is started or emitted")
			}
			if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("PreflightPipeline error = %v, want %v", err, tc.wantErrIs)
			}
			if tc.wantErrText != "" && !strings.Contains(err.Error(), tc.wantErrText) {
				t.Fatalf("PreflightPipeline error = %v, want it to mention %q", err, tc.wantErrText)
			}
			if got := len(store.Records()); got != 0 {
				t.Fatalf("records appended = %d, want 0", got)
			}
			if inner, ok := tc.inner.(*fakePipelineDispatchRunner); ok && inner.pipelines != 0 {
				t.Fatalf("inner pipeline runs = %d, want 0 (a failed preflight starts nothing)", inner.pipelines)
			}
		})
	}
}

func TestShellEventRunner_PostLaunchErrorStillPairsEveryEmittedStart(t *testing.T) {
	store := mkStore(t)
	scope := t.TempDir()
	specs := pipelineStageSpecs(scope, []string{"alpha"}, []string{"beta"})
	boom := errors.New("copy failed")
	inner := &fakePipelineDispatchRunner{
		pipelineErr: boom,
		results: []cmdrunner.PipelineResult{
			{InvocationID: specs[0].InvocationID, ExitCode: -1, PipelineErrCategory: cmdrunner.PipelineFailureCopy},
			{InvocationID: specs[1].InvocationID, ExitCode: -1, PipelineErrCategory: cmdrunner.PipelineFailureCopy},
		},
	}
	r := &shellEventRunner{inner: inner, active: func() *sessions.Store { return store }, cap: 64}

	if err := r.PreflightPipeline(context.Background(), specs); err != nil {
		t.Fatalf("PreflightPipeline error = %v, want nil", err)
	}
	_, err := r.Pipeline(context.Background(), specs)
	if !errors.Is(err, boom) {
		t.Fatalf("Pipeline error = %v, want %v", err, boom)
	}
	starts := decodeStoreEvents[events.ToolExecStart](t, store, events.KindToolExecStart)
	ends := decodeStoreEvents[events.ToolExecEnd](t, store, events.KindToolExecEnd)
	if len(starts) != 2 || len(ends) != 2 {
		t.Fatalf("tool_exec events = %d start/%d end, want the error returned only after every start is paired", len(starts), len(ends))
	}
	for i := range ends {
		if ends[i].InvocationID != starts[i].InvocationID {
			t.Fatalf("stage %d end id = %q, want the start's %q", i, ends[i].InvocationID, starts[i].InvocationID)
		}
	}
}

type stagedResultsRunner struct {
	fakeDispatchRunner
	results []cmdrunner.RunResult
}

func (f *stagedResultsRunner) Exec(context.Context, cmdrunner.RunSpec) (cmdrunner.RunResult, error) {
	i := atomic.AddInt32(&f.calls, 1) - 1
	return f.results[i], nil
}

func (f *stagedResultsRunner) ExecBounded(ctx context.Context, spec cmdrunner.RunSpec, _ int) (cmdrunner.RunResult, error) {
	return withTotals(f.Exec(ctx, spec))
}

func TestProductionDispatcher_SequentialPipeIntoUnlaunchedStageGetsNoPipedInputNotice(t *testing.T) {
	prependFixturePrograms(t, "alpha", "beta")
	run := &stagedResultsRunner{results: []cmdrunner.RunResult{
		{Stdout: bytes.Repeat([]byte("a"), 4096), StdoutTotal: 108894},
		{ExitCode: -1, LaunchErrCategory: fserrors.NotFound},
	}}
	store := mkStore(t)
	d := newProductionToolDispatcher(tools.NewRegistry(), run, &recordingAuthorizer{decision: allow()}, t.TempDir(), t.TempDir(), func() *sessions.Store { return store }, 65536, securitystate.Policy{})

	res, err := d.Dispatch(context.Background(), bashCall("c1", "alpha | beta"))
	if err != nil {
		t.Fatalf("Dispatch error = %v, want nil", err)
	}
	if run.callCount() != 2 {
		t.Fatalf("Exec calls = %d, want both stages attempted", run.callCount())
	}
	if strings.Contains(res.Content, "piped input cut") {
		t.Fatalf("content = %q, want no piped input notice for a stage that never started", res.Content)
	}
}

func TestShellEventRunner_PipelineWithoutPreflightRunsNothing(t *testing.T) {
	store := mkStore(t)
	inner := &fakePipelineDispatchRunner{}
	r := &shellEventRunner{inner: inner, active: func() *sessions.Store { return store }, cap: 64}

	_, err := r.Pipeline(context.Background(), pipelineStageSpecs(t.TempDir(), []string{"alpha"}, []string{"beta"}))
	if err == nil {
		t.Fatalf("Pipeline error = nil, want a refusal when no preflight admitted the pipeline")
	}
	if errors.Is(err, dispatch.ErrPipelineUnsupported) {
		t.Fatalf("Pipeline error = %v, want a plain failure, not the sentinel that would fall back and run the stages again", err)
	}
	if inner.pipelines != 0 || len(store.Records()) != 0 {
		t.Fatalf("inner runs = %d, records = %d, want nothing run and nothing emitted", inner.pipelines, len(store.Records()))
	}
}

func TestProductionDispatcher_BashPipelineEmitsPerStageEventsWithoutTheCapability(t *testing.T) {
	prependFixturePrograms(t, "alpha", "beta")
	store := mkStore(t)
	run := &fakeDispatchRunner{result: cmdrunner.RunResult{Stdout: []byte("piped")}}
	d := newProductionToolDispatcher(tools.NewRegistry(), run, &recordingAuthorizer{decision: allow()}, t.TempDir(), t.TempDir(), func() *sessions.Store { return store }, 64, securitystate.Policy{})

	res, err := d.Dispatch(context.Background(), bashCall("c1", "alpha | beta"))
	if err != nil {
		t.Fatalf("Dispatch error = %v, want nil", err)
	}
	if run.callCount() != 2 {
		t.Fatalf("Exec calls = %d, want 2 (a runner without the pipeline capability keeps the sequential loop)", run.callCount())
	}
	starts := decodeStoreEvents[events.ToolExecStart](t, store, events.KindToolExecStart)
	ends := decodeStoreEvents[events.ToolExecEnd](t, store, events.KindToolExecEnd)
	if len(starts) != 2 || len(ends) != 2 {
		t.Fatalf("tool_exec events = %d start/%d end, want the same per-stage pairs as before the pipeline capability", len(starts), len(ends))
	}
	if res.Content != "piped" {
		t.Fatalf("content = %q, want the final stage's stdout", res.Content)
	}
}

func TestProductionDispatcher_BashPipelinePersistsExactlyTheModelInputBytes(t *testing.T) {
	prependFixturePrograms(t, "alpha", "beta")
	store := mkStore(t)
	const cap = 8
	retained := []byte("out\nmore\n")
	inner := &fakePipelineDispatchRunner{}
	d := newProductionToolDispatcher(tools.NewRegistry(), inner, &recordingAuthorizer{decision: allow()}, t.TempDir(), t.TempDir(), func() *sessions.Store { return store }, cap, securitystate.Policy{})
	inner.results = []cmdrunner.PipelineResult{
		{Stdout: []byte("upstream"), StdoutTotal: 8, Stderr: []byte("e1"), StderrTotal: 2},
		{Stdout: retained, StdoutTotal: 40, Stderr: []byte("e2"), StderrTotal: 2},
	}

	res, err := d.Dispatch(context.Background(), bashCall("c1", "alpha | beta"))
	if err != nil {
		t.Fatalf("Dispatch error = %v, want nil", err)
	}
	if inner.pipelines != 1 || inner.callCount() != 0 {
		t.Fatalf("pipeline runs = %d, Exec calls = %d, want the pipeline capability used once and no sequential rerun", inner.pipelines, inner.callCount())
	}
	ends := decodeStoreEvents[events.ToolExecEnd](t, reloadStore(t, store), events.KindToolExecEnd)
	if len(ends) != 2 {
		t.Fatalf("tool_exec_end events = %d, want one per stage", len(ends))
	}
	wantStdout, _ := events.BuildModelInputBytes(retained, nil, cap)
	if !bytes.Equal([]byte(ends[1].Stdout), wantStdout) {
		t.Fatalf("persisted final stdout = %q, want %q (byte-equal to BuildModelInputBytes on the retained prefix)", ends[1].Stdout, wantStdout)
	}
	if !ends[1].Truncated || ends[1].OriginalBytes == nil || ends[1].OriginalBytes.Stdout != 40 {
		t.Fatalf("final end = %+v, want truncated with the true 40-byte total", ends[1])
	}
	wantContent := strings.TrimRight(string(wantStdout), "\n") + "\nstderr:\ne1e2\n" + outputCutNotice("stdout", len(wantStdout), 40)
	if res.Content != wantContent {
		t.Fatalf("model content = %q, want %q — the persisted final stdout after the formatter's cosmetic newline trim, then every stage's stderr in order", res.Content, wantContent)
	}
}

// This is the only test that drives the whole production wiring — DirectExecRunner behind
// shellEventRunner behind DispatchShell — against real processes.
func TestProductionDispatcher_BashPipelineStreamsAndBoundsThroughTheRealRunner(t *testing.T) {
	if _, err := exec.LookPath("yes"); err != nil {
		t.Skipf("yes not available: %v", err)
	}
	if _, err := exec.LookPath("head"); err != nil {
		t.Skipf("head not available: %v", err)
	}
	store := mkStore(t)
	const cap = 4
	d := newProductionToolDispatcher(tools.NewRegistry(), cmdrunner.DirectExecRunner{}, &recordingAuthorizer{decision: allow()}, t.TempDir(), t.TempDir(), func() *sessions.Store { return store }, cap, securitystate.Policy{})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type outcome struct {
		res turn.ToolResult
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := d.Dispatch(ctx, bashCall("c1", "yes | head -c 5000"))
		done <- outcome{res: res, err: err}
	}()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("Dispatch error = %v, want nil", got.err)
		}
		if want := "y\ny\n" + outputCutNotice("stdout", 4, 5000); got.res.Content != want {
			t.Fatalf("content = %q, want %q", got.res.Content, want)
		}
	case <-time.After(30 * time.Second):
		cancel()
		t.Fatalf("`yes | head -c 5000` did not return within 30s")
	}

	reloaded := reloadStore(t, store)
	starts := decodeStoreEvents[events.ToolExecStart](t, reloaded, events.KindToolExecStart)
	ends := decodeStoreEvents[events.ToolExecEnd](t, reloaded, events.KindToolExecEnd)
	if len(starts) != 2 || len(ends) != 2 {
		t.Fatalf("tool_exec events = %d start/%d end, want one durable pair per stage", len(starts), len(ends))
	}
	for i := range ends {
		if ends[i].InvocationID != starts[i].InvocationID || !ids.IsValidV7(ends[i].InvocationID) {
			t.Fatalf("stage %d ids = %q/%q, want one shared UUIDv7 per stage", i, starts[i].InvocationID, ends[i].InvocationID)
		}
		if len(ends[i].Stdout) > cap {
			t.Fatalf("stage %d persisted stdout = %d bytes, want at most the %d-byte cap", i, len(ends[i].Stdout), cap)
		}
	}
	if !ends[1].Truncated || ends[1].OriginalBytes == nil || ends[1].OriginalBytes.Stdout != 5000 {
		t.Fatalf("final stage end = %+v, want truncated with the 5000 bytes it really produced", ends[1])
	}
	if ends[0].OriginalBytes != nil && ends[0].OriginalBytes.Stdout < int64(len(ends[0].Stdout)) {
		t.Fatalf("producer original_bytes = %d, want at least the captured %d", ends[0].OriginalBytes.Stdout, len(ends[0].Stdout))
	}
}

// --- dispatcher: protected-state guard --------------------------------------

type fakeBoundedDispatchRunner struct {
	fakeDispatchRunner
	bounded int
	gotCap  int
}

func (f *fakeBoundedDispatchRunner) ExecBounded(_ context.Context, _ cmdrunner.RunSpec, maxCapture int) (cmdrunner.RunResult, error) {
	f.bounded++
	f.gotCap = maxCapture
	return f.result, f.err
}

func boundedSpec(t *testing.T) cmdrunner.RunSpec {
	return cmdrunner.RunSpec{InvocationID: ids.NewV7(), Argv: []string{"sh", "-c", "yes | head"}, Cwd: t.TempDir()}
}

func TestShellEventRunner_ExecBoundedRecordsRetainedBytesAndTotals(t *testing.T) {
	store := mkStore(t)
	spec := boundedSpec(t)
	inner := &fakeBoundedDispatchRunner{fakeDispatchRunner: fakeDispatchRunner{result: cmdrunner.RunResult{
		InvocationID: spec.InvocationID,
		Stdout:       []byte("abcd"),
		StdoutTotal:  900,
		Stderr:       []byte("ee"),
		StderrTotal:  2,
		ExitCode:     2,
		Duration:     5 * time.Millisecond,
	}}}
	r := &shellEventRunner{inner: inner, active: func() *sessions.Store { return store }, cap: 64}

	res, err := r.ExecBounded(context.Background(), spec, 4)
	if err != nil {
		t.Fatalf("ExecBounded error = %v", err)
	}
	if inner.bounded != 1 || inner.gotCap != 4 || inner.callCount() != 0 {
		t.Fatalf("inner bounded/cap/exec = %d/%d/%d, want one ExecBounded at cap 4 and no Exec", inner.bounded, inner.gotCap, inner.callCount())
	}
	if res.StdoutTotal != 900 {
		t.Fatalf("returned StdoutTotal = %d, want 900", res.StdoutTotal)
	}
	reloaded := reloadStore(t, store)
	starts := decodeStoreEvents[events.ToolExecStart](t, reloaded, events.KindToolExecStart)
	ends := decodeStoreEvents[events.ToolExecEnd](t, reloaded, events.KindToolExecEnd)
	if len(starts) != 1 || len(ends) != 1 {
		t.Fatalf("tool_exec events = %d start/%d end, want one pair", len(starts), len(ends))
	}
	want := events.ToolExecEnd{
		SubjectKind:   "literal",
		Subject:       "yes | head",
		ExitCode:      2,
		DurationMs:    5,
		Stdout:        "abcd",
		Stderr:        "ee",
		Truncated:     true,
		OriginalBytes: &events.OriginalBytes{Stdout: 900, Stderr: 2},
		InvocationID:  spec.InvocationID,
	}
	if ends[0].OriginalBytes == nil || *ends[0].OriginalBytes != *want.OriginalBytes {
		t.Fatalf("original_bytes = %+v, want %+v", ends[0].OriginalBytes, want.OriginalBytes)
	}
	got := ends[0]
	got.OriginalBytes, want.OriginalBytes = nil, nil
	if got != want {
		t.Fatalf("end = %+v, want %+v", got, want)
	}
}

func TestShellEventRunner_ExecBoundedWithoutCapabilityRecordsNothing(t *testing.T) {
	store := mkStore(t)
	inner := &fakeDispatchRunner{}
	r := &shellEventRunner{inner: struct{ dispatch.Runner }{inner}, active: func() *sessions.Store { return store }, cap: 64}

	if _, err := r.ExecBounded(context.Background(), boundedSpec(t), 4); err == nil {
		t.Fatalf("ExecBounded error = nil, want a refusal when the inner runner cannot bound output")
	}
	if inner.callCount() != 0 || len(store.Records()) != 0 {
		t.Fatalf("inner runs = %d, records = %d, want nothing run and nothing recorded", inner.callCount(), len(store.Records()))
	}
}

func TestShellEventRunner_ExecBoundedInnerErrorPairsSynthesizedEnd(t *testing.T) {
	boom := errors.New("capture failed")
	for _, endFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "end recorded", true: "end emission fails"}[endFails], func(t *testing.T) {
			store := mkStore(t)
			spec := boundedSpec(t)
			calls := 0
			active := func() *sessions.Store {
				calls++
				if endFails && calls > 1 {
					return nil
				}
				return store
			}
			inner := &fakeBoundedDispatchRunner{fakeDispatchRunner: fakeDispatchRunner{
				result: cmdrunner.RunResult{Stdout: []byte("partial"), StdoutTotal: 7, ExitCode: 0},
				err:    boom,
			}}
			childID := ids.NewV7()
			r := &shellEventRunner{inner: inner, active: active, cap: 64, childInvocationID: childID}

			_, err := r.ExecBounded(context.Background(), spec, 4)
			if !errors.Is(err, boom) {
				t.Fatalf("ExecBounded error = %v, want the runner error %v", err, boom)
			}
			starts := decodeStoreEvents[events.ToolExecStart](t, store, events.KindToolExecStart)
			ends := decodeStoreEvents[events.ToolExecEnd](t, store, events.KindToolExecEnd)
			if len(starts) != 1 {
				t.Fatalf("starts = %d, want 1", len(starts))
			}
			if endFails {
				if len(ends) != 0 || !strings.Contains(err.Error(), "nil store") {
					t.Fatalf("ends = %d, err = %v, want no end and the emission failure joined", len(ends), err)
				}
				return
			}
			want := events.ToolExecEnd{
				SubjectKind:       starts[0].SubjectKind,
				Subject:           starts[0].Subject,
				ExitCode:          -1,
				InvocationID:      spec.InvocationID,
				ChildInvocationID: childID,
			}
			if len(ends) != 1 || ends[0].OriginalBytes != nil || ends[0] != want {
				t.Fatalf("ends = %+v, want exactly one synthesized end %+v", ends, want)
			}
		})
	}
}

func TestShellEventRunner_ExecUnboundedEndUnchanged(t *testing.T) {
	store := mkStore(t)
	spec := boundedSpec(t)
	inner := &fakeDispatchRunner{result: cmdrunner.RunResult{
		InvocationID: spec.InvocationID,
		Stdout:       []byte("abcdefgh"),
		Stderr:       []byte("e"),
		ExitCode:     1,
		Duration:     3 * time.Millisecond,
	}}
	r := &shellEventRunner{inner: inner, active: func() *sessions.Store { return store }, cap: 4}

	if _, err := r.Exec(context.Background(), spec); err != nil {
		t.Fatalf("Exec error = %v", err)
	}
	ends := decodeStoreEvents[events.ToolExecEnd](t, store, events.KindToolExecEnd)
	if len(ends) != 1 {
		t.Fatalf("ends = %d, want 1", len(ends))
	}
	got := ends[0]
	if got.Stdout != "abcd" || got.Stderr != "e" || !got.Truncated || got.OriginalBytes == nil ||
		*got.OriginalBytes != (events.OriginalBytes{Stdout: 8, Stderr: 1}) || got.ExitCode != 1 || got.DurationMs != 3 {
		t.Fatalf("end = %+v (original %+v), want the full-stream derivation", got, got.OriginalBytes)
	}
}

func TestConfinedShellRunner_EventsKeepTheAsWrittenSubject(t *testing.T) {
	store := mkStore(t)
	cwd := t.TempDir()
	lookup := programDir(t, "ls")
	inner := &confineInner{}
	r := &confinedShellRunner{
		events: &shellEventRunner{inner: inner, active: func() *sessions.Store { return store }, cap: 64},
		conf:   withSessionTemp(t, &confinement{constrained: true, mode: fixedMode("plan"), lookupPath: lookup, blocked: testBlocked(t)}),
	}

	if _, err := r.Exec(context.Background(), confinedSpec(cwd, "ls", "-la")); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	wantHelperArgv(t, inner.bounded[0].Argv, filepath.Join(lookup, "ls"), "-la")
	reloaded := reloadStore(t, store)
	starts := decodeStoreEvents[events.ToolExecStart](t, reloaded, events.KindToolExecStart)
	ends := decodeStoreEvents[events.ToolExecEnd](t, reloaded, events.KindToolExecEnd)
	if len(starts) != 1 || len(ends) != 1 {
		t.Fatalf("tool_exec events = %d start/%d end, want one pair", len(starts), len(ends))
	}
	if starts[0].SubjectKind != "direct" || starts[0].Subject != "ls -la" || ends[0].Subject != "ls -la" {
		t.Fatalf("subjects = %q/%q, want the as-written \"ls -la\"", starts[0].Subject, ends[0].Subject)
	}
}

func TestConfinedShellRunner_PipeGroupRunsAsFramedStages(t *testing.T) {
	lookup := programDir(t, "ls", "head")
	inner := &confineInner{stdout: []byte("STAGE-OUT")}
	d := dispatcherFor(t, tools.NewRegistry(), inner, &recordingAuthorizer{decision: allow()})
	d.confinement = withSessionTemp(t, &confinement{constrained: true, mode: fixedMode("plan"), lookupPath: lookup, blocked: testBlocked(t)})

	if _, err := d.Dispatch(context.Background(), bashCall("c1", "ls | head")); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if len(inner.preflights)+len(inner.pipelines)+len(inner.execs) != 0 || len(inner.bounded) != 2 {
		t.Fatalf("preflights/pipelines/execs/bounded = %d/%d/%d/%d, want two sequential bounded stages",
			len(inner.preflights), len(inner.pipelines), len(inner.execs), len(inner.bounded))
	}
	wantHelperArgv(t, inner.bounded[0].Argv, filepath.Join(lookup, "ls"))
	wantHelperArgv(t, inner.bounded[1].Argv, filepath.Join(lookup, "head"))
	if _, rest := decodeFrame(t, inner.bounded[0].Stdin); len(rest) != 0 {
		t.Fatalf("first stage stdin after the frame = %q, want empty", rest)
	}
	if policy, rest := decodeFrame(t, inner.bounded[1].Stdin); string(rest) != "STAGE-OUT" || policy.Mode != "plan" {
		t.Fatalf("second stage policy %+v, stdin after the frame %q, want the prior stage's stdout", policy, rest)
	}
}

func TestConfinedShellRunner_PreparationRefusalEmitsNothing(t *testing.T) {
	store := mkStore(t)
	cwd := t.TempDir()
	inner := &confineInner{}
	r := &confinedShellRunner{
		events: &shellEventRunner{inner: inner, active: func() *sessions.Store { return store }, cap: 64},
		conf:   withSessionTemp(t, &confinement{constrained: true, mode: fixedMode("plan"), lookupPath: t.TempDir(), blocked: testBlocked(t)}),
	}
	if _, err := r.Exec(context.Background(), confinedSpec(cwd, "ls")); err == nil {
		t.Fatal("Exec error = nil, want the program lookup refusal")
	}
	if err := r.PreflightPipeline(context.Background(), []cmdrunner.RunSpec{confinedSpec(cwd, "ls"), confinedSpec(cwd, "head")}); err == nil {
		t.Fatal("PreflightPipeline error = nil, want the confined pipeline refusal")
	}
	if inner.calls() != 0 || len(store.Records()) != 0 {
		t.Fatalf("inner calls = %d, records = %d, want nothing run and nothing recorded", inner.calls(), len(store.Records()))
	}
}

const unpinnedCall = "<unpinned>"

type pinSpyAuthorizer struct {
	*productionAuthorizer
	before func(context.Context) error
	after  func(context.Context)
	mu     sync.Mutex
	pins   []string
}

func (a *pinSpyAuthorizer) enter(ctx context.Context) error {
	pin, ok := vcs.ConfinementMode(ctx)
	if !ok {
		pin = unpinnedCall
	}
	a.mu.Lock()
	a.pins = append(a.pins, pin)
	a.mu.Unlock()
	if a.before != nil {
		return a.before(ctx)
	}
	return nil
}

func (a *pinSpyAuthorizer) leave(ctx context.Context) {
	if a.after != nil {
		a.after(ctx)
	}
}

func (a *pinSpyAuthorizer) recorded() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.pins)
}

func (a *pinSpyAuthorizer) Authorize(ctx context.Context, req permissions.MatchRequest, disp dispatch.PromptDisplay, modeCtx permissions.ModeContext) (permissions.Decision, error) {
	if err := a.enter(ctx); err != nil {
		return permissions.Decision{}, err
	}
	defer a.leave(ctx)
	return a.productionAuthorizer.Authorize(ctx, req, disp, modeCtx)
}

func (a *pinSpyAuthorizer) AuthorizeBatch(ctx context.Context, reqs []dispatch.BatchAuthRequest) ([]permissions.Decision, error) {
	if err := a.enter(ctx); err != nil {
		return nil, err
	}
	defer a.leave(ctx)
	return a.productionAuthorizer.AuthorizeBatch(ctx, reqs)
}

func (a *pinSpyAuthorizer) AuthorizeIndependent(ctx context.Context, reqs []dispatch.IndependentAuthRequest) ([]permissions.Decision, error) {
	if err := a.enter(ctx); err != nil {
		return nil, err
	}
	defer a.leave(ctx)
	return a.productionAuthorizer.AuthorizeIndependent(ctx, reqs)
}

func liveMode(active *mode.ActiveState) func() string {
	return func() string {
		m, _ := active.Current()
		return string(m)
	}
}

type pinShellHarness struct {
	d     *productionToolDispatcher
	spy   *pinSpyAuthorizer
	inner *confineInner
	shown *[]tui.PromptRequest
}

func newPinShellHarness(t *testing.T, active *mode.ActiveState, decide func(tui.PromptRequest) tui.PromptDecision, programs ...string) pinShellHarness {
	t.Helper()
	home := t.TempDir()
	cwd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	app := tui.New(nil)
	app.SetActiveStore(mkStore(t))
	shown := &[]tui.PromptRequest{}
	show := func(pr tui.PromptRequest) (tui.PromptDecision, error) {
		*shown = append(*shown, pr)
		if decide != nil {
			return decide(pr), nil
		}
		return tui.PromptDecision{Option: tui.OptionAllowOnce}, nil
	}
	auth := newProductionAuthorizer(app, emptyCache(t, cwd), permissions.NewTurnCache(), newPromptGateBuilder(show), home, cwd, active)
	auth.executionConstrained = true
	spy := &pinSpyAuthorizer{productionAuthorizer: auth}
	inner := &confineInner{}
	store := mkStore(t)
	d := newProductionToolDispatcher(tools.NewRegistry(), inner, spy, home, cwd, func() *sessions.Store { return store }, 65536, securitystate.Policy{})
	d.confinement = withSessionTemp(t, &confinement{constrained: true, mode: liveMode(active), lookupPath: programDir(t, programs...),
		blocked: testBlocked(t), projectRoot: cwd})
	return pinShellHarness{d: d, spy: spy, inner: inner, shown: shown}
}

func TestProductionDispatcher_ConfinedCommandKeepsItsModeAfterASwitchToBuild(t *testing.T) {
	for _, captured := range []mode.Mode{mode.Plan, mode.AutoEdits} {
		t.Run(string(captured), func(t *testing.T) {
			active := mode.NewActiveState(captured, mode.SourceUserCommand)
			h := newPinShellHarness(t, active, nil, "ls", "head")
			h.inner.onBounded = func(cmdrunner.RunSpec) { active.ApplyUserCommand(mode.Build) }

			if _, err := h.d.Dispatch(context.Background(), bashCall("c1", "ls ; head")); err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if live, _ := active.Current(); live != mode.Build {
				t.Fatalf("live mode = %q, want the switch to Build to have happened mid-command", live)
			}
			if len(h.inner.bounded) != 2 || len(h.inner.execs) != 0 {
				t.Fatalf("bounded/exec = %d/%d, want both stages confined", len(h.inner.bounded), len(h.inner.execs))
			}
			wantHelperArgv(t, h.inner.bounded[1].Argv, filepath.Join(h.d.confinement.lookupPath, "head"))
			if policy, _ := decodeFrame(t, h.inner.bounded[1].Stdin); policy.Mode != string(captured) {
				t.Fatalf("second stage policy mode = %q, want the captured %q", policy.Mode, captured)
			}
			if pins := h.spy.recorded(); !slices.Equal(pins, []string{string(captured)}) {
				t.Fatalf("authorization pins = %v, want one authorization under %q", pins, captured)
			}
		})
	}
}

func TestProductionDispatcher_BuildCommandKeepsBuildAfterASwitchToPlan(t *testing.T) {
	active := mode.NewActiveState(mode.Build, mode.SourceUserCommand)
	h := newPinShellHarness(t, active, nil, "ls", "head")
	h.inner.onBounded = func(cmdrunner.RunSpec) { active.ApplyUserCommand(mode.Plan) }

	if _, err := h.d.Dispatch(context.Background(), bashCall("c1", "ls ; head")); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if live, _ := active.Current(); live != mode.Plan {
		t.Fatalf("live mode = %q, want the switch to Plan to have happened mid-command", live)
	}
	if len(h.inner.bounded) != 2 || len(h.inner.execs) != 0 {
		t.Fatalf("bounded/exec = %d/%d, want both stages confined", len(h.inner.bounded), len(h.inner.execs))
	}
	if filepath.Base(h.inner.bounded[1].Argv[2]) != "head" {
		t.Fatalf("second stage argv = %q, want head through the helper", h.inner.bounded[1].Argv)
	}
	if policy, _ := decodeFrame(t, h.inner.bounded[1].Stdin); policy.Mode != "auto_edits" {
		t.Fatalf("second stage policy mode = %q, want Build's auto_edits policy", policy.Mode)
	}
	if pins := h.spy.recorded(); !slices.Equal(pins, []string{string(mode.Build)}) {
		t.Fatalf("authorization pins = %v, want one authorization under build", pins)
	}
}

func TestProductionDispatcher_SwitchWhileThePromptIsOpenKeepsTheCapturedMode(t *testing.T) {
	for _, exitCode := range []int{0, 1} {
		t.Run(map[int]string{0: "succeeds", 1: "fails confined"}[exitCode], func(t *testing.T) {
			active := mode.NewActiveState(mode.AutoEdits, mode.SourceUserCommand)
			h := newPinShellHarness(t, active, func(tui.PromptRequest) tui.PromptDecision {
				active.ApplyUserCommand(mode.Build)
				return tui.PromptDecision{Option: tui.OptionAllowOnce}
			}, "curl")
			h.spy.blocked = brokenBlockedPaths(t)
			h.inner.exitCode = exitCode
			h.inner.stderr = []byte("curl: denied\n")

			res, err := h.d.Dispatch(context.Background(), bashCall("c1", "curl https://example.com"))
			if err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if len(*h.shown) != 1 || (*h.shown)[0].ExceptionalAuthority != "network access" {
				t.Fatalf("prompts = %+v, want the one exceptional Auto network prompt and no reauthorization", *h.shown)
			}
			if live, _ := active.Current(); live != mode.Build {
				t.Fatalf("live mode = %q, want the switch made while the prompt was open", live)
			}
			if len(h.inner.bounded) != 1 || len(h.inner.execs) != 0 {
				t.Fatalf("bounded/exec = %d/%d, want one confined run and no unconfined retry", len(h.inner.bounded), len(h.inner.execs))
			}
			if policy, _ := decodeFrame(t, h.inner.bounded[0].Stdin); policy.Mode != string(mode.AutoEdits) {
				t.Fatalf("policy mode = %q, want the captured auto_edits", policy.Mode)
			}
			if pins := h.spy.recorded(); !slices.Equal(pins, []string{string(mode.AutoEdits)}) {
				t.Fatalf("authorization pins = %v, want one authorization under auto_edits", pins)
			}
			if noted := strings.Contains(res.Content, confinedFailureNote); noted != (exitCode != 0) {
				t.Fatalf("content = %q, want the confined-failure note only when the confined run failed", res.Content)
			}
		})
	}
}

func bashCallWithTimeout(id, command string, timeout any) turn.AssembledToolCall {
	raw, _ := json.Marshal(map[string]any{"command": command, "timeout": timeout})
	return turn.AssembledToolCall{ID: id, Name: "bash", Arguments: string(raw)}
}

func TestDecodeBashCommand_Timeout(t *testing.T) {
	for _, tc := range []struct {
		args string
		want time.Duration
	}{
		{`{"command":"ls"}`, 10 * time.Minute},
		{`{"command":"ls","timeout":1}`, time.Millisecond},
		{`{"command":"ls","timeout":250}`, 250 * time.Millisecond},
		{`{"command":"ls","timeout":1800000}`, 30 * time.Minute},
	} {
		command, got, err := decodeBashCommand(tc.args)
		if err != nil || command != "ls" || got != tc.want {
			t.Errorf("decodeBashCommand(%s) = %q, %v, %v; want ls, %v", tc.args, command, got, err, tc.want)
		}
	}
	for _, timeout := range []string{"0", "-1", "1.5", `"1000"`, "null", "1800001"} {
		t.Run(timeout, func(t *testing.T) {
			run := &fakeDispatchRunner{}
			auth := &recordingAuthorizer{decision: allow()}
			d := dispatcherFor(t, tools.NewRegistry(), run, auth)
			res, err := d.Dispatch(context.Background(), turn.AssembledToolCall{ID: "c1", Name: "bash", Arguments: `{"command":"ls","timeout":` + timeout + `}`})
			if err != nil || !strings.Contains(res.Content, `"timeout"`) {
				t.Fatalf("Dispatch = %q, %v; want an in-band timeout argument error", res.Content, err)
			}
			if auth.callCount() != 0 || run.callCount() != 0 {
				t.Fatalf("authorizer/runner calls = %d/%d, want 0/0", auth.callCount(), run.callCount())
			}
		})
	}
}

func timeoutScript(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "script.sh")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func scriptPID(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(path); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 0 {
				t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
				return pid
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no pid written to %s", path)
	return 0
}

func waitProcessGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		if time.Now().After(deadline) {
			t.Fatalf("pid %d is still alive after the timed-out call returned", pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func realRunnerDispatcher(t *testing.T) (*productionToolDispatcher, *sessions.Store) {
	t.Helper()
	store := mkStore(t)
	return newProductionToolDispatcher(tools.NewRegistry(), cmdrunner.DirectExecRunner{}, &recordingAuthorizer{decision: allow()}, t.TempDir(), t.TempDir(), func() *sessions.Store { return store }, 65536, securitystate.Policy{}), store
}

func wantOneTimeoutNote(t *testing.T, content string, limit time.Duration) {
	t.Helper()
	note := bashTimeoutNote(limit)
	if strings.Count(content, "timed out after") != 1 || !strings.Contains(content, note+"\nexit status -1") {
		t.Fatalf("content = %q, want one %q note followed by exit status -1", content, note)
	}
}

func TestProductionDispatcher_BashTimeoutReturnsPartialOutputAndKillsTheChild(t *testing.T) {
	d, store := realRunnerDispatcher(t)
	pidFile := filepath.Join(t.TempDir(), "child")
	script := timeoutScript(t, "printf 'printed\\n'\nsleep 30 &\necho $! > \"$1\"\nsleep 30\n")
	began := time.Now()
	res, err := d.Dispatch(context.Background(), bashCallWithTimeout("c1", "sh "+script+" "+pidFile, 500))
	if err != nil {
		t.Fatalf("Dispatch error = %v, want a timed-out tool result", err)
	}
	if elapsed := time.Since(began); elapsed > 5*time.Second {
		t.Fatalf("Dispatch took %v, want a return within a few seconds of the 500ms limit", elapsed)
	}
	if !strings.HasPrefix(res.Content, "printed\n") {
		t.Fatalf("content = %q, want the line printed before the timeout", res.Content)
	}
	wantOneTimeoutNote(t, res.Content, 500*time.Millisecond)
	waitProcessGone(t, scriptPID(t, pidFile))
	ends := decodeStoreEvents[events.ToolExecEnd](t, reloadStore(t, store), events.KindToolExecEnd)
	if len(ends) != 1 || ends[0].ExitCode != -1 {
		t.Fatalf("tool_exec_end = %+v, want one end with exit -1", ends)
	}
}

func TestProductionDispatcher_BashTimeoutSkipsLaterGroups(t *testing.T) {
	d, store := realRunnerDispatcher(t)
	res, err := d.Dispatch(context.Background(), bashCallWithTimeout("c1", "sleep 5 ; echo after", 300))
	if err != nil {
		t.Fatalf("Dispatch error = %v, want a timed-out tool result", err)
	}
	if slices.Contains(strings.Split(res.Content, "\n"), "after") {
		t.Fatalf("content = %q, want the group after the timeout skipped", res.Content)
	}
	wantOneTimeoutNote(t, res.Content, 300*time.Millisecond)
	reloaded := reloadStore(t, store)
	starts := decodeStoreEvents[events.ToolExecStart](t, reloaded, events.KindToolExecStart)
	ends := decodeStoreEvents[events.ToolExecEnd](t, reloaded, events.KindToolExecEnd)
	if len(starts) != 1 || len(ends) != 1 || starts[0].Subject != "sleep 5" {
		t.Fatalf("tool_exec events = %+v / %+v, want one pair for sleep and none for the skipped echo", starts, ends)
	}
}

func TestProductionDispatcher_BashTimeoutKeepsPartialPipelineOutput(t *testing.T) {
	d, store := realRunnerDispatcher(t)
	script := timeoutScript(t, "#!/bin/sh\nprintf 'partial\\n'\nsleep 30\n")
	if err := os.Chmod(script, 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := d.Dispatch(context.Background(), bashCallWithTimeout("c1", script+" | cat", 500))
	if err != nil {
		t.Fatalf("Dispatch error = %v, want a timed-out tool result", err)
	}
	if !strings.HasPrefix(res.Content, "partial\n") {
		t.Fatalf("content = %q, want the partial pipeline output", res.Content)
	}
	wantOneTimeoutNote(t, res.Content, 500*time.Millisecond)
	reloaded := reloadStore(t, store)
	starts := decodeStoreEvents[events.ToolExecStart](t, reloaded, events.KindToolExecStart)
	ends := decodeStoreEvents[events.ToolExecEnd](t, reloaded, events.KindToolExecEnd)
	if len(starts) != 2 || len(ends) != 2 {
		t.Fatalf("tool_exec events = %d start/%d end, want one pair per stage", len(starts), len(ends))
	}
}

type deadlinePipelineRunner struct {
	fakeDispatchRunner
	copyErr error
}

func (f *deadlinePipelineRunner) PreflightPipeline(context.Context, []cmdrunner.RunSpec) error {
	return nil
}

func (f *deadlinePipelineRunner) Pipeline(ctx context.Context, specs []cmdrunner.RunSpec, _ int) ([]cmdrunner.PipelineResult, error) {
	<-ctx.Done()
	results := make([]cmdrunner.PipelineResult, len(specs))
	for i, spec := range specs {
		results[i] = cmdrunner.PipelineResult{InvocationID: spec.InvocationID, ExitCode: -1, PipelineErrCategory: cmdrunner.PipelineFailureCanceled}
	}
	err := fmt.Errorf("runner: pipeline canceled: %w", ctx.Err())
	if f.copyErr != nil {
		results[0].PipelineErrCategory = cmdrunner.PipelineFailureCopy
		err = errors.Join(err, f.copyErr)
	}
	return results, err
}

func TestProductionDispatcher_BashTimeoutNeverHidesAPipelineFailure(t *testing.T) {
	prependFixturePrograms(t, "alpha", "beta")
	copyErr := errors.New("stage 0 stdout capture: broken")
	for _, tc := range []struct {
		name    string
		copyErr error
	}{{"cancellation only", nil}, {"copier failure", copyErr}} {
		t.Run(tc.name, func(t *testing.T) {
			store := mkStore(t)
			inner := &deadlinePipelineRunner{copyErr: tc.copyErr}
			d := newProductionToolDispatcher(tools.NewRegistry(), inner, &recordingAuthorizer{decision: allow()}, t.TempDir(), t.TempDir(), func() *sessions.Store { return store }, 65536, securitystate.Policy{})
			res, err := d.Dispatch(context.Background(), bashCallWithTimeout("c1", "alpha | beta", 100))
			if tc.copyErr != nil {
				if !errors.Is(err, copyErr) {
					t.Fatalf("Dispatch error = %v, want the copier failure", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Dispatch error = %v, want the deadline converted to a tool result", err)
			}
			wantOneTimeoutNote(t, res.Content, 100*time.Millisecond)
			if ends := decodeStoreEvents[events.ToolExecEnd](t, reloadStore(t, store), events.KindToolExecEnd); len(ends) != 2 {
				t.Fatalf("tool_exec_end events = %d, want one per stage", len(ends))
			}
		})
	}
}

func TestProductionDispatcher_ConfinedTimeoutKeepsBothNotesWithinTheCap(t *testing.T) {
	const cap = 512
	limit := 100 * time.Millisecond
	for _, size := range []int{cap, 4 * cap} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			inner := &confineInner{exitCode: -1, stderr: bytes.Repeat([]byte("e"), size), onBounded: func(cmdrunner.RunSpec) { time.Sleep(limit + 100*time.Millisecond) }}
			d := dispatcherFor(t, tools.NewRegistry(), inner, &recordingAuthorizer{decision: allow()})
			d.outputCap = cap
			d.confinement = withSessionTemp(t, &confinement{constrained: true, mode: fixedMode(string(mode.Plan)), lookupPath: programDir(t, "ls"), blocked: testBlocked(t)})

			res, err := d.Dispatch(context.Background(), bashCallWithTimeout("c1", "ls", int(limit.Milliseconds())))
			if err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			stderr, _, ok := strings.Cut(res.Content, "\nexit status -1\ncodemeld: output cut: stderr")
			if !ok || len(stderr) > cap {
				t.Fatalf("content = %q (%d stderr bytes), want stderr within the %d-byte cap then exit status -1", res.Content, len(stderr), cap)
			}
			if !strings.HasSuffix(stderr, confinedFailureNote+"\n"+bashTimeoutNote(limit)) ||
				strings.Count(stderr, confinedFailureNote) != 1 || strings.Count(stderr, "timed out after") != 1 {
				t.Fatalf("stderr = %q, want the confinement note once, then the timeout note once", stderr)
			}
		})
	}
}

func TestProductionDispatcher_ConfinedPipeStageHoldingMoreStaysWithinTheOutputLimit(t *testing.T) {
	const cap, pipeBytes, size = 512, 64 * 512, 16 * 512
	limit := 100 * time.Millisecond
	for _, tc := range []struct {
		name      string
		exit      int
		timedOut  bool
		failNoted bool
	}{
		{"both stages run", 0, false, false},
		{"both stages fail confined", 1, false, true},
		{"time limit ends the first stage", 0, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage := cmdrunner.RunResult{ExitCode: tc.exit, Stdout: bytes.Repeat([]byte("o"), size), Stderr: bytes.Repeat([]byte("e"), size)}
			inner := &confineInner{results: []cmdrunner.RunResult{stage, stage}}
			if tc.timedOut {
				inner.onBounded = func(cmdrunner.RunSpec) { time.Sleep(limit + 100*time.Millisecond) }
			}
			store := mkStore(t)
			d := newProductionToolDispatcher(tools.NewRegistry(), inner, &recordingAuthorizer{decision: allow()}, t.TempDir(), t.TempDir(), func() *sessions.Store { return store }, cap, securitystate.Policy{})
			conf := withSessionTemp(t, &confinement{constrained: true, mode: fixedMode(string(mode.Plan)), lookupPath: programDir(t, "ls"), blocked: testBlocked(t)})
			conf.pipeBytes = pipeBytes
			d.confinement = conf
			call := bashCall("c1", "ls | ls")
			if tc.timedOut {
				call = bashCallWithTimeout("c1", "ls | ls", int(limit.Milliseconds()))
			}

			res, err := d.Dispatch(context.Background(), call)
			if err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			wantRuns := 2
			if tc.timedOut {
				wantRuns = 1
			}
			if len(inner.bounded) != wantRuns || inner.bounded[0].StdoutCapture != pipeBytes || inner.boundedCap != cap ||
				(wantRuns == 2 && inner.bounded[1].StdoutCapture != 0) {
				t.Fatalf("bounded runs %d, last limit %d; want %d runs at limit %d with only the first holding %d stdout bytes", len(inner.bounded), inner.boundedCap, wantRuns, cap, pipeBytes)
			}
			stdout, rest, ok := strings.Cut(res.Content, "\nstderr:\n")
			stderr, _, _ := strings.Cut(rest, "\nexit status")
			stderr, _, _ = strings.Cut(stderr, "\ncodemeld: output cut")
			if !ok || len(stdout) > cap || len(stderr) > cap || strings.Contains(stderr, confinedFailureNote) != tc.failNoted {
				t.Fatalf("content = %q, want stdout and stderr within %d bytes each, confined failure note %v", res.Content, cap, tc.failNoted)
			}
			ends := decodeStoreEvents[events.ToolExecEnd](t, reloadStore(t, store), events.KindToolExecEnd)
			if len(ends) != wantRuns {
				t.Fatalf("tool_exec_end events = %d, want %d", len(ends), wantRuns)
			}
			for i, end := range ends {
				if len(end.Stdout) > cap || len(end.Stderr) > cap || !end.Truncated || end.OriginalBytes == nil || end.OriginalBytes.Stdout != size {
					t.Fatalf("stage %d tool_exec_end = %d stdout, %d stderr bytes, %+v; want each within %d and the full %d stdout bytes reported", i+1, len(end.Stdout), len(end.Stderr), end.OriginalBytes, cap, size)
				}
			}
		})
	}
}

func outputCutNotice(stream string, shown, total int) string {
	return fmt.Sprintf("codemeld: output cut: %s shows %d of %d bytes; the rest is missing. Narrow the command to see it.", stream, shown, total)
}

func TestProductionDispatcher_OutputCutNotices(t *testing.T) {
	const cap = 8
	plain := func(stdout, stderr string, exit int) dispatch.Runner {
		return &fakeDispatchRunner{result: cmdrunner.RunResult{Stdout: []byte(stdout), Stderr: []byte(stderr), ExitCode: exit}}
	}
	for _, tc := range []struct {
		name      string
		command   string
		run       dispatch.Runner
		sandboxed bool
		want      string
	}{
		{"sandboxed stdout over the limit", "ls", &confineInner{stdout: []byte("aaaaaaaa"), stdoutSize: 100}, true,
			"aaaaaaaa\n" + outputCutNotice("stdout", 8, 100)},
		{"unsandboxed stdout over the limit", "ls", plain("aaaaaaaaaaaa", "", 0), false,
			"aaaaaaaa\n" + outputCutNotice("stdout", 8, 12)},
		{"literal command stdout over the limit", "ls 2>&1", plain("aaaaaaaaaaaa", "", 0), false,
			"aaaaaaaa\n" + outputCutNotice("stdout", 8, 12)},
		{"stdout exactly at the limit", "ls", plain("aaaaaaaa", "", 0), false, "aaaaaaaa"},
		{"both streams over the limit with a failed exit", "ls", plain("oooooooooooo", "eeeeeeeeee", 3), false,
			"oooooooo\nstderr:\neeeeeeee\nexit status 3\n" + outputCutNotice("stdout", 8, 12) + "\n" + outputCutNotice("stderr", 8, 10)},
		{"staged groups over the limit together", "alpha; beta", plain("abcde", "", 0), false,
			"abcdeabc\n" + outputCutNotice("stdout", 8, 10)},
		{"streaming pipe with a cut earlier stage", "alpha | beta", &fakePipelineDispatchRunner{results: []cmdrunner.PipelineResult{
			{Stdout: []byte("aaaaaaaa"), StdoutTotal: 1000},
			{Stdout: []byte("3\n"), StdoutTotal: 2},
		}}, false, "3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prependFixturePrograms(t, "alpha", "beta")
			d := dispatcherFor(t, tools.NewRegistry(), tc.run, &recordingAuthorizer{decision: allow()})
			d.outputCap = cap
			if tc.sandboxed {
				d.confinement = withSessionTemp(t, &confinement{constrained: true, mode: fixedMode(string(mode.Plan)), lookupPath: programDir(t, "ls"), blocked: testBlocked(t)})
			}
			res, err := d.Dispatch(context.Background(), bashCall("c1", tc.command))
			if err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if res.Content != tc.want {
				t.Fatalf("content = %q, want %q", res.Content, tc.want)
			}
			if inner, ok := tc.run.(*confineInner); ok && len(inner.bounded) != 1 {
				t.Fatalf("bounded runs = %d, want the command run through the sandbox", len(inner.bounded))
			}
		})
	}
}

func TestProductionDispatcher_NoteStepsReportTheStderrTheyCut(t *testing.T) {
	const cap = 512
	limit := 100 * time.Millisecond
	for _, tc := range []struct {
		name             string
		failure, timeout bool
	}{{"failure note", true, false}, {"timeout note", false, true}, {"both notes", true, true}} {
		for _, size := range []int{4, cap} {
			t.Run(tc.name+"/"+strconv.Itoa(size), func(t *testing.T) {
				inner := &confineInner{exitCode: 1, stderr: bytes.Repeat([]byte("e"), size)}
				d := dispatcherFor(t, tools.NewRegistry(), inner, &recordingAuthorizer{decision: allow()})
				d.outputCap = cap
				call, status := bashCall("c1", "ls"), "\nexit status 1"
				if tc.failure {
					d.confinement = withSessionTemp(t, &confinement{constrained: true, mode: fixedMode(string(mode.Plan)), lookupPath: programDir(t, "ls"), blocked: testBlocked(t)})
				}
				if tc.timeout {
					sleep := func(cmdrunner.RunSpec) { time.Sleep(limit + 100*time.Millisecond) }
					inner.onBounded, inner.onExec = sleep, sleep
					call, status = bashCallWithTimeout("c1", "ls", int(limit.Milliseconds())), "\nexit status -1"
				}

				res, err := d.Dispatch(context.Background(), call)
				if err != nil {
					t.Fatalf("Dispatch: %v", err)
				}
				stderr, notice, ok := strings.Cut(res.Content, status)
				if !ok || strings.Contains(stderr, confinedFailureNote) != tc.failure || strings.Contains(stderr, "timed out after") != tc.timeout {
					t.Fatalf("content = %q, want stderr with the expected notes then %q", res.Content, status)
				}
				want := ""
				if size == cap {
					kept := len(stderr) - len(strings.TrimLeft(stderr, "e"))
					want = "\n" + outputCutNotice("stderr", len(stderr), size+len(stderr)-kept)
				}
				if notice != want {
					t.Fatalf("notice = %q, want %q (content %q)", notice, want, res.Content)
				}
			})
		}
	}
}

func TestProductionDispatcher_IncomingCancellationIsNotATimeout(t *testing.T) {
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skipf("setsid not available: %v", err)
	}
	script := timeoutScript(t, "printf 'started\\n'\nsetsid sh -c 'echo $$ > \"$1\"; exec sleep 30' sh \"$1\" &\nsleep 30\n")
	for _, tc := range []struct {
		name        string
		ctx         func(t *testing.T) context.Context
		stop        func(ctl *turnController)
		wantSurface string
	}{
		{"user cancel", func(*testing.T) context.Context { return context.Background() }, func(ctl *turnController) { ctl.Cancel() }, "interrupted"},
		{"turn deadline", func(t *testing.T) context.Context {
			ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
			t.Cleanup(cancel)
			return ctx
		}, func(*turnController) {}, "turn_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var turns sync.WaitGroup
			defer swapGoTurn(waitableGoTurn(&turns))()
			pidFile := filepath.Join(t.TempDir(), "escaped")
			args, _ := json.Marshal(map[string]string{"command": "sh " + script + " " + pidFile})
			var round int32
			client := &stubTurnClient{fn: func(context.Context, provider.Request) (provider.Response, error) {
				if atomic.AddInt32(&round, 1) == 1 {
					return provider.Response{Stream: newStream(toolCallsChunk(toolFrag(0, "call_1", "bash", string(args))))}, nil
				}
				return provider.Response{Stream: newStream(contentChunk("done"), finishChunk("stop"))}, nil
			}}
			defer swapTurnProviderClient(func(provider.ClientConfig) provider.Client { return client })()

			d, store := realRunnerDispatcher(t)
			rec := &resultRecordingDispatcher{ToolDispatcher: d}
			surface := &recordingSurface{}
			ctl := newTurnController(tc.ctx(t), surface, providerCache(t, t.TempDir()),
				turnSelection("openai", "gpt-5.5", model.EffortDefault), nil, nil)
			ctl.setToolDispatcher(rec)
			if err := ctl.dispatch(store, time.Time{}); err != nil {
				t.Fatalf("dispatch error = %v", err)
			}
			scriptPID(t, pidFile)
			tc.stop(ctl)
			drained := make(chan struct{})
			go func() { turns.Wait(); close(drained) }()
			select {
			case <-drained:
			case <-time.After(10 * time.Second):
				t.Fatal("the turn did not end after the incoming context ended")
			}

			if len(rec.results) != 1 || rec.errs[0] != nil || rec.results[0].Content != "started\nexit status -1" {
				t.Fatalf("bash call returned %+v / %v, want only the killed command's own output and exit status -1", rec.results, rec.errs)
			}
			if got := surface.outcomeList(); !slices.Equal(got, []string{tc.wantSurface}) {
				t.Fatalf("TurnEnded outcomes = %v, want [%s]", got, tc.wantSurface)
			}
			reloaded := reloadStore(t, store)
			terminals := decodeStoreEvents[events.TurnTerminal](t, reloaded, events.KindTurnTerminal)
			if len(terminals) != 1 || terminals[0].Outcome != events.TurnOutcomeCancelled || !terminals[0].DispatchStarted {
				t.Fatalf("turn_terminal events = %+v, want one cancelled outcome after dispatch started", terminals)
			}
			if msgs := messagesByRole(reloaded, "tool"); len(msgs) != 0 {
				t.Fatalf("tool result messages = %+v, want none: the cancellation must not become a tool result", msgs)
			}
			if client.callCount() != 1 {
				t.Fatalf("provider calls = %d, want 1 (no round after the cancellation)", client.callCount())
			}
		})
	}
}

type resultRecordingDispatcher struct {
	turn.ToolDispatcher
	results []turn.ToolResult
	errs    []error
}

func (d *resultRecordingDispatcher) Plan(calls []turn.AssembledToolCall, n int) turn.ToolPlan {
	plan := d.ToolDispatcher.Plan(calls, n)
	for i := range plan.Units {
		run := plan.Units[i].Run
		plan.Units[i].Run = func(ctx context.Context) (turn.ToolResult, error) {
			res, err := run(ctx)
			d.results, d.errs = append(d.results, res), append(d.errs, err)
			return res, err
		}
	}
	return plan
}

type slowAuthorizer struct{ delay time.Duration }

func (a slowAuthorizer) Authorize(context.Context, permissions.MatchRequest, dispatch.PromptDisplay, permissions.ModeContext) (permissions.Decision, error) {
	time.Sleep(a.delay)
	return allow(), nil
}

type ctxPipelineRunner struct {
	fakePipelineDispatchRunner
	ctxErrs []error
}

func (f *ctxPipelineRunner) PreflightPipeline(ctx context.Context, specs []cmdrunner.RunSpec) error {
	f.ctxErrs = append(f.ctxErrs, ctx.Err())
	return f.fakePipelineDispatchRunner.PreflightPipeline(ctx, specs)
}

func (f *ctxPipelineRunner) Pipeline(ctx context.Context, specs []cmdrunner.RunSpec, maxCapture int) ([]cmdrunner.PipelineResult, error) {
	f.ctxErrs = append(f.ctxErrs, ctx.Err())
	return f.fakePipelineDispatchRunner.Pipeline(ctx, specs, maxCapture)
}

type sleepyRunner struct {
	fakeDispatchRunner
	delay time.Duration
}

func (r *sleepyRunner) Exec(ctx context.Context, spec cmdrunner.RunSpec) (cmdrunner.RunResult, error) {
	atomic.AddInt32(&r.calls, 1)
	select {
	case <-time.After(r.delay):
		return cmdrunner.RunResult{InvocationID: spec.InvocationID, Stdout: []byte("ran\n")}, nil
	case <-ctx.Done():
		return cmdrunner.RunResult{InvocationID: spec.InvocationID, ExitCode: -1}, nil
	}
}

func (r *sleepyRunner) ExecBounded(ctx context.Context, spec cmdrunner.RunSpec, _ int) (cmdrunner.RunResult, error) {
	return withTotals(r.Exec(ctx, spec))
}

func TestProductionDispatcher_BashTimeoutStartsAfterAuthorizationAndIsShared(t *testing.T) {
	t.Run("builtin only", func(t *testing.T) {
		store := mkStore(t)
		d := newProductionToolDispatcher(tools.NewRegistry(), &fakeDispatchRunner{}, slowAuthorizer{300 * time.Millisecond}, t.TempDir(), t.TempDir(), func() *sessions.Store { return store }, 65536, securitystate.Policy{})
		res, err := d.Dispatch(context.Background(), bashCallWithTimeout("c1", "command -v sh", 50))
		if err != nil || strings.Contains(res.Content, "timed out") || !strings.HasSuffix(res.Content, "/sh") {
			t.Fatalf("Dispatch = %q, %v; want the lookup answered with the limit unspent by authorization", res.Content, err)
		}
	})
	t.Run("first pipeline preflight", func(t *testing.T) {
		prependFixturePrograms(t, "alpha", "beta")
		store := mkStore(t)
		inner := &ctxPipelineRunner{fakePipelineDispatchRunner: fakePipelineDispatchRunner{results: []cmdrunner.PipelineResult{{}, {Stdout: []byte("piped")}}}}
		d := newProductionToolDispatcher(tools.NewRegistry(), inner, slowAuthorizer{300 * time.Millisecond}, t.TempDir(), t.TempDir(), func() *sessions.Store { return store }, 65536, securitystate.Policy{})
		res, err := d.Dispatch(context.Background(), bashCallWithTimeout("c1", "alpha | beta", 100))
		if err != nil || res.Content != "piped" {
			t.Fatalf("Dispatch = %q, %v; want the pipeline result with no timeout", res.Content, err)
		}
		if !slices.Equal(inner.ctxErrs, []error{nil, nil}) {
			t.Fatalf("preflight/pipeline context errors = %v, want a live budget at both", inner.ctxErrs)
		}
	})
	t.Run("shared across stages", func(t *testing.T) {
		prependFixturePrograms(t, "alpha", "beta")
		store := mkStore(t)
		run := &sleepyRunner{delay: 300 * time.Millisecond}
		d := newProductionToolDispatcher(tools.NewRegistry(), run, &recordingAuthorizer{decision: allow()}, t.TempDir(), t.TempDir(), func() *sessions.Store { return store }, 65536, securitystate.Policy{})
		res, err := d.Dispatch(context.Background(), bashCallWithTimeout("c1", "alpha ; beta", 450))
		if err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if strings.Count(res.Content, "ran") != 1 {
			t.Fatalf("content = %q, want only the first stage finished within the shared limit", res.Content)
		}
		wantOneTimeoutNote(t, res.Content, 450*time.Millisecond)
	})
}

func TestProductionDispatcher_SavedOutsideCommandStillAsksItsOrdinaryApproval(t *testing.T) {
	for _, tc := range []struct {
		name    string
		option  tui.PromptOption
		outside int
	}{
		{"allow once", tui.OptionAllowOnce, 1},
		{"deny", tui.OptionDeny, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var inner *confineInner
			ranBeforePrompt := false
			h := newPinShellHarness(t, mode.NewActiveState(mode.Build, mode.SourceDefault), func(tui.PromptRequest) tui.PromptDecision {
				ranBeforePrompt = len(inner.execs)+len(inner.bounded)+len(inner.pipelines) > 0
				return tui.PromptDecision{Option: tc.option}
			}, "mise")
			inner = h.inner
			h.d.confinement.writable = savedOutsideReader(t, h.d.processCWD, "mise run check")
			t.Setenv("PATH", h.d.confinement.lookupPath+string(os.PathListSeparator)+os.Getenv("PATH"))

			res, err := h.d.Dispatch(context.Background(), bashCall("c1", "mise run check"))
			if err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if len(*h.shown) != 1 || ranBeforePrompt {
				t.Fatalf("prompts = %d, ran before the prompt = %v; want one ordinary approval prompt before any run", len(*h.shown), ranBeforePrompt)
			}
			if prompt := (*h.shown)[0]; prompt.ExceptionalAuthority != "" {
				t.Fatalf("prompt = %+v, want the ordinary command approval, not the outside-run prompt", prompt)
			}
			if len(inner.execs) != tc.outside || len(inner.bounded) != 0 {
				t.Fatalf("unconfined/confined = %d/%d, want %d/0", len(inner.execs), len(inner.bounded), tc.outside)
			}
			if noted := strings.Contains(res.Content, strings.TrimSuffix(outsideEntryNote("mise run check"), "\n")); noted != (tc.outside == 1) {
				t.Fatalf("content = %q, want the saved-entry note only when the command ran", res.Content)
			}
		})
	}
}

func TestProductionDispatcher_SavedOutsideHeadOfAMixedPipeNeedsOnlyItsOrdinaryApproval(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		granted                     bool
		option                      tui.PromptOption
		prompts, outside, sandboxed int
	}{
		{"granted", true, tui.OptionDeny, 0, 1, 1},
		{"allow once", false, tui.OptionAllowOnce, 1, 1, 1},
		{"deny", false, tui.OptionDeny, 1, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var inner *confineInner
			ranBeforePrompt := false
			h := newPinShellHarness(t, mode.NewActiveState(mode.Build, mode.SourceDefault), func(tui.PromptRequest) tui.PromptDecision {
				ranBeforePrompt = inner.calls() > 0
				return tui.PromptDecision{Option: tc.option}
			}, "mise", "tail")
			inner = h.inner
			inner.results = []cmdrunner.RunResult{{ExitCode: 3}, {Stdout: []byte("last")}}
			h.d.confinement.writable = savedOutsideReader(t, h.d.processCWD, "mise run check")
			h.d.confinement.outside = &outsideSubjects{}
			if tc.granted {
				h.spy.grants.AppendPermission(permissions.PermissionEntry{Kind: "direct", Subject: "mise run check", PathScope: "*", GrantKind: "global"})
			}
			t.Setenv("PATH", h.d.confinement.lookupPath+string(os.PathListSeparator)+os.Getenv("PATH"))

			res, err := h.d.Dispatch(context.Background(), bashCall("c1", "mise run check | tail -60"))
			if err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if len(*h.shown) != tc.prompts || ranBeforePrompt {
				t.Fatalf("prompts = %+v, ran before the prompt = %v; want %d before any run", *h.shown, ranBeforePrompt, tc.prompts)
			}
			for _, prompt := range *h.shown {
				if prompt.ExceptionalAuthority != "" {
					t.Fatalf("prompt = %+v, want the ordinary command approval", prompt)
				}
			}
			if len(inner.execs) != tc.outside || len(inner.bounded) != tc.sandboxed || len(inner.pipelines) != 0 {
				t.Fatalf("unconfined/confined/pipelines = %d/%d/%d, want %d/%d/0", len(inner.execs), len(inner.bounded), len(inner.pipelines), tc.outside, tc.sandboxed)
			}
			if tc.outside == 0 {
				return
			}
			if got := strings.Join(inner.execs[0].Argv, " "); got != "mise run check" {
				t.Fatalf("outside = %q, want the saved check", got)
			}
			const note = `codemeld: ran outside the sandbox: matches outside_sandbox_commands entry "mise run check" in .codemeld/settings.local.yaml`
			if strings.Count(res.Content, note) != 1 || !strings.Contains(res.Content, "exit status 3") {
				t.Fatalf("content = %q, want the head's note and its exit status", res.Content)
			}
		})
	}
}

func newMergedStderrHarness(t *testing.T, decide func(tui.PromptRequest) tui.PromptDecision) pinShellHarness {
	t.Helper()
	h := newPinShellHarness(t, mode.NewActiveState(mode.Build, mode.SourceDefault), decide, "mise", "tail", "touch")
	h.d.confinement.writable = savedOutsideReader(t, h.d.processCWD, "mise run check")
	h.d.confinement.outside = &outsideSubjects{}
	h.spy.outside = h.d.confinement.outside
	t.Setenv("PATH", h.d.confinement.lookupPath+string(os.PathListSeparator)+os.Getenv("PATH"))
	return h
}

func globalDirectGrant(subject string) permissions.PermissionEntry {
	return permissions.PermissionEntry{Kind: "direct", Subject: subject, PathScope: "*", GrantKind: "global"}
}

func TestProductionDispatcher_SavedCommandWithMergedStderrNeedsOnlyItsOrdinaryApproval(t *testing.T) {
	for _, form := range []string{"mise run check 2>&1 | tail -60", "mise run check 2>&1", "cd {cwd} && mise run check 2>&1 | tail -60"} {
		for _, tc := range []struct {
			name    string
			granted bool
			option  tui.PromptOption
			prompts int
			runs    bool
		}{
			{"granted", true, tui.OptionDeny, 0, true},
			{"allow once", false, tui.OptionAllowOnce, 1, true},
			{"deny", false, tui.OptionDeny, 1, false},
		} {
			t.Run(tc.name+"/"+form, func(t *testing.T) {
				var inner *confineInner
				ranBeforePrompt := false
				h := newMergedStderrHarness(t, func(tui.PromptRequest) tui.PromptDecision {
					ranBeforePrompt = inner.calls() > 0
					return tui.PromptDecision{Option: tc.option}
				})
				inner = h.inner
				inner.results = []cmdrunner.RunResult{{ExitCode: 3, Stdout: []byte("merged")}, {Stdout: []byte("last")}}
				if tc.granted {
					h.spy.grants.AppendPermission(globalDirectGrant("mise run check"))
				}
				command := strings.ReplaceAll(form, "{cwd}", h.d.processCWD)

				res, err := h.d.Dispatch(context.Background(), bashCall("c1", command))
				if err != nil {
					t.Fatalf("Dispatch: %v", err)
				}
				if len(*h.shown) != tc.prompts || ranBeforePrompt {
					t.Fatalf("prompts = %+v, ran before the prompt = %v; want %d before any run", *h.shown, ranBeforePrompt, tc.prompts)
				}
				for _, p := range *h.shown {
					if p.Kind != tui.SubjectDirectCommand || p.Subject != "mise run check" || p.ExceptionalAuthority != "" || p.Body != "Whole command: "+command {
						t.Fatalf("prompt = %+v, want the ordinary approval of the direct command, showing the whole one", p)
					}
				}
				if !tc.runs {
					if inner.calls() != 0 || !res.Denied {
						t.Fatalf("calls = %d, result %+v; want a denial that runs nothing", inner.calls(), res)
					}
					return
				}
				sandboxed := 0
				if strings.Contains(command, "|") {
					sandboxed = 1
				}
				if len(inner.execs) != 1 || !inner.execs[0].MergeStderr || len(inner.bounded) != sandboxed || len(inner.pipelines) != 0 || !strings.Contains(res.Content, "exit status 3") {
					t.Fatalf("runs %d/%d/%d, content %q; want the merged check outside, the rest sandboxed, and its status",
						len(inner.execs), len(inner.bounded), len(inner.pipelines), res.Content)
				}
			})
		}
	}
}

func TestProductionAuthorizers_EveryPromptOfTheMergedStderrFormsShowsTheWholeCommand(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		granted       []string
		remembered    string
		subject       string
		batched       int
		unapproved    int
	}{
		{name: "single", command: "mise run check 2>&1", subject: "mise run check", unapproved: 1},
		{name: "single before a read-only stage", command: "  mise run check 2>&1 | tail -60 ", subject: "mise run check", unapproved: 1},
		{name: "only the rest", command: "mise run check 2>&1 | touch x", granted: []string{"mise run check"}, subject: "touch x", unapproved: 1},
		{name: "batched", command: "mise run check 2>&1 | touch x", batched: 2, unapproved: 2},
		{name: "batched with a later group", command: "mise run check 2>&1 | tail -5 && touch x", batched: 2, unapproved: 2},
		{name: "outside", command: "mise run check 2>&1 | tail -60", granted: []string{"mise run check"}, remembered: "mise run check", subject: "mise run check", unapproved: 1},
		{name: "outside rest", command: "mise run check 2>&1 | touch x", granted: []string{"mise run check"}, remembered: "touch x", subject: "touch x", unapproved: 1},
		{name: "outside batched", command: "mise run check 2>&1 | touch x", remembered: "mise run check", batched: 2, unapproved: 2},
	} {
		body := "Whole command: " + strings.TrimSpace(tc.command)
		t.Run("tui/"+tc.name, func(t *testing.T) {
			h := newMergedStderrHarness(t, nil)
			for _, subject := range tc.granted {
				h.spy.grants.AppendPermission(globalDirectGrant(subject))
			}
			authority := ""
			if tc.remembered != "" {
				h.d.confinement.outside.add(tc.remembered, nil)
				authority = wantOutsideAuthority
			}
			if _, err := h.d.Dispatch(context.Background(), bashCall("c1", tc.command)); err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if len(*h.shown) != 1 {
				t.Fatalf("prompts = %+v, want one", *h.shown)
			}
			if p := (*h.shown)[0]; p.Body != body || p.Pipeline != "" || p.Subject != tc.subject || len(p.BatchedStages) != tc.batched || p.ExceptionalAuthority != authority {
				t.Fatalf("prompt = %+v, want body %q, subject %q, %d batched stages, authority %q", p, body, tc.subject, tc.batched, authority)
			}
		})
		t.Run("terminal/"+tc.name, func(t *testing.T) {
			h := newMergedStderrHarness(t, nil)
			var out bytes.Buffer
			store := mkStore(t)
			auth := newHeadlessAuthorizer(emptyCache(t, h.d.processCWD), func() *sessions.Store { return store }, mode.NewActiveState(mode.Build, mode.SourceDefault),
				newTerminalPrompter(strings.NewReader("1\n1\n"), &out), stderrNoticeRenderer{w: &bytes.Buffer{}})
			auth.executionConstrained = true
			auth.outside = h.d.confinement.outside
			h.d.authorizer = auth
			for _, subject := range tc.granted {
				auth.grants.AppendPermission(globalDirectGrant(subject))
			}
			notices := 0
			if tc.remembered != "" {
				h.d.confinement.outside.add(tc.remembered, nil)
				notices = 1
			}
			if _, err := h.d.Dispatch(context.Background(), bashCall("c1", tc.command)); err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			text := out.String()
			if strings.Count(text, "approval required for a tool call") != tc.unapproved || strings.Count(text, "\n"+body+"\n") != tc.unapproved ||
				strings.Count(text, "This command runs outside the sandbox") != notices {
				t.Fatalf("terminal = %q, want %d prompts each showing %q, %d of them to run outside", text, tc.unapproved, body, notices)
			}
		})
	}
}

func TestProductionAuthorizer_TheWholeCommandLineChangesOnlyTheDisplay(t *testing.T) {
	for _, tc := range []struct{ merged, plain string }{
		{"mise run check 2>&1", "mise run check"},
		{"mise run check 2>&1 | tail -5 && touch x", "mise run check; touch x"},
	} {
		t.Run(tc.merged, func(t *testing.T) {
			options := []tui.PromptOption{tui.OptionAllowOnce, tui.OptionAllowSession}
			var h pinShellHarness
			h = newMergedStderrHarness(t, func(tui.PromptRequest) tui.PromptDecision {
				return tui.PromptDecision{Option: options[min(len(*h.shown), len(options))-1]}
			})
			for _, command := range []string{tc.plain, tc.merged, tc.plain} {
				if _, err := h.d.Dispatch(context.Background(), bashCall("c1", command)); err != nil {
					t.Fatalf("Dispatch(%q): %v", command, err)
				}
				h.spy.resetTurnCache()
			}
			if len(*h.shown) != 2 {
				t.Fatalf("prompts = %+v, want the grant from the second to cover the plain command", *h.shown)
			}
			plain, merged := (*h.shown)[0], (*h.shown)[1]
			if plain.Body != "" || merged.Body != "Whole command: "+tc.merged {
				t.Fatalf("bodies = %q, %q; want only the merged form to carry one", plain.Body, merged.Body)
			}
			merged.Body = ""
			if !reflect.DeepEqual(merged, plain) {
				t.Fatalf("prompt = %+v, want %+v but for the body", merged, plain)
			}
		})
	}
}

const sandboxedSavedCommand = `codemeld: not run: "mise run check" is in outside_sandbox_commands (.codemeld/settings.local.yaml), but this call would keep it in the sandbox`

func TestProductionDispatcher_ACallThatWouldKeepASavedCommandSandboxedIsRefusedInBand(t *testing.T) {
	for _, command := range []string{`mise run check 2>&1 | tail -6; echo "EXIT=${PIPESTATUS[0]}"`, "echo x | mise run check"} {
		for _, approver := range []string{"tui", "terminal", "none"} {
			t.Run(approver+"/"+command, func(t *testing.T) {
				h := newMergedStderrHarness(t, nil)
				var out bytes.Buffer
				if approver != "tui" {
					var terminal *terminalPrompter
					if approver == "terminal" {
						terminal = newTerminalPrompter(strings.NewReader("1\n1\n"), &out)
					}
					store := mkStore(t)
					auth := newHeadlessAuthorizer(emptyCache(t, h.d.processCWD), func() *sessions.Store { return store }, mode.NewActiveState(mode.Build, mode.SourceDefault),
						terminal, stderrNoticeRenderer{w: &bytes.Buffer{}})
					auth.executionConstrained = true
					auth.outside = h.d.confinement.outside
					h.d.authorizer = auth
				}
				res, err := h.d.Dispatch(context.Background(), bashCall("c1", command))
				if err != nil {
					t.Fatalf("Dispatch: %v, want the refusal as the tool result", err)
				}
				if !strings.Contains(res.Content, sandboxedSavedCommand) || len(*h.shown) != 0 || out.Len() != 0 || h.inner.calls() != 0 {
					t.Fatalf("content %q, prompts %d, terminal %q, runs %d; want only the refusal", res.Content, len(*h.shown), out.String(), h.inner.calls())
				}
			})
		}
	}
}

func TestProductionDispatcher_OnlyBuildInTheSandboxWithAMatchingEntryRefuses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  mode.Mode
		setup func(t *testing.T, h pinShellHarness)
	}{
		{"plan", mode.Plan, nil},
		{"auto edits", mode.AutoEdits, nil},
		{"no sandbox", mode.Build, func(_ *testing.T, h pinShellHarness) { h.d.confinement.constrained = false }},
		{"no matching entry", mode.Build, func(t *testing.T, h pinShellHarness) {
			h.d.confinement.writable = savedOutsideReader(t, h.d.processCWD, "mise run check-dev")
		}},
	} {
		for _, command := range []string{"mise run check 2>/dev/null", "echo x | mise run check"} {
			t.Run(tc.name+"/"+command, func(t *testing.T) {
				h := newPinShellHarness(t, mode.NewActiveState(tc.mode, mode.SourceDefault), nil, "mise", "tail")
				h.d.confinement.writable = savedOutsideReader(t, h.d.processCWD, "mise run check")
				h.d.confinement.outside = &outsideSubjects{}
				t.Setenv("PATH", h.d.confinement.lookupPath+string(os.PathListSeparator)+os.Getenv("PATH"))
				if tc.setup != nil {
					tc.setup(t, h)
				}
				res, err := h.d.Dispatch(context.Background(), bashCall("c1", command))
				if err != nil || strings.Contains(res.Content, "codemeld: not run:") {
					t.Fatalf("err %v, content %q; want no refusal for the saved command", err, res.Content)
				}
			})
		}
	}
}

func TestProductionDispatcher_UndecomposedOrUnmatchedSpellingsAreNeitherRefusedNorRunOutside(t *testing.T) {
	for _, command := range []string{
		"notmise run check 2>&1",
		"mise run check-dev 2>&1",
		"echo 'mise run check' 2>&1",
		"X=1 mise run check 2>&1",
		"env -i mise run check 2>&1",
		"mise run check > out.log 2>&1",
		"mise run check | sh",
		"mise run check $(echo x)",
	} {
		t.Run(command, func(t *testing.T) {
			h := newMergedStderrHarness(t, nil)
			res, err := h.d.Dispatch(context.Background(), bashCall("c1", command))
			if err != nil || strings.Contains(res.Content, "codemeld: not run:") || len(h.inner.execs) != 0 {
				t.Fatalf("err %v, content %q, outside runs %+v; want no refusal and nothing outside", err, res.Content, h.inner.execs)
			}
		})
	}
}

func TestProductionDispatcher_FailedEndRecordForgetsTheRefusedSubject(t *testing.T) {
	swapInvocationRefusals(t, []refusal{{Host: "a.test", Port: "80", Reason: "not approved (no one to ask)"}})
	prompts := &scriptedPrompts{}
	d, auth, inner := outsideBuildDispatcher(t, prompts)
	auth.grants.AppendPermission(permissions.PermissionEntry{Kind: "direct", Subject: "touch :*", PathScope: d.processCWD, GrantKind: "folder"})
	store := d.active()
	failing := false
	d.active = func() *sessions.Store {
		if failing {
			return nil
		}
		return store
	}
	inner.onBounded = func(cmdrunner.RunSpec) { failing = true }

	_, err := d.Dispatch(context.Background(), bashCall("c1", "touch a"))
	if err == nil || !strings.Contains(err.Error(), "nil store") {
		t.Fatalf("Dispatch error = %v, want the end-record failure", err)
	}
	if len(auth.outside.subjects) != 0 || len(prompts.shown) != 0 {
		t.Fatalf("remembered = %v, prompts = %d; want nothing remembered and no prompt", auth.outside.subjects, len(prompts.shown))
	}

	failing = false
	inner.onBounded = nil
	dispatchOutside(t, d, "touch a")
	if len(prompts.shown) != 0 {
		t.Fatalf("prompts = %+v, want the later identical call to run sandboxed with no outside prompt", prompts.shown)
	}
	wantRuns(t, inner, 0, 2)
}

func newSandboxedWildcardHarness(t *testing.T, sandboxed bool) (pinShellHarness, string) {
	t.Helper()
	h := newPinShellHarness(t, mode.NewActiveState(mode.Build, mode.SourceDefault), nil, "sh", "ls", "grep", "head", "cat", "rm")
	h.spy.executionConstrained = sandboxed
	h.d.confinement.constrained = sandboxed
	h.d.guard = mustProtectedStatePolicy(t, h.d.home, h.d.processCWD, nil)
	t.Setenv("PATH", h.d.confinement.lookupPath+string(os.PathListSeparator)+os.Getenv("PATH"))
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	for _, file := range []string{".hg/x.lock", "a.sh", "a.md", "notes/b.md", "batch-b01/log.md"} {
		path := filepath.Join(dir, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return h, dir
}

func TestProductionDispatcher_SandboxedBuildRunsReadOnlyWildcardLinesWithoutAsking(t *testing.T) {
	lines := func(dir string) []string {
		return []string{
			"ls -la " + dir + "/.hg/ | head -30; ls " + dir + "/.hg/*.lock 2>/dev/null",
			"grep -rn -i -E 'sync-index|recover' " + dir + "/*.sh " + dir + "/*.md 2>/dev/null | head -15",
			"grep -rn -i -E 'hg.*lock' " + dir + "/notes/*.md 2>/dev/null | head -20",
			"cat " + dir + "/batch-b0*/log.md 2>/dev/null",
		}
	}
	for i := range lines("") {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			h, dir := newSandboxedWildcardHarness(t, true)
			command := lines(dir)[i]
			if _, err := h.d.Dispatch(context.Background(), bashCall("c1", command)); err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if len(*h.shown) != 0 {
				t.Fatalf("prompts = %+v, want none", *h.shown)
			}
			requireConfinedShellRun(t, h.inner, command)

			h, dir = newSandboxedWildcardHarness(t, false)
			if _, err := h.d.Dispatch(context.Background(), bashCall("c1", lines(dir)[i])); err != nil {
				t.Fatalf("unsandboxed Dispatch: %v", err)
			}
			if len(*h.shown) != 1 {
				t.Fatalf("unsandboxed prompts = %d, want 1", len(*h.shown))
			}
		})
	}

	t.Run("leading wildcard", func(t *testing.T) {
		h, _ := newSandboxedWildcardHarness(t, true)
		if _, err := h.d.Dispatch(context.Background(), bashCall("c1", "ls *.md 2>/dev/null")); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if len(*h.shown) != 1 {
			t.Fatalf("prompts = %d, want 1", len(*h.shown))
		}
	})
}

func TestProductionDispatcher_SandboxedBuildWildcardLineNeverRunsOutsideTheSandbox(t *testing.T) {
	for _, form := range []string{"ls %s/.hg/*.lock 2>/dev/null", "ls %s/.hg/*.lock 2>&1 | head"} {
		t.Run("saved entry/"+form, func(t *testing.T) {
			h, dir := newSandboxedWildcardHarness(t, true)
			h.d.confinement.writable = savedOutsideReader(t, h.d.processCWD, "ls :*")
			h.d.confinement.outside = &outsideSubjects{}
			h.spy.outside = h.d.confinement.outside
			res, err := h.d.Dispatch(context.Background(), bashCall("c1", fmt.Sprintf(form, dir)))
			if err != nil || !strings.Contains(res.Content, "codemeld: not run:") || len(*h.shown) != 0 || h.inner.calls() != 0 {
				t.Fatalf("err %v, content %q, prompts %d, runs %d; want only the refusal", err, res.Content, len(*h.shown), h.inner.calls())
			}
		})
	}

	t.Run("sandbox refusal", func(t *testing.T) {
		h, dir := newSandboxedWildcardHarness(t, true)
		h.d.confinement = proxyRouteUnitConfinement(t, h.d.processCWD, "sh", "ls")
		h.d.confinement.mode = fixedMode(string(mode.Build))
		h.d.confinement.outside = &outsideSubjects{}
		h.spy.outside = h.d.confinement.outside
		h.inner.exitCode = 1
		swapInvocationRefusals(t, []refusal{{File: true, Path: dir + "/.hg/x.lock", Process: "ls"}})
		if _, err := h.d.Dispatch(context.Background(), bashCall("c1", "ls "+dir+"/.hg/*.lock 2>/dev/null")); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if len(*h.shown) != 0 || len(h.inner.execs) != 0 || len(h.inner.bounded) != 1 {
			t.Fatalf("prompts %+v, unsandboxed/sandboxed runs %d/%d; want no prompt and one sandboxed run", *h.shown, len(h.inner.execs), len(h.inner.bounded))
		}
	})
}

func TestProductionDispatcher_SandboxedBuildRoutesWildcardLinesThroughTheShell(t *testing.T) {
	t.Run("read-only", func(t *testing.T) {
		h, dir := newSandboxedWildcardHarness(t, true)
		command := "ls " + dir + "/.hg/*.lock"
		if _, err := h.d.Dispatch(context.Background(), bashCall("c1", command)); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if len(*h.shown) != 0 {
			t.Fatalf("prompts = %+v, want none", *h.shown)
		}
		requireConfinedShellRun(t, h.inner, command)
	})

	t.Run("changes things", func(t *testing.T) {
		h, dir := newSandboxedWildcardHarness(t, true)
		command := "rm " + dir + "/*.o"
		if _, err := h.d.Dispatch(context.Background(), bashCall("c1", command)); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if len(*h.shown) != 1 || (*h.shown)[0].Kind != tui.SubjectLiteralCommand || (*h.shown)[0].Subject != command {
			t.Fatalf("prompts = %+v, want one literal prompt for %q", *h.shown, command)
		}
		requireConfinedShellRun(t, h.inner, command)
	})

	t.Run("unsandboxed", func(t *testing.T) {
		h, dir := newSandboxedWildcardHarness(t, false)
		if _, err := h.d.Dispatch(context.Background(), bashCall("c1", "rm "+dir+"/*.o")); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if len(h.inner.bounded) != 0 || len(h.inner.execs) != 1 || !slices.Equal(h.inner.execs[0].Argv[1:], []string{dir + "/*.o"}) {
			t.Fatalf("bounded = %+v, execs = %+v; want one unsandboxed run with the literal wildcard", h.inner.bounded, h.inner.execs)
		}
	})
}

func TestProductionDispatcher_SandboxedBuildShellRoutedWildcardOutsideTheSandbox(t *testing.T) {
	for _, form := range []string{"ls %s/.hg/*.lock", "ls %s/.hg/*.lock | head"} {
		t.Run("saved entry/"+form, func(t *testing.T) {
			h, dir := newSandboxedWildcardHarness(t, true)
			h.d.confinement.writable = savedOutsideReader(t, h.d.processCWD, "ls :*")
			h.d.confinement.outside = &outsideSubjects{}
			h.spy.outside = h.d.confinement.outside
			res, err := h.d.Dispatch(context.Background(), bashCall("c1", fmt.Sprintf(form, dir)))
			if err != nil || !strings.Contains(res.Content, "codemeld: not run:") || !strings.Contains(res.Content, "the call needs the shell") ||
				len(*h.shown) != 0 || h.inner.calls() != 0 {
				t.Fatalf("err %v, content %q, prompts %d, runs %d; want only the refusal", err, res.Content, len(*h.shown), h.inner.calls())
			}
		})
	}

	refusedRun := func(t *testing.T, command string, outsideChoice tui.PromptOption) pinShellHarness {
		t.Helper()
		h := newPinShellHarness(t, mode.NewActiveState(mode.Build, mode.SourceDefault), func(pr tui.PromptRequest) tui.PromptDecision {
			if pr.ExceptionalAuthority != "" {
				return tui.PromptDecision{Option: outsideChoice}
			}
			return tui.PromptDecision{Option: tui.OptionAllowOnce}
		})
		h.d.guard = mustProtectedStatePolicy(t, h.d.home, h.d.processCWD, nil)
		h.d.confinement = proxyRouteUnitConfinement(t, h.d.processCWD, "sh", "ls", "rm")
		h.d.confinement.mode = fixedMode(string(mode.Build))
		h.d.confinement.outside = &outsideSubjects{}
		h.spy.outside = h.d.confinement.outside
		t.Setenv("PATH", h.d.confinement.lookupPath+string(os.PathListSeparator)+os.Getenv("PATH"))
		h.inner.exitCode = 1
		swapInvocationRefusals(t, []refusal{{File: true, Path: h.d.processCWD + "/x", Process: "sh"}})
		if _, err := h.d.Dispatch(context.Background(), bashCall("c1", command)); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		return h
	}
	outsidePrompts := func(h pinShellHarness) int {
		n := 0
		for _, pr := range *h.shown {
			if pr.ExceptionalAuthority != "" {
				n++
			}
		}
		return n
	}

	for choice, runs := range map[tui.PromptOption]int{tui.OptionAllowOnce: 1, tui.OptionDeny: 0} {
		t.Run(fmt.Sprintf("sandbox refusal/choice %d", choice), func(t *testing.T) {
			command := "rm " + t.TempDir() + "/*.o"
			h := refusedRun(t, command, choice)
			if outsidePrompts(h) != 1 || len(h.inner.bounded) != 1 || len(h.inner.execs) != runs {
				t.Fatalf("outside prompts %d, sandboxed/unsandboxed runs %d/%d; want 1, 1/%d", outsidePrompts(h), len(h.inner.bounded), len(h.inner.execs), runs)
			}
			if runs == 1 {
				argv := h.inner.execs[0].Argv
				if len(argv) != 3 || filepath.Base(argv[0]) != "sh" || argv[1] != "-c" || argv[2] != command {
					t.Fatalf("unsandboxed argv = %q, want sh -c %q", argv, command)
				}
			}
		})
	}

	t.Run("read-only sandbox refusal", func(t *testing.T) {
		h := refusedRun(t, "ls "+t.TempDir()+"/*.lock", tui.OptionAllowOnce)
		if len(*h.shown) != 0 || len(h.inner.bounded) != 1 || len(h.inner.execs) != 0 {
			t.Fatalf("prompts %+v, sandboxed/unsandboxed runs %d/%d; want no prompt and one sandboxed run", *h.shown, len(h.inner.bounded), len(h.inner.execs))
		}
	})
}

var secretEnvValues = []string{"gh-token-value", "lower-token-value", "postgres://u:pw@host/db"}

func setSecretEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GITHUB_TOKEN", "gh-token-value")
	t.Setenv("my_api_token", "lower-token-value")
	t.Setenv("DB_URL", "postgres://u:pw@host/db")
}

var secretEnvTable = []struct {
	command string
	prompts bool
}{
	{"printenv", false},
	{"env", false},
	{"cat /proc/self/environ", false},
	{"sh -c 'echo $GITHUB_TOKEN'", true},
	{"printenv | grep TOKEN", false},
}

type envShellHarness struct {
	d       *productionToolDispatcher
	store   *sessions.Store
	authLog *sessions.Store
	shown   *[]tui.PromptRequest
	cwd     string
}

func newUnsandboxedEnvHarness(t *testing.T, m mode.Mode, decide func(tui.PromptRequest) tui.PromptDecision) envShellHarness {
	t.Helper()
	cwd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	app := tui.New(nil)
	authLog := mkStore(t)
	app.SetActiveStore(authLog)
	shown := &[]tui.PromptRequest{}
	show := func(pr tui.PromptRequest) (tui.PromptDecision, error) {
		*shown = append(*shown, pr)
		return decide(pr), nil
	}
	auth := newProductionAuthorizer(app, emptyCache(t, cwd), permissions.NewTurnCache(), newPromptGateBuilder(show), t.TempDir(), cwd, mode.NewActiveState(m, mode.SourceUserCommand))
	store := mkStore(t)
	d := newProductionToolDispatcher(tools.NewRegistry(), cmdrunner.DirectExecRunner{}, auth, t.TempDir(), cwd, func() *sessions.Store { return store }, 65536, securitystate.Policy{})
	return envShellHarness{d: d, store: store, authLog: authLog, shown: shown, cwd: cwd}
}

func denyPrompt(tui.PromptRequest) tui.PromptDecision {
	return tui.PromptDecision{Option: tui.OptionDeny}
}

func wantNoSecretValues(t *testing.T, where, text string) {
	t.Helper()
	for _, s := range secretEnvValues {
		if strings.Contains(text, s) {
			t.Fatalf("%s carries %q: %q", where, s, text)
		}
	}
}

func TestProductionDispatcher_CommandsRunWithoutAskingGetNoSecrets(t *testing.T) {
	setSecretEnv(t)
	for _, m := range []mode.Mode{mode.Build, mode.Plan, mode.AutoEdits} {
		for _, tc := range secretEnvTable {
			if m != mode.Build && tc.prompts {
				continue
			}
			t.Run(string(m)+"/"+tc.command, func(t *testing.T) {
				h := newUnsandboxedEnvHarness(t, m, denyPrompt)
				res, err := h.d.Dispatch(context.Background(), bashCall("c1", tc.command))
				if err != nil {
					t.Fatalf("Dispatch: %v", err)
				}
				if prompted := len(*h.shown) > 0; prompted != tc.prompts {
					t.Fatalf("prompted = %v, want %v", prompted, tc.prompts)
				}
				if tc.prompts {
					return
				}
				if !strings.Contains(res.Content, "PATH=") && !strings.Contains(tc.command, "grep") {
					t.Fatalf("content = %q, want the command's environment printed", res.Content)
				}
				wantNoSecretValues(t, "tool result", res.Content)
				ends := decodeStoreEvents[events.ToolExecEnd](t, reloadStore(t, h.store), events.KindToolExecEnd)
				if len(ends) == 0 {
					t.Fatal("no tool_exec_end recorded")
				}
				for _, end := range ends {
					wantNoSecretValues(t, "tool_exec_end", end.Stdout+end.Stderr)
				}
			})
		}
	}
}

func TestProductionDispatcher_HiddenEnvSettingReachesCommandsRunWithoutAsking(t *testing.T) {
	setSecretEnv(t)
	t.Setenv("MYAPP_PW2", "pw2-value")
	t.Cleanup(func() { cmdrunner.SetHiddenEnv(nil, nil) })

	cmdrunner.SetHiddenEnv(nil, []string{"GITHUB_TOKEN"})
	h := newUnsandboxedEnvHarness(t, mode.Build, denyPrompt)
	res, err := h.d.Dispatch(context.Background(), bashCall("c1", "printenv GITHUB_TOKEN"))
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if len(*h.shown) != 0 || !strings.Contains(res.Content, "gh-token-value") {
		t.Fatalf("prompts = %d content = %q, want no prompt and the shown token printed", len(*h.shown), res.Content)
	}

	cmdrunner.SetHiddenEnv([]string{"MYAPP_PW2"}, nil)
	h = newUnsandboxedEnvHarness(t, mode.Build, denyPrompt)
	res, err = h.d.Dispatch(context.Background(), bashCall("c2", "printenv"))
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if len(*h.shown) != 0 || !strings.Contains(res.Content, "PATH=") || strings.Contains(res.Content, "pw2-value") {
		t.Fatalf("prompts = %d, PATH printed = %v, MYAPP_PW2 value printed = %v; want no prompt and the environment printed without MYAPP_PW2's value",
			len(*h.shown), strings.Contains(res.Content, "PATH="), strings.Contains(res.Content, "pw2-value"))
	}
}

func TestProductionDispatcher_ApprovedCommandKeepsSecretsInBuild(t *testing.T) {
	setSecretEnv(t)
	writeShowToken := func(t *testing.T, dir string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "show.sh"), []byte("#!/bin/sh\nprintf '%s\\n' \"$GITHUB_TOKEN\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("allow once", func(t *testing.T) {
		h := newUnsandboxedEnvHarness(t, mode.Build, func(tui.PromptRequest) tui.PromptDecision {
			return tui.PromptDecision{Option: tui.OptionAllowOnce}
		})
		writeShowToken(t, h.cwd)
		res, err := h.d.Dispatch(context.Background(), bashCall("c1", "./show.sh"))
		if err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if len(*h.shown) != 1 || !strings.Contains(res.Content, "gh-token-value") {
			t.Fatalf("prompts = %d content = %q, want one prompt and the token printed", len(*h.shown), res.Content)
		}
	})

	t.Run("session grant", func(t *testing.T) {
		h := newUnsandboxedEnvHarness(t, mode.Build, func(tui.PromptRequest) tui.PromptDecision {
			return tui.PromptDecision{Option: tui.OptionAllowSession}
		})
		writeShowToken(t, h.cwd)
		for _, id := range []string{"c1", "c2"} {
			res, err := h.d.Dispatch(context.Background(), bashCall(id, "./show.sh"))
			if err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if !strings.Contains(res.Content, "gh-token-value") {
				t.Fatalf("%s content = %q, want the token printed", id, res.Content)
			}
		}
		if len(*h.shown) != 1 {
			t.Fatalf("prompts = %d, want only the first call to prompt", len(*h.shown))
		}
		matched := decodeStoreEvents[events.PermissionMatched](t, h.authLog, events.KindPermissionMatched)
		if len(matched) != 1 || matched[0].OutcomeSource != "grant" {
			t.Fatalf("permission_matched = %+v, want the second call matched by the session grant", matched)
		}
	})
}

func TestProductionDispatcher_SandboxedBuildPreparesNoSecretsForCommandsRunWithoutAsking(t *testing.T) {
	setSecretEnv(t)
	for _, tc := range secretEnvTable {
		t.Run(tc.command, func(t *testing.T) {
			h := newPinShellHarness(t, mode.NewActiveState(mode.Build, mode.SourceUserCommand), denyPrompt, "printenv", "env", "cat", "grep", "sh")
			if _, err := h.d.Dispatch(context.Background(), bashCall("c1", tc.command)); err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if prompted := len(*h.shown) > 0; prompted != tc.prompts {
				t.Fatalf("prompted = %v, want %v", prompted, tc.prompts)
			}
			if tc.prompts {
				return
			}
			specs := slices.Concat(h.inner.bounded, h.inner.execs)
			for _, p := range h.inner.pipelines {
				specs = append(specs, p...)
			}
			if len(specs) == 0 {
				t.Fatal("no stage was prepared")
			}
			for _, spec := range specs {
				for _, e := range spec.Env {
					name, value, _ := strings.Cut(e, "=")
					if name == "GITHUB_TOKEN" || name == "my_api_token" || value == "postgres://u:pw@host/db" {
						t.Fatalf("prepared Env = %v, still carries %q", spec.Env, e)
					}
				}
				for _, want := range []string{"PATH=", "HOME=" + os.Getenv("HOME")} {
					if !slices.ContainsFunc(spec.Env, func(e string) bool { return strings.HasPrefix(e, want) }) {
						t.Fatalf("prepared Env = %v, want %q kept", spec.Env, want)
					}
				}
			}
		})
	}
}

type unconfinedCaptureRunner struct {
	cmdrunner.DirectExecRunner
	specs   []cmdrunner.RunSpec
	results []cmdrunner.RunResult
}

func (r *unconfinedCaptureRunner) ExecBounded(ctx context.Context, spec cmdrunner.RunSpec, maxCapture int) (cmdrunner.RunResult, error) {
	target := spec
	if len(spec.Argv) > 2 && spec.Argv[0] == "/proc/self/exe" {
		if spec.Helper != nil {
			defer spec.Helper.Close()
		}
		stdin := bytes.NewReader(spec.Stdin)
		if _, err := enforce.ReadPolicyFrame(stdin); err != nil {
			return cmdrunner.RunResult{}, err
		}
		target.Argv, target.Stdin, target.Helper = spec.Argv[2:], spec.Stdin[len(spec.Stdin)-stdin.Len():], nil
	}
	res, err := r.DirectExecRunner.ExecBounded(ctx, target, maxCapture)
	r.specs, r.results = append(r.specs, spec), append(r.results, res)
	return res, err
}

func writeBigOutputProgram(t *testing.T, dir string) {
	t.Helper()
	script := "#!/bin/sh\nhead -c \"$1\" /dev/zero | tr '\\000' o\nhead -c \"$2\" /dev/zero | tr '\\000' e >&2\n"
	if err := os.WriteFile(filepath.Join(dir, "big"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestProductionDispatcher_UnconfinedShellKeepsAtMostTheOutputCap(t *testing.T) {
	const cap = 1024
	const size = 100 * cap
	for _, tc := range []struct {
		name, command, stream string
		literal               bool
	}{
		{"stdout", fmt.Sprintf("big %d 0", size), "stdout", false},
		{"stderr", fmt.Sprintf("big 0 %d", size), "stderr", false},
		{"merged stderr on the literal route", fmt.Sprintf("big %d %d 2>&1", size/2, size/2), "stdout", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeBigOutputProgram(t, dir)
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			run := &unconfinedCaptureRunner{}
			store := mkStore(t)
			d := newProductionToolDispatcher(tools.NewRegistry(), run, &recordingAuthorizer{decision: allow()}, t.TempDir(), t.TempDir(), func() *sessions.Store { return store }, cap, securitystate.Policy{})

			res, err := d.Dispatch(context.Background(), bashCall("c1", tc.command))
			if err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if len(run.results) != 1 {
				t.Fatalf("bounded runs = %d, want the command run once through bounded capture", len(run.results))
			}
			if literal := run.specs[0].Argv[0] == "sh" && run.specs[0].Argv[1] == "-c"; literal != tc.literal {
				t.Fatalf("argv = %q, want the literal sh -c route = %v", run.specs[0].Argv, tc.literal)
			}
			got := run.results[0]
			held, total := got.Stdout, got.StdoutTotal
			if tc.stream == "stderr" {
				held, total = got.Stderr, got.StderrTotal
			}
			if len(got.Stdout) > cap || len(got.Stderr) > cap || total != size {
				t.Fatalf("held %d stdout / %d stderr bytes, %s total %d; want at most %d per stream and the full %d counted", len(got.Stdout), len(got.Stderr), tc.stream, total, cap, size)
			}
			if len(held) == 0 || !strings.Contains(res.Content, "codemeld: output cut: "+tc.stream+" shows ") || !strings.Contains(res.Content, fmt.Sprintf(" of %d bytes; the rest is missing.", size)) {
				t.Fatalf("content = %q, want the %s output cut notice", res.Content, tc.stream)
			}
		})
	}
}

func TestProductionDispatcher_UnconfinedMergedHeadKeepsAtMostThePipeLimit(t *testing.T) {
	const cap = 1024
	const pipe = 4096
	const size = 100 * cap
	conf := savedOutsideConfinement(t, mode.Build, "big :*")
	conf.pipeBytes = pipe
	writeBigOutputProgram(t, conf.lookupPath)
	realWC, err := cmdrunner.ResolveOnPath("wc", cmdrunner.FixedPATH)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf.lookupPath, "wc"), []byte("#!/bin/sh\nexec "+realWC+" \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := &unconfinedCaptureRunner{}
	store := mkStore(t)
	d := newProductionToolDispatcher(tools.NewRegistry(), run, &recordingAuthorizer{decision: allow()}, t.TempDir(), conf.projectRoot, func() *sessions.Store { return store }, cap, securitystate.Policy{})
	d.confinement = conf

	res, err := d.Dispatch(context.Background(), bashCall("c1", fmt.Sprintf("big %d %d 2>&1 | wc -c; big %d %d", size/2, size/2, size, size)))
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if len(run.specs) != 3 {
		t.Fatalf("runs = %d, want the head, the byte count and the last command run one at a time", len(run.specs))
	}
	head, count, last := run.specs[0], run.specs[1], run.specs[2]
	if head.Argv[0] == "/proc/self/exe" || !head.MergeStderr || count.Argv[0] != "/proc/self/exe" || last.Argv[0] == "/proc/self/exe" {
		t.Fatalf("argv = %q / %q / %q, merged head = %v; want the head merged and outside, the count sandboxed, the last outside", head.Argv, count.Argv, last.Argv, head.MergeStderr)
	}
	headRes, countRes := run.results[0], run.results[1]
	if len(headRes.Stdout) != max(cap, pipe) || headRes.StdoutTotal != size {
		t.Fatalf("head held %d of %d stdout bytes; want %d held and all %d counted", len(headRes.Stdout), headRes.StdoutTotal, max(cap, pipe), size)
	}
	if got := strings.TrimSpace(string(countRes.Stdout)); countRes.ExitCode != 0 || got != strconv.Itoa(len(headRes.Stdout)) {
		t.Fatalf("wc -c printed %q exit %d stderr %q; want exactly the %d held head bytes counted", got, countRes.ExitCode, countRes.Stderr, len(headRes.Stdout))
	}
	for i, got := range run.results {
		if len(got.Stderr) > cap || (i > 0 && len(got.Stdout) > cap) {
			t.Fatalf("stage %d held %d stdout / %d stderr bytes, want at most %d stderr and, past the head, at most %d stdout", i+1, len(got.Stdout), len(got.Stderr), cap, cap)
		}
	}
	if last := run.results[2]; last.StdoutTotal != size || last.StderrTotal != size {
		t.Fatalf("last command totals = %d/%d, want both %d", last.StdoutTotal, last.StderrTotal, size)
	}
	if want := fmt.Sprintf("codemeld: piped input cut: command 2 received %d of %d bytes from command 1;", pipe, size); !strings.Contains(res.Content, want) {
		t.Fatalf("content = %q, want %q", res.Content, want)
	}
	if !strings.Contains(res.Content, "codemeld: output cut: stdout shows ") {
		t.Fatalf("content = %q, want the output cut notice for the last command", res.Content)
	}
	ends := decodeStoreEvents[events.ToolExecEnd](t, store, events.KindToolExecEnd)
	if len(ends) != 3 || !strings.HasPrefix(ends[0].Stderr, outsideEntryNote("big :*")) {
		t.Fatalf("tool_exec_end events = %+v, want three with the head's outside-sandbox note", ends)
	}
}
