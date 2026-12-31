package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/locks"
	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/skills"
	"codemeld.dev/codemeld/internal/tui"
	"codemeld.dev/codemeld/internal/turn"
)

type frameScreen struct {
	tcell.SimulationScreen
	mu    sync.Mutex
	frame string
	drawn chan struct{}
	shown atomic.Pointer[func(frame string)]
}

func (s *frameScreen) Show() {
	s.SimulationScreen.Show()
	s.mu.Lock()
	s.frame = simScreenText(s.SimulationScreen)
	s.mu.Unlock()
	if shown := s.shown.Load(); shown != nil {
		(*shown)(s.latest())
	}
	select {
	case s.drawn <- struct{}{}:
	default:
	}
}

func (s *frameScreen) latest() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.frame
}

type hold struct {
	entered, released chan struct{}
	release           func()
}

func newHold(t *testing.T) *hold {
	h := &hold{entered: make(chan struct{}), released: make(chan struct{})}
	h.release = sync.OnceFunc(func() { close(h.released) })
	t.Cleanup(h.release)
	return h
}

func (h *hold) wait() {
	close(h.entered)
	<-h.released
}

type refreshRun struct {
	t               *testing.T
	app             *tui.App
	screen          *frameScreen
	result          *BootstrapResult
	refresh         *skillRefresh
	settings        string
	global, project string
	turns           sync.WaitGroup

	mu       sync.Mutex
	rounds   []func(provider.Request) []byte
	requests []provider.Request

	scans    atomic.Int32
	unlocked atomic.Int32
	scanHold atomic.Pointer[hold]
	alter    atomic.Pointer[func(*skills.Set)]
	toolHold atomic.Pointer[hold]

	signals        <-chan chan<- os.Signal
	handler        chan<- os.Signal
	stdout, stderr *bytes.Buffer
	onExit         func()
	quit           atomic.Bool
	exits          chan exitState
}

type exitState struct {
	code           int
	stdout, stderr string
}

type holdingDispatcher struct {
	turn.ToolDispatcher
	run *refreshRun
}

func (d holdingDispatcher) Plan(calls []turn.AssembledToolCall, maxConcurrency int) turn.ToolPlan {
	plan := d.ToolDispatcher.Plan(calls, maxConcurrency)
	for i, unit := range plan.Units {
		plan.Units[i].Run = func(ctx context.Context) (turn.ToolResult, error) {
			if h := d.run.toolHold.Swap(nil); h != nil {
				h.wait()
			}
			return unit.Run(ctx)
		}
	}
	return plan
}

func startRefresh(t *testing.T, seed func(r *refreshRun)) *refreshRun {
	t.Helper()
	r := &refreshRun{t: t, screen: &frameScreen{SimulationScreen: tcell.NewSimulationScreen("UTF-8"), drawn: make(chan struct{}, 1)}}
	r.result = childModelResult(t)
	r.settings = SettingsPath(r.result.Home)
	r.global = filepath.Join(r.result.Home, ".codemeld", "skills")
	r.project = filepath.Join(r.result.ProjectRoot, ".codemeld", "skills")
	if seed != nil {
		seed(r)
	}

	scan := scanSkills
	scanSkills = func(result *BootstrapResult, maxFileBytes int) skills.Set {
		r.scans.Add(1)
		lock := pauseFilePath(result.Home) + ".lock"
		if _, err := os.Lstat(lock); err == nil {
			if release, reason, err := locks.TryAcquire(lock); err != nil || reason != locks.ReasonNone {
				t.Errorf("a scan started while the pause file was locked: %s, %v", reason, err)
			} else {
				release()
				r.unlocked.Add(1)
			}
		}
		if h := r.scanHold.Swap(nil); h != nil {
			h.wait()
		}
		set := scan(result, maxFileBytes)
		if alter := r.alter.Swap(nil); alter != nil {
			(*alter)(&set)
		}
		return set
	}
	t.Cleanup(func() { scanSkills = scan })
	build := newSkillRefresh
	newSkillRefresh = func(app *tui.App, turnUnavailable func() bool, compact *compactLease, runtime *skillRuntime, builtins []tui.Command, deps tui.SkillDeps, entry tui.PromptEntrypoint) *skillRefresh {
		r.refresh = build(app, turnUnavailable, compact, runtime, builtins, deps, entry)
		return r.refresh
	}
	t.Cleanup(func() { newSkillRefresh = build })
	t.Cleanup(swapGoTurn(waitableGoTurn(&r.turns)))
	t.Cleanup(swapTurnProviderClient(func(provider.ClientConfig) provider.Client { return r }))
	t.Cleanup(swapToolLoop(func(d turn.Deps, tools turn.ToolDispatcher, n int) *turn.ToolLoop {
		return turn.NewToolLoop(d, holdingDispatcher{ToolDispatcher: tools, run: r}, n)
	}))

	r.signals, r.stdout, r.stderr, r.exits = swapExitSignals(t), &bytes.Buffer{}, swapExitStderr(t), make(chan exitState, 2)
	t.Cleanup(swapExitProcess(func(code int) {
		r.quit.Store(true)
		if r.onExit != nil {
			r.onExit()
		}
		r.exits <- exitState{code, r.stdout.String(), r.stderr.String()}
	}))

	apps, finished := make(chan *tui.App, 1), make(chan error, 1)
	t.Cleanup(swapRunApp(func(a *tui.App) error {
		a.SetScreenFactoryForTest(func() (tcell.Screen, error) { return r.screen, nil })
		apps <- a
		return a.Run()
	}))
	go func() { finished <- StartTUI(context.Background(), r.result, r.stdout) }()
	select {
	case r.app = <-apps:
	case err := <-finished:
		t.Fatalf("StartTUI returned before running the app: %v", err)
	}
	r.handler = <-r.signals
	t.Cleanup(func() {
		if !r.quit.Load() {
			r.app.Stop()
		}
		if err := <-finished; err != nil {
			t.Errorf("StartTUI: %v", err)
		}
		if op := r.refresh.current.Load(); op != nil {
			op.work.Wait()
		}
		r.turns.Wait()
	})
	r.onLoop(func() { r.screen.SetSize(200, 30) })
	if got := r.scans.Swap(0); got != 1 {
		t.Fatalf("startup scanned %d times, want once through the shared scan", got)
	}
	return r
}

func (r *refreshRun) leave(how func(app *tui.App)) {
	go r.app.RunOnEventLoopForTest(func() { how(r.app) })
}

func (r *refreshRun) submitExit() { r.leave(func(app *tui.App) { app.SubmitInput("/exit") }) }

func (r *refreshRun) awaitQuitWait() chan<- os.Signal {
	r.t.Helper()
	select {
	case sigs := <-r.signals:
		return sigs
	case got := <-r.exits:
		r.t.Fatalf("codemeld exited without waiting: %+v", got)
	case <-time.After(10 * time.Second):
		r.t.Fatal("quitting never started to wait")
	}
	return nil
}

func (r *refreshRun) wantNoExit() {
	r.t.Helper()
	select {
	case got := <-r.exits:
		r.t.Fatalf("codemeld exited too early: %+v", got)
	case <-time.After(100 * time.Millisecond):
	}
}

func (r *refreshRun) wantExit(want exitState) {
	r.t.Helper()
	select {
	case got := <-r.exits:
		if got != want {
			r.t.Fatalf("exit = %+v, want %+v", got, want)
		}
	case <-time.After(10 * time.Second):
		r.t.Fatal("codemeld never exited")
	}
}

func (r *refreshRun) savedPauses() string {
	data, err := os.ReadFile(pauseFilePath(r.result.Home))
	var saved bytes.Buffer
	if err := errors.Join(err, json.Compact(&saved, data)); err != nil {
		return err.Error()
	}
	return saved.String()
}

func (r *refreshRun) hint() string { return tui.ResumeHint(r.result.Session.SessionID()) + "\n" }

func swapVar[T any](t *testing.T, at *T, value T) {
	prev := *at
	*at = value
	t.Cleanup(func() { *at = prev })
}

func (r *refreshRun) ChatCompletion(_ context.Context, req provider.Request) (provider.Response, error) {
	r.mu.Lock()
	r.requests = append(r.requests, req)
	if len(r.rounds) == 0 {
		r.mu.Unlock()
		return provider.Response{}, errors.New("unscripted provider round")
	}
	round := r.rounds[0]
	r.rounds = r.rounds[1:]
	r.mu.Unlock()
	return provider.Response{Stream: newStream(round(req))}, nil
}

func (r *refreshRun) script(rounds ...func(provider.Request) []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rounds, r.requests = rounds, nil
}

func (r *refreshRun) sent() []provider.Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.requests)
}

func (r *refreshRun) onLoop(fn func()) {
	r.t.Helper()
	onEventLoop(r.t, r.app, fn)
}

func (r *refreshRun) submit(input string) (accepted bool, notice string) {
	r.t.Helper()
	r.onLoop(func() { accepted, notice = r.app.SubmitInput(input), r.app.NoticeText() })
	return accepted, notice
}

func (r *refreshRun) turn(input string, rounds ...func(provider.Request) []byte) []provider.Request {
	r.t.Helper()
	r.script(rounds...)
	if ok, notice := r.submit(input); !ok {
		r.t.Fatalf("%q was rejected: %s", input, notice)
	}
	r.turns.Wait()
	reqs := r.sent()
	if len(reqs) != len(rounds) {
		r.t.Fatalf("%q ran %d provider rounds, want %d", input, len(reqs), len(rounds))
	}
	return reqs
}

func (r *refreshRun) press(keys ...tcell.Key) {
	for _, k := range keys {
		r.screen.InjectKey(k, 0, tcell.ModNone)
	}
}

func (r *refreshRun) await(what string, cond func(frame string) bool) string {
	r.t.Helper()
	limit := time.After(10 * time.Second)
	for {
		frame := r.screen.latest()
		if cond(frame) {
			return frame
		}
		select {
		case <-r.screen.drawn:
		case <-limit:
			r.t.Fatalf("%s never showed; last screen:\n%s", what, frame)
		}
	}
}

func boxRows(frame, title string) []string {
	lines := strings.Split(frame, "\n")
	if !strings.Contains(lines[0], " "+title+" ") {
		return nil
	}
	var rows []string
	for _, line := range lines[1:] {
		if row := strings.TrimRight(strings.Trim(line, "║"), " "); strings.HasPrefix(line, "║") && row != "" {
			rows = append(rows, row)
		}
	}
	return rows
}

func (r *refreshRun) awaitBox(title string, want ...string) {
	r.t.Helper()
	r.await("the "+title+" box holding\n"+strings.Join(want, "\n"), func(frame string) bool { return slices.Equal(boxRows(frame, title), want) })
}

func (r *refreshRun) awaitRow(row string) []string {
	r.t.Helper()
	return boxRows(r.await("the skills row "+row, func(frame string) bool { return slices.Contains(boxRows(frame, "skills"), row) }), "skills")
}

func (r *refreshRun) open() {
	r.t.Helper()
	if ok, notice := r.submit("/skills"); !ok {
		r.t.Fatalf("/skills was rejected: %s", notice)
	}
	r.awaitRow("Rescan skills")
}

func (r *refreshRun) pressRescan() {
	r.t.Helper()
	rows := boxRows(r.await("the skills list", func(frame string) bool { return boxRows(frame, "skills") != nil }), "skills")
	r.press(tcell.KeyHome)
	for range slices.IndexFunc(rows, func(row string) bool { return strings.HasPrefix(row, "Rescan skills") }) {
		r.press(tcell.KeyDown)
	}
	r.press(tcell.KeyEnter)
}

func (r *refreshRun) closeSkills() {
	r.t.Helper()
	r.press(tcell.KeyEscape)
	r.await("the closed skills list", func(frame string) bool { return boxRows(frame, "skills") == nil })
}

func (r *refreshRun) rescan() []string {
	r.t.Helper()
	r.open()
	r.pressRescan()
	rows := r.awaitRow("Rescan skills - list updated")
	r.closeSkills()
	return rows
}

func (r *refreshRun) managerRows() []string {
	r.t.Helper()
	r.open()
	rows := boxRows(r.screen.latest(), "skills")
	r.closeSkills()
	return rows
}

func (r *refreshRun) settingsRows() []string {
	r.t.Helper()
	if ok, notice := r.submit("/settings"); !ok {
		r.t.Fatalf("/settings was rejected: %s", notice)
	}
	var rows []string
	r.onLoop(func() {
		rows = r.app.SkillModelsPageRowsForTest()
		r.app.HandleEsc()
		r.app.HandleEsc()
	})
	return rows
}

func (r *refreshRun) begin(explicitRescan bool) (*skillOperation, error) {
	r.t.Helper()
	var op *skillOperation
	var err error
	r.onLoop(func() { op, err = r.refresh.begin(explicitRescan) })
	return op, err
}

func (r *refreshRun) mustBegin(explicitRescan bool) *skillOperation {
	r.t.Helper()
	op, err := r.begin(explicitRescan)
	if err != nil {
		r.t.Fatalf("begin(%v): %v", explicitRescan, err)
	}
	return op
}

func (r *refreshRun) wantScans(when string, want int32) {
	r.t.Helper()
	if got := r.scans.Swap(0); got != want {
		r.t.Fatalf("%s: %d scans, want %d", when, got, want)
	}
}

func putSkill(t *testing.T, root, name, header, body string) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("create skill folder: %v", err)
	}
	for file, content := range map[string]string{"SKILL.md": "---\n" + header + "---\n" + body, "extra.txt": "FILE-" + name} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", file, err)
		}
	}
}

func callTool(name, args string) func(provider.Request) []byte {
	return func(provider.Request) []byte { return toolCallsChunk(toolFrag(0, "call_"+name, name, args)) }
}

func loadingRounds(skill string) []func(provider.Request) []byte {
	load := callTool("skill", `{"name":"`+skill+`"}`)
	return []func(provider.Request) []byte{load, callTool("general_agent", `{"instructions":"look"}`), load, finalReply("child done"), finalReply("parent done")}
}

var skillBodyMarker = regexp.MustCompile(`BODY-[A-Z]+`)

type turnSkills struct {
	lines  []string
	tool   bool
	loaded string
}

func toolReply(req provider.Request) string {
	text := lastToolText(req)
	if body := skillBodyMarker.FindString(text); body != "" {
		return body
	}
	return text
}

func observedSkills(t *testing.T, reqs []provider.Request) (parent, child turnSkills) {
	t.Helper()
	if len(reqs) != 5 {
		t.Fatalf("provider rounds = %d, want 5", len(reqs))
	}
	see := func(first, second provider.Request) turnSkills {
		return turnSkills{lines: promptSkillLines(first.Messages[0].Content), tool: slices.Contains(toolNames(first.Tools), "skill"), loaded: toolReply(second)}
	}
	return see(reqs[0], reqs[1]), see(reqs[2], reqs[3])
}

type wantSurfaces struct {
	manager  []string
	tab      string
	sent     string
	settings []string
	turn     turnSkills
}

func (r *refreshRun) assertSurfaces(when string, want wantSurfaces) {
	r.t.Helper()
	if got := r.managerRows(); !slices.Equal(got, want.manager) {
		r.t.Fatalf("%s: manager =\n%s\nwant\n%s", when, strings.Join(got, "\n"), strings.Join(want.manager, "\n"))
	}
	var tab string
	r.onLoop(func() { tab, _ = r.app.PressTab("/dep") })
	if tab != want.tab {
		r.t.Fatalf("%s: Tab completed /dep to %q, want %q", when, tab, want.tab)
	}
	if got := r.settingsRows(); !slices.Equal(got, want.settings) {
		r.t.Fatalf("%s: child model settings = %q, want %q", when, got, want.settings)
	}
	input := "look around"
	if want.sent == "" {
		if ok, notice := r.submit("/deploy to prod"); ok || !strings.HasPrefix(notice, "unknown command: /deploy") {
			r.t.Fatalf("%s: /deploy accepted = %v with notice %q, want an unknown command", when, ok, notice)
		}
	} else {
		input = "/deploy to prod"
	}
	before := slices.Clone(r.result.Session.Records())
	reqs := r.turn(input, loadingRounds("deploy")...)
	if want.sent != "" && lastUserContent(reqs[0]) != want.sent {
		r.t.Fatalf("%s: /deploy sent %q, want %q", when, lastUserContent(reqs[0]), want.sent)
	}
	parent, child := observedSkills(r.t, reqs)
	if !reflect.DeepEqual(parent, want.turn) || !reflect.DeepEqual(child, want.turn) {
		r.t.Fatalf("%s: parent saw %+v and child %+v, want %+v", when, parent, child, want.turn)
	}
	if after := r.result.Session.Records(); len(after) <= len(before) || !reflect.DeepEqual(after[:len(before)], before) {
		r.t.Fatalf("%s: earlier session records changed", when)
	}
}

const (
	noSkillsRow = "No skills are installed. Skills live in ~/.codemeld/skills (every project) and .codemeld/skills (this project)."
	noSkillTool = "no_such_tool: skill"
	fatalRow    = "No skills are active because a skills folder could not be loaded. See Not loaded."
)

func TestStartTUIRescanSkills(t *testing.T) {
	r := startRefresh(t, nil)
	roots := []string{"Global: " + r.global, "Project: " + r.project}
	rows := func(more ...string) []string { return slices.Concat(roots, more) }
	empty := wantSurfaces{manager: rows(noSkillsRow, "Install from folder", "Install from GitHub", "Rescan skills"), tab: "/dep", settings: []string{"(no global skills)"}, turn: turnSkills{loaded: noSkillTool}}
	with := func(description, body, sent string) wantSurfaces {
		return wantSurfaces{
			manager: rows("Install from folder", "Install from GitHub", "Rescan skills", "deploy (global) - active"), tab: "/deploy ", sent: sent, settings: []string{"deploy   main model"},
			turn: turnSkills{lines: []string{"- deploy: " + description}, tool: true, loaded: body},
		}
	}
	current := empty
	r.assertSurfaces("at launch", current)
	history := r.sent()[4].Messages[1:]
	for _, step := range []struct {
		name   string
		change func()
		want   wantSurfaces
	}{
		{"first skill", func() { putSkill(t, r.global, "deploy", "description: First\n", "BODY-ONE $ARGUMENTS") }, with("First", "BODY-ONE", "BODY-ONE to prod")},
		{"edited skill", func() { putSkill(t, r.global, "deploy", "description: Second\n", "BODY-TWO $ARGUMENTS") }, with("Second", "BODY-TWO", "BODY-TWO to prod")},
		{"last skill removed", func() { dropSkills(t, r.global) }, empty},
	} {
		step.change()
		r.assertSurfaces(step.name+" before the rescan", current)
		records := slices.Clone(r.result.Session.Records())
		r.wantScans(step.name+" before the rescan", 0)
		r.rescan()
		r.wantScans(step.name, 1)
		added := r.result.Session.Records()[len(records):]
		if len(added) != 1 || !reflect.DeepEqual(r.result.Session.Records()[:len(records)], records) {
			t.Fatalf("%s: the rescan left %d new records, want only /skills and an unchanged history", step.name, len(added))
		}
		current = step.want
		r.assertSurfaces(step.name, current)
		last := r.sent()
		if got := last[0].Messages[1:]; len(got) <= len(history) || !reflect.DeepEqual(got[:len(history)], history) {
			t.Fatalf("%s: the next request rewrote the conversation sent before", step.name)
		}
		history = last[4].Messages[1:]
	}
}

func TestStartTUIRescanSkills_KeepsNameAndInvocationRules(t *testing.T) {
	r := startRefresh(t, func(r *refreshRun) { r.result.Config["agent_instructions"] = map[string]any{"max_file_bytes": 4096} })
	putSkill(t, r.global, "big", "description: Too big\n", strings.Repeat("x", 4096))
	for _, name := range []string{"help", "new", "7zip"} {
		putSkill(t, r.global, name, "description: About "+name+"\n", "BODY-NAMED")
	}
	putSkill(t, r.project, "manual", "description: By hand\ndisable-model-invocation: true\n", "BODY-MANUAL do $ARGUMENTS now")
	r.rescan()
	if got, want := r.managerRows(), []string{
		"Global: " + r.global, "Project: " + r.project, "Install from folder", "Install from GitHub", "Rescan skills",
		"7zip (global) - active", "manual (project) - active", "Not loaded",
		"  " + r.global + "/big", "    SKILL.md exceeds the configured byte limit",
		"  " + r.global + "/help", "    /help is a built-in command; rename the skill folder and its name",
		"  " + r.global + "/new", "    /new is a built-in command; rename the skill folder and its name",
	}; !slices.Equal(got, want) {
		t.Fatalf("manager =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for typed, want := range map[string]string{"/7": "/7", "/man": "/manual "} {
		var tab string
		r.onLoop(func() { tab, _ = r.app.PressTab(typed) })
		if tab != want {
			t.Fatalf("Tab completed %s to %q, want %q", typed, tab, want)
		}
	}

	file := callTool("skill", `{"name":"manual","file":"extra.txt"}`)
	reqs := r.turn("/manual the  thing", callTool("skill", `{"name":"manual"}`), file, callTool("skill", `{"name":"7zip"}`), finalReply("done"))
	if got := lastUserContent(reqs[0]); got != "BODY-MANUAL do the thing now" {
		t.Fatalf("/manual sent %q, want its expanded body", got)
	}
	if got, want := promptSkillLines(reqs[0].Messages[0].Content), []string{"- 7zip: About 7zip"}; !slices.Equal(got, want) {
		t.Fatalf("prompt lists %q, want %q", got, want)
	}
	if got := toolReply(reqs[3]); got != "BODY-NAMED" {
		t.Fatalf("loading 7zip returned %q, want its body", got)
	}
	if got := lastToolText(reqs[1]); !strings.HasPrefix(got, `automatic loading of skill "manual" is disabled`) {
		t.Fatalf("loading manual returned %q, want a refusal", got)
	}
	if got := lastToolText(reqs[2]); got != "FILE-manual" {
		t.Fatalf("reading a file of manual returned %q, want the file", got)
	}
}

func TestStartTUIRescanSkills_ReappliesChildModelsByGlobalBody(t *testing.T) {
	r := startRefresh(t, func(r *refreshRun) { seedReviewModel(t, r.settings, reviewSkillSHA256) })
	const main, chosen = "openai/gpt-5.5/high chosen=false", "openai/gpt-6/xhigh chosen=true"
	var starts []string
	for _, step := range []struct {
		name   string
		change func()
		row    string
		start  string
	}{
		{"unchanged body", func() { writeSkillBody(t, r.global, "review", reviewSkillBody) }, "review   openai/gpt-6 at xhigh", chosen},
		{"edited body", func() { writeSkillBody(t, r.global, "review", "Review it all") }, "review   openai/gpt-6 at xhigh (skill changed; not applied)", main},
		{"restored body", func() { writeSkillBody(t, r.global, "review", reviewSkillBody) }, "review   openai/gpt-6 at xhigh", chosen},
		{"project copy", func() { writeSkillBody(t, r.project, "review", reviewSkillBody) }, "review   openai/gpt-6 at xhigh (skill not installed)", main},
	} {
		step.change()
		r.rescan()
		if got := r.settingsRows(); !slices.Equal(got, []string{step.row}) {
			t.Fatalf("%s: settings = %q, want %q", step.name, got, step.row)
		}
		r.turn("/review", delegatingTurnRounds()...)
		starts = append(starts, step.start)
		assertChildStarts(t, r.result.Session, starts...)
	}

	const body = "Rate the work"
	dropSkills(t, r.project)
	writeSkillBody(t, r.global, "review", body)
	r.rescan()
	r.onLoop(func() { r.app.SubmitInput("/settings") })
	var notice string
	r.onLoop(func() {
		notice = r.app.SetSkillChildModelForTest("review", "openai/gpt-6 xhigh")
		r.app.HandleEsc()
		r.app.HandleEsc()
	})
	if notice != "child agents of /review run on openai/gpt-6 at xhigh" {
		t.Fatalf("saving a model for the rescanned skill gave %q", notice)
	}
	assertSavedSkillModels(t, r.settings, []any{map[string]any{
		"skill": "review", "sha256": skillDigest(body), "provider": "openai", "id": "gpt-6", "effort": "xhigh",
	}})
}

func TestStartTUIRescanSkills_RefusedWhileOtherWorkRuns(t *testing.T) {
	const turnRunning = "Rescan skills - not available while a turn is running"
	const body = "BODY-ONE $ARGUMENTS"
	seed := func(r *refreshRun) {
		putSkill(t, r.global, "deploy", "description: First\n", body)
		if _, _, err := config.SetSkillChildModel(r.settings, config.SkillChildModel{Skill: "deploy", SHA256: skillDigest(body), Provider: "openai", ID: "gpt-6", Effort: "xhigh"}); err != nil {
			t.Fatalf("save the child model: %v", err)
		}
	}
	blockRound := func(h *hold, round func(provider.Request) []byte) func(provider.Request) []byte {
		return func(req provider.Request) []byte {
			h.wait()
			return round(req)
		}
	}
	for _, name := range []string{"turn", "tool", "child"} {
		t.Run(name, func(t *testing.T) {
			r := startRefresh(t, seed)
			h, rounds := newHold(t), loadingRounds("deploy")
			switch name {
			case "turn":
				rounds[0] = blockRound(h, rounds[0])
			case "tool":
				r.toolHold.Store(h)
			case "child":
				rounds[2] = blockRound(h, rounds[2])
			}
			r.script(append(rounds, loadingRounds("deploy")...)...)
			if ok, notice := r.submit("begin"); !ok {
				t.Fatalf("the turn was rejected: %s", notice)
			}
			<-h.entered
			putSkill(t, r.global, "deploy", "description: Second\n", "BODY-TWO $ARGUMENTS")
			if ok, notice := r.submit("/deploy queued"); !ok {
				t.Fatalf("/deploy was not held: %s", notice)
			}
			r.open()
			r.pressRescan()
			r.awaitRow(turnRunning)
			r.wantScans("while the turn runs", 0)
			h.release()
			r.turns.Wait()

			reqs := r.sent()
			if len(reqs) != 10 || lastUserContent(reqs[5]) != "BODY-ONE queued" {
				t.Fatalf("provider rounds = %d, want the turn and the held /deploy with its first body", len(reqs))
			}
			for i, turnReqs := range [][]provider.Request{reqs[:5], reqs[5:]} {
				want := turnSkills{lines: []string{"- deploy: First"}, tool: true, loaded: "BODY-ONE"}
				if parent, child := observedSkills(t, turnReqs); !reflect.DeepEqual(parent, want) || !reflect.DeepEqual(child, want) {
					t.Fatalf("turn %d: parent saw %+v and child %+v, want %+v", i+1, parent, child, want)
				}
			}
			r.pressRescan()
			r.awaitRow("Rescan skills - list updated")
			r.wantScans("after the turn", 1)
		})
	}

	t.Run("compaction", func(t *testing.T) {
		r := startRefresh(t, seed)
		h := newHold(t)
		r.script(blockRound(h, finalReply("unused")))
		r.open()
		if ok, notice := r.submit("/compact"); !ok {
			t.Fatalf("/compact was rejected: %s", notice)
		}
		<-h.entered
		r.pressRescan()
		r.awaitRow("Rescan skills - not available while compaction is running")
		r.wantScans("while compaction runs", 0)
		h.release()
		r.await("the end of compaction", func(string) bool { return !r.refresh.compact.held() })
		r.pressRescan()
		r.awaitRow("Rescan skills - list updated")
		r.wantScans("after compaction", 1)
	})

	t.Run("another operation", func(t *testing.T) {
		r := startRefresh(t, seed)
		r.open()
		first := r.mustBegin(false)
		r.pressRescan()
		r.awaitRow("Rescan skills - skills are already being updated")
		if ok, notice := r.submit("/compact"); ok || notice != "skills are being updated; your input was kept" {
			t.Fatalf("/compact accepted = %v with notice %q, want a refusal", ok, notice)
		}
		if err := first.finish(false, nil); err != nil {
			t.Fatalf("finish: %v", err)
		}
		r.wantScans("while the other operation runs", 0)

		putSkill(t, r.global, "deploy", "description: Second\n", "BODY-TWO $ARGUMENTS")
		second := r.mustBegin(false)
		if err := first.finish(true, nil); err == nil || err.Error() != "this skills operation has already finished" {
			t.Fatalf("a second finish = %v, want a refusal", err)
		}
		r.wantScans("a stale finish", 0)
		if ok, _ := r.submit("hello"); ok {
			t.Fatal("a stale finish released the operation that followed it")
		}
		if got := r.result.Skills.Loaded[0].Description; got != "First" {
			t.Fatalf("a stale finish published %q", got)
		}
		if err := second.finish(true, nil); err != nil {
			t.Fatalf("finish: %v", err)
		}
		if got := r.result.Skills.Loaded[0].Description; got != "Second" {
			t.Fatalf("the current operation published %q, want Second", got)
		}
	})
}

func TestStartTUIRescanSkills_NoTurnStartsDuringPublication(t *testing.T) {
	const kept = "skills are being updated; your input was kept"
	child := tui.ChildModel{Provider: "openai", ID: "gpt-6", Effort: "xhigh"}
	onLoop := func(submit func(r *refreshRun) bool) func(r *refreshRun) bool {
		return func(r *refreshRun) (accepted bool) {
			r.onLoop(func() { accepted = submit(r) })
			return accepted
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(r *refreshRun)
		try   func(r *refreshRun) bool
		sent  string
	}{
		{name: "normal", try: onLoop(func(r *refreshRun) bool { return r.app.SubmitInput("hello") }), sent: "hello"},
		{name: "slash", try: onLoop(func(r *refreshRun) bool { return r.app.SubmitInput("/deploy now") }), sent: "BODY-TWO now"},
		{name: "literal", try: onLoop(func(r *refreshRun) bool { return r.app.SubmitLiteral("/deploy raw") }), sent: "/deploy raw"},
		{name: "literal child", try: onLoop(func(r *refreshRun) bool { return r.app.SubmitLiteralChild("literal child", child, "") }), sent: "literal child"},
		{name: "confirmed child", try: onLoop(func(r *refreshRun) bool {
			r.app.SubmitInput(childModelPrompt)
			r.app.ConfirmChildModelForTest(true)
			return r.app.InputText() == ""
		}), sent: childModelPrompt},
		{
			name:  "queued",
			setup: func(r *refreshRun) { r.onLoop(func() { r.app.EnqueuePrompt("held prompt") }) },
			try: func(r *refreshRun) (released bool) {
				r.app.TurnEnded("completed")
				r.onLoop(func() { released = !r.app.HasQueuedPrompt() })
				return released
			},
			sent: "held prompt",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := startRefresh(t, func(r *refreshRun) { putSkill(t, r.global, "deploy", "description: First\n", "BODY-ONE $ARGUMENTS") })
			putSkill(t, r.global, "deploy", "description: Second\n", "BODY-TWO $ARGUMENTS")
			if tc.setup != nil {
				tc.setup(r)
			}
			h := newHold(t)
			r.scanHold.Store(h)
			r.script(loadingRounds("deploy")...)
			r.open()
			r.pressRescan()
			<-h.entered
			r.awaitRow("Rescan skills - scanning…")
			r.closeSkills()

			if tc.try(r) {
				t.Fatal("a turn started inside the reservation")
			}
			var notice string
			r.onLoop(func() { notice = r.app.NoticeText() })
			if notice != kept || len(r.sent()) != 0 {
				t.Fatalf("notice = %q after %d provider rounds, want %q and none", notice, len(r.sent()), kept)
			}

			started := make(chan bool)
			go func() {
				for range 100000 {
					if tc.try(r) {
						started <- true
						return
					}
				}
				started <- false
			}()
			h.release()
			if !<-started {
				t.Fatal("no turn started after the publication")
			}
			r.turns.Wait()
			reqs := r.sent()
			if got := lastUserContent(reqs[0]); got != tc.sent {
				t.Fatalf("the turn sent %q, want %q", got, tc.sent)
			}
			want := turnSkills{lines: []string{"- deploy: Second"}, tool: true, loaded: "BODY-TWO"}
			if parent, child := observedSkills(t, reqs); !reflect.DeepEqual(parent, want) || !reflect.DeepEqual(child, want) {
				t.Fatalf("parent saw %+v and child %+v, want %+v", parent, child, want)
			}
			r.wantScans("the rescan", 1)
		})
	}
}

func TestStartTUIRescanSkills_LateCompletionLeavesOtherViewsAlone(t *testing.T) {
	seed := func(r *refreshRun) {
		putSkill(t, r.global, "deploy", "description: First\n", "BODY-ONE")
		putSkill(t, r.global, "zeta", "description: Last\n", "BODY-ZETA")
	}
	startHeld := func(t *testing.T) (*refreshRun, *hold) {
		r := startRefresh(t, seed)
		putSkill(t, r.global, "alpha", "description: Added\n", "BODY-ALPHA")
		h := newHold(t)
		r.scanHold.Store(h)
		r.open()
		r.pressRescan()
		<-h.entered
		r.awaitRow("Rescan skills - scanning…")
		return r, h
	}
	published := func(r *refreshRun, h *hold) {
		h.release()
		r.await("the publication", func(string) bool { return !r.refresh.reserved() })
	}

	t.Run("closed list", func(t *testing.T) {
		r, h := startHeld(t)
		r.closeSkills()
		var opened bool
		r.onLoop(func() { r.app.SeedInput("a draft"); opened = r.app.PressCtrlE() })
		if !opened {
			t.Fatal("the effort picker did not open")
		}
		before := r.screen.latest()
		published(r, h)
		var draft string
		r.onLoop(func() { draft = r.app.InputText() })
		if after := r.screen.latest(); after != before || draft != "a draft" {
			t.Fatalf("draft = %q, screen after the publication:\n%s\nwant the effort picker unchanged:\n%s", draft, after, before)
		}
		r.onLoop(r.app.HandleEsc)
		if got, want := r.managerRows()[2:], []string{"Install from folder", "Install from GitHub", "Rescan skills", "alpha (global) - active", "deploy (global) - active", "zeta (global) - active"}; !slices.Equal(got, want) {
			t.Fatalf("reopened list = %q, want %q", got, want)
		}
	})

	t.Run("open details", func(t *testing.T) {
		r, h := startHeld(t)
		details := func(name, description string) []string {
			return []string{"Name: " + name, "Scope: global", "Status: active", "Description: " + description, "File: " + r.global + "/" + name + "/SKILL.md"}
		}
		r.press(tcell.KeyDown, tcell.KeyDown, tcell.KeyEnter)
		r.awaitBox("skill", details("zeta", "Last")...)
		putSkill(t, r.global, "zeta", "description: Edited\n", "BODY-ZETA")
		published(r, h)
		if got := boxRows(r.screen.latest(), "skill"); !slices.Equal(got, details("zeta", "Last")) {
			t.Fatalf("details after the publication = %q, want them left alone", got)
		}
		r.press(tcell.KeyEscape)
		r.awaitRow("alpha (global) - active")
		r.press(tcell.KeyEnter)
		r.awaitBox("skill", details("zeta", "Edited")...)
	})
}

func TestStartTUIRescanSkills_ScansOncePerChangedOperation(t *testing.T) {
	r := startRefresh(t, func(r *refreshRun) { putSkill(t, r.global, "deploy", "description: First\n", "BODY-ONE") })
	putSkill(t, r.global, "alpha", "description: Global one\n", "BODY-ALPHA")
	putSkill(t, r.project, "beta", "description: Project one\n", "BODY-BETA")
	want := []string{"Install from folder", "Install from GitHub", "Rescan skills - list updated", "alpha (global) - active", "beta (project) - active", "deploy (global) - active"}
	if got := r.rescan()[2:]; !slices.Equal(got, want) {
		t.Fatalf("list after one rescan = %q, want both folders scanned: %q", got, want)
	}
	r.wantScans("a rescan", 1)
	r.rescan()
	r.wantScans("a rescan of unchanged folders", 1)

	installed := func() []string {
		var names []string
		for _, s := range r.result.Skills.Installed {
			names = append(names, s.Name)
		}
		return names
	}
	stateErr := errors.New("the pause list could not be read")
	for _, step := range []struct {
		name      string
		change    func()
		changed   bool
		fatal     error
		scans     int32
		err       string
		installed []string
		active    int
	}{
		{name: "cancelled, failed or no-op without a change", change: func() { dropSkills(t, filepath.Join(r.global, "alpha")) }, installed: []string{"alpha", "beta", "deploy"}, active: 3},
		{name: "several items changed", change: func() { dropSkills(t, r.project) }, changed: true, scans: 1, installed: []string{"deploy"}, active: 1},
		{name: "fatal without a change", change: func() { putSkill(t, r.global, "gamma", "description: G\n", "BODY-GAMMA") }, fatal: stateErr,
			err: "skills are not active: the pause list could not be read", installed: []string{"deploy"}},
		{name: "no-op while disabled", installed: []string{"deploy"}},
		{name: "partial success then fatal", changed: true, fatal: stateErr, scans: 1,
			err: "the change was saved, but skills are not active: the pause list could not be read", installed: []string{"deploy", "gamma"}},
		{name: "repaired by a change", changed: true, scans: 1, installed: []string{"deploy", "gamma"}, active: 2},
		{name: "fatal folder after a change", change: func() {
			if err := os.WriteFile(r.project, nil, 0o644); err != nil {
				t.Fatalf("break the project folder: %v", err)
			}
		}, changed: true, scans: 1, err: "the change was saved, but skills are not active: a skills folder could not be loaded", installed: []string{"deploy", "gamma"}},
	} {
		if step.change != nil {
			step.change()
		}
		op := r.mustBegin(false)
		err := op.finish(step.changed, step.fatal)
		if got := errorText(err); got != step.err {
			t.Fatalf("%s: finish = %q, want %q", step.name, got, step.err)
		}
		r.wantScans(step.name, step.scans)
		if got := installed(); !slices.Equal(got, step.installed) || len(r.result.Skills.Loaded) != step.active {
			t.Fatalf("%s: installed %q with %d active, want %q with %d", step.name, got, len(r.result.Skills.Loaded), step.installed, step.active)
		}
		if ok, notice := r.submit("/help"); !ok {
			t.Fatalf("%s: admission was not released: %s", step.name, notice)
		}
		r.onLoop(r.app.HandleEsc)
	}

	panics := func(*skills.Set) { panic("scan failed") }
	r.alter.Store(&panics)
	op := r.mustBegin(false)
	func() {
		defer func() { _ = recover() }()
		_ = op.finish(true, nil)
		t.Error("the scan did not panic")
	}()
	if r.refresh.reserved() {
		t.Fatal("a panicking scan kept the reservation")
	}

	h := newHold(t)
	r.scanHold.Store(h)
	op = r.mustBegin(false)
	finished := make(chan error, 1)
	go func() { finished <- op.finish(true, nil) }()
	<-h.entered
	r.app.Stop()
	r.quit.Store(true)
	h.release()
	if err := <-finished; errorText(err) != "the change was saved, but skills are not active: codemeld closed before refreshing them" {
		t.Fatalf("finish while closing = %v", err)
	}
	if r.refresh.reserved() {
		t.Fatal("closing kept the reservation")
	}
}

func TestStartTUIRescanSkills_ClosingBeforeTheScanStartsReleasesAdmission(t *testing.T) {
	const scanning = "Rescan skills - scanning…"
	for _, tc := range []struct {
		name  string
		close func(r *refreshRun)
	}{
		{name: "after the rescan was scheduled", close: func(r *refreshRun) {
			shown := func(frame string) {
				if strings.Contains(frame, scanning) {
					r.app.BeginShutdown()
				}
			}
			r.screen.shown.Store(&shown)
		}},
		{name: "before the rescan was scheduled", close: func(r *refreshRun) { r.onLoop(r.app.BeginShutdown) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := startRefresh(t, func(r *refreshRun) { putSkill(t, r.global, "deploy", "description: First\n", "BODY-ONE") })
			putSkill(t, r.global, "deploy", "description: Second\n", "BODY-TWO")
			r.open()
			tc.close(r)
			r.pressRescan()
			r.awaitRow(scanning)
			for limit := time.Now().Add(5 * time.Second); r.refresh.reserved(); time.Sleep(time.Millisecond) {
				if time.Now().After(limit) {
					t.Fatal("closing before the scan started kept the reservation")
				}
			}
			r.wantScans("closing before the scan started", 0)
			if got := r.result.Skills.Loaded[0].Description; got != "First" {
				t.Fatalf("closing before the scan started published %q", got)
			}
		})
	}
}

func TestStartTUIQuit_OnlyExitCommandsWorkDuringARescan(t *testing.T) {
	swapVar(t, &skillQuitLimit, time.Hour)
	held := func(t *testing.T) *refreshRun {
		r := startRefresh(t, putGlobalDeploy(t))
		h := newHold(t)
		r.scanHold.Store(h)
		r.open()
		r.pressRescan()
		<-h.entered
		r.closeSkills()
		return r
	}
	exits := map[string]func(app *tui.App){
		"double Ctrl+C": func(app *tui.App) { app.HandleCtrlC(); app.HandleCtrlC() },
		"Ctrl+D":        (*tui.App).HandleCtrlD,
	}
	for _, input := range []string{"/exit", "/quit", "exit", "quit", "EXIT", "  exit  "} {
		exits[input] = func(app *tui.App) { app.SubmitInput(input) }
	}
	for name, how := range exits {
		t.Run(name, func(t *testing.T) {
			r := held(t)
			r.leave(how)
			r.wantExit(exitState{0, r.hint(), ""})
		})
	}

	r := held(t)
	refused := map[string]func() bool{`literal "exit"`: func() bool { return r.app.SubmitLiteral("exit") }}
	for _, input := range []string{"/exit now", "/quit now", "exit please", "/exits", "/EXIT", `"exit"`, "hello"} {
		refused[input] = func() bool { return r.app.SubmitInput(input) }
	}
	for name, submit := range refused {
		var accepted bool
		var notice string
		r.onLoop(func() { r.app.Notice(""); accepted, notice = submit(), r.app.NoticeText() })
		if accepted || notice != "skills are being updated; your input was kept" || len(r.sent()) != 0 || len(r.exits) != 0 {
			t.Fatalf("%s during a rescan: accepted = %v with %q, %d provider rounds and %d exits", name, accepted, notice, len(r.sent()), len(r.exits))
		}
	}
}

func TestStartTUIQuit_CompactionStillRefusesExit(t *testing.T) {
	r := startRefresh(t, putGlobalDeploy(t))
	h, rounds := newHold(t), loadingRounds("deploy")
	first := rounds[0]
	rounds[0] = func(req provider.Request) []byte {
		h.wait()
		return first(req)
	}
	r.script(rounds...)
	if ok, notice := r.submit("/compact"); !ok {
		t.Fatalf("/compact was rejected: %s", notice)
	}
	<-h.entered
	if ok, notice := r.submit("/exit"); ok || notice != "compaction is running; your input was kept" || len(r.exits) != 0 {
		t.Fatalf("/exit during compaction: accepted = %v with %q and %d exits", ok, notice, len(r.exits))
	}
	h.release()
	r.await("the end of compaction", func(string) bool { return !r.refresh.compact.held() })
}

func TestStartTUIQuit_NothingStartsAfterQuitting(t *testing.T) {
	r := startRefresh(t, putGlobalDeploy(t))
	r.open()
	r.choose("deploy (global) - active")
	r.refresh.quit(io.Discard)
	r.press(tcell.KeyEnter)
	r.awaitDetails("Pause", "Pause deploy (global) - codemeld is closing", "active")
	r.assertPauseFile("a pause after quitting", "")
}

func TestSkillRefresh_AnAbandonedOperationNeverRunsItsWork(t *testing.T) {
	r := startRefresh(t, nil)
	op := r.mustBegin(false)
	op.abandon()
	finished := make(chan error, 1)
	r.refresh.start(op, func() error { t.Error("the abandoned work ran"); return nil }, func(err error) { finished <- err })
	if err := <-finished; err == nil {
		t.Fatal("the abandoned work reported success")
	}
}

func TestStartTUIQuit_WaitsForAPauseToBeSaved(t *testing.T) {
	r := startRefresh(t, putGlobalDeploy(t))
	h := newHold(t)
	t.Cleanup(fsutil.SetSyncFileForTest(func(f *os.File) error {
		if strings.Contains(f.Name(), "skills-paused") {
			h.wait()
		}
		return f.Sync()
	}))
	var saved string
	r.onExit = func() { saved = r.savedPauses() }
	r.open()
	r.choose("deploy (global) - active")
	r.press(tcell.KeyEnter)
	<-h.entered
	r.submitExit()
	r.awaitQuitWait()
	r.wantNoExit()
	h.release()
	r.wantExit(exitState{0, r.hint(), ""})
	if want := `{"global":["deploy"],"projects":{}}`; saved != want {
		t.Fatalf("the pause file held %s at exit, want %s", saved, want)
	}
}

func TestStartTUIQuit_APauseThatNeverEndsIsLeftAtTheLimit(t *testing.T) {
	swapVar(t, &skillQuitLimit, 20*time.Millisecond)
	r := startRefresh(t, putGlobalDeploy(t))
	h := newHold(t)
	r.scanHold.Store(h)
	r.open()
	r.choose("deploy (global) - active")
	r.press(tcell.KeyEnter)
	<-h.entered
	r.submitExit()
	r.wantExit(exitState{0, r.hint(), ""})
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func filesOutsideSkills(t *testing.T, roots ...string) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.Name() == "skills" {
				if entry.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if entry.Type().IsRegular() {
				data, err := os.ReadFile(path)
				files[path] = string(data)
				return err
			}
			return nil
		})
		if err != nil {
			t.Fatalf("list %s: %v", root, err)
		}
	}
	return files
}

func TestStartTUIRescanSkills_DisablesEverythingOnAFatalErrorAndRecovers(t *testing.T) {
	r := startRefresh(t, nil)
	roots := []string{"Global: " + r.global, "Project: " + r.project}
	if got, want := r.rescan(), append(slices.Clone(roots), noSkillsRow, "Install from folder", "Install from GitHub", "Rescan skills - list updated"); !slices.Equal(got, want) {
		t.Fatalf("missing folders gave %q, want %q", got, want)
	}
	tools := toolNames(r.turn("list tools", finalReply("ok"))[0].Tools)
	files := filesOutsideSkills(t, r.result.Home, r.result.ProjectRoot)

	const badSkill = "ZZ[red]BAD"
	badRows := []string{"  " + r.project + "/" + badSkill, "    declared name differs from folder name; rename the folder or the name so they match"}
	putSkill(t, r.global, "deploy", "description: First\n", "BODY-ONE $ARGUMENTS")
	putSkill(t, r.project, badSkill, "name: bad\ndescription: Bad\n", "BODY-BAD")
	active := wantSurfaces{
		manager: slices.Concat(roots, []string{"Install from folder", "Install from GitHub", "Rescan skills", "deploy (global) - active", "Not loaded"}, badRows),
		tab:     "/deploy ", sent: "BODY-ONE to prod", settings: []string{"deploy   main model"},
		turn: turnSkills{lines: []string{"- deploy: First"}, tool: true, loaded: "BODY-ONE"},
	}
	r.rescan()
	r.assertSurfaces("an isolated bad entry", active)

	disabled := func(why string, notLoaded ...string) wantSurfaces {
		return wantSurfaces{
			manager: slices.Concat(roots, []string{why, "Install from folder", "Install from GitHub", "Rescan skills", "deploy (global)", "Not loaded"}, notLoaded),
			tab:     "/dep", settings: []string{"(no global skills)"}, turn: turnSkills{loaded: noSkillTool},
		}
	}
	aside := r.project + "-aside"
	for _, fault := range []struct {
		name          string
		breakIt, mend func()
		want          wantSurfaces
	}{
		{
			name: "fatal folder",
			breakIt: func() {
				if err := errors.Join(os.Rename(r.project, aside), os.WriteFile(r.project, nil, 0o644)); err != nil {
					t.Fatalf("break the project folder: %v", err)
				}
				r.rescan()
			},
			mend: func() {
				if err := errors.Join(os.Remove(r.project), os.Rename(aside, r.project)); err != nil {
					t.Fatalf("repair the project folder: %v", err)
				}
			},
			want: disabled(fatalRow, "  "+r.project, "    the skills folder could not be read"),
		},
		{
			name: "fatal state",
			breakIt: func() {
				if err := r.mustBegin(false).finish(false, errors.New("ZZ-STATE [red]bad[-]\x1b[31m\nlist")); err == nil {
					t.Fatal("a fatal state error reported success")
				}
			},
			mend: func() {},
			want: disabled(`No skills are active: ZZ-STATE [red]bad[-]\x1B[31m\x0Alist`, badRows...),
		},
		{
			name: "refresh error",
			breakIt: func() {
				clash := func(set *skills.Set) {
					set.Loaded = append(set.Loaded, skills.Skill{Name: "help", Description: "ZZ-CLASH", Layer: skills.Global, Body: "BODY-CLASH"})
				}
				r.alter.Store(&clash)
				r.rescan()
			},
			mend: func() {},
			want: disabled(`No skills are active: the skill commands could not be built: registry: duplicate canonical name "help"`, badRows...),
		},
	} {
		fault.breakIt()
		r.assertSurfaces(fault.name, fault.want)
		if ok, notice := r.submit("/help"); !ok {
			t.Fatalf("%s: /help was rejected: %s", fault.name, notice)
		}
		r.onLoop(r.app.HandleEsc)
		fault.mend()
		r.rescan()
		r.assertSurfaces(fault.name+" repaired", active)
	}

	last := r.turn("done", finalReply("ok"))
	want := append(slices.Clone(tools), "skill")
	got := toolNames(last[0].Tools)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("tools = %q, want the launch tools and skill: %q", got, want)
	}
	request, err := json.Marshal(last[0])
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	session, err := os.ReadFile(r.result.Session.Path())
	if err != nil {
		t.Fatalf("read session: %v", err)
	}
	var transcript string
	r.onLoop(func() { transcript = r.app.TranscriptText() })
	for where, text := range map[string]string{"request": string(request), "session": string(session), "transcript": transcript} {
		for _, private := range []string{"ZZ", "Rescan skills", "list updated", "Not loaded", "duplicate canonical name"} {
			if strings.Contains(text, private) {
				t.Errorf("the %s holds %q from the skills manager", where, private)
			}
		}
	}
	if after := filesOutsideSkills(t, r.result.Home, r.result.ProjectRoot); !reflect.DeepEqual(after, files) {
		t.Errorf("files outside the skills folders changed from %v to %v", files, after)
	}
}
