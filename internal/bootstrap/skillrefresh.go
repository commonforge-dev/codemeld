package bootstrap

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"codemeld.dev/codemeld/internal/skills"
	"codemeld.dev/codemeld/internal/tui"
)

var (
	skillQuitLimit = 5 * time.Second
	removeSkill    = (*skills.UninstallReview).Confirm
)

type skillRefresh struct {
	app             *tui.App
	turnUnavailable func() bool
	compact         *compactLease
	runtime         *skillRuntime
	builtins        []tui.Command
	deps            tui.SkillDeps
	entry           tui.PromptEntrypoint
	submit          tui.SubmitFunc
	failure         string
	current         atomic.Pointer[skillOperation]
	quitOnce        sync.Once

	mu       sync.Mutex
	quitting bool
	// unreported is the last claimed operation whose result has not reached the screen. finish can
	// release an operation during shutdown before quit has reported it.
	unreported *skillOperation
}

type skillOperationKind int

const (
	skillRescan skillOperationKind = iota
	skillPause
	skillUninstall
	skillInstallation
)

type skillOperation struct {
	refresh        *skillRefresh
	explicitRescan bool
	finished       atomic.Bool
	kind           skillOperationKind
	folder         string
	partial        bool

	claimed     bool
	work        sync.WaitGroup
	cancel      func()
	cleanup     func() error
	publication *skills.Publication
	unclosed    error
}

var newSkillRefresh = func(app *tui.App, turnUnavailable func() bool, compact *compactLease, runtime *skillRuntime, builtins []tui.Command, deps tui.SkillDeps, entry tui.PromptEntrypoint) *skillRefresh {
	return &skillRefresh{app: app, turnUnavailable: turnUnavailable, compact: compact, runtime: runtime, builtins: builtins, deps: deps, entry: entry, failure: pauseFailure(runtime.result.Skills)}
}

func (r *skillRefresh) install(reg *tui.Registry) {
	r.submit = tui.NewSubmitFunc(reg, r.app, r.entry)
	r.app.SetRegistry(reg)
}

func (r *skillRefresh) reserved() bool { return r.current.Load() != nil }

func (r *skillRefresh) rescan() error {
	op, err := r.begin(true)
	if err != nil {
		return err
	}
	r.start(op, func() error { return op.finish(false, nil) }, func(error) {})
	return nil
}

func (r *skillRefresh) setPaused(installation skills.Skill, paused bool, done func(error)) error {
	result := r.runtime.result
	if err := r.checkInstalled(installation); err != nil {
		return err
	}
	op, err := r.begin(false)
	if err != nil {
		return err
	}
	op.kind = skillPause
	r.start(op, func() error {
		changed, err := skills.SetPaused(result.Home, result.ProjectRoot, installation, paused)
		var fatal error
		if errors.Is(err, skills.ErrPauseState) {
			fatal = err
		}
		if failed := op.finish(changed, fatal); failed != nil {
			return failed
		}
		switch {
		case changed && err != nil:
			action := "resumed"
			if paused {
				action = "paused"
			}
			return errors.New(action + ", but codemeld could not confirm it was written to the disk. It may be lost if the computer loses power.")
		case errors.Is(err, skills.ErrPausesBusy):
			return fmt.Errorf("not saved: %w; try again", err)
		case err != nil:
			return fmt.Errorf("not saved: %w", err)
		}
		return nil
	}, done)
	return nil
}

func (r *skillRefresh) checkInstalled(installation skills.Skill) error {
	if !slices.ContainsFunc(r.runtime.result.Skills.Installed, func(s skills.Skill) bool {
		return s.Layer == installation.Layer && s.Name == installation.Name && s.Folder == installation.Folder
	}) {
		return errors.New("this skill is no longer installed; nothing was changed")
	}
	return nil
}

func (r *skillRefresh) reviewUninstall(installation skills.Skill) (tui.SkillUninstall, error) {
	if err := r.checkInstalled(installation); err != nil {
		return tui.SkillUninstall{}, err
	}
	op, err := r.begin(false)
	if err != nil {
		return tui.SkillUninstall{}, err
	}
	review, err := skills.PrepareUninstall(r.runtime.result.Home, r.runtime.result.ProjectRoot, installation)
	if err != nil {
		op.abandon()
		return tui.SkillUninstall{}, fmt.Errorf("not deleted: %w", err)
	}
	op.kind, op.folder = skillUninstall, review.Folder
	settled := make(chan struct{})
	release := func() {
		if op.abandon() {
			review.Release()
		}
	}
	go func() {
		select {
		case <-settled:
		case <-r.app.Done():
			release()
		}
	}()
	return tui.SkillUninstall{
		Name: review.Name, Layer: review.Layer, Folder: review.Folder,
		Cancel: func() {
			close(settled)
			release()
		},
		Confirm: func(done func(outcome string, partial bool)) {
			var outcome string
			r.start(op, func() error {
				defer close(settled)
				outcome, op.partial = op.uninstall(review)
				return nil
			}, func(error) { done(outcome, op.partial) })
		},
	}, nil
}

func (op *skillOperation) uninstall(review *skills.UninstallReview) (outcome string, partial bool) {
	changed, complete, err, pauseErr := removeSkill(review)
	var fatal error
	switch {
	case errors.Is(err, skills.ErrPauseState):
		outcome, fatal = "not deleted", err
	case errors.Is(err, skills.ErrPausesBusy):
		outcome = fmt.Sprintf("not deleted: %v; try again", err)
	case !changed:
		outcome = fmt.Sprintf("not deleted: %v", err)
	case !complete:
		outcome = fmt.Sprintf("partly done, and deleted files cannot be restored: %v", err)
	case errors.Is(pauseErr, skills.ErrPauseUnconfirmed):
		outcome = fmt.Sprintf("deleted; %v", pauseErr)
	case pauseErr != nil:
		outcome = fmt.Sprintf("deleted, but its pause could not be removed and applies again if the skill is reinstalled: %v", pauseErr)
	default:
		outcome = "deleted"
	}
	if failed := op.finish(changed, fatal); failed != nil {
		outcome += "; " + failed.Error()
	}
	return outcome, changed && !complete
}

func (r *skillRefresh) start(op *skillOperation, work func() error, done func(error)) {
	started := make(chan struct{})
	r.app.RunBackgroundAfterDraw(func() error {
		close(started)
		if !op.claim() {
			return errors.New("codemeld is closing")
		}
		defer op.work.Done()
		return work()
	}, func(err error) {
		r.mu.Lock()
		if r.unreported == op {
			r.unreported = nil
		}
		r.mu.Unlock()
		done(err)
	})
	go func() {
		select {
		case <-started:
		case <-r.app.Done():
			op.abandon()
		}
	}()
}

func (op *skillOperation) claim() bool {
	r := op.refresh
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.quitting || op.finished.Load() {
		return false
	}
	op.claimed, r.unreported = true, op
	op.work.Add(1)
	return true
}

func (r *skillRefresh) quit(w io.Writer) {
	r.quitOnce.Do(func() { r.settle(w) })
}

func (r *skillRefresh) settle(w io.Writer) {
	r.mu.Lock()
	r.quitting = true
	op := r.current.Load()
	reserved := op != nil
	if !reserved {
		op = r.unreported
	}
	if op == nil || !op.claimed || op.kind == skillRescan {
		r.mu.Unlock()
		return
	}
	cancel := op.cancel
	r.mu.Unlock()

	sigs := make(chan os.Signal, 1)
	notifyExitSignals(sigs)
	defer signal.Stop(sigs)
	say := func(format string, args ...any) { _, _ = fmt.Fprintf(w, "codemeld: "+format+"\n", args...) }
	const unclean = "the skill install did not finish cleaning up; a temporary folder may remain"
	var limit <-chan time.Time
	if op.kind != skillUninstall {
		limit = time.After(skillQuitLimit)
	} else if reserved {
		say("finishing the skill uninstall before exiting; press Ctrl+C to stop it")
	}
	if cancel != nil {
		cancel()
	}
	settled := make(chan error, 1)
	go func() {
		op.work.Wait()
		var err error
		if op.cleanup != nil {
			err = op.cleanup()
		}
		settled <- err
	}()
	for {
		select {
		case err := <-settled:
			if op.partial {
				say("the skill uninstall did not finish; part of %q remains", op.folder)
			}
			if err != nil {
				say(unclean)
			}
			return
		case sig := <-sigs:
			if sig == syscall.SIGHUP {
				continue
			}
		case <-limit:
		}
		switch op.kind {
		case skillUninstall:
			say("the skill uninstall was stopped; part of %q may remain; if it is still listed in /skills, uninstall it again", op.folder)
		case skillInstallation:
			say(unclean)
		}
		return
	}
}

// begin must run on the event loop, where turns start, so none can start between its checks and
// the reservation.
func (r *skillRefresh) begin(explicitRescan bool) (*skillOperation, error) {
	if r.turnUnavailable() {
		return nil, errors.New("not available while a turn is running")
	}
	if r.compact.held() {
		return nil, errors.New("not available while compaction is running")
	}
	op := &skillOperation{refresh: r, explicitRescan: explicitRescan}
	if !r.current.CompareAndSwap(nil, op) {
		return nil, errors.New("skills are already being updated")
	}
	return op, nil
}

// RunBackgroundAfterDraw drops its work when the app closes first, so finish may never be called.
// It returns false once the work is claimed, because the worker then owns what the operation holds.
func (op *skillOperation) abandon() bool {
	r := op.refresh
	r.mu.Lock()
	defer r.mu.Unlock()
	if op.claimed {
		return false
	}
	if op.finished.CompareAndSwap(false, true) {
		r.current.CompareAndSwap(op, nil)
	}
	return true
}

// finish waits for the event loop to publish, so it must not run on the event loop.
func (op *skillOperation) finish(changed bool, fatal error) error {
	if !op.finished.CompareAndSwap(false, true) {
		return errors.New("this skills operation has already finished")
	}
	r := op.refresh
	defer r.current.CompareAndSwap(op, nil)
	scan := op.explicitRescan || changed
	if !scan && fatal == nil {
		return nil
	}

	result := r.runtime.result
	next := result.Skills
	if scan {
		next = scanSkills(result, r.runtime.cache.AgentInstructionsMaxFileBytes())
	}
	var reg *tui.Registry
	if fatal == nil && !next.Fatal {
		reg, fatal = r.registry(next.Loaded)
	}
	failure := ""
	if fatal != nil {
		next.Fatal, failure = true, fatal.Error()
	}
	if next.Fatal {
		reg = tui.MustNewRegistry(r.builtins)
		if fatal == nil {
			failure = pauseFailure(next)
			fatal = errors.New(cmp.Or(failure, "a skills folder could not be loaded"))
		}
	}

	commit := r.runtime.prepare(next)
	published := make(chan struct{})
	r.app.RunBackgroundAfterDraw(func() error { return nil }, func(error) {
		defer close(published)
		commit()
		r.install(reg)
		r.failure = failure
		r.app.RefreshSkillsPicker(result.Skills, skillsView(result), reg, failure)
		r.current.Store(nil)
	})
	select {
	case <-published:
	case <-r.app.Done():
		fatal = errors.New("codemeld closed before refreshing them")
	}
	switch {
	case fatal == nil:
		return nil
	case changed:
		return fmt.Errorf("the change was saved, but skills are not active: %w", fatal)
	}
	return fmt.Errorf("skills are not active: %w", fatal)
}

func (r *skillRefresh) registry(loaded []skills.Skill) (*tui.Registry, error) {
	commands, _ := tui.SkillCommands(loaded, r.deps)
	reg, err := tui.NewRegistry(slices.Concat(r.builtins, commands))
	if err != nil {
		return nil, fmt.Errorf("the skill commands could not be built: %w", err)
	}
	return reg, nil
}
