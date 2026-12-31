package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"codemeld.dev/codemeld/internal/skills"
	"codemeld.dev/codemeld/internal/tui"
)

var (
	stageSkills       = skills.StageFolder
	stageGitHubSkills = skills.StageGitHubArchive
	commitSkills      = (*skills.Publication).Commit
	closeStage        = (*skills.Stage).Close
)

type skillInstall struct {
	refresh *skillRefresh
	unswept error
}

func (i *skillInstall) sweep() {
	result := i.refresh.runtime.result
	i.unswept = skills.SweepInstallFolders(result.Home, result.ProjectRoot)
}

type stagedSkills struct {
	stage          *skills.Stage
	source, commit string
}

func (i *skillInstall) fromFolder(input string, failed func(problems []string)) (cancel func(), err error) {
	return i.readFrom(func(ctx context.Context) (stagedSkills, error) {
		result := i.refresh.runtime.result
		stage, err := stageSkills(ctx, result.Home, result.ProjectRoot, input, builtinCommandNames(), i.refresh.runtime.cache.AgentInstructionsMaxFileBytes())
		if err != nil {
			return stagedSkills{}, err
		}
		return stagedSkills{stage: stage, source: stage.Source}, nil
	}, failed)
}

func (i *skillInstall) fromGitHub(request skills.GitHubRequest, consent skills.GitHubConsent, failed func(problems []string)) (cancel func(), err error) {
	return i.readFrom(func(ctx context.Context) (stagedSkills, error) {
		archive, err := skills.FetchGitHubArchive(ctx, request, consent)
		if err != nil {
			return stagedSkills{}, err
		}
		stage, err := stageGitHubSkills(ctx, archive.ZIP, archive.Repo, archive.Folder, builtinCommandNames(), i.refresh.runtime.cache.AgentInstructionsMaxFileBytes())
		folder := "root folder"
		if archive.Folder != "" {
			folder = "folder " + archive.Folder
		}
		return stagedSkills{stage, archive.Owner + "/" + archive.Repo + " at " + archive.Ref + ", " + folder, archive.Commit}, err
	}, failed)
}

func (i *skillInstall) readFrom(stage func(ctx context.Context) (stagedSkills, error), failed func(problems []string)) (cancel func(), err error) {
	r := i.refresh
	op, err := r.begin(false)
	if err != nil {
		return nil, err
	}
	op.kind = skillInstallation
	ctx, cancel := i.untilClosed()
	op.cancelWith(cancel)
	var reviewing bool
	var problems []string
	r.start(op, func() error {
		defer cancel()
		i.sweep()
		staged, err := stage(ctx)
		cleanup, cause := splitCleanup(err)
		op.cleanUpWith(staged.stage, cleanup...)
		if err == nil {
			if reviewing = i.handOff(ctx, func() { i.review(op, staged.stage, staged.source, staged.commit) }); reviewing {
				return nil
			}
		}
		if cause != nil && ctx.Err() == nil {
			problems = append(problems, "Nothing was installed: "+cause.Error())
		}
		problems = append(problems, i.cleanupProblems(op.cleanup())...)
		return op.finish(false, nil)
	}, func(error) {
		if !reviewing {
			failed(problems)
		}
	})
	return cancel, nil
}

func (op *skillOperation) cancelWith(cancel func()) {
	op.refresh.mu.Lock()
	defer op.refresh.mu.Unlock()
	op.cancel = cancel
}

func (op *skillOperation) cleanUpWith(stage *skills.Stage, failed ...error) {
	op.refresh.mu.Lock()
	defer op.refresh.mu.Unlock()
	op.cleanup = sync.OnceValue(func() error {
		errs := append(failed, op.closePublication())
		if stage != nil {
			errs = append(errs, closeStage(stage))
		}
		return errors.Join(errs...)
	})
}

func (op *skillOperation) keep(publication *skills.Publication) bool {
	op.refresh.mu.Lock()
	defer op.refresh.mu.Unlock()
	if op.refresh.quitting {
		return false
	}
	op.publication = publication
	return true
}

func (op *skillOperation) closePublication() error {
	op.refresh.mu.Lock()
	defer op.refresh.mu.Unlock()
	if op.publication != nil {
		op.unclosed = errors.Join(op.unclosed, op.publication.Close())
		op.publication = nil
	}
	return op.unclosed
}

func (i *skillInstall) untilClosed() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-ctx.Done():
		case <-i.refresh.app.Done():
			cancel()
		}
	}()
	return ctx, cancel
}

// handOff returns false when accept did not run and never will, so the caller still owns its files.
func (i *skillInstall) handOff(ctx context.Context, accept func()) bool {
	var settled atomic.Bool
	delivered := make(chan struct{})
	i.refresh.app.RunBackgroundAfterDraw(func() error { return nil }, func(error) {
		defer close(delivered)
		if ctx.Err() == nil && settled.CompareAndSwap(false, true) {
			accept()
		}
	})
	select {
	case <-delivered:
	case <-i.refresh.app.Done():
	}
	return !settled.CompareAndSwap(false, true)
}

// review owns op from here on, and needs op.cleanUpWith(stage) called before. It must run on the event loop.
func (i *skillInstall) review(op *skillOperation, stage *skills.Stage, source, commit string) {
	v := &installReview{install: i, op: op}
	candidates := slices.Clone(stage.Candidates)
	for n, c := range candidates {
		switch {
		case c.Reason != "":
			candidates[n].Reason = cmp.Or(skillSkipReason(skills.Skipped{Path: c.Name, Reason: skills.Reason(c.Reason)}, "", ""), c.Reason)
		case c.StagedPath != "" && c.Digest != [32]byte{}:
			v.items = append(v.items, skills.PublishItem{Name: c.Name, StagedPath: c.StagedPath, Digest: c.Digest})
		}
	}
	i.refresh.app.ReviewSkillInstall(tui.SkillInstall{
		Source: source, Commit: commit, Candidates: candidates,
		Targets: v.targets, Cancel: v.cancel, Confirm: v.confirm,
	})
}

type installReview struct {
	install *skillInstall
	op      *skillOperation
	items   []skills.PublishItem

	mu   sync.Mutex
	over bool
}

func (v *installReview) targets(scope skills.Layer) ([]skills.PublishTarget, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.over {
		return nil, errors.New("this install was already confirmed or cancelled")
	}
	_ = v.op.closePublication()
	result := v.install.refresh.runtime.result
	publication, err := skills.PreparePublish(result.Home, result.ProjectRoot, scope, v.items)
	if err != nil {
		return nil, err
	}
	if !v.op.keep(publication) {
		return nil, errors.Join(errors.New("codemeld is closing"), publication.Close())
	}
	return publication.Targets, nil
}

func (v *installReview) take() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.over {
		return false
	}
	v.over = true
	return true
}

func (v *installReview) cancel(done func(problems []string)) {
	var problems []string
	v.install.refresh.start(v.op, func() error {
		if !v.take() {
			return nil
		}
		problems = v.install.cleanupProblems(v.op.cleanup())
		return v.op.finish(false, nil)
	}, func(error) { done(problems) })
}

func (v *installReview) confirm(names []string, done func(items []skills.PublishOutcome, problems []string)) (cancel func()) {
	ctx, cancel := v.install.untilClosed()
	v.op.cancelWith(cancel)
	var result skills.PublishResult
	var problems []string
	v.install.refresh.start(v.op, func() error {
		defer cancel()
		if !v.take() {
			return nil
		}
		result = commitSkills(v.op.publication, ctx, names)
		v.op.unclosed = errors.Join(v.op.unclosed, result.Cleanup)
		cleanup := v.install.cleanupProblems(v.op.cleanup())
		failed := v.op.finish(result.Changed, result.Fatal)
		switch {
		case errors.Is(result.Err, skills.ErrPausesBusy):
			problems = append(problems, fmt.Sprintf("Nothing was installed: %v; try again", result.Err))
		case result.Err != nil:
			problems = append(problems, "Install stopped: "+result.Err.Error())
		}
		switch {
		case failed != nil && result.Changed:
			problems = append(problems, "Installed but activation failed: "+cmp.Or(errors.Unwrap(failed), failed).Error())
		case failed != nil:
			problems = append(problems, "Nothing was installed; "+failed.Error())
		}
		problems = append(problems, cleanup...)
		return nil
	}, func(error) { done(result.Items, problems) })
	return cancel
}

func (i *skillInstall) cleanupProblems(errs ...error) []string {
	var problems []string
	for _, err := range eachError(append(errs, i.unswept)...) {
		problems = append(problems, "Cleanup failed: "+err.Error())
	}
	return problems
}

func eachError(errs ...error) []error {
	var each []error
	for _, err := range errs {
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			each = append(each, eachError(joined.Unwrap()...)...)
		} else if err != nil {
			each = append(each, err)
		}
	}
	return each
}

// Staging joins what it could not clean up after the error that stopped it.
func splitCleanup(err error) (cleanup []error, cause error) {
	each := eachError(err)
	if len(each) == 0 {
		return nil, nil
	}
	return each[1:], each[0]
}
