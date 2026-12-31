package skills

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/fsutil"
)

const (
	publishInstalled = "installed"
	publishSkipped   = "skipped"
	publishFailed    = "failed"
)

var errPublishExists = errors.New("destination exists")

type PublishItem struct {
	Name, StagedPath string
	Digest           [32]byte
}

type PublishTarget struct {
	Name, Destination, Reason string
}

type PublishOutcome struct {
	Name, Destination, Status, Reason string
}

type PublishResult struct {
	Items               []PublishOutcome
	Changed             bool
	Err, Fatal, Cleanup error
}

// Publication keeps the reviewed folders open, so their inode numbers cannot be reused by a
// substitute before Commit compares them.
type Publication struct {
	Targets []PublishTarget

	home    string
	targets []PublishTarget
	staged  []publishStaged
	above   []*os.File
	missing []string
	pins    map[string]*os.File

	mu           sync.Mutex
	used, closed bool
}

type publishStaged struct {
	PublishItem
	folders []*os.File
}

type publishStop struct{ error }

func PreparePublish(home, projectRoot string, scope Layer, items []PublishItem) (_ *Publication, err error) {
	anchor, err := publishAnchor(home, projectRoot, scope)
	if err != nil {
		return nil, err
	}
	p := &Publication{home: home, pins: map[string]*os.File{}}
	defer func() {
		if err != nil {
			err = errors.Join(err, p.Close())
		}
	}()
	if p.above, err = p.pin(anchor); err != nil {
		return nil, err
	}
	var live *os.File
	parts := []string{".codemeld", "skills"}
	for i, name := range parts {
		dir, err := publishOpen(p.above[len(p.above)-1], name, true)
		if errors.Is(err, fs.ErrNotExist) {
			p.missing = parts[i:]
			live = nil
			break
		}
		if err != nil {
			return nil, err
		}
		p.pins[dir.Name()] = dir
		p.above = append(p.above, dir)
		live = dir
	}

	seen := map[string]bool{}
	for _, item := range items {
		if !validName(item.Name) || seen[item.Name] {
			return nil, fmt.Errorf("%q is not a valid skill name, or it was given twice", item.Name)
		}
		seen[item.Name] = true
		if item.Digest == ([32]byte{}) {
			return nil, fmt.Errorf("the skill %q has no digest", item.Name)
		}
		if !publishClean(item.StagedPath) {
			return nil, fmt.Errorf("the private folder %q is not a full path", item.StagedPath)
		}
		folders, err := p.pin(item.StagedPath)
		if err != nil {
			return nil, err
		}
		if err := publishOwned(folders[len(folders)-1]); err != nil {
			return nil, err
		}
		target := PublishTarget{Name: item.Name, Destination: filepath.Join(anchor, ".codemeld", "skills", item.Name)}
		if live != nil {
			if err := publishAbsent(live, item.Name); err != nil {
				target.Reason = err.Error()
			}
		}
		p.staged = append(p.staged, publishStaged{PublishItem: item, folders: folders})
		p.targets = append(p.targets, target)
	}
	p.Targets = append([]PublishTarget(nil), p.targets...)
	return p, nil
}

func publishAnchor(home, projectRoot string, scope Layer) (string, error) {
	if !publishClean(home) || !publishClean(projectRoot) {
		return "", fmt.Errorf("the home folder %q or the project folder %q is not a full path", home, projectRoot)
	}
	var anchor string
	switch scope {
	case Global:
		anchor = home
	case Project:
		anchor = projectRoot
	default:
		return "", fmt.Errorf("%q is not a place to install skills", scope)
	}
	root := filepath.Join(anchor, ".codemeld", "skills")
	if !RootAllowed(home, root) {
		return "", fmt.Errorf("codemeld does not load skills from %s", root)
	}
	return anchor, nil
}

func publishClean(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path
}

func (p *Publication) pin(path string) (folders []*os.File, err error) {
	for i := 1; i <= len(path); i++ {
		if i < len(path) && path[i] != '/' {
			continue
		}
		part := path[:i]
		dir, ok := p.pins[part]
		if !ok {
			if dir, err = fsutil.OpenDirNoFollow(part); err != nil {
				return nil, err
			}
			p.pins[part] = dir
		}
		folders = append(folders, dir)
	}
	return folders, nil
}

func (p *Publication) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	var errs []error
	for _, dir := range p.pins {
		errs = append(errs, dir.Close())
	}
	return errors.Join(errs...)
}

// Commit works once, even when it refuses the selection. Err is ErrPausesBusy when another codemeld
// holds the lock.
func (p *Publication) Commit(ctx context.Context, names []string) (result PublishResult) {
	p.mu.Lock()
	defer p.mu.Unlock()
	selected, err := p.take(names)
	if err != nil {
		return PublishResult{Err: err}
	}
	run := &publishRun{Publication: p, ctx: ctx, result: &result, copied: newPublishWalk(ctx)}
	if ctx.Err() != nil {
		run.install(selected)
		return result
	}
	_, err = withPauses(p.home, func(*pauses) error {
		run.install(selected)
		return nil
	})
	if err == nil {
		return result
	}
	if errors.Is(err, ErrPauseState) {
		result.Fatal = err
	} else {
		result.Err = err
	}
	for _, i := range selected {
		run.report(i, err)
	}
	return result
}

func (p *Publication) take(names []string) (selected []int, err error) {
	if p.used || p.closed {
		return nil, errors.New("this install was already confirmed or cancelled")
	}
	p.used = true
	if len(names) == 0 {
		return nil, errors.New("no skills were selected")
	}
	wanted := map[string]bool{}
	for _, name := range names {
		if wanted[name] {
			return nil, fmt.Errorf("%q was selected twice", name)
		}
		wanted[name] = true
	}
	for i, target := range p.targets {
		if wanted[target.Name] && target.Reason == "" {
			selected = append(selected, i)
			delete(wanted, target.Name)
		}
	}
	for name := range wanted {
		return nil, fmt.Errorf("%q cannot be installed from this review", name)
	}
	return selected, nil
}

type publishRun struct {
	*Publication
	ctx    context.Context
	result *PublishResult
	copied *publishWalk

	folders     []*os.File
	made        []*os.File
	state, live *os.File
	private     *os.File
	privateName string
}

func (r *publishRun) install(selected []int) {
	defer r.finish()
	for _, i := range selected {
		err := r.stopped()
		if err == nil {
			err = r.item(r.staged[i])
		}
		var stop publishStop
		if errors.As(err, &stop) {
			r.result.Err = stop.error
		}
		r.report(i, err)
	}
}

func (r *publishRun) stopped() error {
	if r.result.Err != nil {
		return r.result.Err
	}
	return r.ctx.Err()
}

func (r *publishRun) report(i int, err error) {
	outcome := PublishOutcome{Name: r.targets[i].Name, Destination: r.targets[i].Destination, Status: publishInstalled}
	switch cancelled := r.ctx.Err(); {
	case err == nil:
	case errors.Is(err, errPublishExists):
		outcome.Status, outcome.Reason = publishSkipped, errPublishExists.Error()
	case cancelled != nil && errors.Is(err, cancelled):
		outcome.Status, outcome.Reason = publishSkipped, "cancelled"
	default:
		outcome.Status, outcome.Reason = publishFailed, err.Error()
	}
	r.result.Items = append(r.result.Items, outcome)
}

func (r *publishRun) finish() {
	if r.private != nil {
		r.uncleaned(publishRemoveEmpty(r.state, r.privateName, r.private, r.stateInPlace))
		_ = r.private.Close()
	}
	closeAll(r.made)
}

func (r *publishRun) uncleaned(err error) {
	r.result.Cleanup = errors.Join(r.result.Cleanup, err)
}

func (r *publishRun) item(staged publishStaged) error {
	if err := r.openRoot(); err != nil {
		return publishStop{err}
	}
	if err := r.inPlace(); err != nil {
		return publishStop{err}
	}
	if err := publishAbsent(r.live, staged.Name); err != nil {
		return err
	}
	if err := samePaths(staged.folders); err != nil {
		return err
	}
	source := staged.folders[len(staged.folders)-1]
	if err := publishOwned(source); err != nil {
		return err
	}
	if r.private == nil {
		if err := r.makePrivate(); err != nil {
			return publishStop{err}
		}
	}
	return r.publish(source, staged)
}

func (r *publishRun) openRoot() error {
	if r.live != nil {
		return nil
	}
	if err := samePaths(r.above); err != nil {
		return err
	}
	r.folders = append(r.folders, r.above...)
	for _, name := range r.missing {
		parent := r.folders[len(r.folders)-1]
		if _, _, _, err := fsutil.EnsureDirAt(parent, name); err != nil {
			return fmt.Errorf("create %s: %w", filepath.Join(parent.Name(), name), err)
		}
		dir, err := publishOpen(parent, name, true)
		if err != nil {
			return err
		}
		r.made = append(r.made, dir)
		r.folders = append(r.folders, dir)
	}
	last := len(r.folders) - 1
	r.state, r.live = r.folders[last-1], r.folders[last]
	return nil
}

func (r *publishRun) inPlace() error {
	if err := samePaths(r.folders); err != nil || r.private == nil {
		return err
	}
	return publishSame(r.state, r.privateName, r.private)
}

func (r *publishRun) stateInPlace() error {
	return samePaths(r.folders[:len(r.folders)-1])
}

func (r *publishRun) publish(source *os.File, staged publishStaged) error {
	name := staged.Name
	if err := unix.Mkdirat(int(r.private.Fd()), name, 0o700); err != nil {
		return &os.PathError{Op: "mkdir", Path: filepath.Join(r.private.Name(), name), Err: err}
	}
	folder, err := publishOpen(r.private, name, true)
	if err != nil {
		return err
	}
	defer func() { _ = folder.Close() }()
	if err := publishOwned(folder); err != nil {
		return err
	}
	r.copied.made = map[publishID]unix.Timespec{}
	live := false
	defer func() {
		if !live {
			r.uncleaned(r.copied.remove(r.private, name, folder, func() error {
				if err := r.stateInPlace(); err != nil {
					return err
				}
				return publishSame(r.state, r.privateName, r.private)
			}))
		}
	}()

	if err := r.copied.tree(source, folder, "", 1); err != nil {
		return err
	}
	if err := publishVerify(r.ctx, folder, staged.Digest); err != nil {
		return err
	}
	if err := r.inPlace(); err != nil {
		return publishStop{err}
	}
	if err := publishSame(r.private, name, folder); err != nil {
		return err
	}
	if err := r.ctx.Err(); err != nil {
		return err
	}
	if err := fsutil.RenameNoReplaceAt(r.private, name, r.live, name); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return errPublishExists
		}
		return &os.LinkError{Op: "rename", Old: folder.Name(), New: filepath.Join(r.live.Name(), name), Err: err}
	}

	live, r.result.Changed = true, true
	unconfirmed := func(err error) error {
		return fmt.Errorf("the skill was moved into place, but codemeld could not confirm that it is still there: %w", err)
	}
	if err := samePaths(r.folders); err != nil {
		return publishStop{unconfirmed(err)}
	}
	if err := publishSame(r.live, name, folder); err != nil {
		return unconfirmed(err)
	}
	return nil
}
