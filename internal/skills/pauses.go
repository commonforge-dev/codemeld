package skills

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/locks"
)

const (
	pausesFile = "skills-paused.json"
	pausesLock = pausesFile + ".lock"
)

var (
	ErrPausesBusy = errors.New("another codemeld process is changing the skill pause file")
	ErrPauseState = errors.New("the skill pause file could not be read or is not valid; no skills are loaded until it is fixed or removed")
)

type pauses struct {
	Global   []string            `json:"global"`
	Projects map[string][]string `json:"projects"`
}

// SetPaused returns true with an error only when the new state is in place but the final folder sync
// failed. Any other error means the change was not saved.
func SetPaused(home, projectRoot string, installation Skill, paused bool) (changed bool, err error) {
	return withPauses(home, func(p *pauses) error {
		p.set(projectRoot, installation.Layer, installation.Name, paused)
		return nil
	})
}

// withPauses holds the lock while fn runs, so fn must not call SetPaused or withPauses.
func withPauses(home string, fn func(p *pauses) error) (changed bool, err error) {
	dir, missing := openStateDir(home)
	if missing {
		if dir, err = createStateDir(home); err != nil {
			return false, fmt.Errorf("create the folder for the skill pause file: %w", err)
		}
	}
	if dir == nil {
		return false, ErrPauseState
	}
	defer func() { _ = dir.Close() }()

	// With no timeout this still makes its one attempt.
	release, reason, err := locks.AcquireAt(dir, pausesLock, 0)
	switch reason {
	case locks.ReasonNone:
	case locks.ReasonLockTimeout:
		return false, ErrPausesBusy
	default:
		return false, fmt.Errorf("lock the skill pause file: %w", err)
	}
	defer release()

	p, bad := readPauses(dir)
	if bad != "" {
		return false, ErrPauseState
	}
	before, err := json.Marshal(p)
	if err != nil {
		return false, fmt.Errorf("encode the skill pause file: %w", err)
	}
	if err := fn(p); err != nil {
		return false, err
	}
	after, err := json.Marshal(p)
	if err != nil {
		return false, fmt.Errorf("encode the skill pause file: %w", err)
	}
	if bytes.Equal(before, after) {
		return false, nil
	}
	if got, ok := decodePauses(after); !ok || !reflect.DeepEqual(got, p) {
		return false, errors.New("the skill or project folder has a name the skill pause file cannot hold")
	}
	if _, _, published, err := fsutil.WriteAtomicReplaceAt(dir, pausesFile, after, 0o600, nil, nil); err != nil {
		return published != nil, fmt.Errorf("save the skill pause file: %w", err)
	}
	return true, nil
}

func loadPauses(home string) (*pauses, Reason) {
	dir, missing := openStateDir(home)
	if missing {
		return &pauses{}, ""
	}
	if dir == nil {
		return &pauses{}, PauseStateUnreadable
	}
	defer func() { _ = dir.Close() }()
	return readPauses(dir)
}

// openStateDir reports a dangling ~/.codemeld link as unreadable, not missing: taking it for missing
// would run skills whose pauses are stored behind the link.
func openStateDir(home string) (dir *os.File, missing bool) {
	path := filepath.Join(home, ".codemeld")
	if _, err := os.Lstat(path); err != nil {
		return nil, errors.Is(err, fs.ErrNotExist)
	}
	dir, err := openVerified(path)
	if err != nil {
		return nil, false
	}
	return dir, false
}

// createStateDir accepts only a real folder: the caller found nothing there, so a link has been put
// there since.
func createStateDir(home string) (*os.File, error) {
	parent, err := openVerified(home)
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	if _, _, _, err := fsutil.EnsureDirAt(parent, ".codemeld"); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(parent.Fd()), ".codemeld", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: ".codemeld", Err: err}
	}
	return os.NewFile(uintptr(fd), ".codemeld"), nil
}

func openVerified(path string) (*os.File, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	validated, err := os.Lstat(resolved)
	if err != nil {
		return nil, err
	}
	root, err := openRoot(resolved)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	if opened, err := dir.Stat(); err != nil || !os.SameFile(validated, opened) {
		_ = dir.Close()
		return nil, fmt.Errorf("%s was replaced while it was being opened", path)
	}
	return dir, nil
}

func readPauses(dir *os.File) (*pauses, Reason) {
	read, err := fsutil.SnapshotFileAt(dir, pausesFile, math.MaxInt64)
	if err != nil {
		return &pauses{}, PauseStateUnreadable
	}
	if !read.Exists {
		return &pauses{Global: []string{}, Projects: map[string][]string{}}, ""
	}
	p, ok := decodePauses(read.Data)
	if !ok {
		return &pauses{}, PauseStateInvalid
	}
	return p, ""
}

// decodePauses walks the members itself because encoding/json accepts duplicate and wrong-case ones.
func decodePauses(data []byte) (*pauses, bool) {
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil, false
	}
	top, ok := members(data)
	if !ok || len(top) != 2 {
		return nil, false
	}
	global, ok := pausedNames(top["global"])
	if !ok {
		return nil, false
	}
	projects, ok := members(top["projects"])
	if !ok {
		return nil, false
	}
	p := &pauses{Global: global, Projects: map[string][]string{}}
	for root, raw := range projects {
		names, ok := pausedNames(raw)
		if !ok || !filepath.IsAbs(root) || filepath.Clean(root) != root {
			return nil, false
		}
		if len(names) > 0 {
			p.Projects[root] = names
		}
	}
	return p, true
}

func members(object []byte) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(object))
	if open, err := dec.Token(); err != nil || open != json.Delim('{') {
		return nil, false
	}
	found := map[string]json.RawMessage{}
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if _, duplicate := found[key]; err != nil || !ok || duplicate {
			return nil, false
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, false
		}
		found[key] = value
	}
	return found, true
}

func pausedNames(array []byte) ([]string, bool) {
	var items []*string
	if err := json.Unmarshal(array, &items); err != nil || items == nil {
		return nil, false
	}
	names := make([]string, 0, len(items))
	for _, item := range items {
		if item == nil || !validName(*item) {
			return nil, false
		}
		names = append(names, *item)
	}
	slices.Sort(names)
	return slices.Compact(names), true
}

func (p *pauses) names(projectRoot string, layer Layer) []string {
	if layer == Global {
		return p.Global
	}
	return p.Projects[projectRoot]
}

func (p *pauses) paused(projectRoot string, layer Layer, name string) bool {
	return slices.Contains(p.names(projectRoot, layer), name)
}

func (p *pauses) set(projectRoot string, layer Layer, name string, paused bool) {
	names := p.names(projectRoot, layer)
	i, found := slices.BinarySearch(names, name)
	switch {
	case found == paused:
		return
	case paused:
		names = slices.Insert(names, i, name)
	default:
		names = slices.Delete(names, i, i+1)
	}
	switch {
	case layer == Global:
		p.Global = names
	case len(names) == 0:
		delete(p.Projects, projectRoot)
	default:
		p.Projects[projectRoot] = names
	}
}
