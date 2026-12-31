package skills

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/fsutil"
)

const (
	stageFolderPrefix = "codemeld-skill-install-"
	stageFolderTries  = 10
)

var (
	stageFlock  = unix.Flock
	stageUID    = os.Geteuid
	stageStatAt = unix.Fstatat
	stageOpenAt = openStageBeneath
	stageMoveAt = unix.Renameat

	sweepNamePattern = regexp.MustCompile(`^` + stageFolderPrefix + `[A-Z2-7]{26,}$`)

	errStageChanged = errors.New("it was changed, moved or replaced while codemeld was using it")
	errStageLinked  = errors.New("it is a link, and codemeld does not follow links to install a skill")
	errStageMounted = errors.New("something is mounted there, and codemeld does not cross mounts to install a skill")
	errStageForeign = errors.New("codemeld did not make it, or it changed since")
	errStageShared  = errors.New("it is not a folder that only you can open")
	errStageTaken   = errors.New("another codemeld kept removing new temporary folders; try again")
)

// Candidate can be published only when StagedPath and Digest are both set.
type Candidate struct {
	RelativePath, Name, Description, StagedPath, Reason string
	Files, Executable                                   []string
	Digest                                              [32]byte
}

type Stage struct {
	Source     string
	Candidates []Candidate

	folder *stageFolder
}

func (s *Stage) Close() error {
	return s.folder.Close()
}

func StageFolder(ctx context.Context, home, projectRoot, input string, reserved map[string]bool, maxFileBytes int) (*Stage, error) {
	source, err := resolveStageInput(home, projectRoot, input)
	if err != nil {
		return nil, err
	}
	return StageTree(ctx, filepath.Base(source), source, reserved, maxFileBytes)
}

func StageTree(ctx context.Context, logicalRoot, sourcePath string, reserved map[string]bool, maxFileBytes int) (*Stage, error) {
	if !filepath.IsAbs(sourcePath) {
		return nil, fmt.Errorf("%q is not an absolute path", sourcePath)
	}
	sourcePath = filepath.Clean(sourcePath)
	tree, err := readStageTree(ctx, sourcePath, nil, maxFileBytes)
	if err != nil {
		return nil, err
	}
	folder, err := newStageFolder()
	if err != nil {
		return nil, err
	}
	if err := folder.fill(ctx, tree, maxFileBytes); err != nil {
		return nil, errors.Join(err, folder.Close())
	}
	return &Stage{Source: sourcePath, Candidates: findStageCandidates(logicalRoot, tree, folder.path, reserved), folder: folder}, nil
}

func resolveStageInput(home, projectRoot, input string) (string, error) {
	if input == "" {
		return "", errors.New("the folder path is empty")
	}
	if filepath.IsAbs(input) {
		return filepath.Clean(input), nil
	}
	anchor, rest := projectRoot, input
	if input == "~" || strings.HasPrefix(input, "~/") {
		anchor, rest = home, input[1:]
	}
	resolved, err := resolveStageAnchor(anchor)
	if err != nil {
		return "", fmt.Errorf("codemeld cannot find the folder %q starts from: %w", input, err)
	}
	return filepath.Join(resolved, rest), nil
}

func resolveStageAnchor(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%q is not an absolute path: %w", path, fs.ErrNotExist)
	}
	return filepath.EvalSymlinks(path)
}

func resolveStageTemp() (string, error) {
	path, err := filepath.Abs(os.TempDir())
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(path)
}

type stageFolder struct {
	path        string
	parent, dir *os.File
	made        stageMade
	once        sync.Once
	err         error
}

type stageID struct{ dev, ino uint64 }

// stageMade maps each entry codemeld made to its modification time, because a file system can give the
// inode number of a deleted file to its replacement. The sweep has no such list and passes nil.
type stageMade map[stageID]unix.Timespec

func (m stageMade) add(f *os.File) error {
	st, err := statStageFile(f)
	if err == nil {
		m[newStageID(st)] = st.Mtim
	}
	return err
}

func (m stageMade) has(st unix.Stat_t) bool {
	at, ok := m[newStageID(st)]
	return m == nil || ok && (stageIsDir(st) || at == st.Mtim)
}

func newStageID(st unix.Stat_t) stageID {
	return stageID{uint64(st.Dev), uint64(st.Ino)}
}

func newStageFolder() (*stageFolder, error) {
	path, err := resolveStageTemp()
	if err != nil {
		return nil, err
	}
	parent, err := fsutil.OpenDirNoFollow(path)
	if err != nil {
		return nil, err
	}
	for range stageFolderTries {
		var dir *os.File
		if dir, err = makeLockedStageDir(parent, stageFolderPrefix+rand.Text()); err == nil {
			return &stageFolder{path: dir.Name(), parent: parent, dir: dir, made: stageMade{}}, nil
		}
		if !errors.Is(err, errStageTaken) {
			break
		}
	}
	return nil, errors.Join(err, parent.Close())
}

func (f *stageFolder) fill(ctx context.Context, tree []*stageNode, maxFileBytes int) error {
	inPlace := stageInPlace(func() error { return samePaths([]*os.File{f.parent}) }, f.parent, f.dir)
	if err := writeStageTree(ctx, f.dir, tree, f.made, inPlace); err != nil {
		return err
	}
	written, err := readStageTree(ctx, f.path, f.made, maxFileBytes)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(written, tree) {
		return &os.PathError{Op: "read", Path: f.path, Err: errStageChanged}
	}
	return inPlace()
}

func stageInPlace(parentInPlace func() error, parent, dir *os.File) func() error {
	return func() error {
		if err := parentInPlace(); err != nil {
			return err
		}
		return checkStageDir(parent, dir)
	}
}

func (f *stageFolder) Close() error {
	f.once.Do(func() {
		f.err = errors.Join(removeStageFolder(f.parent, f.dir, f.made), f.dir.Close(), f.parent.Close())
	})
	return f.err
}

func makeLockedStageDir(parent *os.File, name string) (*os.File, error) {
	if err := mkdirStage(parent, name); err != nil {
		return nil, err
	}
	dir, err := openNewStageDir(parent, name)
	if errors.Is(err, errStageChanged) {
		return nil, errStageTaken
	}
	if err != nil {
		return nil, errors.Join(err, fmt.Errorf("the temporary folder %s was not removed", filepath.Join(parent.Name(), name)))
	}
	err = lockStageFolder(dir)
	if err == nil || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) {
		err = checkStageDir(parent, dir)
	}
	switch {
	case err == nil:
		return dir, nil
	case errors.Is(err, unix.EWOULDBLOCK), errors.Is(err, errStageChanged):
		_ = dir.Close()
		return nil, errStageTaken
	}
	return nil, errors.Join(err, removeStageFolder(parent, dir, stageMade{}), dir.Close())
}

func makeStageDir(parent *os.File, name string, made stageMade) (*os.File, error) {
	if err := mkdirStage(parent, name); err != nil {
		return nil, err
	}
	dir, err := openNewStageDir(parent, name)
	if err != nil {
		return nil, err
	}
	if err := made.add(dir); err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}

func mkdirStage(parent *os.File, name string) error {
	if err := unix.Mkdirat(int(parent.Fd()), name, 0o700); err != nil {
		return &os.PathError{Op: "mkdir", Path: filepath.Join(parent.Name(), name), Err: err}
	}
	return nil
}

func openNewStageDir(parent *os.File, name string) (*os.File, error) {
	found, err := statStageEntry(parent, name)
	if err != nil {
		return nil, err
	}
	dir, err := openStageEntry(parent, name, found)
	if err != nil {
		return nil, err
	}
	opened, err := statStageFile(dir)
	if err == nil {
		err = checkStagePrivate(dir.Name(), opened)
	}
	if err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}

func checkStagePrivate(path string, st unix.Stat_t) error {
	if !stageIsDir(st) || int(st.Uid) != stageUID() || st.Mode&0o077 != 0 {
		return &os.PathError{Op: "open", Path: path, Err: errStageShared}
	}
	return nil
}

func lockStageFolder(dir *os.File) error {
	for {
		err := stageFlock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EINTR) {
			return &os.PathError{Op: "lock", Path: dir.Name(), Err: err}
		}
	}
}

// SweepInstallFolders treats an unlocked folder as left over, because the kernel drops the lock when
// the codemeld that made it dies.
func SweepInstallFolders(home, projectRoot string) error {
	var errs []error
	var parents []string
	temp, err := resolveStageTemp()
	if err == nil {
		parents = append(parents, temp)
	} else if !stageMissing(err) {
		errs = append(errs, err)
	}
	for _, anchor := range []string{home, projectRoot} {
		resolved, err := resolveStageAnchor(anchor)
		if err == nil {
			parents = append(parents, filepath.Join(resolved, ".codemeld"))
		} else if !stageMissing(err) {
			errs = append(errs, err)
		}
	}
	slices.Sort(parents)
	for _, path := range slices.Compact(parents) {
		errs = append(errs, sweepParent(path))
	}
	return errors.Join(errs...)
}

func sweepParent(path string) error {
	parent, err := fsutil.OpenDirNoFollow(path)
	if stageMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	names, err := parent.Readdirnames(-1)
	errs := []error{err}
	for _, name := range names {
		if sweepNamePattern.MatchString(name) {
			errs = append(errs, sweepFolder(parent, name))
		}
	}
	return errors.Join(errs...)
}

func sweepFolder(parent *os.File, name string) error {
	found, err := statStageEntry(parent, name)
	if errors.Is(err, errStageChanged) {
		return nil
	}
	if err != nil {
		return err
	}
	if !stageIsDir(found) || int(found.Uid) != stageUID() {
		return nil
	}
	dir, err := openStageEntry(parent, name, found)
	if errors.Is(err, errStageChanged) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	if lockStageFolder(dir) != nil || checkStageDir(parent, dir) != nil {
		return nil
	}
	return removeStageFolder(parent, dir, nil)
}

func removeStageFolder(parent, dir *os.File, made stageMade) error {
	held, err := statStageFile(dir)
	if err == nil {
		err = removeStageDir(parent, dir, held, made, func() error { return samePaths([]*os.File{parent}) })
	}
	if err != nil {
		return fmt.Errorf("remove the temporary folder %s: %w", dir.Name(), err)
	}
	return nil
}

func removeStageDir(parent, dir *os.File, held unix.Stat_t, made stageMade, parentInPlace func() error) error {
	inPlace := stageInPlace(parentInPlace, parent, dir)
	err := inPlace()
	if err == nil {
		err = removeStageContents(dir, held, made, inPlace)
	}
	if err == nil {
		err = inPlace()
	}
	if err != nil {
		if now, statErr := statStageFile(dir); statErr == nil && now.Nlink == 0 {
			return nil
		}
		return err
	}
	return unlinkStageEntry(parent, filepath.Base(dir.Name()), held, parentInPlace)
}

func removeStageContents(dir *os.File, held unix.Stat_t, made stageMade, inPlace func() error) error {
	names, err := dir.Readdirnames(-1)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, name := range names {
		if err := removeStageEntry(dir, name, held, made, inPlace); err != nil {
			return err
		}
	}
	return nil
}

func removeStageEntry(dir *os.File, name string, held unix.Stat_t, made stageMade, inPlace func() error) error {
	found, err := statStageEntry(dir, name)
	if errors.Is(err, errStageChanged) {
		return nil
	}
	if err != nil {
		return err
	}
	path := filepath.Join(dir.Name(), name)
	if found.Dev != held.Dev {
		return &os.PathError{Op: "remove", Path: path, Err: errStageMounted}
	}
	if !made.has(found) {
		return &os.PathError{Op: "remove", Path: path, Err: errStageForeign}
	}
	if !stageIsDir(found) {
		if err := inPlace(); err != nil {
			return err
		}
		return unlinkStageEntry(dir, name, found, inPlace)
	}
	if err := checkStagePrivate(path, found); err != nil {
		return err
	}
	child, err := openStageEntry(dir, name, found)
	if err != nil {
		return err
	}
	defer func() { _ = child.Close() }()
	return removeStageDir(dir, child, found, made, inPlace)
}

// unlinkStageEntry first gives the entry a name no other program knows, because no system call deletes
// by identity: a replacement is then found by the check and put back, or kept under the new name.
func unlinkStageEntry(dir *os.File, name string, want unix.Stat_t, inPlace func() error) error {
	path, claimed := filepath.Join(dir.Name(), name), stageFolderPrefix+rand.Text()
	err := stageMoveAt(int(dir.Fd()), name, int(dir.Fd()), claimed)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	flags := 0
	if stageIsDir(want) {
		flags = unix.AT_REMOVEDIR
	}
	now, err := statStageEntry(dir, claimed)
	if err == nil && (!sameStageEntry(now, want) || flags == 0 && now.Mtim != want.Mtim) {
		err = errStageChanged
	}
	if err == nil {
		if err = inPlace(); err != nil {
			err = fmt.Errorf("the folder holding it was moved or replaced: %w", err)
		}
	}
	if err == nil {
		err = unlinkAt(int(dir.Fd()), claimed, flags)
	}
	if err == nil {
		return nil
	}
	err = &os.PathError{Op: "remove", Path: path, Err: err}
	if back := putBackStageEntry(dir, claimed, name); back != nil {
		err = errors.Join(err, fmt.Errorf("it is now at %s: %w", filepath.Join(dir.Name(), claimed), back))
	}
	return err
}

// putBackStageEntry needs a second way because RenameNoReplaceAt fails on macOS, FreeBSD and some file
// systems. Linkat refuses a name in use; a folder has no such call, so it keeps its claimed name.
func putBackStageEntry(dir *os.File, claimed, name string) error {
	err := fsutil.RenameNoReplaceAt(dir, claimed, dir, name)
	if err == nil || errors.Is(err, fs.ErrExist) {
		return err
	}
	now, statErr := statStageEntry(dir, claimed)
	if statErr != nil {
		return statErr
	}
	if stageIsDir(now) {
		return err
	}
	fd := int(dir.Fd())
	if err := unix.Linkat(fd, claimed, fd, name, 0); err != nil {
		return err
	}
	return unlinkAt(fd, claimed, 0)
}

func statStageFile(f *os.File) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return st, &os.PathError{Op: "stat", Path: f.Name(), Err: err}
	}
	return st, nil
}

func statStageEntry(dir *os.File, name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := stageStatAt(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, fs.ErrNotExist) {
		err = errStageChanged
	}
	if err != nil {
		return st, &os.PathError{Op: "stat", Path: filepath.Join(dir.Name(), name), Err: err}
	}
	return st, nil
}

func openStageEntry(dir *os.File, name string, found unix.Stat_t) (*os.File, error) {
	path := filepath.Join(dir.Name(), name)
	parent, err := statStageFile(dir)
	if err != nil {
		return nil, err
	}
	if found.Dev != parent.Dev {
		return nil, &os.PathError{Op: "open", Path: path, Err: errStageMounted}
	}
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if stageIsDir(found) {
		flags |= unix.O_DIRECTORY
	} else {
		flags |= unix.O_NONBLOCK
	}
	fd, err := stageOpenAt(int(dir.Fd()), name, flags)
	switch {
	case stageMissing(err):
		err = errStageChanged
	case errors.Is(err, unix.EXDEV):
		err = errStageMounted
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	opened, err := statStageFile(f)
	if err == nil && !sameStageEntry(opened, found) {
		err = &os.PathError{Op: "open", Path: path, Err: errStageChanged}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func checkStageDir(parent, dir *os.File) error {
	held, err := statStageFile(dir)
	if err != nil {
		return err
	}
	now, err := statStageEntry(parent, filepath.Base(dir.Name()))
	if err != nil {
		return err
	}
	if !sameStageEntry(now, held) {
		return &os.PathError{Op: "open", Path: dir.Name(), Err: errStageChanged}
	}
	return nil
}

func sameStageEntry(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode&unix.S_IFMT == b.Mode&unix.S_IFMT
}

func stageIsDir(st unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFDIR
}

// stageMissing includes EMLINK because FreeBSD reports a link refused by O_NOFOLLOW that way.
func stageMissing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK)
}
