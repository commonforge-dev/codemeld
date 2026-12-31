package skills

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/fsutil"
)

const (
	publishPrefix     = "codemeld-skill-install-"
	publishTries      = 10
	publishMaxEntries = 10_000
	publishMaxDepth   = 16
	publishMaxFile    = 10 << 20
	publishMaxTotal   = 64 << 20
)

var (
	publishFlock  = unix.Flock
	publishMoveAt = unix.Renameat
)

func (r *publishRun) makePrivate() error {
	for range publishTries {
		name := publishPrefix + rand.Text()
		if err := unix.Mkdirat(int(r.state.Fd()), name, 0o700); err != nil {
			return &os.PathError{Op: "mkdir", Path: filepath.Join(r.state.Name(), name), Err: err}
		}
		dir, err := publishOpen(r.state, name, true)
		if err != nil {
			if publishReplaced(err) {
				continue
			}
			r.uncleaned(fmt.Errorf("%s was not removed", filepath.Join(r.state.Name(), name)))
			return err
		}
		if err := publishOwned(dir); err != nil {
			r.uncleaned(fmt.Errorf("%s was not removed", dir.Name()))
			_ = dir.Close()
			return err
		}
		err = publishLock(dir)
		retry := errors.Is(err, unix.EWOULDBLOCK)
		if err == nil {
			err = publishSame(r.state, name, dir)
			retry = err != nil && publishReplaced(err)
		}
		if retry {
			_ = dir.Close()
			continue
		}
		if err != nil {
			r.uncleaned(publishRemoveEmpty(r.state, name, dir, r.stateInPlace))
			_ = dir.Close()
			return err
		}
		r.private, r.privateName = dir, name
		return nil
	}
	return fmt.Errorf("another codemeld process kept removing the temporary folders in %s", r.state.Name())
}

func publishLock(dir *os.File) error {
	for {
		err := publishFlock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		switch {
		case errors.Is(err, unix.EINTR):
		case err == nil, errors.Is(err, unix.ENOSYS), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
			return nil
		default:
			return &os.PathError{Op: "lock", Path: dir.Name(), Err: err}
		}
	}
}

func publishReplaced(err error) bool {
	var errno syscall.Errno
	return !errors.As(err, &errno) || errno == unix.ENOENT || errno == unix.ENOTDIR
}

func publishOwned(dir *os.File) error {
	info, err := dir.Stat()
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is not a folder that only you can open", dir.Name())
	}
	return nil
}

func publishAbsent(dir *os.File, name string) error {
	var st unix.Stat_t
	err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	switch {
	case err == nil:
		return errPublishExists
	case errors.Is(err, fs.ErrNotExist):
		return nil
	}
	return &os.PathError{Op: "lstat", Path: filepath.Join(dir.Name(), name), Err: err}
}

func publishOpen(dir *os.File, name string, asFolder bool) (*os.File, error) {
	f, err := openBeneath(dir, name, asFolder)
	return f, publishOpenError(err)
}

func publishSame(parent *os.File, name string, held *os.File) error {
	return publishOpenError(sameEntry(parent, name, held))
}

func publishOpenError(err error) error {
	var pathErr *os.PathError
	var errno syscall.Errno
	if !errors.As(err, &pathErr) || errors.As(err, &errno) {
		return err
	}
	reason := "it is a link or a mount, and codemeld does not follow those to install a skill"
	if runtime.GOOS != "linux" {
		reason = "codemeld cannot install skills safely on this operating system"
	}
	return &os.PathError{Op: pathErr.Op, Path: pathErr.Path, Err: errors.New(reason)}
}

type publishEntry struct {
	path       string
	folder     bool
	executable bool
	data       []byte
}

type publishID struct{ dev, ino uint64 }

// The modification time tells a file from a replacement that got the inode number of the deleted file.
type publishStat struct {
	id     publishID
	folder bool
	mtime  unix.Timespec
}

type publishWalk struct {
	ctx     context.Context
	entries int
	bytes   int64
	found   []publishEntry
	made    map[publishID]unix.Timespec
}

func newPublishWalk(ctx context.Context) *publishWalk {
	return &publishWalk{ctx: ctx, entries: publishMaxEntries, bytes: publishMaxTotal}
}

func (w *publishWalk) tree(from, to *os.File, prefix string, depth int) error {
	names, err := publishNames(from, w.entries+1)
	switch {
	case err != nil:
		return err
	case len(names) > w.entries:
		return fmt.Errorf("the selected skills have more than %d files and folders", publishMaxEntries)
	case len(names) > 0 && depth > publishMaxDepth:
		return fmt.Errorf("%s is nested more than %d folders deep", filepath.Join(from.Name(), names[0]), publishMaxDepth)
	}
	w.entries -= len(names)
	for _, name := range names {
		if err := w.ctx.Err(); err != nil {
			return err
		}
		if err := w.entry(from, to, name, prefix+name, depth); err != nil {
			return err
		}
	}
	return nil
}

func (w *publishWalk) entry(from, to *os.File, name, path string, depth int) error {
	pin, err := publishOpen(from, name, false)
	if err != nil {
		return err
	}
	defer func() { _ = pin.Close() }()
	info, err := pin.Stat()
	if err != nil {
		return err
	}
	switch {
	case info.IsDir():
		folder, err := publishOpen(from, name, true)
		if err != nil {
			return err
		}
		defer func() { _ = folder.Close() }()
		if err := sameFile(folder, pin); err != nil {
			return err
		}
		if to == nil {
			w.found = append(w.found, publishEntry{path: path, folder: true})
			return w.tree(folder, nil, path+"/", depth+1)
		}
		if err := unix.Mkdirat(int(to.Fd()), name, 0o700); err != nil {
			return &os.PathError{Op: "mkdir", Path: filepath.Join(to.Name(), name), Err: err}
		}
		copied, err := publishOpen(to, name, true)
		if err != nil {
			return err
		}
		defer func() { _ = copied.Close() }()
		if err := publishOwned(copied); err != nil {
			return err
		}
		if err := w.record(copied); err != nil {
			return err
		}
		return w.tree(folder, copied, path+"/", depth+1)
	case info.Mode().IsRegular():
		data, executable, err := w.read(from, name, pin)
		if err != nil {
			return err
		}
		if to == nil {
			w.found = append(w.found, publishEntry{path: path, executable: executable, data: data})
			return nil
		}
		return w.write(to, name, data, executable)
	}
	return fmt.Errorf("%s is not a regular file or a folder", pin.Name())
}

func (w *publishWalk) read(dir *os.File, name string, pin *os.File) ([]byte, bool, error) {
	read, err := fsutil.SnapshotFileAt(dir, name, min(publishMaxFile, w.bytes))
	if errors.Is(err, fsutil.ErrSnapshotTooLarge) {
		if w.bytes < publishMaxFile {
			return nil, false, fmt.Errorf("the selected skills have more than %d MiB of files", publishMaxTotal>>20)
		}
		return nil, false, fmt.Errorf("%s is larger than %d MiB", pin.Name(), publishMaxFile>>20)
	}
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", pin.Name(), err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(pin.Fd()), &st); err != nil {
		return nil, false, &os.PathError{Op: "fstat", Path: pin.Name(), Err: err}
	}
	if !read.Exists || read.Dev != uint64(st.Dev) || read.Ino != uint64(st.Ino) {
		return nil, false, fmt.Errorf("%s was replaced by something else", pin.Name())
	}
	w.bytes -= int64(len(read.Data))
	return read.Data, st.Mode&unix.S_IXUSR != 0, nil
}

func (w *publishWalk) write(dir *os.File, name string, data []byte, executable bool) error {
	path, mode := filepath.Join(dir.Name(), name), uint32(0o600)
	if executable {
		mode = 0o700
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return &os.PathError{Op: "create", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	_, err = f.Write(data)
	return errors.Join(err, w.record(f), f.Close())
}

func (w *publishWalk) record(f *os.File) error {
	st, err := publishStatFile(f)
	if err == nil {
		w.made[st.id] = st.mtime
	}
	return err
}

func publishStatFile(f *os.File) (publishStat, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return publishStat{}, &os.PathError{Op: "fstat", Path: f.Name(), Err: err}
	}
	return publishStat{publishID{uint64(st.Dev), uint64(st.Ino)}, st.Mode&unix.S_IFMT == unix.S_IFDIR, st.Mtim}, nil
}

func publishNames(dir *os.File, limit int) ([]string, error) {
	if _, err := dir.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	names, err := dir.Readdirnames(limit)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	slices.Sort(names)
	return names, nil
}

func publishVerify(ctx context.Context, folder *os.File, want [32]byte) error {
	w := newPublishWalk(ctx)
	if err := w.tree(folder, nil, "", 1); err != nil {
		return err
	}
	slices.SortFunc(w.found, func(a, b publishEntry) int { return strings.Compare(a.path, b.path) })
	marker := false
	hash := sha256.New()
	field := func(data []byte) {
		_, _ = hash.Write(binary.BigEndian.AppendUint64(nil, uint64(len(data))))
		_, _ = hash.Write(data)
	}
	for _, entry := range w.found {
		if entry.folder {
			_, _ = hash.Write([]byte{'d'})
			field([]byte(entry.path))
			continue
		}
		marker = marker || entry.path == skillFile
		kind := byte('f')
		if entry.executable {
			kind = 'x'
		}
		_, _ = hash.Write([]byte{kind})
		field([]byte(entry.path))
		field(entry.data)
	}
	if !marker {
		return fmt.Errorf("the skill has no regular %s file", skillFile)
	}
	if [32]byte(hash.Sum(nil)) != want {
		return errors.New("the skill's files are not the ones that were reviewed")
	}
	return nil
}

func (w *publishWalk) remove(parent *os.File, name string, held *os.File, parentInPlace func() error) error {
	inPlace := func() error {
		if err := parentInPlace(); err != nil {
			return err
		}
		return publishSame(parent, name, held)
	}
	if err := inPlace(); err != nil {
		return err
	}
	names, err := publishNames(held, -1)
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range names {
		errs = append(errs, w.removeEntry(held, name, inPlace))
	}
	if err := inPlace(); err != nil {
		return errors.Join(append(errs, err)...)
	}
	return errors.Join(append(errs, publishRemoveEmpty(parent, name, held, parentInPlace))...)
}

func (w *publishWalk) removeEntry(dir *os.File, name string, inPlace func() error) error {
	pin, err := pinEntry(dir, name)
	if err != nil {
		return publishOpenError(err)
	}
	defer func() { _ = pin.Close() }()
	st, err := publishStatFile(pin)
	if err != nil {
		return err
	}
	if mtime, made := w.made[st.id]; !made || !st.folder && mtime != st.mtime {
		return fmt.Errorf("%s was not removed, because codemeld did not make it, or it changed since", pin.Name())
	}
	if !st.folder {
		if err := inPlace(); err != nil {
			return err
		}
		return publishUnlink(dir, name, pin, 0, inPlace)
	}
	folder, err := publishOpen(dir, name, true)
	if err != nil {
		return err
	}
	defer func() { _ = folder.Close() }()
	if err := sameFile(folder, pin); err != nil {
		return err
	}
	return w.remove(dir, name, folder, inPlace)
}

func publishRemoveEmpty(parent *os.File, name string, held *os.File, parentInPlace func() error) error {
	if err := publishSame(parent, name, held); err != nil {
		return err
	}
	return publishUnlink(parent, name, held, unix.AT_REMOVEDIR, parentInPlace)
}

// publishUnlink first gives the entry a name no other program knows, because Linux cannot delete by
// identity: a replacement is then found by the check and put back. The name is one the sweep removes.
func publishUnlink(dir *os.File, name string, held *os.File, flags int, inPlace func() error) error {
	path, claimed := filepath.Join(dir.Name(), name), publishPrefix+rand.Text()
	if err := publishMoveAt(int(dir.Fd()), name, int(dir.Fd()), claimed); err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	err := publishSame(dir, claimed, held)
	if err == nil {
		err = inPlace()
	}
	if err == nil {
		err = unlinkAt(int(dir.Fd()), claimed, flags)
	}
	if err == nil {
		return nil
	}
	err = fmt.Errorf("%s was not removed: %w", path, err)
	if back := fsutil.RenameNoReplaceAt(dir, claimed, dir, name); back != nil {
		err = errors.Join(err, fmt.Errorf("it is now at %s: %w", filepath.Join(dir.Name(), claimed), back))
	}
	return err
}
