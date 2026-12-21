package sessions

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/ids"
)

var openSessionRoot = os.OpenRoot

func OpenByID(home, currentFolder, id string, validatePayload PayloadValidator) (path string, sess *Session, err error) {
	if !ids.IsValidSessionID(id) {
		return "", nil, fmt.Errorf("codemeld: %q is not a valid session id", id)
	}
	sessionsRoot := SessionRoot(home)
	rootDir, closeRoot, err := openRootDir(sessionsRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, fmt.Errorf("codemeld: session %s not found in any session folder", id)
	}
	if err != nil {
		return "", nil, fmt.Errorf("codemeld: cannot open %s: %w", sessionsRoot, err)
	}
	defer closeRoot()

	name := id + ".json"
	current := FolderDirName(currentFolder)
	snap, err := snapshotInFolder(rootDir, current, name)
	if err != nil {
		return "", nil, fmt.Errorf("codemeld: session %s cannot be read: %w", filepath.Join(sessionsRoot, current, name), err)
	}
	folder := current
	if !snap.Exists {
		folder, snap, err = findInOtherFolders(rootDir, sessionsRoot, current, name)
		if err != nil {
			return "", nil, err
		}
		if !snap.Exists {
			return "", nil, fmt.Errorf("codemeld: session %s not found in any session folder", id)
		}
	}

	path = filepath.Join(sessionsRoot, folder, name)
	sess, _, err = parseSession(path, snap.Data, ReaderSupportedVersion)
	if err != nil {
		var ve *VersionError
		if errors.As(err, &ve) {
			return "", nil, ve
		}
		return "", nil, fmt.Errorf("codemeld: session %s cannot be parsed: %s", path, err)
	}
	if verr := ValidateRecordStream(sess.Records); verr != nil {
		return "", nil, fmt.Errorf("codemeld: session %s cannot be loaded: %s", path, verr)
	}
	if perr := ValidateEventPayloads(sess.Records, validatePayload); perr != nil {
		return "", nil, fmt.Errorf("codemeld: session %s cannot be loaded: %s", path, perr)
	}
	return path, sess, nil
}

func findInOtherFolders(rootDir *os.File, sessionsRoot, current, name string) (string, fsutil.FileSnapshot, error) {
	entries, err := readDirSorted(rootDir)
	if err != nil {
		return "", fsutil.FileSnapshot{}, fmt.Errorf("codemeld: cannot enumerate %s: %w", sessionsRoot, err)
	}
	var hits []string
	var found fsutil.FileSnapshot
	for _, e := range entries {
		if !e.IsDir() || e.Name() == current {
			continue
		}
		dir, derr := openFolderDir(rootDir, e.Name())
		if derr != nil {
			continue
		}
		snap, serr := fsutil.SnapshotFileAt(dir, name, math.MaxInt64)
		_ = dir.Close()
		if serr != nil {
			return "", fsutil.FileSnapshot{}, fmt.Errorf("codemeld: session %s cannot be read: %w", filepath.Join(sessionsRoot, e.Name(), name), serr)
		}
		if snap.Exists {
			hits = append(hits, e.Name())
			found = snap
		}
	}
	if len(hits) > 1 {
		dirs := make([]string, len(hits))
		for i, h := range hits {
			dirs[i] = filepath.Join(sessionsRoot, h)
		}
		return "", fsutil.FileSnapshot{}, fmt.Errorf("codemeld: session %s is in more than one session folder, refusing to choose: %s",
			strings.TrimSuffix(name, ".json"), strings.Join(dirs, ", "))
	}
	if len(hits) == 0 {
		return "", fsutil.FileSnapshot{}, nil
	}
	return hits[0], found, nil
}

func snapshotInFolder(rootDir *os.File, folder, name string) (fsutil.FileSnapshot, error) {
	dir, err := openFolderDir(rootDir, folder)
	if errors.Is(err, fs.ErrNotExist) {
		return fsutil.FileSnapshot{}, nil
	}
	if err != nil {
		return fsutil.FileSnapshot{}, err
	}
	defer func() { _ = dir.Close() }()
	return fsutil.SnapshotFileAt(dir, name, math.MaxInt64)
}

func ListSafe(home, currentFolder string, all bool) ([]ListEntry, []ListAllSkip, error) {
	sessionsRoot := SessionRoot(home)
	rootDir, closeRoot, err := openRootDir(sessionsRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, &ResumeListEnumerateError{Subdir: sessionsRoot, Category: fserrors.CategorizeErrno(err)}
	}
	defer closeRoot()

	if !all {
		name := FolderDirName(currentFolder)
		dir, err := openFolderDir(rootDir, name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil, nil, nil
		case err != nil:
			var st unix.Stat_t
			if unix.Fstatat(int(rootDir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return nil, []ListAllSkip{{Dir: name}}, nil
			}
			return nil, nil, &ResumeListEnumerateError{Subdir: filepath.Join(sessionsRoot, name), Category: fserrors.CategorizeErrno(err)}
		}
		defer func() { _ = dir.Close() }()
		recorded, _, err := readSidecar(dir)
		if err != nil {
			return nil, []ListAllSkip{{Dir: name}}, nil
		}
		list, skipped, err := scanSafeFolder(dir, filepath.Join(sessionsRoot, name), recorded)
		if err != nil {
			return nil, nil, &ResumeListEnumerateError{Subdir: filepath.Join(sessionsRoot, name), Category: fserrors.CategorizeErrno(err)}
		}
		var skips []ListAllSkip
		for _, id := range skipped {
			skips = append(skips, ListAllSkip{Dir: name, ID: id, Folder: currentFolder})
		}
		slices.SortFunc(list, compareListEntries)
		return list, skips, nil
	}

	entries, err := readDirSorted(rootDir)
	if err != nil {
		return nil, nil, &ResumeListEnumerateError{Subdir: sessionsRoot, Category: fserrors.CategorizeErrno(err)}
	}
	var merged []ListEntry
	var skips []ListAllSkip
	for _, e := range entries {
		if !e.IsDir() {
			skips = append(skips, ListAllSkip{Dir: e.Name()})
			continue
		}
		recorded, list, skipped, ok := scanSafeFolderAt(rootDir, sessionsRoot, e.Name())
		if !ok {
			skips = append(skips, ListAllSkip{Dir: e.Name()})
			continue
		}
		for _, id := range skipped {
			skips = append(skips, ListAllSkip{Dir: e.Name(), ID: id, Folder: recorded})
		}
		merged = append(merged, list...)
	}
	result, skips := dedupeListEntries(merged, skips)
	return result, skips, nil
}

func scanSafeFolderAt(rootDir *os.File, sessionsRoot, name string) (string, []ListEntry, []string, bool) {
	dir, err := openFolderDir(rootDir, name)
	if err != nil {
		return "", nil, nil, false
	}
	defer func() { _ = dir.Close() }()
	recorded, present, err := readSidecar(dir)
	if err != nil || !present {
		return "", nil, nil, false
	}
	list, skipped, err := scanSafeFolder(dir, filepath.Join(sessionsRoot, name), recorded)
	if err != nil {
		return "", nil, nil, false
	}
	return recorded, list, skipped, true
}

func scanSafeFolder(dir *os.File, dirPath, recorded string) ([]ListEntry, []string, error) {
	entries, err := readDirSorted(dir)
	if err != nil {
		return nil, nil, err
	}
	var list []ListEntry
	var skipped []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		entry, serr := scanSafeCandidate(dir, id, filepath.Join(dirPath, name))
		if serr != nil || entry.Folder != recorded {
			skipped = append(skipped, id)
			continue
		}
		list = append(list, entry)
	}
	return list, skipped, nil
}

func scanSafeCandidate(dir *os.File, id, path string) (ListEntry, error) {
	f, err := openRegularAt(dir, filepath.Base(path))
	if err != nil {
		return ListEntry{}, err
	}
	defer func() { _ = f.Close() }()
	return scanOpenedListEntry(id, path, f)
}

func readSidecar(dir *os.File) (string, bool, error) {
	snap, err := fsutil.SnapshotFileAt(dir, folderFileName, math.MaxInt64)
	if err != nil {
		return "", false, err
	}
	if !snap.Exists || strings.Trim(string(snap.Data), asciiWhitespace) == "" {
		return "", false, nil
	}
	return strings.TrimSuffix(string(snap.Data), "\n"), true, nil
}

func openRootDir(sessionsRoot string) (*os.File, func(), error) {
	root, err := openSessionRoot(sessionsRoot)
	if err != nil {
		return nil, nil, err
	}
	dir, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, nil, err
	}
	return dir, func() { _ = dir.Close(); _ = root.Close() }, nil
}

func openFolderDir(rootDir *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(rootDir.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	return os.NewFile(uintptr(fd), name), nil
}

func openRegularAt(dir *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, &os.PathError{Op: "open", Path: name, Err: fsutil.ErrSnapshotNotRegular}
	}
	return f, nil
}

func readDirSorted(dir *os.File) ([]os.DirEntry, error) {
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, nil
}
