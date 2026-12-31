package skills

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/fsutil"
)

var ErrPauseUnconfirmed = errors.New("the skill's pause was removed, but codemeld could not confirm it was written to the disk. It may come back if the computer loses power.") //nolint:staticcheck // ST1005: shown to the user as is, as full sentences

var (
	openBeneath = openBeneathSyscall
	unlinkAt    = unix.Unlinkat
	syncFolder  = (*os.File).Sync
)

// UninstallReview keeps the reviewed folders and marker file open, so their inode numbers cannot be
// reused by a substitute before Confirm compares them.
type UninstallReview struct {
	Name   string
	Layer  Layer
	Folder string

	home, projectRoot string
	anchor, marker    string
	pinned            []*os.File
	used              atomic.Bool
}

func PrepareUninstall(home, projectRoot string, installation Skill) (*UninstallReview, error) {
	r := &UninstallReview{
		Name: installation.Name, Layer: installation.Layer, Folder: installation.Folder,
		home: home, projectRoot: projectRoot, marker: skillFile,
	}
	switch r.Layer {
	case Global:
		r.anchor = home
	case Project:
		r.anchor = projectRoot
	}
	if !validName(r.Name) || r.Folder != filepath.Join(r.anchor, ".codemeld", "skills", r.Name) {
		return nil, fmt.Errorf("%q is not the folder of a %s skill named %q", r.Folder, r.Layer, r.Name)
	}
	if installation.Uninstalling {
		r.marker = unfinishedFile
	}
	var err error
	if r.pinned, err = r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *UninstallReview) Release() {
	if r.used.CompareAndSwap(false, true) {
		closeAll(r.pinned)
	}
}

// Confirm works once. err says why the folder is not completely gone; pauseErr is set only after a
// complete removal.
func (r *UninstallReview) Confirm() (changed, complete bool, err, pauseErr error) {
	if !r.used.CompareAndSwap(false, true) {
		return false, false, errors.New("this uninstall was already confirmed or cancelled"), nil
	}
	defer closeAll(r.pinned)
	saved, stateErr := withPauses(r.home, func(p *pauses) error {
		var err error
		if changed, err = r.remove(); err != nil {
			return err
		}
		complete = true
		p.set(r.projectRoot, r.Layer, r.Name, false)
		return nil
	})
	switch {
	case !complete:
		return changed, false, stateErr, nil
	case saved && stateErr != nil:
		return true, true, nil, ErrPauseUnconfirmed
	}
	return true, true, nil, stateErr
}

// open returns every folder from / down to the skill folder, then its marker file.
func (r *UninstallReview) open() (opened []*os.File, err error) {
	defer func() {
		if err != nil {
			closeAll(opened)
			opened = nil
		}
	}()
	var paths []string
	for i, c := range r.anchor {
		if c == '/' {
			paths = append(paths, r.anchor[:max(i, 1)])
		}
	}
	var dir *os.File
	for _, path := range append(paths, r.anchor) {
		if dir, err = fsutil.OpenDirNoFollow(path); err != nil {
			return opened, err
		}
		opened = append(opened, dir)
	}
	for _, name := range []string{".codemeld", "skills", r.Name} {
		if dir, err = openBeneath(dir, name, true); err != nil {
			return opened, err
		}
		opened = append(opened, dir)
	}
	if r.marker == unfinishedFile {
		var st unix.Stat_t
		if err := unix.Fstatat(int(dir.Fd()), skillFile, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, fs.ErrNotExist) {
			return opened, fmt.Errorf("%s has a %s again; rescan skills before uninstalling it", r.Folder, skillFile)
		}
	}
	marker, err := openBeneath(dir, r.marker, false)
	if err != nil {
		return opened, err
	}
	opened = append(opened, marker)
	info, err := marker.Stat()
	if err != nil {
		return opened, err
	}
	if !info.Mode().IsRegular() {
		return opened, fmt.Errorf("%s is not a regular file", marker.Name())
	}
	return opened, nil
}

func (r *UninstallReview) remove() (changed bool, err error) {
	now, err := r.open()
	if err != nil {
		return false, err
	}
	defer closeAll(now)
	for i, f := range now {
		if err := sameFile(f, r.pinned[i]); err != nil {
			return false, err
		}
	}
	last := len(now) - 1
	above, folder, marker := now[:last-1], now[last-1], now[last]

	renamed := r.marker == skillFile
	var moved *os.File
	if renamed {
		err := fsutil.RenameNoReplaceAt(folder, skillFile, folder, unfinishedFile)
		if errors.Is(err, fs.ErrExist) {
			return false, fmt.Errorf("%s already exists; move or delete it, then uninstall the skill again", filepath.Join(r.Folder, unfinishedFile))
		}
		if err != nil {
			return false, &os.LinkError{Op: "rename", Old: marker.Name(), New: unfinishedFile, Err: err}
		}
		if moved, err = pinEntry(folder, unfinishedFile); err != nil {
			return true, err
		}
		defer func() { _ = moved.Close() }()
	}
	deleted, err := deleteInstallation(above, folder, marker, r.Name)
	if err == nil || deleted || !renamed {
		return deleted, err
	}
	if back := putBack(folder, unfinishedFile, skillFile, moved); back != nil {
		return true, errors.Join(err, back)
	}
	return false, err
}

func deleteInstallation(above []*os.File, folder, marker *os.File, name string) (deleted bool, err error) {
	if err := syncFolder(folder); err != nil {
		return false, err
	}
	if err := sameEntry(folder, unfinishedFile, marker); err != nil {
		return false, err
	}
	root := above[len(above)-1]
	rootInPlace := func() error { return samePaths(above) }
	inPlace := func() error {
		if err := rootInPlace(); err != nil {
			return err
		}
		return sameEntry(root, name, folder)
	}
	if err := deleteContents(folder, unfinishedFile, inPlace, &deleted); err != nil {
		return deleted, err
	}
	if err := deleteEntry(folder, unfinishedFile, marker, 0, false, inPlace, &deleted); err != nil {
		return deleted, err
	}
	err = deleteEntry(root, name, folder, unix.AT_REMOVEDIR, false, rootInPlace, &deleted)
	return deleted, err
}

func deleteContents(dir *os.File, keep string, inPlace func() error, deleted *bool) error {
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return err
	}
	slices.Sort(names)
	for _, name := range names {
		if name == keep {
			continue
		}
		if err := deleteChild(dir, name, inPlace, deleted); err != nil {
			return err
		}
	}
	return nil
}

func deleteChild(parent *os.File, name string, inPlace func() error, deleted *bool) error {
	entry, err := pinEntry(parent, name)
	if err != nil {
		return err
	}
	defer func() { _ = entry.Close() }()
	info, err := entry.Stat()
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return deleteEntry(parent, name, entry, 0, false, inPlace, deleted)
	}
	dir, err := openBeneath(parent, name, true)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	if err := sameFile(dir, entry); err != nil {
		return err
	}
	return deleteEntry(parent, name, dir, unix.AT_REMOVEDIR, true, inPlace, deleted)
}

// deleteEntry first gives the entry a name no other program knows, because Linux cannot delete by
// identity: whatever another program puts at, or moves away from, the old name is then left alone.
func deleteEntry(parent *os.File, name string, held *os.File, flags int, withContents bool, parentInPlace func() error, deleted *bool) error {
	path, claimed := filepath.Join(parent.Name(), name), ".uninstalling-"+rand.Text()
	if err := fsutil.RenameNoReplaceAt(parent, name, parent, claimed); err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	moved, err := pinEntry(parent, claimed)
	if err != nil {
		*deleted = true
		return err
	}
	defer func() { _ = moved.Close() }()
	inPlace := func() error {
		if err := sameEntry(parent, claimed, held); err != nil {
			return err
		}
		return parentInPlace()
	}
	err = inPlace()
	if err == nil && withContents {
		if err = deleteContents(held, "", inPlace, deleted); err == nil {
			err = inPlace()
		}
	}
	if err == nil {
		if err = unlinkAt(int(parent.Fd()), claimed, flags); err == nil {
			*deleted = true
			return nil
		}
		err = &os.PathError{Op: "remove", Path: path, Err: err}
	}
	if back := putBack(parent, claimed, name, moved); back != nil {
		*deleted = true
		err = errors.Join(err, back)
	}
	return err
}

func putBack(dir *os.File, from, to string, moved *os.File) error {
	err := sameEntry(dir, from, moved)
	if err == nil {
		err = fsutil.RenameNoReplaceAt(dir, from, dir, to)
	}
	if err != nil {
		return &os.LinkError{Op: "rename", Old: filepath.Join(dir.Name(), from), New: to, Err: err}
	}
	return nil
}

func sameEntry(parent *os.File, name string, held *os.File) error {
	now, err := pinEntry(parent, name)
	if err != nil {
		return err
	}
	defer func() { _ = now.Close() }()
	return sameFile(now, held)
}

func samePaths(folders []*os.File) error {
	for _, held := range folders {
		now, err := fsutil.OpenDirNoFollow(held.Name())
		if err != nil {
			return err
		}
		err = sameFile(now, held)
		_ = now.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func sameFile(now, held *os.File) error {
	nowInfo, err := now.Stat()
	if err != nil {
		return err
	}
	heldInfo, err := held.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(nowInfo, heldInfo) {
		return fmt.Errorf("%s was replaced by something else", held.Name())
	}
	return nil
}

func closeAll(files []*os.File) {
	for _, f := range files {
		_ = f.Close()
	}
}
