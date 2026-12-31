//go:build linux

package skills

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

var (
	errLinked  = errors.New("it is a link, and codemeld does not follow links to uninstall a skill")
	errMounted = errors.New("something is mounted there, and codemeld does not cross mounts to uninstall a skill")
)

// openBeneathSyscall uses openat2 because its RESOLVE_NO_XDEV check also stops at bind mounts, which
// a device number comparison cannot see.
func openBeneathSyscall(dir *os.File, name string, asFolder bool) (*os.File, error) {
	flags := unix.O_PATH | unix.O_CLOEXEC
	if asFolder {
		flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC
	}
	return openAt(dir, name, flags)
}

// pinEntry opens a link itself instead of refusing it. While the entry is open, its inode number
// cannot be reused by a substitute.
func pinEntry(dir *os.File, name string) (*os.File, error) {
	return openAt(dir, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC)
}

func openAt(dir *os.File, name string, flags int) (*os.File, error) {
	path := filepath.Join(dir.Name(), name)
	fd, err := unix.Openat2(int(dir.Fd()), name, &unix.OpenHow{
		Flags:   uint64(flags),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	switch {
	case errors.Is(err, unix.ELOOP):
		err = errLinked
	case errors.Is(err, unix.EXDEV):
		err = errMounted
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}
