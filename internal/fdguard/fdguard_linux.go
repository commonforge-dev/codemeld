// Package fdguard marks every inherited descriptor above stderr close-on-exec at process start.
package fdguard

import (
	"errors"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

func init() {
	err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
		markCloseOnExec("/proc/self/fd")
	}
}

func markCloseOnExec(dir string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd > 2 {
			_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC)
		}
	}
}
