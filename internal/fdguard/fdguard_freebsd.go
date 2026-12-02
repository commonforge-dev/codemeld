// Package fdguard marks every inherited descriptor above stderr close-on-exec at process start.
package fdguard

import (
	"math"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// FreeBSD sys/unistd.h; x/sys/unix does not define it for FreeBSD.
const closeRangeCloexec = 1 << 2

func init() {
	_, _, errno := unix.Syscall(unix.SYS_CLOSE_RANGE, 3, math.MaxUint32, closeRangeCloexec)
	if errno == unix.ENOSYS || errno == unix.EINVAL {
		markCloseOnExec("/dev/fd")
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
