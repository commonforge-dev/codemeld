//go:build !linux && !freebsd

// Package fdguard marks every inherited descriptor above stderr close-on-exec at process start.
package fdguard

import (
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

func init() {
	entries, _ := os.ReadDir("/dev/fd")
	for _, e := range entries {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd > 2 {
			_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC)
		}
	}
}
