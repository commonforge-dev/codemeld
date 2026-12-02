package fdguard

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestMarkCloseOnExecMarksFromThreeAndLeavesStdioAlone(t *testing.T) {
	stdio := map[int]int{}
	for fd := 0; fd <= 2; fd++ {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil {
			t.Fatalf("fd %d: %v", fd, err)
		}
		stdio[fd] = flags
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for fd, flags := range stdio {
			_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFD, flags)
		}
	})
	dup, err := unix.Dup(2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(dup) })
	if flags, _ := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); flags&unix.FD_CLOEXEC != 0 {
		t.Fatalf("fixture: dup %d already close-on-exec", dup)
	}

	markCloseOnExec("/proc/self/fd")

	if flags, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Errorf("dup %d flags = %d, %v; want close-on-exec", dup, flags, err)
	}
	for fd := 0; fd <= 2; fd++ {
		if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil || flags != 0 {
			t.Errorf("fd %d flags = %d, %v; want unchanged 0", fd, flags, err)
		}
	}
}
