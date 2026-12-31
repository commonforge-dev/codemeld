//go:build !linux

package skills

import "golang.org/x/sys/unix"

// openStageBeneath needs no mount check, because macOS and FreeBSD give every mount its own device
// number, which the callers compare.
func openStageBeneath(dir int, name string, flags int) (int, error) {
	return unix.Openat(dir, name, flags, 0)
}
