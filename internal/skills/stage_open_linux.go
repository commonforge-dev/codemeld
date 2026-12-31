package skills

import "golang.org/x/sys/unix"

// openStageBeneath uses openat2 because a bind mount keeps the device number of the folder it shows,
// so only RESOLVE_NO_XDEV refuses it.
func openStageBeneath(dir int, name string, flags int) (int, error) {
	return unix.Openat2(dir, name, &unix.OpenHow{
		Flags:   uint64(flags),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
}
