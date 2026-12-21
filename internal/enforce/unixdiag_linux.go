package enforce

import (
	"encoding/binary"
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	udiagShowVFS      = 0x2
	unixDiagVFS       = 1
	tcpListen         = 10
	sizeofUnixDiagMsg = 16
)

type unixDiagReq struct {
	family, protocol  uint8
	_                 uint16
	states, ino, show uint32
	cookie            [2]uint32
}

type unixDiagEntry struct {
	cookie   uint64
	dev, ino uint32
	vfs      bool
}

type unixFileID struct {
	dev, ino uint64
}

// The kernel reports the superblock's internal device number, not the st_dev encoding.
func diagDevice(dev uint64) uint32 {
	return unix.Major(dev)<<20 | unix.Minor(dev)
}

func boundUnixCookie(st *unix.Stat_t) (uint64, bool) {
	entries, err := unixDiag(unixDiagReq{family: unix.AF_UNIX, states: 1 << tcpListen, show: udiagShowVFS}, true)
	if err != nil {
		return 0, false
	}
	return listenerCookie(entries, st)
}

func listenerCookie(entries []unixDiagEntry, st *unix.Stat_t) (uint64, bool) {
	var cookie uint64
	n := 0
	for _, e := range entries {
		if e.vfs && e.dev == diagDevice(st.Dev) && e.ino == uint32(st.Ino) {
			cookie = e.cookie
			n++
		}
	}
	return cookie, n == 1
}

func unixSocketVFS(sock int) (dev uint32, ino uint32, err error) {
	var st unix.Stat_t
	if err := unix.Fstat(sock, &st); err != nil {
		return 0, 0, err
	}
	cookie, err := unix.GetsockoptUint64(sock, unix.SOL_SOCKET, unix.SO_COOKIE)
	if err != nil {
		return 0, 0, err
	}
	entries, err := unixDiag(unixDiagReq{family: unix.AF_UNIX, ino: uint32(st.Ino), show: udiagShowVFS, cookie: [2]uint32{uint32(cookie), uint32(cookie >> 32)}}, false)
	if err != nil {
		return 0, 0, err
	}
	if len(entries) != 1 || !entries[0].vfs || entries[0].cookie != cookie {
		return 0, 0, errors.New("sock_diag reported no bound file for the socket")
	}
	return entries[0].dev, entries[0].ino, nil
}

func boundUnixFile(cwd int, path string, sock int) *unixFileID {
	fd, err := unix.Openat(cwd, path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	_ = unix.Close(fd)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return nil
	}
	dev, ino, err := unixSocketVFS(sock)
	if err != nil || dev != diagDevice(st.Dev) || ino != uint32(st.Ino) {
		return nil
	}
	return &unixFileID{dev: st.Dev, ino: st.Ino}
}

func unixDiag(req unixDiagReq, dump bool) ([]unixDiagEntry, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	msg := struct {
		h unix.NlMsghdr
		r unixDiagReq
	}{h: unix.NlMsghdr{Type: unix.SOCK_DIAG_BY_FAMILY, Flags: unix.NLM_F_REQUEST}, r: req}
	if dump {
		msg.h.Flags |= unix.NLM_F_DUMP
	}
	msg.h.Len = uint32(unsafe.Sizeof(msg))
	if err := unix.Sendto(fd, unsafe.Slice((*byte)(unsafe.Pointer(&msg)), unsafe.Sizeof(msg)), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var entries []unixDiagEntry
	buf := make([]byte, 1<<16)
	for {
		n, _, flags, _, err := unix.Recvmsg(fd, buf, nil, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		if flags&unix.MSG_TRUNC != 0 {
			return nil, errors.New("sock_diag reply truncated")
		}
		got, done, err := parseUnixDiag(buf[:n])
		if err != nil {
			return nil, err
		}
		entries = append(entries, got...)
		if done || !dump {
			return entries, nil
		}
	}
}

func parseUnixDiag(b []byte) (entries []unixDiagEntry, done bool, err error) {
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil, false, err
	}
	u32 := func(b []byte) uint32 { return binary.NativeEndian.Uint32(b) }
	for _, m := range msgs {
		if m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return nil, false, errors.New("sock_diag dump interrupted")
		}
		switch m.Header.Type {
		case unix.NLMSG_DONE:
			if len(m.Data) < 4 {
				return nil, false, errors.New("short sock_diag done")
			}
			if e := -int32(u32(m.Data)); e != 0 {
				return nil, false, unix.Errno(e)
			}
			return entries, true, nil
		case unix.NLMSG_ERROR:
			if len(m.Data) < 4 {
				return nil, false, errors.New("short sock_diag error")
			}
			if e := -int32(u32(m.Data)); e != 0 {
				return nil, false, unix.Errno(e)
			}
			return entries, true, nil
		case unix.SOCK_DIAG_BY_FAMILY:
			if len(m.Data) < sizeofUnixDiagMsg {
				return nil, false, errors.New("short unix_diag message")
			}
			e := unixDiagEntry{cookie: uint64(u32(m.Data[8:])) | uint64(u32(m.Data[12:]))<<32}
			for a := m.Data[sizeofUnixDiagMsg:]; len(a) >= unix.SizeofNlAttr; {
				l := int(binary.NativeEndian.Uint16(a))
				if l < unix.SizeofNlAttr || l > len(a) {
					return nil, false, errors.New("malformed unix_diag attribute")
				}
				if binary.NativeEndian.Uint16(a[2:]) == unixDiagVFS && l >= unix.SizeofNlAttr+8 {
					e.ino, e.dev, e.vfs = u32(a[4:]), u32(a[8:]), true
				}
				a = a[min(len(a), (l+3)&^3):]
			}
			entries = append(entries, e)
		}
	}
	return entries, false, nil
}
