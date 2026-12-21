package enforce

import (
	"encoding/binary"
	"math"
	"path/filepath"
	"testing"

	"codemeld.dev/codemeld/internal/testsupport"
	"golang.org/x/sys/unix"
)

func udiagReply(t *testing.T, socks ...[3]uint64) []byte {
	t.Helper()
	ne := binary.NativeEndian
	var b []byte
	for _, s := range socks {
		cookie, dev, ino := s[0], uint32(s[1]), uint32(s[2])
		b = ne.AppendUint32(b, 16+16+12)
		b = ne.AppendUint16(b, 20)
		b = ne.AppendUint16(b, 2)
		b = ne.AppendUint32(b, 1)
		b = ne.AppendUint32(b, 0)
		b = append(b, unix.AF_UNIX, unix.SOCK_STREAM, 10, 0)
		b = ne.AppendUint32(b, 4242)
		b = ne.AppendUint32(b, uint32(cookie))
		b = ne.AppendUint32(b, uint32(cookie>>32))
		b = ne.AppendUint16(b, 12)
		b = ne.AppendUint16(b, 1)
		b = ne.AppendUint32(b, ino)
		b = ne.AppendUint32(b, dev)
	}
	b = ne.AppendUint32(b, 20)
	b = ne.AppendUint16(b, 3)
	b = ne.AppendUint16(b, 2)
	b = ne.AppendUint32(b, 1)
	b = ne.AppendUint32(b, 0)
	return ne.AppendUint32(b, 0)
}

func TestListenerCookieFromAParsedReply(t *testing.T) {
	const kdev = 252<<20 | 3
	target := &unix.Stat_t{Dev: unix.Mkdev(252, 3), Ino: 77}
	high := &unix.Stat_t{Dev: unix.Mkdev(252, 3), Ino: 1<<40 | 77}
	if high.Ino <= math.MaxUint32 {
		t.Fatal("fixture: the high inode fits in 32 bits")
	}
	for _, tc := range []struct {
		name   string
		reply  []byte
		target *unix.Stat_t
		cookie uint64
		ok     bool
	}{
		{"no listener on the file", udiagReply(t, [3]uint64{9, kdev, 78}, [3]uint64{8, 3<<20 | 252, 77}), target, 0, false},
		{"two listeners report the same file", udiagReply(t, [3]uint64{9, kdev, 77}, [3]uint64{8, kdev, 77}), target, 0, false},
		{"exactly one listener", udiagReply(t, [3]uint64{1<<33 | 5, kdev, 77}, [3]uint64{8, kdev, 78}), target, 1<<33 | 5, true},
		{"an inode above 32 bits by its low 32 bits", udiagReply(t, [3]uint64{6, kdev, 77}), high, 6, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries, done, err := parseUnixDiag(tc.reply)
			if err != nil || !done {
				t.Fatalf("parse: done %v, err %v", done, err)
			}
			if cookie, ok := listenerCookie(entries, tc.target); ok != tc.ok || ok && cookie != tc.cookie {
				t.Errorf("cookie %d ok %v, want %d %v", cookie, ok, tc.cookie, tc.ok)
			}
		})
	}
}

func TestIncompleteDumpEstablishesNoListener(t *testing.T) {
	const kdev = 252<<20 | 3
	target := &unix.Stat_t{Dev: unix.Mkdev(252, 3), Ino: 77}
	ne := binary.NativeEndian
	reply := func(edit func(b []byte)) []byte {
		b := udiagReply(t, [3]uint64{5, kdev, 77})
		edit(b)
		return b
	}
	done, failed := 44, -int32(unix.EINTR)
	for _, tc := range []struct {
		name  string
		reply []byte
		ok    bool
	}{
		{"successful completion", reply(func([]byte) {}), true},
		{"done carries an error", reply(func(b []byte) { ne.PutUint32(b[done+16:], uint32(failed)) }), false},
		{"listener marked interrupted", reply(func(b []byte) { ne.PutUint16(b[6:], 2|unix.NLM_F_DUMP_INTR) }), false},
		{"done marked interrupted", reply(func(b []byte) { ne.PutUint16(b[done+6:], 2|unix.NLM_F_DUMP_INTR) }), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries, finished, err := parseUnixDiag(tc.reply)
			if (err == nil) != tc.ok || finished != tc.ok {
				t.Fatalf("done %v, err %v, want success %v", finished, err, tc.ok)
			}
			if _, ok := listenerCookie(entries, target); ok != tc.ok {
				t.Errorf("own listener %v, want %v", ok, tc.ok)
			}
		})
	}
}

func TestBoundUnixCookieAndSocketVFSFindALiveListener(t *testing.T) {
	testsupport.SkipIfConfined(t)
	path := filepath.Join(brkRealDir(t), "live.sock")
	ln := unixDestListen(t, path)
	raw, err := ln.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var cookie uint64
	var dev, ino uint32
	var cerr, verr error
	if err := raw.Control(func(fd uintptr) {
		cookie, cerr = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
		dev, ino, verr = unixSocketVFS(int(fd))
	}); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	if got, ok := boundUnixCookie(&st); !ok || got != cookie {
		t.Errorf("boundUnixCookie = %d, %v; want the listener's SO_COOKIE %d", got, ok, cookie)
	}
	if want := unix.Major(st.Dev)<<20 | unix.Minor(st.Dev); verr != nil || dev != want || ino != uint32(st.Ino) {
		t.Errorf("unixSocketVFS = dev %#x ino %d (%v); want dev %#x ino %d", dev, ino, verr, want, uint32(st.Ino))
	}
}
