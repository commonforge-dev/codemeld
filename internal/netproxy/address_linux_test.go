package netproxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

func ifreqRecord(t *testing.T, name, addr string) []byte {
	t.Helper()
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := ifr.SetInet4Addr(netip.MustParseAddr(addr).AsSlice()); err != nil {
		t.Fatal(err)
	}
	return bytes.Clone(unsafe.Slice((*byte)(unsafe.Pointer(ifr)), unsafe.Sizeof(*ifr)))
}

func TestParseIfconf(t *testing.T) {
	records := slices.Concat(
		ifreqRecord(t, "lo", "127.0.0.1"),
		ifreqRecord(t, "eth0", "9.9.9.10"),
		ifreqRecord(t, "eth0:1", "9.9.9.11"),
	)
	got, err := parseIfconf(records)
	if err != nil {
		t.Fatal(err)
	}
	if want := addrs("127.0.0.1", "9.9.9.10", "9.9.9.11"); !slices.Equal(got, want) {
		t.Fatalf("parseIfconf = %v, want %v", got, want)
	}

	v6 := ifreqRecord(t, "eth0", "9.9.9.10")
	binary.NativeEndian.PutUint16(v6[unix.IFNAMSIZ:], unix.AF_INET6)
	if got, err := parseIfconf(slices.Concat(ifreqRecord(t, "lo", "127.0.0.1"), v6)); err == nil {
		t.Fatalf("parseIfconf with an AF_INET6 record = %v, want an error", got)
	}
	if got, err := parseIfconf(records[:len(records)-1]); err == nil {
		t.Fatalf("parseIfconf with a partial record = %v, want an error", got)
	}
}

func TestIPv4AddrsGrowsUntilEveryRecordFits(t *testing.T) {
	var all []byte
	var want []netip.Addr
	for i := range 200 {
		a := netip.AddrFrom4([4]byte{10, 0, byte(i / 100), byte(i % 100)})
		all = append(all, ifreqRecord(t, "eth0", a.String())...)
		want = append(want, a)
	}
	size := len(all) / 200
	got, err := ipv4Addrs(func(buf []byte) (int, error) {
		n := min(len(buf)/size*size, len(all))
		return copy(buf, all[:n]), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ipv4Addrs returned %d addresses, want all 200", len(got))
	}

	boom := errors.New("ioctl failed")
	if _, err := ipv4Addrs(func([]byte) (int, error) { return 0, boom }); !errors.Is(err, boom) {
		t.Fatalf("ipv4Addrs error = %v, want %v", err, boom)
	}
}

func TestParseIfInet6(t *testing.T) {
	fixture := "00000000000000000000000000000001 01 80 10 80       lo\n" +
		"fe800000000000000000000000000001 02 40 20 80     eth0\n" +
		"26064700000000000000000000000010 02 40 00 00     eth0\n" +
		"26064700000000000000000000000011 02 40 00 00     eth0\n"
	got, err := parseIfInet6(strings.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	if want := addrs("::1", "fe80::1", "2606:4700::10", "2606:4700::11"); !slices.Equal(got, want) {
		t.Fatalf("parseIfInet6 = %v, want %v", got, want)
	}

	for name, line := range map[string]string{
		"five fields":      "26064700000000000000000000000010 02 40 00     eth0\n",
		"31 digit address": "2606470000000000000000000000010 02 40 00 00     eth0\n",
		"non-hex address":  "2606470000000000000000000000001g 02 40 00 00     eth0\n",
	} {
		if got, err := parseIfInet6(strings.NewReader(fixture + line)); err == nil {
			t.Errorf("%s: parseIfInet6 = %v, want an error", name, got)
		}
	}
}

func TestIPv6AddrsMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "if_inet6")
	got, err := ipv6Addrs(missing, func() error { return unix.EAFNOSUPPORT })
	if err != nil || len(got) != 0 {
		t.Fatalf("missing file with IPv6 off = %v, %v; want no addresses and no error", got, err)
	}
	for _, probe := range []error{nil, unix.EPERM} {
		if got, err := ipv6Addrs(missing, func() error { return probe }); err == nil {
			t.Errorf("missing file with probe result %v = %v, want an error", probe, got)
		}
	}
	if got, err := ipv6Addrs(t.TempDir(), func() error { return unix.EAFNOSUPPORT }); err == nil {
		t.Fatalf("unreadable file = %v, want an error", got)
	}
}

const netlinkRefusedChild = "NETPROXY_NETLINK_REFUSED_CHILD"

func TestInterfaceAddrsWithNetlinkRefused(t *testing.T) {
	if os.Getenv(netlinkRefusedChild) == "1" {
		refuseNetlink(t)
		if _, err := net.InterfaceAddrs(); err == nil {
			t.Fatal("net.InterfaceAddrs succeeded, so the filter does not refuse netlink")
		}
		got, err := interfaceAddrs()
		if err != nil {
			t.Fatalf("interfaceAddrs with netlink refused: %v", err)
		}
		if !slices.Contains(got, netip.MustParseAddr("127.0.0.1")) {
			t.Fatalf("interfaceAddrs = %v, want 127.0.0.1 among them", got)
		}
		return
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skipf("the test filter cannot see socket calls on %s", runtime.GOARCH)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestInterfaceAddrsWithNetlinkRefused$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), netlinkRefusedChild+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestInterfaceAddrsWithNetlinkRefused") {
		t.Fatalf("child run: %v\n%s", err, out)
	}
}

func refuseNetlink(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	raw, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 0, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.SYS_SOCKET, SkipTrue: 3},
		bpf.LoadAbsolute{Off: 16, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.AF_NETLINK, SkipTrue: 1},
		bpf.RetConstant{Val: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},
		bpf.RetConstant{Val: unix.SECCOMP_RET_ALLOW},
	})
	if err != nil {
		t.Fatal(err)
	}
	filter := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		filter[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	tid, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		t.Fatal(errno)
	}
	if tid != 0 {
		t.Fatalf("thread %d could not synchronize", tid)
	}
}

func TestInterfaceAddrsMatchesNetlink(t *testing.T) {
	ifaddrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skipf("netlink is refused (%v), so the comparison cannot run", err)
	}
	var want []netip.Addr
	for _, ia := range ifaddrs {
		a, ok := netip.AddrFromSlice(ia.(*net.IPNet).IP)
		if !ok {
			t.Fatalf("unreadable interface address %v", ia)
		}
		want = append(want, normalize(a))
	}
	got, err := interfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range got {
		got[i] = normalize(a)
	}
	for _, s := range [][]netip.Addr{want, got} {
		slices.SortFunc(s, netip.Addr.Compare)
	}
	if !slices.Equal(slices.Compact(got), slices.Compact(want)) {
		t.Fatalf("interfaceAddrs = %v, net.InterfaceAddrs = %v", got, want)
	}
}
