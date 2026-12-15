package netproxy

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

type ifconf struct {
	len int32
	buf unsafe.Pointer
}

func interfaceAddrs() ([]netip.Addr, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open IPv4 socket: %w", err)
	}
	v4, err := ipv4Addrs(func(buf []byte) (int, error) {
		ifc := ifconf{len: int32(len(buf)), buf: unsafe.Pointer(&buf[0])}
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCGIFCONF, uintptr(unsafe.Pointer(&ifc)))
		runtime.KeepAlive(buf)
		if errno != 0 {
			return 0, fmt.Errorf("SIOCGIFCONF: %w", errno)
		}
		return int(ifc.len), nil
	})
	_ = unix.Close(fd)
	if err != nil {
		return nil, err
	}
	v6, err := ipv6Addrs("/proc/net/if_inet6", ipv6Probe)
	if err != nil {
		return nil, err
	}
	return append(v4, v6...), nil
}

func ipv4Addrs(ioctl func(buf []byte) (int, error)) ([]netip.Addr, error) {
	size := int(unsafe.Sizeof(unix.Ifreq{}))
	buf := make([]byte, 64*size)
	for {
		n, err := ioctl(buf)
		if err != nil {
			return nil, err
		}
		if len(buf)-n >= size {
			return parseIfconf(buf[:n])
		}
		if 2*len(buf) > 1<<20 {
			return nil, fmt.Errorf("IPv4 address list does not fit in %d bytes", len(buf))
		}
		buf = make([]byte, 2*len(buf))
	}
}

func parseIfconf(b []byte) ([]netip.Addr, error) {
	size := int(unsafe.Sizeof(unix.Ifreq{}))
	if len(b)%size != 0 {
		return nil, fmt.Errorf("IPv4 address list of %d bytes is not a whole number of %d-byte records", len(b), size)
	}
	out := make([]netip.Addr, 0, len(b)/size)
	for off := 0; off < len(b); off += size {
		rec := b[off : off+size]
		if family := binary.NativeEndian.Uint16(rec[unix.IFNAMSIZ:]); family != unix.AF_INET {
			return nil, fmt.Errorf("IPv4 address list has a record of address family %d", family)
		}
		out = append(out, netip.AddrFrom4([4]byte(rec[unix.IFNAMSIZ+4:unix.IFNAMSIZ+8])))
	}
	return out, nil
}

func ipv6Addrs(path string, probe func() error) ([]netip.Addr, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		if perr := probe(); !errors.Is(perr, unix.EAFNOSUPPORT) {
			return nil, fmt.Errorf("%s is missing but IPv6 is not off (IPv6 socket: %v)", path, perr)
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return parseIfInet6(f)
}

func ipv6Probe() error {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err == nil {
		_ = unix.Close(fd)
	}
	return err
}

func parseIfInet6(r io.Reader) ([]netip.Addr, error) {
	var out []netip.Addr
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 6 {
			return nil, fmt.Errorf("IPv6 address line %q has %d fields, want 6", line, len(fields))
		}
		raw, err := hex.DecodeString(fields[0])
		if err != nil || len(raw) != 16 {
			return nil, fmt.Errorf("IPv6 address line %q does not start with 32 hex digits", line)
		}
		out = append(out, netip.AddrFrom16([16]byte(raw)))
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read IPv6 addresses: %w", err)
	}
	return out, nil
}
