package enforce

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func (b *Broker) connectUnix(id uint64, tid uint32, sock int, addr []byte) (seccompNotificationResponse, *Refusal, *ConnectDecision, bool) {
	deny := denial(id)
	refuse := func(path, dest, reason string) (seccompNotificationResponse, *Refusal, *ConnectDecision, bool) {
		return deny, &Refusal{Path: path, Reason: reason}, &ConnectDecision{Destination: dest, Reason: reason}, true
	}
	if binary.NativeEndian.Uint16(addr) == unix.AF_UNIX && len(addr) > 2 && addr[2] == 0 {
		path := "@" + string(addr[3:])
		return refuse(path, path, refusedAbstract)
	}
	path, _, _ := strings.Cut(string(addr[2:]), "\x00")
	fd, sa, err := resolveUnixDest(tid, addr)
	if err != nil {
		return refuse(path, path, refusedUnresolved)
	}
	defer func() { _ = unix.Close(fd) }()
	dest := path
	if real, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd)); err == nil {
		dest = real
	}
	var step string
	ok, reason := b.rules.decideUnix(fd)
	switch {
	case ok:
		step = stepGrant
	case reason == refusedOpaque || strings.HasPrefix(reason, refusedAlways):
	case b.ownUnixDest(fd):
		step = stepOwnListener
	default:
		step, reason = b.ask(id, netip.AddrPort{}, fd, reason)
	}
	if step == "" {
		return refuse(path, dest, reason)
	}
	resp, failed, ok := b.connect(id, sock, append(binary.NativeEndian.AppendUint16(nil, unix.AF_UNIX), sa.Name...), false)
	if failed != "" {
		return resp, &Refusal{Path: path, Reason: failed}, &ConnectDecision{Destination: dest, Reason: failed}, ok
	}
	return resp, nil, &ConnectDecision{Destination: dest, Allowed: true, Step: step}, ok
}

func (b *Broker) ownUnixDest(fd int) bool {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false
	}
	cookie, ok := boundUnixCookie(&st)
	if !ok {
		return false
	}
	b.mu.Lock()
	id, own := b.ownUnix[cookie]
	b.mu.Unlock()
	return own && id == unixFileID{dev: st.Dev, ino: st.Ino}
}

func (r *ConnectRules) grantsTCP(dest netip.AddrPort) bool {
	if r == nil {
		return false
	}
	for _, g := range r.Grants {
		if ap, err := netip.ParseAddrPort(g); err == nil && tcpEndpoint(ap.Addr(), ap.Port()) == dest {
			return true
		}
	}
	return false
}

func (b *Broker) ask(id uint64, tcp netip.AddrPort, unixFD int, reason string) (step, why string) {
	if b.rules == nil || b.rules.Ask == nil {
		return "", reason
	}
	live := func() bool { return notificationIDValid(b.fd, id) == nil }
	ctx, cancel := context.WithCancel(b.ctx)
	watched := make(chan struct{})
	defer func() { cancel(); <-watched }()
	go func() {
		defer close(watched)
		tick := time.NewTicker(askLiveGap)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if !live() {
					cancel()
					return
				}
			}
		}
	}()
	if step, why = b.rules.Ask(ctx, live, tcp, unixFD); step != "" {
		return step, ""
	}
	return "", cmp.Or(why, reason)
}

func (r *ConnectRules) decideUnix(fd int) (bool, string) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, refusedOpaque
	}
	if entry, denied := r.Deny.denies(&st); denied {
		return false, refusedAlways + entry
	}
	reason := refusedUngranted
	for _, g := range r.Grants {
		if !filepath.IsAbs(g) {
			continue
		}
		match, why := r.pathGrant(g, &st)
		if match {
			return true, ""
		}
		if why != "" {
			reason = why
		}
	}
	return false, reason
}

func (r *ConnectRules) pathGrant(grant string, dest *unix.Stat_t) (bool, string) {
	st, traversed, err := walkPath(grant)
	if err != nil || st.Dev != dest.Dev || st.Ino != dest.Ino {
		return false, ""
	}
	roots := slices.Clone(r.WriteRoots)
	if r.TmpDir != "" {
		roots = append(roots, r.TmpDir)
	}
	for _, root := range roots {
		if resolved, err := filepath.EvalSymlinks(root); err == nil {
			root = resolved
		}
		for _, p := range traversed {
			if rel, err := filepath.Rel(root, p); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
				return false, fmt.Sprintf("grant %s resolves through %s, inside the write root or temp folder %s", grant, p, root)
			}
		}
	}
	return true, ""
}

func walkPath(path string) (unix.Stat_t, []string, error) {
	var st unix.Stat_t
	var traversed []string
	rest := strings.Split(path, "/")
	cur, links := "/", 0
	if err := unix.Lstat(cur, &st); err != nil {
		return st, nil, err
	}
	for len(rest) > 0 {
		c := rest[0]
		rest = rest[1:]
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return st, nil, unix.ENOTDIR
		}
		switch c {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			if err := unix.Lstat(cur, &st); err != nil {
				return st, nil, err
			}
			continue
		}
		next := filepath.Join(cur, c)
		if err := unix.Lstat(next, &st); err != nil {
			return st, nil, err
		}
		traversed = append(traversed, next)
		if st.Mode&unix.S_IFMT != unix.S_IFLNK {
			cur = next
			continue
		}
		if links++; links > maxSymlinks {
			return st, nil, unix.ELOOP
		}
		target, err := os.Readlink(next)
		if err != nil {
			return st, nil, err
		}
		if filepath.IsAbs(target) {
			cur = "/"
		}
		if err := unix.Lstat(cur, &st); err != nil {
			return st, nil, err
		}
		rest = append(strings.Split(target, "/"), rest...)
	}
	return st, traversed, nil
}

func threadGroup(tid uint32) (int, error) {
	status, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(tid), 10) + "/status")
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, "Tgid:"); ok {
			return strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return 0, errors.New("no Tgid line")
}

func readSockaddr(n seccompNotification) ([]byte, string) {
	if n.Args[2] < 2 || n.Args[2] > maxSockaddrLen {
		return nil, refusedNotTCP
	}
	addr := make([]byte, n.Args[2])
	local := []unix.Iovec{{Base: &addr[0]}}
	local[0].SetLen(len(addr))
	got, err := unix.ProcessVMReadv(int(n.Pid), local, []unix.RemoteIovec{{Base: uintptr(n.Args[1]), Len: len(addr)}}, 0)
	if err != nil || got != len(addr) {
		return nil, refusedOpaque
	}
	return addr, ""
}

func tcpDestination(sock int, addr []byte) (netip.AddrPort, bool) {
	domain, err := unix.GetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_DOMAIN)
	if err != nil || domain != unix.AF_INET && domain != unix.AF_INET6 {
		return netip.AddrPort{}, false
	}
	if proto, err := unix.GetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_PROTOCOL); err != nil || proto != unix.IPPROTO_TCP {
		return netip.AddrPort{}, false
	}
	switch binary.NativeEndian.Uint16(addr) {
	case unix.AF_INET:
		if len(addr) >= unix.SizeofSockaddrInet4 {
			return tcpEndpoint(netip.AddrFrom4([4]byte(addr[4:8])), binary.BigEndian.Uint16(addr[2:4])), true
		}
	case unix.AF_INET6:
		if len(addr) >= sin6LenRFC2133 {
			return tcpEndpoint(netip.AddrFrom16([16]byte(addr[8:24])), binary.BigEndian.Uint16(addr[2:4])), true
		}
	}
	return netip.AddrPort{}, false
}

func (b *Broker) connect(id uint64, sock int, addr []byte, register bool) (seccompNotificationResponse, string, bool) {
	deny := denial(id)
	cookie, err := socketCookie(sock)
	if err != nil {
		return deny, refusedOpaque, true
	}
	rec := b.holdSocket(cookie)
	defer b.releaseSocket(cookie, rec)
	rec.turn <- struct{}{}
	defer func() { <-rec.turn }()
	if err := notificationIDValid(b.fd, id); err != nil {
		return deny, refusedExpired, err != unix.ENOENT
	}
	b.mu.Lock()
	select {
	case <-b.stopping:
		b.mu.Unlock()
		return deny, refusedStopping, true
	default:
	}
	b.connecting[sock] = struct{}{}
	b.mu.Unlock()
	_, _, e := unix.Syscall(unix.SYS_CONNECT, uintptr(sock), uintptr(unsafe.Pointer(&addr[0])), uintptr(len(addr)))
	b.mu.Lock()
	delete(b.connecting, sock)
	again := b.registered[cookie]
	stopped := b.stopped()
	b.mu.Unlock()
	if register && b.register != nil && (e == 0 || e == unix.EINPROGRESS) && !again {
		if stopped {
			return deny, refusedStopping, true
		}
		if err := b.publish(sock); err != nil {
			return deny, refusedUnregistered + err.Error(), true
		}
		b.mu.Lock()
		b.registered[cookie] = true
		b.mu.Unlock()
	}
	return seccompNotificationResponse{ID: id, Error: -int32(e)}, "", true
}

func (b *Broker) bindOrListen(n seccompNotification, sock int, addr []byte, confined func() (unix.Errno, *unixFileID, *Refusal)) (seccompNotificationResponse, *Refusal, bool) {
	deny := denial(n.ID)
	cookie, err := unix.GetsockoptUint64(sock, unix.SOL_SOCKET, unix.SO_COOKIE)
	if err != nil {
		return deny, nil, true
	}
	domain, err := unix.GetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_DOMAIN)
	if err != nil {
		return deny, nil, true
	}
	rec := b.holdSocket(cookie)
	defer b.releaseSocket(cookie, rec)
	rec.turn <- struct{}{}
	defer func() { <-rec.turn }()
	bindOrListenPause(n.Nr, false)
	if err := notificationIDValid(b.fd, n.ID); err != nil {
		return deny, nil, err != unix.ENOENT
	}
	b.mu.Lock()
	bound, stopped := b.bound[cookie], b.stopped()
	b.mu.Unlock()
	if stopped {
		return deny, nil, true
	}
	var e unix.Errno
	var file *unixFileID
	switch {
	case n.Nr == unix.SYS_LISTEN:
		if !bound {
			return deny, &Refusal{Reason: refusedListen}, true
		}
		_, _, e = unix.Syscall(unix.SYS_LISTEN, uintptr(sock), uintptr(n.Args[1]), 0)
	case confined != nil:
		var why *Refusal
		if e, file, why = confined(); why != nil {
			return deny, why, true
		}
	default:
		_, _, e = unix.Syscall(unix.SYS_BIND, uintptr(sock), uintptr(unsafe.Pointer(&addr[0])), uintptr(len(addr)))
	}
	if e != 0 {
		return seccompNotificationResponse{ID: n.ID, Error: -int32(e)}, nil, true
	}
	bindOrListenPause(n.Nr, true)
	var local netip.AddrPort
	if domain != unix.AF_UNIX {
		if local, err = socketEndpoint(sock); err != nil {
			return deny, nil, true
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped() {
		return deny, nil, true
	}
	b.bound[cookie] = true
	if file != nil {
		b.ownUnix[cookie] = *file
	}
	if local.Port() != 0 {
		b.own[local] = true
	}
	return seccompNotificationResponse{ID: n.ID}, nil, true
}

func (b *Broker) bindUnix(n seccompNotification, sock int, addr []byte) (seccompNotificationResponse, *Refusal, bool) {
	deny := denial(n.ID)
	if binary.NativeEndian.Uint16(addr) == unix.AF_UNIX && (len(addr) == 2 || addr[2] == 0) {
		return deny, &Refusal{Path: "@" + string(addr[min(3, len(addr)):]), Reason: refusedAbstract}, true
	}
	path, _, _ := strings.Cut(string(addr[2:]), "\x00")
	failed := func(err error) *Refusal { return &Refusal{Path: path, Reason: refusedUnixBind + err.Error()} }
	var policy Policy
	if b.rules != nil {
		policy = b.rules.Policy
	}
	if err := policy.validate(); err != nil {
		return deny, failed(err), true
	}
	rules, err := landlockRules(policy, osFS{}, heldTmp{})
	if err != nil {
		return deny, failed(err), true
	}
	umask, err := threadUmask(n.Pid)
	if err != nil {
		return deny, failed(err), true
	}
	cwd, err := unix.Open(fmt.Sprintf("/proc/%d/cwd", n.Pid), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return deny, failed(fmt.Errorf("open the caller's working folder: %w", err)), true
	}
	defer func() { _ = unix.Close(cwd) }()
	return b.bindOrListen(n, sock, addr, func() (unix.Errno, *unixFileID, *Refusal) {
		e, err := bindOnConfinedThread(rules, umask, cwd, sock, addr)
		if err != nil {
			return 0, nil, failed(err)
		}
		if e != 0 {
			return e, nil, nil
		}
		beforeUnixIdentity()
		return 0, boundUnixFile(cwd, path, sock), nil
	})
}

// A locked goroutine that returns ends its thread, except on the main thread, which it wedges instead.
func bindOnConfinedThread(rules []pathRule, umask, cwd, sock int, addr []byte) (unix.Errno, error) {
	type result struct {
		e   unix.Errno
		err error
	}
	done := make(chan result, 1)
	var run func()
	run = func() {
		runtime.LockOSThread()
		if unix.Gettid() == unix.Getpid() {
			inner := make(chan struct{})
			go func() { run(); close(inner) }()
			<-inner
			runtime.UnlockOSThread()
			return
		}
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			done <- result{err: fmt.Errorf("unshare(CLONE_FS): %w", err)}
			return
		}
		unix.Umask(umask)
		if err := restrictThreadMakeSock(rules); err != nil {
			done <- result{err: err}
			return
		}
		if err := unix.Fchdir(cwd); err != nil {
			done <- result{err: fmt.Errorf("fchdir: %w", err)}
			return
		}
		_, _, e := unix.Syscall(unix.SYS_BIND, uintptr(sock), uintptr(unsafe.Pointer(&addr[0])), uintptr(len(addr)))
		afterConfinedBind()
		done <- result{e: e}
	}
	go run()
	r := <-done
	return r.e, r.err
}

func threadUmask(tid uint32) (int, error) {
	status, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(tid), 10) + "/status")
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, "Umask:"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(v), 8, 32)
			return int(mask), err
		}
	}
	return 0, errors.New("no Umask line")
}

func (b *Broker) publish(sock int) error {
	local, err := socketEndpoint(sock)
	if err != nil {
		return err
	}
	return b.register(local)
}

func socketEndpoint(sock int) (netip.AddrPort, error) {
	sa, err := unix.Getsockname(sock)
	if err != nil {
		return netip.AddrPort{}, err
	}
	switch a := sa.(type) {
	case *unix.SockaddrInet4:
		return tcpEndpoint(netip.AddrFrom4(a.Addr), uint16(a.Port)), nil
	case *unix.SockaddrInet6:
		return tcpEndpoint(netip.AddrFrom16(a.Addr), uint16(a.Port)), nil
	}
	return netip.AddrPort{}, errors.New("broker: the socket has no TCP address")
}
