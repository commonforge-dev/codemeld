package enforce

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	kcmpFiles       = 2
	maxSockaddrLen  = 128
	sin6LenRFC2133  = 24
	stopShutdownGap = 10 * time.Millisecond
	askLiveGap      = 50 * time.Millisecond

	refusedDirect = "direct connection not allowed (use the proxy)"
	refusedNotTCP = "not a TCP connect"
	refusedOpaque = "connect not inspectable"
	refusedBind   = "bind not allowed (only 127.0.0.1 or ::1)"
	refusedListen = "listen not allowed (bind to 127.0.0.1 or ::1 first)"

	refusedExpired      = "connect request no longer valid"
	refusedStopping     = "sandbox stopping"
	refusedUnregistered = "proxy connection not registered: "

	refusedAlways     = "always denied: "
	refusedAbstract   = refusedAlways + "abstract Unix address"
	refusedUnresolved = "Unix socket path not checkable"
	refusedUngranted  = "Unix socket connect not granted"
	refusedUnixBind   = "Unix bind failed: "
	maxSymlinks       = 40

	stepProxy       = "proxy"
	stepOwnListener = "own listener"
	stepGrant       = "grant"
)

var (
	pidfdGetfd         = unix.PidfdGetfd
	socketCookie       = func(sock int) (uint64, error) { return unix.GetsockoptUint64(sock, unix.SOL_SOCKET, unix.SO_COOKIE) }
	bindOrListenPause  = func(nr int32, afterSyscall bool) {}
	afterConfinedBind  = func() {}
	beforeUnixIdentity = func() {}
	watchWait          = time.Second
	watchSlots         = make(chan struct{}, 64)

	ErrWatchNoParent    = errors.New("parent folder missing")
	ErrWatchUnsupported = errors.New("path shape not modelled")
)

type ConnectDecider func(dest netip.AddrPort) bool

type ConnectRegistrar func(local netip.AddrPort) error

type ConnectAsker func(ctx context.Context, live func() bool, tcp netip.AddrPort, unixFD int) (step, reason string)

type Refusal struct {
	Host, Port, Path, Reason string
}

type ConnectDecision struct {
	Destination string
	Allowed     bool
	Step        string
	Reason      string
	Count       int64
}

type ConnectRules struct {
	Grants     []string
	Deny       *DenyList
	Proxy      ConnectDecider
	WriteRoots []string
	TmpDir     string
	Ask        ConnectAsker
	Policy     Policy
}

type Broker struct {
	listener *os.File
	fd       int
	wake     int
	decide   ConnectDecider
	register ConnectRegistrar
	rules    *ConnectRules
	watched  map[int32]string
	watcher  func(WatchedCall)
	unjudged atomic.Int64

	ctx    context.Context
	cancel context.CancelFunc

	mu         sync.Mutex
	stopping   chan struct{}
	sockets    map[uint64]*brokerSocket
	connecting map[int]struct{}
	registered map[uint64]bool
	bound      map[uint64]bool
	own        map[netip.AddrPort]bool
	ownUnix    map[uint64]unixFileID
	refusals   []Refusal
	decisions  []ConnectDecision

	handlers sync.WaitGroup
	loopDone chan struct{}
	stopOnce sync.Once
}

type brokerSocket struct {
	users int
	turn  chan struct{}
}

func StartBroker(listener *os.File, decide ConnectDecider, watch ...func(WatchedCall)) (*Broker, error) {
	return StartRegisteringBroker(listener, decide, nil, watch...)
}

func StartRegisteringBroker(listener *os.File, decide ConnectDecider, register ConnectRegistrar, watch ...func(WatchedCall)) (*Broker, error) {
	return startBroker(listener, decide, register, nil, watch)
}

func StartConnectBroker(listener *os.File, rules ConnectRules, register ConnectRegistrar, watch ...func(WatchedCall)) (*Broker, error) {
	if rules.Deny == nil {
		if listener != nil {
			_ = listener.Close()
		}
		return nil, errors.New("broker: no deny list")
	}
	return startBroker(listener, rules.Proxy, register, &rules, watch)
}

func startBroker(listener *os.File, decide ConnectDecider, register ConnectRegistrar, rules *ConnectRules, watch []func(WatchedCall)) (*Broker, error) {
	if listener == nil {
		return nil, errors.New("broker: no listener")
	}
	if len(watch) > 1 {
		_ = listener.Close()
		return nil, errors.New("broker: more than one watch hook")
	}
	wake, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("broker: eventfd: %w", err)
	}
	b := newBroker(int(listener.Fd()), decide)
	b.listener, b.wake, b.register, b.rules = listener, wake, register, rules
	if len(watch) == 1 {
		b.watcher = watch[0]
	}
	go b.receive()
	return b, nil
}

func newBroker(fd int, decide ConnectDecider) *Broker {
	ctx, cancel := context.WithCancel(context.Background())
	watched := map[int32]string{}
	if info, err := nativeSeccompArch(); err == nil {
		for _, name := range watchedSyscalls(info) {
			if nr, ok := info.SyscallNames[name]; ok {
				watched[int32(nr)] = name
			}
		}
	}
	return &Broker{
		watched:    watched,
		ctx:        ctx,
		cancel:     cancel,
		fd:         fd,
		wake:       -1,
		decide:     decide,
		stopping:   make(chan struct{}),
		sockets:    map[uint64]*brokerSocket{},
		connecting: map[int]struct{}{},
		registered: map[uint64]bool{},
		bound:      map[uint64]bool{},
		own:        map[netip.AddrPort]bool{},
		ownUnix:    map[uint64]unixFileID{},
		loopDone:   make(chan struct{}),
	}
}

func (b *Broker) Stop() {
	b.stopOnce.Do(func() {
		b.mu.Lock()
		close(b.stopping)
		b.mu.Unlock()
		b.cancel()
		var one [8]byte
		binary.NativeEndian.PutUint64(one[:], 1)
		_, _ = unix.Write(b.wake, one[:])
		<-b.loopDone
		done := make(chan struct{})
		go func() { b.handlers.Wait(); close(done) }()
		tick := time.NewTicker(stopShutdownGap)
		defer tick.Stop()
		// A shutdown that lands before the handler enters connect() does not stop it, so repeat until joined.
		for finished := false; !finished; {
			b.mu.Lock()
			for sock := range b.connecting {
				_ = unix.Shutdown(sock, unix.SHUT_RDWR)
			}
			b.mu.Unlock()
			select {
			case <-done:
				finished = true
			case <-tick.C:
			}
		}
		_ = b.listener.Close()
		_ = unix.Close(b.wake)
	})
}

func (b *Broker) receive() {
	defer close(b.loopDone)
	for {
		fds := []unix.PollFd{{Fd: int32(b.fd), Events: unix.POLLIN}, {Fd: int32(b.wake), Events: unix.POLLIN}}
		if _, err := unix.Poll(fds, -1); err == unix.EINTR {
			continue
		} else if err != nil {
			go b.Stop()
			return
		}
		if fds[1].Revents != 0 {
			return
		}
		if fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
			go b.Stop()
			return
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			continue
		}
		n, err := recvNotification(b.fd)
		if err == unix.EINTR || err == unix.ENOENT {
			continue
		}
		if err != nil {
			go b.Stop()
			return
		}
		b.mu.Lock()
		select {
		case <-b.stopping:
			b.mu.Unlock()
			_ = sendNotificationResponse(b.fd, denial(n.ID))
			continue
		default:
		}
		b.handlers.Add(1)
		b.mu.Unlock()
		go func() {
			defer b.handlers.Done()
			b.handle(n)
		}()
	}
}

func (b *Broker) handle(n seccompNotification) {
	resp, why, dec, ok := b.answer(n)
	if !ok {
		return
	}
	if why == nil && dec == nil {
		_ = sendNotificationResponse(b.fd, resp)
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	select {
	case <-b.stopping:
		_ = sendNotificationResponse(b.fd, resp)
	default:
		if sendNotificationResponse(b.fd, resp) != nil {
			return
		}
		if why != nil {
			b.refusals = append(b.refusals, *why)
		}
		if dec != nil {
			b.record(*dec)
		}
	}
}

func (b *Broker) Refusals() []Refusal {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.refusals)
}

func (b *Broker) record(dec ConnectDecision) {
	dec.Count = 1
	if i := slices.IndexFunc(b.decisions, func(d ConnectDecision) bool { d.Count = 1; return d == dec }); i >= 0 {
		b.decisions[i].Count++
		return
	}
	b.decisions = append(b.decisions, dec)
}

func (b *Broker) Decisions() []ConnectDecision {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.decisions)
}

func (b *Broker) Unjudged() int {
	return int(b.unjudged.Load())
}

func denial(id uint64) seccompNotificationResponse {
	return seccompNotificationResponse{ID: id, Error: -int32(unix.EPERM)}
}

func (b *Broker) answer(n seccompNotification) (seccompNotificationResponse, *Refusal, *ConnectDecision, bool) {
	deny := denial(n.ID)
	refuse := func(reason string) (seccompNotificationResponse, *Refusal, *ConnectDecision, bool) {
		switch n.Nr {
		case unix.SYS_BIND:
			reason = refusedBind
		case unix.SYS_LISTEN:
			reason = refusedListen
		}
		var dec *ConnectDecision
		if b.rules != nil && n.Nr == unix.SYS_CONNECT {
			dec = &ConnectDecision{Reason: reason}
		}
		return deny, &Refusal{Reason: reason}, dec, true
	}
	if name, ok := b.watched[n.Nr]; ok {
		resp, ok := b.watch(n, name)
		return resp, nil, nil, ok
	}
	if n.Nr != unix.SYS_CONNECT && n.Nr != unix.SYS_BIND && n.Nr != unix.SYS_LISTEN {
		return refuse(refusedNotTCP)
	}
	if err := notificationIDValid(b.fd, n.ID); err != nil {
		return deny, nil, nil, err != unix.ENOENT
	}
	tgid, err := threadGroup(n.Pid)
	if err != nil {
		return refuse(refusedOpaque)
	}
	pidfd, err := unix.PidfdOpen(tgid, 0)
	if err != nil {
		return refuse(refusedOpaque)
	}
	defer func() { _ = unix.Close(pidfd) }()
	sharesFiles := func() bool {
		if tgid == int(n.Pid) {
			return true
		}
		differ, _, e := unix.Syscall6(unix.SYS_KCMP, uintptr(n.Pid), uintptr(tgid), kcmpFiles, 0, 0, 0)
		return e == 0 && differ == 0
	}
	if !sharesFiles() {
		return refuse(refusedOpaque)
	}
	if err := notificationIDValid(b.fd, n.ID); err != nil {
		return deny, nil, nil, err != unix.ENOENT
	}
	var addr []byte
	if n.Nr != unix.SYS_LISTEN {
		var failed string
		if addr, failed = readSockaddr(n); failed != "" {
			return refuse(failed)
		}
	}
	sock, err := pidfdGetfd(pidfd, int(n.Args[0]), 0)
	if err != nil {
		return refuse(refusedOpaque)
	}
	defer func() { _ = unix.Close(sock) }()
	if !sharesFiles() {
		return refuse(refusedOpaque)
	}
	if n.Nr == unix.SYS_LISTEN {
		resp, why, ok := b.bindOrListen(n, sock, nil, nil)
		return resp, why, nil, ok
	}
	if domain, err := unix.GetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_DOMAIN); err == nil && domain == unix.AF_UNIX {
		if n.Nr == unix.SYS_BIND {
			resp, why, ok := b.bindUnix(n, sock, addr)
			return resp, why, nil, ok
		}
		if b.rules != nil {
			return b.connectUnix(n.ID, n.Pid, sock, addr)
		}
	}
	dest, ok := tcpDestination(sock, addr)
	if !ok {
		return refuse(refusedNotTCP)
	}
	if n.Nr == unix.SYS_BIND {
		if dest.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) && dest.Addr() != netip.IPv6Loopback() {
			return refuse(refusedBind)
		}
		resp, why, ok := b.bindOrListen(n, sock, addr, nil)
		return resp, why, nil, ok
	}
	b.mu.Lock()
	own := b.own[dest]
	b.mu.Unlock()
	var step, reason string
	switch {
	case own:
		step = stepOwnListener
	case b.decide != nil && b.decide(dest):
		step = stepProxy
	case b.rules.grantsTCP(dest):
		step = stepGrant
	default:
		step, reason = b.ask(n.ID, dest, -1, refusedDirect)
	}
	resp, ok := deny, true
	if step != "" {
		if resp, reason, ok = b.connect(n.ID, sock, addr, step == stepProxy || b.proxyAlias(dest)); reason == "" {
			var dec *ConnectDecision
			if b.rules != nil {
				dec = &ConnectDecision{Destination: dest.String(), Allowed: true, Step: step}
			}
			return resp, nil, dec, ok
		}
	}
	var dec *ConnectDecision
	if b.rules != nil {
		dec = &ConnectDecision{Destination: dest.String(), Reason: reason}
	}
	return resp, &Refusal{Host: dest.Addr().String(), Port: strconv.Itoa(int(dest.Port())), Reason: reason}, dec, ok
}

// Linux connects 0.0.0.0 to 127.0.0.1, and :: to ::1 or, from a socket bound to a v4-mapped address, to 127.0.0.1.
func (b *Broker) proxyAlias(dest netip.AddrPort) bool {
	if b.decide == nil || !dest.Addr().IsUnspecified() {
		return false
	}
	return b.decide(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), dest.Port())) ||
		dest.Addr().Is6() && b.decide(netip.AddrPortFrom(netip.IPv6Loopback(), dest.Port()))
}

func (b *Broker) stopped() bool {
	select {
	case <-b.stopping:
		return true
	default:
		return false
	}
}

func (b *Broker) holdSocket(cookie uint64) *brokerSocket {
	b.mu.Lock()
	defer b.mu.Unlock()
	rec := b.sockets[cookie]
	if rec == nil {
		rec = &brokerSocket{turn: make(chan struct{}, 1)}
		b.sockets[cookie] = rec
	}
	rec.users++
	return rec
}

func (b *Broker) releaseSocket(cookie uint64, rec *brokerSocket) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if rec.users--; rec.users == 0 {
		delete(b.sockets, cookie)
	}
}
