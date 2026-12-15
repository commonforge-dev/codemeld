package webresearch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	"codemeld.dev/codemeld/internal/netproxy"
)

var errBlockedAddress = errors.New("webresearch: destination address is not permitted")

var ownAddrs = netproxy.OwnAddrs

func mustNotDial(addr netip.Addr) bool {
	return !addr.IsValid() || !netproxy.Dialable(addr, ownAddrs)
}

// Control runs after resolution with the address that will actually be connected, so this
// covers every DNS result and every redirect hop without per-hop bookkeeping.
func guardDial(_, address string, _ syscall.RawConn) error {
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil || mustNotDial(addrPort.Addr()) {
		return errBlockedAddress
	}
	return nil
}

var guardedDialer = &net.Dialer{
	Timeout:   30 * time.Second,
	KeepAlive: 30 * time.Second,
	Control:   guardDial,
}

func GuardedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return guardedDialer.DialContext(ctx, network, address)
}
