//go:build !linux

package netproxy

import (
	"fmt"
	"net"
	"net/netip"
)

func interfaceAddrs() ([]netip.Addr, error) {
	ifaddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	own := make([]netip.Addr, 0, len(ifaddrs))
	for _, ia := range ifaddrs {
		var ip net.IP
		switch v := ia.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			return nil, fmt.Errorf("unreadable interface address %q", ia.String())
		}
		own = append(own, a)
	}
	return own, nil
}
