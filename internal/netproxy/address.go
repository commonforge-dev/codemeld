package netproxy

import (
	"net/netip"
	"slices"
)

var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
}

var (
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	sixTo4     = netip.MustParsePrefix("2002::/16")
	globalIPv6 = netip.MustParsePrefix("2000::/3")
)

func normalize(a netip.Addr) netip.Addr {
	return a.Unmap().WithZone("")
}

func OwnAddrs() ([]netip.Addr, error) {
	return interfaceAddrs()
}

func Dialable(a netip.Addr, ownAddrs func() ([]netip.Addr, error)) bool {
	_, reason := choose([]netip.Addr{a}, ownAddrs)
	return reason == ""
}

func public(a netip.Addr, own []netip.Addr) bool {
	a = normalize(a)
	if !a.IsValid() || slices.Contains(own, a) ||
		slices.ContainsFunc(notPublic, func(p netip.Prefix) bool { return p.Contains(a) }) {
		return false
	}
	b := a.As16()
	switch {
	case nat64.Contains(a):
		return public(netip.AddrFrom4([4]byte(b[12:16])), own)
	case a.Is6() && !globalIPv6.Contains(a):
		return false
	case sixTo4.Contains(a):
		return public(netip.AddrFrom4([4]byte(b[2:6])), own)
	}
	return true
}

func choose(addrs []netip.Addr, ownAddrs func() ([]netip.Addr, error)) (netip.Addr, string) {
	own, err := ownAddrs()
	if err != nil {
		return netip.Addr{}, "own addresses unknown"
	}
	for i, a := range own {
		own[i] = normalize(a)
	}
	for _, a := range addrs {
		if public(a, own) {
			return normalize(a), ""
		}
	}
	return netip.Addr{}, "not public"
}
