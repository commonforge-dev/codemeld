// Tests for the connection-time egress boundary: which concrete addresses the
// fetch dialer must refuse, and that the Control hook classifies each dial from
// the address it is handed rather than from the host that produced it.
package webresearch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"testing"

	"codemeld.dev/codemeld/internal/netproxy"
)

func fakeOwnAddrs(t *testing.T, own ...string) {
	t.Helper()
	prev := ownAddrs
	ownAddrs = func() ([]netip.Addr, error) {
		out := make([]netip.Addr, 0, len(own))
		for _, s := range own {
			out = append(out, netip.MustParseAddr(s))
		}
		return out, nil
	}
	t.Cleanup(func() { ownAddrs = prev })
}

func failingOwnAddrs(t *testing.T) {
	t.Helper()
	prev := ownAddrs
	ownAddrs = func() ([]netip.Addr, error) { return nil, errors.New("no interfaces") }
	t.Cleanup(func() { ownAddrs = prev })
}

func TestMustNotDial_RefusesEveryNonPublicAddressClass(t *testing.T) {
	fakeOwnAddrs(t)
	refused := map[string]string{
		"loopback ipv4":             "127.0.0.1",
		"loopback ipv4 range":       "127.255.255.254",
		"loopback ipv6":             "::1",
		"mapped loopback":           "::ffff:127.0.0.1",
		"unspecified ipv4":          "0.0.0.0",
		"this network nonzero":      "0.0.0.1",
		"this network upper":        "0.255.255.255",
		"mapped this network":       "::ffff:0.0.0.1",
		"unspecified ipv6":          "::",
		"link-local ipv4":           "169.254.1.1",
		"link-local ipv6":           "fe80::1",
		"link-local multicast ipv4": "224.0.0.1",
		"link-local multicast ipv6": "ff02::1",
		"interface-local multicast": "ff01::1",
		"global multicast":          "233.0.0.1",
		"broadcast":                 "255.255.255.255",
		"private 10":                "10.0.0.1",
		"private 172":               "172.16.0.1",
		"private 192":               "192.168.0.1",
		"mapped private":            "::ffff:192.168.0.1",
		"unique local":              "fc00::1",
		"unique local upper half":   "fd12:3456::1",
		"carrier-grade nat":         "100.64.0.1",
		"carrier-grade nat upper":   "100.127.255.255",
		"benchmarking":              "198.18.0.1",
		"benchmarking upper":        "198.19.255.255",
		"reserved":                  "240.0.0.1",
		"metadata ec2 and gcp":      "169.254.169.254",
		"metadata ecs task":         "169.254.170.2",
		"metadata alibaba":          "100.100.100.200",
		"mapped metadata":           "::ffff:169.254.169.254",
		"nat64 private 10":          "64:ff9b::a00:1",
		"6to4 private 10":           "2002:a00:1::1",
		"nat64 loopback":            "64:ff9b::7f00:1",
		"6to4 loopback":             "2002:7f00:1::1",
		"nat64 metadata":            "64:ff9b::a9fe:a9fe",
		"6to4 metadata":             "2002:a9fe:a9fe::1",
		"nat64 private 192":         "64:ff9b::c0a8:101",
		"6to4 private 192":          "2002:c0a8:101::1",
		"nat64 benchmarking":        "64:ff9b::c612:1",
		"6to4 benchmarking":         "2002:c612:1::1",
		"local-use nat64":           "64:ff9b:1::1",
		"ipv4-compatible":           "::a00:1",
		"site-local":                "fec0::1",
		"ietf protocol assignments": "192.0.0.9",
		"documentation 192.0.2":     "192.0.2.1",
		"documentation 198.51.100":  "198.51.100.1",
		"documentation 203.0.113":   "203.0.113.1",
		"discard ipv6":              "100::1",
		"srv6 sids":                 "5f00::1",
		"ietf ipv6 assignments":     "2001::1",
		"ipv6 benchmarking":         "2001:2::1",
		"documentation ipv6":        "2001:db8::1",
		"documentation 3fff":        "3fff::1",
		"zoned documentation ipv6":  "2001:db8::1%eth0",
		"zoned link-local":          "fe80::1%eth0",
		"below 2000::/3":            "1fff:ffff::1",
		"above 2000::/3":            "4000::1",
		"ipv6 below fc00":           "fbff::1",
		"ipv6 above fdff":           "fe00::1",
		"nat64 documentation":       "64:ff9b::cb00:7101",
		"teredo":                    "2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"mapped private 10":         "::ffff:10.0.0.1",
		"mapped benchmarking":       "::ffff:198.18.0.1",
	}
	for name, raw := range refused {
		t.Run(name, func(t *testing.T) {
			if !mustNotDial(netip.MustParseAddr(raw)) {
				t.Fatalf("mustNotDial(%s) = false, want a refusal", raw)
			}
			if address := net.JoinHostPort(raw, "443"); guardDial("tcp", address, nil) == nil {
				t.Fatalf("guardDial(%q) allowed a non-public address", address)
			}
		})
	}

	allowed := map[string]string{
		"public ipv4":               "93.184.216.34",
		"public ipv4 below cgnat":   "100.63.255.255",
		"public ipv4 above cgnat":   "100.128.0.0",
		"public ipv4 below 172.16":  "172.15.255.255",
		"public ipv4 above 172.31":  "172.32.0.1",
		"public ipv4 below 198.18":  "198.17.255.255",
		"public ipv4 above 198.19":  "198.20.0.1",
		"public ipv4 below 1.0.0.0": "1.0.0.1",
		"public ipv6":               "2606:4700:4700::1111",
		"public ipv6 google":        "2001:4860:4860::8888",
		"public ipv6 above 2001/23": "2001:200::1",
		"public ipv4 quad9":         "9.9.9.9",
		"public ipv4 cloudflare":    "1.1.1.1",
		"mapped public ipv4":        "::ffff:93.184.216.34",
		"mapped quad9":              "::ffff:9.9.9.9",
		"nat64 public ipv4":         "64:ff9b::808:808",
		"nat64 quad9":               "64:ff9b::909:909",
		"6to4 public ipv4":          "2002:808:808::1",
		"6to4 quad9":                "2002:909:909::1",
	}
	for name, raw := range allowed {
		t.Run(name, func(t *testing.T) {
			if mustNotDial(netip.MustParseAddr(raw)) {
				t.Fatalf("mustNotDial(%s) = true, want an ordinary public address to be dialable", raw)
			}
			if address := net.JoinHostPort(raw, "443"); guardDial("tcp", address, nil) != nil {
				t.Fatalf("guardDial(%q) refused an ordinary public address", address)
			}
		})
	}

	if !mustNotDial(netip.Addr{}) {
		t.Fatal("mustNotDial(invalid) = false, want an unparsed address to fail closed")
	}
}

func TestGuardDial_RefusesTheConcreteAddressItIsHanded(t *testing.T) {
	fakeOwnAddrs(t)
	for _, tc := range []struct {
		name    string
		network string
		address string
		want    bool
	}{
		{"loopback", "tcp4", "127.0.0.1:80", true},
		{"loopback ipv6", "tcp6", "[::1]:443", true},
		{"mapped loopback", "tcp6", "[::ffff:127.0.0.1]:443", true},
		{"unspecified", "tcp4", "0.0.0.0:80", true},
		{"this network nonzero", "tcp4", "0.0.0.1:80", true},
		{"metadata", "tcp4", "169.254.169.254:80", true},
		{"ecs metadata", "tcp4", "169.254.170.2:80", true},
		{"alibaba metadata", "tcp4", "100.100.100.200:80", true},
		{"private", "tcp4", "10.0.0.1:8080", true},
		{"unique local", "tcp6", "[fc00::1]:443", true},
		{"carrier-grade nat", "tcp4", "100.64.0.1:443", true},
		{"reserved", "tcp4", "240.0.0.1:443", true},
		{"hostname instead of an address", "tcp", "docs.example.com:443", true},
		{"no port", "tcp4", "93.184.216.34", true},
		{"empty", "tcp", "", true},
		{"unix socket path", "unix", "/var/run/docker.sock", true},
		{"port out of range", "tcp4", "93.184.216.34:99999", true},
		{"zone-qualified link-local", "tcp6", "[fe80::1%eth0]:80", true},
		{"public ipv4", "tcp4", "93.184.216.34:443", false},
		{"public ipv6", "tcp6", "[2606:4700:4700::1111]:443", false},
		{"mapped public ipv4", "tcp6", "[::ffff:93.184.216.34]:443", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := guardDial(tc.network, tc.address, nil)
			if got := err != nil; got != tc.want {
				t.Fatalf("guardDial(%q, %q) error = %v, want refusal = %v", tc.network, tc.address, err, tc.want)
			}
		})
	}
}

// The hook holds no state, so a name that answers public once and private on the
// connection actually dialed is refused on that second address.
func TestGuardDial_ClassifiesEachDialIndependently(t *testing.T) {
	for i, step := range []struct {
		address string
		want    bool
	}{
		{"93.184.216.34:443", false},
		{"169.254.169.254:80", true},
		{"93.184.216.34:443", false},
		{"10.0.0.1:80", true},
		{"93.184.216.34:443", false},
	} {
		err := guardDial("tcp4", step.address, nil)
		if got := err != nil; got != step.want {
			t.Fatalf("dial %d to %q: error = %v, want refusal = %v", i, step.address, err, step.want)
		}
	}
}

func TestGuardedDialContext_RefusesALoopbackListenerBeforeConnecting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	accepted := make(chan struct{}, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- struct{}{}
			_ = conn.Close()
		}
	}()

	conn, err := GuardedDialContext(context.Background(), "tcp", listener.Addr().String())
	if err == nil {
		_ = conn.Close()
		t.Fatal("GuardedDialContext connected to a loopback listener, want a refusal")
	}
	select {
	case <-accepted:
		t.Fatal("the loopback listener accepted a connection, want the guard to refuse before connecting")
	default:
	}
}

func TestMustNotDial_RefusesOwnAddressesInEveryForm(t *testing.T) {
	fakeOwnAddrs(t, "9.9.9.10", "2606:4700::10")
	for _, tc := range []struct {
		addr    string
		refused bool
	}{
		{"9.9.9.10", true},
		{"::ffff:9.9.9.10", true},
		{"64:ff9b::909:90a", true},
		{"2002:909:90a::1", true},
		{"2606:4700::10", true},
		{"2606:4700::10%eth0", true},
		{"9.9.9.11", false},
		{"2606:4700::11", false},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			if got := mustNotDial(netip.MustParseAddr(tc.addr)); got != tc.refused {
				t.Fatalf("mustNotDial(%s) = %v, want %v", tc.addr, got, tc.refused)
			}
			address := net.JoinHostPort(tc.addr, "443")
			if got := guardDial("tcp", address, nil) != nil; got != tc.refused {
				t.Fatalf("guardDial(%q) refused = %v, want %v", address, got, tc.refused)
			}
		})
	}
}

func TestMustNotDial_NormalizesTheOwnList(t *testing.T) {
	fakeOwnAddrs(t, "::ffff:9.9.9.10", "2606:4700::10%eth0")
	for _, raw := range []string{"9.9.9.10", "2606:4700::10"} {
		if !mustNotDial(netip.MustParseAddr(raw)) {
			t.Fatalf("mustNotDial(%s) = false, want an own address listed in another form refused", raw)
		}
		if guardDial("tcp", net.JoinHostPort(raw, "443"), nil) == nil {
			t.Fatalf("guardDial(%s) allowed an own address listed in another form", raw)
		}
	}
}

func TestMustNotDial_RefusesEverythingWhenOwnAddressesAreUnknown(t *testing.T) {
	failingOwnAddrs(t)
	if !mustNotDial(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("mustNotDial allowed a public address while the own-address list could not be read")
	}
	if guardDial("tcp4", "93.184.216.34:443", nil) == nil {
		t.Fatal("guardDial allowed a public address while the own-address list could not be read")
	}
}

func TestGuardDial_ReadsTheOwnListOnEveryDial(t *testing.T) {
	prev := ownAddrs
	t.Cleanup(func() { ownAddrs = prev })
	lists := [][]netip.Addr{nil, {netip.MustParseAddr("9.9.9.12")}}
	calls := 0
	ownAddrs = func() ([]netip.Addr, error) {
		calls++
		return lists[calls-1], nil
	}

	if err := guardDial("tcp4", "9.9.9.12:443", nil); err != nil {
		t.Fatalf("first dial refused with %v, want it allowed while the address is not own", err)
	}
	if err := guardDial("tcp4", "9.9.9.12:443", nil); err == nil {
		t.Fatal("second dial allowed, want it refused once the address became own")
	}
	if calls != 2 {
		t.Fatalf("own-address list read %d times, want once per dial", calls)
	}
}

func TestOwnAddrs_ProductionReaderIsTheProxys(t *testing.T) {
	if reflect.ValueOf(ownAddrs).Pointer() != reflect.ValueOf(netproxy.OwnAddrs).Pointer() {
		t.Fatal("webresearch does not read own addresses through netproxy.OwnAddrs")
	}
}
