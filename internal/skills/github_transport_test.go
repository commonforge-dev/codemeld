package skills

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codemeld.dev/codemeld/internal/netproxy"
)

const (
	fetchStall   = "\x00stall"
	fetchMissing = "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 23\r\n\r\n{\"message\":\"Not Found\"}"
)

type transportCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// Bubble clocks start in the year 2000, so the certificates must already be valid then.
func transportCert(ca *transportCA, names ...string) (tls.Certificate, *x509.Certificate) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: names, IsCA: ca == nil, BasicConstraintsValid: true,
		NotBefore: time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	if ca == nil {
		ca = &transportCA{template, key}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		panic(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, parsed
}

var transportCerts = sync.OnceValue(func() (certs struct {
	roots              *x509.CertPool
	good, other, rogue tls.Certificate
}) {
	root, rootCert := transportCert(nil)
	ca := &transportCA{rootCert, root.PrivateKey.(*ecdsa.PrivateKey)}
	certs.roots = x509.NewCertPool()
	certs.roots.AddCert(rootCert)
	certs.good, _ = transportCert(ca, "api.github.com", "codeload.github.com")
	certs.other, _ = transportCert(ca, "example.com", "github.com")
	certs.rogue, _ = transportCert(nil, "api.github.com", "codeload.github.com")
	return certs
})

// fetchHub stands in for GitHub behind in-memory connections. Its replies are raw HTTP; an empty one
// drops the connection and one that ends in fetchStall never finishes.
type fetchHub struct {
	replies                  map[string]string
	addrs                    map[string][]string
	own                      []string
	lookupErr, ownErr        error
	beforeLookup, beforeDial func(context.Context)
	silent                   bool
	certs                    map[string]tls.Certificate

	mu                          sync.Mutex
	lookups, dials, names, gets []string
	headers                     []http.Header
	wire                        atomic.Int64
}

func newFetchHub(t *testing.T) *fetchHub {
	t.Helper()
	h := &fetchHub{
		replies: map[string]string{fetchAPI: fetchMeta("main")},
		addrs:   map[string][]string{"api.github.com": {"140.82.112.6"}, "codeload.github.com": {"140.82.112.10"}},
		certs:   map[string]tls.Certificate{"api.github.com": transportCerts().good, "codeload.github.com": transportCerts().good},
	}
	t.Cleanup(SetGitHubNetworkForTest(GitHubNetwork{
		Lookup: h.lookup, Dial: h.dial, RootCAs: transportCerts().roots,
		OwnAddrs: func() ([]netip.Addr, error) { return transportAddrs(h.own), h.ownErr },
	}))
	return h
}

func transportAddrs(texts []string) []netip.Addr {
	addrs := make([]netip.Addr, len(texts))
	for i, text := range texts {
		addrs[i] = netip.MustParseAddr(text)
	}
	return addrs
}

func (h *fetchHub) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	h.mu.Lock()
	h.lookups = append(h.lookups, host)
	h.mu.Unlock()
	if h.beforeLookup != nil {
		h.beforeLookup(ctx)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return transportAddrs(h.addrs[host]), h.lookupErr
}

type transportCountedConn struct {
	net.Conn
	read *atomic.Int64
}

func (c transportCountedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

func (h *fetchHub) dial(ctx context.Context, network, address string) (net.Conn, error) {
	h.mu.Lock()
	h.dials = append(h.dials, network+" "+address)
	h.mu.Unlock()
	if h.beforeDial != nil {
		h.beforeDial(ctx)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	go h.serve(server)
	return transportCountedConn{client, &h.wire}, nil
}

// transportInbox buffers what the client sends, as a real socket does: with a bare net.Pipe, a TLS
// alert and the server's handshake wait for each other forever.
type transportInbox struct {
	net.Conn
	in   chan []byte
	rest []byte
}

func newTransportInbox(conn net.Conn) *transportInbox {
	b := &transportInbox{Conn: conn, in: make(chan []byte, 64)}
	go func() {
		defer close(b.in)
		for {
			p := make([]byte, 4096)
			n, err := conn.Read(p)
			if err != nil {
				return
			}
			b.in <- p[:n]
		}
	}()
	return b
}

func (b *transportInbox) Read(p []byte) (int, error) {
	if len(b.rest) == 0 {
		var ok bool
		if b.rest, ok = <-b.in; !ok {
			return 0, io.EOF
		}
	}
	n := copy(p, b.rest)
	b.rest = b.rest[n:]
	return n, nil
}

func (h *fetchHub) serve(conn net.Conn) {
	defer conn.Close()
	raw := newTransportInbox(conn)
	if h.silent {
		_, _ = io.Copy(io.Discard, raw)
		return
	}
	secure := tls.Server(raw, &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.names = append(h.names, hello.ServerName)
		cert := h.certs[hello.ServerName]
		return &cert, nil
	}})
	in := bufio.NewReader(secure)
	for {
		r, err := http.ReadRequest(in)
		if err != nil {
			return
		}
		key := r.Host + r.RequestURI
		h.mu.Lock()
		h.gets = append(h.gets, key)
		h.headers = append(h.headers, r.Header)
		reply, ok := h.replies[key]
		h.mu.Unlock()
		if !ok {
			reply = fetchMissing
		}
		head, stalled := strings.CutSuffix(reply, fetchStall)
		if _, err := io.WriteString(secure, head); err != nil || reply == "" || r.Close && !stalled {
			return
		}
		if stalled {
			_, _ = io.Copy(io.Discard, secure)
			return
		}
	}
}

func (h *fetchHub) count(prefix string) (n int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, get := range h.gets {
		if strings.HasPrefix(get, prefix) {
			n++
		}
	}
	return n
}

func (h *fetchHub) wantTraffic(t *testing.T, gets []string) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if !slices.Equal(h.gets, gets) {
		t.Errorf("GETs:\n%s\nwant:\n%s", strings.Join(h.gets, "\n"), strings.Join(gets, "\n"))
	}
	var hosts []string
	for _, get := range gets {
		host, _, _ := strings.Cut(get, "/")
		hosts = append(hosts, host)
	}
	if !slices.Equal(h.lookups, hosts) || !slices.Equal(h.names, hosts) || len(h.dials) != len(hosts) {
		t.Errorf("lookups %q, TLS names %q, dials %q, want one of each per GET", h.lookups, h.names, h.dials)
	}
}

func fetchGzip(text string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = io.WriteString(w, text)
	_ = w.Close()
	return b.String()
}

func TestGitHubTransport_ReadsOwnAddressesLikeTheProxy(t *testing.T) {
	if reflect.ValueOf(transportDirect.OwnAddrs).Pointer() != reflect.ValueOf(netproxy.OwnAddrs).Pointer() {
		t.Fatal("the GitHub transport does not read own addresses through netproxy.OwnAddrs")
	}
	SetGitHubNetworkForTest(GitHubNetwork{})()
	if transportDouble.Load() != nil || transportDirect.RootCAs != nil {
		t.Fatal("a fetch outside tests does not use the system network and certificates")
	}
}

func TestGitHubTransport_DialsOnlyCheckedAddresses(t *testing.T) {
	for _, tc := range []struct{ name, addrs, dial string }{
		{"IPv4", "9.9.9.9", "tcp 9.9.9.9:443"},
		{"IPv6", "2606:4700::1111", "tcp [2606:4700::1111]:443"},
		{"mapped", "::ffff:9.9.9.9", "tcp 9.9.9.9:443"},
		{"mixed", "127.0.0.1 10.0.0.1 ::1 fe80::1%eth0 8.8.4.4 9.9.9.9", "tcp 9.9.9.9:443"},
		{"private", "192.168.1.1", ""},
		{"mapped private", "::ffff:10.0.0.1", ""},
		{"loopback", "127.0.0.1 ::1", ""},
		{"link-local", "169.254.169.254 fe80::1", ""},
		{"unspecified", "0.0.0.0", ""},
		{"own public", "8.8.4.4 2606:4700::4", ""},
		{"none", "", ""},
	} {
		for _, host := range []string{"api.github.com", "codeload.github.com"} {
			fetchBubble(t, tc.name+" "+host, func(t *testing.T, h *fetchHub) {
				h.branch("main", fetchA)
				h.own = []string{"8.8.4.4", "2606:4700::4"}
				h.addrs[host] = strings.Fields(tc.addrs)
				got, err := h.fetch(t.Context(), t, fetchBare)
				last := ""
				if len(h.dials) > 0 {
					last = h.dials[len(h.dials)-1]
				}
				if tc.dial != "" {
					if host == "api.github.com" {
						last = h.dials[0]
					}
					if err != nil || last != tc.dial {
						t.Fatalf("dialed %q: %v, want %q", last, err, tc.dial)
					}
					h.wantTraffic(t, append(fetchCalls("ref/heads/main", "commits/"+fetchA), fetchContent+fetchA))
					return
				}
				want := "codemeld refused to connect because GitHub's address did not resolve to a public one"
				if got != nil || err == nil || err.Error() != want {
					t.Errorf("fetch = %+v, %v, want %q", got, err, want)
				}
				if h.count(host) != 0 || last != "" && last != "tcp 140.82.112.6:443" {
					t.Errorf("dialed %q", h.dials)
				}
			})
		}
	}
}

func TestGitHubTransport_ChecksTheAddressOfEveryConnection(t *testing.T) {
	fetchBubble(t, "", func(t *testing.T, h *fetchHub) {
		h.branch("main", fetchA)
		h.beforeLookup = func(context.Context) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if len(h.lookups) == 2 {
				h.addrs["api.github.com"] = []string{"127.0.0.1"}
			}
		}
		h.wantRefusal(t, fetchBare, fetchUnclear+"codemeld refused to connect because GitHub's address did not resolve to a public one")
		if !slices.Equal(h.dials, []string{"tcp 140.82.112.6:443"}) || len(h.lookups) != 2 {
			t.Errorf("dials %q after lookups %q", h.dials, h.lookups)
		}
	})
}

func TestGitHubTransport_StopsWithoutAnAddressAnswer(t *testing.T) {
	fetchBubble(t, "lookup error", func(t *testing.T, h *fetchHub) {
		h.lookupErr = errors.New("[red]\x1b server text")
		h.wantRefusal(t, fetchBare, "codemeld could not look up GitHub's address")
		if len(h.lookups) != 1 || len(h.dials) != 0 {
			t.Errorf("lookups %q, dials %q", h.lookups, h.dials)
		}
	})
	fetchBubble(t, "own addresses unknown", func(t *testing.T, h *fetchHub) {
		h.ownErr = errors.New("no interfaces")
		h.wantRefusal(t, fetchBare, "codemeld refused to connect because GitHub's address did not resolve to a public one")
		if len(h.lookups) != 1 || len(h.dials) != 0 {
			t.Errorf("lookups %q, dials %q", h.lookups, h.dials)
		}
	})
}

func TestGitHubTransport_RefusesBadCertificates(t *testing.T) {
	for name, cert := range map[string]tls.Certificate{
		"trusted for another host": transportCerts().other, "untrusted": transportCerts().rogue,
	} {
		for host, calls := range map[string]int{"api.github.com": 0, "codeload.github.com": 3} {
			fetchBubble(t, name+" "+host, func(t *testing.T, h *fetchHub) {
				h.branch("main", fetchA)
				h.certs[host] = cert
				h.wantRefusal(t, fetchBare, "codemeld could not get an answer from GitHub over a secure connection")
				if len(h.gets) != calls || len(h.dials) != calls+1 {
					t.Errorf("GETs %q, dials %q", h.gets, h.dials)
				}
			})
		}
	}
}

func TestGitHubTransport_SendsNoCredentialsOrCookies(t *testing.T) {
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "ALL_PROXY"} {
		t.Setenv(name, "http://user:secret@9.9.9.9:3128")
	}
	t.Setenv("GITHUB_TOKEN", "secret")
	t.Setenv("GH_TOKEN", "secret")
	proxied := http.DefaultTransport.(*http.Transport).Proxy
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/", nil)
	if via, err := proxied(req); err != nil || via == nil {
		t.Fatalf("the proxy variables have no effect here: %v, %v", via, err)
	}
	fetchBubble(t, "", func(t *testing.T, h *fetchHub) {
		h.branch("main", fetchA)
		h.replies[fetchAPI] = strings.Replace(fetchMeta("main"), "\r\n", "\r\nSet-Cookie: id=1; Domain=github.com; Path=/\r\n", 1)
		if _, err := h.fetch(t.Context(), t, fetchBare); err != nil {
			t.Fatal(err)
		}
		h.wantTraffic(t, append(fetchCalls("ref/heads/main", "commits/"+fetchA), fetchContent+fetchA))
		want := []string{"tcp 140.82.112.6:443", "tcp 140.82.112.6:443", "tcp 140.82.112.6:443", "tcp 140.82.112.10:443"}
		if !slices.Equal(h.dials, want) {
			t.Errorf("dials %q, want %q", h.dials, want)
		}
		for i, header := range h.headers {
			if !reflect.DeepEqual(header, http.Header{"User-Agent": {"codemeld"}, "Connection": {"close"}}) {
				t.Errorf("%s sent the headers %v", h.gets[i], header)
			}
		}
	})
}

func TestGitHubTransport_NeverRepeatsADroppedGET(t *testing.T) {
	calls := append(fetchCalls("ref/heads/main", "commits/"+fetchA), fetchContent+fetchA)
	for i, call := range calls {
		fetchBubble(t, call, func(t *testing.T, h *fetchHub) {
			h.branch("main", fetchA)
			h.replies[call] = ""
			reason := "codemeld could not get an answer from GitHub over a secure connection"
			if i == 1 || i == 2 {
				reason = fetchUnclear + reason
			}
			h.wantRefusal(t, fetchBare, reason)
			h.wantTraffic(t, calls[:i+1])
		})
	}
}

type transportCountedReader struct{ left, read int }

func (r *transportCountedReader) Read(p []byte) (int, error) {
	n := min(len(p), r.left)
	r.left -= n
	r.read += n
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

func TestTransportRead_StopsOneByteOverTheLimit(t *testing.T) {
	for _, limit := range []int{1 << 20, 20 << 20} {
		at := &transportCountedReader{left: limit}
		if got, err := transportRead(at, int64(limit)); err != nil || len(got) != limit {
			t.Errorf("%d bytes at the limit: %d, %v", limit, len(got), err)
		}
		over := &transportCountedReader{left: 3 * limit}
		if got, err := transportRead(over, int64(limit)); err == nil || got != nil || over.read != limit+1 {
			t.Errorf("limit %d: read %d bytes, returned %d, %v", limit, over.read, len(got), err)
		}
	}
}
