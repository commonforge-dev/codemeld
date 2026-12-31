package skills

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"

	"codemeld.dev/codemeld/internal/netproxy"
)

const (
	transportAPIHost     = "api.github.com"
	transportArchiveHost = "codeload.github.com"
	transportHeaderBytes = 64 << 10
)

// transportReason is text that holds nothing the server sent, so it is safe to show.
type transportReason string

func (r transportReason) Error() string { return string(r) }

const (
	errTransportLookup  = transportReason("codemeld could not look up GitHub's address")
	errTransportAddress = transportReason("codemeld refused to connect because GitHub's address did not resolve to a public one")
	errTransportConnect = transportReason("codemeld could not get an answer from GitHub over a secure connection")
	errTransportLimited = transportReason("GitHub is limiting requests from this computer; try again later")
	errTransportReply   = transportReason("GitHub's answer was not what codemeld expected")
	errTransportSize    = transportReason("GitHub's answer was larger than codemeld accepts")
	errTransportCut     = transportReason("GitHub's answer ended too early")
)

type GitHubNetwork struct {
	Lookup   func(ctx context.Context, host string) ([]netip.Addr, error)
	OwnAddrs func() ([]netip.Addr, error)
	Dial     func(ctx context.Context, network, address string) (net.Conn, error)
	RootCAs  *x509.CertPool
}

var (
	transportDirect = GitHubNetwork{
		Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		OwnAddrs: netproxy.OwnAddrs,
		Dial:     (&net.Dialer{}).DialContext,
	}
	transportDouble atomic.Pointer[GitHubNetwork]
)

// SetGitHubNetworkForTest replaces what the next fetches look up and dial, never the checks on it.
// intentional: test-only seam (no production caller by design).
func SetGitHubNetworkForTest(n GitHubNetwork) func() {
	orig := transportDouble.Swap(&n)
	return func() { transportDouble.Store(orig) }
}

func newGitHubTransport() *http.Transport {
	n := transportDirect
	if double := transportDouble.Load(); double != nil {
		n = *double
	}
	return &http.Transport{
		DialContext:     n.dialPublic,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: n.RootCAs},
		// net/http silently repeats a GET that fails on a reused connection.
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: transportHeaderBytes,
	}
}

func (n GitHubNetwork) dialPublic(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addrs, err := n.Lookup(ctx, host)
	if err != nil {
		return nil, errTransportLookup
	}
	for _, a := range addrs {
		if netproxy.Dialable(a, n.OwnAddrs) {
			return n.Dial(ctx, network, net.JoinHostPort(a.Unmap().WithZone("").String(), port))
		}
	}
	return nil, errTransportAddress
}

func transportGet(ctx context.Context, rt http.RoundTripper, url, mediaType string, limit int64, statuses ...int) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, errTransportConnect
	}
	req.Header.Set("User-Agent", "codemeld")
	resp, err := rt.RoundTrip(req)
	if err != nil {
		var reason transportReason
		if errors.As(err, &reason) {
			return 0, nil, reason
		}
		return 0, nil, errTransportConnect
	}
	defer func() { _ = resp.Body.Close() }()
	if err := transportCheck(resp, mediaType, statuses); err != nil {
		return 0, nil, err
	}
	body, err := transportRead(resp.Body, limit)
	return resp.StatusCode, body, err
}

func transportCheck(resp *http.Response, mediaType string, statuses []int) error {
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden &&
		(resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != "") {
		return errTransportLimited
	}
	if !slices.Contains(statuses, resp.StatusCode) {
		return transportReason(fmt.Sprintf("GitHub answered with the unexpected status %d", resp.StatusCode))
	}
	for _, encoding := range resp.Header.Values("Content-Encoding") {
		if !strings.EqualFold(encoding, "identity") {
			return errTransportReply
		}
	}
	if got, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || got != mediaType {
		return errTransportReply
	}
	return nil
}

func transportRead(body io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if int64(len(data)) > limit {
		return nil, errTransportSize
	}
	if err != nil {
		return nil, errTransportCut
	}
	return data, nil
}
