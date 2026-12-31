//go:build linux

package bootstrap

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"maps"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gdamore/tcell/v2"
	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/locks"
	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/skills"
)

const (
	linkBox    = "install from GitHub"
	consentBox = "confirm download"

	githubAPI     = "api.github.com/repos/octo/tools"
	githubZIP     = "codeload.github.com/octo/tools/zip/"
	githubCommitA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1"
	githubCommitB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb2"
	githubLink    = "https://github.com/octo/tools/tree/release/v1/set"
	githubSource  = "octo/tools at release/v1, folder set"
	githubMiB     = 1 << 20
)

type githubReply struct {
	status int
	kind   string
	body   []byte
	header [2]string
}

func githubJSON(format string, args ...any) githubReply {
	return githubReply{status: http.StatusOK, kind: "application/json", body: fmt.Appendf(nil, format, args...)}
}

type githubHub struct {
	t       *testing.T
	address string

	mu           sync.Mutex
	replies      map[string]githubReply
	addrs        []netip.Addr
	stall        string
	untrusted    bool
	before       func(ctx context.Context, host string)
	gets, dials  []string
	lookups      []string
	stalled      chan struct{}
	disconnected chan struct{}
}

// Bubble clocks start in the year 2000, so the certificates must already be valid then.
func githubCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"api.github.com", "codeload.github.com"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

func newGitHubHub(t *testing.T) *githubHub {
	t.Helper()
	h := &githubHub{t: t}
	h.reset()
	cert, roots := githubCertificate(t)
	server := httptest.NewUnstartedServer(h)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	rogue, _ := githubCertificate(t)
	server.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.untrusted {
			return &rogue, nil
		}
		return &cert, nil
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	h.address = server.Listener.Addr().String()
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("GITHUB_TOKEN", "ZZ-TOKEN")
	t.Cleanup(skills.SetGitHubNetworkForTest(skills.GitHubNetwork{
		Lookup: h.lookup, Dial: h.dial, RootCAs: roots, OwnAddrs: func() ([]netip.Addr, error) { return nil, nil },
	}))
	return h
}

func (h *githubHub) reset() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.replies = map[string]githubReply{}
	h.addrs = []netip.Addr{netip.MustParseAddr("140.82.112.6")}
	h.stall, h.untrusted, h.before = "", false, nil
	h.gets, h.dials, h.lookups = nil, nil, nil
	h.stalled, h.disconnected = make(chan struct{}), make(chan struct{})
	h.repository("main")
}

func (h *githubHub) change(edit func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	edit()
}

func (h *githubHub) repository(branch string) {
	h.replies[githubAPI] = githubJSON(`{"name":"tools","owner":{"login":"octo"},"private":false,"visibility":"public","default_branch":%q}`, branch)
}

func (h *githubHub) set(key string, reply githubReply) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.replies[key] = reply
}

func (h *githubHub) ref(name, kind, sha string) {
	h.set(githubAPI+"/git/ref/"+name, githubJSON(`{"ref":"refs/%s","object":{"type":%q,"sha":%q}}`, name, kind, sha))
}

func (h *githubHub) commit(sha string, archive []byte) {
	h.set(githubAPI+"/git/commits/"+sha, githubJSON(`{"sha":%q}`, sha))
	h.set(githubZIP+sha, githubReply{status: http.StatusOK, kind: "application/zip", body: archive})
}

func (h *githubHub) release(archive []byte) {
	h.ref("heads/release/v1", "commit", githubCommitA)
	h.commit(githubCommitA, archive)
}

func githubReleaseGets() []string {
	return []string{
		githubAPI, githubAPI + "/git/ref/heads/release", githubAPI + "/git/ref/tags/release", githubAPI + "/git/ref/heads/release/v1",
		githubAPI + "/git/commits/" + githubCommitA, githubAPI + "/git/ref/tags/release/v1", githubZIP + githubCommitA,
	}
}

func (h *githubHub) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	h.mu.Lock()
	h.lookups = append(h.lookups, host)
	before, addrs := h.before, h.addrs
	h.mu.Unlock()
	if before != nil {
		before(ctx, host)
	}
	return addrs, ctx.Err()
}

func (h *githubHub) dial(ctx context.Context, network, address string) (net.Conn, error) {
	h.mu.Lock()
	h.dials = append(h.dials, address)
	h.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, h.address)
}

func (h *githubHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := r.Host + r.RequestURI
	h.mu.Lock()
	h.gets = append(h.gets, key)
	reply, found := h.replies[key]
	stall, stalled, disconnected := h.stall == key, h.stalled, h.disconnected
	h.mu.Unlock()
	if r.Method != http.MethodGet || r.TLS == nil || r.TLS.ServerName != r.Host {
		h.t.Errorf("%s %s used TLS name %+v", r.Method, key, r.TLS)
	}
	for _, name := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
		if value := r.Header.Values(name); len(value) != 0 {
			h.t.Errorf("%s sent %s: %q", key, name, value)
		}
	}
	if stall {
		close(stalled)
		<-r.Context().Done()
		close(disconnected)
		return
	}
	if !found {
		reply = githubReply{status: http.StatusNotFound, kind: "application/json", body: []byte(`{"message":"Not Found"}`)}
	}
	w.Header().Set("Content-Type", reply.kind)
	w.Header().Set("Set-Cookie", "session=ZZ-COOKIE")
	if reply.header[0] != "" {
		w.Header().Set(reply.header[0], reply.header[1])
	}
	w.WriteHeader(reply.status)
	_, _ = w.Write(reply.body)
}

func (h *githubHub) wantTraffic(when string, gets ...string) {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if !slices.Equal(h.gets, gets) {
		h.t.Fatalf("%s: GETs:\n%s\nwant:\n%s", when, strings.Join(h.gets, "\n"), strings.Join(gets, "\n"))
	}
	var hosts, dials []string
	for _, get := range gets {
		host, _, _ := strings.Cut(get, "/")
		hosts, dials = append(hosts, host), append(dials, "140.82.112.6:443")
	}
	if !slices.Equal(h.lookups, hosts) || !slices.Equal(h.dials, dials) {
		h.t.Fatalf("%s: lookups %q and dials %q, want one checked address for each GET", when, h.lookups, h.dials)
	}
}

type githubEntry struct {
	name  string
	data  string
	attrs uint32
}

func githubArchive(t *testing.T, entries ...githubEntry) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, entry := range entries {
		body, err := w.CreateHeader(&zip.FileHeader{Name: entry.name, Method: zip.Deflate, ExternalAttrs: entry.attrs})
		if err == nil {
			_, err = io.WriteString(body, entry.data)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func githubFiles(folder string, files map[string]string) []githubEntry {
	var entries []githubEntry
	for _, name := range slices.Sorted(maps.Keys(files)) {
		entries = append(entries, githubEntry{name: folder + "/" + name, data: files[name], attrs: (unix.S_IFREG | 0o755) << 16})
	}
	return entries
}

var githubRan string

func githubSkill(name, description, body string) map[string]string {
	return map[string]string{
		"SKILL.md": "---\nname: " + name + "\ndescription: " + description + "\n---\n" + body, "extra.txt": "FILE-" + name + "\x00\xff",
		"scripts/deep/run.sh": "#!/bin/sh\n: > '" + githubRan + "'\n",
	}
}

func githubGood(t *testing.T, more ...githubEntry) []byte {
	t.Helper()
	return githubArchive(t, append(githubFiles("w/set/alpha", githubSkill("alpha", "A", "BODY-ALPHA")), more...)...)
}

type githubRun struct {
	*installRun
	hub *githubHub
}

func startGitHub(t *testing.T, seed func(r *refreshRun)) *githubRun {
	t.Helper()
	hub := newGitHubHub(t)
	ran := filepath.Join(t.TempDir(), "ran")
	swapVar(t, &githubRan, ran)
	g := &githubRun{installRun: startInstall(t, seed), hub: hub}
	t.Cleanup(func() { wantNoScriptRan(t, ran) })
	return g
}

func wantNoScriptRan(t *testing.T, ran string) {
	t.Helper()
	if _, err := os.Lstat(ran); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a downloaded script ran: %s exists (%v)", ran, err)
	}
}

func (g *githubRun) askFor(link string) {
	g.t.Helper()
	if boxRows(g.screen.latest(), "skills") == nil {
		g.awaitReleased("the earlier operation", "/nothing")
		g.open()
	}
	g.pressRow("skills", "Install from GitHub", func() { g.press(tcell.KeyEnter) })
	g.box(linkBox)
	g.paste(link)
	g.press(tcell.KeyEnter)
}

func (g *githubRun) approve() {
	g.t.Helper()
	g.box(consentBox)
	g.press(tcell.KeyDown, tcell.KeyEnter)
}

func (g *githubRun) download(link string) {
	g.t.Helper()
	g.askFor(link)
	g.approve()
}

func (g *githubRun) reviewDownload(names ...string) {
	g.t.Helper()
	g.download(githubLink)
	g.box(chooseBox, "Source: "+githubSource)
	g.toggle(names...)
	g.press(tcell.KeyEnter)
	g.box(confirmBox)
}

func (g *githubRun) assertUnseen(sent []provider.Request) {
	g.t.Helper()
	var transcript string
	g.onLoop(func() { transcript = g.app.TranscriptText() })
	g.source = "octo/tools"
	g.assertPrivate(sent, transcript)
	session, err := os.ReadFile(g.result.Session.Path())
	if err != nil {
		g.t.Fatal(err)
	}
	for where, text := range map[string]string{"model requests": fmt.Sprintf("%+v", sent), "session": string(session), "transcript": transcript} {
		for _, private := range []string{"github.com", githubCommitA, "Install from GitHub", "Download", "BODY-OTHER", "BODY-CHANGED", "FILE-"} {
			if strings.Contains(text, private) {
				g.t.Errorf("the %s holds %q from the skills manager", where, private)
			}
		}
	}
}

func (g *githubRun) results(want ...string) {
	g.t.Helper()
	if got := g.installRun.results(); !slices.Equal(got, want) {
		g.t.Fatalf("the results =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func (g *githubRun) confirm(want ...string) {
	g.t.Helper()
	g.confirmWithoutWaiting()
	g.results(want...)
	g.leaveResults()
}

func (g *githubRun) wantNothing(when string, files map[string]string) {
	g.t.Helper()
	g.wantReleased(when)
	g.wantScans(when, 0)
	g.wantUserFiles(when, files)
}

func (g *githubRun) try(request skills.GitHubRequest, consent skills.GitHubConsent) string {
	g.t.Helper()
	reported := make(chan []string, 1)
	g.onLoop(func() {
		install := &skillInstall{refresh: g.refresh}
		if _, err := install.fromGitHub(request, consent, func(problems []string) { reported <- problems }); err != nil {
			g.t.Error(err)
			reported <- nil
		}
	})
	select {
	case problems := <-reported:
		return strings.Join(problems, "; ")
	case <-time.After(10 * time.Second):
		g.t.Fatalf("the download was never refused; the screen shows\n%s", g.screen.latest())
	}
	return ""
}

func (g *githubRun) wantRefusal(when, link, reason string, files map[string]string) {
	g.t.Helper()
	request, err := skills.ParseGitHubSource(link)
	if err != nil {
		g.t.Fatal(err)
	}
	if got, want := g.try(request, request.Consent(true)), "Nothing was installed: "+reason; got != want {
		g.t.Fatalf("%s: got %q, want %q", when, got, want)
	}
	g.wantNothing(when, files)
}

func holdGitHubStaging(t *testing.T) *hold {
	t.Helper()
	h, stage := newHold(t), stageGitHubSkills
	swapVar(t, &stageGitHubSkills, func(ctx context.Context, archive []byte, repo, folder string, reserved map[string]bool, maxFileBytes int) (*skills.Stage, error) {
		staged, err := stage(ctx, archive, repo, folder, reserved, maxFileBytes)
		h.wait()
		return staged, err
	})
	return h
}

func TestStartTUIGitHubSkillInstall(t *testing.T) {
	g := startGitHub(t, nil)
	g.setWidth(240)
	deploy, notes := githubSkill("deploy", "Project", "BODY-PROJECT $ARGUMENTS"), githubSkill("notes", "Notes", "BODY-NOTES")
	deploy["[red]\x1b[31m.txt"] = "hostile name"
	entry := func(folder, front string) githubEntry {
		return githubEntry{name: "octo-tools-1a2b/" + folder + "SKILL.md", data: "---\n" + front + "\n---\nb"}
	}
	g.hub.release(githubArchive(t, slices.Concat(
		githubFiles("octo-tools-1a2b/set/deploy", deploy), githubFiles("octo-tools-1a2b/set/notes", notes),
		githubFiles("octo-tools-1a2b/set/other", githubSkill("other", "Other", "BODY-OTHER")), []githubEntry{
			entry("set/bad/", "name: bad"), entry("set/x/twin/", "description: T"), entry("set/y/twin/", "description: T"),
			entry("set-more/near/", "description: N"), entry("", "description: T"),
		})...))
	before := g.userFiles()
	records := slices.Clone(g.result.Session.Records())

	g.askFor(githubLink)
	g.awaitBox(consentBox, "Repository: octo/tools", "Branch, tag or commit, then folder: release/v1/set",
		"Connects to: api.github.com and codeload.github.com",
		"Finding the branch, tag or commit can send GitHub the beginning of the folder path.",
		"GitHub sends the archive of the whole repository, even when the link names one folder.", "Cancel", "Download")
	g.press(tcell.KeyEnter)
	g.awaitBox(linkBox, "Link: "+githubLink)
	g.press(tcell.KeyEnter)
	g.box(consentBox)
	g.press(tcell.KeyEscape)
	g.awaitBox(linkBox, "Link: "+githubLink)
	g.hub.wantTraffic("before the approval")
	if g.refresh.reserved() {
		t.Fatal("a declined download holds the reservation")
	}

	g.press(tcell.KeyEnter)
	g.approve()
	rows := g.box(chooseBox, "Source: "+githubSource, "Commit: "+githubCommitA, "Scope: project - "+g.project)
	want := []string{
		"    bad (bad) - invalid: description is missing or blank", "[ ] deploy (deploy)", "[ ] notes (notes)", "[ ] other (other)",
		"    twin (x/twin) - invalid: duplicate name", "    twin (y/twin) - invalid: duplicate name",
	}
	if got := rows[3:9]; !slices.Equal(got, want) {
		t.Fatalf("the review lists\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if strings.Contains(strings.Join(rows, "\n"), installPrefix) {
		t.Fatalf("the review names a temporary folder:\n%s", strings.Join(rows, "\n"))
	}
	g.hub.wantTraffic("the download", githubReleaseGets()...)
	g.hub.release(githubArchive(t, githubFiles("w/set/deploy", githubSkill("deploy", "Changed", "BODY-CHANGED"))...))

	g.toggle("deploy")
	g.box(chooseBox, "Destination: "+g.project+"/deploy", "  SKILL.md (executable)", `  [red]\x1B[31m.txt (executable)`, "  extra.txt (executable)", "  scripts/deep/run.sh (executable)")
	g.typeText("s")
	g.box(chooseBox, "Scope: global - "+g.global, "[ ] deploy (deploy)")
	g.typeText("s")
	g.box(chooseBox, "Scope: project - "+g.project, "[ ] deploy (deploy)")
	g.toggle("notes", "deploy")
	g.press(tcell.KeyEnter)
	g.awaitBox(confirmBox, "Scope: project", "Install to: "+g.project+"/deploy", "Install to: "+g.project+"/notes", "Includes 7 executable files.", untrustedNotice, "Cancel", "Install")
	g.wantScans("until the install", 0)
	g.wantUserFiles("until the install", before)
	g.confirm(
		"skipped: bad - bad - description is missing or blank", "installed: deploy - "+g.project+"/deploy", "installed: notes - "+g.project+"/notes",
		"skipped: other - "+g.project+"/other - not selected", "skipped: twin - x/twin - duplicate name", "skipped: twin - y/twin - duplicate name")
	g.wantReleased("the install")
	g.wantScans("the install", 1)
	g.hub.wantTraffic("the install", githubReleaseGets()...)
	g.wantUserFiles("the install", before, under(filepath.Join(g.project, "deploy"), deploy), under(filepath.Join(g.project, "notes"), notes))
	g.assertOnlySkillsCommandAdded("the install", records, g.result.Session.Records())

	surfaces := g.deploySurfaces("Project", "BODY-PROJECT", "deploy (project) - active", "notes (project) - active")
	surfaces.turn.lines = append(surfaces.turn.lines, "- notes: Notes")
	g.assertSurfaces("after the install", surfaces)
	sent := g.sent()
	assertSkillSchema(t, "the parent", sent[0], true)
	assertSkillSchema(t, "the child", sent[2], true)
	g.assertUnseen(sent)
	wantNoScriptRan(t, githubRan)
}

func TestStartTUIGitHub_RefusesOtherLinksOffline(t *testing.T) {
	g := startGitHub(t, nil)
	for name, link := range map[string]string{
		"prefix": "install https://github.com/octo/tools", "lookalike host": "https://github.com.evil.example/octo/tools",
		"encoded traversal": "https://github.com/octo/tools/tree/main/%2e%2e/set",
	} {
		g.askFor(link)
		g.awaitBox(linkBox, "Link: "+link, "codemeld accepts only links like https://github.com/owner/repo and https://github.com/owner/repo/tree/ref/folder")
		if g.refresh.reserved() {
			t.Errorf("%s: a refused link holds the reservation", name)
		}
		g.press(tcell.KeyEscape)
		g.box("skills")
	}
	g.hub.wantTraffic("refused links")
}

func TestSkillInstall_GitHubNeedsAnUnspentYesForTheSameRequest(t *testing.T) {
	g := startGitHub(t, nil)
	files := g.userFiles()
	parse := func() skills.GitHubRequest {
		t.Helper()
		request, err := skills.ParseGitHubSource(githubLink)
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	try := func(request skills.GitHubRequest, consent skills.GitHubConsent) string {
		t.Helper()
		got := g.try(request, consent)
		g.wantNothing("a refused download", files)
		return got
	}
	const refused = "Nothing was installed: this download was not approved, or its approval was already used"
	request, other := parse(), parse()
	elsewhere := other.Consent(true)
	for name, consent := range map[string]skills.GitHubConsent{"none": {}, "declined": request.Consent(false), "another request": elsewhere} {
		if got := try(request, consent); got != refused {
			t.Fatalf("%s: got %q, want %q", name, got, refused)
		}
	}
	g.hub.wantTraffic("without a yes")
	if got := try(other, elsewhere); got != refused {
		t.Fatalf("a mismatched yes was not spent: %q", got)
	}
	g.hub.wantTraffic("a spent yes")

	consent := request.Consent(true)
	const missing = "Nothing was installed: GitHub has no branch, tag or commit that matches the link"
	if got := try(request, consent); got != missing {
		t.Fatalf("got %q, want %q", got, missing)
	}
	gets := []string{githubAPI, githubAPI + "/git/ref/heads/release", githubAPI + "/git/ref/tags/release", githubAPI + "/git/ref/heads/release/v1", githubAPI + "/git/ref/tags/release/v1"}
	g.hub.wantTraffic("a missing branch", gets...)
	if got := try(request, consent); got != refused {
		t.Fatalf("a replayed yes gave %q, want %q", got, refused)
	}
	g.hub.wantTraffic("a replayed yes", gets...)
}

func TestStartTUIGitHub_PinsWhatTheLinkNames(t *testing.T) {
	g := startGitHub(t, nil)
	files := g.userFiles()
	root := githubArchive(t, append(githubFiles("octo-tools-1a2b", githubSkill("tools", "Whole", "BODY-TOOLS")),
		githubEntry{name: "octo-tools-1a2b/set/alpha/SKILL.md", data: "---\ndescription: A\n---\nb"})...)
	const bare = "https://github.com/octo/tools"
	for _, tc := range []struct {
		name, link, source, row string
		setup                   func(h *githubHub)
		gets                    []string
	}{
		{"the default branch", bare, "octo/tools at stable, root folder", "[ ] tools (.)",
			func(h *githubHub) {
				h.change(func() { h.repository("stable") })
				h.ref("heads/stable", "commit", githubCommitA)
			},
			[]string{"/git/ref/heads/stable", "/git/commits/" + githubCommitA}},
		{"an annotated tag", bare + "/tree/v2/set", "octo/tools at v2, folder set", "[ ] alpha (alpha)",
			func(h *githubHub) {
				h.ref("tags/v2", "tag", githubCommitB)
				h.set(githubAPI+"/git/tags/"+githubCommitB, githubJSON(`{"sha":%q,"object":{"type":"commit","sha":%q}}`, githubCommitB, githubCommitA))
			},
			[]string{"/git/ref/heads/v2", "/git/ref/tags/v2", "/git/tags/" + githubCommitB, "/git/commits/" + githubCommitA}},
		{"a full commit", bare + "/tree/" + githubCommitA + "/set/alpha", "octo/tools at " + githubCommitA + ", folder set/alpha", "[ ] alpha (.)",
			func(*githubHub) {},
			[]string{"/git/ref/heads/" + githubCommitA, "/git/ref/tags/" + githubCommitA, "/git/commits/" + githubCommitA,
				"/git/ref/heads/" + githubCommitA + "/set", "/git/ref/tags/" + githubCommitA + "/set"}},
		{"a folder without skills", bare + "/tree/v3/docs", "octo/tools at v3, folder docs", "No skills found.",
			func(h *githubHub) {
				h.ref("tags/v3", "commit", githubCommitA)
				h.commit(githubCommitA, githubArchive(t, githubEntry{name: "w/docs/README.md", data: "x"}, githubEntry{name: "w/set/SKILL.md", data: "x"}))
			},
			[]string{"/git/ref/heads/v3", "/git/ref/tags/v3", "/git/commits/" + githubCommitA}},
	} {
		g.hub.reset()
		g.hub.commit(githubCommitA, root)
		tc.setup(g.hub)
		g.download(tc.link)
		g.box(chooseBox, "Source: "+tc.source, "Commit: "+githubCommitA, tc.row)
		gets := []string{githubAPI}
		for _, path := range tc.gets {
			gets = append(gets, githubAPI+path)
		}
		g.hub.wantTraffic(tc.name, append(gets, githubZIP+githubCommitA)...)
		g.press(tcell.KeyEscape)
		g.awaitBox(linkBox, "Link: "+tc.link)
		g.press(tcell.KeyEscape)
		g.box("skills")
		g.wantNothing(tc.name, files)
	}
}

func TestStartTUIGitHub_FailuresStopWithoutARetry(t *testing.T) {
	g := startGitHub(t, func(r *refreshRun) {
		putGlobalDeploy(t)(r)
		r.result.Config["agent_instructions"] = map[string]any{"max_file_bytes": 4096}
	})
	files := g.userFiles()
	all := githubReleaseGets()
	const unclear = "codemeld could not finish checking which branch, tag or commit the link names: "
	const odd = "GitHub's answer was not what codemeld expected"
	private := githubJSON(`{"name":"tools","owner":{"login":"octo"},"private":true,"visibility":"private","default_branch":"main"}`)
	limited := githubReply{status: http.StatusTooManyRequests, kind: "application/json", body: []byte(`{"message":"[red]pwned"}`)}
	redirect := githubReply{status: http.StatusFound, kind: "application/zip", header: [2]string{"Location", "https://evil.example/x"}}
	type failure struct {
		name, reason string
		gets         []string
		setup        func(h *githubHub)
	}
	cases := []failure{
		{"a private repository", "codemeld could not confirm that the link names a public GitHub repository", all[:1], func(h *githubHub) { h.set(githubAPI, private) }},
		{"a missing repository", "codemeld could not confirm that the link names a public GitHub repository", all[:1], func(h *githubHub) { h.change(func() { delete(h.replies, githubAPI) }) }},
		{"a branch and a tag", "the link matches more than one branch, tag or commit, and codemeld does not guess which one you mean", append(all[:6:6], all[4]), func(h *githubHub) {
			h.ref("tags/release/v1", "commit", githubCommitA)
		}},
		{"an incomplete match", unclear + odd, all[:2], func(h *githubHub) { h.set(githubAPI+"/git/ref/heads/release", githubJSON(`[]`)) }},
		{"a rate limit", "GitHub is limiting requests from this computer; try again later", all[:1], func(h *githubHub) { h.set(githubAPI, limited) }},
		{"a redirect of the archive", "GitHub answered with the unexpected status 302", all, func(h *githubHub) { h.set(githubZIP+githubCommitA, redirect) }},
		{"a server error", "GitHub answered with the unexpected status 500", all[:1], func(h *githubHub) {
			h.set(githubAPI, githubReply{status: http.StatusInternalServerError, kind: "application/json"})
		}},
		{"a page instead of an archive", odd, all, func(h *githubHub) {
			h.set(githubZIP+githubCommitA, githubReply{status: http.StatusOK, kind: "text/html", body: []byte("<html>")})
		}},
	}
	for name, bad := range map[string]struct {
		reason string
		entry  githubEntry
	}{
		"a link":                 {`"w/a" in the archive is a link or is not a regular file or a folder`, githubEntry{name: "w/a", data: "/etc", attrs: (unix.S_IFLNK | 0o777) << 16}},
		"a special file":         {`"w/a" in the archive is a link or is not a regular file or a folder`, githubEntry{name: "w/a", attrs: unix.S_IFIFO << 16}},
		"an absolute path":       {`the archive holds an unsafe name: "/w/a" is not a safe path`, githubEntry{name: "/w/a"}},
		"an escaping path":       {`the archive holds an unsafe name: "w/../../a" is not a safe path`, githubEntry{name: "w/../../a"}},
		"a hostile name":         {`the archive holds "[red]\x1b[31m/a" outside its one top folder`, githubEntry{name: "[red]\x1b[31m/a"}},
		"a duplicate":            {`the archive holds "w/set/alpha/extra.txt" twice`, githubEntry{name: "w/set/alpha/extra.txt"}},
		"a file and folder":      {`the archive holds "w/set/alpha/extra.txt" as both a file and a folder`, githubEntry{name: "w/set/alpha/extra.txt/a"}},
		"a second top folder":    {`the archive holds "v/a" outside its one top folder`, githubEntry{name: "v/a"}},
		"an oversized SKILL.md":  {`"w/z/SKILL.md" in the archive is larger than 4096 bytes`, githubEntry{name: "w/z/SKILL.md", data: strings.Repeat("x", 4097)}},
		"an escaping deep child": {`the archive holds an unsafe name: "w/set/../a" is not a safe path`, githubEntry{name: "w/set/../a"}},
	} {
		cases = append(cases, failure{name, strings.ReplaceAll(bad.reason, "[", `\x5b`), all, func(h *githubHub) { h.release(githubGood(t, bad.entry)) }})
	}
	cases = append(cases,
		failure{"a damaged archive", "the archive is damaged: it has no end record", all, func(h *githubHub) { h.release([]byte("PK\x03\x04 nothing else")) }},
		failure{"only a similar folder", `the repository has no folder "set"`, all, func(h *githubHub) {
			h.release(githubArchive(t, githubFiles("w/set-more/alpha", githubSkill("alpha", "A", "b"))...))
		}},
	)
	g.open()
	for _, tc := range cases {
		g.hub.reset()
		g.hub.release(githubGood(t))
		tc.setup(g.hub)
		if !slices.Contains([]string{"a rate limit", "a hostile name", "a redirect of the archive"}, tc.name) {
			g.wantRefusal(tc.name, githubLink, tc.reason, files)
			g.hub.wantTraffic(tc.name, tc.gets...)
			continue
		}
		g.download(githubLink)
		g.awaitBox(linkBox, "Link: "+githubLink, "Nothing was installed: "+tc.reason)
		g.hub.wantTraffic(tc.name, tc.gets...)
		g.press(tcell.KeyEnter)
		g.box(consentBox)
		g.hub.wantTraffic(tc.name+", asking again", tc.gets...)
		g.press(tcell.KeyEscape, tcell.KeyEscape)
		g.box("skills", "Install - Nothing was installed: "+tc.reason)
		g.wantNothing(tc.name, files)
	}

	for _, address := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "::1"} {
		g.hub.reset()
		g.hub.release(githubGood(t))
		g.hub.change(func() { g.hub.addrs = []netip.Addr{netip.MustParseAddr(address)} })
		g.wantRefusal(address, githubLink, "codemeld refused to connect because GitHub's address did not resolve to a public one", files)
		g.hub.wantConnections(address, 1, 0)
	}
	g.hub.reset()
	g.hub.change(func() { g.hub.untrusted = true })
	g.wantRefusal("an untrusted certificate", githubLink, "codemeld could not get an answer from GitHub over a secure connection", files)
	g.hub.wantConnections("an untrusted certificate", 1, 1)
	g.closeSkills()
	g.assertSurfaces("after every failure", g.activeGlobalDeploy())
	g.assertUnseen(g.sent())
}

func (h *githubHub) wantConnections(when string, lookups, dials int) {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.lookups) != lookups || len(h.dials) != dials || len(h.gets) != 0 {
		h.t.Fatalf("%s: looked up %q, dialed %q and got %q, want %d lookups, %d dials and no request", when, h.lookups, h.dials, h.gets, lookups, dials)
	}
}

type githubLimits struct {
	entries, depth, marker, file, total, archive int
}

type githubZeros struct {
	packed []byte
	sum    uint32
}

func (l githubLimits) build(t *testing.T, folder string, noise []byte, packed map[int]githubZeros) []byte {
	t.Helper()
	marker := "---\ndescription: At the limit\n---\n"
	marker += strings.Repeat("x", l.marker-len(marker))
	var random, spare int
	var out bytes.Buffer
	build := func() {
		out.Reset()
		w := zip.NewWriter(&out)
		nodes, total := map[string]bool{}, 0
		add := func(name string, method uint16, packed []byte, size int, sum uint32) {
			body, err := w.CreateRaw(&zip.FileHeader{Name: "w/" + name, Method: method, CRC32: sum, CompressedSize64: uint64(len(packed)), UncompressedSize64: uint64(size)})
			if err == nil {
				_, err = body.Write(packed)
			}
			if err != nil {
				t.Fatal(err)
			}
			total += size
			for ; name != "."; name = path.Dir(name) {
				nodes[name] = true
			}
		}
		stored := func(name string, data []byte) { add(name, zip.Store, data, len(data), crc32.ChecksumIEEE(data)) }
		zeros := func(name string, size int) {
			z, ok := packed[size]
			if !ok {
				data := make([]byte, size)
				var out bytes.Buffer
				f, err := flate.NewWriter(&out, flate.BestSpeed)
				if err == nil {
					_, err = f.Write(data)
				}
				if err := errors.Join(err, f.Close()); err != nil {
					t.Fatal(err)
				}
				z = githubZeros{out.Bytes(), crc32.ChecksumIEEE(data)}
				packed[size] = z
			}
			add(name, zip.Deflate, z.packed, size, z.sum)
		}
		stored(folder+"/SKILL.md", []byte(marker))
		stored(strings.Repeat("d/", l.depth-1)+"f", nil)
		zeros("zeros/big", l.file)
		if l.archive > 0 {
			stored("noise/0", noise)
			stored("noise/1", noise[:random])
		}
		for n := 0; total < l.total; n++ {
			zeros(fmt.Sprintf("zeros/%d", n), min(10*githubMiB, l.total-total))
		}
		for n := len(nodes); n < l.entries-1; n++ {
			stored(fmt.Sprintf("many/%d", n), nil)
		}
		if err := errors.Join(w.SetComment(strings.Repeat("c", spare)), w.Close()); err != nil {
			t.Fatal(err)
		}
	}
	build()
	if l.archive == 0 {
		return out.Bytes()
	}
	random = l.archive - out.Len() - 1000
	build()
	spare = l.archive - out.Len()
	build()
	if out.Len() != l.archive {
		t.Fatalf("built %d bytes, want %d", out.Len(), l.archive)
	}
	return out.Bytes()
}

func TestStartTUIGitHub_AllowsEveryLimitAndNotOneMore(t *testing.T) {
	g := startGitHub(t, nil)
	files := g.userFiles()
	const folder = "2/3/4/5/6/7/8/9/10/11/12/13/14/15/16"
	const link = "https://github.com/octo/tools/tree/1/" + folder
	limits := githubLimits{entries: 10_000, depth: 16, marker: 65_536, file: 10 * githubMiB, total: 64 * githubMiB, archive: 20 * githubMiB}
	noise, packed := make([]byte, 10*githubMiB), map[int]githubZeros{}
	_, _ = mathrand.NewChaCha8([32]byte{1}).Read(noise)
	full := limits.build(t, folder, noise, packed)
	details := `{"name":"tools","owner":{"login":"octo"},"private":false,"visibility":"public","default_branch":"main"}`
	setup := func(reply int) {
		g.hub.reset()
		g.hub.set(githubAPI, githubReply{status: http.StatusOK, kind: "application/json", body: []byte(details + strings.Repeat(" ", reply-len(details)))})
		g.hub.ref("heads/1", "commit", githubCommitA)
		g.hub.commit(githubCommitA, full)
	}
	calls := func(when string, api, archives int) {
		t.Helper()
		g.hub.mu.Lock()
		defer g.hub.mu.Unlock()
		got := map[string]int{}
		for _, get := range g.hub.gets {
			host, _, _ := strings.Cut(get, "/")
			got[host]++
		}
		if got["api.github.com"] != api || got["codeload.github.com"] != archives || len(g.hub.dials) != api+archives {
			t.Fatalf("%s: %v over %d connections, want %d API calls and %d archives", when, got, len(g.hub.dials), api, archives)
		}
	}
	setup(githubMiB)
	g.download(link)
	g.box(chooseBox, "Source: octo/tools at 1, folder "+folder, "[ ] 16 (.)")
	calls("at every limit", 32, 1)
	g.press(tcell.KeyEscape)
	g.box(linkBox)
	g.press(tcell.KeyEscape)
	g.box("skills")
	g.wantNothing("at every limit", files)

	small := githubLimits{entries: 30, depth: 2, marker: 100, file: 1, total: 1000}
	for _, tc := range []struct {
		name, reason  string
		api, archives int
		change        func(l *githubLimits)
		setup         func()
	}{
		{"entries", "the archive holds more than 10000 files and folders", 32, 1, func(l *githubLimits) { l.entries = 10_001 }, nil},
		{"depth", "the archive holds files or folders more than 16 levels down", 32, 1, func(l *githubLimits) { l.depth = 17 }, nil},
		{"SKILL.md", `"w/` + folder + `/SKILL.md" in the archive is larger than 65536 bytes`, 32, 1, func(l *githubLimits) { l.marker = 65_537 }, nil},
		{"file", `"w/zeros/big" in the archive is larger than 10485760 bytes`, 32, 1, func(l *githubLimits) { l.file = 10*githubMiB + 1 }, nil},
		{"total", "the files in the archive add up to more than 67108864 bytes", 32, 1, func(l *githubLimits) { l.total = 64*githubMiB + 1 }, nil},
		{"compressed archive", "GitHub's answer was larger than codemeld accepts", 32, 1, func(l *githubLimits) { *l = limits; l.archive++ }, nil},
		{"reply", "GitHub's answer was larger than codemeld accepts", 1, 0, nil, func() { setup(githubMiB + 1) }},
		{"API calls", "codemeld could not finish checking which branch, tag or commit the link names: the link needs more than 32 requests to check", 32, 0, nil, func() {
			g.hub.change(func() { delete(g.hub.replies, githubAPI+"/git/ref/heads/1") })
			g.hub.ref("tags/1", "tag", githubCommitB)
			g.hub.set(githubAPI+"/git/tags/"+githubCommitB, githubJSON(`{"sha":%q,"object":{"type":"commit","sha":%q}}`, githubCommitB, githubCommitA))
		}},
	} {
		setup(githubMiB)
		if tc.change != nil {
			over := small
			tc.change(&over)
			g.hub.commit(githubCommitA, over.build(t, folder, noise, packed))
		} else {
			tc.setup()
		}
		g.wantRefusal("one more: "+tc.name, link, tc.reason, files)
		calls("one more: "+tc.name, tc.api, tc.archives)
	}
}

func TestStartTUIGitHub_StopsAfter30Seconds(t *testing.T) {
	hub := newGitHubHub(t)
	for _, tc := range []struct {
		name  string
		phase time.Duration
	}{{"four phases in 28 seconds", 7 * time.Second}, {"four phases in 32 seconds", 8 * time.Second}} {
		t.Run(tc.name, func(t *testing.T) {
			hub.reset()
			hub.ref("heads/main", "commit", githubCommitA)
			hub.commit(githubCommitA, githubArchive(t, githubEntry{name: "w/SKILL.md", data: "---\ndescription: A\n---\nb"}))
			hub.change(func() {
				hub.before = func(ctx context.Context, _ string) {
					select {
					case <-ctx.Done():
					case <-time.After(tc.phase):
					}
				}
			})
			synctest.Test(t, func(t *testing.T) {
				g := &githubRun{installRun: startInstall(t, nil), hub: hub}
				files := g.userFiles()
				g.download("https://github.com/octo/tools")
				g.box(linkBox, "downloading…")
				time.Sleep(4*tc.phase - time.Second)
				if tc.phase == 7*time.Second {
					g.box(linkBox, "downloading…")
					time.Sleep(2 * time.Second)
					g.box(chooseBox, "[ ] tools (.)")
					return
				}
				g.awaitBox(linkBox, "Link: https://github.com/octo/tools", "Nothing was installed: GitHub did not finish answering within 30 seconds")
				g.wantNothing("a timeout", files)
			})
		})
	}
}

const githubKept = "skills are being updated; your input was kept"

func (g *githubRun) refusedTurn(when string) {
	g.t.Helper()
	if ok, notice := g.submit("hello"); ok || notice != githubKept || len(g.sent()) != 0 {
		g.t.Fatalf("a turn %s: accepted = %v with %q", when, ok, notice)
	}
	g.onLoop(func() { g.app.SeedInput("") })
}

func (g *githubRun) stallAt(key string) (stalled, disconnected <-chan struct{}) {
	g.hub.change(func() { g.hub.stall, stalled, disconnected = key, g.hub.stalled, g.hub.disconnected })
	return stalled, disconnected
}

func TestStartTUIGitHub_RefusedWhileOtherWorkRuns(t *testing.T) {
	for _, name := range []string{"turn", "tool", "child", "compaction", "operation"} {
		t.Run(name, func(t *testing.T) {
			g := startGitHub(t, putGlobalDeploy(t))
			g.hub.release(githubGood(t))
			files := g.userFiles()
			h, rounds, input, want := newHold(t), loadingRounds("deploy"), "begin", "not available while a turn is running"
			block := func(n int) {
				round := rounds[n]
				rounds[n] = func(req provider.Request) []byte {
					h.wait()
					return round(req)
				}
			}
			finish := func() { h.release(); g.turns.Wait() }
			switch name {
			case "turn":
				block(0)
			case "tool":
				g.toolHold.Store(h)
			case "child":
				block(2)
			case "compaction":
				block(0)
				input, want = "/compact", "not available while compaction is running"
				finish = func() {
					h.release()
					g.await("the end of compaction", func(string) bool { return !g.refresh.compact.held() })
				}
			}
			g.open()
			if name == "operation" {
				op := g.mustBegin(false)
				input, want, finish = "", "skills are already being updated", func() { op.abandon() }
			}
			g.script(rounds...)
			if input != "" {
				if ok, notice := g.submit(input); !ok {
					t.Fatalf("%s was rejected: %s", input, notice)
				}
				<-h.entered
			}
			g.download(githubLink)
			g.awaitBox(linkBox, "Link: "+githubLink, want)
			finish()
			g.hub.wantTraffic("while it runs")
			g.wantScans("while it runs", 0)
			g.wantUserFiles("while it runs", files)

			g.press(tcell.KeyEnter)
			g.approve()
			g.box(chooseBox, "Source: "+githubSource)
		})
	}
}

func TestStartTUIGitHub_CancellingChangesNothingAndTurnsWait(t *testing.T) {
	staging := holdGitHubStaging(t)
	g := startGitHub(t, putGlobalDeploy(t))
	files := g.userFiles()
	g.hub.release(githubGood(t))

	stalled, disconnected := g.stallAt(githubZIP + githubCommitA)
	g.download(githubLink)
	<-stalled
	g.press(tcell.KeyEnter, tcell.KeyEnter)
	g.refusedTurn("during the download")
	g.press(tcell.KeyEscape)
	select {
	case <-disconnected:
	case <-time.After(10 * time.Second):
		t.Fatal("Esc did not stop the download")
	}
	g.awaitRow("Install - cancelled")
	g.wantNothing("Esc during the download", files)
	g.hub.wantTraffic("Esc during the download", githubReleaseGets()...)

	g.hub.reset()
	g.hub.release(githubGood(t))
	g.download(githubLink)
	<-staging.entered
	if left := g.leftovers(); len(left) != 1 || filepath.Dir(left[0]) != g.temp {
		t.Fatalf("the held staging made %q, want one folder in %s", left, g.temp)
	}
	g.refusedTurn("during the staging")
	g.press(tcell.KeyEscape)
	g.awaitRow("Install - cancelling…")
	if !g.refresh.reserved() {
		t.Fatal("Esc released the operation before its work ended")
	}
	g.download(githubLink)
	g.awaitBox(linkBox, "Link: "+githubLink, "skills are already being updated")
	staging.release()
	g.awaitReleased("Esc during the staging", g.global)
	g.awaitBox(linkBox, "Link: "+githubLink, "skills are already being updated")
	g.press(tcell.KeyEscape)
	g.box("skills")
	g.wantNothing("Esc during the staging", files)
	g.hub.wantTraffic("Esc during the staging", githubReleaseGets()...)
}

func TestStartTUIGitHub_OnlyTheExplicitInstallCommitsOnce(t *testing.T) {
	var commits atomic.Int32
	commit := commitSkills
	swapVar(t, &commitSkills, func(p *skills.Publication, ctx context.Context, names []string) skills.PublishResult {
		commits.Add(1)
		return commit(p, ctx, names)
	})
	g := startGitHub(t, putGlobalDeploy(t))
	g.setWidth(280)
	files := g.userFiles()
	g.hub.release(githubGood(t, githubFiles("w/set/beta", githubSkill("beta", "B", "BODY-BETA"))...))

	g.reviewDownload("alpha", "beta")
	g.refusedTurn("during the confirmation")
	g.press(tcell.KeyEscape)
	g.box(chooseBox, "[x] alpha (alpha)", "[x] beta (beta)")
	g.press(tcell.KeyEnter)
	g.box(confirmBox)
	g.press(tcell.KeyEnter)
	g.box("skills")
	g.wantNothing("Enter on the default Cancel", files)
	g.download(githubLink)
	g.box(chooseBox)
	g.press(tcell.KeyEscape)
	g.awaitBox(linkBox, "Link: "+githubLink)
	g.wantNothing("Esc out of the selection", files)
	g.press(tcell.KeyEscape)
	g.box("skills")
	if got := commits.Load(); got != 0 {
		t.Fatalf("cancelled reviews committed %d times", got)
	}

	g.reviewDownload("alpha", "beta")
	h := newHold(t)
	onInstallRename(t, func(name string, rename func() error) error {
		if name == "alpha" {
			h.wait()
		}
		return rename()
	})
	g.press(tcell.KeyDown, tcell.KeyEnter, tcell.KeyEnter, tcell.KeyEnter)
	<-h.entered
	g.refusedTurn("during the install")
	g.press(tcell.KeyEscape)
	g.awaitRow("Install - cancelling…")
	scan := newHold(t)
	g.scanHold.Store(scan)
	h.release()
	<-scan.entered
	g.refusedTurn("before the publication")
	scan.release()
	g.awaitRow("Install - installed: alpha - " + g.project + "/alpha; skipped: beta - " + g.project + "/beta - cancelled")
	g.awaitRow("alpha (project) - active")
	g.wantReleased("a cancelled install")
	g.wantScans("a cancelled install", 1)
	g.wantUserFiles("a cancelled install", files, under(g.project+"/alpha", githubSkill("alpha", "A", "BODY-ALPHA")))
	if got := commits.Load(); got != 1 {
		t.Fatalf("repeated Enter committed %d times, want once", got)
	}
}

func TestStartTUIGitHub_ExplainsConflictsWithoutAnotherDownload(t *testing.T) {
	g := startGitHub(t, func(r *refreshRun) {
		putSkill(t, r.project, "masked", "description: Paused\n", "BODY")
		putSkill(t, r.project, "broken", "name: other\ndescription: Invalid\n", "BODY")
		putSkill(t, r.global, "shared", "description: Global\n", "BODY")
		writePauseFile(t, r.result.Home, `{"global":[],"projects":{"`+r.result.ProjectRoot+`":["masked"]}}`)
	})
	var entries []githubEntry
	for _, name := range []string{"broken", "free", "masked", "shared"} {
		entries = append(entries, githubFiles("w/set/"+name, githubSkill(name, "New", "BODY"))...)
	}
	g.hub.release(githubArchive(t, entries...))
	files := g.userFiles()
	g.download(githubLink)
	facts := func(row string, want ...string) {
		t.Helper()
		g.pressRow(chooseBox, row, func() {})
		name := strings.Fields(strings.TrimLeft(row, "[ ]"))[0]
		rows := g.box(chooseBox, append([]string{"Name: " + name}, want...)...)
		if len(want) == 1 && slices.ContainsFunc(rows, func(row string) bool { return strings.HasPrefix(row, "Shadowing: ") }) {
			t.Fatalf("%s explains shadowing:\n%s", row, strings.Join(rows, "\n"))
		}
	}
	const taken = " - conflict: destination exists"
	g.box(chooseBox, "    broken (broken)"+taken, "[ ] free (free)", "    masked (masked)"+taken, "[ ] shared (shared)")
	facts("[ ] free (free)", "Destination: "+g.project+"/free")
	facts("[ ] shared (shared)", "Destination: "+g.project+"/shared", "Shadowing: hides the global copy in this project: "+g.global+"/shared")
	g.pressRow(chooseBox, "    masked (masked)"+taken, func() { g.typeText(" ") })
	g.press(tcell.KeyEnter)
	g.box(chooseBox, "Select at least one skill with Space first.")
	g.typeText("s")
	g.box(chooseBox, "[ ] broken (broken)", "[ ] free (free)", "[ ] masked (masked)", "    shared (shared)"+taken)
	facts("[ ] broken (broken)", "Destination: "+g.global+"/broken")
	facts("[ ] masked (masked)", "Destination: "+g.global+"/masked", "Shadowing: hidden in this project by its own paused copy: "+g.project+"/masked")
	g.hub.wantTraffic("changing the scope", githubReleaseGets()...)
	g.press(tcell.KeyEscape, tcell.KeyEscape)
	g.box("skills")
	g.wantNothing("a cancelled review", files)
}

func TestStartTUIGitHub_NeverReplacesOrLeavesItsFolder(t *testing.T) {
	g := startGitHub(t, func(r *refreshRun) { putSkill(t, r.project, "kept", "description: Kept\n", "BODY-KEPT") })
	g.setWidth(280)
	gamma := githubSkill("gamma", "G", "BODY-GAMMA")
	g.hub.release(githubGood(t, slices.Concat(githubFiles("w/set/beta", githubSkill("beta", "B", "BODY-BETA")), githubFiles("w/set/gamma", gamma))...))
	dest := func(name string) string { return filepath.Join(g.project, name) }
	files := g.userFiles()
	g.reviewDownload("alpha", "beta", "gamma")
	onInstallRename(t, func(name string, rename func() error) error {
		if name == "alpha" {
			if err := os.Mkdir(dest(name), 0o755); err != nil {
				t.Error(err)
			}
		}
		return rename()
	})
	if err := os.Symlink("nowhere", dest("beta")); err != nil {
		t.Fatal(err)
	}
	g.confirm("skipped: alpha - "+dest("alpha")+" - destination exists", "skipped: beta - "+dest("beta")+" - destination exists", "installed: gamma - "+dest("gamma"))
	g.wantReleased("racing destinations")
	g.wantScans("racing destinations", 1)
	if target, err := os.Readlink(dest("beta")); err != nil || target != "nowhere" {
		t.Fatalf("the dangling link became %q (%v)", target, err)
	}
	if err := os.Remove(dest("beta")); err != nil {
		t.Fatal(err)
	}
	g.wantUserFiles("racing destinations", files, under(dest("gamma"), gamma))

	g.reviewDownload("beta")
	state, outside := filepath.Dir(g.project), t.TempDir()
	moved := state + "-moved"
	if err := errors.Join(os.Rename(state, moved), os.Mkdir(filepath.Join(outside, "skills"), 0o755), os.Symlink(outside, state)); err != nil {
		t.Fatal(err)
	}
	g.confirmWithoutWaiting()
	rows := g.installRun.results()
	if last := rows[len(rows)-2]; !strings.HasPrefix(last, "failed: beta - "+dest("beta")+" - ") {
		t.Fatalf("a swapped folder gave %q", rows)
	}
	for _, folder := range []string{filepath.Join(outside, "skills"), filepath.Join(moved, "skills", "beta")} {
		if entries, err := os.ReadDir(folder); len(entries) != 0 {
			t.Fatalf("a swapped folder left %v in %s (%v)", entries, folder, err)
		}
	}
}

func TestStartTUIGitHub_ReportsLockAndActivationFailures(t *testing.T) {
	g := startGitHub(t, putGlobalDeploy(t))
	g.setWidth(240)
	g.hub.release(githubGood(t))
	files, dest := g.userFiles(), g.project+"/alpha"

	g.reviewDownload("alpha")
	unlock, _, err := locks.Acquire(pauseFilePath(g.result.Home)+".lock", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	const busy = "another codemeld process is changing the skill pause file"
	g.confirm("Nothing was installed: "+busy+"; try again", "failed: alpha - "+dest+" - "+busy)
	unlock()
	g.wantNothing("a held lock", files)
	g.hub.wantTraffic("a held lock", githubReleaseGets()...)

	g.reviewDownload("alpha")
	writePauseFile(t, g.result.Home, `{"global":["ZZ-SECRET"],"projects":{}}`)
	g.confirm("Nothing was installed; skills are not active: "+pauseFatal, "failed: alpha - "+dest+" - "+pauseFatal)
	g.wantNothing("a corrupt pause file", files)
	g.assertSurfaces("a corrupt pause file", g.disabledDeploy(pauseFatal, "deploy (global)"))
	dropSkills(t, pauseFilePath(g.result.Home))
	g.rescan()
	g.wantScans("the repair", 1)
	if got, want := g.managerRows(), g.activeGlobalDeploy().manager; !slices.Equal(got, want) {
		t.Fatalf("after the repair the list = %q, want %q", got, want)
	}

	const clash = `the skill commands could not be built: registry: duplicate canonical name "help"`
	alter := func(set *skills.Set) {
		set.Loaded = append(set.Loaded, skills.Skill{Name: "help", Description: "ZZ-CLASH", Layer: skills.Global, Body: "BODY-CLASH"})
	}
	g.reviewDownload("alpha")
	g.alter.Store(&alter)
	g.confirm("Installed but activation failed: "+clash, "installed: alpha - "+dest)
	g.wantReleased("a failed activation")
	g.wantScans("a failed activation", 1)
	g.wantUserFiles("a failed activation", files, under(dest, githubSkill("alpha", "A", "BODY-ALPHA")))
	disabled := g.disabledDeploy(clash, "deploy (global)")
	disabled.manager = append(disabled.manager, "alpha (project)")
	slices.Sort(disabled.manager[len(disabled.manager)-2:])
	g.assertSurfaces("a failed activation", disabled)
	g.rescan()
	if rows := g.managerRows(); !slices.Contains(rows, "alpha (project) - active") || !slices.Contains(rows, "deploy (global) - active") {
		t.Fatalf("after the rescan the list = %q", rows)
	}
	g.assertUnseen(g.sent())
}

func TestStartTUIGitHub_RemovesLeftoversOnlyAfterTheYes(t *testing.T) {
	needsUser(t)
	g := startGitHub(t, nil)
	g.setWidth(340)
	g.hub.release(githubGood(t))
	leftover := filepath.Join(g.temp, installPrefix+"ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	stuck := filepath.Join(g.temp, installPrefix+strings.Repeat("A", 26))
	inner := filepath.Join(stuck, "sub")
	if err := errors.Join(os.MkdirAll(filepath.Join(leftover, "sub"), 0o700), os.MkdirAll(inner, 0o700),
		os.WriteFile(filepath.Join(inner, "f"), nil, 0o600), os.Chmod(inner, 0o500)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(inner, 0o700) })
	unswept := "Cleanup failed: remove the temporary folder " + stuck + ": remove " + inner + "/f: permission denied"

	g.askFor(githubLink)
	g.box(consentBox)
	g.press(tcell.KeyEnter)
	g.awaitBox(linkBox, "Link: "+githubLink)
	if _, err := os.Lstat(leftover); err != nil {
		t.Fatalf("declining removed the leftover: %v", err)
	}
	swept := false
	g.hub.change(func() {
		g.hub.before = func(context.Context, string) {
			_, err := os.Lstat(leftover)
			swept = errors.Is(err, os.ErrNotExist)
		}
		g.hub.addrs = nil
	})
	g.press(tcell.KeyEnter)
	g.approve()
	g.awaitBox(linkBox, "Link: "+githubLink, "Nothing was installed: codemeld refused to connect because GitHub's address did not resolve to a public one", unswept)
	if !swept {
		t.Fatal("the download began before the leftover was removed")
	}

	g.hub.reset()
	g.hub.release(githubGood(t))
	g.press(tcell.KeyEnter)
	g.approve()
	g.box(chooseBox, "Source: "+githubSource)
	g.wantGone("when the review opens", leftover)
	g.typeText("s")
	g.box(chooseBox, "Scope: global - "+g.global)
	g.toggle("alpha")
	g.press(tcell.KeyEnter)
	g.box(confirmBox)
	g.confirm(unswept, "installed: alpha - "+g.global+"/alpha")
	g.wantScans("an install beside a leftover", 1)
	if got, want := g.settingsRows(), []string{"alpha   main model"}; !slices.Equal(got, want) {
		t.Fatalf("the child model settings = %q, want %q", got, want)
	}
}

func TestStartTUIGitHub_QuittingCancelsAndCleansUp(t *testing.T) {
	for _, during := range []string{"download", "staging", "dropped handoff", "review"} {
		t.Run(during, func(t *testing.T) {
			var staging *hold
			if during == "staging" || during == "dropped handoff" {
				staging = holdGitHubStaging(t)
			}
			g := startGitHub(t, nil)
			if staging != nil {
				t.Cleanup(staging.release)
			}
			g.hub.release(githubGood(t))
			files := g.userFiles()
			var left []string
			g.onExit = func() { left = g.leftovers() }
			switch during {
			case "download":
				stalled, disconnected := g.stallAt(githubZIP + githubCommitA)
				g.download(githubLink)
				<-stalled
				defer func() { <-disconnected }()
			case "review":
				g.reviewDownload("alpha")
			default:
				g.download(githubLink)
				<-staging.entered
				if len(g.leftovers()) != 1 {
					t.Fatalf("the held staging made %q, want one folder", g.leftovers())
				}
			}
			if during == "dropped handoff" {
				g.onLoop(g.app.BeginShutdown)
				<-g.app.Done()
				staging.release()
				g.refresh.quit(io.Discard)
			} else {
				g.submitExit()
				g.awaitQuitWait()
				if staging != nil {
					g.wantNoExit()
					staging.release()
				}
				g.wantExit(exitState{0, g.hint(), ""})
			}
			if len(left) != 0 {
				t.Fatalf("at exit %q remain", left)
			}
			g.wantCleaned("quitting")
			g.wantScans("quitting", 0)
			g.wantUserFiles("quitting", files)
		})
	}
}

type stagingContext struct {
	context.Context
	check func()
}

func (c stagingContext) Err() error {
	c.check()
	return c.Context.Err()
}

func TestStartTUIGitHub_StopsStagingThatIsStillRunning(t *testing.T) {
	for _, how := range []string{"Esc", "/exit"} {
		t.Run(how, func(t *testing.T) {
			entered, stopped, stage := make(chan struct{}), newHold(t), stageGitHubSkills
			swapVar(t, &stageGitHubSkills, func(ctx context.Context, archive []byte, repo, folder string, reserved map[string]bool, maxFileBytes int) (*skills.Stage, error) {
				held := false
				return stage(stagingContext{ctx, func() {
					written, _ := filepath.Glob(filepath.Join(os.TempDir(), installPrefix+"*", "alpha", "SKILL.md"))
					if held || len(written) == 0 {
						return
					}
					held = true
					close(entered)
					select {
					case <-ctx.Done():
					case <-time.After(10 * time.Second):
						t.Error("the context of the staging was never cancelled")
					}
					stopped.wait()
				}}, archive, repo, folder, reserved, maxFileBytes)
			})
			g := startGitHub(t, nil)
			t.Cleanup(stopped.release)
			g.hub.release(githubGood(t))
			files := g.userFiles()
			var left []string
			g.onExit = func() { left = g.leftovers() }
			g.download(githubLink)
			<-entered
			if how == "Esc" {
				g.press(tcell.KeyEscape)
				<-stopped.entered
				g.awaitRow("Install - cancelling…")
				if !g.refresh.reserved() {
					t.Fatal("Esc released the operation before its staging ended")
				}
				stopped.release()
				g.awaitRow("Install - cancelled")
				g.wantNothing("Esc during the staging", files)
				return
			}
			g.submitExit()
			g.awaitQuitWait()
			<-stopped.entered
			g.wantNoExit()
			stopped.release()
			g.wantExit(exitState{0, g.hint(), ""})
			if len(left) != 0 {
				t.Fatalf("at exit %q remain", left)
			}
			g.wantCleaned("quitting")
			g.wantScans("quitting", 0)
			g.wantUserFiles("quitting", files)
		})
	}
}

func TestStartTUIGitHub_SaysWhenTheExtractedCopyIsNotRemoved(t *testing.T) {
	for _, how := range []string{"delivered", "Esc", "/exit"} {
		t.Run(how, func(t *testing.T) {
			h, stage, extracted := newHold(t), stageGitHubSkills, ""
			swapVar(t, &stageGitHubSkills, func(ctx context.Context, archive []byte, repo, folder string, reserved map[string]bool, maxFileBytes int) (*skills.Stage, error) {
				planted := false
				staged, err := stage(stagingContext{ctx, func() {
					made, _ := filepath.Glob(filepath.Join(os.TempDir(), installPrefix+"*"))
					switch {
					case len(made) == 1 && extracted == "":
						extracted = made[0]
					case len(made) == 2 && !planted:
						planted = true
						if err := os.WriteFile(filepath.Join(extracted, "foreign"), nil, 0o600); err != nil {
							t.Error(err)
						}
					}
				}}, archive, repo, folder, reserved, maxFileBytes)
				h.wait()
				return staged, err
			})
			g := startGitHub(t, nil)
			t.Cleanup(h.release)
			g.setWidth(560)
			g.hub.release(githubGood(t))
			files := g.userFiles()
			g.download(githubLink)
			<-h.entered
			unremoved := "Cleanup failed: remove the temporary folder " + extracted + ": remove " + extracted + "/foreign: codemeld did not make it, or it changed since"
			switch how {
			case "delivered":
				h.release()
				g.awaitBox(linkBox, "Link: "+githubLink, "Nothing was installed: the temporary copy of the download could not be removed", unremoved)
			case "Esc":
				g.press(tcell.KeyEscape)
				g.awaitRow("Install - cancelling…")
				h.release()
				g.awaitRow("Install - " + unremoved)
			case "/exit":
				g.submitExit()
				g.awaitQuitWait()
				h.release()
				g.wantExit(exitState{0, installUnclean + g.hint(), ""})
			}
			g.awaitReleased(how, g.global)
			if got := g.leftovers(); !slices.Equal(got, []string{extracted}) {
				t.Fatalf("%q remain, want only %s", got, extracted)
			}
			g.wantScans(how, 0)
			g.wantUserFiles(how, files)
		})
	}
}

func TestSkillInstall_QuittingCancelsTheDownloadItself(t *testing.T) {
	g := startGitHub(t, nil)
	g.hub.release(githubGood(t))
	files := g.userFiles()
	stalled, _ := g.stallAt(githubZIP + githubCommitA)
	g.download(githubLink)
	<-stalled
	var out strings.Builder
	g.refresh.quit(&out)
	if out.Len() != 0 {
		t.Fatalf("quitting printed %q", out.String())
	}
	g.wantCleaned("quitting")
	g.wantUserFiles("quitting", files)
}
