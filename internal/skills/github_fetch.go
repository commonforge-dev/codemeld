package skills

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const (
	fetchTimeout      = 30 * time.Second
	fetchAPICalls     = 32
	fetchReplyBytes   = 1 << 20
	fetchArchiveBytes = 20 << 20
)

var (
	errFetchConsent    = errors.New("this download was not approved, or its approval was already used")
	errFetchTimeout    = errors.New("GitHub did not finish answering within 30 seconds")
	errFetchRepository = errors.New("codemeld could not confirm that the link names a public GitHub repository")
	errFetchMissing    = errors.New("GitHub has no branch, tag or commit that matches the link")
	errFetchAmbiguous  = errors.New("the link matches more than one branch, tag or commit, and codemeld does not guess which one you mean")
	errFetchCalls      = errors.New("the link needs more than 32 requests to check")

	fetchSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// GitHubDisclosure holds text from the link unescaped. Tree is empty when the link names no branch,
// tag or commit: the root folder of the default branch.
type GitHubDisclosure struct {
	Owner, Repo, Tree string
	Hosts, Warnings   []string
}

func (r GitHubRequest) Disclosure() GitHubDisclosure {
	return GitHubDisclosure{
		Owner: r.owner, Repo: r.repo, Tree: r.tree,
		Hosts: []string{transportAPIHost, transportArchiveHost},
		Warnings: []string{
			"Finding the branch, tag or commit can send GitHub the beginning of the folder path.",
			"GitHub sends the archive of the whole repository, even when the link names one folder.",
		},
	}
}

type GitHubConsent struct{ grant *fetchGrant }

type fetchGrant struct {
	request GitHubRequest
	spent   atomic.Bool
}

func (r GitHubRequest) Consent(yes bool) GitHubConsent {
	if !yes {
		return GitHubConsent{}
	}
	return GitHubConsent{&fetchGrant{request: r}}
}

func (c GitHubConsent) spend(r GitHubRequest) bool {
	return c.grant != nil && c.grant.spent.CompareAndSwap(false, true) && r.parsed != nil && c.grant.request == r
}

// GitHubArchive has an empty Folder only for a link that names no folder.
type GitHubArchive struct {
	Owner, Repo, Ref, Folder, Commit string
	ZIP                              []byte
}

func FetchGitHubArchive(ctx context.Context, request GitHubRequest, consent GitHubConsent) (*GitHubArchive, error) {
	if !consent.spend(request) {
		return nil, errFetchConsent
	}
	limited, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	f := &githubFetch{GitHubRequest: request, transport: newGitHubTransport()}
	// net/http keeps connecting after a request is cancelled; only this call stops it.
	defer f.transport.CloseIdleConnections()
	archive, err := f.run(limited)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case limited.Err() != nil:
		return nil, errFetchTimeout
	case err != nil:
		return nil, err
	}
	return archive, nil
}

type githubFetch struct {
	GitHubRequest
	transport *http.Transport
	calls     int
}

func (f *githubFetch) run(ctx context.Context) (*GitHubArchive, error) {
	branch, err := f.checkRepository(ctx)
	if err != nil {
		return nil, err
	}
	matches, err := f.matches(ctx, branch)
	switch {
	case err != nil:
		return nil, fmt.Errorf("codemeld could not finish checking which branch, tag or commit the link names: %w", err)
	case len(matches) == 0:
		return nil, errFetchMissing
	case len(matches) > 1:
		return nil, errFetchAmbiguous
	}
	archive := matches[0]
	archive.Owner, archive.Repo = f.owner, f.repo
	link := "https://" + transportArchiveHost + "/" + f.owner + "/" + f.repo + "/zip/" + archive.Commit
	_, archive.ZIP, err = transportGet(ctx, f.transport, link, "application/zip", fetchArchiveBytes, http.StatusOK)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(archive.ZIP, []byte("PK\x03\x04")) {
		return nil, errTransportReply
	}
	return &archive, nil
}

func (f *githubFetch) checkRepository(ctx context.Context) (defaultBranch string, err error) {
	var reply struct {
		Name  string `json:"name"`
		Owner struct {
			Login string `json:"login"`
		} `json:"owner"`
		Private       *bool  `json:"private"`
		Visibility    string `json:"visibility"`
		DefaultBranch string `json:"default_branch"`
	}
	if _, err := f.api(ctx, "", &reply); err != nil {
		return "", err
	}
	if !strings.EqualFold(reply.Owner.Login, f.owner) || !strings.EqualFold(reply.Name, f.repo) ||
		reply.Private == nil || *reply.Private || reply.Visibility != "public" {
		return "", errFetchRepository
	}
	if f.tree == "" && slices.ContainsFunc(strings.Split(reply.DefaultBranch, "/"), func(s string) bool { return !sourceSafe(s) }) {
		return "", errTransportReply
	}
	return reply.DefaultBranch, nil
}

func (f *githubFetch) matches(ctx context.Context, branch string) ([]GitHubArchive, error) {
	var found []GitHubArchive
	check := func(ref, folder string, find func(context.Context, string) (string, error)) error {
		commit, err := find(ctx, ref)
		if commit != "" {
			found = append(found, GitHubArchive{Ref: ref, Folder: folder, Commit: commit})
		}
		return err
	}
	if f.tree == "" {
		err := check(branch, "", f.findBranch)
		return found, err
	}
	for i, char := range f.tree {
		if char != '/' {
			continue
		}
		ref, folder := f.tree[:i], f.tree[i+1:]
		finders := []func(context.Context, string) (string, error){f.findBranch, f.findTag}
		if fetchSHA.MatchString(strings.ToLower(ref)) {
			finders = append(finders, f.findCommit)
		}
		for _, find := range finders {
			if err := check(ref, folder, find); err != nil {
				return nil, err
			}
		}
	}
	return found, nil
}

type fetchObject struct {
	Type string `json:"type"`
	SHA  string `json:"sha"`
}

func (f *githubFetch) findBranch(ctx context.Context, name string) (string, error) {
	target, err := f.findRef(ctx, "heads/"+name)
	if err != nil || target == nil {
		return "", err
	}
	return f.verify(ctx, *target)
}

func (f *githubFetch) findTag(ctx context.Context, name string) (string, error) {
	target, err := f.findRef(ctx, "tags/"+name)
	if err != nil || target == nil {
		return "", err
	}
	seen := map[string]bool{}
	for target.Type == "tag" {
		sha := target.SHA
		if seen[sha] || !fetchSHA.MatchString(sha) {
			return "", errTransportReply
		}
		seen[sha] = true
		var tag struct {
			SHA    string      `json:"sha"`
			Object fetchObject `json:"object"`
		}
		if _, err := f.api(ctx, "/git/tags/"+sha, &tag); err != nil {
			return "", err
		}
		if tag.SHA != sha {
			return "", errTransportReply
		}
		target = &tag.Object
	}
	return f.verify(ctx, *target)
}

func (f *githubFetch) findRef(ctx context.Context, name string) (*fetchObject, error) {
	var reply struct {
		Ref    string      `json:"ref"`
		Object fetchObject `json:"object"`
	}
	found, err := f.api(ctx, "/git/ref/"+name, &reply)
	if err != nil || !found {
		return nil, err
	}
	if reply.Ref != "refs/"+name {
		return nil, errTransportReply
	}
	return &reply.Object, nil
}

func (f *githubFetch) verify(ctx context.Context, target fetchObject) (string, error) {
	if target.Type != "commit" || !fetchSHA.MatchString(target.SHA) {
		return "", errTransportReply
	}
	commit, err := f.findCommit(ctx, target.SHA)
	if err == nil && commit == "" {
		err = errTransportReply
	}
	return commit, err
}

func (f *githubFetch) findCommit(ctx context.Context, sha string) (string, error) {
	sha = strings.ToLower(sha)
	var reply struct {
		SHA string `json:"sha"`
	}
	found, err := f.api(ctx, "/git/commits/"+sha, &reply)
	if err != nil || !found {
		return "", err
	}
	if reply.SHA != sha {
		return "", errTransportReply
	}
	return sha, nil
}

func (f *githubFetch) api(ctx context.Context, path string, reply any) (found bool, err error) {
	if f.calls == fetchAPICalls {
		return false, errFetchCalls
	}
	f.calls++
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	link := "https://" + transportAPIHost + "/repos/" + f.owner + "/" + f.repo + strings.Join(parts, "/")
	status, body, err := transportGet(ctx, f.transport, link, "application/json", fetchReplyBytes, http.StatusOK, http.StatusNotFound)
	if err != nil {
		return false, err
	}
	found = status == http.StatusOK
	if !found {
		reply = new(any)
	}
	if json.Unmarshal(body, reply) != nil {
		return false, errTransportReply
	}
	return found, nil
}
