package skills

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const (
	fetchAPI     = "api.github.com/repos/octo/skills"
	fetchContent = "codeload.github.com/octo/skills/zip/"
	fetchZIP     = "PK\x03\x04 stored \x00\xff bytes"

	fetchA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1"
	fetchB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb2"
	fetchC = "ccccccccccccccccccccccccccccccccccccccc3"

	fetchBare = "https://github.com/octo/skills"
	fetchTree = "https://github.com/octo/skills/tree/"

	fetchUnclear = "codemeld could not finish checking which branch, tag or commit the link names: "
	fetchOdd     = "GitHub's answer was not what codemeld expected"
	fetchNone    = "GitHub has no branch, tag or commit that matches the link"
	fetchMany    = "the link matches more than one branch, tag or commit, and codemeld does not guess which one you mean"
	fetchPrivate = "codemeld could not confirm that the link names a public GitHub repository"
)

func fetchBubble(t *testing.T, name string, f func(t *testing.T, h *fetchHub)) {
	t.Run(name, func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f(t, newFetchHub(t))
			time.Sleep(10 * time.Second) // the bubble fails on any connection still open after this
		})
	})
}

func fetchMeta(branch string) string {
	return fetchJSON(`{"name":"skills","owner":{"login":"octo"},"private":false,"visibility":"public","default_branch":"` + branch + `"}`)
}

func (h *fetchHub) ref(name, kind, sha string) {
	h.replies[fetchAPI+"/git/ref/"+name] = fetchJSON(fmt.Sprintf(`{"ref":"refs/%s","object":{"type":%q,"sha":%q}}`, name, kind, sha))
}

func (h *fetchHub) tag(sha, kind, target string) {
	h.replies[fetchAPI+"/git/tags/"+sha] = fetchJSON(fmt.Sprintf(`{"sha":%q,"object":{"type":%q,"sha":%q}}`, sha, kind, target))
}

func (h *fetchHub) commit(sha string) {
	h.replies[fetchAPI+"/git/commits/"+sha] = fetchJSON(fmt.Sprintf(`{"sha":%q}`, sha))
	h.replies[fetchContent+sha] = fetchReply("200 OK", "application/zip", fetchZIP)
}

func (h *fetchHub) branch(name, sha string) {
	h.ref("heads/"+name, "commit", sha)
	h.commit(sha)
}

func (h *fetchHub) fetch(ctx context.Context, t *testing.T, link string) (*GitHubArchive, error) {
	t.Helper()
	r := sourceParse(t, link)
	return FetchGitHubArchive(ctx, r, r.Consent(true))
}

func (h *fetchHub) wantRefusal(t *testing.T, link, reason string) {
	t.Helper()
	got, err := h.fetch(t.Context(), t, link)
	if got != nil || err == nil || err.Error() != reason {
		t.Errorf("fetch = %+v, %v, want only the reason %q", got, err, reason)
	}
}

func fetchCalls(paths ...string) []string {
	calls := []string{fetchAPI}
	for _, path := range paths {
		calls = append(calls, fetchAPI+"/git/"+path)
	}
	return calls
}

func TestFetchGitHubArchive_PinsTheOneMatchingCommit(t *testing.T) {
	for _, tc := range []struct {
		name, link string
		setup      func(h *fetchHub)
		want       GitHubArchive
		calls      []string
	}{
		{
			"default branch", fetchBare,
			func(h *fetchHub) { h.branch("main", fetchA) },
			GitHubArchive{Ref: "main", Commit: fetchA},
			fetchCalls("ref/heads/main", "commits/"+fetchA),
		},
		{
			"default branch with a slash", fetchBare,
			func(h *fetchHub) { h.replies[fetchAPI] = fetchMeta("release/v1"); h.branch("release/v1", fetchA) },
			GitHubArchive{Ref: "release/v1", Commit: fetchA},
			fetchCalls("ref/heads/release/v1", "commits/"+fetchA),
		},
		{
			"branch, every split after the match", fetchTree + "main/skills/pdf",
			func(h *fetchHub) { h.branch("main", fetchA) },
			GitHubArchive{Ref: "main", Folder: "skills/pdf", Commit: fetchA},
			fetchCalls("ref/heads/main", "commits/"+fetchA, "ref/tags/main", "ref/heads/main/skills", "ref/tags/main/skills"),
		},
		{
			"branch with a slash", fetchTree + "release/v1/pdf",
			func(h *fetchHub) { h.branch("release/v1", fetchA) },
			GitHubArchive{Ref: "release/v1", Folder: "pdf", Commit: fetchA},
			fetchCalls("ref/heads/release", "ref/tags/release", "ref/heads/release/v1", "commits/"+fetchA, "ref/tags/release/v1"),
		},
		{
			"escaped names", fetchTree + "fix%231/my%20%5Bred%5D",
			func(h *fetchHub) {
				h.replies[fetchAPI+"/git/ref/heads/fix%231"] = fetchJSON(`{"ref":"refs/heads/fix#1","object":{"type":"commit","sha":"` + fetchA + `"}}`)
				h.commit(fetchA)
			},
			GitHubArchive{Ref: "fix#1", Folder: "my [red]", Commit: fetchA},
			fetchCalls("ref/heads/fix%231", "commits/"+fetchA, "ref/tags/fix%231"),
		},
		{
			"lightweight tag", fetchTree + "v1/pdf",
			func(h *fetchHub) { h.ref("tags/v1", "commit", fetchA); h.commit(fetchA) },
			GitHubArchive{Ref: "v1", Folder: "pdf", Commit: fetchA},
			fetchCalls("ref/heads/v1", "ref/tags/v1", "commits/"+fetchA),
		},
		{
			"nested annotated tag with a slash", fetchTree + "rel/v1/pdf",
			func(h *fetchHub) {
				h.ref("tags/rel/v1", "tag", fetchB)
				h.tag(fetchB, "tag", fetchC)
				h.tag(fetchC, "commit", fetchA)
				h.commit(fetchA)
			},
			GitHubArchive{Ref: "rel/v1", Folder: "pdf", Commit: fetchA},
			fetchCalls("ref/heads/rel", "ref/tags/rel", "ref/heads/rel/v1", "ref/tags/rel/v1", "tags/"+fetchB, "tags/"+fetchC, "commits/"+fetchA),
		},
		{
			"full commit", fetchTree + fetchA + "/skills/pdf",
			func(h *fetchHub) { h.commit(fetchA) },
			GitHubArchive{Ref: fetchA, Folder: "skills/pdf", Commit: fetchA},
			fetchCalls("ref/heads/"+fetchA, "ref/tags/"+fetchA, "commits/"+fetchA, "ref/heads/"+fetchA+"/skills", "ref/tags/"+fetchA+"/skills"),
		},
		{
			"upper-case commit", fetchTree + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1/pdf",
			func(h *fetchHub) { h.commit(fetchA) },
			GitHubArchive{Ref: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1", Folder: "pdf", Commit: fetchA},
			fetchCalls("ref/heads/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1", "ref/tags/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1", "commits/"+fetchA),
		},
	} {
		fetchBubble(t, tc.name, func(t *testing.T, h *fetchHub) {
			tc.setup(h)
			got, err := h.fetch(t.Context(), t, tc.link)
			if err != nil {
				t.Fatal(err)
			}
			tc.want.Owner, tc.want.Repo, tc.want.ZIP = "octo", "skills", []byte(fetchZIP)
			if !reflect.DeepEqual(*got, tc.want) {
				t.Errorf("got %+v, want %+v", *got, tc.want)
			}
			h.wantTraffic(t, append(tc.calls, fetchContent+fetchA))
		})
	}
}

func TestFetchGitHubArchive_IgnoresTheCaseOfTheRepositoryName(t *testing.T) {
	fetchBubble(t, "", func(t *testing.T, h *fetchHub) {
		h.replies[fetchAPI] = fetchJSON(`{"name":"Skills","owner":{"login":"Octo"},"private":false,"visibility":"public","default_branch":"main"}`)
		h.branch("main", fetchA)
		if got, err := h.fetch(t.Context(), t, fetchBare); err != nil || got.Owner != "octo" || got.Repo != "skills" {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
}

func TestFetchGitHubArchive_StopsAtAnUnconfirmedRepository(t *testing.T) {
	for _, tc := range []struct{ name, link, reply, reason string }{
		{"missing", fetchBare, fetchMissing, fetchPrivate},
		{"no name", fetchBare, fetchJSON(`{"owner":{"login":"octo"},"private":false,"visibility":"public","default_branch":"main"}`), fetchPrivate},
		{"other name", fetchBare, fetchJSON(`{"name":"other","owner":{"login":"octo"},"private":false,"visibility":"public","default_branch":"main"}`), fetchPrivate},
		{"no owner", fetchBare, fetchJSON(`{"name":"skills","private":false,"visibility":"public","default_branch":"main"}`), fetchPrivate},
		{"other owner", fetchBare, fetchJSON(`{"name":"skills","owner":{"login":"evil"},"private":false,"visibility":"public","default_branch":"main"}`), fetchPrivate},
		{"private", fetchBare, fetchJSON(`{"name":"skills","owner":{"login":"octo"},"private":true,"visibility":"public","default_branch":"main"}`), fetchPrivate},
		{"no private", fetchBare, fetchJSON(`{"name":"skills","owner":{"login":"octo"},"visibility":"public","default_branch":"main"}`), fetchPrivate},
		{"null private", fetchBare, fetchJSON(`{"name":"skills","owner":{"login":"octo"},"private":null,"visibility":"public","default_branch":"main"}`), fetchPrivate},
		{"internal", fetchBare, fetchJSON(`{"name":"skills","owner":{"login":"octo"},"private":false,"visibility":"internal","default_branch":"main"}`), fetchPrivate},
		{"no visibility", fetchTree + "main/pdf", fetchJSON(`{"name":"skills","owner":{"login":"octo"},"private":false,"default_branch":"main"}`), fetchPrivate},
		{"no default branch", fetchBare, fetchJSON(`{"name":"skills","owner":{"login":"octo"},"private":false,"visibility":"public"}`), fetchOdd},
		{"empty default branch", fetchBare, fetchMeta(""), fetchOdd},
		{"default branch with an empty part", fetchBare, fetchMeta("a//b"), fetchOdd},
		{"default branch with dots", fetchBare, fetchMeta("../../other"), fetchOdd},
		{"default branch with a control", fetchBare, fetchMeta(`a\u001b[31m`), fetchOdd},
		{"default branch of a wrong type", fetchBare, fetchJSON(`{"name":"skills","owner":{"login":"octo"},"private":false,"visibility":"public","default_branch":7}`), fetchOdd},
	} {
		fetchBubble(t, tc.name, func(t *testing.T, h *fetchHub) {
			h.branch("main", fetchA)
			h.replies[fetchAPI] = tc.reply
			h.wantRefusal(t, tc.link, tc.reason)
			h.wantTraffic(t, []string{fetchAPI})
		})
	}
}

func TestFetchGitHubArchive_StopsAtAnUnclearRef(t *testing.T) {
	refReply := func(ref, kind, sha string) string {
		return fetchJSON(fmt.Sprintf(`{"ref":%q,"object":{"type":%q,"sha":%q}}`, ref, kind, sha))
	}
	for _, tc := range []struct {
		name, link string
		setup      func(h *fetchHub)
		reason     string
		calls      []string
	}{
		{
			"default head missing", fetchBare, func(h *fetchHub) { h.commit(fetchA) },
			fetchNone, fetchCalls("ref/heads/main"),
		},
		{
			"default head under another name", fetchBare,
			func(h *fetchHub) {
				h.commit(fetchA)
				h.replies[fetchAPI+"/git/ref/heads/main"] = refReply("refs/heads/main2", "commit", fetchA)
			},
			fetchUnclear + fetchOdd, fetchCalls("ref/heads/main"),
		},
		{
			"prefix-only list", fetchTree + "v1/pdf",
			func(h *fetchHub) {
				h.commit(fetchA)
				h.replies[fetchAPI+"/git/ref/tags/v1"] = fetchJSON(`[{"ref":"refs/tags/v1.1","object":{"type":"commit","sha":"` + fetchA + `"}}]`)
			},
			fetchUnclear + fetchOdd, fetchCalls("ref/heads/v1", "ref/tags/v1"),
		},
		{
			"nothing matches", fetchTree + "nope/pdf", func(*fetchHub) {},
			fetchNone, fetchCalls("ref/heads/nope", "ref/tags/nope"),
		},
		{
			"only the full suffix is a ref", fetchTree + "release/v1", func(h *fetchHub) { h.branch("release/v1", fetchA) },
			fetchNone, fetchCalls("ref/heads/release", "ref/tags/release"),
		},
		{
			"abbreviated commit", fetchTree + fetchA[:39] + "/pdf", func(h *fetchHub) { h.commit(fetchA) },
			fetchNone, fetchCalls("ref/heads/"+fetchA[:39], "ref/tags/"+fetchA[:39]),
		},
		{
			"branch and tag at one commit", fetchTree + "v1/pdf",
			func(h *fetchHub) { h.branch("v1", fetchA); h.ref("tags/v1", "commit", fetchA) },
			fetchMany, fetchCalls("ref/heads/v1", "commits/"+fetchA, "ref/tags/v1", "commits/"+fetchA),
		},
		{
			"two splits", fetchTree + "a/b/pdf",
			func(h *fetchHub) { h.branch("a", fetchA); h.ref("tags/a/b", "commit", fetchB); h.commit(fetchB) },
			fetchMany, fetchCalls("ref/heads/a", "commits/"+fetchA, "ref/tags/a", "ref/heads/a/b", "ref/tags/a/b", "commits/"+fetchB),
		},
		{
			"branch named like a commit", fetchTree + fetchA + "/pdf",
			func(h *fetchHub) { h.branch(fetchA, fetchA) },
			fetchMany, fetchCalls("ref/heads/"+fetchA, "commits/"+fetchA, "ref/tags/"+fetchA, "commits/"+fetchA),
		},
		{
			"tag cycle", fetchTree + "v1/pdf",
			func(h *fetchHub) {
				h.ref("tags/v1", "tag", fetchB)
				h.tag(fetchB, "tag", fetchC)
				h.tag(fetchC, "tag", fetchB)
			},
			fetchUnclear + fetchOdd, fetchCalls("ref/heads/v1", "ref/tags/v1", "tags/"+fetchB, "tags/"+fetchC),
		},
		{
			"missing tag target", fetchTree + "v1/pdf", func(h *fetchHub) { h.ref("tags/v1", "tag", fetchB) },
			fetchUnclear + fetchOdd, fetchCalls("ref/heads/v1", "ref/tags/v1", "tags/"+fetchB),
		},
		{
			"tag answered with another SHA", fetchTree + "v1/pdf",
			func(h *fetchHub) {
				h.ref("tags/v1", "tag", fetchB)
				h.tag(fetchC, "commit", fetchA)
				h.replies[fetchAPI+"/git/tags/"+fetchB] = h.replies[fetchAPI+"/git/tags/"+fetchC]
				h.commit(fetchA)
			},
			fetchUnclear + fetchOdd, fetchCalls("ref/heads/v1", "ref/tags/v1", "tags/"+fetchB),
		},
		{
			"tag with a short SHA", fetchTree + "v1/pdf", func(h *fetchHub) { h.ref("tags/v1", "tag", "../../x") },
			fetchUnclear + fetchOdd, fetchCalls("ref/heads/v1", "ref/tags/v1"),
		},
		{
			"tag of a tree", fetchTree + "v1/pdf",
			func(h *fetchHub) { h.ref("tags/v1", "tag", fetchB); h.tag(fetchB, "tree", fetchA); h.commit(fetchA) },
			fetchUnclear + fetchOdd, fetchCalls("ref/heads/v1", "ref/tags/v1", "tags/"+fetchB),
		},
		{
			"tag without a target", fetchTree + "v1/pdf",
			func(h *fetchHub) {
				h.ref("tags/v1", "tag", fetchB)
				h.replies[fetchAPI+"/git/tags/"+fetchB] = fetchJSON(`{"sha":"` + fetchB + `"}`)
			},
			fetchUnclear + fetchOdd, fetchCalls("ref/heads/v1", "ref/tags/v1", "tags/"+fetchB),
		},
		{
			"ref without a type", fetchTree + "v1/pdf",
			func(h *fetchHub) {
				h.commit(fetchA)
				h.replies[fetchAPI+"/git/ref/heads/v1"] = fetchJSON(`{"ref":"refs/heads/v1","object":{"sha":"` + fetchA + `"}}`)
			},
			fetchUnclear + fetchOdd, fetchCalls("ref/heads/v1"),
		},
		{
			"branch at a tag object", fetchTree + "v1/pdf",
			func(h *fetchHub) { h.ref("heads/v1", "tag", fetchB); h.tag(fetchB, "commit", fetchA); h.commit(fetchA) },
			fetchUnclear + fetchOdd, fetchCalls("ref/heads/v1"),
		},
		{
			"commit SHA too short", fetchTree + "v1/pdf", func(h *fetchHub) { h.ref("heads/v1", "commit", fetchA[:39]) },
			fetchUnclear + fetchOdd, fetchCalls("ref/heads/v1"),
		},
		{
			"missing commit", fetchTree + "v1/pdf", func(h *fetchHub) { h.ref("heads/v1", "commit", fetchA) },
			fetchUnclear + fetchOdd, fetchCalls("ref/heads/v1", "commits/"+fetchA),
		},
		{
			"another commit", fetchTree + "v1/pdf",
			func(h *fetchHub) {
				h.branch("v1", fetchA)
				h.replies[fetchAPI+"/git/commits/"+fetchA] = fetchJSON(`{"sha":"` + fetchB + `"}`)
			},
			fetchUnclear + fetchOdd, fetchCalls("ref/heads/v1", "commits/"+fetchA),
		},
		{
			"failed probe after a match", fetchTree + "a/b/pdf",
			func(h *fetchHub) {
				h.branch("a", fetchA)
				h.replies[fetchAPI+"/git/ref/tags/a/b"] = fetchReply("502 Bad Gateway", "text/html", "x")
			},
			fetchUnclear + "GitHub answered with the unexpected status 502",
			fetchCalls("ref/heads/a", "commits/"+fetchA, "ref/tags/a", "ref/heads/a/b", "ref/tags/a/b"),
		},
	} {
		fetchBubble(t, tc.name, func(t *testing.T, h *fetchHub) {
			tc.setup(h)
			h.wantRefusal(t, tc.link, tc.reason)
			h.wantTraffic(t, tc.calls)
		})
	}
}

func TestFetchGitHubArchive_NeedsUnspentConsentForTheRequest(t *testing.T) {
	const reason = "this download was not approved, or its approval was already used"
	refused := func(t *testing.T, r GitHubRequest, c GitHubConsent) {
		t.Helper()
		if got, err := FetchGitHubArchive(t.Context(), r, c); got != nil || err == nil || err.Error() != reason {
			t.Errorf("fetch = %+v, %v, want %q", got, err, reason)
		}
	}
	fetchBubble(t, "missing, declined, mismatched", func(t *testing.T, h *fetchHub) {
		h.branch("main", fetchA)
		r := sourceParse(t, fetchBare)
		refused(t, r, GitHubConsent{})
		refused(t, r, r.Consent(false))
		refused(t, r, sourceParse(t, fetchTree+"main/pdf").Consent(true))
		refused(t, r, sourceParse(t, fetchBare).Consent(true))
		refused(t, GitHubRequest{}, GitHubRequest{}.Consent(true))
		h.wantTraffic(t, nil)
	})
	fetchBubble(t, "mismatch spends it", func(t *testing.T, h *fetchHub) {
		r := sourceParse(t, fetchBare)
		c := r.Consent(true)
		refused(t, sourceParse(t, fetchTree+"main/pdf"), c)
		refused(t, r, c)
		h.wantTraffic(t, nil)
	})
	fetchBubble(t, "failure spends it", func(t *testing.T, h *fetchHub) {
		h.replies[fetchAPI] = fetchMissing
		r := sourceParse(t, fetchBare)
		c := r.Consent(true)
		if _, err := FetchGitHubArchive(t.Context(), r, c); err == nil || err.Error() != fetchPrivate {
			t.Fatal(err)
		}
		h.branch("main", fetchA)
		h.replies[fetchAPI] = fetchMeta("main")
		refused(t, r, c)
		h.wantTraffic(t, []string{fetchAPI})
		if _, err := FetchGitHubArchive(t.Context(), r, r.Consent(true)); err != nil {
			t.Errorf("a second approval of the same request: %v", err)
		}
	})
	fetchBubble(t, "cancelled before the lookup", func(t *testing.T, h *fetchHub) {
		h.branch("main", fetchA)
		r := sourceParse(t, fetchBare)
		c := r.Consent(true)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if got, err := FetchGitHubArchive(ctx, r, c); got != nil || !errors.Is(err, context.Canceled) {
			t.Errorf("fetch = %+v, %v", got, err)
		}
		refused(t, r, c)
		h.wantTraffic(t, nil)
	})
	fetchBubble(t, "concurrent reuse", func(t *testing.T, h *fetchHub) {
		h.branch("main", fetchA)
		r := sourceParse(t, fetchBare)
		c := r.Consent(true)
		var mu sync.Mutex
		var wg sync.WaitGroup
		fetched := 0
		for range 16 {
			wg.Go(func() {
				got, err := FetchGitHubArchive(t.Context(), r, c)
				mu.Lock()
				defer mu.Unlock()
				if err == nil && string(got.ZIP) == fetchZIP {
					fetched++
				} else if err == nil || err.Error() != reason {
					t.Errorf("fetch = %+v, %v", got, err)
				}
			})
		}
		wg.Wait()
		if fetched != 1 {
			t.Errorf("%d fetches succeeded, want 1", fetched)
		}
		h.wantTraffic(t, append(fetchCalls("ref/heads/main", "commits/"+fetchA), fetchContent+fetchA))
	})
}

func TestFetchGitHubArchive_StopsAfter32APICalls(t *testing.T) {
	link := fetchTree + "1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/16"
	fetchBubble(t, "exactly 32", func(t *testing.T, h *fetchHub) {
		h.branch("1", fetchA)
		if _, err := h.fetch(t.Context(), t, link); err != nil {
			t.Fatal(err)
		}
		if api, content := h.count("api.github.com/"), h.count("codeload.github.com/"); api != 32 || content != 1 {
			t.Errorf("%d API calls and %d archive calls, want 32 and 1", api, content)
		}
	})
	fetchBubble(t, "one more", func(t *testing.T, h *fetchHub) {
		h.ref("tags/1", "tag", fetchB)
		h.tag(fetchB, "commit", fetchA)
		h.commit(fetchA)
		h.wantRefusal(t, link, fetchUnclear+"the link needs more than 32 requests to check")
		if api, content := h.count("api.github.com/"), h.count("codeload.github.com/"); api != 32 || content != 0 {
			t.Errorf("%d API calls and %d archive calls, want 32 and 0", api, content)
		}
	})
	fetchBubble(t, "concurrent fetches do not share the limit", func(t *testing.T, h *fetchHub) {
		h.branch("1", fetchA)
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() {
				if _, err := h.fetch(t.Context(), t, link); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
	})
}

func TestFetchGitHubArchive_OneDeadlineCoversEveryPhase(t *testing.T) {
	const late = "GitHub did not finish answering within 30 seconds"
	slow := func(h *fetchHub, d time.Duration) {
		h.branch("main", fetchA)
		h.beforeLookup = func(ctx context.Context) {
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
		}
	}
	fetchBubble(t, "four phases in 28 seconds", func(t *testing.T, h *fetchHub) {
		slow(h, 7*time.Second)
		if _, err := h.fetch(t.Context(), t, fetchBare); err != nil {
			t.Error(err)
		}
	})
	fetchBubble(t, "four phases in 32 seconds", func(t *testing.T, h *fetchHub) {
		slow(h, 8*time.Second)
		start := time.Now()
		h.wantRefusal(t, fetchBare, late)
		if took := time.Since(start); took != 30*time.Second {
			t.Errorf("stopped after %v, want 30s", took)
		}
	})
	stalls := map[string]func(h *fetchHub){
		"lookup": func(h *fetchHub) { h.beforeLookup = func(ctx context.Context) { <-ctx.Done() } },
		"dial":   func(h *fetchHub) { h.beforeDial = func(ctx context.Context) { <-ctx.Done() } },
		"TLS":    func(h *fetchHub) { h.silent = true },
		"answer": func(h *fetchHub) { h.replies[fetchAPI] = fetchStall },
		"API body": func(h *fetchHub) {
			h.replies[fetchAPI] = strings.TrimSuffix(fetchMeta("main"), "}") + fetchStall
		},
		"archive body": func(h *fetchHub) {
			h.replies[fetchContent+fetchA] = strings.TrimSuffix(fetchReply("200 OK", "application/zip", fetchZIP), "bytes") + fetchStall
		},
	}
	for name, stall := range stalls {
		fetchBubble(t, "timeout in "+name, func(t *testing.T, h *fetchHub) {
			h.branch("main", fetchA)
			stall(h)
			start := time.Now()
			h.wantRefusal(t, fetchBare, late)
			if took := time.Since(start); took != 30*time.Second {
				t.Errorf("stopped after %v, want 30s", took)
			}
		})
		fetchBubble(t, "cancel in "+name, func(t *testing.T, h *fetchHub) {
			h.branch("main", fetchA)
			stall(h)
			ctx, cancel := context.WithCancel(t.Context())
			time.AfterFunc(3*time.Second, cancel)
			start := time.Now()
			got, err := h.fetch(ctx, t, fetchBare)
			if got != nil || err != context.Canceled || time.Since(start) != 3*time.Second {
				t.Errorf("fetch = %+v, %v after %v, want a cancel after 3s", got, err, time.Since(start))
			}
		})
	}
}

func TestFetchGitHubArchive_LimitsEveryBody(t *testing.T) {
	const mib = 1 << 20
	const tooBig = "GitHub's answer was larger than codemeld accepts"
	meta := `{"name":"skills","owner":{"login":"octo"},"private":false,"visibility":"public","default_branch":"main"}`
	padded := func(body string, size int) string { return body + strings.Repeat(" ", size-len(body)) }
	zip := func(size int) string { return "PK\x03\x04" + strings.Repeat("z", size-4) }
	chunked := func(status, kind, body string) string {
		return fmt.Sprintf("HTTP/1.1 %s\r\nContent-Type: %s\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", status, kind, len(body), body)
	}
	for name, reply := range map[string]func(status, kind, body string) string{"stated length": fetchReply, "no length": chunked} {
		fetchBubble(t, "at the limits, "+name, func(t *testing.T, h *fetchHub) {
			h.branch("main", fetchA)
			h.replies[fetchAPI] = reply("200 OK", "application/json", padded(meta, mib))
			h.replies[fetchAPI+"/git/ref/tags/main"] = reply("404 Not Found", "application/json", padded("{}", mib))
			want := zip(20 * mib)
			h.replies[fetchContent+fetchA] = reply("200 OK", "application/zip", want)
			got, err := h.fetch(t.Context(), t, fetchTree+"main/pdf")
			if err != nil || string(got.ZIP) != want {
				t.Fatalf("a body at the limit: %v", err)
			}
		})
		for _, over := range []struct {
			name, call, reason string
			reply              string
			limit              int64
		}{
			{"API answer", fetchAPI, tooBig, reply("200 OK", "application/json", padded(meta, mib+1)), mib},
			{"API miss", fetchAPI + "/git/ref/heads/main", fetchUnclear + tooBig, reply("404 Not Found", "application/json", padded("{}", mib+1)), mib},
			{"long API answer", fetchAPI, tooBig, reply("200 OK", "application/json", padded(meta, 4*mib)), mib},
			{"API error", fetchAPI, "GitHub answered with the unexpected status 500", reply("500 Oops", "application/json", padded("{}", 4*mib)), 0},
			{"archive", fetchContent + fetchA, tooBig, reply("200 OK", "application/zip", zip(20*mib+1)), 20 * mib},
			{"long archive", fetchContent + fetchA, tooBig, reply("200 OK", "application/zip", zip(24*mib)), 20 * mib},
		} {
			fetchBubble(t, over.name+" over the limit, "+name, func(t *testing.T, h *fetchHub) {
				h.branch("main", fetchA)
				h.replies[over.call] = over.reply
				h.wantRefusal(t, fetchBare, over.reason)
				if h.count(over.call) != 1 {
					t.Errorf("%d calls, want no retry", h.count(over.call))
				}
				if read := h.wire.Load(); read > over.limit+mib/4 {
					t.Errorf("read %d bytes from the network for a limit of %d", read, over.limit)
				}
			})
		}
	}
}

func TestFetchGitHubArchive_RefusesAnswersItCannotTrust(t *testing.T) {
	const limited = "GitHub is limiting requests from this computer; try again later"
	const cut = "GitHub's answer ended too early"
	meta := `{"name":"skills","owner":{"login":"octo"},"private":false,"visibility":"public","default_branch":"main"}`
	header := func(reply, line string) string { return strings.Replace(reply, "\r\n", "\r\n"+line+"\r\n", 1) }
	hostile := `{"message":"\u001b[31m[red]pwned"}`
	for _, call := range []struct {
		name, key, kind, good string
	}{
		{"API", fetchAPI, "application/json", meta},
		{"archive", fetchContent + fetchA, "application/zip", fetchZIP},
	} {
		good := fetchReply("200 OK", call.kind, call.good)
		cases := map[string][2]string{
			"429":                    {fetchReply("429 Too Many Requests", "application/json", hostile), limited},
			"403 without quota":      {header(fetchReply("403 Forbidden", "application/json", hostile), "X-RateLimit-Remaining: 0"), limited},
			"403 with a wait":        {header(fetchReply("403 Forbidden", "application/json", hostile), "Retry-After: 60"), limited},
			"403":                    {fetchReply("403 Forbidden", "application/json", hostile), "GitHub answered with the unexpected status 403"},
			"204":                    {"HTTP/1.1 204 No Content\r\n\r\n", "GitHub answered with the unexpected status 204"},
			"hostile status text":    {fetchReply("500 \x1b[31m[red]pwned", "application/json", hostile), "GitHub answered with the unexpected status 500"},
			"redirect":               {header(fetchReply("302 Found", call.kind, call.good), "Location: https://evil.example/x"), "GitHub answered with the unexpected status 302"},
			"redirect to GitHub":     {header(fetchReply("301 Moved", call.kind, call.good), "Location: https://api.github.com/repositories/1"), "GitHub answered with the unexpected status 301"},
			"wrong type":             {fetchReply("200 OK", "text/html", call.good), fetchOdd},
			"no type":                {strings.Replace(good, "Content-Type: "+call.kind+"\r\n", "", 1), fetchOdd},
			"gzip":                   {header(fetchReply("200 OK", call.kind, fetchGzip(call.good)), "Content-Encoding: gzip"), fetchOdd},
			"unknown encoding":       {header(good, "Content-Encoding: br"), fetchOdd},
			"second encoding":        {header(header(good, "Content-Encoding: gzip"), "Content-Encoding: identity"), fetchOdd},
			"wrong bytes":            {fetchReply("200 OK", call.kind, "<html>[red]pwned</html>"), fetchOdd},
			"empty":                  {fetchReply("200 OK", call.kind, ""), fetchOdd},
			"cut short":              {strings.TrimSuffix(good, call.good[len(call.good)-1:]), cut},
			"cut short in one chunk": {fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", call.kind, len(call.good), call.good), cut},
			"not HTTP":               {"\x1b[31m[red]pwned\r\n\r\n", "codemeld could not get an answer from GitHub over a secure connection"},
			"endless header":         {header(good, "X-Pad: "+strings.Repeat("x", 1<<20)), "codemeld could not get an answer from GitHub over a secure connection"},
		}
		if call.kind == "application/json" {
			cases["second value"] = [2]string{fetchJSON(call.good + "{}"), fetchOdd}
			cases["trailing junk"] = [2]string{fetchJSON(call.good + "x"), fetchOdd}
			cases["malformed miss"] = [2]string{fetchReply("404 Not Found", "application/json", "nope"), fetchOdd}
			cases["miss of a wrong type"] = [2]string{fetchReply("404 Not Found", "text/html", "{}"), fetchOdd}
			cases["length too small"] = [2]string{strings.Replace(good, fmt.Sprintf("Content-Length: %d", len(meta)), "Content-Length: 20", 1), fetchOdd}
		} else {
			cases["missing archive"] = [2]string{fetchReply("404 Not Found", "application/zip", fetchZIP), "GitHub answered with the unexpected status 404"}
		}
		for name, tc := range cases {
			fetchBubble(t, call.name+" "+name, func(t *testing.T, h *fetchHub) {
				h.branch("main", fetchA)
				h.replies[call.key] = tc[0]
				h.wantRefusal(t, fetchBare, tc[1])
				if h.count(call.key) != 1 {
					t.Errorf("%d calls, want 1", h.count(call.key))
				}
				if call.kind == "application/json" {
					h.wantTraffic(t, []string{fetchAPI})
				}
				if slices.ContainsFunc(h.gets, func(get string) bool { return strings.Contains(get, "evil") || strings.Contains(get, "repositories") }) {
					t.Errorf("followed a supplied URL: %q", h.gets)
				}
			})
		}
		fetchBubble(t, call.name+" identity encoding", func(t *testing.T, h *fetchHub) {
			h.branch("main", fetchA)
			h.replies[call.key] = header(good, "Content-Encoding: Identity")
			if _, err := h.fetch(t.Context(), t, fetchBare); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestFetchGitHubArchive_IgnoresURLsInAnswers(t *testing.T) {
	fetchBubble(t, "", func(t *testing.T, h *fetchHub) {
		h.branch("main", fetchA)
		h.replies[fetchAPI] = fetchJSON(`{"name":"skills","owner":{"login":"octo"},"private":false,"visibility":"public","default_branch":"main",
			"url":"https://evil.example/a","archive_url":"https://evil.example/{ref}","git_refs_url":"https://evil.example/r"}`)
		h.replies[fetchAPI+"/git/commits/"+fetchA] = fetchJSON(`{"sha":"` + fetchA + `","url":"https://evil.example/c"}`)
		if _, err := h.fetch(t.Context(), t, fetchBare); err != nil {
			t.Fatal(err)
		}
		h.wantTraffic(t, append(fetchCalls("ref/heads/main", "commits/"+fetchA), fetchContent+fetchA))
	})
}

func fetchReply(status, kind, body string) string {
	return fmt.Sprintf("HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", status, kind, len(body), body)
}

func fetchJSON(body string) string {
	return fetchReply(fmt.Sprintf("%d OK", http.StatusOK), "application/json; charset=utf-8", body)
}
