package skills

import (
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func regressionSkill(name, description string) string {
	return "---\nname: " + name + "\ndescription: " + description + "\n---\nb\n"
}

func TestGitHubRegression_EverySplitStagesOnlyTheFolderItNames(t *testing.T) {
	const wrapper = "octo-skills-1a2b/"
	items := []archiveItem{
		{name: wrapper + "SKILL.md", data: regressionSkill("skills", "root")},
		{name: wrapper + "d-more/lint/SKILL.md", data: regressionSkill("lint", "d-more")},
	}
	for _, folder := range []string{"b/c/d", "c/d", "d"} {
		items = append(items, archiveItem{name: wrapper + folder + "/lint/SKILL.md", data: regressionSkill("lint", folder)})
	}
	archive := string(archiveZip(t, items...))

	type want struct{ ref, folder, name, relative, description string }
	run := func(name, link string, w want, setup func(h *fetchHub)) {
		var got *GitHubArchive
		fetchBubble(t, name, func(t *testing.T, h *fetchHub) {
			h.commit(fetchA)
			setup(h)
			h.replies[fetchContent+fetchA] = fetchReply("200 OK", "application/zip", archive)
			var err error
			if got, err = h.fetch(t.Context(), t, link); err != nil {
				t.Fatal(err)
			}
			if h.count(fetchContent) != 1 || h.gets[len(h.gets)-1] != fetchContent+fetchA {
				t.Errorf("GETs %q, want the archive once and last", h.gets)
			}
		})
		if got == nil {
			return
		}
		if got.Ref != w.ref || got.Folder != w.folder || got.Commit != fetchA {
			t.Errorf("%s: pinned %q at %q with folder %q, want %+v", name, got.Ref, got.Commit, got.Folder, w)
		}
		newStageLayout(t)
		s := archiveMustStage(t, got.ZIP, got.Repo, got.Folder)
		if len(s.Candidates) != 1 {
			t.Fatalf("%s: staged %+v, want one skill", name, s.Candidates)
		}
		if c := s.Candidates[0]; c.Name != w.name || c.RelativePath != w.relative || c.Description != w.description || c.Reason != "" {
			t.Errorf("%s: staged %+v, want %+v", name, c, w)
		}
	}

	parts := []string{"a", "b", "c", "d"}
	for at := 1; at < len(parts); at++ {
		ref, folder := path.Join(parts[:at]...), path.Join(parts[at:]...)
		for kind, setup := range map[string]func(h *fetchHub){
			"branch":        func(h *fetchHub) { h.ref("heads/"+ref, "commit", fetchA) },
			"tag":           func(h *fetchHub) { h.ref("tags/"+ref, "commit", fetchA) },
			"annotated tag": func(h *fetchHub) { h.ref("tags/"+ref, "tag", fetchB); h.tag(fetchB, "commit", fetchA) },
		} {
			run(kind+" "+ref, fetchTree+"a/b/c/d", want{ref, folder, "lint", "lint", folder}, setup)
		}
	}
	run("commit", fetchTree+fetchA+"/c/d", want{fetchA, "c/d", "lint", "lint", "c/d"}, func(*fetchHub) {})
	run("default branch", fetchBare, want{"main", "", "skills", ".", "root"}, func(h *fetchHub) { h.ref("heads/main", "commit", fetchA) })
}

func TestGitHubRegression_NoNonPublicAddressIsEverDialed(t *testing.T) {
	refused := []string{
		"0.1.2.3", "100.64.0.1", "172.31.255.255", "192.0.2.1", "198.18.0.1", "203.0.113.9", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"fd12::1", "fec0::1", "ff02::1", "2001:db8::1", "::9.9.9.9", "64:ff9b::a00:1", "2002:7f00:1::1", "::ffff:9.9.9.10", "64:ff9b::909:90a",
	}
	for host, calls := range map[string]int{"api.github.com": 0, "codeload.github.com": 3} {
		fetchBubble(t, host, func(t *testing.T, h *fetchHub) {
			h.branch("main", fetchA)
			h.own = []string{"9.9.9.10"}
			h.addrs[host] = refused
			h.wantRefusal(t, fetchBare, "codemeld refused to connect because GitHub's address did not resolve to a public one")
			if len(h.dials) != calls || h.count(host) != 0 {
				t.Errorf("dialed %q and sent %q, want nothing to %s", h.dials, h.gets, host)
			}
		})
		for _, addr := range refused {
			fetchBubble(t, host+" "+addr, func(t *testing.T, h *fetchHub) {
				h.branch("main", fetchA)
				h.own = []string{"9.9.9.10"}
				h.addrs[host] = []string{addr, "9.9.9.9"}
				if _, err := h.fetch(t.Context(), t, fetchBare); err != nil {
					t.Fatal(err)
				}
				if slices.ContainsFunc(h.dials, func(dial string) bool { return strings.Contains(dial, addr) }) || !slices.Contains(h.dials, "tcp 9.9.9.9:443") {
					t.Errorf("dialed %q, want only public addresses", h.dials)
				}
			})
		}
	}
}

func TestGitHubRegression_ADownloadedArchiveFailsAsAWhole(t *testing.T) {
	good := archiveItem{name: "w/set/lint/SKILL.md", data: valid("lint")}
	for name, tc := range map[string]struct {
		more archiveItem
		want string
	}{
		"traversal outside the folder":    {archiveItem{name: "w/docs/../../x", data: "x"}, "unsafe name"},
		"link outside the folder":         {archiveItem{name: "w/docs/x", data: "/etc", attrs: 0o120777 << 16}, "is a link"},
		"long marker outside the folder":  {archiveItem{name: "w/docs/SKILL.md", data: strings.Repeat("x", stageTestMax+1)}, "larger than 65536 bytes"},
		"second wrapper beside the first": {archiveItem{name: "v/x", data: "x"}, "outside its one top folder"},
	} {
		var got *GitHubArchive
		archive := string(archiveZip(t, good, tc.more))
		fetchBubble(t, name, func(t *testing.T, h *fetchHub) {
			h.branch("main", fetchA)
			h.replies[fetchContent+fetchA] = fetchReply("200 OK", "application/zip", archive)
			var err error
			if got, err = h.fetch(t.Context(), t, fetchTree+"main/set"); err != nil {
				t.Fatal(err)
			}
		})
		if got == nil {
			continue
		}
		l := newStageLayout(t)
		before := treeOf(t, l.base)
		s, err := archiveStage(t, got.ZIP, got.Repo, got.Folder)
		l.wantStageFailure(t, s, err, tc.want)
		if after := treeOf(t, l.base); len(after) != len(before) {
			t.Errorf("%s: files changed from %v to %v", name, before, after)
		}
	}
	l := newStageLayout(t)
	if c := archiveMustStage(t, archiveZip(t, good), "skills", "set").Candidates; len(c) != 1 || filepath.Dir(filepath.Dir(c[0].StagedPath)) != l.tmp {
		t.Fatalf("the unchanged archive staged %+v", c)
	}
}
