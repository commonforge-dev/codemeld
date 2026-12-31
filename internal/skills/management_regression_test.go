//go:build linux

package skills

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/fsutil"
)

const managementMiB = 1 << 20

func TestSkillManagement_ASkillAtEveryLimitInstallsLoadsAndUninstalls(t *testing.T) {
	cache, err := config.NewCache(nil, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defaultMax := cache.AgentInstructionsMaxFileBytes()
	noSync := func(*os.File) error { return nil }
	t.Cleanup(fsutil.SetSyncFileForTest(noSync))
	t.Cleanup(fsutil.SetSyncDirForTest(noSync))

	marker := valid("lint") + strings.Repeat("x", 65_536-len(valid("lint")))
	deepest := strings.Repeat("d/", 15) + "f"
	sizes := map[string]int{"last": 4*managementMiB - 65_536, deepest: 0}
	for i := range 6 {
		sizes[fmt.Sprintf("big%d", i)] = 10 * managementMiB
	}
	const made = 1 + 6 + 1 + 15 + 1
	for i := range 10_000 - made {
		sizes[fmt.Sprintf("e%d", i)] = 0
	}

	l := newStageLayout(t)
	l.g, l.p = filepath.Join(l.home, ".codemeld", "skills"), filepath.Join(l.project, ".codemeld", "skills")
	writeFile(t, filepath.Join(l.src, "lint", "SKILL.md"), marker)
	for name, size := range sizes {
		path := filepath.Join(l.src, "lint", name)
		writeFile(t, path, "")
		if err := os.Truncate(path, int64(size)); err != nil {
			t.Fatal(err)
		}
	}
	stage, err := StageFolder(t.Context(), l.home, l.project, filepath.Join(l.src, "lint"), testReserved, defaultMax)
	if err != nil {
		t.Fatal(err)
	}
	if len(stage.Candidates) != 1 || stage.Candidates[0].Reason != "" || len(stage.Candidates[0].Files) != len(sizes)+1 {
		t.Fatalf("staged %d candidates, want one with every file", len(stage.Candidates))
	}
	c := stage.Candidates[0]
	p := publishReview(t, l.layout, Project, []PublishItem{{Name: c.Name, StagedPath: c.StagedPath, Digest: c.Digest}})
	got := p.Commit(t.Context(), []string{"lint"})
	publishNoErrors(t, got)
	publishWant(t, l.layout, Project, got, true, "lint installed")
	if err := errors.Join(p.Close(), stage.Close()); err != nil {
		t.Fatal(err)
	}

	set := Load(l.home, l.project, testReserved, defaultMax)
	if len(set.Loaded) != 1 || set.Skipped != nil || set.Fatal || set.Loaded[0].Folder != filepath.Join(l.p, "lint") || !strings.HasSuffix(marker, "---\n"+set.Loaded[0].Body) {
		t.Fatalf("loaded %d skills, skipped %v", len(set.Loaded), set.Skipped)
	}
	for name, size := range sizes {
		if got := stat(t, filepath.Join(l.p, "lint", name)).Size(); got != int64(size) {
			t.Fatalf("%s was installed with %d bytes, want %d", name, got, size)
		}
	}

	if o := confirm(t, l.layout, prepare(t, l.layout, set.Loaded[0])); o != (outcome{changed: true, complete: true}) {
		t.Fatalf("uninstall = %+v", o)
	}
	if left := stageEntries(t, l.p); len(left) != 0 {
		t.Fatalf("the skills folder still holds %q", left)
	}
}

func TestSkillManagement_LocalFolderLimitsOfDepthAndMarkerSize(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		max        int
		build      func(t *testing.T, src string, over int)
	}{
		{"file depth", "more than 16 levels down", stageTestMax, func(t *testing.T, src string, over int) {
			writeFile(t, filepath.Join(src, strings.Repeat("d/", 15+over), "f"), "x")
		}},
		{"marker with a higher setting", "larger than 10485760 bytes", 20 * managementMiB, func(t *testing.T, src string, over int) {
			if err := os.Truncate(filepath.Join(src, "lint", "SKILL.md"), 10*managementMiB+int64(over)); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		for over := range 2 {
			t.Run(fmt.Sprintf("%s/%d over", tc.name, over), func(t *testing.T) {
				l := newStageLayout(t)
				writeFile(t, filepath.Join(l.src, "lint", "SKILL.md"), valid("lint"))
				tc.build(t, l.src, over)
				s, err := StageFolder(t.Context(), l.home, l.project, l.src, testReserved, tc.max)
				if over == 1 {
					l.wantStageFailure(t, s, err, tc.want)
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				if len(s.Candidates) != 1 || s.Candidates[0].StagedPath == "" {
					t.Fatalf("got %+v, want one usable skill", s.Candidates)
				}
			})
		}
	}
}

func TestSkillManagement_AFolderPathIsOnlyEverAPath(t *testing.T) {
	hub := newFetchHub(t)
	l := newStageLayout(t)
	t.Setenv("HOME", l.outside)
	link := "https://github.com/octo/skills"
	s, err := StageFolder(t.Context(), l.home, l.project, link, testReserved, stageTestMax)
	l.wantStageFailure(t, s, err, "no such file")

	writeFile(t, filepath.Join(l.outside, "lint", "SKILL.md"), valid("lint"))
	writeFile(t, filepath.Join(l.home, "mine", "SKILL.md"), valid("mine"))
	writeFile(t, filepath.Join(l.project, "https:", "github.com", "octo", "skills", "named", "SKILL.md"), valid("named"))
	for input, want := range map[string][2]string{
		"~/": {l.home, "mine"},
		link: {filepath.Join(l.project, "https:", "github.com", "octo", "skills"), "named"},
	} {
		s, err := StageFolder(t.Context(), l.home, l.project, input, testReserved, stageTestMax)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if s.Source != want[0] || len(s.Candidates) != 1 || s.Candidates[0].Name != want[1] {
			t.Errorf("%s: got source %q and %+v, want %s in %q", input, s.Source, s.Candidates, want[1], want[0])
		}
	}
	hub.wantTraffic(t, nil)
}

func TestSkillManagement_AnUnreadableNestedFolderFailsTheWholeSource(t *testing.T) {
	stageNeedsUser(t)
	l := newStageLayout(t)
	writeFile(t, filepath.Join(l.src, "lint", "SKILL.md"), valid("lint"))
	closed := filepath.Join(l.src, "other", "closed")
	mkdir(t, closed)
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	s, err := StageFolder(t.Context(), l.home, l.project, l.src, testReserved, stageTestMax)
	l.wantStageFailure(t, s, err, "permission denied")
}
