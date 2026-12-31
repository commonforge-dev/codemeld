package skills

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/fsutil"
)

const stageTestMax = 65_536

var errStageTest = errors.New("injected failure")

type stageLayout struct {
	layout
	tmp, src, outside string
}

func newStageLayout(t *testing.T) stageLayout {
	t.Helper()
	l := newLayout(t)
	base, err := filepath.EvalSymlinks(l.base)
	if err != nil {
		t.Fatal(err)
	}
	s := stageLayout{
		layout: layout{base: base, home: filepath.Join(base, "home"), project: filepath.Join(base, "project")},
		tmp:    filepath.Join(base, "tmp"), src: filepath.Join(base, "src"), outside: filepath.Join(base, "outside"),
	}
	mkdir(t, s.tmp)
	mkdir(t, s.src)
	writeFile(t, filepath.Join(s.outside, "secret"), "secret")
	t.Setenv("TMPDIR", s.tmp)
	return s
}

func (l stageLayout) stage(ctx context.Context) (*Stage, error) {
	return StageTree(ctx, "src", l.src, testReserved, stageTestMax)
}

func (l stageLayout) mustStage(t *testing.T) *Stage {
	t.Helper()
	s, err := l.stage(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func (l stageLayout) wantStageFailure(t *testing.T, s *Stage, err error, want string) {
	t.Helper()
	if s != nil || err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got stage %+v and error %v, want only an error with %q", s, err, want)
	}
	if left := stageEntries(t, l.tmp); len(left) != 0 {
		t.Fatalf("left in the temporary folder: %v", left)
	}
	wantFile(t, filepath.Join(l.outside, "secret"), "secret")
}

func stageEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func stageMove(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

func stageWithin(t *testing.T, run func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); run() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("it did not finish")
	}
}

func stageNeedsUser(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
}

func stageLockedElsewhere(t *testing.T, path string) bool {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err != nil && !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal(err)
	}
	return err != nil
}

func TestStageFolder_ResolvesTheInput(t *testing.T) {
	odd := " $(touch pwned) `id` $HOME *;&|>'\"% "
	for _, tc := range []struct {
		name  string
		input func(l stageLayout) string
		want  func(l stageLayout) string
	}{
		{"absolute", func(l stageLayout) string { return l.src }, func(l stageLayout) string { return l.src }},
		{"absolute with a dot", func(l stageLayout) string { return l.src + "/x/../." }, func(l stageLayout) string { return l.src }},
		{"project-relative", func(stageLayout) string { return "in/lint" }, func(l stageLayout) string { return l.project + "/in/lint" }},
		{"home", func(stageLayout) string { return "~" }, func(l stageLayout) string { return l.home }},
		{"under home", func(stageLayout) string { return "~/in/lint" }, func(l stageLayout) string { return l.home + "/in/lint" }},
		{"another user's home is a plain name", func(stageLayout) string { return "~root" }, func(l stageLayout) string { return l.project + "/~root" }},
		{"spaces and shell characters", func(stageLayout) string { return odd }, func(l stageLayout) string { return l.project + "/" + odd }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStageLayout(t)
			want := tc.want(l)
			writeFile(t, filepath.Join(want, "sub", "SKILL.md"), valid("sub"))
			writeFile(t, filepath.Join(l.home, ".codemeld", "skills", "live", "notes"), "global")
			writeFile(t, filepath.Join(l.project, ".codemeld", "skills", "live", "notes"), "project")
			before := treeOf(t, l.base)
			s, err := StageFolder(t.Context(), l.home, l.project, tc.input(l), testReserved, stageTestMax)
			if err != nil {
				t.Fatal(err)
			}
			if s.Source != want || len(s.Candidates) != 1 || s.Candidates[0].RelativePath != "sub" {
				t.Errorf("got source %q and %+v, want %q with one skill in sub", s.Source, s.Candidates, want)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if after := treeOf(t, l.base); !maps.Equal(before, after) {
				t.Errorf("files changed:\n got %v\nwant %v", after, before)
			}
		})
	}
}

func TestStageFolder_NamesTheRootAfterTheFolder(t *testing.T) {
	l := newStageLayout(t)
	writeFile(t, filepath.Join(l.project, "lint", "SKILL.md"), valid("lint"))
	for _, input := range []string{"lint/", l.project + "/lint/."} {
		s, err := StageFolder(t.Context(), l.home, l.project, input, testReserved, stageTestMax)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if c := s.Candidates[0]; c.Name != "lint" || c.RelativePath != "." || c.Reason != "" {
			t.Errorf("%s: got %+v", input, c)
		}
	}
}

func TestStageFolder_FindsHomeThroughALink(t *testing.T) {
	l := newStageLayout(t)
	writeFile(t, filepath.Join(l.home, "lint", "SKILL.md"), valid("lint"))
	link := filepath.Join(l.base, "home-link")
	symlink(t, l.home, link)
	s, err := StageFolder(t.Context(), link, l.project, "~/lint", testReserved, stageTestMax)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if want := filepath.Join(l.home, "lint"); s.Source != want {
		t.Fatalf("got source %q, want %q", s.Source, want)
	}
}

func TestStageFolder_RejectsBadInput(t *testing.T) {
	for _, tc := range []struct {
		name          string
		home, project string
		input         string
		want          []string
	}{
		{name: "empty", want: []string{"the folder path is empty"}},
		{name: "no home", home: "-", input: "~/in", want: []string{"~/in", "not an absolute path"}},
		{name: "missing home", home: "/gone", input: "~", want: []string{"/gone", "no such file"}},
		{name: "relative project", project: "-", input: "in", want: []string{"in", "not an absolute path"}},
		{name: "missing project", project: "/gone", input: "in", want: []string{"/gone", "no such file"}},
		{name: "missing", input: "gone", want: []string{"/project/gone", "no such file"}},
		{name: "a space is not trimmed", input: "in ", want: []string{"/project/in ", "no such file"}},
		{name: "file", input: "file", want: []string{"/project/file", "not a directory"}},
		{name: "linked", input: "link", want: []string{"/project/link", "it is a link"}},
		{name: "below a link", input: "link/in", want: []string{"/project/link", "it is a link"}},
		{name: "unreadable", input: "closed", want: []string{"/project/closed", "permission denied"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStageLayout(t)
			writeFile(t, filepath.Join(l.project, "in", "SKILL.md"), valid("in"))
			writeFile(t, filepath.Join(l.outside, "in", "SKILL.md"), valid("in"))
			writeFile(t, filepath.Join(l.project, "file"), "x")
			symlink(t, l.outside, filepath.Join(l.project, "link"))
			if tc.name == "unreadable" {
				stageNeedsUser(t)
				if err := os.Mkdir(filepath.Join(l.project, "closed"), 0); err != nil {
					t.Fatal(err)
				}
			}
			anchor := func(override, usual string) string {
				if strings.HasPrefix(override, "/") {
					return l.base + override
				}
				return strings.TrimPrefix(override+usual, "-"+usual)
			}
			s, err := StageFolder(t.Context(), anchor(tc.home, l.home), anchor(tc.project, l.project), tc.input, testReserved, stageTestMax)
			for _, want := range tc.want {
				l.wantStageFailure(t, s, err, want)
			}
		})
	}
}

func TestStageTree_NeedsAnAbsolutePath(t *testing.T) {
	l := newStageLayout(t)
	t.Chdir(l.base)
	s, err := StageTree(t.Context(), "src", "src", testReserved, stageTestMax)
	l.wantStageFailure(t, s, err, "not an absolute path")
}

func TestStageTree_DescribesTheExactFiles(t *testing.T) {
	l := newStageLayout(t)
	extracted := filepath.Join(l.base, "x-7f3a")
	marker := "---\nname: 7zip\ndescription: ' packs '\ndisable-model-invocation: true\n---\nsecret body\n"
	for _, dir := range []string{"tools/7zip", "7zip"} {
		root := filepath.Join(extracted, dir)
		writeFile(t, filepath.Join(root, "SKILL.md"), marker)
		writeFile(t, filepath.Join(root, "a", "x"), "\x00\xff\n")
		writeFile(t, filepath.Join(root, "a", "SKILL.md"), "no")
		writeFile(t, filepath.Join(root, "a-b"), "")
		mkdir(t, filepath.Join(root, "empty"))
	}
	files := []string{"SKILL.md", "a-b", "a/SKILL.md", "a/x"}
	const seven = "\x00\x00\x00\x00\x00\x00\x00"
	digest := sha256.Sum256([]byte("f" + seven + "\x08SKILL.md" + seven + "\x55" + marker +
		"d" + seven + "\x01a" +
		"f" + seven + "\x03a-b" + seven + "\x00" +
		"f" + seven + "\x0aa/SKILL.md" + seven + "\x02no" +
		"f" + seven + "\x03a/x" + seven + "\x03\x00\xff\n" +
		"d" + seven + "\x05empty"))

	s, err := StageTree(t.Context(), "7zip", filepath.Join(extracted, "7zip"), testReserved, stageTestMax)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at := filepath.Join(l.tmp, stageEntries(t, l.tmp)[0])
	want := []Candidate{{RelativePath: ".", Name: "7zip", Description: "packs", StagedPath: at, Files: files, Digest: digest}}
	if s.Source != filepath.Join(extracted, "7zip") || !reflect.DeepEqual(s.Candidates, want) {
		t.Errorf("root:\n got %q %+v\nwant %+v", s.Source, s.Candidates, want)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	if s, err = StageTree(t.Context(), "repo", filepath.Join(extracted, "tools"), testReserved, stageTestMax); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at = filepath.Join(l.tmp, stageEntries(t, l.tmp)[0], "7zip")
	want[0].RelativePath, want[0].StagedPath = "7zip", at
	if !reflect.DeepEqual(s.Candidates, want) {
		t.Errorf("collection:\n got %+v\nwant %+v", s.Candidates, want)
	}

	if err := os.RemoveAll(extracted); err != nil {
		t.Fatal(err)
	}
	wantFile(t, filepath.Join(at, "SKILL.md"), marker)
	wantFile(t, filepath.Join(at, "a", "x"), "\x00\xff\n")
	wantFile(t, filepath.Join(at, "a-b"), "")
	if got := stat(t, filepath.Join(at, "empty")).Mode(); got != fs.ModeDir|0o700 {
		t.Errorf("empty has mode %v", got)
	}
	if got := stat(t, filepath.Join(at, "a", "x")).Mode(); got != 0o600 {
		t.Errorf("a/x has mode %v", got)
	}
	if got := s.Candidates[0].Digest; got != digest {
		t.Errorf("the digest changed with the source")
	}
}

func TestStageTree_KeepsOnlyTheOwnerExecuteBit(t *testing.T) {
	const seven = "\x00\x00\x00\x00\x00\x00\x00"
	marker := valid("src")
	for _, tc := range []struct {
		mode, staged fs.FileMode
		kind         string
		executable   []string
	}{
		{0o755, 0o700, "x", []string{"run"}},
		{fs.ModeSetuid | 0o755, 0o700, "x", []string{"run"}},
		{0o644, 0o600, "f", nil},
		{0o611, 0o600, "f", nil},
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			l := newStageLayout(t)
			run := filepath.Join(l.src, "run")
			writeFile(t, filepath.Join(l.src, "SKILL.md"), marker)
			writeFile(t, run, "#!")
			if err := os.Chmod(run, tc.mode); err != nil {
				t.Fatal(err)
			}
			if got := stat(t, run).Mode(); got != tc.mode {
				t.Fatalf("the source has mode %v, want %v", got, tc.mode)
			}
			c := l.mustStage(t).Candidates[0]
			digest := sha256.Sum256([]byte("f" + seven + "\x08SKILL.md" + seven + string(rune(len(marker))) + marker +
				tc.kind + seven + "\x03run" + seven + "\x02#!"))
			if c.Digest != digest {
				t.Errorf("the digest does not cover the kind %q", tc.kind)
			}
			if !slices.Equal(c.Files, []string{"SKILL.md", "run"}) || !slices.Equal(c.Executable, tc.executable) {
				t.Errorf("files %q with executable %q, want executable %q", c.Files, c.Executable, tc.executable)
			}
			if got := stat(t, filepath.Join(c.StagedPath, "run")).Mode(); got != tc.staged {
				t.Errorf("staged with mode %v, want %v", got, tc.staged)
			}
		})
	}
}

func TestStageTree_ListsCandidatesInOrder(t *testing.T) {
	type row struct{ path, name, reason string }
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []row
	}{
		{"no skill", map[string]string{"a/README.md": "x", "b/skill.md": valid("b")}, nil},
		{"raw path order", map[string]string{"a/z/SKILL.md": valid("z"), "a-b/SKILL.md": valid("a-b"), "a/c/d/SKILL.md": valid("d")},
			[]row{{"a-b", "a-b", ""}, {"a/c/d", "d", ""}, {"a/z", "z", ""}}},
		{"stops below a valid root", map[string]string{"SKILL.md": valid("src"), "sub/SKILL.md": valid("sub")}, []row{{".", "src", ""}}},
		{"stops below an invalid skill", map[string]string{"bad/SKILL.md": "x", "bad/sub/SKILL.md": valid("sub")}, []row{{"bad", "bad", "bad_front_matter"}}},
		{"marker that is a folder", map[string]string{"lint/SKILL.md/x": "x", "lint/sub/SKILL.md": valid("sub")}, []row{{"lint", "lint", "unreadable"}}},
		{"every duplicate", map[string]string{"a/lint/SKILL.md": valid("lint"), "b/lint/SKILL.md": "x", "c/lint/SKILL.md": valid("lint"), "ok/SKILL.md": valid("ok")},
			[]row{{"a/lint", "lint", "duplicate name"}, {"b/lint", "lint", "duplicate name"}, {"c/lint", "lint", "duplicate name"}, {"ok", "ok", ""}}},
		{"nested copy is not a duplicate", map[string]string{"lint/SKILL.md": valid("lint"), "lint/lint/SKILL.md": valid("lint")}, []row{{"lint", "lint", ""}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStageLayout(t)
			for path, data := range tc.files {
				writeFile(t, filepath.Join(l.src, path), data)
			}
			var got []row
			for _, c := range l.mustStage(t).Candidates {
				got = append(got, row{c.RelativePath, c.Name, c.Reason})
				if eligible := c.Reason == ""; eligible != (c.StagedPath != "") || eligible != (c.Digest != [32]byte{}) {
					t.Errorf("%s: reason %q with path %q and digest %x", c.RelativePath, c.Reason, c.StagedPath, c.Digest)
				}
				if len(c.Files) == 0 {
					t.Errorf("%s lists no files", c.RelativePath)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStageTree_ValidatesTheMarkerLikeTheLoader(t *testing.T) {
	for _, tc := range []struct{ name, folder, marker, reason string }{
		{"name from the folder", "2-lint", "---\ndescription: d\n---\n", ""},
		{"no front matter", "lint", "hello", "bad_front_matter"},
		{"bad yaml", "lint", "---\nname: [\n---\n", "bad_front_matter"},
		{"bad flag", "lint", "---\nname: lint\ndescription: d\ndisable-model-invocation: maybe\n---\n", "bad_front_matter"},
		{"bad name", "Lint", valid("Lint"), "bad_name"},
		{"other name", "lint", valid("other"), "name_mismatch"},
		{"no description", "lint", "---\nname: lint\n---\n", "missing_description"},
		{"built-in", "help", valid("help"), "builtin_clash"},
		{"alias", "q", valid("q"), "builtin_clash"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStageLayout(t)
			writeFile(t, filepath.Join(l.src, tc.folder, "SKILL.md"), tc.marker)
			for name, stage := range map[string]func() (*Stage, error){
				"collection": func() (*Stage, error) { return l.stage(t.Context()) },
				"root": func() (*Stage, error) {
					return StageTree(t.Context(), tc.folder, filepath.Join(l.src, tc.folder), testReserved, stageTestMax)
				},
			} {
				s, err := stage()
				if err != nil {
					t.Fatal(err)
				}
				if got := s.Candidates; len(got) != 1 || got[0].Name != tc.folder || got[0].Reason != tc.reason {
					t.Errorf("%s: got %+v, want reason %q", name, got, tc.reason)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestStageTree_Limits(t *testing.T) {
	const mib = 1 << 20
	sized := func(t *testing.T, path string, size int64) {
		t.Helper()
		writeFile(t, path, "")
		if err := os.Truncate(path, size); err != nil {
			t.Fatal(err)
		}
	}
	marker := func(size int) string { return valid("lint") + strings.Repeat("x", size-len(valid("lint"))) }
	for _, tc := range []struct {
		name  string
		max   int
		build func(t *testing.T, src string, over int)
		want  string
	}{
		{"entries", stageTestMax, func(t *testing.T, src string, over int) {
			for i := range 9_996 + over {
				if err := os.WriteFile(filepath.Join(src, "lint", fmt.Sprintf("f%d", i)), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			mkdir(t, filepath.Join(src, "other", "empty"))
		}, "more than 10000 files and folders"},
		{"depth", stageTestMax, func(t *testing.T, src string, over int) {
			mkdir(t, filepath.Join(src, strings.Repeat("d/", 16+over)))
		}, "more than 16 levels down"},
		{"file size", stageTestMax, func(t *testing.T, src string, over int) {
			sized(t, filepath.Join(src, "other", "big"), 10*mib+int64(over))
		}, "larger than 10485760 bytes"},
		{"total size", stageTestMax, func(t *testing.T, src string, over int) {
			for i := range 6 {
				sized(t, filepath.Join(src, "other", fmt.Sprintf("f%d", i)), 10*mib)
			}
			sized(t, filepath.Join(src, "zlast"), 4*mib-int64(len(valid("lint")))+int64(over))
		}, "more than 67108864 bytes"},
		{"default marker size", 65_536, func(t *testing.T, src string, over int) {
			writeFile(t, filepath.Join(src, "lint", "SKILL.md"), marker(65_536+over))
		}, "larger than 65536 bytes"},
		{"configured marker size", 100, func(t *testing.T, src string, over int) {
			writeFile(t, filepath.Join(src, "lint", "SKILL.md"), marker(100+over))
			writeFile(t, filepath.Join(src, "lint", "notes"), strings.Repeat("x", 200))
		}, "larger than 100 bytes"},
		{"marker below a skill", 100, func(t *testing.T, src string, over int) {
			writeFile(t, filepath.Join(src, "lint", "sub", "SKILL.md"), strings.Repeat("x", 100+over))
		}, "larger than 100 bytes"},
	} {
		for over := range 2 {
			t.Run(fmt.Sprintf("%s/%d over", tc.name, over), func(t *testing.T) {
				l := newStageLayout(t)
				writeFile(t, filepath.Join(l.src, "lint", "SKILL.md"), valid("lint"))
				tc.build(t, l.src, over)
				s, err := StageTree(t.Context(), "src", l.src, testReserved, tc.max)
				if over == 1 {
					l.wantStageFailure(t, s, err, tc.want)
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if len(s.Candidates) != 1 || s.Candidates[0].StagedPath == "" {
					t.Errorf("got %+v, want one usable skill", s.Candidates)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestStageTree_StopsListingAtTheEntryLimit(t *testing.T) {
	l := newStageLayout(t)
	read := 0
	stub(t, &stageReadNames, func(_ *os.File, n int) ([]string, error) {
		if n <= 0 || n > 10_001 {
			t.Fatalf("asked for %d names", n)
		}
		names := make([]string, min(n, 1_000))
		for i := range names {
			names[i] = fmt.Sprintf("n%d", read+i)
		}
		read += len(names)
		return names, nil
	})
	s, err := l.stage(t.Context())
	l.wantStageFailure(t, s, err, "more than 10000 files and folders")
	if read != 10_001 {
		t.Fatalf("read %d names, want 10001", read)
	}
}

func TestStageTree_RefusesUnsafeEntries(t *testing.T) {
	names := func(extra ...string) func(*testing.T, stageLayout) {
		return func(t *testing.T, _ stageLayout) {
			real := stageReadNames
			stub(t, &stageReadNames, func(f *os.File, n int) ([]string, error) {
				got, err := real(f, n)
				if filepath.Base(f.Name()) == "lint" && len(got) > 0 {
					got = append(got, extra...)
				}
				return got, err
			})
		}
	}
	for _, tc := range []struct {
		name  string
		setUp func(t *testing.T, l stageLayout)
		want  string
	}{
		{"linked file", func(t *testing.T, l stageLayout) {
			symlink(t, filepath.Join(l.outside, "secret"), filepath.Join(l.src, "lint", "x"))
		}, "it is a link"},
		{"linked folder outside every skill", func(t *testing.T, l stageLayout) { symlink(t, l.outside, filepath.Join(l.src, "x")) }, "it is a link"},
		{"dangling link", func(t *testing.T, l stageLayout) { symlink(t, "gone", filepath.Join(l.src, "x")) }, "it is a link"},
		{"hard link", func(t *testing.T, l stageLayout) {
			if err := os.Link(filepath.Join(l.outside, "secret"), filepath.Join(l.src, "lint", "x")); err != nil {
				t.Fatal(err)
			}
		}, "hard link"},
		{"fifo", func(t *testing.T, l stageLayout) { mkfifo(t, filepath.Join(l.src, "lint", "x")) }, "not a regular file"},
		{"fifo as the marker", func(t *testing.T, l stageLayout) { mkfifo(t, filepath.Join(l.src, "pipe", "SKILL.md")) }, "not a regular file"},
		{"socket", func(t *testing.T, l stageLayout) {
			t.Chdir(filepath.Join(l.src, "lint"))
			server, err := net.Listen("unix", "x")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Close() })
		}, "not a regular file"},
		{"unreadable file", func(t *testing.T, l stageLayout) {
			stageNeedsUser(t)
			writeFile(t, filepath.Join(l.src, "lint", "x"), "x")
			if err := os.Chmod(filepath.Join(l.src, "lint", "x"), 0); err != nil {
				t.Fatal(err)
			}
		}, "permission denied"},
		{"absolute name", names("/etc/passwd"), "unsafe name"},
		{"parent name", names(".."), "unsafe name"},
		{"own name", names("."), "unsafe name"},
		{"empty name", names(""), "unsafe name"},
		{"traversal", names("../../outside/secret"), "unsafe name"},
		{"prefix lookalike", names("../lint-evil/x"), "unsafe name"},
		{"nested name", names("sub/x"), "unsafe name"},
		{"NUL", names("x\x00y"), "unsafe name"},
		{"duplicate", names("SKILL.md"), "two entries named"},
		{"file and folder with one name", names("sub"), "two entries named"},
		{"listed but absent", names("gone"), "changed, moved or replaced"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStageLayout(t)
			writeFile(t, filepath.Join(l.src, "lint", "SKILL.md"), valid("lint"))
			writeFile(t, filepath.Join(l.src, "lint", "sub", "x"), "x")
			writeFile(t, filepath.Join(l.src, "lint-evil", "x"), "x")
			tc.setUp(t, l)
			before := treeOf(t, l.base)
			stageWithin(t, func() {
				s, err := l.stage(t.Context())
				l.wantStageFailure(t, s, err, tc.want)
			})
			if after := treeOf(t, l.base); !maps.Equal(before, after) {
				t.Errorf("files changed:\n got %v\nwant %v", after, before)
			}
		})
	}
}

func TestStageTree_RefusesASourceThatChanges(t *testing.T) {
	const same = "0123"
	swapFolder := func(t *testing.T, path string) {
		t.Helper()
		stageMove(t, path, path+"-old")
		writeFile(t, filepath.Join(path, "SKILL.md"), valid("lint"))
	}
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, l stageLayout, file string)
	}{
		{"file grows", func(t *testing.T, _ stageLayout, file string) { writeFile(t, file, same+"more") }},
		{"file shrinks", func(t *testing.T, _ stageLayout, file string) { writeFile(t, file, "0") }},
		{"file rewritten at the same size", func(t *testing.T, _ stageLayout, file string) {
			writeFile(t, file, "4567")
			if err := os.Chtimes(file, time.Unix(1, 0), time.Unix(1, 0)); err != nil {
				t.Fatal(err)
			}
		}},
		{"file replaced", func(t *testing.T, l stageLayout, file string) {
			stageMove(t, file, filepath.Join(l.outside, "moved"))
			writeFile(t, file, same)
		}},
		{"file replaced by a link", func(t *testing.T, l stageLayout, file string) {
			stageMove(t, file, filepath.Join(l.outside, "moved"))
			symlink(t, filepath.Join(l.outside, "secret"), file)
		}},
		{"folder replaced", func(t *testing.T, l stageLayout, _ string) { swapFolder(t, filepath.Join(l.src, "lint")) }},
		{"folder replaced by a link", func(t *testing.T, l stageLayout, _ string) {
			stageMove(t, filepath.Join(l.src, "lint"), filepath.Join(l.outside, "lint"))
			symlink(t, filepath.Join(l.outside, "lint"), filepath.Join(l.src, "lint"))
		}},
		{"entry added to a folder already listed", func(t *testing.T, l stageLayout, _ string) {
			writeFile(t, filepath.Join(l.src, "lint", "added"), "x")
		}},
		{"entry added to the root", func(t *testing.T, l stageLayout, _ string) {
			writeFile(t, filepath.Join(l.src, "added"), "x")
		}},
		{"root replaced", func(t *testing.T, l stageLayout, _ string) { swapFolder(t, l.src) }},
		{"folder above the root replaced by a link", func(t *testing.T, l stageLayout, _ string) {
			above := filepath.Dir(l.src)
			stageMove(t, above, above+"-old")
			symlink(t, above+"-old", above)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStageLayout(t)
			l.src = filepath.Join(l.src, "up", "src")
			file := filepath.Join(l.src, "lint", "data")
			writeFile(t, filepath.Join(l.src, "lint", "SKILL.md"), valid("lint"))
			writeFile(t, file, same)
			real, changed := readLimited, false
			stub(t, &readLimited, func(f *os.File, limit int64) ([]byte, error) {
				if f.Name() == file && !changed {
					changed = true
					time.Sleep(20 * time.Millisecond)
					tc.change(t, l, file)
				}
				return real(f, limit)
			})
			s, err := l.stage(t.Context())
			if !changed {
				t.Fatal("the change never ran")
			}
			if s != nil || err == nil {
				t.Fatalf("got stage %+v and error %v, want a refusal", s, err)
			}
			if left := stageEntries(t, l.tmp); len(left) != 0 {
				t.Fatalf("left in the temporary folder: %v", left)
			}
			wantFile(t, filepath.Join(l.outside, "secret"), "secret")
		})
	}
}

func TestStageTree_RefusesASwapAfterListing(t *testing.T) {
	for _, tc := range []struct {
		name string
		swap func(t *testing.T, l stageLayout)
		want string
	}{
		{"file for a link", func(t *testing.T, l stageLayout) {
			symlink(t, filepath.Join(l.outside, "secret"), filepath.Join(l.src, "SKILL.md"))
		}, "it is a link"},
		{"file for a folder", func(t *testing.T, l stageLayout) { mkdir(t, filepath.Join(l.src, "SKILL.md")) }, "changed, moved or replaced"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStageLayout(t)
			writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
			real, swapped := stageReadNames, false
			stub(t, &stageReadNames, func(f *os.File, n int) ([]string, error) {
				names, err := real(f, n)
				if !swapped {
					swapped = true
					time.Sleep(20 * time.Millisecond)
					stageMove(t, filepath.Join(l.src, "SKILL.md"), filepath.Join(l.outside, "moved"))
					tc.swap(t, l)
				}
				return names, err
			})
			s, err := l.stage(t.Context())
			l.wantStageFailure(t, s, err, tc.want)
		})
	}
}

func TestStageTree_BadReadsFail(t *testing.T) {
	for name, read := range map[string]func(data []byte) ([]byte, error){
		"short":  func(data []byte) ([]byte, error) { return data[:len(data)-1], nil },
		"long":   func(data []byte) ([]byte, error) { return append(data, 'x'), nil },
		"failed": func(data []byte) ([]byte, error) { return data, errStageTest },
	} {
		t.Run(name, func(t *testing.T) {
			l := newStageLayout(t)
			writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
			size := int64(len(valid("src")))
			stub(t, &readLimited, func(f *os.File, limit int64) ([]byte, error) {
				if limit != size+1 {
					t.Errorf("read up to %d bytes of a %d byte file", limit, size)
				}
				data, err := io.ReadAll(f)
				if err != nil {
					t.Fatal(err)
				}
				return read(data)
			})
			s, err := l.stage(t.Context())
			l.wantStageFailure(t, s, err, "")
		})
	}
}

func TestOpenStageEntry_RefusesWhatReplacedTheCheckedEntry(t *testing.T) {
	for name, replace := range map[string]func(t *testing.T, l stageLayout, path string){
		"file":           func(t *testing.T, _ stageLayout, path string) { writeFile(t, path, "x") },
		"linked file":    func(t *testing.T, l stageLayout, path string) { symlink(t, filepath.Join(l.outside, "secret"), path) },
		"linked folder":  func(t *testing.T, l stageLayout, path string) { symlink(t, l.outside, path) },
		"fifo":           func(t *testing.T, _ stageLayout, path string) { mkfifo(t, path) },
		"another folder": func(t *testing.T, _ stageLayout, path string) { mkdir(t, path) },
		"link to itself": func(t *testing.T, l stageLayout, path string) { symlink(t, filepath.Join(l.outside, "moved"), path) },
		"nothing":        func(*testing.T, stageLayout, string) {},
	} {
		for _, kind := range []string{"file", "folder"} {
			t.Run(name+" for a "+kind, func(t *testing.T) {
				l := newStageLayout(t)
				path := filepath.Join(l.src, "x")
				if kind == "file" {
					writeFile(t, path, "x")
				} else {
					mkdir(t, path)
				}
				dir, err := os.Open(l.src)
				if err != nil {
					t.Fatal(err)
				}
				defer dir.Close()
				found, err := statStageEntry(dir, "x")
				if err != nil {
					t.Fatal(err)
				}
				stageMove(t, path, filepath.Join(l.outside, "moved"))
				replace(t, l, path)
				stageWithin(t, func() {
					if f, err := openStageEntry(dir, "x", found); f != nil || !errors.Is(err, errStageChanged) {
						t.Errorf("got %v and %v, want a refusal", f, err)
					}
				})
			})
		}
	}
}

func TestStage_RefusesOtherFilesystems(t *testing.T) {
	l := newStageLayout(t)
	mkdir(t, filepath.Join(l.src, "mounted", "keep"))
	dir, err := os.Open(l.src)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	other, err := statStageFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	other.Dev++
	mounted, err := statStageEntry(dir, "mounted")
	if err != nil {
		t.Fatal(err)
	}
	mounted.Dev++
	if f, err := openStageEntry(dir, "mounted", mounted); f != nil || !errors.Is(err, errStageMounted) {
		t.Errorf("open: got %v and %v", f, err)
	}
	r := &stageReader{ctx: t.Context(), source: other}
	if node, err := r.entry(dir, "mounted", 1); node != nil || !errors.Is(err, errStageMounted) {
		t.Errorf("read: got %v and %v", node, err)
	}
	if err := removeStageEntry(dir, "mounted", other, nil, func() error { return nil }); !errors.Is(err, errStageMounted) {
		t.Errorf("remove: got %v", err)
	}
	stat(t, filepath.Join(l.src, "mounted", "keep"))
}

type stageContext struct {
	context.Context
	err func() error
}

func (c stageContext) Err() error { return c.err() }

func TestStageTree_CancellationLeavesNothing(t *testing.T) {
	l := newStageLayout(t)
	writeFile(t, filepath.Join(l.src, "lint", "SKILL.md"), valid("lint"))
	writeFile(t, filepath.Join(l.src, "lint", "sub", "x"), "x")
	before := treeOf(t, l.base)
	made := 0
	realFlock := stageFlock
	stub(t, &stageFlock, func(fd, how int) error { made++; return realFlock(fd, how) })
	for checks := 0; ; checks++ {
		left := checks
		s, err := l.stage(stageContext{t.Context(), func() error {
			if left--; left < 0 {
				return context.Canceled
			}
			return nil
		}})
		if err == nil {
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if checks < 8 || made < 4 {
				t.Fatalf("staging finished after %d cancellation checks and %d folders", checks, made)
			}
			break
		}
		if s != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("after %d checks: got %+v and %v", checks, s, err)
		}
		if after := treeOf(t, l.base); !maps.Equal(before, after) {
			t.Fatalf("after %d checks: files changed: %v", checks, after)
		}
	}
}

func TestStageTree_CancelledAfterTheLastWrite(t *testing.T) {
	l := newStageLayout(t)
	writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
	s, err := l.stage(stageContext{t.Context(), func() error {
		if written, err := filepath.Glob(filepath.Join(l.tmp, "*", "SKILL.md")); err != nil || len(written) > 0 {
			return context.Canceled
		}
		return nil
	}})
	l.wantStageFailure(t, s, err, context.Canceled.Error())
}

func TestStageTree_FailedWriteReportsCleanupToo(t *testing.T) {
	l := newStageLayout(t)
	writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
	planted := ""
	s, err := l.stage(stageContext{t.Context(), func() error {
		if made := stageEntries(t, l.tmp); len(made) == 1 && planted == "" {
			planted = filepath.Join(l.tmp, made[0], "SKILL.md")
			writeFile(t, planted, "other")
		}
		return nil
	}})
	if s != nil || !errors.Is(err, fs.ErrExist) || !errors.Is(err, errStageForeign) || !strings.Contains(err.Error(), planted) {
		t.Fatalf("got %+v and %v", s, err)
	}
	wantFile(t, planted, "other")
}

func TestStageTree_RefusesAFolderMovedWhileWriting(t *testing.T) {
	inPlaceOf := func(sub string) func(stageLayout, string) string {
		return func(_ stageLayout, staged string) string { return filepath.Join(staged, sub) }
	}
	keep := func(t *testing.T, path, _ string) { writeFile(t, filepath.Join(path, "keep"), "mine") }
	for _, tc := range []struct {
		name, after string
		moves       func(l stageLayout, staged string) string
		replace     func(t *testing.T, path, moved string)
		residue     bool
	}{
		{"temporary folder", "sub/b", func(l stageLayout, _ string) string { return l.tmp }, keep, true},
		{"private folder", "sub/b", inPlaceOf(""), keep, true},
		{"folder inside", "sub/b", inPlaceOf("sub"), keep, true},
		{"finished folder replaced by a copy", "sub/c", inPlaceOf("sub"), func(t *testing.T, path, moved string) {
			if err := os.CopyFS(path, os.DirFS(moved)); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"finished folder gone", "sub/c", inPlaceOf("sub"), func(*testing.T, string, string) {}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStageLayout(t)
			for _, file := range []string{"sub/b", "sub/c", "z"} {
				writeFile(t, filepath.Join(l.src, file), "x")
			}
			writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
			moved, staged, path := filepath.Join(l.base, "moved"), "", ""
			var movedTree, replacement map[string]string
			s, err := l.stage(stageContext{t.Context(), func() error {
				written, err := filepath.Glob(filepath.Join(l.tmp, "*", tc.after))
				if err != nil {
					t.Fatal(err)
				}
				if staged == "" && len(written) == 1 {
					staged = filepath.Dir(filepath.Dir(written[0]))
					path = tc.moves(l, staged)
					stageMove(t, path, moved)
					tc.replace(t, path, moved)
					movedTree = treeOf(t, moved)
					if tc.residue {
						replacement = treeOf(t, path)
					}
				}
				return nil
			}})
			if staged == "" {
				t.Fatal("the move never ran")
			}
			if s != nil || err == nil {
				t.Fatalf("got stage %+v and error %v, want a refusal", s, err)
			}
			if got := strings.Contains(err.Error(), "remove the temporary folder "+staged); got != tc.residue {
				t.Errorf("got %v, want a cleanup error: %v", err, tc.residue)
			}
			if got := treeOf(t, moved); !maps.Equal(got, movedTree) {
				t.Errorf("the moved folder changed:\n got %v\nwant %v", got, movedTree)
			}
			if !tc.residue {
				if left := stageEntries(t, l.tmp); len(left) != 0 {
					t.Errorf("left in the temporary folder: %v", left)
				}
			} else if got := treeOf(t, path); !maps.Equal(got, replacement) {
				t.Errorf("the replacement changed:\n got %v\nwant %v", got, replacement)
			}
		})
	}
}

func TestStage_LivesInOneLockedPrivateFolderUntilClose(t *testing.T) {
	l := newStageLayout(t)
	writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
	writeFile(t, filepath.Join(l.tmp, "unrelated"), "keep")
	before := treeOf(t, l.base)
	s := l.mustStage(t)
	names := slices.DeleteFunc(stageEntries(t, l.tmp), func(name string) bool { return name == "unrelated" })
	if len(names) != 1 || !regexp.MustCompile(`^codemeld-skill-install-[A-Z2-7]{26}$`).MatchString(names[0]) {
		t.Fatalf("got %v, want one private folder", names)
	}
	path := filepath.Join(l.tmp, names[0])
	if got := stat(t, path).Mode(); got != fs.ModeDir|0o700 {
		t.Errorf("mode %v", got)
	}
	if !stageLockedElsewhere(t, path) {
		t.Error("another handle could lock the folder")
	}
	for range 2 {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if after := treeOf(t, l.base); !maps.Equal(before, after) {
		t.Errorf("files changed:\n got %v\nwant %v", after, before)
	}
}

func TestStageClose_ReportsWhatItCannotRemove(t *testing.T) {
	l := newStageLayout(t)
	writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
	s := l.mustStage(t)
	path := s.Candidates[0].StagedPath
	real := unlinkAt
	unlinks := 0
	stub(t, &unlinkAt, func(int, string, int) error {
		unlinks++
		if !stageLockedElsewhere(t, path) {
			t.Error("the lock was released before the removal ended")
		}
		return errStageTest
	})
	for range 2 {
		if err := s.Close(); !errors.Is(err, errStageTest) || !strings.Contains(err.Error(), path) {
			t.Fatalf("got %v, want the failure with %s", err, path)
		}
	}
	if unlinks != 1 {
		t.Errorf("Close tried %d removals, want 1", unlinks)
	}
	if stageLockedElsewhere(t, path) {
		t.Fatal("the folder is still locked")
	}
	unlinkAt = real
	if err := SweepInstallFolders(l.home, l.project); err != nil {
		t.Fatal(err)
	}
	if left := stageEntries(t, l.tmp); len(left) != 0 {
		t.Errorf("left in the temporary folder: %v", left)
	}
}

func TestStageClose_NeverFollowsReplacements(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replace func(t *testing.T, l stageLayout, staged string)
		fails   bool
		left    int
	}{
		{"links inside", func(t *testing.T, l stageLayout, staged string) {
			stageMove(t, filepath.Join(staged, "sub"), filepath.Join(l.base, "sub"))
			symlink(t, l.outside, filepath.Join(staged, "sub"))
			stageMove(t, filepath.Join(staged, "SKILL.md"), filepath.Join(l.base, "marker"))
			symlink(t, filepath.Join(l.outside, "secret"), filepath.Join(staged, "SKILL.md"))
		}, true, 1},
		{"folder already removed", func(t *testing.T, _ stageLayout, staged string) {
			if err := os.RemoveAll(staged); err != nil {
				t.Fatal(err)
			}
		}, false, 0},
		{"folder moved away", func(t *testing.T, l stageLayout, staged string) {
			stageMove(t, staged, filepath.Join(l.base, "moved"))
		}, true, 0},
		{"another folder in its place", func(t *testing.T, l stageLayout, staged string) {
			stageMove(t, staged, filepath.Join(l.base, "moved"))
			writeFile(t, filepath.Join(staged, "keep"), "keep")
		}, true, 1},
		{"a link in its place", func(t *testing.T, l stageLayout, staged string) {
			stageMove(t, staged, filepath.Join(l.base, "moved"))
			symlink(t, l.outside, staged)
		}, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStageLayout(t)
			writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
			writeFile(t, filepath.Join(l.src, "sub", "x"), "x")
			s := l.mustStage(t)
			staged := s.Candidates[0].StagedPath
			tc.replace(t, l, staged)
			if err := s.Close(); (err != nil) != tc.fails {
				t.Fatalf("got %v, want an error: %v", err, tc.fails)
			}
			if left := stageEntries(t, l.tmp); len(left) != tc.left {
				t.Errorf("left in the temporary folder: %v", left)
			}
			if tc.name == "links inside" {
				wantFile(t, filepath.Join(l.base, "marker"), valid("src"))
				wantFile(t, filepath.Join(l.base, "sub", "x"), "x")
			} else if tc.fails {
				wantFile(t, filepath.Join(l.base, "moved", "SKILL.md"), valid("src"))
				wantFile(t, filepath.Join(l.base, "moved", "sub", "x"), "x")
			}
			if tc.name == "another folder in its place" {
				wantFile(t, filepath.Join(staged, "keep"), "keep")
			}
			wantFile(t, filepath.Join(l.outside, "secret"), "secret")
		})
	}
}

func stageOnMove(t *testing.T, name string, hook func()) {
	t.Helper()
	done := false
	stub(t, &stageMoveAt, func(from int, old string, to int, claimed string) error {
		if !done && old == name {
			done = true
			hook()
		}
		return unix.Renameat(from, old, to, claimed)
	})
	t.Cleanup(func() {
		if !done {
			t.Errorf("%s was never claimed", name)
		}
	})
}

func stageNowAt(err error) string {
	_, after, _ := strings.Cut(fmt.Sprint(err), "it is now at ")
	path, _, _ := strings.Cut(after, ": ")
	return path
}

func TestStageClose_LeavesReplacementsInside(t *testing.T) {
	replaceFile := func(t *testing.T, _ stageLayout, staged string) string {
		path := filepath.Join(staged, "sub", "x")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		writeFile(t, path, "mine")
		if err := os.Chtimes(path, time.Time{}, time.Unix(1, 0)); err != nil {
			t.Fatal(err)
		}
		return path
	}
	replaceFolder := func(t *testing.T, l stageLayout, staged string) string {
		sub := filepath.Join(staged, "sub")
		stageMove(t, sub, filepath.Join(l.base, "aside"))
		mkdir(t, sub)
		if err := os.Chmod(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(sub, "keep"), "mine")
		return filepath.Join(sub, "keep")
	}
	for _, tc := range []struct {
		name    string
		during  string
		replace func(t *testing.T, l stageLayout, staged string) string
	}{
		{"file before Close", "", replaceFile},
		{"folder before Close", "", replaceFolder},
		{"file during the removal", "x", replaceFile},
		{"folder during the removal", "sub", replaceFolder},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(fsutil.SetRenameNoReplaceAtForTest(func(int, string, int, string) error { return fsutil.ErrNoReplaceUnsupported }))
			l := newStageLayout(t)
			writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
			writeFile(t, filepath.Join(l.src, "sub", "x"), "x")
			s := l.mustStage(t)
			staged, mine := s.Candidates[0].StagedPath, ""
			if tc.during == "" {
				mine = tc.replace(t, l, staged)
			} else {
				stageOnMove(t, tc.during, func() { mine = tc.replace(t, l, staged) })
			}
			err := s.Close()
			if !errors.Is(err, errStageForeign) && !errors.Is(err, errStageChanged) {
				t.Fatalf("got %v, want a refusal", err)
			}
			if tc.during == "sub" {
				mine = filepath.Join(stageNowAt(err), "keep")
			}
			wantFile(t, mine, "mine")
			if left := stageEntries(t, l.tmp); !slices.Equal(left, []string{filepath.Base(staged)}) {
				t.Errorf("left in the temporary folder: %v", left)
			}
		})
	}
}

func TestUnlinkStageEntry_PutsReplacementsBack(t *testing.T) {
	layoutWithLeftover := func(t *testing.T) (stageLayout, string) {
		l := newStageLayout(t)
		leftover := filepath.Join(l.tmp, stageFolderPrefix+sweepID)
		writeFile(t, filepath.Join(leftover, "sub", "x"), "x")
		for _, path := range []string{leftover, filepath.Join(leftover, "sub")} {
			if err := os.Chmod(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		return l, leftover
	}
	replacements := map[string]func(t *testing.T, l stageLayout, path string){
		"file":         func(t *testing.T, _ stageLayout, path string) { writeFile(t, path, "mine") },
		"link":         func(t *testing.T, l stageLayout, path string) { symlink(t, l.outside, path) },
		"empty folder": func(t *testing.T, _ stageLayout, path string) { mkdir(t, path) },
		"full folder":  func(t *testing.T, _ stageLayout, path string) { writeFile(t, filepath.Join(path, "keep"), "mine") },
	}
	for _, failure := range []error{nil, fsutil.ErrNoReplaceUnsupported, unix.EINVAL} {
		for _, at := range []string{"sub/x", "sub", "."} {
			for kind, replace := range replacements {
				t.Run(fmt.Sprintf("%s at %s, rename fails with %v", kind, at, failure), func(t *testing.T) {
					l, leftover := layoutWithLeftover(t)
					if failure != nil {
						t.Cleanup(fsutil.SetRenameNoReplaceAtForTest(func(int, string, int, string) error { return failure }))
					}
					path := filepath.Join(leftover, at)
					var want map[string]string
					stageOnMove(t, filepath.Base(path), func() {
						stageMove(t, path, filepath.Join(l.base, "aside"))
						replace(t, l, path)
						want = treeOf(t, l.base)
					})
					err := SweepInstallFolders(l.home, l.project)
					moved := stageNowAt(err)
					if stays := failure != nil && strings.HasSuffix(kind, "folder"); !errors.Is(err, errStageChanged) || (moved != "") != stays {
						t.Fatalf("got %v, want a refusal that reports a new path: %v", err, stays)
					}
					if moved != "" {
						atNewPath := map[string]string{}
						for entry, content := range want {
							if entry == path || strings.HasPrefix(entry, path+"/") {
								entry = moved + strings.TrimPrefix(entry, path)
							}
							atNewPath[entry] = content
						}
						want = atNewPath
					}
					if got := treeOf(t, l.base); !maps.Equal(got, want) {
						t.Errorf("got %v\nwant %v", got, want)
					}
				})
			}
		}
	}
}

func TestUnlinkStageEntry_NeverPutsBackOverANewEntry(t *testing.T) {
	for kind, refusal := range map[string]error{"file": fs.ErrExist, "folder": fsutil.ErrNoReplaceUnsupported} {
		t.Run(kind, func(t *testing.T) {
			l := newStageLayout(t)
			path := filepath.Join(l.tmp, stageFolderPrefix+sweepID, "x")
			writeFile(t, path, "x")
			taken := false
			t.Cleanup(fsutil.SetRenameNoReplaceAtForTest(func(int, string, int, string) error {
				taken = true
				writeFile(t, path, "new")
				return fsutil.ErrNoReplaceUnsupported
			}))
			stageOnMove(t, "x", func() {
				stageMove(t, path, filepath.Join(l.base, "aside"))
				if kind == "file" {
					writeFile(t, path, "mine")
				} else {
					writeFile(t, filepath.Join(path, "keep"), "mine")
				}
			})
			err := SweepInstallFolders(l.home, l.project)
			if !taken || !errors.Is(err, errStageChanged) || !errors.Is(err, refusal) {
				t.Fatalf("got %v, want %v", err, refusal)
			}
			wantFile(t, path, "new")
			claimed, _ := filepath.Glob(filepath.Join(filepath.Dir(path), stageFolderPrefix+"*"))
			if len(claimed) != 1 || !strings.Contains(err.Error(), "it is now at "+claimed[0]) {
				t.Fatalf("got %v with %v left", err, claimed)
			}
			if kind == "folder" {
				claimed[0] = filepath.Join(claimed[0], "keep")
			}
			wantFile(t, claimed[0], "mine")
		})
	}
}

func TestUnlinkStageEntry_KeepsTheEntryWhenAFolderAboveItMoves(t *testing.T) {
	removals := map[string]func(t *testing.T, l stageLayout) (folder string, remove func() error){
		"Close": func(t *testing.T, l stageLayout) (string, func() error) {
			writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
			writeFile(t, filepath.Join(l.src, "sub", "x"), "bytes")
			mkdir(t, filepath.Join(l.src, "sub", "empty"))
			s := l.mustStage(t)
			return s.Candidates[0].StagedPath, s.Close
		},
		"sweep": func(t *testing.T, l stageLayout) (string, func() error) {
			folder := filepath.Join(l.tmp, stageFolderPrefix+sweepID)
			if err := os.MkdirAll(filepath.Join(folder, "sub", "empty"), 0o700); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(folder, "sub", "x"), "bytes")
			return folder, func() error { return SweepInstallFolders(l.home, l.project) }
		},
	}
	for via, prepare := range removals {
		for _, tc := range []struct{ moves, entry string }{
			{"..", "sub/x"},
			{"..", "sub/empty"},
			{"..", "."},
			{".", "sub/x"},
			{".", "sub/empty"},
			{"sub", "sub/x"},
			{"sub", "sub/empty"},
		} {
			t.Run(fmt.Sprintf("%s removes %s while %s moves", via, tc.entry, tc.moves), func(t *testing.T) {
				l := newStageLayout(t)
				folder, remove := prepare(t, l)
				from, path, moved := filepath.Join(folder, tc.moves), filepath.Join(folder, tc.entry), filepath.Join(l.base, "moved")
				stageOnMove(t, filepath.Base(path), func() { stageMove(t, from, moved) })
				if err := remove(); err == nil || !strings.Contains(err.Error(), "the folder holding it was moved or replaced") {
					t.Fatalf("got %v, want a refusal", err)
				}
				kept := moved + strings.TrimPrefix(path, from)
				if tc.entry == "sub/x" {
					wantFile(t, kept, "bytes")
				} else if !stat(t, kept).IsDir() {
					t.Errorf("%s is not a folder", kept)
				}
			})
		}
	}
}

func TestStageClose_StopsWhenAFolderMovesDuringTheRemoval(t *testing.T) {
	for name, parts := range map[string]func(l stageLayout, staged string) (moves, holdsSub string){
		"temporary folder": func(l stageLayout, staged string) (string, string) {
			return l.tmp, filepath.Join(filepath.Base(staged), "sub")
		},
		"private folder": func(_ stageLayout, staged string) (string, string) { return staged, "sub" },
		"folder inside":  func(_ stageLayout, staged string) (string, string) { return filepath.Join(staged, "sub"), "" },
	} {
		t.Run(name, func(t *testing.T) {
			l := newStageLayout(t)
			writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
			writeFile(t, filepath.Join(l.src, "sub", "a"), "bytes")
			writeFile(t, filepath.Join(l.src, "sub", "b"), "bytes")
			s := l.mustStage(t)
			moves, sub := parts(l, s.Candidates[0].StagedPath)
			moved, kept := filepath.Join(l.base, "moved"), ""
			claimed := ""
			stub(t, &stageMoveAt, func(from int, old string, to int, name string) error {
				claimed = old
				return unix.Renameat(from, old, to, name)
			})
			stub(t, &unlinkAt, func(fd int, name string, flags int) error {
				err := unix.Unlinkat(fd, name, flags)
				if other, ok := map[string]string{"a": "b", "b": "a"}[claimed]; ok && kept == "" {
					kept = filepath.Join(moved, sub, other)
					stageMove(t, moves, moved)
				}
				return err
			})
			if err := s.Close(); err == nil || kept == "" {
				t.Fatalf("got %v with %q kept, want a refusal after the move", err, kept)
			}
			wantFile(t, kept, "bytes")
		})
	}
}

func TestStageTree_RefusesAFolderOthersCanOpen(t *testing.T) {
	for name, pattern := range map[string]string{"private folder": "*", "folder inside": "*/sub"} {
		t.Run(name, func(t *testing.T) {
			l := newStageLayout(t)
			writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
			writeFile(t, filepath.Join(l.src, "sub", "x"), "x")
			swapped := ""
			stub(t, &stageStatAt, func(fd int, name string, st *unix.Stat_t, flags int) error {
				made, err := filepath.Glob(filepath.Join(l.tmp, pattern))
				if err != nil {
					t.Fatal(err)
				}
				if swapped == "" && len(made) == 1 && filepath.Base(made[0]) == name {
					swapped = made[0]
					stageMove(t, swapped, filepath.Join(l.base, "moved"))
					writeFile(t, filepath.Join(swapped, "keep"), "keep")
					if err := os.Chmod(swapped, 0o777); err != nil {
						t.Fatal(err)
					}
				}
				return unix.Fstatat(fd, name, st, flags)
			})
			s, err := l.stage(t.Context())
			if s != nil || !errors.Is(err, errStageShared) || !strings.Contains(err.Error(), swapped) {
				t.Fatalf("got %+v and %v, want a refusal of %q", s, err, swapped)
			}
			if got := stageEntries(t, swapped); !slices.Equal(got, []string{"keep"}) {
				t.Errorf("the replacement holds %v", got)
			}
			wantFile(t, filepath.Join(swapped, "keep"), "keep")
		})
	}
}

func TestStageTree_ReportsAFolderItCouldNotOpen(t *testing.T) {
	isPrivate := func(name string) bool { return strings.HasPrefix(name, stageFolderPrefix) }
	for name, tc := range map[string]struct {
		want  error
		fault func(t *testing.T, l stageLayout)
	}{
		"stat fails": {unix.EIO, func(t *testing.T, _ stageLayout) {
			stub(t, &stageStatAt, func(fd int, name string, st *unix.Stat_t, flags int) error {
				if isPrivate(name) {
					return unix.EIO
				}
				return unix.Fstatat(fd, name, st, flags)
			})
		}},
		"open fails after a swap": {unix.EMFILE, func(t *testing.T, l stageLayout) {
			stub(t, &stageOpenAt, func(fd int, name string, flags int) (int, error) {
				if !isPrivate(name) {
					return openStageBeneath(fd, name, flags)
				}
				path := filepath.Join(l.tmp, name)
				stageMove(t, path, filepath.Join(l.base, "moved"))
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
				return -1, unix.EMFILE
			})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			l := newStageLayout(t)
			writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
			tc.fault(t, l)
			s, err := l.stage(t.Context())
			left := stageEntries(t, l.tmp)
			if s != nil || !errors.Is(err, tc.want) || len(left) != 1 || !strings.Contains(err.Error(), filepath.Join(l.tmp, left[0])+" was not removed") {
				t.Fatalf("got %+v and %v with %v left", s, err, left)
			}
		})
	}
}

func TestStageTree_TakesTheFolderLock(t *testing.T) {
	only := func(t *testing.T, l stageLayout) string { return filepath.Join(l.tmp, stageEntries(t, l.tmp)[0]) }
	fail := func(err error) func(*testing.T, stageLayout) error {
		return func(*testing.T, stageLayout) error { return err }
	}
	for _, tc := range []struct {
		name  string
		first func(t *testing.T, l stageLayout) error
		tries int
		left  int
	}{
		{"busy", func(t *testing.T, l stageLayout) error {
			f, err := os.Open(only(t, l))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.Close() })
			if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			return nil
		}, 2, 1},
		{"removed", func(t *testing.T, l stageLayout) error { return os.Remove(only(t, l)) }, 2, 0},
		{"replaced", func(t *testing.T, l stageLayout) error {
			path := only(t, l)
			stageMove(t, path, filepath.Join(l.base, "moved"))
			mkdir(t, path)
			return nil
		}, 2, 1},
		{"interrupted", fail(unix.EINTR), 2, 0},
		{"ENOSYS", fail(unix.ENOSYS), 1, 0},
		{"ENOTSUP", fail(unix.ENOTSUP), 1, 0},
		{"EOPNOTSUPP", fail(unix.EOPNOTSUPP), 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStageLayout(t)
			writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
			tries := 0
			stub(t, &stageFlock, func(fd, how int) error {
				if how != unix.LOCK_EX|unix.LOCK_NB {
					t.Errorf("lock flags %d", how)
				}
				if tries++; tries == 1 {
					if err := tc.first(t, l); err != nil {
						return err
					}
				}
				return unix.Flock(fd, how)
			})
			s := l.mustStage(t)
			if tries != tc.tries {
				t.Errorf("%d lock attempts, want %d", tries, tc.tries)
			}
			wantFile(t, filepath.Join(s.Candidates[0].StagedPath, "SKILL.md"), valid("src"))
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if left := stageEntries(t, l.tmp); len(left) != tc.left {
				t.Errorf("left in the temporary folder: %v, want %d", left, tc.left)
			}
		})
	}
}

func TestStageTree_FailsWithoutAUsableFolder(t *testing.T) {
	setUp := func(t *testing.T) stageLayout {
		l := newStageLayout(t)
		writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
		return l
	}
	t.Run("lock error", func(t *testing.T) {
		l := setUp(t)
		stub(t, &stageFlock, func(int, int) error { return unix.ENOLCK })
		s, err := l.stage(t.Context())
		l.wantStageFailure(t, s, err, unix.ENOLCK.Error())
	})
	t.Run("lock error and cleanup error", func(t *testing.T) {
		l := setUp(t)
		stub(t, &stageFlock, func(int, int) error { return unix.ENOLCK })
		stub(t, &unlinkAt, func(int, string, int) error { return errStageTest })
		if s, err := l.stage(t.Context()); s != nil || !errors.Is(err, unix.ENOLCK) || !errors.Is(err, errStageTest) {
			t.Fatalf("got %+v and %v", s, err)
		}
	})
	t.Run("always busy", func(t *testing.T) {
		l := setUp(t)
		tries := 0
		stub(t, &stageFlock, func(int, int) error { tries++; return unix.EWOULDBLOCK })
		if s, err := l.stage(t.Context()); s != nil || err == nil || tries != 10 {
			t.Fatalf("got %+v and %v after %d tries", s, err, tries)
		}
		if left := stageEntries(t, l.tmp); len(left) != 10 {
			t.Errorf("%d folders left, want the 10 busy ones", len(left))
		}
	})
	t.Run("unusable folder", func(t *testing.T) {
		stageNeedsUser(t)
		l := setUp(t)
		old := syscall.Umask(0o777)
		s, err := l.stage(t.Context())
		syscall.Umask(old)
		left := stageEntries(t, l.tmp)
		if s != nil || !errors.Is(err, fs.ErrPermission) || len(left) != 1 || !strings.Contains(err.Error(), filepath.Join(l.tmp, left[0])+" was not removed") {
			t.Fatalf("got %+v and %v with %v left", s, err, left)
		}
	})
	t.Run("no temporary folder", func(t *testing.T) {
		l := setUp(t)
		t.Setenv("TMPDIR", filepath.Join(l.base, "gone"))
		s, err := l.stage(t.Context())
		l.wantStageFailure(t, s, err, "no such file")
	})
}

const sweepID = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

func (l stageLayout) sweepParents() []string {
	return []string{l.tmp, filepath.Join(l.home, ".codemeld"), filepath.Join(l.project, ".codemeld")}
}

func TestSweepInstallFolders_RemovesOnlyLeftovers(t *testing.T) {
	l := newStageLayout(t)
	const prefix = "codemeld-skill-install-"
	var held []string
	for _, parent := range l.sweepParents() {
		writeFile(t, filepath.Join(parent, "skills", "lint", "SKILL.md"), valid("lint"))
		writeFile(t, filepath.Join(parent, prefix, "x"), "x")
		writeFile(t, filepath.Join(parent, prefix+sweepID[1:], "x"), "x")
		writeFile(t, filepath.Join(parent, prefix+strings.ToLower(sweepID), "x"), "x")
		writeFile(t, filepath.Join(parent, prefix+sweepID+"1", "x"), "x")
		writeFile(t, filepath.Join(parent, "x"+prefix+sweepID, "x"), "x")
		writeFile(t, filepath.Join(parent, prefix+sweepID+"FILE"), "x")
		symlink(t, l.outside, filepath.Join(parent, prefix+sweepID+"LINK"))
		locked := filepath.Join(parent, prefix+sweepID+"LOCKED")
		writeFile(t, filepath.Join(locked, "x"), "x")
		held = append(held, locked)
	}
	for _, path := range held {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatal(err)
		}
	}
	before := treeOf(t, l.base)
	for _, parent := range l.sweepParents() {
		if err := os.MkdirAll(filepath.Join(parent, prefix+sweepID, "a", "b"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(parent, prefix+sweepID, "a", "b", "x"), "x")
		symlink(t, l.outside, filepath.Join(parent, prefix+sweepID, "a", "link"))
		mkdir(t, filepath.Join(parent, prefix+"234567"+sweepID))
	}
	if err := SweepInstallFolders(l.home, l.project); err != nil {
		t.Fatal(err)
	}
	if after := treeOf(t, l.base); !maps.Equal(before, after) {
		t.Errorf("got %v\nwant %v", after, before)
	}
}

func TestSweepInstallFolders_LeavesWhatItCannotClaim(t *testing.T) {
	for _, tc := range []struct {
		name string
		hook func(t *testing.T, path string) error
	}{
		{"unsupported lock", func(*testing.T, string) error { return unix.ENOTSUP }},
		{"failed lock", func(*testing.T, string) error { return unix.ENOLCK }},
		{"swapped after opening", func(t *testing.T, path string) error {
			stageMove(t, path, path+"-old")
			writeFile(t, filepath.Join(path, "x"), "new")
			return nil
		}},
		{"gone after opening", func(t *testing.T, path string) error {
			stageMove(t, path, path+"-old")
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStageLayout(t)
			path := filepath.Join(l.tmp, stageFolderPrefix+sweepID)
			writeFile(t, filepath.Join(path, "x"), "old")
			var want map[string]string
			stub(t, &stageFlock, func(fd, how int) error {
				err := tc.hook(t, path)
				want = treeOf(t, l.base)
				if err != nil {
					return err
				}
				return unix.Flock(fd, how)
			})
			if err := SweepInstallFolders(l.home, l.project); err != nil {
				t.Fatal(err)
			}
			if got := treeOf(t, l.base); want == nil || !maps.Equal(got, want) {
				t.Errorf("got %v\nwant %v", got, want)
			}
		})
	}
	t.Run("another user's folder", func(t *testing.T) {
		l := newStageLayout(t)
		path := filepath.Join(l.tmp, stageFolderPrefix+sweepID)
		mkdir(t, path)
		stub(t, &stageUID, func() int { return os.Geteuid() + 1 })
		if err := SweepInstallFolders(l.home, l.project); err != nil {
			t.Fatal(err)
		}
		stat(t, path)
	})
}

func TestSweepInstallFolders_MissingAndLinkedParents(t *testing.T) {
	l := newStageLayout(t)
	leftover := filepath.Join(l.outside, stageFolderPrefix+sweepID, "x")
	writeFile(t, leftover, "x")
	symlink(t, l.outside, filepath.Join(l.home, ".codemeld"))
	t.Setenv("TMPDIR", filepath.Join(l.base, "gone"))
	t.Chdir(l.outside)
	mkdir(t, filepath.Join(l.outside, ".codemeld", stageFolderPrefix+sweepID))
	before := treeOf(t, l.base)
	for _, roots := range [][2]string{{l.home, l.project}, {"", filepath.Join(l.base, "gone")}} {
		if err := SweepInstallFolders(roots[0], roots[1]); err != nil {
			t.Errorf("%q: %v", roots, err)
		}
	}
	writeFile(t, filepath.Join(l.project, ".codemeld"), "a file")
	if err := SweepInstallFolders(l.home, l.project); err != nil {
		t.Error(err)
	}
	if err := os.Remove(filepath.Join(l.project, ".codemeld")); err != nil {
		t.Fatal(err)
	}
	if after := treeOf(t, l.base); !maps.Equal(before, after) {
		t.Errorf("got %v\nwant %v", after, before)
	}
}

func TestSweepInstallFolders_ReportsFailuresAndContinues(t *testing.T) {
	l := newStageLayout(t)
	var stuck []string
	for _, parent := range l.sweepParents()[:2] {
		path := filepath.Join(parent, stageFolderPrefix+"STUCK"+sweepID)
		writeFile(t, filepath.Join(path, "stuck"), "x")
		stuck = append(stuck, path)
	}
	for _, parent := range l.sweepParents() {
		writeFile(t, filepath.Join(parent, stageFolderPrefix+sweepID, "x"), "x")
		writeFile(t, filepath.Join(parent, stageFolderPrefix+"Z"+sweepID, "x"), "x")
	}
	claimed := ""
	stub(t, &stageMoveAt, func(from int, old string, to int, name string) error {
		claimed = old
		return unix.Renameat(from, old, to, name)
	})
	stub(t, &unlinkAt, func(fd int, name string, flags int) error {
		if claimed == "stuck" {
			return errStageTest
		}
		return unix.Unlinkat(fd, name, flags)
	})
	err := SweepInstallFolders(l.home, l.project)
	if !errors.Is(err, errStageTest) {
		t.Fatalf("got %v", err)
	}
	for i, path := range stuck {
		if n := strings.Count(err.Error(), "remove the temporary folder "+path+":"); n != 1 {
			t.Errorf("%s is reported %d times in %v", path, n, err)
		}
		if got := stageEntries(t, l.sweepParents()[i]); !slices.Equal(got, []string{filepath.Base(path)}) {
			t.Errorf("left: %v", got)
		}
		if stageLockedElsewhere(t, path) {
			t.Errorf("%s is still locked", path)
		}
	}
	if got := stageEntries(t, l.sweepParents()[2]); len(got) != 0 {
		t.Errorf("left: %v", got)
	}
}
