package skills

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type archiveItem struct {
	name, data string
	attrs      uint32
	stored     bool
}

func archiveZip(t *testing.T, items ...archiveItem) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, item := range items {
		header := &zip.FileHeader{Name: item.name, Method: zip.Deflate, ExternalAttrs: item.attrs}
		if item.stored {
			header.Method = zip.Store
		}
		body, err := w.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := body.Write([]byte(item.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func archiveHeaders(archive []byte, entry int) (file, listed []byte) {
	u16, u32 := binary.LittleEndian.Uint16, binary.LittleEndian.Uint32
	listed = archive[u32(archive[len(archive)-6:]):]
	for range entry {
		listed = listed[46+int(u16(listed[28:]))+int(u16(listed[30:]))+int(u16(listed[32:])):]
	}
	return archive[u32(listed[42:]):], listed
}

func archiveStage(t *testing.T, archive []byte, repo, folder string) (*Stage, error) {
	t.Helper()
	s, err := StageGitHubArchive(t.Context(), archive, repo, folder, testReserved, stageTestMax)
	if err == nil {
		t.Cleanup(func() { _ = s.Close() })
	}
	return s, err
}

func archiveMustStage(t *testing.T, archive []byte, repo, folder string) *Stage {
	t.Helper()
	s, err := archiveStage(t, archive, repo, folder)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func archiveContext(t *testing.T, check func() error) context.Context {
	return stageContext{t.Context(), check}
}

func archiveGood() []archiveItem {
	return []archiveItem{{name: "w/lint/SKILL.md", data: valid("lint")}, {name: "w/lint/notes", data: "notes"}}
}

func TestStageGitHubArchive_StagesTheExactFolder(t *testing.T) {
	const seven = "\x00\x00\x00\x00\x00\x00\x00"
	body := "disable-model-invocation: true\n---\nb\n"
	marker := func(name string) string { return "---\nname: " + name + "\ndescription: d\n" + body }
	digest := func(marker string) [32]byte {
		return sha256.Sum256([]byte("f" + seven + "\x08SKILL.md" + seven + string(rune(len(marker))) + marker +
			"d" + seven + "\x01a" +
			"x" + seven + "\x05a/run" + seven + "\x15#!/bin/sh\ntouch pwned" +
			"f" + seven + "\x03a/x" + seven + "\x03\x00\xff\n" +
			"d" + seven + "\x05empty"))
	}
	folders := []archiveItem{{name: "acme-w-1a2b/"}, {name: "acme-w-1a2b/tools/"}, {name: "acme-w-1a2b/tools/lint/", attrs: 0x10}, {name: "acme-w-1a2b/tools/lint/a/", attrs: unix.S_IFDIR << 16}}
	for _, tc := range []struct {
		name, repo, folder, at string
		folders                []archiveItem
	}{
		{"root with listed folders", "lint", "", "", folders[:1]},
		{"root with implied folders", "lint", "", "", nil},
		{"folder with listed folders", "acme", "tools/lint", "tools/lint/", folders},
		{"folder with implied folders", "acme", "tools/lint", "tools/lint/", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStageLayout(t)
			writeFile(t, filepath.Join(l.home, ".codemeld", "skills", "lint", "SKILL.md"), "live")
			writeFile(t, filepath.Join(l.project, ".codemeld", "skills", "lint", "SKILL.md"), "live")
			t.Chdir(l.project)
			before := treeOf(t, l.base)
			in := "acme-w-1a2b/" + tc.at
			items := append(slices.Clone(tc.folders),
				archiveItem{name: in + "empty/"},
				archiveItem{name: in + "a/x", data: "\x00\xff\n", stored: true},
				archiveItem{name: in + "a/run", data: "#!/bin/sh\ntouch pwned", attrs: (unix.S_IFREG | 0o755) << 16},
				archiveItem{name: in + "SKILL.md", data: marker("lint")},
			)
			if tc.folder != "" {
				items = append(items,
					archiveItem{name: "acme-w-1a2b/tools/lint-more/SKILL.md", data: valid("lint-more")},
					archiveItem{name: "acme-w-1a2b/tools/SKILL.md", data: valid("tools")},
				)
			}
			archive := archiveZip(t, items...)
			s := archiveMustStage(t, archive, tc.repo, tc.folder)
			clear(archive)
			left := stageEntries(t, l.tmp)
			if len(left) != 1 {
				t.Fatalf("the temporary folder holds %v, want only the stage", left)
			}
			at := filepath.Join(l.tmp, left[0])
			want := []Candidate{{
				RelativePath: ".", Name: "lint", Description: "d", StagedPath: at,
				Files: []string{"SKILL.md", "a/run", "a/x"}, Executable: []string{"a/run"}, Digest: digest(marker("lint")),
			}}
			if !reflect.DeepEqual(s.Candidates, want) {
				t.Errorf("got %+v\nwant %+v", s.Candidates, want)
			}
			staged := map[string]string{
				at: "drwx------", at + "/SKILL.md": "-rw------- " + marker("lint"), at + "/a": "drwx------",
				at + "/a/run": "-rwx------ #!/bin/sh\ntouch pwned", at + "/a/x": "-rw------- \x00\xff\n", at + "/empty": "drwx------",
			}
			if got := treeOf(t, at); !maps.Equal(got, staged) {
				t.Errorf("staged %v\nwant %v", got, staged)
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

func TestStageGitHubArchive_KeepsOnlyTheOwnerExecuteBit(t *testing.T) {
	newStageLayout(t)
	regular := func(name string, mode uint32) archiveItem {
		return archiveItem{name: "w/lint/" + name, data: "x", attrs: (unix.S_IFREG | mode) << 16}
	}
	c := archiveMustStage(t, archiveZip(t, append(archiveGood(),
		regular("all", 0o755), regular("others", 0o611), regular("plain", 0o644), regular("setuid", 0o4755),
		archiveItem{name: "w/lint/untyped", data: "x", attrs: 0o755 << 16})...), "acme", "lint").Candidates[0]
	if want := []string{"all", "setuid"}; !slices.Equal(c.Executable, want) {
		t.Errorf("executable %q, want %q", c.Executable, want)
	}
	for file, want := range map[string]fs.FileMode{"all": 0o700, "others": 0o600, "plain": 0o600, "setuid": 0o700, "untyped": 0o600} {
		if got := stat(t, filepath.Join(c.StagedPath, file)).Mode(); got != want {
			t.Errorf("%s has mode %v, want %v", file, got, want)
		}
	}
}

func TestStageGitHubArchive_NeedsTheExactFolder(t *testing.T) {
	l := newStageLayout(t)
	archive := archiveZip(t, append(archiveGood(), archiveItem{name: "w/SKILL.md", data: valid("w")}, archiveItem{name: "w/tools/lint-more/SKILL.md", data: valid("lint-more")})...)
	for _, folder := range []string{"gone", "lin", "Lint", "tools/lint", "lint-more", "w", "w/lint", "lint/gone", "lint/notes/x"} {
		s, err := archiveStage(t, archive, "acme", folder)
		l.wantStageFailure(t, s, err, `the repository has no folder "`+folder+`"`)
	}
	for _, folder := range []string{"lint/notes", "lint/SKILL.md"} {
		s, err := archiveStage(t, archive, "acme", folder)
		l.wantStageFailure(t, s, err, `"`+folder+`" is a file`)
	}
}

func TestStageGitHubArchive_RejectsUnsafeArguments(t *testing.T) {
	l := newStageLayout(t)
	archive := archiveZip(t, archiveGood()...)
	unsafe := []string{".", "..", "/", "/lint", "lint/", "a//b", "a/./b", "a/../lint", "../lint", `a\b`, "a\x00b", "C:", "c:lint", "a/z:/b"}
	for _, bad := range append(unsafe, "", "a/b") {
		s, err := archiveStage(t, archive, bad, "lint")
		l.wantStageFailure(t, s, err, "is not a safe repository name")
	}
	for _, bad := range unsafe {
		s, err := archiveStage(t, archive, "acme", bad)
		l.wantStageFailure(t, s, err, "is not a safe path")
	}
	archiveMustStage(t, archive, "acme", "lint")
}

func TestStageGitHubArchive_KeepsNamesLiteral(t *testing.T) {
	newStageLayout(t)
	archive := archiveZip(t,
		archiveItem{name: "w/a%2Fb/lint/SKILL.md", data: valid("lint")},
		archiveItem{name: "w/a%2Fb/lint/%2e%2e", data: "dots"},
		archiveItem{name: "w/a%2Fb/lint/é \x1b[red]", data: "odd"},
		archiveItem{name: "w/a%2Fb/lint/1:x", data: "colon"},
	)
	c := archiveMustStage(t, archive, "acme", "a%2Fb").Candidates[0]
	if want := []string{"%2e%2e", "1:x", "SKILL.md", "é \x1b[red]"}; !reflect.DeepEqual(c.Files, want) || c.RelativePath != "lint" {
		t.Errorf("got %q in %q, want %q", c.Files, c.RelativePath, want)
	}
	wantFile(t, filepath.Join(c.StagedPath, "é \x1b[red]"), "odd")
	if s, err := archiveStage(t, archive, "acme", "a/b"); s != nil || err == nil {
		t.Errorf("a decoded folder matched: %+v, %v", s, err)
	}
}

func TestStageGitHubArchive_RejectsUnsafeEntriesAnywhere(t *testing.T) {
	l := newStageLayout(t)
	file := func(name string) archiveItem { return archiveItem{name: name, data: "x"} }
	typed := func(name string, kind uint32) archiveItem {
		return archiveItem{name: name, data: "x", attrs: kind << 16}
	}
	for _, tc := range []struct {
		name, want string
		items      []archiveItem
	}{
		{"no entries", "the archive is empty", nil},
		{"loose file", "outside its one top folder", append(archiveGood(), file("loose"))},
		{"file as the wrapper", "outside its one top folder", []archiveItem{file("w")}},
		{"second wrapper", "outside its one top folder", append(archiveGood(), file("v/x"))},
		{"second empty wrapper", "outside its one top folder", append(archiveGood(), archiveItem{name: "v/"})},
		{"wrapper prefix", "outside its one top folder", append(archiveGood(), file("w2/x"))},
		{"absolute", `unsafe name: "/w/x"`, append(archiveGood(), file("/w/x"))},
		{"only a slash", "unsafe name", append(archiveGood(), archiveItem{name: "/"})},
		{"no name", "unsafe name", append(archiveGood(), file(""))},
		{"drive", "unsafe name", append(archiveGood(), file("C:/x"))},
		{"drive below the wrapper", "unsafe name", append(archiveGood(), file("w/c:x"))},
		{"backslash", "unsafe name", append(archiveGood(), file(`w/a\b`))},
		{"NUL", "unsafe name", append(archiveGood(), file("w/a\x00b"))},
		{"repeated separator", "unsafe name", append(archiveGood(), file("w//x"))},
		{"repeated final slash", "unsafe name", append(archiveGood(), archiveItem{name: "w/a//"})},
		{"dot", "unsafe name", append(archiveGood(), file("w/./lint/notes"))},
		{"dot folder", "unsafe name", append(archiveGood(), archiveItem{name: "w/lint/./"})},
		{"traversal", "unsafe name", append(archiveGood(), file("w/a/../../../x"))},
		{"traversal in the wrapper", "unsafe name", []archiveItem{file("../x")}},
		{"file twice", `holds "w/a" twice`, append(archiveGood(), file("w/a"), file("w/a"))},
		{"folder twice", `holds "w/a" twice`, append(archiveGood(), archiveItem{name: "w/a/"}, archiveItem{name: "w/a/"})},
		{"file then folder", `"w/a" twice`, append(archiveGood(), file("w/a"), archiveItem{name: "w/a/"})},
		{"file then implied folder", `"w/a" as both`, append(archiveGood(), file("w/a"), file("w/a/b/c"))},
		{"implied folder then file", `"w/a" as both`, append(archiveGood(), file("w/a/b/c"), file("w/a"))},
		{"symlink", `"w/a" in the archive is a link`, append(archiveGood(), typed("w/a", unix.S_IFLNK|0o777))},
		{"symlink with a slash", `"w/a/" in the archive is a link`, append(archiveGood(), archiveItem{name: "w/a/", attrs: unix.S_IFLNK << 16})},
		{"device", "is a link or is not", append(archiveGood(), typed("w/a", unix.S_IFCHR))},
		{"FIFO", "is a link or is not", append(archiveGood(), typed("w/a", unix.S_IFIFO))},
		{"socket", "is a link or is not", append(archiveGood(), typed("w/a", unix.S_IFSOCK))},
		{"folder without a slash", "is a link or is not", append(archiveGood(), typed("w/a", unix.S_IFDIR))},
		{"DOS folder without a slash", "is a link or is not", append(archiveGood(), archiveItem{name: "w/a", attrs: 0x10})},
		{"file with a slash", "is a link or is not", append(archiveGood(), archiveItem{name: "w/a/", attrs: unix.S_IFREG << 16})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := archiveStage(t, archiveZip(t, tc.items...), "acme", "lint")
			l.wantStageFailure(t, s, err, tc.want)
		})
	}
	archiveMustStage(t, archiveZip(t, append(archiveGood(), file("w/a/b"), archiveItem{name: "w/a/"}, archiveItem{name: "w/"})...), "acme", "lint")
}

func TestStageGitHubArchive_RejectsUnsupportedAndInconsistentEntries(t *testing.T) {
	l := newStageLayout(t)
	set := func(at int, value ...byte) func([]byte) {
		return func(b []byte) { copy(b[at:], value) }
	}
	both := func(at int, value ...byte) func(file, listed []byte) {
		return func(file, listed []byte) { set(at, value...)(file); set(at+2, value...)(listed) }
	}
	listed := func(at int, value ...byte) func(file, listed []byte) {
		return func(_, listed []byte) { set(at, value...)(listed) }
	}
	file := func(at int, value ...byte) func(file, listed []byte) {
		return func(file, _ []byte) { set(at, value...)(file) }
	}
	last := func(at int, value ...byte) func(file, listed []byte) {
		return func(file, _ []byte) { set(bytes.Index(file, []byte("PK\x07\x08"))+at, value...)(file) }
	}
	for _, tc := range []struct {
		name, want string
		change     func(file, listed []byte)
	}{
		{"encrypted", "is encrypted", both(6, 0x9)},
		{"strongly encrypted", "is encrypted", both(6, 0x48)},
		{"patch data", "is encrypted", both(6, 0x28)},
		{"unsupported compression", "compression method", both(8, 12)},
		{"checksum of zero", "checksum error", func(file, listed []byte) {
			set(16, 0, 0, 0, 0)(listed)
			last(4, 0, 0, 0, 0)(file, listed)
		}},
		{"flags differ", "does not match its file list", file(6, 0x0)},
		{"method differs", "does not match its file list", file(8, 0)},
		{"name differs", "does not match its file list", file(30, 'v')},
		{"name length differs", "does not match its file list", file(26, 2, 0, 5, 0)},
		{"file header checksum", "does not match its file list", file(14, 1)},
		{"file header size", "does not match its file list", file(22, 1)},
		{"no trailer", "does not match its file list", last(0, 'X')},
		{"trailer checksum", "does not match its file list", last(4, 1, 2, 3, 4)},
		{"trailer size", "does not match its file list", last(12, 9)},
		{"another part", "are not stored one after another", listed(34, 1)},
		{"wrong place", "are not stored one after another", listed(42, 1)},
		{"no file header", "is not where its file list says", file(0, 'X')},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := archiveZip(t, append(archiveGood(), archiveItem{name: "w/zlast", data: "content"})...)
			tc.change(archiveHeaders(archive, 2))
			s, err := archiveStage(t, archive, "acme", "lint")
			l.wantStageFailure(t, s, err, tc.want)
		})
	}
	t.Run("folder with content", func(t *testing.T) {
		var out bytes.Buffer
		w := zip.NewWriter(&out)
		if _, err := w.CreateRaw(&zip.FileHeader{Name: "w/a/", CRC32: 7}); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		s, err := archiveStage(t, out.Bytes(), "acme", "")
		l.wantStageFailure(t, s, err, "is a folder with content")
	})
}

func TestStageGitHubArchive_ReviewsLikeALocalFolder(t *testing.T) {
	l := newStageLayout(t)
	front := func(lines string) string { return "---\n" + lines + "\n---\nb\n" }
	files := map[string]string{
		"a/z/SKILL.md": valid("z"), "a-b/SKILL.md": front("name: a-b\ndescription: ' Two words '\ndisable-model-invocation: true"),
		"unnamed/SKILL.md": front("description: d"),
		"bad/SKILL.md":     "x", "bad/sub/SKILL.md": valid("sub"),
		"flag/SKILL.md": front("name: flag\ndescription: d\ndisable-model-invocation: maybe"),
		"help/SKILL.md": valid("help"), "Upper/SKILL.md": valid("Upper"), "other/SKILL.md": valid("another"),
		"plain/SKILL.md": front("name: plain"), "marker/SKILL.md/x": "x",
		"one/dup/SKILL.md": valid("dup"), "two/dup/SKILL.md": "x", "docs/README.md": "x",
	}
	items := []archiveItem{}
	for name, data := range files {
		items = append(items, archiveItem{name: "w/" + name, data: data})
		writeFile(t, filepath.Join(l.src, name), data)
	}
	s := archiveMustStage(t, archiveZip(t, items...), "src", "")
	type row struct{ path, name, description, reason string }
	want := []row{
		{"Upper", "Upper", "", "bad_name"}, {"a-b", "a-b", "Two words", ""}, {"a/z", "z", "d", ""}, {"bad", "bad", "", "bad_front_matter"},
		{"flag", "flag", "", "bad_front_matter"}, {"help", "help", "d", "builtin_clash"}, {"marker", "marker", "", "unreadable"},
		{"one/dup", "dup", "d", "duplicate name"}, {"other", "other", "", "name_mismatch"}, {"plain", "plain", "", "missing_description"},
		{"two/dup", "dup", "", "duplicate name"}, {"unnamed", "unnamed", "d", ""},
	}
	var got []row
	for i, c := range s.Candidates {
		got = append(got, row{c.RelativePath, c.Name, c.Description, c.Reason})
		if usable := c.StagedPath != "" && c.Digest != [32]byte{}; usable != (c.Reason == "") {
			t.Errorf("candidate %d: %+v", i, c)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	local := l.mustStage(t)
	for i := range local.Candidates {
		local.Candidates[i].StagedPath, s.Candidates[i].StagedPath = "", ""
	}
	if !reflect.DeepEqual(s.Candidates, local.Candidates) {
		t.Errorf("got  %+v\nwant %+v", s.Candidates, local.Candidates)
	}
	if s := archiveMustStage(t, archiveZip(t, items...), "src", "docs"); len(s.Candidates) != 0 {
		t.Errorf("a folder without skills gave %+v", s.Candidates)
	}
}

func TestStageGitHubArchive_CancellationLeavesNothing(t *testing.T) {
	l := newStageLayout(t)
	before := treeOf(t, l.base)
	archive := archiveZip(t, append(archiveGood(), archiveItem{name: "w/zlast", data: "x"})...)
	for checks := 0; ; checks++ {
		left := checks
		s, err := StageGitHubArchive(archiveContext(t, func() error {
			if left--; left < 0 {
				return context.Canceled
			}
			return nil
		}), archive, "acme", "lint", testReserved, stageTestMax)
		if err == nil {
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if checks < 10 {
				t.Fatalf("staging finished after %d cancellation checks", checks)
			}
			return
		}
		if s != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("after %d checks: got %+v and %v", checks, s, err)
		}
		if after := treeOf(t, l.base); !maps.Equal(before, after) {
			t.Fatalf("after %d checks: files changed: %v", checks, after)
		}
	}
}

func TestStageGitHubArchive_StopsReadingWhenCancelled(t *testing.T) {
	l := newStageLayout(t)
	archive := archiveZip(t, archiveItem{name: "w/first", data: "x"}, archiveItem{name: "w/big", data: strings.Repeat("x", 1<<20)})
	for _, tc := range []struct {
		checks int
		want   string
	}{{0, "context canceled"}, {5, `read "w/big" in the archive: context canceled`}} {
		left := tc.checks
		s, err := StageGitHubArchive(archiveContext(t, func() error {
			if left--; left < 0 {
				return context.Canceled
			}
			return nil
		}), archive, "acme", "", testReserved, stageTestMax)
		l.wantStageFailure(t, s, err, tc.want)
		if left != -1 {
			t.Errorf("checked %d times after the cancellation", -left-1)
		}
	}
}

func TestStageGitHubArchive_CancelledDuringCleanup(t *testing.T) {
	l := newStageLayout(t)
	ctx, cancel := context.WithCancel(t.Context())
	stageOnMove(t, "notes", cancel)
	s, err := StageGitHubArchive(ctx, archiveZip(t, archiveGood()...), "acme", "lint", testReserved, stageTestMax)
	l.wantStageFailure(t, s, err, context.Canceled.Error())
}

func TestStageGitHubArchive_WritesNothingUntilTheWholeArchiveIsValid(t *testing.T) {
	l := newStageLayout(t)
	made := 0
	stub(t, &stageFlock, func(fd, how int) error { made++; return unix.Flock(fd, how) })
	archive := archiveZip(t, append(archiveGood(), archiveItem{name: "w/zlast", data: "content", stored: true})...)
	file, _ := archiveHeaders(archive, 2)
	copy(file[30+len("w/zlast"):], "C")
	s, err := archiveStage(t, archive, "acme", "lint")
	l.wantStageFailure(t, s, err, `read "w/zlast" in the archive: zip: checksum error`)
	s, err = archiveStage(t, archiveZip(t, archiveGood()...), "acme", "gone")
	l.wantStageFailure(t, s, err, "has no folder")
	if made != 0 {
		t.Errorf("made %d temporary folders", made)
	}
}

func archiveBeforeStaging(t *testing.T, l stageLayout, hook func(extracted string)) {
	t.Helper()
	listed := map[string]int{}
	stub(t, &stageReadNames, func(dir *os.File, n int) ([]string, error) {
		if filepath.Dir(dir.Name()) == l.tmp {
			if listed[dir.Name()]++; listed[dir.Name()] == 3 {
				hook(dir.Name())
			}
		}
		return dir.Readdirnames(n)
	})
	t.Cleanup(func() {
		for _, times := range listed {
			if times >= 3 {
				return
			}
		}
		t.Error("the extracted folder was never listed for staging")
	})
}

func TestStageGitHubArchive_RefusesFilesChangedAfterExtraction(t *testing.T) {
	l := newStageLayout(t)
	archiveBeforeStaging(t, l, func(extracted string) {
		path := filepath.Join(extracted, "notes")
		info := stat(t, path)
		writeFile(t, path, "NOTES")
		if err := os.Chtimes(path, time.Time{}, info.ModTime()); err != nil {
			t.Fatal(err)
		}
	})
	s, err := archiveStage(t, archiveZip(t, archiveGood()...), "acme", "lint")
	l.wantStageFailure(t, s, err, errStageChanged.Error())
}

func TestStageGitHubArchive_RefusesASwappedExtractionFolder(t *testing.T) {
	archive := archiveZip(t, archiveGood()...)
	for _, linked := range []bool{false, true} {
		for at := 1; ; at++ {
			l := newStageLayout(t)
			writeFile(t, filepath.Join(l.outside, "SKILL.md"), valid("lint"))
			writeFile(t, filepath.Join(l.outside, "notes"), "notes")
			outside := treeOf(t, l.outside)
			extracted, checks, swapped := "", 0, false
			s, err := StageGitHubArchive(archiveContext(t, func() error {
				if made := stageEntries(t, l.tmp); extracted == "" && len(made) == 1 {
					extracted = filepath.Join(l.tmp, made[0])
				}
				if _, err := os.Lstat(extracted); err != nil {
					return nil
				}
				if checks++; checks == at {
					swapped = true
					stageMove(t, extracted, filepath.Join(l.base, "moved"))
					if linked {
						symlink(t, l.outside, extracted)
					} else if err := os.CopyFS(extracted, os.DirFS(l.outside)); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			}), archive, "acme", "lint", testReserved, stageTestMax)
			if !swapped {
				if at < 10 || err != nil {
					t.Fatalf("staging finished after %d checks with %v", at-1, err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				break
			}
			if s != nil || err == nil || !strings.Contains(err.Error(), "remove the temporary folder "+extracted) {
				t.Errorf("linked %v at check %d: got %+v and %v, want a refusal", linked, at, s, err)
			}
			if left := stageEntries(t, l.tmp); len(left) != 1 {
				t.Errorf("linked %v at check %d: left %v, want only the replacement", linked, at, left)
			}
			if after := treeOf(t, l.outside); !maps.Equal(outside, after) {
				t.Errorf("linked %v at check %d: the other folder changed: %v", linked, at, after)
			}
		}
	}
}

func TestStageGitHubArchive_ReportsCleanupFailuresAfterTheReason(t *testing.T) {
	l := newStageLayout(t)
	planted := ""
	plant := func() {
		if done, _ := filepath.Glob(filepath.Join(l.tmp, "*", "notes")); len(done) == 1 && planted == "" {
			planted = filepath.Join(filepath.Dir(done[0]), "planted")
			writeFile(t, planted, "mine")
		}
	}
	s, err := StageGitHubArchive(archiveContext(t, func() error {
		if plant(); planted != "" {
			return errStageTest
		}
		return nil
	}), archiveZip(t, archiveGood()...), "acme", "lint", testReserved, stageTestMax)
	joined, ok := err.(interface{ Unwrap() []error })
	if s != nil || !ok || len(joined.Unwrap()) != 2 {
		t.Fatalf("got %+v and %v, want the reason and one cleanup failure", s, err)
	}
	if each := joined.Unwrap(); !errors.Is(each[0], errStageTest) || !errors.Is(each[1], errStageForeign) || !strings.Contains(each[1].Error(), planted) {
		t.Errorf("got %q, want the reason first", each)
	}
	wantFile(t, planted, "mine")
}

func TestStageGitHubArchive_KeepsNoStageWhenExtractionIsNotRemoved(t *testing.T) {
	l := newStageLayout(t)
	extracted := ""
	stub(t, &stageMoveAt, func(from int, old string, to int, claimed string) error {
		if extracted == "" && old == "notes" {
			extracted = stageEntries(t, l.tmp)[0]
			return errStageTest
		}
		return unix.Renameat(from, old, to, claimed)
	})
	s, err := archiveStage(t, archiveZip(t, archiveGood()...), "acme", "lint")
	if s != nil || !errors.Is(err, errStageTest) || !strings.Contains(err.Error(), "remove the temporary folder ") {
		t.Fatalf("got %+v and %v", s, err)
	}
	if left := stageEntries(t, l.tmp); len(left) != 1 {
		t.Errorf("left %v, want only the folder that could not be removed", left)
	}
}

func TestStageGitHubArchive_SurvivesASweepWhileExtracting(t *testing.T) {
	l := newStageLayout(t)
	leftover := filepath.Join(l.tmp, stageFolderPrefix+sweepID)
	mkdir(t, leftover)
	swept := 0
	s, err := StageGitHubArchive(archiveContext(t, func() error {
		if extracted, _ := filepath.Glob(filepath.Join(l.tmp, "*", "SKILL.md")); len(extracted) == 1 && swept == 0 {
			swept++
			if err := SweepInstallFolders(l.home, l.project); err != nil {
				t.Error(err)
			}
			wantFile(t, extracted[0], valid("lint"))
		}
		return nil
	}), archiveZip(t, archiveGood()...), "acme", "lint", testReserved, stageTestMax)
	if err != nil || swept == 0 {
		t.Fatalf("got %v after %d sweeps", err, swept)
	}
	defer s.Close()
	if _, err := os.Lstat(leftover); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the sweep did not run: %v", err)
	}
	wantFile(t, filepath.Join(s.Candidates[0].StagedPath, "notes"), "notes")
}

func TestStageGitHubArchive_ErrorsAreInert(t *testing.T) {
	l := newStageLayout(t)
	hostile := "\x1b]0;x\x07[red]\u009b2J\n"
	long := hostile + strings.Repeat("x", 300)
	for name, tc := range map[string]struct {
		repo, folder string
		item         archiveItem
		want         error
	}{
		"repo":         {repo: hostile + "/", folder: "lint", item: archiveItem{name: "w/a"}},
		"folder":       {repo: "acme", folder: hostile, item: archiveItem{name: "w/a"}},
		"entry":        {repo: "acme", folder: "lint", item: archiveItem{name: hostile}},
		"system error": {repo: "acme", folder: "lint", item: archiveItem{name: "w/lint/" + long}, want: unix.ENAMETOOLONG},
	} {
		s, err := archiveStage(t, archiveZip(t, append(archiveGood(), tc.item)...), tc.repo, tc.folder)
		l.wantStageFailure(t, s, err, `\x5bred]`)
		if strings.ContainsAny(err.Error(), "\x1b\x07\u009b\n[") {
			t.Errorf("%s: the error can still act on a terminal: %q", name, err)
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
}

func TestStageGitHubArchive_ReadsWhatGitWrites(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	l := newStageLayout(t)
	big := strings.Repeat("0123456789abcdef", 4096)
	writeFile(t, filepath.Join(l.src, "lint", "SKILL.md"), valid("lint"))
	writeFile(t, filepath.Join(l.src, "lint", "é"), "accent")
	writeFile(t, filepath.Join(l.src, "lint", "none"), "")
	writeFile(t, filepath.Join(l.src, "lint", "big"), big)
	writeFile(t, filepath.Join(l.src, "lint", "run.sh"), "#!/bin/sh\n")
	if err := os.Chmod(filepath.Join(l.src, "lint", "run.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) []byte {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", l.src, "-c", "user.name=t", "-c", "user.email=t@example.invalid"}, args...)...)
		cmd.Env = append(os.Environ(), "HOME="+l.home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return out
	}
	git("init", "-q")
	git("add", ".")
	git("commit", "-q", "-m", "x")
	for name, threshold := range map[string]string{"in memory": "512m", "streamed": "1k"} {
		s := archiveMustStage(t, git("-c", "core.bigFileThreshold="+threshold, "archive", "--format=zip", "--prefix=acme-1a2b/", "HEAD"), "acme", "lint")
		if want := []string{"SKILL.md", "big", "none", "run.sh", "é"}; !reflect.DeepEqual(s.Candidates[0].Files, want) {
			t.Errorf("%s: got %q, want %q", name, s.Candidates[0].Files, want)
		}
		if want := []string{"run.sh"}; !slices.Equal(s.Candidates[0].Executable, want) {
			t.Errorf("%s: executable %q, want %q", name, s.Candidates[0].Executable, want)
		}
		for file, want := range map[string]fs.FileMode{"run.sh": 0o700, "none": 0o600} {
			if got := stat(t, filepath.Join(s.Candidates[0].StagedPath, file)).Mode(); got != want {
				t.Errorf("%s: %s has mode %v, want %v", name, file, got, want)
			}
		}
		wantFile(t, filepath.Join(s.Candidates[0].StagedPath, "big"), big)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
