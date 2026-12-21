package trust

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/goccy/go-yaml"
	"golang.org/x/sys/unix"
)

func ignoreFile(home string) string {
	return filepath.Join(home, ".codemeld", "global", "ignored-projects.yaml")
}

func seedIgnoreFile(t *testing.T, home, data string, perm os.FileMode) {
	t.Helper()
	path := ignoreFile(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir ignore dir: %v", err)
	}
	if err := os.WriteFile(path, []byte(data), perm); err != nil {
		t.Fatalf("write ignore file: %v", err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatalf("chmod ignore file: %v", err)
	}
}

func mustSetIgnored(t *testing.T, home, root string, ignored bool) {
	t.Helper()
	if err := SetIgnored(home, root, ignored); err != nil {
		t.Fatalf("SetIgnored(%s, %v): %v", root, ignored, err)
	}
}

func TestSetIgnored_AddThenRemoveReadsBackFromDisk(t *testing.T) {
	home, real := t.TempDir(), canonical(t, t.TempDir())
	alias := filepath.Join(t.TempDir(), "link")
	symlink(t, real, alias)

	mustSetIgnored(t, home, alias, true)

	info, err := os.Lstat(ignoreFile(home))
	if err != nil {
		t.Fatalf("stat ignore file: %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("ignore file = %v, want a regular file at 0600", info.Mode())
	}
	var stored struct {
		Version  int      `yaml:"version"`
		Projects []string `yaml:"projects"`
	}
	if err := yaml.Unmarshal([]byte(mustRead(t, ignoreFile(home))), &stored); err != nil {
		t.Fatalf("decode ignore file: %v", err)
	}
	if stored.Version != 1 || !slices.Equal(stored.Projects, []string{real}) {
		t.Fatalf("ignore file = %+v, want version 1 with only %s", stored, real)
	}
	if got, ok := IgnoredProjects(home); !ok || !slices.Equal(got, []string{real}) {
		t.Fatalf("IgnoredProjects = %v, %v, want [%s], true", got, ok, real)
	}

	mustSetIgnored(t, home, alias, false)

	if err := yaml.Unmarshal([]byte(mustRead(t, ignoreFile(home))), &stored); err != nil {
		t.Fatalf("decode ignore file: %v", err)
	}
	if stored.Version != 1 || len(stored.Projects) != 0 {
		t.Fatalf("ignore file = %+v, want version 1 with no projects", stored)
	}
}

func TestSetIgnored_RemovingAnUnlistedRootWritesNothing(t *testing.T) {
	home, listed, unlisted := t.TempDir(), t.TempDir(), t.TempDir()

	mustSetIgnored(t, home, unlisted, false)
	if _, err := os.Lstat(ignoreFile(home)); !os.IsNotExist(err) {
		t.Fatalf("stat ignore file = %v, want nothing written", err)
	}

	mustSetIgnored(t, home, listed, true)
	before := snapshot(t, ignoreFile(home))
	mustSetIgnored(t, home, unlisted, false)
	if after := snapshot(t, ignoreFile(home)); after != before {
		t.Fatalf("ignore file changed:\n got=%#v\nwant=%#v", after, before)
	}
}

func TestIgnoreFile_UnreadableListsNothingAndIsNeverOverwritten(t *testing.T) {
	cases := []struct {
		name string
		data func(root string) string
		perm os.FileMode
	}{
		{"malformed", func(root string) string { return "version: 1\nprojects: [" + root + "\n" }, 0o600},
		{"wrong mode", func(root string) string { return storeText(1, root) }, 0o644},
		{"unknown version", func(root string) string { return storeText(2, root) }, 0o600},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, root := t.TempDir(), canonical(t, t.TempDir())
			seedIgnoreFile(t, home, tc.data(root), tc.perm)
			before := snapshot(t, ignoreFile(home))

			if got, ok := IgnoredProjects(home); ok {
				t.Fatalf("IgnoredProjects = %v, true, want unreadable", got)
			}
			for _, ignored := range []bool{true, false} {
				if err := SetIgnored(home, root, ignored); err == nil {
					t.Fatalf("SetIgnored(%v) succeeded against an unreadable file", ignored)
				}
			}
			if after := snapshot(t, ignoreFile(home)); after != before {
				t.Fatalf("ignore file changed:\n got=%#v\nwant=%#v", after, before)
			}
		})
	}
}

func TestSetIgnored_LeavesTheApprovalStoreAlone(t *testing.T) {
	approved := func(home string) string {
		return filepath.Join(home, ".codemeld", "global", "approved-projects.yaml")
	}

	home := t.TempDir()
	mustSetIgnored(t, home, t.TempDir(), true)
	if _, err := os.Lstat(approved(home)); !os.IsNotExist(err) {
		t.Fatalf("stat approval store = %v, want it absent", err)
	}

	home = t.TempDir()
	mustRecord(t, home, t.TempDir())
	before := snapshot(t, approved(home))
	mustSetIgnored(t, home, t.TempDir(), true)
	if after := snapshot(t, approved(home)); after != before {
		t.Fatalf("approval store changed:\n got=%#v\nwant=%#v", after, before)
	}
}

func TestSetIgnored_RemovalUnderRestrictiveUmaskKeepsTheStoreReadable(t *testing.T) {
	home, kept, removed := t.TempDir(), canonical(t, t.TempDir()), canonical(t, t.TempDir())
	mustSetIgnored(t, home, kept, true)
	mustSetIgnored(t, home, removed, true)

	prev := unix.Umask(0o400)
	err := SetIgnored(home, removed, false)
	unix.Umask(prev)
	if err != nil {
		t.Fatalf("SetIgnored(%s, false) under umask 0400: %v", removed, err)
	}

	info, err := os.Lstat(ignoreFile(home))
	if err != nil {
		t.Fatalf("stat ignore file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("ignore file mode = %v, want 0600", info.Mode().Perm())
	}
	if got, ok := IgnoredProjects(home); !ok || !slices.Equal(got, []string{kept}) {
		t.Fatalf("IgnoredProjects = %v, %v, want [%s], true", got, ok, kept)
	}
}
