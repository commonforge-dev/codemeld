package mcpapproval

import (
	"os"
	"path/filepath"
	"testing"
)

func writeProg(t *testing.T, dir string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "prog")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatal(err)
	}
}

func TestResolveCommand_PathWithSlashIsUsedAsWritten(t *testing.T) {
	for _, cmd := range []string{"/usr/local/bin/x", "./bin/x"} {
		got, err := ResolveCommand(cmd, map[string]string{"PATH": t.TempDir()})
		if err != nil || got != cmd {
			t.Errorf("ResolveCommand(%q) = %q, %v; want it unchanged", cmd, got, err)
		}
	}
}

func TestResolveCommand_LookupPath(t *testing.T) {
	root := t.TempDir()
	envDir := filepath.Join(root, "env")
	inherited := filepath.Join(root, "inherited")
	writeProg(t, envDir, 0o755)
	writeProg(t, inherited, 0o755)
	t.Setenv("PATH", inherited)

	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"declared PATH wins over inherited", map[string]string{"PATH": envDir}, filepath.Join(root, "env", "prog")},
		{"inherited PATH when none declared", map[string]string{"LOG": "1"}, filepath.Join(root, "inherited", "prog")},
		{"nil env uses inherited PATH", nil, filepath.Join(root, "inherited", "prog")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveCommand("prog", tc.env)
			if err != nil || got != tc.want {
				t.Fatalf("ResolveCommand = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestResolveCommand_EmptyDeclaredPathFindsNothing(t *testing.T) {
	inherited := t.TempDir()
	writeProg(t, inherited, 0o755)
	t.Setenv("PATH", inherited)

	_, err := ResolveCommand("prog", map[string]string{"PATH": ""})
	if err == nil || err.Error() != "prog not found in PATH" {
		t.Fatalf("err = %v; want exactly %q", err, "prog not found in PATH")
	}
}

func TestResolveCommand_SkipsUnusableEntries(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	writeProg(t, root, 0o755)
	writeProg(t, filepath.Join(root, "rel"), 0o755)
	noExec := filepath.Join(root, "noexec")
	writeProg(t, noExec, 0o644)
	dirNamed := filepath.Join(root, "dirnamed")
	if err := os.MkdirAll(filepath.Join(dirNamed, "prog"), 0o755); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(root, "good")
	writeProg(t, good, 0o755)
	want := filepath.Join(root, "good", "prog")

	cases := map[string]string{
		"non-executable file":           noExec,
		"directory with command's name": dirNamed,
		"empty entry":                   "",
		"relative entry":                "rel",
	}
	for name, skipped := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := ResolveCommand("prog", map[string]string{"PATH": skipped + string(os.PathListSeparator) + good})
			if err != nil || got != want {
				t.Fatalf("ResolveCommand = %q, %v; want %q", got, err, want)
			}
		})
	}
}

func TestResolveCommand_NotFound(t *testing.T) {
	_, err := ResolveCommand("prog", map[string]string{"PATH": t.TempDir()})
	if err == nil || err.Error() != "prog not found in PATH" {
		t.Fatalf("err = %v; want exactly %q", err, "prog not found in PATH")
	}
}
