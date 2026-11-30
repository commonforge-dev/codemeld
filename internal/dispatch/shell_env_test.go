package dispatch

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestGitAutoArgv_ModelArgumentsCannotReenableDiffDrivers(t *testing.T) {
	global := []string{"git", "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "--no-pager"}
	owned := func(tail ...string) []string { return append(slices.Clone(global), tail...) }
	for _, tc := range []struct {
		argv []string
		want []string
	}{
		{[]string{"git", "diff", "--ext-diff"}, owned("diff", "--no-ext-diff", "--no-textconv", "--ext-diff", "--no-ext-diff", "--no-textconv")},
		{[]string{"git", "diff", "--ext-diff=true"}, owned("diff", "--no-ext-diff", "--no-textconv", "--ext-diff=true", "--no-ext-diff", "--no-textconv")},
		{[]string{"git", "diff", "--no-textconv", "--textconv"}, owned("diff", "--no-ext-diff", "--no-textconv", "--no-textconv", "--textconv", "--no-ext-diff", "--no-textconv")},
		{[]string{"git", "log", "-p", "--ext-diff", "--ext-diff"}, owned("log", "--no-ext-diff", "--no-textconv", "-p", "--ext-diff", "--no-ext-diff", "--no-textconv", "--ext-diff", "--no-ext-diff", "--no-textconv")},
		{[]string{"git", "diff", "--", "--ext-diff"}, owned("diff", "--no-ext-diff", "--no-textconv", "--", "--ext-diff")},
		{[]string{"git", "-C", "sub", "diff", "--ext-diff"}, owned("-C", "sub", "diff", "--no-ext-diff", "--no-textconv", "--ext-diff", "--no-ext-diff", "--no-textconv")},
		{[]string{"git", "-c", "diff.external=prog", "diff"}, owned("-c", "diff.external=prog", "diff", "--no-ext-diff", "--no-textconv")},
		{[]string{"git", "show", "--ext", "--textc"}, owned("show", "--no-ext-diff", "--no-textconv", "--ext", "--no-ext-diff", "--no-textconv", "--textc", "--no-ext-diff", "--no-textconv")},
		{[]string{"git", "show", "--text"}, owned("show", "--no-ext-diff", "--no-textconv", "--text")},
		{[]string{"git", "diff", "-G", "--ext-diff", "--", "--ext-diff"}, owned("diff", "--no-ext-diff", "--no-textconv", "-G", "--ext-diff", "--no-ext-diff", "--no-textconv", "--", "--ext-diff")},
		{[]string{"git", "log", "--grep", "--ext-diff", "-p"}, owned("log", "--no-ext-diff", "--no-textconv", "--grep", "--ext-diff", "--no-ext-diff", "--no-textconv", "-p")},
		{[]string{"git", "diff", "--no-index", "-G", "--", "--ext-diff", "a", "b"}, owned("diff", "--no-ext-diff", "--no-textconv", "--no-index", "-G", "--", "--ext-diff", "a", "b")},
		{[]string{"git", "diff", "--no-index", "--", "--ext-diff", "other"}, owned("diff", "--no-ext-diff", "--no-textconv", "--no-index", "--", "--ext-diff", "other")},
		{[]string{"git", "diff", "-S", "x", "HEAD", "--", "file"}, owned("diff", "--no-ext-diff", "--no-textconv", "-S", "x", "HEAD", "--", "file")},
		{[]string{"git", "blame", "f"}, owned("blame", "--no-ext-diff", "--no-textconv", "f")},
		{[]string{"git", "blame", "--textconv", "f"}, owned("blame", "--no-ext-diff", "--no-textconv", "--textconv", "--no-ext-diff", "--no-textconv", "f")},
		{[]string{"git", "blame", "--no-textconv", "--textconv", "f"}, owned("blame", "--no-ext-diff", "--no-textconv", "--no-textconv", "--textconv", "--no-ext-diff", "--no-textconv", "f")},
		{[]string{"git", "-C", "sub", "blame", "f"}, owned("-C", "sub", "blame", "--no-ext-diff", "--no-textconv", "f")},
		{[]string{"git", "blame", "--", "--textconv"}, owned("blame", "--no-ext-diff", "--no-textconv", "--", "--textconv")},
	} {
		t.Run(strings.Join(tc.argv, " "), func(t *testing.T) {
			if got := gitAutoArgv(tc.argv); !slices.Equal(got, tc.want) {
				t.Fatalf("gitAutoArgv(%v) = %v, want %v", tc.argv, got, tc.want)
			}
		})
	}
}

func TestDispatchShell_GitBlameRunsNoTextconvProgram(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git not available: %v", err)
	}
	for _, tc := range []struct {
		input, mode string
		control     []string
	}{
		{"git blame tracked.txt", "build", []string{"blame", "tracked.txt"}},
		{"git blame --textconv tracked.txt", "plan", []string{"blame", "--textconv", "tracked.txt"}},
		{"git blame -- tracked.txt --textconv", "plan", []string{"blame", "--", "tracked.txt", "--textconv"}},
	} {
		t.Run(tc.input, func(t *testing.T) {
			cwd := t.TempDir()
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
			t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
			gitFixture(t, cwd, "init", "-q", ".")
			writeFile(t, filepath.Join(cwd, "tracked.txt"), "blamed line\n")
			writeFile(t, filepath.Join(cwd, ".gitattributes"), "tracked.txt diff=canary\n")
			gitFixture(t, cwd, "add", ".")
			gitFixture(t, cwd, "commit", "-qm", "seed")
			marker := filepath.Join(home, "marker")
			script := writeFixtureProgram(t, home, "textconv", `touch `+marker+`; cat "$1"`)
			gitFixture(t, cwd, "config", "diff.canary.textconv", script)

			control := exec.Command("git", tc.control...)
			control.Dir = cwd
			if out, err := control.CombinedOutput(); err != nil {
				t.Fatalf("control %s: %v\n%s", tc.input, err, out)
			}
			if _, err := os.Stat(marker); err != nil {
				t.Fatalf("control %s did not create the marker: the fixture proves nothing", tc.input)
			}
			removeAll(t, []string{marker})

			res, err := DispatchShell(context.Background(), tc.input, home, cwd, modeAuthorizer{mode: tc.mode, root: cwd}, realPipelineRunner{cap: 64})
			if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
				t.Fatalf("marker exists after %q: git ran the configured textconv program", tc.input)
			}
			if tc.mode != "build" {
				return
			}
			if err != nil {
				t.Fatalf("DispatchShell(%q): %v", tc.input, err)
			}
			if out := string(res.Stdout); !strings.Contains(out, "blamed line") {
				t.Fatalf("output of %q = %q, want it to contain %q", tc.input, out, "blamed line")
			}
		})
	}
}

func TestDispatchShell_AutoAllowedGitExtDiffRunsNoExternalDiffProgram(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git not available: %v", err)
	}
	for _, tc := range []struct {
		input, wantOut  string
		absent, control []string
	}{
		{"git diff --ext-diff", "+again", nil, []string{"diff", "--ext-diff"}},
		{"git log -p --ext-diff", "+changed", nil, []string{"log", "-p", "--ext-diff"}},
		{"git show --ext-diff", "+changed", nil, []string{"show", "--ext-diff"}},
		{"git diff --ext-diff -G --ext-diff -- --no-textconv", "+--ext-diff", []string{"tracked.txt", "a/--ext-diff", "a/--no-ext-diff"}, []string{"diff", "--ext-diff", "-G", "--ext-diff", "--", "--no-textconv"}},
	} {
		t.Run(tc.input, func(t *testing.T) {
			cwd := t.TempDir()
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
			t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
			gitFixture(t, cwd, "init", "-q", ".")
			writeFile(t, filepath.Join(cwd, "tracked.txt"), "seed\n")
			dashed := []string{"--ext-diff", "--no-ext-diff", "--no-textconv"}
			for _, name := range dashed {
				writeFile(t, filepath.Join(cwd, name), "seed\n")
			}
			gitFixture(t, cwd, "add", ".")
			gitFixture(t, cwd, "commit", "-qm", "seed")
			writeFile(t, filepath.Join(cwd, "tracked.txt"), "seed\nchanged\n")
			gitFixture(t, cwd, "commit", "-qam", "changed")
			writeFile(t, filepath.Join(cwd, "tracked.txt"), "seed\nchanged\nagain\n")
			for _, name := range dashed {
				writeFile(t, filepath.Join(cwd, name), "seed\n--ext-diff\n")
			}
			marker := filepath.Join(home, "marker")
			script := writeFixtureProgram(t, home, "extdiff", `touch `+marker+`; exit 0`)
			gitFixture(t, cwd, "config", "diff.external", script)

			control := exec.Command("git", tc.control...)
			control.Dir = cwd
			if out, err := control.CombinedOutput(); err != nil {
				t.Fatalf("control %s: %v\n%s", tc.input, err, out)
			}
			if _, err := os.Stat(marker); err != nil {
				t.Fatalf("control %s did not create the marker: the fixture proves nothing", tc.input)
			}
			removeAll(t, []string{marker})

			res, err := DispatchShell(context.Background(), tc.input, home, cwd, modeAuthorizer{mode: "build", root: cwd}, realPipelineRunner{cap: 64})
			if err != nil {
				t.Fatalf("DispatchShell(%q): %v", tc.input, err)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("marker exists after %q: git ran the configured external diff program", tc.input)
			}
			if out := string(res.Stdout); !strings.Contains(out, tc.wantOut) {
				t.Fatalf("output of %q = %q, want it to contain %q", tc.input, out, tc.wantOut)
			}
			for _, absent := range tc.absent {
				if out := string(res.Stdout); strings.Contains(out, absent) {
					t.Fatalf("output of %q = %q, want no %q: the pattern or path filter was lost", tc.input, out, absent)
				}
			}
		})
	}
}
