// Tests for codemeldignore loading/parsing, the literal match + directory-prune semantics, and the
// terminal cross-tool filtering proof: glob/grep/list/tree skip matched paths by default and include them
// under include_ignored.
package filetools

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/tools"
)

const ciTestCap = 65536

// writeCI writes content to path, creating parent directories, failing the test on error.
func writeCI(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%q): %v", path, err)
	}
}

func TestLoadCodemeldignore_MissingFilesIsNotAnError(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	m, err := LoadCodemeldignoreMatcher(root, home)
	if err != nil {
		t.Fatalf("LoadCodemeldignoreMatcher with no files: %v", err)
	}
	if m != nil {
		t.Fatalf("expected nil matcher when neither file exists, got %+v", m)
	}
}

func TestLoadCodemeldignore_SkipsBlankAndCommentsAndUnions(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	writeCI(t, ProjectCodemeldignorePath(root), "# project ignores\n\nbuild\n  node_modules  \n")
	writeCI(t, GlobalCodemeldignorePath(home), "\n# global\n**/*.tmp\n")

	m, err := LoadCodemeldignoreMatcher(root, home)
	if err != nil {
		t.Fatalf("LoadCodemeldignoreMatcher: %v", err)
	}
	if m == nil {
		t.Fatal("expected a matcher, got nil")
	}
	want := []string{"build", "node_modules", "**/*.tmp"}
	if len(m.patterns) != len(want) {
		t.Fatalf("patterns = %v, want %v", m.patterns, want)
	}
	for i := range want {
		if m.patterns[i] != want[i] {
			t.Fatalf("patterns = %v, want %v (project first, global second)", m.patterns, want)
		}
	}
}

func TestLoadCodemeldignore_InvalidPatternRejected(t *testing.T) {
	for name, pathOf := range map[string]func(root, home string) string{
		"project": func(root, _ string) string { return ProjectCodemeldignorePath(root) },
		"global":  func(_, home string) string { return GlobalCodemeldignorePath(home) },
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			home := t.TempDir()
			path := pathOf(root, home)
			// An unterminated character class is an invalid doublestar pattern.
			writeCI(t, path, "good\n[unterminated\n")

			_, err := LoadCodemeldignoreMatcher(root, home)
			if err == nil {
				t.Fatal("expected an error for an invalid pattern, got nil")
			}
			msg := err.Error()
			if !strings.Contains(msg, "invalid pattern") || !strings.Contains(msg, path+":2:") {
				t.Fatalf("error %q should name the file and its 1-based line (2)", msg)
			}
			if strings.Contains(msg, "unterminated") {
				t.Fatalf("error %q quotes the pattern text", msg)
			}
		})
	}
}

func TestCodemeldignoreMatcher_LiteralSemantics(t *testing.T) {
	m := &CodemeldignoreMatcher{patterns: []string{
		"build/output.log", // exact file at root
		"node_modules",     // slash-less: root-only
		"**/somedir_name",  // any depth
	}}
	cases := []struct {
		rel  string
		want bool
	}{
		{"build/output.log", true},
		{"build/output.log2", false},
		{"node_modules", true},        // root-level dir
		{"d1/node_modules", false},    // slash-less is root-only
		{"somedir_name", true},        // **/ matches zero leading segments
		{"d1/somedir_name", true},     // one segment
		{"a/b/c/somedir_name", true},  // many segments
		{"somedir_name_v2", false},    // literal, not a prefix
		{"d1/somedir_name_v2", false}, // same at depth
		{"src/app.go", false},         // unrelated
	}
	for _, tc := range cases {
		if got := m.ShouldSkip(tc.rel, EntryFile); got != tc.want {
			t.Errorf("ShouldSkip(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}
}

// --- Terminal cross-tool test ---------------------------------------------------------------------------

// ciFixture builds a project tree with a .codemeld/codemeldignore and returns (root, home). home is a
// separate empty dir, so only the project file contributes patterns. Files tagged with the FINDME token
// let grep prove content filtering.
func ciFixture(t *testing.T) (root, home string) {
	t.Helper()
	root = t.TempDir()
	home = t.TempDir()

	writeCI(t, ProjectCodemeldignorePath(root), "# ignore some things\nbuild\n**/node_modules\nsecret.txt\n")

	writeCI(t, filepath.Join(root, "build", "output.log"), "FINDME in build")
	writeCI(t, filepath.Join(root, "build", "keep.go"), "FINDME in build keep")
	writeCI(t, filepath.Join(root, "src", "app.go"), "FINDME in app")
	writeCI(t, filepath.Join(root, "src", "node_modules", "pkg.go"), "FINDME in nested node_modules")
	writeCI(t, filepath.Join(root, "node_modules", "top.go"), "FINDME in top node_modules")
	writeCI(t, filepath.Join(root, "node_modules_v2", "x.go"), "FINDME in v2") // must NOT be pruned
	writeCI(t, filepath.Join(root, "secret.txt"), "FINDME secret")
	writeCI(t, filepath.Join(root, "keep.txt"), "FINDME keep")
	return root, home
}

func mustContain(t *testing.T, label, out, want string) {
	t.Helper()
	if !strings.Contains(out, want) {
		t.Errorf("%s: expected output to contain %q\n--- output ---\n%s", label, want, out)
	}
}

func mustNotContain(t *testing.T, label, out, want string) {
	t.Helper()
	if strings.Contains(out, want) {
		t.Errorf("%s: expected output NOT to contain %q\n--- output ---\n%s", label, want, out)
	}
}

func runTool(t *testing.T, tool tools.Tool, args map[string]any) string {
	t.Helper()
	res, err := tool.Invoke(context.Background(), args)
	if err != nil {
		t.Fatalf("Invoke(%v): %v", args, err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("Invoke(%v) ExitCode = %d, stderr=%q", args, res.ExitCode, res.Stderr)
	}
	return string(res.Stdout)
}

// ciFilterCase parameterizes the terminal cross-tool filtering proof over the four tools that honor
// codemeldignore: each runs over the same ciFixture, asserting ignored paths are absent and non-ignored
// paths present by default, and ignored paths reappear under include_ignored. The expected tokens differ per
// tool because their output forms differ (glob/grep emit project-relative paths; list/tree emit
// entries/basenames).
type ciFilterCase struct {
	name               string
	newTool            func(home, root string) tools.Tool
	defaultArgs        map[string]any
	includeArgs        map[string]any
	absentByDefault    []string
	presentByDefault   []string
	presentWithInclude []string
}

var ciFilterCases = []ciFilterCase{
	{
		name:               "glob",
		newTool:            func(home, root string) tools.Tool { return NewGlobTool(home, root, root, ciTestCap) },
		defaultArgs:        map[string]any{"pattern": "**"},
		includeArgs:        map[string]any{"pattern": "**", "include_ignored": true},
		absentByDefault:    []string{"secret.txt", "build/output.log", "node_modules/top.go", "src/node_modules/pkg.go"},
		presentByDefault:   []string{"src/app.go", "node_modules_v2/x.go", "keep.txt"}, // literal **/node_modules must not match node_modules_v2
		presentWithInclude: []string{"secret.txt", "build/output.log", "node_modules/top.go", "src/node_modules/pkg.go"},
	},
	{
		name:               "grep",
		newTool:            func(home, root string) tools.Tool { return NewGrepTool(home, root, root, ciTestCap) },
		defaultArgs:        map[string]any{"pattern": "FINDME"},
		includeArgs:        map[string]any{"pattern": "FINDME", "include_ignored": true},
		absentByDefault:    []string{"secret.txt", "build/output.log", "node_modules/top.go", "src/node_modules/pkg.go"},
		presentByDefault:   []string{"src/app.go", "node_modules_v2/x.go"},
		presentWithInclude: []string{"secret.txt", "build/output.log", "node_modules/top.go"},
	},
	{
		name:               "list",
		newTool:            func(home, root string) tools.Tool { return NewListTool(home, root, root, ciTestCap) },
		defaultArgs:        map[string]any{},
		includeArgs:        map[string]any{"include_ignored": true},
		absentByDefault:    []string{"secret.txt", "build", "node_modules\n"}, // node_modules\n = the root dir, not node_modules_v2
		presentByDefault:   []string{"src", "node_modules_v2", "keep.txt"},
		presentWithInclude: []string{"secret.txt", "build"},
	},
	{
		name:               "tree",
		newTool:            func(home, root string) tools.Tool { return NewTreeTool(home, root, root, ciTestCap) },
		defaultArgs:        map[string]any{},
		includeArgs:        map[string]any{"include_ignored": true},
		absentByDefault:    []string{"secret.txt", "output.log", "top.go", "pkg.go"},
		presentByDefault:   []string{"app.go", "node_modules_v2"},
		presentWithInclude: []string{"secret.txt", "output.log"},
	},
}

func TestCodemeldignore_ToolsFilterByDefault(t *testing.T) {
	for _, tc := range ciFilterCases {
		t.Run(tc.name, func(t *testing.T) {
			root, home := ciFixture(t)
			tool := tc.newTool(home, root)

			def := runTool(t, tool, tc.defaultArgs)
			for _, s := range tc.absentByDefault {
				mustNotContain(t, tc.name+" default", def, s)
			}
			for _, s := range tc.presentByDefault {
				mustContain(t, tc.name+" default", def, s)
			}

			all := runTool(t, tool, tc.includeArgs)
			for _, s := range tc.presentWithInclude {
				mustContain(t, tc.name+" include_ignored", all, s)
			}
		})
	}
}

// TestCodemeldignore_IgnoredDirAsPathPruned proves that naming an ignored directory directly as the tool
// `path` still prunes it: the walker checks the traversal root itself against the ignore set, so glob,
// grep, list, and tree all return no content for `path: "build"` by default (build is ignored) and surface
// it under include_ignored. Without the root pre-walk ignore check in Walk, the matched directory would be
// descended before its project-relative path was ever matched, leaking its children.
func TestCodemeldignore_IgnoredDirAsPathPruned(t *testing.T) {
	cases := []struct {
		name        string
		newTool     func(home, root string) tools.Tool
		defaultArgs map[string]any
		includeArgs map[string]any
		wantPresent string // the include_ignored output token (project-relative for glob/grep, basename for list/tree)
	}{
		{"glob", func(home, root string) tools.Tool { return NewGlobTool(home, root, root, ciTestCap) },
			map[string]any{"pattern": "**", "path": "build"}, map[string]any{"pattern": "**", "path": "build", "include_ignored": true}, "build/output.log"},
		{"grep", func(home, root string) tools.Tool { return NewGrepTool(home, root, root, ciTestCap) },
			map[string]any{"pattern": "FINDME", "path": "build"}, map[string]any{"pattern": "FINDME", "path": "build", "include_ignored": true}, "build/output.log"},
		{"list", func(home, root string) tools.Tool { return NewListTool(home, root, root, ciTestCap) },
			map[string]any{"path": "build"}, map[string]any{"path": "build", "include_ignored": true}, "output.log"},
		{"tree", func(home, root string) tools.Tool { return NewTreeTool(home, root, root, ciTestCap) },
			map[string]any{"path": "build"}, map[string]any{"path": "build", "include_ignored": true}, "output.log"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, home := ciFixture(t)
			tool := tc.newTool(home, root)
			def := runTool(t, tool, tc.defaultArgs)
			mustNotContain(t, tc.name+" path=build default", def, "output.log")
			mustNotContain(t, tc.name+" path=build default", def, "keep.go")
			all := runTool(t, tool, tc.includeArgs)
			mustContain(t, tc.name+" path=build include_ignored", all, tc.wantPresent)
		})
	}
}

// TestCodemeldignore_HiddenFilteringIndependent proves include_hidden controls dot-entry filtering
// independently of the codemeldignore filter: a non-ignored dot file is hidden by default and
// surfaced by include_hidden, with the codemeldignore filter still excluding an ignored path in both cases.
func TestCodemeldignore_HiddenFilteringIndependent(t *testing.T) {
	root, home := ciFixture(t)
	writeCI(t, filepath.Join(root, ".env"), "FINDME dotfile")
	tool := NewListTool(home, root, root, ciTestCap)

	def := runTool(t, tool, map[string]any{})
	mustNotContain(t, "list default", def, ".env")       // hidden by default
	mustNotContain(t, "list default", def, "secret.txt") // ignored by default

	hidden := runTool(t, tool, map[string]any{"include_hidden": true})
	mustContain(t, "list include_hidden", hidden, ".env")          // hidden filter lifted
	mustNotContain(t, "list include_hidden", hidden, "secret.txt") // codemeldignore still applies
}

const ciMarker = "CI-MARKER-91bd"

func loadCIWithin(t *testing.T, root, home string) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := LoadCodemeldignoreMatcher(root, home)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("LoadCodemeldignoreMatcher blocked")
		return nil
	}
}

func ciSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink %s -> %s: %v", link, target, err)
	}
}

func ciFifo(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
}

func ciTarget(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	writeCI(t, path, "ok\n"+ciMarker+"\n")
	return path
}

func TestLoadCodemeldignore_ProjectFileRefusesLinksAndNonRegular(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, file, outside string)
	}{
		{"link to a blocked file", func(t *testing.T, file, outside string) {
			ciSymlink(t, ciTarget(t, outside, "id_rsa"), file)
		}},
		{"link to an unblocked file", func(t *testing.T, file, outside string) {
			ciSymlink(t, ciTarget(t, outside, "notes"), file)
		}},
		{"chain", func(t *testing.T, file, outside string) {
			hop := filepath.Join(outside, "hop")
			ciSymlink(t, ciTarget(t, outside, "id_rsa"), hop)
			ciSymlink(t, hop, file)
		}},
		{"relative link", func(t *testing.T, file, _ string) {
			ciTarget(t, filepath.Dir(file), "other")
			ciSymlink(t, "other", file)
		}},
		{"link to a folder", func(t *testing.T, file, outside string) {
			ciTarget(t, outside, "codemeldignore")
			ciSymlink(t, outside, file)
		}},
		{"linked .codemeld folder", func(t *testing.T, file, outside string) {
			ciTarget(t, outside, "codemeldignore")
			ciSymlink(t, outside, filepath.Dir(file))
		}},
		{"fifo", func(t *testing.T, file, _ string) {
			ciFifo(t, file)
		}},
		{"folder", func(t *testing.T, file, _ string) {
			ciTarget(t, file, "inner")
		}},
		{"over 64 KiB", func(t *testing.T, file, _ string) {
			writeCI(t, file, ciMarker+"\n"+strings.Repeat("x", 64*1024))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			home := t.TempDir()
			file := ProjectCodemeldignorePath(root)
			tc.setup(t, file, t.TempDir())

			named := file
			if tc.name == "linked .codemeld folder" {
				named = filepath.Dir(file)
			}
			err := loadCIWithin(t, root, home)
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !strings.Contains(err.Error(), named) || strings.Contains(err.Error(), ciMarker) {
				t.Fatalf("error %q should name %s and carry no target text", err, named)
			}

			res, ierr := NewGrepTool(home, root, root, ciTestCap).Invoke(context.Background(), map[string]any{"pattern": "x"})
			if ierr != nil {
				t.Fatalf("grep Invoke: %v", ierr)
			}
			out := string(res.Stdout) + string(res.Stderr)
			if res.ExitCode == 0 || !strings.Contains(out, named) || strings.Contains(out, ciMarker) {
				t.Fatalf("grep result exit=%d output=%q, want a failure naming %s without the marker", res.ExitCode, out, named)
			}
		})
	}
}

func TestLoadCodemeldignore_GlobalFileFollowsLinksWithBoundedRead(t *testing.T) {
	t.Run("link to a regular file loads", func(t *testing.T) {
		root := t.TempDir()
		home := t.TempDir()
		target := filepath.Join(t.TempDir(), "dotfiles-ignore")
		writeCI(t, target, "**/*.tmp\n")
		ciSymlink(t, target, GlobalCodemeldignorePath(home))

		m, err := LoadCodemeldignoreMatcher(root, home)
		if err != nil {
			t.Fatalf("LoadCodemeldignoreMatcher: %v", err)
		}
		if m == nil || !m.ShouldSkip("a/b.tmp", EntryFile) {
			t.Fatalf("matcher = %+v, want the linked global pattern loaded", m)
		}
	})

	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, target string)
	}{
		{"fifo", func(t *testing.T, target string) { ciFifo(t, target) }},
		{"folder", func(t *testing.T, target string) { ciTarget(t, target, "inner") }},
		{"over 64 KiB", func(t *testing.T, target string) {
			writeCI(t, target, ciMarker+"\n"+strings.Repeat("x", 64*1024))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			home := t.TempDir()
			file := GlobalCodemeldignorePath(home)
			target := filepath.Join(t.TempDir(), "target")
			tc.setup(t, target)
			ciSymlink(t, target, file)

			err := loadCIWithin(t, root, home)
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !strings.Contains(err.Error(), file) || strings.Contains(err.Error(), ciMarker) {
				t.Fatalf("error %q should name %s and carry no target text", err, file)
			}
		})
	}
}

type ciLinkFixture struct {
	base, root, home, outside, secret, file string
	blocked                                 *permissions.BlockedPaths
}

func newCILinkFixture(t *testing.T) ciLinkFixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	f := ciLinkFixture{
		base:    base,
		root:    filepath.Join(base, "proj"),
		home:    filepath.Join(base, "home"),
		outside: filepath.Join(base, "outside"),
		secret:  filepath.Join(base, "secret"),
	}
	for _, d := range []string{filepath.Join(f.root, ".codemeld"), f.home, f.outside, f.secret} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	f.file = ProjectCodemeldignorePath(f.root)
	f.blocked = permissions.NewBlockedPaths(f.home, []permissions.BlockedEntry{{Path: f.secret, Source: "test"}})
	return f
}

const ciLinkPatterns = "**/*.tmp\n# " + ciMarker + "\n"

func setCodemeldignoreLinksForTest(t *testing.T, follow bool, blocked *permissions.BlockedPaths) {
	t.Helper()
	SetCodemeldignoreLinks(follow, blocked)
	t.Cleanup(func() { codemeldignoreLinkSetting.Store(nil) })
}

func TestLoadCodemeldignore_ProjectLinksUnderBothValues(t *testing.T) {
	const (
		filters    = "filters"
		failsRead  = "error"
		noPatterns = "no patterns"
		blockedErr = "blocked"
		loadNote   = "would load"
		blockNote  = "would refuse"
		unresolved = "cannot resolve"
	)
	for _, tc := range []struct {
		name           string
		setup          func(t *testing.T, f ciLinkFixture) (root, linked, target string)
		refuse, follow string
	}{
		{"link to an unblocked file", func(t *testing.T, f ciLinkFixture) (string, string, string) {
			target := filepath.Join(f.outside, "notes")
			writeCI(t, target, ciLinkPatterns)
			ciSymlink(t, target, f.file)
			return f.root, f.file, target
		}, loadNote, filters},
		{"link to a blocked file", func(t *testing.T, f ciLinkFixture) (string, string, string) {
			target := filepath.Join(f.secret, "id_rsa")
			writeCI(t, target, ciLinkPatterns)
			ciSymlink(t, target, f.file)
			return f.root, f.file, target
		}, blockNote, blockedErr},
		{"chain", func(t *testing.T, f ciLinkFixture) (string, string, string) {
			target := filepath.Join(f.outside, "notes")
			writeCI(t, target, ciLinkPatterns)
			hop := filepath.Join(f.outside, "hop")
			ciSymlink(t, target, hop)
			ciSymlink(t, hop, f.file)
			return f.root, f.file, target
		}, loadNote, filters},
		{"relative link", func(t *testing.T, f ciLinkFixture) (string, string, string) {
			target := filepath.Join(filepath.Dir(f.file), "other")
			writeCI(t, target, ciLinkPatterns)
			ciSymlink(t, "other", f.file)
			return f.root, f.file, target
		}, loadNote, filters},
		{"link to a folder", func(t *testing.T, f ciLinkFixture) (string, string, string) {
			writeCI(t, filepath.Join(f.outside, "codemeldignore"), ciLinkPatterns)
			ciSymlink(t, f.outside, f.file)
			return f.root, f.file, f.outside
		}, loadNote, failsRead},
		{"link to a fifo", func(t *testing.T, f ciLinkFixture) (string, string, string) {
			target := filepath.Join(f.outside, "pipe")
			ciFifo(t, target)
			ciSymlink(t, target, f.file)
			return f.root, f.file, target
		}, loadNote, failsRead},
		{"link to a file over 64 KiB", func(t *testing.T, f ciLinkFixture) (string, string, string) {
			target := filepath.Join(f.outside, "big")
			writeCI(t, target, ciLinkPatterns+strings.Repeat("x", 64*1024))
			ciSymlink(t, target, f.file)
			return f.root, f.file, target
		}, loadNote, failsRead},
		{"dangling link", func(t *testing.T, f ciLinkFixture) (string, string, string) {
			ciSymlink(t, filepath.Join(f.outside, "missing"), f.file)
			return f.root, f.file, ""
		}, unresolved, noPatterns},
		{"linked .codemeld folder", func(t *testing.T, f ciLinkFixture) (string, string, string) {
			dir := filepath.Join(f.outside, "cm")
			target := filepath.Join(dir, "codemeldignore")
			writeCI(t, target, ciLinkPatterns)
			linked := filepath.Dir(f.file)
			if err := os.Remove(linked); err != nil {
				t.Fatalf("remove: %v", err)
			}
			ciSymlink(t, dir, linked)
			return f.root, linked, target
		}, loadNote, filters},
		{"project folder reached through a linked parent folder", func(t *testing.T, f ciLinkFixture) (string, string, string) {
			real := filepath.Join(f.base, "realproj")
			writeCI(t, ProjectCodemeldignorePath(real), ciLinkPatterns)
			via := filepath.Join(f.base, "via")
			ciSymlink(t, real, via)
			return via, "", ""
		}, filters, filters},
	} {
		for _, follow := range []bool{false, true} {
			want := tc.refuse
			if follow {
				want = tc.follow
			}
			t.Run(tc.name+"/follow="+strconv.FormatBool(follow), func(t *testing.T) {
				f := newCILinkFixture(t)
				root, linked, target := tc.setup(t, f)
				file := ProjectCodemeldignorePath(root)
				setCodemeldignoreLinksForTest(t, follow, f.blocked)

				var m *CodemeldignoreMatcher
				done := make(chan error, 1)
				go func() {
					var err error
					m, err = LoadCodemeldignoreMatcher(root, f.home)
					done <- err
				}()
				var err error
				select {
				case err = <-done:
				case <-time.After(10 * time.Second):
					t.Fatal("LoadCodemeldignoreMatcher blocked")
				}

				switch want {
				case filters:
					if err != nil || m == nil || !m.ShouldSkip("a/b.tmp", EntryFile) {
						t.Fatalf("matcher = %+v, err = %v; want the project patterns loaded", m, err)
					}
					return
				case noPatterns:
					if err != nil || m != nil {
						t.Fatalf("matcher = %+v, err = %v; want no patterns and no error", m, err)
					}
					return
				}
				if err == nil {
					t.Fatal("expected an error, got nil")
				}
				msg := err.Error()
				named := file
				var wants, forbids []string
				switch want {
				case failsRead:
				case blockedErr:
					wants = []string{"resolves into a blocked path"}
					forbids = []string{f.secret}
				default:
					named = linked
					wants = []string{"is a symbolic link", "real file", "auto_read_links: follow"}
					forbids = []string{f.home}
					switch want {
					case loadNote:
						wants = append(wants, "It leads to "+target+";", `"follow" would load it`)
					case blockNote:
						wants = append(wants, "It leads to "+target+",", "inside "+f.secret, "a blocked_paths entry in your settings", `"follow" would still refuse it`)
					case unresolved:
						wants = append(wants, "cannot resolve")
					}
				}
				for _, w := range append(wants, named) {
					if !strings.Contains(msg, w) {
						t.Errorf("error %q does not contain %q", msg, w)
					}
				}
				for _, w := range append(forbids, ciMarker) {
					if strings.Contains(msg, w) {
						t.Errorf("error %q contains %q", msg, w)
					}
				}

				res, ierr := NewGrepTool(f.home, root, root, ciTestCap).Invoke(context.Background(), map[string]any{"pattern": "x"})
				if ierr != nil {
					t.Fatalf("grep Invoke: %v", ierr)
				}
				out := string(res.Stdout) + string(res.Stderr)
				if res.ExitCode == 0 || !strings.Contains(out, named) || strings.Contains(out, ciMarker) {
					t.Fatalf("grep result exit=%d output=%q, want a failure naming %s without the marker", res.ExitCode, out, named)
				}
			})
		}
	}
}

func TestLoadCodemeldignore_FollowRefusesFolderSwappedForLinkAfterResolve(t *testing.T) {
	f := newCILinkFixture(t)
	sub := filepath.Join(f.outside, "sub")
	writeCI(t, filepath.Join(sub, "notes"), "**/*.tmp\n")
	writeCI(t, filepath.Join(f.secret, "notes"), ciLinkPatterns)
	ciSymlink(t, filepath.Join(sub, "notes"), f.file)
	setCodemeldignoreLinksForTest(t, true, f.blocked)

	swapped := false
	orig := afterCodemeldignoreResolve
	t.Cleanup(func() { afterCodemeldignoreResolve = orig })
	afterCodemeldignoreResolve = func(resolved string) {
		if resolved != filepath.Join(sub, "notes") {
			return
		}
		if err := os.Rename(sub, sub+".orig"); err != nil {
			t.Fatalf("rename: %v", err)
		}
		ciSymlink(t, f.secret, sub)
		swapped = true
	}

	m, err := LoadCodemeldignoreMatcher(f.root, f.home)
	if !swapped {
		t.Fatal("the swap seam was not reached")
	}
	if err == nil || m != nil || !strings.Contains(err.Error(), f.file) || strings.Contains(err.Error(), ciMarker) {
		t.Fatalf("matcher = %+v, err = %v; want a refusal naming %s without the marker", m, err, f.file)
	}
}
