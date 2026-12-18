// codemeld-owned ignore filtering: a single-format `codemeldignore` matcher plugged into the walker's
// traversal seam, honored by glob/grep/list/tree by default in place of native .gitignore/.hgignore parsing.
package filetools

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/bmatcuk/doublestar/v4"
	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/permissions"
)

const codemeldignoreMaxBytes = 64 * 1024

// CodemeldignoreMatcher is the IgnoreMatcher over the union of patterns loaded from the project and global
// codemeldignore files. Each pattern is a single doublestar glob matched literally against an
// entry's project-root-relative, slash-separated path: a slash-less pattern is root-only, "match a name at
// any depth" needs an explicit leading `**/`, and there is no negation, so the two files' patterns are an
// order-independent union. A matched directory prunes its whole subtree because the shared walker consults the
// matcher before it descends.
type CodemeldignoreMatcher struct {
	// patterns is the validated union of project + global patterns. An empty slice never matches.
	patterns []string
}

var _ IgnoreMatcher = (*CodemeldignoreMatcher)(nil)

// ShouldSkip reports whether relPath matches any loaded pattern. Patterns are pre-validated at load via
// doublestar.ValidatePattern, so doublestar.Match cannot return a pattern error here; a defensive error is
// treated as no-match so a single odd pattern can never wrongly exclude an entry. The entry kind is
// irrelevant to matching — directory-subtree pruning is the walker's job once a directory is skipped.
func (m *CodemeldignoreMatcher) ShouldSkip(relPath string, _ EntryKind) bool {
	for _, p := range m.patterns {
		if ok, err := doublestar.Match(p, relPath); err == nil && ok {
			return true
		}
	}
	return false
}

// ProjectCodemeldignorePath returns <project-root>/.codemeld/codemeldignore, the per-project ignore file.
func ProjectCodemeldignorePath(projectRoot string) string {
	return filepath.Join(projectRoot, ".codemeld", "codemeldignore")
}

// GlobalCodemeldignorePath returns ~/.codemeld/global/codemeldignore, the global ignore file.
func GlobalCodemeldignorePath(home string) string {
	return filepath.Join(home, ".codemeld", "global", "codemeldignore")
}

// LoadCodemeldignoreMatcher reads the project and global codemeldignore files (each optional — a missing
// file is not an error), unions their patterns, and returns a matcher. It returns a nil matcher when neither
// file contributes a pattern, so a caller can skip registering an empty filter. An invalid pattern in either
// file is a hard error (the file path and 1-based line number are named), surfaced in-band by the consuming
// tool rather than silently dropped. Order is irrelevant: there is no negation, so the union is the same set
// regardless of which file is read first.
func LoadCodemeldignoreMatcher(projectRoot, home string) (*CodemeldignoreMatcher, error) {
	var links codemeldignoreLinks
	if l := codemeldignoreLinkSetting.Load(); l != nil {
		links = *l
	}
	projectPath := ProjectCodemeldignorePath(projectRoot)
	openProject := openProjectCodemeldignoreDir
	if links.follow {
		openProject = func(path string) (*os.File, string, error) {
			return openFollowedProjectCodemeldignoreDir(path, links.blocked)
		}
	}
	projectPatterns, err := parseCodemeldignoreFile(projectPath, openProject)
	if err != nil {
		if links.follow {
			return nil, err
		}
		if linked := linkedCodemeldignoreEntry(projectPath); linked != "" {
			return nil, errors.New("codemeldignore: " + linked + " is a symbolic link, which codemeld does not follow. " + LinkTargetNote(projectPath, links.blocked) +
				` Replace it with a real file, or set "confinement: {auto_read_links: follow}" in ~/.codemeld/global/settings.yaml.`)
		}
		return nil, err
	}
	globalPatterns, err := parseCodemeldignoreFile(GlobalCodemeldignorePath(home), openGlobalCodemeldignoreDir)
	if err != nil {
		return nil, err
	}
	if len(projectPatterns) == 0 && len(globalPatterns) == 0 {
		return nil, nil
	}
	patterns := make([]string, 0, len(projectPatterns)+len(globalPatterns))
	patterns = append(patterns, projectPatterns...)
	patterns = append(patterns, globalPatterns...)
	return &CodemeldignoreMatcher{patterns: patterns}, nil
}

// parseCodemeldignoreFile reads one codemeldignore file into its list of patterns: one doublestar glob per
// line, with blank lines and `#`-prefixed comment lines skipped and each surviving line trimmed of
// surrounding whitespace. A missing file yields no patterns and no error (req: missing = not an error); any
// other read error is returned. Each pattern is validated with doublestar.ValidatePattern up front so a
// malformed glob is a deterministic rejection naming the offending file and line.
func parseCodemeldignoreFile(path string, openDir func(string) (*os.File, string, error)) ([]string, error) {
	dir, name, err := openDir(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("codemeldignore: cannot read %s: %w", path, err)
	}
	defer func() { _ = dir.Close() }()
	snap, err := fsutil.SnapshotFileAt(dir, name, codemeldignoreMaxBytes)
	if err != nil {
		return nil, fmt.Errorf("codemeldignore: cannot read %s: %w", path, err)
	}
	var patterns []string
	for i, line := range strings.Split(string(snap.Data), "\n") {
		pattern := strings.TrimSpace(line)
		if pattern == "" || strings.HasPrefix(pattern, "#") {
			continue
		}
		if !doublestar.ValidatePattern(pattern) {
			return nil, fmt.Errorf("codemeldignore: %s:%d: invalid pattern", path, i+1)
		}
		patterns = append(patterns, pattern)
	}
	return patterns, nil
}

func openProjectCodemeldignoreDir(path string) (*os.File, string, error) {
	dirPath := filepath.Dir(path)
	fd, err := unix.Open(dirPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", &os.PathError{Op: "open", Path: dirPath, Err: err}
	}
	return os.NewFile(uintptr(fd), dirPath), filepath.Base(path), nil
}

func linkedCodemeldignoreEntry(path string) string {
	for _, p := range []string{filepath.Dir(path), path} {
		if info, err := os.Lstat(p); err == nil && info.Mode()&fs.ModeSymlink != 0 {
			return p
		}
	}
	return ""
}

var afterCodemeldignoreResolve = func(string) {}

func openFollowedProjectCodemeldignoreDir(path string, blocked *permissions.BlockedPaths) (*os.File, string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, "", err
	}
	if _, hit := blocked.Blocking(resolved); hit {
		return nil, "", errors.New("it resolves into a blocked path")
	}
	afterCodemeldignoreResolve(resolved)
	dir, err := fsutil.OpenDirNoFollow(filepath.Dir(resolved))
	if err != nil {
		return nil, "", err
	}
	return dir, filepath.Base(resolved), nil
}

type codemeldignoreLinks struct {
	follow  bool
	blocked *permissions.BlockedPaths
}

var codemeldignoreLinkSetting atomic.Pointer[codemeldignoreLinks]

func SetCodemeldignoreLinks(follow bool, blocked *permissions.BlockedPaths) {
	codemeldignoreLinkSetting.Store(&codemeldignoreLinks{follow: follow, blocked: blocked})
}

func LinkTargetNote(link string, blocked *permissions.BlockedPaths) string {
	target, err := filepath.EvalSymlinks(link)
	if err != nil {
		return `codemeld cannot resolve where it leads (the target is missing or a folder on the way cannot be searched), so it cannot say whether "follow" would load it.`
	}
	entry, hit := blocked.Blocking(target)
	if !hit {
		return "It leads to " + target + `; "follow" would load it.`
	}
	source := "a blocked_paths entry in your settings"
	if entry.Floor() {
		source = "always blocked by codemeld"
	}
	return "It leads to " + target + ", which is inside " + entry.Path + ", " + source + `, so "follow" would still refuse it.`
}

// The global file may be a link because only the user can write inside ~/.codemeld.
func openGlobalCodemeldignoreDir(path string) (*os.File, string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, "", err
	}
	dir, err := os.Open(filepath.Dir(resolved))
	if err != nil {
		return nil, "", err
	}
	return dir, filepath.Base(resolved), nil
}

// defaultIgnoreMatchers builds the default walker ignore-filter set for a walk anchored at projectRoot, using
// home for the global file. It is the single seam the read-only navigation tools register into so
// codemeldignore filtering applies to glob/grep/list/tree by default. It returns nil (no
// matchers) when neither codemeldignore file contributes a pattern, and an error when either file holds an
// invalid pattern, which the calling tool surfaces in-band.
func defaultIgnoreMatchers(projectRoot, home string) ([]IgnoreMatcher, error) {
	matcher, err := LoadCodemeldignoreMatcher(projectRoot, home)
	if err != nil {
		return nil, err
	}
	if matcher == nil {
		return nil, nil
	}
	return []IgnoreMatcher{matcher}, nil
}
