// Package mcpapproval records the user's approve or decline answer for each MCP server a project
// declares, in a global store a repository cannot ship.
package mcpapproval

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"

	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/locks"
	"golang.org/x/sys/unix"
)

const (
	storeVersion             = 1
	storePerm    os.FileMode = 0o600
	lockTimeout              = 2 * time.Second
)

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)

type Entry struct {
	ProjectRoot string            `yaml:"project_root"`
	Name        string            `yaml:"name"`
	Decision    string            `yaml:"decision"`
	Modes       []string          `yaml:"modes,omitempty"`
	Paused      bool              `yaml:"paused,omitempty"`
	URL         string            `yaml:"url,omitempty"`
	Command     string            `yaml:"command,omitempty"`
	Args        []string          `yaml:"args,omitempty"`
	Env         map[string]string `yaml:"env,omitempty"`
}

type store struct {
	Version int     `yaml:"version"`
	Servers []Entry `yaml:"servers"`
}

func StorePath(home string) string {
	return filepath.Join(home, ".codemeld", "global", "approved-mcp-servers.yaml")
}

func Lookup(path string, key Entry) (Entry, bool, string, error) {
	if err := validKey(key.ProjectRoot, key.Name); err != nil {
		return Entry{}, false, "", err
	}
	s, err := loadStore(path)
	if err != nil {
		return Entry{}, false, fmt.Sprintf("MCP server approvals in %s could not be read (%v); every MCP server asks again until the file is fixed or removed", path, err), nil
	}
	for _, e := range s.Servers {
		if sameServer(e, key) {
			return e, true, "", nil
		}
	}
	return Entry{}, false, "", nil
}

func Record(path string, e Entry) error {
	if err := e.validate(); err != nil {
		return fmt.Errorf("mcpapproval: invalid entry: %w", err)
	}
	if _, _, err := fsutil.EnsureDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("mcpapproval: ensure store directory: %w", err)
	}
	release, reason, lockErr := locks.Acquire(path+".lock", lockTimeout)
	if reason != locks.ReasonNone {
		return fmt.Errorf("mcpapproval: lock store: %w", lockErr)
	}
	defer release()

	s, err := loadStore(path)
	if err != nil {
		return fmt.Errorf("mcpapproval: read store: %w", err)
	}
	i := slices.IndexFunc(s.Servers, func(old Entry) bool { return old.ProjectRoot == e.ProjectRoot && old.Name == e.Name })
	if i >= 0 {
		s.Servers[i] = e
	} else {
		s.Servers = append(s.Servers, e)
	}
	if step, err := writeStore(path, s); err != nil {
		return fmt.Errorf("mcpapproval: write store (%s): %w", step, err)
	}
	return nil
}

func SetModes(path, projectRoot, name string, modes []string) error {
	return update(path, projectRoot, name, func(e *Entry) error {
		e.Modes = modes
		return e.validate()
	})
}

func SetPaused(path, projectRoot, name string, paused bool) error {
	return update(path, projectRoot, name, func(e *Entry) error {
		e.Paused = paused
		return nil
	})
}

func Remove(path, projectRoot, name string) error {
	return update(path, projectRoot, name, nil)
}

func RemoveUndeclared(path, projectRoot string, declared []string) ([]string, error) {
	dirFd, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("mcpapproval: open store directory: %w", &os.PathError{Op: "open", Path: filepath.Dir(path), Err: err})
	}
	dir := os.NewFile(uintptr(dirFd), filepath.Dir(path))
	defer func() { _ = dir.Close() }()
	name := filepath.Base(path)
	var st unix.Stat_t
	if err := unix.Fstatat(dirFd, name, &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	release, reason, lockErr := locks.AcquireAt(dir, name+".lock", lockTimeout)
	if reason != locks.ReasonNone {
		return nil, fmt.Errorf("mcpapproval: lock store: %w", lockErr)
	}
	defer release()

	s, source, err := loadStoreAt(dir, name)
	if err != nil {
		return nil, fmt.Errorf("mcpapproval: read store: %w", err)
	}
	var removed []string
	s.Servers = slices.DeleteFunc(s.Servers, func(e Entry) bool {
		gone := e.ProjectRoot == projectRoot && !slices.Contains(declared, e.Name)
		if gone {
			removed = append(removed, e.Name)
		}
		return gone
	})
	if len(removed) == 0 {
		return nil, nil
	}
	if step, err := writeStoreAt(dir, name, s, source); err != nil {
		return nil, fmt.Errorf("mcpapproval: write store (%s): %w", step, err)
	}
	slices.Sort(removed)
	return removed, nil
}

func update(path, projectRoot, name string, edit func(*Entry) error) error {
	if err := validKey(projectRoot, name); err != nil {
		return fmt.Errorf("mcpapproval: %w", err)
	}
	if _, _, err := fsutil.EnsureDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("mcpapproval: ensure store directory: %w", err)
	}
	release, reason, lockErr := locks.Acquire(path+".lock", lockTimeout)
	if reason != locks.ReasonNone {
		return fmt.Errorf("mcpapproval: lock store: %w", lockErr)
	}
	defer release()

	s, err := loadStore(path)
	if err != nil {
		return fmt.Errorf("mcpapproval: read store: %w", err)
	}
	i := slices.IndexFunc(s.Servers, func(e Entry) bool { return e.ProjectRoot == projectRoot && e.Name == name })
	switch {
	case i < 0 && edit == nil:
		return nil
	case i < 0:
		return fmt.Errorf("mcpapproval: no approval for server %q in %s", name, projectRoot)
	case edit == nil:
		s.Servers = slices.Delete(s.Servers, i, i+1)
	default:
		if err := edit(&s.Servers[i]); err != nil {
			return fmt.Errorf("mcpapproval: invalid entry: %w", err)
		}
	}
	if step, err := writeStore(path, s); err != nil {
		return fmt.Errorf("mcpapproval: write store (%s): %w", step, err)
	}
	return nil
}

func Previous(path, projectRoot, name string) (Entry, bool, error) {
	if err := validKey(projectRoot, name); err != nil {
		return Entry{}, false, err
	}
	s, err := loadStore(path)
	if err != nil {
		return Entry{}, false, err
	}
	for _, e := range s.Servers {
		if e.ProjectRoot == projectRoot && e.Name == name {
			return e, true, nil
		}
	}
	return Entry{}, false, nil
}

func LastModes(path, projectRoot, name string) []string {
	s, err := loadStore(path)
	if err != nil {
		return nil
	}
	for _, e := range s.Servers {
		if e.ProjectRoot == projectRoot && e.Name == name {
			return e.Modes
		}
	}
	return nil
}

func ResolveCommand(command string, env map[string]string) (string, error) {
	if strings.Contains(command, "/") {
		return command, nil
	}
	pathList, ok := env["PATH"]
	if !ok {
		pathList = os.Getenv("PATH")
	}
	for _, dir := range filepath.SplitList(pathList) {
		if !filepath.IsAbs(dir) {
			continue
		}
		candidate := filepath.Join(dir, command)
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("%s not found in PATH", command)
}

func sameServer(a, b Entry) bool {
	return a.ProjectRoot == b.ProjectRoot && a.Name == b.Name && a.URL == b.URL && a.Command == b.Command &&
		slices.Equal(a.Args, b.Args) && maps.Equal(a.Env, b.Env)
}

func sameEntry(a, b Entry) bool {
	return sameServer(a, b) && a.Decision == b.Decision && slices.Equal(a.Modes, b.Modes) && a.Paused == b.Paused
}

func ValidName(name string) bool {
	return namePattern.MatchString(name)
}

func validKey(projectRoot, name string) error {
	if !filepath.IsAbs(projectRoot) || filepath.Clean(projectRoot) != projectRoot {
		return fmt.Errorf("project root %q is not an absolute clean path", projectRoot)
	}
	if !ValidName(name) {
		return fmt.Errorf("server name %q is not valid", name)
	}
	return nil
}

func (e Entry) validate() error {
	if err := validKey(e.ProjectRoot, e.Name); err != nil {
		return err
	}
	if e.Decision != "approved" && e.Decision != "declined" {
		return fmt.Errorf("server %q: decision %q is not approved or declined", e.Name, e.Decision)
	}
	if e.Decision == "approved" && len(e.Modes) == 0 {
		return fmt.Errorf("server %q: an approval needs at least one mode", e.Name)
	}
	seen := map[string]bool{}
	for _, m := range e.Modes {
		if m != "plan" && m != "build" && m != "auto_edits" {
			return fmt.Errorf("server %q: unknown mode %q", e.Name, m)
		}
		if seen[m] {
			return fmt.Errorf("server %q: mode %q listed twice", e.Name, m)
		}
		seen[m] = true
	}
	if (e.URL == "") == (e.Command == "") {
		return fmt.Errorf("server %q: needs exactly one of url or command", e.Name)
	}
	if e.Command == "" && (len(e.Args) > 0 || len(e.Env) > 0) {
		return fmt.Errorf("server %q: args and env need a command", e.Name)
	}
	return nil
}

func (s store) valid() error {
	if s.Version != storeVersion {
		return fmt.Errorf("version %d, want %d", s.Version, storeVersion)
	}
	type key struct{ root, name string }
	seen := map[key]bool{}
	for _, e := range s.Servers {
		if err := e.validate(); err != nil {
			return err
		}
		k := key{e.ProjectRoot, e.Name}
		if seen[k] {
			return fmt.Errorf("server %q listed twice for %s", e.Name, e.ProjectRoot)
		}
		seen[k] = true
	}
	return nil
}

const storeOpenFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC

func loadStore(path string) (store, error) {
	fd, err := unix.Open(path, storeOpenFlags, 0)
	s, _, err := readStore(fd, err, path)
	return s, err
}

func loadStoreAt(dir *os.File, name string) (store, os.FileInfo, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, storeOpenFlags, 0)
	return readStore(fd, err, filepath.Join(dir.Name(), name))
}

func readStore(fd int, err error, path string) (store, os.FileInfo, error) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return store{Version: storeVersion}, nil, nil
	case errors.Is(err, unix.ELOOP):
		return store{}, nil, errors.New("it is a symlink")
	case err != nil:
		return store{}, nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	switch {
	case err != nil:
		return store{}, nil, err
	case !info.Mode().IsRegular():
		return store{}, nil, errors.New("not a regular file")
	case info.Mode().Perm() != storePerm:
		return store{}, nil, fmt.Errorf("mode %#o, want %#o", info.Mode().Perm(), storePerm)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return store{}, nil, err
	}
	s, err := decodeStore(data)
	return s, info, err
}

func decodeStore(data []byte) (store, error) {
	if err := checkShapes(data); err != nil {
		return store{}, err
	}
	var s store
	if err := yaml.UnmarshalWithOptions(data, &s, yaml.DisallowUnknownField()); err != nil {
		return store{}, err
	}
	return s, s.valid()
}

// Typed decoding turns null into a zero value and numbers into strings, so field types are
// checked on the parsed nodes first.
func checkShapes(data []byte) error {
	f, err := parser.ParseBytes(data, 0)
	if err != nil {
		return err
	}
	for _, doc := range f.Docs {
		root, ok := doc.Body.(ast.MapNode)
		if !ok {
			continue
		}
		for it := root.MapRange(); it.Next(); {
			k, ok := it.Key().(*ast.StringNode)
			if !ok {
				return fmt.Errorf("key %s is not a string", it.Key())
			}
			if k.Value != "servers" {
				continue
			}
			servers, ok := it.Value().(*ast.SequenceNode)
			if !ok {
				return errors.New("servers is not a list")
			}
			for i, item := range servers.Values {
				if err := checkEntryShape(item); err != nil {
					return fmt.Errorf("servers[%d]: %w", i, err)
				}
			}
		}
	}
	return nil
}

func checkEntryShape(n ast.Node) error {
	m, ok := n.(ast.MapNode)
	if !ok {
		return errors.New("not a mapping")
	}
	for it := m.MapRange(); it.Next(); {
		k, ok := it.Key().(*ast.StringNode)
		if !ok {
			return fmt.Errorf("key %s is not a string", it.Key())
		}
		var good bool
		switch v := it.Value(); k.Value {
		case "paused":
			_, good = v.(*ast.BoolNode)
		case "modes", "args":
			good = isStringList(v)
		case "env":
			good = isStringMap(v)
		default:
			good = isString(v)
		}
		if !good {
			return fmt.Errorf("%s has the wrong type", k.Value)
		}
	}
	return nil
}

func isString(n ast.Node) bool {
	switch n.(type) {
	case *ast.StringNode, *ast.LiteralNode:
		return true
	}
	return false
}

func isStringList(n ast.Node) bool {
	seq, ok := n.(*ast.SequenceNode)
	return ok && !slices.ContainsFunc(seq.Values, func(v ast.Node) bool { return !isString(v) })
}

func isStringMap(n ast.Node) bool {
	m, ok := n.(ast.MapNode)
	if !ok {
		return false
	}
	for it := m.MapRange(); it.Next(); {
		if _, ok := it.Key().(*ast.StringNode); !ok || !isString(it.Value()) {
			return false
		}
	}
	return true
}

func writeStore(path string, s store) (fsutil.AtomicWriteStep, error) {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fsutil.ParentSyncStep, err
	}
	defer func() { _ = dir.Close() }()
	return writeStoreAt(dir, filepath.Base(path), s, nil)
}

var storePrePublish fsutil.PrePublish

func writeStoreAt(dir *os.File, name string, s store, planned os.FileInfo) (fsutil.AtomicWriteStep, error) {
	s.Version = storeVersion
	data, err := yaml.Marshal(s)
	if err != nil {
		return fsutil.LoadStep, err
	}
	got, err := decodeStore(data)
	if err != nil || !slices.EqualFunc(got.Servers, s.Servers, sameEntry) {
		return fsutil.LoadStep, errors.New("encoded store does not read back as the store to write")
	}
	step, _, _, werr := fsutil.WriteAtomicReplaceAt(dir, name, data, storePerm, planned, storePrePublish)
	return step, werr
}
