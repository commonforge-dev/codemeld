package skills

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/fsutil"
)

const (
	maxStageEntries    = 10_000
	maxStageDepth      = 16
	maxStageFileBytes  = 10 << 20
	maxStageTotalBytes = 64 << 20

	stageDuplicateName = "duplicate name"
)

var stageReadNames = (*os.File).Readdirnames

type stageNode struct {
	name       string
	dir        bool
	executable bool
	data       []byte
	children   []*stageNode
}

type stageReader struct {
	ctx            context.Context
	source         unix.Stat_t
	made           stageMade
	maxMarkerBytes int64
	entries        int
	bytes          int64
}

func readStageTree(ctx context.Context, sourcePath string, made stageMade, maxFileBytes int) ([]*stageNode, error) {
	root, err := openStageSource(sourcePath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	r := &stageReader{ctx: ctx, made: made, maxMarkerBytes: min(int64(maxFileBytes), maxStageFileBytes)}
	if r.source, err = statStageFile(root); err != nil {
		return nil, err
	}
	nodes, err := r.children(root, 0)
	if err != nil {
		return nil, err
	}
	now, err := statStageFile(root)
	if err != nil {
		return nil, err
	}
	if !unchangedStageEntry(now, r.source) {
		return nil, &os.PathError{Op: "read", Path: sourcePath, Err: errStageChanged}
	}
	return nodes, samePaths([]*os.File{root})
}

func openStageSource(sourcePath string) (*os.File, error) {
	root, err := fsutil.OpenDirNoFollow(sourcePath)
	if err == nil {
		return root, nil
	}
	for at := sourcePath; at != "/"; at = filepath.Dir(at) {
		if info, statErr := os.Lstat(at); statErr == nil && info.Mode()&fs.ModeSymlink != 0 {
			return nil, &os.PathError{Op: "open", Path: at, Err: errStageLinked}
		}
	}
	return nil, err
}

func (r *stageReader) children(dir *os.File, depth int) ([]*stageNode, error) {
	names, err := r.names(dir)
	if err != nil {
		return nil, err
	}
	if len(names) > 0 && depth == maxStageDepth {
		return nil, fmt.Errorf("%s holds files or folders more than %d levels down", dir.Name(), maxStageDepth)
	}
	slices.Sort(names)
	nodes := make([]*stageNode, 0, len(names))
	for i, name := range names {
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
			return nil, fmt.Errorf("%s holds an entry with the unsafe name %q", dir.Name(), name)
		}
		if i > 0 && name == names[i-1] {
			return nil, fmt.Errorf("%s holds two entries named %q", dir.Name(), name)
		}
		node, err := r.entry(dir, name, depth+1)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
	}
	return nodes, nil
}

func (r *stageReader) names(dir *os.File) ([]string, error) {
	var names []string
	for {
		batch, err := stageReadNames(dir, maxStageEntries+1-r.entries)
		names = append(names, batch...)
		if r.entries += len(batch); r.entries > maxStageEntries {
			return nil, fmt.Errorf("the folder holds more than %d files and folders", maxStageEntries)
		}
		if errors.Is(err, io.EOF) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func (r *stageReader) entry(parent *os.File, name string, depth int) (*stageNode, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	refuse := func(reason error) (*stageNode, error) {
		return nil, &os.PathError{Op: "read", Path: filepath.Join(parent.Name(), name), Err: reason}
	}
	found, err := statStageEntry(parent, name)
	if err != nil {
		return nil, err
	}
	node := &stageNode{name: name, dir: stageIsDir(found)}
	switch {
	case found.Mode&unix.S_IFMT == unix.S_IFLNK:
		return refuse(errStageLinked)
	case !node.dir && found.Mode&unix.S_IFMT != unix.S_IFREG:
		return refuse(errors.New("it is not a regular file or a folder"))
	case !node.dir && found.Nlink != 1:
		return refuse(errors.New("the same file also has another name (a hard link), which may be outside the folder"))
	case found.Dev != r.source.Dev:
		return refuse(errStageMounted)
	case !r.made.has(found):
		return refuse(errStageForeign)
	}
	f, err := openStageEntry(parent, name, found)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if node.dir {
		node.children, err = r.children(f, depth)
	} else {
		node.executable = found.Mode&unix.S_IXUSR != 0
		node.data, err = r.data(f, name, found.Size)
	}
	if err != nil {
		return nil, err
	}
	held, err := statStageFile(f)
	if err != nil {
		return nil, err
	}
	now, err := statStageEntry(parent, name)
	if err != nil {
		return nil, err
	}
	if !unchangedStageEntry(held, found) || !unchangedStageEntry(now, found) {
		return refuse(errStageChanged)
	}
	return node, nil
}

func (r *stageReader) data(f *os.File, name string, size int64) ([]byte, error) {
	limit := int64(maxStageFileBytes)
	if name == skillFile {
		limit = r.maxMarkerBytes
	}
	if size > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", f.Name(), limit)
	}
	if r.bytes += size; r.bytes > maxStageTotalBytes {
		return nil, fmt.Errorf("the files in the folder add up to more than %d bytes", maxStageTotalBytes)
	}
	data, err := readLimited(f, size+1)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != size {
		return nil, &os.PathError{Op: "read", Path: f.Name(), Err: errStageChanged}
	}
	return data, nil
}

func unchangedStageEntry(a, b unix.Stat_t) bool {
	return sameStageEntry(a, b) && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

func writeStageTree(ctx context.Context, dir *os.File, nodes []*stageNode, made stageMade, inPlace func() error) error {
	for _, node := range nodes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := inPlace(); err != nil {
			return err
		}
		if !node.dir {
			if err := writeStageFile(dir, node, made); err != nil {
				return err
			}
			continue
		}
		child, err := makeStageDir(dir, node.name, made)
		if err != nil {
			return err
		}
		if err := errors.Join(writeStageTree(ctx, child, node.children, made, stageInPlace(inPlace, dir, child)), child.Close()); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func writeStageFile(dir *os.File, node *stageNode, made stageMade) error {
	path, mode := filepath.Join(dir.Name(), node.name), uint32(0o600)
	if node.executable {
		mode = 0o700
	}
	fd, err := unix.Openat(int(dir.Fd()), node.name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return &os.PathError{Op: "create", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	_, err = f.Write(node.data)
	return errors.Join(err, made.add(f), f.Close())
}

func findStageCandidates(logicalRoot string, tree []*stageNode, stagedPath string, reserved map[string]bool) []Candidate {
	var found []Candidate
	copies := map[string]int{}
	var visit func(relative string, node *stageNode)
	visit = func(relative string, node *stageNode) {
		marker := slices.IndexFunc(node.children, func(n *stageNode) bool { return n.name == skillFile })
		if marker >= 0 {
			copies[node.name]++
			found = append(found, newStageCandidate(relative, node, node.children[marker], stagedPath, reserved))
			return
		}
		for _, child := range node.children {
			if child.dir {
				visit(path.Join(relative, child.name), child)
			}
		}
	}
	visit(".", &stageNode{name: logicalRoot, dir: true, children: tree})
	slices.SortFunc(found, func(a, b Candidate) int { return strings.Compare(a.RelativePath, b.RelativePath) })
	for i := range found {
		if c := &found[i]; copies[c.Name] > 1 {
			c.Reason, c.StagedPath, c.Digest = stageDuplicateName, "", [32]byte{}
		}
	}
	return found
}

func newStageCandidate(relative string, node, marker *stageNode, stagedPath string, reserved map[string]bool) Candidate {
	var skill Skill
	reason := Unreadable
	if !marker.dir {
		skill, reason = parse(marker.data, node.name)
	}
	if reason == "" && reserved[skill.Name] {
		reason = BuiltinClash
	}
	entries := map[string]*stageNode{}
	flattenStageTree("", node.children, entries)
	paths := make([]string, 0, len(entries))
	for p := range entries {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	c := Candidate{RelativePath: relative, Name: node.name, Description: skill.Description, Reason: string(reason)}
	for _, p := range paths {
		if !entries[p].dir {
			c.Files = append(c.Files, p)
		}
		if entries[p].executable {
			c.Executable = append(c.Executable, p)
		}
	}
	if reason == "" {
		c.StagedPath, c.Digest = filepath.Join(stagedPath, relative), digestStageTree(paths, entries)
	}
	return c
}

func flattenStageTree(prefix string, nodes []*stageNode, into map[string]*stageNode) {
	for _, node := range nodes {
		into[prefix+node.name] = node
		flattenStageTree(prefix+node.name+"/", node.children, into)
	}
}

func digestStageTree(paths []string, entries map[string]*stageNode) [32]byte {
	hash := sha256.New()
	put := func(data []byte) { _, _ = hash.Write(data) }
	for _, p := range paths {
		node := entries[p]
		kind := byte('f')
		switch {
		case node.dir:
			kind = 'd'
		case node.executable:
			kind = 'x'
		}
		put(binary.BigEndian.AppendUint64([]byte{kind}, uint64(len(p))))
		put([]byte(p))
		if !node.dir {
			put(binary.BigEndian.AppendUint64(nil, uint64(len(node.data))))
			put(node.data)
		}
	}
	return [32]byte(hash.Sum(nil))
}
