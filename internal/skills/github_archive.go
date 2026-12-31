package skills

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"codemeld.dev/codemeld/internal/permissions"
)

const (
	archiveMaxBytes = 20 << 20

	archiveFileMark    = "PK\x03\x04"
	archiveListMark    = "PK\x01\x02"
	archiveEndMark     = "PK\x05\x06"
	archiveZip64Mark   = "PK\x06\x07"
	archiveTrailerMark = "PK\x07\x08"

	archiveFileHeaderLen = 30
	archiveListHeaderLen = 46
	archiveEndLen        = 22
	archiveZip64Len      = 20
	archiveTrailerLen    = 16

	archiveTrailerFlag  = 0x8
	archiveAllowedFlags = 0x800 | archiveTrailerFlag | 0x6
	archiveFolderAttr   = 0x10
)

var errArchiveExtraData = errors.New("data follows the end of its compressed content")

// archiveError keeps names from the archive inert in a terminal and in the TUI, which reads [text] as markup.
type archiveError struct{ err error }

func (e archiveError) Error() string {
	return strings.ReplaceAll(permissions.SingleLineControlEscape(e.err.Error()), "[", `\x5b`)
}

func (e archiveError) Unwrap() error { return e.err }

// newArchiveError keeps joined errors joined, because callers tell the reason from the cleanup failures by position.
func newArchiveError(err error) error {
	if err == nil {
		return nil
	}
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return archiveError{err}
	}
	var each []error
	for _, e := range joined.Unwrap() {
		each = append(each, newArchiveError(e))
	}
	return errors.Join(each...)
}

func StageGitHubArchive(ctx context.Context, archive []byte, repo, folder string, reserved map[string]bool, maxFileBytes int) (*Stage, error) {
	stage, err := stageArchive(ctx, archive, repo, folder, reserved, maxFileBytes)
	return stage, newArchiveError(err)
}

func stageArchive(ctx context.Context, archive []byte, repo, folder string, reserved map[string]bool, maxFileBytes int) (*Stage, error) {
	if parts, err := splitArchivePath(repo); err != nil || len(parts) != 1 {
		return nil, fmt.Errorf("%q is not a safe repository name", repo)
	}
	logicalRoot := repo
	if folder != "" {
		parts, err := splitArchivePath(folder)
		if err != nil {
			return nil, err
		}
		logicalRoot = parts[len(parts)-1]
	}
	tree, err := readArchive(ctx, archive, folder, maxFileBytes)
	if err != nil {
		return nil, err
	}
	source, err := newStageFolder()
	if err != nil {
		return nil, err
	}
	var stage *Stage
	if err = source.fill(ctx, tree, maxFileBytes); err == nil {
		stage, err = StageTree(ctx, logicalRoot, source.path, reserved, maxFileBytes)
	}
	if err == nil && !reflect.DeepEqual(stage.Candidates, findStageCandidates(logicalRoot, tree, stage.folder.path, reserved)) {
		err = &os.PathError{Op: "read", Path: source.path, Err: errStageChanged}
	}
	closeErr := source.Close()
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && closeErr != nil {
		err = errors.New("the temporary copy of the download could not be removed")
	}
	if err = errors.Join(err, closeErr); err == nil {
		return stage, nil
	}
	if stage != nil {
		err = errors.Join(err, stage.Close())
	}
	return nil, err
}

func splitArchivePath(name string) ([]string, error) {
	parts := strings.Split(name, "/")
	for _, part := range parts {
		drive := len(part) > 1 && part[1] == ':' && (part[0]|0x20) >= 'a' && (part[0]|0x20) <= 'z'
		if part == "" || part == "." || part == ".." || drive || strings.ContainsAny(part, "\\\x00") {
			return nil, fmt.Errorf("%q is not a safe path", name)
		}
	}
	return parts, nil
}

type archiveReader struct {
	ctx            context.Context
	maxMarkerBytes int64
	left           int64
	wrapper        string
	nodes          map[string]*stageNode
	listed         map[string]bool
}

func readArchive(ctx context.Context, archive []byte, folder string, maxFileBytes int) ([]*stageNode, error) {
	if err := checkArchiveLayout(archive); err != nil {
		return nil, err
	}
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, archiveDamaged(err.Error())
	}
	z.RegisterDecompressor(zip.Deflate, newArchiveInflater)
	r := &archiveReader{
		ctx: ctx, maxMarkerBytes: int64(maxFileBytes), left: maxStageTotalBytes,
		nodes: map[string]*stageNode{}, listed: map[string]bool{},
	}
	for _, f := range z.File {
		if err := r.entry(f); err != nil {
			return nil, err
		}
	}
	if len(z.File) == 0 {
		return nil, errors.New("the archive is empty")
	}
	for _, node := range r.nodes {
		slices.SortFunc(node.children, func(a, b *stageNode) int { return strings.Compare(a.name, b.name) })
	}
	root := r.nodes[path.Join(r.wrapper, folder)]
	if root == nil {
		return nil, fmt.Errorf("the repository has no folder %q", folder)
	}
	if !root.dir {
		return nil, fmt.Errorf("%q is a file in the repository, not a folder", folder)
	}
	return root.children, nil
}

func (r *archiveReader) entry(f *zip.File) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	name, dir := strings.CutSuffix(f.Name, "/")
	parts, err := splitArchivePath(name)
	if err != nil {
		return fmt.Errorf("the archive holds an unsafe name: %w", err)
	}
	if r.wrapper == "" {
		r.wrapper = parts[0]
	}
	kind, want := f.ExternalAttrs>>16&unix.S_IFMT, uint32(unix.S_IFREG)
	if dir {
		want = unix.S_IFDIR
	}
	switch {
	case parts[0] != r.wrapper || len(parts) == 1 && !dir:
		return fmt.Errorf("the archive holds %q outside its one top folder", f.Name)
	case len(parts)-1 > maxStageDepth:
		return fmt.Errorf("the archive holds files or folders more than %d levels down", maxStageDepth)
	case f.Flags&^archiveAllowedFlags != 0:
		return fmt.Errorf("%q in the archive is encrypted or uses a ZIP feature codemeld does not support", f.Name)
	case f.Method != zip.Store && f.Method != zip.Deflate:
		return fmt.Errorf("%q in the archive uses a compression method codemeld does not support", f.Name)
	case kind != 0 && kind != want || !dir && f.ExternalAttrs&archiveFolderAttr != 0:
		return fmt.Errorf("%q in the archive is a link or is not a regular file or a folder", f.Name)
	case dir && f.CompressedSize64|f.UncompressedSize64|uint64(f.CRC32) != 0:
		return fmt.Errorf("%q in the archive is a folder with content", f.Name)
	}
	node, err := r.add(parts, dir)
	if err != nil || dir {
		return err
	}
	node.executable = kind == unix.S_IFREG && f.ExternalAttrs>>16&unix.S_IXUSR != 0
	node.data, err = r.data(f)
	return err
}

func (r *archiveReader) add(parts []string, dir bool) (*stageNode, error) {
	var node *stageNode
	for i, part := range parts {
		last := i == len(parts)-1
		name, wantDir := strings.Join(parts[:i+1], "/"), dir || !last
		parent := node
		node = r.nodes[name]
		if node == nil {
			node = &stageNode{name: part, dir: wantDir}
			if wantDir {
				node.children = []*stageNode{}
			}
			if parent != nil {
				parent.children = append(parent.children, node)
			}
			if r.nodes[name] = node; len(r.nodes)-1 > maxStageEntries {
				return nil, archiveTooMany()
			}
		}
		if last && r.listed[name] {
			return nil, fmt.Errorf("the archive holds %q twice", name)
		}
		if node.dir != wantDir {
			return nil, fmt.Errorf("the archive holds %q as both a file and a folder", name)
		}
	}
	r.listed[strings.Join(parts, "/")] = true
	return node, nil
}

func (r *archiveReader) data(f *zip.File) ([]byte, error) {
	limit := int64(maxStageFileBytes)
	if path.Base(f.Name) == skillFile {
		limit = min(limit, r.maxMarkerBytes)
	}
	body, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("read %q in the archive: %w", f.Name, err)
	}
	defer func() { _ = body.Close() }()
	data, err := io.ReadAll(io.LimitReader(archiveBody{r.ctx, body}, min(limit, r.left)+1))
	if err != nil {
		return nil, fmt.Errorf("read %q in the archive: %w", f.Name, err)
	}
	size := int64(len(data))
	switch {
	case size > limit:
		return nil, fmt.Errorf("%q in the archive is larger than %d bytes", f.Name, limit)
	case size > r.left:
		return nil, fmt.Errorf("the files in the archive add up to more than %d bytes", maxStageTotalBytes)
	// archive/zip skips its own check when the archive gives the checksum as zero.
	case crc32.ChecksumIEEE(data) != f.CRC32:
		return nil, fmt.Errorf("read %q in the archive: %w", f.Name, zip.ErrChecksum)
	}
	r.left -= size
	return data, nil
}

type archiveBody struct {
	ctx context.Context
	io.Reader
}

func (b archiveBody) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	return b.Reader.Read(p)
}

type archiveInflater struct {
	io.ReadCloser
	packed *bufio.Reader
}

func newArchiveInflater(r io.Reader) io.ReadCloser {
	packed := bufio.NewReader(r)
	return archiveInflater{flate.NewReader(packed), packed}
}

func (i archiveInflater) Read(p []byte) (int, error) {
	n, err := i.ReadCloser.Read(p)
	if err == io.EOF {
		if _, more := i.packed.ReadByte(); more != io.EOF {
			err = errArchiveExtraData
		}
	}
	return n, err
}

// checkArchiveLayout runs before archive/zip, which reads every record it finds whatever count the
// archive gives, and accepts data before, between and after the entries it lists.
func checkArchiveLayout(archive []byte) error {
	if len(archive) > archiveMaxBytes {
		return fmt.Errorf("the archive is larger than %d bytes", archiveMaxBytes)
	}
	end := int64(bytes.LastIndex(archive, []byte(archiveEndMark)))
	if end < 0 || len(archive[end:]) < archiveEndLen {
		return archiveDamaged("it has no end record")
	}
	record := archive[end:]
	count, size, start := archiveUint16(record[10:]), archiveUint32(record[12:]), archiveUint32(record[16:])
	switch {
	case bytes.HasPrefix(archive[max(0, end-archiveZip64Len):], []byte(archiveZip64Mark)):
		return errors.New("the archive uses ZIP64, which codemeld does not support")
	case int64(len(record)) != archiveEndLen+archiveUint16(record[20:]):
		return archiveDamaged("its end record is not at the end")
	case archiveUint32(record[4:]) != 0 || archiveUint16(record[8:]) != count:
		return archiveDamaged("it is one part of a larger archive")
	case start+size != end:
		return archiveDamaged("its file list is not where it says")
	case count > maxStageEntries:
		return archiveTooMany()
	}
	next, list := int64(0), archive[start:end]
	for range count {
		if len(list) < archiveListHeaderLen || !bytes.HasPrefix(list, []byte(archiveListMark)) {
			return archiveDamaged("its file list is cut short")
		}
		nameEnd := archiveListHeaderLen + archiveUint16(list[28:])
		recordEnd := nameEnd + archiveUint16(list[30:]) + archiveUint16(list[32:])
		if int64(len(list)) < recordEnd {
			return archiveDamaged("its file list is cut short")
		}
		if archiveUint16(list[34:]) != 0 || archiveUint32(list[42:]) != next {
			return archiveDamaged("its files are not stored one after another")
		}
		used, err := checkArchiveFile(archive[next:start], list[:nameEnd])
		if err != nil {
			return err
		}
		next, list = next+used, list[recordEnd:]
	}
	if len(list) != 0 || next != start {
		return archiveDamaged("it holds data that its file list leaves out")
	}
	return nil
}

func checkArchiveFile(file, listed []byte) (int64, error) {
	name := listed[archiveListHeaderLen:]
	if len(file) < archiveFileHeaderLen || !bytes.HasPrefix(file, []byte(archiveFileMark)) {
		return 0, archiveDamaged(fmt.Sprintf("%q is not where its file list says", name))
	}
	trailed := archiveUint16(listed[8:])&archiveTrailerFlag != 0
	used := archiveFileHeaderLen + archiveUint16(file[26:]) + archiveUint16(file[28:]) + archiveUint32(listed[20:])
	if trailed {
		used += archiveTrailerLen
	}
	if int64(len(file)) < used {
		return 0, archiveDamaged(fmt.Sprintf("%q is cut short", name))
	}
	same := bytes.Equal(file[6:14], listed[8:16]) && bytes.HasPrefix(file[archiveFileHeaderLen:], name) && archiveUint16(file[26:]) == int64(len(name))
	for at := 14; at < 26; at += 4 {
		same = same && (bytes.Equal(file[at:at+4], listed[at+2:at+6]) || trailed && archiveUint32(file[at:]) == 0)
	}
	if trailed {
		trailer := file[used-archiveTrailerLen : used]
		same = same && bytes.HasPrefix(trailer, []byte(archiveTrailerMark)) && bytes.Equal(trailer[4:], listed[16:28])
	}
	if !same {
		return 0, archiveDamaged(fmt.Sprintf("%q does not match its file list", name))
	}
	return used, nil
}

func archiveDamaged(reason string) error {
	return fmt.Errorf("the archive is damaged: %s", reason)
}

func archiveTooMany() error {
	return fmt.Errorf("the archive holds more than %d files and folders", maxStageEntries)
}

func archiveUint16(b []byte) int64 { return int64(binary.LittleEndian.Uint16(b)) }

func archiveUint32(b []byte) int64 { return int64(binary.LittleEndian.Uint32(b)) }
