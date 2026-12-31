package skills

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"runtime"
	"strings"
	"testing"
)

const archiveMiB = 1 << 20

func archiveDeflated(t *testing.T, data, tail []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := flate.NewWriter(&out, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if tail == nil {
		err = w.Close()
	} else {
		err = w.Flush()
	}
	if err != nil {
		t.Fatal(err)
	}
	return append(out.Bytes(), tail...)
}

func archiveAddRaw(t *testing.T, w *zip.Writer, name string, packed []byte, size int, sum uint32) {
	t.Helper()
	body, err := w.CreateRaw(&zip.FileHeader{
		Name: name, Method: zip.Deflate, CRC32: sum, CompressedSize64: uint64(len(packed)), UncompressedSize64: uint64(size),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := body.Write(packed); err != nil {
		t.Fatal(err)
	}
}

func archiveAdd(t *testing.T, w *zip.Writer, name, data string) {
	t.Helper()
	body, err := w.CreateHeader(&zip.FileHeader{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := body.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
}

func archiveBuild(t *testing.T, build func(w *zip.Writer)) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	build(w)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestStageGitHubArchive_Limits(t *testing.T) {
	zeros := make([]byte, 10*archiveMiB+1)
	full := archiveDeflated(t, zeros[:10*archiveMiB], nil)
	fullSum := crc32.ChecksumIEEE(zeros[:10*archiveMiB])
	marker := func(size int) string { return valid("lint") + strings.Repeat("x", size-len(valid("lint"))) }
	for _, tc := range []struct {
		name, want string
		max        int
		build      func(t *testing.T, w *zip.Writer, over int)
	}{
		{"entries", "more than 10000 files and folders", stageTestMax, func(t *testing.T, w *zip.Writer, over int) {
			archiveAdd(t, w, "w/", "")
			archiveAdd(t, w, "w/lint/", "")
			archiveAdd(t, w, "w/other/", "")
			archiveAdd(t, w, "w/other/SKILL.md", "")
			for i := range 4_000 {
				archiveAdd(t, w, fmt.Sprintf("w/other/d%d/", i), "")
			}
			for i := range 5_995 + over {
				archiveAdd(t, w, fmt.Sprintf("w/other/f%d", i), "")
			}
		}},
		{"implied folders", "more than 10000 files and folders", stageTestMax, func(t *testing.T, w *zip.Writer, over int) {
			for i := range 4_999 {
				archiveAdd(t, w, fmt.Sprintf("w/d%d/f", i), "")
			}
			if over == 1 {
				archiveAdd(t, w, "w/last", "")
			}
		}},
		{"depth", "more than 16 levels down", stageTestMax, func(t *testing.T, w *zip.Writer, over int) {
			archiveAdd(t, w, "w/other/SKILL.md", "")
			archiveAdd(t, w, "w/other/"+strings.Repeat("d/", 14+over)+"f", "")
		}},
		{"folder depth", "more than 16 levels down", stageTestMax, func(t *testing.T, w *zip.Writer, over int) {
			archiveAdd(t, w, "w/"+strings.Repeat("d/", 16+over), "")
		}},
		{"file size", "larger than 10485760 bytes", stageTestMax, func(t *testing.T, w *zip.Writer, over int) {
			archiveAdd(t, w, "w/other/SKILL.md", "")
			if over == 0 {
				archiveAddRaw(t, w, "w/other/big", full, 10*archiveMiB, fullSum)
				return
			}
			archiveAddRaw(t, w, "w/other/big", archiveDeflated(t, zeros, nil), len(zeros), crc32.ChecksumIEEE(zeros))
		}},
		{"total size", "more than 67108864 bytes", stageTestMax, func(t *testing.T, w *zip.Writer, over int) {
			archiveAdd(t, w, "w/other/SKILL.md", "")
			for i := range 6 {
				archiveAddRaw(t, w, fmt.Sprintf("w/other/f%d", i), full, 10*archiveMiB, fullSum)
			}
			rest := zeros[:4*archiveMiB-len(valid("lint"))+over]
			archiveAddRaw(t, w, "w/zlast", archiveDeflated(t, rest, nil), len(rest), crc32.ChecksumIEEE(rest))
			archiveAdd(t, w, "w/znone", "")
		}},
		{"default marker size", "larger than 65536 bytes", 65_536, func(t *testing.T, w *zip.Writer, over int) {
			archiveAdd(t, w, "w/other/SKILL.md", marker(65_536+over))
		}},
		{"configured marker size", "larger than 100 bytes", 100, func(t *testing.T, w *zip.Writer, over int) {
			archiveAdd(t, w, "w/other/SKILL.md", marker(100+over))
			archiveAdd(t, w, "w/other/notes", marker(200))
		}},
		{"marker below a marker", "larger than 100 bytes", 100, func(t *testing.T, w *zip.Writer, over int) {
			archiveAdd(t, w, "w/lint/sub/SKILL.md", marker(100+over))
		}},
		{"marker with a higher setting", "larger than 10485760 bytes", 20 * archiveMiB, func(t *testing.T, w *zip.Writer, over int) {
			if over == 0 {
				archiveAddRaw(t, w, "w/other/SKILL.md", full, 10*archiveMiB, fullSum)
				return
			}
			archiveAddRaw(t, w, "w/other/SKILL.md", archiveDeflated(t, zeros, nil), len(zeros), crc32.ChecksumIEEE(zeros))
		}},
	} {
		for over := range 2 {
			t.Run(fmt.Sprintf("%s/%d over", tc.name, over), func(t *testing.T) {
				l := newStageLayout(t)
				archive := archiveBuild(t, func(w *zip.Writer) {
					archiveAdd(t, w, "w/lint/SKILL.md", valid("lint"))
					tc.build(t, w, over)
				})
				s, err := StageGitHubArchive(t.Context(), archive, "acme", "lint", testReserved, tc.max)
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

func TestStageGitHubArchive_LimitsTheRequestedMarker(t *testing.T) {
	l := newStageLayout(t)
	for size, want := range map[int]string{100: "", 101: "larger than 100 bytes"} {
		archive := archiveZip(t, archiveItem{name: "w/SKILL.md", data: valid("lint") + strings.Repeat("x", size-len(valid("lint")))})
		s, err := StageGitHubArchive(t.Context(), archive, "lint", "", testReserved, 100)
		if want != "" {
			l.wantStageFailure(t, s, err, want)
			continue
		}
		if err != nil || s.Candidates[0].Reason != "" {
			t.Fatalf("%d bytes: got %+v and %v", size, s, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStageGitHubArchive_LimitsTheCompressedSize(t *testing.T) {
	l := newStageLayout(t)
	sized := func(last int) []byte {
		return archiveBuild(t, func(w *zip.Writer) {
			archiveAdd(t, w, "w/lint/SKILL.md", valid("lint"))
			archiveAdd(t, w, "w/f1", strings.Repeat("x", 10*archiveMiB))
			archiveAdd(t, w, "w/f2", strings.Repeat("x", last))
		})
	}
	exact := 10*archiveMiB - (len(sized(0)) - 10*archiveMiB)
	for over := range 2 {
		archive := sized(exact + over)
		if len(archive) != 20_971_520+over {
			t.Fatalf("built %d bytes", len(archive))
		}
		s, err := archiveStage(t, archive, "acme", "lint")
		if over == 1 {
			l.wantStageFailure(t, s, err, "larger than 20971520 bytes")
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStageGitHubArchive_StopsAtTheFirstExcessByte(t *testing.T) {
	l := newStageLayout(t)
	corrupt := []byte{0xff, 0xff, 0xff, 0xff}
	full := make([]byte, 10*archiveMiB)
	packed, sum := archiveDeflated(t, full, nil), crc32.ChecksumIEEE(full)
	for _, tc := range []struct {
		name, want string
		size       int
		before     int
	}{
		{"w/big", "larger than 10485760 bytes", 12 * archiveMiB, 0},
		{"w/SKILL.md", "larger than 65536 bytes", 200_000, 0},
		{"w/zlast", "more than 67108864 bytes", 5 * archiveMiB, 6},
	} {
		archive := archiveBuild(t, func(w *zip.Writer) {
			for i := range tc.before {
				archiveAddRaw(t, w, fmt.Sprintf("w/f%d", i), packed, len(full), sum)
			}
			archiveAddRaw(t, w, tc.name, archiveDeflated(t, make([]byte, tc.size), corrupt), tc.size, 1)
		})
		s, err := archiveStage(t, archive, "acme", "")
		l.wantStageFailure(t, s, err, tc.want)
	}
}

func TestStageGitHubArchive_RejectsForgedSizesAndContent(t *testing.T) {
	l := newStageLayout(t)
	content := bytes.Repeat([]byte("content "), 1000)
	packed, sum := archiveDeflated(t, content, nil), crc32.ChecksumIEEE(content)
	for _, tc := range []struct {
		name, want string
		packed     []byte
		size       int
		sum        uint32
	}{
		{"size too small", "not a valid zip file", packed, 100, sum},
		{"size one too small", "not a valid zip file", packed, len(content) - 1, sum},
		{"size too large", "unexpected EOF", packed, len(content) + 1, sum},
		{"size far too large", "unexpected EOF", packed, 1<<32 - 2, sum},
		{"bad checksum", "checksum error", packed, len(content), sum + 1},
		{"checksum of zero", "checksum error", packed, len(content), 0},
		{"compressed content cut short", "unexpected EOF", packed[:len(packed)-3], len(content), sum},
		{"data after the compressed content", "data follows the end", append(bytes.Clone(packed), 0), len(content), sum},
		{"corrupt compressed content", "corrupt input", archiveDeflated(t, content, []byte{0xff, 0xff}), len(content), sum},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := archiveBuild(t, func(w *zip.Writer) {
				archiveAdd(t, w, "w/lint/SKILL.md", valid("lint"))
				archiveAddRaw(t, w, "w/zlast", tc.packed, tc.size, tc.sum)
			})
			s, err := archiveStage(t, archive, "acme", "lint")
			l.wantStageFailure(t, s, err, tc.want)
		})
	}
	archive := archiveBuild(t, func(w *zip.Writer) {
		archiveAdd(t, w, "w/lint/SKILL.md", valid("lint"))
		archiveAddRaw(t, w, "w/zlast", packed, len(content), sum)
	})
	archiveMustStage(t, archive, "acme", "lint")
}

func TestStageGitHubArchive_RejectsForgedLayouts(t *testing.T) {
	l := newStageLayout(t)
	put16, put32 := binary.LittleEndian.PutUint16, binary.LittleEndian.PutUint32
	good := archiveZip(t, archiveGood()...)
	_, listed := archiveHeaders(good, 0)
	start, end := len(good)-len(listed), len(good)-22
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	ended := func(change func(record []byte)) []byte {
		archive := bytes.Clone(good)
		change(archive[end:])
		return archive
	}
	listing := func(more []byte, count uint16) []byte {
		archive := join(good[:end], more, good[end:])
		record := archive[end+len(more):]
		put16(record[8:], count)
		put16(record[10:], count)
		put32(record[12:], uint32(end+len(more)-start))
		return archive
	}
	for _, tc := range []struct {
		name, want string
		archive    []byte
	}{
		{"nothing", "has no end record", nil},
		{"no end record", "has no end record", good[:end]},
		{"data before", "file list is not where it says", join([]byte("prefix"), good)},
		{"data before with moved offsets", "not stored one after another", func() []byte {
			archive := join([]byte("prefix"), good)
			for i := range 2 {
				_, record := archiveHeaders(archive[6:], i)
				put32(record[42:], binary.LittleEndian.Uint32(record[42:])+6)
			}
			put32(archive[len(archive)-6:], uint32(start+6))
			return archive
		}()},
		{"data after", "end record is not at the end", join(good, []byte("x"))},
		{"comment longer than the rest", "end record is not at the end", ended(func(r []byte) { put16(r[20:], 1) })},
		{"unlisted data after the files", "its file list leaves out", func() []byte {
			archive := join(good[:start], []byte("hidden"), good[start:])
			put32(archive[len(archive)-6:], uint32(start+6))
			return archive
		}()},
		{"fewer entries than listed", "its file list leaves out", ended(func(r []byte) { put16(r[8:], 1); put16(r[10:], 1) })},
		{"more entries than listed", "file list is cut short", ended(func(r []byte) { put16(r[8:], 3); put16(r[10:], 3) })},
		{"far more entries than listed", "more than 10000", ended(func(r []byte) { put16(r[8:], 65_000); put16(r[10:], 65_000) })},
		{"another part", "one part of a larger archive", ended(func(r []byte) { put16(r[4:], 1) })},
		{"counts differ", "one part of a larger archive", ended(func(r []byte) { put16(r[8:], 1) })},
		{"huge list", "file list is not where it says", ended(func(r []byte) { put32(r[12:], 1<<32-1) })},
		{"huge offset", "file list is not where it says", ended(func(r []byte) { put32(r[16:], 1<<32-1) })},
		{"ZIP64", "uses ZIP64", join(good[:end], []byte("PK\x06\x07"), make([]byte, 16), good[end:])},
		{"data in the list", "its file list leaves out", listing([]byte("hidden"), 2)},
		{"last entry cut short", "file list is cut short", listing([]byte("PK\x01\x02 cut"), 3)},
		{"broken entry", "file list is cut short", func() []byte {
			archive := bytes.Clone(good)
			archive[start] = 'X'
			return archive
		}()},
		{"file header without sizes", "does not match its file list", func() []byte {
			archive := archiveBuild(t, func(w *zip.Writer) { archiveAddRaw(t, w, "w/a", []byte("x"), 1, 1) })
			put32(archive[22:], 0)
			return archive
		}()},
		{"name past the list", "file list is cut short", func() []byte {
			archive := bytes.Clone(good)
			_, record := archiveHeaders(archive, 1)
			put16(record[28:], 60_000)
			return archive
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := archiveStage(t, tc.archive, "acme", "lint")
			l.wantStageFailure(t, s, err, tc.want)
		})
	}

	commented := join(good, []byte("0123456789abcdef0123456789abcdef01234567"))
	put16(commented[end+20:], 40)
	archiveMustStage(t, commented, "acme", "lint")
}

func TestStageGitHubArchive_RejectsEveryTruncation(t *testing.T) {
	l := newStageLayout(t)
	archive := archiveZip(t, archiveGood()...)
	for size := range archive {
		s, err := archiveStage(t, archive[:size], "acme", "lint")
		l.wantStageFailure(t, s, err, "the archive is damaged")
	}
}

func TestStageGitHubArchive_ChangedBytesNeverChangeTheResult(t *testing.T) {
	newStageLayout(t)
	good := archiveZip(t, archiveGood()...)
	want := archiveMustStage(t, good, "acme", "lint").Candidates[0]
	for at := range good {
		archive := bytes.Clone(good)
		archive[at] ^= 0x55
		s, err := archiveStage(t, archive, "acme", "lint")
		if err != nil {
			continue
		}
		if len(s.Candidates) != 1 || s.Candidates[0].Digest != want.Digest {
			t.Errorf("byte %d: got %+v", at, s.Candidates)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStageGitHubArchive_ParsesForgedMetadataInBoundedMemory(t *testing.T) {
	l := newStageLayout(t)
	good := archiveZip(t, archiveItem{name: "w/a", data: "x"})
	_, listed := archiveHeaders(good, 0)
	files, record, end := good[:len(good)-len(listed)], listed[:len(listed)-22], bytes.Clone(good[len(good)-22:])
	list := bytes.Repeat(record, 65_536+1)
	binary.LittleEndian.PutUint32(end[12:], uint32(len(list)))
	archive := bytes.Join([][]byte{files, list, end}, nil)

	if z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive))); err != nil || len(z.File) != 65_537 {
		t.Fatalf("archive/zip no longer accepts the forged count: %v", err)
	}
	allocated := func(archive []byte, want string) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		s, err := archiveStage(t, archive, "acme", "")
		runtime.ReadMemStats(&after)
		l.wantStageFailure(t, s, err, want)
		return after.TotalAlloc - before.TotalAlloc
	}
	if got := allocated(archive, "its file list leaves out"); got > archiveMiB {
		t.Errorf("a forged count allocated %d bytes", got)
	}
	content := []byte("content")
	sized := archiveBuild(t, func(w *zip.Writer) {
		archiveAddRaw(t, w, "w/big", archiveDeflated(t, content, nil), 1<<32-2, crc32.ChecksumIEEE(content))
	})
	if got := allocated(sized, "unexpected EOF"); got > archiveMiB {
		t.Errorf("a forged size allocated %d bytes", got)
	}
}
