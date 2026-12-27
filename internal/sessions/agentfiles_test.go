package sessions

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	childInvocation      = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3fc001"
	otherChildInvocation = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3fc002"
)

func childAgentRoot(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	return New(filepath.Join(dir, testMetaID+".json"), baseSession()), filepath.Join(dir, testMetaID+".children")
}

func TestNewChildAgentStore_WritesAnOrdinarySessionFileBesideTheRoot(t *testing.T) {
	root, folder := childAgentRoot(t)
	child, err := NewChildAgentStore(root, childInvocation)
	if err != nil {
		t.Fatalf("NewChildAgentStore: %v", err)
	}
	path := filepath.Join(folder, childInvocation+".json")
	if child.Path() != path {
		t.Fatalf("child path = %q, want %q", child.Path(), path)
	}

	child.Append(userMessage(testRecID1, "first"))
	if _, _, err := child.Flush(context.Background()); err != nil {
		t.Fatalf("first flush: %v", err)
	}
	child.Append(userMessage(testRecID2, "second"))
	if _, _, err := child.Flush(context.Background()); err != nil {
		t.Fatalf("second flush: %v", err)
	}

	got := readBack(t, path)
	if got.Metadata.ID != childInvocation || got.Metadata.Folder != "/home/u/proj" ||
		!got.Metadata.StartedAt.Equal(time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("child metadata = %+v, want the invocation id with the root's folder and start", got.Metadata)
	}
	if ids := recIDs(got.Records); !slicesEqual(ids, []string{testRecID1, testRecID2}) {
		t.Fatalf("child records = %v, want both in order", ids)
	}
	if mode := statFile(t, path).Mode().Perm(); mode != 0o600 {
		t.Fatalf("child file mode = %o, want 600", mode)
	}
}

func TestNewChildAgentStore_RefusesAnInvalidInvocationID(t *testing.T) {
	for _, id := range []string{"", "../escape", "0190a1b2-c3d4-4e5f-8a9b-0c1d2e3fc001", childInvocation + "/x"} {
		root, folder := childAgentRoot(t)
		if _, err := NewChildAgentStore(root, id); err == nil {
			t.Errorf("invocation id %q was accepted", id)
		}
		if exists(folder) {
			t.Errorf("invocation id %q created %s", id, folder)
		}
	}
}

func TestNewChildAgentStore_MemoryOnlyRootGivesAMemoryOnlyChild(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	child, err := NewChildAgentStore(NewMemoryOnly(), childInvocation)
	if err != nil {
		t.Fatalf("NewChildAgentStore: %v", err)
	}
	child.Append(userMessage(testRecID1, "kept in memory"))
	if _, _, err := child.Flush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if child.Path() != "" || len(child.Records()) != 1 {
		t.Fatalf("child path = %q with %d records, want no path and one record", child.Path(), len(child.Records()))
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("working dir = %v (err %v), want nothing written", entries, err)
	}
}

func TestNewChildAgentStore_WritesBesideLeftovers(t *testing.T) {
	root, folder := childAgentRoot(t)
	mkdir(t, folder)
	leftovers := map[string]string{
		otherChildInvocation + ".json":              listSessionDoc("/home/u/proj", "2026-05-25T12:00:00.000Z"),
		".tmp-0123abcd":                             "half",
		"0190a1b2-c3d4-7e5f-8a9b-0c1d2e3fc003.json": `{"type":"metadata","metada`,
	}
	for name, content := range leftovers {
		writeFile(t, filepath.Join(folder, name), content)
	}

	child, err := NewChildAgentStore(root, childInvocation)
	if err != nil {
		t.Fatalf("NewChildAgentStore: %v", err)
	}
	child.Append(userMessage(testRecID1, "new child"))
	if _, _, err := child.Flush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}

	if got := readBack(t, filepath.Join(folder, childInvocation+".json")); len(got.Records) != 1 {
		t.Fatalf("new child records = %d, want 1", len(got.Records))
	}
	for name, content := range leftovers {
		if got := string(mustRead(t, filepath.Join(folder, name))); got != content {
			t.Errorf("leftover %s = %q, want it untouched", name, got)
		}
	}
}

func TestNewChildAgentStore_RefusesAFileInPlaceOfTheFolder(t *testing.T) {
	root, folder := childAgentRoot(t)
	writeFile(t, folder, "not a folder")

	if _, err := NewChildAgentStore(root, childInvocation); err == nil {
		t.Fatal("a regular file in place of the folder was accepted")
	}
	if got := string(mustRead(t, folder)); got != "not a folder" {
		t.Fatalf("file = %q, want it untouched", got)
	}
	entries, err := os.ReadDir(filepath.Dir(folder))
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries = %v (err %v), want only the seeded file", entries, err)
	}
}

func TestNewChildAgentStore_RefusesAnOccupiedChildPath(t *testing.T) {
	for name, occupy := range map[string]func(t *testing.T, path string){
		"file":             func(t *testing.T, path string) { writeFile(t, path, "earlier bytes") },
		"folder":           func(t *testing.T, path string) { mkdir(t, path) },
		"dangling symlink": func(t *testing.T, path string) { symlink(t, path+".absent", path) },
	} {
		t.Run(name, func(t *testing.T) {
			root, folder := childAgentRoot(t)
			path := filepath.Join(mkdir(t, folder), childInvocation+".json")
			occupy(t, path)

			if _, err := NewChildAgentStore(root, childInvocation); err == nil {
				t.Fatal("an occupied child path was accepted")
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatalf("the existing entry is gone: %v", err)
			}
			if name == "file" && string(mustRead(t, path)) != "earlier bytes" {
				t.Fatal("the existing file was changed")
			}
		})
	}
}

func TestNewChildAgentStore_ReturnsAnUncheckableChildPath(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses directory mode bits")
	}
	root, folder := childAgentRoot(t)
	mkdir(t, folder)
	if err := os.Chmod(folder, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(folder, 0o700) })

	if _, err := NewChildAgentStore(root, childInvocation); err == nil {
		t.Fatal("a child path that could not be checked was accepted")
	}
}

func TestNewChildAgentStore_FirstFlushNeverReplacesAFileThatAppearedLater(t *testing.T) {
	root, folder := childAgentRoot(t)
	child, err := NewChildAgentStore(root, childInvocation)
	if err != nil {
		t.Fatalf("NewChildAgentStore: %v", err)
	}
	path := filepath.Join(folder, childInvocation+".json")
	writeFile(t, path, "someone else's bytes")

	child.Append(userMessage(testRecID1, "instruction"))
	if _, _, err := child.Flush(context.Background()); err == nil {
		t.Fatal("the first flush replaced a file it did not create")
	}
	if got := string(mustRead(t, path)); got != "someone else's bytes" {
		t.Fatalf("file = %q, want its bytes kept", got)
	}
}

func seedChildAgents(t *testing.T, rootPath string) string {
	t.Helper()
	folder := mkdir(t, strings.TrimSuffix(rootPath, ".json")+".children")
	writeFile(t, filepath.Join(folder, childInvocation+".json"), listSessionDoc("/home/u/proj", "2026-05-25T12:00:00.000Z"))
	writeFile(t, filepath.Join(folder, otherChildInvocation+".json"), `{"type":"metadata","metada`)
	writeFile(t, filepath.Join(folder, ".tmp-0123abcd"), "half")
	return folder
}

func gone(path string) bool {
	_, err := os.Lstat(path)
	return os.IsNotExist(err)
}

func fileNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names
}
