// Tests for DeleteSession: success removes the session file and its sidecar, the
// non-blocking lock-contention refusal (fserrors.InUse) leaves the file in place, and a
// missing file reports not_found. Prune's own use of the shared
// deleteSessionUnderLock core stays covered by prune_test.go.
package sessions

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/locks"
)

// TestDeleteSession_RemovesFileAndSidecar pins the DW: choosing Delete removes the
// <id>.json file (verified by reading the directory back) and the dedicated sidecar.
func TestDeleteSession_RemovesFileAndSidecar(t *testing.T) {
	dir := t.TempDir()
	path := writeTitleSession(t, dir, "", time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC))
	lockPath := ResumeLockPath(path)
	// Seed the sidecar so its removal is observable (it would otherwise be created and
	// removed within the same DeleteSession call).
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatalf("seed sidecar: %v", err)
	}

	cat, err := DeleteSession(path)
	if err != nil {
		t.Fatalf("DeleteSession error = %v (cat %q)", err, cat)
	}
	if cat != "" {
		t.Errorf("DeleteSession cat = %q, want empty on success", cat)
	}
	if _, serr := os.Stat(path); !os.IsNotExist(serr) {
		t.Errorf("session file still present after delete (stat err %v)", serr)
	}
	if _, lerr := os.Stat(lockPath); !os.IsNotExist(lerr) {
		t.Errorf("sidecar lock still present after delete (stat err %v)", lerr)
	}
}

// TestDeleteSession_LockContendedRefuses pins the DW lock contract: deleting a session
// whose resume lock is held by another instance is refused with fserrors.InUse and the
// file stays on disk.
func TestDeleteSession_LockContendedRefuses(t *testing.T) {
	dir := t.TempDir()
	path := writeTitleSession(t, dir, "", time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC))

	release, reason, err := locks.TryAcquire(ResumeLockPath(path))
	if reason != locks.ReasonNone || err != nil {
		t.Fatalf("precondition: could not hold sidecar lock (reason %q, err %v)", reason, err)
	}
	t.Cleanup(release)

	cat, derr := DeleteSession(path)
	if derr == nil {
		t.Fatal("DeleteSession on a held lock returned nil error, want refusal")
	}
	if cat != fserrors.InUse {
		t.Errorf("DeleteSession cat = %q, want %q on contention", cat, fserrors.InUse)
	}
	if _, serr := os.Stat(path); serr != nil {
		t.Errorf("session file removed despite contention: %v", serr)
	}
}

// TestDeleteSession_MissingFileReportsNotFound covers the unlink-failure category for a
// file that vanished before the delete.
func TestDeleteSession_MissingFileReportsNotFound(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, titleTestID+".json")
	cat, err := DeleteSession(missing)
	if err == nil {
		t.Fatal("DeleteSession on a missing file returned nil error")
	}
	if cat != fserrors.NotFound {
		t.Errorf("DeleteSession cat = %q, want %q for a missing file", cat, fserrors.NotFound)
	}
}

func TestDeleteSession_RemovesTheChildAgentsFolder(t *testing.T) {
	path := writeTitleSession(t, t.TempDir(), "", time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC))
	folder := seedChildAgents(t, path)

	if cat, err := DeleteSession(path); err != nil || cat != "" {
		t.Fatalf("DeleteSession = %q, %v, want success", cat, err)
	}
	if !gone(path) || !gone(folder) {
		t.Fatalf("root gone = %v, children folder gone = %v, want both removed", gone(path), gone(folder))
	}
}

func TestDeleteSession_LockContendedKeepsTheChildAgentsFolder(t *testing.T) {
	path := writeTitleSession(t, t.TempDir(), "", time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC))
	folder := seedChildAgents(t, path)
	release, reason, err := locks.TryAcquire(ResumeLockPath(path))
	if reason != locks.ReasonNone || err != nil {
		t.Fatalf("precondition: could not hold sidecar lock (reason %q, err %v)", reason, err)
	}
	t.Cleanup(release)

	if cat, err := DeleteSession(path); err == nil || cat != fserrors.InUse {
		t.Fatalf("DeleteSession = %q, %v, want %q", cat, err, fserrors.InUse)
	}
	if gone(path) || len(fileNames(t, folder)) != 3 {
		t.Fatalf("root gone = %v, children = %v, want both intact", gone(path), fileNames(t, folder))
	}
}

func TestDeleteSession_UnlinksSymlinksWithoutFollowingThem(t *testing.T) {
	for name, plant := range map[string]func(t *testing.T, folder, outside string){
		"in place of the folder": func(t *testing.T, folder, outside string) { symlink(t, outside, folder) },
		"inside the folder": func(t *testing.T, folder, outside string) {
			symlink(t, outside, filepath.Join(mkdir(t, folder), "linked"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeTitleSession(t, t.TempDir(), "", time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC))
			outside := t.TempDir()
			writeFile(t, filepath.Join(outside, "keep.txt"), "keep")
			folder := strings.TrimSuffix(path, ".json") + ".children"
			plant(t, folder, outside)

			if cat, err := DeleteSession(path); err != nil {
				t.Fatalf("DeleteSession = %q, %v, want success", cat, err)
			}
			if !gone(path) || !gone(folder) {
				t.Fatalf("root gone = %v, children entry gone = %v, want both removed", gone(path), gone(folder))
			}
			if got := string(mustRead(t, filepath.Join(outside, "keep.txt"))); got != "keep" {
				t.Fatalf("outside file = %q, want it untouched", got)
			}
		})
	}
}

func TestDeleteSession_UnremovableChildAgentsFolderKeepsTheRootForARetry(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses directory mode bits; unlink failure unobservable")
	}
	path := writeTitleSession(t, t.TempDir(), "", time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC))
	folder := seedChildAgents(t, path)
	if err := os.Chmod(folder, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(folder, 0o700) })

	if cat, err := DeleteSession(path); err == nil || cat != fserrors.PermissionDenied {
		t.Fatalf("DeleteSession = %q, %v, want %q", cat, err, fserrors.PermissionDenied)
	}
	if gone(path) || gone(folder) {
		t.Fatalf("root gone = %v, children folder gone = %v, want both kept", gone(path), gone(folder))
	}

	if err := os.Chmod(folder, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if cat, err := DeleteSession(path); err != nil {
		t.Fatalf("retried DeleteSession = %q, %v, want success", cat, err)
	}
	if !gone(path) || !gone(folder) {
		t.Fatalf("after the retry: root gone = %v, children folder gone = %v, want both removed", gone(path), gone(folder))
	}
}
