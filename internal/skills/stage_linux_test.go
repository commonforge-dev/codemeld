package skills

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestStage_RefusesMountsAndFailedMountChecks(t *testing.T) {
	for _, tc := range []struct{ failure, want error }{{unix.EXDEV, errStageMounted}, {unix.ENOSYS, unix.ENOSYS}} {
		for _, entry := range []string{"sub", "sub/x"} {
			t.Run(tc.failure.Error()+" at "+entry, func(t *testing.T) {
				l := newStageLayout(t)
				writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
				writeFile(t, filepath.Join(l.src, "sub", "x"), "x")
				s := l.mustStage(t)
				staged := s.Candidates[0].StagedPath
				stub(t, &stageOpenAt, func(dir int, name string, flags int) (int, error) {
					parent, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", dir))
					if err != nil {
						t.Fatal(err)
					}
					if path := filepath.Join(parent, name); path == filepath.Join(l.src, entry) || path == filepath.Join(staged, "sub") {
						return -1, tc.failure
					}
					return openStageBeneath(dir, name, flags)
				})
				if again, err := l.stage(t.Context()); again != nil || !errors.Is(err, tc.want) {
					t.Errorf("read: got %+v and %v, want %v", again, err, tc.want)
				}
				if err := s.Close(); !errors.Is(err, tc.want) {
					t.Errorf("remove: got %v, want %v", err, tc.want)
				}
				wantFile(t, filepath.Join(staged, "sub", "x"), "x")
			})
		}
	}
}

func TestSweepInstallFolders_RefusesALeftoverOnAnotherDevice(t *testing.T) {
	l := newStageLayout(t)
	mounted, err := os.MkdirTemp("/dev/shm", "codemeld-sweep-")
	if err != nil {
		t.Skipf("no writable /dev/shm: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(mounted) })
	var here, there unix.Stat_t
	if err := errors.Join(unix.Stat(l.tmp, &here), unix.Stat(mounted, &there)); err != nil {
		t.Fatal(err)
	}
	if here.Dev == there.Dev {
		t.Skip("/dev/shm is on the same device as the temporary folder")
	}
	writeFile(t, filepath.Join(mounted, "x"), "x")
	writeFile(t, filepath.Join(mounted, "sub", "y"), "y")
	if err := os.Chmod(filepath.Join(mounted, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	name := stageFolderPrefix + sweepID
	mkdir(t, filepath.Join(l.tmp, name))
	ordinary := filepath.Join(l.home, ".codemeld", stageFolderPrefix+"Z"+sweepID)
	writeFile(t, filepath.Join(ordinary, "x"), "x")
	before := treeOf(t, mounted)

	stub(t, &stageStatAt, func(fd int, entry string, st *unix.Stat_t, flags int) error {
		if entry == name {
			return unix.Lstat(mounted, st)
		}
		return unix.Fstatat(fd, entry, st, flags)
	})
	stub(t, &stageOpenAt, func(fd int, entry string, flags int) (int, error) {
		if entry == name {
			return unix.Open(mounted, flags, 0)
		}
		return unix.Openat(fd, entry, flags, 0)
	})
	if err := SweepInstallFolders(l.home, l.project); !errors.Is(err, errStageMounted) || !strings.Contains(err.Error(), filepath.Join(l.tmp, name)) {
		t.Errorf("got %v, want a refusal of the mounted folder", err)
	}
	if after := treeOf(t, mounted); !maps.Equal(before, after) {
		t.Errorf("the mounted folder changed:\n got %v\nwant %v", after, before)
	}
	if _, err := os.Lstat(ordinary); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the ordinary leftover was not removed: %v", err)
	}
}

func TestStage_RefusesBindMountsOnTheSameFilesystem(t *testing.T) {
	const inNamespace = "CODEMELD_TEST_STAGE_BIND_MOUNT"
	if os.Getenv(inNamespace) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), inNamespace+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Skipf("cannot create an isolated mount namespace: %v", err)
		}
		err := cmd.Wait()
		switch {
		case err != nil:
			t.Fatalf("in the mount namespace: %v\n%s", err, &out)
		case strings.Contains(out.String(), "--- SKIP: "+t.Name()):
			t.Skipf("cannot create an isolated bind mount:\n%s", &out)
		case !strings.Contains(out.String(), "--- PASS: "+t.Name()):
			t.Fatalf("the test did not run in the mount namespace:\n%s", &out)
		}
		return
	}

	l := newStageLayout(t)
	writeFile(t, filepath.Join(l.src, "SKILL.md"), valid("src"))
	writeFile(t, filepath.Join(l.src, "sub", "x"), "x")
	if err := os.Chmod(l.outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Skipf("make mounts private: %v", err)
	}
	bind := func(at string) {
		if err := unix.Mount(l.outside, at, "", unix.MS_BIND, ""); err != nil {
			t.Skipf("bind mount: %v", err)
		}
		t.Cleanup(func() {
			if err := unix.Unmount(at, unix.MNT_DETACH); err != nil {
				t.Errorf("unmount: %v", err)
			}
		})
		var below, mounted unix.Stat_t
		if err := errors.Join(unix.Stat(filepath.Dir(at), &below), unix.Stat(at, &mounted)); err != nil {
			t.Fatal(err)
		}
		if below.Dev != mounted.Dev {
			t.Fatalf("devices %d and %d, want the same", below.Dev, mounted.Dev)
		}
	}

	s := l.mustStage(t)
	bind(filepath.Join(l.src, "sub"))
	if again, err := l.stage(t.Context()); again != nil || !errors.Is(err, errStageMounted) {
		t.Errorf("read: got %+v and %v", again, err)
	}
	bind(filepath.Join(s.Candidates[0].StagedPath, "sub"))
	if err := s.Close(); err == nil {
		t.Error("Close removed a folder with a mount in it")
	}
	leftover := filepath.Join(l.home, ".codemeld", stageFolderPrefix+sweepID)
	if err := os.MkdirAll(filepath.Join(leftover, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	bind(filepath.Join(leftover, "sub"))
	if err := SweepInstallFolders(l.home, l.project); !errors.Is(err, errStageMounted) {
		t.Errorf("sweep: got %v", err)
	}
	wantFile(t, filepath.Join(l.outside, "secret"), "secret")
}
