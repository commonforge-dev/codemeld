package testsupport

import (
	"os"
	"path/filepath"
	"testing"
)

func SnapshotTrees(t *testing.T, roots ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			switch {
			case d.Type()&os.ModeSymlink != 0:
				target, _ := os.Readlink(path)
				out[path] = "link:" + target
			case d.IsDir():
				out[path] = "dir"
			default:
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("ReadFile(%q): %v", path, err)
				}
				out[path] = string(data)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("WalkDir: %v", err)
		}
	}
	return out
}
