package testsupport

import (
	"os"
	"path/filepath"
	"testing"
)

// ContainmentTree lays home and a scratch directory out as siblings, so the walk up from a
// path under the scratch directory stops at home's parent.
type ContainmentTree struct {
	Home  string
	Tmp   string
	Run   string
	Entry string
}

func NewContainmentTree(t *testing.T) ContainmentTree {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve temp root: %v", err)
	}
	tree := ContainmentTree{Home: filepath.Join(root, "home", "user"), Tmp: filepath.Join(root, "tmp")}
	tree.Run = filepath.Join(tree.Tmp, "codemeld-g2430-audit.RtAY58")
	tree.Entry = filepath.Join(tree.Run, "id-ssh")
	if err := os.MkdirAll(tree.Home, 0o755); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(tree.Run, 0o755); err != nil {
		t.Fatalf("mkdir run: %v", err)
	}
	if err := os.WriteFile(tree.Entry, nil, 0o644); err != nil {
		t.Fatalf("write entry: %v", err)
	}
	return tree
}
