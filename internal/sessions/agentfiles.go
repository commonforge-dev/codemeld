package sessions

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/ids"
)

const ChildAgentsDirSuffix = ".children"

func ChildAgentsDir(rootPath string) string {
	return strings.TrimSuffix(rootPath, ".json") + ChildAgentsDirSuffix
}

func NewChildAgentStore(root *Store, invocationID string) (*Store, error) {
	if !ids.IsValidV7(invocationID) {
		return nil, fmt.Errorf("sessions: invalid child agent invocation id %q", invocationID)
	}
	if root.Path() == "" {
		return NewMemoryOnly(), nil
	}
	dir := ChildAgentsDir(root.Path())
	if _, _, err := fsutil.EnsureDir(dir); err != nil {
		return nil, fmt.Errorf("sessions: create child agent folder: %w", err)
	}
	path := filepath.Join(dir, invocationID+".json")
	if _, err := os.Lstat(path); err == nil {
		return nil, fmt.Errorf("sessions: child agent file %s already exists", path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("sessions: check child agent file %s: %w", path, err)
	}
	meta := root.MetadataSnapshot()
	session := newSession(meta.Folder, meta.StartedAt, nil, "", nil)
	session.Metadata.ID = invocationID
	// New would adopt a file that appeared after the Lstat, and a later append could truncate it.
	return &Store{path: path, session: session}, nil
}

func removeChildAgents(rootPath string) (fserrors.Category, error) {
	if err := os.RemoveAll(ChildAgentsDir(rootPath)); err != nil {
		return fserrors.CategorizeErrno(err), err
	}
	return "", nil
}
