package trust

import "path/filepath"

func IgnoredStorePath(home string) string {
	return filepath.Join(home, ".codemeld", "global", "ignored-projects.yaml")
}

func IgnoredProjects(home string) ([]string, bool) {
	store, ok := loadStore(IgnoredStorePath(home))
	return store.Projects, ok
}

func SetIgnored(home, root string, ignored bool) error {
	return updateStore(IgnoredStorePath(home), root, ignored)
}
