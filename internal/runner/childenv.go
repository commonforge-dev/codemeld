package runner

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
)

const FixedPATH = "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin"

type ExecutableNotFoundError struct {
	Name string
}

func (e *ExecutableNotFoundError) Error() string {
	return fmt.Sprintf("executable %q not found on the lookup path", e.Name)
}

var (
	fixedTableNames = []string{"PATH", "PWD", "TMPDIR", "TERM"}

	defaultHiddenEnv = []string{
		"*TOKEN*", "*SECRET*", "*PASSWORD*", "*PASSWD*", "*CREDENTIAL*", "*API_KEY*", "*APIKEY*", "*ACCESS_KEY*", "*PRIVATE_KEY*", "*COOKIE*",
		"*_KEY", "*_PASS", "*_PW", "*_AUTH",
		"AUTH_*", "AWS_*", "AZURE_*", "GOOGLE_*", "GH_*", "GITHUB_*", "GITLAB_*", "NPM_TOKEN*", "CODEMELD_*",
	}
	credentialURL = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s/?#@:]+:[^\s/?#@]+@`)

	hiddenEnv atomic.Pointer[hiddenEnvLists]
)

type hiddenEnvLists struct{ hide, show []string }

func SetHiddenEnv(hide, show []string) {
	hiddenEnv.Store(&hiddenEnvLists{hide: slices.Clone(hide), show: slices.Clone(show)})
}

func HiddenEnvRule(name, value string, hide, show []string) (rule string, hidden bool) {
	if slices.Contains(fixedTableNames, name) {
		return "always passed", false
	}
	if p, ok := firstMatch(name, show); ok {
		return "show: " + p, false
	}
	if p, ok := firstMatch(name, defaultHiddenEnv); ok {
		return p, true
	}
	if p, ok := firstMatch(name, hide); ok {
		return "hide: " + p, true
	}
	if credentialURL.MatchString(value) {
		return "credential in value", true
	}
	return "", false
}

func firstMatch(name string, patterns []string) (string, bool) {
	i := slices.IndexFunc(patterns, func(p string) bool { return nameMatches(name, p) })
	if i < 0 {
		return "", false
	}
	return patterns[i], true
}

func nameMatches(name, pattern string) bool {
	name, pattern = strings.ToUpper(name), strings.ToUpper(pattern)
	pieces := strings.Split(pattern, "*")
	if len(pieces) == 1 {
		return name == pattern
	}
	rest, ok := strings.CutPrefix(name, pieces[0])
	if !ok {
		return false
	}
	for _, p := range pieces[1 : len(pieces)-1] {
		i := strings.Index(rest, p)
		if i < 0 {
			return false
		}
		rest = rest[i+len(p):]
	}
	return strings.HasSuffix(rest, pieces[len(pieces)-1])
}

func InheritedEnvironment(environ []string) (inherited, withheld []string) {
	at := map[string]int{}
	for _, e := range environ {
		name, _, ok := strings.Cut(e, "=")
		if !ok || name == "" {
			continue
		}
		if i, seen := at[name]; seen {
			inherited[i] = e
			continue
		}
		at[name] = len(inherited)
		inherited = append(inherited, e)
	}
	inherited = slices.DeleteFunc(inherited, func(e string) bool {
		name, value, _ := strings.Cut(e, "=")
		if slices.Contains(fixedTableNames, name) || secretEntry(name, value) {
			withheld = append(withheld, name)
			return true
		}
		return false
	})
	slices.Sort(withheld)
	return inherited, withheld
}

func WithoutSecrets(environ []string) []string {
	kept := []string{}
	for _, e := range environ {
		name, value, _ := strings.Cut(e, "=")
		if !secretEntry(name, value) {
			kept = append(kept, e)
		}
	}
	return kept
}

func secretEntry(name, value string) bool {
	var lists hiddenEnvLists
	if l := hiddenEnv.Load(); l != nil {
		lists = *l
	}
	_, hidden := HiddenEnvRule(name, value, lists.hide, lists.show)
	return hidden
}

func FixedEnvironment(_, cwd, tmpDir, lookupPath string, assignments []string) ([]string, error) {
	env := []string{"PATH=" + lookupPath, "PWD=" + cwd}
	if tmpDir != "" {
		env = append(env, "TMPDIR="+tmpDir)
	}
	env = append(env, "TERM=dumb")
	for _, a := range assignments {
		name, _, ok := strings.Cut(a, "=")
		if !ok || name == "" {
			return nil, fmt.Errorf("malformed environment assignment %q", a)
		}
		if i := slices.IndexFunc(env, func(e string) bool { return strings.HasPrefix(e, name+"=") }); i >= 0 {
			env[i] = a
			continue
		}
		env = append(env, a)
	}
	return env, nil
}

func ResolveOnPath(name, lookupPath string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	if name != "" {
		for dir := range strings.SplitSeq(lookupPath, string(os.PathListSeparator)) {
			if !filepath.IsAbs(dir) {
				continue
			}
			resolved, err := exec.LookPath(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			if info, err := os.Stat(resolved); err == nil && info.Mode().IsRegular() {
				return resolved, nil
			}
		}
	}
	return "", &ExecutableNotFoundError{Name: name}
}
