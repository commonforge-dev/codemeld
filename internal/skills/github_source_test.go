package skills

import (
	"slices"
	"strings"
	"testing"
)

func sourceParse(t *testing.T, link string) GitHubRequest {
	t.Helper()
	r, err := ParseGitHubSource(link)
	if err != nil {
		t.Fatalf("ParseGitHubSource(%q): %v", link, err)
	}
	return r
}

func TestParseGitHubSource_DisclosesWhatTheLinkNames(t *testing.T) {
	for link, want := range map[string][3]string{
		"https://github.com/Octo-Org/my.skills_1":                    {"Octo-Org", "my.skills_1", ""},
		"https://github.com/octo/skills/tree/main/pdf":               {"octo", "skills", "main/pdf"},
		"https://github.com/octo/skills/tree/release/v1/.claude/pdf": {"octo", "skills", "release/v1/.claude/pdf"},
		"https://github.com/octo/tree/tree/tree/tree":                {"octo", "tree", "tree/tree"},
		"https://github.com/octo/skills/tree/fix%231/my%20%5Bred%5D": {"octo", "skills", "fix#1/my [red]"},
		"https://github.com/octo/skills/tree/main/caf%C3%A9":         {"octo", "skills", "main/café"},
	} {
		got := sourceParse(t, link).Disclosure()
		if got.Owner != want[0] || got.Repo != want[1] || got.Tree != want[2] {
			t.Errorf("%s: got %q %q %q, want %q", link, got.Owner, got.Repo, got.Tree, want)
		}
		if !slices.Equal(got.Hosts, []string{"api.github.com", "codeload.github.com"}) {
			t.Errorf("%s: hosts %q", link, got.Hosts)
		}
		if len(got.Warnings) != 2 || !strings.Contains(got.Warnings[0], "beginning of the folder path") ||
			!strings.Contains(got.Warnings[1], "archive of the whole repository") {
			t.Errorf("%s: warnings %q", link, got.Warnings)
		}
	}
}

func TestParseGitHubSource_RefusesEveryOtherLink(t *testing.T) {
	hub := newFetchHub(t)
	for name, link := range map[string]string{
		"empty":                     "",
		"http":                      "http://github.com/octo/skills",
		"ssh":                       "ssh://git@github.com/octo/skills",
		"no scheme":                 "github.com/octo/skills",
		"upper-case scheme":         "HTTPS://github.com/octo/skills",
		"lookalike host":            "https://github.com.evil.example/octo/skills",
		"lookalike letter":          "https://githuḅ.com/octo/skills",
		"subdomain":                 "https://www.github.com/octo/skills",
		"other host":                "https://gitlab.com/octo/skills",
		"trailing-dot host":         "https://github.com./octo/skills",
		"userinfo":                  "https://user:pass@github.com/octo/skills",
		"host as userinfo":          "https://github.com@evil.example/octo/skills",
		"port":                      "https://github.com:443/octo/skills",
		"empty query":               "https://github.com/octo/skills?",
		"query":                     "https://github.com/octo/skills?tab=readme",
		"tree query":                "https://github.com/octo/skills/tree/main/pdf?x=1",
		"empty fragment":            "https://github.com/octo/skills#",
		"fragment":                  "https://github.com/octo/skills/tree/main/pdf#readme",
		"quoted":                    `"https://github.com/octo/skills"`,
		"trailing quote":            `https://github.com/octo/skills/tree/main/pdf"`,
		"prefixed":                  "install https://github.com/octo/skills",
		"leading space":             " https://github.com/octo/skills",
		"trailing newline":          "https://github.com/octo/skills\n",
		"no owner":                  "https://github.com/",
		"no repo":                   "https://github.com/octo",
		"empty repo":                "https://github.com/octo/",
		"empty owner":               "https://github.com//skills",
		"trailing slash":            "https://github.com/octo/skills/",
		"tree without ref":          "https://github.com/octo/skills/tree",
		"tree without folder":       "https://github.com/octo/skills/tree/main",
		"tree with empty folder":    "https://github.com/octo/skills/tree/main/",
		"tree with empty ref":       "https://github.com/octo/skills/tree//folder",
		"blob":                      "https://github.com/octo/skills/blob/main/pdf",
		"archive":                   "https://github.com/octo/skills/archive/main/x.zip",
		"repeated separator":        "https://github.com/octo/skills/tree/main//pdf",
		"trailing folder slash":     "https://github.com/octo/skills/tree/main/pdf/",
		"dot-dot":                   "https://github.com/octo/skills/tree/main/../pdf",
		"dot":                       "https://github.com/octo/skills/tree/main/./pdf",
		"dot-dot repo":              "https://github.com/octo/..",
		"dot repo":                  "https://github.com/octo/.",
		"backslash":                 `https://github.com/octo/skills/tree/main\pdf`,
		"encoded backslash":         "https://github.com/octo/skills/tree/main/a%5Cb",
		"raw control":               "https://github.com/octo/skills/tree/main/a\x1bb",
		"encoded escape":            "https://github.com/octo/skills/tree/main/a%1B%5B31m",
		"encoded newline":           "https://github.com/octo/skills/tree/main/a%0Ab",
		"encoded C1 control":        "https://github.com/octo/skills/tree/main/a%C2%9Bb",
		"encoded direction control": "https://github.com/octo/skills/tree/main/a%E2%80%AEb",
		"encoded NUL":               "https://github.com/octo/skills/tree/main/a%00b",
		"invalid UTF-8":             "https://github.com/octo/skills/tree/main/a%FFb",
		"raw non-ASCII":             "https://github.com/octo/skills/tree/main/café",
		"raw space":                 "https://github.com/octo/skills/tree/main/a b",
		"short escape":              "https://github.com/octo/skills/tree/main/a%2",
		"bad escape":                "https://github.com/octo/skills/tree/main/a%zz",
		"encoded separator":         "https://github.com/octo/skills/tree/main/a%2Fb",
		"lower encoded separator":   "https://github.com/octo/skills/tree/main/a%2fb",
		"encoded dot-dot":           "https://github.com/octo/skills/tree/main/%2e%2e/pdf",
		"encoded dot":               "https://github.com/octo/skills/tree/main/a%2Eb",
		"double escape":             "https://github.com/octo/skills/tree/main/a%252Fb",
		"encoded letter":            "https://github.com/octo/skills/tree/main/%61",
		"encoded route":             "https://github.com/octo/skills/%74ree/main/pdf",
		"escape in repo":            "https://github.com/octo/ski%20lls",
		"owner with a dot":          "https://github.com/oc.to/skills",
		"owner of 40 characters":    "https://github.com/" + strings.Repeat("a", 40) + "/skills",
		"repo of 101 characters":    "https://github.com/octo/" + strings.Repeat("a", 101),
	} {
		got, err := ParseGitHubSource(link)
		if err == nil || got != (GitHubRequest{}) {
			t.Errorf("%s: ParseGitHubSource(%q) = %+v, %v, want a refusal", name, link, got, err)
		} else if want := "codemeld accepts only links like https://github.com/owner/repo and https://github.com/owner/repo/tree/ref/folder"; err.Error() != want {
			t.Errorf("%s: reason %q", name, err)
		}
	}
	sourceParse(t, "https://github.com/"+strings.Repeat("a", 39)+"/"+strings.Repeat("b", 100))
	hub.wantTraffic(t, nil)
}
