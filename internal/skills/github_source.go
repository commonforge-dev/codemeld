package skills

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	errSourceLink = errors.New("codemeld accepts only links like https://github.com/owner/repo and https://github.com/owner/repo/tree/ref/folder")

	sourceOwner  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,38}$`)
	sourceRepo   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	sourcePath   = regexp.MustCompile(`^(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-Fa-f]{2})+$`)
	sourceEscape = regexp.MustCompile(`%..`)
	sourcePlain  = regexp.MustCompile(`^[A-Za-z0-9._~/%-]$`)
)

// GitHubRequest is unique per parse, so consent for one request never fits another parsed from the
// same link.
type GitHubRequest struct {
	owner, repo, tree string
	parsed            *byte
}

func ParseGitHubSource(raw string) (GitHubRequest, error) {
	path, ok := strings.CutPrefix(raw, "https://github.com/")
	if !ok || !sourcePath.MatchString(path) || sourceAmbiguous(path) {
		return GitHubRequest{}, errSourceLink
	}
	parts := strings.Split(path, "/")
	for i, part := range parts {
		decoded, err := url.PathUnescape(part)
		if err != nil || !sourceSafe(decoded) {
			return GitHubRequest{}, errSourceLink
		}
		parts[i] = decoded
	}
	if len(parts) < 2 || !sourceOwner.MatchString(parts[0]) || !sourceRepo.MatchString(parts[1]) {
		return GitHubRequest{}, errSourceLink
	}
	request := GitHubRequest{owner: parts[0], repo: parts[1], parsed: new(byte)}
	switch {
	case len(parts) == 2:
	case len(parts) >= 5 && parts[2] == "tree":
		request.tree = strings.Join(parts[3:], "/")
	default:
		return GitHubRequest{}, errSourceLink
	}
	return request, nil
}

func sourceAmbiguous(path string) bool {
	for _, escape := range sourceEscape.FindAllString(path, -1) {
		if char, err := url.PathUnescape(escape); err != nil || sourcePlain.MatchString(char) {
			return true
		}
	}
	return false
}

func sourceSafe(segment string) bool {
	return segment != "" && segment != "." && segment != ".." && utf8.ValidString(segment) &&
		!strings.ContainsFunc(segment, func(r rune) bool { return r == '\\' || !unicode.IsPrint(r) })
}
