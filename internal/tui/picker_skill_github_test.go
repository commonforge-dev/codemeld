package tui

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"

	"codemeld.dev/codemeld/internal/skills"
)

const (
	githubLink    = "https://github.com/octo/tools/tree/release/v1/%5Bred%5Dset"
	githubRefused = "codemeld accepts only links like https://github.com/owner/repo and https://github.com/owner/repo/tree/ref/folder"
)

var githubConsent = []string{
	"Repository: octo/tools", "Branch, tag or commit, then folder: release/v1/[red]set", "Connects to: api.github.com and codeload.github.com",
	"Finding the branch, tag or commit can send GitHub the beginning of the folder path.",
	"GitHub sends the archive of the whole repository, even when the link names one folder.",
	"Cancel", "Download",
}

type githubFixture struct {
	*installFixture
	requests []skills.GitHubDisclosure
}

func newGitHubFixture(t *testing.T, set skills.Set) *githubFixture {
	t.Helper()
	f := &githubFixture{installFixture: &installFixture{
		skillFixture: newSkillsPickerFixture(t, set, SkillsView{GlobalRoot: installGlobal, ProjectRoot: installProject}),
		conflicts:    map[string]string{}, refused: map[skills.Layer]error{},
	}}
	f.p = f.openSkills()
	f.a.OfferSkillDownload(func(request skills.GitHubRequest, _ skills.GitHubConsent, failed func([]string)) (func(), error) {
		if f.busy != nil {
			return nil, f.busy
		}
		f.requests, f.failed = append(f.requests, request.Disclosure()), failed
		return func() { f.stops++ }, nil
	})
	return f
}

func (f *githubFixture) openLink(link string) {
	f.t.Helper()
	f.p.list.SetCurrentItem(slices.Index(f.p.rows, installGitHubRow))
	f.press(tcell.KeyEnter)
	f.typeText(link)
	f.press(tcell.KeyEnter)
}

func (f *githubFixture) approve() { f.press(tcell.KeyDown, tcell.KeyEnter) }

func (f *githubFixture) wantDefaultColors(page string) {
	f.t.Helper()
	cells, width, height := drawPrimitive(f.t, f.a.pages.GetPage(page), 200, 30).GetContents()
	for y := 1; y < height-1; y++ {
		for x := 1; x < width-1; x++ {
			if fg, _, _ := cells[y*width+x].Style.Decompose(); fg != tcell.ColorDefault && strings.TrimSpace(string(cells[y*width+x].Runes)) != "" {
				f.t.Fatalf("%s draws %q at %d,%d in %v, want the terminal default", page, string(cells[y*width+x].Runes), x, y, fg)
			}
		}
	}
}

func TestSkillGitHub_NothingStartsWithoutAFreshYes(t *testing.T) {
	notes := skills.Skill{Name: "notes", Layer: skills.Global, Folder: installGlobal + "/notes"}
	for name, tc := range map[string]struct {
		set  skills.Set
		keys []tcell.Key
	}{
		"empty":     {skills.Set{}, []tcell.Key{tcell.KeyDown}},
		"disabled":  {skills.Set{Fatal: true, Installed: []skills.Skill{notes}}, []tcell.Key{tcell.KeyUp, tcell.KeyUp}},
		"populated": {skills.Set{Loaded: []skills.Skill{notes}, Installed: []skills.Skill{notes}}, []tcell.Key{tcell.KeyUp, tcell.KeyUp}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGitHubFixture(t, tc.set)
			f.a.input.SetText("draft")
			records := len(f.store.Records())
			f.press(tc.keys...)
			f.press(tcell.KeyEnter)
			field := f.p.install.field
			f.wantPage("after choosing the row", skillsInstallPage, field)
			f.typeText(githubLink)
			wantRows(t, "the link", f.drawnRows(skillsInstallPage), "Link: "+githubLink)
			f.wantDefaultColors(skillsInstallPage)

			for _, decline := range []tcell.Key{tcell.KeyEnter, tcell.KeyEscape} {
				f.press(tcell.KeyEnter)
				wantRows(t, "the consent", f.drawnRows(skillsDownloadPage), githubConsent...)
				f.press(decline)
				f.wantPage("after declining", skillsInstallPage, field)
				if len(f.requests) != 0 || field.GetText() != githubLink {
					t.Fatalf("declining started %+v and left %q", f.requests, field.GetText())
				}
			}
			f.press(tcell.KeyEnter)
			f.wantDefaultColors(skillsDownloadPage)
			f.press(tcell.KeyUp, tcell.KeyEnter)
			if len(f.requests) != 0 {
				t.Fatal("Enter on a line of text started a download")
			}
			f.press(tcell.KeyEscape)

			f.busy = errors.New("not available while a turn is running")
			f.press(tcell.KeyEnter)
			f.approve()
			wantRows(t, "a busy start", f.drawnRows(skillsInstallPage), "Link: "+githubLink, "not available while a turn is running")
			f.busy = nil
			for attempt := 1; attempt <= 2; attempt++ {
				f.press(tcell.KeyEnter)
				wantRows(t, "the consent of a retry", f.drawnRows(skillsDownloadPage), githubConsent...)
				if len(f.requests) != attempt-1 {
					t.Fatalf("attempt %d started before the yes: %+v", attempt, f.requests)
				}
				f.approve()
				f.press(tcell.KeyEnter, tcell.KeyEnter)
				f.wantPage("while downloading", skillsInstallPage, field)
				wantRows(t, "while downloading", f.drawnRows(skillsInstallPage), "Link: "+githubLink, "downloading…")
				if len(f.requests) != attempt || f.requests[attempt-1].Owner != "octo" || f.requests[attempt-1].Repo != "tools" || f.requests[attempt-1].Tree != "release/v1/[red]set" {
					t.Fatalf("attempt %d started %+v, want the shown request once", attempt, f.requests)
				}
				f.failed([]string{"Nothing was installed: \x1b[31m[red]gone", "Cleanup failed: /tmp/[::b]left"})
				wantRows(t, "after a failure", f.drawnRows(skillsInstallPage), "Link: "+githubLink,
					`Nothing was installed: \x1B[31m[red]gone`, "Cleanup failed: /tmp/[::b]left")
			}

			f.press(tcell.KeyEscape)
			f.wantPage("Esc from the link", skillsPickerPage, f.p.list)
			if f.p.selected != installGitHubRow || f.stops != 0 {
				t.Fatalf("Esc left %+v selected and stopped %d downloads", f.p.selected, f.stops)
			}
			f.press(tcell.KeyEscape)
			if got := f.a.input.GetText(); got != "draft" || f.a.panelOpen || f.a.app.GetFocus() != f.a.input {
				t.Fatalf("after closing: input %q, panelOpen %v, focus %T", got, f.a.panelOpen, f.a.app.GetFocus())
			}
			if len(f.sent)+len(f.plain) != 0 || len(f.store.Records()) != records || strings.Contains(f.a.TranscriptText(), "octo") {
				t.Fatalf("sent %q %q, %d records (want %d), transcript %q", f.sent, f.plain, len(f.store.Records()), records, f.a.TranscriptText())
			}
		})
	}
}

func TestSkillGitHub_NamesTheDefaultBranchAndRefusesOtherLinks(t *testing.T) {
	f := newGitHubFixture(t, skills.Set{})
	f.openLink("https://github.com/octo/tools")
	want := slices.Clone(githubConsent)
	want[1] = "Root folder of the default branch"
	wantRows(t, "the consent for a bare link", f.drawnRows(skillsDownloadPage), want...)
	f.press(tcell.KeyEscape, tcell.KeyEscape)
	for name, link := range map[string]string{
		"nothing": "", "prefix": "install https://github.com/octo/tools", "quotes": `"https://github.com/octo/tools"`,
		"http": "http://github.com/octo/tools", "ssh": "ssh://git@github.com/octo/tools",
		"lookalike host": "https://github.com.evil.example/octo/tools", "subdomain": "https://www.github.com/octo/tools",
		"port": "https://github.com:443/octo/tools", "credentials": "https://user:pass@github.com/octo/tools",
		"query": "https://github.com/octo/tools?tab=readme", "fragment": "https://github.com/octo/tools#readme",
		"traversal": "https://github.com/octo/tools/tree/main/../set", "encoded traversal": "https://github.com/octo/tools/tree/main/%2e%2e/set",
		"encoded separator": "https://github.com/octo/tools/tree/main/a%2Fb", "double escape": "https://github.com/octo/tools/tree/main/a%252Fb",
		"encoded control": "https://github.com/octo/tools/tree/main/a%1Bb", "empty segment": "https://github.com/octo/tools/tree/main//set",
		"no folder": "https://github.com/octo/tools/tree/main",
	} {
		f.openLink(link)
		f.wantPage(name, skillsInstallPage, f.p.install.field)
		wantRows(t, name, f.drawnRows(skillsInstallPage), strings.TrimRight("Link: "+link, " "), githubRefused)
		if len(f.requests) != 0 {
			t.Fatalf("%s started %+v", name, f.requests)
		}
		f.press(tcell.KeyEscape)
	}
}

func TestSkillGitHub_KeysReachEveryDisclosureOnANarrowScreen(t *testing.T) {
	f := newGitHubFixture(t, skills.Set{})
	f.openLink(githubLink)
	var seen string
	for range 40 {
		lines, _ := drawnLines(t, f.a.pages.GetPage(skillsDownloadPage), 24, 5)
		for _, line := range lines[1:4] {
			seen += strings.Trim(line, "║ ")
		}
		f.press(tcell.KeyUp)
	}
	for _, row := range githubConsent[:5] {
		for word := range strings.FieldsSeq(row) {
			if !strings.Contains(seen, word) {
				t.Errorf("the arrows never showed %q", word)
			}
		}
	}
}

func TestSkillGitHub_ReviewsThePinnedSourceAndGoesBackToTheLink(t *testing.T) {
	const source, commit = "octo/tools at release/v1, folder [red]set", "0123456789abcdef0123456789abcdef01234567"
	f := newGitHubFixture(t, skills.Set{})
	review := func(candidates ...skills.Candidate) {
		t.Helper()
		f.approve()
		f.a.ReviewSkillInstall(SkillInstall{
			Source: source, Commit: commit, Candidates: candidates,
			Targets: func(scope skills.Layer) ([]skills.PublishTarget, error) {
				f.scopes = append(f.scopes, scope)
				return []skills.PublishTarget{{Name: "alpha", Destination: "/" + string(scope) + "/alpha"}, {Name: "beta", Destination: "/" + string(scope) + "/beta"}}, nil
			},
			Cancel: func(func([]string)) { f.cancelled++ },
			Confirm: func(names []string, _ func([]skills.PublishOutcome, []string)) func() {
				f.confirmed = append(f.confirmed, names)
				return func() {}
			},
		})
	}
	f.openLink(githubLink)
	field := f.p.install.field
	review(stagedSkill("alpha", "alpha", "run.sh"))
	wantRows(t, "one skill", f.drawnRows(skillsInstallSelectPage), "Source: "+source, "Commit: "+commit, "Scope: project - /p/skills",
		"[ ] alpha (alpha)", "Name: alpha", "Path: alpha", "Description: Does alpha", "Destination: /project/alpha", "Files:", "  SKILL.md", "  run.sh")
	f.press(tcell.KeyEnter)
	if f.a.pages.HasPage(skillsInstallConfirmPage) || !slices.Contains(f.drawnRows(skillsInstallSelectPage), nothingSelected) {
		t.Fatal("Enter with nothing selected did not ask for a selection")
	}
	f.press(tcell.KeyEscape)
	f.wantPage("Esc from the selection", skillsInstallPage, field)
	if f.cancelled != 1 || field.GetText() != githubLink {
		t.Fatalf("Esc cancelled %d reviews and left %q", f.cancelled, field.GetText())
	}

	f.press(tcell.KeyEnter)
	f.wantPage("another try", skillsDownloadPage, f.a.app.GetFocus())
	review(stagedSkill("alpha", "alpha"), stagedSkill("beta", "beta"))
	f.moveTo("[ ] alpha (alpha)")
	f.typeText(" ")
	f.typeText("s")
	if got := f.p.install.chosen(); len(got) != 0 || !slices.Contains(f.drawnRows(skillsInstallSelectPage), "Destination: /global/alpha") {
		t.Fatalf("the other scope kept %q or the old destinations", got)
	}
	f.typeText(" ")
	f.press(tcell.KeyEnter)
	wantRows(t, "the confirmation", f.drawnRows(skillsInstallConfirmPage), "Scope: global", "Install to: /global/alpha", untrustedRow, "Cancel", "Install")
	f.press(tcell.KeyEscape)
	f.wantPage("Esc from the confirmation", skillsInstallSelectPage, f.p.install.list)
	if got := f.p.install.chosen(); !slices.Equal(got, []string{"alpha"}) {
		t.Fatalf("Esc left %q selected", got)
	}
	f.press(tcell.KeyEnter, tcell.KeyEnter)
	f.wantPage("Enter on the default Cancel", skillsPickerPage, f.p.list)
	if f.cancelled != 2 || len(f.confirmed) != 0 || len(f.requests) != 2 {
		t.Fatalf("cancelled %d, confirmed %q, downloads %d", f.cancelled, f.confirmed, len(f.requests))
	}
}

func TestSkillGitHub_ADismissedDownloadNeverReturns(t *testing.T) {
	f := newGitHubFixture(t, skills.Set{})
	f.openLink(githubLink)
	f.approve()
	f.press(tcell.KeyEscape)
	f.wantPage("Esc while downloading", skillsPickerPage, f.p.list)
	if f.stops != 1 || !slices.Contains(f.drawnRows(skillsPickerPage), "Install - cancelling…") {
		t.Fatalf("Esc stopped %d downloads with\n%s", f.stops, strings.Join(f.drawnRows(skillsPickerPage), "\n"))
	}
	late := f.failed
	f.openLink(githubLink)
	f.approve()
	late([]string{"too late"})
	if rows := strings.Join(f.drawnRows(skillsPickerPage), "\n"); strings.Contains(rows, "too late") {
		t.Fatalf("a late failure changed the list:\n%s", rows)
	}
	wantRows(t, "the newer download", f.drawnRows(skillsInstallPage), "Link: "+githubLink, "downloading…")
	f.press(tcell.KeyEscape)
	f.failed(nil)
	if !slices.Contains(f.drawnRows(skillsPickerPage), "Install - cancelled") {
		t.Fatalf("the ended download left\n%s", strings.Join(f.drawnRows(skillsPickerPage), "\n"))
	}
	cancelled := 0
	f.a.ReviewSkillInstall(SkillInstall{Cancel: func(func([]string)) { cancelled++ }})
	if f.wantPage("a review nobody waits for", skillsPickerPage, f.p.list); cancelled != 1 {
		t.Fatalf("a review nobody waits for was cancelled %d times, want 1", cancelled)
	}
}
