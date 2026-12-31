//go:build linux

package bootstrap

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"

	"codemeld.dev/codemeld/internal/skills"
)

type bothSources struct {
	*githubRun
	fromGitHub bool
	fetches    int
}

func startBothSources(t *testing.T, source string, seed func(r *refreshRun)) *bothSources {
	t.Helper()
	b := &bothSources{githubRun: startGitHub(t, seed), fromGitHub: source == "GitHub"}
	b.onLoop(func() { b.screen.SetSize(560, 40) })
	return b
}

func (b *bothSources) offer(trees map[string]map[string]string) {
	b.t.Helper()
	if b.fromGitHub {
		var entries []githubEntry
		for _, folder := range slices.Sorted(maps.Keys(trees)) {
			entries = append(entries, githubFiles(filepath.Join("w/set", folder), trees[folder])...)
		}
		b.hub.release(githubArchive(b.t, append(entries, githubFiles("w/elsewhere", githubSkill("elsewhere", "Not asked for", "BODY-OTHER"))...)...))
		return
	}
	dropSkills(b.t, b.source)
	for folder, files := range trees {
		for path, data := range under(filepath.Join(b.source, folder), files) {
			if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(data), 0o755)); err != nil {
				b.t.Fatal(err)
			}
		}
	}
}

func (b *bothSources) wantFetches(when string) {
	b.t.Helper()
	b.hub.wantTraffic(when, slices.Repeat(githubReleaseGets(), b.fetches)...)
}

func (b *bothSources) openReview() []string {
	b.t.Helper()
	if !b.fromGitHub {
		b.read("~/s")
		rows := b.box(chooseBox, "Source: "+b.source)
		b.wantFetches("reading a folder")
		return rows
	}
	b.askFor(githubLink)
	for range 2 {
		b.box(consentBox, "Repository: octo/tools", "Connects to: api.github.com and codeload.github.com", "Cancel", "Download")
		b.press(tcell.KeyEnter)
		b.awaitBox(linkBox, "Link: "+githubLink)
		b.wantFetches("the default answer to the download question")
		b.press(tcell.KeyEnter)
	}
	b.approve()
	rows := b.box(chooseBox, "Source: "+githubSource, "Commit: "+githubCommitA)
	b.fetches++
	b.wantFetches("one approved download")
	return rows
}

func (b *bothSources) wantPrivate(history []string) {
	b.t.Helper()
	sent := b.turn("anything new?", finalReply("no"))
	if b.fromGitHub {
		b.assertUnseen(sent)
	} else {
		var transcript string
		b.onLoop(func() { transcript = b.app.TranscriptText() })
		b.assertPrivate(sent, transcript)
	}
	if got := toolNames(sent[0].Tools); !slices.Equal(slices.DeleteFunc(got, func(name string) bool { return name == "skill" }), history) {
		b.t.Fatalf("the tools became %q, want %q and skill", got, history)
	}
}

func TestSkillInstallRegression_BothSourcesFollowOneReview(t *testing.T) {
	const pauses = `{"global":["other"],"projects":{"/work/else":["alpha"]}}`
	for _, source := range []string{"folder", "GitHub"} {
		t.Run(source, func(t *testing.T) {
			b := startBothSources(t, source, func(r *refreshRun) {
				putSkill(t, r.global, "delta", "description: Global\n", "BODY-GLOBAL")
				putSkill(t, r.project, "kept", "description: Kept\n", "BODY-KEPT")
				writePauseFile(t, r.result.Home, pauses)
			})
			tools := toolNames(b.turn("hello", finalReply("ok"))[0].Tools)
			tools = slices.DeleteFunc(tools, func(name string) bool { return name == "skill" })
			dest := func(name string) string { return filepath.Join(b.project, name) }
			trees := map[string]map[string]string{}
			for _, name := range []string{"alpha", "beta", "delta", "epsilon", "help", "kept", "zeta", "x/twin", "y/twin"} {
				trees[name] = githubSkill(filepath.Base(name), "About "+filepath.Base(name), "BODY-NEW")
			}
			trees["broken"] = map[string]string{"SKILL.md": "no front matter"}
			b.offer(trees)
			before := b.userFiles()
			records := slices.Clone(b.result.Session.Records())

			rows := b.openReview()
			listed := []string{
				"Scope: project - " + b.project,
				"[ ] alpha (alpha)", "[ ] beta (beta)", "    broken (broken) - invalid: SKILL.md front matter is invalid",
				"[ ] delta (delta)", "[ ] epsilon (epsilon)", "    help (help) - invalid: /help is a built-in command; rename the skill folder and its name",
				"    kept (kept) - conflict: destination exists", "    twin (x/twin) - invalid: duplicate name", "    twin (y/twin) - invalid: duplicate name",
				"[ ] zeta (zeta)",
			}
			if at := slices.Index(rows, listed[0]); at < 0 || len(rows) < at+len(listed) || !slices.Equal(rows[at:at+len(listed)], listed) {
				t.Fatalf("the review lists\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(listed, "\n"))
			}
			b.press(tcell.KeyEnter)
			b.box(chooseBox, "Select at least one skill with Space first.")
			b.toggle("alpha")
			b.box(chooseBox, "Name: alpha", "Path: alpha", "Description: About alpha", "Destination: "+dest("alpha"), "  SKILL.md (executable)", "  extra.txt (executable)", "  scripts/deep/run.sh (executable)")
			b.toggle("delta")
			b.box(chooseBox, "Destination: "+dest("delta"), "Shadowing: hides the global copy in this project: "+b.global+"/delta")
			b.toggle("beta", "epsilon")
			b.press(tcell.KeyEnter)
			confirmation := []string{"Scope: project", "Install to: " + dest("alpha"), "Install to: " + dest("beta"), "Install to: " + dest("delta"), "Install to: " + dest("epsilon"), "Includes 12 executable files.", untrustedNotice, "Cancel", "Install"}
			b.awaitBox(confirmBox, confirmation...)
			b.press(tcell.KeyEnter)
			b.box("skills")
			b.closeSkills()
			b.wantNothing("the default answer to the install question", before)
			if _, err := os.Lstat(pauseFilePath(b.result.Home) + ".lock"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a cancelled review left the pause lock file (%v)", err)
			}

			b.openReview()
			b.toggle("alpha", "beta", "delta", "epsilon")
			b.press(tcell.KeyEnter)
			b.awaitBox(confirmBox, confirmation...)
			b.offer(map[string]map[string]string{"alpha": githubSkill("alpha", "Changed", "BODY-CHANGED")})
			if err := os.Symlink("/nowhere/at/all", dest("beta")); err != nil {
				t.Fatal(err)
			}
			onInstallRename(t, func(name string, rename func() error) error {
				if name == "epsilon" {
					return errors.New("ZZ-DISK full")
				}
				if _, published := trees[name]; !published || name == "beta" {
					return rename()
				}
				if _, err := os.Lstat(dest(name)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s was there before it was published whole (%v)", name, err)
				}
				err := rename()
				for path, want := range under(dest(name), trees[name]) {
					if data, readErr := os.ReadFile(path); readErr != nil || string(data) != want {
						t.Errorf("%s appeared without its reviewed bytes: %q, %v", path, data, readErr)
					}
				}
				return err
			})
			got := b.confirmInstall()
			want := []string{
				"installed: alpha - " + dest("alpha"), "skipped: beta - " + dest("beta") + " - destination exists",
				"skipped: broken - broken - SKILL.md front matter is invalid", "installed: delta - " + dest("delta"),
				"failed: epsilon - " + dest("epsilon") + " - ", "skipped: help - help - /help is a built-in command; rename the skill folder and its name",
				"skipped: kept - " + dest("kept") + " - destination exists", "skipped: twin - x/twin - duplicate name", "skipped: twin - y/twin - duplicate name",
				"skipped: zeta - " + dest("zeta") + " - not selected",
			}
			for n := range min(len(got), len(want)) {
				if strings.HasPrefix(want[n], "failed: ") && strings.HasPrefix(got[n], want[n]) && strings.HasSuffix(got[n], "ZZ-DISK full") {
					got[n] = want[n]
				}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("the results =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			b.leaveResults()
			b.wantReleased("the install")
			b.wantScans("the install", 1)
			b.wantFetches("the install")
			if target, err := os.Readlink(dest("beta")); err != nil || target != "/nowhere/at/all" {
				t.Fatalf("the dangling link became %q (%v)", target, err)
			}
			if err := os.Remove(dest("beta")); err != nil {
				t.Fatal(err)
			}
			installed := []map[string]string{before, under(dest("alpha"), trees["alpha"]), under(dest("delta"), trees["delta"])}
			b.wantUserFiles("the install", installed...)
			b.assertPauseFile("the install", pauses)
			if rows, want := b.managerRows()[5:], []string{
				"alpha (project) - active", "delta (project) - active", "delta (global) - shadowed", "kept (project) - active",
				"Not loaded", "  " + dest("beta"), "    skill folder or SKILL.md resolves outside its skills folder",
			}; !slices.Equal(rows, want) {
				t.Fatalf("the list = %q, want %q", rows, want)
			}

			b.offer(map[string]map[string]string{"gamma": githubSkill("gamma", "G", "BODY-GAMMA")})
			b.openReview()
			b.typeText("s")
			b.box(chooseBox, "Scope: global - "+b.global, "[ ] gamma (gamma)")
			b.toggle("gamma")
			b.press(tcell.KeyEnter)
			b.awaitBox(confirmBox, "Scope: global", "Install to: "+b.global+"/gamma", "Includes 3 executable files.", untrustedNotice, "Cancel", "Install")
			if err := os.WriteFile(filepath.Join(b.global, "gamma"), []byte("mine"), 0o644); err != nil {
				t.Fatal(err)
			}
			b.confirm("skipped: gamma - " + b.global + "/gamma - destination exists")
			b.wantReleased("an install that changed nothing")
			b.wantScans("an install that changed nothing", 0)
			b.wantUserFiles("an install that changed nothing", append(installed, map[string]string{filepath.Join(b.global, "gamma"): "mine"})...)

			if after := b.result.Session.Records(); !reflect.DeepEqual(after[:len(records)], records) {
				t.Fatal("installing changed earlier session records")
			}
			b.wantPrivate(tools)
		})
	}
}

func TestSkillInstallRegression_ASkillAtTheTopOfItsSource(t *testing.T) {
	for _, source := range []string{"folder", "GitHub"} {
		t.Run(source, func(t *testing.T) {
			b := startBothSources(t, source, nil)
			name, files := "s", githubSkill("s", "Whole", "BODY-WHOLE")
			files["nested/SKILL.md"] = "part of the skill, not a skill of its own"
			if b.fromGitHub {
				name, files["SKILL.md"] = "tools", githubSkill("tools", "Whole", "BODY-WHOLE")["SKILL.md"]
				b.hub.ref("heads/main", "commit", githubCommitA)
				b.hub.commit(githubCommitA, githubArchive(t, githubFiles("octo-tools-1a2b", files)...))
				b.download("https://github.com/octo/tools")
			} else {
				b.offer(map[string]map[string]string{".": files})
				b.read("~/s")
			}
			row := "[ ] " + name + " (.)"
			b.box(chooseBox, "Scope: project - "+b.project, row)
			b.typeText("s")
			b.box(chooseBox, "Scope: global - "+b.global, row)
			b.pressRow(chooseBox, row, func() { b.typeText(" ") })
			b.box(chooseBox, "[x] "+name+" (.)", "Path: .", "  nested/SKILL.md (executable)")
			b.press(tcell.KeyEnter)
			b.awaitBox(confirmBox, "Scope: global", "Install to: "+b.global+"/"+name, "Includes 4 executable files.", untrustedNotice, "Cancel", "Install")
			b.confirm("installed: " + name + " - " + b.global + "/" + name)
			b.wantReleased("the install")
			b.wantScans("the install", 1)
			b.wantUserFiles("the install", under(filepath.Join(b.global, name), files))
			set := b.result.Skills
			if len(set.Loaded) != 1 || set.Loaded[0].Name != name || set.Loaded[0].Layer != skills.Global || set.Loaded[0].Body != "BODY-WHOLE" {
				t.Fatalf("active skills = %+v, want only %s", set.Loaded, name)
			}
		})
	}
}
