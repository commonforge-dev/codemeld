//go:build linux

package bootstrap

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/skills"
)

type lifecycleRun struct {
	*githubRun
	history []provider.Message
	sent    *[]provider.Request
	closed  map[string][]byte
}

func (l *lifecycleRun) check(when string, want wantSurfaces, settings, childModel string) {
	l.t.Helper()
	want.settings = []string{settings}
	l.assertSurfaces(when, want)
	reqs := l.githubRun.sent()
	*l.sent = append(*l.sent, reqs...)
	assertSkillSchema(l.t, when+", parent", reqs[0], want.turn.tool)
	assertSkillSchema(l.t, when+", child", reqs[2], want.turn.tool)
	if got := reqs[2].Model + "/" + reqs[2].Effort; got != childModel {
		l.t.Fatalf("%s: the child ran on %s, want %s", when, got, childModel)
	}
	if got := reqs[0].Messages[1:]; len(got) <= len(l.history) || len(l.history) > 0 && !reflect.DeepEqual(got[:len(l.history)], l.history) {
		l.t.Fatalf("%s: the next request rewrote the conversation sent before", when)
	}
	l.history = reqs[4].Messages[1:]
}

func (l *lifecycleRun) close() {
	l.t.Helper()
	l.app.Stop()
	session, err := os.ReadFile(l.result.Session.Path())
	if err != nil {
		l.t.Fatal(err)
	}
	l.closed[l.result.Session.Path()] = session
}

func (l *lifecycleRun) restart(project string) *lifecycleRun {
	l.t.Helper()
	l.close()
	next := startRefresh(l.t, func(next *refreshRun) {
		next.result.Home, next.global, next.settings = l.result.Home, l.global, l.settings
		next.result.ProjectRoot, next.result.LaunchDir = project, project
		next.project = filepath.Join(project, ".codemeld", "skills")
	})
	return &lifecycleRun{
		githubRun: &githubRun{installRun: &installRun{refreshRun: next, temp: l.temp, source: l.source}, hub: l.hub},
		sent:      l.sent, closed: l.closed,
	}
}

func seedLifecycle(t *testing.T, home string, projects ...string) {
	t.Helper()
	writeGlobalSettings(t, home, "discovery:\n  boundary: project-root\nmodel:\n  active:\n    provider: openai\n    id: gpt-5.5\n    effort: high\n"+
		"provider:\n  openai:\n    base_url: https://api.openai.com/v1\n    api_key: sk-test\n", 0o600)
	for _, project := range projects {
		writeProjectSettings(t, project, "model: {}\n")
		approveRoot(t, home, project)
		if err := errors.Join(ScaffoldProjectCodemeldignore(project, os.Stderr), os.MkdirAll(filepath.Join(project, "sub"), 0o755)); err != nil {
			t.Fatal(err)
		}
	}
}

func lifecycleHeadless(t *testing.T, home, project string, rounds ...func(provider.Request) []byte) (reqs []provider.Request, warnings []string) {
	t.Helper()
	script := newGeneralAgentScript(rounds...)
	defer script.install()()
	scans, scan := 0, scanSkills
	scanSkills = func(result *BootstrapResult, maxFileBytes int) skills.Set {
		scans++
		return scan(result, maxFileBytes)
	}
	defer func() { scanSkills = scan }()
	var stdout, stderr bytes.Buffer
	steps := HeadlessFreshSteps(&stderr, nil, "build")
	steps.ResolveHome = func() (string, error) { return home, nil }
	if _, err := RunHeadless(t.Context(), filepath.Join(project, "sub"), steps, NewHeadlessDriver("look around", &stdout, &stderr)); err != nil {
		t.Fatalf("codemeld run: %v\n%s", err, stderr.String())
	}
	if script.count() != len(rounds) || scans != 1 {
		t.Fatalf("codemeld run used %d provider rounds and %d scans, want %d and 1", script.count(), scans, len(rounds))
	}
	for line := range strings.Lines(stderr.String()) {
		if strings.Contains(line, "not loaded") {
			warnings = append(warnings, strings.TrimSuffix(line, "\n"))
		}
	}
	return script.requests, warnings
}

func (l *lifecycleRun) checkHeadless(when, project string, want turnSkills) {
	l.t.Helper()
	l.wantScans(when+", before codemeld run", 0)
	reqs, _ := lifecycleHeadless(l.t, l.result.Home, project, loadingRounds("deploy")...)
	l.wantScans(when+", codemeld run", 1)
	*l.sent = append(*l.sent, reqs...)
	assertSkillSchema(l.t, when+", headless parent", reqs[0], want.tool)
	assertSkillSchema(l.t, when+", headless child", reqs[2], want.tool)
	if parent, child := observedSkills(l.t, reqs); !reflect.DeepEqual(parent, want) || !reflect.DeepEqual(child, want) {
		l.t.Fatalf("%s: the headless parent saw %+v and child %+v, want %+v", when, parent, child, want)
	}
}

func TestSkillLifecycle_EveryRouteFollowsOneHomeAcrossRunsAndProjects(t *testing.T) {
	const (
		applied, changed, missing = "deploy   openai/gpt-6 at xhigh", "deploy   openai/gpt-6 at xhigh (skill changed; not applied)", "deploy   openai/gpt-6 at xhigh (skill not installed)"
		main, chosen              = "gpt-5.5/high", "gpt-6/xhigh"
		projectRow, globalRow     = "deploy (project) - ", "deploy (global) - "
	)
	other := t.TempDir()
	l := &lifecycleRun{sent: &[]provider.Request{}, closed: map[string][]byte{}, githubRun: startGitHub(t, func(r *refreshRun) {
		seedLifecycle(t, r.result.Home, r.result.ProjectRoot, other)
	})}
	first := l.result.ProjectRoot
	here := `{"` + first + `":["deploy"]}`
	l.setWidth(240)

	l.check("empty", l.noDeploy(), "(no global skills)", main)
	tools := toolNames((*l.sent)[0].Tools)

	l.put("deploy", "description: Global\n", "BODY-GLOBAL $ARGUMENTS")
	l.install(skills.Global, "deploy")
	l.wantScans("the first install", 1)
	l.check("the first install", l.activeGlobalDeploy(), "deploy   main model", main)
	var notice string
	l.onLoop(func() {
		l.app.SubmitInput("/settings")
		notice = l.app.SetSkillChildModelForTest("deploy", "openai/gpt-6 xhigh")
		l.app.HandleEsc()
		l.app.HandleEsc()
	})
	if notice != "child agents of /deploy run on openai/gpt-6 at xhigh" {
		t.Fatalf("saving the child model gave %q", notice)
	}
	l.check("a saved child model", l.activeGlobalDeploy(), applied, chosen)
	outside := filesOutsideSkills(t, l.result.Home, first, other)

	marker := filepath.Join(l.global, "deploy", "SKILL.md")
	reviewed, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	for _, edit := range []struct {
		name, text, setting, model string
		before                     wantSurfaces
		was, ran                   string
		after                      wantSurfaces
	}{
		{"an edit", "---\ndescription: Edited\n---\nBODY-EDITED $ARGUMENTS", changed, main,
			l.activeGlobalDeploy(), applied, chosen, l.deploySurfaces("Edited", "BODY-EDITED", globalRow+"active")},
		{"the edit undone", string(reviewed), applied, chosen,
			l.deploySurfaces("Edited", "BODY-EDITED", globalRow+"active"), changed, main, l.activeGlobalDeploy()},
	} {
		if err := os.WriteFile(marker, []byte(edit.text), 0o644); err != nil {
			t.Fatal(err)
		}
		l.check(edit.name+" before a rescan", edit.before, edit.was, edit.ran)
		l.wantScans(edit.name+" before a rescan", 0)
		l.rescan()
		l.wantScans(edit.name, 1)
		l.check(edit.name, edit.after, edit.setting, edit.model)
	}

	l.hub.release(githubArchive(t, githubFiles("w/set/deploy", githubSkill("deploy", "Project", "BODY-PROJECT $ARGUMENTS"))...))
	l.reviewDownload("deploy")
	l.confirm("installed: deploy - " + l.project + "/deploy")
	l.wantScans("a project copy", 1)
	l.check("a project copy", l.deploySurfaces("Project", "BODY-PROJECT", projectRow+"active", globalRow+"shadowed"), missing, main)

	masked := l.deploySurfaces("", "", projectRow+"paused", globalRow+"shadowed")
	l.pick(projectRow+"active", "Pause", "Resume", "paused")
	l.wantPauseBytes("a paused project copy", `{"global":[],"projects":`+here+`}`)
	l.check("a paused project copy", masked, missing, main)
	l.checkHeadless("a paused project copy", first, masked.turn)

	l = l.restart(first)
	l.check("a restart", masked, missing, main)

	l = l.restart(other)
	l.check("another project", l.activeGlobalDeploy(), applied, chosen)
	l.checkHeadless("another project", other, l.activeGlobalDeploy().turn)
	l.pick(globalRow+"active", "Pause", "Resume", "paused")
	l.wantPauseBytes("a paused global copy", `{"global":["deploy"],"projects":`+here+`}`)
	l.check("a paused global copy", l.deploySurfaces("", "", globalRow+"paused"), missing, main)
	l.checkHeadless("a paused global copy", other, turnSkills{loaded: noSkillTool})

	l = l.restart(first)
	l.check("back in the first project", l.deploySurfaces("", "", projectRow+"paused", globalRow+"shadowed, paused"), missing, main)
	l.pick(globalRow+"shadowed, paused", "Resume", "Pause", "shadowed")
	l.check("a resumed shadowed copy", masked, missing, main)
	l.pick(projectRow+"paused", "Resume", "Pause", "active")
	resumed := l.deploySurfaces("Project", "BODY-PROJECT", projectRow+"active", globalRow+"shadowed")
	l.check("a resumed project copy", resumed, missing, main)
	l.wantPauseBytes("a resumed project copy", `{"global":[],"projects":{}}`)
	l.checkHeadless("a resumed project copy", first, resumed.turn)

	l.open()
	l.review(projectRow + "active")
	l.confirmUninstall()
	l.awaitListResult("(project) - deleted")
	l.closeSkills()
	l.wantScans("the project copy removed", 1)
	l.check("the project copy removed", l.activeGlobalDeploy(), applied, chosen)
	l.open()
	l.review(globalRow + "active")
	l.confirmUninstall()
	l.awaitListResult("(global) - deleted")
	l.closeSkills()
	l.wantScans("the last copy removed", 1)
	l.check("the last copy removed", l.noDeploy(), missing, main)
	l.checkHeadless("the last copy removed", first, turnSkills{loaded: noSkillTool})
	l.wantCleaned("the whole lifecycle")
	if got := toolNames((*l.sent)[len(*l.sent)-10].Tools); !slices.Equal(got, tools) {
		t.Fatalf("the last turn offered %q, want the %q offered at first", got, tools)
	}

	after := filesOutsideSkills(t, l.result.Home, first, other)
	headlessSessions := filepath.Join(l.result.Home, ".codemeld", "sessions") + "/"
	for _, files := range []map[string]string{after, outside} {
		maps.DeleteFunc(files, func(path, data string) bool {
			return path == pauseFilePath(l.result.Home) || strings.HasPrefix(path, headlessSessions) || strings.HasSuffix(path, ".lock") && data == ""
		})
	}
	if !maps.Equal(after, outside) {
		t.Fatalf("files outside the skills folders changed from %q to %q", outside, after)
	}

	l.close()
	requests, err := json.Marshal(*l.sent)
	if err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{"model requests": string(requests)}
	for path, saved := range l.closed {
		now, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(now, saved) {
			t.Fatalf("a later run changed the earlier session %s (%v)", path, err)
		}
		texts[path] = string(saved)
	}
	if len(l.closed) != 4 {
		t.Fatalf("%d sessions were closed, want 4", len(l.closed))
	}
	for where, text := range texts {
		for _, private := range []string{"skills-paused", "github.com", githubCommitA, untrustedNotice, "Pause deploy", "Resume deploy", "Uninstall deploy", " - saved", " - shadowed", "installed: ", "FILE-", l.source} {
			if strings.Contains(text, private) {
				t.Errorf("%s holds %q from the skills manager", where, private)
			}
		}
	}
}

func TestSkillLifecycle_HeadlessRunsAndRestartsReadTheSameStates(t *testing.T) {
	const unknown = "no skill named \"deploy\"; available skills: notes\nexit status 1"
	globalCopy := []string{"BODY-GLOBAL", "FILE-deploy", "BODY-GLOBAL"}
	put := func(t *testing.T, root, header string) {
		putSkill(t, root, "deploy", header, "BODY-PROJECT")
	}
	for _, tc := range []struct {
		name  string
		seed  func(t *testing.T, r *refreshRun)
		rows  func(r *refreshRun) []string
		lines []string
		loads []string
		warns func(r *refreshRun) string
	}{
		{name: "a paused project copy over an active global one", seed: func(t *testing.T, r *refreshRun) {
			put(t, r.project, "description: Project\n")
			writePauseFile(t, r.result.Home, `{"global":[],"projects":{"`+r.result.ProjectRoot+`":["deploy"]}}`)
		}, rows: func(*refreshRun) []string {
			return []string{"deploy (project) - paused", "deploy (global) - shadowed", "notes (global) - active"}
		}, loads: []string{unknown, unknown, unknown}},
		{name: "a pause of another project", seed: func(t *testing.T, r *refreshRun) {
			put(t, r.project, "description: Project\n")
			writePauseFile(t, r.result.Home, `{"global":["deploy"],"projects":{"`+r.result.ProjectRoot+`/sub":["deploy"],"`+filepath.Dir(r.result.ProjectRoot)+`":["deploy"]}}`)
		}, rows: func(*refreshRun) []string {
			return []string{"deploy (project) - active", "deploy (global) - shadowed, paused", "notes (global) - active"}
		}, lines: []string{"- deploy: Project"}, loads: []string{"BODY-PROJECT", "FILE-deploy", "BODY-PROJECT"}},
		{name: "an invalid paused project copy", seed: func(t *testing.T, r *refreshRun) {
			put(t, r.project, "name: other\ndescription: Project\n")
			writePauseFile(t, r.result.Home, `{"global":[],"projects":{"`+r.result.ProjectRoot+`":["deploy"]}}`)
		}, rows: func(r *refreshRun) []string {
			return []string{"deploy (global) - active", "notes (global) - active", "Not loaded", "  " + r.project + "/deploy",
				"    declared name differs from folder name; rename the folder or the name so they match"}
		}, lines: []string{"- deploy: Global"}, loads: globalCopy, warns: func(r *refreshRun) string {
			return `"` + r.project + `/deploy" not loaded: declared name differs from folder name`
		}},
		{name: "a restricted project copy", seed: func(t *testing.T, r *refreshRun) {
			put(t, r.project, "description: Project\ndisable-model-invocation: true\n")
		}, rows: func(*refreshRun) []string {
			return []string{"deploy (project) - active", "deploy (global) - shadowed", "notes (global) - active"}
		}, loads: []string{`automatic loading of skill "deploy" is disabled`, "FILE-deploy", "BODY-PROJECT"}},
		{name: "a project skills folder that cannot be read", seed: func(t *testing.T, r *refreshRun) {
			if err := errors.Join(os.MkdirAll(filepath.Dir(r.project), 0o755), os.WriteFile(r.project, nil, 0o644)); err != nil {
				t.Fatal(err)
			}
		}, rows: func(r *refreshRun) []string {
			return []string{"deploy (global)", "notes (global)", "Not loaded", "  " + r.project, "    the skills folder could not be read"}
		}, warns: func(r *refreshRun) string {
			return `"` + r.project + `" not loaded: the skills folder could not be read`
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rounds := []func(provider.Request) []byte{callTool("skill", `{"name":"deploy"}`), callTool("skill", `{"name":"deploy","file":"extra.txt"}`),
				callTool("skill", `{"name":"deploy","file":"SKILL.md"}`), callTool("skill", `{"name":"notes"}`), finalReply("done")}
			loads, lines, tool := append(slices.Clone(tc.loads), "BODY-NOTES"), append(slices.Clone(tc.lines), "- notes: Notes"), true
			if tc.loads == nil {
				loads, lines, tool = slices.Repeat([]string{noSkillTool}, 4), nil, false
			}
			verify := func(when string, reqs []provider.Request) {
				t.Helper()
				if got := promptSkillLines(reqs[0].Messages[0].Content); !slices.Equal(got, lines) {
					t.Fatalf("%s: the prompt lists %q, want %q", when, got, lines)
				}
				assertSkillSchema(t, when, reqs[0], tool)
				for n, want := range loads {
					if got := lastToolText(reqs[n+1]); got != want && toolReply(reqs[n+1]) != want && (!strings.HasPrefix(want, "automatic") || !strings.HasPrefix(got, want)) {
						t.Fatalf("%s: lookup %d returned %q, want %q", when, n, got, want)
					}
				}
			}
			var headless []provider.Request
			var warned []string
			r := startRefresh(t, func(r *refreshRun) {
				seedLifecycle(t, r.result.Home, r.result.ProjectRoot)
				putGlobalDeploy(t)(r)
				putSkill(t, r.global, "notes", "description: Notes\n", "BODY-NOTES")
				tc.seed(t, r)
				headless, warned = lifecycleHeadless(t, r.result.Home, r.result.ProjectRoot, rounds...)
			})
			verify("codemeld run", headless)
			verify("the TUI", r.turn("look around", rounds...))
			top := r.managerRows()
			if got, want := top[slices.Index(top, "Rescan skills")+1:], tc.rows(r); !slices.Equal(got, want) {
				t.Fatalf("the list =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			want := `your global skill "deploy" is not loaded in this project`
			if tc.warns != nil {
				want = tc.warns(r)
			}
			if len(warned) != 1 || !strings.Contains(warned[0], want) {
				t.Fatalf("codemeld run warned %q, want one line with %q", warned, want)
			}
		})
	}
}

func TestSkillLifecycle_AnUnfinishedUninstallStaysOffEveryRoute(t *testing.T) {
	const unfinished, row = "deploy (project) - Uninstall not finished", "deploy (global) - "
	const missing, none = "(no global skills)", "deploy (project) - paused"
	l := &lifecycleRun{sent: &[]provider.Request{}, closed: map[string][]byte{}, githubRun: startGitHub(t, func(r *refreshRun) {
		seedLifecycle(t, r.result.Home, r.result.ProjectRoot)
		putSkill(t, r.project, "deploy", "description: Project\n", "BODY-PROJECT $ARGUMENTS")
		writePauseFile(t, r.result.Home, `{"global":[],"projects":{"`+r.result.ProjectRoot+`":["deploy"]}}`)
	})}
	project := l.result.ProjectRoot
	folder := filepath.Join(l.project, "deploy")
	marker, err := os.ReadFile(filepath.Join(folder, "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	unblock := blockDeletion(t, folder)
	l.widen()
	l.open()
	l.review(none)
	l.confirmUninstall()
	l.await("the partial result", func(frame string) bool {
		rows := boxRows(frame, "skill")
		return len(rows) > 0 && strings.HasPrefix(rows[0], "Uninstall deploy (project) - partly done")
	})
	l.closeDetails()
	l.wantScans("a partial deletion", 1)
	if left, err := os.ReadFile(filepath.Join(folder, "SKILL.md.uninstalling")); err != nil || !bytes.Equal(left, marker) {
		t.Fatalf("SKILL.md.uninstalling holds %q (%v), want the original SKILL.md", left, err)
	}
	l.wantGone("a partial deletion", filepath.Join(folder, "SKILL.md"))

	off := l.deploySurfaces("", "", unfinished)
	l.check("the only copy", off, missing, "gpt-5.5/high")
	l.checkHeadless("the only copy", project, off.turn)
	l = l.restart(project)
	l.check("the only copy after a restart", off, missing, "gpt-5.5/high")

	putGlobalDeploy(t)(l.refreshRun)
	l.rescan()
	l.wantScans("a global copy", 1)
	on := l.activeGlobalDeploy()
	on.manager = append(on.manager[:5:5], unfinished, row+"active")
	l.check("a global copy", on, "deploy   main model", "gpt-5.5/high")
	l.checkHeadless("a global copy", project, on.turn)
	l.pick(row+"active", "Pause", "Resume", "paused")
	paused := l.deploySurfaces("", "", unfinished, row+"paused")
	l.check("a paused global copy", paused, missing, "gpt-5.5/high")
	l.checkHeadless("a paused global copy", project, paused.turn)

	unblock()
	l = l.restart(project)
	l.widen()
	l.open()
	l.choose(unfinished)
	l.awaitDetailsKeys("u: Uninstall", "Name: deploy", "Scope: project", "Status: Uninstall not finished", "File: "+folder+"/SKILL.md.uninstalling")
	l.pressUninstall()
	l.awaitReview()
	l.confirmUninstall()
	l.awaitListResult("(project) - deleted")
	l.closeSkills()
	l.wantScans("the finished uninstall", 1)
	l.wantGone("the finished uninstall", folder)
	l.wantPauseBytes("the finished uninstall", `{"global":["deploy"],"projects":{}}`)
	l.check("the finished uninstall", l.deploySurfaces("", "", row+"paused"), missing, "gpt-5.5/high")
}
