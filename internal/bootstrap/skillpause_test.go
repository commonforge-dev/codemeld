package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"codemeld.dev/codemeld/internal/mode"
	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/skills"
)

const (
	pauseUnreadable = "the skill pause file could not be read; no skills are loaded until it is fixed or removed"
	pauseInvalid    = "the skill pause file is not valid; no skills are loaded until it is fixed or removed"
)

func pauseFilePath(home string) string {
	return filepath.Join(home, ".codemeld", "skills-paused.json")
}

func writePauseFile(t *testing.T, home, content string) {
	t.Helper()
	path := pauseFilePath(home)
	if err := errors.Join(os.RemoveAll(path), os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(content), 0o600)); err != nil {
		t.Fatalf("write the pause file: %v", err)
	}
}

func pauseSkill(t *testing.T, result *BootstrapResult, layer skills.Layer, name string, paused bool) {
	t.Helper()
	changed, err := skills.SetPaused(result.Home, result.ProjectRoot, skills.Skill{Name: name, Layer: layer}, paused)
	if err != nil || !changed {
		t.Fatalf("SetPaused(%s %s, %v) = %v, %v; want a saved change", layer, name, paused, changed, err)
	}
}

func assertNoPauseText(t *testing.T, result *BootstrapResult, reqs []provider.Request, transcript string) {
	t.Helper()
	requests, err := json.Marshal(reqs)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	session, err := os.ReadFile(result.Session.Path())
	if err != nil {
		t.Fatalf("read session: %v", err)
	}
	for where, text := range map[string]string{"model requests": string(requests), "session": string(session), "transcript": transcript} {
		for _, private := range []string{"pause file", "skills-paused", "pause_state", "ZZ-SECRET"} {
			if strings.Contains(text, private) {
				t.Errorf("the %s holds %q from the pause file diagnostic", where, private)
			}
		}
	}
}

func TestStartTUISkillPauses_ApplyAtLaunchAndOnRescan(t *testing.T) {
	r := startRefresh(t, func(r *refreshRun) {
		putSkill(t, r.global, "deploy", "description: Global\n", "BODY-GLOBAL $ARGUMENTS")
		pauseSkill(t, r.result, skills.Global, "deploy", true)
	})
	surfaces := func(rows []string, description, body string) wantSurfaces {
		want := wantSurfaces{
			manager: slices.Concat([]string{"Global: " + r.global, "Project: " + r.project, "Install from folder", "Install from GitHub", "Rescan skills"}, rows),
			tab:     "/dep", settings: []string{"(no global skills)"}, turn: turnSkills{loaded: noSkillTool},
		}
		if body != "" {
			want.tab, want.sent = "/deploy ", body+" to prod"
			want.turn = turnSkills{lines: []string{"- deploy: " + description}, tool: true, loaded: body}
		}
		return want
	}
	current := surfaces([]string{"deploy (global) - paused"}, "", "")
	r.assertSurfaces("paused at launch", current)

	globalActive := surfaces([]string{"deploy (global) - active"}, "Global", "BODY-GLOBAL")
	globalActive.settings = []string{"deploy   main model"}
	both := func(project, global string) []string {
		return []string{"deploy (project) - " + project, "deploy (global) - " + global}
	}
	for _, step := range []struct {
		name   string
		change func()
		want   wantSurfaces
	}{
		{"global resumed", func() { pauseSkill(t, r.result, skills.Global, "deploy", false) }, globalActive},
		{"paused project masks global", func() {
			putSkill(t, r.project, "deploy", "description: Project\n", "BODY-PROJECT $ARGUMENTS")
			pauseSkill(t, r.result, skills.Project, "deploy", true)
		}, surfaces(both("paused", "shadowed"), "", "")},
		{"project resumed over paused global", func() {
			pauseSkill(t, r.result, skills.Global, "deploy", true)
			pauseSkill(t, r.result, skills.Project, "deploy", false)
		}, surfaces(both("active", "shadowed, paused"), "Project", "BODY-PROJECT")},
		{"resumed global is not promoted", func() {
			pauseSkill(t, r.result, skills.Project, "deploy", true)
			pauseSkill(t, r.result, skills.Global, "deploy", false)
		}, surfaces(both("paused", "shadowed"), "", "")},
	} {
		step.change()
		r.assertSurfaces(step.name+" before the rescan", current)
		r.rescan()
		current = step.want
		r.assertSurfaces(step.name, current)
	}

	putSkill(t, r.global, "notes", "description: Notes\n", "BODY-NOTES")
	r.rescan()
	reqs := r.turn("look", callTool("skill", `{"name":"deploy"}`), callTool("skill", `{"name":"deploy","file":"extra.txt"}`),
		callTool("skill", `{"name":"deploy","file":"SKILL.md"}`), callTool("skill", `{"name":"notes"}`), finalReply("done"))
	if got, want := promptSkillLines(reqs[0].Messages[0].Content), []string{"- notes: Notes"}; !slices.Equal(got, want) {
		t.Fatalf("prompt lists %q, want %q", got, want)
	}
	for _, req := range reqs[1:4] {
		if got := lastToolText(req); !strings.HasPrefix(got, `no skill named "deploy"`) {
			t.Fatalf("a paused skill beside an active one returned %q, want an unknown skill", got)
		}
	}
	if got := toolReply(reqs[4]); got != "BODY-NOTES" {
		t.Fatalf("the active skill returned %q, want its body", got)
	}
}

func TestStartTUISkillPauses_BadStateDisablesEveryRouteUntilRepaired(t *testing.T) {
	content := func(data string) func(*testing.T, string) {
		return func(t *testing.T, home string) { writePauseFile(t, home, data) }
	}
	folder := func(t *testing.T, home string) {
		path := pauseFilePath(home)
		if err := errors.Join(os.RemoveAll(path), os.MkdirAll(path, 0o755)); err != nil {
			t.Fatalf("replace the pause file with a folder: %v", err)
		}
	}
	type fault struct {
		name   string
		seed   func(t *testing.T, home string)
		reason string
	}
	for _, faults := range [][]fault{
		{
			{"invalid name", content(`{"global":["ZZ-SECRET"],"projects":{}}`), pauseInvalid},
			{"missing key", content(`{"global":[]}`), pauseInvalid},
			{"null", content(`{"global":[],"projects":null}`), pauseInvalid},
		},
		{
			{"unreadable", folder, pauseUnreadable},
			{"wrong type", content(`{"global":{},"projects":{}}`), pauseInvalid},
			{"invalid root", content(`{"global":[],"projects":{"ZZ-SECRET":["deploy"]}}`), pauseInvalid},
		},
	} {
		t.Run(faults[0].name+" at launch", func(t *testing.T) {
			r := startRefresh(t, func(r *refreshRun) {
				putSkill(t, r.global, "deploy", "description: Global\n", "BODY-GLOBAL $ARGUMENTS")
				faults[0].seed(t, r.result.Home)
			})
			state := pauseFilePath(r.result.Home)
			top := []string{"Global: " + r.global, "Project: " + r.project}
			var sent []provider.Request
			for i, f := range faults {
				if i > 0 {
					f.seed(t, r.result.Home)
					r.rescan()
				}
				before, _ := os.ReadFile(state)
				r.assertSurfaces(f.name, wantSurfaces{
					manager: append(slices.Clone(top), "No skills are active: "+f.reason, "Install from folder", "Install from GitHub", "Rescan skills", "deploy (global)", "Not loaded", "  "+state, "    "+f.reason),
					tab:     "/dep", settings: []string{"(no global skills)"}, turn: turnSkills{loaded: noSkillTool},
				})
				sent = append(sent, r.sent()...)
				if after, _ := os.ReadFile(state); !bytes.Equal(before, after) {
					t.Fatalf("%s: the pause file changed from %q to %q", f.name, before, after)
				}

				writePauseFile(t, r.result.Home, `{"global":["other"],"projects":{}}`)
				r.rescan()
				r.assertSurfaces(f.name+" repaired", wantSurfaces{
					manager: append(slices.Clone(top), "Install from folder", "Install from GitHub", "Rescan skills", "deploy (global) - active"),
					tab:     "/deploy ", sent: "BODY-GLOBAL to prod", settings: []string{"deploy   main model"},
					turn: turnSkills{lines: []string{"- deploy: Global"}, tool: true, loaded: "BODY-GLOBAL"},
				})
				sent = append(sent, r.sent()...)
			}
			var transcript string
			r.onLoop(func() { transcript = r.app.TranscriptText() })
			assertNoPauseText(t, r.result, sent, transcript)
		})
	}
}

func TestSkillPauseFailure_IsNamedWhenAChangeWasSaved(t *testing.T) {
	r := startRefresh(t, nil)
	writePauseFile(t, r.result.Home, "")
	if got, want := errorText(r.mustBegin(false).finish(true, nil)), "the change was saved, but skills are not active: "+pauseInvalid; got != want {
		t.Fatalf("finish = %q, want %q", got, want)
	}
}

func TestRunHeadlessSkillPauses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		seed   func(t *testing.T, result *BootstrapResult)
		reason string
		lines  []string
	}{
		{name: "one paused", seed: func(t *testing.T, result *BootstrapResult) { pauseSkill(t, result, skills.Global, "deploy", true) }, lines: []string{"- notes: Notes"}},
		{name: "all paused", seed: func(t *testing.T, result *BootstrapResult) {
			pauseSkill(t, result, skills.Global, "deploy", true)
			pauseSkill(t, result, skills.Project, "notes", true)
		}},
		{name: "invalid", reason: pauseInvalid, seed: func(t *testing.T, result *BootstrapResult) {
			writePauseFile(t, result.Home, `{"global":["ZZ-SECRET"],"projects":{}}`)
		}},
		{name: "unreadable", reason: pauseUnreadable, seed: func(t *testing.T, result *BootstrapResult) {
			if err := os.MkdirAll(pauseFilePath(result.Home), 0o755); err != nil {
				t.Fatalf("create a folder at the pause file: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := headlessResult(t, declaredScopeDir(t), mode.NewActiveState(mode.Build, mode.SourceConfig))
			result.Home = filepath.Join(result.Home, "tab\there")
			putSkill(t, filepath.Join(result.Home, ".codemeld", "skills"), "deploy", "description: Deploy\n", "BODY-DEPLOY")
			putSkill(t, filepath.Join(result.ProjectRoot, ".codemeld", "skills"), "notes", "description: Notes\n", "BODY-NOTES")
			tc.seed(t, result)

			var reqs []provider.Request
			client := &stubTurnClient{fn: func(_ context.Context, req provider.Request) (provider.Response, error) {
				reqs = append(reqs, req)
				return provider.Response{Stream: newStream(contentChunk("done"), finishChunk("stop"))}, nil
			}}
			defer swapTurnProviderClient(func(provider.ClientConfig) provider.Client { return client })()
			var stdout, stderr bytes.Buffer
			if err := NewHeadlessDriver("hello", &stdout, &stderr).Run(context.Background(), result); err != nil || stdout.String() != "done\n" {
				t.Fatalf("Run = %v with stdout %q; want a completed run", err, stdout.String())
			}

			var got []string
			for line := range strings.Lines(stderr.String()) {
				if strings.Contains(line, "skill") {
					got = append(got, line)
				}
			}
			var want []string
			if tc.reason != "" {
				want = []string{`skill pause file "` + strings.ReplaceAll(pauseFilePath(result.Home), "\t", " ") + `" not loaded: ` + tc.reason + "\n"}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("stderr lines about skills = %q, want %q", got, want)
			}
			if lines := promptSkillLines(reqs[0].Messages[0].Content); !slices.Equal(lines, tc.lines) {
				t.Fatalf("prompt lists %q, want %q", lines, tc.lines)
			}
			if offered := slices.Contains(toolNames(reqs[0].Tools), "skill"); offered != (tc.lines != nil) {
				t.Fatalf("the skill tool was offered = %v, want %v", offered, tc.lines != nil)
			}
			assertNoPauseText(t, result, reqs, "")
		})
	}
}
