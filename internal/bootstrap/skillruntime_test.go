package bootstrap

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/ids"
	"codemeld.dev/codemeld/internal/mode"
	"codemeld.dev/codemeld/internal/model"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/securitystate"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/skills"
	"codemeld.dev/codemeld/internal/subagenttool"
	"codemeld.dev/codemeld/internal/tools"
	"codemeld.dev/codemeld/internal/turn"
)

type skillRuntimeHarness struct {
	global, project string
	result          *BootstrapResult
	factory         *toolRegistryFactory
	registry        *tools.Registry
	runtime         *skillRuntime
	store           *sessions.Store
	active          *model.ActiveState
	modeActive      *mode.ActiveState
	prompt          func() string
	parentTurn      *parentTurnHolder
	childDeps       subagenttool.Deps
	callers         map[string]turn.ToolDispatcher
	childID         string
}

func newSkillRuntimeHarness(t *testing.T, blocked func(global string) []permissions.BlockedEntry) *skillRuntimeHarness {
	t.Helper()
	_, home, project, active, modeActive := generalAgentFixture(t)
	settings := headlessProviderConfig()
	settings["agent_instructions"] = map[string]any{"max_file_bytes": 4096}
	cache, err := config.NewCache(settings, project, []string{SettingsPath(home)})
	if err != nil {
		t.Fatalf("config.NewCache: %v", err)
	}
	if home, err = filepath.EvalSymlinks(home); err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	h := &skillRuntimeHarness{
		global:     filepath.Join(home, ".codemeld", "skills"),
		project:    filepath.Join(project, ".codemeld", "skills"),
		factory:    &toolRegistryFactory{},
		store:      mkStore(t),
		active:     active,
		modeActive: modeActive,
		parentTurn: &parentTurnHolder{},
		childID:    ids.NewV7(),
	}
	var entries []permissions.BlockedEntry
	if blocked != nil {
		entries = blocked(h.global)
	}
	guard := securitystate.Policy{Blocked: permissions.NewBlockedPaths(home, entries)}
	turnStore := func() *sessions.Store { return h.store }
	h.result = &BootstrapResult{Home: home, LaunchDir: project, ProjectRoot: project, ToolRegistry: h.factory}
	binding := generalAgentBinding{parent: h.parentTurn, notices: &recordingNotices{}}
	h.registry, err = realizeToolRegistry(h.factory, cache, turnStore, home, project, guard, binding)
	if err != nil {
		t.Fatalf("realizeToolRegistry: %v", err)
	}
	h.runtime = &skillRuntime{result: h.result, registry: h.registry, cache: cache, turnStore: turnStore, guard: guard}
	h.prompt = newSystemPromptAssembler(h.result, modeActive, active)
	h.childDeps = binding.deps(h.registry, cache, turnStore, home, project, guard)
	h.callers = map[string]turn.ToolDispatcher{
		"parent": newProductionToolDispatcher(h.registry, &fakeDispatchRunner{}, &recordingAuthorizer{decision: allow()}, home, project, turnStore, 65536, guard),
		"child":  h.childDeps.NewDispatcher(permissions.ModeContext{Mode: "build", ChildAgent: true, ChildInvocationID: h.childID}),
	}
	return h
}

func (h *skillRuntimeHarness) scan() skills.Set {
	return skills.Load(h.result.Home, h.result.ProjectRoot, map[string]bool{"help": true}, 4096)
}

func (h *skillRuntimeHarness) dispatch(t *testing.T, caller string, args map[string]any) turn.ToolResult {
	t.Helper()
	res, err := h.callers[caller].Dispatch(t.Context(), structuredCall("c", "skill", args))
	if err != nil {
		t.Fatalf("%s skill call %v: %v", caller, args, err)
	}
	return res
}

func putRuntimeSkill(t *testing.T, root, name, header, body string) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("create skill folder: %v", err)
	}
	for file, content := range map[string]string{"SKILL.md": "---\n" + header + "---\n" + body + "\n", "extra.txt": "FILE-" + name + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", file, err)
		}
	}
}

func dropSkills(t *testing.T, path string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatalf("remove %s: %v", path, err)
	}
}

func promptSkillLines(prompt string) []string {
	_, section, ok := strings.Cut(prompt, "\n\nSkills:\n")
	if !ok {
		return nil
	}
	section, _, _ = strings.Cut(section, "\n\n")
	return strings.Split(section, "\n")[1:]
}

type wantSkills struct {
	lines  []string
	tool   bool
	bodies map[string]string
}

func (h *skillRuntimeHarness) assertSkills(t *testing.T, when string, want wantSkills) {
	t.Helper()
	for _, m := range []mode.Mode{mode.Plan, mode.Build} {
		h.modeActive.ApplyUserCommand(m)
		sel, source, _ := h.active.Current()
		h.parentTurn.publish(sel, source, string(m), h.prompt(), nil)
		child, ok := h.childDeps.Snapshot(t.Context())
		if !ok {
			t.Fatalf("%s: no child snapshot", when)
		}
		for who, prompt := range map[string]string{"parent": h.prompt(), "child": child.SystemPrompt} {
			if got := promptSkillLines(prompt); !slices.Equal(got, want.lines) {
				t.Errorf("%s: %s %s prompt lists %q, want %q", when, m, who, got, want.lines)
			}
		}
		for who, names := range map[string][]string{"parent": toolNames(newModeToolAdvertiser(h.registry, nil)(m)), "child": toolNames(child.Tools)} {
			if got := slices.Contains(names, "skill"); got != want.tool {
				t.Errorf("%s: %s %s request offers skill = %v, want %v", when, m, who, got, want.tool)
			}
		}
		if got := slices.ContainsFunc(child.Registered, func(tool tools.Tool) bool { return tool.Name() == "skill" }); got != want.tool {
			t.Errorf("%s: %s child registry holds skill = %v, want %v", when, m, got, want.tool)
		}
	}
	for caller := range h.callers {
		for _, name := range []string{"deploy", "notes"} {
			res := h.dispatch(t, caller, map[string]any{"name": name})
			body, active := want.bodies[name]
			switch {
			case active:
				if strings.Count(res.Content, "BODY-") != 1 || !strings.Contains(res.Content, body+"\n") {
					t.Errorf("%s: %s load of %s = %q, want only body %s", when, caller, name, res.Content, body)
				}
			case want.tool:
				if !strings.HasPrefix(res.Content, `no skill named "`+name+`"`) {
					t.Errorf("%s: %s load of %s = %q, want an unknown skill", when, caller, name, res.Content)
				}
			case res.Content != "no_such_tool: skill":
				t.Errorf("%s: %s load of %s = %q, want no such tool", when, caller, name, res.Content)
			}
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}

func TestSkillRuntimePrepare_ChangesPromptAndToolTogetherOnlyAtCommit(t *testing.T) {
	h := newSkillRuntimeHarness(t, nil)
	current := wantSkills{}
	h.assertSkills(t, "at launch", current)

	for _, step := range []struct {
		name   string
		change func()
		adjust func(*skills.Set)
		want   wantSkills
	}{
		{name: "first", change: func() {
			putRuntimeSkill(t, h.global, "deploy", "description: First deploy\n", "BODY-ONE")
		}, want: wantSkills{lines: []string{"- deploy: First deploy"}, tool: true, bodies: map[string]string{"deploy": "BODY-ONE"}}},
		{name: "same-name edit", change: func() {
			putRuntimeSkill(t, h.global, "deploy", "description: Second deploy\n", "BODY-TWO")
		}, want: wantSkills{lines: []string{"- deploy: Second deploy"}, tool: true, bodies: map[string]string{"deploy": "BODY-TWO"}}},
		{name: "another name", change: func() {
			dropSkills(t, filepath.Join(h.global, "deploy"))
			putRuntimeSkill(t, h.project, "notes", "description: Notes\n", "BODY-NOTES")
		}, want: wantSkills{lines: []string{"- notes: Notes"}, tool: true, bodies: map[string]string{"notes": "BODY-NOTES"}}},
		{name: "last removed", change: func() {
			dropSkills(t, h.project)
		}, want: wantSkills{}},
		{name: "back again", change: func() {
			putRuntimeSkill(t, h.global, "deploy", "description: Third deploy\n", "BODY-THREE")
		}, want: wantSkills{lines: []string{"- deploy: Third deploy"}, tool: true, bodies: map[string]string{"deploy": "BODY-THREE"}}},
		{name: "fatal", change: func() {
			if err := os.WriteFile(h.project, nil, 0o644); err != nil {
				t.Fatalf("break the project skills folder: %v", err)
			}
		}, adjust: func(set *skills.Set) {
			if !set.Fatal || len(set.Installed) != 1 || len(set.Skipped) != 1 {
				t.Fatalf("scan = %+v, want a fatal set with its inventory and diagnostic", set)
			}
			set.Loaded = slices.Clone(set.Installed)
		}, want: wantSkills{}},
		{name: "repaired", change: func() {
			dropSkills(t, h.project)
		}, want: wantSkills{lines: []string{"- deploy: Third deploy"}, tool: true, bodies: map[string]string{"deploy": "BODY-THREE"}}},
		{name: "inventory only", change: func() {}, adjust: func(set *skills.Set) {
			set.Loaded = nil
		}, want: wantSkills{}},
	} {
		step.change()
		next := h.scan()
		if step.adjust != nil {
			step.adjust(&next)
		}
		commit := h.runtime.prepare(next)
		h.assertSkills(t, step.name+" prepared", current)

		commit()
		h.assertSkills(t, step.name+" committed", step.want)
		current = step.want

		kept := next
		if kept.Fatal {
			kept.Loaded = nil
		}
		if !reflect.DeepEqual(h.result.Skills, kept) || !reflect.DeepEqual(h.factory.skills, kept) {
			t.Fatalf("%s: result holds %+v and factory %+v, want %+v", step.name, h.result.Skills, h.factory.skills, kept)
		}
	}
}

func TestSkillRuntimePrepare_ManualOnlySkillKeepsTheToolForFileReads(t *testing.T) {
	h := newSkillRuntimeHarness(t, nil)
	putRuntimeSkill(t, h.global, "release", "description: Release\ndisable-model-invocation: true\n", "BODY-RELEASE")
	putRuntimeSkill(t, h.global, "help", "description: Clashes\n", "BODY-HELP")
	putRuntimeSkill(t, h.global, "broken", "description: \"\"\n", "BODY-BROKEN")
	next := h.scan()
	next.Installed = append(next.Installed, skills.Skill{Name: "paused", Description: "Paused", Layer: skills.Global, Body: "BODY-PAUSED", ModelInvocable: true})
	putRuntimeSkill(t, h.global, "paused", "description: Paused\n", "BODY-PAUSED")
	h.runtime.prepare(next)()

	h.assertSkills(t, "manual only", wantSkills{tool: true})
	for caller := range h.callers {
		if res := h.dispatch(t, caller, map[string]any{"name": "release"}); !strings.HasPrefix(res.Content, `automatic loading of skill "release" is disabled`) {
			t.Fatalf("%s load of release = %q, want a refusal", caller, res.Content)
		}
		if res := h.dispatch(t, caller, map[string]any{"name": "release", "file": "extra.txt"}); res.Content != "FILE-release" {
			t.Fatalf("%s file read of release = %q, want the file", caller, res.Content)
		}
		for _, name := range []string{"help", "broken", "paused"} {
			for _, args := range []map[string]any{{"name": name}, {"name": name, "file": "extra.txt"}, {"name": name, "file": "SKILL.md"}} {
				if res := h.dispatch(t, caller, args); !strings.HasPrefix(res.Content, `no skill named "`+name+`" is available`) {
					t.Fatalf("%s call %v = %q, want an unknown skill", caller, args, res.Content)
				}
			}
		}
	}
}

func TestSkillRuntimePrepare_KeepsOtherToolsAndTheSkillToolsGuards(t *testing.T) {
	var secret string
	h := newSkillRuntimeHarness(t, func(global string) []permissions.BlockedEntry {
		secret = filepath.Join(global, "deploy", "secret")
		return []permissions.BlockedEntry{{Path: secret, Source: "/etc/codemeld-test/settings.yaml"}}
	})
	before := h.registry.List()
	putRuntimeSkill(t, h.global, "deploy", "description: Deploy\n", "BODY-DEPLOY")
	if err := os.Mkdir(secret, 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	for file, content := range map[string]string{"secret/key": "SECRET", "big.txt": strings.Repeat("x", 4097)} {
		if err := os.WriteFile(filepath.Join(h.global, "deploy", file), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", file, err)
		}
	}
	h.runtime.prepare(h.scan())()

	others := slices.DeleteFunc(h.registry.List(), func(tool tools.Tool) bool { return tool.Name() == "skill" })
	if len(before) == 0 || !slices.Equal(others, before) || len(h.registry.List()) != len(before)+1 {
		t.Fatalf("tools after the first skill = %v, want the same %d tools plus skill", h.registry.List(), len(before))
	}
	for caller := range h.callers {
		if res := h.dispatch(t, caller, map[string]any{"name": "deploy", "file": "secret/key"}); !res.Denied || strings.Contains(res.Content, "SECRET") {
			t.Fatalf("%s blocked read = %+v, want a denial", caller, res)
		}
		if res := h.dispatch(t, caller, map[string]any{"name": "deploy", "file": "big.txt"}); !strings.Contains(res.Content, "over the 4096-byte limit") {
			t.Fatalf("%s oversized read = %q, want the configured limit", caller, res.Content)
		}
	}

	launch := h.store
	for caller, id := range map[string]string{"parent": "", "child": h.childID} {
		h.store = mkStore(t)
		h.dispatch(t, caller, map[string]any{"name": "deploy"})
		want := []events.SkillLoaded{{Name: "deploy", Layer: "global", Via: "tool", Bytes: int64(len("BODY-DEPLOY\n")), SHA256: skillDigest("BODY-DEPLOY\n"), ChildInvocationID: id}}
		if got := diskSkillLoads(t, h.store); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s turn store skill_loaded = %+v, want %+v", caller, got, want)
		}
	}
	if got := diskSkillLoads(t, launch); len(got) != 0 {
		t.Fatalf("earlier store skill_loaded = %+v, want none", got)
	}

	dropSkills(t, h.global)
	h.runtime.prepare(h.scan())()
	if !slices.Equal(h.registry.List(), before) {
		t.Fatalf("tools after the last skill = %v, want the original %d", h.registry.List(), len(before))
	}
}

func TestSkillRuntimePrepare_InventoryAndDiagnosticsStayOutOfRequestsAndHistory(t *testing.T) {
	h := newSkillRuntimeHarness(t, nil)
	putRuntimeSkill(t, h.global, "deploy", "description: Deploy\n", "BODY-DEPLOY")
	next := h.scan()
	next.Installed = append(next.Installed, skills.Skill{Name: "zz-inactive", Description: "ZZ-INACTIVE-DESCRIPTION", Body: "ZZ-INACTIVE-BODY", Folder: "/ZZ-INACTIVE-FOLDER", ModelInvocable: true})
	next.Skipped = append(next.Skipped, skills.Skipped{Path: "/ZZ-INACTIVE-SKIPPED", Reason: skills.TooLarge})
	records := len(h.store.Records())

	h.runtime.prepare(next)()

	if got := len(h.store.Records()); got != records {
		t.Fatalf("session holds %d records after the commit, want the %d before it", got, records)
	}
	h.parentTurn.publish(model.Selection{Provider: "openai", ID: "gpt-5.5", Effort: "high"}, model.SourceProject, "build", h.prompt(), nil)
	child, ok := h.childDeps.Snapshot(t.Context())
	if !ok {
		t.Fatal("no child snapshot")
	}
	request, err := json.Marshal([]any{h.prompt(), newModeToolAdvertiser(h.registry, nil)(mode.Build), child.SystemPrompt, child.Tools})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	loaded := h.dispatch(t, "parent", map[string]any{"name": "deploy"})
	unknown := h.dispatch(t, "parent", map[string]any{"name": "nope"})
	if len(diskSkillLoads(t, h.store)) != 1 {
		t.Fatal("the active skill's load was not recorded")
	}
	session, err := os.ReadFile(h.store.Path())
	if err != nil {
		t.Fatalf("read session: %v", err)
	}
	for where, text := range map[string]string{"request": string(request), "session": string(session), "loaded skill": loaded.Content, "unknown skill": unknown.Content} {
		if strings.Contains(strings.ToLower(text), "zz-inactive") || strings.Contains(text, string(skills.TooLarge)) {
			t.Fatalf("%s carries inactive inventory or diagnostics", where)
		}
	}
}
