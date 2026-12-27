package config

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var (
	shaA = strings.Repeat("0a", 32)
	shaB = strings.Repeat("b1", 32)
	shaC = strings.Repeat("c2", 32)

	reviewModel = SkillChildModel{Skill: "review-code", SHA256: shaA, Provider: "openrouter", ID: "vendor/model-1", Effort: "high"}
	docsModel   = SkillChildModel{Skill: "docs", SHA256: shaB, Provider: "openai", ID: "gpt-x", Effort: "low"}
	newReview   = SkillChildModel{Skill: "review-code", SHA256: shaC, Provider: "venice", ID: "other/model-2", Effort: "medium"}
)

const (
	skillHead = "# my settings\nsystem_one: \"off\" # keep\n\n"
	skillTail = "\n# about attribution\nattribution: false   # keep\n"
)

func skillEntry(e SkillChildModel) string {
	return "  - skill: " + e.Skill + "\n    sha256: " + e.SHA256 + "\n    provider: " + e.Provider + "\n    id: " + e.ID + "\n    effort: " + e.Effort + "\n"
}

func skillFlow(e SkillChildModel) string {
	return "{skill: " + e.Skill + ", sha256: " + e.SHA256 + ", provider: " + e.Provider + ", id: " + e.ID + ", effort: " + e.Effort + "}"
}

func checkSkillFile(t *testing.T, path, wantBody string, want []SkillChildModel) {
	t.Helper()
	if got := readMCPRewriteFile(t, path); got != wantBody {
		t.Fatalf("file =\n%s\nwant\n%s", got, wantBody)
	}
	got, err := LoadSkillChildModels(path)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("LoadSkillChildModels = %v, %v; want %v", got, err, want)
	}
	_, raw, _, err := LoadYAML(path)
	if err != nil {
		t.Fatal(err)
	}
	value, present := raw["skill_child_models"]
	if len(want) == 0 {
		if present {
			t.Fatalf("skill_child_models is still present: %v", value)
		}
		return
	}
	var wantRaw []any
	for _, e := range want {
		wantRaw = append(wantRaw, map[string]any{"skill": e.Skill, "sha256": e.SHA256, "provider": e.Provider, "id": e.ID, "effort": e.Effort})
	}
	if !reflect.DeepEqual(value, any(wantRaw)) {
		t.Fatalf("raw skill_child_models = %v, want %v", value, wantRaw)
	}
}

func TestLoadSkillChildModels(t *testing.T) {
	if got, err := LoadSkillChildModels(filepath.Join(t.TempDir(), "settings.yaml")); err != nil || len(got) != 0 {
		t.Fatalf("missing file: got %v, %v; want empty, nil", got, err)
	}
	path := writeMCPRewriteFile(t, "settings.yaml", "skill_child_models:\n"+skillEntry(reviewModel)+skillEntry(docsModel))
	if got, err := LoadSkillChildModels(path); err != nil || !slices.Equal(got, []SkillChildModel{reviewModel, docsModel}) {
		t.Fatalf("two entries: got %v, %v", got, err)
	}
	path = writeMCPRewriteFile(t, "settings.yaml", "skill_child_models:\n  - skill: docs\n")
	if got, err := LoadSkillChildModels(path); err == nil || got != nil {
		t.Fatalf("malformed entry: got %v, %v; want an error", got, err)
	}
}

func TestSetSkillChildModel_CreatesAbsentFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "global", "settings.yaml")
	if _, _, err := SetSkillChildModel(path, reviewModel); err != nil {
		t.Fatal(err)
	}
	checkSkillFile(t, path, "skill_child_models:\n"+skillEntry(reviewModel), []SkillChildModel{reviewModel})
}

func TestSetSkillChildModel_KeepsOtherBytes(t *testing.T) {
	quoted := "  # reviews\n  - id: \"vendor/model-1\" # costly\n    skill: review-code\n    provider: openrouter\n    sha256: '" + shaA + "'\n    effort: high # max\n"
	requoted := "  # reviews\n  - id: other/model-2 # costly\n    skill: review-code\n    provider: venice\n    sha256: " + shaC + "\n    effort: medium # max\n"
	for _, tc := range []struct {
		name, before, after string
		want                []SkillChildModel
	}{
		{"key absent", skillHead + strings.TrimPrefix(skillTail, "\n"),
			skillHead + strings.TrimPrefix(skillTail, "\n") + "skill_child_models:\n" + skillEntry(newReview), []SkillChildModel{newReview}},
		{"empty list", skillHead + "skill_child_models: [] # none\n" + skillTail,
			skillHead + "skill_child_models: [" + skillFlow(newReview) + "] # none\n" + skillTail, []SkillChildModel{newReview}},
		{"appended after another skill", skillHead + "skill_child_models:\n  # docs\n" + skillEntry(docsModel) + skillTail,
			skillHead + "skill_child_models:\n  # docs\n" + skillEntry(docsModel) + skillEntry(newReview) + skillTail, []SkillChildModel{docsModel, newReview}},
		{"replaced in place", skillHead + "skill_child_models: # mine\n" + quoted + "\n  # docs\n" + skillEntry(docsModel) + skillTail,
			skillHead + "skill_child_models: # mine\n" + requoted + "\n  # docs\n" + skillEntry(docsModel) + skillTail, []SkillChildModel{newReview, docsModel}},
		{"replaced in a flow list", skillHead + "skill_child_models: [" + skillFlow(docsModel) + ",  " + skillFlow(reviewModel) + "] # mine\n" + skillTail,
			skillHead + "skill_child_models: [" + skillFlow(docsModel) + ",  " + skillFlow(newReview) + "] # mine\n" + skillTail, []SkillChildModel{docsModel, newReview}},
		{"duplicate entries", skillHead + "skill_child_models:\n  # first\n" + skillEntry(reviewModel) + "  # docs\n" + skillEntry(docsModel) + "  # second\n" + skillEntry(reviewModel) + skillTail,
			skillHead + "skill_child_models:\n  # first\n" + skillEntry(newReview) + "  # docs\n" + skillEntry(docsModel) + skillTail, []SkillChildModel{newReview, docsModel}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, "settings.yaml", tc.before)
			if _, _, err := SetSkillChildModel(path, newReview); err != nil {
				t.Fatal(err)
			}
			checkSkillFile(t, path, tc.after, tc.want)
		})
	}
}

func TestSetSkillChildModel_KeepsEveryString(t *testing.T) {
	const flowHead, flowTail = "skill_child_models: [", "] # mine\n"
	for _, v := range []string{
		"vendor\nmodel", "\nmodel", "model\n", "a\n\nb\n\n", "a\r\nb", "a\rb", "\n", "a\tb", "\t", "a\u0085\u2028\ufeffb",
		"x", "~", "?", "? a", "-", "- a", "---", "[a", "a[b", "a{b", "a, b", "a: b", "a:free", "a #b", "'a'", `a"b\c`, " a ", "é 模型 🙂", "null", "true", "12", "1.5", "2026-12-24",
	} {
		t.Run(strconv.Quote(v), func(t *testing.T) {
			odd := SkillChildModel{Skill: "review-code", SHA256: shaC, Provider: v, ID: v, Effort: v}
			quoted := odd
			quoted.Provider, quoted.ID, quoted.Effort = strconv.Quote(v), strconv.Quote(v), strconv.Quote(v)
			if v == "x" {
				quoted = odd
			}
			for _, tc := range []struct {
				name, before, odd, plain, cleared string
				rest                              []SkillChildModel
			}{
				{"absent file", "", "skill_child_models:\n" + skillEntry(quoted), "skill_child_models:\n" + skillEntry(newReview), "", nil},
				{"block entry", skillHead + "skill_child_models:\n" + skillEntry(reviewModel) + "  # docs\n" + skillEntry(docsModel) + skillTail,
					skillHead + "skill_child_models:\n" + skillEntry(quoted) + "  # docs\n" + skillEntry(docsModel) + skillTail,
					skillHead + "skill_child_models:\n" + skillEntry(newReview) + "  # docs\n" + skillEntry(docsModel) + skillTail,
					skillHead + "skill_child_models:\n  # docs\n" + skillEntry(docsModel) + skillTail, []SkillChildModel{docsModel}},
				{"flow entry", skillHead + flowHead + skillFlow(reviewModel) + ", " + skillFlow(docsModel) + flowTail + skillTail,
					skillHead + flowHead + skillFlow(quoted) + ", " + skillFlow(docsModel) + flowTail + skillTail,
					skillHead + flowHead + skillFlow(newReview) + ", " + skillFlow(docsModel) + flowTail + skillTail,
					skillHead + flowHead + skillFlow(docsModel) + flowTail + skillTail, []SkillChildModel{docsModel}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					path := filepath.Join(t.TempDir(), "settings.yaml")
					if tc.before != "" {
						path = writeMCPRewriteFile(t, "settings.yaml", tc.before)
					}
					set := func(e SkillChildModel, wantBody string) {
						t.Helper()
						if _, _, err := SetSkillChildModel(path, e); err != nil {
							t.Fatal(err)
						}
						checkSkillFile(t, path, wantBody, append([]SkillChildModel{e}, tc.rest...))
					}
					set(odd, tc.odd)
					set(newReview, tc.plain)
					set(odd, tc.odd)
					if _, _, err := ClearSkillChildModel(path, "review-code"); err != nil {
						t.Fatal(err)
					}
					checkSkillFile(t, path, tc.cleared, tc.rest)
				})
			}
		})
	}
}

func TestClearSkillChildModel_KeepsOtherBytes(t *testing.T) {
	for _, tc := range []struct {
		name, before, after string
		want                []SkillChildModel
	}{
		{"only entry", skillHead + "skill_child_models:\n  # reviews\n" + skillEntry(reviewModel) + skillTail, skillHead + skillTail, nil},
		{"only entry of the last key", skillHead + "attribution: false # keep\nskill_child_models:\n" + skillEntry(reviewModel) + "\n\n", skillHead + "attribution: false # keep\n", nil},
		{"last key before a closing comment", skillHead + "skill_child_models:\n" + skillEntry(reviewModel) + "\n# end of file\n", skillHead + "\n# end of file\n", nil},
		{"only key in the file", "skill_child_models:\n" + skillEntry(reviewModel), "", nil},
		{"first of two", skillHead + "skill_child_models:\n  # reviews\n" + skillEntry(reviewModel) + "  # docs\n" + skillEntry(docsModel) + skillTail,
			skillHead + "skill_child_models:\n  # docs\n" + skillEntry(docsModel) + skillTail, []SkillChildModel{docsModel}},
		{"second of two", skillHead + "skill_child_models:\n  # docs\n" + skillEntry(docsModel) + "  # reviews\n" + skillEntry(reviewModel) + skillTail,
			skillHead + "skill_child_models:\n  # docs\n" + skillEntry(docsModel) + skillTail, []SkillChildModel{docsModel}},
		{"one of a flow list", "skill_child_models: [" + skillFlow(reviewModel) + ", " + skillFlow(docsModel) + "] # mine\n" + skillTail,
			"skill_child_models: [" + skillFlow(docsModel) + "] # mine\n" + skillTail, []SkillChildModel{docsModel}},
		{"flow mapping file", "{attribution: false, skill_child_models: [" + skillFlow(reviewModel) + "]}\n", "{attribution: false}\n", nil},
		{"skill without an entry", skillHead + "skill_child_models:\n  # docs\n" + skillEntry(docsModel) + skillTail,
			skillHead + "skill_child_models:\n  # docs\n" + skillEntry(docsModel) + skillTail, []SkillChildModel{docsModel}},
		{"duplicate entries", skillHead + "skill_child_models:\n" + skillEntry(reviewModel) + skillEntry(newReview) + skillTail, skillHead + skillTail, nil},
		{"one of a multi-line flow list", "skill_child_models: [\n  " + skillFlow(docsModel) + ",\n  " + skillFlow(reviewModel) + "\n]\n" + skillTail, "skill_child_models: [\n  " + skillFlow(docsModel) + "\n]\n" + skillTail, []SkillChildModel{docsModel}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, "settings.yaml", tc.before)
			if _, _, err := ClearSkillChildModel(path, "review-code"); err != nil {
				t.Fatal(err)
			}
			checkSkillFile(t, path, tc.after, tc.want)
		})
	}
}

func TestSkillChildModel_RefusedLayoutsLeaveTheFile(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"anchor", "model:\n  active: &m {provider: openai, id: gpt-x, effort: low}\nskill_child_models:\n" + skillEntry(reviewModel)},
		{"multi-line flow list with a comment", "skill_child_models: [\n  # reviews\n  " + skillFlow(reviewModel) + "\n]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, "settings.yaml", tc.body)
			if got, err := LoadSkillChildModels(path); err != nil || len(got) != 1 {
				t.Fatalf("fixture does not load: %v, %v", got, err)
			}
			if reason, _, err := SetSkillChildModel(path, newReview); err == nil || reason == ReasonNone {
				t.Errorf("set: reason %q, err %v; want a refusal", reason, err)
			}
			if reason, _, err := ClearSkillChildModel(path, "review-code"); err == nil || reason == ReasonNone {
				t.Errorf("clear: reason %q, err %v; want a refusal", reason, err)
			}
			if got := readMCPRewriteFile(t, path); got != tc.body {
				t.Errorf("file changed to\n%s", got)
			}
		})
	}
}

func TestSetSkillChildModel_RefusesInvalidEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.yaml")
	noProvider, noID, noEffort := reviewModel, reviewModel, reviewModel
	noProvider.Provider, noID.ID, noEffort.Effort = "", "", ""
	for _, bad := range []SkillChildModel{noProvider, noID, noEffort} {
		if _, _, err := SetSkillChildModel(path, bad); err == nil {
			t.Errorf("an entry with an empty field was accepted: %+v", bad)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("settings file was written: %v", err)
	}
}

func TestRewriteKey_SkillChildModelsRefusesOtherPayloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.yaml")
	_, _, err := RewriteKey(path, KeySkillChildModels, "x")
	if err == nil || !strings.Contains(err.Error(), `config.RewriteKey: "skill_child_models" requires `) {
		t.Fatalf("error = %v, want the payload refusal", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("settings file was written: %v", err)
	}
}

func TestClearSkillChildModel_AbsentFileStaysAbsent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.yaml")
	if _, _, err := ClearSkillChildModel(path, "review-code"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("settings file was written: %v", err)
	}
}
