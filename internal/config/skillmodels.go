package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"

	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/fsutil"
)

const KeySkillChildModels = "skill_child_models"

var plainSkillChildModelValue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)

type SkillChildModel struct{ Skill, SHA256, Provider, ID, Effort string }

type skillChildModelSet struct{ SkillChildModel }

type skillChildModelClear string

func LoadSkillChildModels(globalPath string) ([]SkillChildModel, error) {
	_, raw, _, err := LoadYAML(globalPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return skillChildModelsFrom(raw), nil
}

func SetSkillChildModel(globalPath string, e SkillChildModel) (PersistReason, fserrors.Category, error) {
	return Persist(globalPath, KeySkillChildModels, skillChildModelSet{e})
}

func ClearSkillChildModel(globalPath, skill string) (PersistReason, fserrors.Category, error) {
	return Persist(globalPath, KeySkillChildModels, skillChildModelClear(skill))
}

func skillChildModelsFrom(raw map[string]any) []SkillChildModel {
	list, _ := raw[KeySkillChildModels].([]any)
	var out []SkillChildModel
	for _, item := range list {
		m, _ := item.(map[string]any)
		field := func(k string) string { s, _ := m[k].(string); return s }
		out = append(out, SkillChildModel{Skill: field("skill"), SHA256: field("sha256"), Provider: field("provider"), ID: field("id"), Effort: field("effort")})
	}
	return out
}

func rewriteSkillChildModels(r *settingsRewrite, skill string, set *SkillChildModel) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	data, _, step, cat, err := r.read()
	if err != nil {
		return step, cat, err
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: re-decode for %s failed", KeySkillChildModels)
	}
	old := skillChildModelsFrom(raw)
	isSkill := func(e SkillChildModel) bool { return e.Skill == skill }
	first := slices.IndexFunc(old, isSkill)
	want := slices.DeleteFunc(slices.Clone(old), isSkill)

	var fields [][2]string
	var lines []string
	if set != nil {
		at := first
		if first < 0 {
			at = len(want)
		}
		want = slices.Insert(want, at, *set)
		fields = [][2]string{{"skill", set.Skill}, {"sha256", set.SHA256}, {"provider", set.Provider}, {"id", set.ID}, {"effort", set.Effort}}
		for i, f := range fields {
			if !plainSkillChildModelValue.MatchString(f[1]) {
				fields[i][1] = strconv.Quote(f[1])
			} else if fields[i][1], err = flowYAML(f[1], KeySkillChildModels); err != nil {
				return fsutil.LoadStep, "", err
			}
			lines = append(lines, f[0]+": "+fields[i][1])
		}
	} else if first < 0 {
		return "", "", nil
	}

	// Run for its layout refusals even when an existing entry is edited.
	body, err := spliceListEntry(data, KeySkillChildModels, lines, "{"+strings.Join(lines, ", ")+"}")
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	if first >= 0 {
		if body, err = editSkillChildModels(data, old, first, fields); err != nil {
			return fsutil.LoadStep, "", err
		}
	}
	after, loaded, _ := ValidateGlobalSettingsBytes(body, r.path)
	if loaded != LoadOK {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %s edit failed validation", KeySkillChildModels)
	}
	if !slices.Equal(skillChildModelsFrom(after), want) {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %s edit did not produce the expected entries", KeySkillChildModels)
	}
	return r.publish(body)
}

func editSkillChildModels(data []byte, old []SkillChildModel, first int, fields [][2]string) ([]byte, error) {
	left := len(old)
	for j := len(old) - 1; j >= first; j-- {
		if old[j].Skill != old[first].Skill || (j == first && fields != nil) {
			continue
		}
		doc, vals, mv, seq, err := skillChildModelList(data)
		if err != nil {
			return nil, err
		}
		switch {
		case left == 1:
			data, err = removeSkillChildModelsKey(data, doc, mv, vals)
		case seq.IsFlowStyle:
			data, err = removeFlowSequenceEntry(data, seq, j)
		default:
			data = removeBlockSequenceEntry(data, seq, vals, indexInValues(vals, mv), j)
		}
		if err != nil {
			return nil, err
		}
		left--
	}
	for _, f := range fields {
		_, _, _, seq, err := skillChildModelList(data)
		if err != nil {
			return nil, err
		}
		entry, ok := asYAMLMapping(seq.Values[first])
		if !ok {
			return nil, fmt.Errorf("config.RewriteKey: %s entry is not a mapping; change the entry by hand", KeySkillChildModels)
		}
		if data, err = setMCPCredentialField(data, entry, f[0], f[1]); err != nil {
			return nil, err
		}
	}
	return data, nil
}

func skillChildModelList(data []byte) (*ast.File, []*ast.MappingValueNode, *ast.MappingValueNode, *ast.SequenceNode, error) {
	doc, err := parser.ParseBytes(data, parser.ParseComments)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("config.RewriteKey: parse for %s failed", KeySkillChildModels)
	}
	vals, err := rootValues(doc)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	mv := findMV(vals, KeySkillChildModels)
	if mv == nil {
		return nil, nil, nil, nil, fmt.Errorf("config.RewriteKey: %s key not found", KeySkillChildModels)
	}
	seq, ok := mv.Value.(*ast.SequenceNode)
	if !ok {
		return nil, nil, nil, nil, fmt.Errorf("config.RewriteKey: %s is not a plain list; change the entry by hand", KeySkillChildModels)
	}
	return doc, vals, mv, seq, nil
}

func removeSkillChildModelsKey(data []byte, doc *ast.File, mv *ast.MappingValueNode, vals []*ast.MappingValueNode) ([]byte, error) {
	if rootMapping(doc).flow != nil {
		return removeTopLevelBlock(data, doc, mv, vals)
	}
	end := lineEndAfter(data, subtreeEnd(data, mv))
	out := spliceBytes(data, startOfLine(data, tokenOffset(data, mv.Key.GetToken())), end, "")
	if len(bytes.TrimSpace(data[end:])) == 0 {
		out = trimToSingleTrailingNewline(out)
	}
	return out, nil
}
