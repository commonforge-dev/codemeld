package tui

import "codemeld.dev/codemeld/internal/skills"

type SkillsView struct {
	Skipped     []SkippedSkill
	GlobalRoot  string
	ProjectRoot string
}

type SkippedSkill struct {
	Path   string
	Reason string
}

func NewSkillsHandler(snapshot func() (skills.Set, SkillsView), open func(skills.Set, SkillsView, *Registry)) HandlerFunc {
	return func(ctx CommandContext, _ []string) error {
		if err := ctx.AppendSlashCommand(OutcomeSuccess, ""); err != nil {
			return err
		}
		if err := ctx.FlushActive(); err != nil {
			return err
		}
		set, view := snapshot()
		open(set, view, ctx.Registry())
		return nil
	}
}
