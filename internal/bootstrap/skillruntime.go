package bootstrap

import (
	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/securitystate"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/skills"
	"codemeld.dev/codemeld/internal/skilltool"
	"codemeld.dev/codemeld/internal/tools"
)

type skillRuntime struct {
	result    *BootstrapResult
	registry  *tools.Registry
	cache     *config.Cache
	turnStore func() *sessions.Store
	guard     securitystate.Policy
}

// The returned commit writes BootstrapResult.Skills without a lock, so it must run on the event
// loop while no turn is starting or running.
func (r *skillRuntime) prepare(next skills.Set) func() {
	if next.Fatal {
		next.Loaded = nil
	}
	tool := newSkillTool(next, r.cache, r.turnStore, r.result.Home, r.guard)
	return func() {
		r.result.Skills = next
		if f, ok := r.result.ToolRegistry.(*toolRegistryFactory); ok && f != nil {
			f.skills = next
		}
		if tool == nil {
			r.registry.Remove(tools.BuiltinSource, skilltool.ToolName)
			return
		}
		r.registry.Replace(tools.BuiltinSource, tool)
	}
}
