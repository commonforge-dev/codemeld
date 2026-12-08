package mcphost

import (
	"cmp"
	"slices"
	"strings"
	"sync"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/tools"
)

type Redactor struct {
	mu       sync.RWMutex
	secrets  []string
	replacer *strings.Replacer
}

func NewRedactor(secrets ...string) *Redactor {
	r := &Redactor{}
	for _, s := range secrets {
		r.Add(s)
	}
	return r
}

func (r *Redactor) Add(secret string) bool {
	if secret == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.Contains(r.secrets, secret) {
		return false
	}
	r.secrets = append(r.secrets, secret)
	slices.SortFunc(r.secrets, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	pairs := make([]string, 0, 2*len(r.secrets))
	for _, s := range r.secrets {
		pairs = append(pairs, s, "[redacted]")
	}
	r.replacer = strings.NewReplacer(pairs...)
	return true
}

func (r *Redactor) Redact(s string) string {
	if r == nil {
		return s
	}
	r.mu.RLock()
	rep := r.replacer
	r.mu.RUnlock()
	if rep == nil {
		return s
	}
	return rep.Replace(s)
}

func (m *Manager) CredentialsChanged() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.protectLocked()
}

func (m *Manager) protectLocked() []config.MCPCredential {
	creds := m.cfg.Cache.MCPCredentials()
	secrets := make([]string, len(creds))
	for i, c := range creds {
		secrets[i] = credentialToken(c)
	}
	m.learnLocked(secrets...)
	return creds
}

func (m *Manager) learn(secrets ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.learnLocked(secrets...)
}

func (m *Manager) learnLocked(secrets ...string) {
	grew := false
	for _, s := range secrets {
		grew = m.redactor.Add(s) || grew
	}
	if !grew {
		return
	}
	for _, ms := range slices.Concat(m.servers, m.removed) {
		var kept []string
		for _, t := range ms.tools {
			if m.redactor.Redact(t) == t {
				kept = append(kept, t)
				continue
			}
			m.cfg.Registry.Remove(tools.MCPSource, ToolName(ms.server.Name, t))
			m.budget.left += ms.sizes[t]
			delete(ms.sizes, t)
			ms.skipped++
		}
		ms.tools = kept
	}
}
