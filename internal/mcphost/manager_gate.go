package mcphost

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

func (m *Manager) Offered(mode string) []string {
	if m == nil {
		return nil
	}
	var out []string
	mentioned := m.mentionedSet()
	for _, ms := range m.registered() {
		if a := m.current(ms); mentioned[ms.server.Name] && a.usable() && slices.Contains(a.entry.Modes, mode) {
			for _, t := range ms.tools {
				out = append(out, ToolName(ms.server.Name, t))
			}
		}
	}
	return out
}

func (m *Manager) Availability(toolName, mode string) (ok bool, refusal string) {
	if m == nil {
		return false, "tool " + toolName + " is not available"
	}
	notAvailable := "tool " + m.redactor.Redact(toolName) + " is not available"
	mentioned := m.mentionedSet()
	for _, ms := range m.registered() {
		if !slices.ContainsFunc(ms.tools, func(t string) bool { return ToolName(ms.server.Name, t) == toolName }) {
			continue
		}
		a := m.current(ms)
		switch {
		case ms.state == StateNotApproved:
			return false, m.redactor.Redact("server " + ms.server.Name + " unavailable: not approved")
		case !mentioned[ms.server.Name]:
			return false, notAvailable
		case !a.usable() || mode == "":
			return false, notAvailable
		case !slices.Contains(a.entry.Modes, mode):
			return false, notAvailable + " in " + strings.ReplaceAll(mode, "_", "-") + " mode"
		}
		return true, ""
	}
	return false, notAvailable
}

// texts must be user-role messages only, so that assistant text or a tool result can never unlock a server.
func (m *Manager) Mentioned(texts []string) []string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, ms := range m.servers {
		name := ms.server.Name
		if slices.ContainsFunc(texts, func(text string) bool { return mentions(text, name) }) {
			out = append(out, name)
		}
	}
	return out
}

func mentions(text, name string) bool {
	token := "@" + name
	for i := 0; ; {
		j := strings.Index(text[i:], token)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(token)
		before, _ := utf8.DecodeLastRuneInString(text[:start])
		if (start == 0 || unicode.IsSpace(before)) && (end == len(text) || !isNameByte(text[end])) {
			return true
		}
		i = start + 1
	}
}

func isNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
}

func (m *Manager) SetMentioned(names []string) {
	if m == nil {
		return
	}
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	m.mu.Lock()
	m.mentioned = set
	m.mu.Unlock()
}

func (m *Manager) mentionedSet() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mentioned
}
