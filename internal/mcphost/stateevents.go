package mcphost

import (
	"strings"
	"sync"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/sessions"
)

const maxStateReasonBytes = 512

type recordedState struct {
	store *sessions.Store
	event events.MCPServerState
}

type stateLog struct {
	mu   sync.Mutex
	last map[string]recordedState
}

func (m *Manager) applyLocked(ms *managedServer, a approval) {
	ms.modes, ms.notSaved = a.entry.Modes, a.notSaved
	switch {
	case !a.found:
		m.setStateLocked(ms, StateNotApproved, "")
	case a.entry.Decision != "approved":
		m.setStateLocked(ms, StateDeclined, "")
	case a.entry.Paused:
		m.setStateLocked(ms, StatePaused, "")
	default:
		m.connectLocked(ms)
	}
}

func (m *Manager) setStateLocked(ms *managedServer, st State, reason string) {
	ms.state, ms.reason = st, reason
	m.record(m.sessionStore(), ms.server, st, reason)
}

func (m *Manager) sessionStore() *sessions.Store {
	if m.cfg.SessionStore == nil {
		return nil
	}
	return m.cfg.SessionStore()
}

func (m *Manager) RecordStates(store *sessions.Store) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ms := range m.servers {
		if c := ms.conn; c != nil && ms.state == StateConnected {
			c.mu.Lock()
			m.record(store, ms.server, c.state, c.reason)
			c.mu.Unlock()
			continue
		}
		m.record(store, ms.server, ms.state, ms.reason)
	}
}

func (m *Manager) record(store *sessions.Store, s config.MCPServer, st State, reason string) {
	if store == nil {
		return
	}
	ev := events.MCPServerState{Server: s.Name, Transport: "remote", State: string(st)}
	if s.Command != "" {
		ev.Transport = "local"
	}
	if st == StateFailed {
		ev.Reason = truncateUTF8(strings.ToValidUTF8(m.redactor.Redact(reason), "\uFFFD"), maxStateReasonBytes)
	}
	rec := recordedState{store: store, event: ev}
	m.recorded.mu.Lock()
	defer m.recorded.mu.Unlock()
	if m.recorded.last[ev.Server] == rec {
		return
	}
	if m.recorded.last == nil {
		m.recorded.last = map[string]recordedState{}
	}
	if _, err := events.Append(store, ev); err == nil {
		m.recorded.last[ev.Server] = rec
	}
}

// Runs after admission recorded connected, so a change the connection made before attachment is recorded after it.
func (m *Manager) attachLocked(ms *managedServer, conn *Conn) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	conn.changed = func(st State, reason string) { m.record(m.sessionStore(), ms.server, st, reason) }
	if conn.state != StateConnected {
		conn.changed(conn.state, conn.reason)
	}
}

func detach(conn *Conn) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	conn.changed = nil
}

func (c *Conn) setStateLocked(st State, reason string) {
	c.state, c.reason = st, reason
	if c.changed != nil {
		c.changed(st, reason)
	}
}

func (c *Conn) State() (State, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state, c.reason
}
