package mcphost

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/mark3labs/mcp-go/mcp"

	"codemeld.dev/codemeld/internal/tools"
)

type serverCaller struct {
	m  *Manager
	ms *managedServer
	id string
}

func (c serverCaller) ServerID() string { return c.id }

func (c serverCaller) CallTool(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	c.m.mu.Lock()
	conn, calls, state := c.ms.conn, c.ms.calls, c.ms.state
	if conn == nil {
		c.m.mu.Unlock()
		return nil, &UnavailableError{State: state}
	}
	calls.Add(1)
	c.m.mu.Unlock()
	defer calls.Done()
	return conn.CallTool(ctx, req)
}

func (m *Manager) admitLocked() {
	for _, ms := range m.servers {
		if ms.conn == nil || ms.admitted {
			continue
		}
		ms.admitted, ms.sizes = true, map[string]int{}
		name := ms.server.Name
		defs := slices.DeleteFunc(slices.Clone(ms.conn.Tools), func(d mcp.Tool) bool { return m.redactor.Redact(d.Name) != d.Name })
		adm := m.admitReplacingLocked(name, defs)
		ms.skipped = adm.Skipped + ms.conn.Excluded + len(ms.conn.Tools) - len(defs)
		if ms.state != StateConnected {
			m.setStateLocked(ms, StateConnected, "")
		}
		for _, def := range adm.Tools {
			schema, _ := json.Marshal(def.InputSchema)
			ms.sizes[def.Name] = len(ToolName(name, def.Name)) + len(def.Description) + len(schema)
			tool := NewTool(name, ms.server.Command == "", target(ms.server), def, serverCaller{m, ms, ms.server.ID}, m.redactor)
			if m.takeOverLocked(name, def.Name) {
				m.cfg.Registry.Replace(tools.MCPSource, tool)
			} else if err := m.cfg.Registry.Register(tools.MCPSource, tool); err != nil {
				m.setStateLocked(ms, StateFailed, "tool registration failed")
				break
			}
			ms.tools = append(ms.tools, def.Name)
		}
	}
}

func (m *Manager) admitReplacingLocked(name string, defs []mcp.Tool) Admission {
	held, refund := map[string]int{}, 0
	for _, old := range m.removed {
		if old.server.Name == name {
			for _, t := range old.tools {
				held[t] = old.sizes[t]
				refund += old.sizes[t]
			}
		}
	}
	for {
		budget := &Budget{left: m.budget.left + refund}
		adm := Admit(name, defs, budget, m.redactor.Redact)
		kept := len(held)
		for t, size := range held {
			if !slices.ContainsFunc(adm.Tools, func(d mcp.Tool) bool { return d.Name == t }) {
				delete(held, t)
				refund -= size
			}
		}
		if len(held) == kept {
			m.budget.left = budget.left
			return adm
		}
	}
}

func (m *Manager) takeOverLocked(server, tool string) bool {
	for _, old := range m.removed {
		if i := slices.Index(old.tools, tool); i >= 0 && old.server.Name == server {
			old.tools = slices.Delete(slices.Clone(old.tools), i, i+1)
			return true
		}
	}
	return false
}

func (m *Manager) Rename(id, name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ms := m.findLocked(id)
	if ms == nil || m.closed {
		return
	}
	for _, t := range ms.tools {
		m.cfg.Registry.Remove(tools.MCPSource, ToolName(ms.server.Name, t))
		m.budget.left += ms.sizes[t]
	}
	if ms.conn != nil {
		ms.conn.mu.Lock()
	}
	ms.server.Name = name
	if ms.conn != nil {
		ms.conn.mu.Unlock()
	}
	ms.admitted, ms.tools, ms.sizes = false, nil, nil
	m.admitLocked()
	if c := ms.conn; c != nil && ms.state == StateConnected {
		c.mu.Lock()
		m.record(m.sessionStore(), ms.server, c.state, c.reason)
		c.mu.Unlock()
	}
}
