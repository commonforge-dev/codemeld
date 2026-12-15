package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/tui"
)

const mcpApprovalBusyWait = 250 * time.Millisecond

type mcpSessionApprovals struct {
	mu       sync.Mutex
	entries  map[string]mcpapproval.Entry
	notSaved map[string]string
	unsaved  *mcpUnsaved
}

func newMCPSessionApprovals() *mcpSessionApprovals {
	return &mcpSessionApprovals{entries: map[string]mcpapproval.Entry{}, notSaved: map[string]string{}, unsaved: newMCPUnsaved()}
}

type mcpUnsaved struct {
	mu      sync.Mutex
	changes map[string]mcpUnsavedChange
	closed  bool
	writing sync.WaitGroup
	retried sync.Once
}

type mcpUnsavedChange struct {
	kind, store, reason, name string
	entry                     mcpapproval.Entry
}

func newMCPUnsaved() *mcpUnsaved {
	return &mcpUnsaved{changes: map[string]mcpUnsavedChange{}}
}

func (u *mcpUnsaved) failed(store, kind, name string, entry mcpapproval.Entry, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.changes[entry.ID] = mcpUnsavedChange{kind: kind, store: store, reason: err.Error(), name: name, entry: entry}
}

func (u *mcpUnsaved) saved(id string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.changes, id)
}

func (u *mcpUnsaved) begin() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return false
	}
	u.writing.Add(1)
	return true
}

func (u *mcpUnsaved) whileOpen(write func() string) string {
	if !u.begin() {
		return "codemeld is exiting; nothing written"
	}
	defer u.writing.Done()
	return write()
}

func (u *mcpUnsaved) reason(id string) string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.changes[id].reason
}

var mcpUnsavedLines = map[string]struct{ change, consequence string }{
	"approve": {"approval", "nothing was saved, so codemeld will ask again next session"},
	"add":     {"approval", "nothing was saved, so codemeld will ask again next session"},
	"decline": {"decline", "nothing was saved, so codemeld will ask again next session"},
	"revoke":  {"revoke", "its approval is still saved, so it will connect without asking next session"},
	"remove":  {"removal of its approval", "its approval is still saved and applies again if the same server is added back"},
	"modes":   {"modes change", "its earlier modes are still saved and apply next session"},
	"pause":   {"pause", "it is still saved as running, so it will connect next session"},
	"resume":  {"resume", "it is still saved as paused, so it stays paused next session"},
}

func (u *mcpUnsaved) retry(w io.Writer) {
	u.retried.Do(func() {
		u.mu.Lock()
		u.closed = true
		u.mu.Unlock()
		u.writing.Wait()
		u.mu.Lock()
		changes := maps.Clone(u.changes)
		u.mu.Unlock()
		for _, id := range slices.Sorted(maps.Keys(changes)) {
			c := changes[id]
			reason := c.reason
			if c.kind != "add" {
				var err error
				if c.kind == "revoke" || c.kind == "remove" {
					err = mcpapproval.Remove(c.store, c.entry.ProjectRoot, id)
				} else {
					err = mcpapproval.Record(c.store, c.entry)
				}
				if err == nil {
					continue
				}
				reason = err.Error()
			}
			line := mcpUnsavedLines[c.kind]
			_, _ = fmt.Fprintf(w, "MCP server %q: %s not saved to %s (%s); %s\n", c.name, line.change,
				fserrors.CollapseControls(c.store), fserrors.CollapseControls(reason), line.consequence)
		}
	})
}

func (a *mcpSessionApprovals) lookup(s config.MCPServer) (entry mcpapproval.Entry, notSaved string, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.entries[s.ID]
	if !ok || e.URL != s.URL || e.Command != s.Command || !slices.Equal(e.Args, s.Args) || !maps.Equal(e.Env, s.Env) {
		return mcpapproval.Entry{}, "", false
	}
	return e, a.notSaved[s.ID], true
}

func mcpEntry(s config.MCPServer, projectRoot string) mcpapproval.Entry {
	return mcpapproval.Entry{ProjectRoot: projectRoot, ID: s.ID, URL: s.URL, Command: s.Command, Args: s.Args, Env: s.Env}
}

var recordMCPApproval = mcpapproval.Record

func startMCPApprovals(ctx context.Context, ask func(context.Context, tui.MCPApprovalRequest) (tui.MCPApprovalAnswer, error),
	notice func(string), approvals *mcpSessionApprovals, connect func(s config.MCPServer, record func() bool) (pending bool), servers []config.MCPServer, projectRoot, home string,
	rows []tui.PermissionRow) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		path := mcpapproval.StorePath(home)
		warned := false
		for _, s := range servers {
			_, found, storeNotice, _ := mcpapproval.Lookup(path, mcpEntry(s, projectRoot))
			if storeNotice != "" && !warned {
				warned = true
				notice(storeNotice)
			}
			if found || !connect(s, nil) {
				continue
			}
			ans, err := askMCPServer(ctx, ask, mcpApprovalRequest(home, projectRoot, s, rows), func() bool { return connect(s, nil) })
			if errors.Is(err, errMCPNotPending) {
				continue
			}
			if err != nil {
				return
			}
			var saveNotice string
			connect(s, func() bool {
				return mcpRecordAnswer(home, projectRoot, s, ans, approvals, approvals.unsaved, func(n string) { saveNotice = n })
			})
			if saveNotice != "" {
				notice(saveNotice)
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func mcpRecordAnswer(home, projectRoot string, s config.MCPServer, ans tui.MCPApprovalAnswer, approvals *mcpSessionApprovals, unsaved *mcpUnsaved,
	notice func(string)) bool {
	entry, kind := mcpEntry(s, projectRoot), "approve"
	switch ans.Choice {
	case "approve":
		entry.Decision, entry.Modes = "approved", ans.Modes
	case "never":
		entry.Decision, kind = "declined", "decline"
	default:
		return false
	}
	if !unsaved.begin() {
		return false
	}
	defer unsaved.writing.Done()
	store := mcpapproval.StorePath(home)
	err := recordMCPApproval(store, entry)
	if err == nil {
		unsaved.saved(s.ID)
	} else {
		unsaved.failed(store, kind, s.Name, entry, err)
		approvals.mu.Lock()
		approvals.entries[s.ID] = entry
		approvals.notSaved[s.ID] = err.Error()
		approvals.mu.Unlock()
		notice(fmt.Sprintf("MCP server %s: approval not saved: %v; it applies to this session only", s.Name, err))
	}
	return true
}

func askMCPServer(ctx context.Context, ask func(context.Context, tui.MCPApprovalRequest) (tui.MCPApprovalAnswer, error),
	req tui.MCPApprovalRequest, pending func() bool) (tui.MCPApprovalAnswer, error) {
	for {
		ans, err := ask(ctx, req)
		if !errors.Is(err, tui.ErrMCPApprovalBusy) {
			return ans, err
		}
		select {
		case <-ctx.Done():
			return tui.MCPApprovalAnswer{}, ctx.Err()
		case <-time.After(mcpApprovalBusyWait):
		}
		if !pending() {
			return tui.MCPApprovalAnswer{}, errMCPNotPending
		}
	}
}

var errMCPNotPending = errors.New("MCP server no longer awaits a startup decision")

func mcpApprovalRequest(home, projectRoot string, s config.MCPServer, rows []tui.PermissionRow) tui.MCPApprovalRequest {
	req := tui.MCPApprovalRequest{
		ProjectRoot: projectRoot,
		Name:        s.Name,
		URL:         s.URL,
		Command:     s.Command,
		Args:        s.Args,
		Env:         s.Env,
		Modes:       mcpapproval.LastModes(mcpapproval.StorePath(home), projectRoot, s.ID),
		GrantsNote:  mcpReapprovalNote(home, projectRoot, s.ID, s.Name, rows),
	}
	if s.Command == "" {
		return req
	}
	resolved, err := mcpapproval.ResolveCommand(s.Command, s.Env)
	switch {
	case err != nil:
		req.ResolveErr = err.Error()
	case filepath.IsAbs(resolved):
		req.ResolvedPath = resolved
	default:
		req.ResolvedPath = filepath.Join(projectRoot, resolved)
	}
	return req
}

func mcpReapprovalNote(home, projectRoot, id, server string, rows []tui.PermissionRow) string {
	prev, ok, err := mcpapproval.Previous(mcpapproval.StorePath(home), projectRoot, id)
	if err != nil || !ok || prev.Decision != "approved" {
		return ""
	}
	prefix := "mcp__" + id + "__"
	subjects := map[string]bool{}
	for _, r := range rows {
		if r.Layer == permissions.LayerLocal && r.Entry.Kind == "tool" && r.Entry.GrantKind == "project" && strings.HasPrefix(r.Entry.Subject, prefix) {
			subjects[r.Entry.Subject] = true
		}
	}
	n, everyTool := len(subjects), subjects[prefix+"*"]
	switch {
	case everyTool:
		return fmt.Sprintf("a saved grant for every tool of `%s` will apply to this server", server)
	case n == 1:
		return fmt.Sprintf("1 saved tool grant for `%s` will apply to this server", server)
	case n > 1:
		return fmt.Sprintf("%d saved tool grants for `%s` will apply to this server", n, server)
	}
	return ""
}

var persistSettings = config.Persist

func forgetUndeclaredMCPServers(home, projectRoot string, composed, localLayer map[string]any, notice func(string)) bool {
	var declaredIDs []string
	list, _ := composed["mcp_servers"].([]any)
	for _, item := range list {
		m, _ := item.(map[string]any)
		if id, ok := m["id"].(string); ok {
			declaredIDs = append(declaredIDs, id)
		}
	}
	entries, err := config.LayerPermissions(localLayer, permissions.LayerLocal)
	if err != nil {
		notice(fmt.Sprintf("couldn't read saved permissions of undeclared MCP servers: %v", err))
		return false
	}
	grantsDeleted := map[string]bool{}
	attempted := false
	for _, e := range entries {
		server := permissions.MCPServerOf(e.Subject)
		if e.Kind != "tool" || e.GrantKind != "project" || server == "" || slices.Contains(declaredIDs, server) {
			continue
		}
		attempted = true
		op := &config.PermissionDeleteOp{Key: e.DedupKey()}
		_, _, err := persistSettings(config.LocalSettingsPath(projectRoot), config.KeyPermissions, op)
		if err != nil {
			notice(fmt.Sprintf("couldn't delete saved permissions of undeclared MCP server %s: %v", server, err))
		}
		if ok, seen := grantsDeleted[server]; !seen || ok {
			grantsDeleted[server] = err == nil && op.Removed
		}
	}
	removed, err := mcpapproval.RemoveUndeclared(mcpapproval.StorePath(home), projectRoot, declaredIDs)
	if err != nil {
		notice(fmt.Sprintf("couldn't delete approvals of undeclared MCP servers: %v", err))
	}
	var both, permsOnly, approvalsOnly []string
	for server, ok := range grantsDeleted {
		switch {
		case ok && slices.Contains(removed, server):
			both = append(both, server)
		case ok:
			permsOnly = append(permsOnly, server)
		}
	}
	for _, id := range removed {
		if !grantsDeleted[id] {
			approvalsOnly = append(approvalsOnly, id)
		}
	}
	for _, n := range []struct {
		what  string
		names []string
	}{{"saved permissions and approvals", both}, {"saved permissions", permsOnly}, {"approvals", approvalsOnly}} {
		if len(n.names) > 0 {
			notice("MCP servers no longer declared, their " + n.what + " deleted: " + strings.Join(slices.Sorted(slices.Values(n.names)), ", "))
		}
	}
	return attempted
}

func noticeUnapprovedMCPServers(notice func(string), servers []config.MCPServer, projectRoot, home string) {
	path := mcpapproval.StorePath(home)
	var unapproved []string
	warned := false
	for _, s := range servers {
		_, found, storeNotice, _ := mcpapproval.Lookup(path, mcpEntry(s, projectRoot))
		if storeNotice != "" && !warned {
			warned = true
			notice(storeNotice)
		}
		if !found {
			unapproved = append(unapproved, s.Name)
		}
	}
	if len(unapproved) > 0 {
		notice("MCP servers not approved, not started: " + strings.Join(unapproved, ", ") + " (approve them in an interactive session)")
	}
}
