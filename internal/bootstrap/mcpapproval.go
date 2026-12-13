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
	kind, store, reason string
	entry               mcpapproval.Entry
}

func newMCPUnsaved() *mcpUnsaved {
	return &mcpUnsaved{changes: map[string]mcpUnsavedChange{}}
}

func (u *mcpUnsaved) failed(store, kind string, entry mcpapproval.Entry, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.changes[entry.Name] = mcpUnsavedChange{kind: kind, store: store, reason: err.Error(), entry: entry}
}

func (u *mcpUnsaved) saved(name string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.changes, name)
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

func (u *mcpUnsaved) reason(name string) string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.changes[name].reason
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
		for _, name := range slices.Sorted(maps.Keys(changes)) {
			c := changes[name]
			reason := c.reason
			if c.kind != "add" {
				var err error
				if c.kind == "revoke" || c.kind == "remove" {
					err = mcpapproval.Remove(c.store, c.entry.ProjectRoot, name)
				} else {
					err = mcpapproval.Record(c.store, c.entry)
				}
				if err == nil {
					continue
				}
				reason = err.Error()
			}
			line := mcpUnsavedLines[c.kind]
			_, _ = fmt.Fprintf(w, "MCP server %q: %s not saved to %s (%s); %s\n", name, line.change,
				fserrors.CollapseControls(c.store), fserrors.CollapseControls(reason), line.consequence)
		}
	})
}

func (a *mcpSessionApprovals) lookup(s config.MCPServer) (entry mcpapproval.Entry, notSaved string, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.entries[s.Name]
	if !ok || e.URL != s.URL || e.Command != s.Command || !slices.Equal(e.Args, s.Args) || !maps.Equal(e.Env, s.Env) {
		return mcpapproval.Entry{}, "", false
	}
	return e, a.notSaved[s.Name], true
}

func mcpEntry(s config.MCPServer, projectRoot string) mcpapproval.Entry {
	return mcpapproval.Entry{ProjectRoot: projectRoot, Name: s.Name, URL: s.URL, Command: s.Command, Args: s.Args, Env: s.Env}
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
		unsaved.saved(s.Name)
	} else {
		unsaved.failed(store, kind, entry, err)
		approvals.mu.Lock()
		approvals.entries[s.Name] = entry
		approvals.notSaved[s.Name] = err.Error()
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
		Modes:       mcpapproval.LastModes(mcpapproval.StorePath(home), projectRoot, s.Name),
		GrantsNote:  mcpReapprovalNote(home, projectRoot, s.Name, rows),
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

func mcpReapprovalNote(home, projectRoot, server string, rows []tui.PermissionRow) string {
	prev, ok, err := mcpapproval.Previous(mcpapproval.StorePath(home), projectRoot, server)
	if err != nil || !ok || prev.Decision != "approved" {
		return ""
	}
	prefix := "mcp__" + server + "__"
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
	var declared []string
	list, _ := composed["mcp_servers"].([]any)
	for _, item := range list {
		m, _ := item.(map[string]any)
		if name, ok := m["name"].(string); ok {
			declared = append(declared, name)
		}
	}
	entries, err := config.LayerPermissions(localLayer, permissions.LayerLocal)
	if err != nil {
		notice(fmt.Sprintf("couldn't read saved permissions of undeclared MCP servers: %v", err))
		return false
	}
	forgotten := map[string]bool{}
	attempted := false
	for _, e := range entries {
		server := permissions.MCPServerOf(e.Subject)
		if e.Kind != "tool" || e.GrantKind != "project" || server == "" || slices.Contains(declared, server) {
			continue
		}
		attempted = true
		if _, _, err := persistSettings(config.LocalSettingsPath(projectRoot), config.KeyPermissions, config.PermissionDelete(e.DedupKey())); err != nil {
			notice(fmt.Sprintf("couldn't delete saved permissions of undeclared MCP server %s: %v", server, err))
			continue
		}
		forgotten[server] = true
	}
	removed, err := mcpapproval.RemoveUndeclared(mcpapproval.StorePath(home), projectRoot, declared)
	if err != nil {
		notice(fmt.Sprintf("couldn't delete approvals of undeclared MCP servers: %v", err))
	}
	for _, name := range removed {
		forgotten[name] = true
	}
	if len(forgotten) > 0 {
		notice("MCP servers no longer declared, their saved permissions and approvals deleted: " + strings.Join(slices.Sorted(maps.Keys(forgotten)), ", "))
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
