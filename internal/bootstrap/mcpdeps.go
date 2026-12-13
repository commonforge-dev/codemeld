package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/mcphost"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/tui"
)

type mcpPage struct {
	home    string
	cache   *config.Cache
	trusted bool
	manager *mcphost.Manager
	unsaved *mcpUnsaved

	grants      func() []tui.PermissionRow
	revokeGrant func(tui.PermissionRow, tui.NoticeRenderer)
}

func newMCPPage(home string, cache *config.Cache, trusted bool, manager *mcphost.Manager) mcpPage {
	return mcpPage{home: home, cache: cache, trusted: trusted, manager: manager, unsaved: newMCPUnsaved()}
}

func (p mcpPage) deps() tui.MCPPageDeps {
	u := p.unsaved
	guard := func(write func(string) string) func(string) string {
		return func(name string) string { return u.whileOpen(func() string { return write(name) }) }
	}
	return tui.MCPPageDeps{View: p.view, Check: p.check, ExistingCredential: p.existingCredential,
		Add:      func(d tui.MCPServerDraft) string { return u.whileOpen(func() string { return p.add(d) }) },
		SetModes: func(name string, modes []string) string { return u.whileOpen(func() string { return p.setModes(name, modes) }) },
		ApprovalRequest: p.approvalRequest, Answer: p.answer, Revoke: guard(p.revoke), Pause: guard(p.pause), Resume: guard(p.resume), Remove: guard(p.remove),
		SignIn: p.signIn, SignOut: p.signOut}
}

func (p mcpPage) view() tui.MCPPageView {
	if p.manager == nil {
		return tui.MCPPageView{}
	}
	root := p.cache.ProjectRoot()
	if !p.trusted || root == "" {
		return tui.MCPPageView{Untrusted: true}
	}
	files := map[string]string{"settings.yaml": projectSettingsPath(root), "settings.local.yaml": config.LocalSettingsPath(root)}
	view := tui.MCPPageView{ApprovalStore: mcpapproval.StorePath(p.home), SharedFile: files["settings.yaml"], LocalFile: files["settings.local.yaml"]}
	for _, s := range p.manager.Snapshot() {
		row := tui.MCPServerRow{
			Name: s.Name, Source: s.Source, Target: s.Target, Remote: s.Remote, StaticToken: s.StaticToken, SignedIn: s.SignedIn, Modes: s.Modes,
			State: string(s.State), Reason: s.Reason, Warnings: slices.DeleteFunc(s.Warnings, isApprovalNotSaved),
			ToolCount: s.ToolCount, Skipped: s.Skipped, Tools: s.Tools, StderrTail: s.StderrTail,
		}
		if reason := p.unsaved.reason(s.Name); reason != "" {
			warning := p.manager.RedactError(errors.New("approval not saved: " + fserrors.CollapseControls(reason))).Error()
			row.Warnings = slices.Insert(row.Warnings, 0, warning)
		}
		if path, ok := files[s.Source]; ok {
			row.Files = []string{path}
		}
		if s.Source == "settings.local.yaml" {
			shared, err := mcpDeclared(files["settings.yaml"], false, s.Name)
			row.Shadows = err == nil && shared != nil
		}
		view.Rows = append(view.Rows, row)
	}
	return view
}

func isApprovalNotSaved(warning string) bool {
	return strings.HasPrefix(warning, "approval not saved: ")
}

func (p mcpPage) noteManagerSave(name, kind string, err error, edit func(*mcpapproval.Entry)) {
	switch {
	case err == nil:
		p.unsaved.saved(name)
		return
	case !strings.HasPrefix(err.Error(), "mcpapproval: "):
		return
	}
	s, _ := p.manager.Server(name)
	entry := mcpEntry(s, p.cache.ProjectRoot())
	entry.Name = name
	if edit != nil {
		entry.Decision = "approved"
		for _, st := range p.manager.Snapshot() {
			if st.Name == name {
				entry.Modes, entry.Paused = st.Modes, st.State == mcphost.StatePaused
			}
		}
		edit(&entry)
	}
	p.unsaved.failed(mcpapproval.StorePath(p.home), kind, entry, err)
}

func (p mcpPage) check(d tui.MCPServerDraft, withName bool) string {
	_, problem := p.server(d, withName)
	return problem
}

func (p mcpPage) server(d tui.MCPServerDraft, withName bool) (config.MCPServer, string) {
	root := p.cache.ProjectRoot()
	if !p.trusted || root == "" {
		return config.MCPServer{}, "project settings are not loaded; nothing written"
	}
	if withName && !mcpapproval.ValidName(d.Name) {
		return config.MCPServer{}, "This name is not allowed. " + tui.MCPNameRule
	}
	rawURL, command := d.URL, d.Command
	switch {
	case strings.TrimSpace(rawURL) == "" && strings.TrimSpace(command) == "":
		return config.MCPServer{}, "Enter a URL or a program to start."
	case strings.TrimSpace(command) != command:
		return config.MCPServer{}, "The program starts or ends with a space; remove it."
	case strings.TrimSpace(rawURL) != rawURL:
		return config.MCPServer{}, "The URL starts or ends with a space; remove it."
	case rawURL != "":
		if _, err := config.MCPOrigin(rawURL); err != nil {
			return config.MCPServer{}, "URL: " + err.Error()
		}
	}
	var env map[string]string
	for i, line := range d.EnvLines {
		name, value, ok := strings.Cut(line, "=")
		switch {
		case !ok:
			return config.MCPServer{}, fmt.Sprintf("environment line %d has no =", i+1)
		case name == "":
			return config.MCPServer{}, fmt.Sprintf("environment line %d has no name before =", i+1)
		case strings.ContainsRune(line, 0):
			return config.MCPServer{}, fmt.Sprintf("environment line %d contains a NUL character; names and values cannot hold one", i+1)
		}
		if _, dup := env[name]; dup {
			return config.MCPServer{}, fmt.Sprintf("environment variable %s is given twice", name)
		}
		if env == nil {
			env = map[string]string{}
		}
		env[name] = value
	}
	s := config.MCPServer{Name: d.Name, URL: rawURL, Command: command, Args: d.Args, Env: env, Source: "settings.yaml"}
	path, validate := projectSettingsPath(root), config.ValidateProjectSettingsBytes
	if d.Local {
		s.Source, path, validate = "settings.local.yaml", config.LocalSettingsPath(root), config.ValidateLocalSettingsBytes
	}
	entry := map[string]any{"name": s.Name}
	if !withName {
		entry["name"] = "server"
	}
	if s.URL != "" {
		entry["url"] = s.URL
	} else {
		entry["command"] = s.Command
	}
	if len(s.Args) > 0 {
		entry["args"] = s.Args
	}
	if len(env) > 0 {
		entry["env"] = env
	}
	body, err := yaml.Marshal(map[string]any{config.KeyMCPServers: []any{entry}})
	if err != nil {
		return config.MCPServer{}, err.Error()
	}
	if _, _, err := validate(body, path); err != nil {
		return config.MCPServer{}, "This server entry cannot be saved: a remote server takes only a URL; a local one takes a program with optional arguments and environment."
	}
	if !withName {
		return s, ""
	}
	for _, f := range []struct {
		path  string
		local bool
	}{{projectSettingsPath(root), false}, {config.LocalSettingsPath(root), true}} {
		declared, err := mcpDeclared(f.path, f.local, s.Name)
		switch {
		case err != nil:
			return config.MCPServer{}, err.Error()
		case declared != nil:
			return config.MCPServer{}, fmt.Sprintf("`%s` is already declared in %s", s.Name, fserrors.CollapseControls(f.path))
		}
	}
	return s, ""
}

func (p mcpPage) existingCredential(rawURL string) (string, string, bool) {
	origin, err := config.MCPOrigin(rawURL)
	if err != nil {
		return "", "", false
	}
	for _, c := range p.cache.MCPCredentials() {
		if c.Origin == origin {
			return origin, c.TokenEnv, true
		}
	}
	return "", "", false
}

func mcpDeclared(path string, local bool, name string) (map[string]any, error) {
	data, found, ok := fsutil.ReadSettingsBytes(path)
	if !ok {
		return nil, fmt.Errorf("%s: %w", path, errSettingsUnreadable)
	}
	if !found {
		return nil, nil
	}
	validate := config.ValidateProjectSettingsBytes
	if local {
		validate = config.ValidateLocalSettingsBytes
	}
	raw, _, err := validate(data, path)
	if err != nil {
		return nil, err
	}
	list, _ := raw[config.KeyMCPServers].([]any)
	for _, item := range list {
		if m, _ := item.(map[string]any); m["name"] == name {
			return m, nil
		}
	}
	return nil, nil
}

func mcpServerFromEntry(m map[string]any, source string) config.MCPServer {
	s := config.MCPServer{Source: source}
	s.Name, _ = m["name"].(string)
	s.URL, _ = m["url"].(string)
	s.Command, _ = m["command"].(string)
	args, _ := m["args"].([]any)
	for _, arg := range args {
		v, _ := arg.(string)
		s.Args = append(s.Args, v)
	}
	env, _ := m["env"].(map[string]any)
	for k, v := range env {
		if s.Env == nil {
			s.Env = map[string]string{}
		}
		s.Env[k], _ = v.(string)
	}
	return s
}

func (p mcpPage) add(d tui.MCPServerDraft) string {
	s, problem := p.server(d, true)
	if problem != "" {
		return problem
	}
	origin, _ := config.MCPOrigin(s.URL)
	cred := config.MCPCredential{Origin: origin, Token: d.Token, TokenEnv: d.TokenEnv}
	withCred := cred.Token != "" || cred.TokenEnv != ""
	if withCred {
		if err := config.ValidateMCPCredential(cred); err != nil {
			return "credential " + err.Error() + "; nothing written"
		}
	}
	root := p.cache.ProjectRoot()
	file := projectSettingsPath(root)
	var created string
	if d.Local {
		file = config.LocalSettingsPath(root)
		isNew, reason, _, err := config.PersistLocal(root, config.KeyMCPServers, config.MCPServerAdd(s))
		if err != nil {
			return fmt.Sprintf("couldn't write %s: %s; nothing else was written", fserrors.CollapseControls(file), reason)
		}
		if isNew {
			created = "\n" + tui.RenderLocalSettingsIgnoreNotice(file, config.LocalSettingsLockPath(root))
		}
	} else {
		_, statErr := os.Stat(file)
		if reason, _, err := config.Persist(file, config.KeyMCPServers, config.MCPServerAdd(s)); err != nil {
			return fmt.Sprintf("couldn't write %s: %s; nothing else was written", fserrors.CollapseControls(file), reason)
		}
		if errors.Is(statErr, fs.ErrNotExist) {
			shown := permissions.BoundPromptFact(file)
			created = "\n" + tui.RenderProjectRootMarkerNotice(shown)
			if p.cache.Discovery() == discoveryLaunchDirOnly {
				created = "\n" + tui.RenderCrossModeMarkerNotice(shown)
			}
		}
	}
	shownFile := fserrors.CollapseControls(file)
	if withCred {
		global := SettingsPath(p.home)
		if reason, _, err := config.Persist(global, config.KeyMCPCredentials, config.MCPCredentialSet(cred)); err != nil {
			if p.manager != nil {
				p.manager.Add(s)
			}
			return fmt.Sprintf("%s was added to %s, but the credential was not saved: %s: %s; no approval was written",
				s.Name, shownFile, fserrors.CollapseControls(global), reason) + created
		}
		p.cache.SetMCPCredential(cred)
		if p.manager != nil {
			p.manager.CredentialsChanged()
		}
	}
	store := mcpapproval.StorePath(p.home)
	entry := mcpapproval.Entry{
		ProjectRoot: root, Name: s.Name, Decision: "approved", Modes: d.Modes,
		URL: s.URL, Command: s.Command, Args: s.Args, Env: s.Env,
	}
	err := mcpapproval.Record(store, entry)
	if p.manager != nil {
		p.manager.Add(s)
	}
	if err != nil {
		p.unsaved.failed(store, "add", entry, err)
		return fmt.Sprintf("%s was added to %s, but the approval was not saved to %s: %s; it is asked about at the next session start",
			s.Name, shownFile, fserrors.CollapseControls(store), fserrors.CollapseControls(err.Error())) + created
	}
	p.unsaved.saved(s.Name)
	return fmt.Sprintf("%s added to %s and approved", s.Name, shownFile) + created
}

func (p mcpPage) setModes(name string, modes []string) string {
	err := p.manager.SetModes(name, modes)
	p.noteManagerSave(name, "modes", err, func(e *mcpapproval.Entry) { e.Modes = modes })
	if err != nil {
		return "approval not saved: " + fserrors.CollapseControls(err.Error())
	}
	return name + " modes saved"
}

func (p mcpPage) approvalRequest(name string, grants []tui.PermissionRow) (tui.MCPApprovalRequest, string) {
	s, ok := p.manager.Server(name)
	if !ok {
		return tui.MCPApprovalRequest{}, name + " is no longer declared"
	}
	return mcpApprovalRequest(p.home, p.cache.ProjectRoot(), s, grants), ""
}

func (p mcpPage) answer(name string, ans tui.MCPApprovalAnswer) string {
	s, ok := p.manager.Server(name)
	if !ok {
		return name + " is no longer declared"
	}
	var notice string
	approvals := newMCPSessionApprovals()
	if !mcpRecordAnswer(p.home, p.cache.ProjectRoot(), s, ans, approvals, p.unsaved, func(n string) { notice = n }) {
		return ""
	}
	result := name + " declined"
	if ans.Choice == "approve" {
		_, notSaved, _ := approvals.lookup(s)
		p.manager.Approved(name, ans.Modes, notSaved)
		result = name + " approved"
	} else {
		p.manager.Declined(name)
	}
	return cmp.Or(notice, result)
}

func (p mcpPage) revoke(name string) string {
	err := p.manager.Revoke(name)
	p.noteManagerSave(name, "revoke", err, nil)
	if err != nil {
		return "approval not saved: " + fserrors.CollapseControls(err.Error())
	}
	return name + " approval revoked"
}

func (p mcpPage) pause(name string) string {
	err := p.manager.Pause(name)
	p.noteManagerSave(name, "pause", err, func(e *mcpapproval.Entry) { e.Paused = true })
	if err != nil {
		return "couldn't pause " + name + ": " + fserrors.CollapseControls(err.Error())
	}
	return name + " paused"
}

func (p mcpPage) resume(name string) string {
	err := p.manager.Resume(name)
	p.noteManagerSave(name, "resume", err, func(e *mcpapproval.Entry) { e.Paused = false })
	if err != nil {
		return "couldn't resume " + name + ": " + fserrors.CollapseControls(err.Error())
	}
	return name + " resumed"
}

var mcpSignIn = mcphost.SignIn

func (p mcpPage) signIn(ctx context.Context, name string, onReady func(tui.MCPSignInPrompt), commit func() bool) error {
	s, ok := p.manager.Server(name)
	if !ok {
		return errors.New(name + " is no longer declared")
	}
	for slices.ContainsFunc(p.manager.Snapshot(), func(st mcphost.ServerStatus) bool { return st.Name == name && st.State == mcphost.StateConnecting }) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	var before mcphost.ServerStatus
	snap := p.manager.Snapshot()
	if i := slices.IndexFunc(snap, func(st mcphost.ServerStatus) bool { return st.Name == name }); i >= 0 {
		before = snap[i]
	}
	login, err := mcpSignIn(ctx, mcphost.SignInConfig{ServerURL: s.URL, MaxMessageBytes: 2 * int64(p.cache.MaxToolOutputBytes()),
		OnReady: func(sp mcphost.SignInPrompt) {
			onReady(tui.MCPSignInPrompt{AuthorizationURL: sp.AuthorizationURL, AuthServerOrigin: sp.AuthServerOrigin, Port: sp.Port})
		}})
	switch {
	case errors.Is(err, mcphost.ErrSignInTimedOut):
		return tui.ErrMCPSignInTimedOut
	case errors.Is(err, mcphost.ErrNoSignInDetails) && before.State == mcphost.StateConnected && !before.SignedIn:
		return tui.ErrMCPSignInNotNeeded
	case err != nil:
		return p.manager.RedactError(err)
	case !commit():
		return context.Canceled
	}
	p.manager.SaveSignIn(name, mcphost.OAuthEntry{ServerURL: s.URL, Issuer: login.Issuer, ClientID: login.ClientID, ClientSecret: login.ClientSecret,
		AccessToken: login.AccessToken, RefreshToken: login.RefreshToken, ExpiresAt: login.ExpiresAt, TokenEndpoint: login.TokenEndpoint})
	p.manager.Reconnect(name)
	return nil
}

func (p mcpPage) signOut(name string) error {
	err := p.manager.SignOut(name)
	p.manager.Reconnect(name)
	return err
}

func (p mcpPage) remove(name string) string {
	root := p.cache.ProjectRoot()
	s, ok := p.manager.Server(name)
	if !ok {
		return name + " is no longer declared; nothing written"
	}
	local := s.Source == "settings.local.yaml"
	file := projectSettingsPath(root)
	if local {
		file = config.LocalSettingsPath(root)
	}
	shown := fserrors.CollapseControls(file)
	entry, err := mcpDeclared(file, local, name)
	switch {
	case err != nil:
		return fserrors.CollapseControls(err.Error()) + "; nothing written"
	case entry == nil:
		return fmt.Sprintf("%s is not declared in %s; nothing written", name, shown)
	}
	var reason config.PersistReason
	if local {
		_, reason, _, err = config.PersistLocal(root, config.KeyMCPServers, config.MCPServerRemove(name))
	} else {
		reason, _, err = config.Persist(file, config.KeyMCPServers, config.MCPServerRemove(name))
	}
	if err != nil {
		return fmt.Sprintf("couldn't write %s: %s; nothing else was changed", shown, reason)
	}
	var shared *config.MCPServer
	if local {
		if e, err := mcpDeclared(projectSettingsPath(root), false, name); err == nil && e != nil {
			sh := mcpServerFromEntry(e, "settings.yaml")
			shared = &sh
		}
	}
	p.manager.Remove(name, shared)
	notice := fmt.Sprintf("%s removed from %s", name, shown)
	prefix := "mcp__" + name + "__"
	deleted := 0
	var revokeNotices heldNotices
	for _, row := range p.grants() {
		if row.Entry.Kind == "tool" && (row.Layer == permissions.LayerLocal || row.Layer == "") && strings.HasPrefix(row.Entry.Subject, prefix) {
			p.revokeGrant(row, &revokeNotices)
			deleted++
		}
	}
	switch {
	case deleted == 1:
		notice += "; 1 saved tool permission deleted"
	case deleted > 1:
		notice += fmt.Sprintf("; %d saved tool permissions deleted", deleted)
	}
	for _, n := range revokeNotices {
		notice += "; " + n
	}
	store := mcpapproval.StorePath(p.home)
	err = mcpapproval.Remove(store, root, name)
	if err == nil {
		p.unsaved.saved(name)
	} else {
		p.unsaved.failed(store, "remove", mcpapproval.Entry{ProjectRoot: root, Name: name}, err)
		notice += fmt.Sprintf("; the approval was not deleted from %s: %s", fserrors.CollapseControls(store), fserrors.CollapseControls(err.Error()))
	}
	return notice
}
