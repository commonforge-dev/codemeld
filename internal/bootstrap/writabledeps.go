package bootstrap

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/tui"
)

type writableFolders struct {
	home, projectRoot string
	allowed           bool
}

func newWritableFolders(home, projectRoot string, allowed bool) writableFolders {
	return writableFolders{home: home, projectRoot: projectRoot, allowed: allowed}
}

func (w writableFolders) deps(cache *config.Cache, authorizer *productionAuthorizer) tui.WritableFolderDeps {
	return tui.WritableFolderDeps{
		List: func() tui.WritableFoldersView {
			rows, unreadable := w.list()
			m, _ := callMode(context.Background(), authorizer.modeActive)
			return tui.WritableFoldersView{
				Rows:          rows,
				Unreadable:    unreadable,
				Mode:          m,
				Sandboxed:     authorizer.executionConstrained,
				Degraded:      authorizer.settingsBroken(),
				LayerAdmitted: w.projectRoot != "" && slices.Contains(cache.LayerPaths(), projectSettingsPath(w.projectRoot)),
				LocalAdmitted: cache.LocalAdmitted(),
			}
		},
		Add:    w.add,
		Remove: w.remove,
	}
}

func (w writableFolders) settingsPath(local bool) string {
	if local {
		return config.LocalSettingsPath(w.projectRoot)
	}
	return projectSettingsPath(w.projectRoot)
}

func (w writableFolders) entries(local bool) ([]string, error) {
	if w.projectRoot == "" {
		return nil, nil
	}
	path := w.settingsPath(local)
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
	value := raw[config.KeyWritableFolders]
	if value == nil {
		return nil, nil
	}
	items, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: writable_folders must be a list, got %T", path, value)
	}
	entries := make([]string, len(items))
	for i, item := range items {
		if entries[i], ok = item.(string); !ok {
			return nil, fmt.Errorf("%s: writable_folders entry %d must be a string, got %T", path, i, item)
		}
	}
	return entries, nil
}

func (w writableFolders) list() ([]tui.WritableFolderRow, string) {
	var rows []tui.WritableFolderRow
	for _, local := range []bool{false, true} {
		entries, err := w.entries(local)
		if err != nil {
			return nil, fserrors.CollapseControls(err.Error())
		}
		for _, entry := range entries {
			row := tui.WritableFolderRow{Entry: entry, Local: local}
			folders, notices, _ := permissions.ParseWritableFolders([]any{entry}, w.home, w.projectRoot)
			if len(folders) == 0 {
				row.Invalid = strings.Join(notices, "; ")
			} else {
				row.Resolved = folders[0]
			}
			rows = append(rows, row)
		}
	}
	return rows, ""
}

func (w writableFolders) add(entry string, local bool) string {
	if !w.allowed || w.projectRoot == "" {
		return blockedProjectUnavailable
	}
	folders, notices, err := permissions.ParseWritableFolders([]any{entry}, w.home, w.projectRoot)
	switch {
	case err != nil:
		return fserrors.CollapseControls(err.Error())
	case len(folders) == 0:
		return fserrors.CollapseControls(strings.Join(notices, "; ")) + "; nothing written"
	}
	for _, l := range []bool{false, true} {
		if current, err := w.entries(l); err == nil && slices.Contains(current, entry) {
			return fmt.Sprintf("%s is already in writable_folders in %s; nothing written", fserrors.CollapseControls(entry), fserrors.CollapseControls(w.settingsPath(l)))
		}
	}
	if problem := w.persist(local, config.WritableFolderAdd(entry)); problem != "" {
		return problem
	}
	msg := fmt.Sprintf("%s added to writable_folders in %s", fserrors.CollapseControls(entry), fserrors.CollapseControls(w.settingsPath(local)))
	for _, notice := range notices {
		msg += "; " + fserrors.CollapseControls(notice)
	}
	return msg
}

func (w writableFolders) remove(row tui.WritableFolderRow) string {
	if !w.allowed || w.projectRoot == "" {
		return blockedProjectUnavailable
	}
	if problem := w.persist(row.Local, config.WritableFolderRemove(row.Entry)); problem != "" {
		return problem
	}
	return fmt.Sprintf("%s removed from writable_folders in %s", fserrors.CollapseControls(row.Entry), fserrors.CollapseControls(w.settingsPath(row.Local)))
}

func (w writableFolders) persist(local bool, payload any) string {
	var reason config.PersistReason
	var err error
	if local {
		_, reason, _, err = config.PersistLocal(w.projectRoot, config.KeyWritableFolders, payload)
	} else {
		reason, _, err = config.Persist(w.settingsPath(false), config.KeyWritableFolders, payload)
	}
	if err != nil {
		return fmt.Sprintf("couldn't update %s: %s", fserrors.CollapseControls(w.settingsPath(local)), reason)
	}
	return ""
}

type outsideCommands struct {
	projectRoot string
	allowed     bool
}

func (w writableFolders) outsideCommands() outsideCommands {
	return outsideCommands{projectRoot: w.projectRoot, allowed: w.allowed}
}

func (o outsideCommands) entries() ([]string, error) {
	if o.projectRoot == "" {
		return nil, nil
	}
	path := config.LocalSettingsPath(o.projectRoot)
	data, found, ok := fsutil.ReadSettingsBytes(path)
	if !ok {
		return nil, fmt.Errorf("%s: %w", path, errSettingsUnreadable)
	}
	if !found {
		return nil, nil
	}
	raw, _, err := config.ValidateLocalSettingsBytes(data, path)
	if err != nil {
		return nil, err
	}
	value := raw[config.KeyOutsideSandboxCommands]
	if value == nil {
		return nil, nil
	}
	items, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: outside_sandbox_commands must be a list, got %T", path, value)
	}
	entries := make([]string, len(items))
	for i, item := range items {
		if entries[i], ok = item.(string); !ok {
			return nil, fmt.Errorf("%s: outside_sandbox_commands entry %d must be a string, got %T", path, i, item)
		}
	}
	return entries, nil
}

func (o outsideCommands) list() ([]tui.WritableFolderRow, string) {
	entries, err := o.entries()
	if err != nil {
		return nil, fserrors.CollapseControls(err.Error())
	}
	path := config.LocalSettingsPath(o.projectRoot)
	rows := make([]tui.WritableFolderRow, len(entries))
	for i, entry := range entries {
		rows[i].Entry = entry
		raw := map[string]any{"kind": "direct", "subject": entry, "path_scope": "*", "grant_kind": "global"}
		if _, err := permissions.ParseEntry(raw, path, i); err != nil {
			rows[i].Invalid = fserrors.CollapseControls(err.Error())
		}
	}
	return rows, ""
}

func (o outsideCommands) remove(entry string) string {
	if !o.allowed || o.projectRoot == "" {
		return blockedProjectUnavailable
	}
	path := config.LocalSettingsPath(o.projectRoot)
	current, err := o.entries()
	if err != nil {
		return fserrors.CollapseControls(err.Error()) + "; nothing written"
	}
	if !slices.Contains(current, entry) {
		return fmt.Sprintf("%s is not in outside_sandbox_commands in %s; nothing written", fserrors.CollapseControls(entry), fserrors.CollapseControls(path))
	}
	if _, reason, _, err := config.PersistLocal(o.projectRoot, config.KeyOutsideSandboxCommands, config.WritableFolderRemove(entry)); err != nil {
		return fmt.Sprintf("couldn't update %s: %s", fserrors.CollapseControls(path), reason)
	}
	return fmt.Sprintf("%s removed from outside_sandbox_commands in %s", fserrors.CollapseControls(entry), fserrors.CollapseControls(path))
}
