package bootstrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/mcpapproval"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/tui"
)

func writeGrantSettings(t *testing.T, path string, subjects ...string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("permissions:\n")
	for _, s := range subjects {
		b.WriteString(`  - {kind: tool, subject: "` + s + `", grant_kind: project}` + "\n")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func loadedGrantRows(t *testing.T, home, root string) []tui.PermissionRow {
	t.Helper()
	var c ConfigComposition
	var err error
	if c.ProjectLayer, c.ProjectPresent, err = readAdmittedProjectSettingsLayer(root); err != nil {
		t.Fatalf("read settings.yaml: %v", err)
	}
	if c.LocalLayer, c.LocalPresent, err = readAdmittedLocalSettingsLayer(root); err != nil {
		t.Fatalf("read settings.local.yaml: %v", err)
	}
	rows, err := launchPermissionRows(settingsLayerSnapshots(home, root, nil, true, c))
	if err != nil {
		t.Fatalf("launchPermissionRows: %v", err)
	}
	return rows
}

func changedServerProject(t *testing.T, server string) (home, root string) {
	t.Helper()
	home, root = t.TempDir(), t.TempDir()
	seedMCPStore(t, home, mcpapproval.Entry{ProjectRoot: root, ID: server, Decision: "approved", Modes: []string{"plan"}, URL: "https://a.example.com/mcp"})
	return home, root
}

func TestMCPReapprovalNote_CountsSavedLocalToolGrants(t *testing.T) {
	for _, tc := range []struct {
		name     string
		subjects []string
		want     string
	}{
		{"two grants", []string{"mcp__docs__search", "mcp__docs__fetch"}, "2 saved tool grants for `docs` will apply to this server"},
		{"one grant", []string{"mcp__docs__search"}, "1 saved tool grant for `docs` will apply to this server"},
		{"duplicate grant", []string{"mcp__docs__search", "mcp__docs__search"}, "1 saved tool grant for `docs` will apply to this server"},
		{"duplicate plus another", []string{"mcp__docs__search", "mcp__docs__search", "mcp__docs__fetch"}, "2 saved tool grants for `docs` will apply to this server"},
		{"whole server", []string{"mcp__docs__*"}, "a saved grant for every tool of `docs` will apply to this server"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, root := changedServerProject(t, "docs")
			writeGrantSettings(t, config.LocalSettingsPath(root), tc.subjects...)
			rows := loadedGrantRows(t, home, root)
			if got := mcpReapprovalNote(home, root, "docs", "docs", rows); got != tc.want {
				t.Fatalf("note = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMCPReapprovalNote_CountsGrantsByIDAndNamesTheServer(t *testing.T) {
	home, root := changedServerProject(t, "srv")
	writeGrantSettings(t, config.LocalSettingsPath(root), "mcp__srv__search", "mcp__srv__fetch", "mcp__docs__search", "mcp__docs__*")
	if got, want := mcpReapprovalNote(home, root, "srv", "docs", loadedGrantRows(t, home, root)), "2 saved tool grants for `docs` will apply to this server"; got != want {
		t.Fatalf("note = %q, want %q", got, want)
	}
}

func TestMCPReapprovalNote_IgnoresGrantsThatDoNotCarryOver(t *testing.T) {
	t.Run("settings.yaml only", func(t *testing.T) {
		home, root := changedServerProject(t, "docs")
		writeGrantSettings(t, projectSettingsPath(root), "mcp__docs__search", "mcp__docs__fetch")
		if got := mcpReapprovalNote(home, root, "docs", "docs", loadedGrantRows(t, home, root)); got != "" {
			t.Fatalf("note = %q, want empty", got)
		}
	})
	for _, tc := range []struct{ name, server, subject string }{
		{"other server", "docs", "mcp__docs2__search"},
		{"shorter name", "doc-s", "mcp__doc__search"},
		{"longer name", "doc", "mcp__docs__search"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, root := changedServerProject(t, tc.server)
			writeGrantSettings(t, config.LocalSettingsPath(root), tc.subject)
			rows := loadedGrantRows(t, home, root)
			if len(rows) != 1 {
				t.Fatalf("rows = %+v, want the one loaded grant", rows)
			}
			if got := mcpReapprovalNote(home, root, tc.server, tc.server, rows); got != "" {
				t.Fatalf("note = %q, want empty", got)
			}
		})
	}
	tool := permissions.PermissionEntry{Kind: "tool", Subject: "mcp__docs__search", GrantKind: "project"}
	direct := tool
	direct.Kind = "direct"
	folder := tool
	folder.GrantKind = "folder"
	for _, tc := range []struct {
		name string
		row  tui.PermissionRow
	}{
		{"session grant", tui.PermissionRow{Entry: tool}},
		{"project layer", tui.PermissionRow{Entry: tool, Layer: permissions.LayerProject}},
		{"global layer", tui.PermissionRow{Entry: tool, Layer: permissions.LayerGlobal}},
		{"direct kind", tui.PermissionRow{Entry: direct, Layer: permissions.LayerLocal}},
		{"folder grant kind", tui.PermissionRow{Entry: folder, Layer: permissions.LayerLocal}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, root := changedServerProject(t, "docs")
			if got := mcpReapprovalNote(home, root, "docs", "docs", []tui.PermissionRow{tc.row}); got != "" {
				t.Fatalf("note = %q, want empty", got)
			}
		})
	}
}

func TestMCPReapprovalNote_OnlyForAStoppedMatchingApproval(t *testing.T) {
	for _, tc := range []struct {
		name string
		seed []mcpapproval.Entry
	}{
		{"first-time server", nil},
		{"declined server", []mcpapproval.Entry{{ID: "docs", Decision: "declined", Modes: []string{"build"}, URL: "https://a.example.com/mcp"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, root := t.TempDir(), t.TempDir()
			for _, e := range tc.seed {
				e.ProjectRoot = root
				seedMCPStore(t, home, e)
			}
			writeGrantSettings(t, config.LocalSettingsPath(root), "mcp__docs__search", "mcp__docs__fetch")
			rows := loadedGrantRows(t, home, root)
			if len(rows) != 2 {
				t.Fatalf("rows = %+v, want both loaded grants", rows)
			}
			if got := mcpReapprovalNote(home, root, "docs", "docs", rows); got != "" {
				t.Fatalf("note = %q, want empty", got)
			}
		})
	}
}

func TestStartMCPApprovals_RequestCarriesTheGrantsNote(t *testing.T) {
	home, root := changedServerProject(t, "docs")
	writeGrantSettings(t, config.LocalSettingsPath(root), "mcp__docs__search", "mcp__docs__fetch", "mcp__fresh__search")
	rows := loadedGrantRows(t, home, root)
	f := &fakeMCPAsk{}
	notices := &noticeLog{}
	stop := startMCPApprovals(t.Context(), f.ask, notices.notice, newMCPSessionApprovals(), alwaysPendingMCP, []config.MCPServer{
		{Name: "docs", ID: "docs", URL: "https://b.example.com/mcp"},
		{Name: "fresh", ID: "fresh", URL: "https://fresh.example.com/mcp"},
	}, root, home, rows)
	stop()

	if len(f.requests) != 2 {
		t.Fatalf("requests = %+v, want docs and fresh", f.requests)
	}
	want := "2 saved tool grants for `docs` will apply to this server"
	if got := f.requests[0].GrantsNote; got != want || got != mcpReapprovalNote(home, root, "docs", "docs", rows) {
		t.Errorf("docs GrantsNote = %q, want %q", got, want)
	}
	if got := f.requests[1].GrantsNote; got != "" {
		t.Errorf("fresh GrantsNote = %q, want empty", got)
	}
}
