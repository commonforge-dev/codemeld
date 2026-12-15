package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

func writeMCPRewriteFile(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readMCPRewriteFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRewriteKey_MCPServerAddKeepsBytesAndAppends(t *testing.T) {
	local := MCPServer{Name: "git", ID: "git", Command: "git-mcp", Args: []string{"--stdio", "a b"}, Env: map[string]string{"A": "b=c", "TOKEN": "x"}}
	wantLocal := map[string]any{"name": "git", "id": "git", "command": "git-mcp", "args": []any{"--stdio", "a b"}, "env": map[string]any{"A": "b=c", "TOKEN": "x"}}
	for _, tc := range []struct {
		name, original string
		add            MCPServer
		want           map[string]any
		count          int
	}{
		{"existing list", "# shared with the team\nwritable_folders:\n  - build # output\nmcp_servers:\n  - name: docs # first\n    id: docs\n    url: https://docs.example.com/mcp\n", local, wantLocal, 2},
		{"no mcp_servers key", "# shared with the team\nwritable_folders:\n  - build # output\n", local, wantLocal, 1},
		{"flow list", "# c\nmcp_servers: [{name: docs, id: docs, url: \"https://docs.example.com/mcp\"}]\n", MCPServer{Name: "web", ID: "web", URL: "https://mcp.example.com/mcp"},
			map[string]any{"name": "web", "id": "web", "url": "https://mcp.example.com/mcp"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, "settings.yaml", tc.original)
			if _, _, err := RewriteKey(path, KeyMCPServers, MCPServerAdd(tc.add)); err != nil {
				t.Fatalf("RewriteKey: %v", err)
			}
			got := readMCPRewriteFile(t, path)
			if !strings.HasPrefix(got, strings.TrimSuffix(tc.original, "]\n")) {
				t.Fatalf("rewritten file lost original bytes:\n%s\noriginal:\n%s", got, tc.original)
			}
			var raw struct {
				Servers []map[string]any `yaml:"mcp_servers"`
			}
			if err := yaml.Unmarshal([]byte(got), &raw); err != nil {
				t.Fatal(err)
			}
			if len(raw.Servers) != tc.count || !reflect.DeepEqual(raw.Servers[len(raw.Servers)-1], tc.want) {
				t.Fatalf("mcp_servers = %v, want %d entries ending with %v\n%s", raw.Servers, tc.count, tc.want, got)
			}
			if _, cat, err := ValidateProjectSettingsBytes([]byte(got), path); cat != LoadOK {
				t.Fatalf("rewritten file fails validation: %v\n%s", err, got)
			}
		})
	}
}

func TestRewriteKey_MCPServerAddKeepsFieldOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.local.yaml")
	if _, _, err := RewriteKey(path, KeyMCPServers, MCPServerAdd(MCPServer{Name: "git", ID: "git", Command: "git-mcp", Args: []string{"x"}, Env: map[string]string{"A": "1"}})); err != nil {
		t.Fatalf("RewriteKey: %v", err)
	}
	got := readMCPRewriteFile(t, path)
	name, command, args, env := strings.Index(got, "name:"), strings.Index(got, "command:"), strings.Index(got, "args:"), strings.Index(got, "env:")
	if !strings.HasPrefix(got, "mcp_servers:\n  - name: git\n    id: git\n") || name >= command || command >= args || args >= env {
		t.Fatalf("created file =\n%s\nwant mcp_servers with name, command, args, env in that order", got)
	}
}

func TestPersist_MCPServerAddWritesID(t *testing.T) {
	const original = "# team servers\nmcp_servers:\n  - name: web # keep\n    id: web\n    url: https://web.example.com/mcp\n"
	path := writeMCPRewriteFile(t, "settings.yaml", original)
	if _, _, err := Persist(path, KeyMCPServers, MCPServerAdd(MCPServer{Name: "docs", ID: "docs-id", URL: "https://mcp.example.com"})); err != nil {
		t.Fatalf("Persist: %v", err)
	}
	got := readMCPRewriteFile(t, path)
	if !strings.HasPrefix(got, original) {
		t.Fatalf("persisted file lost original bytes:\n%s", got)
	}
	var raw struct {
		Servers []map[string]any `yaml:"mcp_servers"`
	}
	if err := yaml.Unmarshal([]byte(got), &raw); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"name": "docs", "id": "docs-id", "url": "https://mcp.example.com"}
	if len(raw.Servers) != 2 || !reflect.DeepEqual(raw.Servers[1], want) {
		t.Fatalf("mcp_servers = %v, want 2 entries ending with %v\n%s", raw.Servers, want, got)
	}
}

func TestPersist_MCPServerAddRefusesAnEntryWithoutID(t *testing.T) {
	const original = "# team servers\nmcp_servers:\n  - name: web # keep\n    id: web\n    url: https://web.example.com/mcp\n"
	path := writeMCPRewriteFile(t, "settings.yaml", original)
	if _, _, err := Persist(path, KeyMCPServers, MCPServerAdd(MCPServer{Name: "docs", URL: "https://mcp.example.com"})); err == nil || !strings.Contains(err.Error(), "'id'") {
		t.Fatalf("Persist error = %v, want the missing id refused", err)
	}
	if got := readMCPRewriteFile(t, path); got != original {
		t.Fatalf("file changed after a refused add:\n%s", got)
	}
}

func TestRewriteKey_MCPServerAddRefusesDuplicateName(t *testing.T) {
	original := "mcp_servers:\n  - name: docs\n    id: docs\n    url: https://docs.example.com/mcp\n"
	path := writeMCPRewriteFile(t, "settings.yaml", original)
	if _, _, err := RewriteKey(path, KeyMCPServers, MCPServerAdd(MCPServer{Name: "docs", ID: "other", Command: "other"})); err == nil {
		t.Fatal("adding a name the file already declares succeeded")
	}
	if got := readMCPRewriteFile(t, path); got != original {
		t.Fatalf("file changed after a refused add:\n%s", got)
	}
}

func TestRewriteKey_MCPServerAddRefusesWhatTheLoaderRejects(t *testing.T) {
	for _, file := range []string{"settings.yaml", "settings.local.yaml"} {
		t.Run(file, func(t *testing.T) {
			original := "# keep\n"
			path := writeMCPRewriteFile(t, file, original)
			if _, _, err := RewriteKey(path, KeyMCPServers, MCPServerAdd(MCPServer{Name: "web", ID: "web", URL: "http://example.com/mcp"})); err == nil || !strings.Contains(err.Error(), "url") {
				t.Fatalf("RewriteKey error = %v, want the url refusal", err)
			}
			if got := readMCPRewriteFile(t, path); got != original {
				t.Fatalf("file changed after a refused add:\n%s", got)
			}
		})
	}
}

func TestRewriteKey_MCPServerRemoveKeepsEveryOtherByte(t *testing.T) {
	const head = "# shared with the team\nwritable_folders:\n  - build # output\nmcp_servers:\n"
	const docs = "  # the docs server\n  - name: docs # first\n    id: docs\n    url: https://docs.example.com/mcp\n"
	const web = "  - name: web\n    id: web\n    url: https://web.example.com/mcp\n"
	const git = "  - name: git\n    id: git\n    command: git-mcp\n    args: [--stdio]\n"
	const tail = "\n# trailing note\nmodel:\n  active: x\n"
	const fDocs = "  {name: docs, id: docs, url: \"https://docs.example.com/mcp\"}"
	const fWeb = "  {name: web, id: web, url: \"https://web.example.com/mcp\"}"
	const fGit = "  {name: git, id: git, command: git-mcp}"
	for _, tc := range []struct {
		name, original, remove, want string
	}{
		{"middle entry", head + docs + web + git + tail, "web", head + docs + git + tail},
		{"first entry", head + docs + web + git + tail, "docs", head + web + git + tail},
		{"last entry", head + docs + web + git + tail, "git", head + docs + web + tail},
		{"last entry before an EOF comment", head + docs + web + "\n# unrelated note\n", "web", head + docs + "\n# unrelated note\n"},
		{"last entry before an EOF comment without newline", head + docs + git + "\n  # unrelated note", "git", head + docs + "\n  # unrelated note"},
		{"flow list", "# c\nmcp_servers: [{name: docs, id: docs, url: \"https://docs.example.com/mcp\"}, {name: web, id: web, url: \"https://web.example.com/mcp\"}] # end\n", "docs",
			"# c\nmcp_servers: [{name: web, id: web, url: \"https://web.example.com/mcp\"}] # end\n"},
		{"multiline flow list final entry", "mcp_servers: [\n" + fDocs + ", # keep docs\n" + fWeb + "\n]\n", "web",
			"mcp_servers: [\n" + fDocs + " # keep docs\n]\n"},
		{"multiline flow list first entry", "mcp_servers: [\n" + fDocs + ",\n" + fWeb + ", # keep web\n" + fGit + " # keep git\n]\n", "docs",
			"mcp_servers: [\n" + fWeb + ", # keep web\n" + fGit + " # keep git\n]\n"},
		{"multiline flow list middle entry", "mcp_servers: [\n" + fDocs + ", # keep docs\n" + fWeb + ",\n" + fGit + " # keep git\n]\n", "web",
			"mcp_servers: [\n" + fDocs + ", # keep docs\n" + fGit + " # keep git\n]\n"},
		{"multiline flow list last of three", "mcp_servers: [\n" + fDocs + ", # keep docs\n" + fWeb + ", # keep web\n" + fGit + "\n]\n", "git",
			"mcp_servers: [\n" + fDocs + ", # keep docs\n" + fWeb + " # keep web\n]\n"},
		{"only entry", head + web + tail, "web", head[:len(head)-len("mcp_servers:\n")] + "mcp_servers: []\n" + tail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, "settings.yaml", tc.original)
			if _, _, err := RewriteKey(path, KeyMCPServers, MCPServerRemove(tc.remove)); err != nil {
				t.Fatalf("RewriteKey: %v", err)
			}
			if got := readMCPRewriteFile(t, path); got != tc.want {
				t.Fatalf("rewritten file:\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}

func TestRewriteKey_MCPServerRemoveKeepsEveryComment(t *testing.T) {
	const key = "# file head\nmcp_servers: # team-managed\n"
	const docs = "  # docs head\n  - name: docs # docs inline\n    id: docs\n    url: https://docs.example.com/mcp\n"
	const web = "  # web head\n  - name: web # web inline\n    id: web\n    url: https://web.example.com/mcp\n"
	const git = "  # git head\n  - name: git # git inline\n    id: git\n    command: git-mcp\n"
	const tail = "  # foot inside list\n# standalone after list\nwritable_folders:\n  - build\n# eof"
	const fDocs = "{name: docs, id: docs, url: \"https://docs.example.com/mcp\"}"
	const fTail = "# standalone after list\nwritable_folders:\n  - build\n# eof"
	for _, tc := range []struct {
		name, original, remove, want string
	}{
		{"block first", key + docs + web + git + tail, "docs", key + web + git + tail},
		{"block middle", key + docs + web + git + tail, "web", key + docs + git + tail},
		{"block last", key + docs + web + git + tail, "git", key + docs + web + tail},
		{"block sole", key + docs + tail, "docs", "# file head\nmcp_servers: [] # team-managed\n" + tail},
		{"block sole without comments", "mcp_servers:\n  - name: docs\n    id: docs\n    url: https://docs.example.com/mcp\nwritable_folders:\n  - build\n", "docs", "mcp_servers: []\nwritable_folders:\n  - build\n"},
		{"flow sole", "# file head\nmcp_servers: [" + fDocs + "] # team-managed\n" + fTail, "docs", "# file head\nmcp_servers: [] # team-managed\n" + fTail},
		{"flow sole on its own line", "mcp_servers: [\n  " + fDocs + "\n]\n" + fTail, "docs", "mcp_servers: []\n" + fTail},
		{"flow sole key comment", "mcp_servers: [ # team-managed\n  " + fDocs + "\n]\n" + fTail, "docs", "mcp_servers: [] # team-managed\n" + fTail},
		{"flow sole head comment", "mcp_servers: [\n  # docs head\n  " + fDocs + "\n]\n" + fTail, "docs", "mcp_servers: []\n  # docs head\n" + fTail},
		{"flow sole with trailing comma", "mcp_servers: [ # team-managed\n  " + fDocs + ", # docs inline\n]\n" + fTail, "docs",
			"mcp_servers: [] # team-managed\n  # docs inline\n" + fTail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, "settings.yaml", tc.original)
			if _, _, err := RewriteKey(path, KeyMCPServers, MCPServerRemove(tc.remove)); err != nil {
				t.Fatalf("RewriteKey: %v", err)
			}
			got := readMCPRewriteFile(t, path)
			if got != tc.want {
				t.Fatalf("rewritten file:\n%s\nwant:\n%s", got, tc.want)
			}
			if _, cat, err := ValidateProjectSettingsBytes([]byte(got), path); cat != LoadOK {
				t.Fatalf("rewritten file fails validation: %v\n%s", err, got)
			}
		})
	}
}

func TestRewriteKey_MCPServerRemoveAbsentNameWritesNothing(t *testing.T) {
	original := "# keep\nmcp_servers:\n  - name: docs\n    id: docs\n    url: https://docs.example.com/mcp\n"
	path := writeMCPRewriteFile(t, "settings.local.yaml", original)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := RewriteKey(path, KeyMCPServers, MCPServerRemove("web")); err != nil {
		t.Fatalf("RewriteKey: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := readMCPRewriteFile(t, path); got != original || !os.SameFile(before, after) {
		t.Fatalf("file rewritten for an absent name:\n%s", got)
	}
}

func TestRewriteKey_MCPServerRenameChangesOnlyTheName(t *testing.T) {
	const head = "# team servers\nmcp_servers: # managed\n"
	const web = "  # web head\n  - name: web # web inline\n    id: web\n    url: https://web.example.com/mcp\n"
	const tail = "# after\nwritable_folders:\n  - build\n"
	for _, tc := range []struct {
		name, file, original, want string
	}{
		{"block entry", "settings.yaml",
			head + web + "  # docs head\n  - name: docs # docs inline\n    id: srv\n    url: https://docs.example.com/mcp\n" + tail,
			head + web + "  # docs head\n  - name: docs2 # docs inline\n    id: srv\n    url: https://docs.example.com/mcp\n" + tail},
		{"block entry with id first", "settings.local.yaml",
			"mcp_servers:\n  - id: srv\n    name: \"docs\" # quoted\n    command: docs-mcp\n",
			"mcp_servers:\n  - id: srv\n    name: docs2 # quoted\n    command: docs-mcp\n"},
		{"flow list", "settings.yaml",
			"mcp_servers: [{name: web, id: web, url: \"https://web.example.com/mcp\"}, {name: docs, id: srv, url: \"https://docs.example.com/mcp\"}] # end\n",
			"mcp_servers: [{name: web, id: web, url: \"https://web.example.com/mcp\"}, {name: docs2, id: srv, url: \"https://docs.example.com/mcp\"}] # end\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, tc.file, tc.original)
			if _, _, err := RewriteKey(path, KeyMCPServers, MCPServerRename("srv", "docs2")); err != nil {
				t.Fatalf("RewriteKey: %v", err)
			}
			if got := readMCPRewriteFile(t, path); got != tc.want {
				t.Fatalf("rewritten file:\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}

func TestRewriteKey_MCPServerRenameRefusalsWriteNothing(t *testing.T) {
	const original = "# keep\nmcp_servers:\n  - name: web\n    id: w1\n    url: https://web.example.com/mcp\n  - name: docs\n    id: srv\n    url: https://docs.example.com/mcp\n"
	for _, tc := range []struct{ name, id, to string }{
		{"an id not in the file", "docs", "docs2"},
		{"another entry's name", "srv", "web"},
		{"another entry's id", "srv", "w1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, "settings.yaml", original)
			if _, _, err := RewriteKey(path, KeyMCPServers, MCPServerRename(tc.id, tc.to)); err == nil {
				t.Fatalf("renaming %s to %s succeeded", tc.id, tc.to)
			}
			if got := readMCPRewriteFile(t, path); got != original {
				t.Fatalf("file changed after a refused rename:\n%s", got)
			}
		})
	}
}

func TestRewriteKey_MCPServerRemoveMatchesTheID(t *testing.T) {
	const web = "  - name: web\n    id: w1\n    url: https://web.example.com/mcp\n"
	const docs = "  - name: docs\n    id: srv\n    url: https://docs.example.com/mcp\n"
	path := writeMCPRewriteFile(t, "settings.yaml", "mcp_servers:\n"+web+docs)
	if _, _, err := RewriteKey(path, KeyMCPServers, MCPServerRemove("w1")); err != nil {
		t.Fatalf("RewriteKey: %v", err)
	}
	if got, want := readMCPRewriteFile(t, path), "mcp_servers:\n"+docs; got != want {
		t.Fatalf("rewritten file:\n%s\nwant:\n%s", got, want)
	}
}

func TestRewriteKey_MCPServerRenameReplacesBlockScalarNames(t *testing.T) {
	for _, style := range []string{"|-", ">-"} {
		t.Run(style, func(t *testing.T) {
			original := "mcp_servers:\n  - name: " + style + " # block\n      docs\n    id: srv\n    url: https://docs.example.com/mcp\n"
			path := writeMCPRewriteFile(t, "settings.yaml", original)
			if _, loaded, err := ValidateProjectSettingsBytes([]byte(original), path); loaded != LoadOK {
				t.Fatalf("original does not validate: %v", err)
			}
			if _, _, err := RewriteKey(path, KeyMCPServers, MCPServerRename("srv", "docs2")); err != nil {
				t.Fatalf("RewriteKey: %v", err)
			}
			want := "mcp_servers:\n  - name: docs2 # block\n    id: srv\n    url: https://docs.example.com/mcp\n"
			if got := readMCPRewriteFile(t, path); got != want {
				t.Fatalf("rewritten file:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestRewriteKey_MCPServerRenameRefusesWhenAnAliasWouldChangeAnotherField(t *testing.T) {
	for _, tc := range []struct{ name, original string }{
		{"aliased id", "mcp_servers:\n  - name: &n docs\n    id: *n\n    url: https://docs.example.com/mcp\n"},
		{"aliased command", "mcp_servers:\n  - name: &n docs\n    id: srv\n    command: *n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, "settings.yaml", tc.original)
			if _, loaded, err := ValidateProjectSettingsBytes([]byte(tc.original), path); loaded != LoadOK {
				t.Fatalf("original does not validate: %v", err)
			}
			id := "srv"
			if tc.name == "aliased id" {
				id = "docs"
			}
			if _, _, err := RewriteKey(path, KeyMCPServers, MCPServerRename(id, "docs2")); err == nil {
				t.Fatal("rename succeeded")
			}
			if got := readMCPRewriteFile(t, path); got != tc.original {
				t.Fatalf("file changed after a refused rename:\n%s", got)
			}
		})
	}
}
