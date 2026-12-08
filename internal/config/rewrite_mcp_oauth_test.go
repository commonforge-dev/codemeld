package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const chatGPTBlock = "  openai-chatgpt:\n" +
	"    access_token: at-value\n" +
	"    refresh_token: rt-value\n" +
	"    expires_at: \"2026-01-01T00:00:00Z\"\n" +
	"    account_id: acct-value\n"

const oauthEntryA = "  - server_url: \"http://127.0.0.1:9000/a\"\n" +
	"    issuer: \"http://127.0.0.1:9100\"\n" +
	"    client_id: cid-a\n" +
	"    access_token: at-a\n" +
	"    refresh_token: rt-a\n" +
	"    expires_at: \"2026-01-01T00:00:00Z\"\n" +
	"    token_endpoint: \"http://127.0.0.1:9100/token\"\n"

const oauthEntryB = "  - server_url: \"http://127.0.0.1:9000/b\"\n" +
	"    issuer: \"http://127.0.0.1:9100\"\n" +
	"    client_id: cid-b\n" +
	"    client_secret: cs-b\n" +
	"    access_token: at-b\n" +
	"    refresh_token: \"\"\n" +
	"    expires_at: \"2026-02-01T00:00:00Z\"\n" +
	"    token_endpoint: \"http://127.0.0.1:9100/token\"\n"

var oauthFile = "# global settings\n" +
	"auth:\n" +
	chatGPTBlock +
	"  # MCP logins\n" +
	"  mcp_oauth:\n" +
	reindent(oauthEntryA) +
	reindent(oauthEntryB) +
	"\n" +
	"attribution: false # keep\n"

func reindent(s string) string {
	return strings.ReplaceAll("  "+s, "\n    ", "\n      ")
}

func TestPersist_MCPOAuthCreatesAbsentFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "global", "settings.yaml")
	set := MCPOAuthSet{ServerURL: "http://127.0.0.1:9000/a", Issuer: "http://127.0.0.1:9100", ClientID: "cid-a",
		AccessToken: "at-a", RefreshToken: "rt-a", ExpiresAt: "2026-01-01T00:00:00Z", TokenEndpoint: "http://127.0.0.1:9100/token"}
	if _, _, err := Persist(path, KeyAuthMCPOAuth, set); err != nil {
		t.Fatalf("Persist: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("file mode = %#o, want 0600", perm)
	}
	if got, want := readMCPRewriteFile(t, path), "auth:\n  mcp_oauth:\n"+reindent(oauthEntryA); got != want {
		t.Fatalf("created file =\n%s\nwant\n%s", got, want)
	}
}

func TestPersist_MCPOAuthSetAndDeleteMatchServerURLExactly(t *testing.T) {
	newA := "    - server_url: \"http://127.0.0.1:9000/a\"\n" +
		"      issuer: \"http://127.0.0.1:9100\"\n" +
		"      client_id: cid-a\n" +
		"      access_token: at-new\n" +
		"      refresh_token: rt-new\n" +
		"      expires_at: \"2027-01-01T00:00:00Z\"\n" +
		"      token_endpoint: \"http://127.0.0.1:9100/token\"\n"
	setA := MCPOAuthSet{ServerURL: "http://127.0.0.1:9000/a", Issuer: "http://127.0.0.1:9100", ClientID: "cid-a",
		AccessToken: "at-new", RefreshToken: "rt-new", ExpiresAt: "2027-01-01T00:00:00Z", TokenEndpoint: "http://127.0.0.1:9100/token"}
	trailingSlash := setA
	trailingSlash.ServerURL = "http://127.0.0.1:9000/a/"
	head := "# global settings\nauth:\n" + chatGPTBlock + "  # MCP logins\n  mcp_oauth:\n"
	tail := "\nattribution: false # keep\n"
	for _, tc := range []struct {
		name    string
		payload any
		want    string
	}{
		{"replace", setA, head + newA + reindent(oauthEntryB) + tail},
		{"other spelling appends", trailingSlash,
			head + reindent(oauthEntryA) + reindent(oauthEntryB) + strings.Replace(newA, "9000/a\"", "9000/a/\"", 1) + tail},
		{"delete", MCPOAuthDelete{ServerURL: "http://127.0.0.1:9000/a"}, head + reindent(oauthEntryB) + tail},
		{"delete both", nil, "# global settings\nauth:\n" + chatGPTBlock + "  # MCP logins\n" + tail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, "settings.yaml", oauthFile)
			payloads := []any{tc.payload}
			if tc.payload == nil {
				payloads = []any{MCPOAuthDelete{ServerURL: "http://127.0.0.1:9000/a"}, MCPOAuthDelete{ServerURL: "http://127.0.0.1:9000/b"}}
			}
			for _, p := range payloads {
				if _, _, err := Persist(path, KeyAuthMCPOAuth, p); err != nil {
					t.Fatalf("Persist: %v", err)
				}
			}
			if got := readMCPRewriteFile(t, path); got != tc.want {
				t.Fatalf("rewritten file =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

func TestPersist_MCPOAuthDuplicatesCollapseOnWrite(t *testing.T) {
	path := writeMCPRewriteFile(t, "settings.yaml", "auth:\n  mcp_oauth:\n"+reindent(oauthEntryA)+reindent(oauthEntryA))
	set := MCPOAuthSet{ServerURL: "http://127.0.0.1:9000/a", Issuer: "http://127.0.0.1:9100", ClientID: "cid-a",
		AccessToken: "at-a", RefreshToken: "rt-a", ExpiresAt: "2026-01-01T00:00:00Z", TokenEndpoint: "http://127.0.0.1:9100/token"}
	if _, _, err := Persist(path, KeyAuthMCPOAuth, set); err != nil {
		t.Fatalf("Persist: %v", err)
	}
	if got, want := readMCPRewriteFile(t, path), "auth:\n  mcp_oauth:\n"+reindent(oauthEntryA); got != want {
		t.Fatalf("rewritten file =\n%s\nwant\n%s", got, want)
	}
}

func TestPersist_MCPOAuthDeleteAbsentWritesNothing(t *testing.T) {
	for _, original := range []string{oauthFile, "attribution: false\n"} {
		path := writeMCPRewriteFile(t, "settings.yaml", original)
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := Persist(path, KeyAuthMCPOAuth, MCPOAuthDelete{ServerURL: "http://127.0.0.1:9000/c"}); err != nil {
			t.Fatalf("Persist: %v", err)
		}
		after, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(before, after) || readMCPRewriteFile(t, path) != original {
			t.Fatal("deleting an absent entry rewrote the file")
		}
	}
	path := filepath.Join(t.TempDir(), "settings.yaml")
	if _, _, err := Persist(path, KeyAuthMCPOAuth, MCPOAuthDelete{ServerURL: "http://127.0.0.1:9000/c"}); err != nil {
		t.Fatalf("Persist: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("deleting from an absent file created it: %v", err)
	}
}

func TestPersist_MCPOAuthInsertsNextToChatGPT(t *testing.T) {
	original := "auth:\n" + chatGPTBlock + "attribution: false # keep\n"
	path := writeMCPRewriteFile(t, "settings.yaml", original)
	set := MCPOAuthSet{ServerURL: "http://127.0.0.1:9000/a", Issuer: "http://127.0.0.1:9100", ClientID: "cid-a",
		AccessToken: "at-a", RefreshToken: "rt-a", ExpiresAt: "2026-01-01T00:00:00Z", TokenEndpoint: "http://127.0.0.1:9100/token"}
	if _, _, err := Persist(path, KeyAuthMCPOAuth, set); err != nil {
		t.Fatalf("Persist: %v", err)
	}
	want := "auth:\n" + chatGPTBlock + "  mcp_oauth:\n" + reindent(oauthEntryA) + "attribution: false # keep\n"
	if got := readMCPRewriteFile(t, path); got != want {
		t.Fatalf("rewritten file =\n%s\nwant\n%s", got, want)
	}
}

func TestPersist_ChatGPTSignOutKeepsMCPLogins(t *testing.T) {
	path := writeMCPRewriteFile(t, "settings.yaml", oauthFile)
	if _, _, err := Persist(path, KeyAuthOpenAIChatGPT, AuthDelete); err != nil {
		t.Fatalf("Persist: %v", err)
	}
	want := strings.Replace(oauthFile, chatGPTBlock, "", 1)
	if got := readMCPRewriteFile(t, path); got != want {
		t.Fatalf("rewritten file =\n%s\nwant\n%s", got, want)
	}

	only := "# global settings\nauth:\n" + chatGPTBlock + "\nattribution: false # keep\n"
	path = writeMCPRewriteFile(t, "settings.yaml", only)
	if _, _, err := Persist(path, KeyAuthOpenAIChatGPT, AuthDelete); err != nil {
		t.Fatalf("Persist: %v", err)
	}
	if got, want := readMCPRewriteFile(t, path), "# global settings\nattribution: false # keep\n"; got != want {
		t.Fatalf("rewritten file =\n%s\nwant\n%s", got, want)
	}
}

func TestPersist_MCPOAuthKeepsFooterCommentAfterTheList(t *testing.T) {
	setA := MCPOAuthSet{ServerURL: "http://127.0.0.1:9000/a", Issuer: "http://127.0.0.1:9100", ClientID: "cid-a",
		AccessToken: "at-a", RefreshToken: "rt-a", ExpiresAt: "2026-01-01T00:00:00Z", TokenEndpoint: "http://127.0.0.1:9100/token"}
	setB := MCPOAuthSet{ServerURL: "http://127.0.0.1:9000/b", Issuer: "http://127.0.0.1:9100", ClientID: "cid-b", ClientSecret: "cs-b",
		AccessToken: "at-b", ExpiresAt: "2026-02-01T00:00:00Z", TokenEndpoint: "http://127.0.0.1:9100/token"}
	head := "attribution: false # keep\nauth:\n"
	list := "  mcp_oauth:\n"
	for _, footer := range []string{"# footer\n", "\n# footer\n# second line\n"} {
		for _, tc := range []struct {
			name     string
			original string
			payloads []any
			want     string
		}{
			{"replace", head + list + reindent(oauthEntryA) + strings.Replace(reindent(oauthEntryB), "at-b", "at-old", 1) + footer,
				[]any{setB}, head + list + reindent(oauthEntryA) + reindent(oauthEntryB) + footer},
			{"append", head + list + reindent(oauthEntryA) + footer, []any{setB},
				head + list + reindent(oauthEntryA) + reindent(oauthEntryB) + footer},
			{"delete one", head + list + reindent(oauthEntryA) + reindent(oauthEntryB) + footer,
				[]any{MCPOAuthDelete{ServerURL: setA.ServerURL}}, head + list + reindent(oauthEntryB) + footer},
			{"delete last removes auth", head + list + reindent(oauthEntryA) + footer,
				[]any{MCPOAuthDelete{ServerURL: setA.ServerURL}}, "attribution: false # keep\n" + footer},
			{"delete last keeps sibling", head + chatGPTBlock + list + reindent(oauthEntryA) + footer,
				[]any{MCPOAuthDelete{ServerURL: setA.ServerURL}}, head + chatGPTBlock + footer},
		} {
			t.Run(tc.name, func(t *testing.T) {
				path := writeMCPRewriteFile(t, "settings.yaml", tc.original)
				for _, p := range tc.payloads {
					if _, _, err := Persist(path, KeyAuthMCPOAuth, p); err != nil {
						t.Fatalf("Persist: %v", err)
					}
				}
				if got := readMCPRewriteFile(t, path); got != tc.want {
					t.Fatalf("rewritten file =\n%s\nwant\n%s", got, tc.want)
				}
			})
		}
	}
}
