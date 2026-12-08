package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mcpCredFile = "# global settings\n" +
	"auth:\n" +
	"  openai-chatgpt:\n" +
	"    access_token: at-value # session\n" +
	"    refresh_token: rt-value\n" +
	"    expires_at: \"2026-01-01T00:00:00Z\"\n" +
	"    account_id: acct-value\n" +
	"\n" +
	"# tokens for remote MCP servers\n" +
	"mcp_credentials:\n" +
	"  # work server\n" +
	"  - origin: https://A.example.com\n" +
	"    token: old-token\n" +
	"  # local server\n" +
	"  - origin: http://localhost:9000\n" +
	"    token_env: LOCAL_TOKEN\n" +
	"\n" +
	"attribution: false # keep\n"

func TestPersist_MCPCredentialCreatesAbsentFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "global", "settings.yaml")
	if _, _, err := Persist(path, KeyMCPCredentials, MCPCredentialSet{Origin: "https://mcp.example.com", Token: mcpCredSecret}); err != nil {
		t.Fatalf("Persist: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("file mode = %#o, want 0600", perm)
	}
	got := readMCPRewriteFile(t, path)
	if want := "mcp_credentials:\n  - origin: https://mcp.example.com\n    token: " + mcpCredSecret + "\n"; got != want {
		t.Fatalf("created file =\n%s\nwant\n%s", got, want)
	}
	if _, cat, err := ValidateGlobalSettingsBytes([]byte(got), path); cat != LoadOK {
		t.Fatalf("created file fails global validation: %v", err)
	}
}

func TestPersist_MCPCredentialReplacesOrAppendsKeepingBytes(t *testing.T) {
	for _, tc := range []struct {
		name, original string
		set            MCPCredentialSet
		want           string
	}{
		{"replace by normalized origin", mcpCredFile, MCPCredentialSet{Origin: "https://a.example.com:443", Token: "new-token"},
			strings.Replace(mcpCredFile, "  - origin: https://A.example.com\n    token: old-token\n", "  - origin: https://a.example.com\n    token: new-token\n", 1)},
		{"replace token with token_env", mcpCredFile, MCPCredentialSet{Origin: "http://LOCALHOST:9000", TokenEnv: "OTHER"},
			strings.Replace(mcpCredFile, "  - origin: http://localhost:9000\n    token_env: LOCAL_TOKEN\n", "  - origin: http://localhost:9000\n    token_env: OTHER\n", 1)},
		{"append new origin", mcpCredFile, MCPCredentialSet{Origin: "https://b.example.com:8443", Token: "b-token"},
			strings.Replace(mcpCredFile, "    token_env: LOCAL_TOKEN\n", "    token_env: LOCAL_TOKEN\n  - origin: \"https://b.example.com:8443\"\n    token: b-token\n", 1)},
		{"replace in flow list", "# c\nmcp_credentials: [{origin: \"https://A.example.com\", token: old}, {origin: \"https://b.example.com\", token: b}] # end\n",
			MCPCredentialSet{Origin: "https://a.example.com", Token: "new"},
			"# c\nmcp_credentials: [{origin: https://a.example.com, token: new}, {origin: \"https://b.example.com\", token: b}] # end\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, "settings.yaml", tc.original)
			if _, _, err := Persist(path, KeyMCPCredentials, tc.set); err != nil {
				t.Fatalf("Persist: %v", err)
			}
			got := readMCPRewriteFile(t, path)
			if got != tc.want {
				t.Fatalf("rewritten file =\n%s\nwant\n%s", got, tc.want)
			}
			if _, cat, err := ValidateGlobalSettingsBytes([]byte(got), path); cat != LoadOK {
				t.Fatalf("rewritten file fails global validation: %v", err)
			}
		})
	}
}

func TestPersist_MCPCredentialReplaceKeepsCommentsInEntry(t *testing.T) {
	const commented = "mcp_credentials:\n" +
		"  - origin: https://a.example.com # work\n" +
		"    # rotated monthly\n" +
		"    token: old # retain this note\n" +
		"  - {origin: https://b.example.com, # b note\n" +
		"     token: b-old} # flow note\n" +
		"  - origin: https://c.example.com\n" +
		"    # env note\n" +
		"    token_env: C_TOKEN # c note\n" +
		"attribution: false # tail\n"
	for _, tc := range []struct {
		name string
		set  MCPCredentialSet
		want string
	}{
		{"block entry, not last", MCPCredentialSet{Origin: "https://a.example.com", Token: "new"},
			strings.Replace(commented, "token: old #", "token: new #", 1)},
		{"block entry, token to token_env", MCPCredentialSet{Origin: "https://A.example.com", TokenEnv: "A_TOKEN"},
			strings.Replace(commented, "token: old #", "token_env: A_TOKEN #", 1)},
		{"flow entry", MCPCredentialSet{Origin: "https://b.example.com", TokenEnv: "B_TOKEN"},
			strings.Replace(commented, "token: b-old}", "token_env: B_TOKEN}", 1)},
		{"block entry, last", MCPCredentialSet{Origin: "https://c.example.com", Token: "c-new"},
			strings.Replace(commented, "token_env: C_TOKEN #", "token: c-new #", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, "settings.yaml", commented)
			if _, _, err := Persist(path, KeyMCPCredentials, tc.set); err != nil {
				t.Fatalf("Persist: %v", err)
			}
			if got := readMCPRewriteFile(t, path); got != tc.want {
				t.Fatalf("rewritten file =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

func TestPersist_MCPCredentialReplacesAnyStringPresentation(t *testing.T) {
	const head = "# head\nmcp_credentials:\n  # a\n"
	const tail = "  - origin: https://z.example.com\n    token: z # z note\nattribution: false # tail\n"
	for _, tc := range []struct {
		name, entry string
		set         MCPCredentialSet
		want        string
	}{
		{"literal block token", "  - origin: https://a.example.com\n    token: |- # note\n      old\n",
			MCPCredentialSet{Origin: "https://a.example.com", Token: "new"},
			"  - origin: https://a.example.com\n    token: new # note\n"},
		{"folded block token to token_env", "  - origin: https://a.example.com\n    token: >\n      old\n      older\n",
			MCPCredentialSet{Origin: "https://a.example.com", TokenEnv: "A_TOKEN"},
			"  - origin: https://a.example.com\n    token_env: A_TOKEN\n"},
		{"folded origin kept when already normal", "  - origin: >-\n      https://a.example.com\n    token: old\n",
			MCPCredentialSet{Origin: "https://a.example.com", Token: "new"},
			"  - origin: >-\n      https://a.example.com\n    token: new\n"},
		{"folded origin normalized", "  - origin: >-\n      https://A.example.com:443\n    token: old\n",
			MCPCredentialSet{Origin: "https://a.example.com", Token: "new"},
			"  - origin: https://a.example.com\n    token: new\n"},
		{"multi-line quoted token", "  - origin: https://a.example.com\n    token: \"old\n      older\" # q\n",
			MCPCredentialSet{Origin: "https://a.example.com", Token: "new"},
			"  - origin: https://a.example.com\n    token: new # q\n"},
		{"double-quoted token key to token_env", "  - origin: https://a.example.com\n    \"token\": old # k\n",
			MCPCredentialSet{Origin: "https://a.example.com", TokenEnv: "A_TOKEN"},
			"  - origin: https://a.example.com\n    \"token_env\": A_TOKEN # k\n"},
		{"single-quoted token_env key to token", "  - origin: https://a.example.com\n    'token_env': A_TOKEN\n",
			MCPCredentialSet{Origin: "https://a.example.com", Token: "new"},
			"  - origin: https://a.example.com\n    'token': new\n"},
		{"quoted key in flow entry", "  - {origin: https://a.example.com, 'token': old}\n",
			MCPCredentialSet{Origin: "https://a.example.com", TokenEnv: "A_TOKEN"},
			"  - {origin: https://a.example.com, 'token_env': A_TOKEN}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, "settings.yaml", head+tc.entry+tail)
			if _, _, err := Persist(path, KeyMCPCredentials, tc.set); err != nil {
				t.Fatalf("Persist: %v", err)
			}
			got := readMCPRewriteFile(t, path)
			if want := head + tc.want + tail; got != want {
				t.Fatalf("rewritten file =\n%s\nwant\n%s", got, want)
			}
			raw, cat, err := ValidateGlobalSettingsBytes([]byte(got), path)
			if cat != LoadOK {
				t.Fatalf("rewritten file fails global validation: %v", err)
			}
			creds, err := parseMCPCredentials(raw)
			if err != nil {
				t.Fatal(err)
			}
			want := MCPCredential{Origin: "https://a.example.com", Token: tc.set.Token, TokenEnv: tc.set.TokenEnv}
			if len(creds) != 2 || creds[0] != want || creds[1] != (MCPCredential{Origin: "https://z.example.com", Token: "z"}) {
				t.Fatalf("credentials after rewrite = %+v, want %+v then z", creds, want)
			}
		})
	}
}

func TestPersist_MCPCredentialRefusesInvalidPayload(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		set         MCPCredentialSet
	}{
		{"empty token", "token: ", MCPCredentialSet{Origin: "https://a.example.com"}},
		{"bad token_env", "token_env: ", MCPCredentialSet{Origin: "https://a.example.com", TokenEnv: "1BAD"}},
		{"origin with path", "origin: ", MCPCredentialSet{Origin: "https://a.example.com/mcp", Token: mcpCredSecret}},
		{"bracketed host name", "origin: ", MCPCredentialSet{Origin: "https://[example.com]", Token: mcpCredSecret}},
		{"extra colon in host", "origin: ", MCPCredentialSet{Origin: "https://a.example.com:8443:443", Token: mcpCredSecret}},
		{"token and token_env", "token: ", MCPCredentialSet{Origin: "https://a.example.com", Token: mcpCredSecret, TokenEnv: "A_TOKEN"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMCPRewriteFile(t, "settings.yaml", mcpCredFile)
			_, _, err := Persist(path, KeyMCPCredentials, tc.set)
			if err == nil || !strings.Contains(err.Error(), "mcp_credentials "+tc.field) {
				t.Fatalf("Persist error = %v, want a refusal naming %q", err, tc.field)
			}
			if strings.Contains(err.Error(), mcpCredSecret) {
				t.Fatalf("error %q contains the token value", err)
			}
			if got := readMCPRewriteFile(t, path); got != mcpCredFile {
				t.Fatalf("file changed after a refused payload:\n%s", got)
			}
		})
	}
}
