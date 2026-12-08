package config

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const mcpCredSecret = "sentinel-secret-value"

func TestMCPCredentials_GlobalLoadIntoCache(t *testing.T) {
	const path = "/home/u/.codemeld/global/settings.yaml"
	body := "mcp_credentials:\n" +
		"  - origin: https://A.Example.com:8443\n" +
		"    token: " + mcpCredSecret + "\n" +
		"  - origin: \"http://[::1]:9000\"\n" +
		"    token_env: MCP_TOKEN\n"
	raw, cat, err := ValidateGlobalSettingsBytes([]byte(body), path)
	if cat != LoadOK {
		t.Fatalf("ValidateGlobalSettingsBytes = %s, %v", cat, err)
	}
	composed, err := Compose(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCache(composed, "/proj", []string{path})
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	want := []MCPCredential{
		{Origin: "https://a.example.com:8443", Token: mcpCredSecret},
		{Origin: "http://[::1]:9000", TokenEnv: "MCP_TOKEN"},
	}
	if got := c.MCPCredentials(); !reflect.DeepEqual(got, want) {
		t.Fatalf("MCPCredentials() = %+v, want %+v", got, want)
	}
}

func TestMCPCredentials_GlobalLoadRejects(t *testing.T) {
	const path = "/home/u/.codemeld/global/settings.yaml"
	const valid = "  - origin: https://ok.example.com\n    token_env: OK_TOKEN\n"
	entry := func(origin string) string {
		return fmt.Sprintf("  - origin: %q\n    token: %s\n", origin, mcpCredSecret)
	}
	tests := []struct {
		name, entries, wantAt string
	}{
		{"path slash", entry("https://a.example.com/"), "mcp_credentials.1.origin: "},
		{"path", entry("https://a.example.com/mcp"), "mcp_credentials.1.origin: "},
		{"query", entry("https://a.example.com?a=1"), "mcp_credentials.1.origin: "},
		{"fragment", entry("https://a.example.com#x"), "mcp_credentials.1.origin: "},
		{"userinfo", entry("https://u:p@a.example.com"), "mcp_credentials.1.origin: "},
		{"http remote host", entry("http://a.example.com"), "mcp_credentials.1.origin: "},
		{"http private address", entry("http://10.0.0.1"), "mcp_credentials.1.origin: "},
		{"http localhost lookalike", entry("http://localhost.evil.example"), "mcp_credentials.1.origin: "},
		{"ftp", entry("ftp://a.example.com"), "mcp_credentials.1.origin: "},
		{"empty origin", entry(""), "mcp_credentials.1.origin: "},
		{"port 0", entry("https://a.example.com:0"), "mcp_credentials.1.origin: "},
		{"port 65536", entry("https://a.example.com:65536"), "mcp_credentials.1.origin: "},
		{"bracketed host name", entry("https://[example.com]"), "mcp_credentials.1.origin: "},
		{"bracketed IPv4", entry("https://[192.0.2.1]"), "mcp_credentials.1.origin: "},
		{"extra colon in host", entry("https://a.example.com:8443:443"), "mcp_credentials.1.origin: "},
		{"token and token_env", "  - origin: https://a.example.com\n    token: " + mcpCredSecret + "\n    token_env: A_TOKEN\n", "mcp_credentials.1"},
		{"neither token", "  - origin: https://a.example.com\n", "mcp_credentials.1"},
		{"empty token", "  - origin: https://a.example.com\n    token: \"\"\n", "mcp_credentials.1.token: "},
		{"token_env leading digit", "  - origin: https://a.example.com\n    token_env: 1BAD\n", "mcp_credentials.1.token_env: "},
		{"token_env dash", "  - origin: https://a.example.com\n    token_env: A-B\n", "mcp_credentials.1.token_env: "},
		{"token_env space", "  - origin: https://a.example.com\n    token_env: A B\n", "mcp_credentials.1.token_env: "},
		{"token_env empty", "  - origin: https://a.example.com\n    token_env: \"\"\n", "mcp_credentials.1.token_env: "},
		{"unknown field", entry("https://a.example.com") + "    scope: all\n", "mcp_credentials.1.scope: "},
		{"duplicate host case and default port", entry("https://A.example.com") + entry("https://a.example.com:443"),
			"mcp_credentials.2.origin: duplicate origin https://a.example.com (same as entry 1)"},
		{"duplicate localhost default port", entry("http://localhost") + entry("http://localhost:80"),
			"mcp_credentials.2.origin: duplicate origin http://localhost (same as entry 1)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := "mcp_credentials:\n" + valid + tt.entries
			_, cat, err := ValidateGlobalSettingsBytes([]byte(body), path)
			if cat != SchemaValidationError || err == nil {
				t.Fatalf("ValidateGlobalSettingsBytes = %s, %v; want a schema validation error\n%s", cat, err, body)
			}
			if want := path + ": schema validation failed at " + tt.wantAt; !strings.HasPrefix(err.Error(), want) {
				t.Fatalf("error %q does not start with %q", err, want)
			}
			if strings.Contains(err.Error(), mcpCredSecret) {
				t.Fatalf("error %q contains the token value", err)
			}
			if msg := FormatLoadError(path, cat, err, LaunchAborted); strings.Contains(msg, mcpCredSecret) {
				t.Fatalf("rendered message %q contains the token value", msg)
			}
		})
	}
}

func TestMCPOrigin(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"https://A.example.com:443/mcp?x=1", "https://a.example.com"},
		{"https://a.example.com:8443/x", "https://a.example.com:8443"},
		{"http://LOCALHOST:80/", "http://localhost"},
		{"https://[2001:DB8::1]:443", "https://[2001:db8::1]"},
		{"https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443"},
		{"http://[::1]:80", "http://[::1]"},
	} {
		if got, err := MCPOrigin(tc.in); err != nil || got != tc.want {
			t.Errorf("MCPOrigin(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{"http://a.example.com/", "https://u@a.example.com/", "https:///mcp", "https://[example.com]", "https://[example.com]:443", "https://[192.0.2.1]", "https://a.example.com:8443:443"} {
		if got, err := MCPOrigin(in); err == nil {
			t.Errorf("MCPOrigin(%q) = %q, nil; want an error", in, got)
		}
	}
}

func TestSetMCPCredential_ReplacesByOriginOrAppends(t *testing.T) {
	c, err := NewCache(map[string]any{KeyMCPCredentials: []any{
		map[string]any{"origin": "https://A.example.com", "token": "old"},
	}}, "/proj", nil)
	if err != nil {
		t.Fatal(err)
	}
	c.SetMCPCredential(MCPCredential{Origin: "https://a.example.com:443", Token: "new"})
	want := []MCPCredential{{Origin: "https://a.example.com", Token: "new"}}
	if got := c.MCPCredentials(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after replace MCPCredentials() = %+v, want %+v", got, want)
	}
	c.SetMCPCredential(MCPCredential{Origin: "https://b.example.com:8443", TokenEnv: "B_TOKEN"})
	want = append(want, MCPCredential{Origin: "https://b.example.com:8443", TokenEnv: "B_TOKEN"})
	if got := c.MCPCredentials(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after append MCPCredentials() = %+v, want %+v", got, want)
	}
	c.SetMCPCredential(MCPCredential{Origin: "https://c.example.com/mcp", Token: "bad"})
	if got := c.MCPCredentials(); !reflect.DeepEqual(got, want) {
		t.Fatalf("an invalid credential changed the list: %+v", got)
	}
}

func TestSetMCPCredential_ConcurrentWithReads(t *testing.T) {
	c, err := NewCache(map[string]any{}, "/proj", nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 50 {
				c.SetMCPCredential(MCPCredential{Origin: fmt.Sprintf("https://h%d.example.com", (i+j)%4), Token: "t"})
				_ = c.MCPCredentials()
			}
		})
	}
	wg.Wait()
	if got := len(c.MCPCredentials()); got != 4 {
		t.Fatalf("len(MCPCredentials()) = %d, want 4 distinct origins", got)
	}
}
