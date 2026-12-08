package mcphost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client/transport"
)

func TestLoadOAuthEntry(t *testing.T) {
	entry := func(url, access, expires string) string {
		return "    - server_url: \"" + url + "\"\n      issuer: https://as.example\n      client_id: cid\n      access_token: " + access +
			"\n      refresh_token: \"\"\n      expires_at: \"" + expires + "\"\n      token_endpoint: https://as.example/token\n"
	}
	const url = "https://mcp.example/a"
	for _, tc := range []struct {
		name, body string
		want       string
	}{
		{"first match wins", "auth:\n  mcp_oauth:\n" + entry(url, "first", futureExpiry) + entry(url, "second", futureExpiry), "first"},
		{"malformed entry counts as absent", "auth:\n  mcp_oauth:\n" + entry(url, "bad", "tomorrow") + entry(url, "good", futureExpiry), "good"},
		{"wrong-shaped element counts as absent", "auth:\n  mcp_oauth:\n    - broken\n    - [1, 2]\n" + entry(url, "good", futureExpiry), "good"},
		{"exact URL only", "auth:\n  mcp_oauth:\n" + entry(url+"/", "slash", futureExpiry) + entry("https://MCP.example/a", "case", futureExpiry), ""},
		{"no auth block", "attribution: false\n", ""},
		{"not YAML", "auth: [\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "settings.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			e, ok, err := loadOAuthEntry(path, url)
			if err != nil || ok != (tc.want != "") || e.AccessToken != tc.want {
				t.Fatalf("loadOAuthEntry = %+v, %v, %v; want access token %q", e, ok, err, tc.want)
			}
			if ok && (e.ServerURL != url || e.Issuer != "https://as.example" || !e.ExpiresAt.Equal(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC))) {
				t.Fatalf("entry = %+v", e)
			}
		})
	}
	if _, ok, err := loadOAuthEntry(filepath.Join(t.TempDir(), "missing.yaml"), url); ok || err != nil {
		t.Fatalf("missing file = %v, %v", ok, err)
	}
}

func TestOAuthTokenStore(t *testing.T) {
	m := NewManager(ManagerConfig{Cache: mgrCache(t, t.TempDir(), nil)})
	store := oauthTokenStore{m: m, url: "https://mcp.example/a"}
	if _, err := store.GetToken(context.Background()); !errors.Is(err, transport.ErrNoToken) {
		t.Fatalf("GetToken without a login = %v", err)
	}
	l := &oauthLogin{url: store.url, entry: OAuthEntry{ServerURL: store.url, Issuer: "https://as.example", AccessToken: oldAccess, RefreshToken: oldRefresh}}
	m.logins[store.url] = l
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.GetToken(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("GetToken with a canceled context = %v", err)
	}
	if err := (loginStore{m: m, l: l}).SaveToken(canceled, &transport.Token{AccessToken: newAccess}); !errors.Is(err, context.Canceled) {
		t.Fatalf("SaveToken with a canceled context = %v", err)
	}
	if err := store.SaveToken(context.Background(), &transport.Token{AccessToken: newAccess}); err == nil {
		t.Fatal("a connection's token store accepted a refreshed token")
	}

	expires := time.Now().Add(time.Hour)
	if err := (loginStore{m: m, l: l}).SaveToken(context.Background(), &transport.Token{Issuer: "https://as.example", AccessToken: newAccess, RefreshToken: newRefresh, ExpiresAt: expires}); err != nil {
		t.Fatalf("SaveToken = %v, want nil even when the save fails", err)
	}
	tok, err := store.GetToken(context.Background())
	if err != nil || tok.AccessToken != newAccess || tok.RefreshToken != newRefresh || tok.Issuer != "https://as.example" || tok.TokenType != "Bearer" || !tok.ExpiresAt.Equal(expires) {
		t.Fatalf("GetToken after save = %+v, %v", tok, err)
	}
	if got := m.redactor.Redact(newAccess + " " + newRefresh); got != "[redacted] [redacted]" {
		t.Fatalf("redacted = %q", got)
	}
}

func TestOAuthEntryWritesRefuseEmptyPath(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := saveOAuthEntry("", OAuthEntry{ServerURL: "https://mcp.example/a"}); err == nil {
		t.Fatal("save with no global settings path succeeded")
	}
	if err := deleteOAuthEntry("", "https://mcp.example/a"); err == nil {
		t.Fatal("delete with no global settings path succeeded")
	}
	if entries, _ := os.ReadDir("."); len(entries) != 0 {
		t.Fatalf("files written to the working directory: %v", entries)
	}
}
