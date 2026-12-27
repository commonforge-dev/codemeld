package events

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"codemeld.dev/codemeld/internal/sessions"
)

func TestSandboxWriteRefused_RoundTripsThroughSessionFile(t *testing.T) {
	want := []SandboxWriteRefused{
		{Path: "/ssdtmp/go-build/e3/x-a", Process: "go", Folder: "/ssdtmp/go-build", Variable: "GOCACHE"},
		{Path: "/opt/cache/f", Process: "cc", Folder: "/opt/cache"},
		{Path: "/etc/x", Process: "sh", Reason: "blocked path"},
	}
	path := filepath.Join(t.TempDir(), "session.json")
	store := sessions.New(path, newSession())
	for _, p := range want {
		if _, err := Append(store, p); err != nil {
			t.Fatalf("Append(%+v) error = %v", p, err)
		}
	}
	if _, _, err := store.Flush(context.Background()); err != nil {
		t.Fatalf("Flush error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read session file: %v", err)
	}
	loaded, err := sessions.Unmarshal(data)
	if err != nil {
		t.Fatalf("parse session file: %v", err)
	}
	if len(loaded.Records) != len(want) {
		t.Fatalf("persisted records = %d, want %d", len(loaded.Records), len(want))
	}
	for i, rec := range loaded.Records {
		ev, ok := rec.(sessions.Event)
		if !ok || ev.Kind != "sandbox_write_refused" {
			t.Fatalf("record %d = %T kind %q, want a sandbox_write_refused event", i, rec, ev.Kind)
		}
		if err := ValidatePayload(ev.Kind, ev.Payload); err != nil {
			t.Fatalf("record %d fails load validation: %v", i, err)
		}
		var got SandboxWriteRefused
		if err := json.Unmarshal(ev.Payload, &got); err != nil {
			t.Fatalf("decode record %d: %v", i, err)
		}
		if got != want[i] {
			t.Errorf("record %d = %+v, want %+v", i, got, want[i])
		}
	}
}

func TestSandboxWriteRefused_RejectsInvalidRecords(t *testing.T) {
	for name, p := range map[string]SandboxWriteRefused{
		"no path":                {Folder: "/a"},
		"variable but no folder": {Path: "/a/b", Variable: "GOCACHE"},
	} {
		if err := p.validate(); err == nil {
			t.Errorf("%s: validate() = nil, want an error", name)
		}
	}
}

func TestProviderRoundTrip_UsageSerialization(t *testing.T) {
	base := ProviderRoundTrip{Provider: "openrouter", ModelID: "m", DurationMs: 5}
	reported, zero := base, base
	reported.InputTokens, reported.OutputTokens, reported.CachedInputTokens, reported.CostUSD = i64(900), i64(12), i64(800), f64(0.125)
	zero.InputTokens, zero.OutputTokens, zero.CachedInputTokens, zero.CostUSD = i64(0), i64(0), i64(0), f64(0)
	const prefix = `{"provider":"openrouter","model_id":"m","duration_ms":5`
	for name, tc := range map[string]struct {
		payload ProviderRoundTrip
		want    string
	}{
		"not reported":  {base, prefix + `}`},
		"reported":      {reported, prefix + `,"input_tokens":900,"output_tokens":12,"cached_input_tokens":800,"cost_usd":0.125}`},
		"reported zero": {zero, prefix + `,"input_tokens":0,"output_tokens":0,"cached_input_tokens":0,"cost_usd":0}`},
	} {
		rec, err := Build(tc.payload)
		if err != nil {
			t.Fatalf("%s: Build() error = %v", name, err)
		}
		raw := rec.(sessions.Event).Payload
		if string(raw) != tc.want {
			t.Errorf("%s: payload = %s, want %s", name, raw, tc.want)
		}
		if err := ValidatePayload("provider_round_trip", json.RawMessage(tc.want)); err != nil {
			t.Errorf("%s: ValidatePayload() rejected the stored record: %v", name, err)
		}
	}
}

func TestProviderRoundTrip_RejectsInvalidUsage(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*ProviderRoundTrip)
		field  string
	}{
		"negative input":  {func(p *ProviderRoundTrip) { p.InputTokens = i64(-1) }, ".input_tokens"},
		"negative output": {func(p *ProviderRoundTrip) { p.OutputTokens = i64(-1) }, ".output_tokens"},
		"negative cached": {func(p *ProviderRoundTrip) { p.CachedInputTokens = i64(-1) }, ".cached_input_tokens"},
		"negative cost":   {func(p *ProviderRoundTrip) { p.CostUSD = f64(-1) }, ".cost_usd"},
		"NaN cost":        {func(p *ProviderRoundTrip) { p.CostUSD = f64(math.NaN()) }, ".cost_usd"},
		"infinite cost":   {func(p *ProviderRoundTrip) { p.CostUSD = f64(math.Inf(1)) }, ".cost_usd"},
	} {
		p := ProviderRoundTrip{Provider: "openrouter", ModelID: "m", DurationMs: 5}
		tc.mutate(&p)
		if _, err := Build(p); err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("Build(%s) error = %v, want one naming %s", name, err, tc.field)
		}
	}
}
