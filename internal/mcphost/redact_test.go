package mcphost

import (
	"fmt"
	"sync"
	"testing"
)

func TestRedactOverlappingSecretsLongestFirst(t *testing.T) {
	for _, order := range [][]string{{"abc", "abcdef"}, {"abcdef", "abc"}} {
		r := NewRedactor(order...)
		if got := r.Redact("xabcdefx"); got != "x[redacted]x" {
			t.Fatalf("secrets %q: Redact = %q, want %q", order, got, "x[redacted]x")
		}
	}
}

func TestRedactShortSecretDoesNotMatchInsideReplacement(t *testing.T) {
	r := NewRedactor("red", "s3cr3t")
	if got := r.Redact("s3cr3t red"); got != "[redacted] [redacted]" {
		t.Fatalf("Redact = %q", got)
	}
}

func TestRedactIgnoresEmptySecret(t *testing.T) {
	r := NewRedactor("")
	r.Add("")
	if got := r.Redact("abc"); got != "abc" {
		t.Fatalf("Redact = %q, want unchanged", got)
	}
}

func TestRedactDuplicateSecretKeptOnce(t *testing.T) {
	r := NewRedactor("tok", "tok")
	r.Add("tok")
	if len(r.secrets) != 1 {
		t.Fatalf("secrets = %q, want one entry", r.secrets)
	}
	if got := r.Redact("a tok b"); got != "a [redacted] b" {
		t.Fatalf("Redact = %q", got)
	}
}

func TestRedactNilRedactor(t *testing.T) {
	var r *Redactor
	if got := r.Redact("s3cr3t"); got != "s3cr3t" {
		t.Fatalf("Redact = %q, want unchanged", got)
	}
}

func TestRedactConcurrentAddAndRedact(t *testing.T) {
	r := NewRedactor("s3cr3t")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 200 {
			r.Add(fmt.Sprintf("tok-%d", i))
		}
	}()
	go func() {
		defer wg.Done()
		for range 200 {
			if got := r.Redact("s3cr3t"); got != "[redacted]" {
				t.Errorf("Redact = %q", got)
				return
			}
		}
	}()
	wg.Wait()
	if got := r.Redact("tok-199"); got != "[redacted]" {
		t.Fatalf("Redact = %q", got)
	}
}
