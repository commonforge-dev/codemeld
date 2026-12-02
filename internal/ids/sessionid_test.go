package ids

import "testing"

func TestIsValidSessionID(t *testing.T) {
	tests := []struct {
		id   string
		want bool
	}{
		{"019a4c3e-7f2b-7c1d-9e8a-3b5f6d7e8f90", true},
		{"01jd4w9k7m2x", true},
		{"0123456789ab", true},
		{"cdefghjkmnpq", true},
		{"rstvwxyz0000", true},
		{"01jd4w9k7m2", false},
		{"01jd4w9k7m2xy", false},
		{"01JD4W9K7M2X", false},
		{"01jd4w9k7m2i", false},
		{"01jd4w9k7m2l", false},
		{"01jd4w9k7m2o", false},
		{"01jd4w9k7m2u", false},
		{"019a4c3e-7f2b-4c1d-9e8a-3b5f6d7e8f90", false},
		{"", false},
		{"01jd4w9k-m2x", false},
		{"01jd4w9k/m2x", false},
	}
	for _, tt := range tests {
		if got := IsValidSessionID(tt.id); got != tt.want {
			t.Errorf("IsValidSessionID(%q) = %v, want %v", tt.id, got, tt.want)
		}
	}
}

func pinSessionIDSources(t *testing.T, ms int64, random []byte) {
	t.Helper()
	origNow, origRead := nowMillis, randRead
	t.Cleanup(func() { nowMillis, randRead = origNow, origRead })
	nowMillis = func() int64 { return ms }
	randRead = func(b []byte) (int, error) { return copy(b, random), nil }
}

func TestNewSessionID_KnownEncoding(t *testing.T) {
	pinSessionIDSources(t, 1700000000000, []byte{0xab, 0xcd})
	got := NewSessionID()
	if got != "065wzsb802yd" {
		t.Errorf("NewSessionID() = %q, want %q", got, "065wzsb802yd")
	}
	if !IsValidSessionID(got) {
		t.Errorf("NewSessionID() = %q fails IsValidSessionID", got)
	}
}

func TestNewSessionID_SortsByTime(t *testing.T) {
	pinSessionIDSources(t, 1700000000000, []byte{0xff, 0xff})
	earlier := NewSessionID()
	pinSessionIDSources(t, 1700000000001, []byte{0x00, 0x00})
	later := NewSessionID()
	if earlier >= later {
		t.Errorf("ID minted 1 ms earlier %q does not sort before %q", earlier, later)
	}
}

func TestNewSessionID_Live(t *testing.T) {
	got := NewSessionID()
	if len(got) != 12 || !IsValidSessionID(got) {
		t.Errorf("NewSessionID() = %q, want 12 characters passing IsValidSessionID", got)
	}
}
