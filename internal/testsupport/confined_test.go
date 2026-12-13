package testsupport

import "testing"

func TestConfinedStatus(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		want         bool
	}{
		{"set", "Name:\tgo\nNoNewPrivs:\t1\nSeccomp:\t2\n", true},
		{"set as last line without newline", "Name:\tgo\nNoNewPrivs:\t1", true},
		{"clear", "Name:\tgo\nNoNewPrivs:\t0\nSeccomp:\t0\n", false},
		{"missing", "Name:\tgo\nSeccomp:\t0\n", false},
		{"empty", "", false},
	} {
		if got := confinedStatus(tc.status); got != tc.want {
			t.Errorf("%s: confinedStatus = %v, want %v", tc.name, got, tc.want)
		}
	}
}
