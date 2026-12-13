package testsupport

import (
	"os"
	"strings"
	"testing"
)

// Every codemeld-confined command runs with NoNewPrivs set; an unconfined go test run never does.
func SkipIfConfined(t *testing.T) {
	t.Helper()
	status, err := os.ReadFile("/proc/self/status")
	if err == nil && confinedStatus(string(status)) {
		t.Skip("cannot run inside a sandbox: the test process already runs confined (NoNewPrivs: 1)")
	}
}

func confinedStatus(status string) bool {
	for line := range strings.Lines(status) {
		if v, ok := strings.CutPrefix(line, "NoNewPrivs:"); ok {
			return strings.TrimSpace(v) == "1"
		}
	}
	return false
}
