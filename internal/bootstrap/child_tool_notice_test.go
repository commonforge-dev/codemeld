package bootstrap

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"codemeld.dev/codemeld/internal/mode"
	"codemeld.dev/codemeld/internal/provider"
)

func TestRunHeadless_ChildDeniedAndRefusedCallsReachStderr(t *testing.T) {
	dir := declaredScopeDir(t)
	script := newGeneralAgentScript(
		func(provider.Request) []byte { return generalAgentCall("call_1", "write the report", "allowed.txt") },
		func(provider.Request) []byte {
			return toolCallsChunk(toolFrag(0, "child_1", "create", `{"path":"allowed.txt","content":"written\n"}`))
		},
		func(provider.Request) []byte {
			return toolCallsChunk(toolFrag(0, "child_2", "create", `{"path":"undeclared.txt","content":"sneak\n"}`))
		},
		func(provider.Request) []byte {
			return toolCallsChunk(toolFrag(0, "child_3", "read", `{"path":"../outside.txt"}`))
		},
		finalReply("wrote allowed.txt only"),
		func(req provider.Request) []byte { return contentChunk(lastToolText(req)) },
	)
	defer script.install()()

	var stdout, stderr bytes.Buffer
	driver := NewHeadlessDriver("hand this off", &stdout, &stderr)
	driver.EnablePromptForApproval(strings.NewReader("1\n"))
	result := headlessResult(t, dir, mode.NewActiveState(mode.Build, mode.SourceDefault))
	if err := driver.Run(context.Background(), result); err != nil {
		t.Fatalf("driver.Run: %v", err)
	}

	var child []string
	for _, line := range strings.Split(stderr.String(), "\n") {
		// The approval prompt ends without a newline, so the next stderr line starts on its row.
		if i := strings.Index(line, "Child agent: "); i >= 0 {
			child = append(child, line[i:])
		}
	}
	if len(child) != 2 ||
		!strings.HasPrefix(child[0], "Child agent: Denied Create undeclared.txt: ") ||
		child[1] != "Child agent: Refused Read ../outside.txt: target's parent directory is outside the project root" {
		t.Fatalf("child stderr lines = %q, want the denied create then the refused read\nstderr:\n%s", child, stderr.String())
	}
	if got := mustReadFile(t, filepath.Join(dir, "allowed.txt")); got != "written\n" {
		t.Fatalf("allowed.txt = %q, want the child's declared write", got)
	}
	if !strings.Contains(stdout.String(), "wrote allowed.txt only") {
		t.Fatalf("stdout = %q, want the parent's final answer", stdout.String())
	}
}
