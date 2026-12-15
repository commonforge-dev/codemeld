package permissions

import "testing"

func shellRoutedCtx(t *testing.T, line string, mc ModeContext) (MatchRequest, ModeContext) {
	t.Helper()
	split, err := SplitCommand(line)
	if err != nil || split.LiteralRoute {
		t.Fatalf("SplitCommand(%q) = %+v, %v; want a direct-route split", line, split, err)
	}
	canon, err := CanonicalLiteralForm(line)
	if err != nil {
		t.Fatalf("CanonicalLiteralForm(%q): %v", line, err)
	}
	mc.LiteralRoute = true
	mc.Stages = split.Stages
	return MatchRequest{Kind: subjectKindLiteral, Subject: canon, PathScope: t.TempDir()}, mc
}

func TestClassifyReadOnlyShell_SandboxedBuildShellRoutedLine(t *testing.T) {
	build := ModeContext{Mode: "build", ExecutionConstrained: true}
	cases := []struct {
		line string
		want OperationClass
	}{
		{"ls dir/*.md", ClassReadOnly},
		{"grep -n x dir/*.md", ClassReadOnly},
		{"ls dir/*.md | head", ClassReadOnly},
		{"cat dir/a?.txt | grep -n x", ClassReadOnly},
		{"ls *.md", ClassMutating},
		{"grep x dir/*.md -r", ClassReadOnly},
		{"sed -n p* dir/a.txt", ClassMutating},
		{"sed -n p dir/*.txt", ClassMutating},
		{"ls dir/*.md | sed -n p*", ClassMutating},
		{"find dir/*.d -name x", ClassMutating},
		{"rm dir/*.o", ClassMutating},
		{"ls dir/*.md | tee out", ClassMutating},
		{"git log dir/*.go", ClassMutating},
	}
	for _, tc := range cases {
		req, mc := shellRoutedCtx(t, tc.line, build)
		if got := classifyReadOnlyShell(req, mc); got != tc.want {
			t.Errorf("classifyReadOnlyShell(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}

func TestClassifyReadOnlyShell_ShellRoutedLineStaysMutatingOutsideSandboxedBuild(t *testing.T) {
	for _, mc := range []ModeContext{
		{Mode: "build"},
		{Mode: "plan", ExecutionConstrained: true},
		{Mode: "auto_edits", ExecutionConstrained: true},
	} {
		req, ctx := shellRoutedCtx(t, "ls dir/*.md", mc)
		if got := classifyReadOnlyShell(req, ctx); got != ClassMutating {
			t.Errorf("classifyReadOnlyShell(%+v) = %q, want mutating", mc, got)
		}
	}
	req, mc := shellRoutedCtx(t, "ls dir/*.md", ModeContext{Mode: "build", ExecutionConstrained: true})
	mc.Stages = nil
	if got := classifyReadOnlyShell(req, mc); got != ClassMutating {
		t.Errorf("classifyReadOnlyShell without source stages = %q, want mutating", got)
	}
}
