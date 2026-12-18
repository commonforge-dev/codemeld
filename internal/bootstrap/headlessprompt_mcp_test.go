package bootstrap

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"codemeld.dev/codemeld/internal/dispatch"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/trust"
)

func TestTerminalPrompter_NonMCPPromptsUnchanged(t *testing.T) {
	disclosure := terminalDisclosure{
		projectRoot:             "/proj",
		launchDir:               "/proj/sub",
		boundary:                "/proj",
		folderSettingsPath:      "/proj/.codemeld/settings.local.yaml",
		wouldCreateSettingsFile: true,
	}
	cases := []struct {
		name string
		req  permissions.MatchRequest
		disp dispatch.PromptDisplay
		want string
	}{
		{
			name: "write_file",
			req:  permissions.MatchRequest{Kind: matchKindTool, Subject: "write_file", PathScope: "/proj/sub"},
			disp: dispatch.PromptDisplay{Action: "Create file", Subject: "notes.md", Body: "hello world"},
			want: "\ncodemeld: approval required for a tool call (nothing pre-authorized it)\n  Create file: notes.md\nhello world\n  path: /proj/sub\n  project root: /proj\n  ⚠ run folder differs from project root\n  Summary: Creates a file.\n  Request: file create, 1 lines, 11 characters, effect: writes\n  [1] allow in this folder for this run — run this call; the same tool, or the same command, in this folder is not asked again this run\n  [2] deny                — refuse this call\n  [3] allow this session  — allow this and matching calls for the rest of the run\n  [4] allow in this project — remember this permanently in /proj/.codemeld/settings.local.yaml\n      applies when run from: /proj/sub and its descendants\ncodemeld: choose 1-4 (a machine-wide/global grant is not offered here): ",
		},
		{
			name: "direct shell",
			req:  permissions.MatchRequest{Kind: matchKindDirect, Subject: "rm notes.txt", SubjectTokens: []string{"rm", "notes.txt"}, PathScope: "/proj/sub"},
			disp: dispatch.PromptDisplay{Action: "Run command", Subject: "rm notes.txt"},
			want: "\ncodemeld: approval required for a tool call (nothing pre-authorized it)\n  Run command: rm notes.txt\n  path: /proj/sub\n  project root: /proj\n  ⚠ run folder differs from project root\n  ⚠ Blocked paths are not enforced for a command you approve: it runs unchecked.\n  Summary: Runs a shell command that writes the requested targets.\n  Request: shell command, 1 lines, 12 characters, effect: runs a command, writes\n  Requested target: notes.txt\n  [1] allow in this folder for this run — run this call; the same tool, or the same command, in this folder is not asked again this run\n  [2] deny                — refuse this call\n  [3] allow this session  — allow this and matching calls for the rest of the run\n  [4] allow in this project — remember this permanently in /proj/.codemeld/settings.local.yaml\n      applies when run from: /proj/sub and its descendants\ncodemeld: choose 1-4 (a machine-wide/global grant is not offered here): ",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			p := newTerminalPrompter(strings.NewReader("2\n"), &out)
			p.disclosure = disclosure
			if _, err := p.buildWithReasons(tc.req, tc.disp, nil)(context.Background(), permissions.ScopeEscalation{}); err != nil {
				t.Fatalf("prompt: %v", err)
			}
			if got := out.String(); got != tc.want {
				t.Fatalf("stderr =\n%q\nwant\n%q", got, tc.want)
			}
		})
	}
}

func mcpTestDisplay(target string) dispatch.PromptDisplay {
	return dispatch.PromptDisplay{Action: "Run MCP tool", Subject: "mcp__docs__search",
		Body: "Server: docs\n" + target + "\nTool: search\nArguments:\n{\n  \"q\": \"x\"\n}"}
}

func promptMCPWith(t *testing.T, input string, untrusted bool, disp dispatch.PromptDisplay) (string, permissions.PromptOutcome) {
	t.Helper()
	var out bytes.Buffer
	p := newTerminalPrompter(strings.NewReader(input), &out)
	p.projectUntrusted = !trust.Decision{Trusted: !untrusted}.Trusted
	outcome, err := p.build(permissions.MatchRequest{Kind: matchKindTool, Subject: "mcp__docs__search"}, disp)(context.Background(), permissions.ScopeEscalation{})
	if err != nil {
		t.Fatalf("prompt: %v", err)
	}
	return out.String(), outcome
}

func TestTerminalPrompter_MCPAnswerMapping(t *testing.T) {
	once := permissions.PromptOutcome{Choice: permissions.PromptAllowOnce}
	session := permissions.PromptOutcome{Choice: permissions.PromptAllowSession}
	tool := permissions.PromptOutcome{Choice: permissions.PromptAllowProject}
	server := permissions.PromptOutcome{Choice: permissions.PromptAllowProject, StoredSubject: "mcp__docs__*"}
	deny := permissions.PromptOutcome{Choice: permissions.PromptDeny, DenyEnvelope: permissions.BuildDenyEnvelope("")}
	cases := []struct {
		input              string
		trusted, untrusted permissions.PromptOutcome
	}{
		{"1\n", once, once}, {"allow\n", once, once}, {"allow-once\n", once, once}, {"once\n", once, once}, {"o\n", once, once},
		{"3\n", session, session}, {"session\n", session, session}, {"allow-session\n", session, session}, {"s\n", session, session},
		{"4\n", tool, deny}, {"tool\n", tool, deny}, {"project\n", tool, deny}, {"allow-project\n", tool, deny}, {"p\n", tool, deny},
		{"5\n", server, deny}, {"server\n", server, deny}, {"e\n", server, deny},
		{" 5 \n", server, deny}, {"5", server, deny},
		{"2\n", deny, deny}, {"\n", deny, deny}, {"bogus\n", deny, deny}, {"", deny, deny},
	}
	for _, tc := range cases {
		for _, untrusted := range []bool{false, true} {
			want := tc.trusted
			if untrusted {
				want = tc.untrusted
			}
			if _, got := promptMCPWith(t, tc.input, untrusted, mcpTestDisplay("Remote: http://127.0.0.1:1")); got != want {
				t.Errorf("input %q untrusted=%v: outcome %+v, want %+v", tc.input, untrusted, got, want)
			}
		}
	}
}

func TestTerminalPrompter_MCPRendersLocalServer(t *testing.T) {
	got, _ := promptMCPWith(t, "1\n", false, mcpTestDisplay("Local: markdown-navigator-mcp"))
	if !strings.Contains(got, "\nLocal: markdown-navigator-mcp\n") {
		t.Fatalf("stderr missing the local command line:\n%s", got)
	}
}

func TestTerminalPrompter_MCPUntrustedOffersThreeChoices(t *testing.T) {
	want := "\ncodemeld: approval required for a tool call (nothing pre-authorized it)\n" +
		"  Run MCP tool: mcp__docs__search\n" +
		"Server: docs\nRemote: http://127.0.0.1:1\nTool: search\nArguments:\n{\n  \"q\": \"x\"\n}\n" +
		"  [1] allow this once        — run this call; the next call asks again\n" +
		"  [2] deny                   — refuse this call\n" +
		"  [3] allow for this session — this tool, until codemeld exits\n" +
		"codemeld: choose 1-3: "
	for _, answer := range []string{"4", "5", "p", "e"} {
		got, outcome := promptMCPWith(t, answer+"\n", true, mcpTestDisplay("Remote: http://127.0.0.1:1"))
		if got != want {
			t.Fatalf("answer %q stderr =\n%q\nwant\n%q", answer, got, want)
		}
		if outcome.Choice != permissions.PromptDeny {
			t.Fatalf("answer %q outcome = %+v, want a deny", answer, outcome)
		}
	}
}

func TestTerminalPrompter_MCPNamesServerFromToolNameAndSavesSubjectServer(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  permissions.PromptOutcome
	}{
		{"5\n", permissions.PromptOutcome{Choice: permissions.PromptAllowProject, StoredSubject: "mcp__srv__*"}},
		{"4\n", permissions.PromptOutcome{Choice: permissions.PromptAllowProject}},
	} {
		var out bytes.Buffer
		p := newTerminalPrompter(strings.NewReader(tc.input), &out)
		got, err := p.build(permissions.MatchRequest{Kind: matchKindTool, Subject: "mcp__srv__search"}, mcpTestDisplay("Remote: http://127.0.0.1:1"))(context.Background(), permissions.ScopeEscalation{})
		if err != nil {
			t.Fatalf("prompt: %v", err)
		}
		for _, want := range []string{"  Run MCP tool: mcp__docs__search\n", "allow every tool from docs in this project"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("input %q: stderr lacks %q:\n%s", tc.input, want, out.String())
			}
		}
		if got != tc.want {
			t.Errorf("input %q: outcome %+v, want %+v", tc.input, got, tc.want)
		}
	}
}
