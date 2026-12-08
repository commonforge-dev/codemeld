package bootstrap

import (
	"context"
	"fmt"
	"strings"

	"codemeld.dev/codemeld/internal/dispatch"
	"codemeld.dev/codemeld/internal/permissions"
)

func (p *terminalPrompter) promptMCP(ctx, readCtx context.Context, req permissions.MatchRequest, disp dispatch.PromptDisplay) (permissions.PromptOutcome, error) {
	server := permissions.MCPServerOf(req.Subject)
	p.renderMCP(req, disp, server)
	read, err := p.readLine(readCtx)
	if err != nil {
		return permissions.PromptOutcome{}, err
	}
	if err := ctx.Err(); err != nil {
		return permissions.PromptOutcome{}, err
	}
	return p.mcpChoiceOf(read, server), nil
}

func (p *terminalPrompter) renderMCP(req permissions.MatchRequest, disp dispatch.PromptDisplay, server string) {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	_, _ = fmt.Fprintln(p.out)
	_, _ = fmt.Fprintln(p.out, "codemeld: approval required for a tool call (nothing pre-authorized it)")
	_, _ = fmt.Fprintf(p.out, "  Run MCP tool: %s\n", visible(req.Subject))
	if disp.Body != "" {
		_, _ = fmt.Fprintln(p.out, visible(disp.Body))
	}
	_, _ = fmt.Fprintln(p.out, "  [1] allow this once        — run this call; the next call asks again")
	_, _ = fmt.Fprintln(p.out, "  [2] deny                   — refuse this call")
	_, _ = fmt.Fprintln(p.out, "  [3] allow for this session — this tool, until codemeld exits")
	if p.projectUntrusted {
		_, _ = fmt.Fprint(p.out, "codemeld: choose 1-3: ")
		return
	}
	_, _ = fmt.Fprintln(p.out, "  [4] allow this tool in this project — saved in .codemeld/settings.local.yaml")
	_, _ = fmt.Fprintf(p.out, "  [5] allow every tool from %s in this project — saved there; covers tools it offers now or later\n", fact(server))
	_, _ = fmt.Fprint(p.out, "codemeld: choose 1-5: ")
}

func (p *terminalPrompter) mcpChoiceOf(read lineRead, server string) permissions.PromptOutcome {
	choice := strings.ToLower(strings.TrimSpace(read.line))
	if read.err != nil && choice == "" {
		return denyOutcome()
	}
	switch choice {
	case "1", "allow", "allow-once", "once", "o":
		return permissions.PromptOutcome{Choice: permissions.PromptAllowOnce}
	case "3", "session", "allow-session", "s":
		return permissions.PromptOutcome{Choice: permissions.PromptAllowSession}
	case "4", "tool", "project", "allow-project", "p":
		if p.projectUntrusted {
			return denyOutcome()
		}
		return permissions.PromptOutcome{Choice: permissions.PromptAllowProject}
	case "5", "server", "e":
		if p.projectUntrusted {
			return denyOutcome()
		}
		return permissions.PromptOutcome{Choice: permissions.PromptAllowProject, StoredSubject: "mcp__" + server + "__*"}
	default:
		return denyOutcome()
	}
}
