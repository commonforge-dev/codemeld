package mcphost

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
)

const (
	maxToolNameBytes    = 64
	maxSchemaBytes      = 32 << 10
	maxDescriptionBytes = 2048
	maxToolsPerServer   = 128
	totalToolBytes      = 256 << 10
)

var toolNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func ToolName(server, tool string) string {
	return "mcp__" + server + "__" + tool
}

type Budget struct {
	left int
}

func NewBudget() *Budget {
	return &Budget{left: totalToolBytes}
}

type Admission struct {
	Tools   []mcp.Tool
	Skipped int
}

func Admit(server string, tools []mcp.Tool, budget *Budget, redact func(string) string) Admission {
	type candidate struct {
		tool mcp.Tool
		size int
	}
	var out Admission
	seen := make(map[string]bool, len(tools))
	candidates := make([]candidate, 0, len(tools))
	for _, tool := range tools {
		repeated := seen[tool.Name]
		seen[tool.Name] = true
		schema, err := json.Marshal(tool.InputSchema)
		if repeated || err != nil || !toolNamePattern.MatchString(tool.Name) ||
			len(ToolName(server, tool.Name)) > maxToolNameBytes ||
			!isObjectSchema(tool.InputSchema) || len(schema) > maxSchemaBytes {
			out.Skipped++
			continue
		}
		tool.Description = truncateUTF8(redact(tool.Description), maxDescriptionBytes)
		size := len(ToolName(server, tool.Name)) + len(tool.Description) + len(schema)
		candidates = append(candidates, candidate{tool: tool, size: size})
	}
	slices.SortFunc(candidates, func(a, b candidate) int { return strings.Compare(a.tool.Name, b.tool.Name) })
	for i, c := range candidates {
		if len(out.Tools) >= maxToolsPerServer || c.size > budget.left {
			out.Skipped += len(candidates) - i
			break
		}
		budget.left -= c.size
		out.Tools = append(out.Tools, c.tool)
	}
	return out
}

func isObjectSchema(s mcp.ToolInputSchema) bool {
	if s.Type != "" {
		return s.Type == "object"
	}
	return slices.Equal(s.Types, []string{"object"})
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
