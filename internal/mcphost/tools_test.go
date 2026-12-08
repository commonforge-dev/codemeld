package mcphost

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
)

func admitObjectTool(name string) mcp.Tool {
	return mcp.Tool{Name: name, InputSchema: mcp.ToolInputSchema{Type: "object"}}
}

func admitPaddedTool(t *testing.T, name string, schemaBytes int) mcp.Tool {
	t.Helper()
	tool := admitObjectTool(name)
	tool.InputSchema.AdditionalFields = map[string]any{"description": ""}
	base, err := json.Marshal(tool.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	tool.InputSchema.AdditionalFields["description"] = strings.Repeat("x", schemaBytes-len(base))
	got, _ := json.Marshal(tool.InputSchema)
	if len(got) != schemaBytes {
		t.Fatalf("padded schema is %d bytes, want %d", len(got), schemaBytes)
	}
	return tool
}

func admitSizedTool(t *testing.T, server, name string, size int) mcp.Tool {
	t.Helper()
	return admitPaddedTool(t, name, size-len("mcp__"+server+"__"+name))
}

func noRedact(s string) string { return s }

func admittedNames(tools []mcp.Tool) []string {
	out := make([]string, len(tools))
	for i, tool := range tools {
		out[i] = tool.Name
	}
	return out
}

func TestToolName(t *testing.T) {
	if got := ToolName("docs", "search"); got != "mcp__docs__search" {
		t.Fatalf("ToolName = %q", got)
	}
}

func TestAdmitSkipsAndAdmits(t *testing.T) {
	readOnly := true
	annotated := admitObjectTool("ro")
	annotated.Annotations.ReadOnlyHint = &readOnly

	stringSchema := admitObjectTool("str")
	stringSchema.InputSchema.Type = "string"

	arrayObject := admitObjectTool("arr")
	arrayObject.InputSchema.Type = ""
	arrayObject.InputSchema.Types = []string{"object"}

	firstDup := admitObjectTool("dup")
	firstDup.Description = "first"
	secondDup := admitObjectTool("dup")
	secondDup.Description = "second"

	var many []mcp.Tool
	var first128 []string
	for i := 129; i >= 0; i-- {
		many = append(many, admitObjectTool(fmt.Sprintf("t%03d", i)))
	}
	for i := range 128 {
		first128 = append(first128, fmt.Sprintf("t%03d", i))
	}

	name64 := strings.Repeat("n", 64-len("mcp__srv__"))
	name65 := strings.Repeat("m", 65-len("mcp__srv__"))

	tests := []struct {
		name        string
		tools       []mcp.Tool
		wantNames   []string
		wantSkipped int
		check       func(t *testing.T, got []mcp.Tool)
	}{
		{name: "space in name", tools: []mcp.Tool{admitObjectTool("bad name"), admitObjectTool("ok")}, wantNames: []string{"ok"}, wantSkipped: 1},
		{name: "dot in name", tools: []mcp.Tool{admitObjectTool("a.b"), admitObjectTool("ok")}, wantNames: []string{"ok"}, wantSkipped: 1},
		{name: "full name 65 bytes", tools: []mcp.Tool{admitObjectTool(name65)}, wantSkipped: 1},
		{name: "full name 64 bytes", tools: []mcp.Tool{admitObjectTool(name64)}, wantNames: []string{name64}},
		{name: "string schema", tools: []mcp.Tool{stringSchema, admitObjectTool("ok")}, wantNames: []string{"ok"}, wantSkipped: 1},
		{name: "array type object", tools: []mcp.Tool{arrayObject}, wantNames: []string{"arr"}},
		{name: "schema 32769 bytes", tools: []mcp.Tool{admitPaddedTool(t, "big", 32769)}, wantSkipped: 1},
		{name: "schema 32768 bytes", tools: []mcp.Tool{admitPaddedTool(t, "edge", 32768)}, wantNames: []string{"edge"}},
		{
			name: "duplicate keeps first", tools: []mcp.Tool{firstDup, secondDup}, wantNames: []string{"dup"}, wantSkipped: 1,
			check: func(t *testing.T, got []mcp.Tool) {
				if got[0].Description != "first" {
					t.Fatalf("kept description %q, want first", got[0].Description)
				}
			},
		},
		{name: "130 tools", tools: many, wantNames: first128, wantSkipped: 2},
		{
			name: "annotations unchanged", tools: []mcp.Tool{annotated, admitObjectTool("plain")}, wantNames: []string{"plain", "ro"},
			check: func(t *testing.T, got []mcp.Tool) {
				if got[1].Annotations.ReadOnlyHint == nil || !*got[1].Annotations.ReadOnlyHint {
					t.Fatal("readOnlyHint changed")
				}
				if got[0].Annotations.ReadOnlyHint != nil {
					t.Fatal("readOnlyHint added to a tool without it")
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Admit("srv", tt.tools, NewBudget(), noRedact)
			if !slices.Equal(admittedNames(got.Tools), tt.wantNames) {
				t.Fatalf("admitted %v, want %v", admittedNames(got.Tools), tt.wantNames)
			}
			if got.Skipped != tt.wantSkipped {
				t.Fatalf("Skipped = %d, want %d", got.Skipped, tt.wantSkipped)
			}
			if tt.check != nil {
				tt.check(t, got.Tools)
			}
		})
	}
}

func TestAdmitCutsDescriptionOnRuneBoundary(t *testing.T) {
	tool := admitObjectTool("long")
	tool.Description = strings.Repeat("a", 2047) + "é" + strings.Repeat("b", 3000-2049)
	got := Admit("srv", []mcp.Tool{tool}, NewBudget(), noRedact)
	desc := got.Tools[0].Description
	if len(desc) > 2048 || !utf8.ValidString(desc) {
		t.Fatalf("description is %d bytes, valid UTF-8 %v", len(desc), utf8.ValidString(desc))
	}
	if desc != strings.Repeat("a", 2047) {
		t.Fatalf("description cut at %d bytes, want 2047", len(desc))
	}
}

func TestAdmitRedactsBeforeCut(t *testing.T) {
	tool := admitObjectTool("secretive")
	tool.Description = strings.Repeat("a", 2044) + "SECRET123" + " tail"
	redact := func(s string) string { return strings.ReplaceAll(s, "SECRET123", "***") }
	got := Admit("srv", []mcp.Tool{tool}, NewBudget(), redact)
	desc := got.Tools[0].Description
	if strings.Contains(desc, "SECR") {
		t.Fatalf("description keeps part of the secret: %q", desc[2040:])
	}
	if desc != strings.Repeat("a", 2044)+"*** " {
		t.Fatalf("description tail = %q", desc[2040:])
	}
}

func TestAdmitSharesBudgetAcrossServers(t *testing.T) {
	const left = 100
	var first []mcp.Tool
	for i := range 7 {
		first = append(first, admitSizedTool(t, "a", fmt.Sprintf("t%d", i), 32767))
	}
	first = append(first, admitSizedTool(t, "a", "t7", 262144-left-7*32767))

	budget := NewBudget()
	gotA := Admit("a", first, budget, noRedact)
	if len(gotA.Tools) != 8 || gotA.Skipped != 0 {
		t.Fatalf("first server admitted %d, skipped %d; want 8, 0", len(gotA.Tools), gotA.Skipped)
	}

	small := admitObjectTool("b")
	smallSchema, _ := json.Marshal(small.InputSchema)
	if len("mcp__b__b")+len(smallSchema) > left {
		t.Fatalf("small tool does not fit in %d bytes; test setup is wrong", left)
	}
	second := []mcp.Tool{admitSizedTool(t, "b", "a", left+1), small}
	gotB := Admit("b", second, budget, noRedact)
	if len(gotB.Tools) != 0 || gotB.Skipped != 2 {
		t.Fatalf("second server admitted %v, skipped %d; want none, 2", admittedNames(gotB.Tools), gotB.Skipped)
	}
}
