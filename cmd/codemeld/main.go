// Entry point for the codemeld CLI binary; delegates argument parsing and dispatch to internal/cli.
package main

import (
	"context"
	"log/slog"
	"os"

	"codemeld.dev/codemeld/internal/cli"
)

func main() {
	silenceDefaultLogger()
	os.Exit(cli.Run(context.Background(), os.Args, os.Stdout, os.Stderr))
}

// Libraries such as mcp-go log through slog.Default, and stderr belongs to the TUI.
func silenceDefaultLogger() {
	slog.SetDefault(slog.New(slog.DiscardHandler))
}
