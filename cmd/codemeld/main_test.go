package main

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
)

func TestSilenceDefaultLoggerDiscardsEveryLevel(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })

	var buf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	silenceDefaultLogger()

	slog.Error("should be discarded")
	slog.Warn("should be discarded")
	if buf.Len() != 0 {
		t.Fatalf("default logger still writes: %q", buf.String())
	}
	if slog.Default().Handler().Enabled(context.Background(), slog.LevelError) {
		t.Fatal("default handler is enabled for errors; want a discarding handler")
	}
}
