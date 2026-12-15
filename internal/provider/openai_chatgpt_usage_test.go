package provider_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/ids"
	"codemeld.dev/codemeld/internal/model"
	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/turn"
)

type usageSample struct {
	in, out int64
	ok      bool
}

func TestChatGPTUsage_IncompleteCountsReachRunnerAsUnknown(t *testing.T) {
	const complete = `{"input_tokens":400,"output_tokens":20,"total_tokens":420}`
	for _, tc := range []struct {
		name          string
		usage         string
		want          usageSample
		wantAnomalies []string
	}{
		{"missing-input", `{"output_tokens":7,"total_tokens":7}`, usageSample{0, 7, false}, []string{"usage_missing"}},
		{"missing-output", `{"input_tokens":425,"total_tokens":425}`, usageSample{425, 0, false}, []string{"usage_missing"}},
		{"null-input", `{"input_tokens":null,"output_tokens":7,"total_tokens":7}`, usageSample{0, 7, false}, []string{"usage_missing"}},
		{"null-output", `{"input_tokens":425,"output_tokens":null,"total_tokens":425}`, usageSample{425, 0, false}, []string{"usage_missing"}},
		{"zero-output", `{"input_tokens":425,"output_tokens":0,"total_tokens":425}`, usageSample{425, 0, true}, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			bodies := []string{complete, tc.usage}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				mu.Lock()
				usage := bodies[0]
				bodies = bodies[1:]
				mu.Unlock()
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"ok\"}\n\n")
				_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"usage\":"+usage+"}}\n\n")
			}))
			t.Cleanup(srv.Close)

			path := filepath.Join(t.TempDir(), "session.json")
			store := sessions.New(path, &sessions.Session{Metadata: sessions.Metadata{
				ID: ids.NewV7(), Folder: filepath.Dir(path), StartedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
				SchemaVersion: sessions.CurrentSchemaVersion,
			}})
			store.Append(sessions.Message{ID: ids.NewV7(), Role: "user", Content: sessions.TextContent("hi"), Timestamp: time.Now().UTC()})
			sel := model.Selection{Provider: "openai-chatgpt", ID: "gpt-5.5", Effort: model.EffortDefault}
			var samples []usageSample
			runner := turn.New(turn.Deps{
				Active: model.NewActiveState(&sel, model.SourceProject),
				Store:  store,
				Client: provider.NewTestChatGPTClient(srv.URL, srv.Client()),
				RequestUsage: func(_ model.Selection, in, out int64, ok bool) {
					samples = append(samples, usageSample{in, out, ok})
				},
			})
			for range 2 {
				if err := runner.Run(context.Background()); err != nil {
					t.Fatalf("Run() error = %v, want nil", err)
				}
			}

			wantSamples := []usageSample{{400, 20, true}, tc.want}
			if !slices.Equal(samples, wantSamples) {
				t.Fatalf("request usage = %+v, want %+v", samples, wantSamples)
			}
			var responses []events.ModelResponse
			for _, rec := range store.Records() {
				ev, ok := rec.(sessions.Event)
				if !ok || ev.Kind != events.KindModelResponse {
					continue
				}
				var p events.ModelResponse
				if err := json.Unmarshal(ev.Payload, &p); err != nil {
					t.Fatalf("decode model_response: %v", err)
				}
				responses = append(responses, p)
			}
			if len(responses) != 2 {
				t.Fatalf("model_response events = %d, want 2", len(responses))
			}
			got := responses[1]
			if got.InputTokens != tc.want.in || got.OutputTokens != tc.want.out || !slices.Equal(got.Anomaly, tc.wantAnomalies) {
				t.Fatalf("model_response = (in %d, out %d, anomaly %v), want (in %d, out %d, anomaly %v)",
					got.InputTokens, got.OutputTokens, got.Anomaly, tc.want.in, tc.want.out, tc.wantAnomalies)
			}
		})
	}
}
