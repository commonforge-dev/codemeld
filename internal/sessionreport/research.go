package sessionreport

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/sessions"
)

// The dispatcher's own tool-name constants (internal/bootstrap/tooldispatch.go)
// are unexported, so the report matches the same literal strings the persisted
// tool calls were written with.
const (
	webSearchTool = "web_search"
	webFetchTool  = "web_fetch"
)

// There is deliberately no stage for "the model ignored this address" — no
// record can establish that.
const (
	stageCandidate = "candidate"
	stageSelected  = "selected"
	stageRetrieved = "retrieved"
	stageFailed    = "failed"
	stageCited     = "cited"
)

var stageRank = map[string]int{
	stageCandidate: 0,
	stageSelected:  1,
	stageRetrieved: 2,
	stageFailed:    3,
	stageCited:     4,
}

const (
	shapeCandidateSearch = "candidate_search"
	shapeLegacyAutoFetch = "legacy_auto_fetch"
	shapeFetch           = "fetch"
	shapeUnclassified    = "unclassified"
)

const (
	evidenceArguments = "arguments"
	evidenceResult    = "result"
)

type researchSource struct {
	URL      string   `json:"url"`
	FinalURL string   `json:"final_url,omitempty"`
	Outcome  string   `json:"outcome,omitempty"`
	Cited    []string `json:"cited,omitempty"`
	Stages   []string `json:"stages"`
}

type researchCall struct {
	Record       int              `json:"record"`
	CallID       string           `json:"call_id"`
	Tool         string           `json:"tool"`
	Shape        string           `json:"shape"`
	Query        string           `json:"query,omitempty"`
	Omitted      int              `json:"omitted,omitempty"`
	Sources      []researchSource `json:"sources"`
	Unclassified []string         `json:"unclassified,omitempty"`
}

type researchSummary struct {
	Searches            int `json:"searches"`
	LegacySearches      int `json:"legacy_searches"`
	Fetches             int `json:"fetches"`
	Queries             int `json:"queries"`
	UniqueQueries       int `json:"unique_queries"`
	CandidateURLs       int `json:"candidate_urls"`
	UniqueCandidateURLs int `json:"unique_candidate_urls"`
	SelectedCandidates  int `json:"selected_candidates"`
	FetchRetrieved      int `json:"fetch_retrieved"`
	FetchFailed         int `json:"fetch_failed"`
	LegacyAutoFetches   int `json:"legacy_auto_fetches"`
	LegacyRetrieved     int `json:"legacy_retrieved"`
	LegacyFailed        int `json:"legacy_failed"`
	CitedURLs           int `json:"cited_urls"`
	HostPrompts         int `json:"host_prompts"`
	UniquePromptedHosts int `json:"unique_prompted_hosts"`
	UnclassifiedCalls   int `json:"unclassified_calls"`
}

type researchReport struct {
	Session string          `json:"session"`
	Folder  string          `json:"folder"`
	Calls   []researchCall  `json:"calls"`
	Summary researchSummary `json:"summary"`
}

type researchAnswer struct {
	record int
	text   string
}

func BuildResearchReport(path string, sess *sessions.Session) researchReport {
	r := researchReport{Session: path, Folder: sess.Metadata.Folder, Calls: researchCalls(sess.Records)}
	markSelections(r.Calls)
	markCitations(r.Calls, visibleAnswers(sess.Records))
	r.Summary = summarizeResearch(r.Calls)
	r.Summary.HostPrompts, r.Summary.UniquePromptedHosts = webHostPrompts(sess.Records)
	return r
}

func researchCalls(records []sessions.Record) []researchCall {
	calls := []researchCall{}
	for i, rec := range records {
		m, ok := rec.(sessions.Message)
		if !ok {
			continue
		}
		ambiguous := duplicateCallIDs(m.ToolCalls)
		for _, tc := range m.ToolCalls {
			name, arguments := toolCallFunction(tc.Raw)
			if name != webSearchTool && name != webFetchTool {
				continue
			}
			result, hasResult := "", false
			if !ambiguous[tc.ID] {
				result, hasResult = toolResultFor(i, tc.ID, records)
			}
			calls = append(calls, buildResearchCall(i+1, tc.ID, name, arguments, result, hasResult))
		}
	}
	return calls
}

// The call ID is the report's only correlation boundary, so two calls sharing
// one ID have no result of their own: one response cannot be evidence for both.
func duplicateCallIDs(toolCalls []sessions.ToolCall) map[string]bool {
	seen, duplicates := map[string]bool{}, map[string]bool{}
	for _, tc := range toolCalls {
		if seen[tc.ID] {
			duplicates[tc.ID] = true
		}
		seen[tc.ID] = true
	}
	return duplicates
}

func toolResultFor(i int, callID string, records []sessions.Record) (string, bool) {
	for j := i + 1; j < len(records); j++ {
		msg, ok := records[j].(sessions.Message)
		if !ok || msg.Role != "tool" {
			return "", false
		}
		if msg.ToolCallID != callID {
			continue
		}
		if msg.Content.IsList() {
			return "", false
		}
		return msg.Content.Text(), true
	}
	return "", false
}

func buildResearchCall(record int, callID, tool, arguments, result string, hasResult bool) researchCall {
	c := researchCall{Record: record, CallID: callID, Tool: tool, Sources: []researchSource{}}
	if tool == webSearchTool {
		buildSearchCall(&c, arguments, result, hasResult)
	} else {
		buildFetchCall(&c, arguments, result, hasResult)
	}
	return c
}

func buildSearchCall(c *researchCall, arguments, result string, hasResult bool) {
	query, ok := stringArg(arguments, "query")
	if !ok || strings.TrimSpace(query) == "" {
		c.Unclassified = append(c.Unclassified, evidenceArguments)
		query = ""
	}
	c.Query = query
	if !hasResult {
		c.Shape = shapeUnclassified
		c.Unclassified = append(c.Unclassified, evidenceResult)
		return
	}
	shape, sources, omitted, partial := classifySearchResult(result)
	c.Shape, c.Sources, c.Omitted = shape, sources, omitted
	if shape == shapeUnclassified || partial {
		c.Unclassified = append(c.Unclassified, evidenceResult)
	}
}

func buildFetchCall(c *researchCall, arguments, result string, hasResult bool) {
	c.Shape = shapeFetch
	url, ok := stringArg(arguments, "url")
	if !ok || strings.TrimSpace(url) == "" {
		c.Unclassified = append(c.Unclassified, evidenceArguments)
		url = ""
	}
	finalURL, outcome, parsed, finalReadable := classifyFetchResult(result)
	stage, known := "", false
	if parsed {
		stage, known = outcomeStage(outcome)
	}
	if !hasResult || !parsed || !known || !finalReadable {
		c.Unclassified = append(c.Unclassified, evidenceResult)
	}
	if url == "" {
		return
	}
	src := researchSource{URL: url, FinalURL: finalURL, Outcome: outcome, Stages: []string{}}
	if known {
		src.Stages = addStage(src.Stages, stage)
	}
	c.Sources = append(c.Sources, src)
}

// A legacy bundle already fetched its sources when the search ran, so a later
// explicit fetch of the same address is a second retrieval of a historical
// record, never evidence that the model selected that source from candidates.
func markSelections(calls []researchCall) {
	for i := range calls {
		for j := range calls[i].Sources {
			src := &calls[i].Sources[j]
			if calls[i].Tool == webSearchTool {
				if calls[i].Shape == shapeCandidateSearch && fetchedLater(calls, calls[i].Record, src.URL) {
					src.Stages = addStage(src.Stages, stageSelected)
				}
				continue
			}
			if offeredEarlier(calls, calls[i].Record, src.URL) {
				src.Stages = addStage(src.Stages, stageSelected)
			}
		}
	}
}

func fetchedLater(calls []researchCall, record int, url string) bool {
	if url == "" {
		return false
	}
	for _, c := range calls {
		if c.Tool != webFetchTool || c.Record <= record {
			continue
		}
		for _, src := range c.Sources {
			if src.URL == url {
				return true
			}
		}
	}
	return false
}

func offeredEarlier(calls []researchCall, record int, url string) bool {
	if url == "" {
		return false
	}
	for _, c := range calls {
		if c.Tool != webSearchTool || c.Record >= record {
			continue
		}
		for _, src := range c.Sources {
			if src.URL == url {
				return true
			}
		}
	}
	return false
}

// A redirect makes the requested and final addresses two distinct persisted
// strings, so the exact one an answer repeated is kept as the citation; the
// other was never in the answer and must not be reported or counted as cited.
func markCitations(calls []researchCall, answers []researchAnswer) {
	for i := range calls {
		for j := range calls[i].Sources {
			src := &calls[i].Sources[j]
			addresses := []string{src.URL}
			if src.FinalURL != "" && src.FinalURL != src.URL {
				addresses = append(addresses, src.FinalURL)
			}
			for _, address := range addresses {
				if citedLater(answers, calls[i].Record, address) {
					src.Cited = append(src.Cited, address)
				}
			}
			if len(src.Cited) > 0 {
				src.Stages = addStage(src.Stages, stageCited)
			}
		}
	}
}

func citedLater(answers []researchAnswer, record int, url string) bool {
	if url == "" {
		return false
	}
	for _, a := range answers {
		if a.record > record && containsWholeURL(a.text, url) {
			return true
		}
	}
	return false
}

func containsWholeURL(text, url string) bool {
	for offset := 0; offset <= len(text)-len(url); {
		i := strings.Index(text[offset:], url)
		if i < 0 {
			return false
		}
		start := offset + i
		if !urlPrecedes(text[:start]) && !urlContinues(text[start+len(url):]) {
			return true
		}
		offset = start + 1
	}
	return false
}

// The mirror boundary: an occurrence inside a longer address — a proxy,
// archive, or redirect link that carries the persisted address in its own path
// or query — is not a citation of it. Only a character that could continue an
// address counts, because prose routinely attaches a bracket, quote, or
// emphasis marker to the front of one.
func urlPrecedes(before string) bool {
	const urlContinuation = `-._~/?#@%&=+$;`
	r, size := utf8.DecodeLastRuneInString(before)
	if size == 0 {
		return false
	}
	return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(urlContinuation, r)
}

// A longer address that merely starts with the persisted one is a different
// address, so the occurrence only counts when nothing that could extend the
// path, query, or fragment follows it. Punctuation that normally ends a
// sentence is skipped, since prose routinely places it right after an address.
func urlContinues(rest string) bool {
	const sentencePunctuation = `.,;:!?'")]}`
	const urlPunctuation = `-._~:/?#[]@!$&'()*+,;=%`
	for _, r := range rest {
		if strings.ContainsRune(sentencePunctuation, r) {
			continue
		}
		return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(urlPunctuation, r)
	}
	return false
}

// A message carrying tool calls is the model asking for work rather than
// answering, and a tool result is fetched content rather than the model's own
// words, so neither is citation evidence.
func visibleAnswers(records []sessions.Record) []researchAnswer {
	var answers []researchAnswer
	for i, rec := range records {
		m, ok := rec.(sessions.Message)
		if !ok || m.Role != "assistant" || len(m.ToolCalls) > 0 || m.Content.IsList() {
			continue
		}
		if text := m.Content.Text(); text != "" {
			answers = append(answers, researchAnswer{record: i + 1, text: text})
		}
	}
	return answers
}

func webHostPrompts(records []sessions.Record) (total, uniqueHosts int) {
	seen := map[string]bool{}
	for _, rec := range records {
		ev, ok := rec.(sessions.Event)
		if !ok || ev.Kind != events.KindPermissionPromptShown {
			continue
		}
		var p events.PermissionPromptShown
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			continue
		}
		if p.SubjectKind != subjectKindHost || (p.Subject != webSearchTool && p.Subject != webFetchTool) {
			continue
		}
		total++
		if p.HostScope != "" {
			seen[p.HostScope] = true
		}
	}
	return total, len(seen)
}

func summarizeResearch(calls []researchCall) researchSummary {
	s := researchSummary{}
	queries, candidates, selected, cited := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, c := range calls {
		if len(c.Unclassified) > 0 {
			s.UnclassifiedCalls++
		}
		if c.Tool == webSearchTool {
			summarizeSearchCall(&s, c, queries, candidates, selected)
		} else {
			summarizeFetchCall(&s, c)
		}
		for _, src := range c.Sources {
			for _, address := range src.Cited {
				cited[address] = true
			}
		}
	}
	s.UniqueQueries, s.UniqueCandidateURLs = len(queries), len(candidates)
	s.SelectedCandidates, s.CitedURLs = len(selected), len(cited)
	return s
}

func summarizeSearchCall(s *researchSummary, c researchCall, queries, candidates, selected map[string]bool) {
	s.Searches++
	if c.Shape == shapeLegacyAutoFetch {
		s.LegacySearches++
	}
	if c.Query != "" {
		s.Queries++
		queries[c.Query] = true
	}
	for _, src := range c.Sources {
		s.CandidateURLs++
		candidates[src.URL] = true
		if hasStage(src, stageSelected) {
			selected[src.URL] = true
		}
		if c.Shape != shapeLegacyAutoFetch || src.Outcome == "" {
			continue
		}
		s.LegacyAutoFetches++
		switch {
		case hasStage(src, stageRetrieved):
			s.LegacyRetrieved++
		case hasStage(src, stageFailed):
			s.LegacyFailed++
		}
	}
}

func summarizeFetchCall(s *researchSummary, c researchCall) {
	s.Fetches++
	for _, src := range c.Sources {
		switch {
		case hasStage(src, stageRetrieved):
			s.FetchRetrieved++
		case hasStage(src, stageFailed):
			s.FetchFailed++
		}
	}
}

func RenderResearchHuman(w io.Writer, r researchReport) {
	s := r.Summary
	_, _ = fmt.Fprintf(w, "session: %s\n", r.Session)
	_, _ = fmt.Fprintf(w, "folder: %s\n", r.Folder)
	_, _ = fmt.Fprintf(w, "web research calls: %d (searches: %d, fetches: %d)\n", len(r.Calls), s.Searches, s.Fetches)
	if len(r.Calls) > 0 {
		_, _ = fmt.Fprintln(w)
		for i, c := range r.Calls {
			renderResearchCall(w, i+1, c)
		}
	}
	_, _ = fmt.Fprintln(w, "\nfunnel:")
	_, _ = fmt.Fprintf(w, "  searches: %d (legacy auto-fetch: %d)\n", s.Searches, s.LegacySearches)
	_, _ = fmt.Fprintf(w, "  queries: %d total, %d unique (%d repeated)\n", s.Queries, s.UniqueQueries, s.Queries-s.UniqueQueries)
	_, _ = fmt.Fprintf(w, "  candidate urls: %d total, %d unique (%d repeated)\n",
		s.CandidateURLs, s.UniqueCandidateURLs, s.CandidateURLs-s.UniqueCandidateURLs)
	_, _ = fmt.Fprintf(w, "  candidates a later fetch selected: %d\n", s.SelectedCandidates)
	_, _ = fmt.Fprintf(w, "  explicit fetches: %d (retrieved: %d, failed: %d)\n", s.Fetches, s.FetchRetrieved, s.FetchFailed)
	_, _ = fmt.Fprintf(w, "  legacy auto-fetches: %d (retrieved: %d, failed: %d)\n",
		s.LegacyAutoFetches, s.LegacyRetrieved, s.LegacyFailed)
	_, _ = fmt.Fprintf(w, "  urls cited in a later answer: %d\n", s.CitedURLs)
	_, _ = fmt.Fprintf(w, "  web host prompts: %d shown, %d unique hosts\n", s.HostPrompts, s.UniquePromptedHosts)
	_, _ = fmt.Fprintf(w, "  calls with unclassified evidence: %d\n", s.UnclassifiedCalls)
	_, _ = fmt.Fprintln(w, "\nuncited does not mean unused: this reports what the session file records, never why the model answered as it did.")
}

func renderResearchCall(w io.Writer, n int, c researchCall) {
	line := fmt.Sprintf("  %d. record %d  %s  %s  shape=%s", n, c.Record, c.Tool, c.CallID, c.Shape)
	if c.Query != "" {
		line += fmt.Sprintf("  query=%q", c.Query)
	}
	if len(c.Unclassified) > 0 {
		line += "  unclassified=" + strings.Join(c.Unclassified, ",")
	}
	_, _ = fmt.Fprintln(w, line)
	for _, src := range c.Sources {
		_, _ = fmt.Fprintln(w, "       "+researchSourceDetail(src))
	}
	if c.Omitted > 0 {
		_, _ = fmt.Fprintf(w, "       omitted candidates: %d\n", c.Omitted)
	}
}

func researchSourceDetail(src researchSource) string {
	detail := src.URL
	if src.FinalURL != "" {
		detail += "  final_url=" + src.FinalURL
	}
	if src.Outcome != "" {
		detail += "  outcome=" + src.Outcome
	}
	if len(src.Cited) > 0 {
		detail += "  cited=" + strings.Join(src.Cited, ",")
	}
	if len(src.Stages) == 0 {
		return detail + "  stages=none"
	}
	return detail + "  stages=" + strings.Join(src.Stages, ",")
}
