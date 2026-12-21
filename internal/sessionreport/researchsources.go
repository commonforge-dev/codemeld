package sessionreport

import (
	"bytes"
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"codemeld.dev/codemeld/internal/webresearch"
)

// The complete persisted outcome set of webresearch.FetchResult. An outcome
// outside it is evidence this build cannot classify, not a failed fetch.
var fetchOutcomeStages = map[string]string{
	webresearch.OutcomeOK:                 stageRetrieved,
	webresearch.OutcomeRequestFailed:      stageFailed,
	webresearch.OutcomeResponseTooLarge:   stageFailed,
	webresearch.OutcomeUnsupportedContent: stageFailed,
	webresearch.OutcomeExtractionFailed:   stageFailed,
}

// The producers' own limits, restated because both sets are unexported:
// encodeSearchCandidates keeps at most five candidates and drops or bounds each
// field (internal/bootstrap/tooldispatch.go), and FetchText caps the final URL
// (internal/webresearch/fetch.go). A stored value past one of them is outside
// the persisted contract rather than merely unusual.
const (
	maxPersistedCandidates        = 5
	maxPersistedCandidateURLBytes = 2048
	maxPersistedTitleBytes        = 512
	maxPersistedSnippetBytes      = 4096
	maxPersistedPublishedBytes    = 512
	maxPersistedFinalURLBytes     = 2048
)

var candidateFieldBytes = map[string]int{
	"title":          maxPersistedTitleBytes,
	"snippet":        maxPersistedSnippetBytes,
	"published_date": maxPersistedPublishedBytes,
}

func classifySearchResult(result string) (shape string, sources []researchSource, omitted int, partial bool) {
	sources = []researchSource{}
	fields, ok := jsonObjectFields(result)
	if !ok {
		return shapeUnclassified, sources, 0, false
	}
	candidatesRaw, hasCandidates := fields["candidates"]
	sourcesRaw, hasSources := fields["sources"]
	if hasCandidates && hasSources {
		return shapeUnclassified, sources, 0, false
	}
	if raw := candidatesRaw; hasCandidates {
		var entries []map[string]json.RawMessage
		if !isJSONArray(raw) || json.Unmarshal(raw, &entries) != nil {
			return shapeCandidateSearch, sources, 0, true
		}
		for i, entry := range entries {
			url, readable := stringField(entry, "url")
			if i >= maxPersistedCandidates || !readable || !persistedCandidateURL(url) {
				partial = true
				continue
			}
			if !optionalStringFields(entry, "title", "snippet", "published_date") ||
				!withinFieldBounds(entry, candidateFieldBytes) {
				partial = true
			}
			sources = append(sources, researchSource{URL: url, Stages: []string{stageCandidate}})
		}
		if omittedRaw, hasOmitted := fields["omitted"]; hasOmitted {
			if isJSONNull(omittedRaw) || json.Unmarshal(omittedRaw, &omitted) != nil || omitted < 0 {
				omitted, partial = 0, true
			}
		}
		return shapeCandidateSearch, sources, omitted, partial
	}
	if raw := sourcesRaw; hasSources {
		var entries []map[string]json.RawMessage
		if !isJSONArray(raw) || json.Unmarshal(raw, &entries) != nil {
			return shapeLegacyAutoFetch, sources, 0, true
		}
		for _, entry := range entries {
			src, entryPartial, ok := legacySource(entry)
			partial = partial || entryPartial
			if ok {
				sources = append(sources, src)
			}
		}
		return shapeLegacyAutoFetch, sources, 0, partial
	}
	return shapeUnclassified, sources, 0, false
}

// The producer stores the exact string webresearch.AdmissibleHTTPS returned
// (encodeSearchCandidates in internal/bootstrap/tooldispatch.go), so an address that is merely
// admissible but spelled differently is still outside the persisted contract.
func persistedCandidateURL(address string) bool {
	if len(address) > maxPersistedCandidateURLBytes {
		return false
	}
	canonical, ok := webresearch.AdmissibleHTTPS(address)
	return ok && canonical == address
}

// A final URL is written only on a successful fetch, from the redacted address
// the response came back on, bounded to its own byte cap. It is not held to the
// candidate contract's canonical HTTPS form: a plaintext target stays admissible
// through its redirects, and the cap truncates rather than drops.
func persistedFinalURL(address, outcome string) bool {
	if outcome != webresearch.OutcomeOK || len(address) > maxPersistedFinalURLBytes {
		return false
	}
	parsed, err := url.Parse(address)
	if err != nil || parsed.Host == "" {
		return false
	}
	return parsed.Scheme == "https" || parsed.Scheme == "http"
}

func legacySource(entry map[string]json.RawMessage) (src researchSource, partial, ok bool) {
	address, _ := stringField(entry, "url")
	if address == "" {
		return researchSource{}, true, false
	}
	partial = !optionalStringFields(entry, "title", "content")
	src = researchSource{URL: address, Stages: []string{stageCandidate}}
	src.Outcome, _ = stringField(entry, "outcome")
	if _, hasFinal := entry["final_url"]; hasFinal {
		finalURL, readable := stringField(entry, "final_url")
		if !readable || !persistedFinalURL(finalURL, src.Outcome) {
			partial = true
		} else {
			src.FinalURL = finalURL
		}
	}
	if src.Outcome == "" {
		return src, true, true
	}
	stage, known := outcomeStage(src.Outcome)
	if !known {
		return src, true, true
	}
	src.Stages = addStage(src.Stages, stage)
	return src, partial, true
}

func classifyFetchResult(result string) (finalURL, outcome string, ok, resultReadable bool) {
	fields, valid := jsonObjectFields(result)
	if !valid {
		return "", "", false, false
	}
	outcome, valid = stringField(fields, "outcome")
	if !valid || outcome == "" {
		return "", "", false, false
	}
	resultReadable = optionalStringFields(fields, "content")
	if _, hasFinal := fields["final_url"]; hasFinal {
		final, readable := stringField(fields, "final_url")
		if !readable || !persistedFinalURL(final, outcome) {
			resultReadable = false
		} else {
			finalURL = final
		}
	}
	return finalURL, outcome, true, resultReadable
}

func outcomeStage(outcome string) (stage string, known bool) {
	stage, known = fetchOutcomeStages[outcome]
	return stage, known
}

// The name is decoded independently of the arguments so that a recognized web
// call whose arguments are not the contract's JSON string stays in the report
// as unclassified argument evidence instead of disappearing from it.
func toolCallFunction(raw json.RawMessage) (name, arguments string) {
	call, ok := jsonObjectFields(string(raw))
	if !ok {
		return "", ""
	}
	fn, ok := jsonObjectFields(string(call["function"]))
	if !ok {
		return "", ""
	}
	name, _ = stringField(fn, "name")
	arguments, _ = stringField(fn, "arguments")
	return name, arguments
}

func jsonObjectFields(raw string) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &fields); err != nil || fields == nil {
		return nil, false
	}
	return fields, true
}

// A JSON null decodes into a slice without error, so an explicit null
// collection must be rejected here rather than reported as an empty one.
func isJSONArray(raw json.RawMessage) bool {
	var elements []json.RawMessage
	return json.Unmarshal(raw, &elements) == nil && elements != nil
}

func stringArg(arguments, key string) (string, bool) {
	fields, ok := jsonObjectFields(arguments)
	if !ok {
		return "", false
	}
	return stringField(fields, key)
}

// Every persisted string field here carries an address, an outcome, a tool
// name, or an arguments payload, none of which has a blank in range, so a
// present empty or whitespace-only value is malformed evidence and never an
// absent field.
func stringField(fields map[string]json.RawMessage, key string) (string, bool) {
	raw, has := fields[key]
	if !has || isJSONNull(raw) {
		return "", false
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false
	}
	if strings.TrimSpace(value) == "" {
		return "", false
	}
	return value, true
}

// The producer bounds each field before writing it, so a longer stored value
// was never produced by it and the byte length is checked on the decoded string
// the producer measured, not on its JSON escaping.
func withinFieldBounds(fields map[string]json.RawMessage, bounds map[string]int) bool {
	for key, limit := range bounds {
		raw, has := fields[key]
		if !has {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) == nil && len(value) > limit {
			return false
		}
	}
	return true
}

func optionalStringFields(fields map[string]json.RawMessage, keys ...string) bool {
	for _, key := range keys {
		raw, has := fields[key]
		if !has {
			continue
		}
		var value string
		if isJSONNull(raw) || json.Unmarshal(raw, &value) != nil || value == "" {
			return false
		}
	}
	return true
}

// A JSON null decodes into a string or a number without error, so a present
// null must be rejected wherever an absent field is legitimate: otherwise a
// malformed record is reported as a confirmed empty or zero value.
func isJSONNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

func addStage(stages []string, stage string) []string {
	for _, s := range stages {
		if s == stage {
			return stages
		}
	}
	stages = append(stages, stage)
	sort.SliceStable(stages, func(i, j int) bool { return stageRank[stages[i]] < stageRank[stages[j]] })
	return stages
}

func hasStage(src researchSource, stage string) bool {
	for _, s := range src.Stages {
		if s == stage {
			return true
		}
	}
	return false
}
