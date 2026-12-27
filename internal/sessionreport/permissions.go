package sessionreport

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/sessions"
)

const (
	outcomeGranted = "granted"
	outcomeDenied  = "denied"
	outcomePending = "pending"
)

const (
	subjectKindHost = "host"
	grantKindGlobal = "global"
)

type grantRecord struct {
	Stored    bool   `json:"stored"`
	Kind      string `json:"kind,omitempty"`
	PathScope string `json:"path_scope,omitempty"`
	HostScope string `json:"host_scope,omitempty"`
	Subject   string `json:"subject,omitempty"`
}

type scopeEscalation struct {
	GrantPathScope string `json:"grant_path_scope"`
	GrantSubject   string `json:"grant_subject"`
}

type promptRow struct {
	SubjectKind string           `json:"subject_kind"`
	Subject     string           `json:"subject"`
	Scope       string           `json:"scope"`
	Outcome     string           `json:"outcome"`
	Grant       *grantRecord     `json:"grant,omitempty"`
	Escalation  *scopeEscalation `json:"scope_escalation,omitempty"`
}

type nonPromptedCounts struct {
	Grant           int `json:"grant"`
	Cache           int `json:"cache"`
	ModeAuto        int `json:"mode_auto"`
	DeclaredScope   int `json:"declared_scope"`
	DeclaredCommand int `json:"declared_command"`
	OpenRead        int `json:"open_read"`
	Confined        int `json:"confined"`
	SystemOneCheck  int `json:"system_one_check"`
}

func (c nonPromptedCounts) total() int {
	return c.Grant + c.Cache + c.ModeAuto + c.DeclaredScope + c.DeclaredCommand + c.OpenRead + c.Confined + c.SystemOneCheck
}

type systemOneOutcomeCounts struct {
	Allowed  int `json:"allowed"`
	Declined int `json:"declined"`
	Failed   int `json:"failed"`
	Skipped  int `json:"skipped"`
}

type systemOneFailureCounts struct {
	Credits     int `json:"credits"`
	Auth        int `json:"auth"`
	RateLimited int `json:"rate_limited"`
	Timeout     int `json:"timeout"`
	Server      int `json:"server"`
	Network     int `json:"network"`
	Malformed   int `json:"malformed"`
	NoKey       int `json:"no_key"`
}

type systemOneSkippedCounts struct {
	Paused                  int `json:"paused"`
	Text                    int `json:"text"`
	BlockedPathsUnavailable int `json:"blocked_paths_unavailable"`
	Substitution            int `json:"substitution"`
	BlockedPath             int `json:"blocked_path"`
	Wrapper                 int `json:"wrapper"`
	ProgramLocation         int `json:"program_location"`
	ShellShape              int `json:"shell_shape"`
}

type systemOneAllowedRow struct {
	Subject   string  `json:"subject"`
	ModelID   string  `json:"model_id"`
	PReadOnly float64 `json:"p_read_only"`
	TReadOnly float64 `json:"t_read_only"`
}

type systemOneReport struct {
	Outcomes       systemOneOutcomeCounts `json:"outcomes"`
	FailureReasons systemOneFailureCounts `json:"failure_reasons"`
	SkippedReasons systemOneSkippedCounts `json:"skipped_reasons"`
	Allowed        []systemOneAllowedRow  `json:"allowed"`
}

func (r *systemOneReport) add(p events.PermissionSystemOneCheck) {
	switch p.Outcome {
	case "allowed":
		r.Outcomes.Allowed++
		r.Allowed = append(r.Allowed, systemOneAllowedRow{Subject: p.Subject, ModelID: p.ModelID, PReadOnly: *p.PReadOnly, TReadOnly: *p.TReadOnly})
	case "declined":
		r.Outcomes.Declined++
	case "skipped":
		r.Outcomes.Skipped++
		switch p.Reason {
		case "paused":
			r.SkippedReasons.Paused++
		case "text":
			r.SkippedReasons.Text++
		case "blocked_paths_unavailable":
			r.SkippedReasons.BlockedPathsUnavailable++
		case "substitution":
			r.SkippedReasons.Substitution++
		case "blocked_path":
			r.SkippedReasons.BlockedPath++
		case "wrapper":
			r.SkippedReasons.Wrapper++
		case "program_location":
			r.SkippedReasons.ProgramLocation++
		case "shell_shape":
			r.SkippedReasons.ShellShape++
		}
	case "failed":
		r.Outcomes.Failed++
		switch p.Reason {
		case "credits":
			r.FailureReasons.Credits++
		case "auth":
			r.FailureReasons.Auth++
		case "rate_limited":
			r.FailureReasons.RateLimited++
		case "timeout":
			r.FailureReasons.Timeout++
		case "server":
			r.FailureReasons.Server++
		case "network":
			r.FailureReasons.Network++
		case "malformed":
			r.FailureReasons.Malformed++
		case "no_key":
			r.FailureReasons.NoKey++
		}
	}
}

type refusedCounts struct {
	BlockedPath    int `json:"blocked_path"`
	ProtectedState int `json:"protected_state"`
}

// Nothing here is derived from a settings file: a grant missing from YAML with no
// permission_revoke_requested event produces no row at all.
type revocationRow struct {
	Kind         string `json:"kind"`
	Subject      string `json:"subject"`
	Scope        string `json:"scope"`
	GrantKind    string `json:"grant_kind"`
	Source       string `json:"source"`
	ArgumentHash string `json:"argument_hash,omitempty"`
}

type childPermissions struct {
	Agent               string                    `json:"agent"`
	Provider            string                    `json:"provider,omitempty"`
	ModelID             string                    `json:"model_id,omitempty"`
	NonPrompted         nonPromptedCounts         `json:"non_prompted"`
	Refused             refusedCounts             `json:"refused"`
	DeniedWithoutAsking int                       `json:"denied_without_asking"`
	RefusedTools        map[string]map[string]int `json:"refused_tools"`
	FailedNestedStarts  map[string]int            `json:"failed_nested_starts"`
}

type permissionsReport struct {
	Session     string            `json:"session"`
	Folder      string            `json:"folder"`
	Rows        []promptRow       `json:"prompts"`
	Granted     int               `json:"granted"`
	Denied      int               `json:"denied"`
	Pending     int               `json:"pending"`
	NonPrompted nonPromptedCounts `json:"non_prompted"`
	Refused     refusedCounts     `json:"refused"`
	SystemOne   systemOneReport   `json:"system_one"`
	Revocations []revocationRow   `json:"revocation_requests"`

	Agents []*childPermissions `json:"agents,omitempty"`
}

func requestScope(subjectKind, pathScope, hostScope string) string {
	if subjectKind == subjectKindHost {
		return hostScope
	}
	return pathScope
}

type storedGrant struct {
	subjectKind string
	subject     string
	pathScope   string
}

func escalationCandidate(p events.PermissionDecision) (storedGrant, bool) {
	if p.Outcome != outcomeGranted || p.SubjectKind == subjectKindHost {
		return storedGrant{}, false
	}
	if p.GrantKind == "" || p.GrantKind == grantKindGlobal || p.GrantSubject == "" {
		return storedGrant{}, false
	}
	// A direct decision whose identity is absent or does not validate proves nothing about the
	// request's assignments, so it can never be the narrower grant a later prompt escalates.
	if _, _, ok := promptRequestAssignments(p.SubjectKind, p.DirectCommandSubject, p.DirectRequestSubject); !ok {
		return storedGrant{}, false
	}
	return storedGrant{subjectKind: p.SubjectKind, subject: p.GrantSubject, pathScope: p.GrantPathScope}, true
}

func classifyGrant(p events.PermissionDecision) *grantRecord {
	if p.Outcome != outcomeGranted {
		return nil
	}
	if p.GrantKind == "" {
		return &grantRecord{}
	}
	g := &grantRecord{Stored: true, Kind: p.GrantKind, Subject: p.GrantSubject}
	switch {
	case p.SubjectKind == subjectKindHost:
		g.HostScope = p.GrantHostScope
	case p.GrantKind != grantKindGlobal:
		g.PathScope = p.GrantPathScope
	}
	return g
}

// Subject must never be re-split into tokens; flattening it lost the quoted-token boundaries.
func promptRequestTokens(p events.PermissionPromptShown) (tokens []string, ok bool) {
	if p.SubjectKind != subjectKindDirect {
		return nil, true
	}
	if p.DirectTokens == nil {
		return nil, false
	}
	return *p.DirectTokens, true
}

// A legacy record without a valid identity reports ok=false: an empty list and a
// false flag would assert the request carried no assignment and inherited the
// environment, which the record does not prove.
func promptRequestAssignments(subjectKind, commandSubject, requestSubject string) (assignments []string, clearEnvironment, ok bool) {
	if subjectKind != subjectKindDirect {
		return nil, false, true
	}
	return permissions.DecodeDirectRequestSubject(requestSubject, commandSubject)
}

func findEscalation(p events.PermissionPromptShown, prior []storedGrant) *scopeEscalation {
	if p.SubjectKind == subjectKindHost {
		return nil
	}
	tokens, ok := promptRequestTokens(p)
	if !ok {
		return nil
	}
	assignments, clearEnvironment, ok := promptRequestAssignments(p.SubjectKind, p.DirectCommandSubject, p.DirectRequestSubject)
	if !ok {
		return nil
	}
	requestSubject := p.Subject
	if p.SubjectKind == subjectKindDirect {
		requestSubject = p.DirectRequestSubject
	}
	var narrowest *storedGrant
	for i := range prior {
		g := prior[i]
		if g.subjectKind != p.SubjectKind {
			continue
		}
		if g.pathScope == p.PathScope || !permissions.IsDescendantOrEqual(g.pathScope, p.PathScope) {
			continue
		}
		if !permissions.AuditSubjectMatches(p.SubjectKind, requestSubject, tokens, assignments, clearEnvironment, g.subject) {
			continue
		}
		if narrowest == nil || permissions.IsDeeperScope(g.pathScope, narrowest.pathScope) {
			narrowest = &prior[i]
		}
	}
	if narrowest == nil {
		return nil
	}
	return &scopeEscalation{GrantPathScope: narrowest.pathScope, GrantSubject: narrowest.subject}
}

// A struct rather than a joined string because every separator byte is a
// legal payload byte, so any serialized form can alias distinct tuples. identity
// separates the two direct keyings: an assignment-free identity is byte-equal to
// the legacy joined subject for a command whose tokens need no quoting, so without
// it an identity-less record and an identity-bearing one would share a key.
type tupleKey struct {
	subjectKind string
	subject     string
	scope       string
	identity    bool
}

// correlationKey pairs a direct record with its own request by the validated
// request identity, so two concurrent prompts for the same command with different
// assignments never take each other's decision. A direct record carrying neither
// identity field is legacy and keys off the joined subject, which pairs only with
// another legacy record. A direct record whose identity is present but does not
// validate proves nothing about the request it names, so ok is false and it
// neither queues nor consumes a pending prompt.
func correlationKey(subjectKind, subject, scope, commandSubject, requestSubject string) (tupleKey, bool) {
	if subjectKind != subjectKindDirect || (commandSubject == "" && requestSubject == "") {
		return tupleKey{subjectKind: subjectKind, subject: subject, scope: scope}, true
	}
	if _, _, ok := permissions.DecodeDirectRequestSubject(requestSubject, commandSubject); !ok {
		return tupleKey{}, false
	}
	return tupleKey{subjectKind: subjectKind, subject: requestSubject, scope: scope, identity: true}, true
}

func tallyMatch(n *nonPromptedCounts, refused *refusedCounts, source string) {
	counts := map[string]*int{
		"grant": &n.Grant, "cache": &n.Cache, "mode_auto": &n.ModeAuto, "declared_scope": &n.DeclaredScope,
		"declared_command": &n.DeclaredCommand, "open_read": &n.OpenRead, "confined": &n.Confined,
		"system_one_check": &n.SystemOneCheck, "blocked_path": &refused.BlockedPath, "protected_state": &refused.ProtectedState,
	}
	if count := counts[source]; count != nil {
		*count++
	}
}

func childPermissionGroups(sess *sessions.Session, rows []agentRow) []*childPermissions {
	var groups []*childPermissions
	group := func(id string) *childPermissions {
		i := slices.IndexFunc(groups, func(g *childPermissions) bool { return g.Agent == id })
		if i < 0 {
			i = len(groups)
			groups = append(groups, &childPermissions{Agent: id, RefusedTools: map[string]map[string]int{}, FailedNestedStarts: map[string]int{}})
		}
		return groups[i]
	}
	for _, row := range rows {
		g := group(row.InvocationID)
		g.Provider, g.ModelID = row.Provider, row.ModelID
	}
	for _, rec := range sess.Records {
		ev, _ := rec.(sessions.Event)
		var p struct {
			events.ChildToolRefused
			ChildInvocationID  string `json:"child_invocation_id"`
			CallerInvocationID string `json:"caller_invocation_id"`
			Outcome            string `json:"outcome"`
			OutcomeSource      string `json:"outcome_source"`
		}
		if json.Unmarshal(ev.Payload, &p) != nil {
			continue
		}
		switch {
		case ev.Kind == events.KindPermissionMatched && p.ChildInvocationID != "":
			g := group(p.ChildInvocationID)
			tallyMatch(&g.NonPrompted, &g.Refused, p.OutcomeSource)
		case ev.Kind == events.KindPermissionDecision && p.ChildInvocationID != "" && p.Outcome == outcomeDenied:
			group(p.ChildInvocationID).DeniedWithoutAsking++
		case ev.Kind == events.KindChildToolRefused:
			g := group(p.InvocationID)
			if g.RefusedTools[p.ToolName] == nil {
				g.RefusedTools[p.ToolName] = map[string]int{}
			}
			g.RefusedTools[p.ToolName][p.Reason]++
		case ev.Kind == events.KindChildAgentStartFailed:
			group(p.CallerInvocationID).FailedNestedStarts[p.Reason]++
		}
	}
	return groups
}

const agentRoot = "root"

func agentLabel(agent, provider, modelID string) string {
	if agent == agentRoot {
		return agent
	}
	label := "child " + permissions.SingleLineControlEscape(agent)
	if modelID != "" {
		label += " " + permissions.SingleLineControlEscape(provider+"/"+modelID)
	}
	return label
}

func BuildPermissionsReport(path string, sess *sessions.Session) permissionsReport {
	r, _ := BuildCheckedPermissionsReport(path, sess, func(string, string) error { return nil })
	return r
}

// Only prompts already seen are queued, so a decision can never satisfy a prompt
// shown after it. permission_matched records an authorization no human saw, so it
// only feeds the tally; permission_revoke_requested is not an authorization at all.
func BuildCheckedPermissionsReport(path string, sess *sessions.Session, check func(folder, file string) error) (permissionsReport, error) {
	children, err := readChildAgents(path, sess, check)
	if err != nil {
		return permissionsReport{}, err
	}
	r := permissionsReport{
		Session: path, Folder: sess.Metadata.Folder, Rows: []promptRow{}, Revocations: []revocationRow{},
		SystemOne: systemOneReport{Allowed: []systemOneAllowedRow{}},
		Agents:    childPermissionGroups(sess, children.rows),
	}
	unanswered := map[tupleKey][]int{}
	var prior []storedGrant
	for _, rec := range sess.Records {
		ev, ok := rec.(sessions.Event)
		if !ok || childInvocationID(ev) != "" {
			continue
		}
		switch ev.Kind {
		case events.KindPermissionPromptShown:
			var p events.PermissionPromptShown
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				continue
			}
			scope := requestScope(p.SubjectKind, p.PathScope, p.HostScope)
			r.Rows = append(r.Rows, promptRow{
				SubjectKind: p.SubjectKind, Subject: p.Subject, Scope: scope, Outcome: outcomePending,
				Escalation: findEscalation(p, prior),
			})
			key, correlatable := correlationKey(p.SubjectKind, p.Subject, scope, p.DirectCommandSubject, p.DirectRequestSubject)
			if !correlatable {
				continue
			}
			unanswered[key] = append(unanswered[key], len(r.Rows)-1)
		case events.KindPermissionDecision:
			var p events.PermissionDecision
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				continue
			}
			if g, isCandidate := escalationCandidate(p); isCandidate {
				prior = append(prior, g)
			}
			key, correlatable := correlationKey(p.SubjectKind, p.Subject, requestScope(p.SubjectKind, p.PathScope, p.HostScope),
				p.DirectCommandSubject, p.DirectRequestSubject)
			if !correlatable {
				continue
			}
			queued := unanswered[key]
			if len(queued) == 0 {
				continue
			}
			r.Rows[queued[0]].Outcome = p.Outcome
			r.Rows[queued[0]].Grant = classifyGrant(p)
			unanswered[key] = queued[1:]
		case events.KindPermissionMatched:
			var p events.PermissionMatched
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				continue
			}
			tallyMatch(&r.NonPrompted, &r.Refused, p.OutcomeSource)
		case events.KindPermissionSystemOneCheck:
			var p events.PermissionSystemOneCheck
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				continue
			}
			r.SystemOne.add(p)
		case events.KindPermissionRevokeRequested:
			var p events.PermissionRevokeRequested
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				continue
			}
			scope := p.PathScope
			if p.HostScope != "" {
				scope = p.HostScope
			}
			r.Revocations = append(r.Revocations, revocationRow{
				Kind: p.EntryKind, Subject: p.Subject, Scope: scope,
				GrantKind: p.GrantKind, Source: p.Source, ArgumentHash: p.ArgumentHash,
			})
		}
	}
	for _, row := range r.Rows {
		switch row.Outcome {
		case outcomeGranted:
			r.Granted++
		case outcomeDenied:
			r.Denied++
		default:
			r.Pending++
		}
	}
	return r, nil
}

// The tally and the revocation count are printed even when they are zero, because
// zero prompts against a large non-prompted count, and a session with no
// revocations at all, are the interesting cases.
func RenderPermissions(w io.Writer, r permissionsReport) {
	_, _ = fmt.Fprintf(w, "session: %s\n", r.Session)
	_, _ = fmt.Fprintf(w, "folder: %s\n", r.Folder)
	if len(r.Rows) == 0 {
		_, _ = fmt.Fprintln(w, "prompts shown: 0")
	} else {
		_, _ = fmt.Fprintf(w, "prompts shown: %d (granted: %d, denied: %d, pending: %d)\n\n",
			len(r.Rows), r.Granted, r.Denied, r.Pending)
		for i, row := range r.Rows {
			line := fmt.Sprintf("  %d. [%s] %s  %s  scope=%s", i+1, row.Outcome, row.SubjectKind, row.Subject, row.Scope)
			if detail := rowDetail(row); detail != "" {
				line += "  " + detail
			}
			_, _ = fmt.Fprintln(w, line)
		}
	}
	_, _ = fmt.Fprintf(w, "\nnon-prompted authorizations: %s\n", formatNonPrompted(r.NonPrompted))
	_, _ = fmt.Fprintf(w, "refused before approval: %d (blocked_path: %d, protected_state: %d)\n",
		r.Refused.BlockedPath+r.Refused.ProtectedState, r.Refused.BlockedPath, r.Refused.ProtectedState)

	so := r.SystemOne
	_, _ = fmt.Fprintf(w, "\nSystem One checks: %d (allowed: %d, declined: %d, failed: %d, skipped: %d)\n",
		so.Outcomes.Allowed+so.Outcomes.Declined+so.Outcomes.Failed+so.Outcomes.Skipped,
		so.Outcomes.Allowed, so.Outcomes.Declined, so.Outcomes.Failed, so.Outcomes.Skipped)
	f := so.FailureReasons
	_, _ = fmt.Fprintf(w, "failed by reason: credits: %d, auth: %d, rate_limited: %d, timeout: %d, server: %d, network: %d, malformed: %d, no_key: %d\n",
		f.Credits, f.Auth, f.RateLimited, f.Timeout, f.Server, f.Network, f.Malformed, f.NoKey)
	sk := so.SkippedReasons
	_, _ = fmt.Fprintf(w, "skipped by reason: paused: %d, text: %d, blocked_paths_unavailable: %d, substitution: %d, blocked_path: %d, wrapper: %d, program_location: %d, shell_shape: %d\n",
		sk.Paused, sk.Text, sk.BlockedPathsUnavailable, sk.Substitution, sk.BlockedPath, sk.Wrapper, sk.ProgramLocation, sk.ShellShape)
	for i, row := range so.Allowed {
		_, _ = fmt.Fprintf(w, "  %d. [allowed] %q  model=%q  p_read_only=%g  t_read_only=%g\n", i+1, row.Subject, row.ModelID, row.PReadOnly, row.TReadOnly)
	}

	_, _ = fmt.Fprintf(w, "\nexplicit revocation requests: %d\n", len(r.Revocations))
	for i, row := range r.Revocations {
		line := fmt.Sprintf("  %d. [%s] %s  %s  scope=%s  grant=%s", i+1, row.Source, row.Kind, row.Subject, row.Scope, row.GrantKind)
		if row.ArgumentHash != "" {
			line += "  argument_hash=" + row.ArgumentHash
		}
		_, _ = fmt.Fprintln(w, line)
	}
	renderChildPermissions(w, r.Agents)
}

func renderChildPermissions(w io.Writer, agents []*childPermissions) {
	if len(agents) > 0 {
		_, _ = fmt.Fprintf(w, "\nchild agents: %d (nothing below is a prompt)\n", len(agents))
	}
	for _, a := range agents {
		refusedTools := map[string]int{}
		for tool, reasons := range a.RefusedTools {
			for reason, n := range reasons {
				refusedTools[tool+" "+reason] = n
			}
		}
		_, _ = fmt.Fprintf(w, "  %s\n    non-prompted decisions: %s\n    refused before approval: %d (blocked_path: %d, protected_state: %d)\n    denied because a child agent cannot ask: %d\n    refused tools: %s\n    failed nested starts: %s\n",
			agentLabel(a.Agent, a.Provider, a.ModelID), formatNonPrompted(a.NonPrompted),
			a.Refused.BlockedPath+a.Refused.ProtectedState, a.Refused.BlockedPath, a.Refused.ProtectedState,
			a.DeniedWithoutAsking, cmp.Or(formatOutcomes(outcomeCounts(refusedTools)), "none"),
			cmp.Or(formatOutcomes(outcomeCounts(a.FailedNestedStarts)), "none"))
	}
}

func formatNonPrompted(n nonPromptedCounts) string {
	return fmt.Sprintf("%d (grant: %d, cache: %d, mode_auto: %d, declared_scope: %d, declared_command: %d, open_read: %d, confined: %d, system_one_check: %d)",
		n.total(), n.Grant, n.Cache, n.ModeAuto, n.DeclaredScope, n.DeclaredCommand, n.OpenRead, n.Confined, n.SystemOneCheck)
}

func rowDetail(row promptRow) string {
	var parts []string
	if g := row.Grant; g != nil {
		if !g.Stored {
			parts = append(parts, "grant=allow_once")
		} else {
			parts = append(parts, "grant="+g.Kind)
			if g.PathScope != "" {
				parts = append(parts, "grant_scope="+g.PathScope)
			}
			if g.HostScope != "" {
				parts = append(parts, "grant_host="+g.HostScope)
			}
			if g.Subject != "" {
				parts = append(parts, fmt.Sprintf("grant_subject=%q", g.Subject))
			}
		}
	}
	if e := row.Escalation; e != nil {
		parts = append(parts,
			"escalates_grant_scope="+e.GrantPathScope,
			fmt.Sprintf("escalates_grant_subject=%q", e.GrantSubject))
	}
	return strings.Join(parts, " ")
}
