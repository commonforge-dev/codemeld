// `codemeld sessions` read-only diagnostics: `doctor` reports a session's
// recorded errors/failures/anomalies grouped by a derived severity, `show`
// renders its records in order with tool-call arguments unescaped for display,
// `permissions` lists the prompts a human was shown with their decisions and
// the explicit revocation requests, `research` reports the objective
// web-research funnel the records support, and `summary` aggregates the durable
// execution records, permission path scopes, turns, and tokens.
// No subcommand writes, locks, or mutates the session in any way.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/ids"
	"codemeld.dev/codemeld/internal/paths"
	"codemeld.dev/codemeld/internal/sessionreport"
	"codemeld.dev/codemeld/internal/sessions"
	ucli "github.com/urfave/cli/v3"
)

const reasonIncompleteRound = "incomplete_round"

// newSessionsCommand builds the read-only `codemeld sessions` command tree with
// the `doctor`, `show`, `permissions`, `research`, and `summary` subcommands,
// modeled on newAuthCommand. Running `codemeld sessions` with no subcommand is a
// usage error.
func newSessionsCommand(stdout, stderr io.Writer) *ucli.Command {
	return &ucli.Command{
		Name:  "sessions",
		Usage: "list and inspect recorded sessions: list, doctor, show, permissions, research, summary (read-only diagnostics)",
		UsageText: "codemeld sessions list [--all] [--json]\n" +
			"codemeld sessions <doctor|show|permissions|research|summary> <session-id|path> [options]",
		Description: "Inspect a recorded session file without changing it. These commands are\n" +
			"strictly read-only: they never write, lock, prune, fork, or refresh a\n" +
			"session, so running them is always safe.\n\n" +
			"A session is named either by its id or by an explicit path to a session JSON\n" +
			"file. A value that is a valid session id is treated as an id; anything else is\n" +
			"treated as a file path. An id is found no matter which directory you run from:\n" +
			"unlike 'codemeld --resume <id>', which refuses a session recorded in another\n" +
			"folder because resuming would run its next tool call against the wrong tree,\n" +
			"these commands only read, so they report the session and name the folder it was\n" +
			"recorded in.\n\n" +
			"Use 'sessions list' to find a session: it lists the sessions recorded for the\n" +
			"current folder, or for every recorded folder with --all, newest first. Use\n" +
			"'sessions doctor' to surface recorded errors, failures, and anomalies of the\n" +
			"main agent and each child agent, HTTP failures first, 'sessions show' to read the\n" +
			"message, event, and compaction records in order with tool-call arguments\n" +
			"unescaped — narrowed with --kind, --turn, and --last, or\n" +
			"emitted machine-readably with --json — 'sessions permissions' to list the permission\n" +
			"prompts a human was shown with their decisions and the explicit revocation\n" +
			"requests, then what each child agent was allowed and refused, 'sessions research'\n" +
			"to report the web searches, the sources fetched, and which of them a later\n" +
			"answer cited, and 'sessions summary' to aggregate the\n" +
			"models, tokens and cost of the main agent and each child agent, the durable\n" +
			"execution records, the permission path scopes they ran under, and the turn,\n" +
			"round, and token totals.\n\n" +
			"EXAMPLES:\n" +
			"   codemeld sessions list [--all] [--json]          list recorded sessions, newest first\n" +
			"   codemeld sessions doctor <session-id|path>       report recorded errors, failures, and anomalies per agent, HTTP failures first\n" +
			"   codemeld sessions show <session-id|path> [options]  read the message, event, and compaction records in order\n" +
			"   codemeld sessions permissions <session-id|path>  list the permission prompts shown, their decisions, and explicit revocation requests, then each child agent's refusals\n" +
			"   codemeld sessions research <session-id|path>     report the web searches, fetches, and cited sources\n" +
			"   codemeld sessions summary <session-id|path>      report models, tokens and cost per agent, execution records, permission path scopes, and turns",
		Commands: []*ucli.Command{
			{
				Name:      "list",
				Usage:     "list recorded sessions for the current folder, or every recorded folder with --all",
				UsageText: "codemeld sessions list [--all] [--json]",
				Description: "List the sessions recorded for the current folder, newest first: the same\n" +
					"sessions 'codemeld --resume' offers. Pass --all to list the sessions of every\n" +
					"folder recorded under ~/.codemeld/sessions instead. It takes no arguments.\n\n" +
					"Each row shows the session's stored title, or its first message when it has no\n" +
					"title (an empty name when it has neither),\n" +
					"then the full session id, the folder it was recorded in, and its\n" +
					"started and last-updated times (UTC). The title and folder are quoted, so text\n" +
					"containing newlines or control characters stays on one row. Rows are ordered by\n" +
					"last-updated time, newest first, then by id.\n\n" +
					"A session file whose first line cannot be read, or that belongs to another\n" +
					"folder, is skipped with a warning on stderr; run 'codemeld sessions doctor <id>'\n" +
					"against it to see why. With --all, a folder that\n" +
					"cannot be read is skipped with a warning, and when the same session id appears in\n" +
					"more than one folder only the most recently updated copy is listed and the\n" +
					"others are reported on stderr. Failing to read the current folder's session\n" +
					"directory, or with --all the sessions directory itself, is an error.\n\n" +
					"Pass --json to print a JSON array of objects with the keys name, id, folder,\n" +
					"started_at, and updated_at; it prints [] when there are no sessions, and\n" +
					"warnings still go to stderr. This command only reads: it never writes, locks,\n" +
					"prunes, or refreshes a session.",
				Flags: []ucli.Flag{
					&ucli.BoolFlag{Name: "all", Usage: "list the sessions of every recorded folder, not only the current one"},
					&ucli.BoolFlag{Name: "json", Usage: "emit a JSON array of session rows"},
				},
				Action: func(_ context.Context, c *ucli.Command) error {
					return runSessionsList(c.Args().Slice(), c.Bool("all"), c.Bool("json"), stdout, stderr)
				},
			},
			{
				Name:      "doctor",
				Usage:     "report a session's recorded errors, failures, and anomalies, and those of its child agents, HTTP failures first",
				UsageText: "codemeld sessions doctor <session-id|path> [--json]",
				ArgsUsage: "<session-id|path>",
				Description: "Scan a session and report every recorded error, failure, and anomaly event,\n" +
					"each with a derived severity (error, warning, info), and a count per severity.\n" +
					"Each finding shows its kind, timestamp, and the event's typed\n" +
					"fields (phase, reason, error_category, error_detail, http_status, a non-zero\n" +
					"tool exit_code, model_response anomaly tokens, a slash-command error, and the\n" +
					"turn_id/round_id/outcome/failure_phase of a turn lifecycle record).\n\n" +
					"The session's child agents are covered too: the report reads each child agent's\n" +
					"own file in the .children folder beside the session file. Every finding is\n" +
					"labelled root (the main agent) or child with its invocation id, provider and\n" +
					"model. The report opens with 'agents with failures': one line per agent with an\n" +
					"error or an HTTP failure, those with an HTTP failure first, naming its status,\n" +
					"such as HTTP 402. With --json these are agents.\n\n" +
					"A child agent with no child_agent_end record is an error (no_end_record): it\n" +
					"never finished, its end was lost, or it is still running. So is a failed undo of\n" +
					"its changes (rollback_unrecovered). A child agent another child tried to start but\n" +
					"could not (child_agent_start_failed) and a child file that is missing or\n" +
					"unreadable are warnings. A child file with no start record and a repeated\n" +
					"invocation id are info. Tools refused to a child agent are not findings; use\n" +
					"'sessions permissions' for those.\n\n" +
					"A failed tool call also names its subject_kind, invocation_id, and duration_ms,\n" +
					"and identifies the tool as failed_tool by program name only: the executable for\n" +
					"a direct run, the tool name for a structured or vcs_* run, and nothing at all\n" +
					"for an 'sh -c' literal, whose script cannot be reduced to a safe name. The\n" +
					"recorded command's arguments and its captured stdout and stderr are never\n" +
					"printed; use 'sessions show' for those.\n\n" +
					"Severity is derived, not stored: the *_failed events, provider_request_failed,\n" +
					"security_state_halted, and a non-zero tool exit code are errors; an unsupported\n" +
					"effort, a model_response anomaly, and a failed slash command are warnings; a\n" +
					"stream interruption is info.\n\n" +
					"A security_state_halted finding names the protected settings file and the point\n" +
					"the check ran (before_mutating_call, before_final_success, or startup). A startup\n" +
					"halt has no turn or round to close, so it is reported on its own; an in-turn halt\n" +
					"is reported with the security_halted turn_terminal that closed its round.\n\n" +
					"A sandbox_write_refused finding (a warning) names a write the sandbox likely\n" +
					"refused while a command failed: the folder to allow, the environment variable\n" +
					"that names it, and the fix (/settings, permissions tab, writable folders,\n" +
					"press a). A refusal no folder can fix gives its reason instead.\n\n" +
					"Two findings describe an incomplete agent turn. A turn_terminal recording any\n" +
					"outcome other than completed or cancelled is an error, named by its turn and\n" +
					"round. A provider round that carries a turn/round pair but that no turn_terminal\n" +
					"ever closed is an error too, reported as reason=incomplete_round: the round left a\n" +
					"durable timing record and then stopped. Neither is replayed or repaired — the\n" +
					"report only tells you which turn to look at. A round with no turn/round pair was\n" +
					"written before those fields existed and is never reported, and a request still in\n" +
					"flight has no round record yet, so an active session is clean.\n\n" +
					"It exits non-zero only when the session cannot be loaded or validated, never\n" +
					"because findings exist. Pass --json for a machine-readable report.",
				Flags: []ucli.Flag{
					&ucli.BoolFlag{Name: "json", Usage: "emit a machine-readable JSON report"},
				},
				Action: func(_ context.Context, c *ucli.Command) error {
					return runSessionsDoctor(c.Args().Slice(), c.Bool("json"), stdout, stderr)
				},
			},
			{
				Name:      "show",
				Usage:     "render a session's message, event, and compaction records in order",
				UsageText: "codemeld sessions show <session-id|path> [options]",
				ArgsUsage: "<session-id|path>",
				Description: "Print a session's message, event, and compaction records in order. Tool-call\n" +
					"arguments are stored as a verbatim escaped JSON string so they round-trip to the\n" +
					"provider unchanged; this command unescapes and indents them for display only, and\n" +
					"does not change how they are stored. Arguments that are not valid JSON are shown\n" +
					"raw and flagged rather than failing the command.\n\n" +
					"A compacted child session starts with a compaction record: its full summary is\n" +
					"printed with the generation provider/model and the stamped parent record id, and\n" +
					"the header shows the metadata fork origin so the stored source link can be\n" +
					"compared with record zero. The parent session is never opened or traversed.\n\n" +
					"A whole session is usually far more than you want to read, so four options narrow\n" +
					"it. --kind <event-kind> keeps only event records of that kind and can be repeated\n" +
					"to keep several; it never matches messages or compactions, which carry no kind.\n" +
					"--turn <turn-id> selects one agent turn: every record from the user message that\n" +
					"opened it through the turn_terminal that closed it, so the turn's messages and\n" +
					"tool activity come along even though only its lifecycle records carry the id.\n" +
					"--last <n> keeps the final n records after the other filters. --json emits the\n" +
					"selected records machine-readably, with tool-call arguments unescaped into JSON\n" +
					"values and an argument that is not valid JSON carried raw with the same invalid\n" +
					"flag the printed form uses.\n\n" +
					"Each skill load is a skill_loaded event: the skill name, its layer (global or\n" +
					"project), how it was loaded (tool or slash), the file read (empty for SKILL.md),\n" +
					"and the byte count and SHA-256 digest of the loaded content, never the text\n" +
					"itself. --kind skill_loaded lists only the skill loads.\n\n" +
					"Each connection the confinement broker allowed or denied for a command is a\n" +
					"connect_decision event, printed as one line with how many times it happened; a\n" +
					"denial adds a 'how to grant' line. --kind connect_decision lists only those.\n\n" +
					"The filters compose in one invocation, and a record keeps the number of its\n" +
					"position in the whole session. Whenever a filter is active the header reads\n" +
					"'records: <selected> of <total>', so a filter that matched nothing is visibly a\n" +
					"filter result rather than an empty session, and exits 0. An unknown kind, a\n" +
					"--turn that is not a well-formed turn id, and a --last below 1 are usage errors;\n" +
					"a valid turn id the session never recorded simply selects nothing.",
				Flags: []ucli.Flag{
					&ucli.StringSliceFlag{Name: "kind", Usage: "keep only event records of this kind; repeatable"},
					&ucli.StringFlag{Name: "turn", Usage: "keep the complete record range of the turn with this id"},
					&ucli.IntFlag{Name: "last", Usage: "keep only the last n records after the other filters"},
					&ucli.BoolFlag{Name: "json", Usage: "emit a machine-readable JSON report"},
				},
				Action: func(_ context.Context, c *ucli.Command) error {
					return runSessionsShow(c.Args().Slice(), sessionreport.ShowOptions{
						Kinds:   c.StringSlice("kind"),
						Turn:    c.String("turn"),
						TurnSet: c.IsSet("turn"),
						Last:    c.Int("last"),
						LastSet: c.IsSet("last"),
						AsJSON:  c.Bool("json"),
					}, stdout, stderr)
				},
			},
			{
				Name:      "permissions",
				Usage:     "list the permission prompts a human was shown, their decisions, and the explicit revocation requests",
				UsageText: "codemeld sessions permissions <session-id|path> [--json]",
				ArgsUsage: "<session-id|path>",
				Description: "List every permission prompt the session actually showed a human, in record\n" +
					"order, with its decision — granted, denied, or pending when no decision was\n" +
					"recorded. Each prompt takes the next decision recorded for the same subject\n" +
					"kind, subject, and request scope, so repeated identical prompts are answered in\n" +
					"the order they were shown and an earlier decision never satisfies a later prompt.\n\n" +
					"A granted prompt also says what the approval stored. 'grant=allow_once' means the\n" +
					"user approved that one call and nothing was written; otherwise the row names the\n" +
					"stored grant kind (session, folder, or global for a path subject; session or\n" +
					"project for a host subject), the folder or host it was stored at, and the subject\n" +
					"actually stored, which can be wider than the one requested. A global grant is\n" +
					"named by its kind alone, because it is stored against all paths rather than a\n" +
					"folder.\n\n" +
					"A prompt is flagged as a scope escalation when it asks for a folder that strictly\n" +
					"contains a folder an earlier decision in the same session already granted, and\n" +
					"that earlier stored subject covers this request under the same rule live matching\n" +
					"uses; the narrowest such earlier grant is named. An older record that is missing\n" +
					"the stored grant subject, or a direct command's tokens, is left unflagged rather\n" +
					"than guessed at.\n\n" +
					"Authorizations that never reached a human — an existing grant, an in-turn cache\n" +
					"hit, a mode posture, a run's declared file scope, a project's declared\n" +
					"command-list hit, or a read of an explicitly named path allowed without asking —\n" +
					"are never listed as prompts. They are counted at the end by their source (grant,\n" +
					"cache, mode_auto, declared_scope, declared_command, open_read, confined,\n" +
					"system_one_check) so the prompt count has a denominator.\n\n" +
					"Refusals made before any approval, by a blocked path (blocked_path) or a protected\n" +
					"settings file (protected_state), are counted at the end by source, apart from the\n" +
					"non-prompted authorizations.\n\n" +
					"System One checks, where a configured model judged a prompted shell command,\n" +
					"are counted by outcome (allowed, declined, failed, skipped). Failed checks are\n" +
					"broken down by reason, and skipped checks by reason too: paused, when an earlier\n" +
					"credits or authentication failure paused the check for the session, or a\n" +
					"structural reason (text, blocked_paths_unavailable, substitution, blocked_path,\n" +
					"wrapper, program_location, shell_shape) when the command could not qualify and\n" +
					"no model was asked. Each allowed command is listed with its model, p_read_only,\n" +
					"and the t_read_only threshold applied, so its margin can be reviewed. An allowed\n" +
					"check is counted once among the non-prompted authorizations, under\n" +
					"system_one_check.\n\n" +
					"The main agent's part ends with the explicit revocation requests: the grants a\n" +
					"human removed through the /settings revoke control, each naming the stored\n" +
					"grant's own kind, subject, scope, and grant kind. These are read only from\n" +
					"recorded revocation events, never inferred from a settings file that no longer\n" +
					"holds a grant, so a session that recorded none reports zero.\n" +
					"A recorded request means /settings saw\n" +
					"the grant and asked for it to be deleted; it is not proof that this run is what\n" +
					"removed it from disk, and a revoke whose recording failed leaves no event at all.\n\n" +
					"All of the above covers the main agent only. A child agent never asks anyone, so\n" +
					"none of its records is a prompt. The report ends with one group per child agent,\n" +
					"named by its invocation id, provider and model: its non-prompted decisions,\n" +
					"allowed or denied, by the same sources; its refusals before approval; how many\n" +
					"requests were denied because a child agent cannot ask; the tools it was refused,\n" +
					"counted by tool and reason (not_available, read_only_child); and the nested child\n" +
					"agents it failed to start, counted by reason. A nested start with the reason denied\n" +
					"is usually also counted among its non-prompted decisions. With --json these are\n" +
					"agents, which is absent when the session has no child agents.\n\n" +
					"This is a historical read of the session file and its child agent files, never a\n" +
					"live authorization decision. Pass --json for the same facts machine-readably. The\n" +
					"report prints session content verbatim, so its output is as sensitive as the\n" +
					"session file itself.",
				Flags: []ucli.Flag{
					&ucli.BoolFlag{Name: "json", Usage: "emit a machine-readable JSON report"},
				},
				Action: func(_ context.Context, c *ucli.Command) error {
					return runSessionsPermissions(c.Args().Slice(), c.Bool("json"), stdout, stderr)
				},
			},
			{
				Name:      "research",
				Usage:     "report the web searches, the sources fetched, and which of them a later answer cited",
				UsageText: "codemeld sessions research <session-id|path> [--json]",
				ArgsUsage: "<session-id|path>",
				Description: "Report what the session recorded about web research, in record order: every\n" +
					"web_search and web_fetch tool call, the query or address it carried, the\n" +
					"candidate addresses a search returned, the outcome of each fetch, and the\n" +
					"addresses a later visible answer quoted exactly. It ends with totals: searches,\n" +
					"total and unique queries, total and unique candidate addresses, candidates a\n" +
					"later fetch actually read, fetch outcomes, cited addresses, and how many web\n" +
					"permission prompts were shown across how many distinct hosts.\n\n" +
					"Each address is labelled with the stages the file supports: 'candidate' (a\n" +
					"search returned it), 'selected' (a later web_fetch asked for that exact\n" +
					"address), 'retrieved' or 'failed' (what the fetch recorded), and 'cited' (that\n" +
					"exact address appears in a later visible assistant answer). Uncited does not\n" +
					"mean unused: an address with no 'cited' label is NOT evidence that the model\n" +
					"ignored it — the session records what was called and what was answered, never\n" +
					"why. Nothing here is a judgement about the model's reasoning.\n\n" +
					"Older sessions searched and fetched in one step, returning a bundle of already\n" +
					"read sources. Those are reported as legacy auto-fetches with their recorded\n" +
					"outcomes, so an existing session stays readable without being converted.\n\n" +
					"Tool arguments and results are opaque stored text. One that is not readable\n" +
					"JSON is reported as unclassified evidence rather than guessed at, and never\n" +
					"fails the command. This is a historical read of one file: it writes no rating,\n" +
					"annotation, or event back. It prints the queries and addresses stored in the\n" +
					"session verbatim, so its output is as sensitive as the session file itself.\n\n" +
					"Pass --json for the same facts as one machine-readable document.",
				Flags: []ucli.Flag{
					&ucli.BoolFlag{Name: "json", Usage: "emit a machine-readable JSON report"},
				},
				Action: func(_ context.Context, c *ucli.Command) error {
					return runSessionsResearch(c.Args().Slice(), c.Bool("json"), stdout, stderr)
				},
			},
			{
				Name:      "summary",
				Usage:     "report a session's models, tokens and cost per agent, execution records, permission path scopes, turns, and current execution capability",
				UsageText: "codemeld sessions summary <session-id|path> [--json]",
				ArgsUsage: "<session-id|path>",
				Description: "Aggregate what a finished run recorded: which calls executed, which permission\n" +
					"scopes they ran under, and how many turns, rounds, and tokens the providers\n" +
					"took. Every number is derived from records the session already stores.\n\n" +
					"The report opens with the session's current execution capability, taken from\n" +
					"the last execution_capability record: constrained, refused with its refusal\n" +
					"reason, or not recorded when the session stored none.\n" +
					"constrained means the startup sandbox check passed, so plan and auto-edits shell\n" +
					"commands could run sandboxed with fewer prompts; refused carries the reason they\n" +
					"could not. A refusal for a broken settings file after a passed check still kept plan\n" +
					"and auto-edits commands sandboxed but made every command ask; a failed or unsupported\n" +
					"check ran them outside the sandbox with ordinary prompts. Sessions recorded before\n" +
					"v0.4.13 ran build-mode commands outside the sandbox either way; from v0.4.13 build\n" +
					"commands are sandboxed too when the check passed, still asking before each one.\n\n" +
					"The agents section comes next: a root row for the session's own model calls, one\n" +
					"row per child agent it recorded, and a combined total. A child agent started by\n" +
					"another child agent is listed under it. A child row shows its caller, provider and\n" +
					"model, the requests it started, the round trips in its file, how it ended (with\n" +
					"http <status> when it ended on an HTTP failure), its tokens and cost, and the path\n" +
					"and status of its own session file; read that transcript with 'codemeld sessions\n" +
					"show <path>'. A child agent recorded without a caller is shown as caller=root,\n" +
					"including nested ones from sessions that did not record callers.\n\n" +
					"Each agent is counted once in combined, and a child agent's usage is never part\n" +
					"of its caller's row. A child's usage comes from one source, named by usage_source:\n" +
					"the model_response in its file, else the round trips in that file, or, only when\n" +
					"the file is missing or unreadable, its child_agent_end record in the main file.\n" +
					"An unknown cost or token count is unavailable, never zero. A known one with any\n" +
					"part missing or partial is a lower bound, shown as ≥, and it is exact only when\n" +
					"every part is exact. A child agent file with no child_agent_start record is noted\n" +
					"and left out of combined, which is then a lower bound. With --json these are root,\n" +
					"agents, and combined.\n\n" +
					"Execution is reported as two separately labelled classes, because the file keeps\n" +
					"two distinct durable lifecycles. tool_exec_end covers shell and vcs execution and\n" +
					"ends in an exit code, so its rows count invocations, non-zero-exit failures, and\n" +
					"total duration per subject_kind/subject. structured_read_end covers the six\n" +
					"allowlisted read tools (read, glob, grep, list, tree, file_count) and ends in a\n" +
					"closed outcome instead, so its rows count invocations, non-success outcomes, the\n" +
					"outcome breakdown, and total duration per tool. Every OTHER structured tool call\n" +
					"records no durable start/end pair at all: it is absent from both tables rather\n" +
					"than counted as zero, so this is an execution-record summary, not a complete\n" +
					"table of every tool the model called.\n\n" +
					"The path-scope table is built from tool_exec_start and structured_read_start and\n" +
					"lists the permission scopes those calls were authorized against — for a tool\n" +
					"subject that is a directory, never a file. A session does NOT record which files\n" +
					"were edited: the exact path lives only inside a tool call's stored arguments, and\n" +
					"this command does not decode those. Read the table as 'these scopes were\n" +
					"authorized', never as 'these files changed'. A scope's start count can also\n" +
					"exceed the matching execution table's invocation count, because the start is\n" +
					"recorded before the call runs and a process that stopped mid-call leaves a start\n" +
					"with no end.\n\n" +
					"Totals count distinct turns as the union of the turn ids on provider_round_trip\n" +
					"and turn_terminal, and count a round only from a provider_round_trip carrying\n" +
					"both a turn id and a round id. A counted round a turn_terminal closed is\n" +
					"terminated whatever that outcome was — a cancelled or provider-failed round is\n" +
					"terminated too, so terminated is not a success count; one with no matching\n" +
					"terminal is incomplete, the same rounds 'sessions doctor' reports as\n" +
					"reason=incomplete_round. A legacy round trip carrying neither id is counted in\n" +
					"neither and contributes only its duration and provider/model pair. Provider/model\n" +
					"pairs are the de-duplicated union of provider_round_trip and model_response, so a\n" +
					"session recorded before round trips existed still shows what it ran on.\n\n" +
					"Totals cover the main session file only, not child agents. Input and output tokens\n" +
					"are summed from model_response, plus the round trips of a turn that ended without\n" +
					"one, such as a killed turn; each of those round trips counts as a partial response,\n" +
					"or as one that did not report the value. Cached input tokens are\n" +
					"reported as availability, not as a bare number: an absent cached_input_tokens\n" +
					"means the provider did not report it, so the total is exact only when every\n" +
					"contributing response reported a non-partial value, a lower bound when any\n" +
					"response omitted it or marked it partial, and unavailable when none reported it.\n" +
					"Provider-reported cost (cost_usd) is summed and reported the same way, scoped to\n" +
					"the recorded responses: exact only when every recorded response reported a\n" +
					"non-partial cost. Cost is assumed to be USD, following OpenRouter's convention;\n" +
					"every provider's reported cost is summed and its currency is neither verified\n" +
					"nor converted.\n\n" +
					"The approval_* totals measure time spent waiting on permission prompts, from\n" +
					"permission_prompt_wait records. approval_wait_ms is the length of the union of the\n" +
					"recorded wait intervals, so overlapping waits are counted once, not summed.\n" +
					"approval_requests sums the requests submitted to each prompt call; it is not a\n" +
					"count of questions shown, since one question can cover several requests.\n" +
					"approval_waits_cancelled counts cancelled waits. Failed waits count toward both\n" +
					"totals and have no separate failure count, so a wait that was not cancelled was\n" +
					"not necessarily answered. With no wait records all three are 0 and the text\n" +
					"report omits the permission-prompt wait line; that means no wait was recorded,\n" +
					"not that none happened.\n\n" +
					"A session with no execution records, no rounds, or no model responses reports\n" +
					"zeroes and exits 0. This is a read-only historical read of the session file and\n" +
					"the child agent files in the .children folder beside it: it writes, locks, and\n" +
					"repairs nothing, and a child file that is missing or unreadable is named in its\n" +
					"row without failing the report. It prints stored subjects and path scopes verbatim,\n" +
					"so its output is as sensitive as the session file itself.\n\n" +
					"Pass --json for the same facts as one machine-readable document.",
				Flags: []ucli.Flag{
					&ucli.BoolFlag{Name: "json", Usage: "emit a machine-readable JSON report"},
				},
				Action: func(_ context.Context, c *ucli.Command) error {
					return runSessionsSummary(c.Args().Slice(), c.Bool("json"), stdout, stderr)
				},
			},
		},
		Action: func(_ context.Context, c *ucli.Command) error {
			if c.Args().Present() {
				return ucli.Exit(
					fmt.Sprintf("codemeld: unknown sessions subcommand %q; use 'codemeld sessions list', 'codemeld sessions doctor', 'codemeld sessions show', 'codemeld sessions permissions', 'codemeld sessions research', or 'codemeld sessions summary'", c.Args().First()),
					2,
				)
			}
			return ucli.Exit("codemeld: sessions requires a subcommand; use 'codemeld sessions list', 'codemeld sessions doctor', 'codemeld sessions show', 'codemeld sessions permissions', 'codemeld sessions research', or 'codemeld sessions summary'", 2)
		},
	}
}

// runSessionsDoctor resolves the target, builds the diagnostics report, and
// renders it (JSON when asJSON). A load/validation failure exits non-zero with
// the typed loader message; findings never change the exit code.
func runSessionsDoctor(args []string, asJSON bool, stdout, stderr io.Writer) error {
	target, err := singleTarget(args, "doctor")
	if err != nil {
		return err
	}
	path, sess, err := resolveSession(target, stderr)
	if err != nil {
		return err
	}
	report := sessionreport.BuildDoctorReport(path, sess)
	if asJSON {
		return sessionreport.RenderJSON(stdout, report)
	}
	sessionreport.RenderDoctorHuman(stdout, report)
	return nil
}

func runSessionsShow(args []string, opts sessionreport.ShowOptions, stdout, stderr io.Writer) error {
	target, err := singleTarget(args, "show")
	if err != nil {
		return err
	}
	if err := opts.Validate(); err != nil {
		return ucli.Exit(err.Error(), 2)
	}
	path, sess, err := resolveSession(target, stderr)
	if err != nil {
		return err
	}
	selected := sessionreport.SelectShowRecords(sess.Records, opts)
	if opts.AsJSON {
		return sessionreport.RenderJSON(stdout, sessionreport.BuildShowReport(path, sess, selected, opts.Filtering()))
	}
	sessionreport.RenderShow(stdout, path, sess, selected, opts.Filtering())
	return nil
}

func runSessionsResearch(args []string, asJSON bool, stdout, stderr io.Writer) error {
	target, err := singleTarget(args, "research")
	if err != nil {
		return err
	}
	path, sess, err := resolveSession(target, stderr)
	if err != nil {
		return err
	}
	report := sessionreport.BuildResearchReport(path, sess)
	if asJSON {
		return sessionreport.RenderJSON(stdout, report)
	}
	sessionreport.RenderResearchHuman(stdout, report)
	return nil
}

func runSessionsPermissions(args []string, asJSON bool, stdout, stderr io.Writer) error {
	target, err := singleTarget(args, "permissions")
	if err != nil {
		return err
	}
	path, sess, err := resolveSession(target, stderr)
	if err != nil {
		return err
	}
	report := sessionreport.BuildPermissionsReport(path, sess)
	if asJSON {
		return sessionreport.RenderJSON(stdout, report)
	}
	sessionreport.RenderPermissions(stdout, report)
	return nil
}

func runSessionsList(args []string, all, asJSON bool, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		return ucli.Exit(fmt.Sprintf("codemeld: sessions list accepts no arguments; got %d", len(args)), 2)
	}
	home, err := resolveHome()
	if err != nil {
		return ucli.Exit("codemeld: cannot resolve home directory: "+paths.FormatHomeError(err), 1)
	}

	var entries []sessions.ListEntry
	var warnings []string
	empty := "no sessions found"
	if all {
		list, skips, lerr := sessions.ListResumableAll(home)
		if lerr != nil {
			return ucli.Exit(lerr.Error(), 1)
		}
		entries = list
		for _, s := range skips {
			switch {
			case s.Duplicate:
				warnings = append(warnings, fmt.Sprintf("discarded duplicate session %q from folder %q", s.ID, s.Folder))
			case s.Folder == "":
				warnings = append(warnings, fmt.Sprintf("skipped folder %q (unreadable)", s.Dir))
			default:
				warnings = append(warnings, fmt.Sprintf("skipped session %q in folder %q (unreadable or unparseable)", s.ID, s.Folder))
			}
		}
	} else {
		empty = "no sessions found for this folder"
		cwd, gerr := osGetwd()
		if gerr != nil {
			return ucli.Exit(fmt.Sprintf("codemeld: cannot determine working directory: %s", gerr), 1)
		}
		canonical, cerr := sessions.CanonicalizeFolder(cwd)
		if cerr != nil {
			return ucli.Exit(fmt.Sprintf("codemeld: sessions list: cannot resolve working directory %s: %s", cwd, cerr), 1)
		}
		list, skipped, lerr := sessions.ListResumable(home, canonical)
		if lerr != nil {
			return ucli.Exit(lerr.Error(), 1)
		}
		entries = list
		for _, s := range skipped {
			warnings = append(warnings, fmt.Sprintf("skipped session %q in folder %q (unreadable or unparseable)", s.ID, canonical))
		}
	}

	for _, w := range warnings {
		_, _ = fmt.Fprintln(stderr, "codemeld: sessions list: "+w)
	}

	return sessionreport.RenderList(stdout, entries, empty, asJSON)
}

// singleTarget requires exactly one positional <session-id|path> argument,
// returning a usage error (exit 2) otherwise.
func singleTarget(args []string, sub string) (string, error) {
	switch len(args) {
	case 1:
		return args[0], nil
	case 0:
		return "", ucli.Exit(fmt.Sprintf("codemeld: sessions %s requires a session id or file path", sub), 2)
	default:
		return "", ucli.Exit(
			fmt.Sprintf("codemeld: sessions %s accepts exactly one session id or file path; got %d", sub, len(args)),
			2,
		)
	}
}

// resolveSession loads the session named by target and returns its file path and
// parsed records. A value that is a valid session id goes through the --resume
// resolver, but a folder mismatch is not a refusal here: these readers take no
// lock and append nothing, so the located session is read wherever it was
// recorded. Anything else is loaded directly as a file path. Every failure is
// returned already wrapped as a ucli.Exit (status 1) carrying the existing typed
// loader message.
func resolveSession(target string, stderr io.Writer) (string, *sessions.Session, error) {
	path, sess, err := locateSession(target)
	if err != nil {
		return "", nil, err
	}
	if notice := sessions.SkippedEventsNotice(sess.Metadata.ID, sessions.SkippedEventKinds(sess.Records)); notice != "" {
		_, _ = fmt.Fprintln(stderr, notice)
	}
	return path, sess, nil
}

func locateSession(target string) (string, *sessions.Session, error) {
	if ids.IsValidSessionID(target) {
		home, err := resolveHome()
		if err != nil {
			return "", nil, ucli.Exit("codemeld: cannot resolve home directory: "+paths.FormatHomeError(err), 1)
		}
		cwd, err := osGetwd()
		if err != nil {
			return "", nil, ucli.Exit(fmt.Sprintf("codemeld: cannot determine working directory: %s", err), 1)
		}
		path, sess, rerr := sessions.ResolveResumeID(target, cwd, home, events.ValidatePayload)
		if rerr != nil {
			located, mismatch := mismatchedFolderPath(rerr)
			if !mismatch {
				return "", nil, ucli.Exit(rerr.Error(), 1)
			}
			sess, lerr := loadByPath(located)
			if lerr != nil {
				return "", nil, ucli.Exit(lerr.Error(), 1)
			}
			return located, sess, nil
		}
		return path, sess, nil
	}
	sess, err := loadByPath(target)
	if err != nil {
		return "", nil, ucli.Exit(err.Error(), 1)
	}
	return target, sess, nil
}

// mismatchedFolderPath returns the session file a resume resolution located when
// it failed only because the session belongs to another folder.
func mismatchedFolderPath(err error) (string, bool) {
	var wrong *sessions.ResumeWrongFolderError
	if errors.As(err, &wrong) {
		return wrong.Path, true
	}
	var cwd *sessions.ResumeCWDMismatchError
	if errors.As(err, &cwd) {
		return cwd.Path, true
	}
	return "", false
}

// loadByPath loads an explicit session file through the standard loader and the
// same validators the resume path runs, never the resume folder/CWD checks. It
// surfaces the loader's typed version refusal verbatim and renders not-found /
// parse / validation failures as codemeld-prefixed messages.
func loadByPath(path string) (*sessions.Session, error) {
	sess, _, err := sessions.OpenSession(path)
	if err != nil {
		var ve *sessions.VersionError
		if errors.As(err, &ve) {
			return nil, ve // already codemeld-prefixed; names the file and the version mismatch
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("codemeld: session file %s not found", path)
		}
		return nil, fmt.Errorf("codemeld: session %s cannot be parsed: %s", path, err)
	}
	if verr := sessions.ValidateRecordStream(sess.Records); verr != nil {
		return nil, fmt.Errorf("codemeld: session %s cannot be loaded: %s", path, verr)
	}
	if perr := sessions.ValidateEventPayloads(sess.Records, events.ValidatePayload); perr != nil {
		return nil, fmt.Errorf("codemeld: session %s cannot be loaded: %s", path, perr)
	}
	return sess, nil
}
