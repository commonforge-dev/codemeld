// Package subagenttool registers the general_agent tool, the production caller that hands one bounded
// piece of work to a child agent confined to caller-declared write, delete, move, and directory scopes.
package subagenttool

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/filetools"
	"codemeld.dev/codemeld/internal/ids"
	"codemeld.dev/codemeld/internal/model"
	"codemeld.dev/codemeld/internal/paths"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/provider"
	"codemeld.dev/codemeld/internal/sessions"
	"codemeld.dev/codemeld/internal/skilltool"
	"codemeld.dev/codemeld/internal/subagent"
	"codemeld.dev/codemeld/internal/tools"
	"codemeld.dev/codemeld/internal/turn"
	"codemeld.dev/codemeld/internal/vcs"
)

const ToolName = "general_agent"

const (
	instructionsArg = "instructions"
	filesArg        = "files"
	filesDeleteArg  = "files_delete"
	filesMoveArg    = "files_move"
	filesMkdirArg   = "files_mkdir"
	modelArg        = "model"
	effortArg       = "effort"
	sourceKey       = "source"
	destinationKey  = "destination"
)

// Snapshot is the parent state one general_agent call inherits, read when that call starts
// rather than when the tool was registered.
type Snapshot struct {
	Mode            string
	Model           model.Selection
	ModelSource     model.Source
	Chosen          bool
	SupportedEffort func(providerID, modelID string) []string
	SystemPrompt    string
	Client          provider.Client
	Tools           []provider.ToolDefinition
	Registered      []tools.Tool
}

// Deps binds the tool to the run. NewDispatcher receives the child's authorization
// ceiling and returns a dispatcher bound to the parent's real file tools, so this
// package never assembles authority of its own.
type Deps struct {
	Home          string
	LaunchDir     string
	ProjectRoot   string
	Snapshot      func(context.Context) (Snapshot, bool)
	NewDispatcher func(permissions.ModeContext) turn.ToolDispatcher
	// Store is the root session's store: it takes the child lifecycle records, and each child's own
	// session file is placed beside its file.
	Store func() *sessions.Store
	// Activity is the optional live surface for the child lifecycle. It is display-only: the
	// durable record is the start/end pair below, and a nil sink changes nothing.
	Activity subagent.ActivitySink
	Notice   func(string)
	// WritableFolders returns the symlink-resolved writable folders a child may be handed paths in
	// right now, or none when the agent whose mode ctx carries could not write them itself without asking.
	WritableFolders func(context.Context) []string
}

type Tool struct {
	deps Deps
}

var _ tools.Tool = (*Tool)(nil)

func New(deps Deps) *Tool {
	deps.ProjectRoot = normalizeRoot(deps.ProjectRoot)
	return &Tool{deps: deps}
}

func normalizeRoot(projectRoot string) string {
	if resolved, err := filepath.EvalSymlinks(projectRoot); err == nil {
		return resolved
	}
	return filepath.Clean(projectRoot)
}

func (t *Tool) Name() string { return ToolName }

func (t *Tool) SubjectKind() string { return "tool" }

func (t *Tool) Advertise() tools.Metadata {
	return tools.Metadata{
		Description: "Hand one self-contained piece of work to a child agent running in this process. " +
			"The instructions are delivered to the child as text with no shell in the path, so backticks, " +
			"$( ), quotes and newlines reach it byte for byte. The child may create or edit only the paths " +
			"listed in files, delete only the paths listed in files_delete, move only the source and " +
			"destination pairs listed in files_move, and create only the exact directories listed in files_mkdir, " +
			"which grant nothing inside them. It reports back a single summary of what it did, followed by a list of the operations the child was refused. " +
			"codemeld appends one fixed sentence to the instructions asking the child to name each refused operation and its impact in its reply. " +
			"Omit files, files_delete, files_move and files_mkdir, or pass them empty, to start a read-only child: it is offered only read tools, " +
			"cannot create, edit, delete, move or make anything, and is the only form usable in Plan mode. " +
			"The child always runs on the main agent's model and effort; leave out model and effort.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				instructionsArg: map[string]any{
					"type":        "string",
					"description": "What the child agent should do, in plain text. Passed through verbatim; no shell interprets it. codemeld appends one fixed sentence after a blank line, asking the child to report any refused operation and its impact.",
				},
				filesArg: map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Paths that the child may create or edit, relative to the launch directory or absolute, inside the project or, in Auto edits, inside a declared writable folder. ~-prefixed paths are refused. Optional; omit every path list for a read-only child.",
				},
				filesDeleteArg: map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Paths inside the project that the child may delete: a file, a symlink (removed as the link itself), or an empty directory. Relative, absolute, ~ and ~/ paths are accepted. A path listed only here may not be created or edited; list it in files as well for that. Optional; omit every path list for a read-only child.",
				},
				filesMoveArg: map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							sourceKey:      map[string]any{"type": "string"},
							destinationKey: map[string]any{"type": "string"},
						},
						"required":             []string{sourceKey, destinationKey},
						"additionalProperties": false,
					},
					"description": "Moves that the child may make, each endpoint inside the project or, in Auto edits, inside a declared writable folder. Each pair names an existing source (a file or directory, not a symlink) and a destination that does not exist yet under an existing parent directory. A pair authorizes exactly that one move: not a move of its source anywhere else, not a write to its destination, and not a delete of its source. No path may be the source of one pair and the destination of another. Relative, absolute, ~ and ~/ paths are accepted. Optional; omit every path list for a read-only child.",
				},
				filesMkdirArg: map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Directories inside the project below its root or, in Auto edits, below a declared writable folder, that the child may create with mkdir, along with any missing parent directories that mkdir makes on the way. A listed directory authorizes nothing inside it: a file beneath it still has to be listed in files. Relative, absolute, ~ and ~/ paths are accepted. Optional; omit every path list for a read-only child.",
				},
				modelArg: map[string]any{
					"type":        "string",
					"description": "Leave this out: the child always runs on the main agent's model.",
				},
				effortArg: map[string]any{
					"type":        "string",
					"description": "Leave this out: the child always runs on the main agent's effort.",
				},
			},
			"required":             []string{instructionsArg},
			"additionalProperties": false,
		},
		ReadOnly: false,
	}
}

// A caller that prepares separately from invocation must return Result in band; a general_agent call
// rejected on its arguments was never a permission question and must not abort the turn.
type PreparationError struct {
	Reason string
}

func (e *PreparationError) Error() string { return ToolName + ": " + e.Reason }

func (e *PreparationError) Result() tools.Result { return failResult(e.Reason) }

func (t *Tool) Invoke(ctx context.Context, args map[string]any) (tools.Result, error) {
	instruction, write, remove, moves, dirs, sel, refusal := t.prepare(ctx, args)
	if refusal != nil {
		return refusal.Result(), nil
	}
	return t.InvokeWithPreparedGeneralAgent(ctx, instruction, write, remove, moves, dirs, sel)
}

func (t *Tool) PrepareGeneralAgent(ctx context.Context, args map[string]any) (string, map[string]bool, map[string]bool, map[permissions.MovePair]bool, map[string]bool, *model.Selection, []string, error) {
	instruction, write, remove, moves, dirs, sel, refusal := t.prepare(ctx, args)
	if refusal != nil {
		return "", nil, nil, nil, nil, nil, nil, refusal
	}
	return instruction, write, remove, moves, dirs, sel, schedulerTargets(write, remove, moves, dirs), nil
}

// schedulerTargets names every path this child may mutate. An authorized create or mkdir also makes
// each missing directory between its declared leaf and the deepest existing ancestor, so leaf-disjoint
// declarations under a shared missing parent still collide. Those parents are ordering data only —
// the declared leaves alone stay the child's ceiling.
func schedulerTargets(write, remove map[string]bool, moves map[permissions.MovePair]bool, dirs map[string]bool) []string {
	targets := make(map[string]bool, len(write)+len(remove)+2*len(moves)+len(dirs))
	for leaf := range remove {
		targets[leaf] = true
	}
	for pair := range moves {
		targets[pair.Source], targets[pair.Destination] = true, true
	}
	for _, created := range []map[string]bool{write, dirs} {
		for leaf := range created {
			targets[leaf] = true
			for dir := filepath.Dir(leaf); ; {
				// A directory that cannot be stated at all is treated as one the child may create.
				if _, err := os.Lstat(dir); err == nil {
					break
				}
				targets[dir] = true
				parent := filepath.Dir(dir)
				if parent == dir {
					break
				}
				dir = parent
			}
		}
	}
	return sortedPaths(targets)
}

func (t *Tool) prepare(ctx context.Context, args map[string]any) (string, map[string]bool, map[string]bool, map[permissions.MovePair]bool, map[string]bool, *model.Selection, *PreparationError) {
	instruction, write, remove, moves, dirs, sel, err := t.validate(ctx, args)
	if err != nil {
		return "", nil, nil, nil, nil, nil, &PreparationError{Reason: err.Error()}
	}
	return instruction, write, remove, moves, dirs, sel, nil
}

var flushChildStore = (*sessions.Store).Flush

func (t *Tool) InvokeWithPreparedGeneralAgent(ctx context.Context, instruction string, write, remove map[string]bool, moves map[permissions.MovePair]bool, dirs map[string]bool, sel *model.Selection) (tools.Result, error) {
	snap, ok := t.deps.Snapshot(ctx)
	if !ok {
		return failStart(ctx, events.ChildStartNoModel, "no model is resolvable, so no child agent can start"), nil
	}
	if sel != nil && *sel != snap.Model {
		return failStart(ctx, events.ChildStartModelUnusable, refuseModelChoice), nil
	}
	ctx = vcs.WithConfinementMode(ctx, snap.Mode)
	invocation := ids.NewV7()
	dispatcher := t.deps.NewDispatcher(permissions.ModeContext{
		Mode:              snap.Mode,
		ChildAgent:        true,
		ChildInvocationID: invocation,
		DeclaredWrite:     write,
		DeclaredDelete:    remove,
		DeclaredMoves:     moves,
		DeclaredDirs:      dirs,
	})
	if dispatcher == nil {
		return failStart(ctx, events.ChildStartDispatchUnavailable, "child agent dispatch is unavailable"), nil
	}

	// One store resolves both halves of the lifecycle pair: re-reading the accessor at the end
	// could hand back a different store or none at all, and a start that has already been
	// appended would then have nothing to close it.
	store, serr := t.store()
	if serr != nil {
		return failStart(ctx, events.ChildStartNotRecorded, "the child agent could not be recorded in the session, so no child agent started: "+serr.Error()), nil
	}

	child, cerr := sessions.NewChildAgentStore(store, invocation)
	if cerr != nil {
		return failStart(ctx, events.ChildStartSessionFileFailed, "the child agent's session file could not be created, so no child agent started: "+cerr.Error()), nil
	}
	defer child.Close()

	readOnly := len(write)+len(remove)+len(moves)+len(dirs) == 0
	roots := t.journalRoots(ctx, write, remove, moves, dirs)
	var journal *subagent.Journal
	if !readOnly {
		var jerr error
		journal, jerr = t.openJournal(ctx, write, remove, moves, dirs, roots)
		if jerr != nil {
			return failStart(ctx, events.ChildStartJournalFailed, "the child agent's changes could not be made undoable, so no child agent started: "+jerr.Error()), nil
		}
	}

	// A failed start record stops the child, so the journal opened above has to be resolved by
	// hand here: subagent.Run, which normally does it, is never reached.
	start := childStartPayload(invocation, instruction, write, remove, moves, dirs, snap, snap.Chosen)
	start.CallerInvocationID = vcs.ChildInvocationID(ctx)
	if err := events.EmitChildAgentStart(ctx, store, t.deps.ProjectRoot, start, roots...); err != nil {
		if journal != nil {
			journal.Finish(subagent.ReasonFailed)
			journal.Close()
		}
		return failStart(ctx, events.ChildStartNotRecorded, "the child agent could not be recorded in the session, so no child agent started: "+err.Error()), nil
	}
	if nested, ok := ctx.Value(nestedStartKey{}).(*nestedStart); ok {
		nested.committed = true
	}
	if t.deps.Activity != nil {
		t.deps.Activity.ChildAgentStarted(start)
	}

	permitted := childPermittedTools(snap.Registered, readOnly)
	started := time.Now()
	res, runErr := subagent.Run(ctx, subagent.Request{
		Instruction:     instruction,
		Model:           snap.Model,
		ModelSource:     snap.ModelSource,
		SupportedEffort: snap.SupportedEffort,
		SystemPrompt:    snap.SystemPrompt,
		Client:          snap.Client,
		Tools:           childTools(snap.Tools, permitted),
		Dispatcher: &confinedDispatcher{
			inner:     dispatcher,
			permitted: permitted,
			nested:    t.nestedGeneralAgent(snap.Mode, write, remove, moves, dirs, invocation, store),
			refused: func(call turn.AssembledToolCall, reason string) {
				_ = events.EmitChildToolRefused(store, events.ChildToolRefused{InvocationID: invocation, ToolCallID: call.ID, ToolName: call.Name, Reason: reason})
			},
		},
		StepCap:      subagent.DefaultStepCap,
		Store:        child,
		Journal:      journal,
		InvocationID: invocation,
		Activity:     t.deps.Activity,
		Notice:       t.deps.Notice,
	})
	_, _, flushErr := flushChildStore(child, context.WithoutCancel(ctx))
	end := childEndPayload(invocation, res, time.Since(started))
	end.FillTotals(child.Records())
	endErr := events.EmitChildAgentEnd(context.WithoutCancel(ctx), store, t.deps.ProjectRoot, end, roots...)
	// The block closes from the in-process outcome even when the record could not be
	// appended, so a session that lost its end record does not leave a child shown as running.
	if t.deps.Activity != nil {
		t.deps.Activity.ChildAgentEnded(end)
	}
	out := render(res)
	if runErr != nil {
		// The rendered outcome still has to reach the parent: a loop failure is exactly the case where
		// the child's declared writes were rolled back, and reporting only the error would hide that.
		out.ExitCode = 1
		out.Stderr = []byte(ToolName + ": the child agent failed: " + runErr.Error() + "\n")
	}
	if flushErr != nil {
		out.ExitCode = 1
		out.Stderr = append(out.Stderr, []byte(ToolName+": the child agent's session file could not be completed: "+flushErr.Error()+"\n")...)
	}
	if endErr != nil {
		out.ExitCode = 1
		out.Stderr = append(out.Stderr, []byte(ToolName+": the child agent's outcome could not be recorded in the session: "+endErr.Error()+"\n")...)
	}
	return out, nil
}

func childStartPayload(invocation, instruction string, write, remove map[string]bool, moves map[permissions.MovePair]bool, dirs map[string]bool, snap Snapshot, chosen bool) events.ChildAgentStart {
	start := events.ChildAgentStart{
		InvocationID:      invocation,
		ProviderID:        snap.Model.Provider,
		ModelID:           snap.Model.ID,
		Effort:            snap.Model.Effort,
		ModelChosen:       chosen,
		DeclaredPaths:     sortedPaths(write),
		StepCap:           subagent.DefaultStepCap,
		InstructionBytes:  int64(len(instruction)),
		InstructionDigest: events.ChildInstructionDigest(instruction),
	}
	if len(remove) > 0 {
		start.DeclaredDeletePaths = sortedPaths(remove)
	}
	if len(moves) > 0 {
		start.DeclaredMovePairs = recordedMovePairs(moves)
	}
	if len(dirs) > 0 {
		start.DeclaredDirs = sortedPaths(dirs)
	}
	return start
}

func childEndPayload(invocation string, res subagent.Result, elapsed time.Duration) events.ChildAgentEnd {
	end := events.ChildAgentEnd{
		InvocationID:    invocation,
		Reason:          string(res.Reason),
		Steps:           int64(res.ProviderRequests),
		WrittenPaths:    firstOccurrences(res.WriteTargets),
		RollbackOutcome: rollbackOutcome(res),
		DurationMs:      elapsed.Milliseconds(),
		ReplyTruncated:  res.ReplyTruncated,
	}
	if len(res.DeleteTargets) > 0 {
		end.DeletedPaths = firstOccurrences(res.DeleteTargets)
	}
	if len(res.MoveTargets) > 0 {
		end.MovedPairs = movedPairs(res.MoveTargets)
	}
	return end
}

func recordedMovePairs(declared map[permissions.MovePair]bool) []events.ChildMovePair {
	pairs := make([]events.ChildMovePair, 0, len(declared))
	for pair := range declared {
		pairs = append(pairs, events.ChildMovePair{Source: pair.Source, Destination: pair.Destination})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].Source != pairs[j].Source {
			return pairs[i].Source < pairs[j].Source
		}
		return pairs[i].Destination < pairs[j].Destination
	})
	return pairs
}

func movedPairs(targets []turn.MoveTarget) []events.ChildMovePair {
	seen := make(map[turn.MoveTarget]bool, len(targets))
	out := make([]events.ChildMovePair, 0, len(targets))
	for _, target := range targets {
		if seen[target] {
			continue
		}
		seen[target] = true
		out = append(out, events.ChildMovePair{Source: target.Source, Destination: target.Destination})
	}
	return out
}

func (t *Tool) store() (*sessions.Store, error) {
	if t.deps.Store == nil {
		return nil, fmt.Errorf("no session store is wired for child agent records")
	}
	store := t.deps.Store()
	if store == nil {
		return nil, fmt.Errorf("no active session store for child agent records")
	}
	return store, nil
}

// The journal's report outranks the terminal reason, so a restore that left the child's writes
// in place is never recorded as a clean undo.
func rollbackOutcome(res subagent.Result) string {
	switch {
	case len(res.Unrecovered) > 0 || res.RetainedJournal != "":
		return events.ChildRollbackUnrecovered
	case res.Reason == subagent.ReasonCompleted:
		return events.ChildRollbackNotNeeded
	default:
		return events.ChildRollbackRolledBack
	}
}

// Keeping each path once bounds the recorded list by the declared scope however many times the
// child rewrote or re-deleted a path.
func firstOccurrences(targets []string) []string {
	seen := make(map[string]bool, len(targets))
	out := make([]string, 0, len(targets))
	for _, target := range targets {
		if seen[target] {
			continue
		}
		seen[target] = true
		out = append(out, target)
	}
	return out
}

func sortedPaths(declared map[string]bool) []string {
	paths := make([]string, 0, len(declared))
	for target := range declared {
		paths = append(paths, target)
	}
	sort.Strings(paths)
	return paths
}

// openJournal snapshots the declared scope before the child is dispatched, linking a nested general_agent call's
// journal to the one bound to ctx so the parent can absorb it deepest-first.
func (t *Tool) openJournal(ctx context.Context, write, remove map[string]bool, moves map[permissions.MovePair]bool, dirs map[string]bool, roots []string) (*subagent.Journal, error) {
	parent, _ := filetools.WriteJournalFromContext(ctx).(*subagent.Journal)
	return subagent.OpenJournal(subagent.JournalConfig{
		Home:           t.deps.Home,
		ProjectRoot:    t.deps.ProjectRoot,
		Invocation:     ids.NewV7(),
		Declared:       sortedPaths(write),
		DeclaredDelete: sortedPaths(remove),
		DeclaredMoves:  sortedPairs(moves),
		DeclaredDirs:   sortedPaths(dirs),
		WritableRoots:  roots,
		Parent:         parent,
	})
}

// The journal refuses to keep its record inside any folder it is given, so it gets only the folders
// this declaration needs: a writable folder holding the codemeld home must not stop a project-only child.
func (t *Tool) journalRoots(ctx context.Context, write, remove map[string]bool, moves map[permissions.MovePair]bool, dirs map[string]bool) []string {
	declared := slices.Concat(sortedPaths(write), sortedPaths(remove), sortedPaths(dirs))
	for pair := range moves {
		declared = append(declared, pair.Source, pair.Destination)
	}
	var used []string
	for _, root := range t.writableRoots(ctx) {
		if slices.ContainsFunc(declared, func(path string) bool {
			return !strictlyInside(path, t.deps.ProjectRoot) && strictlyInside(path, root)
		}) {
			used = append(used, root)
		}
	}
	return used
}

func strictlyInside(path, root string) bool {
	return filepath.Clean(path) != filepath.Clean(root) && permissions.IsDescendantOrEqual(path, root)
}

func sortedPairs(declared map[permissions.MovePair]bool) []permissions.MovePair {
	pairs := slices.Collect(maps.Keys(declared))
	slices.SortFunc(pairs, func(a, b permissions.MovePair) int {
		return cmp.Or(strings.Compare(a.Source, b.Source), strings.Compare(a.Destination, b.Destination))
	})
	return pairs
}

func (t *Tool) validate(ctx context.Context, args map[string]any) (string, map[string]bool, map[string]bool, map[permissions.MovePair]bool, map[string]bool, *model.Selection, error) {
	if err := rejectUnknownArgs(args); err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	instruction, err := requireString(args, instructionsArg)
	if err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	if strings.TrimSpace(instruction) == "" {
		return "", nil, nil, nil, nil, nil, fmt.Errorf("argument %q must not be empty", instructionsArg)
	}
	sel, err := optionalSelection(args)
	if err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	files, filesGiven, err := optionalStringSlice(args, filesArg)
	if err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	deletes, deletesGiven, err := optionalStringSlice(args, filesDeleteArg)
	if err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	pairs, pairsGiven, err := optionalMovePairs(args)
	if err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	mkdirs, mkdirsGiven, err := optionalStringSlice(args, filesMkdirArg)
	if err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	for i, raw := range files {
		switch {
		case strings.TrimSpace(raw) == "":
			return "", nil, nil, nil, nil, nil, fmt.Errorf("argument %q[%d] must not be empty", filesArg, i)
		case strings.HasPrefix(raw, "~"):
			return "", nil, nil, nil, nil, nil, fmt.Errorf("argument %q[%d] %q must not be home-relative", filesArg, i, raw)
		}
	}
	for i, raw := range deletes {
		switch {
		case strings.TrimSpace(raw) == "":
			return "", nil, nil, nil, nil, nil, fmt.Errorf("argument %q[%d] must not be empty", filesDeleteArg, i)
		case strings.HasPrefix(raw, "~") && raw != "~" && !strings.HasPrefix(raw, "~/"):
			return "", nil, nil, nil, nil, nil, fmt.Errorf("argument %q[%d] %q uses the unsupported ~user form; only ~ and ~/<subpath> are supported", filesDeleteArg, i, raw)
		}
	}
	for i, raw := range mkdirs {
		if strings.TrimSpace(raw) == "" {
			return "", nil, nil, nil, nil, nil, fmt.Errorf("argument %q[%d] must not be empty", filesMkdirArg, i)
		}
	}
	roots := t.writableRoots(ctx)
	write, err := t.resolveFiles(files, roots)
	if err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	_, remove, err := filetools.ResolveDeclaredScopes(t.deps.Home, t.deps.LaunchDir, nil, deletes)
	if err != nil {
		return "", nil, nil, nil, nil, nil, fmt.Errorf("arguments %q and %q: %w", filesArg, filesDeleteArg, err)
	}
	if err := t.confine(filesDeleteArg, remove); err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	moves, err := t.resolveMoves(pairs, pairsGiven, roots)
	if err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	dirs, err := t.resolveDirs(mkdirs, mkdirsGiven, roots)
	if err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	return instruction, suppliedSet(write, filesGiven), suppliedSet(remove, deletesGiven), moves, dirs, sel, nil
}

const refuseModelChoice = "a child agent runs on the main agent's model and effort; leave out model and effort"

func optionalSelection(args map[string]any) (*model.Selection, error) {
	name, nameOK := selectionString(args, modelArg)
	effort, effortOK := selectionString(args, effortArg)
	if !nameOK || !effortOK {
		return nil, errors.New(refuseModelChoice)
	}
	if name == "" && effort == "" {
		return nil, nil
	}
	providerID, id, ok := strings.Cut(name, "/")
	if effort == "" || !ok || providerID == "" || id == "" {
		return nil, errors.New(refuseModelChoice)
	}
	return &model.Selection{Provider: providerID, ID: id, Effort: effort}, nil
}

func selectionString(args map[string]any, key string) (string, bool) {
	raw, given := args[key]
	s, ok := raw.(string)
	return s, ok || !given
}

const writableFolderNote = "; in Auto edits a path may also be inside a declared writable folder"

func (t *Tool) writableRoots(ctx context.Context) []string {
	if t.deps.WritableFolders == nil {
		return nil
	}
	return t.deps.WritableFolders(ctx)
}

func (t *Tool) confine(arg string, declared map[string]bool) error {
	for target := range declared {
		if !permissions.IsDescendantOrEqual(target, t.deps.ProjectRoot) {
			return fmt.Errorf("argument %q resolves %q outside the project", arg, target)
		}
	}
	return nil
}

func (t *Tool) resolveFiles(files, roots []string) (map[string]bool, error) {
	var write map[string]bool
	for i, raw := range files {
		resolved, _, err := filetools.ResolveDeclaredScopes(t.deps.Home, t.deps.LaunchDir, []string{raw}, nil)
		if err != nil {
			return nil, fmt.Errorf("argument %q: %w", filesArg, err)
		}
		for target := range resolved {
			label := fmt.Sprintf("%q[%d]", filesArg, i)
			if !t.allowed(target, roots) {
				return nil, fmt.Errorf("argument %s resolves %q outside the project%s", label, target, writableFolderNote)
			}
			if err := t.refuseCrossing(label, raw, target, roots); err != nil {
				return nil, err
			}
			if write == nil {
				write = make(map[string]bool, len(files))
			}
			write[target] = true
		}
	}
	return write, nil
}

func (t *Tool) allowed(target string, roots []string) bool {
	if slices.ContainsFunc(roots, func(root string) bool { return target == filepath.Clean(root) }) {
		return false
	}
	return permissions.IsDescendantOrEqual(target, t.deps.ProjectRoot) ||
		slices.ContainsFunc(roots, func(root string) bool { return permissions.IsDescendantOrEqual(target, root) })
}

// A symlink must not carry a declaration from one allowed folder into another.
func (t *Tool) refuseCrossing(label, raw, target string, roots []string) error {
	spelled, err := paths.Expand(t.deps.Home, raw)
	if err != nil {
		return nil
	}
	if !filepath.IsAbs(spelled) {
		spelled = filepath.Join(t.deps.LaunchDir, spelled)
	}
	for _, alias := range []string{t.deps.ProjectRoot, t.deps.LaunchDir, normalizeRoot(t.deps.LaunchDir)} {
		if permissions.IsDescendantOrEqual(spelled, alias) && !permissions.IsDescendantOrEqual(target, t.deps.ProjectRoot) {
			return fmt.Errorf("argument %s %q is spelled inside the project but resolves through a symlink to %q", label, raw, target)
		}
	}
	for _, root := range roots {
		if permissions.IsDescendantOrEqual(spelled, root) && !permissions.IsDescendantOrEqual(target, root) {
			return fmt.Errorf("argument %s %q is spelled inside the writable folder %q but resolves through a symlink to %q", label, raw, root, target)
		}
	}
	return nil
}

func (t *Tool) resolveMoves(pairs []permissions.MovePair, given bool, roots []string) (map[permissions.MovePair]bool, error) {
	if !given {
		return nil, nil
	}
	mover := filetools.NewMoveTool(t.deps.Home, t.deps.LaunchDir, t.deps.ProjectRoot)
	moves := make(map[permissions.MovePair]bool, len(pairs))
	for i, raw := range pairs {
		resolved, err := mover.ResolveEndpoints(map[string]any{sourceKey: raw.Source, destinationKey: raw.Destination})
		if err != nil {
			return nil, fmt.Errorf("argument %q[%d]: %w", filesMoveArg, i, err)
		}
		label := fmt.Sprintf("%q[%d]", filesMoveArg, i)
		for _, endpoint := range [][2]string{{raw.Source, resolved.Source}, {raw.Destination, resolved.Destination}} {
			if !t.allowed(endpoint[1], roots) {
				return nil, fmt.Errorf("argument %s resolves %q outside the project%s", label, endpoint[1], writableFolderNote)
			}
			if err := t.refuseCrossing(label, endpoint[0], endpoint[1], roots); err != nil {
				return nil, err
			}
		}
		moves[permissions.MovePair{Source: resolved.Source, Destination: resolved.Destination}] = true
	}
	return moves, nil
}

func (t *Tool) resolveDirs(raw []string, given bool, roots []string) (map[string]bool, error) {
	if !given {
		return nil, nil
	}
	mkdir := filetools.NewMkdirTool(t.deps.Home, t.deps.LaunchDir, t.deps.ProjectRoot)
	dirs := make(map[string]bool, len(raw))
	for i, path := range raw {
		target, _, err := mkdir.ResolveTarget(map[string]any{"path": path})
		if err != nil {
			return nil, fmt.Errorf("argument %q[%d]: %w", filesMkdirArg, i, err)
		}
		label := fmt.Sprintf("%q[%d]", filesMkdirArg, i)
		if target == t.deps.ProjectRoot || !t.allowed(target, roots) {
			return nil, fmt.Errorf("argument %s resolves %q, which is not inside the project below its root%s", label, target, writableFolderNote)
		}
		if err := t.refuseCrossing(label, path, target, roots); err != nil {
			return nil, err
		}
		dirs[target] = true
	}
	return dirs, nil
}

// A supplied list stays a non-nil set even when it names nothing, which is how authorization tells a
// supplied empty declaration from an omitted one.
func suppliedSet(declared map[string]bool, supplied bool) map[string]bool {
	if supplied && declared == nil {
		return map[string]bool{}
	}
	return declared
}

// A child that declared any path keeps delete, mkdir and move so each reaches authorization and is
// refused there for the declaration form it lacks.
var childToolNames = map[string]bool{
	filetools.ReadToolName:      true,
	filetools.ReadImageToolName: true,
	filetools.GlobToolName:      true,
	filetools.GrepToolName:      true,
	filetools.ListToolName:      true,
	filetools.TreeToolName:      true,
	filetools.FileCountToolName: true,
	filetools.EditToolName:      true,
	filetools.CreateToolName:    true,
	filetools.DeleteToolName:    true,
	filetools.MkdirToolName:     true,
	filetools.MoveToolName:      true,
	skilltool.ToolName:          true,
	ToolName:                    true,
}

var childWriteToolNames = map[string]bool{
	filetools.EditToolName:   true,
	filetools.CreateToolName: true,
	filetools.DeleteToolName: true,
	filetools.MkdirToolName:  true,
	filetools.MoveToolName:   true,
}

const vcsToolNamePrefix = "vcs_"

// A vcs_<action> tool joins the set on what its registered instance advertises, never on its
// name or the source of the template that defined it — only the VCS layer classifies which argv
// an action runs. That classification covers the argv alone: hooks, extensions and repository
// configuration reached through it stay unsandboxed.
func childPermittedTools(registered []tools.Tool, readOnly bool) map[string]bool {
	permitted := make(map[string]bool, len(childToolNames)+len(registered))
	for name := range childToolNames {
		if readOnly && childWriteToolNames[name] {
			continue
		}
		permitted[name] = true
	}
	for _, tool := range registered {
		name := tool.Name()
		if !strings.HasPrefix(name, vcsToolNamePrefix) {
			continue
		}
		if meta := tool.Advertise(); meta.ReadOnly && meta.Noncredential {
			permitted[name] = true
		}
	}
	return permitted
}

func childTools(parent []provider.ToolDefinition, permitted map[string]bool) []provider.ToolDefinition {
	out := make([]provider.ToolDefinition, 0, len(permitted))
	for _, def := range parent {
		if permitted[def.Name] {
			out = append(out, def)
		}
	}
	return out
}

// confinedDispatcher holds the child to the pinned set at execution time. childTools narrows
// only what is *advertised*, and an advertised set is a suggestion the model can ignore: the
// child runs on the parent's own production dispatcher, so an unadvertised bash, VCS or web
// call would otherwise reach ordinary authorization and be judged on the parent's permissions
// alone. Provider output is not an enforcement layer. Both halves read the one permitted set,
// so what is offered and what is honored cannot drift apart.
type confinedDispatcher struct {
	inner     turn.ToolDispatcher
	permitted map[string]bool
	// nested handles a general_agent call the child itself makes. That one call is withheld from the
	// inner dispatcher so no grant, turn-cache entry, mode auto-allow, or prompt reachable there
	// can authorize it; the child's own declaration is the only route.
	nested  func(context.Context, turn.AssembledToolCall) (turn.ToolResult, error)
	refused func(call turn.AssembledToolCall, reason string)
}

var _ turn.ToolDispatcher = (*confinedDispatcher)(nil)

// Plan is where the confinement has to bite: turn's loop calls Plan once and then runs the
// units it returns, reaching Dispatch only through their Run closures, so a check in Dispatch
// alone would never see a call. A call this dispatcher answers itself — a refusal, or a nested
// general_agent call — is withheld from the inner Plan entirely rather than filtered afterward: the
// production planner prepares structured reads and assembles authorization groups there, and a
// confined-away call must take part in neither. Forwarded calls
// keep their relative order and the planner's own unit metadata, and a child loop runs at
// concurrency 1, so model-call order survives. What the removal does change is barriers: two
// runs of eligible reads that a withheld call separated are planned as one, so a read whose
// internal error the ContinueOnError path has not yet reported no longer blocks the reads that
// followed the withheld call. Nothing is authorized or executed that would not have been, and a
// refused call itself never runs. Units stay index-aligned with calls, which turn validates.
func (d *confinedDispatcher) Plan(calls []turn.AssembledToolCall, maxConcurrency int) turn.ToolPlan {
	forwarded := make([]turn.AssembledToolCall, 0, len(calls))
	for _, call := range calls {
		if d.forwards(call.Name) {
			forwarded = append(forwarded, call)
		}
	}
	if len(forwarded) == len(calls) {
		return d.inner.Plan(calls, maxConcurrency)
	}
	inner := d.inner.Plan(forwarded, maxConcurrency)
	if len(inner.Units) != len(forwarded) {
		// A malformed inner plan cannot be re-expanded onto the original calls; hand it back
		// untouched so turn's own plan validation rejects it, rather than inventing units here.
		return inner
	}
	plan := turn.ToolPlan{Units: make([]turn.PlannedToolCall, len(calls))}
	next := 0
	for i, call := range calls {
		if !d.forwards(call.Name) {
			plan.Units[i] = turn.PlannedToolCall{
				Call: call,
				Run:  func(ctx context.Context) (turn.ToolResult, error) { return d.answer(ctx, call) },
			}
			continue
		}
		plan.Units[i] = inner.Units[next]
		next++
	}
	return plan
}

func (d *confinedDispatcher) forwards(name string) bool {
	return d.permitted[name] && !d.handlesNested(name)
}

func (d *confinedDispatcher) handlesNested(name string) bool {
	return name == ToolName && d.nested != nil
}

func (d *confinedDispatcher) answer(ctx context.Context, call turn.AssembledToolCall) (turn.ToolResult, error) {
	if d.handlesNested(call.Name) {
		return d.nested(ctx, call)
	}
	reason := events.ChildToolNotAvailable
	if childWriteToolNames[call.Name] {
		reason = events.ChildToolReadOnlyChild
	}
	d.refused(call, reason)
	return refuseChildTool(call.Name, reason), nil
}

func (d *confinedDispatcher) Dispatch(ctx context.Context, call turn.AssembledToolCall) (turn.ToolResult, error) {
	if !d.forwards(call.Name) {
		return d.answer(ctx, call)
	}
	return d.inner.Dispatch(ctx, call)
}

type nestedStartKey struct{}

type nestedStart struct {
	committed bool
	reason    string
}

func failStart(ctx context.Context, reason, msg string) tools.Result {
	if nested, ok := ctx.Value(nestedStartKey{}).(*nestedStart); ok {
		nested.reason = reason
	}
	return failResult(msg)
}

func failedStartReason(res turn.ToolResult, err error) string {
	switch {
	case res.Denied:
		return events.ChildStartDenied
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return events.ChildStartCancelled
	case err != nil:
		return events.ChildStartDispatchError
	default:
		return events.ChildStartInvalidArguments
	}
}

func (t *Tool) nestedGeneralAgent(mode string, write, remove map[string]bool, moves map[permissions.MovePair]bool, dirs map[string]bool, invocation string, store *sessions.Store) func(context.Context, turn.AssembledToolCall) (turn.ToolResult, error) {
	startFailed := func(call turn.AssembledToolCall, reason string) {
		_ = events.EmitChildAgentStartFailed(store, events.ChildAgentStartFailed{CallerInvocationID: invocation, ToolCallID: call.ID, Reason: reason})
	}
	return func(ctx context.Context, call turn.AssembledToolCall) (turn.ToolResult, error) {
		nestedWrite, nestedDelete, nestedMoves, nestedDirs, resolved := t.nestedDeclaration(ctx, call.Arguments)
		dispatcher := t.deps.NewDispatcher(permissions.ModeContext{
			Mode:                 mode,
			ChildAgent:           true,
			ChildInvocationID:    invocation,
			DeclaredWrite:        write,
			DeclaredDelete:       remove,
			DeclaredMoves:        moves,
			DeclaredDirs:         dirs,
			GeneralAgentWrite:    nestedWrite,
			GeneralAgentDelete:   nestedDelete,
			GeneralAgentMoves:    nestedMoves,
			GeneralAgentDirs:     nestedDirs,
			GeneralAgentResolved: resolved,
		})
		if dispatcher == nil {
			startFailed(call, events.ChildStartDispatchUnavailable)
			return turn.ToolResult{Content: ToolName + ": child agent dispatch is unavailable"}, nil
		}
		var start nestedStart
		res, err := dispatcher.Dispatch(context.WithValue(ctx, nestedStartKey{}, &start), call)
		if !start.committed {
			startFailed(call, cmp.Or(start.reason, failedStartReason(res, err)))
		}
		return res, err
	}
}

func (t *Tool) nestedDeclaration(ctx context.Context, arguments string) (write, remove map[string]bool, moves map[permissions.MovePair]bool, dirs map[string]bool, resolved bool) {
	var args map[string]any
	if err := json.Unmarshal([]byte(arguments), &args); err != nil {
		return nil, nil, nil, nil, false
	}
	_, write, remove, moves, dirs, _, err := t.validate(ctx, args)
	if err != nil {
		return nil, nil, nil, nil, false
	}
	return write, remove, moves, dirs, true
}

// A refusal is an in-band tool error, not a deny envelope: the call was never a permission
// question — the tool does not exist for a child at all — so the child should read the
// refusal and pick a permitted alternative rather than have the turn halt on it. Minting a
// deny envelope is the authorizer's business, not this package's.
func refuseChildTool(name, reason string) turn.ToolResult {
	if reason == events.ChildToolReadOnlyChild {
		return turn.ToolResult{
			Content: fmt.Sprintf("tool %q is not available to a read-only child agent: its general_agent call declared no path in files, files_delete, files_move or files_mkdir", name),
			Refused: "not available to a read-only child agent",
		}
	}
	return turn.ToolResult{Content: fmt.Sprintf("tool %q is not available to a child agent", name), Refused: "not available to a child agent"}
}

func render(res subagent.Result) tools.Result {
	var b strings.Builder
	fmt.Fprintf(&b, "child agent %s after %d provider request(s)\n", res.Reason, res.ProviderRequests)
	if res.ReplyTruncated {
		b.WriteString("the child's reply was truncated\n")
	}
	if reply := strings.TrimRight(res.Reply, "\n"); reply != "" {
		b.WriteString(reply + "\n")
	}
	if res.RefusalTotal > 0 {
		b.WriteString("refused operations: targets are shown as the child gave them, not as resolved paths; " +
			"a refusal grants nothing, so retry one only through ordinary authorization, and a guard refusal cannot be approved\n")
		for _, refusal := range res.Refusals {
			b.WriteString("  " + refusal.Line() + "\n")
		}
		if more := res.RefusalTotal - len(res.Refusals); more > 0 {
			fmt.Fprintf(&b, "  and %d more\n", more)
		}
	}
	if res.Reason != subagent.ReasonCompleted && len(res.RestoredPaths) > 0 {
		b.WriteString("the child agent did not complete, so its changes were undone; restored:\n")
		for _, path := range res.RestoredPaths {
			b.WriteString("  " + path + "\n")
		}
	}
	if res.RetainedJournal != "" {
		b.WriteString("the child agent's changes could not be fully undone; its journal is retained at " + res.RetainedJournal + "\n")
		for _, note := range res.Unrecovered {
			b.WriteString("  " + note + "\n")
		}
	}
	out := tools.Result{Stdout: []byte(b.String())}
	if res.Reason != subagent.ReasonCompleted || res.RetainedJournal != "" {
		out.ExitCode = 1
	}
	return out
}

func failResult(msg string) tools.Result {
	return tools.Result{ExitCode: 1, Stderr: []byte(ToolName + ": " + msg + "\n")}
}

var allowedArgs = map[string]struct{}{instructionsArg: {}, filesArg: {}, filesDeleteArg: {}, filesMoveArg: {}, filesMkdirArg: {}, modelArg: {}, effortArg: {}}

func rejectUnknownArgs(args map[string]any) error {
	for key := range args {
		if _, ok := allowedArgs[key]; !ok {
			return fmt.Errorf("unexpected argument %q; only %s, %s, %s, %s, %s, %s and %s are accepted", key, instructionsArg, filesArg, filesDeleteArg, filesMoveArg, filesMkdirArg, modelArg, effortArg)
		}
	}
	return nil
}

func optionalMovePairs(args map[string]any) ([]permissions.MovePair, bool, error) {
	raw, ok := args[filesMoveArg]
	if !ok {
		return nil, false, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, true, fmt.Errorf("argument %q must be an array of objects with %q and %q", filesMoveArg, sourceKey, destinationKey)
	}
	out := make([]permissions.MovePair, 0, len(list))
	for i, item := range list {
		fields, isObject := item.(map[string]any)
		source, sourceOK := fields[sourceKey].(string)
		destination, destinationOK := fields[destinationKey].(string)
		if !isObject || len(fields) != 2 || !sourceOK || !destinationOK {
			return nil, true, fmt.Errorf("argument %q[%d] must be an object with exactly the string fields %q and %q", filesMoveArg, i, sourceKey, destinationKey)
		}
		out = append(out, permissions.MovePair{Source: source, Destination: destination})
	}
	return out, true, nil
}

func requireString(args map[string]any, key string) (string, error) {
	raw, ok := args[key]
	if !ok {
		return "", fmt.Errorf("missing required argument %q", key)
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("argument %q must be a string", key)
	}
	return s, nil
}

func optionalStringSlice(args map[string]any, key string) ([]string, bool, error) {
	raw, ok := args[key]
	if !ok {
		return nil, false, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, true, fmt.Errorf("argument %q must be an array of strings", key)
	}
	out := make([]string, 0, len(list))
	for i, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, true, fmt.Errorf("argument %q[%d] must be a string", key, i)
		}
		out = append(out, s)
	}
	return out, true, nil
}
