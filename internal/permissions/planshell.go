// Read-only raw-shell classification: the product-authored allowlist of
// side-effect-free executables and the per-invocation classifier that lets any active mode auto-allow
// a pure direct pipeline of allowlisted commands. Originally Plan-only, this classification now drives
// the read-only auto-allow in every mode; Plan additionally denies every other shape without
// prompting, while Build and Auto edits prompt for it.
package permissions

import (
	"runtime"
	"slices"
	"strings"
)

var shellPlatform = runtime.GOOS

// Short flags (`-c`, `-o`, `-R`) match the exact token and the glued-value form (`-oFILE`). The match
// is conservative — over-matching only forces a prompt, never an auto-allow — so a benign token
// sharing a short-flag prefix simply falls through to a prompt; the abbreviation match is likewise
// deliberately broader than hg's own uniqueness rule rather than replicating it.
func stageMatchesDenyFlag(token string, denyFlags []string, abbrevLong bool) bool {
	for _, f := range denyFlags {
		if strings.HasPrefix(f, "--") {
			name := token
			if i := strings.IndexByte(token, '='); i >= 0 { // `--flag=value` → `--flag`
				name = token[:i]
			}
			if name == f {
				return true
			}
			if abbrevLong && len(name) > 2 && strings.HasPrefix(f, name) {
				return true
			}
			continue
		}
		if strings.HasPrefix(token, f) { // short flag: exact or glued value
			return true
		}
	}
	return false
}

// clusterHidesDenyFlag reports whether a bundled short-flag cluster carries a denied short flag
// anywhere but its first position, which stageMatchesDenyFlag's prefix test cannot see (`rg -nz` is
// a working spelling of `rg -z`, while `rg -zn` already matches). Over-denial inside a cluster only
// costs a prompt; under-denial admits the flag the list exists to reject.
func clusterHidesDenyFlag(token string, denyFlags []string) bool {
	if len(token) < 3 || token[0] != '-' || token[1] == '-' {
		return false
	}
	for _, f := range denyFlags {
		if len(f) != 2 || f[0] != '-' {
			continue
		}
		if strings.IndexByte(token[1:], f[1]) >= 0 {
			return true
		}
	}
	return false
}

// Git resolves any unambiguous abbreviation of a subcommand long option, and which abbreviations are
// unambiguous changes with the flag set of the installed version, so a scoped long flag denies every
// prefix of itself rather than the spellings one binary happens to accept. The audited safe spellings
// are the only exemption; anything longer is an abbreviation of the denied flag.
func stageMatchesScopedDenyFlag(token string, denyFlags []scopedDenyFlag) bool {
	for _, f := range denyFlags {
		if !strings.HasPrefix(f.flag, "--") {
			if strings.HasPrefix(token, f.flag) { // short flag: exact or glued value
				return true
			}
			continue
		}
		name := token
		if i := strings.IndexByte(token, '='); i >= 0 {
			name = token[:i]
		}
		if name == f.flag {
			return true
		}
		if len(name) > 2 && strings.HasPrefix(f.flag, name) && !slices.Contains(f.safeSpellings, name) {
			return true
		}
	}
	return false
}

// The separate value of a globalValueFlags token is skipped so that a directory named like an
// admitted subcommand (`hg --cwd status commit`) cannot stand in for one.
func (p commandPolicy) stageSubcommand(tokens []string) (sub string, at int, ok bool) {
	for i := 1; i < len(tokens); i++ {
		tok := tokens[i]
		if !strings.HasPrefix(tok, "-") {
			return tok, i, true
		}
		name := tok
		joined := false
		if eq := strings.IndexByte(tok, '='); eq >= 0 {
			name, joined = tok[:eq], true
		}
		if _, ok := p.globalValueFlags[name]; !ok {
			return "", 0, false
		}
		if !joined {
			i++
		}
	}
	return "", 0, false
}

// hgIdentifyValueFlags are the identify flags whose value is a separate token, so that value is not
// read as a positional. Every other value-taking identify flag is already denied outright.
var hgIdentifyValueFlags = map[string]struct{}{"-r": {}, "--rev": {}, "--cwd": {}}

// hg resolves a positional SOURCE through the `[paths]` configuration, so `hg id default` reaches a
// remote with no URL text in the stage, over a transport program a clustered `-ne CMD` can still
// supply. Rejecting every positional is the control; the transport deny flags are defense in depth.
func hgIdentifyArgsReadOnly(tokens []string, start int) bool {
	for i := start; i < len(tokens); i++ {
		tok := tokens[i]
		if len(tok) < 2 || tok[0] != '-' {
			return false
		}
		if _, ok := hgIdentifyValueFlags[tok]; ok {
			i++
		}
	}
	return true
}

// Only the two exact list spellings read: `hg resolve --tool CMD` runs an arbitrary merge program,
// and `-m`/`-u`/`--all` rewrite merge state.
func hgResolveArgsReadOnly(tokens []string, start int) bool {
	return len(tokens) == start+1 && (tokens[start] == "-l" || tokens[start] == "--list")
}

// Only the bare and exact list spellings read: a positional NAME creates a bookmark, and
// `-d`/`-m`/`-r`/`-i`/`-f` delete, rename, or move one. `-T` is denied program-wide.
func hgBookmarksArgsReadOnly(tokens []string, start int) bool {
	switch len(tokens) - start {
	case 0:
		return true
	case 1:
		return tokens[start] == "-l" || tokens[start] == "--list"
	default:
		return false
	}
}

// Bare `hg branch` prints the working-directory branch; every argument it takes sets one, including
// the `-r`/`--rev` spelling that reads under phase.
func hgBranchArgsReadOnly(tokens []string, start int) bool {
	return len(tokens) == start
}

// `-p`/`-d`/`-s` move the phase boundary, which is not locally reversible once published, so only
// the repeatable `-r`/`--rev` selector is admitted; a value-less spelling of it fails closed.
func hgPhaseArgsReadOnly(tokens []string, start int) bool {
	for i := start; i < len(tokens); i++ {
		name, joined := tokens[i], false
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name, joined = name[:eq], true
		}
		if name != "-r" && name != "--rev" {
			return false
		}
		if !joined {
			if i+1 >= len(tokens) {
				return false
			}
			i++
		}
	}
	return true
}

var gitCheckIgnoreFlags = map[string]struct{}{
	"-q": {}, "--quiet": {}, "-v": {}, "--verbose": {}, "--stdin": {}, "-z": {}, "-n": {}, "--non-matching": {},
}

// Reading the index runs a repository-configured `core.fsmonitor` program, so only the exact
// `--no-index` spelling is admitted; git would also read `--index` or an abbreviation as turning it off.
func gitCheckIgnoreArgsReadOnly(tokens []string, start int) bool {
	noIndex := false
	for _, tok := range tokens[start:] {
		if tok == "--" {
			break
		}
		if !strings.HasPrefix(tok, "-") {
			continue
		}
		if tok == "--no-index" {
			noIndex = true
			continue
		}
		if _, ok := gitCheckIgnoreFlags[tok]; !ok {
			return false
		}
	}
	return noIndex
}

var gitExtDiffFlag = []scopedDenyFlag{{flag: "--ext-diff"}}

// The dispatcher disables a driver-enabling flag by appending `--no-ext-diff` after it, which it does
// only before the first `--`: after it the token is a filename unless `git diff --no-index` let an
// option consume the `--`, and only Git's option table could tell the two apart.
func gitDiffArgsReadOnly(tokens []string, start int) bool {
	dash := slices.Index(tokens[start:], "--")
	return dash < 0 || !slices.ContainsFunc(tokens[start+dash+1:], func(tok string) bool {
		return stageMatchesScopedDenyFlag(tok, gitExtDiffFlag)
	})
}

func (p commandPolicy) stageReadOnly(tokens []string) bool {
	if !p.appliesToPlatform() {
		return false
	}
	if p.validator != nil {
		return p.validator(tokens)
	}
	var subDenyFlags []scopedDenyFlag
	if p.readOnlySubcommands != nil {
		sub, at, ok := p.stageSubcommand(tokens)
		if !ok {
			return false
		}
		if _, ok := p.readOnlySubcommands[sub]; !ok {
			return false
		}
		if check, ok := p.subcommandArgs[sub]; ok && !check(tokens, at+1) {
			return false
		}
		subDenyFlags = p.subcommandDenyFlags[sub]
	}
	for _, tok := range tokens {
		if stageMatchesDenyFlag(tok, p.denyFlags, p.abbrevLong) {
			return false
		}
		if p.clusterShortFlags && clusterHidesDenyFlag(tok, p.denyFlags) {
			return false
		}
		if stageMatchesScopedDenyFlag(tok, subDenyFlags) {
			return false
		}
	}
	return true
}

func (p commandPolicy) appliesToPlatform() bool {
	if len(p.platforms) == 0 {
		return true
	}
	_, ok := p.platforms[shellPlatform]
	return ok
}

// noExecShellTokens accepts the closed set of Bash/POSIX-shell syntax checks that parse a script
// without running any of it: `bash -n`, `bash -o noexec`, `bash -O extglob -n` in either option
// order, and `sh -n`, each followed only by plain script operands. Anything else fails closed —
// `bash --noexec` is not a Bash option at all, and one unrecognized option could restore execution.
// A plus-leading token is an invocation option, not an operand: `+n`, `+o noexec`, and grouped forms
// such as `+xn` all cancel no-exec mode, so `bash -n +n f.sh` would parse and then run f.sh.
func noExecShellTokens(tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	args := tokens[1:]
	switch tokens[0] {
	case "sh":
		if len(args) == 0 || args[0] != "-n" {
			return false
		}
		args = args[1:]
	case "bash":
		n := bashNoExecOptions(args)
		if n == 0 {
			return false
		}
		args = args[n:]
	default:
		return false
	}
	for _, operand := range args {
		if operand == "" || strings.HasPrefix(operand, "-") || strings.HasPrefix(operand, "+") {
			return false
		}
	}
	return true
}

// bashNoExecOptions returns how many leading tokens form an accepted bash no-exec option sequence, or
// 0 when args does not begin with one. `-O extglob` — needed to parse extended glob patterns — is
// admitted only next to `-n`, so enabling a parser setting is never the whole option list.
func bashNoExecOptions(args []string) int {
	switch {
	case len(args) >= 3 && args[0] == "-O" && args[1] == "extglob" && args[2] == "-n":
		return 3
	case len(args) >= 3 && args[0] == "-n" && args[1] == "-O" && args[2] == "extglob":
		return 3
	case len(args) >= 1 && args[0] == "-n":
		return 1
	case len(args) >= 2 && args[0] == "-o" && args[1] == "noexec":
		return 2
	}
	return 0
}

// commandLookupTokens accepts the one `command` grammar that classifies read-only: `command -v`,
// an optional `--`, then exactly one operand spelled as a plain program name. `command -V`, a bare
// or multi-operand `-v`, any other option, and `command <program> …` all fail closed, so no
// `command` form outside the lookup can borrow the wrapper's route out of literal matching.
func commandLookupTokens(tokens []string) bool {
	if len(tokens) < 3 || tokens[0] != "command" || tokens[1] != "-v" {
		return false
	}
	names := tokens[2:]
	if names[0] == "--" {
		names = names[1:]
	}
	return len(names) == 1 && plainProgramName(names[0])
}

func bareEnvTokens(tokens []string) bool {
	return len(tokens) == 1 && tokens[0] == "env"
}

func typeLookupTokens(tokens []string) bool {
	return len(tokens) == 2 && tokens[0] == "type" && plainProgramName(tokens[1])
}

// plainProgramName reports whether name is a bare program name safe to hand to exec.LookPath: a
// non-empty run of letters, digits, `_`, `-`, `.`, and `+` that does not start with `-`. The closed
// byte set rejects a path (`/`), an assignment (`=`), whitespace, and every shell metacharacter,
// leaving nothing whose meaning depends on a shell the lookup never runs.
func plainProgramName(name string) bool {
	if name == "" || name[0] == '-' {
		return false
	}
	for i := range len(name) {
		switch c := name[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '_', c == '-', c == '.', c == '+':
		default:
			return false
		}
	}
	return true
}

// stageIsShellProgram reports whether a stage's canonical program is a wrapper. The no-exec and
// `command -v` exceptions hold only on the direct and staged routes, which perform the exact
// validated invocation; the literal route hands its text back to `sh -c`, so a wrapper stage there
// stays mutating. Bare `env` runs no other program, so it is not a wrapper on any route.
func stageIsShellProgram(tokens []string) bool {
	return len(tokens) > 0 && wrapperPrograms[tokens[0]] && !bareEnvTokens(tokens)
}

// stageNeedsOwnedArgv reports whether a stage may auto-allow only where dispatch can rewrite its
// argv. jj's and git's isolation lives in command-line flags, because no environment variable
// disables jj's repository configuration or git's external diff and textconv drivers; the literal
// route re-runs its text through `sh -c` and cannot carry those flags, so such a literal stays mutating.
func stageNeedsOwnedArgv(tokens []string) bool {
	return len(tokens) > 0 && (tokens[0] == "jj" || tokens[0] == "git")
}

var probeFlagPrograms = map[string]struct{}{
	"go": {}, "hg": {}, "git": {}, "python3": {}, "node": {}, "mise": {}, "rg": {}, "jq": {}, "awk": {}, "sed": {}, "find": {},
	"systemctl": {}, "codemeld": {},
}

// python3 and node read a bare `version` or `help` word as a script file to run, so they are absent.
var probeSubcommandPrograms = map[string]struct{}{
	"go": {}, "hg": {}, "git": {}, "mise": {},
}

func ProbeStageReadOnly(tokens []string) bool {
	if len(tokens) != 2 {
		return false
	}
	if _, ok := probeFlagPrograms[tokens[0]]; ok {
		switch tokens[1] {
		case "--version", "-V", "--help", "-h":
			return true
		}
	}
	if _, ok := probeSubcommandPrograms[tokens[0]]; ok {
		return tokens[1] == "version" || tokens[1] == "help"
	}
	return false
}

func stageTokensReadOnly(tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	if policy, ok := commandPolicies[tokens[0]]; ok && policy.stageReadOnly(tokens) {
		return true
	}
	policy, ok := freebsdCommandPolicies[tokens[0]]
	return ok && policy.stageReadOnly(tokens)
}

func classifyReadOnlyShell(req MatchRequest, mc ModeContext) OperationClass {
	if mc.LiteralRoute {
		// The literal/wrapper/redirection route is mutating by default, but a bare simple compound whose
		// every stage is read-only is safe to auto-allow. Only a literal-subject
		// request carries the canonical compound text RecognizeSimpleCompound needs to decompose.
		if req.Kind == subjectKindLiteral {
			if mc.Mode == modeBuild && mc.ExecutionConstrained && len(mc.Stages) > 0 &&
				classifyShellRoutedLine(req.Subject, mc.Stages, req.PathScope) == ClassReadOnly {
				return ClassReadOnly
			}
			return classifyLiteralCompound(req.Subject)
		}
		return ClassMutating
	}
	if len(mc.Stages) == 0 {
		return ClassMutating
	}
	for _, stage := range mc.Stages {
		if stage.Route != RouteDirect || len(stage.Assignments) > 0 || stage.ClearEnvironment {
			return ClassMutating
		}
		if !ProbeStageReadOnly(stage.Tokens) && !stageTokensReadOnly(stage.Tokens) {
			return ClassMutating
		}
	}
	return ClassReadOnly
}

func stageArgSensitive(tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	if policy, ok := commandPolicies[tokens[0]]; ok && policy.appliesToPlatform() {
		return policy.argSensitive
	}
	policy, ok := freebsdCommandPolicies[tokens[0]]
	return ok && policy.argSensitive && policy.appliesToPlatform()
}

// argDependent reports whether the verdict rests on argument text rather than the program name, so a
// token the shell has yet to expand is not the token the policy judged. A subcommand set or a deny
// flag list makes a policy argument-dependent exactly as a validator does.
func (p commandPolicy) argDependent() bool {
	return p.argSensitive || len(p.readOnlySubcommands) > 0 || len(p.denyFlags) > 0 || len(p.subcommandDenyFlags) > 0
}

func stageArgDependent(tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	if policy, ok := commandPolicies[tokens[0]]; ok && policy.appliesToPlatform() {
		return policy.argDependent()
	}
	policy, ok := freebsdCommandPolicies[tokens[0]]
	return ok && policy.argDependent() && policy.appliesToPlatform()
}
