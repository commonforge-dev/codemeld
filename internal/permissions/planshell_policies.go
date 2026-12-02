package permissions

var linuxOnly = map[string]struct{}{"linux": {}}

var freebsdOnly = map[string]struct{}{"freebsd": {}}

type commandPolicy struct {
	readOnlySubcommands map[string]struct{}
	// globalValueFlags matches by exact spelling only: an over-broad match here would move the
	// subcommand position and admit a mutation, so hg's deny-side abbreviation rule is never mirrored.
	globalValueFlags map[string]struct{}
	denyFlags        []string
	// subcommandDenyFlags scans the whole stage like denyFlags, but only once the resolved
	// subcommand is its key — for a flag spelling that runs a program under one subcommand and
	// reads under another (`-O` is git grep's pager, git diff/log/show's `--order-file`).
	subcommandDenyFlags map[string][]scopedDenyFlag
	// subcommandArgs runs alongside the deny scans, never instead of them: it judges the tokens
	// after a resolved subcommand, which is what a policy-level validator cannot do because
	// stageReadOnly returns that validator's verdict before any subcommand or deny-flag work.
	subcommandArgs map[string]func(tokens []string, start int) bool
	abbrevLong     bool
	// clusterShortFlags additionally scans a bundled short-flag cluster (`rg -nz`) for a denied
	// short flag. It is opt-in because a cluster letter is not always a flag: `date -Iseconds`
	// would otherwise match date's denied `-s`.
	clusterShortFlags bool
	argSensitive      bool
	platforms         map[string]struct{}
	validator         func([]string) bool
}

// safeSpellings are the audited shorter real flags of the same subcommand that the deny flag's prefix
// rule would otherwise reject (`git grep --text` inside `--textconv`). They are listed per subcommand
// because a spelling is not safe everywhere: `git cat-file --text` resolves to `--textconv`.
type scopedDenyFlag struct {
	flag          string
	safeSpellings []string
}

var commandPolicies = map[string]commandPolicy{
	"ls":       {}, // lists directory entries; no flag writes
	"cat":      {}, // streams file contents to stdout; reads only (a `>` redirect is the shell's, routed to literal matching)
	"head":     {}, // prints leading lines/bytes; reads only
	"grep":     {}, // searches input; has no in-place rewrite mode
	"wc":       {}, // counts lines/words/bytes; reads only
	"stat":     {}, // reports file metadata; reads only
	"pwd":      {}, // prints the working directory; touches nothing external
	"du":       {}, // summarizes disk usage of paths; reads only
	"which":    {}, // reports a command's resolved PATH location; reads only
	"realpath": {}, // canonicalizes a path to stdout; reads only
	"readlink": {}, // prints a symlink's target; reads only
	"basename": {}, // strips a path to its last component; pure string transform
	"dirname":  {}, // strips a path's last component; pure string transform
	"printenv": {}, // prints environment variables; reads only
	"whoami":   {}, // prints the effective user name; reads only
	"id":       {}, // prints user/group identity; reads only
	"uname":    {}, // prints system/kernel info; reads only
	"nl":       {}, // numbers input lines to stdout; reads only
	"column":   {}, // formats input into columns on stdout; reads only
	"echo":     {}, // writes its arguments to stdout; no flag mutates state (a `>` redirect is the shell's, routed to literal matching)
	"jq":       {}, // filters/transforms JSON to stdout; no flag writes files or executes a program
	"printf":   {}, // formats its arguments to stdout; no flag writes files or executes a program
	"true":     {},
	"cut":      {},
	"tr":       {},
	"col":      {},
	"cmp":      {},
	"od":       {},
	"rg": {
		// ripgrep rejects a long-option prefix (`rg --colo=never` is an unrecognized flag), so no
		// deny flag here has to cover its own abbreviations.
		denyFlags: []string{
			"--pre",          // `rg --pre=COMMAND` runs COMMAND on every searched file
			"--hostname-bin", // runs the named executable to resolve the hostname
			"-z",             // searching compressed files spawns a decompression binary
			"--search-zip",   // long form of -z
		},
		clusterShortFlags: true,
	},
	"file": {
		denyFlags: []string{
			"-C",        // `file -C` compiles the -m magic file and writes the .mgc — `-m` alone only reads it
			"--compile", // long form of -C
			// libmagic shells out to gzip/bzip2/lzip/lrzip/zstd for a format it is not linked against.
			"-z",
			"--uncompress",
			"-Z",
			"--uncompress-noreport",
		},
		clusterShortFlags: true,
		abbrevLong:        true,
	},
	"df": {
		denyFlags:  []string{"--sync"}, // `df --sync` runs sync(2) and flushes dirty buffers
		abbrevLong: true,
	},
	"diff": {
		denyFlags:         []string{"-l", "--paginate"}, // pipes the output through `pr` found on PATH
		clusterShortFlags: true,
		abbrevLong:        true,
		platforms:         linuxOnly,
	},
	"tail": {
		denyFlags: []string{
			"-f", // follow mode reads without bound, so it is never a safe read-only diagnostic
			"-F",
			"--follow",
		},
		clusterShortFlags: true,
		abbrevLong:        true,
	},
	"sort": {
		denyFlags: []string{
			"-o",
			"--output",
			"--compress-program",
		},
		clusterShortFlags: true,
		abbrevLong:        true,
	},
	"date": {
		denyFlags: []string{
			"-s", // `date -s <time>` sets the system clock
			"--set",
		},
		abbrevLong: true, // GNU date accepts unambiguous long-option prefixes (`--se`, `--s`)
	},
	"hg": {
		// hg resolves documented aliases (`status|st`, `summary|sum`, `log|history`, `identify|id`)
		// but also unambiguous command prefixes, whose ambiguity set depends on the installed
		// extensions — so the aliases are listed and `hg sta` stays prompt-gated.
		readOnlySubcommands: map[string]struct{}{
			"status":        {}, // read-only VCS action; reports working-copy state
			"st":            {},
			"diff":          {}, // read-only VCS action; prints a diff to stdout
			"log":           {}, // read-only VCS action; prints history
			"history":       {},
			"cat":           {}, // reads a file's content at a revision to stdout (`-o`/`--output` writes — denied below)
			"summary":       {}, // rebase-status parity; prints a read-only working-directory summary
			"sum":           {},
			"files":         {},
			"help":          {},
			"grep":          {},
			"root":          {},
			"id":            {},
			"identify":      {},
			"manifest":      {},
			"parents":       {},
			"heads":         {},
			"annotate":      {},
			"blame":         {},
			"tags":          {},
			"branches":      {},
			"tip":           {},
			"paths":         {},
			"version":       {},
			"locate":        {},
			"export":        {},
			"verify":        {},
			"admin::verify": {},
			"resolve":       {}, // read-only only as the exact list forms — see subcommandArgs
			"bookmark":      {},
			"bookmarks":     {},
			"branch":        {},
			"phase":         {},
		},
		globalValueFlags: map[string]struct{}{"--cwd": {}},
		denyFlags: []string{
			"--config",     // `hg log --config=alias.x=!<shell>` / `extensions.*` executes arbitrary code
			"-R",           // retargets another repository — scope escape
			"--repository", // long form of -R
			"--pager",      // `hg --pager <cmd>` runs an arbitrary program
			"-o",           // `hg cat -o FILE` writes a file
			"--output",     // `hg cat --output=FILE` writes a file
			"--ssh",        // hg runs this value as the transport program, before any network contact
			"--remotecmd",  // hg runs this value as the program on the far end
			"--insecure",   // skips certificate verification on a remote reach
			"--debugger",   // enters pdb, which reads Python from stdin
			"-T",           // a template renders a configured auth.*.password verbatim (`hg paths -Tjson`)
			"--template",
			"--style",
		},
		subcommandDenyFlags: map[string][]scopedDenyFlag{
			// `-e` is identify's hidden --ssh short form. Program-wide it would deny `hg help -e`,
			// the documented extension-help form, because short flags match by prefix.
			"id":       {{flag: "-e"}},
			"identify": {{flag: "-e"}},
			// `--option` is neither equal to nor a prefix of the denied `--output`, so it needs its own entry.
			"admin::verify": {{flag: "--option"}},
		},
		subcommandArgs: map[string]func([]string, int) bool{
			"id":        hgIdentifyArgsReadOnly,
			"identify":  hgIdentifyArgsReadOnly,
			"resolve":   hgResolveArgsReadOnly,
			"bookmark":  hgBookmarksArgsReadOnly,
			"bookmarks": hgBookmarksArgsReadOnly,
			"branch":    hgBranchArgsReadOnly,
			"phase":     hgPhaseArgsReadOnly,
		},
		clusterShortFlags: true, // hg accepts a cluster whose last letter takes the value (`hg id -ne CMD`)
		abbrevLong:        true, // hg accepts prefix abbreviations (`--repo`, `--pag`, `--out`, `--conf`)
	},
	"git": {
		readOnlySubcommands: map[string]struct{}{
			"status":       {},
			"diff":         {},
			"log":          {},
			"show":         {},
			"ls-files":     {},
			"help":         {},
			"cat-file":     {},
			"grep":         {},
			"blame":        {},
			"ls-tree":      {},
			"describe":     {},
			"shortlog":     {},
			"show-ref":     {},
			"for-each-ref": {},
			"merge-base":   {},
			"name-rev":     {},
			"rev-list":     {},
			"check-ignore": {},
		},
		globalValueFlags: map[string]struct{}{"-C": {}},
		denyFlags: []string{
			"-c",           // `git -c core.pager=<cmd>` / `core.sshCommand` / `alias.*` / `diff.external` executes arbitrary code
			"--config-env", // same code-exec surface via an env-provided config value
			"--git-dir",    // retargets the repository — scope escape
			"--work-tree",  // retargets the work tree — scope escape
			"--exec-path",  // redirects git's own subprograms — code execution
			"--output",     // `git diff/log/show --output=FILE` writes a file
		},
		subcommandDenyFlags: map[string][]scopedDenyFlag{
			"grep": {
				{flag: "-O"}, // `git grep -O[<pager>]` runs an arbitrary program on the matches
				{flag: "--open-files-in-pager"},
				{flag: "--textconv", safeSpellings: []string{"--text"}}, // runs the config-defined textconv program
				{flag: "--ext-grep"}, // hidden compat flag that permits calling the external grep(1)
			},
			"blame": {{flag: "--textconv", safeSpellings: []string{"--text"}}},
			"diff":  {{flag: "--textconv", safeSpellings: []string{"--text"}}},
			"log":   {{flag: "--textconv", safeSpellings: []string{"--text"}}},
			"show":  {{flag: "--textconv", safeSpellings: []string{"--text"}}},
			// cat-file has no `--text` of its own, so every prefix of either flag runs a program.
			"cat-file": {{flag: "--filters"}, {flag: "--textconv"}},
			"help":     {{flag: "-w"}, {flag: "--web"}}, // `git help -w <cmd>` opens the manual in a browser — network egress
		},
		subcommandArgs: map[string]func([]string, int) bool{
			"check-ignore": gitCheckIgnoreArgsReadOnly,
			"diff":         gitDiffArgsReadOnly,
			"log":          gitDiffArgsReadOnly,
			"show":         gitDiffArgsReadOnly,
		},
	},
	"jj": {
		// jj 0.44 accepts no subcommand or long-option abbreviation (`jj stat`, `jj --ignore-work`
		// are both rejected), so every admitted spelling and every denied spelling is exact.
		readOnlySubcommands: map[string]struct{}{
			"status":    {},
			"st":        {},
			"log":       {},
			"diff":      {},
			"show":      {},
			"evolog":    {},
			"interdiff": {},
			"root":      {},
			"version":   {},
			"help":      {},
		},
		globalValueFlags: map[string]struct{}{"--color": {}},
		denyFlags: []string{
			"--config",       // `jj --config ui.diff-formatter=<cmd>` names a program jj then runs
			"--config-file",  // the same code-exec surface, supplied as a file
			"-R",             // retargets another repository — scope escape
			"--repository",   // long form of -R
			"--at-operation", // loads the repo at another operation — scope escape
			"--at-op",        // documented alias of --at-operation
			"--tool",         // names an external diff program on diff/show/log -p/evolog/interdiff
			"-T",             // a template reads configuration back out (`-T 'config("ui.pager")'`)
			"--template",
		},
		clusterShortFlags: true, // clap clusters a value-taking last letter (`jj log -pT'{id}'`)
	},
	"find": {
		argSensitive: true,
		validator:    findStageReadOnly,
	},
	"uniq":       {argSensitive: true, validator: uniqStageReadOnly},
	"sed":        {argSensitive: true, validator: sedStageReadOnly},
	"awk":        {argSensitive: true, validator: awkStageReadOnly},
	"bash":       {argSensitive: true, validator: noExecShellTokens},
	"sh":         {argSensitive: true, validator: noExecShellTokens},
	"env":        {argSensitive: true, validator: bareEnvTokens},
	"command":    {argSensitive: true, validator: commandLookupTokens},
	"type":       {argSensitive: true, validator: typeLookupTokens},
	"test":       {argSensitive: true, validator: testStageReadOnly},
	"[":          {argSensitive: true, validator: testStageReadOnly},
	"ps":         {argSensitive: true, platforms: linuxOnly, validator: psStageReadOnly},
	"pgrep":      {argSensitive: true, platforms: linuxOnly, validator: pgrepStageReadOnly},
	"pidof":      {argSensitive: true, platforms: linuxOnly, validator: pidofStageReadOnly},
	"pstree":     {argSensitive: true, platforms: linuxOnly, validator: pstreeStageReadOnly},
	"lsof":       {argSensitive: true, platforms: linuxOnly, validator: lsofStageReadOnly},
	"ss":         {argSensitive: true, platforms: linuxOnly, validator: ssStageReadOnly},
	"free":       {argSensitive: true, platforms: linuxOnly, validator: freeStageReadOnly},
	"vmstat":     {argSensitive: true, platforms: linuxOnly, validator: vmstatStageReadOnly},
	"uptime":     {argSensitive: true, platforms: linuxOnly, validator: uptimeStageReadOnly},
	"journalctl": {argSensitive: true, platforms: linuxOnly, validator: journalctlStageReadOnly},
	"dmesg":      {argSensitive: true, platforms: linuxOnly, validator: dmesgStageReadOnly},
	"top":        {argSensitive: true, platforms: linuxOnly, validator: topStageReadOnly},
}

var freebsdCommandPolicies = map[string]commandPolicy{
	"ps":       {argSensitive: true, platforms: freebsdOnly, validator: psStageReadOnly},
	"pgrep":    {argSensitive: true, platforms: freebsdOnly, validator: freebsdPgrepStageReadOnly},
	"pidof":    {argSensitive: true, platforms: freebsdOnly, validator: freebsdPidofStageReadOnly},
	"pstree":   {argSensitive: true, platforms: freebsdOnly, validator: freebsdPstreeStageReadOnly},
	"fstat":    {argSensitive: true, platforms: freebsdOnly, validator: freebsdFstatStageReadOnly},
	"procstat": {argSensitive: true, platforms: freebsdOnly, validator: freebsdProcstatStageReadOnly},
	"sockstat": {argSensitive: true, platforms: freebsdOnly, validator: freebsdSockstatStageReadOnly},
	"vmstat":   {argSensitive: true, platforms: freebsdOnly, validator: freebsdVMStatStageReadOnly},
	"uptime":   {argSensitive: true, platforms: freebsdOnly, validator: freebsdUptimeStageReadOnly},
}
