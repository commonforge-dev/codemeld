# Permissions

This page explains what codemeld does without asking, what it asks about, and what it refuses.
For the security model, including what the shell sandbox does not cover, see
[SECURITY.md](../SECURITY.md). For how the sandbox works and when it is unavailable, see
[Execution capability](architecture.md#execution-capability).

There is no "approve everything" mode, no `--yolo` flag, and no setting that turns the permission
checks off.

## Modes

A mode sets how much the agent may do before it stops to ask. It never replaces the permission
checks. Switch with `/mode <plan|build|auto-edits>` or shift+tab, unless the project
[locks the mode](#default-mode-and-lock).

| Mode | Reads | Changes through codemeld's own tools | Shell commands |
|---|---|---|---|
| **Plan** | Allowed | Refused without a prompt. Write tools are not offered to the model; `web_search` and `web_fetch` are, when web research is on, and ask unless that tool is already allowed for that host (an unapproved project [blocks `web_search`](#web-access) instead); some requests (an unusual port, a redirect that changes scheme or port) ask again. [MCP servers](mcp.md#modes) are the exception: approved ones start in every mode, local ones unconfined, and tools of a server you enabled for Plan can make changes, each call asked or covered by a saved grant. | Sandboxed where available (your files are never changed and network goes only through codemeld's [proxy](#sandboxed-network), approved per destination; commands may write a private temp folder; cleanup is attempted, but the folder may remain); elsewhere only read-only commands run: proven read-only by codemeld's rules, or, with the opt-in [System One check](system-one.md), judged read-only by a model for one run |
| **Build** (default) | Allowed | Asked, unless a saved approval covers the request | Sandboxed where available, with Auto edits' reach for files, [history stores](#history-stores) and network; asked unless read-only or already approved, as without the sandbox |
| **Auto edits** | Allowed | Create, edit, make-folder and move inside the project run without asking; with the sandbox on, no settings file broken and the project's settings admitted by [project approval](#project-approval-for-cloned-repositories) at launch, so do create, edit and make-folder in a declared writable folder, the folder itself included, and a move with each end inside the project or a declared writable folder, but not a move of the declared folder itself; with the sandbox on and no settings file broken, so does a delete inside the project or a declared writable folder, and so does a [version-control write action](#vcs-write-actions) from a product-authored template; other calls follow the ordinary rules, including saved grants, declared scopes and open reads | Sandboxed where available, and then run without asking, except while a settings file is broken; a command you saved to [always run outside the sandbox](#outside-sandbox-commands) runs there, also without asking; network goes through codemeld's [proxy](#sandboxed-network), approved per destination, or through a [direct connection](#connect-grants) a connect grant or the connect prompt allows or to a loopback TCP endpoint the command bound itself; a history rewrite runs but cannot write the [protected history stores](#history-stores); elsewhere as in Build, plus the project's `declared_commands` |

- Auto edits approves only a target that is inside the project after symlinks are resolved, apart
  from the declared folders in [Writing outside the project](#writing-outside-the-project). A move
  needs each end inside the project or one of those declared folders, and a move of a declared
  folder itself is asked. A delete of the project folder or a declared folder itself is asked.
- Declared file scopes resolve first. Otherwise, in Auto edits, an `edit`, `create`, `mkdir`,
  `delete` or `move` call asks even when a saved grant or a turn approval would cover it if its
  target is inside a [protected history store](#history-stores) at the project root or a declared
  `writable_folders` root (including selector files such as `.git/config` and `.hg/hgrc`), either
  end of a move is inside one, it deletes or moves a folder that contains one, or discovering those
  stores fails (`historyStoreWrite` in `internal/permissions/orchestrate.go`). Without an approver,
  the call cannot proceed. Reads, shell commands and version-control tool actions are not covered
  by this rule.
- Auto edits' approvals are made per call and are not saved, so switching back to Build takes
  effect from the next tool call.
- A tool call keeps the mode it started with until it finishes, including every stage of a shell
  command. A mode switch applies to later calls.

### Default mode and lock

Two settings control the mode a project starts in:

- `mode.default` is the mode codemeld starts in: `plan`, `build` or `auto_edits`. Without it,
  codemeld starts in Build. A resumed session starts in it too, not in the mode it was last in.
- `mode.locked: true` keeps the session in that mode: `/mode` and shift+tab refuse to switch.

Both can be set in the project's shared `.codemeld/settings.yaml` and in your own
`.codemeld/settings.local.yaml`. Each key is looked up separately: your local file wins over the
shared file, and the shared file wins over the global settings file. So when the shared file locks
the mode, `mode.locked: false` in your local file unlocks it for you. In an
[unapproved project](#project-approval-for-cloned-repositories), codemeld ignores both project files.

When the mode is locked, the footer still shows `shift+tab to cycle`. Trying to switch leaves the
mode as it is and shows a notice that names the lock and the two ways out:

- `codemeld run --mode <mode>`, which overrides both settings for that run.
- `mode.locked: false` in `.codemeld/settings.local.yaml`, then a restart.

To change either setting in the app, open `/settings`, go to the settings tab and open
`default mode and lock`. It shows the values this session started with and where each came from.
Pick a value, then press `a` to save it to the shared file, after a confirmation, or `l` to save it
to your local file. `a` is offered only in an approved project. Changes apply at the next launch
(`projectModeSettings` in `internal/bootstrap/starttui.go`).

## Approving a request

A `web_search` request offers only *Deny* and *Allow across all projects*; see
[Web access](#web-access). For any other request, you choose one of:

- **Allow in this folder for this turn only** (*allow this host for this turn only* for
  `web_fetch`): this call. For the rest of the turn codemeld does not ask again for the same tool in
  the same folder, or the same command in the same folder, or `web_fetch` on the same host. A delete
  or a move that reaches this prompt asks with *allow this once* every time, and so do a command
  Auto edits flags as exceptional (below), a sandboxed command in Plan or Auto edits while a
  settings file is broken, and an Auto edits write to a [protected history store](#history-stores):
  those are asked again each time.
- **Allow for this session**: kept in memory until codemeld exits; no settings file is written.
- **Allow in this folder permanently** (*allow in this project* for `web_fetch` and network access):
  saved to the project's `.codemeld/settings.local.yaml`. Not offered in an unapproved project.
- **Allow globally** (*allow everywhere — global settings* for network access): saved to
  `~/.codemeld/global/settings.yaml` and used in every folder. Not offered for `web_fetch` or in a
  headless run.
- **Deny**: nothing runs and no approval is saved. The denial is recorded in the session and shown
  to you, and the turn stops after that round, so the model gets no further round to try another
  way. Within that round the same request is denied without asking, except a delete, a move, a
  command flagged as exceptional, a `web_search`, and a web request on a non-default scheme or port,
  which are asked again.
  Deny at the two connection prompts, the sandboxed network prompt and the
  [connect prompt](#connect-grants), is different: it refuses only that connection and the turn
  goes on ([Sandboxed network](#sandboxed-network)).
  A refusal by a mode, by the protection of codemeld's settings files and blocked paths, or because
  nobody can approve is different: the model sees it in the next round and may continue another
  way. A file change outside a declared file scope starts as a refusal like yours. The scope comes
  from a headless run's `--files-authorized` and `--files-authorized-delete` flags, or, for a child
  agent, from the `files`, `files_delete`, `files_move` and `files_mkdir` its parent declared; it
  covers codemeld's file tools, not what a shell command writes. When someone can approve, which in
  a headless run means `--prompt-for-approval`, the turn stops as after your Deny, and codemeld does
  not ask you to widen the scope. When nobody can approve, as for every child agent even under the
  terminal UI, it becomes a refusal with no approver and the model may continue another way; after
  repeated refusals of the same call, tool use ends and the model writes its final answer.
  Continuing never carries out the refused change. In Plan the declared scope is not checked: Plan
  refuses the file change as a mode refusal, declared or not.

Pressing Ctrl+C or exiting codemeld while a prompt is open closes it as a deny: the turn stops,
nothing the prompt asked about runs, and no approval is saved (`App.PromptUser`,
`internal/tui/prompt.go`).

An approval for a file tool covers a folder and its subfolders, not one file. When you approve a
plain shell command for the session or permanently, you choose what is stored: the exact command,
a prefix such as `go test :*` that covers later `go test` commands, or the whole program (after an
extra confirmation). A command codemeld judges as one piece (below) is stored exactly, except a
simple compound: plain commands joined by `&&`, `||`, `;` or `|`, written bare (`go build ./... &&
gofmt -w a.go`) or as a plain `sh -c '<body>'` with nothing in the body that expands. There you
choose what is stored for each of its stages (`RecognizeSimpleCompoundForGrant`,
`internal/permissions/compound.go`). Apart from a global approval, an
approval applies in its folder and below.

codemeld writes the shared `.codemeld/settings.yaml` only when you share an approval into it or
remove one through `/settings`, add a shared entry with `/blocked add`, remove a shared entry
in `/blocked` after you confirm it, add or remove a `writable_folders` entry on the `/settings`
writable folders page, add, rename or remove a shared (`settings.yaml`) MCP server on the
[MCP page](mcp.md#the-mcp-page), set agent max concurrency for this project on `/settings`
(`SetAgentMaxConcurrency` in `internal/config/cache.go`), or save the project's
[default mode or lock](#default-mode-and-lock) there with `a`.

## Reviewing and revoking approvals

`/settings` lists this session's approvals and those saved for this project (yours and shared)
and globally. From there you can revoke an
approval, share a project approval into the shared `.codemeld/settings.yaml`, or remove one from
it. codemeld's own file and version-control tools never change its settings files or the project
approval list; when the model needs a settings change, it asks you to use `/settings`.

## Project approval for cloned repositories

A cloned repository is written by someone else, and its settings could otherwise grant permissions,
set the mode, or choose the commands codemeld runs for version control. So until you approve a
project folder, codemeld ignores its project settings: both settings files in its `.codemeld`
folder, its version-control templates, and its blocked paths. Project skills and AGENTS.md are read
independently of project-settings approval; see [Skills](skills.md).

codemeld asks at startup, on a terminal, when the folder has its own codemeld settings or
version-control templates. The approval names the folder, not the files' contents, so later
changes to those files take effect without another question. If you answer no, it asks again next
launch. If you answer `s` (no, and stop asking), it keeps ignoring that folder's settings and does
not ask again. Approved folders are listed in
`~/.codemeld/global/approved-projects.yaml`. A headless run uses that list but never asks and never
adds to it. Folders you chose not to be asked about are listed in
`~/.codemeld/global/ignored-projects.yaml`; a folder in both lists counts as approved, and a headless
run does not read this list. To be asked again, open `/settings`, go to the settings tab, open
`ignored projects` and press `r` on the folder; the next launch in that folder asks again.

## Reading files

codemeld's read, search and list tools read a path the model names, inside or outside the project,
without asking, unless the path is blocked. A path that escapes the project without being named, for
example through `..` or a symlink inside the project, is refused before anything is read. If a
settings file is broken, so that the blocked-path list is unknown, a read outside the project asks.
Unless the global settings file sets `confinement.auto_read_links: follow`, the project
`.codemeld/codemeldignore` may not be a symbolic link, nor may its `.codemeld` folder: a glob, grep,
list, tree or file_count call that applies codemeldignore reports an error naming the link until it
is a real file or the setting is `follow` (`LoadCodemeldignoreMatcher` in
`internal/filetools/codemeldignore.go`).

Several project reads may run at the same time, up to `agent.max_concurrency`, and each is
recorded in the session. Every other tool call runs on its own, in the order the model asked for
it, except that child-agent calls that cannot reach the same files may also run at the same time.

## Blocked paths

`blocked_paths`, in the global settings file or either project settings file, lists files and
folders codemeld's tools and sandboxed commands may neither read nor write. Entries from every file
are combined, so one file cannot remove another file's entries. `~/.codemeld` is always blocked,
with one exception for sandboxed commands: they may read and run files in `~/.codemeld/skills`, under
the conditions in [Skills](skills.md#global-skills-and-the-sandbox). Those files stay unwritable, and
codemeld's file tools still refuse them. The agent's `session_report` tool also reads sessions by ID,
and lists them, from any project without asking, but refuses a session whose project folder is
blocked ([Sessions](sessions.md#troubleshooting-a-session)). A read-only shell command that names a blocked path, or runs inside one, is refused; one that names a
folder containing a blocked path asks instead of running automatically. A read-only shell command
with an argument the shell would rewrite before running (`$VAR`, a wildcard, braces, `~user`) also
asks, because codemeld cannot see which files it names (`refuseReadOnlyLiteral`,
`internal/dispatch/shell.go`; `LiteralRewriteAsks`, `internal/permissions/shellpaths.go`). In Build
with the sandbox on and no settings file broken there is one exception: a filename wildcard in an argument that does not begin
with a wildcard or `-`, such as `ls logs/*.txt 2>/dev/null` or `cat logs/run-*/out.txt 2>/dev/null`,
runs without asking, because the sandbox refuses blocked files whatever the wildcard matches
(`modePosture`, `internal/permissions/orchestrate.go`). Outside the sandbox, a
command you approve is not checked against blocked paths. A command you allow to
[run outside the sandbox](#outside-the-sandbox) can therefore read them, and "always run outside the
sandbox in this project" allows that for every later run of a matching command outside the sandbox
(`confinement.savedOutside`, `internal/bootstrap/confinedrunner.go`).

## Writing outside the project

A create or edit outside the project is never silent: it asks, unless a saved approval already
covers that folder, and the approval covers the real folder after symlinks are resolved. The one
exception is a folder you declare in the project's `writable_folders`, in `.codemeld/settings.yaml`
or in your own uncommitted `.codemeld/settings.local.yaml`: in Auto edits, while shell
commands are sandboxed, no settings file is broken and the project's settings were admitted by
[project approval](#project-approval-for-cloned-repositories) at launch, create, edit and make-folder inside a
declared folder run without asking, and so does a delete inside it, though not of the declared
folder itself (`sandboxedDelete`, `internal/permissions/orchestrate.go`). Under the same
conditions, a move with each end inside the project or a declared folder runs without asking, in
either direction, but not a move of the declared folder itself or of the project folder
(`inWritableFolder`). Entries in `settings.local.yaml` apply under the same conditions, admitted by
the same project approval at launch, and a folder named in both files counts once
(`writableFoldersReader`, `internal/bootstrap/blockedpaths.go`). The global settings file still
refuses the key (`rejectGlobalWritableFolders`, `internal/config/load.go`).

Under the same conditions, a parent in Auto edits may also hand a child agent exact files, folders
and moves inside a declared folder through `general_agent`'s `files`, `files_mkdir` and
`files_move`, read from `writable_folders` at each call (`internal/subagenttool/tool.go`). A child's
`files_delete` stays inside the project.

On the `/settings` permissions tab, the `writable folders` row shows how many entries are listed;
Enter opens the writable folders page, which lists the `writable_folders` entries from both
`.codemeld/settings.yaml` and `.codemeld/settings.local.yaml`, showing which file each comes from
(`writableFolders` in `internal/bootstrap/writabledeps.go`). `a` adds to `settings.yaml`, shared
with everyone who pulls the repository; `l` adds to `settings.local.yaml`, on this machine only. `r`
removes an entry from the file it came from. The page marks each entry active in Auto edits, active
for sandboxed Build commands (command approval still required), or why it does not apply. An entry
may use `$NAME` or `${NAME}` for a variable from the environment codemeld was started in (for
example `$GOCACHE`); the page shows the folder it resolves to, and an unset or empty variable drops
the entry with a notice. The folder grants on the folders page of the permissions tab cover the file tools
only and do not widen what sandboxed commands may write. An entry takes effect only when its
file was admitted at launch (`newWritableFoldersReader` in `internal/bootstrap/blockedpaths.go`): a
project settings file created or first approved after launch needs a restart and project approval,
and a `settings.local.yaml` entry needs the local file admitted, which follows the launch's project
approval (`Cache.LocalAdmitted` in `internal/config/cache.go`), so without that approval it too needs
a restart and project approval.

In Auto edits and Build, when a sandboxed command fails and codemeld saw it try to write outside the
folders the sandbox allows, it shows a notice naming the folder, once per folder per session: "sandbox likely blocked
writes to `<folder>`", with how to allow it (`/settings`, permissions tab, `writable folders`, press `a`). If an
environment variable such as `GOCACHE` names a folder that holds the refused write, the notice
suggests that whole folder rather than one subfolder. Refused writes from one program in one
failed command are merged into the deepest folder they share, so a cache split into many hashed
subfolders gets one notice naming the cache folder; a later refusal inside a folder already named
gets no new notice. codemeld never suggests the filesystem root,
your home folder, or a folder that holds the project or a blocked path; a refusal in such a folder,
or one no folder grant can allow, gets one notice per folder and reason, naming why it cannot be
allowed. The watcher predicts the refusal and may
be wrong, and nothing is allowed until you add the folder. `codemeld sessions doctor` lists the
same refusals as `sandbox_write_refused` findings. In Plan, codemeld records no such refusal and
shows no such notice.

A file tool creates, writes or deletes through the folder it checked and never follows a symlink
in the last step, so a folder or symlink swapped in after the check cannot redirect it.

## Deleting files

`delete` is never covered by an approval for creating or editing. In Auto edits, while shell
commands are sandboxed and no settings file is broken, a delete inside the project or a declared
writable folder runs without asking (`sandboxedDelete`, `internal/permissions/orchestrate.go`).
A delete of the project folder or a declared folder itself, of a target outside both, in Build,
without the sandbox, or while a settings file is broken is asked; Plan refuses it. A run limited by
`--files-authorized-delete`, or a child agent's declared deletes, keeps that limit
(`declaredScopePosture`). It
removes one file, one symlink (not what it points at) or one empty folder; it refuses a folder that
still holds anything, so it can never remove a whole tree.

## Shell commands

**Read-only commands run without asking, in every mode**, except that in Plan and Auto edits, while
shell commands are sandboxed, a broken settings file makes every shell command ask. A command counts as read-only only when
codemeld can tell from its exact text that it cannot write a file, start another program, reach the
network, or leave its scope: for example `ls`, `cat`, `grep`, `git log`, `hg status`, or a
`find . -name '*.go'` listing. When codemeld cannot tell, the command is treated as a change.
Read-only is not the only way to run without a prompt: the sandbox in Auto edits, a saved approval,
a declared command and the System One check can also let a command run, as this page explains.
Options from configuration codemeld did not check are kept out: when a read-only command runs
automatically outside the sandbox, a Mercurial command ignores your hgrc files and `jj` its
configuration, and approving the same command at a prompt runs it with your configuration. In Plan
and Auto edits, a sandboxed command inherits `RIPGREP_CONFIG_PATH` like any other variable (see the
environment paragraph below), and whatever its configuration makes `rg` run stays inside the
sandbox. Outside the sandbox (Build, a command approved to run outside the sandbox, or a host
without the sandbox), codemeld removes an inherited `RIPGREP_CONFIG_PATH` from a command the shell
runs as written, from a command whose program is `rg` and from a command with leading `VAR=value`
assignments, but keeps a `RIPGREP_CONFIG_PATH=...` assignment the command writes itself; other
commands, such as `xargs rg` or a script, keep the inherited value, and so does an automatically
allowed `ps` run directly, even with leading assignments (`ripgrepConfigEnv` in
`internal/dispatch/shell.go`). A command that clears its environment with `env -i`, or an
automatically allowed `hg` or `jj` command, which gets its own environment, is outside these rules.

Known limit: Git read-only commands are isolated from `core.fsmonitor`, `core.pager`,
`diff.external` and textconv drivers in repository config only; other git-configured programs, such
as clean/process filters, are not. Mercurial and Jujutsu structured (built-in tool) reads and
read-only child agents' VCS reads are not isolated, so a hostile repository config can run a program
there (confined when the sandbox is on, unconfined when it is off).

These commands are proven read-only by codemeld's own rules. In Plan and Auto edits only, never
Build, the opt-in [System One check](system-one.md) can also allow a `direct` or `literal` shell
command those rules could not prove and that would otherwise ask (or be refused in Plan). It first
runs codemeld's structural checks, then asks a model, so such a command is judged read-only, not
proven. It allows that one run only: no approval is saved and nothing is kept for the rest of the
turn (`prePromptCheck`, `internal/permissions/orchestrate.go`).

**Here-strings and bare `env`.** A command that feeds one word to standard input with a
here-string (`jq -n 'input' <<< '1'`, `grep x <<< 'a b'`) is judged by the programs it runs, as
`printf '%s\n' word | jq …` would be. The word must be one single-quoted word or a bare word with
no `$`, `\`, backtick, `~`, wildcard, brace or shell operator. Any other word, a descriptor before
the operator (`0<<<`), a heredoc (`<<`), a here-string with no command before it, or a remaining
redirection to a file keeps the command a change (`stripClassifierHereStrings`,
`internal/permissions/planshell_literal.go`). This check removes only here-strings, redirections to
`/dev/null` and `2>&1`/`1>&2` (`stripNullRedirects`); the wider redirection removal described below
applies only to sandboxed commands in Auto edits. The command still runs exactly as written through
`sh -c`, and an exact approval saved for it still matches only that text, here-string word
included. Running it needs a system `sh` that accepts `<<<`: where it does not (dash, FreeBSD `sh`)
the shell reports a syntax error and runs nothing, and codemeld neither picks another shell nor
rewrites the command. `env` with no arguments only prints the environment, as `printenv` does, so
it is read-only alone or in a chain (`env | grep -i shell`; `bareEnvTokens`). `env` with any
option, assignment or program, and a path spelling such as `/usr/bin/env`, are judged as before.

**Declared commands.** In an approved project, `declared_commands` in `.codemeld/settings.yaml`
lists command prefixes that Auto edits runs without asking when commands are not sandboxed. It
covers only a plain command with no leading `VAR=value` and no cleared environment.

**Chains are checked stage by stage.** In a chain joined by `|`, `&&`, `||` or `;`, each stage is
judged on its own: read-only stages run without asking and the others ask (or, without the
sandbox, are refused in Plan). Stages that need approval share one prompt, and one denied stage
stops the whole chain before anything runs. A command codemeld cannot split safely, for example
one with `sh -c`, a redirection to a file, or a `$(...)` inside double quotes, is judged as one
piece and needs an approval of the whole command (a simple compound, bare or in a plain `sh -c`,
can be approved stage by stage, see [Approving a request](#approving-a-request)), except with the
sandbox in Auto edits and
valid settings. There,
every command codemeld accepts first runs without asking, in the sandbox unless you
[saved it to run outside](#outside-sandbox-commands), and a sandboxed command's network access is decided
per destination by the [proxy](#sandboxed-network), never by the program's name. While a settings
file is broken, every sandboxed command asks, and a command with a stage that deletes files,
rewrites history or names a network program (such as `curl` or `git push`) is asked with allow once
or deny only (`ClassifyExceptional`, `internal/permissions/exceptional.go`). To find those stages
codemeld splits the command itself,
after removing redirections to a fixed file name (one with no `$`, backtick, `~` or wildcard), and
judges each stage that is a plain command, a plain command after leading `VAR=value` assignments
whose values have no `$`, backtick, `~` or wildcard (judged by the program after them), or one of
these shell and wrapper forms:

- `bash` or `sh` without `-c` (`bash --version`, `sh -x script.sh`, `bash -o pipefail script.sh`,
  or a bare `bash` reading standard input) runs like a script; a script name, when given, must have
  no `$`, `~` or wildcard.
- `bash -c '<body>'` or `sh -c '<body>'`, also with other options (`bash -ec`, `sh -lc`), anywhere
  in a chain: the body goes through the same redirection removal and checks, is split, and each of
  its stages is judged by these rules, so `bash -c 'git push'` is judged as `git push`. The body
  and the words after it must not expand when the outer command is read (`bash -c "$X"` is not
  split).
- `command`, `nice`, `nohup`, `time` and `xargs` are judged by the command they run, so
  `nice git push`, `time curl x` and `xargs git push` are judged as `git push` and `curl x`. Each
  accepts only its own option list (`wrapperOptionArgs`, `xargsOptionArgs`) and `--`. `xargs` with
  no command runs `echo`. Up to three wrappers may be nested; a fourth is not split.
- `command -v`, `command -V` and `type` (optionally with `-a`, `-f`, `-p`, `-P` or `-t`) followed
  by one or more names only print where each name resolves. `command -v` may also have one `--`
  before the names (`command -v -- jq`); `command -V` and `type` may not (`lookupWrapperStage`).

Every stage is checked, so one kind of stage does not hide another: `rm x; curl y` is judged as
both a deletion and `curl`. With valid settings, file deletion (`rm`, `git clean`,
`find . -delete`), history rewrites (`git rebase main`, `rm x && git rebase main`,
`rm x | hg strip .`) and network programs run without asking. A command codemeld cannot
split also runs in the sandbox without asking, as an unrecognized script does. That covers a
program name holding a `$` (`$X -rf .`), `env` with assignments or
`-i`, assignments before `env`, `bash`, `sh` or a wrapper, a `-c` body holding another `bash -c` or
`sh -c` stage, `bash`, `sh` or `env` run by a wrapper, a shell or wrapper named by a path
(`/bin/bash`), a shell option bundle holding `o` or `O` (`bash -co pipefail`) or `+c`, an option
word or option value that expands (`bash -$FLAGS`, `xargs -n $N`), a wrapper option outside its
list (`xargs --unknown`), `exec`, `eval`, `source`, `.`, `builtin`, control words such as `if`,
and a `$(...)`, backtick or newline inside a quoted `-c` body. In the command itself, an unquoted
`$(...)`, a backtick or a newline is refused outright before anything is asked when the command runs
outside the sandbox or in Build (`SplitCommand`, `internal/permissions/pipeline.go`;
`confinedShellRunner.Confined`, `internal/bootstrap/confinedrunner.go`); a sandboxed Plan or Auto
edits command containing one is passed to the shell as written.

Text a shell reads from standard input or a script file, and arguments `xargs` reads while it runs,
are not inspected: `echo 'rm -rf x' | bash` runs in the sandbox without asking, as `bash x.sh`
does.

A here-string that passes the read-only check's word rules above, and a bare `env`, are split like
any other stage: `jq -n 'input' <<< '1'` and `env | grep -i shell` run without asking, while
`curl x <<< y` is judged as `curl` (`classifierStages`,
`internal/permissions/exceptional.go`). A command that has such a here-string and also any `bash`
or `sh` stage without `-c` is not split, wherever that stage sits: after a pipe
(`cat <<< 'rm x' | sh`), in a visible `-c` body (`bash -c 'sh' <<< 'rm x'`), or in an unrelated
part of the chain (`jq . <<< x; bash script.sh`). Like `printf 'rm x' | sh`, it runs in the sandbox
without asking. This classification is no guard against what a shell runs from standard input; the
sandbox is the boundary.

A leading `cd <folder> &&` is not part of that check: `SplitCommand`
(`internal/permissions/pipeline.go`) removes it, and `DispatchShell` (`internal/dispatch/shell.go`)
judges and runs the rest of the command with that folder as its scope.

**The Linux sandbox.** On a Linux amd64 or arm64 host that passes codemeld's startup self-test,
Plan and Auto edits commands run inside a sandbox, and the sandbox, not a prompt, is what allows
them, apart from an Auto edits command you [saved to run outside](#outside-sandbox-commands) or
approved to [run there once](#outside-the-sandbox) after a refusal. Plan commands never change your files and reach the network only through codemeld's
[proxy](#sandboxed-network). They may write only
`/dev/null` and a private temp folder for the session (their `TMPDIR`, which also holds Go's build cache), so
temporary build and test files work while project outputs, module
downloads and `go.mod`/`go.sum` updates still fail. If that folder is moved or replaced during the
session, Plan commands run without it and print a line saying so. A headless run attempts to remove
that folder when it returns and reports a failure; a normal interactive exit, even a clean `/exit`,
skips that cleanup, so the folder can remain. The next Linux launch attempts to remove a recorded
folder whose process is gone only when the recorded inode and birth time prove codemeld
created it, and reports a failure or a folder it cannot prove; a missing record or birth time, a
mismatch or a failed removal leaves the folder behind. Auto edits commands may write the
project (except its `.codemeld` folder), a private temp folder for the session, and the folders
listed in `writable_folders`. Each command reads that list when it starts, so a folder added or
removed mid-session applies from the next command without a restart; a command already running
keeps the folders it started with. That holds only when the project settings file was admitted at
launch (`newWritableFoldersReader` in `internal/bootstrap/blockedpaths.go`); a newly created or
not yet approved project settings file needs a restart and project approval. The list can be
managed from the `/settings` writable folders page (permissions tab, `writable folders` row); the
folder grants on the folders page do not widen what sandboxed commands may write. While the project settings file cannot be read or is invalid,
or any settings file is broken, commands get none of the declared folders, and the next command
after the settings are fixed gets them back. git stops on a global config file it cannot read, so
while `blocked_paths` covers `~/.gitconfig` or `~/.config/git/config`, sandboxed commands get
`GIT_CONFIG_GLOBAL=/dev/null` and git ignores both of those files (`confinement.prepare` in
`internal/bootstrap/confinedrunner.go`). Unblocking only one of them is not enough: git reads them
again only when neither path is covered. `~/.hgrc`, `~/.config/hg/hgrc`, `~/.gitconfig` and
`~/.config/git/config` are in the default `blocked_paths` because they can hold passwords
(`internal/bootstrap/blockeddefaults.go`), so sandboxed hg and git ignore your settings in them. At
an interactive launch codemeld asks once about them when one of them exists, its own entry is in the
global settings file's `blocked_paths`, and `confinement.vcs_user_config` is not set
(`askVCSUserConfig` in `internal/bootstrap/vcsconfig_question.go`). The question names each such
file and warns that allowing it lets every command and the model read it, so any password in it
becomes visible. Answering `y` or `yes`, in any letter case, removes those entries from the global file, and both git entries when
a git file is named, then records `confinement.vcs_user_config: allow`; any other answer changes
nothing and records `block`. An entry in a project settings file, or a blocked folder above the
file, is left alone and still blocks it. Headless runs and launches without a terminal never ask.
Deleting the key brings the question back only while one of these files exists and still has its
own entry in the global file. If a settings write fails, codemeld prints the settings file and the
reason and continues the launch; entries already removed stay removed, the answer may not be
recorded, and a later launch asks again only if an entry is left to remove.

<a id="history-stores"></a>Sandboxed Auto edits shell commands cannot write the Git or Mercurial history
store of a repository at the project root or at a declared `writable_folders` root, including a
worktree's or submodule's `.git` pointer file (`permissions.HistoryStores`, `withHistoryStores` in
`internal/bootstrap/confinedrunner.go`). A history rewrite or a shell `git commit` that writes one
of those stores fails in the sandbox. Only stores present when a command starts are protected for
that command, and a repository nested below one of those roots stays writable, so a rewrite there,
such as `git -C sub rebase main`, runs without asking and can succeed. The version-control tools'
own commands keep write access to the stores (`storesWritable` on the runner
`internal/bootstrap/tooldispatch.go` builds for them).

Sandboxed Plan and Auto edits commands get the environment codemeld was started with, so a tool that finds its files
through a variable, such as mise with `MISE_DATA_DIR` or Go with `GOCACHE`, keeps working. codemeld reads it once, at
startup (`StartTUI`, `HeadlessDriver.Run`), and withholds three kinds of entries (`runner.InheritedEnvironment` in
`internal/runner/childenv.go`): the names codemeld sets itself, `PATH`, `PWD`, `TMPDIR` and `TERM`,
secret-looking names (containing `TOKEN`, `SECRET`,
`PASSWORD`, `API_KEY`, `COOKIE` and similar, ending in `_KEY`, `_PASS` or `_PW`, or starting with
`AWS_`, `GITHUB_`, `CODEMELD_` and similar), and values holding a URL with a username and password
(`scheme://user:password@`). Every other name is inherited, including `HOME`, `GOCACHE`, `SHELL`,
`LANG` and ones that change how programs
load or what they connect to, such as `LD_PRELOAD`, `PYTHONPATH`, `XDG_CONFIG_HOME` and
`SSH_AUTH_SOCK`. codemeld then sets `PATH` to its lookup path, `PWD` to the command's folder,
`TMPDIR` to the session temp folder and `TERM=dumb` (`runner.FixedEnvironment`); in Plan, which can
write nowhere else, it also sets `GOCACHE` to a `go-build` folder in the session temp folder. On the
proxy route codemeld sets
`HTTPS_PROXY`, `HTTP_PROXY`, `https_proxy` and `http_proxy` to its session proxy and `NO_PROXY` and
`no_proxy` to `localhost,127.0.0.1,::1`, replacing inherited values, and drops inherited
`ALL_PROXY` and `all_proxy`; the `GIT_CONFIG_GLOBAL=/dev/null` override described above replaces
an inherited `GIT_CONFIG_GLOBAL` (`confinement.prepare`). A command may set any variable with a
`VAR=value` assignment, these included, and its value replaces the one codemeld or the launch
environment would give (`confinement.prepare`; a command's `TERM` is carried past the sandbox
helper's startup in its policy frame by `confinement.confine`). The sandbox, not the
environment, is the boundary: a saved grant matches only a command with exactly the same
assignments (`matchesDirectSubject` in `internal/permissions/normalize_direct_match.go`), and the
read-only automatic allow skips any stage that sets a variable (`SimpleCompoundStages` in
`internal/permissions/compound.go`, `classifyStrippedSingleStage` in
`internal/permissions/planshell_literal.go`). When each command is prepared in Plan or Auto edits, an inherited value that
names the same folder as codemeld's own temp folder (`os.TempDir()`, after resolving symlinks and a
relative value against the command's working folder) becomes the session temp folder. The sandbox
gives codemeld's temp folder no automatic write grant. In Plan, project entries and
`writable_folders` grant no write access: commands may write `/dev/null` and the private session temp
folder while its identity check succeeds, but not the temp folder it sits in. In Auto edits,
codemeld's temp folder is writable only when an effective declared `writable_folders` entry or a
granted top-level project entry covers it, subject to the blocked and no-write paths; declared
folders grant nothing while settings are degraded (`confinement.policy`). The rewrite applies in both
modes either way. A subfolder, a path list or a value that
does not resolve keeps its inherited value (`namesFolder` in `internal/bootstrap/confinedrunner.go`).
The secret filter is best effort: it looks only at names and URL credentials, so a secret stored
under a name it does not recognise, such as `MYAPP_PW2`, reaches sandboxed Plan and Auto edits commands. A sandboxed command cannot open a network
connection itself, except one a [connect grant or the connect prompt](#connect-grants) allows or one
to a loopback TCP endpoint or a Unix socket it bound itself, but
such a secret can still leave through the command's output (which reaches
the transcript and the model provider), through a destination you approve at the proxy, at the
connect prompt, in `domain_grants` or in `connect_grants`, or through a
program outside the sandbox that watches a folder the command can write.

The secret-looking name list, here and for the commands allowed without asking described next, is a
built-in list (`defaultHiddenEnv` in `internal/runner/childenv.go`) that `confinement.hidden_env` in
the global settings file adds to and removes from:

```yaml
confinement:
  hidden_env:
    hide: [MYAPP_PW2, "*_SEAL"]
    show: [GH_HOST, "TOKENIZER_*"]
```

`hide` hides more names and `show` keeps names visible. Each entry is a variable name matched
without regard to case, in which `*` matches any run of characters, none included; an entry may hold
only letters, digits, `_` and `*`, and any other character fails the settings check at launch
(`schemas/settings.schema.json`). A name matching a `show` entry passes through whole, value
included, even when the built-in list or a `hide` entry also matches it or its value holds a URL
credential (`runner.HiddenEnvRule`); `show` cannot bring back `PATH`, `PWD`, `TMPDIR` and `TERM`. The
key is accepted only in the global settings file: a project or local settings file holding it is
rejected at load (`firstGlobalOnlyViolation` in `internal/config/globalonly.go`), so a repository
cannot un-hide a secret. codemeld reads it once at launch (`newLaunchCache` in
`internal/bootstrap/starttui.go`), so a change takes effect on the next launch. `/settings`, settings
tab, `hidden environment variables` lists which variables are hidden and by which rule, without their
values. On that page `u` unhides and `h` hides the highlighted name by writing `confinement.hidden_env`
in the global settings file, from the next launch. A name kept by your own `show` pattern, a name with
characters other than letters, digits and `_`, and the names codemeld always passes have no action.

<a id="unasked-command-env"></a>In Build, and in Plan or Auto edits without a working sandbox, a command allowed without asking,
because it classified read-only or the [System One check](system-one.md) allowed it, gets its
environment without the secret-looking names and URL-credential values listed above, assignments
on its own command line included (`runner.WithoutSecrets` in `internal/runner/childenv.go`, applied
by `planStages` and `dispatchLiteral` in `internal/dispatch/shell_stages.go` when the decision
carries `WithoutAsking`, set in `internal/permissions/orchestrate.go`). Each process of a pipeline or
`&&`/`;` chain has its own decision, so in `printenv | ./upload.sh` with `./upload.sh` approved at
the prompt, `printenv` prints no secrets; a command run through the shell as written has one
decision for the whole text. A command allowed by a prompt answer, a saved grant,
`declared_commands` or an earlier answer in the same turn keeps codemeld's full environment
(`commandEnv` in `internal/runner/descendants_linux.go`), in Build's sandbox too, so
secret-looking names, `PATH` and `GOCACHE` keep their values. Either way dispatch still removes
`RIPGREP_CONFIG_PATH` as described earlier in this section and gives automatically allowed `hg`,
`jj` and `ps` their own environments (`internal/dispatch/shell_env.go`), and in Build codemeld only
sets `TERM=dumb`, the proxy variables and the `GIT_CONFIG_GLOBAL=/dev/null` override as above,
points a value naming its temp folder at the session temp folder, and sets an unset or empty
`TMPDIR` to it (`confinement.prepareBuild`). Sandboxed Plan and Auto edits commands get the
filtered launch environment described above whatever allowed them, with their own assignments
applied (`confinement.prepare`).
When the launch self-test passed, the `execution_capability` record written when codemeld starts
lists the names withheld from this inherited environment, never their values. `PATH`, `PWD`,
`TMPDIR` or `TERM` can appear there although a Plan or Auto edits command still gets the value
codemeld sets for it. The list does not show
that any command ran sandboxed. The records written by an in-process `/clear`, `/resume`, fork or
compact do not repeat it, because those do not take a new snapshot of the process environment;
for those, read the record written when that codemeld process started.

In Auto edits with valid settings, every sandboxed command runs without asking, and so does a command
saved to [run outside the sandbox](#outside-sandbox-commands) (`autoEditsPosture`). In the sandbox that
covers file deletion such as `rm`, a history rewrite such as `git reset --hard` or
`hg strip`, a command codemeld cannot split, and a script or program it does not recognize, so any
of them can delete or rewrite files inside the writable folders. Version control brings back
committed content only: a deleted file loses its uncommitted edits, and an untracked or ignored
file is gone, the same loss an overwrite causes. If a settings
file breaks after the self-test passed, every sandboxed command asks until it is fixed, and a file
deletion, history rewrite or network program is asked with allow once or deny only
(`exceptionalAuthority`, `internal/bootstrap/promptgate.go`). An approved command still reaches the
network only as described under [Sandboxed network](#sandboxed-network).

<a id="outside-the-sandbox"></a>**Running a command once outside the sandbox.** In Build and Auto edits, when a sandboxed command
fails and the sandbox refused it a network destination or a file, codemeld asks right away, in the same
tool call, whether to run the command again outside the sandbox
(`productionToolDispatcher.Dispatch`, `internal/bootstrap/tooldispatch.go`). A refused read of a
[blocked path](#blocked-paths) also leads to this prompt. codemeld recognizes it from the command's
error text, a line that says "permission denied" or `EACCES` and names the path; a program that does
not name the path in its error is not recognized (`blockedReadsIn`,
`internal/bootstrap/confinedrunner.go`). codemeld does not ask about:

- a read-only command: in Build one that ran without asking as read-only, in Auto edits any command
  codemeld classifies as read-only;
- a child agent's command, in either mode;
- any command in Auto edits while a settings file is broken.

These keep the sandboxed result (`confinedShellRunner.offersOutside`,
`internal/bootstrap/confinedrunner.go`). Plan never asks. The prompt
offers allow once or deny, plus a third choice for a single direct command in an approved project,
and warns that nothing but your user account limits what the command can read, write or reach
(`markOutside`, `internal/bootstrap/promptgate.go`). The prompt's "always run outside the sandbox in
this project" choice saves the command to `.codemeld/settings.local.yaml`, with the scope chooser for
a prefix form, and runs the command again outside; headless runs have no such choice. A saved grant
or an earlier approval of that command does not skip this prompt (`withoutOutsideApprovals`), while
a command saved in `outside_sandbox_commands` runs outside the sandbox in the cases described below.
Otherwise nothing runs outside the sandbox without this prompt: allow once runs the command again,
once, without the sandbox and with codemeld's full environment, secret-looking names included
([details](#unasked-command-env)), and the model gets that run's result; deny keeps the sandboxed result and
tells the model you chose not to run it outside. Nothing is remembered after the tool call, so an
identical run later is sandboxed again (`confinedFailure.forget`). A
[headless run](#headless-runs-codemeld-run) without `--prompt-for-approval` does not ask and returns
the sandboxed result (`HeadlessDriver.Run`, `internal/bootstrap/headless.go`).

<a id="outside-sandbox-commands"></a>**Commands that always run outside the sandbox.** The project's
per-user `.codemeld/settings.local.yaml` can list commands under `outside_sandbox_commands`, for
commands that can never pass in the sandbox, such as a test suite that starts its own sandbox. Each
entry matches like a saved direct command grant, for example `mise run check` or `go test :*`. In
Build and Auto edits, when every command in a shell call matches an entry, the whole call runs outside the sandbox
from its first run. Otherwise codemeld decides for each command: one that matches runs outside only
when it is first in its pipe group (the commands joined by `|`), so it takes no piped input, and
every other command stays sandboxed. In `mise run check | tail -60` only the check runs outside;
`echo x | mise run check` is refused, as described below. A first command given by a relative path stays
sandboxed if its folder resolves differently by the time it runs, as when an earlier command
repointed a symbolic link (`confinement.savedHead`). When a first command that ran outside this way
fails and the last command of its pipe succeeds, the pipe fails with the first command's exit status,
so a following `&&` does not run (`runStagesSequentially`, `internal/dispatch/shell_stages.go`); after
`;` the call's status is that of its last group, as in a shell. A call in which every command matches
keeps the last command's status. A call codemeld hands to the shell whole (redirections, and wrappers
such as `sh`, `bash` or `xargs` as a command) stays sandboxed or is refused, as described below
(`confinement.resolveOutside`, `internal/bootstrap/confinedrunner.go`), with two exceptions: a matching
command followed by `2>&1`, either at the end of the call (`mise run check 2>&1`) or piped onward
(`mise run check 2>&1 | tail -60`), written with a space before `2>&1`, exactly one between it and
`|`, and a space after that `|`. For these two, codemeld reads the list before approval and runs the
call as separate commands under the rules above (`savedMergedStages`,
`internal/dispatch/shell.go`), with the matching command's
stderr sent into its stdout (`runPipeGroup`, `internal/dispatch/shell_stages.go`;
`DirectExecRunner.Exec`, `internal/runner/runner.go`). In Build each command then needs its own approval: an
approval of `mise run check` covers it here too, and an approval saved for the whole line is not
used. Each of these command prompts also shows the whole command (`authorizeStages`,
`internal/dispatch/shell_stages.go`); a later connection or network prompt shows only its
destination. A call with other redirections stays sandboxed or is refused, as described below, and so
does either form when a command in it sets a variable (`X=1`) or needs the shell, such as
`grep ^FAIL`, `cat *.log` or a bare name that is not a program (`savedMergedStages`). Otherwise the two forms differ from a shell as other separately run
commands do: a builtin that also exists as a program, such as `echo`, or `cd` on some systems, runs
as that program (`verifyStagePrograms`, `internal/dispatch/shell_env.go`), and an option wildcard
matching no file is passed as typed (`StageNeedsShell`, `internal/permissions/shellpaths.go`).

In Build and Auto edits, codemeld refuses, before any approval prompt, a call that names a matching command but would
keep it in the sandbox, where it cannot pass; nothing runs, and the refusal names the entry and what to
send instead (`refuseLiteralEntry` and `refusePipedEntry`, `internal/dispatch/shell.go`). It refuses
two cases: a call it hands to the shell whole, other than the two forms above, in which it can still
find the matching command, as in `mise run check 2>&1 | tail -6; echo "EXIT=${PIPESTATUS[0]}"`,
`mise run check 2>/dev/null` or `sh -c 'mise run check'`; and a call in which a matching command
receives piped input and not every command matches, as in `echo x | mise run check`. Run the command
on its own, or as `mise run check 2>&1 | tail -60`: the call then fails with the command's exit status,
so `PIPESTATUS` is not needed. A refused call might have passed in the sandbox, and a saved grant or an
earlier approval of that call does not avoid the refusal. Codemeld does not look inside a redirection
to a file, a command substitution, a wrapper such as `sh`, `bash` or `xargs` used as one of the
commands, or a command that sets a variable inside a compound, so such a call stays sandboxed without
a refusal, as in `mise run check > out.log 2>&1` or `mise run check | sh`.

The list is read only from that file, only when project approval admitted the project's settings at
launch, and is re-read when the file changes (`newWritableFoldersReader` and
`writableFoldersReader.outsideSandboxEntries`, `internal/bootstrap/blockedpaths.go`). A list in the
committed `.codemeld/settings.yaml` is ignored, so a repository cannot make its own commands skip the
sandbox through that file; the global settings file refuses the key
(`rejectGlobalOutsideSandboxCommands`, `internal/config/load.go`). It changes nothing in Plan.
In Build it never approves a command: each still needs its ordinary approval. In Auto edits the saved
entry is the approval: the command runs outside the sandbox from its first run without asking
(`autoEditsPosture`, `internal/permissions/orchestrate.go`), and can then change anything your account
can. Auto edits can also change project files without asking, so a saved `mise run check` runs whatever
the project's tasks and tests contain at that moment. The command gets the environment it gets in Build:
codemeld's full environment, secret-looking names included, unless it is read-only
([details](#unasked-command-env)). While a settings file is broken, Auto edits ignores the list: the
command asks and stays sandboxed (`confinement.honorsSavedOutside`,
`internal/bootstrap/confinedrunner.go`). Unattended `codemeld run` (`HeadlessDriver.Run`,
`internal/bootstrap/headless.go`) and child agents (`generalAgentBinding.deps`,
`internal/bootstrap/tooldispatch.go`) follow the rule of the mode they run in. The command's stderr, and its `tool_exec_end` record, begin with `codemeld: ran outside the
sandbox: matches outside_sandbox_commands entry "<entry>" in .codemeld/settings.local.yaml`
(`outsideEntryNote`, `internal/bootstrap/tooldispatch_shell.go`). `/settings` lists the saved entries
in `.codemeld/settings.local.yaml` at the end of the commands and tools page on the permissions tab, marking invalid ones,
and `r` removes the selected entry from that file (`newSettingsDeps`, `internal/bootstrap/starttui.go`).

<a id="sandboxed-network"></a>**Sandboxed network.** A sandboxed command reaches
the network only through codemeld's session proxy, or in Build and Auto edits through a
[direct connection](#connect-grants) a connect grant or the connect prompt allows or to a loopback
TCP endpoint the command bound itself, whatever the program's name: `curl`, `git fetch` over HTTPS, `go mod download` and an unknown script are treated
alike. In Build the command itself still needs its ordinary approval first; approving a
destination does not approve the command. The proxy decides each
destination, a host and port, on its own. It admits one that this session already approved or that a
saved grant covers, and otherwise asks:

- **allow this once**: this connection; the next one to that host and port asks again.
- **allow for this session**: this host and port until codemeld exits.
- **allow in this project**: saves the host and port in the project's
  `.codemeld/settings.local.yaml`. Offered only in an approved project.
- **allow everywhere — global settings**: saves the host and port in
  `~/.codemeld/global/settings.yaml` for every project. Offered only in the terminal UI.
- **deny**: refuses this connection only, and the turn goes on: the command sees the refusal, and
  the model may try something else, which asks again. Unlike a deny at the
  [connect prompt](#connect-grants), which is recorded, it is not recorded in the session.

The proxy connects only to public internet addresses that are not this machine's own, even for an
approved or saved destination; loopback and local-network addresses are refused. A connect grant or
connect-prompt approval for an `IP:port`, such as `127.0.0.1:5432`, is a direct connection that does
not use the proxy, so it can reach this machine or the local network. When a command
fails, its output ends with a `codemeld: network refused: <host>:<port> (<reason>)` line for each
refused destination, with the socket path in place of `<host>:<port>` for a Unix socket; an
identical line is printed once, and a refusal whose destination codemeld does not know prints no
line, nor does a connection refused while codemeld is stopping its connection check at the end of the
command's run (`Broker.handle` in `internal/enforce/broker_linux.go`). It shows as many as fit the output limit, then a count of any left out if that
fits too, then codemeld's general note about the sandbox (`confinedFailureOf`,
`internal/bootstrap/confinedrunner.go`). Only tools that use `HTTPS_PROXY` or `HTTP_PROXY`, or are
set up to tunnel through an HTTP proxy, get network through it: ordinary SSH does not go through the
proxy, so a sandboxed `ssh`, `scp` or SSH-URL `git` connection fails unless a connect grant or the
connect prompt allows the `IP:port` it connects to. An SSH client set up
to tunnel through an HTTP proxy, for example with a `ProxyCommand`, can reach an approved host and
port. When no destination was refused and there is room, the
failure note says this instead of listing destinations. If the launch self-test's network check does not pass, sandboxed commands get no network at
all. File deletion and history-rewrite rules are not changed by any of this. Hosts
without the sandbox do not use the proxy: an allowed command there has your account's full network
access.

Saved grants are the `domain_grants` key, a list of exact host and port pairs:

```yaml
domain_grants:
  - host: api.example.com
    port: 443
```

codemeld reads it from `~/.codemeld/global/settings.yaml` and the project's
`.codemeld/settings.local.yaml`, and ignores it in the committed `.codemeld/settings.yaml`, so a
repository cannot grant itself a destination. There are no wildcards and no default port. To revoke a
saved grant, delete its entry from the file. Grants are read once when the session starts: an entry
added or removed by hand takes effect in the next session, and removing one does not undo this
session's copy or an approval already given for the session.

<a id="connect-grants"></a>**Direct connections.** In Build and Auto edits, when the launch self-test's
connection check also passed (`connectSelfTest` in `internal/enforce/capability.go`,
`launchConfinement` in `internal/bootstrap/starttui.go`), codemeld checks every connection a
sandboxed command opens itself (`ConnectRules` in `internal/enforce/broker_linux.go`). Plan commands
never get this. A TCP connection is allowed when it goes to the session proxy or to an endpoint a
connect grant names; a Unix socket connection is allowed when a connect grant names that socket.
When the listening check passed too (`fullSelfTest` in `internal/enforce/capability.go`), a command
can bind and listen on a loopback TCP port or a Unix socket inside its write roots (`bindOrListen` in
`internal/enforce/broker_connect_linux.go`), and a connection to a TCP endpoint or a Unix socket the same command bound is
allowed without a prompt (`own listener`); otherwise bind and listen are refused (`seccompFilterFor`
in `internal/enforce/seccomp_linux.go`). A Unix socket counts as the command's own only while the
socket file is the one it bound, recognized by the socket's kernel cookie and the file's device and
inode, and a socket that is always refused stays refused (`ownUnixDest` in
`internal/enforce/broker_connect_linux.go`); a socket file another program put in its place is not
admitted. The own TCP port allowance lasts for the rest of the command: if the command closes its listener and another
program takes the same port, a connection to that port is still allowed without a prompt. Anything
else asks at the connect prompt, in the terminal
UI and in a headless run with `--prompt-for-approval`:

- **allow this once**: this connection only.
- **allow for this session**: the same `IP:port`, or the same socket file, until codemeld exits. A
  socket re-created at the same path asks again.
- **deny**: refuses this connection only; the command sees the refusal and the turn goes on. The
  denial is recorded in the session.

No choice saves a grant. A headless run without `--prompt-for-approval` and a command run by a child
agent are not asked: the connection is refused. A connection that is neither TCP nor to a Unix
socket path, such as UDP, and one whose destination codemeld cannot inspect or resolve, is refused
without asking. For a shell command or a version-control tool action, each connection decision
codemeld answered with this check on the command's own connections is written to the active session
(`recordConnectDecisions`, called by `confinedShellRunner.Exec` and `confinedRunner.Exec` in
`internal/bootstrap/confinedrunner.go`), with repeats within one sandboxed run counted in one entry
(`Broker.record` in `internal/enforce/broker_linux.go`); see
[Sessions](sessions.md). Not written are every decision in Plan, where codemeld only lets
connections reach the session proxy and keeps no decision records (`policy` sets
`enforce.BrokerSlice` in `internal/bootstrap/confinedrunner.go`, and `attachBroker` in
`internal/bootstrap/confinedrunner_broker_linux.go` gives `ConnectRules` only to
`enforce.BrokerConnect` and `enforce.BrokerFull`), a reply sent after codemeld began stopping the check at the end of the command's run
(`Broker.handle` in `internal/enforce/broker_linux.go`), refusals
the sandbox filter makes before codemeld sees the call, such as creating a UDP socket
(`seccompFilterFor` in `internal/enforce/seccomp_linux.go`), a decision whose reply could not reach
the command, for example because the call was interrupted (`Broker.handle` in
`internal/enforce/broker_linux.go`), bind and listen decisions, and every decision when no session
is active (`recordConnectDecisions` in `internal/bootstrap/confinedrunner.go`).

Some Unix sockets are always denied: no prompt, and no grant opens them (`denyListPaths` in
`internal/enforce/denylist_linux.go`). They are the systemd user manager
(`/run/user/<uid>/systemd/private`), the D-Bus buses (`/run/user/<uid>/bus`,
`/run/dbus/system_bus_socket` and any socket path in `DBUS_SESSION_BUS_ADDRESS`), Docker
(`/run/docker.sock`, `/run/user/<uid>/docker.sock`), the SSH agent named by `SSH_AUTH_SOCK`,
gpg-agent (`/run/user/<uid>/gnupg/S.*`), and every abstract Unix address. The variables are read
from codemeld's own environment. The check compares the socket file itself, so another path or link
to the same socket is denied too.

Connect grants are the `connect_grants` key, a list of destinations:

```yaml
connect_grants:
  - 127.0.0.1:5432
  - /run/postgresql/.s.PGSQL.5432
```

Each entry is a TCP endpoint written `IP:port` (IPv6 in brackets), with no host names, or an
absolute Unix socket path (`parseConnectGrants` in `internal/config/cache.go`). codemeld reads it
from the same two files as `domain_grants`, combines both lists, and ignores it in the committed
`.codemeld/settings.yaml`. Grants are read once when the session starts and are added or removed
only by editing the file. A socket grant works only when its path, followed through any links, leads
to the very socket the command connects to and no step of it is, or is inside, one of the command's
write roots or its temp folder, including a read-only exception inside a write root (`pathGrant`);
otherwise the connection asks as if there were no grant.

**Without the sandbox** (a host where the self-test did not pass) a command runs with
your account's full authority once it is allowed. Plan refuses every command that is not proven
read-only, unless the opt-in [System One check](system-one.md) allows that one run (`planPosture`,
`internal/permissions/orchestrate.go`).

**Version-control tools.** codemeld's structured version-control actions run without asking
when they are read-only and come from a source codemeld trusts: its built-in templates, a copy
whose actions run exactly the built-in commands, or a global template that runs exactly the
built-in read-only command. For a copy, comments, blank lines, quoting and key order do not
matter; a changed argument, an added `cwd` or `class`, or an added or missing action makes it a
customized template (`matchesBuiltinReference` in `internal/vcs/template.go`). A
repository's own `.codemeld/vcs` templates can never mark an action read-only.

<a id="vcs-write-actions"></a>In Auto edits with the sandbox on and no settings file broken, the
version-control write actions (add, commit, amend, restore a file, create or switch a branch,
stash and stash pop) also run without asking when their template is product-authored: codemeld's
embedded built-in or a copy whose actions run exactly the built-in commands
(`ActionTool.routineWrite` in `internal/vcs/tool.go`, `sandboxedVCSWrite` in
`internal/permissions/orchestrate.go`). A customized global or project template gets no such
approval: its write actions still ask unless a saved approval covers them. The built-in Git and
Mercurial templates offer amend (`internal/vcs/builtin/git.yaml`, `hg.yaml`). In every mode, amend
is refused once the last commit has left this machine: in Mercurial when its phase is not draft or
secret, in Git when a remote-tracking branch contains it, and whenever that check cannot run
(`ActionTool.checkAmend` in `internal/vcs/tool.go`).

A version-control action that runs without asking, read-only or one of the Auto edits write actions
above, gets its environment without the [secret-looking names and URL-credential
values](#unasked-command-env) that shell commands allowed without asking lose, in every mode and with
or without the sandbox (`runner.WithoutSecrets`, applied by `invokeResolvedCWD` in
`internal/vcs/invoke.go` when the decision `dispatch.InvokeDecided` passes carries `WithoutAsking`). A
program the repository's own configuration starts during the action, such as a Git filter or a
Mercurial hook, inherits that reduced environment. In Build, or in any mode without the sandbox, an
action approved at the prompt or by a saved approval keeps codemeld's full environment, as an approved
shell command does. Sandboxed Plan and Auto edits actions get the filtered launch environment
described above whatever allowed them (`confinement.prepare`). codemeld's own checks around an
action, the protected-file check, the branch and file checks and amend's check, always run with the
reduced environment (`ActionTool.execQueryIn` in `internal/vcs/tool.go`).

## Web access

`web_search` and `web_fetch` never run without your approval, in any mode, and approving one never
approves the other.

A search is approved once for all projects. Its prompt offers, in this order
(`searchOptionsInOrder` in `internal/tui/prompt.go`, `renderSearch` in
`internal/bootstrap/headlessprompt.go`):

- **Deny**: refuses this request only; the next search asks again.
- **Allow across all projects**: saves `web_search` at `mcp.exa.ai` permanently in
  `~/.codemeld/global/settings.yaml`. Later sessions in every approved project then search without
  asking. You can revoke it in `/settings`.

In the terminal UI *Deny* is selected at first, so Enter, Esc and `d` all deny. To allow, move to
*Allow across all projects* and press Enter, or click it; no letter or number key allows it. In a
headless run with `--prompt-for-approval`, type the line `Allow across all projects` exactly, with the
same capital letters, and press Enter; any other answer, or input that ends before the Enter, denies
the request (`promptSearch` in `internal/bootstrap/headlessprompt.go`).

`web_search` is blocked in an [unapproved project](#project-approval-for-cloned-repositories): codemeld
does not ask, and an approval you saved elsewhere does not count there (`Authorize` in
`internal/bootstrap/authdeps.go` and `internal/bootstrap/headless.go`). A `web_search` approval left in
a project's settings by an earlier version is ignored, so the first search asks again
(`isSearchGrant` in `internal/permissions/matcher.go`). If the approval cannot be saved, the turn or
headless run ends with one error, nothing is searched, and codemeld does not use a session or project
approval instead (`applySearchOutcome` in `internal/permissions/orchestrate.go`). If the save fails
only after the file was replaced, the approval stays in the file and later sessions use it
(`WriteAtomicReplaceAt` in `internal/fsutil/atomic.go`).

A `web_fetch` call needs an answer at the prompt or an approval for that exact host, for this session
or saved in the project. Every connection to a nonstandard port requires a fresh one-time answer,
including a redirect hop to one, unless the hop stays on the same host, scheme and port as the hop before it; a
redirect that changes scheme or port also requires one (`admit` in `internal/webresearch/fetch.go`).
An initial HTTP URL on its standard port follows host/tool approval rules, with an HTTPS
attempt first.
When web research is enabled, the tools are offered to the model in every mode, Plan included
(`advertisedTools` in `internal/bootstrap/starttui.go`); being offered is not an approval.
Enabling the tools or adding an Exa key is not an approval. A search reaches only `mcp.exa.ai`
and never opens the pages it lists; reading one is a separate `web_fetch` the model must ask for.
`web_fetch` checks every redirect hop on its own host, and refuses loopback, private-network,
cloud-metadata and this machine's own addresses even for an approved host. When it cannot read this
machine's own addresses, it refuses every address.

## MCP tool calls

A tool from an MCP server, named `mcp__<server>__<tool>`, can send data off the machine, so every
call asks unless a session or saved approval covers it, in every mode. No mode, read-only rule or
[System One check](system-one.md) allows one (`resolveWithoutPrompt` in
`internal/permissions/orchestrate.go`). The prompt shows the server, its address (`Remote:`) or
command (`Local:`), the tool and the call's arguments as JSON, cut after 8,192 bytes
(`mcpPromptDisplay` in `internal/dispatch/tool.go`). The choices, in order (`mcpPromptOptions` in
`internal/tui/prompt.go`):

- **allow this once**: runs this call only; the next identical call asks again.
- **deny**: refuses the call, and an identical call in the same turn is refused without asking.
- **allow for this session**: kept in memory until codemeld exits.
- **allow this tool in this project**: saved as `kind: tool`, `grant_kind: project`,
  `subject: mcp__<id>__<tool>` in `.codemeld/settings.local.yaml`, where `<id>` is the `id` of the
  server's entry.
- **allow every tool from `<server>` in this project**: saved the same way with
  `subject: mcp__<id>__*`, which covers every tool that server offers now or later.

The prompt shows the server's name, but saved and session approvals are matched by its id
(`Tool.PermissionSubject` in `internal/mcphost/call.go`), so a server whose name changes keeps its
approvals, and a new server that reuses an old server's id gets any of the old server's tool
permissions still saved (`mcpGrantMatches` in `internal/permissions/matcher.go`). Removing a server
on the MCP page, and the startup cleanup in an approved project, normally delete them
(`mcpPage.remove` in `internal/bootstrap/mcpdeps.go`, `forgetUndeclaredMCPServers` in
`internal/bootstrap/mcpapproval.go`).

There is no folder or global choice for an MCP tool (`checkGrantLifetime` in
`internal/permissions/orchestrate.go`), and the two project choices are not offered in an untrusted
project (`mcpPromptOptions`). `codemeld run --prompt-for-approval` offers the same five choices
in the terminal, three when the project is not trusted (`renderMCP` in
`internal/bootstrap/headlessprompt_mcp.go`). `/settings`
does not offer to share these approvals into `.codemeld/settings.yaml`
(`settingsPickerSession.shareable` in `internal/tui/picker_settings.go`).

A saved MCP grant counts only from the project's `.codemeld/settings.local.yaml`. The same entry in
the committed `.codemeld/settings.yaml` passes validation (`ValidateProjectSettingsBytes` in
`internal/config/load.go`) but is ignored: it grants nothing and does not appear in `/settings`
(`composePermissions` and `LayerPermissions` in `internal/config/compose.go`), so a cloned
repository cannot pre-approve MCP tool calls. In the global settings file, an MCP grant stops
codemeld from starting, with an error that names the file, the entry's position and the tool
(`rejectGlobalMCPGrants` in `internal/config/load.go`).

Removing a server on the [MCP page](mcp.md#the-mcp-page) deletes its saved and session tool
permissions and its approval with it (`mcpPage.remove` in `internal/bootstrap/mcpdeps.go`). In a
project you approved, a server that is no longer declared in either project settings file when
codemeld starts, for example because a pulled change removed it from `.codemeld/settings.yaml`,
loses its saved tool permissions and its approval the same way (`forgetUndeclaredMCPServers` in
`internal/bootstrap/mcpapproval.go`, run only when `vcsTemplatesApproved` holds in
`internal/bootstrap/orchestrate.go`). In both places, a deletion that fails is reported in a
notice. A failure before the file is replaced leaves the permission or approval saved; a failure
after it, while syncing the folder, means the file may already have changed and the permission or
approval may no longer be saved (`WriteAtomicReplaceAt` in `internal/fsutil/atomic.go`).

## Headless runs: `codemeld run`

A headless run has nobody to ask, so it is fail-closed: a call that no saved approval, mode rule,
or sandbox allows is denied, the model is told, and the run continues. Plan's refusals apply as in
the terminal UI. At the end, the run prints which requests were denied and how to approve them.
The one exception is the opt-in [System One check](system-one.md): in Plan and Auto edits, after
codemeld's structural checks, it can allow one run of a shell command a model judged read-only,
with no approval saved and nothing kept for the turn. When it does not allow the command, the
denial stays, and any failure or pause note is added to its reason
(`internal/bootstrap/headless.go`).

- `--prompt-for-approval` asks on the terminal instead of denying. It needs a terminal on stdin and
  exits before starting without one. Its choices are a first allow choice, deny, allow for this
  session, and allow in this project (offered only for an approved project), for tool, `web_fetch` and
  [network](#sandboxed-network) prompts alike, except a fresh-confirmation web request. The first choice is *allow in this folder for this
  run* for a tool or command (*allow this once* for a delete or a move and for the other
  asked-every-time cases under [Approving a request](#approving-a-request)), *allow this host for this
  run* for `web_fetch`, and *allow once* for network access. A [web](#web-access) request that needs a
  fresh confirmation offers only *allow this once* and *deny*. A `web_search` prompt offers
  *Deny* and *Allow across all projects* instead, and that is the only global approval a headless run
  can save; the network prompt's *allow everywhere* is terminal-UI only. The [connect prompt](#connect-grants) offers only
  allow once, deny and allow for this session.
- Without `--prompt-for-approval`, a sandboxed command's connection to a destination that no saved
  grant or session approval covers is refused.
- `--files-authorized <path>` and `--files-authorized-delete <path>` (repeat each once per path)
  name the only files the run may create or edit, and delete. With either flag set, nothing else
  can approve a file change, not a saved approval, a mode, or a prompt; making a folder or moving a
  file is not allowed at all. Plan still refuses the change. These flags cover codemeld's file tools
  only, not what a shell command writes. A path written inside the launch folder that resolves
  outside it through a symlink stops the run before it starts; for `--files-authorized-delete` only
  a symlinked parent folder counts, since declaring a symlink means removing the link
  (`ResolveDeclaredScopes` in `internal/filetools/resolve.go`).

## What the model is told

Every turn starts with one system message: codemeld's instructions for the active mode (plus notes
for some models), a description of the environment, and the `AGENTS.md` files successfully loaded under the
launch's instruction-file selection and size/readability limits (the global one and those from the
filesystem root down to the launch folder). A `/compact` summary is
sent as a user message marked as reference material, never as part of the system message, so text
copied into a summary gains no authority.

An `AGENTS.md` found on the walk from the filesystem root to the launch folder that is itself a
symbolic link stops the launch, unless the global settings file sets
`confinement.auto_read_links: follow`. The message names the file, says whether `follow` would load
it, and gives four ways forward: replace it with a real file, set the setting, launch with
`--agents-file`, or launch with `--no-agents` (`loadAgentInstructions` in
`internal/bootstrap/orchestrate.go`). With `follow`, codemeld reads the file the link leads to,
unless it is inside a blocked path. A linked folder above `AGENTS.md` does not count. The global `AGENTS.md` and the
`--agents-file` file follow links under both values (`LoadAgentInstructions` in
`internal/agentinstr/load.go`).
