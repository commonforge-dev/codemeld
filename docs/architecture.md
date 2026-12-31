# codemeld architecture

How codemeld is put together and the rules a change must keep. Planned work is in
[`ROADMAP.md`](../ROADMAP.md), the reasons behind bigger choices in [`RATIONALE.md`](RATIONALE.md),
and what codemeld asks before acting in [Permissions](approvals.md).

## Overview

codemeld is a terminal coding assistant shipped as one static Go binary. Its main parts, under
`internal/`:

- **Startup** (`cli`, `bootstrap`): parses the command line, loads settings, resolves the sandbox,
  opens the session, and wires the terminal UI (`tui`) or a headless run to the same turn loop.
- **Turn loop** (`turn`, `agent`, `agentinstr`): builds each request, streams the reply, runs tools.
- **Providers** (`provider`, `model`, `openaiauth`): talk to the model providers, discover their
  model lists, hold the active model selection, and run the ChatGPT login.
- **Tools** (`tools`, `dispatch`, `filetools`, `vcs`, `webresearch`, `subagent`): the file, shell,
  version-control, web and child-agent tools the model can call.
- **Permissions** (`permissions`, `trust`, `securitystate`): decide whether a tool call runs, asks,
  or is refused; project approval; protection of codemeld's own settings files.
- **Commands and sandbox** (`runner`, `enforce`): `runner` runs every command except three: the
  clipboard image helper (`runClipboardHelper` in `tui`), the processes the startup self-test
  starts (`startHelperProcess` in `enforce`), and approved local MCP server programs (`startLocal`
  in `internal/mcphost/stdio.go`); `enforce` holds the Linux sandbox helper and the
  startup self-test.
- **Sessions and settings** (`sessions`, `config`): the per-session log and the YAML settings files.

## Platform Support

- **Linux** is the tested target and the only one where shell commands can run sandboxed (amd64
  and arm64). The local gate, `mise run check`, runs lint, the test suite and static checks; there
  is no hosted CI.
- **macOS and FreeBSD** build, but nothing is tested there.
- **Windows** is not supported: shared filesystem and locking code uses Unix-only system calls, so
  codemeld does not compile for it.

## Per-OS Gates

A feature that cannot work the same way on Linux, macOS and FreeBSD must have a fallback or a row
in this table. The table is not a list of every OS-specific code path: a package missing from it
may still have per-OS code. The Windows column describes code paths only.

| Feature | Mechanism | Linux | FreeBSD | macOS | Windows (code path only; does not build) | Notes |
|---|---|---|---|---|---|---|
| Advisory file locking (settings + session sidecars) | `gofrs/flock` over a dedicated `.lock` sidecar | ✅ `flock(2)` | ✅ `flock(2)` | ✅ `flock(2)` | — | The library supports Windows (`LockFileEx`), but codemeld opens the sidecar with Unix-only calls; see [`internal/locks/flock.go`](../internal/locks/flock.go). |
| Config-file permission warning (mode broader than `0600`) | `runtime.GOOS == "windows"` check (`isWindows`) | ✅ warns | ✅ warns | ✅ warns | ⚪ suppressed | Windows lacks POSIX mode bits, so the code suppresses the warning there (`internal/config/load.go`). The warning names both provider API keys and ChatGPT session tokens, since the global settings file can hold both in plain text. |
| OpenAI ChatGPT auth storage (login + `auth.openai-chatgpt` state) | Same global settings file and login flow on every target; no OS keychain | ✅ | ✅ | ✅ | — | Uniform, **no platform gate**: the session is stored in plain text under `auth.openai-chatgpt` in `~/.codemeld/global/settings.yaml` at mode `0600`. Browser login falls back to a device code when the local listener cannot bind, a host condition, not an OS gate. |
| Path handling / case-sensitivity | `path/filepath`; ordinary OS lookups with no case folding | ✅ | ✅ | ✅ | — | Filesystem lookup follows OS behavior; blocked/writable matching folds case on macOS/Windows, and the scheduler conservatively folds write targets on every OS (`internal/permissions/writable_folders.go`, `internal/permissions/blockedpaths.go`). |
| Installing and uninstalling skills in `/skills` | `openat2`, which opens files and folders without following links or crossing mounts (`openBeneathSyscall` in `internal/skills`) | ✅ | ⛔ refused | ⛔ refused | — | Outside Linux, `openBeneathSyscall` always returns an error ([`internal/skills/uninstall_other.go`](../internal/skills/uninstall_other.go)). Installing from a folder or from GitHub is refused at the review (`PreparePublish`): codemeld has already read or downloaded the source, but no skill can be selected. Uninstalling is refused before the confirm screen (`PrepareUninstall`). |
| Sandbox opt-out or alternative backend | none, by design | ⚪ | ⚪ | ⚪ | ⚪ | The sandbox in the last row is mandatory: no setting, flag, or environment variable turns it off, there is no no-op backend, and no failure is ever shown as `constrained`. |
| Escaped-descendant cleanup on command cancel or timeout | Process-group `SIGKILL`; on Linux also a `/proc` scan for same-user descendants by parent chain and by the runner-owned `CODEMELD_RUN_ID` environment marker | ✅ group kill, then escaped descendants found by parent chain or marker | ⚪ group kill only, no marker | ⚪ group kill only, no marker | — | Best-effort, not a containment boundary: a process that removed the marker and was already reparented, or whose `/proc/<pid>/environ` is unreadable, survives. Bounded output collection after the command's root exits is uniform and needs no row ([`internal/runner/descendants_linux.go`](../internal/runner/descendants_linux.go)). |
| Confined shell execution (Plan and Auto edits) | Landlock ABI ≥ 3, seccomp, `no_new_privs`, and resource limits, applied by a re-exec helper and admitted only by the startup self-test | ✅ amd64 and arm64, when the self-test passes on that host | ⛔ `refused` | ⛔ `refused` | ⛔ `refused` | Any other Linux architecture, a Landlock ABI below 3 (kernels before 6.2), or a failed self-test leg also resolves `refused` with a reason. A `refused` host keeps ordinary unconfined permission behavior, including Plan's refusals. See [Execution capability](#execution-capability). |

Legend: ✅ supported · ⚪ intentionally inactive · ⛔ no enforceable mechanism, resolves `refused` ·
— codemeld does not build for Windows, so the feature does not exist there.

## Execution capability

The execution capability is resolved at startup and recorded in the session log:
**`constrained`** when the host is Linux amd64 or arm64 and every leg of the base startup self-test
passed, otherwise **`refused`** with a reason. The chained follow-on tests (slice, connect, full)
only decide which network and listening abilities a command gets; their failure does not make the
capability `refused` (`resolveLinux` in `internal/enforce/capability.go`). While a settings file is broken the recorded value
is `refused`, and it returns when the file is fixed. There is no toggle and no no-op backend.

### The boundary

A sandboxed command starts as codemeld's own binary running a hidden helper. The helper reads its
policy from its stdin (never the command line, which other processes can read), sets resource
limits and `no_new_privs`, applies a Landlock ruleset (Landlock ABI 3 or newer) and a seccomp
filter, then becomes the command. Everything the command starts inherits the restrictions, and
none can be removed. In Plan and Auto edits, the command sees codemeld's launch environment minus
secret-looking names and values carrying a URL credential (`runner.InheritedEnvironment`), so
`HOME`, `GOCACHE`, `SHELL`, `LANG` and the rest pass through unchanged. codemeld sets only `PATH`,
`PWD`, `TMPDIR` (the session temp folder) and `TERM=dumb` (`runner.FixedEnvironment`), plus
`GOCACHE` in the temp folder in Plan, the proxy variables on the proxy route and
`GIT_CONFIG_GLOBAL=/dev/null` when a global git config is blocked (`confinement.prepare`). A
command may set any variable; its own assignment replaces the value codemeld or the launch
environment would give. A command's `TERM` reaches it through the sandbox helper's policy frame (`enforce.Policy.Term`),
because the helper's startup looks `TERM` up with `infocmp` before the sandbox applies
(`confinement.confine`, `enforce.RunHelper`). An inherited value that
resolves to the same folder as codemeld's own temp folder (`os.TempDir()`) is replaced with the
session temp folder (`namesFolder`), and this holds whatever allowed the command. In Build, and in
Plan or Auto edits without a working sandbox, a command allowed without asking (read-only, or by
the System One check) gets its environment without secret-looking names and URL-credential values
(`runner.WithoutSecrets`, applied per process by `planStages` and `dispatchLiteral` in
`internal/dispatch/shell_stages.go` when `permissions.Decision.WithoutAsking` is set). Both
filters use one secret-looking name test (`runner.HiddenEnvRule`): the built-in list
(`defaultHiddenEnv`) plus `confinement.hidden_env` from the global settings file, installed at
launch by `newLaunchCache` (`runner.SetHiddenEnv`). A Build
command allowed by a prompt answer, a saved grant, `declared_commands` or an earlier answer in the
same turn instead keeps codemeld's full environment,
secret-looking names, `PATH` and `GOCACHE` included: only `TERM=dumb`, the proxy variables, the
`GIT_CONFIG_GLOBAL=/dev/null` override and the temp folder rewrite apply, and an unset or empty
`TMPDIR` becomes the session temp folder (`confinement.prepareBuild`); dispatch still removes
`RIPGREP_CONFIG_PATH` by default (from a command run through the shell as written, an `rg` command
and a command with leading assignments, except where the command clears or is given its own
environment), and gives automatically allowed `hg`, `jj` and `ps` their own environments
(`internal/dispatch/shell.go`).

- **Files.** Reads are allowed everywhere except the blocked paths, which always include
  `~/.codemeld`; the one exception is `~/.codemeld/skills`, readable under the conditions in
  [Global skills and the sandbox](skills.md#global-skills-and-the-sandbox)
  (`skillsReadRoots`). Plan may write only `/dev/null` and the session's private temp folder, and
  only while that folder is still the one codemeld created: the policy carries its device and inode
  numbers, and the helper grants it through a handle it opened and checked (`applyLandlock`). Auto edits may write each top-level entry of the
  project except `.codemeld` (skipping an entry that resolves outside the project, to the project
  itself, into `.codemeld`, or nowhere), the session's private temp folder (given to the command
  as `TMPDIR`; a headless run attempts to remove it when it returns and reports a failure, a
  normal interactive exit, even a clean `/exit`, skips that cleanup, and the next Linux launch
  attempts to remove a recorded folder whose process is gone only when the recorded inode
  and birth time prove codemeld created it, reporting a failure or a folder it cannot prove, so the
  folder can remain), and declared `writable_folders`. Blocked
  paths, the `.codemeld` folders and, for shell commands, the version history stores below are
  carved out of every write root, and `/dev/shm` itself is never writable. codemeld adds no other temporary write grant: `/tmp` and the `$TMPDIR` codemeld
  was launched with are writable only when an effective declared `writable_folders` entry covers
  where they resolve, or when they resolve inside a granted top-level project entry.
- **Version history.** In Auto edits, sandboxed shell commands, a child agent's included, cannot write the
  history store of a repository at the project root or at a declared `writable_folders` root:
  its `.git` or `.hg` folder, the gitdir and `commondir` folders a `.git` pointer file names (a
  worktree or submodule), an hg share's `sharedpath` folder, the `.git` pointer file itself, and a
  `.git` or `.hg` symlink (`permissions.HistoryStores`). A store outside every write root gets no
  entry (`withHistoryStores` in `internal/bootstrap/confinedrunner.go`). A marker naming a missing
  or invalid store stops the shell command before it starts. A nested repository below one of
  those roots stays writable, and a repository created or repointed after a command starts is not
  protected for that command. The version-control tools' commands keep write access to the
  stores (`storesWritable` on the runner `internal/bootstrap/tooldispatch.go` builds for them), so
  built-in commits still work.
- **Nested write roots.** A write root that another write root's grant already covers (for
  example, a private temp folder inside a declared writable folder) is never granted on its own,
  so replacing it with a symlink gives commands no access to the symlink's target. A declared
  folder under `/dev/shm` is not covered by `/dev` or `/dev/shm`, since `/dev/shm` is carved out
  of them, so it keeps its own grant; its parent stays unwritable (`outerRoots` in
  `internal/enforce/landlock_linux.go`).
- **Network.** Without the proxy route, a sandboxed command cannot create a socket that reaches
  another process: the one socket it may create is a Unix stream or seqpacket socket pair, whose ends connect only to each
  other; datagram pairs are denied, with the same pair rule in every seccomp filter
  (`seccompFilterFor` in `internal/enforce/seccomp_linux.go`). When the launch self-test's network
  check passes, Plan, Auto edits and Build commands may also create TCP sockets, and every `connect()`
  pauses for codemeld, which makes the connection itself (`internal/enforce/broker_connect_linux.go`). What
  it admits depends on the broker mode: `slice` admits only the session proxy; `connect` also admits
  a TCP endpoint or Unix socket a connect grant or the connect prompt allows (`ConnectRules`);
  `full` also lets the command bind and listen on a loopback TCP port or a Unix socket inside its
  write roots (`bindOrListen`), and admits without a prompt a connection to a TCP endpoint or Unix
  socket the same command bound. Plan always gets `slice`; Auto edits and Build get `full`, `connect` or `slice`, the furthest
  of the chained self-tests that passed (`launchConfinement` in `internal/bootstrap/starttui.go`,
  `confinement.policy` in `internal/bootstrap/confinedrunner.go`). The
  proxy asks per destination, admits saved `domain_grants`, and connects only to public addresses
  that are not this machine's ([Sandboxed network](approvals.md#sandboxed-network)).
- **Self-test.** At startup the helper runs against a scratch folder and checks each property from
  inside: writes, protected reads, sockets, process, namespace and metadata calls, and the fixed
  environment, which this leg checks against the fixed table alone, never the launch environment
  (`runLeg` in `internal/enforce/selftest.go`). Each denied case first runs unrestricted, to tell a host that already denies it from
  a broken boundary. Any unexpected result resolves `refused` naming the leg.

### What the capability authorizes

On a `constrained` host, the sandbox is the authorization for Plan and Auto edits shell commands:
they run inside it with no ordinary prompt, and nothing is saved. One exception is a command the user
saved in [`outside_sandbox_commands`](approvals.md#outside-sandbox-commands): in Auto edits with valid
settings, the saved entry is the authorization and the command runs outside the sandbox with no prompt
(`autoEditsPosture`, `confinement.honorsSavedOutside`). The same boundary wraps the
commands of the version-control tools, which alone may write the history stores, and of child
agents. Build commands run inside it too, with Auto edits' reach (`confinement.policy`), but keep the
user's environment (`confinement.prepareBuild`) and still ask as without the sandbox
(`confinedShellRunner.Confined`). In Build and Auto edits, after the sandbox refuses a command, the user
can approve one run of it [outside the sandbox](approvals.md#outside-the-sandbox), with the exceptions
listed there (`confinedShellRunner.offersOutside`).

| Startup self-test | Settings file | Recorded capability | Shell commands in Plan and Auto edits |
|---|---|---|---|
| passed | valid | `constrained` | sandboxed, no ordinary prompt, except that in Auto edits a command saved in `outside_sandbox_commands` runs outside the sandbox, also with no prompt; network goes through the session proxy and is approved per destination, never by the program's name; in Auto edits, file deletion, history rewrites and commands codemeld cannot split run without asking; a rewrite cannot write the history stores under **Version history** above, and a version-control tool write action from a product-authored template runs without asking (`sandboxedVCSWrite`), while customized templates get no routine-write auto-approval; a matching saved grant or turn approval can still cover them (`resolveWithoutPrompt`) |
| passed | broken | `refused` (broken settings) | still sandboxed, every command asks |
| failed or unsupported | any | `refused` with its reason | unsandboxed, ordinary prompts and Plan refusals |

- Once the self-test has passed, every Plan command stays sandboxed for the rest of the session, and
  so does every Auto edits command except one saved in `outside_sandbox_commands` and one run you
  approve after a refusal. A broken settings file adds prompts, makes Auto edits ignore that list and
  stops it offering that run, so its commands are then sandboxed too.
- If the helper cannot set up the boundary for a command, that command fails with the helper's
  error and is never re-run unsandboxed. A sandboxed command that fails gets a note saying the
  failure may be a boundary denial.
- The status bar shows `sandbox: on` (any mode after a passed self-test with valid settings) or
  `sandbox: unavailable` (`Resolution.SandboxState` in `internal/enforce/capability.go`); `/status`
  and the headless stderr label add the reason. `codemeld sessions summary` reports the recorded
  value.

### What stays open

The sandbox does not cover unsandboxed commands, metadata changes in Auto edits, same-user
signals, `/proc` listings, outside processes watching a write root, output sent to the model
provider, uploads to destinations approved at the proxy, or kernel bugs; see
[SECURITY.md](../SECURITY.md#what-the-confinement-boundary-does-not-cover).

## Privacy & Telemetry

codemeld itself connects only to:

- the configured model providers, at the base URL you set, for model requests and model discovery;
- `https://auth.openai.com` and `https://chatgpt.com/backend-api/codex`, only when the ChatGPT
  provider is used;
- `https://registry.npmjs.org/@openai/codex/latest`, fetched without credentials during ChatGPT model
  discovery (`lookupCodexVersion` in `internal/provider/openai_chatgpt_client.go`), only when the
  ChatGPT provider is used;
- `mcp.exa.ai` for an approved `web_search`, and the page and redirects of an approved `web_fetch`;
- remote MCP servers, only after you approved the server (`dialOnce` in
  `internal/mcphost/remote.go`);
- an MCP server's sign-in (OAuth) service, only once you start a sign-in for that server;
  refreshing a saved sign-in reaches it again (`discover` in `internal/mcphost/oauth.go`);
- `api.github.com` and `codeload.github.com`, only to install skills from a public GitHub link, and
  only after you approved that one download ([GitHub skill downloads](#github-skill-downloads));
- for a sandboxed shell command, the host and port it asked for through the session proxy, once a
  prompt answer or a saved `domain_grants` entry approved it, and only at a public address that is
  not this machine's. That address limit applies only to the proxy and to GitHub skill downloads, not
  to the other destinations in this list;
- for a sandboxed shell command in Auto edits and Build, the direct connections codemeld makes on
  its behalf: to a TCP endpoint or Unix socket a `connect_grants` entry or the connect prompt
  allowed, which can be on this machine or the local network, and to a loopback TCP endpoint or Unix
  socket the same command bound ([Direct connections](approvals.md#connect-grants)).

Any other network call codemeld makes itself is a bug. No telemetry exists: no analytics, crash
reporting, or update checks, so there is no toggle; adding one is a design change that updates
this section first. An unsandboxed shell command has the account's ordinary network access.

What codemeld stores, all on your machine:

- `~/.codemeld/global/settings.yaml`: global settings, approvals, provider API keys and the ChatGPT
  login, in plain text at mode `0600`. Credentials are read only from this file and the
  environment, never from project settings.
- `~/.codemeld/global/approved-projects.yaml`: the project folders you approved.
- `~/.codemeld/global/ignored-projects.yaml`: the project folders you chose not to be asked about.
- `<project>/.codemeld/settings.yaml` and `settings.local.yaml`: project settings and project
  approvals.
- `~/.codemeld/sessions/`: one JSON-lines file per session, holding the transcript and event log.
- `~/.codemeld/global/models.yaml`: each provider's model list, holding only sanitized model
  metadata. Written on provider connection, login, model-picker refresh, and a headless first-use
  model-list fetch.
- `~/.codemeld/journals/`: copies of files a child agent declared, used to undo its changes.
- `~/.codemeld/skills/` and `<project>/.codemeld/skills/`: installed skills. Installing also uses
  temporary folders named `codemeld-skill-install-…`, in the system temp folder and beside the target
  `skills` folder.
- `~/.codemeld/skills-paused.json`: which skills you paused, at mode `0600`. It holds only names: one
  list for global skills, and one list per project, under that project's real path after links are
  resolved. codemeld locks `skills-paused.json.lock` beside it while it pauses, resumes, installs or
  uninstalls a skill (`withPauses` in `internal/skills/pauses.go`).

### GitHub skill downloads

Listing, installing from a local folder, pausing and uninstalling skills work offline. Only
**Install from GitHub** in `/skills` uses the network.

Each download needs its own approval, with **Cancel** selected, before codemeld even looks up a host
name. The question shows the repository, the requested branch, tag or commit with the folder, and the
two hosts. An approval works once and only for that link (`GitHubConsent` in
`internal/skills/github_fetch.go`). Installing what was downloaded is a second, separate question.

- `api.github.com` gets requests for public information: whether the repository is public, and which
  commit the link names. Because a branch name can contain `/`, these requests can reveal the
  beginning of the folder path.
- `codeload.github.com` gets one request, for the archive of that exact commit. GitHub sends the
  whole repository even when the link names one folder.

Requests go straight to these hosts over HTTPS on port 443 with the certificate checked. Every
connection is made only to an address that was checked to be public and not this machine's
(`dialPublic` in `internal/skills/github_transport.go`). codemeld sends no credentials or cookies,
uses no proxy, and follows no redirects.

One download is limited to 30 seconds in total, 32 API requests, 1 MiB per API reply, and one archive
of at most 20 MiB compressed. An error, a GitHub rate limit, a cancellation or a reply over a limit
installs nothing. What the unpacked files may hold is in [Skills](skills.md#limits).

Managing skills gives the model no new tool and adds no permission, project approval, sandbox
exception or telemetry. What you enter in `/skills` and what it answers are not sent to the model or
written to the session.

### OpenAI authentication: two separate providers

`openai` uses an OpenAI Platform API key, from `OPENAI_API_KEY` or the global settings file.
`openai-chatgpt` uses a ChatGPT subscription session from `codemeld auth login openai-chatgpt`.
The credential always follows the selected model's provider, with no fallback to the other's.
`codemeld auth status` reports both offline, without secrets. codemeld does not claim OpenAI
approval for the ChatGPT flow; if OpenAI disallows it, the feature is removed, not worked around.

## Cross-cutting design decisions

### Permission system is the front door

Every structured tool call, web call, and unsandboxed shell command goes through the permission
checks. The only other authorization is the sandbox for Plan and Auto edits shell commands. There
is no approve-everything or opt-out mode, and neither may be added. For an unsandboxed command the
permission checks decide *whether* it runs, never *which files it touches*; that limit is why the
sandbox exists.

### Protected settings state under confinement

codemeld's own file and version-control tools refuse to change the settings files, the project
approval list, or their `.lock` files, including through a symlink or by moving a folder that
holds one; the version-control tools also refuse a hardlink to one. Only codemeld's dedicated
writers change them: saving approvals, `/settings`, `/blocked`, `/systemone`, `/openrouter`,
`/model`, `/effort`, favorites,
`/connect`, login, logout and token refresh, the project-approval prompt, and first-run setup. A
sandboxed command cannot write them either; an unsandboxed one can, as the same user.

### No CGO in phase 1

`mise run build` sets `CGO_ENABLED=0` and produces one static binary per platform with no runtime
dependencies. A dependency that needs CGO is replaced with a pure-Go one, an external tool, or the
feature waits.

### Tool dispatch is exact-name in phase 1

Tools are looked up by exact name in a flat registry, and shell commands are authorized by exact
program name, stage by stage. There is no regex: a saved approval can widen only by a `:*` tail or
a folder scope. A command that cannot be split safely is matched on its exact text, with only
quoting differences that cannot change what runs evened out.

### Atomic writes and file locks

Settings, model-cache and approval files are written to a temp file next to the target and renamed
over it, with the file and its folder synced to disk, so a crash leaves the old or the new file,
never half of one. A new session file is published the same way by hard link, and a session flush
appends new lines and syncs. Concurrent writers coordinate through an advisory lock on a separate
`.lock` file, never the data file (`internal/fsutil`, `internal/locks`).

### A process owns exactly its current active session

Every active session, including a `/clear`, `/fork` or `/compact` target, is owned through its
`.lock` file from before the first write until it is no longer active, so no other process can
resume, prune, or append to it meanwhile. A switch takes the new session's lock before releasing
the old one. While `/compact` runs, new input is held back; it records success only after the new
session is safely written, and a failure leaves the original session active.

### Project root: marked by `.codemeld/settings.yaml`, not inferred from VCS

The project root is the folder holding `.codemeld/settings.yaml`, or the launch folder when none
is found; it is never inferred from version control, so a project without version control needs
no special case. By default codemeld looks only in the folder you launch from; with
`discovery.boundary: project-root` in the global settings file it walks upward to the nearest
folder that has one, never matching your home folder, whose `.codemeld` holds global state.
