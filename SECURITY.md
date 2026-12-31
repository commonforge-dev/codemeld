# Security Policy

## Reporting a vulnerability

Please report security issues **privately by email** — do not open a public issue
for a suspected vulnerability.

- **Email:** francisco@natserv.com
- Use a clear subject line (for example, `codemeld security: <short summary>`).
- Include the version shown by `/status`, your OS and terminal emulator, the
  provider and model in use, and the smallest steps that reproduce the issue.
- **Redact secrets** before sending: remove API keys, session tokens, and any
  `~/.codemeld` settings or session contents from logs and attachments.

You will receive an acknowledgement of your report. Once an issue is confirmed
and fixed, a patched release is published and the reporter is credited unless
they prefer to remain anonymous.

## Supported versions

codemeld is pre-1.0 and ships from a single active line of development. Security
fixes land on the latest release; there is no long-term-support branch yet.
Please upgrade to the most recent version before reporting an issue.

## Security model you should know about

codemeld is an agentic editor, so two parts of its design carry real risk if
misused. Understanding them helps you report meaningful issues and operate it
safely.

- **It can run shell commands.** An LLM-driven agent proposes commands and edits
  that codemeld can execute on your machine. There is deliberately no "approve
  everything" or opt-out mode. The permission system checks codemeld's own
  tools and every shell command that runs outside the confinement boundary.
  How a shell command is authorized depends on the mode and on a self-test
  codemeld runs at startup:
  - **Self-test passed (Linux amd64/arm64 only).** Plan and Auto edits shell
    commands, including those of the version-control tools and child agents,
    run inside a mandatory boundary with no ordinary prompt, and no setting
    turns it off. Two exceptions, in Auto edits with valid settings, let a
    command change anything your account can: a command you saved in
    `outside_sandbox_commands` runs
    [outside the sandbox](docs/approvals.md#outside-sandbox-commands), also
    without asking; and after the sandbox refuses a command, codemeld can ask you
    to approve one run of it
    [outside the sandbox](docs/approvals.md#outside-the-sandbox). Plan never changes your files: it may write only `/dev/null`
    and a private temp folder for the session, and reaches the network only
    through codemeld's session proxy (below). A headless
    run attempts to remove that folder when it returns and reports a failure;
    a normal interactive exit, even a clean `/exit`, skips that cleanup, so the
    folder can remain. The next Linux launch attempts to remove a recorded
    folder whose process is gone only when the recorded inode and
    birth time prove codemeld created it, and reports a failure or a folder it
    cannot prove; a missing record or birth time, a mismatch or a failed
    removal leaves the folder behind. Auto
    edits may write the project's top-level files and folders (not
    `.codemeld`), a private temp folder for the session, and each folder
    declared in `writable_folders`. There, every other command runs confined
    without asking, including file deletion such as `rm` and history
    rewrites such as `git rebase`. In Plan and Auto edits a command reaches
    the network through codemeld's session proxy, which asks per
    destination (host and port) whatever the program's name, admits saved
    `domain_grants`, and connects only to public addresses that are not
    this machine's. In Plan that is the only route. In Auto edits and Build, when the
    self-test's connection check also passes, a command can also connect
    directly to a TCP endpoint or Unix socket that a `connect_grants` entry
    names or that you allow at the connect prompt; when its listening check
    passes too, the command can also listen on a loopback TCP port or a Unix
    socket inside its write roots, and connects without a prompt to a
    loopback TCP endpoint or a Unix socket it bound itself. Ordinary SSH does not
    use the proxy: it fails in Plan, and in Auto edits and Build unless a connect grant or
    the connect prompt allows the `IP:port` it connects to or the same command bound that
    endpoint itself, though an SSH client set up to tunnel
    through an HTTP proxy (for example with a `ProxyCommand`) can reach an approved host and port. Shell commands cannot write the Git or Mercurial history
    store of a repository at the project root or at a declared
    `writable_folders` root, including a worktree's `.git` pointer file, so a
    rewrite of those stores fails; a nested repository below those roots
    stays writable, and a repository created after a command starts is not
    protected for that command. The version-control tools' write actions
    (such as commit, add and stash) also run without asking in Auto edits
    while settings are valid, when their templates are codemeld's built-ins
    or copies whose parsed actions and detection equal a built-in's
    (formatting and comments may differ; `matchesBuiltinReference` in
    `internal/vcs/template.go`, `sandboxedVCSWrite` in
    `internal/permissions/orchestrate.go`);
    customized templates get no routine-write auto-approval; a matching saved
    grant or turn approval can still cover them. The status bar shows `sandbox: on`.
  - <a id="broken-settings"></a>**Self-test passed, then a settings file's blocked-path list breaks.** Plan and
    Auto edits commands stay confined, but every Plan and Auto edits shell
    command asks until the file is fixed, except one you already denied this turn, and a recognized
    file deletion asks with allow once or deny only. codemeld's version-control
    tool calls keep their usual rules. In Auto edits, codemeld's own delete tool
    asks unless a declared file limit resolves it first (Plan refuses it), and
    declared writable folders stop approving its edit, create and make-folder
    tools outside the project. The status bar shows `sandbox: unavailable`;
    `/status` and headless output add the reason. Build commands stay confined
    too and keep their ordinary rules, so a read-only or already-approved
    command still runs without asking; after the sandbox refuses a command, you
    can approve one run of it
    [outside the sandbox](docs/approvals.md#outside-the-sandbox).
  - **Self-test failed, or an unsupported OS, architecture, or kernel.** Commands
    run unconfined with ordinary permission prompts, and Plan still refuses
    mutating commands. The status bar shows `sandbox: unavailable`; `/status`
    and headless output add the reason as `sandbox: unavailable (reason)`, for
    example a Landlock ABI below 3, which Linux kernels before 6.2 have.
  - **Build mode** runs commands inside the Auto edits boundary when the
    self-test passed, with the same proxy, direct-connection and listening
    reach, still with ordinary prompts: a command needs its own approval
    before any destination is asked. After the sandbox refuses a command, you
    can approve one run of it
    [outside the sandbox](docs/approvals.md#outside-the-sandbox).

- **It stores provider credentials locally.** Provider API keys and login
  session state are kept as plaintext in your per-user settings file
  (`~/.codemeld/global/settings.yaml`, created with `0600` permissions) when not
  supplied through the environment. You can keep the OpenAI Platform key out of
  that file by setting `OPENAI_API_KEY` instead — see
  [`docs/environment-variables.md`](docs/environment-variables.md). Because this
  file can hold plaintext keys and session tokens, never commit it to a
  repository, paste it into a bug report, or sync it to untrusted locations.

No confined command can read `~/.codemeld`, or write `~/.codemeld` or
`<project>/.codemeld`, with one exception: confined commands may read and run
files in `~/.codemeld/skills` when the conditions in
[`docs/skills.md`](docs/skills.md#global-skills-and-the-sandbox) hold. Those
files stay unwritable.

`sandbox: unavailable` alone does not mean commands run unconfined: its reason
tells a broken settings file apart from a failed or unsupported self-test. If
the boundary cannot be set up for a command, that command fails with the error,
and codemeld never re-runs it outside the boundary. How the boundary works is in
[`docs/architecture.md`](docs/architecture.md#execution-capability), and what
asks when is in [`docs/approvals.md`](docs/approvals.md).

Treat a flaw that lets an action run without the expected permission prompt, or
run unconfined where it should be confined, as a security issue.

### Project approval state

`~/.codemeld/global/approved-projects.yaml` contains the project roots you
approved plus its format version, in per-user global state rather than
project-local configuration. The structured file tools refuse to write it. Deleting it discards those approvals: the next launch
on a terminal asks again for a project that has its own codemeld settings or
version-control templates, while a project with none of those is not asked
about. A non-interactive run never prompts and never recreates the approvals,
though it still honours approvals already in the file. See
[`docs/approvals.md`](docs/approvals.md#project-approval-for-cloned-repositories).

### What the confinement boundary does not cover

These gaps are known and accepted. Reports that show one of them reaching
further than described here are still welcome.

- **Same-user signals.** A confined command can signal any process of your
  account, codemeld and your editor included.
- **File metadata in Auto edits.** A command can change permissions, ownership,
  extended attributes, and timestamps on any file your account owns, including
  blocked paths and codemeld's own security state. For example, it can make a
  blocked credential file readable to another account, or make codemeld's
  settings unreadable. The last of these puts the session into the
  [broken-settings state](#broken-settings), which removes automatic sandbox
  permission for shell commands, automatic Auto edits approval for `delete`,
  and the declared-folder allowance for structured `edit`, `create` and `mkdir`
  outside the project.
- **Other metadata routes in Plan.** Plan denies the ordinary metadata calls;
  a kernel route to file metadata outside that deny list stays open.
- **`/proc` visibility.** A command can list processes and read their command
  lines, but not their environment or memory.
- **Kernel vulnerabilities and resource exhaustion.** A kernel bug can break
  any boundary. Resource limits bound ordinary cases only, not total disk use,
  memory, or descendants that leave the command's process group.
- **No per-command intent review.** Any program may run inside the boundary,
  including one that a hostile file in the repository suggests. In Auto edits,
  text piped into a shell (`echo 'rm -rf x' | bash`), a script's contents, and
  arguments `xargs` reads while it runs are not inspected, so a recognized
  command hidden there runs confined without asking; visible `-c` bodies and
  wrapped commands are checked.
- **Output reaches the model.** What a command reads appears in the transcript
  and is sent to your model provider. Blocked paths and the web tools' approval
  prompts bound this, not the socket block.
- **Host processes watching writable folders.** A process outside the boundary
  that watches a write root or the session temp folder can upload or run what a
  command writes there, or read from a FIFO or socket file the command creates
  there.
- **An approved destination is an upload channel.** Any sandboxed command can
  send data to a host and port approved at the proxy or saved in
  `domain_grants`, for as long as the approval lasts. The proxy refuses
  loopback, local-network and this machine's own addresses.
- **A command's own endpoint stays open to it.** Once an Auto edits or Build command
  binds a loopback TCP endpoint, whether or not it then listens, connecting to
  that endpoint is allowed without a prompt for the rest of the command, even
  after the command closes the socket and another program takes the same
  endpoint.
- **Authorized writes can still corrupt.** A command can empty or garble any
  file it may write.
- **Subfolder swaps around a carved-out path.** When a write folder holds a
  blocked or no-write path, codemeld grants its subfolders one by one, which
  leaves a timing race that a program still running from an earlier command
  could use to gain write access through a symlink.
- **Top-level project entry swaps.** A concurrent same-user process outside the
  sandbox could swap a top-level project entry for a symlink between the policy
  step and the Landlock rule step, widening a write root. The previous item
  covers only carved-out subfolder swaps.
- **Mercurial and Jujutsu structured reads.** Git read-only commands are isolated
  from `core.fsmonitor`, `core.pager`, `diff.external` and textconv drivers in
  repository config only; other git-configured programs, such as clean/process
  filters, are not. Mercurial and Jujutsu structured (built-in tool) reads and
  read-only child agents' VCS reads are not isolated, so a hostile repository
  config can run a program there (confined when the sandbox is on, unconfined
  when it is off).

Outside the boundary — any host where the self-test did not pass, or a Build or
Auto edits command you approved to run once
[outside the sandbox](docs/approvals.md#outside-the-sandbox) or saved to
[always run there](docs/approvals.md#outside-sandbox-commands) — a shell
command has your account's full authority once it is allowed to run.

### Network destinations

codemeld itself connects only to:

- the LLM providers you configure, at the base URL you set, for model
  requests and model discovery;
- `https://auth.openai.com` (login, token refresh, logout) and
  `https://chatgpt.com/backend-api/codex` (model requests), only if you use the
  ChatGPT subscription login;
- `https://registry.npmjs.org/@openai/codex/latest`, fetched without credentials
  during ChatGPT model discovery to read the current Codex client version, only
  if you use the ChatGPT subscription login;
- Exa at `mcp.exa.ai` for `web_search`, and the page and redirect hops of a
  `web_fetch`;
- the URL of each remote [MCP server](docs/mcp.md#network-traffic) you
  approved, for the handshake, tool listing and tool calls, and its
  authorization server: discovery, and for some servers client registration,
  when you start a sign-in on the MCP page; discovery again each time codemeld
  connects with a saved login, even when no refresh is needed, and before each
  refresh; and token requests to exchange the sign-in code or refresh a saved
  login. You open the sign-in URL in a browser yourself;
- in Auto edits and Build, for a sandboxed shell command, a TCP endpoint or Unix socket
  that a `connect_grants` entry names or that the connect prompt allowed, and a
  loopback TCP endpoint or Unix socket the same command bound; these direct connections can
  reach this machine and the local network;
- for a sandboxed shell command, the host and port it asked for through the
  session proxy, once a prompt answer or a saved `domain_grants` entry
  approved it, and only at a public address that is not this machine's. That
  limit applies to the proxy only, not to the destinations above or to
  unsandboxed commands.

Model requests to a configured provider, and ChatGPT login, token refresh, and
logout, refuse redirects. `web_fetch` follows redirects and authorizes each hop
on its own host. MCP server connections and their sign-in and token requests
follow a redirect only to the same origin and refuse one to another origin.

Approved local MCP programs are started by codemeld outside the shell sandbox
and run with your account's own file and network access
([Local programs](docs/mcp.md#local-programs)); their connections are not in
the list above. Approving a server is separate from approving each of its tool
calls, and from shell command confinement.

Model requests and model discovery, ChatGPT login, token refresh, and logout,
and `web_search` honor the standard proxy variables: an `https://` request goes
through the proxy named by `HTTPS_PROXY` and an `http://` request through
`HTTP_PROXY`, and a host matching `NO_PROXY` is reached directly. With no
matching variable set, the request connects directly. `web_fetch` always
connects directly.

The web tools are advertised by default and can be removed with
`web_research.enabled: false` in the global settings file. Every web call
needs a human approval or a matching grant for that exact host and tool, in
every mode; enabling the tools or supplying a key is not authorization. An
allow-once answer covers that host and tool for the rest of the turn. A
redirect changing scheme or port requires a fresh one-time confirmation even
when the hostname has a project grant. A search never fetches the pages it
lists. Shell commands you allow are separate: outside the boundary they have
your account's ordinary network access. Any other network call codemeld makes
itself is a bug — please report it.
