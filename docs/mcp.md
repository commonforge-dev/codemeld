# MCP servers

An MCP (Model Context Protocol) server is a separate program or web service that offers tools to an
AI agent: for example a documentation search, or a reader for your project's notes. Codemeld can
connect to servers a project declares and offer their tools to the model next to its own.

## Declaring servers

List servers under `mcp_servers` in the project's `.codemeld/settings.yaml` (shared with the
repository) or `.codemeld/settings.local.yaml` (your own). The global settings file rejects the key.

```yaml
mcp_servers:
  - name: cloudflare
    id: cloudflare
    url: https://mcp.cloudflare.com/mcp
  - name: mdnav
    id: mdnav
    command: markdown-navigator-mcp
```

| Field | Meaning |
|---|---|
| `name` | Lowercase letters, digits and `-`, starting with a letter or digit, up to 24 characters (`schemas/settings.schema.json`). Tools appear to the model as `mcp__<name>__<tool>`. |
| `id` | Required; an entry without one stops the launch with an error naming the file and the entry's position (`$defs.mcpServer` in `schemas/settings.schema.json`). Same rule as `name` (`schemas/settings.schema.json`). An id may appear only once across both files, and no server's name may equal another server's id (`uniqueMCPServerNames` in `internal/config/mcp_validate.go`); a server's name may equal its own id. |
| `url` | A remote server. Must be `https://`; `http://` is accepted only for `localhost`, `127.0.0.1` and `[::1]`. |
| `command` | A local program to start. |
| `args` | Arguments for `command`, passed as is, no shell. |
| `env` | Extra environment variables for `command`. |

Each entry has exactly one of `url` or `command`. A name may appear only once across both files: a
name repeated in one file is refused by `validateMCPServers`, and a name declared in both files
stops the launch with an error at the `settings.local.yaml` entry (`ValidateMCPServersAcross`).
These checks and `allowedMCPURL` live in `internal/config/mcp_validate.go`. `composeMCPServers`
(`internal/config/compose.go`) lists the `settings.yaml` entries first, then the
`settings.local.yaml` entries.

## Approving a server

Nothing connects and nothing starts until you approve the server. When a session starts in the
terminal app, codemeld asks about each declared server you have not answered yet
(`startMCPApprovals` in `internal/bootstrap/mcpapproval.go`):

- **approve**: saved, and the server connects right away, without a restart;
- **not now**: nothing is saved, and you are asked again next session;
- **never for this project**: saved; the server is skipped.

Answers are saved in `~/.codemeld/global/approved-mcp-servers.yaml`, keyed by the project folder, the
server's `id`, and its `url` or `command`, `args` and `env` (`Lookup` in
`internal/mcpapproval/store.go`). If any of those change, for example a different URL in a pulled
`settings.yaml`, codemeld asks again. A change of the server's `name` alone keeps the answer. If the answer cannot be saved, it applies to this session only
and a notice says why.

A headless run (`codemeld run`) never asks. It starts only servers you already approved, and prints
one line naming the servers that are not approved (`noticeUnapprovedMCPServers`). It waits for the
approved servers to connect before its one turn, and prints `MCP server <name>: <state>` for an
approved server that did not connect, followed by `: <reason>` when there is one
(`(*HeadlessDriver).Run` in `internal/bootstrap/headless.go`).

## Connecting

Approved servers connect in the background, in parallel, so the first prompt is not delayed
(`(*Manager).Start` in `internal/mcphost/manager.go`). A server that connects after your first
request has its tools offered from your next request on. A server that fails or times out is marked
failed with a reason, and the session goes on without its tools. A remote server times out after 15
seconds and a local program after 60 seconds, so a package runner such as `npx` or `uvx` can download
the package on its first start (`connectLocal` in `internal/mcphost/stdio.go`). Connections are
closed when the session ends.

Each server's tool list is read once per connection and kept in memory only. Codemeld admits tools
under fixed limits on names, schema size, description size, tool count per server and total size
across servers; a description over its limit is cut short, and tools beyond any other limit are
skipped (`Admit` in `internal/mcphost/tools.go`).

## Local programs

A `command` entry is a program codemeld starts on this machine. For example, markdown-navigator-mcp
in `.codemeld/settings.local.yaml`:

```yaml
mcp_servers:
  - name: mdnav
    id: mdnav
    command: markdown-navigator-mcp
```

Adding the server from the MCP page writes the entry and approves it (`(mcpPage).add` in
`internal/bootstrap/mcpdeps.go`). The name you type is saved as both `name` and `id`, and is refused
when it equals any entry's name or id in either file (`(mcpPage).server`).

markdown-navigator-mcp needs Universal Ctags specifically. The `ctags` that comes with macOS is not
Universal Ctags; check with `ctags --version`.

Codemeld starts the program directly, with no shell, in the project folder (`startLocal` in
`internal/mcphost/stdio.go`), so shell aliases and shell startup files do not apply. Its environment
holds only `PATH`, `HOME`, `USER`, `LANG`, `LC_ALL` and `TMPDIR` (those that are set) plus the
entry's `env`, an `env` value replacing an inherited one (`childEnv`). Both markdown-navigator-mcp
and `ctags` must be on that `PATH`, or give the server by absolute path. A command without `/` is
looked up in the absolute folders of that `PATH`, skipping relative ones (an `env.PATH` wins); a
command with `/` is used as written, relative to the project folder (`ResolveCommand` in
`internal/mcpapproval/store.go`).

Approving a local server lets an unconfined program run under your account, with your file access;
codemeld does not sandbox it. Codemeld stops it at session end, when it fails, and when you pause,
revoke or remove it: it closes the program's input, sends SIGTERM to its process group after 2
seconds and SIGKILL after 5 (`(*localProc).stop`); processes that left the group are not tracked. A
program that exits shows `failed: program exited: <status>` and is not restarted
(`(*localProc).watch`). An output line longer than twice `sessions.max_tool_output_bytes` fails the
server (`boundedReader`). When the server has failed, its details on the MCP page show the last 2 KiB
the program wrote to its error output (`(*Manager).Snapshot` in `internal/mcphost/manager.go`), with
the MCP credentials codemeld knows hidden: `mcp_credentials` tokens and the sign-in tokens and
client secrets it stores. It does not look for other secrets in that text (`Redactor` in
`internal/mcphost/redact.go`).

## Tokens

A remote server that needs a token gets it from `mcp_credentials`, which is read only from the global
settings file `~/.codemeld/global/settings.yaml`. A project settings file that contains the key fails
to load (`firstGlobalOnlyViolation` in `internal/config/globalonly.go`). Each entry is an `origin`
plus either `token` (the token itself) or `token_env` (the name of an environment variable that
holds it):

```yaml
mcp_credentials:
  - origin: https://mcp.example.com
    token_env: EXAMPLE_MCP_TOKEN
```

The token is sent as `Authorization: Bearer <token>`, and only to a server whose URL has exactly
that origin: the same scheme, host and port, whatever the path (`chooseCredential` in
`internal/mcphost/remote.go`). For the entry above:

- `https://mcp.example.com/mcp` and `https://mcp.example.com/other/mcp` get the token;
- `https://mcp.example.com:8443/mcp` (same host, other port) gets nothing;
- `https://docs.mcp.example.com/mcp` (a subdomain) gets nothing.

A token added from the MCP page applies the next time a server connects; a token added to the
settings file by hand applies only in a new session, because connects read the settings loaded at
session start (`(*Manager).connectLocked` in `internal/mcphost/manager.go`, `(*Cache).MCPCredentials`
in `internal/config/cache.go`).

If the `token_env` variable is unset or empty, the server is not connected: it shows
`failed: token variable <NAME> not set` and the same warning. Codemeld does not try the server
without the token.

If the server answers `401` to a request that carried the token, during the connection or a later
tool call, it shows `failed: token rejected`, and later calls to its tools fail without contacting
it (`ErrTokenRejected` in `internal/mcphost/remote.go`).

Every token is replaced with `[redacted]` in the tool descriptions and results a server sends
(`Redactor` in `internal/mcphost/redact.go`), and a tool whose name contains a token is skipped
(`(*Manager).admitLocked`).

A `url` entry accepts only `name`, `id` and `url`, and a `command` entry only `name`, `id`,
`command`, `args` and `env` (`schemas/settings.schema.json`), so a project cannot set
`mcp_credentials` or an authorization header, and your token goes only to the origin you bound it
to. A project's `url` is sent as written, though, so it can carry the project's own token in its
query string (`allowedMCPURL` in `internal/config/mcp_validate.go`).

## Mentioning a server

A server's tools reach the model only in a turn whose message mentions `@<name>` (for example
`@cloudflare`). In any other turn its tools are not offered, and a call to one is refused with
`tool <name> is not available` (`(*Manager).Offered`, `(*Manager).Availability` and
`(*Manager).Mentioned` in `internal/mcphost/manager_gate.go`). Writing the server's name without `@`
does not count.

`@<name>` counts at the start of a message or after a space, tab or line break, and only when the next
character is not a lower-case letter, a digit or `-`: `@cloudflare-docs` does not mention
`cloudflare`, and `me@cloudflare` mentions nothing. Only your own messages count, not the
model's replies or tool results (`noteMentions` in `internal/bootstrap/turndeps.go`).

A mention counts only for the turn of the message that contains it: a follow-up message needs
`@<name>` again, and so does a new turn after you resume a session. A message you send while the
model is working counts from its next request within that turn (`lastUserMessageIndex` and
`dispatch` in `internal/bootstrap/turndeps.go`).

Typing `@` opens the reference picker, which lists the connected servers first, marked
`(MCP server)`, then project files. Choosing a server inserts `@<name>` (`openFilePicker` in
`internal/tui/picker_file.go`, `connectedMCPServerNames` in `internal/bootstrap/starttui.go`).

## Calling tools

Every MCP tool call asks for permission or uses a grant you saved, in every mode, because each call
sends data to the server (`isNetworkEgressTool` in `internal/dispatch/tool.go`). The prompt shows
the server, its address, the tool and the arguments.

### Questions from a server during a call

A server can ask you to fill in a form while one of its tools runs. codemeld shows a dialog that
names the server, shows its message and its fields, and offers Accept, Decline and Cancel. A
multi-select field shows one line per option, and Space ticks or unticks the option under the
cursor. The values you enter go only to the server: codemeld does not add them to the tool result
the model sees, and the session records only whether the server asked for a form or a link and
what happened (accept, decline, cancel, or unavailable). If the server repeats your values in its
own reply, that reply reaches the model like any other tool result.

The time the dialog stays open does not count against the 120-second limit on a call. A remote
server on protocol `2025-11-25` gives you at most 30 seconds to answer, a limit set by the MCP
library codemeld uses. When it runs out, the dialog closes and the tool result says the server's
time limit was reached.

A server can also ask you to open a link, for example to sign in to a third-party service. The
dialog names the server, shows its message, the link's site on a line of its own (`Site:
mcp.example.com`) and the full link, which you can click or copy with `c`. codemeld never opens the
link itself. Choose Done once you have finished in the browser, which tells the server you are done.
Decline sends the server a decline, and Cancel or Esc a cancel.

A server on protocol `2025-11-25` can instead refuse a tool call until you have opened a link. codemeld
shows each link in the same dialog, and the tool result asks for the tool to be run again once you
have finished; codemeld does not run it again by itself. In a run with no dialog, the tool result says
opening the link is not possible in this run.

codemeld declines the request, and the tool result says so, when:

- the run has no dialog to show it in: headless runs (`codemeld run`) and child agents;
- the form has a field codemeld cannot show: a nested object, a list other than a multi-select
  choice, or a text format other than email, URI, date or date-time;
- the link is not an address with a site (host) codemeld can show.

A local program on protocol `2025-11-25` sends its question without saying which call it belongs
to. If more than one call to that program is running at that moment, codemeld declines the request.

## Modes

When you approve a server you pick the modes its tools work in: Plan, Build, Auto edits. A server
with no saved approval starts with only Build ticked, and a server approved before starts with the
modes of that approval (`newMCPModesField` in `internal/tui/mcp_approval.go`, `mcpApprovalRequest`
in `internal/bootstrap/mcpapproval.go`). Its tools are offered to the model only in those modes,
and a call in another mode is refused with `tool <name> is not available in <mode> mode` before
any permission prompt (`(*Manager).Offered` and `(*Manager).Availability` in
`internal/mcphost/manager.go`). A changed choice applies from the next request.

The choice is yours alone: it is saved with your approval in
`~/.codemeld/global/approved-mcp-servers.yaml`, never in a project file.

Plan mode normally offers only tools codemeld can prove read-only, plus `bash` and read-only child
agents (`general_agent`), whose calls Plan mode checks one at a time (`advertisedTools` in
`internal/bootstrap/starttui.go`, `planPosture` in `internal/permissions/orchestrate.go`). If you
tick Plan for a server, its tools can run in Plan mode; Plan mode cannot check what they do. A saved grant lets such a tool
run in Plan without asking.

MCP tools are never offered to child agents (`general_agent`).

## The MCP page

The settings tab of `/settings` has a row `MCP servers   <n> configured ›`; Enter on it opens the MCP
page. `/mcp` opens the same page directly. Esc on a page opened from the row goes back to the row;
Esc on a page opened with `/mcp` closes it.

The page lists every declared server, one row each, with its name, its state and `(warnings)` when
it has any (`renderMCPRow`). Enter on a row opens its details (`renderMCPDetail`), with:

- its name;
- `id: <id>`, the server's `id` from the settings file; every action on the page finds the server by
  this id;
- its state, one of: `connected`, `connecting`, `failed: <reason>`, `not approved`, `declined`,
  `paused`, `sign-in required`;
- the file it comes from (`settings.yaml` or `settings.local.yaml`);
- the remote URL or the local command;
- the modes you picked (Plan, Build, Auto edits);
- its warnings, any of: `token variable <NAME> not set`, `sign-in not saved: <reason>`,
  `approval not saved: <reason>`;
- the number of tools offered and the number skipped.

When a server has Plan ticked, the top line says its tools can run in Plan mode; Plan mode cannot
check what they do.

The page picks up state changes whenever the screen is redrawn, for example when you press a key,
without being reopened. The details also show its tools, the last failure reason, for a failed local
program the last lines it wrote to its error output (with `mcp_credentials` tokens and the sign-in
tokens and client secrets codemeld stores hidden), the path of `approved-mcp-servers.yaml`, and the settings file that declares the
server.

In a project you have not trusted, the page says project settings are not loaded and lists no
servers.

The page reads the live state of the running session (`mcpPage` in `internal/bootstrap/mcpdeps.go`);
it is drawn in `internal/tui/picker_settings_mcp.go`.

## Renaming a server

`n` on any row of the MCP page (`rename n` in the footer) opens one input holding the server's name,
with the name rule under it. Enter saves the new name, Esc cancels. Only the `name` in the file that
declares the server changes; its `id`, its other fields and the file's comments stay as they are
(`MCPServerRename` in `internal/config/rewrite.go`). A name outside the rule, or equal to another
server's name or id in either file, is refused and nothing is written; the server's own id is
allowed (`rename` in `internal/bootstrap/mcpdeps.go`).

The running session keeps the server's approval, modes, pause, sign-in and connection, and saved tool
permissions still apply, because both are kept under the server's id. Its tools are offered as
`mcp__<new name>__<tool>` and need `@<new name>`; a call to a tool under the old name is refused with
`tool <name> is not available` (`(*Manager).Rename` in `internal/mcphost/admission.go`). Another
codemeld session that is already running keeps the old name until it restarts.

If codemeld cannot confirm the write, the notice says so and that the file may have changed; this
session keeps the old name.

## Signing in

A remote server with no matching `mcp_credentials` token can be signed in to from the MCP page when
its state is `connecting` or `sign-in required`, or it has a saved login: the footer then offers
`sign in s` on its row (`mcpCanSignIn` in `internal/tui/picker_settings_mcp.go`). Sign-in is
available only in the terminal app; `codemeld run` connects with a matching token, a saved login or
no credential, and shows `sign-in required` when a server reached without a token asks for a sign-in
(`(*Manager).connectLocked` in `internal/mcphost/manager.go`, `failureReason` in
`internal/mcphost/remote.go`).

The key opens a screen with the authorization server's origin and the full sign-in URL as a
clickable terminal link, which `c` also copies; you open it in a browser yourself: codemeld opens no
browser (`renderMCPSignIn` in
`internal/tui/mcp_signin.go`). The browser must reach `127.0.0.1:<port>` on this machine, where
codemeld waits for one callback (`listenCallback` in `internal/mcphost/oauth.go`). It waits up to 5
minutes for that callback; after that, or when you press Esc, the sign-in ends and nothing is saved
(`SignIn` in `internal/mcphost/oauth.go`).

Over SSH (`SSH_CONNECTION` or `SSH_CLIENT` set), the screen also shows a line such as
`ssh -L <port>:127.0.0.1:<port> <host>`. Run it on the machine with the browser before opening the
URL; `<host>` is this machine's host name, so use the name you connect with if it differs.

On success the login is saved under `auth.mcp_oauth` in the global settings file
`~/.codemeld/global/settings.yaml`, one entry per exact server URL (`saveOAuthEntry` in
`internal/mcphost/oauthstore.go`), and the server reconnects in the same session (`signIn` in
`internal/bootstrap/mcpdeps.go`, `(*Manager).Reconnect` in `internal/mcphost/manager.go`). If the
file cannot be written, the login is used for this session only and the row shows the warning
`sign-in not saved: <reason>` (`(*Manager).persistLogin`).

A row with a saved login offers `sign out o`. It removes only that server URL's saved login
(`(*Manager).SignOut`), then reconnects the server: a matching `mcp_credentials` token is still
used; otherwise no credential is sent, and a `401` shows `sign-in required`.

## Network traffic

Codemeld connects only to the URLs of servers you approved (`(*Manager).Start` and
`(*Manager).Connect` in `internal/mcphost/manager.go`) and, when you sign in to a server or its saved
login is used, to that server's authorization service (`SignIn` in `internal/mcphost/oauth.go`,
`checkAuthServer` in `internal/mcphost/oauthstore.go`). A redirect to another origin is refused
(`sameOriginRedirect` in `internal/mcphost/remote.go`), and each message is limited to twice
`sessions.max_tool_output_bytes` (`applyLocked` in `manager.go`). A server without a matching token or saved login that
answers `401` shows `sign-in required` (see Signing in).
