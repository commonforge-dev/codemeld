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
    url: https://mcp.cloudflare.com/mcp
  - name: mdnav
    command: markdown-navigator-mcp
```

| Field | Meaning |
|---|---|
| `name` | Lowercase letters, digits and `-`, starting with a letter or digit, up to 24 characters (`schemas/settings.schema.json`). Tools appear to the model as `mcp__<name>__<tool>`. |
| `url` | A remote server. Must be `https://`; `http://` is accepted only for `localhost`, `127.0.0.1` and `[::1]`. |
| `command` | A local program to start. |
| `args` | Arguments for `command`, passed as is, no shell. |
| `env` | Extra environment variables for `command`. |

Each entry has exactly one of `url` or `command`. An entry in `settings.local.yaml` replaces the
`settings.yaml` entry with the same name. The checks live in `validateMCPServers` and
`allowedMCPURL` (`internal/config/load.go`); the two files are combined in `composeMCPServers`
(`internal/config/compose.go`).

## Approving a server

Nothing connects and nothing starts until you approve the server. When a session starts in the
terminal app, codemeld asks about each declared server you have not answered yet
(`startMCPApprovals` in `internal/bootstrap/mcpapproval.go`):

- **approve**: saved, and the server connects right away, without a restart;
- **not now**: nothing is saved, and you are asked again next session;
- **never for this project**: saved; the server is skipped.

Answers are saved in `~/.codemeld/global/approved-mcp-servers.yaml`, keyed by the project folder, the
server name, and its `url` or `command`, `args` and `env` (`Lookup` in
`internal/mcpapproval/store.go`). If any of those change, for example a different URL in a pulled
`settings.yaml`, codemeld asks again. If the answer cannot be saved, it applies to this session only
and a notice says why.

A headless run (`codemeld run`) never asks. It starts only servers you already approved, and prints
one line naming the servers that are not approved (`noticeUnapprovedMCPServers`). It waits for the
approved servers to connect before its one turn, and prints `MCP server <name>: <state>: <reason>`
for an approved server that did not connect (`(*HeadlessDriver).Run` in
`internal/bootstrap/headless.go`).

## Connecting

Approved servers connect in the background, in parallel, so the first prompt is not delayed
(`(*Manager).Start` in `internal/mcphost/manager.go`). A server that connects after your first
request has its tools offered from your next request on. A server that fails or times out (after 15
seconds) is marked failed with a reason, and the session goes on without its tools. Connections are
closed when the session ends.

Each server's tool list is read once per connection and kept in memory only. Codemeld admits tools
under fixed limits on names, schema size, description size, tool count per server and total size
across servers; tools beyond a limit are skipped (`Admit` in `internal/mcphost/tools.go`).

## Local programs

A `command` entry is a program codemeld starts on this machine. For example, markdown-navigator-mcp
in `.codemeld/settings.local.yaml`:

```yaml
mcp_servers:
  - name: mdnav
    command: markdown-navigator-mcp
```

Adding the server from the MCP page writes the entry and approves it (`(mcpPage).add` in
`internal/bootstrap/mcpdeps.go`).

markdown-navigator-mcp needs Universal Ctags specifically. The `ctags` that comes with macOS is not
Universal Ctags; check with `ctags --version`.

Codemeld starts the program directly, with no shell, in the project folder (`startLocal` in
`internal/mcphost/stdio.go`), so shell aliases and shell startup files do not apply. Its environment
holds only `PATH`, `HOME`, `USER`, `LANG`, `LC_ALL` and `TMPDIR` (those that are set) plus the
entry's `env`, an `env` value replacing an inherited one (`childEnv`). Both markdown-navigator-mcp
and `ctags` must be on that `PATH`, or give the server by absolute path. A command without `/` is
looked up in that `PATH` (an `env.PATH` wins); a command with `/` is used as written, relative to the
project folder (`ResolveCommand` in `internal/mcpapproval/store.go`).

Approving a local server lets an unconfined program run under your account, with your file access;
codemeld does not sandbox it. Codemeld stops it at session end, when it fails, and when you pause,
revoke or remove it: it closes the program's input, sends SIGTERM to its process group after 2
seconds and SIGKILL after 5 (`(*localProc).stop`); processes that left the group are not tracked. A
program that exits shows `failed: program exited: <status>` and is not restarted
(`(*localProc).watch`). An output line longer than twice `sessions.max_tool_output_bytes` fails the
server (`boundedReader`). The server's details on the MCP page show the last 2 KiB the program wrote
to its error output, with secrets hidden (`(*Manager).Snapshot` in `internal/mcphost/manager.go`).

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

The settings are read again at every connect, so a token saved during the session applies the next
time a server connects (`(*Manager).connectLocked` in `internal/mcphost/manager.go`).

If the `token_env` variable is unset or empty, the server is not connected: it shows
`failed: token variable <NAME> not set` and the same warning. Codemeld does not try the server
without the token.

If the server answers `401` to a request that carried the token, during the connection or a later
tool call, it shows `failed: token rejected`, and later calls to its tools fail without contacting
it (`ErrTokenRejected` in `internal/mcphost/remote.go`).

Every token is replaced with `[redacted]` in the tool descriptions and results a server sends
(`Redactor` in `internal/mcphost/redact.go`), and a tool whose name contains a token is skipped
(`(*Manager).admitLocked`).

Project files cannot name a token: a server entry accepts only the fields listed under Declaring
servers (`schemas/settings.schema.json`), so a project can only declare a URL, and a token goes only
to the origin you bound it to.

## Mentioning a server

A server's tools reach the model only after you write `@<name>` (for example `@cloudflare`) in one
of your messages in the session. Until then its tools are not offered, and a call to one is refused
with `tool <name> is not available` (`(*Manager).Offered`, `(*Manager).Availability` and
`(*Manager).Mentioned` in `internal/mcphost/manager.go`). Writing the server's name without `@`
does not count.

`@<name>` counts at the start of a message or after a space, tab or line break, and only when the next
character is not a lower-case letter, a digit or `-`: `@cloudflare-docs` does not mention
`cloudflare`, and `me@cloudflare` mentions nothing. Only your own messages count, not the
model's replies or tool results (`noteMentions` in `internal/bootstrap/turndeps.go`).

A mention lasts for the rest of the session, including after you resume it; `/clear` and a new
session start with none. A message you send while the model is working counts from its next request.

Typing `@` opens the reference picker, which lists the connected servers first, marked
`(MCP server)`, then project files. Choosing a server inserts `@<name>` (`openFilePicker` in
`internal/tui/picker_file.go`, `connectedMCPServerNames` in `internal/bootstrap/starttui.go`).

## Calling tools

Every MCP tool call asks for permission or uses a grant you saved, in every mode, because each call
sends data to the server (`isNetworkEgressTool` in `internal/dispatch/tool.go`). The prompt shows
the server, its address, the tool and the arguments.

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

Plan mode normally offers only tools codemeld can prove read-only. If you tick Plan for a server,
its tools can run in Plan mode; Plan mode cannot check what they do. A saved grant lets such a tool
run in Plan without asking.

MCP tools are never offered to child agents (`general_agent`).

## The MCP page

The settings tab of `/settings` has a row `MCP servers   <n> configured ›`; Enter on it opens the MCP
page. `/mcp` opens the same page directly. Esc on a page opened from the row goes back to the row;
Esc on a page opened with `/mcp` closes it.

The page lists every declared server, one row each, with:

- its name;
- the file it comes from (`settings.yaml` or `settings.local.yaml`);
- the remote origin or the local command;
- the modes you picked (Plan, Build, Auto edits);
- its state, one of: `connected`, `connecting`, `failed: <reason>`, `not approved`, `declined`,
  `paused`, `sign-in required`;
- its warnings, any of: `token variable <NAME> not set`, `sign-in not saved: <reason>`,
  `approval not saved: <reason>`;
- the number of tools offered and the number skipped.

When a server has Plan ticked, the top line says its tools can run in Plan mode; Plan mode cannot
check what they do.

The page shows the state when it opens; close it and open it again to see a server that has since
connected. Enter on a row opens its details: its tools, the last failure reason, the last lines a
local program wrote to its error output (with secrets hidden), the path of
`approved-mcp-servers.yaml`, and the settings file that declares the server.

In a project you have not trusted, the page says project settings are not loaded and lists no
servers.

The page reads the live state of the running session (`mcpPage` in `internal/bootstrap/mcpdeps.go`);
it is drawn in `internal/tui/picker_settings_mcp.go`.

## Signing in

A remote server with no matching `mcp_credentials` token can be signed in to from the MCP page: the
footer offers `sign in s` on its row (`mcpCanSignIn` in `internal/tui/picker_settings_mcp.go`).
Sign-in is available only in the terminal app; `codemeld run` uses a saved login and otherwise
shows `sign-in required`.

The key opens a screen with the authorization server's origin and the full sign-in URL as plain
text, which you open in a browser yourself: codemeld opens no browser (`renderMCPSignIn` in
`internal/tui/mcp_signin.go`). The browser must reach `127.0.0.1:<port>` on this machine, where
codemeld waits for one callback (`listenCallback` in `internal/mcphost/oauth.go`). It waits up to 5
minutes; after that, or when you press Esc, the sign-in ends and nothing is saved (`SignIn` in
`internal/mcphost/oauth.go`).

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
`(*Manager).Connect` in `internal/mcphost/manager.go`). A redirect to another origin is refused
(`sameOriginRedirect` in `internal/mcphost/remote.go`), and each message is limited to twice
`sessions.max_tool_output_bytes` (`applyLocked` in `manager.go`). A server without a matching token or saved login that
answers `401` shows `sign-in required` (see Signing in).
