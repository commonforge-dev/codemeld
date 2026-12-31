# Tech Stack

## Backend

- **Language**: Go (version pinned in `mise.toml` and the `go` directive in `go.mod`)
- **CLI**: https://github.com/urfave/cli (flags and subcommands)
- **TUI**: https://github.com/rivo/tview (built on tcell) — higher-level widgets (flex, tables, forms), imperative API
- **Markdown**: https://github.com/yuin/goldmark (pure Go, no CGO) — parser/AST only, feeding a custom tview-tag renderer for assistant replies; goldmark's HTML renderer is discarded
- **LLM client**: openai-go. Its chat-completions client, pointed at each provider's base URL, serves every provider except OpenAI ChatGPT; the OpenAI chat-completions shape is codemeld's internal provider contract. The OpenAI ChatGPT provider instead sends Responses API requests over `net/http` to a fixed ChatGPT origin and converts the streamed events back into openai-go chat-completion chunks.
- **Providers**: built in — OpenAI Platform (API key), OpenAI ChatGPT (ChatGPT sign-in, Responses API), OpenRouter, and Venice; any other OpenAI-compatible provider can be added under `provider.<name>` with a `base_url` in settings
- **YAML**: https://github.com/goccy/go-yaml (chosen over gopkg.in/yaml.v3 for better error messages)
- **Config schema validation**: https://github.com/santhosh-tekuri/jsonschema; CUE was considered and rejected as overkill for current needs
- **Diff rendering**: https://github.com/aymanbagabas/go-udiff (a copy of the Go tools' internal diff package, Myers algorithm) — renders the unified-diff preview of `edit` tool changes
- **Logging**: no logging framework and no log file by default — session transcripts serve as the audit trail. log/slog (stdlib) appears only as a discard logger that silences the MCP library.
- **Embedded assets**: embed.FS for built-in VCS templates
- **File locking**: https://github.com/gofrs/flock (pure Go; `flock(2)` on a dedicated `.lock` sidecar; used so concurrent writes to the shared settings file and session sidecars stay atomic). The library also supports Windows, but that does not make codemeld build there.
- **UUIDv7 generation**: https://github.com/google/uuid (pure Go, no CGO; `uuid.NewV7()` per RFC 9562 — used for session ids and per-record ids). Migrate to Go stdlib `uuid.NewV7()` when Go 1.27 is the project's minimum supported version.
- **Landlock**: https://github.com/landlock-lsm/go-landlock (pure Go, no CGO) — used only by `internal/enforce` to restrict confined commands; always through the ABI 3 ruleset, never `BestEffort`
- **seccomp**: https://github.com/elastic/go-seccomp-bpf (pure Go, no CGO) — used only by `internal/enforce`, for its amd64/arm64 syscall tables; the deny filter is assembled with `golang.org/x/net/bpf` and installed with `TSYNC`
- **MCP client**: https://github.com/mark3labs/mcp-go (pure Go, no CGO) — used in two places. The private Exa web-search adapter in `internal/webresearch/exa` speaks Streamable HTTP to the single fixed endpoint `https://mcp.exa.ai/mcp` and calls only the `web_search_exa` tool; the library surfaces no typed HTTP status, so the adapter wraps its injected HTTP client in a bounded status-preserving transport. `internal/mcphost` connects to project-declared servers the user approved (`Manager` in `manager.go`, `ConnectRemote` in `remote.go`), admits their tools under fixed limits (`Admit` in `tools.go`), and bounds each message with `transport.WithHTTPMaxMessageBytes`. Only those admitted tools are offered to the model; codemeld does not use the MCP prompt or resource APIs, and the text of an embedded resource in a tool's result is passed on as part of the tool's output (`contentText` in `internal/mcphost/call.go`). During a tool call a server can ask the user a question, as a form or a link (`answerElicitation` in `internal/mcphost/call.go`, shown by `internal/tui/mcp_elicit.go`; see [Questions from a server during a call](mcp.md#questions-from-a-server-during-a-call)). See [MCP servers](mcp.md).
- **Skills management**: the Go standard library only — `net/http` for downloads from GitHub, `encoding/json` for GitHub's replies and the pause file, `archive/zip` for the downloaded archive — plus the file locks in `internal/locks`. The pause file's lock is taken there with a direct `flock(2)` call (`AcquireAt`), the same kernel lock gofrs/flock takes. There is no Git client, no extra runtime dependency and no inbound port, so the binary stays static and CGO-free. See [Skills](skills.md).

## Constraints

- **Single static binary per platform**. Linux is the tested target: `mise run check` compiles packages through lint and tests and runs the suite, `mise run build` produces the executable, and there is no hosted CI. macOS and FreeBSD build but are untested. Windows is not supported: codemeld does not compile for it. Confined shell execution works only on Linux amd64 and arm64.
- **No CGO in the shipped binary today** — this excludes tree-sitter bindings, embedded sqlite, and anything else that requires a C toolchain on the build host. Revisit when the constraint becomes limiting.
- **No outbound network traffic** other than to configured LLM providers, the fixed OpenAI ChatGPT login and model origins when that provider is used, `https://registry.npmjs.org/@openai/codex/latest` fetched without credentials during ChatGPT model discovery when that provider is used, web research hosts a human approved (`mcp.exa.ai` for search; the fetched page and its redirect hops for `web_fetch`), approved remote MCP server origins, reached only after the user approved the server, the OAuth sign-in service origins of an MCP server, reached only once the user started a sign-in for that server (refreshing a saved sign-in reaches the same service again), `api.github.com` (public repository and branch, tag or commit checks) and `codeload.github.com` (the archive of one commit) for a skill install from GitHub, reached only after the user approved that one download, over direct HTTPS on port 443 with no credentials, cookies, proxy or redirects and within fixed limits (see [GitHub skill downloads](architecture.md#github-skill-downloads)), the session proxy's connections for sandboxed shell commands to destinations a human approved or saved in `domain_grants`, limited to public addresses that are not this machine's (a limit for the proxy and the GitHub skill downloads only, not for provider traffic), and the direct connections codemeld makes for sandboxed shell commands in Auto edits and Build: to a TCP endpoint or Unix socket a `connect_grants` entry or the connect prompt allowed, which can be on this machine or the local network, and to a loopback TCP endpoint or Unix socket the same command bound. Codemeld's own clients use the listed destinations. Unconfined commands (unsupported hosts, admitted Build outside-command entries, approved outside retries) and approved local MCP server programs (`startLocal` in `internal/mcphost/stdio.go`) run under the user's account and can make other network requests. No analytics, telemetry, crash reporting, or update checks. See [Privacy & Telemetry](architecture.md#privacy--telemetry).

## Optional runtime dependencies

These are external command-line tools codemeld shells out to when present. They are **not
vendored or embedded** — the single static binary does not bundle them — and each is
strictly optional: the feature degrades to a friendly notice when none is installed.

- **Clipboard image helpers (CTRL-V "paste image from clipboard"):** one of
  `wl-paste` (Wayland), `xclip` or `xsel` (X11), or `pngpaste` (macOS). codemeld detects the
  right one at runtime per platform/session and reads the image off the OS clipboard through a
  bounded local subprocess (no extra network egress). With none installed, or with no image on
  the clipboard, CTRL-V shows a one-line message and does nothing. (CTRL-V is the image-paste
  key; CTRL-SHIFT-V / right-click stays the terminal's own text paste.)

## Development

- **Tooling manager**: mise (pins Go, `govulncheck`, `dupl` and `gopls` (gopls for editors and agents; not needed to build or test); `golangci-lint` and `deadcode` are installed separately — see `contributing/setup.md`)
- **Package manager**: go mod
- **Linting**: golangci-lint (configured in `.golangci.yml`)
- **Formatting**: gofmt
- **Testing**: go test with the standard library `testing` package; no assertion library

### Build & test commands

Use the mise tasks, not raw `go`/`golangci-lint` invocations: they encode the correct flags. Run
`mise tasks` to list them with a one-line description each. This section explains when to run each
gate and adds what those descriptions leave out.

Which gate to run when, each fail-fast:

- `mise run check-dev` while iterating on review fixes. It skips `deadcode-check` so deadcode does
  not become a repeated review-round penalty.
- `mise run check` before proposing a code change. It skips the race detector to stay fast, and runs
  no separate `go vet` because `lint` already runs the `govet` analyzers.
- `mise run check-race` once at the integration boundary, before pushing. The authoritative gate.
- `mise run release-check` before exporting to the public repo. It runs `go vet` itself so the
  release gate does not lean on `lint`.

`mise run test-pkg` takes package paths before any `go test` flags and fails without arguments; it is
for testing one package while other work is in progress, not a gate.

`mise run test` runs `scripts/race-test.sh`, which tests `internal/bootstrap` as four processes chosen by
test name, alongside one run for every other package. That package is the slowest under the race detector,
and its tests replace package-level variables, so they cannot run in parallel inside one process. When one
of the four becomes much slower than the others, rebalance the name patterns at the top of the script. The
script compiles all non-test code and the `internal/bootstrap` tests once first, so the parallel runs do
not each compile the same large package.

Race-enabled tests therefore run at the integration gate, which is run before pushing, not on every dev iteration; they find only the races the tests exercise. Static reachability and the shipping-set reference check run in `check` and `check-race`; all three gates call `wiring-stub-check`, but the real stale-stub check runs only in the development tree, where a development-only mise overlay that does not ship replaces it. In the public tree `wiring-stub-check` is an intentionally inactive step that does nothing.

`check`, `check-race` and `check-dev` all run `file-size-check`, which fails when a production Go file not listed in `.file-size-allow` is over 600 lines; see `docs/gated-changes.md` for the fix steps.

The two open-source scans are split by what they cost to run. `oss-reference-check` is a local scan over the shipping-file list (grep, plus a small awk lexer that pulls the comment text out of Go files), so it runs in `check` and `check-race` as well as `release-check`: it fails if a shipping file reintroduces an internal requirement-number tag, a pointer to internal-only files, or a task or ADR id (in Go files, only in comments), and keeping it in the everyday gates stops that drift at the edit that caused it rather than at release. `oss-secret-scan` stays release-only — it fails on credential-shaped values, session-dump paths, or private developer-machine paths inside a shipping file, and those only have to be absent when the project ships. Both read one shared shipping-file list (`scripts/oss-shipping-files.sh`) so they cannot drift. That list is built with `find` over the shipping roots rather than from the VCS manifest, so an untracked scratch file under one of them is scanned like a committed one. See `docs/gated-changes.md` for the fix steps.

The release gate also runs the Go vulnerability scanner. mise pins `govulncheck` at `v1.6.0` through its Go backend, so `mise install` provides it and no separate `go install` is needed. `govulncheck ./...` consults the Go vulnerability database at `https://vuln.go.dev`, so `release-check` needs outbound network access and fails if the database is unreachable or if a reachable vulnerability is reported without an active exception. The scan runs through `scripts/govulncheck-gate.sh`, which reads the optional exceptions file named by `CODEMELD_VULN_EXCEPTIONS` (each entry stays active through the seventh day after its date; see `docs/gated-changes.md`). The wrapper needs `jq` on `PATH`; mise does not install it, and without it the wrapper stops with `govulncheck-gate: jq is required` before running the scan. `jq` is a release-gate prerequisite only, not needed to build or run codemeld. That network round-trip is why it stays out of `check` / `check-race`: an everyday gate must not fail because a remote database was unreachable.

Some changes are **deliberately gated** behind a special step — a check refuses to pass until you do something explicit (e.g. regenerating the system-prompt golden snapshots with `mise run snapshot-update`, satisfying the deadcode allowlist, or re-pointing a wiring stub). If `mise run check` fails with one of those gate messages, see `docs/gated-changes.md` for what fired it and the exact step to satisfy it.

The shipped binary stays cgo-free via `build` (`CGO_ENABLED=0`); the race detector in `test`/`check-race` needs cgo, so the current no-CGO constraint applies to the binary, not the test toolchain.

## Conventions

### Code Style
- Follow gofmt for Go

### VCS
- Mercurial for VCS (the codemeld project itself uses hg; the shipped binary supports git/hg/jj via templates)
- Conventional commits
- Feature branches off main

### Provider adapter authoring

An adapter carries connection defaults only — provider name, default base URL, and default auth header. Adapters declare no model lists and no reasoning-effort data.

Selectable reasoning efforts come from provider-discovered capability metadata held in the system-owned `models.yaml` store; a model with no usable cached metadata resolves to `no-reasoning`. For ChatGPT they are narrowed by `chatGPTAcceptedEfforts`: the catalog keeps only the levels its backend accepts in `reasoning.effort` (`chatGPTAcceptedEfforts` in `internal/provider/catalog.go`). Assert effort levels in the cache-driven catalog tests, not in a per-adapter table.

## Deferred

- **General MCP host support** (project-declared MCP servers, remote and local, and their discovered tools): remote servers, tokens, OAuth sign-in and local programs have landed in `internal/mcphost` (`remote.go`, `oauth.go`, `stdio.go`). Remote prompts, resources, tasks and other MCP extensions stay out of scope.
- **LSP client**: go.lsp.dev/protocol
- **Tree-sitter**: https://github.com/smacker/go-tree-sitter (blocked on no-CGO constraint)
- **Anthropic native SDK**: anthropic-sdk-go (Anthropic reachable via OpenRouter until then)
- **Sandboxing runtime**: not deferred — confinement has shipped for Linux amd64 and arm64 hosts whose startup self-test passes, built on the Landlock and seccomp libraries above inside `internal/enforce`; every other platform runs shell commands unconfined with ordinary prompts. There is no bwrap, firejail, or container runtime, and no opt-out setting or noop backend.
- **Pre-apply scanning**: gitleaks (secrets), semgrep, gosec (SAST) — shelled out, not embedded
