# codemeld

> An agentic code editor for the terminal — without vendor lock-in or telemetry, and with you in control of what it may do.

**codemeld** is a coding assistant you run in your own projects, from your own terminal. You choose the model provider and the version-control system, you decide what leaves your machine, and you set how much the agent may do before it asks, from read-only to auto-approved edits inside your project.

> **Status:** beta. Get the latest version from the [releases page](https://github.com/commonforge-dev/codemeld/releases/latest); see [the roadmap](ROADMAP.md) for what's planned.

---

## Why try it

- **Your choice of provider:** ChatGPT subscription, OpenRouter, or Venice.
- **Your choice of version control:** Git, Jujutsu, and Mercurial work out of the box. Other systems are added with YAML templates.
- **Permission modes** from read-only to auto-approved edits inside your project. See below.
- **No phone-home:** no telemetry, analytics, crash reporter, or auto-updater.
- **Open formats:** config and permissions are YAML, and each session is a JSON-lines log you can query with `jq`.

### OpenRouter features

Get the most out of OpenRouter:

- **Speed or value:** route each request to the fastest provider, or to the fastest of those at least as fast as the median and priced within 20% of the cheapest of them. When codemeld cannot pick one that way, because none qualifies or the provider list cannot be read, it asks OpenRouter to sort by price.
- **Price caps per model:** get speed without landing on the most expensive providers.
- **Quantization control:** let a model prefer or require the quantization levels you list, tried in your order.
- **One place for it all:** `/openrouter` opens these settings, with a models table holding each model's price caps and quantization levels.

## Before you try it

- **Beta.** Stable enough for everyday work, and still changing quickly, so expect changes between releases. See the [roadmap](ROADMAP.md).
- **Linux first.** Release binaries and the sandbox are Linux-only; see [Runs where developers work](#runs-where-developers-work).
- **Built with AI assistance.**

---

## Permission modes

A mode sets how much the agent may do before it stops to ask. It never replaces the permission system.

| Mode | What the agent may do | Changes |
|---|---|---|
| **Plan** | Read, search, and plan. | Denied. Write tools aren't offered to the model, and mutating requests to codemeld's own tools are refused without a prompt. On a host with confined shell commands (below), Plan's shell commands run inside the boundary, where they never change your files: writes fail everywhere except `/dev/null` and a private temp folder (cleanup is attempted, but the folder may remain; see below). |
| **Build** (default) | Normal work. | Prompted, unless an existing grant covers the request. |
| **Auto edits** | Continuous work with fewer interruptions. | Auto-approved inside your project: creating, editing, making folders, and moving files. Creating, editing, and making folders are also auto-approved inside a declared `writable_folders` entry, and so is a move with each end inside the project or a declared entry (see below). With shell commands confined and no settings file broken, deleting is auto-approved inside the project and declared folders too, and so are the version-control tools' write actions (such as commit, add and stash) when their templates are codemeld's own built-ins or unchanged copies of them. Customized version-control templates receive no routine-write auto-approval. Other changes receive no additional Auto edits approval beyond the rules above; ordinary declared-scope, grant and turn-approval rules still apply. |

- Switch with `/mode <plan|build|auto-edits>`, or press shift+tab to cycle through them.
- Auto edits covers only those four operations, plus deleting and product-authored version-control write actions while shell commands are confined (below) and no settings file is broken, and, for file operations, only when the target, after symlinks are resolved, is inside the project, or, for creating, editing, making folders, deleting and moving, inside a folder declared in `writable_folders` while shell commands are confined and no settings file is broken. Deleting the project folder or a declared folder itself still prompts. A move needs each end inside the project or a declared folder; moving the project folder or a declared folder itself still prompts.
- Declared file scopes resolve first. Otherwise, in Auto edits, an `edit`, `create`, `mkdir`, `delete` or `move` call asks even when a saved grant or a turn approval would cover it if its target is inside the Git or Mercurial history store of a repository at the project root or at a `writable_folders` root (including selector files such as `.git/config` and `.hg/hgrc`), either end of a move is inside one, it deletes or moves a folder that contains one, or codemeld cannot discover those stores. Without an approver, the call cannot proceed. Reads, shell commands and version-control tool actions are not covered by this rule.
- Auto-edit approvals are per call. Nothing is stored, so switching back to Build applies from the next tool call.
- Shell commands follow their own rules. On a supported Linux host they run inside a boundary (below). Elsewhere they prompt, and Plan refuses mutating ones.

What codemeld asks and when: [docs/approvals.md](docs/approvals.md).

**System One check (opt-in, off by default).** In Plan and Auto edits, codemeld can ask a small decision model whether a shell command that would otherwise prompt only reads, and run that one command without asking when the model is confident. It is never used in Build, never for network access, deletion, or history rewrites, and it saves no approval. Turning it on sends the checked command text to the model's provider and accepts a model's judgment in place of a proof. How the models were chosen and the risks: [docs/system-one.md](docs/system-one.md).

### Confined shell commands (Linux)

On Linux amd64 and arm64 hosts with Landlock ABI 3 or newer (kernel 6.2+) that pass codemeld's startup self-test, Plan and Auto edits shell commands run inside a fixed boundary. No setting turns it off.

- **Plan:** never changes your files and reaches the network only through codemeld's proxy, which asks per destination (host and port). Commands may write only `/dev/null` and a private temp folder for the session (their `TMPDIR`, which also holds Go's build cache). A headless run attempts to remove that folder when it returns and reports a failure; a normal interactive exit, even a clean `/exit`, skips that cleanup, so the folder can remain. The next Linux launch attempts to remove a recorded folder whose process is gone only when the recorded device, inode and birth time prove codemeld created it, and reports a failure or a folder it cannot prove; a missing record or birth time, a mismatch or a failed removal leaves the folder behind. Temporary build and test files work there; project outputs, module downloads, `go.mod`/`go.sum` updates and file mode or time changes still fail.
- **Auto edits:** writes only to the project's top-level files and folders (not `.codemeld`), a private temp folder for the session, and folders declared in `writable_folders`, but not the Git or Mercurial history store of a repository at the project root or at a declared folder's root, including a worktree's `.git` pointer file (a nested repository stays writable, and a repository created after a command starts is not protected for it); a history rewrite runs without asking and fails if it writes a protected store. Network goes through codemeld's proxy, approved per destination whatever the program's name, and only to public addresses that are not this machine's; saved answers live in `domain_grants` ([details](docs/approvals.md#sandboxed-network)). When the self-test's connection check also passes, a command can also connect directly where a connect grant or the connect prompt allows; when its listening check passes too, it can listen on a loopback TCP port or a Unix socket in its write roots and reach a loopback TCP endpoint it bound without a prompt ([direct connections](docs/approvals.md#connect-grants)).
- **Build:** normally inside the same boundary as Auto edits, with ordinary permission rules; after the sandbox refuses a command, you can approve one run of it outside the sandbox ([details](docs/approvals.md#outside-the-sandbox)).

The status bar shows `sandbox: on` or `sandbox: unavailable`. `sandbox: on` means the session can sandbox commands; a Build command that matches a listed `outside_sandbox_commands` entry, or an approved outside-sandbox retry, runs outside it. `unavailable` means either the self-test failed or the host is unsupported, so commands run outside the boundary with ordinary prompts and Plan's usual refusals, or a settings file is broken, so commands stay confined and every Plan and Auto edits shell command asks, while Build keeps its ordinary rules, so a read-only or already-approved command still runs without asking ([the broken-settings case](SECURITY.md#broken-settings)). `/status` shows the reason. The security model and what the boundary does not cover: [SECURITY.md](SECURITY.md). How the boundary works: [docs/architecture.md](docs/architecture.md#execution-capability).

---

## Runs where developers work

- **Linux** is the tested target. macOS and FreeBSD build but are untested. Windows is not supported.
- **One binary** with no runtime, `npm install`, Python virtualenv, or Docker. Built with `mise run build`, it is static.
- **Release binaries are Linux-only.** Linux amd64 and arm64 binaries are attached to each GitHub release. Elsewhere, install with `go install` or build from source.
- **Confined shell commands** are Linux amd64/arm64 only. Elsewhere the status bar shows `sandbox: unavailable`.
- **The structured `move` tool** is Linux-only. Elsewhere it refuses to move anything rather than risk overwriting a destination.

---

## Install

### From Binaries
See [Releases](https://github.com/commonforge-dev/codemeld/releases)


### With the Go toolchain

Needs the Go version on the `go` line of `go.mod`.

```sh
go install codemeld.dev/codemeld/cmd/codemeld@latest
```

The binary lands in `$(go env GOBIN)`, or `$(go env GOPATH)/bin` when `GOBIN` is unset. Put that folder on your `$PATH`.

### From source

Requires [mise](https://mise.jdx.dev/), which manages the Go version.

```sh
git clone https://github.com/commonforge-dev/codemeld
cd codemeld
mise install        # installs the Go version declared in mise.toml
mise run build      # produces ./codemeld
```

Then follow the steps below, using `./codemeld` in place of `codemeld`.

---

## First run

1. **Run `codemeld` once.** It writes `~/.codemeld/global/settings.yaml`, with comments explaining each key, and exits.
2. **Run it in a project:** `cd ~/code/myproject && codemeld`
3. **Connect a provider.**
   - **API key (OpenAI Platform, OpenRouter, or Venice):** type `/connect`, pick the provider, and paste its key. The key is hidden as you type, checked by loading the provider's models, and saved to the global settings file only if that check succeeds. `/connect openrouter` skips the picker.
   - **ChatGPT subscription** (no API key): run `codemeld auth login openai-chatgpt` in your shell. This prints a URL to open in your browser, with a device-code fallback if the local callback listener cannot bind.

   A ChatGPT subscription and the OpenAI Platform are separate, separately billed options.

   For CI or servers with an API key (`codemeld run`): the host's settings file needs the provider's entry under `provider:`, with `base_url` and `api_key`. Pick the model with `codemeld run --model <provider>/<id>`. If that API-key provider has no entry at all in `~/.codemeld/global/models.yaml`, the first such run fetches its model list once and prints `codemeld: fetching the model list for <provider>...`; after a successful fetch the run checks the whole selection again, and it rejects the selection if the fetch fails, the model is still missing or the selection is otherwise invalid (for example an effort the model does not support). A provider that already has an entry is not fetched again, and `openai-chatgpt` is never fetched this way. To avoid the fetch, load the list once in the app, through `/connect` or the model picker, or copy to the host a `models.yaml` the app wrote that lists the provider and model. For `openai` only, a set `OPENAI_API_KEY` takes precedence over the entry's `api_key` (which may then be empty) when the run sends requests. The variable does not create the entry. `/connect` checks the key you paste; a model-picker refresh, or the headless first-use fetch, for `openai` uses `OPENAI_API_KEY` first when it is set.

   Check your OpenAI setup with `codemeld auth status`. It reports only the OpenAI Platform key and the ChatGPT login, reads only local files, and prints no secrets; add `--json` for machine-readable output.
4. **Resume a session in the same folder:** `codemeld --resume` lists resumable sessions, and `codemeld --resume <id>` opens one.

> **Keep the global settings file private.** It is written with mode `0600`, but it holds plaintext provider API keys and your ChatGPT session token (there is no OS keychain support). Don't commit it, paste it into bug reports, or sync it to untrusted places.

---

## Configuration

| File | Purpose |
|---|---|
| `~/.codemeld/global/settings.yaml` | Provider keys, ChatGPT login, defaults, global permissions |
| `<project>/.codemeld/settings.yaml` | Project overrides. Folder approvals are saved beside it in `settings.local.yaml`. |
| `~/.codemeld/global/vcs/` and `<project>/.codemeld/vcs/` | VCS templates for `git`, `hg`, `jj`, or your own |
| `AGENTS.md` | Project guidance for the agent |
| `~/.codemeld/sessions/` | Per-session transcripts and event logs |

By default, codemeld reads only the `.codemeld/settings.yaml` in the folder you launch from. To let it search upward for the nearest one, set `discovery.boundary: project-root` in the global settings file; project files reject that key.

### Skills

A skill is a folder with a `SKILL.md` of instructions, in `~/.codemeld/skills/<name>/` or `<project>/.codemeld/skills/<name>/`. Start one with `/<name>` in the app, or let the model load it when a request matches its description. How to write one and how codemeld treats it: [docs/skills.md](docs/skills.md).

---

## Learn more

- [Roadmap](ROADMAP.md): released versions and planned work
- [Architecture](docs/architecture.md): the main parts, platform support, the sandbox, privacy, and the rules a change must keep
- [Permissions](docs/approvals.md): what codemeld does without asking, what it asks about, and what it refuses
- [Tech stack](docs/tech-stack.md): libraries and tooling choices
- [Design rationale](docs/RATIONALE.md): what existing tools got wrong, in the author's view

Bug reports and design feedback are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

**Repository:** [github.com/commonforge-dev/codemeld](https://github.com/commonforge-dev/codemeld) · **Website:** [codemeld.dev](https://codemeld.dev) (in development)

**License:** MIT. See [LICENSE](LICENSE).
