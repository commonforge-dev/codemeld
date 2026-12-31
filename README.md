# codemeld

> An agentic code editor for the terminal — without vendor lock-in or telemetry, and with you in control of what it may do.

**codemeld** is a coding assistant you run in your own projects, from your own terminal. You choose the model provider and the version-control system, you decide what leaves your machine, and you set how much the agent may do before it asks, from read-only to auto-approved edits inside your project.

codemeld is for developers who work in the terminal and want a coding agent that isn't tied to one model provider or to Git. It aims for a balance between convenience and safety: fewer interruptions for routine work, and a question before anything riskier.

> **Status:** beta. Get the latest version from the [releases page](https://github.com/commonforge-dev/codemeld/releases); see [the roadmap](ROADMAP.md) for what's planned.

---

## Quick start

1. **Install.** Download a Linux binary from the [releases page](https://github.com/commonforge-dev/codemeld/releases), or run `go install codemeld.dev/codemeld/cmd/codemeld@latest`.
2. **Connect a provider.** Run `codemeld` once; it writes its global settings file and exits. Then:
   - **ChatGPT subscription:** run `codemeld auth login openai-chatgpt`.
   - **OpenRouter or Venice:** run `codemeld` again, press Esc to close the model list, type `/connect`, pick the provider, and paste its API key.

   Keep `~/.codemeld/global/settings.yaml` private: it holds your API keys and ChatGPT session token in plaintext.
3. **Start a session.** `cd` into a project and run `codemeld`. The first time, pick a model from the list that opens.

More detail: [Install](#install) and [First run](#first-run).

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

| Mode | What it is for | What it asks about |
|---|---|---|
| **Plan** | Reading, searching, and planning. | Refuses changes, except through [MCP servers](docs/mcp.md#modes): approved ones start in every mode, local ones unconfined, and tools of a server you enabled for Plan can make changes. |
| **Build** (default) | Normal work. | Asks before changes, unless you already approved them. |
| **Auto edits** | Continuous work with fewer interruptions. | Makes routine file changes inside your project, and folders you declared, without asking, and asks about the rest. |

- Switch with `/mode <plan|build|auto-edits>`, or press shift+tab to cycle through them.
- A project can choose the mode codemeld starts in with `mode.default` (`plan`, `build` or `auto_edits`), and lock it with `mode.locked: true`, so `/mode` and shift+tab refuse to switch. Put them in the project's `.codemeld/settings.yaml` to share them with everyone who approves the project, or in `.codemeld/settings.local.yaml` for yourself. Your local file wins key by key, so `mode.locked: false` there unlocks the mode for you.
- To set them in the app, open `/settings`, go to the settings tab and open `default mode and lock`: `a` saves to the shared file after you confirm, `l` saves to your local file. Changes apply at the next launch.
- `codemeld run --mode <mode>` overrides both for that run.
- Shell commands follow their own rules, and on supported Linux hosts they run inside a boundary: see [Confined shell commands (Linux)](#confined-shell-commands-linux).
- The exact rules for each mode: [docs/approvals.md](docs/approvals.md#modes).

**System One check (opt-in, off by default).** codemeld can ask a small decision model whether a shell command its own rules do not already allow only reads, and run that one command without asking when the model judges it read-only. Turning it on sends the checked command text to the model's provider; how it works, how the models were chosen and the risks: [docs/system-one.md](docs/system-one.md).

### Confined shell commands (Linux)

On Linux amd64 and arm64 hosts with Landlock ABI 3 or newer (kernel 6.2+) that pass codemeld's startup self-test, Plan and Auto edits shell commands run inside a fixed boundary.

- **Plan:** commands never change your files, and reach the network only through codemeld's proxy, which asks per destination.
- **Auto edits:** commands run without asking and can write inside the project and the folders you declared, and reach the network through codemeld's [proxy](docs/approvals.md#sandboxed-network), which asks per destination, or through [direct connections](docs/approvals.md#connect-grants); a command you saved to always run outside the sandbox does so without asking ([details](docs/approvals.md#outside-sandbox-commands)).
- **Build:** normally inside the same boundary as Auto edits, with ordinary permission rules.

In Auto edits and Build, after the sandbox refuses a command, you can approve one run of it outside the sandbox ([details and exceptions](docs/approvals.md#outside-the-sandbox)).

The status bar shows `sandbox: on` when the session can sandbox commands, and `sandbox: unavailable` when the self-test failed, the host is unsupported, or a settings file is broken ([the broken-settings case](SECURITY.md#broken-settings)); `/status` shows the reason. When the terminal is too narrow for the whole status bar, it shortens the folder and shows the provider as `CG` (ChatGPT), `OA` (OpenAI Platform), `OR` (OpenRouter) or `VE` (Venice), then leaves out `sandbox: on`; `/status` always shows the full values. The exact rules for shell commands: [docs/approvals.md](docs/approvals.md#shell-commands). How the boundary works: [docs/architecture.md](docs/architecture.md#execution-capability).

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
4. **Resume a session in the same folder:** `codemeld --resume` lists resumable sessions, and `codemeld --resume <id>` opens one.

> **Keep the global settings file private.** It is written with mode `0600`, but it holds plaintext provider API keys and your ChatGPT session token (there is no OS keychain support). Don't commit it, paste it into bug reports, or sync it to untrusted places.

### Headless and CI use

For CI or servers with an API key (`codemeld run`): the host's settings file needs the provider's entry under `provider:`, with `base_url` and `api_key`. Pick the model with `codemeld run --model <provider>/<id>`. If that API-key provider has no entry at all in `~/.codemeld/global/models.yaml`, the first such run fetches its model list once and prints `codemeld: fetching the model list for <provider>...`; after a successful fetch the run checks the whole selection again, and it rejects the selection if the fetch fails, the model is still missing or the selection is otherwise invalid (for example an effort the model does not support). A provider that already has an entry is not fetched again, and `openai-chatgpt` is never fetched this way. To avoid the fetch, load the list once in the app, through `/connect` or the model picker, or copy to the host a `models.yaml` the app wrote that lists the provider and model. For `openai` only, a set `OPENAI_API_KEY` takes precedence over the entry's `api_key` (which may then be empty) when the run sends requests. The variable does not create the entry. `/connect` checks the key you paste; a model-picker refresh, or the headless first-use fetch, for `openai` uses `OPENAI_API_KEY` first when it is set.

Check your OpenAI setup with `codemeld auth status`. It reports only the OpenAI Platform key and the ChatGPT login, reads only local files, and prints no secrets; add `--json` for machine-readable output.

---

## Configuration

| File | Purpose |
|---|---|
| `~/.codemeld/global/settings.yaml` | Provider keys, ChatGPT login, defaults, global permissions |
| `<project>/.codemeld/settings.yaml` | Project overrides. Folder approvals are saved beside it in `settings.local.yaml`. |
| `~/.codemeld/global/vcs/` and `<project>/.codemeld/vcs/` | VCS templates for `git`, `hg`, `jj`, or your own |
| `AGENTS.md` | Project guidance for the agent |
| `~/.codemeld/sessions/` | Per-session transcripts and event logs |

MCP servers a project declares, and how they are approved and connected: [docs/mcp.md](docs/mcp.md).

By default, codemeld reads only the `.codemeld/settings.yaml` in the folder you launch from. To let it search upward for the nearest one, set `discovery.boundary: project-root` in the global settings file; project files reject that key.

### Skills

A skill is a folder with a `SKILL.md` of instructions, in `~/.codemeld/skills/<name>/` or `<project>/.codemeld/skills/<name>/`. Start one with `/<name>` in the app, or let the model load it when a request matches its description. How to write one and how codemeld treats it: [docs/skills.md](docs/skills.md).

### Child agents' model

The agent can hand part of its work to child agents. They run on the main model and effort, and the agent cannot pick others.

To run one turn's child agents on another model, name the model as `provider/id`, and an effort, in your message:

```text
launch subagents using model openrouter/somemodel at effort medium
```

When you press Enter, codemeld asks whether to run this turn's child agents on that model and effort. **Use for child agents** sends the message, and the choice lasts for the one turn it starts. **Cancel** or Esc sends nothing and keeps your text.

codemeld asks only when the message names one model and one effort that model supports, or `no-reasoning`. Write the model exactly: the provider's id, such as `openrouter` or `openai-chatgpt`, then `/` and the model id as the model picker shows it. Otherwise no question appears and the message is sent as usual.

If a turn is already running, the confirmed message waits for it to end and then starts its own turn; the running turn does not change. The waiting row shows the choice, such as `[agents: OR/somemodel medium]`. Taking the message back with ↑ drops the choice, and so does codemeld discarding it because the running turn was interrupted or failed.

If the chosen model or effort is no longer available when a child agent starts, that child does not start. codemeld does not use the main model instead.

You can also save a choice for one of your own skills: [Choosing the model for a skill's child agents](docs/skills.md#choosing-the-model-for-a-skills-child-agents). Nothing else gives child agents another model: not `AGENTS.md`, the contents of files, tool output, or a skill the agent loads itself. In `codemeld run`, child agents always use the run's own model and effort.

---

## Learn more

- [Roadmap](ROADMAP.md): released versions and planned work
- [Architecture](docs/architecture.md): the main parts, platform support, the sandbox, privacy, and the rules a change must keep
- [Permissions](docs/approvals.md): what codemeld does without asking, what it asks about, and what it refuses
- [Tech stack](docs/tech-stack.md): libraries and tooling choices
- [Design rationale](docs/RATIONALE.md): what existing tools got wrong, in the author's view

Ask questions in [GitHub issues](https://github.com/commonforge-dev/codemeld/issues).

Bug reports and design feedback are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

**Repository:** [github.com/commonforge-dev/codemeld](https://github.com/commonforge-dev/codemeld) · **Website:** [codemeld.dev](https://codemeld.dev) (in development)

**License:** MIT. See [LICENSE](LICENSE).
