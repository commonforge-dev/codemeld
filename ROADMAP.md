# codemeld Roadmap

## Future work
### 2027
- Mac - currently compiles, but not tested
- FreeBSD using Jails or some other means of confinement

### 2026
- FreeBSD with prompts and no sandbox
- **0.6.0:** Local models: Ollama on local machine or another, llama.cpp, and any OpenAI-compatible

## Ongoing

## Completed
- **0.5.6 Beta:**
  - Approving a whole program works the same for every program and always shows the same clear warning
  - Auto edits: when the sandbox stops a command, codemeld can ask to run it outside the sandbox, and commands you saved for that run there without asking
  - Bottom bar and selection boxes fit narrow terminals
  - ChatGPT models are asked for the answer length OpenAI sets as their default, for shorter replies
  - Question forms always let you type your own answer
  - Security fix: errors from past-session reports no longer show a stored session's path or contents
  - Set a project's launch mode, or lock it, from settings
  - Settings: fewer tabs and a searchable list
  - Skills
    - Install skills from a folder or a public GitHub repository, after reviewing what will be copied
    - Pause, resume and uninstall skills
    - See the skills in both folders, with the reason any was skipped, and load changes without restarting
  - System One: Liquid D1.3 can be chosen for the read-only check
  - The agent can work on the file of an image you attach, not only look at it
  - When the sandbox stops a command from reading a blocked path, codemeld says so and offers to run it outside the sandbox
- **0.5.5 Beta — December 2026:**
  - A project can set its own launch mode for you alone, or lock the mode so it can't be switched during a session
  - Choose the model and effort for one message's child agents by naming them in the message and confirming, or save a choice for each of your own skills in settings
  - Each child agent's full activity is saved in its own session file, and the session reports show every agent's model, tokens, cost, errors and refused calls
  - Fix: a forked or compacted session keeps the AGENTS.md choice its parent was started with
  - Fix: the agent can read past session reports again when using a ChatGPT subscription
  - Long answers typed in question forms wrap and scroll instead of hiding earlier words, and a line separates the agent's reply from the question
  - Security fix: provider API keys are removed from error messages before they are shown or saved
  - Security fix: the agent's file tools refuse Linux's /proc folder, which can expose the environment variables of running programs
  - System One: removed the Liquid D1 choice, which OpenRouter no longer serves
  - Web search is approved once for all your trusted projects; earlier session or project approvals no longer count, so it asks again
- **0.5.4 Beta — December 2026:**
  - A prompt is still sent when an image can't be attached, with a notice naming each file left out; a prompt that was only that image sends nothing
  - Clearer messages: a missing folder in a file tool names the folder and cause, and a refused /tmp write points the agent at its own temp folder
  - Documentation corrections found by the v0.5.3 release review
  - Fix: built-in version-control commands accept file names with characters the version-control program reads literally
  - Fix: exiting, clearing or resuming a session no longer hangs while an approval, question or MCP request is open; an open approval closes as a deny
  - Fix: grep include patterns with {a,b} alternatives match files instead of finding nothing
  - Model picker: favorites sorted by provider and model, and a searchable chooser to show only favorites or a single provider
  - Plan mode: the agent counts gathered data itself and can filter approved command output through plain text tools
  - Projects you told codemeld to stop asking about are listed in settings, where you can remove one; the launch notice points there
  - Sandboxed commands can connect to a local socket they created themselves without asking
  - Security fix: Plan mode without the sandbox refuses a chained shell command when any part of it changes files
  - Security fix: a blocked file is never attached as an image, including one picked before it was blocked, and a picked file reference never becomes a command
  - Security fix: a child agent always runs on the main agent's model and effort
  - Set how many child agents run at once from settings
  - Show codemeld's version from the command line
  - The agent can read the reports on a past session by its ID, in every mode
- **0.5.3 Beta — December 2026:**
  - Commands codemeld runs because it judged them read-only (or the System One check allowed them), in Build too, get your environment without secret-looking variables, and a global setting adds variables to hide or shows ones hidden by default; /settings lists the hidden variables and why, and hides or shows one
  - Fix: a turn that fails before its request is sent shows the real error instead of a generic "did not finish cleanly" line
  - Security: codemeld no longer follows a symbolic link for an AGENTS.md found in the project folders (walking up from the launch folder) or the project codemeldignore; a linked AGENTS.md stops the launch and names the fixes, and a global setting turns following back on for links outside blocked paths
  - The agent can give a child agent its own model and effort, shown on the child's running line
  - Tool calls refused before they run, including a child agent's denied and refused calls, show as failures in the transcript
- **0.5.2 Beta — December 2026:**
  - Build: read-only shell commands with filename wildcards (such as logs/*.txt) run in the sandbox without asking
  - Each MCP server entry in the settings files has an `id` beside its `name`; codemeld fills both in when you add a server, and existing entries need an `id` added by hand
  - Fix: a codemeld running inside another sandbox can reach the network through its proxy again
  - Fixes for the v0.5.1 known issues: multi-select fields in MCP server questions, web fetch to this machine's own public addresses, and the MCP documentation
  - Free context: a warning when it falls to 20% and again at 10%, and the estimate shown in the status line
  - Rename an MCP server from settings; its approval and the permissions you saved for its tools stay in place
- **0.5.1 Beta — December 2026:**
  - Agent questions show what the agent wrote just before asking, so its explanation is never hidden behind the question screen
  - Fix: sandboxed commands no longer fail at random to connect to their own local servers in long runs
  - MCP
    - An MCP server's tools reach the model only in a message that mentions it; mentioning it once no longer keeps them for the rest of the session
    - Fix: a local server that is slow to start the first time (while its package downloads) now has up to 60 seconds to connect
    - Fixes for the v0.5.0 known issues with the security and MCP documentation
    - Servers can ask you questions during a tool call; you answer in a form, open a link they give you, or decline
- **0.5.0 Beta — December 2026:**
  MCP support
  - A server's tools are offered to the model only after you mention the server in the conversation
  - Add, pause, sign in to and remove MCP servers from settings
  - Choose which modes can use each server; its tool calls ask before running unless you save an approval
  - codemeld connects to an MCP server only after you approve it, and asks again when its settings change
  - Sign in to MCP servers through your browser or with a saved token
  - Support remote and local MCP servers
- **0.4.17 Beta:**
  - Writable folders can use environment variables such as $GOCACHE, and can be kept in the uncommitted settings.local.yaml
  - Shorter 12-character session IDs
  - Sandbox refusal notices name the command that failed
  - Sandboxed commands keep your environment (such as GOCACHE, HOME and LANG) and can set any variable themselves
- **0.4.16 Beta November 2026:**
  - Fix for the v0.4.15 known issue with external diff programs in read-only Git commands
  - Fix for the v0.4.15 known issue with the scope chooser: long choices wrap instead of being cut off
  - Security fix: Build no longer runs the text after a # comment in a shell command
  - Security fix: the web research adapter uses a fixed mcp-go release (GO-2026-6911)
  - Menus and question screens wrap long rows instead of cutting them off; clicking a row no longer selects it
  - Plan and Build mode prompts corrected for the sandbox, Plan-mode denials, wildcards and follow-up questions
  - Child agents can be given exact files, folders and moves inside declared writable folders in Auto edits
  - Auto edits moves where both ends are in the project or a declared writable folder run without asking
- **0.4.15 Beta November 2026:**
  - Build can run matching commands listed in admitted project settings.local.yaml outside the sandbox, subject to ordinary authorization and supported command forms
  - Fewer repeat prompts: saved approvals for piped or chained commands still apply when error output is merged
  - Fix for the v0.4.14 known issue with unrecorded version-control connections
  - Fix: the ChatGPT model gpt-6.2-astra no longer fails every turn in the editor with an HTTP 400 error before the model runs
  - Sandboxed pipes pass up to sessions.max_pipe_bytes (16 MiB by default) to the next command, separately from the model's output limit
  - Security fix for the v0.4.14 known issue with directory tools
  - Security fix: a settings file or folder that cannot be read now makes codemeld ask again instead of approving automatically
  - Security fix: a web fetch stops after you deny a redirect instead of retrying over plain HTTP
  - Security fix: read-only Git dispatch suppresses repository-configured fsmonitor, pager, external diff and textconv programs; other configured programs are not isolated
  - The model is told when a command's output, or what was piped into it, was cut at the output limit
- **0.4.14 Beta — November 2026:**
  - ChatGPT models: codemeld looks up OpenAI's current client version and falls back to the last version it saved, or a built-in one, if the lookup fails
  - Folders that sandboxed commands may write to can be added and removed in settings
  - Headless runs can use a model from a provider whose models codemeld hasn't loaded yet
  - How long codemeld waits for a model that sends nothing is configurable
  - Model prompts and documentation corrected for sandboxed network access and inherited variables
  - OpenRouter model settings show how many providers fit your price caps, and their speed range
  - Security fix: directory tools that walk the project folder itself or a folder outside the project can no longer be led into a blocked folder by a link swapped in after the blocked check
  - When a sandboxed command fails because it wrote outside the allowed folders, codemeld tells you which folder and how to allow it
- **0.4.13 Beta — November 2026:**
  - Sandboxed Auto edits can amend the last commit without asking, unless the local repository shows it has been shared (pushed or public)
  - Build mode runs the commands you approve inside the sandbox, except ones on your saved outside-sandbox list; when a command fails on a write codemeld can identify, it names the refused folder and can run the command once outside the sandbox after asking
  - Fix for the v0.4.12 known issue with reading files
- **0.4.12 Beta — November 2026:**
  - Sandboxed commands can connect to local services you approve, such as a database or a test's own server
  - Fix for the v0.4.11 known issue with switching sessions, and a partial fix for the one with reading files
- **0.4.11 Beta — November 2026:**
  - Sandboxed shell commands with wildcards (such as *.go) run instead of being refused
  - Sandboxed shell commands with $(), heredocs, for/while loops and cd run instead of being refused
  - Sandboxed commands reach the internet through codemeld's proxy, which asks per host and port; answers can be saved for the project or everywhere
- **0.4.10 Beta — November 2026:**
  - Fix for the v0.4.9 known issue
  - Sandboxed commands build and lint when the launch environment points other temp variables at codemeld's temp folder
  - Two resumes of the same session at launch (`codemeld --resume`) can no longer overwrite each other
  - Documentation corrections found by the v0.4.9 release review
- **0.4.9 Beta — November 2026:**
  - Sandboxed Auto edits: shell commands can't write the existing Git or Mercurial history at the project and declared writable folders (nested and newly created repositories stay writable), and codemeld's built-in version-control writes from its own templates run without asking while settings are valid
  - Plan mode commands get their own temporary folder; project files stay read-only
  - Sessions from a newer codemeld with the same schema version open in an older one, which skips the event kinds it doesn't recognise and says so; an unknown record type or a newer schema version is still refused
- **0.4.8 Beta — October 2026:**
  - Fixes for the v0.4.7 known issues
  - OpenRouter: per-model quantization preference or requirement, and one table for every model's price caps
- **0.4.7 Alpha October 2026:**
  - Cost of each session as reported by the provider
  - Declare a model's context window: codemeld shows the session's input and output tokens against it and warns when a turn's input, added up over its rounds, reaches 90% of it
  - Explanation line for each OpenRouter and general setting
  - Fewer permission prompts: a read-only shell command can run once without asking, after codemeld's structural checks and a SYSTEMONE read-only judgement
  - Fewer prompts in sandboxed Auto edits: any shell command runs, and files in allowed folders can be deleted, without asking; history-rewrite commands also run but cannot write the project's protected history, and network access still asks
  - Read-only child agents: hand read-only work to a child agent in any mode, Plan included
  - Sandboxed shell commands work more often: git runs while ~/.gitconfig is blocked, commands get your environment with secret-looking variables and credential URLs removed (not every secret can be recognised), and mise, cargo and uv can start other programs
  - Shell commands time out instead of running forever
  - Skills, usable from slash commands and by the model

- **0.4.6 Alpha — October 2026:**
  - Auto recognizes more forms of delete and history-rewrite commands and asks before them when commands run without the sandbox
  - Child agents are authorized by the operations they declare, and report what was refused
  - Child agents can create the folders they declare
  - Clearer agent questions: context on its own screen and a description for each option
  - Fixes for the v0.4.5 known issues
  - Launch question for a crashed child agent's file moves that changed after the crash
  - No false "interrupted child agent" warning while another codemeld runs a child agent
  - Sandboxed Auto edits commands can write to your declared writable folders

- **0.4.5 Alpha — October 2026:**
  Permission updates:
  - Blocked paths: a `blocked_paths` setting lists files and folders that codemeld's file and search tools and sandboxed commands never read; `~/.codemeld` is blocked to them, except that sandboxed commands can read global skills, and changes to the list apply while codemeld runs
  - Folder trust replaced by the approved-projects list
  - Headless shell denials tell the model how to retry with a read-only command
  - Linux sandbox for shell commands, so Auto and Plan run project commands without asking (they ask again while a settings file is broken)
  - Local and shared project settings: personal approvals go in the uncommitted `settings.local.yaml`; `/settings` can share a grant into the team's `settings.yaml` or remove one from it
  - Shell permission fixes to reduce permission prompts

  Security and safeguards
  - Runaway-turn guard: a turn wraps up after 200 model rounds or when the model repeats the same tool calls three rounds in a row

  UI and stability updates:
  - Click-to-copy controls
  - Codemeld run prints only the final answer on stdout; tool-round narration goes to stderr
  - Codemeld sessions list lists recorded sessions without opening the resume picker (--all for every folder, --json)
  - OpenRouter routing controls: sort order (including best value), per-model max-price caps, data collection, `require_parameters`, and a record of which upstream provider served each reply, an estimated price for each sort mode, and a clear error naming the filters when they exclude every provider
  - Prompt-cache hints sent to providers that support them
  - Reply footer shows completion time
  - Resume pickers show session times in local time
  - Send messages before complete turn finishes
  - Session retention days editable in /settings
  - Session titles: a session is titled from its first message, and streaming-only providers and `codemeld run` get a model-generated title after the first turn (`--title` turns the headless request off)
  - Status line shows sandbox: on or sandbox: unavailable for the current mode, explained in /help and CLI help
  - Streaming code-fence styling

- **0.4 Alpha — August 2026:** Exa-backed web search and Web fetch. System prompt improvements.
- **0.3 Alpha — July 2026:** Stability improvements: Reduce prompts for safe commands and UI fixes.
- **0.2 Alpha — July 2026:** Usability and stability enhancements.
- **0.1 Alpha — June 2026:** The editor came up; basic operation.

