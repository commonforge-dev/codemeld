# Skills

A skill is a folder of instructions, and optionally scripts or other files, that you or the model
can call on by name. This page covers where skills live, how to install, pause and remove them, how
to write one, how each side starts one, and what the sandbox lets skill scripts do.

## Where skills live

codemeld reads skills from two folders, one skill per subfolder:

- `~/.codemeld/skills/<name>/`, for every project;
- `<project>/.codemeld/skills/<name>/`, for one project.

Each skill folder holds a `SKILL.md`. codemeld looks only at the folders directly inside these two,
not deeper. Other folders, such as `.claude/skills` or `.agents/skills`, are not read.

When both folders have a valid skill with the same name, the project's skill is loaded instead of
yours, and codemeld warns at startup. If the project's skill is invalid, it is skipped and your
global skill stays loaded.

Project skills are read whether or not you approved the project's settings; see
[Project approval for cloned repositories](approvals.md#project-approval-for-cloned-repositories).

## Managing skills with /skills

Type `/skills` in the interactive app to see your skills and to add, pause or remove them. Move with
the arrow keys, press Enter to act on a row, and press Esc to go back one step. What you were typing
in the prompt is still there when you close the page.

The page starts with the full paths of the global and the project skills folder. If you have no
skills yet, it says so and offers three actions:

- **Install from folder** copies skills from a folder on your computer. See
  [Installing from a folder](#installing-from-a-folder).
- **Install from GitHub** downloads skills from a public repository. See
  [Installing from GitHub](#installing-from-github).
- **Rescan skills** reads both skills folders again. Use it after you add, edit or delete a skill
  outside `/skills`.

A skills folder that does not exist counts as empty. codemeld creates it when you first install
something into it.

Installed skills follow, in name order. When a project and a global skill have the same name, the
project's comes first; any remaining ties are ordered by path. Each has a label:

- **active**: loaded and ready to use.
- **paused**: you turned it off. See [Pausing and resuming](#pausing-and-resuming).
- **shadowed**: a global skill hidden in this project by a project skill with the same name. It can
  be paused as well.
- **Uninstall not finished**: see [Uninstalling](#uninstalling).

Below them, **Not loaded** lists each skill folder that codemeld skipped, with its path and the
reason, such as a missing description. One broken skill does not stop the others from loading. A
folder without a `SKILL.md` is ignored.

Press Enter on a skill to see its scope (global or project), its description, the full path of its
`SKILL.md`, and whether it cannot be started by the model or by a slash command. The instructions
themselves are not shown. From here, Enter pauses or resumes the skill and `u` uninstalls it.

Everything here works offline, except **Install from GitHub**.

`/skills` is only in the interactive app, and only you can use it: the model has no tool for
installing, pausing or removing skills.

### When a change is refused

Skills can change only while codemeld is idle. During a turn or a `/compact`, `/skills` shows
`not available while a turn is running` or `not available while compaction is running` and changes
nothing; try again when it ends. While another change is still being made, it shows
`skills are already being updated`.

It also works the other way. From the start of a change until the new list is in place, codemeld
starts no turn: a message you send stays in the prompt, with the notice
`skills are being updated; your input was kept`.

## Installing from a folder

1. In `/skills`, choose **Install from folder** and type a folder path. It can be a full path, a
   path relative to the project folder, `~`, or a path starting with `~/`. It is not a shell command,
   so `$HOME` or `*` have no special meaning.
2. codemeld reads the folder and lists the skills it found. If the path is empty, does not exist, is
   not a folder or goes through a link, it says so and you can correct it.
3. Choose what to install. See [Reviewing and installing](#reviewing-and-installing).

This works offline and runs no other program.

You can point at one skill or at a whole collection. codemeld searches every subfolder and lists the
skills in path order. A folder with a `SKILL.md` is a skill, and codemeld looks no deeper inside it:
everything below is part of that skill. So a source can hold `writing/release-notes/SKILL.md`, while
the installed copy goes directly into the skills folder, as `release-notes/SKILL.md`.

### Limits

These apply to everything in the source, before codemeld picks out the skills. Hidden folders such
as `.git` count too, so point at the subfolder that holds the skills when you can.

- at most 10,000 files and folders, no more than 16 levels below the source folder;
- at most 10 MiB per file and 64 MiB in total, uncompressed;
- for each `SKILL.md`, at most `agent_instructions.max_file_bytes` bytes (65536 by default).

A source is refused as a whole, and nothing is installed, when it is over a limit, or contains a
link, a hard-linked file, a mounted folder, a special file such as a device or pipe, or an unsafe
name such as `..`.

## Installing from GitHub

codemeld downloads only from public repositories, only when you ask, and asks before every download.
Two forms of link work:

- `https://github.com/<owner>/<repo>`: the whole repository, from its default branch;
- `https://github.com/<owner>/<repo>/tree/<ref>/<folder>`: one folder, where `<ref>` is a branch, a
  tag, or a full 40-character commit id.

Anything else is refused before any connection: other sites, links to a file, a `/tree/` link
without a folder, a `/` at the end, or extra text after `?` or `#`.

### First answer: may codemeld connect?

After you enter the link, codemeld shows the repository, the branch, tag or commit and the folder
you asked for, and the two servers it will connect to:

- `api.github.com`, to check that the repository is public and to find the commit;
- `codeload.github.com`, to download that commit as a ZIP archive.

Nothing, not even a lookup of those names, happens until you choose **Download**. **Cancel** is
selected at first. Trying again asks again.

Two things to know before you agree:

- GitHub may see the beginning of the folder path. In `/tree/release/v2/skills`, the branch could be
  `release` or `release/v2`, so codemeld asks GitHub about both.
- GitHub always sends the whole repository, even when the link names one folder.

codemeld checks every way to read the link. If more than one branch, tag or commit fits, or none
does, it stops and does not guess. If a tag and a branch share a name, use the full commit id. Once
one match is found, codemeld downloads exactly that commit, so a later push cannot change what you
review. It looks for skills only in the folder you named, in the same way as for a
[local folder](#installing-from-a-folder).

The connection is direct, encrypted HTTPS on port 443 with GitHub's certificate checked. codemeld
connects only to a public internet address that is not this computer's own, sends no credentials or
cookies, ignores proxy settings, and follows no redirects.

One download may take at most 30 seconds, 32 requests to `api.github.com` with at most 1 MiB per
reply, and one archive of at most 20 MiB. The [limits](#limits) above then apply to the whole
unpacked repository, not only to your folder. If a limit is reached, GitHub limits your requests,
an error occurs, or you press Esc, nothing is installed. codemeld does not retry by itself.

### Second answer: install these skills?

Agreeing to the download installs nothing. codemeld next shows what it found and asks again, as it
does for a local folder.

## Reviewing and installing

The review always appears, even for a single skill. It shows the source, the commit for a GitHub
download, and every skill found. For the skill under the cursor it also shows its path in the source,
its description, its files, where it would go, and whether it would hide or be hidden by a skill with
the same name. Executable files are marked `(executable)`. An empty result shows
**No skills found.**

Nothing is selected at first:

1. Press `s` to switch between **Project** (`<project>/.codemeld/skills`, the default) and **Global**
   (`~/.codemeld/skills`). All skills in one install go to the same place, and switching clears your
   selection.
2. Press Space on each skill you want. You must pick at least one.
3. Press Enter. codemeld lists the final folders and reminds you that the instructions and bundled
   scripts are untrusted. If the skills you picked contain executable files, it also shows how many,
   such as `Includes 2 executable files.` Read a skill you do not know before you use it: its
   instructions go to the model.
4. Choose **Install**. **Cancel** is selected at first.

You cannot select a skill marked:

- `invalid`: its `SKILL.md` breaks one of the [rules](#writing-skillmd), its name belongs to a
  built-in command, or its name appears more than once in the source. In that last case codemeld
  refuses all the copies, because it cannot know which one you want.
- `conflict: destination exists`: something is already at that path, even a broken link. codemeld
  never overwrites. To replace a skill, uninstall it first.

Installing copies exactly the files you reviewed, supporting files included. codemeld does not read
the source again, download again, or run anything. The copies are readable and writable only by you.
A file that its owner could run in the source stays executable, but only for you. Every other file is
not executable: start such a script through its interpreter, such as `sh scripts/run.sh`, or mark it
executable yourself.

Each skill folder appears complete or not at all. If one skill fails, the ones already installed
stay; if you press Esc while codemeld is installing, the remaining ones are skipped as `cancelled`.
The result lists each skill as `installed`, `skipped` or `failed`, with the reason. Lines
starting with `Cleanup failed:` mean a temporary folder named `codemeld-skill-install-…` may be left
behind. That does not undo the install, and the next install removes such leftovers when it can.

Installing and uninstalling through `/skills` work only on Linux, and not when the path to the skills
folder goes through a link. In those cases, copy or delete the skill folder yourself and choose
**Rescan skills**.

## Pausing and resuming

Pause a skill to stop using it without deleting it. Open it in `/skills` and press Enter for
**Pause**, and again for **Resume**.

A paused skill cannot be started by you or the model, is not in the model's list, and none of its
files, `SKILL.md` included, can be read with the `skill` tool. The pause stays after a restart and
also applies to `codemeld run`, which has no way to manage skills itself.

A pause belongs to one installed copy:

- Pausing a global skill pauses it in every project.
- Pausing a project skill pauses it only in that project folder.
- A paused project skill still hides the global skill with the same name. Resuming a hidden global
  skill does not bring it to the front either. To use the global one, uninstall or rename the
  project's.

codemeld keeps pauses by name in `~/.codemeld/skills-paused.json`. It changes neither the skill's
files nor the project's settings. A pause is not a lock: a command that can read the folder can still
read a paused skill.

There are three ways to stop using a skill:

| | Slash command | Model starts it | Model reads its files with the `skill` tool | Files on disk |
|---|---|---|---|---|
| `disable-model-invocation: true` | works | no | yes | kept |
| **Pause** | no | no | no | kept |
| **Uninstall** | no | no | no | deleted |

## Uninstalling

Open the skill in `/skills` and press `u`. codemeld shows its name, scope and full folder path, with
**Cancel** selected. **Uninstall** permanently deletes that folder, including your edits and any
extra files. There is no undo.

This works for every installed copy, whether you installed it through `/skills` or copied it there
yourself, and also when it is paused or shadowed. codemeld deletes only that one folder, which must
sit directly in the skills folder and hold a regular `SKILL.md`. It does not follow links: a link
inside the folder is deleted, but not what it points to. The folder or repository you installed from
is not touched.

After a complete deletion, codemeld also removes that copy's pause. Pauses of other skills stay, also
of one with the same name in the other scope. If a global skill with the same name was hidden, it
becomes active, unless it is paused.

### When an uninstall does not finish

If codemeld deletes some files but cannot delete others, for example because of their permissions, it
says `partly done, and deleted files cannot be restored`, followed by the reason. What to do next
depends on whether the skill is still in the list:

- **It is listed as Uninstall not finished.** codemeld renames `SKILL.md` to
  `SKILL.md.uninstalling` before it deletes anything, and that file is still there. The skill no
  longer loads, so a global skill with the same name can take its place. The details show the full
  path of `SKILL.md.uninstalling` instead of `SKILL.md`, and no description. Fix the cause, such as
  the file permission, and choose **Uninstall** again. It is the only action offered.
- **It is no longer listed.** `SKILL.md.uninstalling` was already deleted, but the folder itself could
  not be removed. `/skills` cannot finish this. The message gives the folder path; delete that
  folder by hand.

### When only the pause is left

A pause can outlive its skill: when you delete the folder yourself, when an uninstall does not
finish, or when codemeld reports `deleted, but its pause could not be removed`. If you later install
a skill with that name in the same place, it starts paused. Choose **Resume** to use it.

A different message needs no action now:

```text
the skill's pause was removed, but codemeld could not confirm it was written to the disk. It may come back if the computer loses power.
```

Here the skill was deleted and its pause was removed. Only if the computer loses power soon after
might the old pause return.

## Quitting during an install or uninstall

If you quit codemeld during one of these, it does this before it exits:

- **Install**: codemeld cancels it, also while it is downloading or waiting for your choice, and
  removes its temporary files. It waits at most 5 seconds for this. Skills already installed stay.
- **Uninstall**: codemeld finishes an uninstall that has started, without a time limit.

Press Ctrl+C to stop either wait. If the wait ends before the work is done, codemeld says what may be
left behind:

- **After an install**: a temporary folder named `codemeld-skill-install-…`, in the system temp folder
  or beside the skills folder. No skill is left half installed. The next install you start in the same
  project removes the temporary folder when it can.
- **After an uninstall**: part of the skill's folder. codemeld does not remove it by itself. If the
  skill is still listed in `/skills`, uninstall it again. If not, delete what is left by hand: the
  skill's folder, or an empty folder named `.uninstalling-…` in the skills folder. If the skill was
  paused, [its pause may be left](#when-only-the-pause-is-left) too.

## When something goes wrong

**Was my change saved?** The message tells you:

- `not saved:`, `not deleted:` or `Nothing was installed`: nothing changed. If another codemeld
  process is changing skills at that moment, codemeld does not wait for it. Try again yourself.
- `the change was saved, but skills are not active:` or `Installed but activation failed:`: the
  change is on disk and stays there, but codemeld could not load the skills afterwards. Fix the
  problem it names and choose **Rescan skills**.
- After a pause:

  ```text
  paused, but codemeld could not confirm it was written to the disk. It may be lost if the computer loses power.
  ```

  Resume shows the same text starting with `resumed`. The change was saved and is in effect. It could
  be lost only if the computer loses power before the disk finishes writing.

codemeld does not undo a saved change when a later step fails.

**No skills are active.** If a skills folder exists but cannot be read, or leads somewhere codemeld
does not load skills from, if `skills-paused.json` cannot be read or is damaged, or if the new list
of skill commands cannot be built, codemeld turns off all skills rather than guess which ones you
want. No skill's slash command, model list or `skill` tool is left, but `/skills` still opens, shows
the reason, and offers **Rescan skills**. Fix the problem, then rescan. You can also delete a damaged
`skills-paused.json`, but that resumes every paused skill.

## Writing SKILL.md

`SKILL.md` starts with YAML front matter between two `---` lines, followed by the instructions:

```markdown
---
name: release-notes
description: Draft release notes from the commits since the last tag.
---
Read the log since the last tag and group the changes by area. $ARGUMENTS
```

- **`name`** must equal the folder name. When it is missing, empty or `null`, the folder name is
  used. A name is 1 to 64 characters of lowercase letters, digits and single hyphens between them,
  such as `release-notes` or `7zip` (the pattern `^[a-z0-9]+(-[a-z0-9]+)*$`).
- **`description`** is required. After surrounding spaces are trimmed it must not be empty, and it
  may be at most 1024 characters (Unicode code points). `null` counts as missing.
- **`disable-model-invocation`**, optional, is `true` or `false`. See
  [How the model uses skills](#how-the-model-uses-skills).

codemeld reads only those three keys. Others, such as `allowed-tools`, `context` or `model`, are
ignored. A `model` key sets nothing, for child agents either; see
[Choosing the model for a skill's child agents](#choosing-the-model-for-a-skills-child-agents).
A key codemeld reads that has the wrong type, such as a `name` that is a number or a
`disable-model-invocation` that is `null` or a string, makes codemeld skip the whole skill.

`SKILL.md` may be at most `agent_instructions.max_file_bytes` bytes, 65536 (64 KiB) by default. This
is the same setting that limits `AGENTS.md`.

A skill that breaks one of these rules is not loaded. codemeld says why at startup, and `/skills`
lists it under **Not loaded**.

## Starting a skill yourself

In the interactive app, type `/<name>`, optionally followed by text: `/release-notes since v0.4`.
codemeld sends the skill's instructions to the model as your message. Tab completes the names of
active skills. `codemeld run` has no slash commands.

The text after the name replaces each `$ARGUMENTS` in the instructions, except one followed by `[`.
A backslash before the dollar sign, `\$ARGUMENTS`, stops the replacement, and both the backslash and
the rest stay in the message. When nothing was replaced and you typed text, codemeld adds it at the
end, after a blank line, as `ARGUMENTS: <your text>`.

codemeld does nothing else to the instructions. Lines starting with `!` are not run, and `$0` or
`$ARGUMENTS[0]` are not replaced: they reach the model as written.

A slash command needs a name that starts with a letter. A skill such as `7zip` loads, but it gets no
slash command. codemeld warns at startup, and the skill's details in `/skills` say so.

## Choosing the model for a skill's child agents

Child agents run on the main model and effort unless you
[choose others in a message](../README.md#child-agents-model). For a skill in `~/.codemeld/skills`,
you can save the choice instead:

1. Open `/settings`, go to the **settings** tab, and press Enter on **Skill child agent models**.
2. Press Enter on the skill and type the model and effort as `provider/id effort`, such as
   `openrouter/somemodel medium`. To clear it later, press `r` on the skill.

The choice is saved only in `~/.codemeld/global/settings.yaml`. A project's settings files cannot
hold it.

It applies when you type `/<name>`, for that turn only. codemeld does not ask; it shows one line:

```text
/release-notes: child agents this turn run on openrouter/somemodel at medium (skill setting)
```

The line shows when that turn starts, also when the command waited for a running turn to end.

A model named in the text after `/<name>` is not used for child agents.

The saved choice does not apply:

- after the skill's instructions change. codemeld notices when it next reads the skills, at startup
  or after a rescan, and the settings page then marks the skill `(skill changed; not applied)`. Set
  the model again to use it with the new instructions. Front matter edits do not count as a change.
- while the skill is not active, because it is paused or a project skill with the same name replaces
  it. The page then marks it `(skill not installed)`. The choice applies again once the skill is
  active with the same instructions.
- when the model loads the skill itself with the `skill` tool.

## How the model uses skills

The system prompt lists each active skill's name and description and tells the model to call the
`skill` tool when a request matches one. Child agents get the same list and the same tool. A child
agent cannot run shell commands, so it cannot follow the parts of a skill that need one.

- With just a name, the tool returns the skill's folder, its instructions, and a list of the other
  files in the folder. The model's argument text is not put into the instructions.
- With a `file` path relative to the skill folder, it returns that one file. The tool only reads;
  it never runs a skill's scripts. Running one is an ordinary shell command.

When no skill is active, the model has no `skill` tool. It appears with the first active skill and
goes away with the last.

`disable-model-invocation: true` takes the skill out of the system-prompt list, and the tool refuses
to return its instructions. You can still start it with its slash command. This is not an access
control: the tool's `file` argument still returns the skill's other files, and `SKILL.md` itself as
it is on disk. A skill with this setting and no slash command, such as `7zip`, cannot be started by
either route. To close all these routes, [pause the skill](#pausing-and-resuming).

## Names that clash with built-in commands

A skill whose name matches a built-in command or its alias, such as `skills`, `clear` or `new`, is
not loaded. codemeld warns at startup, `/skills` lists it under **Not loaded**, and the install
review does not let you select it.

## When changes take effect

codemeld reads the skills at startup and keeps that copy in memory. It reads them again when you
choose **Rescan skills**, and once by itself after a change made in `/skills`:

- once for a whole install, not once per skill;
- after a pause, a resume or an uninstall, also one that only partly finished;
- not when you cancel, or when nothing changed.

The new copy is used everywhere at the same time, from the next turn on: `/skills`, Tab completion,
slash commands, saved child-agent models, the list in the system prompt, and the `skill` tool, for
the main agent and its child agents. Messages already in the conversation stay as they were, so
instructions the model has already received remain there after you pause or uninstall the skill.

codemeld does not watch the folders. If you edit `SKILL.md` in an editor, or change a skill in
another codemeld session, this session sees it only after **Rescan skills** or a restart. Reading
`SKILL.md` as a file does not refresh the skill either.

A skill's other files are different: the `skill` tool reads them and their list from disk on every
call, and a script is read from disk when it runs.

What you do in `/skills` stays between you and codemeld. The session records only that you typed
`/skills`. The paths and links you enter, the downloads and the results are not sent to the model or
written to the session. Skills you or the model start are recorded; see
[Skill loads](sessions.md#skill-loads-what-a-skill_loaded-record-proves).

## Global skills and the sandbox

`~/.codemeld` is protected: codemeld's tools and commands may neither read nor write it. Skills in
`~/.codemeld/skills` are a narrow exception, so their scripts can run.

The exception applies to confined Plan, Auto edits, and Build shell commands: on a supported
Linux host whose startup self-test passed (see
[Confined shell commands](../README.md#confined-shell-commands-linux)). It does not apply to
any command running outside the sandbox. A command you approve outside the sandbox gets no
OS-enforced blocked-path protection, but a recognized read-only shell form is still refused by
codemeld's own blocked-path check before it runs (`refuseReadOnlyStages` and `refuseReadOnlyLiteral`
in `internal/dispatch/shell.go`).

Confined commands may read and run files in the skills folder, at its real location after symlinks,
unless any of these holds:

- the folder is missing or is not a folder;
- its real location is, or holds, a blocked path, as when `skills` is a symlink to `~/.codemeld` or
  to `~`;
- its real location is elsewhere in `~/.codemeld`;
- an entry in your `blocked_paths` covers `~/.codemeld/skills` or lies inside it;
- a settings file's blocked-path list is broken.

The rest stays protected:

- The rest of `~/.codemeld` (settings, keys, sessions, the approved-projects list) stays unreadable.
  A symlink in a skill folder that leads there is still unreadable, but a hard link in a skill
  folder to a file there is readable. Only you can create one.
- Confined commands cannot write any file in `~/.codemeld`, skills included. The separate Auto edits
  gap for file metadata, described in
  [SECURITY.md](../SECURITY.md#what-the-confinement-boundary-does-not-cover), is unchanged.
- codemeld's read, search, list and other file tools still refuse paths in `~/.codemeld/skills`. Only
  the `skill` tool, which reads skills, and your own actions in `/skills` reach them.
- A read-only shell command that names a path in `~/.codemeld/skills` is refused, as for any path in
  `~/.codemeld`.

Keep no secrets in a skill folder.
