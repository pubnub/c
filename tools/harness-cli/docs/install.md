# Install the harness in another repository

This guide is for an agent that sets up the shared harness in a host repository. Each section ends
in something you can check; the [checklist](#checklist) at the end collects them. Command names
below are written without a launcher prefix: run them as `harness COMMAND` with the built
executable, or through the host's launcher.

## What you are installing

- The `harness` executable, built from this workspace.
- A policy file: stages, profiles, task kinds, reviews and hook rules, written for the host. The
  executable reads `tools/harness/harness.json` unless the global option `--config FILE` names
  another file.
- A launcher: a small script that finds the executable and passes calls through.
- Optional client hooks: a Claude Code settings block that sends tool calls to `hook` events.

Not copied from the PubNub C SDK: its profiles, task kinds, review roles, agents and skills. The SDK
names them for its own lanes and reviewers; a host writes its own.

## Prerequisites

- Rust 1.85 or later: the `rust-version` of the crates, the oldest supported version. This workspace
  builds with the version pinned in its `rust-toolchain.toml`, which `rustup` installs (see
  [Rust version](maintenance.md#rust-version)).
- cargo-nextest for the test stages: `verify.sh` runs the suite through it, and the stages collect
  `target/nextest/ci/junit.xml`. Each suite has its own Nextest configuration file; in the SDK they
  are `tools/harness-cli/.config/nextest.toml` and `tools/harness/nextest.toml`.
  `bash tools/harness.sh doctor --fix` installs cargo-nextest at the pinned version.
- `jq` for the launcher: the SDK's launcher reads the hook input with it and blocks a tool call with
  "jq is missing or the hook input is invalid" when it cannot.
- The tools each stage runs. Nothing is installed implicitly. A repository check that needs a fixed
  tool version takes it from `repository_tool.options` in the policy; the SDK pins
  `prettier_version`, `gersemi_version` and `tidy_major` there.

## Guided setup

While the executable is missing, the launcher of the SDK names the real cause and the next command,
in the session-start text and in the refusal of every other call. It checks in this order:

| Cause            | Meaning                            | Next command                                     |
| ---------------- | ---------------------------------- | ------------------------------------------------ |
| `jq-missing`     | no `jq` on the search path         | install `jq` for your platform (instructions)    |
| `rust-missing`   | no `cargo`                         | `bash tools/harness.sh bootstrap --install-rust` |
| `rustup-missing` | `cargo` without `rustup`           | install Rust through rustup (instructions)       |
| `binary-missing` | Rust present, executable not built | `bash tools/harness.sh bootstrap`                |

Every setup command ends with a `next:` line. The chain is `bootstrap --install-rust`, `bootstrap`,
`doctor --tools`, `doctor --fix --yes`, `bash tools/install-hooks.sh`. `bootstrap --json` carries
the fields `cause` and `next`. While the executable is missing, the launcher allows only reads and
`bash tools/harness.sh bootstrap` and `bootstrap --install-rust`, each with or without `--json`.

`bootstrap --install-rust` downloads the official `rustup-init` from `static.rust-lang.org` over
HTTPS and runs it only when its SHA-256 equals the pin for the platform. The pins (`rustup_version`
and `rustup_sha256_TARGET`) are in `repository_tool.options` of the policy; a maintainer refreshes
them from the published `.sha256` files. The installer runs with
`-y --no-modify-path --profile minimal --default-toolchain none`: it writes `~/.cargo` and
`~/.rustup`, leaves the shell profile unchanged, and the first build installs the pinned toolchain.
A platform without a pin, a refused approval, a failed download or a wrong checksum prints
instructions for the platform and the command that resumes the setup. The command never installs
`jq`, bash or the Windows build tools, which need administrator rights. In a new shell the launcher
finds Rust in `$HOME/.cargo/bin` (`cargo` or `cargo.exe`) when it is not on the search path, so the
setup chain continues without a profile edit; `CARGO_HOME` is not read.

The install needs the engineer's approval. Claude Code asks through a shared rule in every
permission mode. Codex asks through `.codex/rules/harness.rules` where its approval mode prompts; a
mode that approves for the engineer shows no prompt. Cursor asks through the launcher hook unless
the engineer keeps a standing approval: a file `$HOME/.config/FOLDER/approvals` holding the line
`install-rust`, where FOLDER is the policy key `approvals_folder`. The launcher reads only `HOME`,
and the hook refuses an agent write to that file.

## Build or pin the executable

Build from this workspace, as the [README](../README.md) shows:

```sh
cargo build --locked --release -p harness-cli --bin harness
./target/release/harness help --json
```

Pin the build by source hash: at build time, write a hash of the Rust sources, `Cargo.toml` and
`Cargo.lock` beside the binary, and treat the binary as stale when the hash of the current sources
differs. The SDK's `tools/harness.sh` writes `harness.srchash` in `bootstrap` and compares it on
every call; content decides, so a checkout that rewrites file times does not make a binary stale.

## Generate the starter policy

```sh
harness adapter init --language python --output tools/harness/harness.json \
  --source-dir src --test-dir tests
harness check config
```

`adapter init` takes `--language`, `--output` (a path relative to the repository root),
`--framework`, `--source-dir` and `--test-dir`. Run it inside the host's Git checkout. It never
overwrites an existing policy, `--source-dir` and `--test-dir` go together, and Python needs both.
It prints the policy path, `"ready": false`, the language's `notices` and the next step. The Python
starter has a `lint` stage over both folders and a pytest `test` stage over the test folder, the
profiles `edit` and `commit` (lint) and `phase` (lint and test), and one task kind `change` that
requires the coverage label `unit-tests` and the reviews `general` and `compatibility`. Review every
stage, path, profile and review role before use: the file is a starting point, not a verified
policy. `check config` validates the shape, include fragments, templates and the dependency graph
without running a stage.

## Launcher

A launcher must:

- find the executable, and refuse with a clear message when it is missing;
- refuse verification with a stale binary: `verify`, `task-verify` and `complete` must not run on a
  binary built from other sources;
- pass hook input through unchanged on standard input, and pass the exit code and output back.

The SDK's `tools/harness.sh` is one example, not a requirement: it adds `bootstrap`, a fallback to
`HARNESS_BIN`, and its own handling of hook events. For `pre-tool`, `post-edit`, `prompt-start` and
`session-end` it skips the stale check: they run on the installed binary with no notice. When the
binary is stale, `session-start` still runs and adds a notice to the session context, `stop` exits 0
with a system message that the binary is stale and runs no check, and `subagent-start`,
`subagent-stop`, `plan-approved` and `model-request` exit 0 silently without calling the binary.
When the binary is missing, `pre-tool` denies the tools that change files or start an agent, those
of Codex (`apply_patch`, `spawn_agent`) included. With `--client cursor` it denies `Shell` (the two
`bootstrap` commands excepted), `Write`, `Delete` and `Task` in the answer shape of Cursor. No stale
check happens at all when `HARNESS_BIN` is set.

## Client hooks

The template [claude-hooks.example.json](claude-hooks.example.json) is the hooks block of the SDK's
`.claude/settings.json` with the launcher path replaced by `<launcher>`. Replace `<launcher>` with
the host's launcher path and merge the block into the project's `.claude/settings.json`. It
registers `session-start`, `pre-tool`, `post-edit`, `plan-approved` (`PostToolUse` with matcher
`ExitPlanMode`), `stop`, `subagent-start`, `subagent-stop`, `session-end` and `prompt-start`. The
`pre-tool` hook has `"onFailure": "block"`, so a hook that fails or times out blocks the call; this
needs Claude Code 2.1.295 or later, and an older host lets the call through. The SDK's extra file
guard `.claude/hooks/protect-files.sh` is repository-specific and is not in the template.

Five of these hooks also record numbers for `task-stats`, without changing what they decide or
print: `prompt-start` the start of a turn; `stop` the end of a turn and the token counters of the
new lines of the session's transcript and of its subagent transcripts; `subagent-start` and
`subagent-stop` the start and end of a subagent, the second also the counters of that subagent's
transcript; `session-end` the same reading as `stop`. Without these hooks `task-stats` reports
tokens and turn times as not available ([reference.md](reference.md#measurement)).

The `pre-tool` matcher of the template names the host's own tools. A tool of an MCP server (named
`mcp__<server>__<tool>`) does not reach the hook, so a server that writes files or runs commands can
pass every gate. Tell the agents of the repository, in the instruction file that every session
loads, that a denied edit or command is not retried through an MCP tool, another shell spelling or a
script.

List the registrations the host requires in `hooks.required_matchers`: each entry has `event`,
`marker` (a substring of the hook command) and `tools` (the tool names the matcher must hold).
`self-check` compares them with the settings file and reports a registration whose matcher lacks a
tool, or a tool name the client does not know. A matcher that is empty, `*` or absent matches every
tool. The hook rules also deny a shell command that sends a hook event itself (`hook-forgery`): hook
events come from the host.

### Codex

The same hook rules judge a Codex session. The template
[codex-hooks.example.json](codex-hooks.example.json) is a project hooks file for Codex: replace
`<launcher>` with the host's launcher path and save it as `.codex/hooks.json` in the repository.
Every command names its client with `--client codex`, which makes the `hook` command read Codex
input.

Codex reads the project's `.codex` folder only in a trusted project (it asks at the first start
there; `codex exec --trust` does the same without a prompt), and runs a project hook only after the
user trusted that hook. Open `/hooks` in Codex and trust the hooks of the repository, and do it
again after every change of `.codex/hooks.json`: an edited hook does not run until it is trusted
again. `bash "<launcher>" --client codex self-check` reports under `hooks_file` whether the file
exists and reads as JSON, and under `hooks` which events name a command that ends in `hook WORD`. It
cannot show whether the hooks are trusted, and its `ready` does not depend on them.

What each hook does:

| Event              | Word             | Effect                                                                                                                          |
| ------------------ | ---------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `SessionStart`     | `session-start`  | Gives the session context and the shell rules of the policy                                                                     |
| `UserPromptSubmit` | `prompt-start`   | Gives the stage line of the open task; stores the start of a turn                                                               |
| `PreToolUse`       | `pre-tool`       | Judges a `Bash` command, every file of an `apply_patch` call and a `spawn_agent` call; may deny                                 |
| `PostToolUse`      | `post-edit`      | Runs the edit checks of the policy on every file a patch wrote and reports them in one answer; stores a tool row for every tool |
| `PostModelRequest` | `model-request`  | Stores the token counters of one model response; prints nothing                                                                 |
| `Stop`             | `stop`           | Reminds once of missing completion evidence; stores the end of a turn                                                           |
| `SubagentStart`    | `subagent-start` | Gives a subagent the shell rules; stores its start                                                                              |
| `SubagentStop`     | `subagent-stop`  | Stores the reviewer receipt and the end of the subagent                                                                         |
| `SessionEnd`       | `session-end`    | Stores the session telemetry record                                                                                             |

Codex sends a file change as one `apply_patch` call. The hook reads the files from the headers
`*** Add File:`, `*** Update File:`, `*** Delete File:` and `*** Move to:` of the patch and judges
each one as the same `Write` or `Edit` of Claude Code, with a relative path joined to the working
folder of the call. The first denied file denies the whole patch. A patch without such a header is
denied with the rule `patch-unread`, because its files cannot be checked. A `spawn_agent` call is
judged as the start of a subagent of the type its `agent_type`, else `agent`, else `name` gives; a
live session names that tool `collaborationspawn_agent`, and every tool name that ends in
`spawn_agent` is read this way. Matchers are regular expressions; the template's matcher of
`PreToolUse` names the judged tools. `PostToolUse` has the matcher `*`, so that a tool row is stored
for every tool; the edit checks still run only for the tools that they ran for before, and a tool
outside them gets no answer. Codex asks you to trust the changed hook again with `/hooks`. With
another client the word `model-request` does nothing.

The write gates need roles: an edit of a protected file by the main conversation is denied with the
rule `protected-route`, in Codex as in Claude Code. Define the Codex agents of the editing roles
before the hooks are switched on, or every protected edit is refused. A command that Codex runs in
its shell is judged as a `Bash` command, also when it writes files.

The Codex integration was checked in a live session of Codex 0.180.0: a `Bash` command and an
`apply_patch` call arrive as described; a denial stops the call; the context of `SessionStart`,
`UserPromptSubmit`, `PostToolUse` and `SubagentStart` reaches the model; a blocked `Stop` continues
the turn once; a tool call inside a subagent carries `agent_type`, which is the `name` of a custom
agent from `.codex/agents/`; `SubagentStop` carries `agent_transcript_path` and
`last_assistant_message`; `PostModelRequest` carries `token_usage`, whose `input_tokens` include the
cached part. Without an instruction to use the patch tool, Codex may also change files through its
shell; those commands are judged by the shell rules.

### Cursor

The same hook rules judge a Cursor session. The template
[cursor-hooks.example.json](cursor-hooks.example.json) is a project hooks file for Cursor: replace
`<launcher>` with the host's launcher path and save it as `.cursor/hooks.json` in the repository. A
hook process starts in the project root, so a launcher path relative to that root works. Every
command names its client with `--client cursor`, which makes the `hook` command read Cursor input
and answer in the shape Cursor reads. The `preToolUse` entry has `"failClosed": true`.
`bash "<launcher>" --client cursor self-check` reports under `hooks_file` whether the file exists
and reads as JSON, and under `hooks` which events name a command that ends in `hook event` or in
`hook WORD` with the word of that event. It cannot show whether Cursor loaded the file, and its
`ready` does not depend on the hooks.

Every event has the same command text: `bash "<launcher>" --client cursor hook event`. The word
`event` means that the input names the event: the hook reads `hook_event_name` and goes on as for
the word of the table below. A name that is missing or that the table does not hold gets no answer
and exit code 0; with the binary it is stored as the activity row `hook:event` with the status
`unknown-cursor-event`. With another client the word `event` does nothing. The launcher reads the
name with `jq` before it starts the binary, because a missing or stale binary is answered by the
word, and hands the same input on. The command with the word of an event (`hook pre-tool`, for
example) keeps working for Cursor.

What each hook does:

| Event                | Word             | Effect                                                                                       |
| -------------------- | ---------------- | -------------------------------------------------------------------------------------------- |
| `sessionStart`       | `session-start`  | Gives the session context and the shell rules of the policy                                  |
| `beforeSubmitPrompt` | `prompt-start`   | Gives the stage line of the open task; stores the start of a turn                            |
| `preToolUse`         | `pre-tool`       | Judges a `Shell` command, a `Write`, a `Delete` and a `Task` call; allows or denies          |
| `postToolUse`        | `post-edit`      | Runs the edit checks of the policy on the written file and reports them; stores a tool row   |
| `postToolUseFailure` | `tool-failure`   | Stores a tool row with the error flag and the duration of the failed call; decides nothing   |
| `stop`               | `stop`           | Reminds once of missing completion evidence; stores the end of a turn and its token counters |
| `subagentStart`      | `subagent-start` | Stores the type of the subagent and its start                                                |
| `subagentStop`       | `subagent-stop`  | Stores the reviewer receipt and the end of the subagent                                      |
| `sessionEnd`         | `session-end`    | Stores the session telemetry record                                                          |

No other Cursor event is registered.

How the input is read. Cursor sends no `cwd`: the working folder is the first of `workspace_roots`.
`Shell` is judged as a `Bash` command. `Write` and `Read` are judged as the tools of the same name;
a `Write` carries the whole new file. `Delete` is judged as the shell command `rm -- 'PATH'`, so the
deletion rules of the shell apply. `Task` is judged as the start of a subagent of its
`subagent_type`. Any other tool whose `tool_input.file_path` is a string, except `Read`, `Grep`,
`Glob` and `LS`, is judged as an `Edit` of that path, so that an editing tool that was not seen so
far does not pass unjudged. Every other tool passes through.

A tool call inside a Cursor subagent does not name the type of the subagent. It carries
`parent_tool_call_id`, the id of the `Task` call that started it. The adapter stores that id with
the subagent type when it judges the `Task` call and again at `subagentStart`, in
`<runtime>/cursor/agents.json` (at most 500 entries, the oldest dropped), and judges a call inside
the subagent with the stored type as its role. A call whose parent the store does not know is judged
as the role `unknown-subagent`, never as the main conversation. The write gates need roles, as for
Codex: define the Cursor agents of the editing roles as `.cursor/agents/NAME.md` (front matter
`name` and `description`, then the instructions) before the hooks are switched on.

How the answer is written. A denial becomes
`{"permission":"deny","agent_message":REASON,"user_message":"harness: RULE"}`; a call that is not
denied gets `{"permission":"allow"}`, and a context of this event is dropped because the answer has
no place for it. The context of `sessionStart`, `postToolUse` and `subagentStart` becomes
`additional_context`. `beforeSubmitPrompt` always answers `continue: true`, with the stage line as
`additional_context`. A blocked `stop` becomes `followup_message`; a `stop` whose `loop_count` is
above 0 follows such a continuation and is silent. A system message is dropped.

At `subagentStop` the reviewer's final text is the last assistant text of the subagent's transcript.
The file is the input's `agent_transcript_path` when it is given, else `subagents/CHILD.jsonl` in
the folder of the session's transcript (`CURSOR_TRANSCRIPT_PATH` of the environment or
`transcript_path` of the input), else
`~/.cursor/projects/SLUG/agent-transcripts/SESSION/subagents/CHILD.jsonl` (the editor) or the same
below `~/.grok/agent-host-daemon/projects` (the agents window), where `CHILD` is
`child_conversation_id` and `SLUG` is the project root without its leading `/` and with every `/`
replaced by `-`. A transcript that is missing gives no text: the receipt then has the source `empty`
and cannot satisfy `task-review`.

`stop` stores one usage row from `input_tokens`, `output_tokens`, `cache_read_tokens` and
`cache_write_tokens` of its input, which are the counters of the generation of the main
conversation. Cursor counts the cache-read part inside `input_tokens`; the row stores the uncached
part. Token usage of a Cursor subagent is not available: its transcript holds no counters and no
hook reports them.

Why one command. Cursor asks the user to approve each hook command of a workspace and skips a
command that is not approved, without a message in the chat. With one command text per event, the
agents window asked for the hooks that fire during a turn and ran them; the `stop` hook fires when
the turn has ended, its question could not be asked and the command was skipped every time (the
daemon log reads "workspace hook approval question failed, skipping the command: Agent host question
has no active turn"). That window then gave no completion reminder, no end of a turn and no token
counters, and no setting was found that approves the command by hand. With one command text, the
approval given during a turn is meant to cover the hooks that fire after it. That an approval
belongs to the command text is an inference: the approval store held one entry per command that had
run. It is not proven, and whether the `stop` hook now runs in the agents window must be seen in a
live session. When `task-stats` shows turns that start and never end for the client `cursor`, the
`stop` hook did not run.

The Claude Code adapter does not judge Cursor input. Cursor runs the hooks of
`.claude/settings.json` beside its own (seen in three of four sessions), with its own input shape. A
hook input with a string `cursor_version` that reaches the Claude Code adapter is stored as an
activity row `hook:EVENT` with the status `ignored-cursor-input` and gets no answer; the hooks of
`.cursor/hooks.json` judge the call.

The Cursor integration was checked in live sessions of Cursor 3.36.16: the input fields and the
tools named above arrive as described; a `preToolUse` denial stops the call and the model reports
the refusal; the context of `sessionStart`, `beforeSubmitPrompt` and `postToolUse` reaches the
model; a `followup_message` on `stop` at `loop_count` 0 continues the turn once; a custom agent of
`.cursor/agents/` is started by `Task` with its name; the subagent's transcript was found at the
place named above. Open points, not seen in a live session:

- whether exit code 2 of a hook denies the call;
- whether `failClosed: true` makes a hook that crashed deny the call;
- whether an answer on `subagentStart` reaches the subagent, and whether an answer on `subagentStop`
  has any effect;
- whether the subagent's transcript is complete when `subagentStop` fires;
- whether the tokens of a subagent are inside the counters of the parent's `stop`;
- whether Cursor also runs the hooks of `.claude/settings.json`: it did in one session and not in
  the next;
- whether Cursor has an editing tool other than `Write` and `Delete`.

### Windows

On Windows, bash and jq must be on the search path of the shell that the client uses for hooks.
Start the first run with the full path to bash when bash is not on the search path.

The hook commands hold no syntax of a single shell: every command begins with `bash` and names its
client with `--client`. The Cursor commands run in PowerShell, `cmd` and POSIX shells. The Codex
commands find the launcher with `$(git rev-parse --show-toplevel)`, which PowerShell and POSIX
shells expand and `cmd` does not.

A hooks file that holds the earlier form (an `env` prefix or an inline `HARNESS_CLIENT=` assignment
before `bash`) keeps working on macOS and Linux and is not rewritten by any harness command.
`bash tools/harness.sh doctor --tools` lists the hook events that a project hooks file lacks, and
`bash tools/harness.sh doctor --fix` adds them without changing another entry. `doctor --fix` also
installs the pinned Markdown formatter and, after a second question or with `--with-optional`, the
compiler cache. `--with-optional` installs the compiler cache also on a host where every required
tool is present: "every tool present" counts the required tools, not the optional compiler cache.

Cursor asks for approval of a changed hook command again, and Codex needs the hooks trusted again
with `/hooks` after the file changed.

## Permissions the host repository needs

Write three groups into the project's own client settings (`.claude/settings.json` § `permissions`
for Claude Code), not into anyone's local settings:

- **allow** the launcher, so harness commands run without a prompt and in a session without a
  person; the hook still checks each one.
- **deny** reads of secret files and edits of files only a release process writes.
- **ask** for edits of the launcher, the policy and CI files, for commit, and for the command that
  archives a task.

A `deny` rule refuses the call before any hook runs. An `ask` rule prompts in every interactive
mode, accept-edits and auto included; a local allow rule does not silence it, and with no person
present the call is refused. Only Claude Code has these rules in the PubNub C SDK; the prompts of
each client are listed in the table in `docs/development/enforcement.md` § Approval prompts by
client.

The rules every host needs, with `<launcher>` for the launcher path (as the hooks template uses it)
and `<policy>` for the policy file path, both relative to the repository root:

```json
{
  "permissions": {
    "allow": ["Bash(bash <launcher> *)"],
    "deny": [
      "Read(/.env)",
      "Read(/.env.*)",
      "Read(/**/*.pem)",
      "Read(/**/*.key)",
      "Read(~/.ssh/**)",
      "Read(~/.aws/**)",
      "Read(~/.config/gh/**)"
    ],
    "ask": [
      "Edit(/<launcher>)",
      "Edit(/<policy>)",
      "Edit(/.github/workflows/**)",
      "Bash(git commit)",
      "Bash(git commit *)",
      "Bash(git * commit)",
      "Bash(git * commit *)",
      "Bash(bash <launcher> task-archive *)",
      "Bash(bash <launcher> task-attempt *--extend*)",
      "Bash(bash <launcher> task-open *--replace*)",
      "Bash(bash <launcher> prune *--apply*)"
    ]
  }
}
```

With the SDK's paths, `<launcher>` is `tools/harness.sh` and `<policy>` is
`tools/harness/harness.json`. Write these rules into the host's settings; do not copy the SDK's
`permissions` block, which also names SDK files. A host adds deny or ask rules for its own
release-owned files (a changelog, a release manifest) and for the other files that hold its policy,
such as included policy fragments and the commit hook configuration.

Why the less obvious rules exist:

- Commit has four spellings because a Bash rule matches only the spelled start of a command: a
  global option between `git` and `commit` escapes `Bash(git commit *)`, and a rule that ends in
  ` *` does not match the bare command. Commit authority stays with the engineer.
- `task-archive` asks because archiving ends a task.
- `task-attempt … --extend` asks because it lifts the repair limit of a blocked problem, which is
  the engineer's decision. The allow rule for the launcher would otherwise let it through without a
  prompt; an ask rule wins over an allow rule. Where the host does not prompt, set the policy key
  `repair_extensions` to `"never"` or to a number of extensions per problem: the CLI then enforces
  it ([reference](reference.md)). The default `"ask"` relies on this rule alone.
- The edit rules for the launcher, the policy and the workflow files keep an agent from changing its
  own controls without a person seeing it.

List the same rules in the policy under `hooks.required_permissions`: an object with the arrays
`allow`, `ask` and `deny`, each holding rule strings. `self-check` compares each array with the list
of the same name in the project's `.claude/settings.json` as exact strings, so a rule that differs
by one character counts as missing; write the same strings into both files. When a rule is missing,
`self-check` reports `ready: false` and an entry in `missing_permission_rules` with the `kind` and
the `count` of missing rules, not the rule text. It also counts broad local allow rules by category.

The worked example is the PubNub C SDK's `docs/development/enforcement.md` § Host permission rules.
For a client other than Claude Code, state the same three groups in that client's permission
mechanism; the hook rules do not depend on them.

## Task kinds, profiles, reviews

The host defines them in the policy. A profile is a named set of stages; `completion_profile` is the
profile `complete` requires, globally or per task kind in `task_types`. In a task kind,
`required_approvals` lists the stages (`intent`, `spec`, `plan`) that need a human approval record,
and `required_reviews` the review roles that must approve before `complete` exits 0. The task
commands are the same in every host: `task-init`, `task-approve`, `task-plan`, `task-open` (a
refresh of the open task needs no flag; it refuses to switch to another task without `--replace`),
`task-red`, `task-deviation`, `task-attempt`, `task-verify`, `task-review`, `task-assess` (its JSON
has a `transition` object with the next action), `complete` and `task-archive` (its entry stores the
approved documents, approvals, deviations, amendments, Red, attempts, breaking changes, reviews and
the commit). Run `harness help --json --command ID` for each.

## Runtime files

`paths --json` prints the runtime folder as `runtime`. Records that only the harness writes live
there under `records/<kind>/<task id>.json`; the kinds are `approvals`, `red`, `deviations`,
`amendments` and `attempts`, written by the task commands, and `abi`, which the SDK's repository
check `check abi-layout --from-task` writes. An agent's shell command may write under the runtime
folder in one place only: the output folder that `paths --json` prints as `output`; a write
elsewhere there is denied (`runtime-record-write`). Point any captured output at the output folder.
`prune` removes expired runs, jobs, iterations, edit-call and command folders, and only with
`--apply`; it never touches the records, the task drafts, the output folder or the shared store
([reference](reference.md) § Retention of runtime folders). A hook event is sent by the host only: a
Bash command that sends one is denied (`hook-forgery`).

## Commit hooks and CI

Pre-commit calls, as the SDK's `.pre-commit-config.yaml` makes them: `check index` (the staged-index
guard) on every commit, `verify --profile commit --staged` for staged sources, and
`check commit-message --file` at the commit message. The first two run with `HARNESS_STALE_OK=1`, so
a commit made from a stash does not rebuild the binary; the SDK's launcher honours the variable only
for `hook`, `check index` and `verify … --staged`. In CI, run both test suites on every pull request
that touches the harness. The SDK also runs a ratchet that flags weakening changes to policy,
settings and tests: the scripts `tools/check-harness-ratchet.py` and `tools/harness_policy.py`, at
commit and in the workflow `.github/workflows/harness-ratchet.yml`.

## When the host carries this workspace

A host that vendors this workspace and changes it collects this suite as its own evidence: format,
Clippy, test and focused test stages, a profile for the full test stage, and a required
recommendation rule for the workspace path. [Maintenance](maintenance.md) § Host repositories that
carry the shared workspace gives the stages.

## Changed-line coverage

The coverage check is repository policy, not part of the shared adapters. The SDK's
`tools/harness/docs/coverage.md` lists its readers: LLVM source-based coverage for C,
`--coverage-json` (coverage.py) for Python, `--go-profile` for Go, and `--lang-report` or
`--lang-test` for the other languages. Each task requirement's `coverage_paths` limits that
requirement to its own changed files, and the stage gets the requirements from the task.

## Checklist

1. Is every part present: does `harness version` answer, is there a policy file and a launcher?
2. Does each prerequisite answer: `cargo --version` (1.85 or later), `cargo nextest --version`,
   `jq --version`?
3. Is the binary pinned: does a hash file sit beside it, and does the launcher refuse `verify` after
   a source change until a rebuild?
4. Was the starter policy reviewed, and does `harness check config` exit 0?
5. Does the launcher find the executable, refuse a stale one for `verify`, and pass hook input
   through?
6. Does `harness self-check` show the hooks registered and no matcher gaps?
7. Are the allow, deny and ask groups in the project settings, and is `missing_permission_rules`
   empty in `self-check`?
8. Does every task kind name its `completion_profile`, `required_approvals` and `required_reviews`,
   and does `harness check config` accept them?
9. Does `.pre-commit-config.yaml` (or the host's hook manager) call `check index` and the commit
   profile, and does CI run both suites on pull requests?
10. If the host vendors this workspace: does a task that changes it fail `complete` without the
    workspace's own suite?
11. Does a coverage stage exist for the host's language, or is it recorded as not used?
