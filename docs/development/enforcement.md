# Enforcement boundaries for agents

The harness enforces workflow contracts in the process that invokes it. It is not an operating
system sandbox, an authentication service or a replacement for required platform CI. For an
adversarial boundary, use host sandbox and permission restrictions. Maintainer mechanics and live
probes are in `tools/harness/docs/boundaries.md`.

## Source and control routing

- **SDK boundary.** `hooks.protected_prefixes`, `hooks.protected_suffixes` and
  `hooks.protected_names` route functional writes through the configured SDK editing roles. With
  `hooks.unprotected_prefixes` set, a file with a protected suffix is protected in every folder
  except the listed ones. Three are listed here: `tools/` holds harness and tool sources, not SDK
  code; `build/` holds generated and copied files; `.git/` keeps its own rules (Git metadata, the
  runtime folder, the output folder), so a `.c` or `.h` copy may be sent to the output folder.
- **Read-only roles.** A role in `hooks.read_only_roles` changes no file: Edit, Write, MultiEdit and
  NotebookEdit are denied for it everywhere, and so is a shell write outside the output folder that
  `paths --json` reports (field `output`). In the shell it is deny-by-default (rule
  `read-only-role`): a command line is allowed only when every simple command in it, in every
  pipeline, list, group, subshell, loop, command or process substitution and `bash -c` script, is
  one of these:
  - a harness command through the launcher, in the spellings the other rules accept; the argv after
    `run --` is judged the same way;
  - a reading program: `ls`, `cat`, `head`, `tail`, `wc`, `sort` (not `-o`, `--output` or
    `--compress-program`), `uniq` (no output operand), `cut`, `tr`, `grep`, `egrep`, `fgrep`, `rg`
    (not `--pre`), `file` (not `-C`), `stat`, `pwd`, `echo`, `printf`, `true`, `false`, `test`, `[`,
    `[[`, `basename`, `dirname`, `realpath`, `diff`, `cmp`, `which`, `command -v`, `date` (not
    `-s`), `uname`, `env` alone, `jq`, `find` without an action that writes or runs, and `cd`;
  - Git in a reading form: no global option but `-C DIR` inside the checkout, `--no-pager`, `-P` and
    the pathspec options, so no `-c`, `--config-env`, `--exec-path`, `--git-dir`, `--work-tree` or
    `--namespace`; one of `status`, `log`, `diff`, `show`, `rev-parse`, `rev-list`, `ls-files`,
    `ls-tree`, `cat-file`, `blame`, `describe`, `merge-base`, `for-each-ref`, `show-ref`,
    `shortlog`, `version`, `grep`, `whatchanged`, `count-objects`, `name-rev`, `range-diff`, `fsck`
    and `help`, without `--output`, `-O`, `--open-files-in-pager`, `--ext-diff`, `--textconv`,
    `--exec`, `--upload-pack`, `--receive-pack`, `cat-file --filters`, `fsck --lost-found` or
    `help --web`; `branch` and `tag` only listing; `remote` bare, `-v` alone, `show NAME` or
    `get-url NAME`; `config` only `--get KEY`, `--get-all KEY`, `--get-regexp PATTERN`, `--list`,
    `get KEY`, `list` or one key; `stash list` or `show`; `worktree list`; `reflog` bare or `show`;
    `notes list` or `show`; `symbolic-ref` with one name; `clean` only as a dry run;
  - the version and help forms that the repository test
    `raw_build_tools_are_denied_for_every_role_and_cli_routes_pass` asks for (`cmake --version`,
    `cmake --system-information`, `ctest --help`, `cargo --version`, `prettier --version` and
    `--help`), and `bash tools/clang-format.sh` alone or with `--dry-run`.

  Every other program is denied without being listed: `eval`, `trap`, `exec`, `xargs`, `source`,
  aliases, functions, interpreters, a here-document fed to a program not on the list. So is a
  variable assignment, in front of a command or alone. Two known exceptions stay as the other rules
  judge them, because that repository test asserts them for every role: `git commit`, which the
  commit guard judges, and `cmake -E copy SRC DST` only as the whole command line, with two bare
  names (no `/`, not starting with `.` or `-`) and a destination that is no entry of the checkout
  root and no name a tool loads by itself: only lower-case letters, digits, `_` and `-` (no
  extension, so no `CMakeUserPresets.json` or `CLAUDE.local.md`), and not ending in `file`. Any
  other copy is denied for the role: into a folder, the home folder or a temporary folder, onto an
  existing file, after `cd`, or beside another command. A command that an older rule denies keeps
  that rule's message.

- **Control paths.** The files in `hooks.control_paths` are maintained only by
  `hooks.control_editing_roles` (owner: tools/harness/harness.json § hooks.control_paths). An empty
  reported role represents the main conversation; main-codegen-architect is also allowed.
- **Host local settings.** `.claude/settings.local.json` holds the engineer's own permission rules.
  No role changes it, the main conversation included: Edit, Write, MultiEdit, NotebookEdit and every
  shell write the checks read (a redirect, `tee`, `cp`, `mv`, `sed -i`, `rm`, `ln`, an interpreter
  write that names it) are denied, in a linked worktree also for the main checkout's file, which the
  host applies there. The engineer adds a permission rule through the host's own permission prompt.
  Reading the file stays allowed.
- **Shell writes.** A shell write to an SDK source path or a control path is denied for every role,
  including editing roles and the main conversation, because it skips the edit snapshot and
  exact-match check. Those roles use Edit or Write. Reads remain allowed. `rm`, `rmdir`, `unlink`
  and `mv` (its sources, not its destination) never take the checkout root or a folder above it
  (`rm -rf .`, `mv . /tmp/x`, the root's absolute path; reason `checkout-root`), nor a folder that
  holds SDK sources or control paths (`rm -rf tools`; reason `protected-folder`). Every redirect
  spelling (`>|`, `>&`, `&>`, `>>`, `<>`, zsh `>!`), a directory change by `pushd` and `popd`, the
  sources of links made by `cp -l` or `cp -s` and the file a command names as its output (`sort -o`,
  `git diff --output`, `curl -o`, `tar -cf`) are judged like a plain redirect. CMake's command mode
  is read the same way: the destination of `cmake -E copy`, `copy_if_different`, `copy_if_newer`,
  `copy_directory` and `copy_directory_if_different` (`-t DIR` or the last operand), every operand
  of `rename`, `remove`, `rm`, `remove_directory`, `touch`, `touch_nocreate` and `make_directory`,
  both sides of `create_symlink` and `create_hardlink` (like `ln`), the working folder of `tar x`
  and the archive of `tar c`. `cmake -E env`, `chdir DIR` and `time` run another command line, which
  is judged as one, `chdir` from DIR. A mode that is not a reading mode (`echo`, `echo_append`,
  `cat`, `compare_files`, `capabilities`, `environment`, the `*sum` modes, `sleep`, `true`, `false`)
  is judged as a write to every operand.
- **No second route.** An agent does not use a tool of an MCP server to reach a file or effect that
  the hook denied to Edit, Write or Bash (owner: AGENTS.md § Validation). The hook does not judge
  such a tool (§ Known limits).
- **Document order.** A later task document cannot be written until the earlier one is approved and
  current. A task folder takes only the workflow's files: another name, a notebook or a file in a
  subfolder is denied. One kind of file one level down is exempt: a file of an external-run folder,
  which is a folder whose `external-run.json` is the file written or already exists. Nothing in
  `superseded/` is writable by an edit tool or the shell: only plan re-approval moves records there.
- **Red gate.** For a task whose intent approval stores rules version 2 or later, an Edit, Write,
  MultiEdit or NotebookEdit of a path that the `coverage_paths` of a tested requirement cover is
  denied (rule `red-gate`) until every test of that requirement in plan.md P5 has a stored Red entry
  that is valid, written by `task-red`. A path no tested requirement covers (tests, fixtures,
  registration, documentation) opens at plan approval, a reviewed-only requirement closes no path,
  and a file listed under a `setup` step of the plan stays open. A Red record or approval records
  that cannot be read keep the path closed. Tasks at rules version 0 or 1 are not gated. The gate
  runs for paths inside the protected SDK boundary, and `task-approve --stage plan` refuses a tested
  requirement whose `coverage_paths` hold an entry that is neither a path a protected source can
  match nor a path under the control paths (`hooks.control_paths`, the sources of a harness
  maintenance task). Every coverage path of an approved plan inside the protected boundary is
  guarded; one under a control path is not (Known limits). It runs for every role that reaches the
  contract gate; roles in `comment_only_agents` return earlier and stay exempt. Bash needs no rule,
  because shell writes to protected paths are denied outright. From rules version 4 a production
  path that an amendment adds (one a protected source can match that is not a test source the tests
  role may edit, so shared support and registration under `tests/` count) is held the same way,
  until the Red of the tested plan requirements its entry's `Requirements` line names (a
  reviewed-only one is refused at `--apply`); amendments of a task below version 4 are not held.
  Limits: harness Rust is not covered, because those files are control paths; clients without hooks
  have only the Red checks of `task-assess` and `complete`; a file that mixes tests and production
  code, or a stub the tests need, must be listed under a `setup` step.
- **Task documents.** In a task folder `task.json`, `intent.md` and `tooling-gap.md` are always
  writable, `spec.md` once the intent approval is current, `plan.md` once the intent and spec
  approvals are current, and `red-baseline.md`, `red-record.md`, `deviations.md`, `attempts.md` and
  `outcome.md` once the plan approval is current; any other Markdown file directly in the folder is
  denied. While `task.json` is missing or cannot be read as a task, only `task.json`, `intent.md`
  and `tooling-gap.md` are writable there. Files in subfolders, other files and archived tasks are
  judged as before (rule `document-order`). Outside the task folders, an Edit or Write of text whose
  front matter has `spec_id:` or `plan_id:` is judged as that document of the one unarchived task
  that is not ready; the authoring skills under `.claude/skills/` are exempt. A shell heredoc is not
  seen, and clients without hooks keep only the refusal at approval: `task-approve` refuses a
  document drafted before its predecessor's approval and a document with open questions (an `[OPEN]`
  entry in any case, with spaces inside the brackets allowed; close the question to approve).
- **Mechanical editors.** They cannot rewrite their own control policy, even with an exact edit
  spec. The main conversation can maintain harness policy without an SDK implementation agent.
- **Comment route.** `hooks.contract_gate.comment_only_agents` skips the contract gate. The role is
  reminded once at the end of its session when its batch is unverified, and the stop receipt records
  it. This is one reminder, not a barrier: the second stop is allowed. The coordinator must not
  accept a result whose stop receipt has `comment_only_verified: false`.
- **Ratchet.** Harness changes that add checks are free. A removed deny rule, protected path,
  required approval, review, stage or contract test is listed by the ratchet and needs the engineer.
  In CI the acknowledgement is the label `harness-weakening-approved`, and it counts only when a
  login listed in the repository variable `HARNESS_WEAKENING_APPROVERS` applied it. A change is
  judged by the guard as it was before the change: at commit the hook runs the copy of the ratchet
  from `HEAD`, and the workflow `.github/workflows/harness-ratchet.yml` runs the copy from the base
  branch and reads the pull request only with Git (`--head`). A change to the ratchet script, its
  policy module, that workflow or the hook entry is itself listed (rule `ratchet`), and so is an
  added or changed top-level `exclude` in `.pre-commit-config.yaml`, which can switch the hook off
  for every file. The review settings `review_roles` and `review_scope` are judged like the `hooks`
  values: a removed key, a removed list element or a changed value is listed (rule `gate`). A change
  of `repair_extensions` is listed (rule `gate`) only when the CLI then grants an extension it
  refused before: a raised number, or a number or `"never"` changed to `"ask"` or removed. The prose
  fields `hooks.shell_rules` and `hooks.session_context` are exempt. The ratchet cannot see a script
  file that sets the acknowledgement variable, an emptied test body, or a stage that keeps its
  program but loses its effect; the engineer's diff review covers those.

The PreToolUse adapter handles Edit, Write, Read, Bash and Agent once.

- **Git metadata.** Direct editing-tool writes to it are denied. The supplied sensitive-path shell
  guard also covers PEM/key files, private-key basenames and Git metadata. In a linked worktree Git
  metadata includes the worktree's own Git directory and the shared Git directory of the repository,
  both outside the checkout, and paths that reach them through symbolic links. The shared review
  store (`harness-shared`: reviewer receipts, reviewer final texts, task history) is written only by
  the harness; a shell write into it is denied with rule `git-metadata`. The checkout's runtime
  folder is written only by the harness as well: run records, JUnit reports and logs, session
  markers, jobs and the commit selection are evidence that gates read. Command output, a redirect of
  harness output included, goes to its output folder, the `output` field of `paths --json`
  (`<runtime>/out`); any other shell write into the runtime folder is denied, with rule
  `git-metadata` and a message that names the output folder (task drafts and the active task pointer
  keep the general Git metadata denial). Task drafts stay editable with Edit and Write. A path is
  judged by where it resolves to, a symbolic link in its last component included, and spelling a
  path in another case does not help. A link to a protected path is refused when `ln` would make it,
  with the message of the rule that protects the path. Protected Bash paths are judged the same way:
  by the word as written, by where it resolves to, and without regard to case when it names nothing
  that exists.
- **File names on Windows.** A write is judged by the file that Windows writes: `x.c::$DATA` and
  `x.c:stream` as `x.c`, a new `x.c.` as `x.c`, and `.git::$INDEX_ALLOCATION` as `.git`. The same
  reading applies to every folder in the path. On other systems these characters are part of the
  name.
- **Certificates.** Public certificate maintenance may need an explicit human action under that
  existing PEM policy.
- **Local settings.** Existing agent memories and local permission settings are preserved.
- **Host rules.** The host refuses reads of secret files, prompts for edits to the launcher, the
  policy and CI, for remote shells and shared systems, and for commit and archive, and lets harness
  commands run unprompted (owner: docs/development/enforcement.md § Host permission rules).

## Host permission rules

The harness depends on these rules in `.claude/settings.json` § `permissions`. They belong to the
repository, not to anyone's local settings. `bash tools/harness.sh self-check` reports
`ready: false` when one is missing. Removing a `deny` or `ask` rule, or adding an `allow` rule, is a
weakening change (owner: tools/check-harness-ratchet.py).

| Kind  | Rules                                                                                                                                                                                                      | Why the repository requires them                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ----- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| allow | `Bash(bash tools/harness.sh *)`                                                                                                                                                                            | Harness commands run without a prompt, and can run when no person is present (`doctor --fix` also needs `--yes`). The harness hook still checks each one. This includes `doctor --fix`, which installs missing tools from a fixed list, including packages downloaded from the npm registry, the cargo registry and the `ccache` release page; the optional compiler cache needs `--with-optional` with `--yes`, and `--with-optional` installs it also on a host where every required tool is present |
| deny  | `Read(/.env)`, `Read(/.env.*)`, `Read(/**/*.pem)`, `Read(/**/*.key)`, `Read(~/.ssh/**)`, `Read(~/.aws/**)`, `Read(~/.config/gh/**)`                                                                        | Secrets are never read, by the file tools or by a plain `cat`. The `*.pem` rule also covers the tracked public root bundle `src/providers/transport/socket/tls/certs/pubnub_roots.pem`, which the build and its test read, not the agent; a Read deny also refuses the agent's edits to that file                                                                                                                                                                                                      |
| deny  | `Edit(/CHANGELOG.md)`, `Edit(/.pubnub.yml)`                                                                                                                                                                | The release bot writes these files                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| deny  | `Bash(tools/public-surface.sh --update*)`, `Bash(bash tools/public-surface.sh --update*)`                                                                                                                  | The engineer refreshes the public-API snapshot                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ask   | `Edit(/tools/harness.sh)`, `Edit(/tools/harness/harness.json)`, `Edit(/tools/harness/policy/**)`, `Edit(/tools/check-harness-ratchet.py)`, `Edit(/.pre-commit-config.yaml)`, `Edit(/.github/workflows/**)` | The engineer sees a change to the launcher, the policy, the ratchet or CI before it is made                                                                                                                                                                                                                                                                                                                                                                                                            |
| ask   | `Bash(ssh *)`, `Bash(scp *)`, `Bash(nrfutil device *)`, `Bash(west flash *)`                                                                                                                               | Remote shells and hardware                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ask   | `Bash(gh pr merge *)`, `Bash(gh repo *)`, `Bash(gh api *)`                                                                                                                                                 | Shared systems                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ask   | `Bash(git commit)`, `Bash(git commit *)`, `Bash(git * commit)`, `Bash(git * commit *)`                                                                                                                     | Commit authority stays with the engineer                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| ask   | `Bash(bash tools/harness.sh task-archive *)`                                                                                                                                                               | Archiving ends a task                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ask   | `Bash(bash tools/harness.sh task-attempt *--extend*)`                                                                                                                                                      | Extending an attempt: only the engineer returns a blocked repair problem to its final attempt. The Bash hook (rule `repair-extend`) refuses a `task-attempt` command whose options are not written literally, and an `--extend` call that is not the whole command line, so `--extend` cannot reach the CLI in a spelling this rule does not match                                                                                                                                                     |
| ask   | `Bash(bash tools/harness.sh task-open *--replace*)`                                                                                                                                                        | Switching to another task. The host sees the option only when it is written literally; the Bash hook (rule `replace-literal`) refuses other spellings and (rule `replace-same-task`) refuses the option for the open task itself, because a refresh needs no flag                                                                                                                                                                                                                                      |
| ask   | `Bash(bash tools/harness.sh prune *--apply*)`                                                                                                                                                              | Pruning removes runtime folders, which cannot be undone. The host sees the option only when it is written literally; the Bash hook (rule `prune-literal`) refuses other spellings                                                                                                                                                                                                                                                                                                                      |

The file guard `.claude/hooks/protect-files.sh` remains and also blocks edits to secret-shaped paths
and to Git metadata.

Extensions and the policy. The CLI also applies the policy key `repair_extensions` to `--extend`
(owner: docs/development/task-workflow.md § Feedback and repair loops). With `"ask"` the host's
prompt is the only gate. With a number, an interactive session gets the host's prompt first and the
CLI's budget second, and both must allow the extension.

How the host applies them:

- A `deny` rule refuses the call before any hook runs, so the call leaves no harness activity
  record.
- An `ask` rule prompts in every interactive mode, accept-edits and auto included. A local allow
  rule does not silence it. With no person present the call is refused.
- A Bash rule matches only the spelled start of a command. A flag between the program and its
  subcommand escapes a rule that does not spell it, which is why commit has four rules. The harness
  hook's shell rules are the control for other spellings.
- Writes under `.claude/` and `.git/` are prompted by the host without a rule.

## Approval prompts by client

The repository ships approval prompts for Claude Code for every action below, and for Codex and
Cursor only for `bootstrap --install-rust`. A Bash hook can refuse a command in every client, but
only a host rule asks the engineer.

| Action                     | Claude Code | Codex             | Cursor                |
| -------------------------- | ----------- | ----------------- | --------------------- |
| `bootstrap --install-rust` | ask rule    | rules file prompt | launcher answer `ask` |
| `git commit`               | ask rule    | none              | none                  |
| `task-archive`             | ask rule    | none              | none                  |
| `task-attempt --extend`    | ask rule    | none              | none                  |
| `task-open --replace`      | ask rule    | none              | none                  |
| `prune --apply`            | ask rule    | none              | none                  |

- Codex: a hook cannot ask; an `ask` answer is ignored and the call continues. A prompt depends on
  the engineer's own approval mode, and in the mode "approve for me" a rule with decision `prompt`
  showed no prompt in an experiment. A project rules file under `.codex/rules/` matches command
  prefixes only, so a flag after other arguments does not match.
- Cursor: a `beforeShellExecution` hook answer `ask` shows the command with a Run button; the
  repository does not register that hook. Commands inside the sandbox, and in an experiment also
  writes outside the workspace and network requests, ran without a prompt in the engineer's approval
  mode.
- The Cursor adapter answers `{}` for a call that no rule denies, so it never replaces a host prompt
  with an allow.

Local settings. `.claude/settings.local.json` may add allow rules for a developer's own tools. It
must not allow a whole shell, interpreter, version-control, removal, network or remote-shell
command: neither the bare tool name `Bash`, nor a bare wildcard such as `Bash(*)` or `Bash(git *)`,
nor a program wildcard without the space such as `Bash(git*)`. It must not allow reads of the home
directory or the filesystem root either: neither the bare tool name `Read`, nor `Read(*)`, nor
`Read(~/**)` or `Read(//**)`. It must not allow edits everywhere either: neither the bare file-tool
names `Edit`, `Write`, `MultiEdit` or `NotebookEdit`, nor their `(*)` forms, which some host
versions read as the bare name, nor `Edit(~/**)` or `Edit(//**)`. In a linked worktree the main
checkout's local settings count too, because the host applies them there. `self-check` reports those
by category and count and never prints an entry.

Sessions without a person. Under these rules an agent cannot commit or archive unless a person
answers the prompt.

## Shell command rules

- Raw build, test, format and lint tools are denied with the message and equivalent operation of
  each rule (owner: tools/harness/harness.json § hooks.tool_guard). A tool name counts where a
  command can stand: the first word of a clause after assignments, shell keywords and the wrappers
  the checks unwrap, and every word after a program the checks do not know. It does not count as a
  `case` word or pattern, inside `[ … ]`, `[[ … ]]` or `test`, as an argument of a program that runs
  none of its words (`ls cmake`, `echo make`), or as an argument of a Git data subcommand that runs
  none of them (`git push origin cmake`; `push`, `fetch` and `pull` without `--receive-pack`,
  `--exec` or `--upload-pack`). That program counts only as the first word of the clause after
  assignments, or directly behind a known wrapper with no option or other word between
  (`nice ls cmake`, `nohup ls make`); behind a wrapper with an option or a value
  (`nice -n 5 ls cmake`, `xcrun -toolchain ls make`, `timeout 5 ls make`) or behind an unknown
  program, every later word counts.
- Every rule compares a program by its file name. On Windows one ending `.exe`, `.cmd`, `.bat` or
  `.com` is not part of it.
- **Program names in capitals.** The file systems of Windows and macOS ignore letter case. There, a
  word where a command starts (after assignments, or behind a wrapper such as `env` or `nice`) that
  names a program of a rule in lower case is judged as that program: `CP a src/x.c` as `cp`, and
  `bash TOOLS/HARNESS.SH` as the launcher. A function that the line defines, builtins, keywords,
  wrappers, the reading programs of a read-only role and every argument count only as written. So a
  program behind a wrapper in capitals (`COMMAND CP a src/x.c`) is not seen, as behind every program
  the checks do not know.
- **`cd` behind another program.** Only the builtin moves the shell, so after `env cd build` or
  `/usr/bin/time cd build` a relative path is read from where the line started. After
  `command cd build` Bash is in `build` and zsh is not: a write is denied when either reading denies
  it.
- Implicit pushes without a refspec are rejected, because Git configuration can remap their
  destination. Bare HEAD resolves through the current symbolic branch. Detached HEAD and redirected
  Git contexts require an explicit feature destination. Prefer `HEAD:feature`.
- Forced refspecs, combined force/no-verify flags, direct pushes or deletions of main/master, broad
  pushes and hook-path overrides are denied. Explicit force-with-lease to a feature branch is
  allowed. Literal commit-message text such as `-n` is data, not a flag.
- The hook-bypass variables are denied on a commit (reason id `git-hook-bypass`): `SKIP` and
  `PRE_COMMIT_ALLOW_NO_CONFIG` with any value, `HUSKY=0` and `HUSKY_SKIP_HOOKS=1`, also in the
  appending form `NAME+=value`, and also set by `export`, `declare -x` or `typeset -x` in an earlier
  clause of the line that commits.
- Git configuration that loads more configuration or runs a program is read like an alias definition
  (reason id `git-alias`). The value of `core.pager`, `pager.*`, `core.editor`, `sequence.editor`,
  `core.sshCommand`, `core.fsmonitor` or `diff.external` (given with `-c`, `GIT_CONFIG_KEY_n` and
  `GIT_CONFIG_VALUE_n`, or written with `git config`), and of `GIT_PAGER`, `PAGER`, `GIT_EDITOR`,
  `GIT_SEQUENCE_EDITOR`, `EDITOR`, `VISUAL`, `GIT_SSH_COMMAND`, `GIT_SSH`, `GIT_EXTERNAL_DIFF` or
  `GIT_ASKPASS` for a `git` call (in front of it, through `env`, or exported in an earlier clause),
  is judged as a command line of its own: it is denied when that command is denied. A boolean, empty
  or `:` value runs nothing and is allowed. A value the hook cannot read (`--config-env`,
  `GIT_CONFIG_PARAMETERS`) is denied. `core.hooksPath`, `include.path`, `includeIf.*`,
  `GIT_CONFIG_GLOBAL` and `GIT_CONFIG_SYSTEM` are denied unless the value is `/dev/null` or empty.
  An option value that a program runs as a command (`git rebase -x CMD` or `--exec CMD`,
  `git grep -OCMD` or `--open-files-in-pager=CMD`, `git push --receive-pack` or `--exec`,
  `git fetch`, `pull` or `ls-remote --upload-pack`, `git clone -u` or `--upload-pack`,
  `git archive --exec`, `git difftool -x` or `--extcmd`, each also with `=` and as a unique
  abbreviation of the long option, `rg --pre CMD`), the command words of `git submodule foreach` and
  the text after an `ext::` transport in a Git argument are checked by every Bash check, the tool
  guard included, as a command line of its own.
- A recognized checkout, switch, reset or branch rename earlier in the same command invalidates the
  branch observation. A later bare HEAD push then needs an explicit destination.
- `find` with an action (`-delete`, `-exec`, `-execdir`, `-ok`, `-okdir`, `-fprint*`, `-fls`) on a
  start path in the Git directory (the output folder excepted) is denied with the message a plain
  `rm` there gets: every action, a reading one (`-exec grep`) included. From the checkout root (`.`,
  the root's path, `..` from a subfolder, or no start path) `-delete`, or `-exec` and the like with
  a program that writes (`rm`, `mv`, `cp`, `truncate`, `tee`, `sed -i`, `chmod`, `touch`, `dd`,
  `ln`, a shell whose script writes), is denied unless the Git directory is excluded before the
  action (`-not -path './.git/*'`, `! -path '*/.git/*'`, `-path ./.git -prune -o …`). A reading
  program (`grep`, `wc`, `cat`) is allowed. This rule answers after every other Bash rule.
- Writes to protected or control paths are checked for literal redirects, sed/perl/awk in-place,
  tee, rm, mv, cp, install (including `-t DIR`), ln, rsync, touch, truncate, dd, ed, ex, vim with
  `-c`, `tar -x` and `unzip`. Copy, install and rsync source operands are reads, and
  `rsync --dry-run`, `tar -t` and `unzip -l` write nothing. Every Bash check finds the wrapped
  command the same way: behind `env` (with `--`, `-i`, `-u NAME` and `NAME=value` words),
  `command -p`, `nice -n N` (also `--adjustment=N` and the two-word `--adjustment N`), `time`,
  `nohup`, `timeout` with its options and duration, `sudo`, `exec` (also `exec -a NAME`), `xargs`,
  `find -exec` and the wrappers of hooks.tool_guard.wrappers; the value of an option is never taken
  for the program. The string of `env -S STRING` (or `--split-string=STRING`) is split into words
  and checked as the command it runs. After `.` or `source` the file is the program. The script of a
  nested `bash -c` is checked like a command of its own; every Bash check, the tool guard included,
  reads three nested `bash -c` levels, and a command with a fourth level is refused. Shell writes to
  SDK sources and control paths are denied for every role, including editing roles and the main
  conversation; they use Edit or Write (owner: docs/development/enforcement.md § Source and control
  routing).
- The files that `curl` writes besides its output (`-D`/`--dump-header`, `-c`/`--cookie-jar`,
  `--trace`, `--trace-ascii`, `--stderr`, `--etag-save`, `--hsts`) and that `wget` writes (`-o`,
  `-a`, `--save-cookies`, and the folder of `-P`/`--directory-prefix`) are judged like `curl -o`.
  `git update-index --index-info` is denied, and `--cacheinfo` when its path is an SDK source or
  control path: both stage content that is not in the working tree. A link's source (`ln`, `cp -s`,
  `cp -l`) is resolved before it is judged: a leading `$PWD`, `${PWD}`, `$(pwd)` or a backtick `pwd`
  is the working directory, a leading `$HOME`, `${HOME}` or `~` the home directory. A source that
  still holds an expansion after that is denied: it must be written literally. Harness output
  redirected with `>|`, `>!`, `>& FILE`, `&> FILE` or `&>> FILE` is judged like `>`, only the
  checkout's own output folder counts (not a folder of the same name elsewhere), and `tee` behind a
  harness command is denied like `tail`, because the pipeline's exit code is then `tee`'s. A
  pipeline whose harness commands have no verdict in their exit code (`capabilities`, `schema`,
  `inspect`, `recommend`, `paths`, `task-brief`, `timings`, `usage-report`, `activity`,
  `cost-report`; `NO_VERDICT_COMMANDS` in
  tools/harness-cli/crates/harness-core/src/command_policy.rs) may end in `head`, `tail`, `grep`,
  `egrep`, `fgrep`, `cut` or `tr`: the filter must be the last command of the pipeline, and its
  output must not be redirected to a file. A verdict command is denied the same way wherever another
  program consumes its output or exit code: inside a `{ ...; }` group or a subshell that is piped,
  in `eval` text, in a function defined and piped on the same line, behind `!`, `if`, `while` or
  `until`, under `watch`, in a process substitution (`head <(CMD)`, `CMD > >(head)`), and in a
  command substitution whose command is piped or is a filter (`echo "$(CMD)" | head`,
  `head <<< "$(CMD)"`). A capture alone (`x=$(CMD)`, `echo "$(CMD)"`) stays allowed. Their result is
  the text they print, and they exit non-zero only for a usage or environment error. Three of them
  write a file on request, which changes no verdict: `paths` creates the output folder,
  `task-brief --patch` writes the patch files, and `cost-report --output` writes its report. `sed`,
  `awk`, `rg` and `tee` stay denied behind them, and so does every further program after the filter
  (`paths | head | sed 1p`, `paths | head | wc -l`) and a redirect of the filter's output
  (`paths | head > out.txt`). Every filter behind any other command stays denied, a command added
  later included, until the list names it.
- `cd` or `pushd` into the runtime folder, at any depth except the output folder, is denied with the
  state-discovery message, because the later relative paths of the line are not seen. `head`,
  `tail`, `less`, `more`, `wc`, `grep` and `rg`, like `cat` and `jq`, are denied a state path with a
  shell expansion or a glob.
- An interpreter (python, perl, ruby, node, php) running inline code is denied for every role when
  the command names a protected or control path and contains a write idiom. This rule does not flag
  a script file or a read; the program-text rule below refuses both when they name a protected
  target.
- Patch application is denied for every role, because the patch content can write any path:
  `git apply` (except the dry-run flags `--check`, `--stat`, `--numstat` and `--summary`), `git am`,
  `git stash pop` and `git stash apply`, and `patch` (except `--dry-run`). `git restore` and
  `git checkout [REF] -- PATH` are denied for every role when they name an SDK source or control
  path, a directory containing one, a glob or the repository root, or use `--pathspec-from-file`.
  `git reset --hard`, `git clean -f`, `git merge`, `git cherry-pick`, `git revert` and
  `git read-tree -u` are denied for every role, and `git mv`, `git rm` and `git checkout-index` when
  they name an SDK source or control path. `git rm --cached` of such a path is denied too, and so
  are `git update-index --force-remove` and `git update-index --remove`, because the deletion they
  stage is committed, and a commit hook with a file filter does not run for a commit that only
  deletes a file; `git rm -n` stays allowed. A file under such a path is deleted by the engineer.
  Read-only Git commands (status, diff, log, show, ls-files, rev-parse) and `git restore --staged`
  stay allowed.
- After `cd` to an unknown directory, a relative write requires an absolute path or a separate
  command. Read-only commands remain available.
- Shell text that a command runs is checked as a command line of its own, by every Bash check: the
  words of `eval`, the command of `trap`, `watch`, `su -c` and `ssh` to this machine (`localhost`,
  `127.0.0.N`, `::1`; a remote host or one given by an expansion is not judged), the script of
  `bash -c`, `sh -c`, `zsh -c` and `fish -c` up to the nesting depth of the reader, a here-document,
  a here-string, the `echo` or `printf` text piped into a shell (also through `cat` or `xargs`), a
  process substitution `<(…)` read by a shell or `source`, and the file a shell reads with `<`. A
  here-document is shell text when its reader takes its program from standard input: a shell with no
  script operand and no `-c` script (or with `-s`), `su`, `sudo -s` or `-i`, `source /dev/stdin`, or
  a group that holds such a shell, attached to it or piped into it. On a line with such a reader
  every here-document body is checked, because the reader cannot always tell where a body goes. A
  shell that runs a script file (`bash tools/harness.sh status`) or a `-c` script does not make
  another clause's here-document shell text; a here-document read by a program other than a shell or
  an interpreter stays data. A shell that reads a pipe whose source is neither literal `echo` or
  `printf` text nor a file the checks read (`curl … | bash`, `some-tool gen | sh`), and `bash -c` or
  `xargs sh -c` without a script word, are denied (`opaque-command`): save the text to a file, read
  it, and run that file as its own command. `bash -n` only checks syntax and is not judged. A
  launcher read as a script (`bash -s hook stop < tools/harness.sh`) and an `xargs` replace string
  in the words of a harness call count as the harness call itself.
- A script file run by a shell, `source`, `.` or by its path, the file `cat` feeds into a shell, and
  the file of `$(cat FILE)` used as a script, has its text checked as a command line (a
  here-document in it read by `cat` stays data) when it is untracked or ignored inside the checkout,
  or lies in a temporary folder (`/tmp`, `/var/tmp`, `/var/folders`, the folder `TMPDIR` names).
  Every file Git tracks is trusted, modified or not: an edit of it went through the write gates. Any
  other file outside the checkout is not judged. A relative path is read against the directory of
  the line's `cd`, `~` against the home directory. A file that does not exist, cannot be read, holds
  a NUL byte or is larger than 256 KiB is not read; a line that reads more than eight distinct
  untracked or temporary script files is denied (`opaque-command`); tracked files and a repeated
  path do not count. A script that names the harness binary is a copy of the launcher.
- A file that an earlier clause of the same line writes and a later one runs or sources is judged by
  the content the line shows, as if the file already existed: the here-document body that
  `cat > FILE` or `tee FILE` writes, or the literal argument of `echo` or `printf` redirected into
  FILE, is the script text (with the file's present text, for an append), checked as command lines
  for a shell or `source` and as program text for an interpreter; after `cp SRC FILE` or
  `mv SRC FILE` the run is judged as a run of SRC (a copy of the launcher is the launcher). Content
  the checks cannot know is denied (`opaque-command`): a file written by `curl -o`, `wget -O`, `tee`
  from a pipe, the output of a command, `install`, `ln` or `rsync`, or a copy whose source does not
  exist yet. Write such a file first and run it as a separate command, which is then checked.
- Program text the checks cannot parse is denied (reason id `opaque-command`) when it names a
  protected target: `.git/` as the start of a path component (a name ending in `.git/`, such as a
  clone URL, is not a hit), `.git` itself beside a call that removes, moves or writes, the Git
  directory's output folder excepted, `harness-shared`, `hook` together with a harness program, a
  guard variable, or a destructive Git form as a sequence of words after quotes, commas and brackets
  are read as spaces (`reset --hard`, `clean -f`, `-d` or `-x`, `push --force` or `-f`,
  `checkout --` as the word `--`, `--no-verify`). It covers the inline program of python, pypy,
  perl, ruby, node, bun, `deno eval`, php, osascript, lua and Rscript, their program on standard
  input (a here-document, a here-string, `echo` or `printf` piped in, a file piped by `cat` or given
  with `<`), a script file of theirs judged as above, an `awk` program that calls `system(` or pipes
  to a command, a `sed` script with the `e` command and a `vim -c` or `ex -c` command with `!`. A
  word the reader cannot resolve (a program word, a shell's script operand or an `eval` text that
  holds an expansion) has its own simple command scanned the same way, with the literal value of
  each assignment of the line put in where that command refers to it (`$NAME`, `${NAME}`,
  `${NAME:-…}`); an assignment it does not use and the other clauses of the line are not scanned. A
  read that names such a target is refused too, so `$EDITOR .git/COMMIT_EDITMSG` stays denied.
- A Git call whose subcommand is neither built in nor shipped with Git distributions (`svn`, `p4`,
  `send-email`, `subtree`, the `credential-` helpers and the like) nor one of `lfs`, `gui` and
  `citool` is denied (reason id `git-alias`): an alias in the user's Git configuration or an
  external `git-NAME` command hides the subcommand from every Git rule. A subcommand given by a
  variable is denied the same way. The check applies where `git` is the program of a simple command,
  after assignments and the wrappers the reader unwraps, never to `git` as an argument. The list of
  subcommands is part of the hook's source.
- Post-edit formatting and lint apply to repository files only. Pre-edit source routing is not
  relaxed by that rule.
- A command given to `harness.sh run --`, and every command in a `compare` manifest, is checked like
  the same command run directly. `adapter run` and `adapter init` are denied to agents (owner:
  tools/harness/harness.json § hooks.denied_cli_commands). On the `run --` route a placeholder is
  refused unless it expands before the run: `{run}` has no value yet, so write the path out. A
  command nested too deeply behind `run --` to be checked is refused; run the inner command
  directly. A `compare` manifest is limited to 64 cases and 64 KiB, and none of its cases may run
  `compare`. `compare` runs as its own command line, with no other clause before or after it, so
  that nothing rewrites the manifest after the hook has read it. Redirecting its standard error
  (`2>&1`, `2>/dev/null`) is allowed; a pipe is another clause. `git rm` with pathspec magic (a
  pathspec that starts with `:`) or a glob is refused.
- An agent cannot point a harness command at another policy file, another binary or another
  checkout, or switch off a refusal: `--config`, `HARNESS_CONFIG`, `HARNESS_BIN`, `HARNESS_CLI_EXE`
  (the binary `{harness}` runs), `HARNESS_STALE_OK` (a stale binary), `HARNESS_CLIENT` (`none` turns
  the hook decisions off), `--client` (the same choice as an argument) and `--root` naming another
  checkout are denied, the variables also in the appending form `NAME+=value`. `check config` on a
  named file is the exception. A read-only program (`grep`, `rg`, `cat`, `head`, `tail`, `less`,
  `wc`) that only names such a variable in an argument sets nothing and is allowed. `PATH` and
  `PRE_COMMIT_HOME` (they choose the programs that the launcher and every stage run) and the
  harness's own `HARNESS_BASE`, `HARNESS_TASK_JOB_ID`, `HARNESS_DETACHED_RUN` and
  `HARNESS_VERIFY_LOCK_FD` are denied only where they reach a harness call: as a prefix assignment
  of the same simple command, as an operand of `env` there (after its options, behind `nice`,
  `timeout`, `command`, `time`, `nohup`, `stdbuf` or `exec`), or set for the shell by `export`,
  `declare -x` or a bare assignment in an earlier clause. An assignment for another command of the
  line, or after the call, is allowed.
- A Bash command that sends a hook event is denied for every role (rule `shell`, reason id
  `hook-forgery`): any harness call whose command word is `hook`, through the launcher in any form
  or the binary, behind wrappers and unknown programs, in substitutions and in nested `bash -c`;
  also a program path written as a glob that matches the launcher or the binary, a call behind
  `xargs` with no command word of its own, and a call where an unknown option stands before the
  command word and a later word is `hook`. Hook input is caller-supplied, so such a call could write
  the receipts and state that only the host writes. The host calls its hooks itself, not through a
  Bash tool call; the engineer tests a hook in a terminal.

These checks are a bounded mistake guard, not a shell parser. They do not resolve shell functions,
dynamic paths or indirect writes by builds and tracked scripts. A caller can also forge hook JSON or
agent_type.

## Bootstrap and degraded operation

- **Missing executable.** The launcher denies the host's judged tools except reads and the bootstrap
  command until explicit bootstrap. A tool that no rule judges (`TodoWrite`, a tool of an MCP
  server) is allowed.
- **Stale but working executable.** Maintenance hooks continue using its installed guards, so
  multiple Rust/docs edits do not require intervening builds. New source behavior is inactive until
  bootstrap; this is not proof that the new guards work. Stale self-check reports ready=false and
  exits 1. Stale Stop feedback is passive. Session start tells the model.
- **Discovery versus work.** Discovery operations may describe the installed version and print a
  notice. Verification, completion, plan/evidence-producing and other non-discovery operations
  refuse to run through the launcher until bootstrap.
- **Invalid policy.** The hooks deny every judged tool call except Read, Edit and Write under
  `tools/harness/` and, for every role, `bash tools/harness.sh bootstrap` and `self-check` with
  plain `--option` words. A tool that no rule judges is allowed. A missing policy file is handled
  the same way for the pre-tool event when the launcher runs the hook.
- **Incompatible or broken executable.** It still needs bootstrap/repair. Stale mode does not bypass
  existing guard decisions or guarantee compatibility with unfinished configuration changes. Bash
  inspection depends on a usable binary.
- **Failed or timed-out pre-tool hook.** Both PreToolUse hooks set `"onFailure": "block"` in
  `.claude/settings.json`, so the call is blocked. This needs Claude Code 2.1.295 or later. An older
  host still runs the hooks but ignores the key, so the call goes through.
- **Commit hooks.** The installed `harness-commit` hook runs the index guard. The separate
  `harness-staged-lint` hook selects changed-line lint for production C inputs. Its stale-binary
  fallback is not current acceptance evidence.

Before rebuilding the runner or using the auto-rebuild option (`HARNESS_AUTO_BOOTSTRAP`): MUST read
tools/harness/docs/maintenance.md § Rust formatting and installed binaries. When the harness stops a
session, the way out is in tools/harness/docs/maintenance.md § When the harness stops a session.

## Verification and review evidence

- **CI lanes.** `pr-gate.yml` and `heavy-gate.yml` cover SDK platform behavior and `harness.yml`
  covers runner contracts, on pull requests that touch the harness or instruction files and on
  manual dispatch (owner: tools/harness/docs/coverage.md § CI lanes).
- **Local versus CI.** A local task needs its required local profiles; unavailable platform checks
  can remain CI pending at handoff. Required CI results control merge/release readiness for the
  submitted commit. A host pass alone does not prove every supported target. Do not run every SDK
  lane after a read-only question.
- **Local records.** Task and review records are bound to inputs and checked strictly by complete.
  They are not signed attestations or proof that separate humans/models reviewed independently.
  Recording agent_type does not solve that trust problem.
- **Replay in CI.** Replaying complete in CI against committed local artifacts is not a shortcut:
  checkout identity, runner and fingerprints differ, and reviewers could have forged JSON.
- **Stronger assurance.** Use protected CI checks and trusted review approvals; authenticated review
  attestation requires a separately designed trusted producer/store. It is not implemented here.
- **Approval provenance.** An approval whose document the engineer approved in the host's plan
  dialog is recorded as host-approved; any other is caller-attested.

## Known limits

The hooks judge the text of a command, and the agent runs as the same user as the harness. A rule
raises the cost of a bypass; it is not proof that the bypass did not happen. Records under the
runtime folder are protected only against the writes the hook can see. Each limit below names what
is not enforced and the control that stands in for it.

- **No Red gate for harness sources.** The Red gate guards protected sources only. For a coverage
  path under a control path (harness sources) no hook holds production edits back before Red; tests
  first is a rule for the maintainer there, checked by review.
- **Writes and hook events the hook cannot see.** The hook reads the shell text of `eval`, `trap`,
  nested shells, here-documents, pipes into a shell and untracked or temporary script files, and
  refuses interpreter text that names a protected target. What remains unseen, by class: a target,
  command or hook call whose name is assembled or decoded at run time; a variable whose value holds
  the command; a compiled program; a script Git tracks (trusted as committed or as edited through
  the write gates); a script file larger than 256 KiB, unreadable or holding a NUL byte; a script
  outside the checkout and outside the temporary folders, which this session may have written (the
  hook keeps no reliable record of the session's start); an unknown program in front of `git` that
  the reader does not unwrap; and a command sent to a remote host. The rule still applies to such a
  write: records and Git metadata are written only by the harness, and hook events come only from
  the host. Review of the diff and the activity log, the commit-time ratchet for harness files and
  the task outcome, which names files changed outside the plan's Edit paths, catch a violation; an
  OS sandbox is the only full control.
- **`find` and the build tools beyond the literal text.** The `find` rule judges start paths written
  as literal words: a start path given by an expansion (`"$PWD"`, `$(pwd)`) is not judged, and
  `find` output piped to a remover (`find . -print0 | xargs -0 rm`) is not read as a `find` action.
  The build-tool rule denies only the tools its policy rules list (tools/harness/harness.json §
  hooks.tool_guard: `cmake`, `ctest`, `ninja`, `make`, `gmake`, `gersemi`, `clang-format`,
  `clang-tidy`, `cargo`, `prettier`); a compiler (`cc`, `gcc`, `clang`, `clang++`) or another build
  tool is guarded by no Bash rule. Review of the diff is the control.
- **MCP tools.** A tool of an MCP server is not judged by the hook: a server that writes files or
  runs commands can pass every gate, and the instruction in AGENTS.md § Validation is the only
  measure. The hook does not judge them because a refused MCP tool may leave the agent no other way
  to do its work, and no agent has been seen to use one to get round a gate.
- **Hand-built patch.** The hook refuses a hand-built patch only in the drafts folder; a patch file
  written elsewhere by a Git command through a redirect is not judged. The rule still applies: the
  reviewer's patch comes from `task-brief --patch` and from nowhere else. It is a rule for the
  coordinator (docs/development/agent-routing.md § Review handoff), and the reviewer, who checks the
  patch against the brief, catches a violation.
- **A copy of a draft's task.json.** A `task.json` in another folder with the name of a draft reads
  that draft's records. The records bind the document path and content, so the copy passes no gate
  that the draft has not passed.
- **Superseded approvals in task.json.** The superseded approval blocks under `decisions` in
  `task.json` can be edited by hand. They are display only: no gate reads them; the approvals record
  file is what the gates read.
- **Front matter written by shell outside task folders.** The check that a file declares a draft
  runs for Edit, Write, MultiEdit and NotebookEdit only, so a shell write of such front matter
  elsewhere is not refused. The approval gate still refuses the later stage of a document that was
  not approved through `task-approve`.
- **Work without a deviation entry.** A change left `proposed`, or made with no entry in the
  deviations record, is never a gap: nothing tells a deviation from work the plan names. The
  reviewer's scope check at `complete` is the control.
- **Reviewer's intent requirements.** The `intent_requirements` a reviewer reports are its own
  statement; the CLI checks only that the ids exist. The review itself, and the engineer reading it,
  are the control.
- **Agent model guard.** The guard acts only when an Agent call passes `model`. Without one the
  `model:` pinned in the agent definition applies. No denial names a route to another model: a
  change of model is an edit of the pinned definition, a control file, by the engineer.
- **Approval provenance.** `provenance` is display data. A hand-written approvals record that says
  `host-approved` without a plan receipt is shown as host-approved; no gate reads `provenance`, and
  a value other than `caller-attested` or `host-approved` (for example `prompt-required`) makes the
  record file invalid. While the policy is missing or the binary is stale, the plan hook writes no
  receipt, so an approval made then reads `caller-attested`; this grants nothing.
- **Plan-dialog receipts.** A plan receipt is matched by the content hash of the document, from any
  session: any task whose plan has those exact bytes can use it. The label stored with the receipt
  is display data. The engineer's approval of the text in the dialog is what the receipt records.
- **P5 markers in a plan approved earlier.** A plan in flight whose P5 row starts with
  `cannot-fail-first` gains the gap "needs a review step in the plan" under the current rules. The
  engineer adds the review step and approves the plan again.
- **Help calls before the Git subcommand.** `git --help commit`, `git --version commit` and
  `git --namespace NAME commit` are denied by the commit guard, which reads `commit` as the
  subcommand. The denial is false and costs nothing; run `git help commit` instead.
- **ABI record written by a direct call.** The ABI record is report data written by
  `check abi-layout` whenever it runs with `--from-task`, inside a verification run or not; no gate
  reads it. `task-brief` and `task-outcome` show it, and the `abi_layout` stage of the verification
  run is what decides.
- **Build failure judged by the log text.** A `build-red` Red entry is accepted when the run's logs
  contain the failing case text the caller names; the compiler's diagnostic is not parsed, because
  its form differs between clang, gcc and MSVC. The reviewer reads `red-record.md`, which quotes the
  log line.
- **Expanded policy shape.** The Python policy expansion (`tools/harness_policy.py`) writes
  `coverage: []` for a stage that has no `coverage` key, where the Rust loader leaves it absent.
  Every reader treats both as no coverage, and the parity test compares content.
