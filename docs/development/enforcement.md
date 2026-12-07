# Enforcement boundaries for agents

The harness enforces workflow contracts in the process that invokes it. It is not an operating
system sandbox, an authentication service or a replacement for required platform CI. For an
adversarial boundary, use host sandbox and permission restrictions. Maintainer mechanics and live
probes are in `tools/harness/docs/boundaries.md`.

## Source and control routing

- **SDK boundary.** `hooks.protected_prefixes`, `hooks.protected_suffixes` and
  `hooks.protected_names` route functional writes through the configured SDK editing roles.
- **Control paths.** The files in `hooks.control_paths` are maintained only by
  `hooks.control_editing_roles` (owner: tools/harness/harness.json § hooks.control_paths). An empty
  reported role represents the main conversation; main-codegen-architect is also allowed.
- **Shell writes.** A shell write to an SDK source path or a control path is denied for every role,
  including editing roles and the main conversation, because it skips the edit snapshot and
  exact-match check. Those roles use Edit or Write. Reads remain allowed.
- **Mechanical editors.** They cannot rewrite their own control policy, even with an exact edit
  spec. The main conversation can maintain harness policy without an SDK implementation agent.

The PreToolUse adapter handles Edit, Write, Read, Bash and Agent once.

- **Git metadata.** Direct editing-tool writes to it are denied. The supplied sensitive-path shell
  guard also covers PEM/key files, private-key basenames and Git metadata.
- **Certificates.** Public certificate maintenance may need an explicit human action under that
  existing PEM policy.
- **Local settings.** Existing agent memories and local permission settings are preserved.

## Shell command rules

- Raw build, test, format and lint tools are denied with the message and equivalent operation of
  each rule (owner: tools/harness/harness.json § hooks.tool_guard).
- Implicit pushes without a refspec are rejected, because Git configuration can remap their
  destination. Bare HEAD resolves through the current symbolic branch. Detached HEAD and redirected
  Git contexts require an explicit feature destination. Prefer `HEAD:feature`.
- Forced refspecs, combined force/no-verify flags, direct pushes or deletions of main/master, broad
  pushes and hook-path overrides are denied. Explicit force-with-lease to a feature branch is
  allowed. Literal commit-message text such as `-n` is data, not a flag.
- A recognized checkout, switch, reset or branch rename earlier in the same command invalidates the
  branch observation. A later bare HEAD push then needs an explicit destination.
- Writes to protected or control paths are checked for literal redirects, sed/perl/awk in-place,
  tee, rm, mv, cp, install (including `-t DIR`), ln, rsync, touch, truncate, dd, ed, ex, vim with
  `-c`, `tar -x` and `unzip`. Copy, install and rsync source operands are reads, and
  `rsync --dry-run`, `tar -t` and `unzip -l` write nothing. The wrapped command is checked behind
  `time`, `nice`, `nohup`, `sudo`, `exec`, `xargs` and `find -exec`, and the script of a nested
  `bash -c`. Shell writes to SDK sources and control paths are denied for every role, including
  editing roles and the main conversation; they use Edit or Write (owner:
  docs/development/enforcement.md § Source and control routing).
- An interpreter (python, perl, ruby, node, php) running inline code is denied for every role when
  the command names a protected or control path and contains a write idiom. Running a script file,
  or only reading a path, is not flagged.
- Patch application is denied for every role, because the patch content can write any path:
  `git apply` (except the dry-run flags `--check`, `--stat`, `--numstat` and `--summary`), `git am`,
  `git stash pop` and `git stash apply`, and `patch` (except `--dry-run`). `git restore` and
  `git checkout [REF] -- PATH` are denied for every role when they name an SDK source or control
  path, a directory containing one, a glob or the repository root, or use `--pathspec-from-file`.
  `git reset --hard`, `git clean -f`, `git merge`, `git cherry-pick`, `git revert` and
  `git read-tree -u` are denied for every role, and `git mv` and `git checkout-index` when they name
  an SDK source or control path. Read-only Git commands (status, diff, log, show, ls-files,
  rev-parse) and `git restore --staged` stay allowed.
- After `cd` to an unknown directory, a relative write requires an absolute path or a separate
  command. Read-only commands remain available.
- Heredoc bodies are data, not commands. Use quoted delimiters for literal probe scripts.
- Post-edit formatting and lint apply to repository files only. Pre-edit source routing is not
  relaxed by that rule.

These checks are a bounded mistake guard, not a shell parser. They do not resolve shell functions,
Git aliases, eval, command substitution, dynamic paths or indirect writes by builds and scripts. A
caller can also forge hook JSON or agent_type.

## Bootstrap and degraded operation

- **Missing executable.** The launcher denies Edit/Write until explicit bootstrap. Read and
  conversational requests remain available.
- **Stale but working executable.** Maintenance hooks continue using its installed guards, so
  multiple Rust/docs edits do not require intervening builds. New source behavior is inactive until
  bootstrap; this is not proof that the new guards work. Stale self-check reports ready=false and
  exits 1. Stale Stop feedback is passive.
- **Discovery versus work.** Discovery operations may describe the installed version and print a
  notice. Verification, completion, plan/evidence-producing and other non-discovery operations
  refuse to run through the launcher until bootstrap.
- **Invalid policy.** The hooks deny every tool call except Read, Edit and Write under
  `tools/harness/` and, for every role, `bash tools/harness.sh bootstrap` and `self-check` with
  plain `--option` words.
- **Incompatible or broken executable.** It still needs bootstrap/repair. Stale mode does not bypass
  existing guard decisions or guarantee compatibility with unfinished configuration changes. Bash
  inspection depends on a usable binary.
- **Commit hooks.** The installed `harness-commit` hook runs the index guard. The separate
  `harness-staged-lint` hook selects changed-line lint for production C inputs. Its stale-binary
  fallback is not current acceptance evidence.

Before rebuilding the runner or using the auto-rebuild option (`HARNESS_AUTO_BOOTSTRAP`): MUST read
tools/harness/docs/maintenance.md § Rust formatting and installed binaries.

## Verification and review evidence

- **CI lanes.** `pr-gate.yml` and `heavy-gate.yml` cover SDK platform behavior and `harness.yml`
  covers runner contracts (owner: tools/harness/docs/coverage.md § CI lanes).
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
