<!--
The release bot builds CHANGELOG.md and .pubnub.yml from this text, and the commit message uses the
same format. Delete this comment block before opening the PR.

Format: type(scope): subject, blank line, body, blank line, footer. Separate sections by a blank line.
- Title: the first line only, about 60 characters, few words, still covering the whole change.
- Scope is required.
- Every other line: 100 characters max. Body lines are joined into one line when published.
- Body is optional. Omit it when the subject already states the change. Otherwise one or two
  sentences, in plain words.
- Footer is optional. If you add one, the body is required.
- Types (no others, there is no `chore`); the type picks the change-log section:
  - feat: new feature in the SDK
  - fix: bug fix in SDK code
  - perf: SDK code change that improves performance
  - refactor: SDK code change that is neither a fix nor a feature
  - style: formatting only (whitespace, commas), no code change
  - build: code that builds the products (CMake, Kconfig, toolchain files)
  - test: unit/integration tests and the toolset they use
  - docs: documentation stored with the SDK code (README, guides, agent docs)
  - ci: changes to builds running on CI/CD (workflows, hooks, harness verification tooling)
- Several change entries in one message: list them in the order of the types above (all `feat`
  entries first, then `fix`, `perf`, `refactor`, `style`, `build`, `test`, `docs`, and `ci` last).

Write the subject and body for an SDK user, because they become release notes. State the visible
effect: new or changed API, fixed behavior, performance, platform support. Keep internal-only
changes (comments, harness, agent docs, internal refactors) out of the user-facing text: give them
a short, accurate subject and no marketing body. Maintainers decide whether such a change is worth
a release-note line.

Footer `Closes #N`: add it to every change entry that fixes or implements a GitHub issue reported by
a user, in that entry's footer (several issues: `Closes #16 #106`). The release bot then mentions
the reporter in the release notes. Omit the line when no GitHub issue exists. Jira-only tickets do
not use it.
-->

fix(scope): subject

Body: what changed for users and why. Validation: profiles and commands run, with results. Skipped:
checks not run, and why.

Closes #N

BREAKING CHANGES: what changed (only if breaking)
