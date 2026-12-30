---
name: draft-commit-message
description: Draft or select commit-message or PR-body entries for the user. Use when the user asks to choose entries; incremental task commits use the template format directly.
---

## User-facing commit message checklist

Use this selection UI when the user asks to choose entries for a commit message or PR body.
Authorized incremental task commits use the repository message format directly; they do not need a
fresh selection interaction or final-task matrix on every checkpoint.

Present the change entries of a commit message or PR body with AskUserQuestion
(`multiSelect: true`). Order entries by the type order in `.github/pull_request_template.md`. Put at
most four entries in a question (minimum two; merge a lone leftover into the previous question) and
at most four questions. Option label: `type(scope): subject`. Option description: the body and any
`Closes` footer, since multi-select has no preview. Mark entries for internal-only work as such.
After the answer, print only the selected entries as one code block; carry `BREAKING CHANGES` along
only with the entry it belongs to. With more than 16 entries, list them numbered instead and ask
which to drop. With one entry, format it directly with no question.

## Selection record

After the picks, or for a single entry, record the selection before returning the message:

```sh
bash tools/harness.sh commit-selection record
```

The record binds to the exact staged file set. Staging or unstaging a file after the record makes it
stale; run `commit-selection record` again. The `git commit` gate in Claude Code denies a commit
without a current record. Never write the record file by hand.

## Entry format

`.github/pull_request_template.md` owns the format. Before drafting, read it and check each entry:

- Line 1: `type(scope): subject`. The scope is required. The subject is about 60 characters or less.
- Body: optional. Omit it when the subject already states the change (for example `style` with a
  subject that says reformat). Otherwise one short paragraph of at most two sentences. Published
  body lines are joined into one line, so no blank lines inside the body. Put detail in the code,
  not here.
- Footer (`Closes #N`, `BREAKING CHANGES: ...`): only with a body, after a blank line.
- When the task's outcome lists a confirmed breaking change, the entry carries
  `BREAKING CHANGES: <description>` taken from the declaration. A declared break the check did not
  observe gets no footer; say so in the body.
- Each line 100 characters max. Entries separated by a blank line, in the template's type order:
  feat, fix, perf, refactor, style, build, test, docs, ci.
- Body content: what changed for users and why, within the two-sentence limit.
- Subject and body become release notes. State the visible effect: API, fixed behavior, performance,
  platform support. Internal-only changes (comments, harness, agent docs, internal refactors) get a
  short, accurate subject and no marketing body.
- `Closes #N` goes in the footer of each entry that fixes or implements a user-reported GitHub
  issue. Omit it when no GitHub issue exists; Jira-only tickets never use it.

## Writing style

Write each entry the way a maintainer explains the change to a colleague. These are rules for the
wording, not optional polish:

- Subject: plain words for what changed. Name the area, not every symbol. Do not stack identifiers
  or list features with commas.
- Body: say what the user sees and why. Start with the effect or the reason, not with a verb list
  such as "Adds", "Covers", "Provides" or "Enables".
- Do not repeat the subject in the body. Leave out file lists, profile lists and option lists unless
  the reader must act on one of them.
- Keep to facts. No "seamless", "robust", "powerful", "comprehensive" or "streamlined". No
  three-part parallel lists in every sentence.
- Vary sentence shape. Avoid the same opening word in consecutive entries.
- Short is the default. If a plain sentence already says the change, drop the body.

## Content exclusions

Commit messages and PR bodies are published. Never include references to local harness state or
agent-internal artifacts, even when the source commit message or a verification report contains
them:

- run IDs (`run-...`), job IDs (`job-...`) and profile run results with IDs
- local harness paths (drafts, runs, jobs, logs) and other temporary or scratch paths
- raw harness command lines, `progress`/`explain`/`status` output, and JSON field names from reports
- agent or session names, and references to memory files

Drop any entry whose only content is internal state.

## Check and commit

Wrap every line of the message at 100 characters or fewer, subject and body alike, and prove it
before the commit. The check is the proof; a `git commit -m` argument written on one line joins the
body into one long line and skips the wrapping.

1. Write the message to a file outside `.git`, with each line wrapped at 100 characters or fewer.
2. Run `bash tools/harness.sh check commit-message --file FILE`. It rejects any line over the limit.
   Rewrap the reported lines and run it again until it exits 0.
3. Commit from that same file with `git commit -F FILE`, so Git stores the checked lines unchanged.
