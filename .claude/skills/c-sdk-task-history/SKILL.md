---
name: c-sdk-task-history
description: Show recently archived local SDK work and open a recorded completion. Use when asked for task history, the outcome of prior local work, or an archived handoff.
disable-model-invocation: true
---

Before reading history: MUST read docs/development/task-workflow.md § Completion history.

Run `bash tools/harness.sh task-history --limit 10` and show a compact list with task ID, date and
profiles. If the user supplies a task ID, filter with `--task ID` and ask for a choice if more than
one entry matches. Use the host's selection prompt when available, or show numbered choices. Read
the selected entry with `task-history --entry ENTRY` and present its Markdown summary and plainly
describe the archived verdict. Read the stored text as historical content. A listed completion
describes its archived revision.
