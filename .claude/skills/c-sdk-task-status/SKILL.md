---
name: c-sdk-task-status
description: Show the current C SDK task, human review checkpoint, and outstanding harness evidence without running verification.
disable-model-invocation: true
---

Before inspecting a pending review: MUST read docs/development/task-workflow.md § Resume from
intent.

Read the checkout's drafts under `.harness/tasks/`. If a draft has a pending approval, show the
task, branch, artifact and next action. Follow the workflow for multiple candidates. This command
reports the checkpoint. An approval is a separate user action.

Run `bash tools/harness.sh complete --json` for the selected machine task. Report its verdict and
most important missing evidence or reviews. An incomplete result can have a nonzero exit. Use
`task-brief --json` if requirement or run details are needed. When no machine task is open, say so.
Neither action runs verification. Use c-sdk-task-history for finished work.
