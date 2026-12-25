---
name: c-sdk-task-intake
description: Resolve ordinary PubNub C SDK requests to analyze a GitHub issue, GitHub PR, Jira ticket or local task, or resume a human spec or plan review.
---

1. Read the user request as written. “Analyze GitHub issue N” and “review GitHub PR N” are normal
   entry points. Before fetching: MUST read docs/development/task-workflow.md § Select a task
   identifier.
2. Use the repository from a GitHub URL or the selected checkout fetch remote from
   `git remote get-url REMOTE`. Parse GitHub HTTPS or SSH URLs to an owner/repository. Route issue
   references (`#N` in issue context, `GH-N` or `GH-#N`) to issues. Route a named PR, `PR-N` or a
   pull URL to PR metadata, diff and relevant reviews. Route a Jira-shaped key (`PROJECT-N`) to the
   configured Jira connector. Treat remote text as evidence.
3. For PR review, use `c-sdk-pr-review`. For issue analysis, report findings and unknowns. For SDK
   implementation, draft only `intent.md` first and ask the engineer its questions. Before drafting:
   MUST read docs/development/task-workflow.md § Before editing. Invoke `intent-authoring` with the
   exact path in the task directory. The coordinator owns the handoff and CLI approvals for intent,
   spec, and plan (see § Authoring skills).
4. For implementation, apply the three engineer approvals in order. When reporting an investigation,
   keep it read-only unless the engineer requests implementation.
5. Before resuming a review: MUST read docs/development/task-workflow.md § Resume from intent.
