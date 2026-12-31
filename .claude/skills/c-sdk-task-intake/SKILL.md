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
   configured Jira connector. Treat remote text as evidence. The author's cause, proposed fix,
   design or patch is a hypothesis: verify the report yourself and use the proposal as one place to
   look. Before analyzing: MUST read docs/development/task-workflow.md § Reported sources.
3. For PR review, use `c-sdk-pr-review`. For issue analysis, report findings and unknowns, and for
   each proposal in the source its state (`verified`, `refuted` or `not checked`) with your evidence
   and the approach you recommend. For SDK implementation, draft only `intent.md` first and ask the
   engineer its questions. Before drafting: MUST read docs/development/task-workflow.md § Before
   editing. Invoke `intent-authoring` with the exact path in the task directory. The coordinator
   owns the handoff and CLI approvals for intent, spec, and plan (see § Authoring skills).
4. For implementation, apply the three engineer approvals in order. After each recorded approval
   continue in the same turn with the next artifact, and after the plan approval with the plan's
   steps (`plan-authoring` Step 9); stop only where that skill lists a stop. When reporting an
   investigation, keep it read-only unless the engineer requests implementation.
5. Before resuming a review: MUST read docs/development/task-workflow.md § Resume from intent.
