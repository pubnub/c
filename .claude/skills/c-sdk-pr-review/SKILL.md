---
name: c-sdk-pr-review
description: Review a PubNub C SDK GitHub PR or local diff for correctness, contract drift, portability and missing evidence.
---

- Read the PR metadata, changed files, base and head revision, and relevant checks and discussions.
  Use the source spec when available. Read the surrounding code before drawing conclusions.
- Prioritize public compatibility, ownership/callback lifetime, error behavior, build guards and
  missing tests. Report findings by severity with path and line, a concrete failure scenario, and
  the evidence needed to resolve it. Identify unavailable coverage explicitly.
- Review requests produce findings for the engineer. Use the separate harness review workflow if the
  user asks for a current task verdict. Before building a verification handoff: MUST read
  docs/development/agent-routing.md § Review handoff.
