@AGENTS.md

# Claude Code only

This file adds only what depends on Claude Code subagents, hooks and skills.

## Work routing

| Work                                                      | Owner                      |
| --------------------------------------------------------- | -------------------------- |
| Scope, decisions, coordination, final acceptance          | Main conversation          |
| Substantial factual investigation                         | repo-investigator          |
| Exact mechanical edits outside control paths              | mechanical-editor          |
| Functional SDK C/C++/CMake/Make changes, source moves     | main-codegen-architect     |
| C/H/H.in comment-only edits with snapshot and token proof | noncode-editor             |
| Independent test design and test source edits             | c-sdk-test-designer        |
| SDK contract review against the task requirements         | sdk-contract-reviewer      |
| Embedded compatibility review                             | embedded-arch-reviewer     |
| Assessment of a proposed deviation during implementation  | harness-deviation-reviewer |
| Design-choice drafting (user asks)                        | built-in `Plan`, opus      |
| Diagnosis after two failed repair approaches              | repair-diagnostician       |

- Do not edit functional SDK source or build inputs in the main conversation, and do not bypass
  routing through Bash. Comment-only edits in C++ files (including C++-owned `.h`) use the
  functional route.
- Control paths belong to the coordinator or architect (owner: tools/harness/harness.json §
  hooks.control_paths).
- Do not pass `model` to repo agents; the frontmatter pins the tier and the hook denies a mismatch.
  Optional deep-tier seats follow the rules below: built-in `Plan` only on an explicit request,
  `repair-diagnostician` after two failed approaches. The engineer picks the main conversation's
  model with `/model` at session start.
- Before dispatching built-in `Plan` with `model: opus`: MUST read docs/development/agent-routing.md
  § Deep-tier seats. Dispatch it only when the user explicitly asks for Opus in the prompt.
- Before dispatching repair-diagnostician: MUST read docs/development/agent-routing.md § Deep-tier
  seats. Dispatch it only for a failure that survived two recorded repair approaches.
- Before dispatching repo-investigator: MUST read docs/development/agent-routing.md § Investigation
  handoff.
- Before dispatching mechanical-editor: MUST read docs/development/agent-routing.md § Mechanical
  edit handoff.
- Before dispatching main-codegen-architect or noncode-editor: MUST read
  docs/development/agent-routing.md § Implementation handoff.
- For substantial delegated work use skill delegate-bounded-work.
- Independent writing tasks use separate worktrees; never verify or review a tree that is still
  changing.
- Verify through skill verify-change; the two review scopes are sdk-contract-reviewer and
  embedded-arch-reviewer.
- To draft or select commit-message or PR-body entries for the user, use skill
  `draft-commit-message`.

Agent memory stays local and is a retrieval hint; preserve it during upgrades. Public definitions,
rules, skills and engineering docs carry shared policy.
