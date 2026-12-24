---
# ─── Plan metadata. Keys are fixed. Do not add or rename keys. ───
schema_version: 1
plan_id: INT-YYYYMMDD-short-slug      # Same id as intent and spec.
title: "<Title copied from intent>"
stage: draft                          # draft | approved
intent_path: intent.md                # Relative to this file.
spec_path: spec.md                    # Relative to this file.
intent_checksum: ""                   # Set by scripts/sdlc_check.py link.
spec_checksum: ""                     # Set by scripts/sdlc_check.py link.
target_environment: ""                # Copied from spec.
test_strategy: ""                     # red-first | test-alongside | test-after | none
executor_min_model: haiku             # Weakest model that must be able to execute this plan.
author:
  name: "<engineer>"
  date: YYYY-MM-DD
open_questions: 0                     # Count of OPEN POQ items. Must be 0 to approve.
---

# Plan: <Title>

<!-- ═══════════════════════════════════════════════════════════════════════
plan.md turns the approved spec into ordered, verifiable steps that a weak
model can execute without making decisions. Every decision is already in
spec.md (S13). If a step needs a decision, the spec is incomplete: raise a
POQ with "to: spec".
Rules for every section: references/sections.md
════════════════════════════════════════════════════════════════════════ -->

## P1. Preconditions

<!-- **Build and test systems:** from project evidence or engineer clarification (Step 2a):
- <system> — <evidence path> — `<command>`
Exact checks before ST-1, each with command and expected result:
- Branch / worktree: …
- Clean tree: `git status --porcelain` → empty
- Baseline build: `<command>` → <expected>
- Baseline tests: `<command>` → <expected>
Tool versions the commands need.
**Inputs read:** every file, command and doc used to make steps exact, one per line:
- [code|test|build|doc|rule|command|history] <path or command> — <what it fixed in which step> -->

## P2. Execution rules

<!-- Fixed subsections, in this order:
**Test strategy:** <value> — <reason / source: project rule or engineer answer>
**Edit paths:** code block with every path or folder the executor may change. Nothing else. A
folder entry ends with a slash (`src/core/`); an entry without one names a single file.
**Protected paths:** | path | who may edit | how the executor handles it (human-gate step) |
**Commit policy:** when to commit, message format, or "no commits — engineer commits".
**Stop conditions:** when the executor stops and reports BLOCKED (at least: a Verify fails after
the On-failure action; a needed change is outside Edit paths; an instruction conflicts with the
spec or the code; a protected path needs a change). -->

## P3. Agents and skills

<!-- | Role | Agent or skill (exact name) | Exists at (path) | Steps |
Only agents/skills that exist in this project or in the user's installed skills. "main" = the
coordinating conversation. "human" = the engineer. -->

## P4. Traceability

<!-- Every spec SR appears once.
| SR | T ids | Implemented in | Verified in |
T ids are those of the SR in spec S2, separated by commas.
Review-only SRs: T ids is "—" and "Verified in" names the review step. -->

| SR   | T ids | Implemented in | Verified in |
| ---- | ----- | -------------- | ----------- |
| SR-1 | T-1   | ST-2           | ST-3        |

## P5. Red tests

<!-- Required when test_strategy is red-first. Otherwise: "N/A — test_strategy: <value>".
| T | SR | Test target / command | Expected failure (exact message or failure kind) |
Use the target project's proof rules to fill Test target / command.
When the verifier matches a registered test name, put that exact name here
and put the invocation in P6 or P7.
A test that cannot fail first: start the last cell with cannot-fail-first — <reason>, without
backticks, and name a review step in "Verified in" of the SR's P4 row.
Write and register these tests before the red-gate step. Production edits come after it. -->

## P6. Steps

<!-- One block per step. Fields are fixed, in this order. Template:

### ST-1 — <imperative title>
- **Type:** setup | test | red-gate | code | docs | human-gate | review | verify
- **Depends on:** none | ST-n, ST-m
- **Owner:** <role from P3>
- **Implements:** SR-n, T-n | none
- **Files:** `path` (create|edit|delete), …  | none   (all files on this one line)
- **Do:**
  1. <exact instruction: symbol names, signatures, values from spec; no choices>
- **Verify:** `<command>`
- **Expected:** <exact pass condition: exit code, output line, test count>
- **Done when:** <observable state>
- **On failure:** <one bounded retry action, then stop per P2> -->

## P7. Final verification

<!-- Commands run after the last step, with expected results.
Acceptance table: | AC (intent) | SR | Evidence (T id / step / review) |  — every intent AC appears. -->

## P8. Risks

<!-- | Risk | Trigger the executor can observe | Response (stop / human-gate / bounded fallback) |
No new decisions here. -->

## P9. Open questions

<!-- - **POQ-1** [OPEN|RESOLVED] <question> — answer: <answer> — to: engineer | spec | intent-owner — affects: <ids>
"to: spec" and "to: intent-owner" cannot be resolved in the plan: revise the upstream file first. -->

## P10. Approval

<!-- Filled only at approval.
- Approved by: <name> — date: YYYY-MM-DD
- Upstream checksums verified: yes -->
