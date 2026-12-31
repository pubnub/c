---
# ─── Spec metadata. Keys are fixed. Do not add or rename keys. ───
schema_version: 1
spec_id: INT-YYYYMMDD-short-slug      # Same id as the intent.
title: "<Title copied from intent>"
stage: draft                          # draft | approved
intent_path: intent.md                # Relative to this file. Normally the same folder.
intent_checksum: ""                   # Body hash of the approved intent. Set by scripts/sdlc_check.py.
target_environment: ""                # Copied from intent: sdk | tooling | example-app | poc
author:
  name: "<engineer>"
  date: YYYY-MM-DD
open_questions: 0                     # Count of OPEN SOQ items. Must be 0 to approve.
---

# Spec: <Title>

<!-- ═══════════════════════════════════════════════════════════════════════
spec.md describes the target SHAPE of the change in this project: interfaces,
behavior, contracts, constraints, verification design and the map of affected
code. It does NOT order work. Ordering, owners and commands belong in plan.md.
Rules for every section: references/sections.md
Every fact about existing code cites `path:line` you read in this session.
Mark examples as (illustrative) or (normative). Normative examples are exact.
════════════════════════════════════════════════════════════════════════ -->

## S1. Context and inputs

<!-- Intent id and one-line summary. Every project input read for this spec, one per line:
- [rule|doc|skill|agent|harness|code|external] <path or URL> — <what it constrains>
Include docs/, project rules, harness config, skills and agents that apply. -->

## S2. Requirements

<!-- Spec requirements SR-n, derived from intent R-n / AC-n. Every intent R-n appears in at
least one row (retired R ids excluded). One behavior per row. Testable.
Verification column: T ids from S12 separated by commas, or "review: <reviewer> — <reason>" when no
test can prove it. The reason stands in the cell, not in a note below the table. Example rows:
| SR-2 | R-2 | … | T-2, T-3 |
| SR-3 | R-2 | … | review: <reviewer> — <why no test can prove it> | -->

| SR   | Derived from | Requirement | Verification |
| ---- | ------------ | ----------- | ------------ |
| SR-1 | R-1, AC-1    |             | T-1          |

## S3. Behavior

<!-- Observable behavior per scenario: main flow, edge cases, failure cases.
Exact messages, outputs and return values where callers or tools depend on them (normative).
State which SR each scenario covers. -->

## S4. Public interface

<!-- Exact declarations in the target language: new, changed, deprecated.
Per item: signature, parameter semantics, defaults, nullability/optionality, ownership and
lifetime of memory/objects, thread-safety, sync/async contract, naming parity with other SDKs.
Tooling: CLI grammar, flags, config schema, exit codes, output format.
Example app / PoC: screens or flows, run command, inputs the user gives. -->

## S5. Wire and service contract

<!-- REST endpoints used: method, path, query/body, headers, auth (keys, PAM token, signature),
encoding, response parsing, pagination, limits. Mapping of HTTP status / service error to
SDK error category. Cite the API reference read. N/A rules: references/sections.md -->

## S6. Data, state and concurrency

<!-- Types and data models, state machines (states, events, transitions), persistence,
caching, threading model, locks, reentrancy, callbacks and the thread they run on. -->

## S7. Error model

<!-- Every new or changed error: id/code/type, trigger, message text, recoverable or not,
what the caller sees, retry classification. -->

## S8. Configuration and feature toggles

<!-- Build flags, compile-time toggles, runtime config keys, defaults, and behavior when a
toggle is off. Platform/compiler/runtime matrix the change must build and pass on. -->

## S9. Compatibility

<!-- API and ABI (or binary/source) compatibility, serialized-format compatibility,
semver result per product, deprecation and removal plan, migration notes. -->

## S10. Non-functional requirements

<!-- Security (keys, secrets, crypto, input validation), privacy (PII in payloads and logs),
performance and resource budgets (latency, memory, binary size, allocations), logging and
diagnostics, accessibility (apps). Each with a measurable limit or "no change — <reason>". -->

## S11. Change map

<!-- Where the change lands. Not steps. Tables:
Existing files: | path | area/symbol | change kind (edit/delete/regenerate) | SR |
New files:      | path | purpose | SR |
Protected paths touched (control paths, generated code, vendored code): | path | why | who may edit |
Test hosts (required when the paths belong to more than one build or test unit):
| suite or workspace | test file | profile | coverage label | T ids |
Docs and samples to update. Every existing path was opened in this session. -->

## S12. Verification design

<!-- Which SRs need a test, and what each test is for. No test code: tests are written during
execution. Table: | T | SR | Purpose | Level (unit|integration|contract|e2e|manual|build) |
Location/target (test file, CTest/Gradle/Xcode target, script) | Fixture/data | Pass condition |.
Purpose = the behavior the test protects and the regression it catches, written for the
test-writing agent.
Location/target names a file that exists or that S11 creates, and the suite that hosts it. Before
choosing a location, open the fixture or helper the test uses: it must run the code the SR changes.
List fixtures, mocks and test doubles with location. Say how tests run in the project harness.
Items that only review can prove: | SR | Reviewer (agent or role) | Checklist |. -->

## S13. Decisions

<!-- D-n: question, options considered, chosen option, rationale, consequences.
Every choice the plan must not re-decide lives here. -->

## S14. Assumptions

<!-- A-n: assumption, why it is safe, who confirmed (engineer name), what breaks if false.
Unconfirmed assumptions are open questions, not assumptions. -->

## S15. Out of scope

<!-- Intent non-goals that matter here, plus spec-level exclusions with reason. -->

## S16. Open questions

<!-- - **SOQ-1** [OPEN|RESOLVED] <question> — answer: <answer> — to: engineer | intent-owner | other-team — affects: <section ids>
SOQ with "to: intent-owner" cannot be resolved here: the intent must be revised first. -->

## S17. Approval

<!-- Filled only at approval.
- Approved by: <name> — date: YYYY-MM-DD
- Intent checksum verified: yes -->
