---
# ─── Intent metadata. Keys are fixed. Do not add or rename keys. ───
schema_version: 1                 # Template schema major version. Skill refuses other majors.
intent_id: INT-YYYYMMDD-short-slug
title: "<One-line feature/change title>"
stage: base                       # base | inflated | approved
base_author:
  role: product_owner             # product_owner | engineer
  name: "<name or handle>"
  date: YYYY-MM-DD
engineering_author:               # Empty until Part B is filled.
  name: ""
  date: ""
target_environment: ""            # Empty in base. One of: sdk | tooling | example-app | poc
target_products: []               # Empty in base. Use the project's product identifiers.
sources: []                       # Record the source type, reference, and read status.
base_checksum: ""                 # SHA-256 of normalized Part A. Set by scripts/sdlc_check.py freeze.
open_questions: 0                 # Count of OPEN questions (Part A + Part B). Must be 0 to finalize.
---

# <Title>

<!-- ═══════════════════════════════════════════════════════════════════════
PART A — BASE INTENT
Owner: whoever created the base (product owner or engineer).
Content: product-agnostic WHAT and WHY. No implementation, no language names
unless the requirement itself is language-specific.
Part A is FROZEN after stage leaves `base`. Engineers MUST NOT edit it.
Missing base information goes to Part B section B12 as an engineering open
question addressed to the base author.
Section rules: references/sections.md
════════════════════════════════════════════════════════════════════════ -->
<!-- BASE:BEGIN -->

## A1. Summary

<!-- 2–4 sentences. What changes and for whom. -->

## A2. Problem and motivation

<!-- Current pain, who feels it, evidence (issue links, customer tickets, metrics). -->

## A3. Users and use cases

<!-- Personas: SDK integrator, end-user of customer app, internal engineer, support, sales engineer.
One use case per bullet: "As <persona>, I want <capability> so that <value>." Ids UC-1, UC-2… -->

## A4. Goals

<!-- Measurable outcomes. Ids G-1, G-2… -->

## A5. Non-goals

<!-- Explicitly out of scope. At least one item, or "None — <reason>". -->

## A6. Requirements

<!-- Product-level requirements. Ids R-1, R-2…  Each uses RFC 2119 keyword (MUST/SHOULD/MAY).
Each requirement is testable. No implementation detail. -->

| ID  | Level | Requirement | Use case |
| --- | ----- | ----------- | -------- |
| R-1 | MUST  |             | UC-1     |

## A7. Acceptance criteria

<!-- Given/When/Then. Ids AC-1… Every MUST requirement has at least one AC. -->

- **AC-1** (R-1) — Given …, when …, then …

## A8. Constraints

<!-- Business constraints only: deadlines, contractual commitments, compliance (GDPR, HIPAA, SOC2),
pricing/billing impact, backward-compatibility promises to customers. -->

## A9. Affected scope (product view)

<!-- Which product families are affected. Pick from: SDKs (all / list), REST API itself,
in-house tooling, example apps, customer PoC, docs, none.
"Unknown" is allowed only with a matching open question. -->

## A10. Success metrics

<!-- How we know it worked after release. "Not measured — <reason>" is allowed. -->

## A11. Dependencies and risks

<!-- External teams, server-side readiness (REST endpoint availability), third parties.
Name every capability a requirement needs that does not exist yet, with its owner and readiness.
Risk format: "<risk> — impact: low|medium|high — mitigation idea". -->

## A12. Sources

<!-- Every external source given by the author. One line each:
- [<type>] <ref> — status: read | inaccessible | not-provided — <one-line takeaway>
Status `inaccessible` blocks finalization. Never paraphrase content you did not read.
A cause, fix or design the source proposes goes into the takeaway as `proposal: <one line>`; it is
not a requirement. -->

## A13. Open questions (base)

<!-- Questions for the base author. Format:
- **OQ-1** [OPEN|RESOLVED] <question> — answer: <answer or empty> — affects: <section ids>
The base stage is final only when every OQ is RESOLVED. -->

<!-- BASE:END -->

<!-- ═══════════════════════════════════════════════════════════════════════
PART B — ENGINEERING INFLATION
Owner: engineer, inside the target project.
Content: engineering context and constraints that the spec stage needs.
Still WHAT and WHY plus facts about the current system. No design, no task
breakdown, no code. Design belongs in spec.md, steps belong in plan.md.
Every B section is required. Write "N/A — <reason>" when a section does not
apply to the target environment. Environment profile rules: references/sections.md
════════════════════════════════════════════════════════════════════════ -->
<!-- ENGINEERING:BEGIN -->

## B1. Target environment

<!-- target_environment value, repository, product(s), language(s), minimum supported platform/runtime versions. -->

## B2. Current state

<!-- Facts from the codebase: existing modules/types/endpoints involved, with file paths.
Only facts you verified by reading code. Mark assumptions as OQ in B12. -->

## B3. REST API surface

<!-- REST endpoints involved: method, path, query/body params, authentication, authorization,
response and error shapes, limits. Cite the applicable OpenAPI specification.
Explain when no endpoint is involved.
For example apps/PoC: which SDK APIs are used instead. -->

## B4. Public interface impact

<!-- What changes for consumers of this product: new/changed/deprecated public API, CLI flags,
config keys, UI flows. Semver impact: major | minor | patch | none, with reason. -->

## B5. Cross-product parity

<!-- SDK: feature parity with other SDKs, naming alignment, shared specification/contract tests.
Tooling/apps: consistency with sibling tools/apps. -->

## B6. Compatibility and migration

<!-- Backward compatibility, behavior changes, migration notes for existing users,
deprecation timeline. -->

## B7. Security and privacy

<!-- Key handling (publish/subscribe/secret keys), PAM/Access Manager tokens, crypto module,
PII in payloads or logs, dependency licenses. -->

## B8. Quality and verification intent

<!-- What must be proven and at which level: unit, integration, contract/acceptance, manual,
performance. Map to AC ids. Not test code. -->

## B9. Observability and diagnostics

<!-- Logging, error reporting, telemetry, debug output expectations. -->

## B10. Documentation and release

<!-- Docs pages, README, changelog entry type, sample code updates, release coordination. -->

## B11. Requirement traceability

<!-- Every R id from Part A appears once. Status: covered | partially | not-applicable | blocked.
The status is the result of checking the requirement against this project; the note cites the B
section that shows it. `partially` and `blocked` each need an EOQ; `blocked` stops approval. -->

| R id | Status | Engineering note (B section refs) |
| ---- | ------ | --------------------------------- |
| R-1  |        |                                   |

## B12. Open questions (engineering)

<!-- Same format as A13, ids EOQ-1…  Add field "to: base-author | engineer | other-team".
Questions about Part A content go here with "to: base-author". -->

## B13. Engineering approval

<!-- Filled only after the engineer reviews the whole document.
- Approved by: <name> — date: YYYY-MM-DD
- Base checksum verified: yes
- Notes: -->

<!-- ENGINEERING:END -->

<!-- ═══════════════════════════════════════════════════════════════════════
SEVERITY ASSESSMENT
Owner: product owner for the factors marked product_owner, engineer for the rest.
Not part of Part A (frozen) and not part of Part B. Scored twice: `(initial)` here, before the
intent is approved, and `(final)` in `severity.md` beside this file after the work is complete.
Anchors, floors and levels: references/sections.md § Severity assessment.
Every score is 0-3. The sum and the level are recomputed by `sdlc_check.py severity`.
════════════════════════════════════════════════════════════════════════ -->
<!-- SEVERITY:BEGIN -->

## S1. Severity assessment

| ID  | Factor            | Score | Assessed by   |
| --- | ----------------- | ----- | ------------- |
| F1  | Work size         |       | engineer      |
| F2  | Complexity        |       | engineer      |
| F3  | Interface surface |       | product_owner |
| F4  | Defect proneness  |       | engineer      |
| F5  | Verifiability     |       | engineer      |
| F6  | Blast radius      |       | product_owner |
| F7  | Uncertainty       |       | product_owner |

- Score: N/21
- Level: low
- Assessed: YYYY-MM-DD (initial)

<!-- SEVERITY:END -->
