# Intent section rules (schema_version 1)

This file is the single source of truth for what every section of `intent.md` must contain.
`scripts/sdlc_check.py validate --kind intent` checks the mechanical rules marked **[V]**. The agent
checks the rest with the per-section checklist.

## General rules (all sections)

- G1 **[V]** Every heading from the template exists, in template order, with the exact heading text.
- G2 **[V]** No template placeholder remains: no `<…>` placeholder text, no `YYYY-MM-DD`, no empty
  table rows.
- G3 **[V]** No section body is empty. Use `N/A — <reason>` (Part B only) or `None — <reason>`.
- G4 Intent describes WHAT and WHY. Reject HOW: class names to create, algorithms, task lists, code.
  Exception: Part B may cite existing code (B2) and existing API shapes (B3) as facts.
- G5 Every claim taken from a source cites the source line in A12. Never write content from a source
  with status `inaccessible` or `not-provided`.
- G6 Use one term for one concept across the document. Add a term to A1 if it needs a definition.
- G7 Ids are stable. Never renumber ids after they were shown to the user. Retired ids stay with
  `~~strikethrough~~` and a reason.
- G8 Remove every `<!-- … -->` guidance comment on finalize, except the BEGIN/END markers.
- G9 A proposal in a source (the author's cause, fix, design or code) is a hypothesis. It appears in
  A12 as `proposal: …` and nowhere in A4, A6 or A7.
- G10 Every requirement has a stated basis: what makes it possible for the product (Part A) and in
  the target project (B11). An unknown basis is an open question, not an assumption.

## Part A — base intent

| Section                    | Required content                                                                                                       | Checklist                                                                                         |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| A1 Summary                 | 2–4 sentences: change + audience + value.                                                                              | No implementation words.                                                                          |
| A2 Problem and motivation  | Current pain, who has it, evidence.                                                                                    | Evidence cites A12 or says "author statement".                                                    |
| A3 Users and use cases     | ≥1 `UC-n` in "As … I want … so that …" form.                                                                           | Each persona is a real role, not "user".                                                          |
| A4 Goals                   | ≥1 `G-n`, each observable.                                                                                             | No goal is a restated requirement.                                                                |
| A5 Non-goals               | ≥1 item or `None — <reason>`.                                                                                          | Covers the most likely scope creep.                                                               |
| A6 Requirements            | **[V]** table with ≥1 `R-n`; level ∈ MUST/SHOULD/MAY; UC column filled.                                                | Each row testable; one behavior per row; each row has a known basis (G10).                        |
| A7 Acceptance criteria     | **[V]** every MUST `R-n` referenced by ≥1 `AC-n`.                                                                      | Given/When/Then; observable result.                                                               |
| A8 Constraints             | Business constraints or `None — <reason>`.                                                                             | Dates are absolute (YYYY-MM-DD).                                                                  |
| A9 Affected scope          | Product families from fixed list.                                                                                      | `Unknown` needs a matching OQ.                                                                    |
| A10 Success metrics        | Metric + target, or `Not measured — <reason>`.                                                                         |                                                                                                   |
| A11 Dependencies and risks | Dependencies; risks with impact level.                                                                                 | Server-side readiness stated for API work; every capability that does not exist yet has an owner. |
| A12 Sources                | **[V]** one line per source with status. **[V]** no `inaccessible` at stage ≥ inflated.                                | Every link from user input is listed; a proposal is marked `proposal:` (G9).                      |
| A13 Open questions         | **[V]** `OQ-n` lines with `[OPEN]`/`[RESOLVED]`, upper case, no spaces in the brackets; no `[OPEN]` entry outside A13. | Resolved items carry the answer.                                                                  |

### Base author differences

- `base_author.role: product_owner` — Part A only. Stage stays `base`. Part B stays as template
  (headings + comments). The skill never asks a product owner engineering questions.
- `base_author.role: engineer` (`full` mode) — the engineer has no base, so Part A and Part B are
  drafted together in one pass, with one question loop and one approval. Part A rules stay
  identical: product-level only, no repository, language, file path, endpoint, or semver details.
  Part A must still make sense if another team inflates it for a different environment. Part A is
  frozen (checksum) at final approval, together with Part B.

## Part B — engineering inflation

Every B section is required. `N/A — <reason>` is valid only where the profile below allows it.

| Section                            | Required content                                                                                                                                                  |
| ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| B1 Target environment              | Environment, repo, products, languages, min platform/runtime versions.                                                                                            |
| B2 Current state                   | Verified facts with file paths. No guesses.                                                                                                                       |
| B3 REST API surface                | Endpoints, params, auth, errors, limits, link to reference read.                                                                                                  |
| B4 Public interface impact         | Added/changed/deprecated surface + semver impact with reason.                                                                                                     |
| B5 Cross-product parity            | Parity status vs sibling products.                                                                                                                                |
| B6 Compatibility and migration     | Breaking behavior, migration notes, deprecation timeline.                                                                                                         |
| B7 Security and privacy            | Keys, tokens, crypto, PII, licenses.                                                                                                                              |
| B8 Quality and verification intent | Verification levels mapped to AC ids. **[V]** every AC id appears.                                                                                                |
| B9 Observability and diagnostics   | Logging/telemetry expectations.                                                                                                                                   |
| B10 Documentation and release      | Docs, changelog type, samples, release coordination.                                                                                                              |
| B11 Requirement traceability       | **[V]** every R id from A6 appears exactly once. Status from the project check; `partially` and `blocked` carry an EOQ.                                           |
| B12 Open questions                 | **[V]** `EOQ-n` lines with status and `to:` field. **[V]** `[OPEN]`/`[RESOLVED]` in upper case, no spaces in the brackets; no `[OPEN]` entry outside A13 and B12. |
| B13 Engineering approval           | **[V]** at stage `approved`: name, date, `Base checksum verified: yes`.                                                                                           |

### Environment profiles

`N/A` allowed = section may be `N/A — <reason>`. Focus = extra content the section must have.

**sdk** — SDK for a product or service (any language)

- B3 focus: exact endpoint paths, query params, authentication and authorization, retry and
  error-category mapping, payload size limits. If no endpoint is involved, explain that in B3.
- B4 focus: public API signatures in the target language's naming style; semver per SDK.
- B5 focus: which other SDKs already have the feature; name alignment with them; shared
  specification or contract/acceptance tests if the organization uses them.
- B6 focus: minimum language/platform versions; behavior change for existing callers.
- B7 focus: secret key must never ship in client SDK flows; crypto module impact.
- N/A allowed: B9 only with reason.

**tooling** — in-house tools (CLIs, generators, CI helpers, internal services)

- B3 focus: REST endpoints or internal APIs the tool calls; N/A allowed if tool calls none.
- B4 focus: CLI flags, config files, output formats consumed by other tools or pipelines.
- B5 focus: consistency with sibling tools; N/A allowed.
- B6 focus: pipelines and scripts that consume current behavior.
- N/A allowed: B3, B5, B9 (with reason).

**example-app** — public SDK usage examples

- B3 focus: SDK APIs used (not raw REST) and SDK minimum version.
- B4 focus: user-visible flows, screens, run instructions.
- B5 focus: parity with the same example in other languages/frameworks.
- B7 focus: demo keys handling; no real keys in repo; no PII in demo data.
- B10 focus: README and docs page that embed the example.
- N/A allowed: B6, B9 (with reason).

**poc** — customer proof of concept

- B1 focus: customer context permitted to share; no customer secrets or PII in the file.
- B3 focus: SDK APIs and REST features demonstrated; account features needed (e.g. add-ons).
- B4 focus: demo scenario steps that prove each AC.
- B6 focus: lifetime of the PoC and hand-over expectations.
- N/A allowed: B5, B6, B9 (with reason).
