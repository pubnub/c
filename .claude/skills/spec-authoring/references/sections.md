# Spec section rules (schema_version 1)

Single source of truth for the content of `spec.md`. `scripts/sdlc_check.py validate --kind spec`
checks rules marked **[V]**. The agent checks the rest with the guiding questions.

## General rules

- G1 **[V]** All template headings exist, in order, with exact text.
- G2 **[V]** No placeholder (`<…>`, `YYYY-MM-DD`), no empty section, no `Pending` at approval.
- G3 **[V]** No `INFERRED`, `TBD`, `TODO`, `possibly`, `probably`, `about N` in section bodies.
  Uncertainty is an `SOQ`, never prose. A spec with hedged facts makes the plan guess.
- G4 Shape, not sequence. No step order, owners, or "first do X". Those belong in `plan.md`.
- G5 Every statement about existing code cites `path:line` read in this session.
- G6 Every example is labeled `(normative)` or `(illustrative)`. Normative = tests assert it.
- G7 Ids are stable: `SR-n`, `T-n`, `D-n`, `A-n`, `SOQ-n`. Never renumber. Retire with `~~id~~` and
  a reason.
- G8 Intent is read-only. Never restate intent requirements with new meaning. A conflict with the
  intent is an `SOQ` with `to: intent-owner`.
- G9 Decisions live in S13 only. Assumptions in S14 are facts the engineer confirmed, not choices.
- G10 Remove guidance comments at approval.

## Sections

### S1 Context and inputs

Required: intent id + summary; every rule, doc, skill, agent, harness file and code area read.
Questions:

- Which contributor instructions or scoped rules constrain the affected area?
- If the project configures a harness, which policy defines protected paths, roles and test targets?
- Which skills and agents will later implement or review it? Do they exist in the project?

### S2 Requirements

**[V]** Every non-retired intent `R-n` appears in "Derived from". **[V]** Every Verification cell
holds `T` ids separated by commas (`T-1, T-2`), or exactly `review: <reviewer> — <reason>` with both
parts filled. **[V]** `SR` ids are unique and every row has four cells; write a `|` inside a cell as
`\|`. The plan stage reads this table from the approved spec, so a wrong cell found there costs a
second approval. Questions:

- Does each SR describe one observable behavior with a pass/fail outcome?
- Does any intent AC lack an SR that proves it?
- Did project rules add obligations (parity, ABI, logging) that need their own SR?
- For each `review:` cell: does the cell itself say why no test can prove the SR? A note below the
  table is not read.

### S3 Behavior

Questions:

- What does the caller/user see in the main flow, each edge case, each failure?
- Which outputs are exact (messages, codes, formats) and asserted by tests?
- What happens on empty input, max sizes, timeouts, cancellation, retries, offline?

### S4 Public interface

Questions:

- What is the exact declaration in the target language and its naming in sibling SDKs?
- Who owns returned memory/objects and for how long? Is it thread-safe? Sync or async?
- Which defaults apply when the caller omits a parameter?
- Tooling: what is the CLI grammar, exit codes, machine-readable output?

### S5 Wire and service contract

Questions:

- Which endpoint, method, params, headers and auth does each operation use? Which reference was
  read?
- How do service errors and HTTP statuses map to SDK errors? Which are retryable?
- What limits (payload size, page size, rate) apply and how does the SDK enforce or surface them?

### S6 Data, state and concurrency

Questions:

- Which state machine changes? List states, events, transitions, invalid transitions.
- Which thread runs callbacks? Which locks guard new state? Can calls re-enter?
- What is persisted or cached and when is it invalidated?

### S7 Error model

Questions: what triggers each error, exact message, recoverable or not, retry class, what the caller
does.

### S8 Configuration and feature toggles

Questions:

- Which build flags/toggles gate the change? What is compiled out when off?
- Which compiler/language standards, platforms and runtimes must build and pass?

### S9 Compatibility

Questions:

- Does any public type, signature, layout, default or serialized format change?
- What is the semver result? Which deprecations, with what removal version?

### S10 Non-functional requirements

Questions: secrets in client code? PII in logs? input validation? budgets for latency, memory,
allocations, binary size? Each item has a limit or "no change — <reason>".

### S11 Change map

**[V]** Has existing-files and new-files tables. Questions:

- Which files and symbols change? Did you open each one?
- Which paths are protected (control paths, generated, vendored) and who may edit them?
- Which docs, samples, changelog entries change?
- Which build or test units do the changed paths belong to? When more than one, add a "Test hosts"
  table: | suite or workspace | path of the test file | profile | coverage label | T ids |.

### S12 Verification design

**[V]** Every `T` maps to an existing `SR`; every SR verified by `T` appears here. Define what each
test proves and where it belongs. Carry its T ID into the plan. Use the target project's
verification conventions when selecting its runner. Test writing and execution belong to
implementation. Questions:

- Which SRs SHOULD have a test? Default: every SR with observable behavior that can regress. An SR
  without a test needs a review entry with the reason.
- What does each test protect (Purpose)? Could a test-writing agent write it from this row alone?
- Which test level proves each SR? Which project test target/runner hosts it?
- Can the host reach the code under test? Open the fixture or helper that the test would use. What
  program does it launch (a compiled binary, a launcher script, a library, a mock)? Does that
  program run the code the SR changes? Cite `path:line` of the helper in S1.
- Which independent test suites, workspaces or CI stages does the project have? Name the one that
  hosts each T and the profile and coverage label that suite supplies, from the stage definition.
  When S11 touches more than one build or test unit, S11 holds a "Test hosts" table.
- Can that suite read what the T needs: files outside its package, a standalone export, a sandbox,
  the real launcher? A T that needs a checkout-root file is not hosted by a suite that is exported
  or run without the checkout.
- Does a T location name a file that exists, or a file the change creates (listed in S11 New files)?
- If the project matches test results by registered test name: does each T of one SR have its own
  registered test? Two cases inside one registered test are one T.
- Which fixtures and doubles are needed and where do they live?
- What cannot be tested, and which reviewer proves it with which checklist?
- Does the T's host file also hold production code of the SRs it proves (an inline unit test in a
  source file)? If so, say it in the Location cell. The red record binds the production paths of an
  SR, so the plan must then scaffold that file in a `setup` step; prefer a separate test file.
- Could each T fail before the change (red-first)? If not, why? The plan uses this when the engineer
  chooses red-first.

### S13 Decisions

Questions: which options were considered? Why this one? What does it cost later?

### S14 Assumptions

**[V]** Each `A-n` names who confirmed it. Questions: what breaks if it is false?

### S15 Out of scope

Questions: what would a reasonable implementer add that must not be added?

### S16 Open questions

**[V]** Format `- **SOQ-n** [OPEN|RESOLVED] … — to: engineer|intent-owner|other-team`. **[V]**
`open_questions` equals count of OPEN. **[V]** The status is written `[OPEN]` or `[RESOLVED]`: upper
case, no spaces inside the brackets. **[V]** No `- **ID** [OPEN]` entry stands outside S16; a
comment is exempt. The task CLI counts an entry in any letter case and in any section as open and
refuses the approval.

### S17 Approval

**[V]** At `stage: approved`: approver, date, `Intent checksum verified: yes`.

## Environment profiles

`N/A — <reason>` is allowed only where listed.

| Environment | N/A allowed                                       | Extra focus                                                                                                                        |
| ----------- | ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| sdk         | S10 subsections only, never whole S5              | S4 memory/thread contract; S5 exact REST mapping; S9 ABI/API; S12 contract/acceptance tests shared across SDKs if the org has them |
| tooling     | S5 (if no service calls), S9 (internal-only tool) | S4 CLI grammar and exit codes; S8 CI environments; S12 golden-output tests                                                         |
| example-app | S6, S9                                            | S4 user flows; S8 SDK version pin; S10 demo keys never committed; S12 manual or UI checks                                          |
| poc         | S6, S9, S15                                       | S3 demo scenario per AC; S10 no customer secrets/PII; S12 demo checklist                                                           |
