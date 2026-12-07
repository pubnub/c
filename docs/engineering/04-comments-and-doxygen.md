# Comments, Documentation, and No-Internal-Process-References Rules

## Comments and documentation policy

### Inline comments (in function bodies)

- Only comment code that is **non-obvious**: unexpected decisions, workarounds, subtle invariants,
  or deviations from common practice.
- Common patterns, standard idioms, and self-explanatory code must not be commented.
- When a comment is needed, keep it short — one line preferred, two lines max. Include the reasoning
  (the "why"), not a restatement of what the code does.
- `TODO(...)` / `FIXME(...)` comments are preserved, never stripped in a hygiene pass. A tracker,
  ADR, PR or memory-file reference inside one is rewritten to a local TODO per § How to rewrite.
- **Conservative-keep posture during sweeps.** When auditing existing files, delete only clearly
  redundant inline comments (restating the next line, narrating control flow). When in doubt, keep
  the comment: a lost rationale cannot be recovered from `git blame`.

### No internal-process references in code documentation

Code comments, Doxygen blocks, and inline rationale must be **self-contained engineering
documentation** that makes sense to a reader who has never seen the project's internal issue
tracker, PR ledger, or ADR set. The following internal-process artefacts are **forbidden** in any
`.c` / `.h` source file:

- ADR numbers and section references: `ADR 0003`, `ADR-0001`, `per ADR 0002 §4`,
  `see ADR 0003 §"..."`, `docs/adr/0003-...md`, `@see docs/adr/...`.
- PR numbers and PR-relative phrasing: `PR3`, `PR6`, `PR6.1`, `pre-PR4`, `post-PR6`,
  `post-PR6.1 follow-up`, `landed in PR2`, `tracked in memory/project_*.md`.
- Ticket / issue identifiers of any form, including `#42` and `gh#7`.
- Internal memory / planning-doc paths: `memory/project_*.md`, `HANDOFF.md`, `JIRA_TASKS.md`, or any
  path whose audience is the codegen-orchestration workflow rather than SDK consumers or future
  maintainers.
- Phrases that only resolve against private process state: `as PR6.1 establishes`,
  `as the post-PR6 aggregate that owns ...`, `pre-existing from PR6`.

Installed headers ship to SDK consumers, and tracker references rot.

**How to rewrite** an existing comment:

1. **Keep the rationale, drop the citation.** State the invariant in engineering terms (lifetime,
   ownership, ordering, threading): "per ADR 0003 §X" becomes "the SDK frees the tree on the call
   that submits it; do not reuse it after dispatch."
2. **Inline the contract.** If it needs more than a paragraph, it belongs in the engineering guides
   or public docs, not the source.
3. **Follow-up notes become local TODOs:** `TODO(<area>): <the deferred engineering work>`, with no
   tracker, ADR, PR or memory-file reference.

**Permitted:** `@see` references to public documentation that ships with the SDK. Internal ADRs and
`docs/adr/*.md` are not public.

**Sweep posture (existing files):** when editing a file for any reason, scrub the forbidden
references in that file in passing; no separate hygiene commit unless the user asks. Test: would a
downstream consumer of the public release tarball understand this reference? If not, rewrite it.

### Doxygen documentation (MANDATORY for non-static functions and types)

Every non-static function, typedef, struct, and enum that appears in a header (`.h`) file **must**
have a Doxygen comment block.

**Required elements per function:**

1. **`@brief`** — one-sentence purpose. Keep concise but sufficient to understand intent without
   reading the implementation.
2. **`@param`** — one entry per parameter. State semantics (ownership, lifetime, NULL-tolerance).
   Omit only for trivially obvious self-referencing params in method-style APIs (e.g., `ctx` on
   every function in a module) — but even then, prefer documenting NULL behavior.
3. **`@return`** or **`@retval`** — document what the function returns:
   - Use `@return` when the return value has a single semantic (e.g., "Pointer to allocated state,
     or NULL on failure.").
   - Use `@retval` (one per known value) for **boolean-style int returns** (0 / non-zero) and when
     the function returns specific named `int` constants whose meaning is not self-evident:
     ```c
     /** @retval 0 Feature not registered or registry is NULL.
      *  @retval non-zero Feature is active. */
     ```
   - **`pubnub_res_t`-returning functions** are self-describing through the enum; prefer `@return`
     with a one-line description (e.g.
     `@return PUBNUB_OK on success, or an error code on validation / allocation failure.`). Use
     `@retval` only when the hot-path error subset is small, fixed, and worth pinning in the
     contract — do not enumerate every code in `pubnub_res_t`.
   - **Pointer-returning functions** use `@return` with NULL-on-failure semantics inline (e.g.
     `@return Pointer to the slot, or NULL when the pool is exhausted.`).
   - **Single-semantic returns** (count, time, identity) use `@return`.
   - When return type is `void`, omit both.
4. **`@note`** — optional. Use for non-obvious thread-safety, reentrancy, or ordering constraints.
5. **`@see`** — optional. Cross-reference related functions/types when it aids navigation.

**Required elements per type (struct/typedef/enum):**

1. **`@brief`** — one-sentence purpose.
2. **Struct fields** in public types: document every field whose meaning is not immediately obvious
   from its name and type. Prefer a leading `/** ... */` block above the field — it survives field
   renames, multi- line types, and column-alignment changes without visual churn. Trailing
   `/**< ... */` is acceptable only for very short, throw-away one-liners on simple-typed members;
   do not introduce it just for compactness.
3. **Enum values**: every value must have a doc. Place a leading `/** ... */` block above the value
   (one line is fine, e.g. `/** HTTP GET. */`). Do not omit the doc just because the name is
   descriptive — Doxygen output still needs it to render the enum table cleanly.

**Format rules:**

- Use `/** ... */` (Doxygen-style), not `/* ... */` or `//`.
- Multi-line blocks: opening `/**` on its own line, each subsequent line starts with `* `, closing
  ` */` on its own line.
- Single-line brief is acceptable for trivial functions:
  `/** @brief Zero-initialize the registry. */`
- Do not duplicate information already conveyed by the function name — the `@brief` adds context the
  name alone cannot convey.
- **Section-divider banners are forbidden.** Decorative blocks like
  `/* --- Internal helpers --- */`, `/* === Public API === */`, or full-width dash/equals lines must
  not appear in C/H sources; the copyright header is the only banner. Remove banners you encounter
  during an edit.
- Do not add file-level boilerplate or other ASCII-art separators.
- **`@file` blocks**: keep one only when the `@brief` explains a _non-obvious_ role for the
  translation unit (uncommon ownership, surprising boundary, important caveat). Trim or omit the
  block when its `@brief` would just restate the path (`pn_string.c` → `@brief String helpers.` is
  restating; remove). Do not add new `@file` blocks to source files that did not already carry one.

**Scope:**

- **Headers (`.h`)**: full Doxygen on all declarations (mandatory).
- **Source files (`.c`) with `static` functions**: Doxygen optional. Add `@brief` only when the
  function's purpose is non-obvious from its name and call site. Parameters/return documentation on
  static helpers is encouraged for complex functions but not mandatory.
- **Editing static-helper docs** during a comment-hygiene pass: keep existing `@brief` blocks on
  static helpers (do not strip just because they are "optional"). Trim multi-sentence narrative
  briefs to one sentence + a body paragraph if too verbose. Do not add new Doxygen to undocumented
  static helpers unless the helper is non-trivial — typically more than ~30 lines or with
  non-obvious preconditions / a surprising return contract.

### Documentation voice and audience

**Public headers** (`include/pubnub/*.h`) are read by SDK consumers. Write documentation that
addresses the reader directly:

- Use second person ("you", "your") or imperative voice ("Call X before Y", "Pass NULL to skip").
- Do not refer to "the user" as a third party. Bad: "This prevents slot leaks for users who call
  release inside their completion callback." Good: "Safe to call from within a completion callback;
  the slot is released after the callback returns."

**Private headers and source files** (`src/**`) are engineer-to-engineer. Any voice is acceptable —
focus on being concise and covering necessary technical details without filler.
