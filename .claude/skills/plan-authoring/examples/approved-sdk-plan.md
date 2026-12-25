---
schema_version: 1
plan_id: INT-20261213-message-actions-pagination
title: "Paginate message actions history"
stage: approved
intent_path: intent.md
spec_path: spec.md
intent_checksum: "8261ecff698e8cb3ec73836a96886896eeadc4e851c1ef3ff0f835984db5dae4"
spec_checksum: "499bb01352c8fdf82a441a5b18d84f859b13e4a4d45b92b1f4e242b32cc67cb4"
target_environment: sdk
test_strategy: red-first
executor_min_model: haiku
author:
  name: "John Roe"
  date: 2026-12-14
open_questions: 0
---

# Plan: Paginate message actions history

## P1. Preconditions

**Build and test systems:**

- SwiftPM — `Package.swift` — `swift build`
- XCTest via SwiftPM — `Package.swift` test target `PubNubTests` — `swift test`

- Branch: `feature/message-actions-paging` checked out.
- Clean tree: `git status --porcelain` → empty.
- Baseline build: `swift build` → exit 0.
- Baseline tests: `swift test --filter MessageActions` → exit 0, 0 failures.
- Tools: Swift 5.9 toolchain.

**Inputs read:**

- [test] `Tests/PubNubTests/MessageActionsTests.swift` — fixture and mock style for ST-2.
- [build] `Package.swift` — test target name `PubNubTests` for P5.

## P2. Execution rules

**Test strategy:** red-first — source: engineer answer, 2026-12-14.

**Edit paths:**

```
Sources/PubNub/APIs/MessageActionsRouter.swift
Sources/PubNub/PubNub.swift
Sources/PubNub/Models/PubNubBoundedPage.swift
Tests/PubNubTests/MessageActionsPagingTests.swift
```

**Protected paths:** None — no protected path is touched.

**Commit policy:** no commits — engineer commits after ST-6.

**Stop conditions:** stop and report BLOCKED when a Verify fails after the On-failure action, a
change outside Edit paths is needed, an instruction conflicts with the spec or the code, or a
red-gate test passes.

## P3. Agents and skills

| Role                   | Agent or skill               | Exists at                                  | Steps            |
| ---------------------- | ---------------------------- | ------------------------------------------ | ---------------- |
| main                   | coordinating conversation    | —                                          | ST-3, ST-6       |
| main-codegen-architect | agent main-codegen-architect | `.claude/agents/main-codegen-architect.md` | ST-1, ST-4, ST-5 |
| c-sdk-test-designer    | agent c-sdk-test-designer    | `.claude/agents/c-sdk-test-designer.md`    | ST-2             |

## P4. Traceability

| SR   | T ids | Implemented in | Verified in |
| ---- | ----- | -------------- | ----------- |
| SR-1 | T-1   | ST-4           | ST-6        |
| SR-2 | T-2   | ST-4, ST-5     | ST-6        |
| SR-3 | T-3   | ST-5           | ST-6        |

## P5. Red tests

| T   | SR   | Test target / command                                          | Expected failure                                   |
| --- | ---- | -------------------------------------------------------------- | -------------------------------------------------- |
| T-1 | SR-1 | `swift test --filter MessageActionsPagingTests/testNextPage`   | XCTAssertEqual failed: next start nil, expected 15 |
| T-2 | SR-2 | `swift test --filter MessageActionsPagingTests/testPageStart`  | XCTAssertEqual failed: query start missing         |
| T-3 | SR-3 | `swift test --filter MessageActionsPagingTests/testLimitClamp` | XCTAssertEqual failed: limit 150, expected 100     |

## P6. Steps

### ST-1 — Add page type and stub API

- **Type:** setup
- **Depends on:** none
- **Owner:** main-codegen-architect
- **Implements:** none
- **Files:** `Sources/PubNub/Models/PubNubBoundedPage.swift` (create), `Sources/PubNub/PubNub.swift`
  (edit)
- **Do:**
  1. Create `PubNubBoundedPage` exactly as in spec S4.
  2. Add `page: PubNubBoundedPage? = nil` to `fetchMessageActions`; return `next: nil` always.
- **Verify:** `swift build`
- **Expected:** exit 0
- **Done when:** project builds with the new signature.
- **On failure:** re-read spec S4 and fix the declaration once, then stop per P2.

### ST-2 — Write tests T-1..T-3

- **Type:** test
- **Depends on:** ST-1
- **Owner:** c-sdk-test-designer
- **Implements:** T-1, T-2, T-3
- **Files:** `Tests/PubNubTests/MessageActionsPagingTests.swift` (create)
- **Do:**
  1. Add `testNextPage`, `testPageStart`, `testLimitClamp` with purpose, fixtures and pass
     conditions from spec S12 T-1..T-3.
- **Verify:** `swift build --build-tests`
- **Expected:** exit 0
- **Done when:** tests compile.
- **On failure:** fix compile errors in the test file once, then stop per P2.

### ST-3 — Red gate

- **Type:** red-gate
- **Depends on:** ST-2
- **Owner:** main
- **Implements:** T-1, T-2, T-3
- **Files:** none
- **Do:**
  1. Run Verify. Compare each test failure with its P5 row.
- **Verify:** `swift test --filter MessageActionsPagingTests`
- **Expected:** 3 tests fail, each with the P5 message; exit non-zero.
- **Done when:** all 3 tests fail with their P5 messages.
- **On failure:** if any test passes or fails with another message, stop per P2.

### ST-4 — Return next page

- **Type:** code
- **Depends on:** ST-3
- **Owner:** main-codegen-architect
- **Implements:** SR-1, SR-2
- **Files:** `Sources/PubNub/PubNub.swift` (edit)
- **Do:**
  1. Map response `more.start` to
     `next = PubNubBoundedPage(start: more.start, end: nil, limit: page?.limit)`; `nil` when `more`
     is absent.
- **Verify:** `swift test --filter MessageActionsPagingTests/testNextPage`
- **Expected:** 1 test passed
- **Done when:** T-1 passes.
- **On failure:** re-read spec S5 mapping once, then stop per P2.

### ST-5 — Send page params

- **Type:** code
- **Depends on:** ST-4
- **Owner:** main-codegen-architect
- **Implements:** SR-2, SR-3
- **Files:** `Sources/PubNub/APIs/MessageActionsRouter.swift` (edit)
- **Do:**
  1. Add `start`, `end` query items from `page`.
  2. Add `limit` as `min(page.limit, 100)` when set.
- **Verify:** `swift test --filter MessageActionsPagingTests`
- **Expected:** 3 tests passed
- **Done when:** T-1..T-3 pass.
- **On failure:** revert the router file and stop per P2.

### ST-6 — Final verification

- **Type:** verify
- **Depends on:** ST-5
- **Owner:** main
- **Implements:** SR-1, SR-2, SR-3
- **Files:** none
- **Do:**
  1. Run Verify.
- **Verify:** `swift test`
- **Expected:** exit 0, 0 failures
- **Done when:** full suite passes.
- **On failure:** record failing tests and stop per P2.

## P7. Final verification

- `swift build` → exit 0
- `swift test` → exit 0, 0 failures

| AC   | SR         | Evidence         |
| ---- | ---------- | ---------------- |
| AC-1 | SR-1, SR-2 | T-1, T-2 in ST-6 |
| AC-2 | SR-3       | T-3 in ST-6      |

## P8. Risks

| Risk                                        | Trigger            | Response    |
| ------------------------------------------- | ------------------ | ----------- |
| Mock fixture differs from real `more` shape | T-1 passes in ST-3 | stop per P2 |

## P9. Open questions

None — all questions resolved in spec.

## P10. Approval

- Approved by: John Roe — date: 2026-12-14
- Upstream checksums verified: yes
