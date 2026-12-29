---
schema_version: 1
spec_id: INT-20261213-message-actions-pagination
title: "Paginate message actions history"
stage: approved
intent_path: intent.md
intent_checksum: "8261ecff698e8cb3ec73836a96886896eeadc4e851c1ef3ff0f835984db5dae4"
target_environment: sdk
author:
  name: "John Roe"
  date: 2026-12-14
open_questions: 0
---

# Spec: Paginate message actions history

## S1. Context and inputs

Intent INT-20261213-message-actions-pagination: callers fetch message actions page by page.

- [rule] `CLAUDE.md` — public API changes need parity notes and changelog entry.
- [doc] `docs/testing.md` — unit tests use `MockTransport`; integration tests are not run in CI.
- [code] `Sources/PubNub/APIs/MessageActionsRouter.swift:40-88` — fetch request builder.
- [external] PubNub REST API reference, Message Actions, Get Message Actions — `start`, `end`,
  `limit`, `more`.

## S2. Requirements

| SR   | Derived from | Requirement                                                                         | Verification |
| ---- | ------------ | ----------------------------------------------------------------------------------- | ------------ |
| SR-1 | R-1, AC-1    | When the response has `more`, the result exposes a non-nil `next` page value.       | T-1          |
| SR-2 | R-1, AC-1    | Passing `next` back as `page` requests the following page with `start` set from it. | T-2          |
| SR-3 | R-2, AC-2    | `limit` is sent as given when 1–100 and clamped to 100 above.                       | T-3          |

## S3. Behavior

- Main flow (SR-1, SR-2): first call without `page` returns up to `limit` actions and `next` when
  the server returns `more`. Calling with `page: next` returns the following actions.
- Last page (SR-1): no `more` in the response → `next` is `nil`.
- Limit above 100 (SR-3): request uses `limit=100`. No error.

## S4. Public interface

(normative)

```swift
public struct PubNubBoundedPage { public let start: Timetoken?; public let end: Timetoken?; public let limit: Int? }
func fetchMessageActions(channel: String, page: PubNubBoundedPage? = nil,
                         completion: ((Result<(actions: [PubNubMessageAction], next: PubNubBoundedPage?), Error>) -> Void)?)
```

Completion runs on the configured callback queue, same as other APIs. Naming matches the Kotlin SDK
`PNBoundedPage`.

## S5. Wire and service contract

GET `/v1/message-actions/{sub_key}/channel/{channel}` with `start`, `end`, `limit`. Response
`more.start` becomes `next.start`. Errors map through existing `MessageActionsResponseDecoder`.

## S6. Data, state and concurrency

No new state. `PubNubBoundedPage` is an immutable value type, `Sendable`.

## S7. Error model

No new errors. Invalid channel keeps existing `PubNubError.Reason.missingRequiredParameter`.

## S8. Configuration and feature toggles

No toggles. Builds on Swift 5.9 for iOS 13+, macOS 11+.

## S9. Compatibility

Additive API with default `page: nil`. Source compatible. Semver: minor.

## S10. Non-functional requirements

- Security: no change — no new key or token handling.
- Performance: no change — one request per page, as today.

## S11. Change map

| path                                             | area/symbol            | change kind | SR         |
| ------------------------------------------------ | ---------------------- | ----------- | ---------- |
| `Sources/PubNub/APIs/MessageActionsRouter.swift` | `fetch` endpoint query | edit        | SR-2, SR-3 |
| `Sources/PubNub/PubNub.swift`                    | `fetchMessageActions`  | edit        | SR-1, SR-2 |

| path                                                | purpose             | SR               |
| --------------------------------------------------- | ------------------- | ---------------- |
| `Tests/PubNubTests/MessageActionsPagingTests.swift` | unit tests T-1..T-3 | SR-1, SR-2, SR-3 |

Docs: message actions page, `CHANGELOG.md`.

## S12. Verification design

| T   | SR   | Purpose                                                                             | Level | Location/target             | Fixture/data                       | Pass condition                |
| --- | ---- | ----------------------------------------------------------------------------------- | ----- | --------------------------- | ---------------------------------- | ----------------------------- |
| T-1 | SR-1 | Callers get a next page when the server has more; catches a dropped `more` mapping. | unit  | `MessageActionsPagingTests` | mock response with `more.start=15` | `next?.start == 15`           |
| T-2 | SR-2 | Passing `next` back continues paging; catches `start` not sent.                     | unit  | `MessageActionsPagingTests` | page start 15                      | request query has `start=15`  |
| T-3 | SR-3 | Large limits never exceed server max; catches missing clamp.                        | unit  | `MessageActionsPagingTests` | limit 150                          | request query has `limit=100` |

All three can fail first: the `page` parameter does not exist yet, so tests fail to compile against
current code; stubs make them fail on assertions.

## S13. Decisions

- D-1: expose raw `more` URL or opaque page? Options: raw URL, `PubNubBoundedPage`. Chosen:
  `PubNubBoundedPage`, parity with Kotlin. Cost: none.

## S14. Assumptions

- A-1: server caps `limit` at 100 — confirmed by John Roe from the API reference. If false, clamping
  hides larger pages.

## S15. Out of scope

Automatic fetching of all pages.

## S16. Open questions

- **SOQ-1** [RESOLVED] Clamp or reject `limit` > 100? — answer: clamp — to: engineer — affects: S2,
  S3

## S17. Approval

- Approved by: John Roe — date: 2026-12-14
- Intent checksum verified: yes
