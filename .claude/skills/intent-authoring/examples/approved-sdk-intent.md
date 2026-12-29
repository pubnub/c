---
schema_version: 1
intent_id: INT-20261213-message-actions-pagination
title: "Paginate message actions history"
stage: approved
base_author:
  role: product_owner
  name: "Jane Doe"
  date: 2026-12-10
engineering_author:
  name: "John Roe"
  date: 2026-12-13
target_environment: sdk
target_products: [pubnub-swift]
sources: [{type: github-issue, ref: "example-org/swift#123", status: read}]
base_checksum: "e954d5071a3c644c7dbdcc7a0e884d1a5b88ffd132000bc679619929fdc4a49b"
open_questions: 0
---

# Paginate message actions history

<!-- BASE:BEGIN -->

## A1. Summary

SDK integrators can fetch message actions in pages instead of one capped response. This lets chat
apps show full reaction history on busy channels.

## A2. Problem and motivation

Integrators on busy channels see only the first 100 actions per request and must build paging
themselves (issue example-org/swift#123).

## A3. Users and use cases

- **UC-1** As an SDK integrator, I want to request the next page of message actions so that I can
  show all reactions on a message.

## A4. Goals

- **G-1** Integrators fetch any number of actions without custom paging code.

## A5. Non-goals

- Changing server-side page size limits.

## A6. Requirements

| ID  | Level  | Requirement                                                     | Use case |
| --- | ------ | --------------------------------------------------------------- | -------- |
| R-1 | MUST   | The SDK returns a continuation token when more actions exist.   | UC-1     |
| R-2 | SHOULD | The SDK lets the caller set page size up to the server maximum. | UC-1     |

## A7. Acceptance criteria

- **AC-1** (R-1) — Given a channel with 150 actions, when the integrator requests actions, then the
  response holds 100 actions and a continuation token.
- **AC-2** (R-2) — Given page size 20, when the integrator requests actions, then the response holds
  at most 20 actions.

## A8. Constraints

None — no business constraints stated by the base author.

## A9. Affected scope (product view)

SDKs (all that support message actions).

## A10. Success metrics

Not measured — no telemetry for this API.

## A11. Dependencies and risks

- Server already returns paging data — impact: low — mitigation: confirm in API reference.

## A12. Sources

- [github-issue] example-org/swift#123 — status: read — integrators request paging for actions.

## A13. Open questions (base)

- **OQ-1** [RESOLVED] Is a max page size needed? — answer: yes, server maximum — affects: A6

<!-- BASE:END -->

<!-- ENGINEERING:BEGIN -->

## B1. Target environment

sdk; repository pubnub-swift; Swift 5.9+, iOS 13+, macOS 11+.

## B2. Current state

`Sources/PubNub/APIs/MessageActionsRouter.swift` builds the fetch request without the `start`
parameter.

## B3. REST API surface

GET `/v1/message-actions/{sub_key}/channel/{channel}` with `start`, `end`, `limit` (max 100).
Response has `more` object with next-page URL.

## B4. Public interface impact

New optional `page` parameter and `next` value in result. Semver: minor — additive only.

## B5. Cross-product parity

Kotlin and JavaScript SDKs already expose paging; reuse their naming.

## B6. Compatibility and migration

No behavior change for callers that ignore the new parameter.

## B7. Security and privacy

No new key or token use; existing PAM token passes unchanged.

## B8. Quality and verification intent

- AC-1: integration test against mocked server response with `more`.
- AC-2: unit test of request query.

## B9. Observability and diagnostics

Existing request logging covers the new parameters.

## B10. Documentation and release

Update message actions docs page and changelog (feature).

## B11. Requirement traceability

| R id | Status  | Engineering note (B section refs) |
| ---- | ------- | --------------------------------- |
| R-1  | covered | B3, B4                            |
| R-2  | covered | B3                                |

## B12. Open questions (engineering)

- **EOQ-1** [RESOLVED] Expose raw `more` URL? — answer: no, opaque token — to: engineer — answered
  by: John Roe

## B13. Engineering approval

- Approved by: John Roe — date: 2026-12-13
- Base checksum verified: yes
- Notes: none

<!-- ENGINEERING:END -->

<!-- SEVERITY:BEGIN -->

## S1. Severity assessment

| ID  | Factor            | Score | Assessed by   |
| --- | ----------------- | ----- | ------------- |
| F1  | Work size         | 1     | engineer      |
| F2  | Complexity        | 1     | engineer      |
| F3  | Interface surface | 2     | product_owner |
| F4  | Defect proneness  | 0     | engineer      |
| F5  | Verifiability     | 0     | engineer      |
| F6  | Blast radius      | 1     | product_owner |
| F7  | Uncertainty       | 0     | product_owner |

- Score: 5/21
- Level: low
- Assessed: 2026-12-13 (initial)

<!-- SEVERITY:END -->
