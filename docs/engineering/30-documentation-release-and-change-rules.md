# Documentation, Release and Change Rules

## Decision rationale and retrieval

A decision that sets a lasting rule for ownership, dependency direction, public compatibility,
memory or security goes into the matching engineering guide as a terse rule. Add a one-line reason
only when the rule would otherwise look removable; write no other rationale, history, alternatives
or decision log in a guide. Record motivation, alternatives, impact and migration for the change
itself in the PR body and the task contract. Routine implementation facts belong in code, tests and
tool configuration. When a decision changes, edit the rule in place. Never cite a decision record or
an internal ticket ID from a comment or a guide.

Tie legacy compatibility claims to an inspected reference revision, concrete requirements and
test/review evidence in the task contract.

Use [the threat model](threat-model.md) for trust-boundary/security architecture changes and
[TLS certificate guidance](tls-ca-certificates.md) for platform CA ownership. Publish support claims
by platform/feature and distinguish goals, hosted checks and actual target evidence.

## Release and compatibility policy

Use semantic versioning:

- Patch: backward-compatible fixes.
- Minor: backward-compatible additions.
- Major: incompatible public API/ABI or behavior changes.

Define and document deprecation/removal windows. Changelogs include breaking changes, security
fixes, behavioral changes and migration steps. Generate reproducible build metadata for releases.
Release/contribution docs include local equivalents for every required CI validation command.
Document user-visible behavior, migration/deprecation guidance and validation limitations. Keep
legacy C-core deltas explicit; a C-only pass does not establish C++ compatibility.

## Updating engineering guidance

Preserve intent and edit impacted sections. Resolve conflicts against current implementation, tests
and explicit owner decisions; do not silently weaken a normative requirement because its historical
rationale file is absent. State concrete acceptance checks when requirements change. Keep source
comments self-contained and free of internal process citations per the comment rules. Use the
standard semantic route for writing/reinterpreting guidance. A fast worker may apply an already
specified link/text transformation; it does not decide which policy should be removed.

Keep platform/feature matrices synchronized with code reality; never mark a capability supported
without a test evidence reference. Raise an unresolved decision with the maintainer instead of
recording it in a guide; once resolved, it becomes a rule in the owning guide or tool configuration.
Prefer additive, focused edits unless the direction has changed.
