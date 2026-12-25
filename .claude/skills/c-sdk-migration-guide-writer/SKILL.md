---
name: c-sdk-migration-guide-writer
description: Write a verified migration guide from the legacy pubnub/c-core API to this PubNub C SDK.
---

- Pin the source tag or revision and target revision. Use the supplied legacy checkout or the
  authorized GitHub source for pubnub/c-core. Ask for the missing version if it changes the mapping.
- Build a mapping of old symbol or build setting, target equivalent, observable differences, and
  evidence. Trace context creation/destruction, result handling, callback threading, subscription
  lifecycle, and allocation ownership when affected. Call out missing target equivalents.
- Show a small before/after consumer example and explain the build options needed for it. Verify the
  new example on the relevant profile when available. Record compile and runtime evidence
  separately.
- For requested consumer code changes, use c-sdk-migrate-legacy and keep the guide in sync.
