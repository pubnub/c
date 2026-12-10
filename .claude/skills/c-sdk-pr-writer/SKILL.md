---
name: c-sdk-pr-writer
description: Draft a PubNub C SDK PR from the actual diff and verification.
---

- Use the base-to-head diff, intent and actual verification evidence. Read
  `.github/pull_request_template.md` for the checked-in release-bot and GitHub form.
- Phrase the visible effect in terms an SDK consumer understands. Describe interface or build
  semantics when material. Include validation and gaps, and apply the issue footer and breaking
  change conventions from the template.
- Keep private records, local run IDs and internal paths out of the draft. Use draft-commit-message
  when the engineer asks to select entries. Publish only when the task authorizes a GitHub write.
