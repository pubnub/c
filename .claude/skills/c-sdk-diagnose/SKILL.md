---
name: c-sdk-diagnose
description: Explain a failed C SDK verification run or stage using the harness's recorded diagnostics.
disable-model-invocation: true
---

Before reading a failed run: MUST read docs/development/harness-machine-interface.md § Cookbook.

Use the supplied run ID or resolve it through `bash tools/harness.sh progress --json`. For a task
job, run `job status JOB_ID` and use its recorded profile results to find the failed run. If more
than one failure qualifies, list the candidates. Use `explain RUN_ID --stage STAGE_ID --json` for a
named stage, or `explain RUN_ID --json` for a run. Use the harness's bounded log arguments when the
parsed diagnostics are insufficient.

Explain what failed, the earliest actionable error and the next focused check. Distinguish an
observed cause from a hypothesis. This is diagnostic work. Apply a fix only when requested.
