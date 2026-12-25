---
name: c-sdk-progress
description: Inspect active C SDK harness jobs or wait for a named job without launching another run.
disable-model-invocation: true
---

Before inspecting or waiting for a job: MUST read docs/development/verification.md § Long profiles
and final task jobs.

Without an ID, run `bash tools/harness.sh job list` and prefer the active task job. If no job is
active, use `bash tools/harness.sh progress --json` for the latest verification run. With a job ID
use `job status JOB_ID`. With a run ID use `progress --json RUN_ID`. Treat user arguments as literal
IDs and respect the checkout scope.

Show the current state and unfinished or failing profiles or stages. When the user explicitly asks
to wait, use one named waiter with a bounded timeout. Use `job wait JOB_ID --timeout 3600` or
`progress --wait RUN_ID --timeout 1800`. Keep the job's final verdict and report timeouts
separately. Never launch, cancel or poll jobs as part of this command.
