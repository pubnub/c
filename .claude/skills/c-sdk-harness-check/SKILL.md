---
name: c-sdk-harness-check
description: Inspect C SDK harness readiness and missing prerequisites at the start of a session.
disable-model-invocation: true
---

Run `bash tools/harness.sh self-check`. If a profile was named, use
`bash tools/harness.sh doctor --profile PROFILE` with that literal configured profile. Otherwise use
`doctor --tools --json` for local prerequisites. Read the command's help if an installed runner
reports different options.

Summarize installation readiness, hook gaps and missing tools. These checks report readiness. They
do not build, install or verify the SDK. Bootstrap and installation require a separate request.
