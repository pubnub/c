# Engineering reference map

These references hold the project rules that code and tools do not show. Concise path rules live in
`.claude/rules/`.

| Task                                                            | Reference                                                                 |
| --------------------------------------------------------------- | ------------------------------------------------------------------------- |
| Where a feature lives, its tests, toggles                       | [Module map](module-map.md)                                               |
| Placement and dependency direction                              | [Layering](00-layering-and-placement.md)                                  |
| Locks, publication, cancellation                                | [Concurrency](01-concurrency-and-locks.md)                                |
| Toggle/type/build boundaries                                    | [Conditional compilation](02-conditional-compilation.md)                  |
| Initialization and C conventions                                | [C safety](03-c-style-and-safety.md)                                      |
| Doxygen and source comments                                     | [Documentation](04-comments-and-doxygen.md)                               |
| Profiles, providers, memory limits                              | [Build configuration](10-build-config-and-profiles-rules.md)              |
| Public API and behavioral requirements                          | [Quality](20-api-security-reliability-quality-rules.md)                   |
| Error production and consumption                                | [Errors](25-error-classification-rules.md)                                |
| TLS root certificates per platform                              | [TLS CA certificates](tls-ca-certificates.md)                             |
| C++ wrapper or C/C++ contract boundary                          | [C++ wrapper task map](cpp-wrapper.md)                                    |
| Agent delegation / model routing                                | [Agent routing](../development/agent-routing.md)                          |
| SDK harness stage, profile, coverage label or task kind         | [Repository harness maintenance](../../tools/harness/docs/maintenance.md) |
| Approved shared-CLI operation, flag, adapter or evidence change | [Shared harness software](../../tools/harness-cli/AGENTS.md)              |
| Releases and decisions                                          | [Change process](30-documentation-release-and-change-rules.md)            |

Security analysis: [Threat model](threat-model.md). Resolve conflicts against current
implementation, tests and explicit owner decisions. Agent memory is a retrieval hint, never evidence
of present correctness.

For wrapper tasks, start with `change-cpp-wrapper` skill; skip its full reference for pure C
implementation changes without a public contract impact. The wrapper decisions, sync rule and
validation story are in [cpp-wrapper.md](cpp-wrapper.md); the entry-point mapping is in
[cpp-wrapper-mapping.md](cpp-wrapper-mapping.md).

## Reading budget

Load the rule summary and the affected section, not this whole reference set. Search
cpp-wrapper-mapping.md for the affected C symbol; it is a large lookup manifest, not initial task
context. Harness maintenance, historical implementation plans and timing investigations are
retrieved only for those tasks. A reachable link does not mean its target should be loaded eagerly.
