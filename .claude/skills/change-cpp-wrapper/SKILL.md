---
name: change-cpp-wrapper
description: Prepare or change the C++ wrapper over the PubNub C API, including public wrappers, owning types, callbacks, build toggles and actual generator inputs. Use for wrapper or C/C++ boundary work; skip pure C changes with no wrapper contract impact.
---

## Workflow

1. Identify the layer: C core, C++ wrapper, or boundary. Discover actual wrapper paths, public C
   entry points, build targets and source provenance. Do not assume a source generator exists
   because an agent writes the source.
2. Read the task map, then only the relevant sections; read detailed C lifecycle/error/build
   references only for the affected boundary. Before changing wrapper code: MUST read
   docs/engineering/cpp-wrapper.md § Load only the affected contract.
3. Supply a compact handoff: observable goal, affected C operations, ownership/lifetime change,
   relevant supported modes, source authority and verification gaps. Keep stable contracts in the
   reference; send only task-specific facts and links to the implementer (main-codegen-architect).
4. Resolve material undecided public contracts when needed; continue independent work. Preserve the
   C-core dependency direction and avoid reimplementing C behavior.
5. Route functional wrapper/boundary work through `main-codegen-architect`. Comment-only C++ work
   also uses this route. Do not send C++ to the C-only `noncode-editor` route.
6. Before claiming completion, establish real C++ verification coverage: OFF must preserve the
   C-only build; ON must compile/link representative consumers at the declared standard. Instantiate
   header-only/template operations. Test the affected ownership, callback, cancellation and error
   paths. Extend missing tooling coverage as part of implementation scope when authorized; otherwise
   report the gap explicitly.
7. Use `verify-change` for orchestration. Provide C++ contract findings separately from embedded
   compatibility; keep the actual review scope. Existing C-only phase/portable passes and embedded
   approval do not establish general C++ wrapper correctness.
8. If an actual source generator exists, modify its authoritative inputs and regenerate before
   compilation; verify committed-output consistency when applicable. Avoid duplicate per-operation
   documentation unless it records a meaningful mapping or exception.

## Wrapper facts

- Use the cpp-wrapper checklist in tools/harness/harness.json. Minimum C++ is C++11.
- Sync rule: a public C header change and the wrapper plus `cpp-wrapper-mapping.md` change land
  together (`cpp-drift`; owner: docs/engineering/cpp-wrapper.md § Sync rule).
- Validation profiles: `cpp` (build, ctest, drift, installed consumer, template instantiation),
  `cpp-features-off`, `cpp-asan` and `cpp-tsan` (lifetime tests), `cpp-tidy-full`;
  `cpp-tidy-analyzer` is opt-in. The profile list is not an instruction to run every lane for each
  edit or incremental commit (owner: docs/engineering/cpp-wrapper.md § Wrapper validation).
- Follow verify-change for task-open, both reviews and complete. Record unresolved compatibility
  decisions in the task (open: `bugprone-exception-escape`; owner: docs/engineering/cpp-wrapper.md §
  Open maintainer decision: `bugprone-exception-escape`).
- Use repo-investigator for bounded mapping facts; keep ownership/API decisions with the architect.
- Before choosing wrapper validation profiles: MUST read docs/engineering/cpp-wrapper.md § Wrapper
  validation.

## Validation moments

Use explicit-target iterate for the edit loop; choose relevant unfiltered profiles at milestones;
run every task-required profile at final handoff. Before choosing a validation moment: MUST read
docs/development/verification.md § Choose the moment.
