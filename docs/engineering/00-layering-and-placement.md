# Layering and Source Placement Rules

## Architecture fundamentals

- Keep the core pure C and platform-neutral.
- Do not keep per-context runtime state in static or global storage; multiple independent contexts
  must work.
- Prefer explicit lifecycle/state machines over hidden side effects.
- Make failure modes explicit with typed error codes and structured status objects.
- Design for constrained devices: bounded memory, optional no-heap mode, deterministic behavior.
- Separate API surface from transport, crypto, and parsing internals.

## Layering and dependencies

- `core` depends only on provider interfaces (`include/pubnub/providers`) and feature capability
  interfaces.
- `core` must not call OS APIs directly; time/scheduling/locking/I/O readiness must come via
  providers.
- Features own endpoint/protocol details and payload codecs.
- Shared cross-feature protocol pieces belong only in `core/protocol_common`.
- `providers/platform` stays under `providers` and exposes primitives only (no business logic/retry
  policy).
- `providers/allocator` is a distinct provider family even when delegating to platform hooks.
- `core` and `features` must not depend on concrete provider implementations.
- Features register via capability interfaces; no direct coupling to unrelated features.
- C++ wrapper depends on C API only; C core never depends on C++.

## File-placement boundaries within `src/core/`

`pn_core` (`src/core/*.c`) links against `pn_core_runtime` (`src/core/runtime/*.c`), which links
against `pn_core_middleware`. `pn_core_runtime` cannot call any symbol defined in `src/core/*.c`
(for example `pn_context_request_pool`); the mistake shows as a linker error, not a compile error.

Placement of a new internal helper in `src/core/`:

- **Uses `pubnub_context_t*` or a context accessor:** `src/core/*.c` (`client.c` for context-keyed
  accessors; `response.c` or `service_error.c` for feature-agnostic future or response helpers).
- **Uses only runtime types (`pn_request_t*`, `pn_request_pool_t*`, `pn_pipeline_t*`):**
  `src/core/runtime/*.c`.
- **Bridges `pubnub_future_t` to `pn_request_t*`:** `src/core/*.c`, because it must see both layers.

Do not move a helper from `src/core/*.c` into `src/core/runtime/*.c` without checking which symbols
it calls; a runtime-typed return value does not make it a runtime helper.

## Header and visibility rules

- Public headers must not expose internal struct layouts unless explicitly intended for extension.
- Only headers under `include/pubnub/providers` are external provider contracts.
- Private headers under `src/**` are internal and not installed.
- Public symbol naming must use `pubnub_` for functions/types and `PUBNUB_` for macros/constants.
- Internal-only symbols may use `pn_`/`PN_` and must not leak into installed headers.

## Function parameter ordering

All function signatures (public and internal) must follow this parameter order:

1. **Receiver** — the object being operated on (`pn_feature_registry_t* reg`,
   `pubnub_context_t* ctx`), `const` for queries.
2. **Dependencies** — services distinct from the receiver (`pubnub_allocator_provider_t* alloc`,
   `pubnub_logger_provider_t* log`).
3. **Inputs** — operation data, most-identifying first. Flags and options belong here, never between
   the receiver and dependencies.
4. **Outputs** — pointers to caller-owned storage (`size_t* out_len`).

Callback typedefs follow the same order. A function without a receiver starts with dependencies.

## Feature layout rules

- Start with a flat layout in `src/features/<feature>/`.
- Keep private headers next to implementation files (`*_internal.h`).
- Use naming-based separation first: `*_wire.*`, `*_state.*`, `*_api.*`.
- Add `api/`, `wire/`, `state/` subfolders only when feature growth justifies it.
- Do not force `_state` split for simple features.

## Parser and protocol placement

- Do not create a generic top-level `parser/` or `protocol/` folder.
- Shared serialization mechanics live in `providers/serialization`.
- Transport framing and parsing (HTTP in `src/providers/transport/socket/`) stays with the owning
  transport.
- Feature-specific request/response mapping stays in the owning feature folder.
- New helper or protocol code starts in the owning feature; short-term duplication is acceptable
  until reuse is demonstrated.

## Shared code placement

- Promoting a feature protocol helper into `core/protocol_common` requires at least two real feature
  consumers, named in the change. Use by core middleware or a provider alone does not count.
- Other cross-layer reuse needs an explicit architecture decision and a dependency-direction review;
  do not infer approval.
- Existing shared helpers need not move only because their history is unclear.
- Do not introduce `src/common` or `src/utils`.

## Source file declaration ordering

Every `.c` source file must follow this top-to-bottom declaration order:

1. **Copyright / license header.**
2. **`#include` directives** (own header first, then project headers, then system headers).
3. **Preprocessor constants and macros** (`#define`).
4. **File-scope type definitions** (`typedef`, `struct`, `enum` — local to this TU).
5. **File-scope constants** (`static const`, lookup tables).
6. **Static function forward declarations** (only when needed for mutual recursion or ordering).
7. **Static function implementations** (in dependency order: callees before callers when possible).
8. **Non-static (exported) function implementations** (the public/internal API the file provides).

- Types precede all function bodies, even a struct used by one static function.
- A static helper called by one exported function sits immediately above it.
- `#if`/`#endif` may wrap whole groups but must not split a group across non-adjacent regions.
