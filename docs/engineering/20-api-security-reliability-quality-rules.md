# API, Security, Reliability, and Quality Rules

## Language and ABI

- Source must compile cleanly in C11 (`-std=c11`) and C99 (`-std=c99`) with documented limitations.
- Keep public C ABI stable within a major version.
- Treat the layout of every caller-allocated public struct as ABI: `*_opts_t`, `pubnub_config_t`,
  the other config and provider structs that callers fill, and the result structs returned by value.
  Within a major version do not add, remove, reorder or resize their members, including appended
  members: binaries built against the old header allocate and initialize the old layout.
- Change these layouts only in a major release, or when the task declares the break in its spec;
  either way the PR body records the break and its migration steps. Place a new member next to the
  member it relates to. The `abi_layout` stage of the `phase` profile checks this and fails on a
  break the task did not declare (owner:
  docs/engineering/30-documentation-release-and-change-rules.md § Release and compatibility policy).
- Prefer a compatible design. Do not add a near-duplicate struct or function only to avoid a break.
  When a break is the right design, declare it in the spec; the commit entry then carries it.
- Avoid ABI-breaking struct layout exposure in public headers.
- Provide portability macros in a single compatibility header.
- Use symbol visibility controls for shared builds.

## API design

- Keep API explicit and unsurprising; avoid hidden thread creation unless documented.
- Use typed config structures with default init helpers.
- Validate config at initialization and return actionable errors.
- Separate synchronous and asynchronous APIs clearly.
- Expose concurrency controls in public config.
- Provide request handles/tokens for cancelation, timeout override, and correlation.
- Async-capable feature operations must return a request/future handle and support blocking,
  callback, and cooperative event-loop completion styles.
- Cooperative/event-loop integrations must support explicit context pumping (for example
  `pubnub_process(ctx)`-style APIs) for no-thread environments.
- Allow timeout configuration at global, endpoint, and per-request levels.
- Await-style APIs must use configured timeout hierarchy and must not require per-call timeout
  arguments.
- Document thread-safety guarantees for each public type/function.
- Thread-safety baseline must be explicit: separate contexts are safe to use concurrently;
  same-context multithread use requires documented synchronization strategy.
- Prefer small composable functions over monolithic entry points.
- Support both API memory ownership models:
  - hosted allocation lifecycle (`pubnub_create`/`pubnub_destroy`),
  - caller-provided lifecycle (`pubnub_init`/`pubnub_deinit`).
- Hosted allocation APIs may be disabled in no-heap embedded profiles, but caller-provided lifecycle
  APIs are required.
- Public API docs must state ownership/lifetime for pointer parameters and returned data.
- Public result lifetimes must not depend on mutable shared transport buffers without explicit
  copy/ownership guarantees.
- Post-init mutable config fields must be explicitly documented; all other config is immutable after
  initialization.

## Result accessor naming

Feature operations return `pubnub_future_t`. Result accessor functions that extract data from a
completed future use the pattern:

```
pubnub_<feature>_result_<field>(pubnub_future_t future)
```

Examples:

- `pubnub_publish_result_timetoken(fut)` — read timetoken from a completed publish.
- `pubnub_history_result_messages(fut)` — read messages from a completed history fetch.
- `pubnub_presence_result_occupancy(fut)` — read occupancy from a completed presence call.

Rules:

- The `_result_` infix is mandatory for all public result accessors. It disambiguates accessors from
  action functions (`pubnub_publish` = action, `pubnub_publish_result_*` = read result).
- No `_get_` verb in accessor names.
- Accessors take `pubnub_future_t` by value (not pointer). Return zero-initialized/NULL values when
  the future is invalid, not ready, or the field is absent.
- Returned pointer/view data is valid only until `pubnub_future_release(fut)` is called. Document
  this lifetime constraint on each accessor.
- Each feature typically exposes 2–4 accessors. New accessors are purely additive (ABI-stable).

### Result accessor struct pattern (mandatory for new features)

Feature operations that return structured results MUST use **by-value result structs** rather than
individual scalar/view accessor functions. Group related fields into small typed structs returned by
value.

Shape:

```c
/* Top-level result with aggregate/count fields */
typedef struct pubnub_<feature>_result {
    uint32_t count;         /* iterable count for indexed data */
    /* ... aggregate scalar fields ... */
} pubnub_<feature>_result_t;

/* Per-item result for indexed collections */
typedef struct pubnub_<feature>_<item>_result {
    pubnub_string_view_t name;
    /* ... item fields ... */
} pubnub_<feature>_<item>_result_t;

/* Accessor functions */
pubnub_<feature>_result_t pubnub_<feature>_result(pubnub_future_t future);
pubnub_<feature>_<item>_result_t pubnub_<feature>_result_<item>(pubnub_future_t future, size_t index);
```

Rules for result structs:

- Return by value, not by pointer.
- Zero-initialize all fields on invalid/not-ready/out-of-range futures.
- Keep structs small (≤ 32 bytes recommended) — they live on the stack.
- String views within result structs alias internal data valid until `pubnub_future_release`.
- When a result has only a single scalar or view field, a 1-field struct is acceptable for
  consistency (e.g., `pubnub_set_state_result_t { pubnub_string_view_t state; }`).
- Do NOT wrap a single `pubnub_string_view_t` in a struct when it's already an indexed accessor
  returning one item (e.g., `pubnub_where_now_result_channel(fut, i)` returns bare view).
- The top-level result struct contains `count` fields that serve as loop bounds for indexed
  accessors — callers iterate `for (i = 0; i < result.count; ++i)`.

### Opts struct defaults convention

Every public `pubnub_*_opts_t` struct MUST have a corresponding `PUBNUB_<FEATURE>_OPTS_INIT` macro
defined immediately after the struct in the same header. The macro MUST produce a valid opts value
with all protocol-correct defaults. When all defaults are zero, the macro expands to `{0}`.
Documentation MUST instruct users to initialize with the macro before overriding fields. Feature
implementations MUST NOT attempt to distinguish "user set zero" from "user left uninitialized" — the
macro is the canonical initialization path.

## Security baseline

- Secure transport is enabled by default (`PUBNUB_ENABLE_SECURE_TRANSPORT`); plaintext requires
  explicit opt-out at compile time.
- Centralize input validation and endpoint parameter sanitization.
- Use constant-time operations where relevant for crypto comparisons.
- Provide secure zeroization helpers for sensitive buffers.
- Maintain a threat model at `docs/engineering/threat-model.md` and update it for major architecture
  changes.
- Run dependency and supply-chain checks for third-party components.
- Defend against integer overflow/underflow and other unsafe arithmetic paths.

## Socket polling safety (POSIX transport)

- **Never use `select()`/`FD_SET`/`fd_set` on non-Windows POSIX platforms.** Use `poll()` instead:
  `FD_SET` with a socket fd >= `FD_SETSIZE` (1024) silently corrupts memory.
- **Windows is exempt** (its `fd_set` is a handle array); keep `select()` there behind
  `#if defined(_WIN32)`.
- For multi-socket event loops, use a dynamically-allocated `struct pollfd` array. Do not use static
  arrays sized to `FD_SETSIZE`. Grow the array as sockets are added.
- IoT/RTOS platforms (FreeRTOS, Microchip Harmony, etc.) use their own networking APIs — this rule
  applies only to code targeting BSD socket APIs (posix transport, openssl transport, etc.).

## Reliability and performance

- Define retry/backoff with jitter and bounded limits.
- Ensure idempotent behavior where protocol semantics allow.
- Maintain deterministic behavior under network loss and reconnect storms.
- Enforce bounded queue/backpressure and explicit overflow behavior.
- Keep benchmark coverage for critical paths.

## Testing and quality gates

### Holistic test coverage (mandatory)

Tests MUST NOT be limited to "basic" or "happy path" scenarios. Every new or modified module
requires a **holistic test set** covering all of the following categories where applicable:

1. **Happy path** — the expected success case with valid inputs and normal conditions.
2. **Error paths** — what happens when things fail: OOM, invalid input, transport error, timeout,
   server rejection (403, 429, 500), malformed responses (truncated JSON, empty body, wrong type).
3. **Boundary conditions** — pool full, queue full, max concurrent requests, zero-length inputs,
   maximum-length inputs, empty collections, single-element collections.
4. **Concurrency** — multiple simultaneous requests on the same context, cross-feature dispatch
   (publish + time + history concurrently), resource isolation between concurrent requests (scratch
   buffers, pool slots, feature state).
5. **Data integrity** — pointer relocation after copy/move (scratch buffer views), deep-copy
   correctness (clobber source after copy, verify destination intact), response data not corrupted
   through the middleware pipeline.
6. **Lifecycle** — init/deinit ordering, cleanup on error paths (no leaked pool entries, no leaked
   feature state), double-free/double-release safety, use-after-deinit safety, cancel during every
   reachable state.
7. **Adversarial inputs** — for any function that parses external data (server responses, tokens,
   configuration), test with malformed, truncated, oversized, and unexpected-type inputs.

When writing tests for a feature, start with error/edge cases — they catch more bugs per test than
happy paths. A feature with only happy-path tests is undertested regardless of line coverage.

**Tests MUST NOT work around SDK bugs.** If a test exposes a defect (crash, wrong return code,
leaked resource), the test should FAIL — exposing the bug for a separate fix. Do not add guards,
skip logic, or assert on the wrong value to make a broken path appear green.

### Lifecycle coverage (mandatory for new public API)

- **Lifecycle coverage is mandatory for every new public API.** For any new function or config
  field, unit tests MUST cover all four lifecycle paths:
  1. `pubnub_init` (borrowed strings) — set field, use it, deinit
  2. `pubnub_create` (deep-copied strings) — set field, **free config strings immediately after
     create** (exercising the owned-pointer path), use it, destroy
  3. Runtime setter — call after init, verify transport picks up new value
  4. Failure paths — NULL inputs, invalid inputs, OOM on deep-copy

  Path 2 with the explicit free is what catches a transport that stores a raw config pointer.

### Test organization and infrastructure

- Mirror source ownership in tests (`tests/features/<feature>`, `tests/providers/<family>`,
  `tests/core/...`). Unit tests use cmocka; register each file in the nearest `CMakeLists.txt`.
- Reuse existing helpers instead of new mocks, for example the allocator failure injection in
  `tests/providers/allocator/oom_injection_units.c`.
- Use fake time, not sleeps. Keep fixed seeds for any randomized input.
- Timetokens are strings; never convert them to numbers.
- Tear down contexts and release futures even when an assertion fails.
- A mocked test must never depend on a live service; live tests belong to `integration` or
  `tests/cross_sdk`.
- A bug fix adds the failing test first; see the `fix-sdk-defect` skill.
- Run integration tests against PubNub sandbox/keyset environments.
- Add contract tests for public C API and C++ wrapper.
- Add concurrency tests for `max_in_flight_requests >= 2` across supported profiles.
- Add backpressure tests for queue-full/immediate-reject behavior with deterministic error codes.
- `verify` reports test counts. To summarize an existing CTest JUnit report without rerunning
  anything, use `bash tools/harness.sh check junit REPORT.xml` (`tests/scripts/test_summary.sh`
  wraps it).

### CI gates and local validation

- The required CI checks and the workflows behind them are those of tools/harness/docs/coverage.md §
  CI lanes (owner: tools/harness/docs/coverage.md § CI lanes). Lanes that are not required gates
  (BSD, FreeRTOS/ESP32, Symphony) become required only by an explicit maintainer decision.
- Every required CI check must have a documented local invocation command/path and be runnable by
  developers outside CI.
- Enforce static analysis (`clang-tidy`, `cppcheck`, warnings-as-errors).
- Use dynamic tooling where supported (ASan, UBSan, TSan, Valgrind/equivalent).
- Add fuzzing for shared protocol envelope handling, serialization backends, and response decoding
  boundaries.

## Observability and diagnostics

- Provide structured logging with levels and pluggable sink.
- Support correlation IDs and request tracing hooks.
- Expose metrics hooks for latency, retries, error categories, reconnect counts.
- Provide compile-time option to disable verbose diagnostics in constrained profiles.
