# C++ wrapper contract

The wrapper is header-only C++11 behind `PUBNUB_ENABLE_CPP_WRAPPER` (default OFF) and depends only
on the public C API; the C core stays usable without C++. Per-entry-point mapping and the "Not
wrapped" manifest: [cpp-wrapper-mapping.md](cpp-wrapper-mapping.md).

## Load only the affected contract

| Change                                        | Read                                    |
| --------------------------------------------- | --------------------------------------- |
| Public C header                               | Sync rule                               |
| C++ surface or conversions                    | Decisions; Public API boundary          |
| Owning handles, callbacks, providers          | Decisions; Ownership and callbacks      |
| Toggle, target, standard or packaging         | Decisions; Build boundary               |
| Choosing validation profiles                  | Wrapper validation                      |
| Pure C implementation with no contract change | Nothing here; use the normal C workflow |

## Decisions

- **ABI.** No C++ binary ABI is promised, only C++ source compatibility. The C ABI is unchanged.
- **Hosted only.** `PUBNUB_CFG_NO_HEAP=1` and `PUBNUB_PROVIDER_ALLOCATOR=arena` are rejected at
  configure time; wrapper-ON forces `PUBNUB_CFG_THREAD_SAFETY=ON`. The `custom` allocator must be
  heap-style.
- **Errors.** `Result<T>` covers wrapper-detected errors only. CMake option `PUBNUB_CPP_EXCEPTIONS`
  (default OFF, carried by `pubnub::cpp` as a compile definition) decides whether the wrapper
  throws: effective throw = option ON and `PN_CPP_HAS_EXCEPTIONS == 1` (`detail/exceptions.hpp`,
  macro `PN_CPP_THROWS`), compile-time only, no runtime switch. Then `Result::value()`/`take()`
  throw `Error` (otherwise `std::terminate`) and a throwing `T` move in `Result` assignment
  propagates (otherwise contained, the target is a failure). ON with a compiler that has no
  exceptions configures with a warning and behaves as OFF. A throw from a user provider or callback
  never crosses a C frame in either mode: it is contained whenever the compiler has exceptions
  (per-entry fallbacks in the provider headers and the mapping doc). `std::bad_alloc` from the
  wrapper's own std container allocations follows the same switch: with exceptions enabled and the
  option OFF, every call that returns `Result` or `Future` reports it as a failure with
  `PUBNUB_ERR_OUT_OF_MEMORY` (macro `PN_CPP_CATCHES_BAD_ALLOC`, `guard_alloc` in `result.hpp`; the
  guarded body holds every owning resource in RAII); with the option ON it propagates; without
  exceptions a failed allocation terminates. Copying a value type (`Json`, result types, string
  accessors) has no failure channel and behaves like the std container it holds; `Error` copies are
  the exception and degrade to an empty-message `PUBNUB_ERR_OUT_OF_MEMORY` error. Tests cover both
  modes through `_exc_on` / `_noexcept_on` targets.
- **Threaded styles only.** `Future<T>::await() &&` and `then(F) &&`; no `pubnub_process` polling.
  `then()` runs its callback on the SDK thread exactly once, also on cancel at teardown.
- **`await()` on the SDK thread.** Inside a raw C `pubnub_async` callback `Future::await()` blocks
  forever and is not detected (inside a wrapper callable it is refused): use `then()` there.
- **Dropped composed futures.** Keepalive copies parked by dropping a pending composed `Future`
  inside a wrapper callable are never freed; memory grows with repeated drops.
- **Child lifetime.** Every child handle (`Future`, `Entity`, `Subscription`, `SubscriptionSet`,
  `Listener`) is destroyed before its `Client`; out-of-order destruction is a contract violation,
  not defended with shared state.
- **Crypto module.** `CryptoModule::create` owns the cryptors (`std::unique_ptr<Crypto>`) and
  destroys them after the C module, because the C module only borrows them.
- **No generator.** The wrapper is hand-written source; `cpp-drift` keeps the C surface and the
  manifest in sync.

### Sync rule

Any change to a public C header in `include/pubnub/` (functions, option structs, enums, vtable
fields, provider contracts) requires the matching wrapper change and manifest entry in the same
change. The `cpp-drift` check (in the `cpp` profile) compares names only, in one configuration: a
toggle-hidden symbol, a signature, ownership or behavior change is unseen, so review those by hand.

### Open maintainer decision: `bugprone-exception-escape`

`bugprone-exception-escape` is disabled in `tests/cpp/.clang-tidy` and
`include/pubnub/cpp/.clang-tidy` because the exception policy for non-throwing paths is not settled.
Enabled, it reports 3 wrapper sites (`listener.hpp` adopt, `result.hpp` `operator=` and the `Result`
constructor) and 11 test sites. Do not add `noexcept` to those operations; the maintainer decides
per site.

## Wrapper validation

Passing the C `phase` profile proves nothing about the wrapper; C-only profiles do not prove the C++
wrapper (owner: AGENTS.md § Reporting).

Final handoff of a `cpp-wrapper` task: run `cpp`, `cpp-features-off`, `cpp-asan`, `cpp-tsan` and
`cpp-tidy-full`. Together they supply every coverage label the task kind requires.

- **`cpp-tidy-full`** is the only profile that supplies the required `cpp-tidy` label.
- **`cpp-tidy`** is the edit-loop lint over changed wrapper units and supplies no coverage label.
  With no changed wrapper file it prints `NOT_APPLICABLE cpp-tidy` and the profile line reads
  `PASSED (N stages, M not applicable)`: report that as skipped, never as a pass.
- **`cpp-tidy-analyzer`** is opt-in: run it for moved-from, ownership or lifetime changes and before
  a release.
- **Compilers.** Local evidence is AppleClang only. MSVC wrapper builds run only in CI (C++14
  and 17) and are CI-pending for a local task (owner: tools/harness/docs/coverage.md § CI lanes). No
  lane builds the wrapper with GCC, so never claim GCC.
- **Reviews.** SDK contract and embedded compatibility reviews do not establish hosted C++
  correctness; record the actual review scope.

## Public API boundary

- Wrap public C entry points and types only. Do not reach through opaque handles, include private
  core headers, duplicate protocol logic or create a second state machine.
- C headers stay valid C. Do not propagate C++ flags or runtime dependencies through the public C
  target because the wrapper is enabled.
- Conversions preserve the C contract (lengths, encodings, nullable handles, enum ranges, borrowed
  buffers). Never retain a temporary string or buffer for an asynchronous C operation unless the
  wrapper owns a copy.

## Ownership and callbacks

- Check partial construction, transfer failure, exactly-once release, borrowed-view lifetime and
  destruction with pending work for each affected owning type.
- C++ exceptions never unwind through C frames. A `noexcept` claim needs an actual non-throwing
  path.
- Provider adapters (`include/pubnub/cpp/detail/provider_adapter.hpp`) leave an optional C slot NULL
  unless the C++ provider declares it in `capabilities()` (NULL selects the C fallback), keep the C
  vtable as the first member of a standard-layout adapter (the SDK recovers the adapter from
  `self`), and release adapters and providers only after `pubnub_destroy` returns.
- Cancellation does not guarantee no later callback unless the C contract says so. Do not add shared
  ownership or allocations by default.

## Build boundary

- Wrapper OFF: the C target configures and builds without a C++ compiler or runtime.
- Wrapper ON: instantiate representative template operations and run their ownership and error
  cases; include-only success is insufficient.
- An embedded host configuration is not a supported MCU/RTOS C++ toolchain. C99 checks apply to C
  compilation entries only. The C comment-only exemption never applies to C++ files or C++-owned
  headers.
