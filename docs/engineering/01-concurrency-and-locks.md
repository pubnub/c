# Concurrency and Lock Discipline Rules

## Lock discipline (non-recursive locks)

All platform provider locks are non-recursive. The SDK enforces deadlock-free usage through code
structure rules, not lock type:

- **Never call user/feature callbacks while holding a lock.** Release the lock first, then invoke
  the callback. This prevents deadlock when callbacks re-enter SDK APIs.
- **Never call into another subsystem while holding a lock.** Transport I/O, serialization, platform
  sleep/random, and provider `init`/`deinit` calls must all happen outside lock-protected sections.
- **Acquire → bounded state work → release → then invoke callbacks/I/O.** Critical sections must be
  bounded O (N) where N = `PUBNUB_CFG_MAX_IN_FLIGHT_REQUESTS` (typically 4–8). No unbounded loops,
  no blocking calls, no allocations that could fail and retry.
- **Internal helpers called under lock must be documented.** If a `static` helper assumes the caller
  holds the lock, suffix it `_locked` or add a brief `/* caller must hold ctx lock */` comment.
- **Never hold multiple locks simultaneously.** The SDK uses one lock per context — if a future
  design requires multiple locks, a strict lock-ordering protocol must be documented first.
- **SDK-bundled allocators that use internal locks must never call back into the platform provider's
  sync primitives** (only `lock_acquire`/`lock_release` on their own stored lock memory).

Violations are architecture bugs, not style issues.

### Atomic publication gates — when to use `PUBNUB_ATOMIC_UINT8`

The SDK has exactly one concurrency pattern where a byte field controls access to a larger data
structure that is written outside the context lock and read from a concurrent thread (also outside
the lock). Use `PUBNUB_ATOMIC_UINT8` / `PUBNUB_ATOMIC_STORE_U8` / `PUBNUB_ATOMIC_LOAD_U8` when ALL
of the following are true:

1. A `uint8_t` (or similarly small) field acts as a **publication gate** — its non-zero value
   signals "the data behind this field is fully written and ready to read."
2. The gate is written from one thread and read from another thread, **both outside the context
   lock** (e.g. user API thread and background poll thread).
3. The data being gated is **larger than one pointer-sized value** (a struct, an array of structs,
   or a buffer). Pointer-sized hardware accesses do not establish C memory-model synchronization.
   Concurrent conflicting accesses require atomics or a common lock, regardless of size.

Write ordering rule: zero-count → write data → `PUBNUB_ATOMIC_STORE_U8` final count. Read ordering
rule: `uint8_t n = PUBNUB_ATOMIC_LOAD_U8(&field)` before accessing the data.

Existing uses (add a new one here):

- `pn_dns_resolver_t.user_server_count` (`dns_resolver.h`) — gates `user_servers[]` sockaddr array
- `pn_request_t.svc_error_classified` (`request_internal.h`) — holds the cached service error kind
  (kind + 1; 0 = unclassified)
- `pn_publish_feature_state_t.parsed_cached` (`publish_internal.h`) — gates parsed publish result
- `pn_subscribe_listener_t.pending_remove` (`subscribe_manager_internal.h`) — deferred-remove flag;
  skip-flag, not a publication gate. Written under context lock (STORE_U8), read locklessly in emit
  loop (LOAD_U8). Stale reads are benign (one extra callback invocation at most); post-emit sweep
  under lock is the correctness guarantee.
- `pn_subscribe_manager_t.invoke_pending` (`subscribe_manager_internal.h`) — emit-loop active flag;
  guards listener `user_data` access. Same pattern as `pending_remove`.
- `pn_request_t.ready` (`request_internal.h`) — publication gate for
  `state`/`result`/`parsed_body_tree`; release-stored LAST in `pn_request_on_success`,
  `pn_request_on_failure_impl`, `pn_request_abort`, and files_send terminal steps (poll thread);
  acquire-loaded FIRST in `pn_request_is_ready` (lock-free user thread). One-way latch: reset to 0
  by `pn_request_reset`; cleared on files_send re-dispatch.

### Lock-free stop flags

A stop flag that one thread writes and another thread reads without the context lock **and without a
thread join or semaphore between the write and the read** uses `PUBNUB_ATOMIC_UINT8` /
`PUBNUB_ATOMIC_STORE_U8` / `PUBNUB_ATOMIC_LOAD_U8`. A plain `volatile` flag is a data race under C11
and ThreadSanitizer reports it. Existing use:

- `pubnub_context.bg_running` (`client.c`) — tells the background thread to exit; stored by the
  stopping thread, loaded by the background loop.

**Do NOT use `PUBNUB_ATOMIC_*` for:**

- Stop-flags whose write and read are already ordered by a thread join, semaphore or the context
  lock (use a plain field).
- Pointer-sized fields written from a setter (hardware-atomic; same pattern as `auth_token`).
- Fields accessed from only one thread at a time.

## Transport ownership

The transport provider (`send`, `poll`, `cancel`) is not thread-safe and the SDK never takes a lock
around it (a lock held across the blocking `poll` would violate the lock discipline above).
Ownership is therefore decided structurally:

- **With a background thread, all `send`, `poll` and `cancel` calls run on that thread.** User
  threads only record intent under the context lock (for example `pubnub_future_cancel` sets
  `cancel_requested`, `pubnub_future_release` on a terminal slot sets `release_deferred`) and then
  call `pn_context_wake` **outside** the lock. The background thread performs the cancel and then
  releases the slot. Only `wake()` and the TLS/DNS setters may be called from other threads.
- **Without a background thread**, the application must serialize all calls on a context.
  `poll_active` and `pn_context_transport_claim_locked` / `pn_context_transport_unclaim_locked` are
  a best-effort guard: a direct cancel from `pubnub_future_release` holds the claim across the
  unlocked cancel so no tick starts concurrently, and a release that arrives while another thread is
  inside `poll()` is deferred to that tick.
- **Cancel before release.** A live transport handle is cancelled before its `pn_request_t` slot is
  released, because releasing bumps the slot generation that the retry and compression middleware
  use to find their inner handle. Take the handle under the lock (snapshot and clear), cancel
  outside the lock, then release.
- **Do not bump the request generation at deferral time**, and key a deferred cancel by the
  `(real_slot, real_generation)` pair, never by a pending-range future id.
- Any new user-thread API that would reach the transport must follow the same pattern: record intent
  under the lock, wake outside it, and let the transport-owning thread act.

## Provider synchronization contract

The platform provider exposes non-recursive locks and thread lifecycle: `lock_size`, `lock_init`,
`lock_destroy`, `lock_acquire`, `lock_release`, `thread_create`, `thread_join`.

- The SDK owns lock memory: it allocates `lock_size` bytes and passes them to `lock_init`, so
  no-heap builds need no provider allocation.
- Background wake is `transport->wake()`, never a platform call.
- The allocator vtable may define optional `init(self, platform)` and `deinit(self, platform)`, so
  an allocator with its own lock gets platform sync before first use.
