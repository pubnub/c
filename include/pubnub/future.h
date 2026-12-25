/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file future.h
 * @brief Stack-allocatable handle returned by every async SDK API call.
 *
 * A small value type referencing a request slot. Trivially copyable;
 * becomes stale once the underlying slot is released.
 *
 * ## Lifecycle (required pattern)
 *
 * Every future issued by an SDK API call MUST be released exactly once
 * via @c pubnub_future_release — on all platforms and memory models.
 * Release returns the slot to the pool so the context can accept new
 * requests. On embedded targets with a fixed slot count
 * (@c PUBNUB_CFG_MAX_IN_FLIGHT_REQUESTS), failing to release exhausts
 * the pool.
 *
 * Release failed futures too. They keep their pool slot until released.
 *
 * Result data (@c pubnub_*_result_* accessors, @c pubnub_response_body,
 * etc.) is valid from the moment the future is ready until
 * @c pubnub_future_release is called. After release, all accessors
 * return zero-initialised values — the generation counter detects the
 * released state and prevents access to freed slot memory.
 *
 * Correct ordering:
 * ```
 * issue → wait/poll → [check status] → [read result] → release
 * ```
 *
 * Releasing a future whose request is still queued cancels it: the request
 * is never sent, and its @c pubnub_async callback (if any) fires with
 * @c PUBNUB_ERR_CANCELLED. Releasing an in-flight request does not abort it;
 * the slot is reclaimed when the operation completes.
 *
 * A released future is stale. @c pubnub_future_status returns
 * @c PUBNUB_ERR_INVALID_ARGUMENT for it, and result accessors return empty
 * values.
 *
 * Three consumption styles are supported:
 *
 * **Cooperative polling (no threads, no sync primitives):**
 * ```c
 * pubnub_future_t fut = pubnub_publish(ctx, opts);
 * while (!pubnub_future_is_ready(fut)) { pubnub_process(ctx); }
 * pubnub_res_t st = pubnub_future_status(fut);
 * pubnub_timetoken_t tok = pubnub_publish_result_timetoken(fut);
 * pubnub_future_release(fut);
 * ```
 *
 * **Blocking await (requires platform sync primitives):**
 * ```c
 * pubnub_future_t fut = pubnub_publish(ctx, opts);
 * pubnub_res_t st = pubnub_await(fut);
 * pubnub_timetoken_t tok = pubnub_publish_result_timetoken(fut);
 * pubnub_future_release(fut);
 * ```
 *
 * **Asynchronous callback:**
 * ```c
 * pubnub_future_t fut = pubnub_publish(ctx, opts);
 * pubnub_async(fut, my_callback, my_data);
 * // Inside callback: read result, then release.
 * ```
 */

#ifndef PUBNUB_FUTURE_H
#define PUBNUB_FUTURE_H

#include "pubnub/error.h"
#include "pubnub/types_fwd.h"

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
// clang-format off
extern "C" {
// clang-format on
#endif

/**
 * @brief Stack-allocatable handle to an in-flight SDK operation.
 *
 * Treat fields as opaque; use @c pubnub_future_is_ready /
 * @c pubnub_future_status for queries.
 */
typedef struct pubnub_future {
    /** Owning context (borrowed). @c NULL for invalid futures. */
    pubnub_context_t* ctx;
    /** Slot index, or PUBNUB_SLOT_ID_INVALID if never bound. */
    uint16_t slot_id;
    /** Generation counter stamped at acquisition; mismatches indicate
     *  a stale future referencing a recycled slot (ABA protection). For a
     *  request issued while every in-flight slot was busy, it identifies the
     *  queued request instead. */
    uint16_t generation;
    /** PUBNUB_IN_PROGRESS while active; immediate error if slot
     *  acquisition failed. */
    pubnub_res_t status;
} pubnub_future_t;

/** @brief Sentinel slot index for futures never bound to a pool slot. */
#define PUBNUB_SLOT_ID_INVALID ((uint16_t)UINT16_MAX)

/** @brief Sentinel for validation failures (is_ready = true, status =
 * INVALID_ARGUMENT). */
#define PUBNUB_FUTURE_INVALID                                \
    ((pubnub_future_t){.ctx        = NULL,                   \
                       .slot_id    = PUBNUB_SLOT_ID_INVALID, \
                       .generation = 0,                      \
                       .status     = PUBNUB_ERR_INVALID_ARGUMENT})

/**
 * @brief Callback type for asynchronous future completion.
 *
 * Invoked exactly once when the future reaches a terminal state, including
 * during context teardown (@c pubnub_destroy / @c pubnub_deinit).
 * The callback fires outside any SDK-internal lock. Safe to call
 * @c pubnub_future_release from within this callback.
 *
 * @note When @p status is @c PUBNUB_ERR_CANCELLED (context teardown or
 * explicit cancellation), result data is unavailable. Do not call result
 * accessors (@c pubnub_publish_result_timetoken, etc.) — they return
 * zero-initialized values. Use the callback only for releasing user-side
 * resources.
 *
 * @param future    The completed future (by value).
 * @param status    Final SDK result code.
 * @param user_data Opaque pointer passed to @c pubnub_async.
 */
typedef void (*pubnub_async_cb_t)(pubnub_future_t future,
                                  pubnub_res_t    status,
                                  void*           user_data);

/**
 * @brief Test whether a future has reached a terminal state.
 *
 * @param future Future to query.
 * @return @c true if complete/failed/cancelled/invalid, @c false otherwise.
 */
PUBNUB_API bool pubnub_future_is_ready(pubnub_future_t future);

/**
 * @brief Read the current status of a future.
 *
 * Returns PUBNUB_IN_PROGRESS while active, or the final result code.
 *
 * @param future Future to query.
 * @return Current status code.
 * @note Reading result data (service error, timetoken, etc.) from a
 *       completed future concurrently from multiple threads is safe —
 *       the atomic acquire barrier on the lazy-init classification
 *       flag ensures parsed data is visible before the flag. Sharing
 *       an in-progress future across threads requires caller-level
 *       synchronization until the future reaches a terminal state.
 */
PUBNUB_API pubnub_res_t pubnub_future_status(pubnub_future_t future);

/**
 * @brief Release the slot referenced by @p future back to the pool.
 *
 * Call exactly once after reading result data. Safe to call from a
 * completion callback. Invalid and already released futures are ignored.
 *
 * Releasing a queued request cancels it (see the lifecycle notes above).
 * With a background thread, the call returns before the slot is reclaimed,
 * so read the results first. A request issued right after a release may
 * fail with @c PUBNUB_ERR_QUEUE_FULL until the slot is reclaimed.
 *
 * @param future Future to release.
 */
PUBNUB_API void pubnub_future_release(pubnub_future_t future);

/**
 * @brief Block until @p future completes or the configured timeout
 *        expires.
 *
 * When a background thread is running (PUBNUB_CFG_THREAD_SAFETY=1),
 * polls @c pubnub_future_is_ready with @c platform->sleep_ms
 * yielding between checks.
 *
 * On cooperative targets (no background thread), drives I/O via
 * @c pubnub_process internally with @c PUBNUB_CFG_MAX_POLL_MS
 * blocking in @c transport->poll() per iteration.
 *
 * Returns immediately when the future is already terminal or carries
 * an immediate error (ctx == NULL or status != PUBNUB_IN_PROGRESS).
 *
 * @warning Never wait on a pending future from a callback that the SDK
 * delivers (a @c pubnub_async callback, a subscribe listener, a completion
 * run by @c pubnub_process): the thread that would complete the request is
 * the one blocked. Chain instead: start the follow-up request from the
 * callback and register it with @c pubnub_async.
 * - With a background thread (PUBNUB_CFG_THREAD_SAFETY=1 and the platform's
 *   @c thread_is_current), a wait on a pending future from that thread returns
 *   @c PUBNUB_ERR_INVALID_ARGUMENT immediately. A future that is already
 *   terminal is still answered normally.
 * - Cooperative builds (PUBNUB_CFG_THREAD_SAFETY=0) have a single pump: a wait
 *   on a pending future from inside any callback delivered by
 *   @c pubnub_process (or by another @c pubnub_await) returns
 *   @c PUBNUB_ERR_INVALID_ARGUMENT as well.
 * - A threaded build without a background thread, or a platform without
 *   @c thread_is_current, cannot be detected; the rule still holds.
 *
 * @param future Future to await.
 * @return Final status code from the completed future, or
 *         @c PUBNUB_ERR_INVALID_ARGUMENT for a refused nested wait (the
 *         future itself is untouched and still pending).
 */
PUBNUB_API pubnub_res_t pubnub_await(pubnub_future_t future);

/**
 * @brief Register an asynchronous completion callback on @p future.
 *
 * The callback fires exactly once when the future transitions to a
 * terminal state. If the future is already complete at call time,
 * the callback fires immediately (inline, outside any lock).
 *
 * Only one callback may be registered per future. Calling pubnub_async
 * on a future that already has a callback registered is undefined.
 *
 * The callback runs on the SDK thread: the background thread this call may
 * start (threaded builds), otherwise the thread that drives
 * @c pubnub_process. Keep it short, do not block in it (see
 * @c pubnub_await), and chain follow-up work by issuing the next request and
 * registering it with @c pubnub_async. If a cooperative tick is running when
 * the background thread would start (another thread inside @c pubnub_await or
 * @c pubnub_process, or a callback of that pump), the start is deferred: the
 * thread is started when the outermost tick returns, so the callback is
 * delivered by that pump until then and by the background thread after it.
 *
 * A multi-step operation such as @c pubnub_send_file keeps advancing its steps
 * after registration; the callback fires once, after the last step, and
 * @c pubnub_future_is_ready becomes true only then.
 *
 * The callback also fires with @c PUBNUB_ERR_CANCELLED when the request is
 * cancelled, released while queued, or torn down by @c pubnub_destroy /
 * @c pubnub_deinit (including requests still in flight). Treat it as a
 * teardown notification: free user-side resources only, do not use the
 * context, and do not issue new requests from it. Such a callback may run on
 * the thread that destroys the context. Once teardown has begun the SDK never
 * starts a background thread, so a @c pubnub_async registered by any callback
 * delivered during @c pubnub_destroy / @c pubnub_deinit gets no thread (and the
 * context is gone right after).
 *
 * @param future    Future to observe.
 * @param callback  Completion handler (must be non-NULL).
 * @param user_data Opaque pointer forwarded to @p callback.
 * @retval PUBNUB_OK Callback registered or fired immediately (future is valid
 *         and non-NULL callback provided).
 * @retval PUBNUB_ERR_INVALID_ARGUMENT @p callback is @c NULL, or @p future
 *         carries a @c NULL context (invalid issue sentinel).
 */
PUBNUB_API pubnub_res_t pubnub_async(pubnub_future_t   future,
                                     pubnub_async_cb_t callback,
                                     void*             user_data);

/**
 * @brief Cancel a pending or in-flight request.
 *
 * A queued request is removed and its completion callback (if any) fires
 * with @c PUBNUB_ERR_CANCELLED. An in-flight request is cancelled, and the
 * callback fires once cancellation is confirmed. Safe to call from a
 * completion callback.
 *
 * The slot is NOT released by this call. After the completion callback
 * fires (or after @c pubnub_future_is_ready returns @c true), call
 * @c pubnub_future_release to return the slot to the pool.
 *
 * A multi-step operation (such as @c pubnub_send_file) is cancelled at its
 * next step: a cancel made between two steps, or in the tick that completes a
 * step, is kept and applies to the step that follows. A cancel that meets the
 * last step may return @c PUBNUB_OK and still complete with the real result,
 * because the operation finished before the tick serviced it.
 *
 * In cooperative mode (no background thread), the cancel is serviced on
 * your next @c pubnub_process or @c pubnub_await tick: the transport
 * teardown, terminal transition, and completion callback are all deferred
 * to that tick, and the future stays @c PUBNUB_IN_PROGRESS until then.
 *
 * @param future The future identifying the request to cancel.
 * @retval PUBNUB_OK                  Cancel was dispatched successfully.
 * @retval PUBNUB_ERR_INVALID_ARGUMENT @p future is invalid (NULL context
 *                                    or unresolvable slot).
 * @retval PUBNUB_IN_PROGRESS         The future is already in a terminal
 *                                    state; no cancel was needed.
 */
PUBNUB_API pubnub_res_t pubnub_future_cancel(pubnub_future_t future);

#ifdef __cplusplus
// clang-format off
}
// clang-format on
#endif

#endif /* PUBNUB_FUTURE_H */
