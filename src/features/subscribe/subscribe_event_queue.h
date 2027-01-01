/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#ifndef PN_SUBSCRIBE_EVENT_QUEUE_H
#define PN_SUBSCRIBE_EVENT_QUEUE_H

#include "pubnub/config.h"

#if !PUBNUB_ENABLE_SUBSCRIBE
#error "subscribe_event_queue.h requires PUBNUB_ENABLE_SUBSCRIBE=ON - this " \
    "translation unit has no meaning without the subscribe feature."
#endif

#include "subscribe_internal.h"

#include "pubnub/pubnub_compat.h"

#include <stdint.h>

#ifdef __cplusplus
// clang-format off
extern "C" {
// clang-format on
#endif

/**
 * @brief Maximum events queued between ticks of the event engine.
 *
 * Defaults to 8. Subscription changes take at most two places however many
 * are made, because a newer one replaces one that still waits. Override
 * via -DPUBNUB_CFG_SUBSCRIBE_EVENT_QUEUE_SIZE=N, with N at most 254.
 */
#ifndef PUBNUB_CFG_SUBSCRIBE_EVENT_QUEUE_SIZE
#define PUBNUB_CFG_SUBSCRIBE_EVENT_QUEUE_SIZE 8
#endif
PUBNUB_STATIC_ASSERT(PUBNUB_CFG_SUBSCRIBE_EVENT_QUEUE_SIZE <= 254,
                     "subscribe event queue capacity exceeds uint8_t range");

/**
 * @brief Fixed-capacity ring buffer of subscribe event engine events.
 *
 * Events are enqueued by effect executor callbacks (handshake/receive
 * completion, cancellation) and drained by the event loop tick that
 * feeds them into the state machine one at a time.
 *
 * The queue is NOT thread-safe internally; the caller must hold the
 * per-context mutex when accessing it.
 */
typedef struct pn_subscribe_event_queue {
    /** Ring buffer storage (inline, no heap). The slot beyond the configured
     *  size is kept for a subscription change that must not be refused. */
    pn_subscribe_ee_event_t events[PUBNUB_CFG_SUBSCRIBE_EVENT_QUEUE_SIZE + 1];
    /** Read index (next event to dequeue). */
    uint8_t head;
    /** Write index (next free slot). */
    uint8_t tail;
    /** Number of events currently enqueued. */
    uint8_t count;
} pn_subscribe_event_queue_t;

/**
 * @brief Initialize (zero) the event queue.
 *
 * @param q Queue to initialize (non-NULL).
 */
void pn_subscribe_event_queue_init(pn_subscribe_event_queue_t* q);

/**
 * @brief Push an event into the ring buffer.
 *
 * @param q     Queue (non-NULL).
 * @param event Event to enqueue (copied).
 * @return 1 on success, 0 when the queue is full (event dropped).
 */
int pn_subscribe_event_queue_push(pn_subscribe_event_queue_t*    q,
                                  const pn_subscribe_ee_event_t* event);

/**
 * @brief Query whether an API call may queue a subscription change.
 *
 * A call that can be refused asks this before it changes anything.
 *
 * @param q     Queue (non-NULL).
 * @param event SUBSCRIPTION_CHANGED or SUBSCRIPTION_RESTORED event.
 * @retval 1 A place is free, or @p event needs none because of a change that
 *           still waits.
 * @retval 0 The queue is full.
 */
int pn_subscribe_event_queue_accepts_change(const pn_subscribe_event_queue_t* q,
                                            const pn_subscribe_ee_event_t* event);

/**
 * @brief Queue a subscription change in place of those that still wait.
 *
 * Requests are built from the current subscriptions, so only the newest
 * change matters, and it goes to the end of the queue. A waiting change that
 * left no subscription stays, because the engine has to pass through
 * UNSUBSCRIBED for a later subscribe to make a new handshake. Nothing but a
 * later subscribe moves the engine on from there, so a second change of that
 * kind adds nothing.
 *
 * A change that removes subscriptions always fits. Subscriptions are active
 * only after a change that added them, and when that one still waits, this one
 * replaces it. Otherwise this is the only change that needs the slot beyond
 * the configured size.
 *
 * @param q     Queue (non-NULL).
 * @param event SUBSCRIPTION_CHANGED or SUBSCRIPTION_RESTORED event (copied).
 * @return 1 on success, 0 when the queue is full (event dropped).
 */
int pn_subscribe_event_queue_put_change(pn_subscribe_event_queue_t*    q,
                                        const pn_subscribe_ee_event_t* event);

/**
 * @brief Pop the oldest event from the ring buffer.
 *
 * @param q   Queue (non-NULL).
 * @param out Populated with the dequeued event on success.
 * @return 1 on success, 0 when the queue is empty.
 */
int pn_subscribe_event_queue_pop(pn_subscribe_event_queue_t* q,
                                 pn_subscribe_ee_event_t*    out);

/**
 * @brief Query whether the queue has pending events.
 *
 * @param q Queue (non-NULL).
 * @return 1 if non-empty, 0 if empty.
 */
int pn_subscribe_event_queue_has_events(const pn_subscribe_event_queue_t* q);

/**
 * @brief Discard all enqueued events.
 *
 * @param q Queue (non-NULL).
 */
void pn_subscribe_event_queue_clear(pn_subscribe_event_queue_t* q);

#ifdef __cplusplus
// clang-format off
}
// clang-format on
#endif

#endif /* PN_SUBSCRIBE_EVENT_QUEUE_H */
