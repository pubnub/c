/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/* Include-time instantiation of the event-engine ring-buffer queue.
 *
 * Define these macros before including this file:
 *   PN_EEQ_QUEUE_T    — the queue struct type
 *   PN_EEQ_EVENT_T    — the event element type
 *   PN_EEQ_CAPACITY   — compile-time queue capacity macro
 *   PN_EEQ_INIT       — name for the init function
 *   PN_EEQ_PUSH       — name for the push function
 *   PN_EEQ_POP        — name for the pop function
 *   PN_EEQ_HAS_EVENTS — name for the has_events function
 *   PN_EEQ_CLEAR      — name for the clear function
 *
 * The queue struct has one slot more than PN_EEQ_CAPACITY. PN_EEQ_PUSH never
 * takes it: pn_eeq_append() does, for an event that must not be refused.
 *
 * Besides the functions named above, this file defines pn_eeq_at(),
 * pn_eeq_remove() and pn_eeq_append() as static helpers for the rules that
 * each queue adds on top.
 *
 * Undefine all macros after including.
 * Do NOT add include guards — this file is designed for multiple inclusion.
 */

#include "pubnub/pubnub_compat.h"

#include <string.h>

#define PN_EEQ_SLOTS ((unsigned)PN_EEQ_CAPACITY + 1U)

PUBNUB_STATIC_ASSERT(
    PN_EEQ_SLOTS <= 255U,
    "head/tail/count are uint8_t — capacity exceeds addressable range");
PUBNUB_STATIC_ASSERT(sizeof(((PN_EEQ_QUEUE_T*)0)->events) / sizeof(PN_EEQ_EVENT_T)
                         == PN_EEQ_SLOTS,
                     "the queue struct needs one slot beyond the capacity");

/** @brief The event that waits at @p position, counted from the oldest. */
static const PN_EEQ_EVENT_T* pn_eeq_at(const PN_EEQ_QUEUE_T* q, unsigned position)
{
    return &q->events[(q->head + position) % PN_EEQ_SLOTS];
}

/** @brief Take out the event at @p position; the others keep their order. */
static void pn_eeq_remove(PN_EEQ_QUEUE_T* q, unsigned position)
{
    for (; position + 1U < q->count; ++position) {
        q->events[(q->head + position) % PN_EEQ_SLOTS] =
            *pn_eeq_at(q, position + 1U);
    }
    q->count--;
    q->tail = (uint8_t)((q->head + q->count) % PN_EEQ_SLOTS);
}

/**
 * @brief Add an event at the end, also in the slot beyond the capacity.
 * @retval 1 Added.
 * @retval 0 That slot is taken too; the event is dropped.
 */
static int pn_eeq_append(PN_EEQ_QUEUE_T* q, const PN_EEQ_EVENT_T* event)
{
    if (q->count >= PN_EEQ_SLOTS) {
        return 0;
    }

    q->events[q->tail] = *event;
    q->tail            = (uint8_t)((q->tail + 1U) % PN_EEQ_SLOTS);
    q->count++;
    return 1;
}

void PN_EEQ_INIT(PN_EEQ_QUEUE_T* q)
{
    if (NULL == q) {
        return;
    }
    memset(q, 0, sizeof(*q));
}

int PN_EEQ_PUSH(PN_EEQ_QUEUE_T* q, const PN_EEQ_EVENT_T* event)
{
    if (NULL == q || NULL == event) {
        return 0;
    }
    if (q->count >= PN_EEQ_CAPACITY) {
        return 0;
    }

    return pn_eeq_append(q, event);
}

int PN_EEQ_POP(PN_EEQ_QUEUE_T* q, PN_EEQ_EVENT_T* out)
{
    if (NULL == q || NULL == out) {
        return 0;
    }
    if (0 == q->count) {
        return 0;
    }

    *out    = q->events[q->head];
    q->head = (uint8_t)((q->head + 1U) % PN_EEQ_SLOTS);
    q->count--;
    return 1;
}

int PN_EEQ_HAS_EVENTS(const PN_EEQ_QUEUE_T* q)
{
    if (NULL == q) {
        return 0;
    }
    return q->count > 0 ? 1 : 0;
}

void PN_EEQ_CLEAR(PN_EEQ_QUEUE_T* q)
{
    if (NULL == q) {
        return;
    }
    q->head  = 0;
    q->tail  = 0;
    q->count = 0;
}

#undef PN_EEQ_SLOTS
