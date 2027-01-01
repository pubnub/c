/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "subscribe_event_queue.h"

#if !PUBNUB_ENABLE_SUBSCRIBE
#error "subscribe_event_queue.c requires PUBNUB_ENABLE_SUBSCRIBE=ON - this " \
    "translation unit has no meaning without the subscribe feature."
#endif

#define PN_EEQ_QUEUE_T    pn_subscribe_event_queue_t
#define PN_EEQ_EVENT_T    pn_subscribe_ee_event_t
#define PN_EEQ_CAPACITY   PUBNUB_CFG_SUBSCRIBE_EVENT_QUEUE_SIZE
#define PN_EEQ_INIT       pn_subscribe_event_queue_init
#define PN_EEQ_PUSH       pn_subscribe_event_queue_push
#define PN_EEQ_POP        pn_subscribe_event_queue_pop
#define PN_EEQ_HAS_EVENTS pn_subscribe_event_queue_has_events
#define PN_EEQ_CLEAR      pn_subscribe_event_queue_clear

#include "core/protocol_common/pn_ee_event_queue_impl.h"

#undef PN_EEQ_QUEUE_T
#undef PN_EEQ_EVENT_T
#undef PN_EEQ_CAPACITY
#undef PN_EEQ_INIT
#undef PN_EEQ_PUSH
#undef PN_EEQ_POP
#undef PN_EEQ_HAS_EVENTS
#undef PN_EEQ_CLEAR

static int pn_is_subscription_change(const pn_subscribe_ee_event_t* event)
{
    return PN_SUB_EVENT_SUBSCRIPTION_CHANGED == event->type
        || PN_SUB_EVENT_SUBSCRIPTION_RESTORED == event->type;
}

int pn_subscribe_event_queue_accepts_change(const pn_subscribe_event_queue_t* q,
                                            const pn_subscribe_ee_event_t* event)
{
    unsigned i;

    if (q->count < PUBNUB_CFG_SUBSCRIBE_EVENT_QUEUE_SIZE) {
        return 1;
    }
    for (i = 0; i < q->count; ++i) {
        const pn_subscribe_ee_event_t* waiting = pn_eeq_at(q, i);
        if (pn_is_subscription_change(waiting)
            && (!waiting->subscriptions_empty || event->subscriptions_empty)) {
            return 1;
        }
    }
    return 0;
}

int pn_subscribe_event_queue_put_change(pn_subscribe_event_queue_t*    q,
                                        const pn_subscribe_ee_event_t* event)
{
    int      empty_waits = 0;
    unsigned i           = 0;

    while (i < q->count) {
        const pn_subscribe_ee_event_t* waiting = pn_eeq_at(q, i);
        if (pn_is_subscription_change(waiting) && !waiting->subscriptions_empty) {
            pn_eeq_remove(q, i);
            continue;
        }
        empty_waits |= pn_is_subscription_change(waiting);
        ++i;
    }

    if (empty_waits && event->subscriptions_empty) {
        return 1;
    }
    return pn_eeq_append(q, event);
}
