/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/* Subscribe calls of an app that leaves all processing to the background
 * thread and never calls pubnub_process. */

#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "features/subscribe/subscribe_event_queue.h"
#include "pubnub/client.h"
#include "pubnub/config.h"
#include "pubnub/features/subscribe.h"
#include "support/test_threads.h"

#if PUBNUB_CFG_THREAD_SAFETY && !PUBNUB_CFG_NO_HEAP

#define MAX_TRIES 1000

static int                       s_handle_token;
static pubnub_context_t*         s_ctx;
static pubnub_subscription_t     s_sub;
static pubnub_subscription_set_t s_set;

static pubnub_transport_handle_t* idle_send(pubnub_transport_provider_t* self,
                                            pubnub_http_request_t*       req,
                                            pubnub_http_response_t*      resp)
{
    (void)self;
    (void)req;
    (void)resp;
    return (pubnub_transport_handle_t*)&s_handle_token;
}

static int idle_poll(pubnub_transport_provider_t* self, unsigned int timeout_ms)
{
    (void)self;
    (void)timeout_ms;
    pn_test_pause_us(1000);
    return 0;
}

static void idle_cancel(pubnub_transport_provider_t* self,
                        pubnub_transport_handle_t*   handle)
{
    (void)self;
    (void)handle;
}

static pubnub_transport_provider_t s_transport = {
    .send   = idle_send,
    .poll   = idle_poll,
    .cancel = idle_cancel,
};

static int setup(void** state)
{
    pubnub_config_t config = pubnub_config_defaults();
    pubnub_entity_t entity;

    (void)state;
    config.subscribe_key = "sub";
    config.user_id       = "subscribe-thread";
    config.transport     = &s_transport;
    s_ctx                = pubnub_create(&config);
    assert_non_null(s_ctx);

    entity = pubnub_channel(s_ctx, "ch");
    assert_non_null(entity);
    s_sub = pubnub_subscription_create(entity, NULL);
    assert_true(PUBNUB_SUBSCRIPTION_INVALID != s_sub);
    pubnub_entity_destroy(entity);

    s_set = pubnub_subscription_set_create(s_ctx);
    assert_true(PUBNUB_SUBSCRIPTION_SET_INVALID != s_set);
    assert_int_equal(PUBNUB_OK,
                     pubnub_subscription_set_add_subscription(s_set, s_sub));
    return 0;
}

static int teardown(void** state)
{
    (void)state;
    pubnub_subscription_set_destroy(s_set);
    pubnub_subscription_destroy(s_sub);
    pubnub_destroy(s_ctx);
    return 0;
}

static pubnub_res_t call_subscribe(void)
{
    return pubnub_subscription_subscribe(s_sub);
}

static pubnub_res_t call_set_subscribe(void)
{
    return pubnub_subscription_set_subscribe(s_set);
}

static pubnub_res_t call_disconnect(void)
{
    return pubnub_subscribe_disconnect(s_ctx);
}

static pubnub_res_t call_reconnect(void)
{
    return pubnub_subscribe_reconnect(s_ctx);
}

static pubnub_res_t call_restore(void)
{
    pubnub_timetoken_t timetoken = {"16000000000000000", 17};

    return pubnub_subscribe_restore(s_ctx, timetoken);
}

static pubnub_res_t call_unsubscribe_all(void)
{
    return pubnub_subscribe_unsubscribe_all(s_ctx);
}

/** Fill the queue before the first subscribe, and repeat a refused call. */
static void refused_call_succeeds_later(pubnub_res_t (*call)(void))
{
    pubnub_res_t rc = PUBNUB_ERR_QUEUE_FULL;
    int          i;

    /* Nothing has started the thread yet, so these calls stay queued. */
    for (i = 0; i < PUBNUB_CFG_SUBSCRIBE_EVENT_QUEUE_SIZE; ++i) {
        assert_int_equal(PUBNUB_OK, pubnub_subscribe_disconnect(s_ctx));
    }
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL, call());

    for (i = 0; i < MAX_TRIES && PUBNUB_ERR_QUEUE_FULL == rc; ++i) {
        pn_test_pause_us(5000);
        rc = call();
    }
    assert_int_equal(PUBNUB_OK, rc);
}

static void refused_subscribe_succeeds_later(void** state)
{
    (void)state;
    refused_call_succeeds_later(call_subscribe);
}

static void refused_set_subscribe_succeeds_later(void** state)
{
    (void)state;
    refused_call_succeeds_later(call_set_subscribe);
}

static void refused_disconnect_succeeds_later(void** state)
{
    (void)state;
    refused_call_succeeds_later(call_disconnect);
}

static void refused_reconnect_succeeds_later(void** state)
{
    (void)state;
    refused_call_succeeds_later(call_reconnect);
}

static void refused_restore_succeeds_later(void** state)
{
    (void)state;
    refused_call_succeeds_later(call_restore);
}

static void refused_unsubscribe_all_succeeds_later(void** state)
{
    (void)state;
    refused_call_succeeds_later(call_unsubscribe_all);
}

#endif

int main(void)
{
#if PUBNUB_CFG_THREAD_SAFETY && !PUBNUB_CFG_NO_HEAP
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(
            refused_subscribe_succeeds_later, setup, teardown),
        cmocka_unit_test_setup_teardown(
            refused_set_subscribe_succeeds_later, setup, teardown),
        cmocka_unit_test_setup_teardown(
            refused_disconnect_succeeds_later, setup, teardown),
        cmocka_unit_test_setup_teardown(
            refused_reconnect_succeeds_later, setup, teardown),
        cmocka_unit_test_setup_teardown(
            refused_restore_succeeds_later, setup, teardown),
        cmocka_unit_test_setup_teardown(
            refused_unsubscribe_all_succeeds_later, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
#else
    return 0;
#endif
}
