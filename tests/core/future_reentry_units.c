/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file future_reentry_units.c
 * @brief Waiting from inside a callback the pump delivers, and the tick
 *        hardening around it.
 *
 * The request is driven by hand through the real pump (pubnub_process, or the
 * background thread) over a scripted transport that answers only the requests
 * the test releases, one at a time.
 */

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

#include "pubnub/client.h"
#include "pubnub/config.h"
#include "pubnub/error.h"
#include "pubnub/features/publish.h"
#include "pubnub/future.h"
#include "pubnub/providers/transport.h"

#include "core/core_internal.h"
#include "core/runtime/request_internal.h"
#include "core/runtime/request_pool_internal.h"
#include "providers/provider_internal.h"
#include "support/test_threads.h"

#if PUBNUB_ENABLE_PUBLISH && !PUBNUB_CFG_NO_HEAP

#define MAX_SENDS 4

#define PUBLISH_BODY "[1,\"Sent\",\"17000000000000000\"]"

/* Written by the transport owner, read by the test thread (threaded builds). */
static pn_test_atomic_t s_sends;
static pn_test_atomic_t s_cancels;
/* Requests with an index below this one are answered by poll(). */
static pn_test_atomic_t s_answer_upto;

static pubnub_http_response_t* s_responses[MAX_SENDS];
static int                     s_handles[MAX_SENDS];

static pubnub_transport_handle_t* scripted_send(pubnub_transport_provider_t* self,
                                                pubnub_http_request_t* request,
                                                pubnub_http_response_t* response)
{
    int index;

    (void)self;
    (void)request;
    index = pn_test_atomic_fetch_add(&s_sends, 1);
    assert_true(index < MAX_SENDS);
    s_responses[index] = response;
    return (pubnub_transport_handle_t*)&s_handles[index];
}

/* While the gate is armed and closed, poll() reports that it is inside and
 * waits for the test, so a tick (and its depth) can be held open. */
static pn_test_atomic_t s_gate_armed;
static pn_test_atomic_t s_gate_open;
static pn_test_atomic_t s_in_poll;

static int scripted_poll(pubnub_transport_provider_t* self, uint32_t timeout_ms)
{
    int upto;
    int sent;
    int index = 0;
    int done  = 0;
    int spins = 0;

    (void)self;
    (void)timeout_ms;
    if (pn_test_atomic_load(&s_gate_armed)) {
        pn_test_atomic_store(&s_in_poll, 1);
        while (0 == pn_test_atomic_load(&s_gate_open) && spins++ < 40000) {
            pn_test_pause_us(250UL);
        }
    }
    upto = pn_test_atomic_load(&s_answer_upto);
    sent = pn_test_atomic_load(&s_sends);
    for (index = 0; index < upto && index < sent; ++index) {
        pubnub_http_response_t* response = s_responses[index];

        if (NULL != response && PUBNUB_HTTP_PENDING == response->completion) {
            /* Answer each request once: a re-armed slot reuses the response
             * object, and the next request on it is a different one. */
            s_responses[index]    = NULL;
            response->status_code = 200;
            response->body        = (const uint8_t*)PUBLISH_BODY;
            response->body_len    = sizeof(PUBLISH_BODY) - 1U;
            response->completion  = PUBNUB_HTTP_COMPLETE;
            done++;
        }
    }
    pn_test_pause_us(200UL);
    return done;
}

static void scripted_cancel(pubnub_transport_provider_t* self,
                            pubnub_transport_handle_t*   handle)
{
    (void)self;
    (void)handle;
    pn_test_atomic_add(&s_cancels, 1);
}

static void scripted_wake(pubnub_transport_provider_t* self)
{
    (void)self;
}

static pubnub_transport_provider_t s_transport = {
    .send   = scripted_send,
    .poll   = scripted_poll,
    .cancel = scripted_cancel,
    .wake   = scripted_wake,
};

static pubnub_platform_provider_t s_platform;

static void quick_sleep_ms(pubnub_platform_provider_t* self, uint32_t ms)
{
    (void)self;
    (void)ms;
    pn_test_pause_us(100UL);
}

/* Counts the background threads the SDK asks the platform for. */
static pn_test_atomic_t s_thread_creates;
static void* (*s_real_thread_create)(struct pubnub_platform_provider*,
                                     struct pubnub_allocator_provider*,
                                     void (*)(void*),
                                     void*);

static void* counting_thread_create(struct pubnub_platform_provider*  self,
                                    struct pubnub_allocator_provider* allocator,
                                    void (*fn)(void*),
                                    void* arg)
{
    pn_test_atomic_add(&s_thread_creates, 1);
    return s_real_thread_create(self, allocator, fn, arg);
}

static pubnub_context_t* make_ctx(void)
{
    pubnub_config_t cfg = pubnub_config_defaults();

    s_platform          = *pn_platform_default();
    s_platform.sleep_ms = quick_sleep_ms;
    if (NULL != s_platform.thread_create) {
        s_real_thread_create     = s_platform.thread_create;
        s_platform.thread_create = counting_thread_create;
    }
    cfg.publish_key   = "pub";
    cfg.subscribe_key = "sub";
    cfg.user_id       = "reentry";
    cfg.transport     = &s_transport;
    cfg.platform      = &s_platform;
    return pubnub_create(&cfg);
}

static pubnub_future_t publish_one(pubnub_context_t* ctx)
{
    pubnub_publish_opts_t opts = {.channel = "ch", .message = "\"m\""};

    return pubnub_publish(ctx, &opts);
}

static int setup(void** state)
{
    (void)state;
    memset(s_responses, 0, sizeof(s_responses));
    pn_test_atomic_store(&s_sends, 0);
    pn_test_atomic_store(&s_cancels, 0);
    pn_test_atomic_store(&s_answer_upto, 0);
    pn_test_atomic_store(&s_gate_armed, 0);
    pn_test_atomic_store(&s_gate_open, 0);
    pn_test_atomic_store(&s_in_poll, 0);
    return 0;
}

/* Callback state shared by the tests below. */
static pubnub_future_t  s_other;
static pubnub_res_t     s_nested_result;
static pn_test_atomic_t s_callback_ran;

#if PUBNUB_CFG_THREAD_SAFETY

static void await_other_in_callback(pubnub_future_t future,
                                    pubnub_res_t    status,
                                    void*           user_data)
{
    (void)future;
    (void)status;
    (void)user_data;
    s_nested_result = pubnub_await(s_other);
    pn_test_atomic_store(&s_callback_ran, 1);
}

/* Without the guard the background thread waits for itself and the test
 * never finishes. */
static void await_in_callback_on_bg_thread_is_refused(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   first;
    int               waited = 0;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    pn_test_atomic_store(&s_callback_ran, 0);
    s_nested_result = PUBNUB_OK;

    first   = publish_one(ctx);
    s_other = publish_one(ctx);
    assert_int_equal(PUBNUB_IN_PROGRESS, first.status);
    assert_int_equal(PUBNUB_IN_PROGRESS, s_other.status);
    assert_int_equal(PUBNUB_OK, pubnub_async(first, await_other_in_callback, NULL));
    assert_true(pn_context_has_bg_thread(ctx));

    /* Answer only the first request; the callback then waits for the second. */
    pn_test_atomic_store(&s_answer_upto, 1);
    while (0 == pn_test_atomic_load(&s_callback_ran) && waited++ < 20000) {
        pn_test_pause_us(500UL);
    }
    assert_int_equal(1, pn_test_atomic_load(&s_callback_ran));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, s_nested_result);

    /* The refused wait left the second request alone: it still completes. */
    pn_test_atomic_store(&s_answer_upto, 2);
    assert_int_equal(PUBNUB_OK, pubnub_await(s_other));

    pubnub_future_release(first);
    pubnub_future_release(s_other);
    pubnub_destroy(ctx);
}

/* An await from a callback on a future that already finished is a plain read
 * and stays valid. */
static void await_ready_future_in_callback_on_bg_thread_still_works(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   first;
    int               waited = 0;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    pn_test_atomic_store(&s_callback_ran, 0);
    s_nested_result = PUBNUB_ERR_INTERNAL;

    first   = publish_one(ctx);
    s_other = publish_one(ctx);
    assert_int_equal(PUBNUB_OK, pubnub_async(first, await_other_in_callback, NULL));

    /* Both answered in the same poll, so the second is ready by the time the
     * first one's callback looks at it. */
    pn_test_atomic_store(&s_answer_upto, 2);
    while (0 == pn_test_atomic_load(&s_callback_ran) && waited++ < 20000) {
        pn_test_pause_us(500UL);
    }
    assert_int_equal(1, pn_test_atomic_load(&s_callback_ran));
    assert_int_equal(PUBNUB_OK, s_nested_result);
    assert_int_equal(PUBNUB_OK, pubnub_await(s_other));

    pubnub_future_release(first);
    pubnub_future_release(s_other);
    pubnub_destroy(ctx);
}

#else  /* !PUBNUB_CFG_THREAD_SAFETY */

/* Internal completion callback: the pump hands control to it, as it does to
 * the continuation of a composed operation. */
static void nested_await_complete(pn_request_t* request,
                                  pubnub_res_t  status,
                                  void*         user_data)
{
    (void)request;
    (void)status;
    (void)user_data;
    s_nested_result = pubnub_await(s_other);
    pn_test_atomic_store(&s_callback_ran, 1);
}

static pubnub_future_t publish_with_callback(pubnub_context_t* ctx,
                                             pn_request_cb_t   cb)
{
    pubnub_future_t fut = publish_one(ctx);
    pn_request_t*   slot;

    assert_int_equal(PUBNUB_IN_PROGRESS, fut.status);
    slot = pn_request_pool_get(pn_context_request_pool(ctx), fut.slot_id);
    assert_non_null(slot);
    slot->on_complete = cb;
    return fut;
}

/* Without the depth counter the nested await re-enters the pump, which
 * cannot make progress while it is the one delivering the callback. */
static void nested_await_in_cooperative_pump_is_refused(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   first;
    int               ticks;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    pn_test_atomic_store(&s_callback_ran, 0);
    s_nested_result = PUBNUB_OK;

    first   = publish_with_callback(ctx, nested_await_complete);
    s_other = publish_one(ctx);
    assert_int_equal(PUBNUB_IN_PROGRESS, s_other.status);

    pn_test_atomic_store(&s_answer_upto, 1);
    for (ticks = 0; ticks < 50 && 0 == pn_test_atomic_load(&s_callback_ran);
         ++ticks) {
        (void)pubnub_process(ctx);
    }
    assert_int_equal(1, pn_test_atomic_load(&s_callback_ran));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, s_nested_result);

    /* Outside a callback the same wait is fine. */
    pn_test_atomic_store(&s_answer_upto, 2);
    assert_int_equal(PUBNUB_OK, pubnub_await(s_other));
    assert_false(pn_context_in_tick(ctx));

    pubnub_future_release(first);
    pubnub_future_release(s_other);
    pubnub_destroy(ctx);
}

#endif /* PUBNUB_CFG_THREAD_SAFETY */

#if PUBNUB_CFG_THREAD_SAFETY

static pubnub_res_t s_start_rc;
static int          s_bg_during_callback;

static void start_bg_in_callback(pn_request_t* request,
                                 pubnub_res_t  status,
                                 void*         user_data)
{
    pubnub_context_t* ctx = (pubnub_context_t*)user_data;

    (void)request;
    (void)status;
    s_start_rc           = pn_context_start_bg_thread(ctx);
    s_bg_during_callback = pn_context_has_bg_thread(ctx);
    pn_test_atomic_store(&s_callback_ran, 1);
}

/* A callback of a cooperative pump must not start the background thread while
 * the pump is still inside this tick: the start is carried out when the pump
 * returns. */
static void bg_thread_start_in_a_pump_callback_is_deferred_to_the_pump_exit(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   fut;
    pn_request_t*     slot;
    int               ticks;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    pn_test_atomic_store(&s_callback_ran, 0);
    s_start_rc           = PUBNUB_OK;
    s_bg_during_callback = 1;

    fut  = publish_one(ctx);
    slot = pn_request_pool_get(pn_context_request_pool(ctx), fut.slot_id);
    assert_non_null(slot);
    slot->on_complete = start_bg_in_callback;
    slot->user_data   = ctx;

    pn_test_atomic_store(&s_answer_upto, 1);
    for (ticks = 0; ticks < 50 && 0 == pn_test_atomic_load(&s_callback_ran);
         ++ticks) {
        (void)pubnub_process(ctx);
    }
    assert_int_equal(1, pn_test_atomic_load(&s_callback_ran));
    /* Accepted, but not running while the pump is inside the tick... */
    assert_int_equal(PUBNUB_OK, s_start_rc);
    assert_false(s_bg_during_callback);
    /* ...and running as soon as the pump has returned. */
    assert_true(pn_context_has_bg_thread(ctx));

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

#define TEARDOWN_CALLBACKS 2
static pubnub_res_t s_teardown_rc[TEARDOWN_CALLBACKS];
static int          s_teardown_bg[TEARDOWN_CALLBACKS];
static int          s_teardown_calls;

static void ask_for_bg_thread_during_teardown(pn_request_t* request,
                                              pubnub_res_t  status,
                                              void*         user_data)
{
    pubnub_context_t* ctx = (pubnub_context_t*)user_data;
    int               n   = s_teardown_calls++;

    (void)request;
    (void)status;
    assert_true(n < TEARDOWN_CALLBACKS);
    s_teardown_rc[n] = pn_context_start_bg_thread(ctx);
    s_teardown_bg[n] = pn_context_has_bg_thread(ctx);
}

/* Completion callbacks that teardown delivers (the final drain tick, then the
 * abort of every slot) may ask for the background thread, as pubnub_async
 * does. None may be started: the context is freed right after. Without the
 * teardown marker the drain tick's callback records a deferred start that the
 * tick exit carries out, and the abort loop starts one directly. */
static void teardown_callbacks_cannot_start_a_background_thread(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   answered;
    pubnub_future_t   unanswered;
    pn_request_t*     slot;
    int               i;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    pn_test_atomic_store(&s_thread_creates, 0);
    s_teardown_calls = 0;

    answered   = publish_one(ctx);
    unanswered = publish_one(ctx);
    slot = pn_request_pool_get(pn_context_request_pool(ctx), answered.slot_id);
    slot->on_complete = ask_for_bg_thread_during_teardown;
    slot->user_data   = ctx;
    slot = pn_request_pool_get(pn_context_request_pool(ctx), unanswered.slot_id);
    slot->on_complete = ask_for_bg_thread_during_teardown;
    slot->user_data   = ctx;

    /* Only the first request is answered, and nothing pumps before destroy:
     * its completion is delivered by the drain tick, the other one is aborted. */
    pn_test_atomic_store(&s_answer_upto, 1);
    pubnub_destroy(ctx);

    assert_int_equal(TEARDOWN_CALLBACKS, s_teardown_calls);
    for (i = 0; i < TEARDOWN_CALLBACKS; ++i) {
        assert_int_not_equal(PUBNUB_OK, s_teardown_rc[i]);
        assert_false(s_teardown_bg[i]);
    }
    assert_int_equal(0, pn_test_atomic_load(&s_thread_creates));
}

static pubnub_future_t  s_awaited;
static pubnub_res_t     s_awaited_result;
static pubnub_res_t     s_async_rc;
static pn_test_atomic_t s_cb_count;

static void pump_in_await(void* arg)
{
    (void)arg;
    s_awaited_result = pubnub_await(s_awaited);
}

static void count_callback(pubnub_future_t future, pubnub_res_t status, void* ud)
{
    (void)future;
    (void)status;
    (void)ud;
    pn_test_atomic_add(&s_cb_count, 1);
}

static pubnub_context_t* s_async_ctx;
static pubnub_future_t   s_async_target;

static void register_async_from_other_thread(void* arg)
{
    int spins = 0;

    (void)arg;
    while (0 == pn_test_atomic_load(&s_in_poll) && spins++ < 40000) {
        pn_test_pause_us(250UL);
    }
    s_async_rc = pubnub_async(s_async_target, count_callback, NULL);
}

/* Thread A pumps in pubnub_await (its tick is held open inside poll); thread B
 * registers a pubnub_async meanwhile. The start of the background thread must
 * not be lost: when A's tick ends the thread runs and keeps serving B. A start
 * that was refused would leave nobody pumping once A returns. */
static void bg_start_from_another_thread_during_a_pump_is_not_lost(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   first;
    pn_test_thread_t  pump;
    pn_test_thread_t  other;
    int               waited = 0;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    pn_test_atomic_store(&s_cb_count, 0);
    s_awaited_result = PUBNUB_ERR_INTERNAL;
    s_async_rc       = PUBNUB_ERR_INTERNAL;

    first          = publish_one(ctx);
    s_other        = publish_one(ctx);
    s_awaited      = first;
    s_async_ctx    = ctx;
    s_async_target = s_other;
    pn_test_atomic_store(&s_gate_armed, 1);

    assert_int_equal(0, pn_test_thread_create(&pump, pump_in_await, NULL));
    assert_int_equal(
        0, pn_test_thread_create(&other, register_async_from_other_thread, NULL));
    assert_int_equal(0, pn_test_thread_join(&other));
    assert_int_equal(PUBNUB_OK, s_async_rc);
    /* A is still inside its tick, so no thread can have been started yet. */
    assert_false(pn_context_has_bg_thread(ctx));

    pn_test_atomic_store(&s_answer_upto, 2);
    pn_test_atomic_store(&s_gate_open, 1);
    assert_int_equal(0, pn_test_thread_join(&pump));
    assert_int_equal(PUBNUB_OK, s_awaited_result);
    assert_true(pn_context_has_bg_thread(ctx));
    while (1 != pn_test_atomic_load(&s_cb_count) && waited++ < 20000) {
        pn_test_pause_us(500UL);
    }
    assert_int_equal(1, pn_test_atomic_load(&s_cb_count));

    pubnub_future_release(first);
    pubnub_future_release(s_other);
    pubnub_destroy(ctx);
}

#endif /* PUBNUB_CFG_THREAD_SAFETY */

static void pump_until_ready(pubnub_context_t* ctx, pubnub_future_t fut)
{
    int ticks;

    for (ticks = 0; ticks < 50 && !pubnub_future_is_ready(fut); ++ticks) {
        (void)pubnub_process(ctx);
    }
}

/* A slot marked multi_step with no continuation registered must still publish
 * the gate: nothing else would, and a wait on it would never end. */
static void multi_step_slot_without_continuation_still_completes(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   fut;
    pn_request_t*     slot;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    fut  = publish_one(ctx);
    slot = pn_request_pool_get(pn_context_request_pool(ctx), fut.slot_id);
    assert_non_null(slot);
    slot->multi_step = 1;

    pn_test_atomic_store(&s_answer_upto, 1);
    pump_until_ready(ctx, fut);
    assert_true(pubnub_future_is_ready(fut));
    assert_int_equal(PUBNUB_OK, pubnub_future_status(fut));

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static void multi_step_slot_without_continuation_aborts_visibly(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   fut;
    pn_request_t*     slot;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    fut  = publish_one(ctx);
    slot = pn_request_pool_get(pn_context_request_pool(ctx), fut.slot_id);
    assert_non_null(slot);
    slot->multi_step = 1;

    assert_int_equal(PUBNUB_OK, pubnub_future_cancel(fut));
    pump_until_ready(ctx, fut);
    assert_true(pubnub_future_is_ready(fut));
    assert_int_equal(PUBNUB_ERR_CANCELLED, pubnub_future_status(fut));

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

/* A multi-step callback re-arms the slot it was called for while the user
 * had released the future from inside it. The deferred release must not
 * cancel the handle of the step that is now in flight. */
static int s_rearm_ran;

static void rearm_and_release(pn_request_t* request, pubnub_res_t status, void* user_data)
{
    pubnub_context_t* ctx = (pubnub_context_t*)user_data;
    pubnub_future_t   fut = {.ctx        = ctx,
                             .slot_id    = request->slot_id,
                             .generation = request->generation,
                             .status     = PUBNUB_IN_PROGRESS};

    (void)status;
    if (s_rearm_ran) {
        return;
    }
    s_rearm_ran = 1;

    /* Release while completing: deferred to the tick. */
    pubnub_future_release(fut);

    /* Re-arm for the next step, as the file upload does. */
    pn_context_cancel_slot_transport(ctx, request->slot_id);
    memset(&request->http_response, 0, sizeof(request->http_response));
    PUBNUB_ATOMIC_STORE_U8(&request->ready, 0);
    pn_request_pool_lock(pn_context_request_pool(ctx));
    request->state = PN_REQUEST_PENDING;
    (void)pn_request_dispatch(
        pn_context_pipeline(ctx), request, pn_context_platform(ctx));
    pn_request_pool_unlock(pn_context_request_pool(ctx));
}

static void deferred_release_leaves_a_rearmed_slot_alone(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   fut;
    pn_request_t*     slot;
    int               cancels_before;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    s_rearm_ran = 0;

    fut  = publish_one(ctx);
    slot = pn_request_pool_get(pn_context_request_pool(ctx), fut.slot_id);
    assert_non_null(slot);
    slot->on_complete = rearm_and_release;
    slot->user_data   = ctx;

    /* First request: answered, completes, and the callback re-arms. The tick
     * that runs the callback then collects the deferred release. */
    pn_test_atomic_store(&s_answer_upto, 1);
    {
        int ticks;

        for (ticks = 0; ticks < 50 && !s_rearm_ran; ++ticks) {
            (void)pubnub_process(ctx);
        }
    }
    assert_true(s_rearm_ran != 0);
    (void)pubnub_process(ctx);

    /* The step now in flight keeps its slot, its request and its handle. */
    assert_int_equal(PN_REQUEST_IN_FLIGHT, slot->state);
    assert_non_null(slot->transport_handle);
    assert_int_equal(2, pn_test_atomic_load(&s_sends));
    cancels_before = pn_test_atomic_load(&s_cancels);
    /* The cancel of the finished first step is the only one so far. */
    assert_int_equal(1, cancels_before);

    pubnub_destroy(ctx);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
#if PUBNUB_CFG_THREAD_SAFETY
        cmocka_unit_test_setup(await_in_callback_on_bg_thread_is_refused, setup),
        cmocka_unit_test_setup(
            await_ready_future_in_callback_on_bg_thread_still_works, setup),
        cmocka_unit_test_setup(
            bg_thread_start_in_a_pump_callback_is_deferred_to_the_pump_exit, setup),
        cmocka_unit_test_setup(
            bg_start_from_another_thread_during_a_pump_is_not_lost, setup),
        cmocka_unit_test_setup(
            teardown_callbacks_cannot_start_a_background_thread, setup),
#else
        cmocka_unit_test_setup(nested_await_in_cooperative_pump_is_refused, setup),
#endif
        cmocka_unit_test_setup(deferred_release_leaves_a_rearmed_slot_alone, setup),
        cmocka_unit_test_setup(
            multi_step_slot_without_continuation_still_completes, setup),
        cmocka_unit_test_setup(
            multi_step_slot_without_continuation_aborts_visibly, setup),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}

#else /* publish or heap unavailable */

static void not_applicable(void** state)
{
    (void)state;
    skip();
}

int main(void)
{
    const struct CMUnitTest tests[] = {cmocka_unit_test(not_applicable)};

    return cmocka_run_group_tests(tests, NULL, NULL);
}

#endif
