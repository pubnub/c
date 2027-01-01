/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file presence_channel_group_units.c
 * @brief Verifies which channels and channel groups heartbeats and leaves
 *        name when an app subscribes and unsubscribes.
 *
 * The mock transport records each presence request and answers it at once.
 * Subscribe requests stay open.
 */

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* cmocka must come after the std headers. */
#include <cmocka.h>

#include "pubnub/client.h"
#include "pubnub/features/subscribe.h"
#include "support/test_allocator.h"

/* max_align_t is C11-only; the union stands in for it in C99 builds. */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(_MSC_VER)
typedef max_align_t pn_test_max_align_t;
#else
typedef union {
    long long   ll;
    long double ld;
    double      d;
    void*       p;
} pn_test_max_align_t;
#endif

#define MAX_REQUESTS         16
#define MAX_SUBS             4
#define HEARTBEAT_INTERVAL_S 10u

#define PRESENCE_PATH "/v2/presence/sub-key/sub-test/channel/"

/** Path and presence parameters of each presence request, in order. */
static char     s_requests[MAX_REQUESTS][256];
static int      s_request_count;
static uint64_t s_now_ms;

static pubnub_context_t* s_ctx;
static PUBNUB_ALIGNAS(pn_test_max_align_t) uint8_t s_ctx_mem[PUBNUB_CONTEXT_SIZE];
static pubnub_subscription_t     s_subs[MAX_SUBS];
static int                       s_sub_count;
static pubnub_subscription_set_t s_set;

/** Allocations until one fails, or a negative number for none. */
static int s_allocations_left = -1;

static void* failing_alloc(pubnub_allocator_provider_t* self, size_t size, size_t align)
{
    if (0 == s_allocations_left) {
        s_allocations_left = -1;
        return NULL;
    }
    if (0 < s_allocations_left) {
        --s_allocations_left;
    }
    return pn_test_alloc(self, size, align);
}

/** Fails one allocation and then goes on, so that one of two lists is copied
 * and the other is not. */
static pubnub_allocator_provider_t s_failing_allocator;

static int view_is(pubnub_string_view_t view, const char* text)
{
    return strlen(text) == view.len && 0 == memcmp(view.ptr, text, view.len);
}

static void append(char* out, size_t out_size, const char* before, pubnub_string_view_t view)
{
    size_t used  = strlen(out);
    int    added = snprintf(
        out + used, out_size - used, "%s%.*s", before, (int)view.len, view.ptr);

    assert_true(0 <= added && (size_t)added < out_size - used);
}

static pubnub_transport_handle_t* mock_send(pubnub_transport_provider_t* self,
                                            pubnub_http_request_t*  request,
                                            pubnub_http_response_t* response)
{
    static int   handle;
    const char*  separator = "?";
    char*        record;
    unsigned int i;
    (void)self;

    if (!view_is(request->path_segments[1], "presence")) {
        response->completion = PUBNUB_HTTP_PENDING;
        return (pubnub_transport_handle_t*)&handle;
    }

    assert_true(s_request_count < MAX_REQUESTS);
    record    = s_requests[s_request_count++];
    record[0] = '\0';
    for (i = 0; i < request->path_segment_count; ++i) {
        append(record, sizeof(s_requests[0]), "/", request->path_segments[i]);
    }
    for (i = 0; i < request->query_param_count; ++i) {
        const pubnub_kv_t* param = &request->query_params[i];

        if (view_is(param->key, "heartbeat")
            || view_is(param->key, "channel-group")) {
            append(record, sizeof(s_requests[0]), separator, param->key);
            append(record, sizeof(s_requests[0]), "=", param->value);
            separator = "&";
        }
    }

    response->completion  = PUBNUB_HTTP_COMPLETE;
    response->status_code = 200;
    response->body        = (const uint8_t*)"{\"status\":200}";
    response->body_len    = strlen("{\"status\":200}");
    return (pubnub_transport_handle_t*)&handle;
}

static int mock_poll(pubnub_transport_provider_t* self, unsigned int timeout_ms)
{
    (void)self;
    (void)timeout_ms;
    return 0;
}

static void mock_cancel(pubnub_transport_provider_t* self,
                        pubnub_transport_handle_t*   handle)
{
    (void)self;
    (void)handle;
}

static pubnub_transport_provider_t s_transport = {
    .send   = mock_send,
    .poll   = mock_poll,
    .cancel = mock_cancel,
};

static pubnub_milliseconds_t mock_clock(pubnub_platform_provider_t* self)
{
    (void)self;
    return s_now_ms;
}

static void mock_sleep(pubnub_platform_provider_t* self, uint32_t ms)
{
    (void)self;
    s_now_ms += ms;
}

static int mock_random(pubnub_platform_provider_t* self, uint8_t* buf, size_t len)
{
    (void)self;
    memset(buf, 0x42, len);
    return 0;
}

static pubnub_platform_provider_t s_platform = {
    .monotonic_ms  = mock_clock,
    .wall_clock_ms = mock_clock,
    .sleep_ms      = mock_sleep,
    .random_bytes  = mock_random,
};

extern pubnub_serialization_provider_t* pn_serialization_default(void);

static void start_client(pubnub_allocator_provider_t* allocator,
                         uint8_t                      suppress_leave)
{
    pubnub_config_t cfg = pubnub_config_defaults();

    memset(s_subs, 0, sizeof(s_subs));
    s_sub_count     = 0;
    s_set           = PUBNUB_SUBSCRIPTION_SET_INVALID;
    s_request_count = 0;
    s_now_ms        = 1000;

    cfg.subscribe_key         = "sub-test";
    cfg.user_id               = "test-user";
    cfg.allocator             = allocator;
    cfg.transport             = &s_transport;
    cfg.serialization         = pn_serialization_default();
    cfg.platform              = &s_platform;
    cfg.heartbeat_interval    = HEARTBEAT_INTERVAL_S;
    cfg.suppress_leave_events = suppress_leave;

    s_ctx = (pubnub_context_t*)s_ctx_mem;
    assert_int_equal(PUBNUB_OK, pubnub_init(s_ctx, &cfg));
}

/** Stop the client, unless none is running. */
static void stop_client(void)
{
    int i;

    s_allocations_left = -1;
    if (NULL == s_ctx) {
        return;
    }
    pubnub_subscription_set_destroy(s_set);
    for (i = 0; i < s_sub_count; ++i) {
        pubnub_subscription_destroy(s_subs[i]);
    }
    pubnub_deinit(s_ctx);
    s_ctx = NULL;
}

static int setup(void** state)
{
    (void)state;
    start_client(pn_test_allocator(), 0);
    return 0;
}

static int setup_without_leaves(void** state)
{
    (void)state;
    start_client(pn_test_allocator(), 1);
    return 0;
}

static int teardown(void** state)
{
    (void)state;
    stop_client();
    return 0;
}

static pubnub_subscription_t create_sub(pubnub_entity_t entity)
{
    pubnub_subscription_t sub = pubnub_subscription_create(entity, NULL);

    assert_true(s_sub_count < MAX_SUBS);
    assert_true(PUBNUB_SUBSCRIPTION_INVALID != sub);
    pubnub_entity_destroy(entity);
    s_subs[s_sub_count++] = sub;
    return sub;
}

static pubnub_subscription_t channel(const char* name)
{
    return create_sub(pubnub_channel(s_ctx, name));
}

static pubnub_subscription_t group(const char* name)
{
    return create_sub(pubnub_channel_group(s_ctx, name));
}

/** Run the event engines until everything that was queued is handled. */
static void run_engines(void)
{
    int i;
    for (i = 0; i < 4; ++i) {
        (void)pubnub_process(s_ctx);
    }
}

static void subscribe(pubnub_subscription_t sub)
{
    assert_int_equal(PUBNUB_OK, pubnub_subscription_subscribe(sub));
    run_engines();
}

/** Assert that exactly one request was sent since the last check. */
static void assert_only_request(const char* expected)
{
    assert_int_equal(1, s_request_count);
    assert_string_equal(expected, s_requests[0]);
    s_request_count = 0;
}

static void let_heartbeat_interval_pass(void)
{
    s_now_ms += HEARTBEAT_INTERVAL_S * 1000u + 1u;
    run_engines();
}

static void group_alone_gets_heartbeats(void** state)
{
    (void)state;

    subscribe(group("g1"));
    assert_only_request(PRESENCE_PATH
                        ",/heartbeat?heartbeat=300&channel-group=g1");

    let_heartbeat_interval_pass();
    assert_only_request(PRESENCE_PATH
                        ",/heartbeat?heartbeat=300&channel-group=g1");
}

static void unsubscribe(pubnub_subscription_t sub)
{
    assert_int_equal(PUBNUB_OK, pubnub_subscription_unsubscribe(sub));
    run_engines();
}

/** Subscribe to everything in a set, and forget the requests for it. */
static void subscribe_set(pubnub_subscription_t first, pubnub_subscription_t second)
{
    s_set = pubnub_subscription_set_create(s_ctx);
    assert_true(PUBNUB_SUBSCRIPTION_SET_INVALID != s_set);
    assert_int_equal(PUBNUB_OK,
                     pubnub_subscription_set_add_subscription(s_set, first));
    assert_int_equal(PUBNUB_OK,
                     pubnub_subscription_set_add_subscription(s_set, second));
    assert_int_equal(PUBNUB_OK, pubnub_subscription_set_subscribe(s_set));
    run_engines();
    s_request_count = 0;
}

static void group_alone_gets_a_leave(void** state)
{
    pubnub_subscription_t g1 = group("g1");
    (void)state;

    subscribe(g1);
    s_request_count = 0;

    unsubscribe(g1);
    assert_only_request(PRESENCE_PATH ",/leave?channel-group=g1");

    let_heartbeat_interval_pass();
    assert_int_equal(0, s_request_count);
}

static void group_gets_a_leave_while_a_channel_stays(void** state)
{
    pubnub_subscription_t g1 = group("g1");
    (void)state;

    subscribe(channel("c1"));
    subscribe(g1);
    s_request_count = 0;

    unsubscribe(g1);
    assert_only_request(PRESENCE_PATH ",/leave?channel-group=g1");

    let_heartbeat_interval_pass();
    assert_only_request(PRESENCE_PATH "c1/heartbeat?heartbeat=300");
}

static void group_gets_a_leave_while_a_group_stays(void** state)
{
    pubnub_subscription_t g1 = group("g1");
    (void)state;

    subscribe(g1);
    subscribe(group("g2"));
    s_request_count = 0;

    unsubscribe(g1);
    assert_only_request(PRESENCE_PATH ",/leave?channel-group=g1");

    let_heartbeat_interval_pass();
    assert_only_request(PRESENCE_PATH
                        ",/heartbeat?heartbeat=300&channel-group=g2");
}

static void destroyed_group_subscription_gets_a_leave(void** state)
{
    pubnub_subscription_t g1 = group("g1");
    (void)state;

    subscribe(channel("c1"));
    subscribe(g1);
    s_request_count = 0;

    s_subs[0] = PUBNUB_SUBSCRIPTION_INVALID;
    pubnub_subscription_destroy(g1);
    run_engines();
    assert_only_request(PRESENCE_PATH ",/leave?channel-group=g1");
}

static void group_keeps_heartbeats_when_the_channel_leaves(void** state)
{
    pubnub_subscription_t c1 = channel("c1");
    (void)state;

    subscribe(c1);
    subscribe(group("g1"));
    s_request_count = 0;

    unsubscribe(c1);
    assert_only_request(PRESENCE_PATH "c1/leave");

    let_heartbeat_interval_pass();
    assert_only_request(PRESENCE_PATH
                        ",/heartbeat?heartbeat=300&channel-group=g1");
}

static void unsubscribe_all_leaves_groups(void** state)
{
    (void)state;

    subscribe(group("g1"));
    subscribe(group("g2"));
    s_request_count = 0;

    assert_int_equal(PUBNUB_OK, pubnub_subscribe_unsubscribe_all(s_ctx));
    run_engines();
    assert_only_request(PRESENCE_PATH ",/leave?channel-group=g1,g2");
}

static void set_of_groups_gets_a_leave_while_a_channel_stays(void** state)
{
    (void)state;

    subscribe(channel("c1"));
    subscribe_set(group("g1"), group("g2"));

    assert_int_equal(PUBNUB_OK, pubnub_subscription_set_unsubscribe(s_set));
    run_engines();
    assert_only_request(PRESENCE_PATH ",/leave?channel-group=g1,g2");
}

static void channels_alone_are_named_in_the_path(void** state)
{
    pubnub_subscription_t c1 = channel("c1");
    (void)state;

    subscribe(c1);
    assert_only_request(PRESENCE_PATH "c1/heartbeat?heartbeat=300");

    unsubscribe(c1);
    assert_only_request(PRESENCE_PATH "c1/leave");
}

static void channels_and_groups_are_named_together(void** state)
{
    (void)state;

    subscribe(channel("c0"));
    subscribe_set(group("g1"), channel("c1"));
    let_heartbeat_interval_pass();
    assert_only_request(PRESENCE_PATH
                        "c0,c1/heartbeat?heartbeat=300&channel-group=g1");

    assert_int_equal(PUBNUB_OK, pubnub_subscription_set_unsubscribe(s_set));
    run_engines();
    assert_only_request(PRESENCE_PATH "c1/leave?channel-group=g1");
}

static void nothing_to_name_sends_nothing(void** state)
{
    pubnub_subscription_t presence_of_group = group("g1-pnpres");
    (void)state;

    subscribe(presence_of_group);
    let_heartbeat_interval_pass();
    unsubscribe(presence_of_group);
    assert_int_equal(PUBNUB_OK, pubnub_subscribe_unsubscribe_all(s_ctx));
    run_engines();
    assert_int_equal(0, s_request_count);
}

static void suppressed_leaves_are_not_sent_for_groups(void** state)
{
    pubnub_subscription_t g1 = group("g1");
    (void)state;

    subscribe(channel("c1"));
    subscribe(g1);
    s_request_count = 0;

    unsubscribe(g1);
    assert_int_equal(PUBNUB_OK, pubnub_subscribe_unsubscribe_all(s_ctx));
    run_engines();
    assert_int_equal(0, s_request_count);
}

/**
 * Subscribe to a set beside the channel "c0" or the group "g0", let a
 * heartbeat interval pass, and unsubscribe from the set, with one allocation
 * failing on the way.
 *
 * @return 0 when fewer than @p allocation allocations were made.
 */
static int change_a_set_with_a_failure(int         allocation,
                                       const char* set_channel,
                                       const char* set_group)
{
    pubnub_subscription_t stays;
    int                   failed;
    int                   sent;

    s_failing_allocator       = *pn_test_allocator();
    s_failing_allocator.alloc = failing_alloc;
    start_client(&s_failing_allocator, 0);
    stays = (NULL != set_channel) ? channel("c0") : group("g0");
    subscribe(stays);
    s_set = pubnub_subscription_set_create(s_ctx);
    assert_int_equal(
        PUBNUB_OK,
        pubnub_subscription_set_add_subscription(
            s_set, (NULL != set_channel) ? channel(set_channel) : group("g2")));
    assert_int_equal(
        PUBNUB_OK,
        pubnub_subscription_set_add_subscription(s_set, group(set_group)));
    s_request_count = 0;

    s_allocations_left = allocation;
    (void)pubnub_subscription_set_subscribe(s_set);
    run_engines();
    let_heartbeat_interval_pass();
    (void)pubnub_subscription_set_unsubscribe(s_set);
    run_engines();
    failed             = 0 > s_allocations_left;
    s_allocations_left = -1;

    /* The leaves that stopping sends are not of interest. */
    sent = s_request_count;
    stop_client();
    s_request_count = sent;
    return failed;
}

static void failed_allocation_never_leaves_channels_out(void** state)
{
    int allocation = 0;
    int i;
    (void)state;

    while (change_a_set_with_a_failure(allocation++, "c1", "g1")) {
        for (i = 0; i < s_request_count; ++i) {
            assert_non_null(strstr(s_requests[i], "c1"));
        }
    }
    assert_true(1 < allocation);
    /* Without a failure: two heartbeats and a leave. */
    assert_int_equal(3, s_request_count);
}

static void failed_allocation_never_sends_a_request_for_nothing(void** state)
{
    int allocation = 0;
    int i;
    (void)state;

    while (change_a_set_with_a_failure(allocation++, NULL, "g1")) {
        for (i = 0; i < s_request_count; ++i) {
            assert_non_null(strstr(s_requests[i], "channel-group="));
        }
    }
    assert_true(1 < allocation);
    /* Without a failure: two heartbeats and a leave. */
    assert_int_equal(3, s_request_count);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(group_alone_gets_heartbeats, setup, teardown),
        cmocka_unit_test_setup_teardown(group_alone_gets_a_leave, setup, teardown),
        cmocka_unit_test_setup_teardown(
            group_gets_a_leave_while_a_channel_stays, setup, teardown),
        cmocka_unit_test_setup_teardown(
            group_gets_a_leave_while_a_group_stays, setup, teardown),
        cmocka_unit_test_setup_teardown(
            destroyed_group_subscription_gets_a_leave, setup, teardown),
        cmocka_unit_test_setup_teardown(
            group_keeps_heartbeats_when_the_channel_leaves, setup, teardown),
        cmocka_unit_test_setup_teardown(unsubscribe_all_leaves_groups, setup, teardown),
        cmocka_unit_test_setup_teardown(
            set_of_groups_gets_a_leave_while_a_channel_stays, setup, teardown),
        cmocka_unit_test_setup_teardown(
            channels_alone_are_named_in_the_path, setup, teardown),
        cmocka_unit_test_setup_teardown(
            channels_and_groups_are_named_together, setup, teardown),
        cmocka_unit_test_setup_teardown(nothing_to_name_sends_nothing, setup, teardown),
        cmocka_unit_test_setup_teardown(suppressed_leaves_are_not_sent_for_groups,
                                        setup_without_leaves,
                                        teardown),
        cmocka_unit_test_teardown(failed_allocation_never_leaves_channels_out,
                                  teardown),
        cmocka_unit_test_teardown(
            failed_allocation_never_sends_a_request_for_nothing, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
