/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file subscribe_quick_changes_units.c
 * @brief Verifies that subscription changes made faster than the event
 *        engines run are all kept, or refused without a trace.
 *
 * The mock transport records every request. Subscribe requests stay open
 * until a test answers them; heartbeats and leaves are answered at once.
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

#include "features/subscribe/subscribe_event_queue.h"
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

#define MAX_REQUESTS 256
#define MAX_STATUSES 32

/* Most different channels that the limits of the build allow at once. */
#define MAX_CHANNELS                                                  \
    (PUBNUB_CFG_MAX_SUBSCRIBE_CHANNELS < PUBNUB_CFG_MAX_SUBSCRIPTIONS \
         ? PUBNUB_CFG_MAX_SUBSCRIBE_CHANNELS                          \
         : PUBNUB_CFG_MAX_SUBSCRIPTIONS)

#define HEARTBEAT_INTERVAL_S 10u

#define HANDSHAKE_ANSWER \
    "{\"t\":{\"t\":\"17000000000000001\",\"r\":4},\"m\":[]}"
#define PRESENCE_ANSWER "{\"status\":200}"

typedef enum request_kind {
    REQUEST_SUBSCRIBE,
    REQUEST_HEARTBEAT,
    REQUEST_LEAVE
} request_kind_t;

typedef struct recorded_request {
    request_kind_t          kind;
    char                    channels[1024];
    char                    timetoken[24];
    int                     open;
    pubnub_http_response_t* response;
} recorded_request_t;

static recorded_request_t        s_requests[MAX_REQUESTS];
static int                       s_request_count;
static pubnub_subscribe_status_t s_statuses[MAX_STATUSES];
static int                       s_status_count;
static uint64_t                  s_now_ms;

static pubnub_context_t* s_ctx;
static PUBNUB_ALIGNAS(pn_test_max_align_t) uint8_t s_ctx_mem[PUBNUB_CONTEXT_SIZE];
static pubnub_subscription_t     s_subs[PUBNUB_CFG_MAX_SUBSCRIPTIONS];
static pubnub_subscription_set_t s_sets[2];

/** Called once, by the next "connected" status. */
static void (*s_when_connected)(void);

static void copy_view(char* out, size_t out_size, pubnub_string_view_t view)
{
    assert_true(view.len < out_size);
    memcpy(out, view.ptr, view.len);
    out[view.len] = '\0';
}

static int view_is(pubnub_string_view_t view, const char* text)
{
    return strlen(text) == view.len && 0 == memcmp(view.ptr, text, view.len);
}

static void answer(recorded_request_t* request, const char* body)
{
    request->open                  = 0;
    request->response->completion  = PUBNUB_HTTP_COMPLETE;
    request->response->status_code = 200;
    request->response->body        = (const uint8_t*)body;
    request->response->body_len    = strlen(body);
}

static pubnub_transport_handle_t* mock_send(pubnub_transport_provider_t* self,
                                            pubnub_http_request_t*  request,
                                            pubnub_http_response_t* response)
{
    recorded_request_t* record;
    unsigned int        i;
    (void)self;

    assert_true(s_request_count < MAX_REQUESTS);
    record = &s_requests[s_request_count++];
    memset(record, 0, sizeof(*record));
    record->open     = 1;
    record->response = response;

    if (view_is(request->path_segments[1], "subscribe")) {
        record->kind = REQUEST_SUBSCRIBE;
        copy_view(record->channels,
                  sizeof(record->channels),
                  request->path_segments[3]);
        for (i = 0; i < request->query_param_count; ++i) {
            if (view_is(request->query_params[i].key, "tt")) {
                copy_view(record->timetoken,
                          sizeof(record->timetoken),
                          request->query_params[i].value);
            }
        }
        response->completion = PUBNUB_HTTP_PENDING;
    } else {
        record->kind = view_is(request->path_segments[6], "leave")
                         ? REQUEST_LEAVE
                         : REQUEST_HEARTBEAT;
        copy_view(record->channels,
                  sizeof(record->channels),
                  request->path_segments[5]);
        answer(record, PRESENCE_ANSWER);
    }
    return (pubnub_transport_handle_t*)record;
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
    ((recorded_request_t*)handle)->open = 0;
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

static void on_status(const pubnub_subscribe_status_event_t* event, void* user_data)
{
    (void)user_data;
    assert_true(s_status_count < MAX_STATUSES);
    s_statuses[s_status_count++] = event->status;
    if (PUBNUB_SUBSCRIBE_STATUS_CONNECTED == event->status
        && NULL != s_when_connected) {
        void (*call)(void) = s_when_connected;
        s_when_connected   = NULL;
        call();
    }
}

static int setup(void** state)
{
    pubnub_config_t             cfg      = pubnub_config_defaults();
    pubnub_subscribe_listener_t listener = {.on_status = on_status};
    (void)state;

    memset(s_subs, 0, sizeof(s_subs));
    memset(s_sets, 0, sizeof(s_sets));
    s_when_connected = NULL;
    s_request_count  = 0;
    s_status_count   = 0;
    s_now_ms         = 1000;

    cfg.subscribe_key      = "sub-test";
    cfg.user_id            = "test-user";
    cfg.allocator          = pn_test_allocator();
    cfg.transport          = &s_transport;
    cfg.serialization      = pn_serialization_default();
    cfg.platform           = &s_platform;
    cfg.heartbeat_interval = HEARTBEAT_INTERVAL_S;

    s_ctx = (pubnub_context_t*)s_ctx_mem;
    assert_int_equal(PUBNUB_OK, pubnub_init(s_ctx, &cfg));
    assert_int_not_equal(PUBNUB_LISTENER_HANDLE_INVALID,
                         pubnub_add_listener(s_ctx, &listener));
    return 0;
}

static int teardown(void** state)
{
    int i;
    (void)state;

    pubnub_subscription_set_destroy(s_sets[0]);
    pubnub_subscription_set_destroy(s_sets[1]);
    for (i = 0; i < PUBNUB_CFG_MAX_SUBSCRIPTIONS; ++i) {
        pubnub_subscription_destroy(s_subs[i]);
    }
    pubnub_deinit(s_ctx);
    return 0;
}

/** Run the event engines until everything that was queued is handled. */
static void run_engines(void)
{
    int i;
    for (i = 0; i < 4; ++i) {
        (void)pubnub_process(s_ctx);
    }
}

/** Create subscription @p index, to the channel @p name. */
static pubnub_subscription_t create_named_sub(int         index,
                                              const char* name,
                                              uint8_t     with_presence)
{
    pubnub_subscription_opts_t opts   = {0};
    pubnub_entity_t            entity = pubnub_channel(s_ctx, name);

    opts.with_presence = with_presence;
    assert_non_null(entity);
    s_subs[index] = pubnub_subscription_create(entity, &opts);
    assert_true(PUBNUB_SUBSCRIPTION_INVALID != s_subs[index]);
    pubnub_entity_destroy(entity);
    return s_subs[index];
}

/** Create subscription @p index, to the channel "c<index>". */
static pubnub_subscription_t create_sub(int index)
{
    char name[16];

    snprintf(name, sizeof(name), "c%d", index);
    return create_named_sub(index, name, 0);
}

static void subscribe(int index)
{
    if (NULL == s_subs[index]) {
        (void)create_sub(index);
    }
    assert_int_equal(PUBNUB_OK, pubnub_subscription_subscribe(s_subs[index]));
}

static void unsubscribe(int index)
{
    assert_int_equal(PUBNUB_OK, pubnub_subscription_unsubscribe(s_subs[index]));
}

static recorded_request_t* open_subscribe_request(void)
{
    recorded_request_t* found = NULL;
    int                 i;

    for (i = 0; i < s_request_count; ++i) {
        if (REQUEST_SUBSCRIBE == s_requests[i].kind && s_requests[i].open) {
            assert_null(found);
            found = &s_requests[i];
        }
    }
    return found;
}

/** Assert that a comma-separated list names exactly "c<first>".."c<end - 1>". */
static void assert_names(const char* list, int first, int end)
{
    char        name[16];
    const char* at;
    int         commas = 0;
    int         i;

    for (at = list; '\0' != *at; ++at) {
        commas += (',' == *at);
    }
    assert_int_equal(end - first, commas + 1);
    for (i = first; i < end; ++i) {
        size_t len;

        snprintf(name, sizeof(name), "c%d", i);
        len = strlen(name);
        for (at = strstr(list, name); NULL != at; at = strstr(at + 1, name)) {
            if ((at == list || ',' == at[-1])
                && (',' == at[len] || '\0' == at[len])) {
                break;
            }
        }
        assert_non_null(at);
    }
}

static void assert_handshaking_with(int first, int end)
{
    recorded_request_t* request = open_subscribe_request();

    assert_int_equal(PUBNUB_SUBSCRIBE_CONNECTING, pubnub_subscribe_state(s_ctx));
    assert_non_null(request);
    assert_string_equal("0", request->timetoken);
    assert_names(request->channels, first, end);
}

/** Connect with "c<first>".."c<end - 1>", and forget how that went. */
static void connect_with(int first, int end)
{
    int i;

    for (i = first; i < end; ++i) {
        subscribe(i);
    }
    run_engines();
    assert_non_null(open_subscribe_request());
    answer(open_subscribe_request(), HANDSHAKE_ANSWER);
    run_engines();
    assert_int_equal(PUBNUB_SUBSCRIBE_CONNECTED, pubnub_subscribe_state(s_ctx));
    s_status_count = 0;
}

/** Subscribe to and unsubscribe from "c<first>".."c<end - 1>", ending with
 * all of them subscribed. */
static void make_quick_changes(int first, int end)
{
    int round;
    int i;

    for (round = 0; round < 3; ++round) {
        for (i = first; i < end; ++i) {
            subscribe(i);
        }
        for (i = first; i < end && round < 2; ++i) {
            unsubscribe(i);
        }
    }
}

/** Queue events that replace nothing until a call finds no place. */
static void fill_the_queues(void)
{
    int i;

    for (i = 0; i < 256; ++i) {
        pubnub_res_t rc = (0 == i % 2) ? pubnub_subscribe_disconnect(s_ctx)
                                       : pubnub_subscribe_reconnect(s_ctx);
        if (PUBNUB_ERR_QUEUE_FULL == rc) {
            return;
        }
        assert_int_equal(PUBNUB_OK, rc);
    }
    fail_msg("the queues never fill");
}

static size_t active_subscriptions(void)
{
    pubnub_subscription_t out[PUBNUB_CFG_MAX_SUBSCRIPTIONS];
    size_t                count = 0;

    assert_int_equal(
        PUBNUB_OK,
        pubnub_subscriptions(s_ctx, out, PUBNUB_CFG_MAX_SUBSCRIPTIONS, &count));
    return count;
}

static pubnub_subscription_set_t create_set(int index)
{
    s_sets[index] = pubnub_subscription_set_create(s_ctx);
    assert_true(PUBNUB_SUBSCRIPTION_SET_INVALID != s_sets[index]);
    return s_sets[index];
}

static void add_to_set(pubnub_subscription_set_t set, int index)
{
    assert_int_equal(
        PUBNUB_OK, pubnub_subscription_set_add_subscription(set, s_subs[index]));
}

/** The newest request of a kind since request @p since, or -1. */
static int last_request(request_kind_t kind, int since)
{
    int i;

    for (i = s_request_count - 1; i >= since; --i) {
        if (kind == s_requests[i].kind) {
            return i;
        }
    }
    return -1;
}

/** Assert whether heartbeats go on, over two of their intervals. */
static void assert_heartbeats_go_on(int expected, int first, int end)
{
#if PUBNUB_ENABLE_PRESENCE
    int since = s_request_count;
    int last;

    s_now_ms += HEARTBEAT_INTERVAL_S * 1000u + 1u;
    run_engines();
    s_now_ms += HEARTBEAT_INTERVAL_S * 1000u + 1u;
    run_engines();
    last = last_request(REQUEST_HEARTBEAT, since);
    if (expected) {
        assert_int_not_equal(-1, last);
        assert_names(s_requests[last].channels, first, end);
    } else {
        assert_int_equal(-1, last);
    }
#else
    (void)expected;
    (void)first;
    (void)end;
#endif
}

static void assert_left(int first, int end)
{
#if PUBNUB_ENABLE_PRESENCE
    int last = last_request(REQUEST_LEAVE, 0);

    assert_int_not_equal(-1, last);
    assert_names(s_requests[last].channels, first, end);
#else
    (void)first;
    (void)end;
#endif
}

static void quick_subscribes_all_reach_the_handshake(int wanted)
{
    int count = (wanted < MAX_CHANNELS) ? wanted : MAX_CHANNELS;
    int i;

    for (i = 0; i < count; ++i) {
        subscribe(i);
    }
    run_engines();
    assert_handshaking_with(0, count);
    assert_heartbeats_go_on(1, 0, count);
}

static void nine_quick_subscribes_all_reach_the_handshake(void** state)
{
    (void)state;
    quick_subscribes_all_reach_the_handshake(9);
}

static void twenty_quick_subscribes_all_reach_the_handshake(void** state)
{
    (void)state;
    quick_subscribes_all_reach_the_handshake(20);
}

static void hundred_quick_subscribes_all_reach_the_handshake(void** state)
{
    (void)state;
    quick_subscribes_all_reach_the_handshake(100);
}

static void mixed_quick_changes_leave_what_is_still_subscribed(void** state)
{
    int i;
    (void)state;

    for (i = 0; i < 8; ++i) {
        subscribe(i);
    }
    for (i = 0; i < 5; ++i) {
        unsubscribe(i);
    }
    run_engines();
    assert_handshaking_with(5, 8);
    assert_heartbeats_go_on(1, 5, 8);
}

static void quick_changes_while_connected_keep_the_place_in_the_stream(void** state)
{
    recorded_request_t* request;
    (void)state;

    connect_with(0, 2);
    make_quick_changes(2, 8);
    run_engines();

    request = open_subscribe_request();
    assert_non_null(request);
    assert_string_equal("17000000000000001", request->timetoken);
    assert_names(request->channels, 0, 8);
    assert_int_equal(1, s_status_count);
    assert_int_equal(PUBNUB_SUBSCRIBE_STATUS_SUBSCRIPTION_CHANGED, s_statuses[0]);
    assert_heartbeats_go_on(1, 0, 8);
}

static void quick_changes_that_end_empty_unsubscribe(void** state)
{
    int i;
    (void)state;

    connect_with(0, 2);
    for (i = 0; i < 20; ++i) {
        unsubscribe(0);
        subscribe(0);
    }
    unsubscribe(1);
    unsubscribe(0);
    run_engines();

    assert_int_equal(PUBNUB_SUBSCRIBE_IDLE, pubnub_subscribe_state(s_ctx));
    assert_null(open_subscribe_request());
    assert_int_equal(1, s_status_count);
    assert_int_equal(PUBNUB_SUBSCRIBE_STATUS_DISCONNECTED, s_statuses[0]);
    assert_left(0, 1);
    assert_heartbeats_go_on(0, 0, 0);
}

static void subscribing_after_a_moment_without_channels_makes_a_handshake(void** state)
{
    int i;
    (void)state;

    connect_with(0, 1);
    for (i = 0; i < 20; ++i) {
        unsubscribe(0);
        subscribe(0);
    }
    run_engines();

    assert_handshaking_with(0, 1);
    assert_int_equal(1, s_status_count);
    assert_int_equal(PUBNUB_SUBSCRIBE_STATUS_DISCONNECTED, s_statuses[0]);
    assert_heartbeats_go_on(1, 0, 1);
}

static void make_quick_changes_in_the_listener(void)
{
    make_quick_changes(1, 8);
}

static void quick_changes_in_a_listener_are_all_kept(void** state)
{
    recorded_request_t* request;
    (void)state;

    s_when_connected = make_quick_changes_in_the_listener;
    connect_with(0, 1);

    request = open_subscribe_request();
    assert_non_null(request);
    assert_names(request->channels, 0, 8);
}

static void disconnect_after_quick_changes_stops(void** state)
{
    (void)state;

    connect_with(0, 1);
    make_quick_changes(1, 8);
    assert_int_equal(PUBNUB_OK, pubnub_subscribe_disconnect(s_ctx));
    run_engines();

    assert_int_equal(PUBNUB_SUBSCRIBE_DISCONNECTED, pubnub_subscribe_state(s_ctx));
    assert_null(open_subscribe_request());
    assert_heartbeats_go_on(0, 0, 0);
}

static void quick_changes_after_a_disconnect_stay_stopped(void** state)
{
    (void)state;

    connect_with(0, 1);
    make_quick_changes(1, 4);
    assert_int_equal(PUBNUB_OK, pubnub_subscribe_disconnect(s_ctx));
    make_quick_changes(4, 8);
    run_engines();

    assert_int_equal(PUBNUB_SUBSCRIBE_DISCONNECTED, pubnub_subscribe_state(s_ctx));
    assert_null(open_subscribe_request());
    assert_heartbeats_go_on(0, 0, 0);
}

static void reconnect_after_quick_changes_connects_with_them(void** state)
{
    (void)state;

    connect_with(0, 1);
    assert_int_equal(PUBNUB_OK, pubnub_subscribe_disconnect(s_ctx));
    run_engines();
    make_quick_changes(1, 8);
    assert_int_equal(PUBNUB_OK, pubnub_subscribe_reconnect(s_ctx));
    run_engines();

    assert_handshaking_with(0, 8);
    assert_heartbeats_go_on(1, 0, 8);
}

static void restore_after_quick_changes_uses_the_timetoken(void** state)
{
    pubnub_timetoken_t  timetoken = {"16000000000000000", 17};
    recorded_request_t* request;
    (void)state;

    connect_with(0, 1);
    make_quick_changes(1, 8);
    assert_int_equal(PUBNUB_OK, pubnub_subscribe_restore(s_ctx, timetoken));
    run_engines();

    request = open_subscribe_request();
    assert_non_null(request);
    assert_string_equal("16000000000000000", request->timetoken);
    assert_names(request->channels, 0, 8);
    assert_int_equal(1, s_status_count);
    assert_int_equal(PUBNUB_SUBSCRIBE_STATUS_CONNECTED, s_statuses[0]);
    assert_heartbeats_go_on(1, 0, 8);
}

static void unsubscribe_all_after_quick_changes_unsubscribes(void** state)
{
    (void)state;

    connect_with(0, 1);
    make_quick_changes(1, 8);
    assert_int_equal(PUBNUB_OK, pubnub_subscribe_unsubscribe_all(s_ctx));
    run_engines();

    assert_int_equal(PUBNUB_SUBSCRIBE_IDLE, pubnub_subscribe_state(s_ctx));
    assert_null(open_subscribe_request());
    assert_left(0, 8);
    assert_heartbeats_go_on(0, 0, 0);
}

#if PUBNUB_ENABLE_PRESENCE
static void channel_that_is_left_and_joined_again_is_announced_last(void** state)
{
    int since;
    int leave;
    int heartbeat;
    (void)state;

    connect_with(0, 2);
    since = s_request_count;
    subscribe(2);
    unsubscribe(1);
    subscribe(1);
    run_engines();

    leave     = last_request(REQUEST_LEAVE, since);
    heartbeat = last_request(REQUEST_HEARTBEAT, since);
    assert_int_not_equal(-1, leave);
    assert_names(s_requests[leave].channels, 1, 2);
    assert_true(heartbeat > leave);
    assert_names(s_requests[heartbeat].channels, 0, 3);
}
#endif

static void destroying_a_subscription_fits_in_full_queues(void** state)
{
    (void)state;

    connect_with(0, 3);
    fill_the_queues();
    pubnub_subscription_destroy(s_subs[2]);
    s_subs[2] = NULL;
    run_engines();

    assert_handshaking_with(0, 2);
    assert_left(2, 3);
    assert_heartbeats_go_on(1, 0, 2);
}

static void destroying_every_subscription_fits_in_full_queues(void** state)
{
    int i;
    (void)state;

    connect_with(0, 3);
    fill_the_queues();
    for (i = 0; i < 3; ++i) {
        pubnub_subscription_destroy(s_subs[i]);
        s_subs[i] = NULL;
    }
    run_engines();

    assert_int_equal(PUBNUB_SUBSCRIBE_IDLE, pubnub_subscribe_state(s_ctx));
    assert_null(open_subscribe_request());
    assert_heartbeats_go_on(0, 0, 0);
}

static void destroying_a_set_fits_in_full_queues(void** state)
{
    (void)state;

    (void)create_sub(1);
    (void)create_sub(2);
    (void)create_set(0);
    add_to_set(s_sets[0], 1);
    add_to_set(s_sets[0], 2);
    assert_int_equal(PUBNUB_OK, pubnub_subscription_set_subscribe(s_sets[0]));
    connect_with(0, 0);
    fill_the_queues();
    pubnub_subscription_set_destroy(s_sets[0]);
    s_sets[0] = NULL;
    run_engines();

    assert_int_equal(PUBNUB_SUBSCRIBE_IDLE, pubnub_subscribe_state(s_ctx));
    assert_null(open_subscribe_request());
    assert_heartbeats_go_on(0, 0, 0);
}

static void removing_subscriptions_fits_in_full_queues(void** state)
{
    (void)state;

    (void)create_sub(2);
    (void)create_sub(3);
    (void)create_sub(4);
    (void)create_set(0);
    (void)create_set(1);
    add_to_set(s_sets[0], 2);
    add_to_set(s_sets[0], 3);
    add_to_set(s_sets[0], 4);
    add_to_set(s_sets[1], 3);
    assert_int_equal(PUBNUB_OK, pubnub_subscription_set_subscribe(s_sets[0]));
    connect_with(0, 2);
    fill_the_queues();

    assert_int_equal(
        PUBNUB_OK,
        pubnub_subscription_set_remove_subscription(s_sets[0], s_subs[4]));
    assert_int_equal(
        PUBNUB_OK,
        pubnub_subscription_set_remove_subscription_set(s_sets[0], s_sets[1]));
    assert_int_equal(PUBNUB_OK, pubnub_subscription_set_unsubscribe(s_sets[0]));
    unsubscribe(1);
    unsubscribe(0);
    run_engines();

    assert_int_equal(PUBNUB_SUBSCRIBE_IDLE, pubnub_subscribe_state(s_ctx));
    assert_null(open_subscribe_request());
    assert_heartbeats_go_on(0, 0, 0);
}

static void call_that_finds_full_queues_changes_nothing(void** state)
{
    pubnub_timetoken_t    timetoken = {"16000000000000000", 17};
    recorded_request_t*   request;
    pubnub_subscription_t member;
    size_t                members = 0;
    (void)state;

    /* Subscribed: c0, and c1 through set 0. Not subscribed: c2 to c4. */
    (void)create_sub(1);
    (void)create_sub(2);
    (void)create_sub(3);
    (void)create_sub(4);
    (void)create_set(0);
    (void)create_set(1);
    add_to_set(s_sets[0], 1);
    add_to_set(s_sets[1], 3);
    assert_int_equal(PUBNUB_OK, pubnub_subscription_set_subscribe(s_sets[0]));
    connect_with(0, 1);
    fill_the_queues();

    assert_int_equal(PUBNUB_ERR_QUEUE_FULL,
                     pubnub_subscription_subscribe(s_subs[4]));
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL,
                     pubnub_subscription_set_subscribe(s_sets[1]));
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL,
                     pubnub_subscription_set_add_subscription(s_sets[0], s_subs[2]));
    assert_int_equal(
        PUBNUB_ERR_QUEUE_FULL,
        pubnub_subscription_set_add_subscription_set(s_sets[0], s_sets[1]));
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL, pubnub_subscribe_disconnect(s_ctx));
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL, pubnub_subscribe_reconnect(s_ctx));
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL,
                     pubnub_subscribe_restore(s_ctx, timetoken));
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL, pubnub_subscribe_unsubscribe_all(s_ctx));

    assert_int_equal(1, active_subscriptions());
    assert_int_equal(
        PUBNUB_OK,
        pubnub_subscription_set_subscriptions(s_sets[0], &member, 1, &members));
    assert_int_equal(1, members);

    /* The engines end where the last call that was accepted leads them. */
    run_engines();
    assert_handshaking_with(0, 2);
    assert_heartbeats_go_on(1, 0, 2);
    answer(open_subscribe_request(), HANDSHAKE_ANSWER);
    run_engines();
    request = open_subscribe_request();
    assert_non_null(request);
    assert_string_equal("17000000000000001", request->timetoken);

    /* The same calls can be made again. */
    subscribe(4);
    assert_int_equal(
        PUBNUB_OK, pubnub_subscription_set_add_subscription(s_sets[0], s_subs[2]));
    assert_int_equal(
        PUBNUB_OK,
        pubnub_subscription_set_add_subscription_set(s_sets[0], s_sets[1]));
    assert_int_equal(PUBNUB_OK, pubnub_subscription_set_subscribe(s_sets[1]));
    run_engines();
    request = open_subscribe_request();
    assert_non_null(request);
    assert_names(request->channels, 0, 5);
}

static void call_that_needs_no_place_succeeds_in_full_queues(void** state)
{
    (void)state;

    (void)create_set(0);
    (void)create_set(1);
    (void)create_sub(0);
    (void)create_sub(1);
    add_to_set(s_sets[0], 0);
    add_to_set(s_sets[1], 0);
    connect_with(0, 1);
    assert_int_equal(PUBNUB_OK, pubnub_subscription_set_subscribe(s_sets[0]));
    run_engines();
    fill_the_queues();

    subscribe(0);
    add_to_set(s_sets[0], 0);
    assert_int_equal(
        PUBNUB_OK,
        pubnub_subscription_set_add_subscription_set(s_sets[0], s_sets[1]));
    add_to_set(s_sets[1], 1);
    assert_int_equal(PUBNUB_OK, pubnub_subscription_set_subscribe(s_sets[0]));
    assert_int_equal(PUBNUB_OK, pubnub_subscription_set_unsubscribe(s_sets[1]));
}

static void newer_subscribe_takes_the_place_of_a_waiting_one(void** state)
{
    int i;
    (void)state;

    /* One place is left, and the first subscribe takes it. */
    connect_with(0, 1);
    for (i = 0; i < PUBNUB_CFG_SUBSCRIBE_EVENT_QUEUE_SIZE - 1; ++i) {
        assert_int_equal(PUBNUB_OK,
                         (0 == i % 2) ? pubnub_subscribe_reconnect(s_ctx)
                                      : pubnub_subscribe_disconnect(s_ctx));
    }
    subscribe(1);
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL, pubnub_subscribe_reconnect(s_ctx));
    subscribe(2);
    run_engines();

    assert_non_null(open_subscribe_request());
    assert_names(open_subscribe_request()->channels, 0, 3);
    assert_heartbeats_go_on(1, 0, 3);
}

static void member_that_adds_only_presence_needs_a_place(void** state)
{
    (void)state;

    (void)create_named_sub(1, "c0", 1);
    (void)create_named_sub(2, "c0", 0);
    (void)create_sub(0);
    (void)create_set(0);
    (void)create_set(1);
    add_to_set(s_sets[0], 0);
    add_to_set(s_sets[1], 1);
    assert_int_equal(PUBNUB_OK, pubnub_subscription_set_subscribe(s_sets[0]));
    connect_with(0, 0);
    fill_the_queues();

    add_to_set(s_sets[0], 2);
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL,
                     pubnub_subscription_set_add_subscription(s_sets[0], s_subs[1]));
    assert_int_equal(
        PUBNUB_ERR_QUEUE_FULL,
        pubnub_subscription_set_add_subscription_set(s_sets[0], s_sets[1]));
}

/* Presence does not announce a "-pnpres" channel, so here only the queue of
 * the subscribe engine decides. The engine has to pass through a moment
 * without channels, so the change that made it gives up no place. */
static void subscribe_after_the_last_unsubscribe_needs_a_place(void** state)
{
    (void)state;

    (void)create_named_sub(0, "c0-pnpres", 0);
    connect_with(0, 1);
    fill_the_queues();
    unsubscribe(0);
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL,
                     pubnub_subscription_subscribe(s_subs[0]));
    run_engines();
    assert_int_equal(PUBNUB_SUBSCRIBE_IDLE, pubnub_subscribe_state(s_ctx));

    subscribe(0);
    run_engines();
    assert_int_equal(PUBNUB_SUBSCRIBE_CONNECTING, pubnub_subscribe_state(s_ctx));
    assert_non_null(open_subscribe_request());
    assert_string_equal("0", open_subscribe_request()->timetoken);
}

#if PUBNUB_ENABLE_PRESENCE
/* Presence keeps the changes before and after a disconnect apart, and the
 * subscribe engine does not, so here only the queue of presence is full. */
static void call_that_only_presence_cannot_take_changes_nothing(void** state)
{
    pubnub_timetoken_t timetoken = {"16000000000000000", 17};
    int                next;
    (void)state;

    connect_with(0, 1);
    for (next = 1; next < 5; ++next) {
        subscribe(next);
        assert_int_equal(PUBNUB_OK,
                         (0 == next % 2) ? pubnub_subscribe_reconnect(s_ctx)
                                         : pubnub_subscribe_disconnect(s_ctx));
    }

    (void)create_sub(5);
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL,
                     pubnub_subscription_subscribe(s_subs[5]));
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL, pubnub_subscribe_disconnect(s_ctx));
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL, pubnub_subscribe_reconnect(s_ctx));
    assert_int_equal(PUBNUB_ERR_QUEUE_FULL,
                     pubnub_subscribe_restore(s_ctx, timetoken));
    assert_int_equal(5, active_subscriptions());
    run_engines();
    assert_handshaking_with(0, 5);
    assert_heartbeats_go_on(1, 0, 5);
}
#endif

static void answer_that_finds_a_full_queue_is_reported(void** state)
{
    (void)state;

    connect_with(0, 1);
    fill_the_queues();
    answer(open_subscribe_request(), HANDSHAKE_ANSWER);
    (void)pubnub_process(s_ctx);

    assert_true(s_status_count > 0);
    assert_int_equal(PUBNUB_SUBSCRIBE_STATUS_CONNECTION_ERROR, s_statuses[0]);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(
            nine_quick_subscribes_all_reach_the_handshake, setup, teardown),
        cmocka_unit_test_setup_teardown(
            twenty_quick_subscribes_all_reach_the_handshake, setup, teardown),
        cmocka_unit_test_setup_teardown(
            hundred_quick_subscribes_all_reach_the_handshake, setup, teardown),
        cmocka_unit_test_setup_teardown(
            mixed_quick_changes_leave_what_is_still_subscribed, setup, teardown),
        cmocka_unit_test_setup_teardown(
            quick_changes_while_connected_keep_the_place_in_the_stream, setup, teardown),
        cmocka_unit_test_setup_teardown(
            quick_changes_that_end_empty_unsubscribe, setup, teardown),
        cmocka_unit_test_setup_teardown(
            subscribing_after_a_moment_without_channels_makes_a_handshake, setup, teardown),
        cmocka_unit_test_setup_teardown(
            quick_changes_in_a_listener_are_all_kept, setup, teardown),
        cmocka_unit_test_setup_teardown(
            disconnect_after_quick_changes_stops, setup, teardown),
        cmocka_unit_test_setup_teardown(
            quick_changes_after_a_disconnect_stay_stopped, setup, teardown),
        cmocka_unit_test_setup_teardown(
            reconnect_after_quick_changes_connects_with_them, setup, teardown),
        cmocka_unit_test_setup_teardown(
            restore_after_quick_changes_uses_the_timetoken, setup, teardown),
        cmocka_unit_test_setup_teardown(
            unsubscribe_all_after_quick_changes_unsubscribes, setup, teardown),
#if PUBNUB_ENABLE_PRESENCE
        cmocka_unit_test_setup_teardown(
            channel_that_is_left_and_joined_again_is_announced_last, setup, teardown),
#endif
        cmocka_unit_test_setup_teardown(
            destroying_a_subscription_fits_in_full_queues, setup, teardown),
        cmocka_unit_test_setup_teardown(
            destroying_every_subscription_fits_in_full_queues, setup, teardown),
        cmocka_unit_test_setup_teardown(
            destroying_a_set_fits_in_full_queues, setup, teardown),
        cmocka_unit_test_setup_teardown(
            removing_subscriptions_fits_in_full_queues, setup, teardown),
        cmocka_unit_test_setup_teardown(
            call_that_finds_full_queues_changes_nothing, setup, teardown),
        cmocka_unit_test_setup_teardown(
            call_that_needs_no_place_succeeds_in_full_queues, setup, teardown),
        cmocka_unit_test_setup_teardown(
            newer_subscribe_takes_the_place_of_a_waiting_one, setup, teardown),
        cmocka_unit_test_setup_teardown(
            member_that_adds_only_presence_needs_a_place, setup, teardown),
        cmocka_unit_test_setup_teardown(
            subscribe_after_the_last_unsubscribe_needs_a_place, setup, teardown),
#if PUBNUB_ENABLE_PRESENCE
        cmocka_unit_test_setup_teardown(
            call_that_only_presence_cannot_take_changes_nothing, setup, teardown),
#endif
        cmocka_unit_test_setup_teardown(
            answer_that_finds_a_full_queue_is_reported, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
