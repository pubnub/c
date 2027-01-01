/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/* A subscribe request that cannot be sent is reported like a failed one. */

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* cmocka must come after the std headers. */
#include <cmocka.h>

#include "pubnub/client.h"
#include "pubnub/error.h"
#include "pubnub/features/publish.h"
#include "pubnub/features/subscribe.h"
#include "core/core_internal.h"

#define MAX_REQUESTS 32
#define MAX_STATUSES 16
#define NAMES_LEN    32
#define MAX_PUBLISHES \
    (PUBNUB_CFG_MAX_IN_FLIGHT_REQUESTS + PUBNUB_CFG_MAX_PENDING_REQUESTS)

#define BODY_HANDSHAKE "{\"t\":{\"t\":\"17000000000000001\",\"r\":4},\"m\":[]}"
#define BODY_OK        "{\"status\":200}"

/** What one subscribe request asked for. */
typedef struct sent_request {
    char channels[NAMES_LEN];
    char groups[NAMES_LEN];
} sent_request_t;

static sent_request_t s_sent[MAX_REQUESTS];
static int            s_sent_count;

static pubnub_subscribe_status_event_t s_statuses[MAX_STATUSES];
static int                             s_status_count;
/** What the app does in its status listener; may be NULL. */
static void (*s_app_on_status)(pubnub_subscribe_status_t status);

static uint64_t s_time_ms;
static int      s_live_allocations;
static int      s_out_of_memory;
/** Counts down to the one allocation that fails; 0 when none is to. */
static int s_allocations_to_failure;

static pn_pending_entry_t* s_taken_entries[PUBNUB_CFG_MAX_IN_FLIGHT_REQUESTS];
static int                 s_taken_entry_count;

static pubnub_context_t*     s_ctx;
static pubnub_subscription_t s_subs[2];
static int                   s_sub_count;

static void copy_view(char* out, pubnub_string_view_t view)
{
    assert_true(view.len < NAMES_LEN);
    memcpy(out, view.ptr, view.len);
    out[view.len] = '\0';
}

static const pubnub_kv_t* find_query(const pubnub_http_request_t* request,
                                     const char*                  key)
{
    size_t i;

    for (i = 0; i < request->query_param_count; i++) {
        const pubnub_kv_t* param = &request->query_params[i];

        if (strlen(key) == param->key.len
            && 0 == memcmp(key, param->key.ptr, param->key.len)) {
            return param;
        }
    }
    return NULL;
}

/** Answers handshakes and leaves at once; receives and publishes stay open. */
static pubnub_transport_handle_t* mock_send(pubnub_transport_provider_t* self,
                                            pubnub_http_request_t*  request,
                                            pubnub_http_response_t* response)
{
    static int         handle;
    const pubnub_kv_t* timetoken = find_query(request, "tt");
    const char*        body      = BODY_OK;

    (void)self;
    response->completion = PUBNUB_HTTP_PENDING;
    if (0 == strncmp("publish", request->path_segments[0].ptr, 7)) {
        return (pubnub_transport_handle_t*)&handle;
    }
    if (NULL != timetoken) {
        const pubnub_kv_t* groups = find_query(request, "channel-group");

        assert_true(s_sent_count < MAX_REQUESTS);
        copy_view(s_sent[s_sent_count].channels, request->path_segments[3]);
        if (NULL != groups) {
            copy_view(s_sent[s_sent_count].groups, groups->value);
        }
        s_sent_count++;

        if (1 != timetoken->value.len || '0' != timetoken->value.ptr[0]) {
            return (pubnub_transport_handle_t*)&handle;
        }
        body = BODY_HANDSHAKE;
    }

    response->completion  = PUBNUB_HTTP_COMPLETE;
    response->status_code = 200;
    response->body        = (const uint8_t*)body;
    response->body_len    = strlen(body);
    return (pubnub_transport_handle_t*)&handle;
}

static int mock_poll(pubnub_transport_provider_t* self, uint32_t timeout_ms)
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

static void* mock_alloc(pubnub_allocator_provider_t* self, size_t size, size_t align)
{
    void* ptr;

    (void)self;
    (void)align;
    if (s_out_of_memory
        || (s_allocations_to_failure > 0 && 0 == --s_allocations_to_failure)) {
        return NULL;
    }
    ptr = malloc(size);
    s_live_allocations += (NULL != ptr);
    return ptr;
}

static void mock_free(pubnub_allocator_provider_t* self, void* ptr)
{
    (void)self;
    s_live_allocations -= (NULL != ptr);
    free(ptr);
}

static pubnub_buffer_t mock_buf_acquire(pubnub_allocator_provider_t* self,
                                        pubnub_buf_purpose_t         purpose)
{
    pubnub_buffer_t buf = {0};

    buf.data    = (uint8_t*)mock_alloc(self, 4096, 1);
    buf.cap     = (NULL != buf.data) ? 4096 : 0;
    buf.purpose = purpose;
    return buf;
}

static void mock_buf_release(pubnub_allocator_provider_t* self, pubnub_buffer_t* buf)
{
    mock_free(self, buf->data);
    buf->data = NULL;
    buf->cap  = 0;
}

static pubnub_allocator_provider_t s_allocator = {
    .alloc       = mock_alloc,
    .free        = mock_free,
    .buf_acquire = mock_buf_acquire,
    .buf_release = mock_buf_release,
};

static pubnub_milliseconds_t mock_clock(pubnub_platform_provider_t* self)
{
    (void)self;
    return s_time_ms;
}

static void mock_sleep(pubnub_platform_provider_t* self, uint32_t ms)
{
    (void)self;
    s_time_ms += ms;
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
    s_statuses[s_status_count++] = *event;
    if (NULL != s_app_on_status) {
        s_app_on_status(event->status);
    }
}

static void start_client(const char* filter_expression)
{
    pubnub_config_t             cfg      = pubnub_config_defaults();
    pubnub_subscribe_listener_t listener = {.on_status = on_status};

    cfg.subscribe_key     = "sub-test";
    cfg.publish_key       = "pub-test";
    cfg.user_id           = "test-user";
    cfg.filter_expression = filter_expression;
    cfg.allocator         = &s_allocator;
    cfg.transport         = &s_transport;
    cfg.serialization     = pn_serialization_default();
    cfg.platform          = &s_platform;

    s_ctx = (pubnub_context_t*)calloc(1, pubnub_context_size());
    assert_non_null(s_ctx);
    assert_int_equal(PUBNUB_OK, pubnub_init(s_ctx, &cfg));
    assert_true(PUBNUB_LISTENER_HANDLE_INVALID
                != pubnub_add_listener(s_ctx, &listener));
}

static void subscribe(pubnub_entity_t entity)
{
    pubnub_subscription_t sub = pubnub_subscription_create(entity, NULL);

    pubnub_entity_destroy(entity);
    assert_true(PUBNUB_SUBSCRIPTION_INVALID != sub);
    s_subs[s_sub_count++] = sub;
    assert_int_equal(PUBNUB_OK, pubnub_subscription_subscribe(sub));
}

static void tick(void)
{
    s_time_ms += 100;
    (void)pubnub_process(s_ctx);
}

/** Lets a minute pass, far longer than any retry delay. */
static void settle(void)
{
    int i;

    for (i = 0; i < 600; i++) {
        tick();
    }
}

static void assert_status(int index, pubnub_subscribe_status_t status, pubnub_res_t reason)
{
    assert_true(index < s_status_count);
    assert_int_equal(status, s_statuses[index].status);
    assert_int_equal(reason, s_statuses[index].reason);
}

static void assert_sent(int index, const char* channels, const char* groups)
{
    assert_true(index < s_sent_count);
    assert_string_equal(channels, s_sent[index].channels);
    assert_string_equal(groups, s_sent[index].groups);
}

/** The app reconnects after the cause has passed: one handshake, one receive. */
static void assert_reconnect_connects(const char* channels, const char* groups)
{
    const int sent     = s_sent_count;
    const int statuses = s_status_count;

    assert_int_equal(PUBNUB_OK, pubnub_subscribe_reconnect(s_ctx));
    settle();
    assert_int_equal(statuses + 1, s_status_count);
    assert_status(statuses, PUBNUB_SUBSCRIBE_STATUS_CONNECTED, PUBNUB_OK);
    assert_int_equal(sent + 2, s_sent_count);
    assert_sent(sent, channels, groups);
    assert_sent(sent + 1, channels, groups);
}

/** Takes every free entry for preparing a request. */
static void take_entries(void)
{
    pn_pending_entry_t* entry;

    while (NULL != (entry = pn_prep_acquire(s_ctx))) {
        s_taken_entries[s_taken_entry_count++] = entry;
    }
}

static void give_entries_back(void)
{
    while (s_taken_entry_count > 0) {
        pn_prep_release(s_ctx, s_taken_entries[--s_taken_entry_count]);
    }
}

static void stop_client(void)
{
    take_entries();
    assert_int_equal(PUBNUB_CFG_MAX_IN_FLIGHT_REQUESTS, s_taken_entry_count);
    give_entries_back();

    while (s_sub_count > 0) {
        pubnub_subscription_destroy(s_subs[--s_sub_count]);
    }
    pubnub_deinit(s_ctx);
    free(s_ctx);
    s_ctx = NULL;
    assert_int_equal(0, s_live_allocations);
}

static int setup(void** state)
{
    (void)state;
    memset(s_sent, 0, sizeof(s_sent));
    memset(s_statuses, 0, sizeof(s_statuses));
    s_sent_count             = 0;
    s_status_count           = 0;
    s_time_ms                = 1000;
    s_live_allocations       = 0;
    s_out_of_memory          = 0;
    s_allocations_to_failure = 0;
    s_taken_entry_count      = 0;
    s_app_on_status          = NULL;
    s_ctx                    = NULL;
    s_sub_count              = 0;
    return 0;
}

static int teardown(void** state)
{
    (void)state;
    stop_client();
    return 0;
}

/** Each attempt fails once, and the next one waits for the app. */
static void filter_that_is_too_long_fails_each_attempt_once(void** state)
{
    static char filter[PUBNUB_CFG_HTTP_SCRATCH_SIZE + 1];
    int         attempt;

    (void)state;
    memset(filter, 'a', sizeof(filter) - 1);
    start_client(filter);
    subscribe(pubnub_channel(s_ctx, "ch1"));

    for (attempt = 1; attempt <= 3; attempt++) {
        settle();
        assert_int_equal(attempt, s_status_count);
        assert_status(attempt - 1,
                      PUBNUB_SUBSCRIBE_STATUS_CONNECTION_ERROR,
                      PUBNUB_ERR_BUFFER_TOO_SMALL);
        assert_int_equal(PUBNUB_OK, pubnub_subscribe_reconnect(s_ctx));
    }
    assert_int_equal(0, s_sent_count);
}

static void reconnect_on_failure(pubnub_subscribe_status_t status)
{
    assert_int_equal(PUBNUB_SUBSCRIBE_STATUS_CONNECTION_ERROR, status);
    assert_int_equal(PUBNUB_OK, pubnub_subscribe_reconnect(s_ctx));
}

/** An app that reconnects at once must get control back between attempts. */
static void reconnecting_in_the_listener_is_tried_once_per_tick(void** state)
{
    static char filter[PUBNUB_CFG_HTTP_SCRATCH_SIZE + 1];
    int         ticks;

    (void)state;
    memset(filter, 'a', sizeof(filter) - 1);
    start_client(filter);
    s_app_on_status = reconnect_on_failure;
    subscribe(pubnub_channel(s_ctx, "ch1"));

    for (ticks = 1; ticks <= 3; ticks++) {
        tick();
        assert_int_equal(ticks, s_status_count);
    }
    assert_int_equal(0, s_sent_count);
}

static void tick_without_memory(void)
{
    s_out_of_memory = 1;
    tick();
    s_out_of_memory = 0;
}

static void first_subscribe_without_memory_fails_until_reconnect(void** state)
{
    (void)state;
    start_client(NULL);
    subscribe(pubnub_channel(s_ctx, "ch1"));
    subscribe(pubnub_channel_group(s_ctx, "gr1"));

    tick_without_memory();
    settle();
    assert_int_equal(1, s_status_count);
    assert_status(
        0, PUBNUB_SUBSCRIBE_STATUS_CONNECTION_ERROR, PUBNUB_ERR_OUT_OF_MEMORY);
    assert_int_equal(0, s_sent_count);

    assert_reconnect_connects("ch1", "gr1");
}

static void second_channel_without_memory_fails_until_reconnect(void** state)
{
    (void)state;
    start_client(NULL);
    subscribe(pubnub_channel(s_ctx, "ch1"));
    settle();
    assert_int_equal(1, s_status_count);
    assert_status(0, PUBNUB_SUBSCRIBE_STATUS_CONNECTED, PUBNUB_OK);
    assert_int_equal(2, s_sent_count);

    subscribe(pubnub_channel(s_ctx, "ch2"));
    tick_without_memory();
    settle();
    assert_int_equal(3, s_status_count);
    assert_status(1, PUBNUB_SUBSCRIBE_STATUS_SUBSCRIPTION_CHANGED, PUBNUB_OK);
    assert_status(2,
                  PUBNUB_SUBSCRIBE_STATUS_DISCONNECTED_UNEXPECTEDLY,
                  PUBNUB_ERR_OUT_OF_MEMORY);
    assert_int_equal(2, s_sent_count);

    assert_reconnect_connects("ch1,ch2", "");
}

/** Whichever allocation fails, no request goes out without the channel or the
 * group, and the app is told when none goes out. */
static void no_failed_allocation_shortens_or_loses_a_request(void** state)
{
    int unsent = 0;
    int nth    = 0;
    int reached;

    do {
        int i;

        (void)setup(state);
        start_client(NULL);
        subscribe(pubnub_channel(s_ctx, "ch1"));
        subscribe(pubnub_channel_group(s_ctx, "gr1"));

        s_allocations_to_failure = ++nth;
        tick();
        reached                  = (0 == s_allocations_to_failure);
        s_allocations_to_failure = 0;
        settle();

        for (i = 0; i < s_sent_count; i++) {
            assert_sent(i, "ch1", "gr1");
        }
        if (0 == s_sent_count) {
            unsent++;
            assert_int_equal(1, s_status_count);
            assert_status(0,
                          PUBNUB_SUBSCRIBE_STATUS_CONNECTION_ERROR,
                          PUBNUB_ERR_OUT_OF_MEMORY);
            assert_reconnect_connects("ch1", "gr1");
        }
        stop_client();
    } while (reached);

    assert_true(unsent > 0);
}

static void first_subscribe_without_free_entry_fails_until_reconnect(void** state)
{
    (void)state;
    start_client(NULL);
    subscribe(pubnub_channel(s_ctx, "ch1"));

    take_entries();
    tick();
    give_entries_back();
    settle();
    assert_int_equal(1, s_status_count);
    assert_status(0, PUBNUB_SUBSCRIBE_STATUS_CONNECTION_ERROR, PUBNUB_ERR_QUEUE_FULL);
    assert_int_equal(0, s_sent_count);

    assert_reconnect_connects("ch1", "");
}

static void second_channel_without_free_entry_fails_until_reconnect(void** state)
{
    (void)state;
    start_client(NULL);
    subscribe(pubnub_channel(s_ctx, "ch1"));
    settle();
    assert_int_equal(1, s_status_count);

    subscribe(pubnub_channel(s_ctx, "ch2"));
    take_entries();
    tick();
    give_entries_back();
    settle();
    assert_int_equal(3, s_status_count);
    assert_status(1, PUBNUB_SUBSCRIBE_STATUS_SUBSCRIPTION_CHANGED, PUBNUB_OK);
    assert_status(2,
                  PUBNUB_SUBSCRIBE_STATUS_DISCONNECTED_UNEXPECTEDLY,
                  PUBNUB_ERR_QUEUE_FULL);
    assert_int_equal(2, s_sent_count);

    assert_reconnect_connects("ch1,ch2", "");
}

#if PUBNUB_ENABLE_PUBLISH
static void subscribe_behind_too_many_requests_fails_until_reconnect(void** state)
{
    const pubnub_publish_opts_t opts = {.channel = "other", .message = "1"};
    pubnub_future_t             publishes[MAX_PUBLISHES];
    int                         i;

    (void)state;
    start_client(NULL);
    for (i = 0; i < MAX_PUBLISHES; i++) {
        publishes[i] = pubnub_publish(s_ctx, &opts);
        assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(publishes[i]));
    }

    subscribe(pubnub_channel(s_ctx, "ch1"));
    tick();
    assert_int_equal(1, s_status_count);
    assert_status(0, PUBNUB_SUBSCRIBE_STATUS_CONNECTION_ERROR, PUBNUB_ERR_QUEUE_FULL);
    assert_int_equal(0, s_sent_count);

    for (i = 0; i < MAX_PUBLISHES; i++) {
        (void)pubnub_future_cancel(publishes[i]);
    }
    tick();
    for (i = 0; i < MAX_PUBLISHES; i++) {
        pubnub_future_release(publishes[i]);
    }
    assert_reconnect_connects("ch1", "");
}
#endif

/** Leaves the receive without an entry, and only the receive. */
static void subscribe_to_second_channel_on_connected(pubnub_subscribe_status_t status)
{
    if (PUBNUB_SUBSCRIBE_STATUS_CONNECTED == status) {
        subscribe(pubnub_channel(s_ctx, "ch2"));
        take_entries();
    } else {
        give_entries_back();
    }
}

/** The request for the second channel replaces the one that was not sent. */
static void failure_is_void_once_a_newer_request_was_sent(void** state)
{
    (void)state;
    start_client(NULL);
    s_app_on_status = subscribe_to_second_channel_on_connected;
    subscribe(pubnub_channel(s_ctx, "ch1"));
    settle();

    assert_int_equal(2, s_status_count);
    assert_status(0, PUBNUB_SUBSCRIBE_STATUS_CONNECTED, PUBNUB_OK);
    assert_status(1, PUBNUB_SUBSCRIBE_STATUS_SUBSCRIPTION_CHANGED, PUBNUB_OK);
    assert_int_equal(2, s_sent_count);
    assert_sent(1, "ch1,ch2", "");
    assert_int_equal(PUBNUB_SUBSCRIBE_CONNECTED, pubnub_subscribe_state(s_ctx));
}

static void unsubscribe_on_connected(pubnub_subscribe_status_t status)
{
    if (PUBNUB_SUBSCRIBE_STATUS_CONNECTED == status) {
        assert_int_equal(PUBNUB_OK, pubnub_subscription_unsubscribe(s_subs[0]));
    }
}

static void unsubscribing_on_connected_is_no_failure(void** state)
{
    (void)state;
    start_client(NULL);
    s_app_on_status = unsubscribe_on_connected;
    subscribe(pubnub_channel(s_ctx, "ch1"));
    settle();

    assert_int_equal(2, s_status_count);
    assert_status(0, PUBNUB_SUBSCRIBE_STATUS_CONNECTED, PUBNUB_OK);
    assert_status(1, PUBNUB_SUBSCRIBE_STATUS_DISCONNECTED, PUBNUB_OK);
    assert_int_equal(1, s_sent_count);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(
            filter_that_is_too_long_fails_each_attempt_once, setup, teardown),
        cmocka_unit_test_setup_teardown(
            reconnecting_in_the_listener_is_tried_once_per_tick, setup, teardown),
        cmocka_unit_test_setup_teardown(
            first_subscribe_without_memory_fails_until_reconnect, setup, teardown),
        cmocka_unit_test_setup_teardown(
            second_channel_without_memory_fails_until_reconnect, setup, teardown),
        cmocka_unit_test(no_failed_allocation_shortens_or_loses_a_request),
        cmocka_unit_test_setup_teardown(
            first_subscribe_without_free_entry_fails_until_reconnect, setup, teardown),
        cmocka_unit_test_setup_teardown(
            second_channel_without_free_entry_fails_until_reconnect, setup, teardown),
#if PUBNUB_ENABLE_PUBLISH
        cmocka_unit_test_setup_teardown(
            subscribe_behind_too_many_requests_fails_until_reconnect, setup, teardown),
#endif
        cmocka_unit_test_setup_teardown(
            failure_is_void_once_a_newer_request_was_sent, setup, teardown),
        cmocka_unit_test_setup_teardown(
            unsubscribing_on_connected_is_no_failure, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
