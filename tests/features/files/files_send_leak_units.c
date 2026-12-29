/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* cmocka must come after the std headers. */
#include <cmocka.h>

#include "pubnub/client.h"
#include "pubnub/config.h"
#include "pubnub/error.h"
#include "pubnub/features/files.h"
#include "pubnub/future.h"
#include "pubnub/providers/allocator.h"
#include "pubnub/providers/serialization.h"
#include "pubnub/providers/transport.h"
#include "pubnub/providers/transport_types.h"

#include "core/core_internal.h"
#include "core/runtime/request_internal.h"
#include "core/runtime/request_pool_internal.h"
#include "features/files/files_internal.h"
#include "providers/provider_internal.h"
#include "pubnub/response.h"
#include "support/test_allocator.h"

/* Drives the real send_file state machine (generate-url, upload, publish)
 * over a scripted transport and asserts that every parse tree and every
 * allocator block handed out during a send is returned, on success and on
 * each failure step. */

#define PN_TEST_SLOT_OF(request) \
    ((pn_request_t*)((char*)(request) - offsetof(pn_request_t, http_request)))

/* Enough for one first step per pool slot plus the steps of a few sends. */
#define MAX_CAPTURES 40
#define MAX_TREES    64
#define MAX_STEPS    3

typedef struct capture {
    pubnub_http_response_t* response;
} capture_t;

static int       s_send_count;
static capture_t s_captures[MAX_CAPTURES];
static int       s_handles[MAX_CAPTURES];
static int       s_cancels[MAX_CAPTURES];
static uint16_t  s_send_stamp[MAX_CAPTURES];
static char      s_send_host[MAX_CAPTURES][64];

/* When >= 0, the send with this index and every later one is refused. */
static int s_fail_send_from = -1;

typedef void (*send_hook_fn)(int send_index);

static send_hook_fn s_send_hook;

static pubnub_transport_handle_t* script_send(pubnub_transport_provider_t* self,
                                              pubnub_http_request_t*  request,
                                              pubnub_http_response_t* response)
{
    (void)self;
    if (s_send_count >= MAX_CAPTURES) {
        return NULL;
    }
    if (s_fail_send_from >= 0 && s_send_count >= s_fail_send_from) {
        /* Transport contract: a refused send reports the error itself. */
        response->completion      = PUBNUB_HTTP_ERROR;
        response->transport_error = PUBNUB_ERR_TRANSPORT;
        return NULL;
    }
    s_captures[s_send_count].response = response;
    s_send_stamp[s_send_count] = PN_TEST_SLOT_OF(request)->origin_generation;
    if (NULL != request->host) {
        size_t n = strlen(request->host);

        if (n >= sizeof(s_send_host[0])) {
            n = sizeof(s_send_host[0]) - 1;
        }
        memcpy(s_send_host[s_send_count], request->host, n);
    }
    s_send_count++;
    if (NULL != s_send_hook) {
        s_send_hook(s_send_count - 1);
    }
    return (pubnub_transport_handle_t*)&s_handles[s_send_count - 1];
}

static int script_poll(pubnub_transport_provider_t* self, unsigned int timeout_ms)
{
    (void)self;
    (void)timeout_ms;
    return 0;
}

/* One-shot, cleared before it runs: the cancel of a finished step happens in
 * the step's completion callback, while the slot is COMPLETING. */
static void (*s_cancel_hook)(void);

static void script_cancel(pubnub_transport_provider_t* self,
                          pubnub_transport_handle_t*   handle)
{
    int* h = (int*)handle;

    (void)self;
    assert_true(h >= &s_handles[0] && h < &s_handles[MAX_CAPTURES]);
    s_cancels[h - &s_handles[0]]++;
    if (NULL != s_cancel_hook) {
        void (*hook)(void) = s_cancel_hook;

        s_cancel_hook = NULL;
        hook();
    }
}

static pubnub_transport_provider_t s_transport = {
    .send   = script_send,
    .poll   = script_poll,
    .cancel = script_cancel,
};

typedef struct tracked_serial {
    pubnub_serialization_provider_t  base;
    pubnub_serialization_provider_t* real;
    pubnub_json_value_t*             live[MAX_TREES];
    int                              live_count;
    pubnub_json_value_t*             dead[MAX_TREES];
    int                              dead_count;
    int                              parsed;
    int                              fail_parse_at;
    int                              parse_calls;
} tracked_serial_t;

static tracked_serial_t s_serial;
static tracked_serial_t s_serial_b;

static int tracked_init(pubnub_serialization_provider_t* self,
                        const pubnub_provider_deps_t*    deps)
{
    tracked_serial_t* t = (tracked_serial_t*)self;

    return t->real->init(t->real, deps);
}

static void tracked_deinit(pubnub_serialization_provider_t* self)
{
    tracked_serial_t* t = (tracked_serial_t*)self;

    t->real->deinit(t->real);
}

static pubnub_json_value_t* tracked_parse(pubnub_serialization_provider_t* self,
                                          const uint8_t*                   data,
                                          size_t                           len)
{
    tracked_serial_t*    t = (tracked_serial_t*)self;
    pubnub_json_value_t* tree;
    int                  i;

    if (0 != t->fail_parse_at && ++t->parse_calls >= t->fail_parse_at) {
        return NULL;
    }
    tree = t->real->parse(t->real, data, len);
    if (NULL != tree) {
        assert_true(t->live_count < MAX_TREES);
        t->live[t->live_count++] = tree;
        for (i = 0; i < t->dead_count; ++i) {
            if (t->dead[i] == tree) {
                t->dead[i] = t->dead[--t->dead_count];
                break;
            }
        }
        t->parsed++;
    }
    return tree;
}

static void tracked_destroy(pubnub_serialization_provider_t* self,
                            pubnub_json_value_t*             tree)
{
    tracked_serial_t* t = (tracked_serial_t*)self;
    int               i;

    for (i = 0; i < t->live_count; ++i) {
        if (t->live[i] == tree) {
            t->live[i] = t->live[--t->live_count];
            if (t->dead_count == MAX_TREES) {
                memmove(&t->dead[0],
                        &t->dead[1],
                        (MAX_TREES - 1) * sizeof(t->dead[0]));
                t->dead_count--;
            }
            t->dead[t->dead_count++] = tree;
            t->real->value_destroy(t->real, tree);
            return;
        }
    }
    /* Trees built by the SDK (not parsed) are destroyed here too; only a
     * second destroy of a parsed tree is a defect. */
    for (i = 0; i < t->dead_count; ++i) {
        if (t->dead[i] == tree) {
            fail_msg("value_destroy on an already destroyed parsed tree");
        }
    }
    t->real->value_destroy(t->real, tree);
}

static int s_alloc_live;

typedef void (*alloc_hook_fn)(void);

/* One-shot callback run on the next allocation; cleared before it runs. */
static alloc_hook_fn s_alloc_hook;

static void* counting_alloc(struct pubnub_allocator_provider* self,
                            size_t                            size,
                            size_t                            align)
{
    void* p;

    if (NULL != s_alloc_hook) {
        alloc_hook_fn hook = s_alloc_hook;

        s_alloc_hook = NULL;
        hook();
    }
    p = pn_test_allocator()->alloc(self, size, align);

    if (NULL != p) {
        s_alloc_live++;
    }
    return p;
}

static void* counting_realloc(struct pubnub_allocator_provider* self,
                              void*                             ptr,
                              size_t                            old_size,
                              size_t                            new_size,
                              size_t                            align)
{
    void* p = pn_test_allocator()->realloc(self, ptr, old_size, new_size, align);

    if (NULL == ptr && NULL != p) {
        s_alloc_live++;
    } else if (NULL != ptr && 0 == new_size) {
        s_alloc_live--;
    }
    return p;
}

static void counting_free(struct pubnub_allocator_provider* self, void* ptr)
{
    if (NULL != ptr) {
        s_alloc_live--;
    }
    pn_test_allocator()->free(self, ptr);
}

static pubnub_buffer_t counting_buf_acquire(struct pubnub_allocator_provider* self,
                                            pubnub_buf_purpose_t purpose)
{
    pubnub_buffer_t b = pn_test_allocator()->buf_acquire(self, purpose);

    if (NULL != b.data) {
        s_alloc_live++;
    }
    return b;
}

static void counting_buf_release(struct pubnub_allocator_provider* self,
                                 pubnub_buffer_t*                  buf)
{
    if (NULL != buf && NULL != buf->data) {
        s_alloc_live--;
    }
    pn_test_allocator()->buf_release(self, buf);
}

static pubnub_allocator_provider_t s_allocator;

typedef struct step {
    int         status;
    const char* body;
} step_t;

static const char k_generate_ok[] =
    "{\"status\":200,\"data\":{\"id\":\"file-id-1\",\"name\":\"a.txt\"},"
    "\"file_upload_request\":{\"url\":\"https://bucket.s3.amazonaws.com/\","
    "\"method\":\"POST\",\"expiration_date\":\"2030-01-01T00:00:00Z\","
    "\"form_fields\":[{\"key\":\"key\",\"value\":\"abc\"},"
    "{\"key\":\"Policy\",\"value\":\"xyz\"}]}}";
static const char k_generate_plain_http_url[] =
    "{\"status\":200,\"data\":{\"id\":\"file-id-1\",\"name\":\"a.txt\"},"
    "\"file_upload_request\":{\"url\":\"ftp://bucket/\","
    "\"form_fields\":[{\"key\":\"key\",\"value\":\"abc\"}]}}";
static const char k_generate_bad_shape[] = "{\"status\":200,\"data\":{}}";
static const char k_generate_403[] =
    "{\"error\":true,\"status\":403,\"message\":\"Forbidden\"}";
static const char k_s3_403[] =
    "<Error><Code>AccessDenied</Code><Message>denied</Message></Error>";
static const char k_publish_ok[]  = "[1,\"Sent\",\"17000000000000000\"]";
static const char k_publish_500[] = "{\"error\":true,\"status\":500,"
                                    "\"message\":\"boom\"}";

#define TRK_REAL(self) (((tracked_serial_t*)(self))->real)

static int s_reuse_hits;

/* Allocators reuse freed addresses: a tree the SDK builds through the
 * forwarded constructors can land on the address of an earlier destroyed
 * parsed tree, so a constructed address stops being "dead". */
static pubnub_json_value_t* tracked_note(pubnub_serialization_provider_t* self,
                                         pubnub_json_value_t* created)
{
    tracked_serial_t* t = (tracked_serial_t*)self;
    int               i;

    for (i = 0; NULL != created && i < t->dead_count; ++i) {
        if (t->dead[i] == created) {
            t->dead[i] = t->dead[--t->dead_count];
            s_reuse_hits++;
            break;
        }
    }
    return created;
}

/* Stateful providers cast `self` to their own struct, so every entry that
 * takes `self` must be forwarded with the real provider as `self`. */
static pubnub_res_t tracked_serialize(pubnub_serialization_provider_t* self,
                                      const pubnub_json_value_t*       value,
                                      uint8_t*                         buf,
                                      size_t                           buf_len,
                                      size_t*                          out_len)
{
    return TRK_REAL(self)->serialize(TRK_REAL(self), value, buf, buf_len, out_len);
}

static pubnub_json_value_t* tracked_create_object(pubnub_serialization_provider_t* self)
{
    return tracked_note(self, TRK_REAL(self)->value_create_object(TRK_REAL(self)));
}

static pubnub_json_value_t* tracked_create_array(pubnub_serialization_provider_t* self)
{
    return tracked_note(self, TRK_REAL(self)->value_create_array(TRK_REAL(self)));
}

static pubnub_json_value_t* tracked_create_null(pubnub_serialization_provider_t* self)
{
    return tracked_note(self, TRK_REAL(self)->value_create_null(TRK_REAL(self)));
}

static pubnub_json_value_t* tracked_create_bool(pubnub_serialization_provider_t* self,
                                                int truthy)
{
    return tracked_note(
        self, TRK_REAL(self)->value_create_bool(TRK_REAL(self), truthy));
}

static pubnub_json_value_t* tracked_create_int(pubnub_serialization_provider_t* self,
                                               int v)
{
    return tracked_note(self, TRK_REAL(self)->value_create_int(TRK_REAL(self), v));
}

static pubnub_json_value_t* tracked_create_double(pubnub_serialization_provider_t* self,
                                                  double v)
{
    return tracked_note(self,
                        TRK_REAL(self)->value_create_double(TRK_REAL(self), v));
}

static pubnub_json_value_t* tracked_create_string(pubnub_serialization_provider_t* self,
                                                  const char* str,
                                                  size_t      len)
{
    return tracked_note(
        self, TRK_REAL(self)->value_create_string(TRK_REAL(self), str, len));
}

static pubnub_json_value_t*
tracked_create_string_view(pubnub_serialization_provider_t* self,
                           const char*                      str,
                           size_t                           len)
{
    return tracked_note(
        self, TRK_REAL(self)->value_create_string_view(TRK_REAL(self), str, len));
}

static pubnub_json_value_t* tracked_create_raw(pubnub_serialization_provider_t* self,
                                               const uint8_t* bytes,
                                               size_t         len)
{
    return tracked_note(
        self, TRK_REAL(self)->value_create_raw(TRK_REAL(self), bytes, len));
}

static pubnub_res_t tracked_object_set(pubnub_serialization_provider_t* self,
                                       pubnub_json_value_t*             obj,
                                       const char*                      key,
                                       size_t                           key_len,
                                       pubnub_json_value_t*             child)
{
    return TRK_REAL(self)->object_set(TRK_REAL(self), obj, key, key_len, child);
}

static pubnub_res_t tracked_array_append(pubnub_serialization_provider_t* self,
                                         pubnub_json_value_t*             arr,
                                         pubnub_json_value_t*             item)
{
    return TRK_REAL(self)->array_append(TRK_REAL(self), arr, item);
}

static pubnub_res_t tracked_object_remove(pubnub_serialization_provider_t* self,
                                          pubnub_json_value_t*             obj,
                                          const char*                      key,
                                          size_t key_len)
{
    return TRK_REAL(self)->object_remove(TRK_REAL(self), obj, key, key_len);
}

static pubnub_res_t tracked_array_remove(pubnub_serialization_provider_t* self,
                                         pubnub_json_value_t*             arr,
                                         size_t                           index)
{
    return TRK_REAL(self)->array_remove(TRK_REAL(self), arr, index);
}

static pubnub_res_t tracked_object_reserve(pubnub_serialization_provider_t* self,
                                           pubnub_json_value_t* obj,
                                           size_t               n)
{
    return TRK_REAL(self)->object_reserve(TRK_REAL(self), obj, n);
}

static pubnub_res_t tracked_array_reserve(pubnub_serialization_provider_t* self,
                                          pubnub_json_value_t*             arr,
                                          size_t                           n)
{
    return TRK_REAL(self)->array_reserve(TRK_REAL(self), arr, n);
}

static void setup_tracked(tracked_serial_t* t, pubnub_serialization_provider_t* real)
{
    memset(t, 0, sizeof(*t));
    t->base               = *real;
    t->real               = real;
    t->base.parse         = tracked_parse;
    t->base.value_destroy = tracked_destroy;
    if (NULL != real->serialize) {
        t->base.serialize = tracked_serialize;
    }
    if (NULL != real->value_create_object) {
        t->base.value_create_object = tracked_create_object;
    }
    if (NULL != real->value_create_array) {
        t->base.value_create_array = tracked_create_array;
    }
    if (NULL != real->value_create_null) {
        t->base.value_create_null = tracked_create_null;
    }
    if (NULL != real->value_create_bool) {
        t->base.value_create_bool = tracked_create_bool;
    }
    if (NULL != real->value_create_int) {
        t->base.value_create_int = tracked_create_int;
    }
    if (NULL != real->value_create_double) {
        t->base.value_create_double = tracked_create_double;
    }
    if (NULL != real->value_create_string) {
        t->base.value_create_string = tracked_create_string;
    }
    if (NULL != real->value_create_string_view) {
        t->base.value_create_string_view = tracked_create_string_view;
    }
    if (NULL != real->value_create_raw) {
        t->base.value_create_raw = tracked_create_raw;
    }
    if (NULL != real->object_set) {
        t->base.object_set = tracked_object_set;
    }
    if (NULL != real->array_append) {
        t->base.array_append = tracked_array_append;
    }
    if (NULL != real->object_remove) {
        t->base.object_remove = tracked_object_remove;
    }
    if (NULL != real->array_remove) {
        t->base.array_remove = tracked_array_remove;
    }
    if (NULL != real->object_reserve) {
        t->base.object_reserve = tracked_object_reserve;
    }
    if (NULL != real->array_reserve) {
        t->base.array_reserve = tracked_array_reserve;
    }
    if (NULL != real->init) {
        t->base.init = tracked_init;
    }
    if (NULL != real->deinit) {
        t->base.deinit = tracked_deinit;
    }
}

static int group_setup(void** state)
{
    pubnub_serialization_provider_t* real = pn_serialization_default();

    (void)state;
    if (NULL == real) {
        print_error("no default serialization provider\n");
        return -1;
    }
    setup_tracked(&s_serial, real);
    setup_tracked(&s_serial_b, real);

    s_allocator             = *pn_test_allocator();
    s_allocator.alloc       = counting_alloc;
    s_allocator.realloc     = counting_realloc;
    s_allocator.free        = counting_free;
    s_allocator.buf_acquire = counting_buf_acquire;
    s_allocator.buf_release = counting_buf_release;
    return 0;
}

typedef void (*before_step_fn)(pubnub_context_t* ctx, int step);
typedef void (*before_release_fn)(pubnub_future_t fut);

static pubnub_context_t* s_origin_ctx;
static before_step_fn    s_before_step;
static before_release_fn s_before_release;

/* Cooperative platform: pubnub_async finds no thread to start, so the test
 * pump (pubnub_process) stays the only thread that completes requests. */
static pubnub_platform_provider_t  s_coop_platform;
static pubnub_platform_provider_t* s_platform_override;

static pubnub_context_t* make_ctx_ex(int retry)
{
    pubnub_config_t cfg = pubnub_config_defaults();

    if (NULL != s_platform_override) {
        cfg.platform = s_platform_override;
    }
    s_cancel_hook    = NULL;
    s_fail_send_from = -1;

    cfg.subscribe_key = "sub-test";
    cfg.publish_key   = "pub-test";
    cfg.user_id       = "tester";
    cfg.transport     = &s_transport;
    cfg.serialization = &s_serial.base;
    cfg.allocator     = &s_allocator;
    if (retry) {
        cfg.retry_configuration.policy             = PUBNUB_RETRY_LINEAR;
        cfg.retry_configuration.excluded_endpoints = 0;
        cfg.retry_configuration.delay_ms           = 2000;
        cfg.retry_configuration.maximum_delay_ms   = 2000;
        cfg.retry_configuration.maximum_retry      = 2;
    }

    s_send_hook            = NULL;
    s_alloc_hook           = NULL;
    s_serial.live_count    = 0;
    s_serial.dead_count    = 0;
    s_serial.parsed        = 0;
    s_serial.fail_parse_at = 0;
    s_serial.parse_calls   = 0;
    s_serial_b.live_count  = 0;
    s_serial_b.dead_count  = 0;
    s_serial_b.parsed      = 0;
    s_alloc_live           = 0;
    s_before_step          = NULL;
    s_before_release       = NULL;
    return pubnub_create(&cfg);
}

static pubnub_context_t* make_ctx(void)
{
    return make_ctx_ex(0);
}

static pubnub_future_t start_send_file(pubnub_context_t* ctx)
{
    static const uint8_t    data[] = "hello world";
    pubnub_send_file_opts_t opts   = PUBNUB_SEND_FILE_OPTS_INIT;

    opts.channel   = "my-channel";
    opts.file_name = "a.txt";
    opts.data      = data;
    opts.data_len  = sizeof(data) - 1;

    s_send_count = 0;
    memset(s_captures, 0, sizeof(s_captures));
    memset(s_cancels, 0, sizeof(s_cancels));
    memset(s_send_stamp, 0, sizeof(s_send_stamp));
    memset(s_send_host, 0, sizeof(s_send_host));

    return pubnub_send_file(ctx, &opts);
}

/* Answers the request sent as step @p index and runs one tick. */
static void complete_step(pubnub_context_t* ctx, int index, const step_t* step)
{
    pubnub_http_response_t* resp;

    assert_true(s_send_count > index);
    resp = s_captures[index].response;
    assert_non_null(resp);
    resp->body        = (const uint8_t*)step->body;
    resp->body_len    = (NULL != step->body) ? strlen(step->body) : 0;
    resp->status_code = step->status;
    resp->completion  = PUBNUB_HTTP_COMPLETE;
    (void)pubnub_process(ctx);
}

/* Returns the final future status; releases the future. */
static pubnub_res_t run_send(pubnub_context_t* ctx,
                             const step_t*     steps,
                             int               nsteps,
                             char (*timetoken)[32])
{
    pubnub_future_t fut;
    pubnub_res_t    rc;
    int             i;

    fut = start_send_file(ctx);
    for (i = 0; i < nsteps; ++i) {
        if (NULL != s_before_step) {
            assert_true(s_send_count > i);
            s_before_step(ctx, i);
        }
        complete_step(ctx, i, &steps[i]);
    }
    assert_true(pubnub_future_is_ready(fut));
    rc = pubnub_future_status(fut);
    if (NULL != s_before_release) {
        s_before_release(fut);
    }
    if (NULL != timetoken) {
        pubnub_timetoken_t tt = pubnub_send_file_result(fut).timetoken;

        memset(*timetoken, 0, sizeof(*timetoken));
        if (NULL != tt.ptr && tt.len < sizeof(*timetoken)) {
            memcpy(*timetoken, tt.ptr, tt.len);
        }
    }
    pubnub_future_release(fut);
    return rc;
}

static void assert_balanced(int baseline_allocs)
{
    assert_int_equal(0, s_serial.live_count);
    assert_int_equal(0, s_serial_b.live_count);
    assert_int_equal(baseline_allocs, s_alloc_live);
}

static void send_success_repeated_leaves_nothing_live(void** state)
{
    pubnub_context_t* ctx;
    int               baseline;
    int               i;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    baseline = s_alloc_live;

    for (i = 0; i < 8; ++i) {
        const step_t steps[MAX_STEPS] = {
            {200, k_generate_ok},
            {204, NULL         },
            {200, k_publish_ok }
        };
        char tt[32] = {0};

        assert_int_equal(PUBNUB_OK, run_send(ctx, steps, MAX_STEPS, &tt));
        assert_string_equal("17000000000000000", tt);
        assert_balanced(baseline);
        /* One parse for generate-url plus one for publish. */
        assert_int_equal(2 * (i + 1), s_serial.parsed);
    }

    pubnub_destroy(ctx);
    assert_int_equal(0, s_serial.live_count);
    assert_int_equal(0, s_alloc_live);
}

static void send_fails_on_generate_server_error(void** state)
{
    pubnub_context_t* ctx;
    int               baseline;
    int               i;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    baseline = s_alloc_live;
    for (i = 0; i < 5; ++i) {
        const step_t steps[1] = {
            {403, k_generate_403}
        };

        assert_int_not_equal(PUBNUB_OK, run_send(ctx, steps, 1, NULL));
        assert_balanced(baseline);
    }
    pubnub_destroy(ctx);
    assert_int_equal(0, s_serial.live_count);
    assert_int_equal(0, s_alloc_live);
}

static void send_fails_on_generate_bad_shape(void** state)
{
    pubnub_context_t* ctx;
    int               baseline;
    int               i;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    baseline = s_alloc_live;
    for (i = 0; i < 5; ++i) {
        const step_t steps[1] = {
            {200, k_generate_bad_shape}
        };

        assert_int_not_equal(PUBNUB_OK, run_send(ctx, steps, 1, NULL));
        assert_balanced(baseline);
    }
    pubnub_destroy(ctx);
    assert_int_equal(0, s_serial.live_count);
    assert_int_equal(0, s_alloc_live);
}

static void send_fails_on_generate_parse_failure(void** state)
{
    pubnub_context_t* ctx;
    int               baseline;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    baseline = s_alloc_live;

    /* Nothing parses: shared cache is empty, the fallback parse fails too. */
    s_serial.fail_parse_at = 1;
    s_serial.parse_calls   = 0;
    {
        const step_t steps[1] = {
            {200, k_generate_ok}
        };

        assert_int_equal(PUBNUB_ERR_SERIALIZATION, run_send(ctx, steps, 1, NULL));
    }
    assert_balanced(baseline);

    /* Shared parse succeeds, the tree variant rejects the shape. */
    s_serial.fail_parse_at = 0;
    s_serial.parsed        = 0;
    {
        const step_t steps[1] = {
            {200, k_generate_bad_shape}
        };

        assert_int_equal(PUBNUB_ERR_SERIALIZATION, run_send(ctx, steps, 1, NULL));
    }
    assert_int_equal(1, s_serial.parsed);
    assert_balanced(baseline);

    pubnub_destroy(ctx);
    assert_int_equal(0, s_alloc_live);
}

static void send_fails_on_invalid_upload_url(void** state)
{
    pubnub_context_t* ctx;
    int               baseline;
    int               i;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    baseline = s_alloc_live;
    for (i = 0; i < 3; ++i) {
        const step_t steps[1] = {
            {200, k_generate_plain_http_url}
        };

        assert_int_not_equal(PUBNUB_OK, run_send(ctx, steps, 1, NULL));
        assert_balanced(baseline);
    }
    pubnub_destroy(ctx);
    assert_int_equal(0, s_serial.live_count);
    assert_int_equal(0, s_alloc_live);
}

static void send_fails_on_s3_rejection(void** state)
{
    pubnub_context_t* ctx;
    int               baseline;
    int               i;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    baseline = s_alloc_live;
    for (i = 0; i < 5; ++i) {
        const step_t steps[2] = {
            {200, k_generate_ok},
            {403, k_s3_403     }
        };

        assert_int_not_equal(PUBNUB_OK, run_send(ctx, steps, 2, NULL));
        assert_balanced(baseline);
    }
    pubnub_destroy(ctx);
    assert_int_equal(0, s_serial.live_count);
    assert_int_equal(0, s_alloc_live);
}

static void send_fails_on_publish_rejection(void** state)
{
    pubnub_context_t* ctx;
    int               baseline;
    int               i;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    baseline = s_alloc_live;
    for (i = 0; i < 5; ++i) {
        const step_t steps[MAX_STEPS] = {
            {200, k_generate_ok},
            {204, NULL         },
            {500, k_publish_500}
        };

        assert_int_not_equal(PUBNUB_OK, run_send(ctx, steps, MAX_STEPS, NULL));
        assert_balanced(baseline);
    }
    pubnub_destroy(ctx);
    assert_int_equal(0, s_serial.live_count);
    assert_int_equal(0, s_alloc_live);
}

static void mixed_failures_then_success_stay_balanced(void** state)
{
    pubnub_context_t* ctx;
    int               baseline;
    int               i;

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    baseline = s_alloc_live;
    for (i = 0; i < 3; ++i) {
        const step_t ok[MAX_STEPS] = {
            {200, k_generate_ok},
            {204, NULL         },
            {200, k_publish_ok }
        };
        const step_t bad[MAX_STEPS] = {
            {200, k_generate_ok},
            {204, NULL         },
            {500, k_publish_500}
        };

        assert_int_equal(PUBNUB_OK, run_send(ctx, ok, MAX_STEPS, NULL));
        assert_balanced(baseline);
        assert_int_not_equal(PUBNUB_OK, run_send(ctx, bad, MAX_STEPS, NULL));
        assert_balanced(baseline);
    }
    pubnub_destroy(ctx);
    assert_int_equal(0, s_serial.live_count);
    assert_int_equal(0, s_alloc_live);
}

static const char k_generate_bad_url_with_message[] =
    "{\"status\":200,\"message\":\"envelope-note\","
    "\"data\":{\"id\":\"file-id-1\",\"name\":\"a.txt\"},"
    "\"file_upload_request\":{\"url\":\"ftp://bucket/\","
    "\"form_fields\":[{\"key\":\"key\",\"value\":\"abc\"}]}}";

static int  s_env_checked;
static int  s_env_len;
static char s_env_text[64];

static void capture_envelope(pubnub_future_t fut)
{
    pubnub_string_view_t msg = pubnub_response_error_message(fut);

    (void)pubnub_response_status_code(fut);
    s_env_checked = 1;
    s_env_len     = (int)msg.len;
    memset(s_env_text, 0, sizeof(s_env_text));
    if (NULL != msg.ptr && msg.len < sizeof(s_env_text)) {
        memcpy(s_env_text, msg.ptr, msg.len);
    }
}

static void failure_after_shared_parse_keeps_error_envelope(void** state)
{
    pubnub_context_t* ctx;
    int               baseline;
    const step_t      steps[1] = {
        {200, k_generate_bad_url_with_message}
    };

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    baseline         = s_alloc_live;
    s_env_checked    = 0;
    s_before_release = capture_envelope;

    assert_int_not_equal(PUBNUB_OK, run_send(ctx, steps, 1, NULL));
    assert_true(s_env_checked);
    /* The slot tree must still be alive and readable after the failure. */
    assert_int_equal(1, s_serial.parsed);
    assert_string_equal("envelope-note", s_env_text);
    assert_balanced(baseline);

    pubnub_destroy(ctx);
    assert_int_equal(0, s_alloc_live);
}

static void swap_state_serializer(pubnub_context_t* ctx, int step)
{
    pn_request_pool_t* pool = pn_context_request_pool(ctx);
    uint16_t           i;

    if (1 == step) {
        for (i = 0; i < pool->capacity; ++i) {
            pn_request_t* slot = &pool->slots[i];

            if (PN_REQUEST_IN_FLIGHT == slot->state && NULL != slot->feature_state) {
                ((pn_file_send_state_t*)slot->feature_state)->serialization =
                    &s_serial.base;
            }
        }
        return;
    }
    if (0 != step) {
        return;
    }
    for (i = 0; i < pool->capacity; ++i) {
        pn_request_t* slot = &pool->slots[i];

        if (PN_REQUEST_IN_FLIGHT == slot->state && NULL != slot->feature_state) {
            ((pn_file_send_state_t*)slot->feature_state)->serialization =
                &s_serial_b.base;
            return;
        }
    }
    fail_msg("no in-flight send_file slot found");
}

static void owner_mismatch_falls_back_to_private_parse(void** state)
{
    pubnub_context_t* ctx;
    int               baseline;
    const step_t      steps[MAX_STEPS] = {
        {200, k_generate_ok},
        {204, NULL         },
        {200, k_publish_ok }
    };

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    baseline = s_alloc_live;

    s_before_step = swap_state_serializer;
    assert_int_equal(PUBNUB_OK, run_send(ctx, steps, MAX_STEPS, NULL));
    /* The context provider parsed the cached generate and publish trees;
     * B only parsed the private fallback copy for the generate step. */
    assert_int_equal(2, s_serial.parsed);
    assert_int_equal(1, s_serial_b.parsed);
    assert_balanced(baseline);

    pubnub_destroy(ctx);
    assert_int_equal(0, s_alloc_live);
}

static void generate_empty_body_keeps_invalid_argument(void** state)
{
    pubnub_context_t* ctx;
    int               baseline;
    const step_t      steps[1] = {
        {200, NULL}
    };

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);
    baseline = s_alloc_live;

    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, run_send(ctx, steps, 1, NULL));
    assert_balanced(baseline);

    pubnub_destroy(ctx);
    assert_int_equal(0, s_alloc_live);
}

static int live_step_handles(int sends)
{
    int live = 0;
    int i;

    for (i = 0; i < sends; ++i) {
        if (0 == s_cancels[i]) {
            live++;
        }
    }
    return live;
}

static int over_cancelled_step_handles(int sends)
{
    int over = 0;
    int i;

    for (i = 0; i < sends; ++i) {
        if (s_cancels[i] > 1) {
            over++;
        }
    }
    return over;
}

static void assert_previous_step_cancelled(pubnub_context_t* ctx, int step)
{
    (void)ctx;
    if (step >= 1) {
        assert_int_equal(1, s_cancels[step - 1]);
    }
}

/* Each step returns its transport handle before the next is dispatched,
 * and the loop runs more steps than there are retry slots to catch leaks. */
static void send_file_cancels_each_finished_step_handle(void** state)
{
    pubnub_context_t* ctx;
    int               i;

    (void)state;
    ctx = make_ctx_ex(1);
    assert_non_null(ctx);

    for (i = 0; i < PUBNUB_CFG_MAX_IN_FLIGHT_REQUESTS + 3; ++i) {
        const step_t steps[MAX_STEPS] = {
            {200, k_generate_ok},
            {204, NULL         },
            {200, k_publish_ok }
        };

        s_before_step = assert_previous_step_cancelled;
        assert_int_equal(PUBNUB_OK, run_send(ctx, steps, MAX_STEPS, NULL));
        assert_int_equal(MAX_STEPS, s_send_count);
        assert_int_equal(0, live_step_handles(MAX_STEPS));
        assert_int_equal(0, over_cancelled_step_handles(MAX_STEPS));
    }

    pubnub_destroy(ctx);
}

static void send_file_failure_path_cancels_every_handle_once(void** state)
{
    pubnub_context_t* ctx;
    int               i;

    (void)state;
    ctx = make_ctx_ex(1);
    assert_non_null(ctx);

    for (i = 0; i < PUBNUB_CFG_MAX_IN_FLIGHT_REQUESTS + 3; ++i) {
        const step_t steps[MAX_STEPS] = {
            {200, k_generate_ok           },
            {204, NULL                    },
            {400, "{\"error\":\"denied\"}"}
        };

        assert_int_not_equal(PUBNUB_OK, run_send(ctx, steps, MAX_STEPS, NULL));
        assert_int_equal(0, live_step_handles(MAX_STEPS));
        assert_int_equal(0, over_cancelled_step_handles(MAX_STEPS));
    }

    pubnub_destroy(ctx);
}

static void switch_origin_now(void)
{
    assert_int_equal(PUBNUB_OK, pubnub_set_origin(s_origin_ctx, "alt.example.com"));
}

/* The origin changes while the publish request is built, so the request
 * must carry the generation of the host it actually uses. */
static void publish_step_is_stamped_with_current_origin_generation(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   fut;
    const step_t      generate = {200, k_generate_ok};
    const step_t      upload   = {204, NULL};

    (void)state;
    ctx = make_ctx_ex(1);
    assert_non_null(ctx);
    s_origin_ctx = ctx;
    assert_int_equal(0, pn_context_origin_generation(ctx));

    fut = start_send_file(ctx);
    complete_step(ctx, 0, &generate);
    s_alloc_hook = switch_origin_now;
    complete_step(ctx, 1, &upload);

    assert_int_equal(3, s_send_count);
    assert_string_equal("alt.example.com", s_send_host[2]);
    assert_int_equal(1, pn_context_origin_generation(ctx));
    assert_int_equal(1, s_send_stamp[2]);

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static int          s_async_fired;
static pubnub_res_t s_async_status;
static int          s_async_ready_in_cb;

static void record_async(pubnub_future_t future, pubnub_res_t status, void* user_data)
{
    (void)user_data;
    s_async_fired++;
    s_async_status      = status;
    s_async_ready_in_cb = pubnub_future_is_ready(future);
}

/* Test clock: only the test moves it, so a deadline expires on demand. */
static pubnub_milliseconds_t s_now_ms;

static pubnub_milliseconds_t test_monotonic(pubnub_platform_provider_t* self)
{
    (void)self;
    return s_now_ms;
}

static pubnub_context_t* make_coop_ctx(void)
{
    s_now_ms                      = 1000;
    s_coop_platform               = *pn_platform_default();
    s_coop_platform.thread_create = NULL;
    s_coop_platform.thread_join   = NULL;
    s_coop_platform.monotonic_ms  = test_monotonic;
    s_platform_override           = &s_coop_platform;
    s_async_fired                 = 0;
    s_async_status                = PUBNUB_IN_PROGRESS;
    s_async_ready_in_cb           = 0;
    return make_ctx();
}

static void drop_coop_platform(void)
{
    s_platform_override = NULL;
}

/* pubnub_async used to replace the step continuation, so the first reply
 * ended the operation (callback fired with the generate-url status) and the
 * upload and publish never ran. */
static void async_on_send_file_keeps_every_step_running(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   fut;
    const step_t      generate = {200, k_generate_ok};
    const step_t      upload   = {204, NULL};
    const step_t      publish  = {200, k_publish_ok};

    (void)state;
    ctx = make_coop_ctx();
    assert_non_null(ctx);

    fut = start_send_file(ctx);
    assert_int_equal(PUBNUB_OK, pubnub_async(fut, record_async, NULL));

    complete_step(ctx, 0, &generate);
    assert_int_equal(2, s_send_count);
    assert_int_equal(0, s_async_fired);
    assert_false(pubnub_future_is_ready(fut));

    complete_step(ctx, 1, &upload);
    assert_int_equal(3, s_send_count);
    assert_int_equal(0, s_async_fired);
    assert_false(pubnub_future_is_ready(fut));

    complete_step(ctx, 2, &publish);
    assert_int_equal(1, s_async_fired);
    assert_int_equal(PUBNUB_OK, s_async_status);
    assert_true(s_async_ready_in_cb);
    assert_true(pubnub_future_is_ready(fut));
    assert_int_equal(PUBNUB_OK, pubnub_future_status(fut));
    assert_int_equal(17, (int)pubnub_send_file_result(fut).timetoken.len);

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
    drop_coop_platform();
    assert_int_equal(1, s_async_fired);
}

static void async_on_send_file_reports_a_failed_step_once(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   fut;
    const step_t      denied = {403, k_generate_403};

    (void)state;
    ctx = make_coop_ctx();
    assert_non_null(ctx);

    fut = start_send_file(ctx);
    assert_int_equal(PUBNUB_OK, pubnub_async(fut, record_async, NULL));
    complete_step(ctx, 0, &denied);
    (void)pubnub_process(ctx);

    assert_int_equal(1, s_async_fired);
    assert_int_not_equal(PUBNUB_OK, s_async_status);
    assert_true(pubnub_future_is_ready(fut));

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
    drop_coop_platform();
    assert_int_equal(1, s_async_fired);
}

/* A release made inside the callback of the last step must not recycle the
 * slot under the code that is still returning through it. */
static pubnub_future_t s_release_fut;

static void release_in_async(pubnub_future_t future, pubnub_res_t status, void* ud)
{
    (void)ud;
    s_async_fired++;
    s_async_status = status;
    pubnub_future_release(future);
    s_release_fut = future;
}

static void async_on_send_file_may_release_inside_the_callback(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   fut;
    const step_t      generate = {200, k_generate_ok};
    const step_t      upload   = {204, NULL};
    const step_t      publish  = {200, k_publish_ok};

    (void)state;
    ctx = make_coop_ctx();
    assert_non_null(ctx);
    fut = start_send_file(ctx);
    assert_int_equal(PUBNUB_OK, pubnub_async(fut, release_in_async, NULL));
    complete_step(ctx, 0, &generate);
    complete_step(ctx, 1, &upload);
    complete_step(ctx, 2, &publish);
    (void)pubnub_process(ctx);
    assert_int_equal(1, s_async_fired);
    assert_int_equal(PUBNUB_OK, s_async_status);
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_future_status(s_release_fut));

    pubnub_destroy(ctx);
    drop_coop_platform();
}

/* The reply of the first step arrives in the very tick that services the
 * cancel; the completion won, the next step was armed by its callback, and the
 * cancel used to be forgotten. */
static void cancel_that_meets_a_step_boundary_stops_the_next_step(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   fut;
    const step_t      generate = {200, k_generate_ok};

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);

    fut = start_send_file(ctx);
    assert_int_equal(PUBNUB_OK, pubnub_future_cancel(fut));
    complete_step(ctx, 0, &generate);
    assert_int_equal(2, s_send_count);
    assert_false(pubnub_future_is_ready(fut));

    (void)pubnub_process(ctx);
    assert_true(pubnub_future_is_ready(fut));
    assert_int_equal(PUBNUB_ERR_CANCELLED, pubnub_future_status(fut));
    assert_int_equal(2, s_send_count);
    assert_int_equal(1, s_cancels[1]);

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static pubnub_future_t s_hook_fut;
static pubnub_res_t    s_hook_cancel_rc;
static int             s_hook_ready;

static void cancel_inside_callback(void)
{
    s_hook_ready     = pubnub_future_is_ready(s_hook_fut);
    s_hook_cancel_rc = pubnub_future_cancel(s_hook_fut);
}

/* A cancel issued while the first step's callback runs (the slot is
 * completing, between two steps) is recorded and stops the next step. The
 * future must also not report ready from the first step's reply. */
static void cancel_inside_a_step_callback_is_not_lost(void** state)
{
    pubnub_context_t* ctx;
    const step_t      generate = {200, k_generate_ok};

    (void)state;
    ctx = make_ctx();
    assert_non_null(ctx);

    s_hook_fut       = start_send_file(ctx);
    s_hook_cancel_rc = PUBNUB_ERR_INTERNAL;
    s_hook_ready     = 1;
    s_cancel_hook    = cancel_inside_callback;
    complete_step(ctx, 0, &generate);
    assert_int_equal(PUBNUB_OK, s_hook_cancel_rc);
    assert_false(s_hook_ready);
    assert_false(pubnub_future_is_ready(s_hook_fut));

    (void)pubnub_process(ctx);
    assert_true(pubnub_future_is_ready(s_hook_fut));
    assert_int_equal(PUBNUB_ERR_CANCELLED, pubnub_future_status(s_hook_fut));

    pubnub_future_release(s_hook_fut);
    pubnub_destroy(ctx);
}

/* The operation ends with a teardown of the context while the upload is in
 * flight: the async callback still fires exactly once, with the future ready. */
static void async_on_send_file_fires_once_when_the_context_is_destroyed(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   fut;
    const step_t      generate = {200, k_generate_ok};

    (void)state;
    ctx = make_coop_ctx();
    assert_non_null(ctx);
    fut = start_send_file(ctx);
    assert_int_equal(PUBNUB_OK, pubnub_async(fut, record_async, NULL));
    complete_step(ctx, 0, &generate);
    assert_int_equal(2, s_send_count);
    assert_int_equal(0, s_async_fired);

    pubnub_destroy(ctx);
    drop_coop_platform();
    assert_int_equal(1, s_async_fired);
    assert_int_equal(PUBNUB_ERR_CANCELLED, s_async_status);
    assert_true(s_async_ready_in_cb);
    assert_int_equal(0, s_alloc_live);
}

/* The deadline of the upload step expires: the callback fires once with the
 * timeout and the future is ready. */
static void async_on_send_file_fires_once_when_a_step_times_out(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   fut;
    const step_t      generate = {200, k_generate_ok};

    (void)state;
    ctx = make_coop_ctx();
    assert_non_null(ctx);
    fut = start_send_file(ctx);
    assert_int_equal(PUBNUB_OK, pubnub_async(fut, record_async, NULL));
    complete_step(ctx, 0, &generate);
    assert_int_equal(2, s_send_count);
    assert_int_equal(0, s_async_fired);

    s_now_ms += 3600UL * 1000UL;
    (void)pubnub_process(ctx);
    (void)pubnub_process(ctx);
    assert_int_equal(1, s_async_fired);
    assert_int_equal(PUBNUB_ERR_TIMEOUT, s_async_status);
    assert_true(s_async_ready_in_cb);
    assert_true(pubnub_future_is_ready(fut));

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
    drop_coop_platform();
    assert_int_equal(1, s_async_fired);
    assert_int_equal(0, s_alloc_live);
}

/* Counters per future: [0] calls, [1] last status, [2] ready inside the call. */
static void count_into(pubnub_future_t future, pubnub_res_t status, void* user_data)
{
    int* counters = (int*)user_data;

    counters[0]++;
    counters[1] = (int)status;
    counters[2] = pubnub_future_is_ready(future);
}

static pubnub_future_t issue_send_file(pubnub_context_t* ctx)
{
    static const uint8_t    data[] = "hello world";
    pubnub_send_file_opts_t opts   = PUBNUB_SEND_FILE_OPTS_INIT;

    opts.channel   = "my-channel";
    opts.file_name = "a.txt";
    opts.data      = data;
    opts.data_len  = sizeof(data) - 1;
    return pubnub_send_file(ctx, &opts);
}

static void peek_ready_inside_callback(void)
{
    s_hook_ready = pubnub_future_is_ready(s_hook_fut);
}

/* Queued send_file futures: a cancelled one reports once and never runs; the
 * one promoted into a freed slot keeps being a multi-step operation (gate and
 * callback only after the last step). */
static void queued_send_file_with_async_cancels_once_and_promotes_whole(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   running[PUBNUB_CFG_MAX_IN_FLIGHT_REQUESTS];
    pubnub_future_t   cancelled;
    pubnub_future_t   promoted;
    int               cancelled_seen[3] = {0, 0, 0};
    int               promoted_seen[3]  = {0, 0, 0};
    const int         capacity          = PUBNUB_CFG_MAX_IN_FLIGHT_REQUESTS;
    const step_t      generate          = {200, k_generate_ok};
    const step_t      upload            = {204, NULL};
    const step_t      publish           = {200, k_publish_ok};
    int               i;

    (void)state;
    assert_true(capacity + 4 <= MAX_CAPTURES);
    ctx = make_coop_ctx();
    assert_non_null(ctx);

    s_send_count = 0;
    memset(s_captures, 0, sizeof(s_captures));
    memset(s_cancels, 0, sizeof(s_cancels));
    for (i = 0; i < capacity; ++i) {
        running[i] = issue_send_file(ctx);
        assert_true(running[i].slot_id < capacity);
    }
    cancelled = issue_send_file(ctx);
    promoted  = issue_send_file(ctx);
    assert_true(cancelled.slot_id >= capacity);
    assert_true(promoted.slot_id >= capacity);
    assert_int_equal(capacity, s_send_count);

    assert_int_equal(PUBNUB_OK, pubnub_async(cancelled, count_into, cancelled_seen));
    assert_int_equal(PUBNUB_OK, pubnub_async(promoted, count_into, promoted_seen));

    assert_int_equal(PUBNUB_OK, pubnub_future_cancel(cancelled));
    assert_int_equal(1, cancelled_seen[0]);
    assert_int_equal(PUBNUB_ERR_CANCELLED, cancelled_seen[1]);

    /* Free a slot: the promoted request starts its first step there. */
    assert_int_equal(PUBNUB_OK, pubnub_future_cancel(running[0]));
    (void)pubnub_process(ctx);
    pubnub_future_release(running[0]);
    (void)pubnub_process(ctx);
    (void)pubnub_process(ctx);
    assert_int_equal(capacity + 1, s_send_count);
    assert_int_equal(0, promoted_seen[0]);

    /* Seen from inside the first step's callback, where the gate would be up
     * if the promoted slot were an ordinary single-step request. */
    s_hook_fut    = promoted;
    s_hook_ready  = 1;
    s_cancel_hook = peek_ready_inside_callback;
    complete_step(ctx, capacity, &generate);
    assert_false(s_hook_ready);
    assert_int_equal(capacity + 2, s_send_count);
    assert_int_equal(0, promoted_seen[0]);
    assert_false(pubnub_future_is_ready(promoted));

    complete_step(ctx, capacity + 1, &upload);
    assert_int_equal(0, promoted_seen[0]);
    assert_false(pubnub_future_is_ready(promoted));

    complete_step(ctx, capacity + 2, &publish);
    assert_int_equal(1, promoted_seen[0]);
    assert_int_equal(PUBNUB_OK, promoted_seen[1]);
    assert_true(promoted_seen[2] != 0);
    assert_int_equal(1, cancelled_seen[0]);

    pubnub_destroy(ctx);
    drop_coop_platform();
    assert_int_equal(1, cancelled_seen[0]);
    assert_int_equal(1, promoted_seen[0]);
    assert_int_equal(0, s_alloc_live);
}

static int s_peek_state;

static void release_and_peek_state(pubnub_future_t future,
                                   pubnub_res_t    status,
                                   void*           ud)
{
    pn_request_t* slot;

    (void)ud;
    s_async_fired++;
    s_async_status = status;
    pubnub_future_release(future);
    slot = pn_request_pool_get(pn_context_request_pool(future.ctx), future.slot_id);
    s_peek_state  = (int)slot->state;
    s_release_fut = future;
}

/* The transport refuses the upload request: the operation ends with that error,
 * the callback fires once, and a release made inside it leaves the slot held
 * (completing) until the delivery code is done with it. */
static void async_on_send_file_survives_a_refused_dispatch_and_a_release(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   fut;
    const step_t      generate = {200, k_generate_ok};

    (void)state;
    ctx = make_coop_ctx();
    assert_non_null(ctx);
    s_peek_state = -1;

    fut = start_send_file(ctx);
    assert_int_equal(PUBNUB_OK, pubnub_async(fut, release_and_peek_state, NULL));
    s_fail_send_from = 1;
    complete_step(ctx, 0, &generate);
    (void)pubnub_process(ctx);

    assert_int_equal(1, s_async_fired);
    assert_int_equal(PUBNUB_ERR_TRANSPORT, s_async_status);
    assert_int_equal((int)PN_REQUEST_COMPLETING, s_peek_state);
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_future_status(s_release_fut));

    pubnub_destroy(ctx);
    drop_coop_platform();
    assert_int_equal(1, s_async_fired);
    assert_int_equal(0, s_alloc_live);
}

#if PUBNUB_ENABLE_RETRY
/* A publish request built from the new host must keep its retry when the
 * next tick sweeps retries left over from the old origin. */
static void publish_retry_built_for_new_origin_survives_origin_sweep(void** state)
{
    pubnub_context_t* ctx;
    pubnub_future_t   fut;
    const step_t      generate = {200, k_generate_ok};
    const step_t      upload   = {204, NULL};
    const step_t      busy     = {503, "{}"};

    (void)state;
    ctx = make_ctx_ex(1);
    assert_non_null(ctx);
    s_origin_ctx = ctx;

    fut = start_send_file(ctx);
    complete_step(ctx, 0, &generate);
    s_alloc_hook = switch_origin_now;
    complete_step(ctx, 1, &upload);
    assert_int_equal(3, s_send_count);
    assert_string_equal("alt.example.com", s_send_host[2]);

    complete_step(ctx, 2, &busy);

    /* The 503 is retriable, so the future stays pending during the backoff. */
    assert_false(pubnub_future_is_ready(fut));
    assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

#endif /* PUBNUB_ENABLE_RETRY */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(send_success_repeated_leaves_nothing_live),
        cmocka_unit_test(send_fails_on_generate_server_error),
        cmocka_unit_test(send_fails_on_generate_bad_shape),
        cmocka_unit_test(send_fails_on_generate_parse_failure),
        cmocka_unit_test(send_fails_on_invalid_upload_url),
        cmocka_unit_test(send_fails_on_s3_rejection),
        cmocka_unit_test(send_fails_on_publish_rejection),
        cmocka_unit_test(mixed_failures_then_success_stay_balanced),
        cmocka_unit_test(failure_after_shared_parse_keeps_error_envelope),
        cmocka_unit_test(owner_mismatch_falls_back_to_private_parse),
        cmocka_unit_test(generate_empty_body_keeps_invalid_argument),
        cmocka_unit_test(send_file_cancels_each_finished_step_handle),
        cmocka_unit_test(send_file_failure_path_cancels_every_handle_once),
        cmocka_unit_test(publish_step_is_stamped_with_current_origin_generation),
        cmocka_unit_test(async_on_send_file_keeps_every_step_running),
        cmocka_unit_test(async_on_send_file_reports_a_failed_step_once),
        cmocka_unit_test(async_on_send_file_may_release_inside_the_callback),
        cmocka_unit_test(cancel_that_meets_a_step_boundary_stops_the_next_step),
        cmocka_unit_test(cancel_inside_a_step_callback_is_not_lost),
        cmocka_unit_test(async_on_send_file_fires_once_when_the_context_is_destroyed),
        cmocka_unit_test(async_on_send_file_fires_once_when_a_step_times_out),
        cmocka_unit_test(queued_send_file_with_async_cancels_once_and_promotes_whole),
        cmocka_unit_test(async_on_send_file_survives_a_refused_dispatch_and_a_release),
#if PUBNUB_ENABLE_RETRY
        cmocka_unit_test(publish_retry_built_for_new_origin_survives_origin_sweep),
#endif
    };

    return cmocka_run_group_tests(tests, group_setup, NULL);
}
