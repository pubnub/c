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
#include "pubnub/features/data_sync.h"
#include "pubnub/future.h"
#include "pubnub/providers/serialization.h"
#include "pubnub/providers/transport.h"
#include "pubnub/providers/transport_types.h"

#include "support/test_allocator.h"

/* Every Data Sync write must consume (attach or destroy) each
 * caller-provided JSON tree exactly once on every return path. */

#define MAX_POOL  512
#define MAX_TREES 3
#define MAX_SWEEP 64

enum { KIND_SDK = 1, KIND_TREE = 2 };

typedef struct mock_val {
    int kind;
    int live;
} mock_val_t;

/* Nodes come from a never-reused pool so a stale pointer cannot alias a
 * fresh node and hide a double release. Attaching a child transfers it
 * to the parent, so it stops counting as live. */
typedef struct mock_serial {
    pubnub_serialization_provider_t base;
    mock_val_t                      pool[MAX_POOL];
    int                             pool_used;
    int                             live_count;
    int                             consumed_trees;
    int                             destroyed_trees;
    int                             fail_at;
    int                             ops;
    int                             fired;
} mock_serial_t;

static mock_serial_t s_mock;

static void mock_untrack(mock_serial_t* m, void* v)
{
    mock_val_t* n = (mock_val_t*)v;

    assert_true(n >= m->pool && n < m->pool + m->pool_used);
    assert_true(n->live);
    n->live = 0;
    --m->live_count;
}

static int mock_should_fail(mock_serial_t* m)
{
    if (0 != m->fail_at && ++m->ops == m->fail_at) {
        m->fired = 1;
        return 1;
    }
    return 0;
}

static pubnub_json_value_t* mock_new_kind(mock_serial_t* m, int kind)
{
    mock_val_t* v;

    assert_true(m->pool_used < MAX_POOL);
    v       = &m->pool[m->pool_used++];
    v->kind = kind;
    v->live = 1;
    ++m->live_count;
    return (pubnub_json_value_t*)v;
}

static pubnub_json_value_t* mock_create_any(pubnub_serialization_provider_t* self)
{
    mock_serial_t* m = (mock_serial_t*)self;
    return mock_should_fail(m) ? NULL : mock_new_kind(m, KIND_SDK);
}

static pubnub_json_value_t* mock_create_int(pubnub_serialization_provider_t* self,
                                            int v)
{
    (void)v;
    return mock_create_any(self);
}

static pubnub_json_value_t* mock_create_string(pubnub_serialization_provider_t* self,
                                               const char* str,
                                               size_t      len)
{
    (void)str;
    (void)len;
    return mock_create_any(self);
}

static pubnub_json_value_t* mock_create_raw(pubnub_serialization_provider_t* self,
                                            const uint8_t* bytes,
                                            size_t         len)
{
    (void)bytes;
    (void)len;
    return mock_create_any(self);
}

static pubnub_res_t mock_attach(pubnub_serialization_provider_t* self,
                                pubnub_json_value_t*             child)
{
    mock_serial_t* m = (mock_serial_t*)self;

    if (mock_should_fail(m)) {
        return PUBNUB_ERR_OUT_OF_MEMORY;
    }
    mock_untrack(m, child);
    if (KIND_TREE == ((mock_val_t*)child)->kind) {
        ++m->consumed_trees;
    }
    return PUBNUB_OK;
}

static pubnub_res_t mock_object_set(pubnub_serialization_provider_t* self,
                                    pubnub_json_value_t*             obj,
                                    const char*                      key,
                                    size_t                           key_len,
                                    pubnub_json_value_t*             child)
{
    (void)obj;
    (void)key;
    (void)key_len;
    return mock_attach(self, child);
}

static pubnub_res_t mock_array_append(pubnub_serialization_provider_t* self,
                                      pubnub_json_value_t*             arr,
                                      pubnub_json_value_t*             child)
{
    (void)arr;
    return mock_attach(self, child);
}

static pubnub_res_t mock_serialize(pubnub_serialization_provider_t* self,
                                   const pubnub_json_value_t*       value,
                                   uint8_t*                         buf,
                                   size_t                           buf_len,
                                   size_t*                          out_len)
{
    mock_serial_t* m = (mock_serial_t*)self;

    (void)value;
    if (mock_should_fail(m)) {
        return PUBNUB_ERR_OUT_OF_MEMORY;
    }
    assert_true(buf_len >= 2);
    buf[0]   = '{';
    buf[1]   = '}';
    *out_len = 2;
    return PUBNUB_OK;
}

static pubnub_json_value_t* mock_parse(pubnub_serialization_provider_t* self,
                                       const uint8_t*                   data,
                                       size_t                           len)
{
    (void)self;
    (void)data;
    (void)len;
    return NULL;
}

static void mock_value_destroy(pubnub_serialization_provider_t* self,
                               pubnub_json_value_t*             value)
{
    mock_serial_t* m = (mock_serial_t*)self;

    mock_untrack(m, value);
    if (KIND_TREE == ((mock_val_t*)value)->kind) {
        ++m->destroyed_trees;
    }
}

static void mock_reset(void)
{
    memset(&s_mock, 0, sizeof(s_mock));
    s_mock.base.parse               = mock_parse;
    s_mock.base.serialize           = mock_serialize;
    s_mock.base.value_destroy       = mock_value_destroy;
    s_mock.base.value_create_object = mock_create_any;
    s_mock.base.value_create_array  = mock_create_any;
    s_mock.base.value_create_null   = mock_create_any;
    s_mock.base.value_create_int    = mock_create_int;
    s_mock.base.value_create_string = mock_create_string;
    s_mock.base.value_create_raw    = mock_create_raw;
    s_mock.base.object_set          = mock_object_set;
    s_mock.base.array_append        = mock_array_append;
}

/* Allocator wrapper that fails the Nth allocation of any kind. */

static pubnub_allocator_provider_t s_alloc;
static int                         s_alloc_fail_at;
static int                         s_alloc_ops;
static int                         s_alloc_fired;

static int alloc_should_fail(void)
{
    if (0 != s_alloc_fail_at && ++s_alloc_ops == s_alloc_fail_at) {
        s_alloc_fired = 1;
        return 1;
    }
    return 0;
}

static void* fw_alloc(pubnub_allocator_provider_t* self, size_t size, size_t align)
{
    (void)self;
    return alloc_should_fail()
             ? NULL
             : pn_test_allocator()->alloc(pn_test_allocator(), size, align);
}

static void* fw_realloc(pubnub_allocator_provider_t* self,
                        void*                        ptr,
                        size_t                       old_size,
                        size_t                       new_size,
                        size_t                       align)
{
    (void)self;
    if (alloc_should_fail()) {
        return NULL;
    }
    return pn_test_allocator()->realloc(
        pn_test_allocator(), ptr, old_size, new_size, align);
}

static void fw_free(pubnub_allocator_provider_t* self, void* ptr)
{
    (void)self;
    pn_test_allocator()->free(pn_test_allocator(), ptr);
}

static pubnub_buffer_t fw_buf_acquire(pubnub_allocator_provider_t* self,
                                      pubnub_buf_purpose_t         purpose)
{
    pubnub_buffer_t none = {0};

    (void)self;
    return alloc_should_fail()
             ? none
             : pn_test_allocator()->buf_acquire(pn_test_allocator(), purpose);
}

static void fw_buf_release(pubnub_allocator_provider_t* self, pubnub_buffer_t* buf)
{
    (void)self;
    pn_test_allocator()->buf_release(pn_test_allocator(), buf);
}

static int fw_buf_grow(pubnub_allocator_provider_t* self,
                       pubnub_buffer_t*             buf,
                       size_t                       new_cap)
{
    (void)self;
    return alloc_should_fail()
             ? -1
             : pn_test_allocator()->buf_grow(pn_test_allocator(), buf, new_cap);
}

static void alloc_reset(void)
{
    memset(&s_alloc, 0, sizeof(s_alloc));
    s_alloc.alloc       = fw_alloc;
    s_alloc.realloc     = fw_realloc;
    s_alloc.free        = fw_free;
    s_alloc.buf_acquire = fw_buf_acquire;
    s_alloc.buf_release = fw_buf_release;
    s_alloc.buf_grow    = fw_buf_grow;
    s_alloc_fail_at     = 0;
    s_alloc_ops         = 0;
    s_alloc_fired       = 0;
}

/* Capture transport. */

static int s_send_count;
static int s_handle;

static pubnub_transport_handle_t* cap_send(pubnub_transport_provider_t* self,
                                           pubnub_http_request_t*       request,
                                           pubnub_http_response_t* response)
{
    (void)self;
    (void)request;
    (void)response;
    ++s_send_count;
    return (pubnub_transport_handle_t*)&s_handle;
}

static int cap_poll(pubnub_transport_provider_t* self, unsigned int timeout_ms)
{
    (void)self;
    (void)timeout_ms;
    return 0;
}

static void cap_cancel(pubnub_transport_provider_t* self,
                       pubnub_transport_handle_t*   handle)
{
    (void)self;
    (void)handle;
}

static pubnub_transport_provider_t s_transport = {
    .send   = cap_send,
    .poll   = cap_poll,
    .cancel = cap_cancel,
};

static pubnub_context_t* ctx_create(void)
{
    pubnub_config_t cfg = pubnub_config_defaults();

    s_send_count      = 0;
    cfg.subscribe_key = "sub-test";
    cfg.user_id       = "tester";
    cfg.transport     = &s_transport;
    cfg.allocator     = &s_alloc;
    cfg.serialization = &s_mock.base;
    alloc_reset();
    return pubnub_create(&cfg);
}

/* API adapters. Payload operations take trees[0]; update operations take
 * one tree per operation (ADD, REMOVE, REPLACE): REMOVE carries no value,
 * so its tree must be destroyed unused. */

typedef enum { FAULT_NONE, FAULT_MISSING_FIELD, FAULT_BOTH_VALUES } fault_t;

typedef pubnub_future_t (*call_fn_t)(pubnub_context_t*     ctx,
                                     pubnub_json_value_t** trees,
                                     fault_t               fault);

typedef struct api_case {
    const char* name;
    call_fn_t   call;
    int         n_trees;
    int         n_consumed;
} api_case_t;

static pubnub_future_t call_create_entity(pubnub_context_t*     ctx,
                                          pubnub_json_value_t** trees,
                                          fault_t               fault)
{
    pubnub_data_sync_create_entity_opts_t o =
        PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT;
    o.entity_class         = (FAULT_MISSING_FIELD == fault) ? NULL : "c";
    o.entity_class_version = 1;
    o.payload              = (FAULT_BOTH_VALUES == fault) ? "{}" : NULL;
    o.payload_value        = trees[0];
    return pubnub_data_sync_create_entity(ctx, &o);
}

static pubnub_future_t call_set_entity(pubnub_context_t*     ctx,
                                       pubnub_json_value_t** trees,
                                       fault_t               fault)
{
    pubnub_data_sync_set_entity_opts_t o = PUBNUB_DATA_SYNC_SET_ENTITY_OPTS_INIT;
    o.id                   = "e1";
    o.entity_class_version = (FAULT_MISSING_FIELD == fault) ? 0U : 1U;
    o.payload              = (FAULT_BOTH_VALUES == fault) ? "{}" : NULL;
    o.payload_value        = trees[0];
    o.if_match             = "etag";
    return pubnub_data_sync_set_entity(ctx, &o);
}

static pubnub_future_t call_create_relationship(pubnub_context_t*     ctx,
                                                pubnub_json_value_t** trees,
                                                fault_t               fault)
{
    pubnub_data_sync_create_relationship_opts_t o =
        PUBNUB_DATA_SYNC_CREATE_RELATIONSHIP_OPTS_INIT;
    o.entity_a_id                = "a";
    o.entity_b_id                = (FAULT_MISSING_FIELD == fault) ? "" : "b";
    o.relationship_class         = "c";
    o.relationship_class_version = 1;
    o.payload                    = (FAULT_BOTH_VALUES == fault) ? "{}" : NULL;
    o.payload_value              = trees[0];
    return pubnub_data_sync_create_relationship(ctx, &o);
}

static pubnub_future_t call_set_relationship(pubnub_context_t*     ctx,
                                             pubnub_json_value_t** trees,
                                             fault_t               fault)
{
    pubnub_data_sync_set_relationship_opts_t o =
        PUBNUB_DATA_SYNC_SET_RELATIONSHIP_OPTS_INIT;
    o.id                         = (FAULT_MISSING_FIELD == fault) ? NULL : "r";
    o.relationship_class_version = 1;
    o.payload                    = (FAULT_BOTH_VALUES == fault) ? "{}" : NULL;
    o.payload_value              = trees[0];
    return pubnub_data_sync_set_relationship(ctx, &o);
}

static pubnub_future_t call_create_user(pubnub_context_t*     ctx,
                                        pubnub_json_value_t** trees,
                                        fault_t               fault)
{
    pubnub_data_sync_create_user_opts_t o = PUBNUB_DATA_SYNC_CREATE_USER_OPTS_INIT;
    o.entity_class_version = (FAULT_MISSING_FIELD == fault) ? 0U : 1U;
    o.payload              = (FAULT_BOTH_VALUES == fault) ? "{}" : NULL;
    o.payload_value        = trees[0];
    return pubnub_data_sync_create_user(ctx, &o);
}

static pubnub_future_t call_set_user(pubnub_context_t*     ctx,
                                     pubnub_json_value_t** trees,
                                     fault_t               fault)
{
    pubnub_data_sync_set_user_opts_t o = PUBNUB_DATA_SYNC_SET_USER_OPTS_INIT;
    o.id                   = (FAULT_MISSING_FIELD == fault) ? NULL : "u1";
    o.entity_class_version = 1;
    o.payload              = (FAULT_BOTH_VALUES == fault) ? "{}" : NULL;
    o.payload_value        = trees[0];
    return pubnub_data_sync_set_user(ctx, &o);
}

static pubnub_future_t call_create_channel(pubnub_context_t*     ctx,
                                           pubnub_json_value_t** trees,
                                           fault_t               fault)
{
    pubnub_data_sync_create_channel_opts_t o =
        PUBNUB_DATA_SYNC_CREATE_CHANNEL_OPTS_INIT;
    o.entity_class_version = (FAULT_MISSING_FIELD == fault) ? 0U : 1U;
    o.payload              = (FAULT_BOTH_VALUES == fault) ? "{}" : NULL;
    o.payload_value        = trees[0];
    return pubnub_data_sync_create_channel(ctx, &o);
}

static pubnub_future_t call_set_channel(pubnub_context_t*     ctx,
                                        pubnub_json_value_t** trees,
                                        fault_t               fault)
{
    pubnub_data_sync_set_channel_opts_t o = PUBNUB_DATA_SYNC_SET_CHANNEL_OPTS_INIT;
    o.id                   = (FAULT_MISSING_FIELD == fault) ? "" : "ch1";
    o.entity_class_version = 1;
    o.payload              = (FAULT_BOTH_VALUES == fault) ? "{}" : NULL;
    o.payload_value        = trees[0];
    return pubnub_data_sync_set_channel(ctx, &o);
}

static pubnub_future_t call_create_membership(pubnub_context_t*     ctx,
                                              pubnub_json_value_t** trees,
                                              fault_t               fault)
{
    pubnub_data_sync_create_membership_opts_t o =
        PUBNUB_DATA_SYNC_CREATE_MEMBERSHIP_OPTS_INIT;
    o.channel_id                 = "ch1";
    o.user_id                    = (FAULT_MISSING_FIELD == fault) ? "" : "u1";
    o.relationship_class_version = 1;
    o.payload                    = (FAULT_BOTH_VALUES == fault) ? "{}" : NULL;
    o.payload_value              = trees[0];
    return pubnub_data_sync_create_membership(ctx, &o);
}

static pubnub_future_t call_set_membership(pubnub_context_t*     ctx,
                                           pubnub_json_value_t** trees,
                                           fault_t               fault)
{
    pubnub_data_sync_set_membership_opts_t o =
        PUBNUB_DATA_SYNC_SET_MEMBERSHIP_OPTS_INIT;
    o.id                         = "m1";
    o.relationship_class_version = (FAULT_MISSING_FIELD == fault) ? 0U : 1U;
    o.payload                    = (FAULT_BOTH_VALUES == fault) ? "{}" : NULL;
    o.payload_value              = trees[0];
    o.if_match                   = "etag";
    return pubnub_data_sync_set_membership(ctx, &o);
}

static void fill_ops(pubnub_data_sync_patch_op_t* ops,
                     pubnub_json_value_t**        trees,
                     fault_t                      fault)
{
    memset(ops, 0, sizeof(*ops) * MAX_TREES);
    ops[0].op         = PUBNUB_DATA_SYNC_PATCH_ADD;
    ops[0].path       = "/payload/a";
    ops[0].value_tree = trees[0];
    ops[1].op         = PUBNUB_DATA_SYNC_PATCH_REMOVE;
    ops[1].path       = "/payload/b";
    ops[1].value_tree = trees[1];
    ops[2].op         = PUBNUB_DATA_SYNC_PATCH_REPLACE;
    ops[2].path       = (FAULT_MISSING_FIELD == fault) ? NULL : "/payload/c";
    ops[2].value_tree = trees[2];
    if (FAULT_BOTH_VALUES == fault) {
        ops[1].value = "1";
    }
}

static pubnub_future_t call_update_entity(pubnub_context_t*     ctx,
                                          pubnub_json_value_t** trees,
                                          fault_t               fault)
{
    pubnub_data_sync_patch_op_t           ops[MAX_TREES];
    pubnub_data_sync_update_entity_opts_t o =
        PUBNUB_DATA_SYNC_UPDATE_ENTITY_OPTS_INIT;
    fill_ops(ops, trees, fault);
    o.id              = "e1";
    o.operations      = ops;
    o.operation_count = MAX_TREES;
    return pubnub_data_sync_update_entity(ctx, &o);
}

static pubnub_future_t call_update_relationship(pubnub_context_t*     ctx,
                                                pubnub_json_value_t** trees,
                                                fault_t               fault)
{
    pubnub_data_sync_patch_op_t                 ops[MAX_TREES];
    pubnub_data_sync_update_relationship_opts_t o =
        PUBNUB_DATA_SYNC_UPDATE_RELATIONSHIP_OPTS_INIT;
    fill_ops(ops, trees, fault);
    o.id              = "r";
    o.operations      = ops;
    o.operation_count = MAX_TREES;
    o.if_match        = "1";
    return pubnub_data_sync_update_relationship(ctx, &o);
}

static pubnub_future_t call_update_user(pubnub_context_t*     ctx,
                                        pubnub_json_value_t** trees,
                                        fault_t               fault)
{
    pubnub_data_sync_patch_op_t ops[MAX_TREES];
    pubnub_data_sync_update_user_opts_t o = PUBNUB_DATA_SYNC_UPDATE_USER_OPTS_INIT;
    fill_ops(ops, trees, fault);
    o.id              = "u1";
    o.operations      = ops;
    o.operation_count = MAX_TREES;
    return pubnub_data_sync_update_user(ctx, &o);
}

static pubnub_future_t call_update_channel(pubnub_context_t*     ctx,
                                           pubnub_json_value_t** trees,
                                           fault_t               fault)
{
    pubnub_data_sync_patch_op_t            ops[MAX_TREES];
    pubnub_data_sync_update_channel_opts_t o =
        PUBNUB_DATA_SYNC_UPDATE_CHANNEL_OPTS_INIT;
    fill_ops(ops, trees, fault);
    o.id              = "ch1";
    o.operations      = ops;
    o.operation_count = MAX_TREES;
    o.if_match        = "1";
    return pubnub_data_sync_update_channel(ctx, &o);
}

static pubnub_future_t call_update_membership(pubnub_context_t*     ctx,
                                              pubnub_json_value_t** trees,
                                              fault_t               fault)
{
    pubnub_data_sync_patch_op_t               ops[MAX_TREES];
    pubnub_data_sync_update_membership_opts_t o =
        PUBNUB_DATA_SYNC_UPDATE_MEMBERSHIP_OPTS_INIT;
    fill_ops(ops, trees, fault);
    o.id              = "m1";
    o.operations      = ops;
    o.operation_count = MAX_TREES;
    return pubnub_data_sync_update_membership(ctx, &o);
}

static const api_case_t k_apis[] = {
    {"create_entity",       call_create_entity,       1,         1},
    {"set_entity",          call_set_entity,          1,         1},
    {"create_relationship", call_create_relationship, 1,         1},
    {"set_relationship",    call_set_relationship,    1,         1},
    {"create_user",         call_create_user,         1,         1},
    {"set_user",            call_set_user,            1,         1},
    {"create_channel",      call_create_channel,      1,         1},
    {"set_channel",         call_set_channel,         1,         1},
    {"create_membership",   call_create_membership,   1,         1},
    {"set_membership",      call_set_membership,      1,         1},
    {"update_entity",       call_update_entity,       MAX_TREES, 2},
    {"update_relationship", call_update_relationship, MAX_TREES, 2},
    {"update_user",         call_update_user,         MAX_TREES, 2},
    {"update_channel",      call_update_channel,      MAX_TREES, 2},
    {"update_membership",   call_update_membership,   MAX_TREES, 2},
};

#define API_COUNT (sizeof(k_apis) / sizeof(k_apis[0]))

static void make_trees(const api_case_t* api, pubnub_json_value_t** trees)
{
    int i;

    for (i = 0; i < MAX_TREES; ++i) {
        trees[i] = (i < api->n_trees) ? mock_new_kind(&s_mock, KIND_TREE) : NULL;
    }
}

static void assert_all_trees_consumed(const api_case_t* api)
{
    assert_int_equal(api->n_trees, s_mock.consumed_trees + s_mock.destroyed_trees);
    assert_int_equal(0, s_mock.live_count);
}

static void run_fault(const api_case_t* api, fault_t fault)
{
    pubnub_json_value_t* trees[MAX_TREES];
    pubnub_context_t*    ctx;
    pubnub_future_t      fut;

    mock_reset();
    ctx = ctx_create();
    assert_non_null(ctx);
    make_trees(api, trees);

    fut = api->call(ctx, trees, fault);
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pubnub_future_status(fut));
    assert_int_equal(0, s_send_count);
    assert_int_equal(0, s_mock.consumed_trees);
    assert_all_trees_consumed(api);
    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static void validation_failure_destroys_every_tree(void** state)
{
    size_t i;

    (void)state;
    for (i = 0; i < API_COUNT; ++i) {
        run_fault(&k_apis[i], FAULT_MISSING_FIELD);
        run_fault(&k_apis[i], FAULT_BOTH_VALUES);
    }
}

static void missing_serialize_destroys_every_tree(void** state)
{
    size_t i;

    (void)state;
    for (i = 0; i < API_COUNT; ++i) {
        pubnub_json_value_t* trees[MAX_TREES];
        pubnub_context_t*    ctx;
        pubnub_future_t      fut;

        mock_reset();
        ctx = ctx_create();
        assert_non_null(ctx);
        make_trees(&k_apis[i], trees);
        s_mock.base.serialize = NULL;

        fut = k_apis[i].call(ctx, trees, FAULT_NONE);
        assert_int_equal(PUBNUB_ERR_PROVIDER_MISSING, pubnub_future_status(fut));
        assert_all_trees_consumed(&k_apis[i]);
        s_mock.base.serialize = mock_serialize;
        pubnub_future_release(fut);
        pubnub_destroy(ctx);
    }
}

static void success_attaches_value_trees(void** state)
{
    size_t i;

    (void)state;
    for (i = 0; i < API_COUNT; ++i) {
        pubnub_json_value_t* trees[MAX_TREES];
        pubnub_context_t*    ctx;
        pubnub_future_t      fut;

        mock_reset();
        ctx = ctx_create();
        assert_non_null(ctx);
        make_trees(&k_apis[i], trees);

        fut = k_apis[i].call(ctx, trees, FAULT_NONE);
        assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
        assert_int_equal(1, s_send_count);
        assert_int_equal(k_apis[i].n_consumed, s_mock.consumed_trees);
        assert_all_trees_consumed(&k_apis[i]);
        pubnub_future_release(fut);
        pubnub_destroy(ctx);
    }
}

/* Allocator faults reach the feature state and the body buffer; serializer
 * faults reach every node creation, attach and the final serialize. */
static void sweep(const api_case_t* api, int fault_allocator, int min_fault_points)
{
    int n;
    int exercised = 0;

    for (n = 1; n <= MAX_SWEEP; ++n) {
        pubnub_json_value_t* trees[MAX_TREES];
        pubnub_context_t*    ctx;
        pubnub_future_t      fut;
        int                  fired;

        mock_reset();
        ctx = ctx_create();
        assert_non_null(ctx);
        make_trees(api, trees);

        if (fault_allocator) {
            s_alloc_fail_at = n;
        } else {
            s_mock.fail_at = n;
        }
        fut             = api->call(ctx, trees, FAULT_NONE);
        fired           = fault_allocator ? s_alloc_fired : s_mock.fired;
        s_alloc_fail_at = 0;
        s_mock.fail_at  = 0;

        if (fired) {
            ++exercised;
            assert_int_not_equal(PUBNUB_OK, pubnub_future_status(fut));
            assert_int_not_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
        }
        /* Success or failure, no tree may survive the call. */
        assert_all_trees_consumed(api);
        pubnub_future_release(fut);
        pubnub_destroy(ctx);
        if (!fired) {
            break;
        }
    }
    assert_true(exercised >= min_fault_points);
    assert_true(n <= MAX_SWEEP);
}

static void serializer_failure_at_every_step_consumes_trees(void** state)
{
    size_t i;

    (void)state;
    for (i = 0; i < API_COUNT; ++i) {
        sweep(&k_apis[i], 0, 5);
    }
}

static void allocator_failure_at_every_step_consumes_trees(void** state)
{
    size_t i;

    (void)state;
    for (i = 0; i < API_COUNT; ++i) {
        sweep(&k_apis[i], 1, 2);
    }
}

static void invalid_context_leaves_trees_with_caller(void** state)
{
    size_t i;

    (void)state;
    for (i = 0; i < API_COUNT; ++i) {
        pubnub_json_value_t* trees[MAX_TREES];
        pubnub_future_t      fut;
        int                  t;

        mock_reset();
        make_trees(&k_apis[i], trees);

        /* No context means no provider to free the trees with. */
        fut = k_apis[i].call(NULL, trees, FAULT_NONE);
        assert_int_not_equal(PUBNUB_OK, pubnub_future_status(fut));
        assert_int_equal(k_apis[i].n_trees, s_mock.live_count);
        for (t = 0; t < k_apis[i].n_trees; ++t) {
            mock_value_destroy(&s_mock.base, trees[t]);
        }
        assert_int_equal(0, s_mock.live_count);
    }
}

/* Same scenarios on the real provider, so a double destroy or a leak
 * surfaces under the sanitizer builds. */
static void real_provider_consumes_trees_on_every_outcome(void** state)
{
    static const fault_t k_faults[] = {
        FAULT_NONE, FAULT_MISSING_FIELD, FAULT_BOTH_VALUES};
    size_t i;
    size_t f;

    (void)state;
    for (i = 0; i < API_COUNT; ++i) {
        for (f = 0; f < sizeof(k_faults) / sizeof(k_faults[0]); ++f) {
            pubnub_config_t                  cfg = pubnub_config_defaults();
            pubnub_json_value_t*             trees[MAX_TREES];
            pubnub_serialization_provider_t* serial;
            pubnub_context_t*                ctx;
            pubnub_future_t                  fut;
            int                              t;

            s_send_count      = 0;
            cfg.subscribe_key = "sub-test";
            cfg.user_id       = "tester";
            cfg.transport     = &s_transport;
            ctx               = pubnub_create(&cfg);
            assert_non_null(ctx);
            serial = pubnub_serialization(ctx);
            for (t = 0; t < MAX_TREES; ++t) {
                trees[t] = (t < k_apis[i].n_trees)
                             ? serial->value_create_object(serial)
                             : NULL;
            }

            fut = k_apis[i].call(ctx, trees, k_faults[f]);
            assert_int_equal((FAULT_NONE == k_faults[f])
                                 ? PUBNUB_IN_PROGRESS
                                 : PUBNUB_ERR_INVALID_ARGUMENT,
                             pubnub_future_status(fut));
            pubnub_future_release(fut);
            pubnub_destroy(ctx);
        }
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(validation_failure_destroys_every_tree),
        cmocka_unit_test(missing_serialize_destroys_every_tree),
        cmocka_unit_test(success_attaches_value_trees),
        cmocka_unit_test(serializer_failure_at_every_step_consumes_trees),
        cmocka_unit_test(allocator_failure_at_every_step_consumes_trees),
        cmocka_unit_test(invalid_context_leaves_trees_with_caller),
        cmocka_unit_test(real_provider_consumes_trees_on_every_outcome),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
