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
#include "pubnub/response.h"

/* End-to-end request shape and result decoding through a capture
 * transport: what the transport receives is exactly what goes on the
 * wire after every middleware ran. */

#define MAX_CAPTURES 4
#define BODY_CAP     1024

static int                     s_send_count;
static pubnub_http_request_t*  s_req[MAX_CAPTURES];
static pubnub_http_response_t* s_resp[MAX_CAPTURES];
static int                     s_handles[MAX_CAPTURES];

static pubnub_transport_handle_t* cap_send(pubnub_transport_provider_t* self,
                                           pubnub_http_request_t*       request,
                                           pubnub_http_response_t* response)
{
    (void)self;
    if (s_send_count >= MAX_CAPTURES) {
        return NULL;
    }
    s_req[s_send_count]  = request;
    s_resp[s_send_count] = response;
    return (pubnub_transport_handle_t*)&s_handles[s_send_count++];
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

static pubnub_context_t* ctx_create_with(const unsigned int excluded_endpoints)
{
    pubnub_config_t cfg = pubnub_config_defaults();

    s_send_count = 0;
    memset(s_req, 0, sizeof(s_req));
    memset(s_resp, 0, sizeof(s_resp));
    cfg.subscribe_key                          = "sub-test";
    cfg.user_id                                = "tester";
    cfg.transport                              = &s_transport;
    cfg.transaction_timeout_ms                 = 7500;
    cfg.retry_configuration.excluded_endpoints = excluded_endpoints;
    return pubnub_create(&cfg);
}

static pubnub_context_t* ctx_create(void)
{
    return ctx_create_with(
        pubnub_config_defaults().retry_configuration.excluded_endpoints);
}

static void complete(pubnub_context_t* ctx, int index, int status, const char* body)
{
    pubnub_http_response_t* resp = s_resp[index];

    assert_non_null(resp);
    resp->body        = (const uint8_t*)body;
    resp->body_len    = (NULL != body) ? strlen(body) : 0U;
    resp->status_code = status;
    resp->completion  = PUBNUB_HTTP_COMPLETE;
    (void)pubnub_process(ctx);
}

static void assert_view(const pubnub_string_view_t v, const char* expected)
{
    const size_t len = strlen(expected);
    assert_int_equal(len, v.len);
    if (0 != len) {
        assert_memory_equal(expected, v.ptr, len);
    }
}

static const pubnub_kv_t* find_kv(const pubnub_kv_t* kv,
                                  unsigned int       count,
                                  const char*        key)
{
    const size_t key_len = strlen(key);
    unsigned int i;

    for (i = 0; i < count; ++i) {
        if (kv[i].key.len == key_len && 0 == memcmp(kv[i].key.ptr, key, key_len)) {
            return &kv[i];
        }
    }
    return NULL;
}

static void assert_header(const pubnub_http_request_t* req,
                          const char*                  key,
                          const char*                  value)
{
    const pubnub_kv_t* h = find_kv(req->headers, req->header_count, key);
    if (NULL == value) {
        assert_null(h);
        return;
    }
    assert_non_null(h);
    assert_view(h->value, value);
}

static void assert_query(const pubnub_http_request_t* req,
                         const char*                  key,
                         const char*                  value)
{
    const pubnub_kv_t* q = find_kv(req->query_params, req->query_param_count, key);
    if (NULL == value) {
        assert_null(q);
        return;
    }
    assert_non_null(q);
    assert_view(q->value, value);
}

static void assert_path(const pubnub_http_request_t* req,
                        const char*                  collection,
                        const char*                  id)
{
    assert_int_equal((NULL != id) ? 6 : 5, req->path_segment_count);
    assert_view(req->path_segments[0], "v1");
    assert_view(req->path_segments[1], "datasync");
    assert_view(req->path_segments[2], "subkeys");
    assert_view(req->path_segments[3], "sub-test");
    assert_view(req->path_segments[4], collection);
    if (NULL != id) {
        assert_view(req->path_segments[5], id);
    }
}

static void assert_body(const pubnub_http_request_t* req, const char* expected)
{
    char body[BODY_CAP];

    if (NULL == expected) {
        assert_int_equal(0, req->body_len);
        return;
    }
    assert_true(req->body_len < sizeof(body));
    memcpy(body, req->body, req->body_len);
    body[req->body_len] = '\0';
    assert_string_equal(expected, body);
}

#define ENTITY_CT "application/vnd.pubnub.objects.entity+json;version=1"
#define RELATIONSHIP_CT \
    "application/vnd.pubnub.objects.relationship+json;version=1"
#define PATCH_CT "application/json-patch+json"

static const char k_entity_body[] =
    "{\"status\":201,\"data\":{\"id\":\"e1\",\"entityClass\":\"product\","
    "\"entityClassVersion\":1,\"entityClassLevel\":\"SubKey\",\"status\":"
    "\"active\","
    "\"payload\":{\"stock\":12},\"createdAt\":\"2026-01-01T00:00:00Z\","
    "\"updatedAt\":\"2026-01-01T00:00:00Z\",\"eTag\":\"etag-1\"}}";

static const char k_relationship_body[] =
    "{\"status\":200,\"data\":{\"id\":\"r-123\",\"entityAId\":\"u123\","
    "\"entityBId\":\"s456\",\"relationshipClass\":\"ProductOwner\","
    "\"relationshipClassVersion\":1,\"status\":\"active\",\"payload\":{"
    "\"role\":\"admin\"},"
    "\"eTag\":\"1\"}}";

static const char k_entity_list_body[] =
    "{\"data\":[{\"id\":\"i789\",\"entityClass\":\"user\","
    "\"entityClassVersion\":1},"
    "{\"id\":\"i790\",\"entityClass\":\"user\",\"entityClassVersion\":2}],"
    "\"links\":{\"self\":\"/self\",\"next\":\"/next\"},"
    "\"meta\":{\"has_next\":true,\"next_cursor\":\"TjIw\",\"limit\":2}}";

/* ---- Entities ------------------------------------------------------------- */

static void create_entity_request_and_result(void** state)
{
    (void)state;
    pubnub_context_t*                     ctx = ctx_create();
    pubnub_data_sync_create_entity_opts_t opts =
        PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT;
    assert_non_null(ctx);
    opts.id                   = "e1";
    opts.entity_class         = "product";
    opts.entity_class_version = 1;
    opts.entity_class_level   = PUBNUB_DATA_SYNC_CLASS_LEVEL_SUBKEY;
    opts.status               = "active";
    opts.payload              = "{\"stock\":12}";
    opts.timeout_ms           = 1234;

    pubnub_future_t fut = pubnub_data_sync_create_entity(ctx, &opts);
    assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
    assert_int_equal(1, s_send_count);
    assert_int_equal(PUBNUB_HTTP_POST, s_req[0]->method);
    assert_int_equal(1234, s_req[0]->timeout_ms);
    assert_path(s_req[0], "entities", NULL);
    assert_header(s_req[0], "Content-Type", ENTITY_CT);
    assert_header(s_req[0], "If-Match", NULL);
    assert_body(s_req[0],
                "{\"data\":{\"id\":\"e1\",\"entityClass\":\"product\","
                "\"entityClassVersion\":1,"
                "\"entityClassLevel\":\"SubKey\",\"status\":\"active\","
                "\"payload\":{\"stock\":12}}}");

    complete(ctx, 0, 201, k_entity_body);
    assert_int_equal(PUBNUB_OK, pubnub_future_status(fut));

    const pubnub_data_sync_entity_t e = pubnub_data_sync_create_entity_result(fut);
    assert_view(e.id, "e1");
    assert_view(e.entity_class, "product");
    assert_int_equal(1, e.entity_class_version);
    assert_view(e.entity_class_level, "SubKey");
    assert_view(e.etag, "etag-1");
    assert_non_null(e.payload);

    /* Accessors of another family or shape answer zero. */
    assert_int_equal(0, pubnub_data_sync_get_relationship_result(fut).id.len);
    assert_int_equal(0, pubnub_data_sync_get_entities_result(fut).count);
    assert_int_equal(
        0, pubnub_data_sync_get_entities_result_entity_at(fut, 0).id.len);

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static void get_entity_uses_bodyless_get(void** state)
{
    (void)state;
    pubnub_context_t* ctx = ctx_create();
    pubnub_data_sync_get_entity_opts_t opts = PUBNUB_DATA_SYNC_GET_ENTITY_OPTS_INIT;
    assert_non_null(ctx);
    opts.id = "e 1";

    pubnub_future_t fut = pubnub_data_sync_get_entity(ctx, &opts);
    assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
    assert_int_equal(PUBNUB_HTTP_GET, s_req[0]->method);
    assert_int_equal(7500, s_req[0]->timeout_ms);
    assert_path(s_req[0], "entities", "e%201");
    assert_header(s_req[0], "Content-Type", NULL);
    assert_body(s_req[0], NULL);

    complete(ctx, 0, 200, k_entity_body);
    assert_int_equal(PUBNUB_OK, pubnub_future_status(fut));
    assert_view(pubnub_data_sync_get_entity_result(fut).id, "e1");

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static void get_entities_query_page_and_items(void** state)
{
    (void)state;
    pubnub_context_t*                    ctx = ctx_create();
    pubnub_data_sync_get_entities_opts_t opts =
        PUBNUB_DATA_SYNC_GET_ENTITIES_OPTS_INIT;
    assert_non_null(ctx);
    opts.entity_class         = "user";
    opts.entity_class_version = 2;
    opts.entity_class_level   = PUBNUB_DATA_SYNC_CLASS_LEVEL_GLOBAL;
    opts.cursor               = "TjIw";
    opts.filter_fast          = "status == 'active'";
    opts.sort                 = "createdAt:desc";

    pubnub_future_t fut = pubnub_data_sync_get_entities(ctx, &opts);
    assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
    assert_int_equal(PUBNUB_HTTP_GET, s_req[0]->method);
    assert_path(s_req[0], "entities", NULL);
    assert_query(s_req[0], "entity_class", "user");
    assert_query(s_req[0], "entity_class_version", "2");
    assert_query(s_req[0], "entity_class_level", "Global");
    assert_query(s_req[0], "limit", "20");
    assert_query(s_req[0], "cursor", "TjIw");
    assert_query(s_req[0], "filter_fast", "status%20%3D%3D%20%27active%27");
    assert_query(s_req[0], "filter", NULL);
    assert_query(s_req[0], "sort", "createdAt%3Adesc");

    complete(ctx, 0, 200, k_entity_list_body);
    assert_int_equal(PUBNUB_OK, pubnub_future_status(fut));

    const pubnub_data_sync_page_t page = pubnub_data_sync_get_entities_result(fut);
    assert_int_equal(2, page.count);
    assert_int_equal(2, page.limit);
    assert_int_equal(1, page.has_next);
    assert_view(page.next_cursor, "TjIw");
    assert_view(page.self_link, "/self");
    assert_view(page.next_link, "/next");

    /* Forward, backward and out-of-range access. */
    assert_view(pubnub_data_sync_get_entities_result_entity_at(fut, 0).id, "i789");
    assert_int_equal(
        2, pubnub_data_sync_get_entities_result_entity_at(fut, 1).entity_class_version);
    assert_view(pubnub_data_sync_get_entities_result_entity_at(fut, 0).id, "i789");
    assert_int_equal(
        0, pubnub_data_sync_get_entities_result_entity_at(fut, 2).id.len);
    assert_int_equal(0, pubnub_data_sync_get_entity_result(fut).id.len);

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static void set_entity_puts_with_if_match(void** state)
{
    (void)state;
    pubnub_context_t* ctx = ctx_create();
    pubnub_data_sync_set_entity_opts_t opts = PUBNUB_DATA_SYNC_SET_ENTITY_OPTS_INIT;
    assert_non_null(ctx);
    opts.id                   = "e1";
    opts.entity_class_version = 3;
    opts.payload              = "{}";
    opts.if_match             = "etag-1";

    pubnub_future_t fut = pubnub_data_sync_set_entity(ctx, &opts);
    assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
    assert_int_equal(PUBNUB_HTTP_PUT, s_req[0]->method);
    assert_path(s_req[0], "entities", "e1");
    assert_header(s_req[0], "Content-Type", ENTITY_CT);
    assert_header(s_req[0], "If-Match", "etag-1");
    assert_body(s_req[0], "{\"data\":{\"entityClassVersion\":3,\"payload\":{}}}");

    complete(ctx, 0, 200, k_entity_body);
    assert_view(pubnub_data_sync_set_entity_result(fut).etag, "etag-1");

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static void update_entity_patches_with_json_patch_type(void** state)
{
    (void)state;
    pubnub_context_t*                     ctx = ctx_create();
    pubnub_data_sync_update_entity_opts_t opts =
        PUBNUB_DATA_SYNC_UPDATE_ENTITY_OPTS_INIT;
    const pubnub_data_sync_patch_op_t ops[] = {
        {.op = PUBNUB_DATA_SYNC_PATCH_REPLACE, .path = "/payload/stock", .value = "8"},
        {.op = PUBNUB_DATA_SYNC_PATCH_REMOVE, .path = "/payload/tags"},
    };
    assert_non_null(ctx);
    opts.id              = "e1";
    opts.operations      = ops;
    opts.operation_count = 2;
    opts.if_match        = ""; /* empty means unconditional */

    pubnub_future_t fut = pubnub_data_sync_update_entity(ctx, &opts);
    assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
    assert_int_equal(PUBNUB_HTTP_PATCH, s_req[0]->method);
    assert_path(s_req[0], "entities", "e1");
    assert_header(s_req[0], "Content-Type", PATCH_CT);
    assert_header(s_req[0], "If-Match", NULL);
    assert_body(s_req[0],
                "[{\"op\":\"replace\",\"path\":\"/payload/stock\",\"value\":8},"
                "{\"op\":\"remove\",\"path\":\"/payload/tags\"}]");

    complete(ctx, 0, 200, k_entity_body);
    assert_view(pubnub_data_sync_update_entity_result(fut).id, "e1");

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static void remove_entity_accepts_empty_body(void** state)
{
    (void)state;
    pubnub_context_t*                     ctx = ctx_create();
    pubnub_data_sync_remove_entity_opts_t opts =
        PUBNUB_DATA_SYNC_REMOVE_ENTITY_OPTS_INIT;
    assert_non_null(ctx);
    opts.id       = "e1";
    opts.if_match = "etag-1";

    pubnub_future_t fut = pubnub_data_sync_remove_entity(ctx, &opts);
    assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
    assert_int_equal(PUBNUB_HTTP_DELETE, s_req[0]->method);
    assert_path(s_req[0], "entities", "e1");
    assert_header(s_req[0], "Content-Type", NULL);
    assert_header(s_req[0], "If-Match", "etag-1");
    assert_body(s_req[0], NULL);

    complete(ctx, 0, 204, NULL);
    assert_int_equal(PUBNUB_OK, pubnub_future_status(fut));
    assert_int_equal(204, pubnub_response_status_code(fut));
    pubnub_future_release(fut);

    fut = pubnub_data_sync_remove_entity(ctx, &opts);
    complete(ctx, 1, 200, "{\"status\":200}");
    assert_int_equal(PUBNUB_OK, pubnub_future_status(fut));

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

/* ---- Relationships -------------------------------------------------------- */

static void create_relationship_request_and_result(void** state)
{
    (void)state;
    pubnub_context_t*                           ctx = ctx_create();
    pubnub_data_sync_create_relationship_opts_t opts =
        PUBNUB_DATA_SYNC_CREATE_RELATIONSHIP_OPTS_INIT;
    assert_non_null(ctx);
    opts.entity_a_id                = "u123";
    opts.entity_b_id                = "s456";
    opts.relationship_class         = "ProductOwner";
    opts.relationship_class_version = 1;
    opts.payload                    = "{\"role\":\"admin\"}";

    pubnub_future_t fut = pubnub_data_sync_create_relationship(ctx, &opts);
    assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
    assert_int_equal(PUBNUB_HTTP_POST, s_req[0]->method);
    assert_path(s_req[0], "relationships", NULL);
    assert_header(s_req[0], "Content-Type", RELATIONSHIP_CT);
    assert_body(
        s_req[0],
        "{\"data\":{\"entityAId\":\"u123\",\"entityBId\":\"s456\","
        "\"relationshipClass\":\"ProductOwner\",\"relationshipClassVersion\":1,"
        "\"payload\":{\"role\":\"admin\"}}}");

    complete(ctx, 0, 201, k_relationship_body);
    const pubnub_data_sync_relationship_t r =
        pubnub_data_sync_create_relationship_result(fut);
    assert_view(r.id, "r-123");
    assert_view(r.entity_a_id, "u123");
    assert_view(r.entity_b_id, "s456");
    assert_view(r.relationship_class, "ProductOwner");
    assert_int_equal(1, r.relationship_class_version);
    assert_non_null(r.payload);
    assert_int_equal(0, pubnub_data_sync_create_entity_result(fut).id.len);

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static void relationship_item_operations_shape(void** state)
{
    (void)state;
    pubnub_context_t* ctx = ctx_create();
    assert_non_null(ctx);

    pubnub_data_sync_get_relationship_opts_t gopts =
        PUBNUB_DATA_SYNC_GET_RELATIONSHIP_OPTS_INIT;
    gopts.id            = "r-123";
    pubnub_future_t fut = pubnub_data_sync_get_relationship(ctx, &gopts);
    assert_int_equal(PUBNUB_HTTP_GET, s_req[0]->method);
    assert_path(s_req[0], "relationships", "r-123");
    complete(ctx, 0, 200, k_relationship_body);
    assert_view(pubnub_data_sync_get_relationship_result(fut).id, "r-123");
    pubnub_future_release(fut);

    pubnub_data_sync_set_relationship_opts_t sopts =
        PUBNUB_DATA_SYNC_SET_RELATIONSHIP_OPTS_INIT;
    sopts.id                         = "r-123";
    sopts.entity_a_id                = "u123";
    sopts.relationship_class_version = 1;
    sopts.status                     = "inactive";
    sopts.if_match                   = "1";
    fut = pubnub_data_sync_set_relationship(ctx, &sopts);
    assert_int_equal(PUBNUB_HTTP_PUT, s_req[1]->method);
    assert_path(s_req[1], "relationships", "r-123");
    assert_header(s_req[1], "Content-Type", RELATIONSHIP_CT);
    assert_header(s_req[1], "If-Match", "1");
    assert_body(
        s_req[1],
        "{\"data\":{\"entityAId\":\"u123\",\"relationshipClassVersion\":1,"
        "\"status\":\"inactive\"}}");
    complete(ctx, 1, 200, k_relationship_body);
    assert_view(pubnub_data_sync_set_relationship_result(fut).status, "active");
    pubnub_future_release(fut);

    const pubnub_data_sync_patch_op_t ops[] = {
        {.op = PUBNUB_DATA_SYNC_PATCH_ADD, .path = "/payload/note", .value = "\"x\""},
    };
    pubnub_data_sync_update_relationship_opts_t uopts =
        PUBNUB_DATA_SYNC_UPDATE_RELATIONSHIP_OPTS_INIT;
    uopts.id              = "r-123";
    uopts.operations      = ops;
    uopts.operation_count = 1;
    fut                   = pubnub_data_sync_update_relationship(ctx, &uopts);
    assert_int_equal(PUBNUB_HTTP_PATCH, s_req[2]->method);
    assert_header(s_req[2], "Content-Type", PATCH_CT);
    assert_body(
        s_req[2], "[{\"op\":\"add\",\"path\":\"/payload/note\",\"value\":\"x\"}]");
    complete(ctx, 2, 200, k_relationship_body);
    assert_view(pubnub_data_sync_update_relationship_result(fut).id, "r-123");
    pubnub_future_release(fut);

    pubnub_data_sync_remove_relationship_opts_t ropts =
        PUBNUB_DATA_SYNC_REMOVE_RELATIONSHIP_OPTS_INIT;
    ropts.id = "r-123";
    fut      = pubnub_data_sync_remove_relationship(ctx, &ropts);
    assert_int_equal(PUBNUB_HTTP_DELETE, s_req[3]->method);
    assert_path(s_req[3], "relationships", "r-123");
    assert_header(s_req[3], "If-Match", NULL);
    complete(ctx, 3, 200, "");
    assert_int_equal(PUBNUB_OK, pubnub_future_status(fut));
    pubnub_future_release(fut);

    pubnub_destroy(ctx);
}

static void get_relationships_query_and_items(void** state)
{
    (void)state;
    pubnub_context_t*                         ctx = ctx_create();
    pubnub_data_sync_get_relationships_opts_t opts =
        PUBNUB_DATA_SYNC_GET_RELATIONSHIPS_OPTS_INIT;
    assert_non_null(ctx);
    opts.relationship_class = "ProductOwner";
    opts.entity_b_id        = "s456";
    opts.limit              = 5;
    opts.filter             = "role == 'admin'";

    pubnub_future_t fut = pubnub_data_sync_get_relationships(ctx, &opts);
    assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
    assert_path(s_req[0], "relationships", NULL);
    assert_query(s_req[0], "relationship_class", "ProductOwner");
    assert_query(s_req[0], "relationship_class_version", NULL);
    assert_query(s_req[0], "entity_a_id", NULL);
    assert_query(s_req[0], "entity_b_id", "s456");
    assert_query(s_req[0], "limit", "5");
    assert_query(s_req[0], "filter", "role%20%3D%3D%20%27admin%27");

    complete(ctx,
             0,
             200,
             "{\"data\":[{\"id\":\"r-123\",\"entityAId\":\"u123\","
             "\"entityBId\":\"s456\"}],"
             "\"meta\":{\"has_next\":false,\"limit\":5}}");
    const pubnub_data_sync_page_t page =
        pubnub_data_sync_get_relationships_result(fut);
    assert_int_equal(1, page.count);
    assert_int_equal(0, page.has_next);
    assert_int_equal(0, page.next_cursor.len);
    const pubnub_data_sync_relationship_t r =
        pubnub_data_sync_get_relationships_result_relationship_at(fut, 0);
    assert_view(r.entity_b_id, "s456");
    assert_int_equal(0, pubnub_data_sync_get_entities_result(fut).count);

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

/* ---- Errors and retry ----------------------------------------------------- */

static void http_error_completes_with_server_error_and_status(void** state)
{
    (void)state;
    pubnub_context_t* ctx = ctx_create();
    pubnub_data_sync_set_entity_opts_t opts = PUBNUB_DATA_SYNC_SET_ENTITY_OPTS_INIT;
    assert_non_null(ctx);
    opts.id                   = "e1";
    opts.entity_class_version = 1;
    opts.if_match             = "stale";

    pubnub_future_t fut = pubnub_data_sync_set_entity(ctx, &opts);
    complete(ctx, 0, 412, "{\"error\":{\"message\":\"Precondition Failed\"}}");
    assert_int_equal(PUBNUB_ERR_SERVER, pubnub_future_status(fut));
    assert_int_equal(412, pubnub_response_status_code(fut));
    assert_int_equal(0, pubnub_data_sync_set_entity_result(fut).id.len);
    assert_int_equal(1, s_send_count);

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static void success_status_with_non_object_body_is_an_error(void** state)
{
    (void)state;
    pubnub_context_t* ctx = ctx_create();
    pubnub_data_sync_get_entity_opts_t opts = PUBNUB_DATA_SYNC_GET_ENTITY_OPTS_INIT;
    assert_non_null(ctx);
    opts.id = "e1";

    pubnub_future_t fut = pubnub_data_sync_get_entity(ctx, &opts);
    complete(ctx, 0, 200, "<html>");
    assert_int_not_equal(PUBNUB_OK, pubnub_future_status(fut));
    assert_int_equal(0, pubnub_data_sync_get_entity_result(fut).id.len);

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static void server_errors_are_not_retried_by_default(void** state)
{
    (void)state;
    pubnub_data_sync_get_entity_opts_t opts = PUBNUB_DATA_SYNC_GET_ENTITY_OPTS_INIT;
    pubnub_context_t* ctx = ctx_create();
    pubnub_future_t   fut;
    assert_non_null(ctx);
    opts.id = "e1";

    fut = pubnub_data_sync_get_entity(ctx, &opts);
    complete(ctx, 0, 503, "{}");
    assert_true(pubnub_future_is_ready(fut));
    assert_int_equal(PUBNUB_ERR_SERVER, pubnub_future_status(fut));
    pubnub_future_release(fut);
    pubnub_destroy(ctx);

#if PUBNUB_ENABLE_RETRY
    /* Removing the exclusion maps Data Sync onto its own retry group. */
    ctx = ctx_create_with(0U);
    assert_non_null(ctx);
    fut = pubnub_data_sync_get_entity(ctx, &opts);
    complete(ctx, 0, 503, "{}");
    assert_false(pubnub_future_is_ready(fut));
    pubnub_future_release(fut);
    pubnub_destroy(ctx);
#endif
}

/* ---- Validation ----------------------------------------------------------- */

static void assert_rejected(pubnub_future_t fut)
{
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pubnub_future_status(fut));
    assert_int_equal(0, s_send_count);
    pubnub_future_release(fut);
}

static void invalid_arguments_are_rejected_before_sending(void** state)
{
    (void)state;
    pubnub_context_t* ctx = ctx_create();
    assert_non_null(ctx);

    assert_rejected(pubnub_data_sync_create_entity(ctx, NULL));
    assert_rejected(pubnub_data_sync_get_entity(ctx, NULL));
    assert_rejected(pubnub_data_sync_get_entities(ctx, NULL));
    assert_rejected(pubnub_data_sync_set_entity(ctx, NULL));
    assert_rejected(pubnub_data_sync_update_entity(ctx, NULL));
    assert_rejected(pubnub_data_sync_remove_entity(ctx, NULL));
    assert_rejected(pubnub_data_sync_create_relationship(ctx, NULL));
    assert_rejected(pubnub_data_sync_get_relationship(ctx, NULL));
    assert_rejected(pubnub_data_sync_get_relationships(ctx, NULL));
    assert_rejected(pubnub_data_sync_set_relationship(ctx, NULL));
    assert_rejected(pubnub_data_sync_update_relationship(ctx, NULL));
    assert_rejected(pubnub_data_sync_remove_relationship(ctx, NULL));

    {
        pubnub_data_sync_create_entity_opts_t o =
            PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT;
        o.entity_class_version = 1;
        assert_rejected(pubnub_data_sync_create_entity(ctx, &o)); /* no class */
        o.entity_class         = "c";
        o.entity_class_version = 0;
        assert_rejected(pubnub_data_sync_create_entity(ctx, &o)); /* version 0 */
        o.entity_class_version = 1;
        o.entity_class_level   = (pubnub_data_sync_class_level_t)9;
        assert_rejected(pubnub_data_sync_create_entity(ctx, &o)); /* bad level */
        o.entity_class_level = PUBNUB_DATA_SYNC_CLASS_LEVEL_UNSET;
        o.payload            = "";
        assert_rejected(pubnub_data_sync_create_entity(ctx, &o)); /* empty payload */
    }
    {
        pubnub_data_sync_get_entities_opts_t o =
            PUBNUB_DATA_SYNC_GET_ENTITIES_OPTS_INIT;
        assert_rejected(pubnub_data_sync_get_entities(ctx, &o)); /* no class */
        o.entity_class = "c";
        o.filter_fast  = "a == 1";
        o.filter       = "b == 2";
        assert_rejected(pubnub_data_sync_get_entities(ctx, &o)); /* both filters */
        o.filter               = NULL;
        o.entity_class_version = 0x80000000U;
        assert_rejected(
            pubnub_data_sync_get_entities(ctx, &o)); /* version > INT_MAX */
    }
    {
        pubnub_data_sync_set_entity_opts_t o = PUBNUB_DATA_SYNC_SET_ENTITY_OPTS_INIT;
        o.entity_class_version = 1;
        assert_rejected(pubnub_data_sync_set_entity(ctx, &o)); /* no id */
        o.id                   = "e1";
        o.entity_class_version = 0;
        assert_rejected(pubnub_data_sync_set_entity(ctx, &o)); /* version 0 */
    }
    {
        pubnub_data_sync_update_entity_opts_t o =
            PUBNUB_DATA_SYNC_UPDATE_ENTITY_OPTS_INIT;
        o.id = "e1";
        assert_rejected(pubnub_data_sync_update_entity(ctx, &o)); /* no operations */
    }
    {
        pubnub_data_sync_get_entity_opts_t g = PUBNUB_DATA_SYNC_GET_ENTITY_OPTS_INIT;
        g.id = "";
        assert_rejected(pubnub_data_sync_get_entity(ctx, &g));
        pubnub_data_sync_remove_entity_opts_t r =
            PUBNUB_DATA_SYNC_REMOVE_ENTITY_OPTS_INIT;
        assert_rejected(pubnub_data_sync_remove_entity(ctx, &r));
    }
    {
        pubnub_data_sync_create_relationship_opts_t o =
            PUBNUB_DATA_SYNC_CREATE_RELATIONSHIP_OPTS_INIT;
        o.entity_b_id                = "b";
        o.relationship_class         = "c";
        o.relationship_class_version = 1;
        assert_rejected(pubnub_data_sync_create_relationship(ctx, &o)); /* no A */
        o.entity_a_id = "a";
        o.entity_b_id = NULL;
        assert_rejected(pubnub_data_sync_create_relationship(ctx, &o)); /* no B */
        o.entity_b_id        = "b";
        o.relationship_class = NULL;
        assert_rejected(pubnub_data_sync_create_relationship(ctx, &o)); /* no class */
        o.relationship_class         = "c";
        o.relationship_class_version = 0;
        assert_rejected(pubnub_data_sync_create_relationship(ctx, &o)); /* version 0 */
    }
    {
        pubnub_data_sync_get_relationships_opts_t o =
            PUBNUB_DATA_SYNC_GET_RELATIONSHIPS_OPTS_INIT;
        assert_rejected(pubnub_data_sync_get_relationships(ctx, &o)); /* no class */
        o.relationship_class = "c";
        o.filter_fast        = "a == 1";
        o.filter             = "b == 2";
        assert_rejected(
            pubnub_data_sync_get_relationships(ctx, &o)); /* both filters */
    }
    {
        pubnub_data_sync_set_relationship_opts_t o =
            PUBNUB_DATA_SYNC_SET_RELATIONSHIP_OPTS_INIT;
        o.id = "r";
        assert_rejected(pubnub_data_sync_set_relationship(ctx, &o)); /* version 0 */
        pubnub_data_sync_update_relationship_opts_t u =
            PUBNUB_DATA_SYNC_UPDATE_RELATIONSHIP_OPTS_INIT;
        pubnub_data_sync_patch_op_t bad = {.op   = PUBNUB_DATA_SYNC_PATCH_COPY,
                                           .path = "/a"};
        u.id                            = "r";
        u.operations                    = &bad;
        u.operation_count               = 1;
        assert_rejected(pubnub_data_sync_update_relationship(
            ctx, &u)); /* COPY without from */
    }
    {
        pubnub_data_sync_set_entity_opts_t o = PUBNUB_DATA_SYNC_SET_ENTITY_OPTS_INIT;
        o.id                   = "e1";
        o.entity_class_version = 1;
        o.if_match             = "bad\r\nX-Injected: 1";
        assert_rejected(pubnub_data_sync_set_entity(ctx, &o)); /* header injection */
    }

    pubnub_destroy(ctx);
}

static void null_context_fails_without_crashing(void** state)
{
    (void)state;
    pubnub_data_sync_get_entity_opts_t opts = PUBNUB_DATA_SYNC_GET_ENTITY_OPTS_INIT;
    opts.id = "e1";

    pubnub_future_t fut = pubnub_data_sync_get_entity(NULL, &opts);
    assert_true(pubnub_future_is_ready(fut));
    assert_int_not_equal(PUBNUB_OK, pubnub_future_status(fut));
    assert_int_equal(0, pubnub_data_sync_get_entity_result(fut).id.len);
    pubnub_future_release(fut);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(create_entity_request_and_result),
        cmocka_unit_test(get_entity_uses_bodyless_get),
        cmocka_unit_test(get_entities_query_page_and_items),
        cmocka_unit_test(set_entity_puts_with_if_match),
        cmocka_unit_test(update_entity_patches_with_json_patch_type),
        cmocka_unit_test(remove_entity_accepts_empty_body),
        cmocka_unit_test(create_relationship_request_and_result),
        cmocka_unit_test(relationship_item_operations_shape),
        cmocka_unit_test(get_relationships_query_and_items),
        cmocka_unit_test(http_error_completes_with_server_error_and_status),
        cmocka_unit_test(success_status_with_non_object_body_is_an_error),
        cmocka_unit_test(server_errors_are_not_retried_by_default),
        cmocka_unit_test(invalid_arguments_are_rejected_before_sending),
        cmocka_unit_test(null_context_fails_without_crashing),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
