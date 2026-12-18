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
#define USER_CT       "application/vnd.pubnub.objects.user+json;version=1"
#define CHANNEL_CT    "application/vnd.pubnub.objects.channel+json;version=1"
#define MEMBERSHIP_CT "application/vnd.pubnub.objects.membership+json;version=1"
#define PATCH_CT      "application/json-patch+json"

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

static const char k_user_body[] =
    "{\"status\":201,\"data\":{\"id\":\"alice\",\"entityClass\":\"User\","
    "\"entityClassVersion\":1,\"entityClassLevel\":\"Global\",\"status\":"
    "\"active\",\"payload\":{\"name\":\"Alice\"},\"eTag\":\"u-1\"}}";

static const char k_channel_body[] =
    "{\"status\":200,\"data\":{\"id\":\"general\",\"entityClass\":\"Channel\","
    "\"entityClassVersion\":1,\"entityClassLevel\":\"Global\","
    "\"payload\":{\"name\":\"General\"},\"eTag\":\"c-1\"}}";

static const char k_membership_body[] =
    "{\"status\":201,\"data\":{\"id\":\"m-123\",\"channelId\":\"general\","
    "\"userId\":\"alice\",\"relationshipClass\":\"Membership\","
    "\"relationshipClassVersion\":1,\"status\":\"active\","
    "\"payload\":{\"role\":\"moderator\"},\"eTag\":\"1\"}}";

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
    assert_int_equal(0, pubnub_data_sync_create_user_result(fut).id.len);
    assert_int_equal(0, pubnub_data_sync_create_channel_result(fut).id.len);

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
    assert_int_equal(0, pubnub_data_sync_get_memberships_result(fut).count);

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

/* ---- Users ---------------------------------------------------------------- */

static void create_user_without_class_uses_users_collection(void** state)
{
    (void)state;
    pubnub_context_t*                   ctx = ctx_create();
    pubnub_data_sync_create_user_opts_t opts =
        PUBNUB_DATA_SYNC_CREATE_USER_OPTS_INIT;
    assert_non_null(ctx);
    opts.id                   = "alice";
    opts.entity_class_version = 1;
    opts.payload              = "{\"name\":\"Alice\"}";

    pubnub_future_t fut = pubnub_data_sync_create_user(ctx, &opts);
    assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
    assert_int_equal(PUBNUB_HTTP_POST, s_req[0]->method);
    assert_path(s_req[0], "users", NULL);
    assert_header(s_req[0], "Content-Type", USER_CT);
    assert_header(s_req[0], "If-Match", NULL);
    assert_body(s_req[0],
                "{\"data\":{\"id\":\"alice\",\"entityClassVersion\":1,"
                "\"payload\":{\"name\":\"Alice\"}}}");

    complete(ctx, 0, 201, k_user_body);
    assert_int_equal(PUBNUB_OK, pubnub_future_status(fut));

    const pubnub_data_sync_user_t u = pubnub_data_sync_create_user_result(fut);
    assert_view(u.id, "alice");
    assert_view(u.entity_class, "User");
    assert_int_equal(1, u.entity_class_version);
    assert_view(u.entity_class_level, "Global");
    assert_view(u.status, "active");
    assert_view(u.etag, "u-1");
    assert_non_null(u.payload);

    /* Users share the entity shape but not the entity family. */
    assert_int_equal(0, pubnub_data_sync_create_entity_result(fut).id.len);
    assert_int_equal(0, pubnub_data_sync_create_channel_result(fut).id.len);
    assert_int_equal(0, pubnub_data_sync_create_membership_result(fut).id.len);

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static void user_item_operations_shape(void** state)
{
    (void)state;
    pubnub_context_t* ctx = ctx_create();
    assert_non_null(ctx);

    pubnub_data_sync_get_user_opts_t gopts = PUBNUB_DATA_SYNC_GET_USER_OPTS_INIT;
    gopts.id            = "alice@example.com";
    gopts.timeout_ms    = 900;
    pubnub_future_t fut = pubnub_data_sync_get_user(ctx, &gopts);
    assert_int_equal(PUBNUB_HTTP_GET, s_req[0]->method);
    assert_int_equal(900, s_req[0]->timeout_ms);
    assert_path(s_req[0], "users", "alice%40example.com");
    assert_header(s_req[0], "Content-Type", NULL);
    assert_body(s_req[0], NULL);
    complete(ctx, 0, 200, k_user_body);
    assert_view(pubnub_data_sync_get_user_result(fut).id, "alice");
    pubnub_future_release(fut);

    pubnub_data_sync_set_user_opts_t sopts = PUBNUB_DATA_SYNC_SET_USER_OPTS_INIT;
    sopts.id                   = "alice";
    sopts.entity_class         = "User";
    sopts.entity_class_version = 1;
    sopts.entity_class_level   = PUBNUB_DATA_SYNC_CLASS_LEVEL_GLOBAL;
    sopts.status               = "active";
    sopts.payload              = "{\"name\":\"Alice L.\"}";
    sopts.if_match             = "u-1";
    fut                        = pubnub_data_sync_set_user(ctx, &sopts);
    assert_int_equal(PUBNUB_HTTP_PUT, s_req[1]->method);
    assert_path(s_req[1], "users", "alice");
    assert_header(s_req[1], "Content-Type", USER_CT);
    assert_header(s_req[1], "If-Match", "u-1");
    assert_body(s_req[1],
                "{\"data\":{\"entityClass\":\"User\",\"entityClassVersion\":1,"
                "\"entityClassLevel\":\"Global\",\"status\":\"active\","
                "\"payload\":{\"name\":\"Alice L.\"}}}");
    complete(ctx, 1, 200, k_user_body);
    assert_view(pubnub_data_sync_set_user_result(fut).etag, "u-1");
    pubnub_future_release(fut);

    const pubnub_data_sync_patch_op_t ops[] = {
        {.op = PUBNUB_DATA_SYNC_PATCH_TEST,    .path = "/status", .value = "\"active\""},
        {.op = PUBNUB_DATA_SYNC_PATCH_REPLACE, .path = "/status", .value = "\"away\""  },
    };
    pubnub_data_sync_update_user_opts_t uopts =
        PUBNUB_DATA_SYNC_UPDATE_USER_OPTS_INIT;
    uopts.id              = "alice";
    uopts.operations      = ops;
    uopts.operation_count = 2;
    uopts.if_match        = "u-1";
    fut                   = pubnub_data_sync_update_user(ctx, &uopts);
    assert_int_equal(PUBNUB_HTTP_PATCH, s_req[2]->method);
    assert_path(s_req[2], "users", "alice");
    assert_header(s_req[2], "Content-Type", PATCH_CT);
    assert_header(s_req[2], "If-Match", "u-1");
    assert_body(
        s_req[2],
        "[{\"op\":\"test\",\"path\":\"/status\",\"value\":\"active\"},"
        "{\"op\":\"replace\",\"path\":\"/status\",\"value\":\"away\"}]");
    complete(ctx, 2, 200, k_user_body);
    assert_view(pubnub_data_sync_update_user_result(fut).id, "alice");
    pubnub_future_release(fut);

    pubnub_data_sync_remove_user_opts_t ropts =
        PUBNUB_DATA_SYNC_REMOVE_USER_OPTS_INIT;
    ropts.id = "alice";
    fut      = pubnub_data_sync_remove_user(ctx, &ropts);
    assert_int_equal(PUBNUB_HTTP_DELETE, s_req[3]->method);
    assert_path(s_req[3], "users", "alice");
    assert_header(s_req[3], "If-Match", NULL);
    assert_body(s_req[3], NULL);
    complete(ctx, 3, 200, "{\"status\":200}");
    assert_int_equal(PUBNUB_OK, pubnub_future_status(fut));
    pubnub_future_release(fut);

    pubnub_destroy(ctx);
}

static void get_users_without_class_and_items(void** state)
{
    (void)state;
    pubnub_context_t* ctx = ctx_create();
    pubnub_data_sync_get_users_opts_t opts = PUBNUB_DATA_SYNC_GET_USERS_OPTS_INIT;
    assert_non_null(ctx);
    opts.filter_fast = "status == 'active'";

    pubnub_future_t fut = pubnub_data_sync_get_users(ctx, &opts);
    assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
    assert_int_equal(PUBNUB_HTTP_GET, s_req[0]->method);
    assert_path(s_req[0], "users", NULL);
    assert_query(s_req[0], "entity_class", NULL);
    assert_query(s_req[0], "entity_class_version", NULL);
    assert_query(s_req[0], "entity_class_level", NULL);
    assert_query(s_req[0], "limit", "20");
    assert_query(s_req[0], "filter_fast", "status%20%3D%3D%20%27active%27");

    complete(ctx,
             0,
             200,
             "{\"data\":[{\"id\":\"alice\",\"entityClass\":\"User\"},"
             "{\"id\":\"bob\",\"entityClass\":\"Admin\"}],"
             "\"meta\":{\"has_next\":false,\"limit\":20}}");
    const pubnub_data_sync_page_t page = pubnub_data_sync_get_users_result(fut);
    assert_int_equal(2, page.count);
    assert_int_equal(0, page.has_next);
    assert_view(pubnub_data_sync_get_users_result_user_at(fut, 0).id, "alice");
    assert_view(pubnub_data_sync_get_users_result_user_at(fut, 1).entity_class,
                "Admin");
    assert_int_equal(0, pubnub_data_sync_get_users_result_user_at(fut, 2).id.len);
    assert_int_equal(0, pubnub_data_sync_get_entities_result(fut).count);
    assert_int_equal(0, pubnub_data_sync_get_channels_result(fut).count);
    assert_int_equal(
        0, pubnub_data_sync_get_channels_result_channel_at(fut, 0).id.len);

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

/* ---- Channels ------------------------------------------------------------- */

static void create_and_list_channels(void** state)
{
    (void)state;
    pubnub_context_t* ctx = ctx_create();
    assert_non_null(ctx);

    pubnub_data_sync_create_channel_opts_t copts =
        PUBNUB_DATA_SYNC_CREATE_CHANNEL_OPTS_INIT;
    copts.id                   = "general";
    copts.entity_class         = "Channel";
    copts.entity_class_version = 1;
    copts.entity_class_level   = PUBNUB_DATA_SYNC_CLASS_LEVEL_GLOBAL;
    copts.payload              = "{\"name\":\"General\"}";
    pubnub_future_t fut        = pubnub_data_sync_create_channel(ctx, &copts);
    assert_int_equal(PUBNUB_HTTP_POST, s_req[0]->method);
    assert_path(s_req[0], "channels", NULL);
    assert_header(s_req[0], "Content-Type", CHANNEL_CT);
    assert_body(s_req[0],
                "{\"data\":{\"id\":\"general\",\"entityClass\":\"Channel\","
                "\"entityClassVersion\":1,\"entityClassLevel\":\"Global\","
                "\"payload\":{\"name\":\"General\"}}}");
    complete(ctx, 0, 201, k_channel_body);
    const pubnub_data_sync_channel_t c =
        pubnub_data_sync_create_channel_result(fut);
    assert_view(c.id, "general");
    assert_view(c.entity_class, "Channel");
    assert_view(c.etag, "c-1");
    assert_int_equal(0, pubnub_data_sync_create_user_result(fut).id.len);
    pubnub_future_release(fut);

    pubnub_data_sync_get_channels_opts_t lopts =
        PUBNUB_DATA_SYNC_GET_CHANNELS_OPTS_INIT;
    lopts.entity_class         = "Channel";
    lopts.entity_class_version = 1;
    lopts.entity_class_level   = PUBNUB_DATA_SYNC_CLASS_LEVEL_GLOBAL;
    lopts.limit                = 100;
    lopts.cursor               = "TjIw";
    lopts.filter               = "payload.name == 'General'";
    lopts.sort                 = "id";
    fut                        = pubnub_data_sync_get_channels(ctx, &lopts);
    assert_int_equal(PUBNUB_HTTP_GET, s_req[1]->method);
    assert_path(s_req[1], "channels", NULL);
    assert_query(s_req[1], "entity_class", "Channel");
    assert_query(s_req[1], "entity_class_version", "1");
    assert_query(s_req[1], "entity_class_level", "Global");
    assert_query(s_req[1], "limit", "100");
    assert_query(s_req[1], "cursor", "TjIw");
    assert_query(s_req[1], "filter", "payload.name%20%3D%3D%20%27General%27");
    assert_query(s_req[1], "filter_fast", NULL);
    assert_query(s_req[1], "sort", "id");
    complete(
        ctx,
        1,
        200,
        "{\"data\":[{\"id\":\"general\",\"entityClassVersion\":1}],"
        "\"meta\":{\"has_next\":true,\"next_cursor\":\"TjQw\",\"limit\":100}}");
    const pubnub_data_sync_page_t page = pubnub_data_sync_get_channels_result(fut);
    assert_int_equal(1, page.count);
    assert_int_equal(1, page.has_next);
    assert_view(page.next_cursor, "TjQw");
    assert_view(pubnub_data_sync_get_channels_result_channel_at(fut, 0).id,
                "general");
    assert_int_equal(0, pubnub_data_sync_get_users_result(fut).count);
    pubnub_future_release(fut);

    pubnub_destroy(ctx);
}

static void channel_item_operations_shape(void** state)
{
    (void)state;
    pubnub_context_t* ctx = ctx_create();
    assert_non_null(ctx);

    pubnub_data_sync_get_channel_opts_t gopts =
        PUBNUB_DATA_SYNC_GET_CHANNEL_OPTS_INIT;
    gopts.id            = "general";
    pubnub_future_t fut = pubnub_data_sync_get_channel(ctx, &gopts);
    assert_int_equal(PUBNUB_HTTP_GET, s_req[0]->method);
    assert_path(s_req[0], "channels", "general");
    complete(ctx, 0, 200, k_channel_body);
    assert_view(pubnub_data_sync_get_channel_result(fut).id, "general");
    pubnub_future_release(fut);

    pubnub_data_sync_set_channel_opts_t sopts =
        PUBNUB_DATA_SYNC_SET_CHANNEL_OPTS_INIT;
    sopts.id                   = "general";
    sopts.entity_class_version = 1;
    fut                        = pubnub_data_sync_set_channel(ctx, &sopts);
    assert_int_equal(PUBNUB_HTTP_PUT, s_req[1]->method);
    assert_path(s_req[1], "channels", "general");
    assert_header(s_req[1], "Content-Type", CHANNEL_CT);
    assert_header(s_req[1], "If-Match", NULL);
    assert_body(s_req[1], "{\"data\":{\"entityClassVersion\":1}}");
    complete(ctx, 1, 201, k_channel_body);
    assert_int_equal(201, pubnub_response_status_code(fut));
    assert_view(pubnub_data_sync_set_channel_result(fut).id, "general");
    pubnub_future_release(fut);

    const pubnub_data_sync_patch_op_t ops[] = {
        {.op = PUBNUB_DATA_SYNC_PATCH_COPY, .path = "/payload/b", .from = "/payload/a"},
    };
    pubnub_data_sync_update_channel_opts_t uopts =
        PUBNUB_DATA_SYNC_UPDATE_CHANNEL_OPTS_INIT;
    uopts.id              = "general";
    uopts.operations      = ops;
    uopts.operation_count = 1;
    fut                   = pubnub_data_sync_update_channel(ctx, &uopts);
    assert_int_equal(PUBNUB_HTTP_PATCH, s_req[2]->method);
    assert_path(s_req[2], "channels", "general");
    assert_header(s_req[2], "Content-Type", PATCH_CT);
    assert_body(
        s_req[2],
        "[{\"op\":\"copy\",\"path\":\"/payload/b\",\"from\":\"/payload/a\"}]");
    complete(ctx, 2, 200, k_channel_body);
    assert_view(pubnub_data_sync_update_channel_result(fut).etag, "c-1");
    pubnub_future_release(fut);

    pubnub_data_sync_remove_channel_opts_t ropts =
        PUBNUB_DATA_SYNC_REMOVE_CHANNEL_OPTS_INIT;
    ropts.id       = "general";
    ropts.if_match = "c-1";
    fut            = pubnub_data_sync_remove_channel(ctx, &ropts);
    assert_int_equal(PUBNUB_HTTP_DELETE, s_req[3]->method);
    assert_path(s_req[3], "channels", "general");
    assert_header(s_req[3], "If-Match", "c-1");
    complete(ctx, 3, 204, NULL);
    assert_int_equal(PUBNUB_OK, pubnub_future_status(fut));
    pubnub_future_release(fut);

    pubnub_destroy(ctx);
}

/* ---- Memberships ---------------------------------------------------------- */

static void create_membership_request_and_result(void** state)
{
    (void)state;
    pubnub_context_t*                         ctx = ctx_create();
    pubnub_data_sync_create_membership_opts_t opts =
        PUBNUB_DATA_SYNC_CREATE_MEMBERSHIP_OPTS_INIT;
    assert_non_null(ctx);
    opts.channel_id                 = "general";
    opts.user_id                    = "alice";
    opts.relationship_class_version = 1;
    opts.status                     = "active";
    opts.payload                    = "{\"role\":\"moderator\"}";
    opts.timeout_ms                 = 4321;

    pubnub_future_t fut = pubnub_data_sync_create_membership(ctx, &opts);
    assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
    assert_int_equal(PUBNUB_HTTP_POST, s_req[0]->method);
    assert_int_equal(4321, s_req[0]->timeout_ms);
    assert_path(s_req[0], "memberships", NULL);
    assert_header(s_req[0], "Content-Type", MEMBERSHIP_CT);
    assert_body(s_req[0],
                "{\"data\":{\"channelId\":\"general\",\"userId\":\"alice\","
                "\"relationshipClassVersion\":1,\"status\":\"active\","
                "\"payload\":{\"role\":\"moderator\"}}}");

    complete(ctx, 0, 201, k_membership_body);
    assert_int_equal(PUBNUB_OK, pubnub_future_status(fut));
    const pubnub_data_sync_membership_t m =
        pubnub_data_sync_create_membership_result(fut);
    assert_view(m.id, "m-123");
    assert_view(m.channel_id, "general");
    assert_view(m.user_id, "alice");
    assert_view(m.relationship_class, "Membership");
    assert_int_equal(1, m.relationship_class_version);
    assert_view(m.status, "active");
    assert_view(m.etag, "1");
    assert_non_null(m.payload);

    /* Memberships share the relationship shape but not its family. */
    assert_int_equal(0, pubnub_data_sync_create_relationship_result(fut).id.len);
    assert_int_equal(0, pubnub_data_sync_create_user_result(fut).id.len);

    pubnub_future_release(fut);
    pubnub_destroy(ctx);
}

static void membership_item_operations_shape(void** state)
{
    (void)state;
    pubnub_context_t* ctx = ctx_create();
    assert_non_null(ctx);

    pubnub_data_sync_get_membership_opts_t gopts =
        PUBNUB_DATA_SYNC_GET_MEMBERSHIP_OPTS_INIT;
    gopts.id            = "m-123";
    pubnub_future_t fut = pubnub_data_sync_get_membership(ctx, &gopts);
    assert_int_equal(PUBNUB_HTTP_GET, s_req[0]->method);
    assert_path(s_req[0], "memberships", "m-123");
    assert_body(s_req[0], NULL);
    complete(ctx, 0, 200, k_membership_body);
    assert_view(pubnub_data_sync_get_membership_result(fut).user_id, "alice");
    pubnub_future_release(fut);

    pubnub_data_sync_set_membership_opts_t sopts =
        PUBNUB_DATA_SYNC_SET_MEMBERSHIP_OPTS_INIT;
    sopts.id                         = "m-123";
    sopts.channel_id                 = "general";
    sopts.relationship_class_version = 1;
    sopts.payload                    = "{\"role\":\"member\"}";
    sopts.if_match                   = "1";
    fut = pubnub_data_sync_set_membership(ctx, &sopts);
    assert_int_equal(PUBNUB_HTTP_PUT, s_req[1]->method);
    assert_path(s_req[1], "memberships", "m-123");
    assert_header(s_req[1], "Content-Type", MEMBERSHIP_CT);
    assert_header(s_req[1], "If-Match", "1");
    assert_body(s_req[1],
                "{\"data\":{\"channelId\":\"general\","
                "\"relationshipClassVersion\":1,"
                "\"payload\":{\"role\":\"member\"}}}");
    complete(ctx, 1, 200, k_membership_body);
    assert_view(pubnub_data_sync_set_membership_result(fut).channel_id, "general");
    pubnub_future_release(fut);

    const pubnub_data_sync_patch_op_t ops[] = {
        {.op    = PUBNUB_DATA_SYNC_PATCH_REPLACE,
         .path  = "/payload/role",
         .value = "\"admin\""},
    };
    pubnub_data_sync_update_membership_opts_t uopts =
        PUBNUB_DATA_SYNC_UPDATE_MEMBERSHIP_OPTS_INIT;
    uopts.id              = "m-123";
    uopts.operations      = ops;
    uopts.operation_count = 1;
    fut                   = pubnub_data_sync_update_membership(ctx, &uopts);
    assert_int_equal(PUBNUB_HTTP_PATCH, s_req[2]->method);
    assert_path(s_req[2], "memberships", "m-123");
    assert_header(s_req[2], "Content-Type", PATCH_CT);
    assert_body(
        s_req[2], "[{\"op\":\"replace\",\"path\":\"/payload/role\",\"value\":\"admin\"}]");
    complete(ctx, 2, 200, k_membership_body);
    assert_view(pubnub_data_sync_update_membership_result(fut).id, "m-123");
    pubnub_future_release(fut);

    pubnub_data_sync_remove_membership_opts_t ropts =
        PUBNUB_DATA_SYNC_REMOVE_MEMBERSHIP_OPTS_INIT;
    ropts.id = "m-123";
    fut      = pubnub_data_sync_remove_membership(ctx, &ropts);
    assert_int_equal(PUBNUB_HTTP_DELETE, s_req[3]->method);
    assert_path(s_req[3], "memberships", "m-123");
    assert_header(s_req[3], "If-Match", NULL);
    complete(ctx, 3, 200, "{\"status\":200}");
    assert_int_equal(PUBNUB_OK, pubnub_future_status(fut));
    pubnub_future_release(fut);

    pubnub_destroy(ctx);
}

static void get_memberships_query_and_items(void** state)
{
    (void)state;
    pubnub_context_t*                       ctx = ctx_create();
    pubnub_data_sync_get_memberships_opts_t opts =
        PUBNUB_DATA_SYNC_GET_MEMBERSHIPS_OPTS_INIT;
    assert_non_null(ctx);
    opts.user_id                    = "alice";
    opts.relationship_class_version = 1;
    opts.limit                      = 50;
    opts.sort                       = "createdAt:desc";

    pubnub_future_t fut = pubnub_data_sync_get_memberships(ctx, &opts);
    assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
    assert_int_equal(PUBNUB_HTTP_GET, s_req[0]->method);
    assert_path(s_req[0], "memberships", NULL);
    assert_query(s_req[0], "user_id", "alice");
    assert_query(s_req[0], "channel_id", NULL);
    assert_query(s_req[0], "relationship_class_version", "1");
    assert_query(s_req[0], "limit", "50");
    assert_query(s_req[0], "cursor", NULL);
    assert_query(s_req[0], "sort", "createdAt%3Adesc");

    complete(
        ctx,
        0,
        200,
        "{\"data\":[{\"id\":\"m-123\",\"channelId\":\"general\","
        "\"userId\":\"alice\",\"relationshipClass\":\"Membership\","
        "\"relationshipClassVersion\":1,\"status\":\"active\","
        "\"eTag\":\"1\",\"payload\":{\"role\":\"moderator\"}}],"
        "\"links\":{\"self\":\"/self\",\"next\":\"/next\"},"
        "\"meta\":{\"has_next\":true,\"next_cursor\":\"TjIw\",\"limit\":20}}");
    const pubnub_data_sync_page_t page =
        pubnub_data_sync_get_memberships_result(fut);
    assert_int_equal(1, page.count);
    assert_int_equal(1, page.has_next);
    assert_view(page.next_cursor, "TjIw");
    assert_view(page.next_link, "/next");
    const pubnub_data_sync_membership_t m =
        pubnub_data_sync_get_memberships_result_membership_at(fut, 0);
    assert_view(m.id, "m-123");
    assert_view(m.channel_id, "general");
    assert_view(m.user_id, "alice");
    assert_int_equal(
        0, pubnub_data_sync_get_memberships_result_membership_at(fut, 1).id.len);
    assert_int_equal(0, pubnub_data_sync_get_relationships_result(fut).count);
    assert_int_equal(
        0, pubnub_data_sync_get_relationships_result_relationship_at(fut, 0).id.len);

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
    assert_rejected(pubnub_data_sync_create_user(ctx, NULL));
    assert_rejected(pubnub_data_sync_get_user(ctx, NULL));
    assert_rejected(pubnub_data_sync_get_users(ctx, NULL));
    assert_rejected(pubnub_data_sync_set_user(ctx, NULL));
    assert_rejected(pubnub_data_sync_update_user(ctx, NULL));
    assert_rejected(pubnub_data_sync_remove_user(ctx, NULL));
    assert_rejected(pubnub_data_sync_create_channel(ctx, NULL));
    assert_rejected(pubnub_data_sync_get_channel(ctx, NULL));
    assert_rejected(pubnub_data_sync_get_channels(ctx, NULL));
    assert_rejected(pubnub_data_sync_set_channel(ctx, NULL));
    assert_rejected(pubnub_data_sync_update_channel(ctx, NULL));
    assert_rejected(pubnub_data_sync_remove_channel(ctx, NULL));
    assert_rejected(pubnub_data_sync_create_membership(ctx, NULL));
    assert_rejected(pubnub_data_sync_get_membership(ctx, NULL));
    assert_rejected(pubnub_data_sync_get_memberships(ctx, NULL));
    assert_rejected(pubnub_data_sync_set_membership(ctx, NULL));
    assert_rejected(pubnub_data_sync_update_membership(ctx, NULL));
    assert_rejected(pubnub_data_sync_remove_membership(ctx, NULL));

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
    {
        pubnub_data_sync_create_user_opts_t o =
            PUBNUB_DATA_SYNC_CREATE_USER_OPTS_INIT;
        assert_rejected(pubnub_data_sync_create_user(ctx, &o)); /* version 0 */
        o.entity_class_version = 1;
        o.entity_class_level   = (pubnub_data_sync_class_level_t)9;
        assert_rejected(pubnub_data_sync_create_user(ctx, &o)); /* bad level */
        o.entity_class_level = PUBNUB_DATA_SYNC_CLASS_LEVEL_UNSET;
        o.payload            = PUBNUB_CLEAR_VALUE;
        assert_rejected(pubnub_data_sync_create_user(ctx, &o)); /* clear payload */
    }
    {
        pubnub_data_sync_get_users_opts_t o = PUBNUB_DATA_SYNC_GET_USERS_OPTS_INIT;
        o.filter_fast = "a == 1";
        o.filter      = "b == 2";
        assert_rejected(pubnub_data_sync_get_users(ctx, &o)); /* both filters */
        o.filter               = NULL;
        o.entity_class_version = 0x80000000U;
        assert_rejected(pubnub_data_sync_get_users(ctx, &o)); /* version > INT_MAX */
    }
    {
        pubnub_data_sync_set_user_opts_t o = PUBNUB_DATA_SYNC_SET_USER_OPTS_INIT;
        o.entity_class_version = 1;
        assert_rejected(pubnub_data_sync_set_user(ctx, &o)); /* no id */
        o.id                   = "u1";
        o.entity_class_version = 0;
        assert_rejected(pubnub_data_sync_set_user(ctx, &o)); /* version 0 */
        pubnub_data_sync_update_user_opts_t u =
            PUBNUB_DATA_SYNC_UPDATE_USER_OPTS_INIT;
        u.id = "u1";
        assert_rejected(pubnub_data_sync_update_user(ctx, &u)); /* no operations */
        pubnub_data_sync_get_user_opts_t g = PUBNUB_DATA_SYNC_GET_USER_OPTS_INIT;
        assert_rejected(pubnub_data_sync_get_user(ctx, &g));    /* no id */
        pubnub_data_sync_remove_user_opts_t r =
            PUBNUB_DATA_SYNC_REMOVE_USER_OPTS_INIT;
        r.id = "";
        assert_rejected(pubnub_data_sync_remove_user(ctx, &r)); /* empty id */
    }
    {
        pubnub_data_sync_create_channel_opts_t o =
            PUBNUB_DATA_SYNC_CREATE_CHANNEL_OPTS_INIT;
        assert_rejected(pubnub_data_sync_create_channel(ctx, &o)); /* version 0 */
        pubnub_data_sync_get_channels_opts_t l =
            PUBNUB_DATA_SYNC_GET_CHANNELS_OPTS_INIT;
        l.entity_class_level = (pubnub_data_sync_class_level_t)3;
        assert_rejected(pubnub_data_sync_get_channels(ctx, &l)); /* bad level */
        pubnub_data_sync_set_channel_opts_t s =
            PUBNUB_DATA_SYNC_SET_CHANNEL_OPTS_INIT;
        s.entity_class_version = 1;
        assert_rejected(pubnub_data_sync_set_channel(ctx, &s)); /* no id */
        pubnub_data_sync_update_channel_opts_t u =
            PUBNUB_DATA_SYNC_UPDATE_CHANNEL_OPTS_INIT;
        const pubnub_data_sync_patch_op_t bad = {.op = PUBNUB_DATA_SYNC_PATCH_ADD};
        u.id              = "ch1";
        u.operations      = &bad;
        u.operation_count = 1;
        assert_rejected(pubnub_data_sync_update_channel(ctx, &u)); /* no path */
        pubnub_data_sync_get_channel_opts_t g =
            PUBNUB_DATA_SYNC_GET_CHANNEL_OPTS_INIT;
        assert_rejected(pubnub_data_sync_get_channel(ctx, &g)); /* no id */
        pubnub_data_sync_remove_channel_opts_t r =
            PUBNUB_DATA_SYNC_REMOVE_CHANNEL_OPTS_INIT;
        assert_rejected(pubnub_data_sync_remove_channel(ctx, &r)); /* no id */
    }
    {
        pubnub_data_sync_create_membership_opts_t o =
            PUBNUB_DATA_SYNC_CREATE_MEMBERSHIP_OPTS_INIT;
        o.user_id                    = "u1";
        o.relationship_class_version = 1;
        assert_rejected(pubnub_data_sync_create_membership(ctx, &o)); /* no channel */
        o.channel_id = "ch1";
        o.user_id    = "";
        assert_rejected(pubnub_data_sync_create_membership(ctx, &o)); /* no user */
        o.user_id                    = "u1";
        o.relationship_class_version = 0;
        assert_rejected(pubnub_data_sync_create_membership(ctx, &o)); /* version 0 */
        o.relationship_class_version = 1;
        o.payload                    = "";
        assert_rejected(pubnub_data_sync_create_membership(ctx, &o)); /* empty payload */
    }
    {
        pubnub_data_sync_get_memberships_opts_t o =
            PUBNUB_DATA_SYNC_GET_MEMBERSHIPS_OPTS_INIT;
        o.filter_fast = "a == 1";
        o.filter      = "b == 2";
        assert_rejected(pubnub_data_sync_get_memberships(ctx, &o)); /* both filters */
        o.filter                     = NULL;
        o.relationship_class_version = 0x80000000U;
        assert_rejected(
            pubnub_data_sync_get_memberships(ctx, &o)); /* version > INT_MAX */
    }
    {
        pubnub_data_sync_set_membership_opts_t o =
            PUBNUB_DATA_SYNC_SET_MEMBERSHIP_OPTS_INIT;
        o.relationship_class_version = 1;
        assert_rejected(pubnub_data_sync_set_membership(ctx, &o)); /* no id */
        o.id                         = "m1";
        o.relationship_class_version = 0;
        assert_rejected(pubnub_data_sync_set_membership(ctx, &o)); /* version 0 */
        pubnub_data_sync_update_membership_opts_t u =
            PUBNUB_DATA_SYNC_UPDATE_MEMBERSHIP_OPTS_INIT;
        u.id = "m1";
        assert_rejected(
            pubnub_data_sync_update_membership(ctx, &u)); /* no operations */
        pubnub_data_sync_get_membership_opts_t g =
            PUBNUB_DATA_SYNC_GET_MEMBERSHIP_OPTS_INIT;
        assert_rejected(pubnub_data_sync_get_membership(ctx, &g)); /* no id */
        pubnub_data_sync_remove_membership_opts_t r =
            PUBNUB_DATA_SYNC_REMOVE_MEMBERSHIP_OPTS_INIT;
        r.id = PUBNUB_CLEAR_VALUE;
        assert_rejected(pubnub_data_sync_remove_membership(ctx, &r)); /* clear id */
    }

    pubnub_destroy(ctx);
}

/* Indexes of k_patch_collections. */
enum {
    FAMILY_ENTITY,
    FAMILY_RELATIONSHIP,
    FAMILY_USER,
    FAMILY_CHANNEL,
    FAMILY_MEMBERSHIP
};

static const char* const k_patch_collections[] = {"entities",
                                                  "relationships",
                                                  "users",
                                                  "channels",
                                                  "memberships"};

static pubnub_future_t update_family(pubnub_context_t*                  ctx,
                                     const int                          family,
                                     const pubnub_data_sync_patch_op_t* ops,
                                     const size_t                       count)
{
    switch (family) {
    case FAMILY_ENTITY: {
        pubnub_data_sync_update_entity_opts_t o =
            PUBNUB_DATA_SYNC_UPDATE_ENTITY_OPTS_INIT;
        o.id              = "id-1";
        o.operations      = ops;
        o.operation_count = count;
        return pubnub_data_sync_update_entity(ctx, &o);
    }
    case FAMILY_RELATIONSHIP: {
        pubnub_data_sync_update_relationship_opts_t o =
            PUBNUB_DATA_SYNC_UPDATE_RELATIONSHIP_OPTS_INIT;
        o.id              = "id-1";
        o.operations      = ops;
        o.operation_count = count;
        return pubnub_data_sync_update_relationship(ctx, &o);
    }
    case FAMILY_USER: {
        pubnub_data_sync_update_user_opts_t o =
            PUBNUB_DATA_SYNC_UPDATE_USER_OPTS_INIT;
        o.id              = "id-1";
        o.operations      = ops;
        o.operation_count = count;
        return pubnub_data_sync_update_user(ctx, &o);
    }
    case FAMILY_CHANNEL: {
        pubnub_data_sync_update_channel_opts_t o =
            PUBNUB_DATA_SYNC_UPDATE_CHANNEL_OPTS_INIT;
        o.id              = "id-1";
        o.operations      = ops;
        o.operation_count = count;
        return pubnub_data_sync_update_channel(ctx, &o);
    }
    default: {
        pubnub_data_sync_update_membership_opts_t o =
            PUBNUB_DATA_SYNC_UPDATE_MEMBERSHIP_OPTS_INIT;
        o.id              = "id-1";
        o.operations      = ops;
        o.operation_count = count;
        return pubnub_data_sync_update_membership(ctx, &o);
    }
    }
}

static void patch_rules_apply_to_every_family(void** state)
{
    (void)state;
    const pubnub_data_sync_patch_op_t good[] = {
        PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT("/payload/note", PUBNUB_CLEAR_VALUE),
        PUBNUB_DATA_SYNC_PATCH_REMOVE_INIT("/payload/a~1b"),
    };
    const pubnub_data_sync_patch_op_t bad[] = {
        PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT("/payload/note", NULL),
        PUBNUB_DATA_SYNC_PATCH_ADD_INIT("/payload/note", ""),
        PUBNUB_DATA_SYNC_PATCH_REMOVE_INIT("payload/note"),
        PUBNUB_DATA_SYNC_PATCH_REMOVE_INIT("/payload/a~b"),
        PUBNUB_DATA_SYNC_PATCH_MOVE_INIT("/payload/a", "/payload/a/b"),
        PUBNUB_DATA_SYNC_PATCH_COPY_INIT("payload/a", "/payload/b"),
    };
    int    family;
    size_t i;

    assert_int_equal(
        FAMILY_MEMBERSHIP + 1,
        (int)(sizeof(k_patch_collections) / sizeof(k_patch_collections[0])));
    for (family = FAMILY_ENTITY; family <= FAMILY_MEMBERSHIP; ++family) {
        pubnub_context_t* ctx = ctx_create();
        pubnub_future_t   fut;

        assert_non_null(ctx);
        for (i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
            assert_rejected(update_family(ctx, family, &bad[i], 1));
        }
        /* A valid operation does not rescue an invalid one. */
        {
            const pubnub_data_sync_patch_op_t mixed[] = {good[0], bad[0]};
            assert_rejected(update_family(ctx, family, mixed, 2));
        }

        fut = update_family(ctx, family, good, 2);
        assert_int_equal(PUBNUB_IN_PROGRESS, pubnub_future_status(fut));
        assert_int_equal(1, s_send_count);
        assert_int_equal(PUBNUB_HTTP_PATCH, s_req[0]->method);
        assert_path(s_req[0], k_patch_collections[family], "id-1");
        assert_header(s_req[0], "Content-Type", PATCH_CT);
        assert_body(
            s_req[0],
            "[{\"op\":\"replace\",\"path\":\"/payload/note\",\"value\":null},"
            "{\"op\":\"remove\",\"path\":\"/payload/a~1b\"}]");
        pubnub_future_release(fut);
        pubnub_destroy(ctx);
    }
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
        cmocka_unit_test(create_user_without_class_uses_users_collection),
        cmocka_unit_test(user_item_operations_shape),
        cmocka_unit_test(get_users_without_class_and_items),
        cmocka_unit_test(create_and_list_channels),
        cmocka_unit_test(channel_item_operations_shape),
        cmocka_unit_test(create_membership_request_and_result),
        cmocka_unit_test(membership_item_operations_shape),
        cmocka_unit_test(get_memberships_query_and_items),
        cmocka_unit_test(http_error_completes_with_server_error_and_status),
        cmocka_unit_test(success_status_with_non_object_body_is_an_error),
        cmocka_unit_test(server_errors_are_not_retried_by_default),
        cmocka_unit_test(invalid_arguments_are_rejected_before_sending),
        cmocka_unit_test(patch_rules_apply_to_every_family),
        cmocka_unit_test(null_context_fails_without_crashing),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
