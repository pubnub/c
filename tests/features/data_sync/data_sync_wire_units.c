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

#include "pubnub/features/data_sync.h"
#include "pubnub/providers/serialization.h"
#include "pubnub/providers/transport_types.h"
#include "pubnub/types.h"

#include "features/data_sync/data_sync_internal.h"

extern pubnub_serialization_provider_t* pn_serialization_default(void);

#define BODY_CAP 1024

static pubnub_http_request_t make_request(void)
{
    pubnub_http_request_t req;
    memset(&req, 0, sizeof(req));
    return req;
}

static void assert_view(const pubnub_string_view_t v, const char* expected)
{
    const size_t len = strlen(expected);
    assert_int_equal(len, v.len);
    if (0 != len) {
        assert_memory_equal(expected, v.ptr, len);
    }
}

static void assert_query(const pubnub_http_request_t* req,
                         const unsigned int           index,
                         const char*                  key,
                         const char*                  value)
{
    assert_true(index < req->query_param_count);
    assert_view(req->query_params[index].key, key);
    assert_view(req->query_params[index].value, value);
}

/* Fixed-capacity body buffer: no allocator, so no growth. */
typedef struct body_buf {
    uint8_t         storage[BODY_CAP];
    pubnub_buffer_t buf;
} body_buf_t;

static void body_init(body_buf_t* b)
{
    memset(b, 0, sizeof(*b));
    b->buf.data = b->storage;
    b->buf.cap  = sizeof(b->storage) - 1U;
}

static const char* body_str(body_buf_t* b)
{
    b->storage[b->buf.len] = '\0';
    return (const char*)b->storage;
}

static pubnub_json_value_t* parse_json(const char* json)
{
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    pubnub_json_value_t*             tree =
        serial->parse(serial, (const uint8_t*)json, strlen(json));
    assert_non_null(tree);
    return tree;
}

/* ---- Path ---------------------------------------------------------------- */

static void path_collection_has_five_segments(void** state)
{
    (void)state;
    pubnub_http_request_t req = make_request();

    assert_int_equal(
        PUBNUB_OK,
        pn_data_sync_build_path(&req, "sub-c", PN_DATA_SYNC_FAMILY_ENTITY, NULL));
    assert_int_equal(5, req.path_segment_count);
    assert_view(req.path_segments[0], "v1");
    assert_view(req.path_segments[1], "datasync");
    assert_view(req.path_segments[2], "subkeys");
    assert_view(req.path_segments[3], "sub-c");
    assert_view(req.path_segments[4], "entities");
}

static void path_item_percent_encodes_the_id(void** state)
{
    (void)state;
    pubnub_http_request_t req = make_request();

    assert_int_equal(PUBNUB_OK,
                     pn_data_sync_build_path(
                         &req, "sub-c", PN_DATA_SYNC_FAMILY_RELATIONSHIP, "a b/c?d"));
    assert_int_equal(6, req.path_segment_count);
    assert_view(req.path_segments[4], "relationships");
    assert_view(req.path_segments[5], "a%20b%2Fc%3Fd");
}

static void path_rejects_invalid_arguments(void** state)
{
    (void)state;
    pubnub_http_request_t req = make_request();

    assert_int_equal(
        PUBNUB_ERR_INVALID_ARGUMENT,
        pn_data_sync_build_path(&req, "s", PN_DATA_SYNC_FAMILY_COUNT, NULL));
    assert_int_equal(
        PUBNUB_ERR_INVALID_ARGUMENT,
        pn_data_sync_build_path(&req, NULL, PN_DATA_SYNC_FAMILY_ENTITY, NULL));
    assert_int_equal(
        PUBNUB_ERR_INVALID_ARGUMENT,
        pn_data_sync_build_path(NULL, "s", PN_DATA_SYNC_FAMILY_ENTITY, NULL));
    assert_int_equal(0, req.path_segment_count);
}

/* ---- List query ----------------------------------------------------------- */

static void list_query_minimal_sends_class_and_default_limit(void** state)
{
    (void)state;
    pubnub_http_request_t      req      = make_request();
    const pn_data_sync_param_t params[] = {
        PN_DS_PARAM_STR("entity_class", "product"),
        PN_DS_PARAM_INT("entity_class_version", 0),
        PN_DS_PARAM_STR("entity_class_level", NULL),
    };
    const pn_data_sync_list_t list = {.params = params, .param_count = 3};

    assert_int_equal(PUBNUB_OK, pn_data_sync_add_list_params(&req, &list));
    assert_int_equal(2, req.query_param_count);
    assert_query(&req, 0, "entity_class", "product");
    assert_query(&req, 1, "limit", "20");
}

static void list_query_full_keeps_go_order_and_encodes(void** state)
{
    (void)state;
    pubnub_http_request_t      req      = make_request();
    const pn_data_sync_param_t params[] = {
        PN_DS_PARAM_STR("relationship_class", "Product Owner"),
        PN_DS_PARAM_INT("relationship_class_version", 3),
        PN_DS_PARAM_STR("entity_a_id", "a/1"),
        PN_DS_PARAM_STR("entity_b_id", "b"),
    };
    const pn_data_sync_list_t list = {
        .params      = params,
        .param_count = 4,
        .limit       = 100,
        .cursor      = "TjIw==",
        .filter      = "status == 'active'",
        .sort        = "createdAt:desc,id",
    };

    assert_int_equal(PUBNUB_OK, pn_data_sync_add_list_params(&req, &list));
    assert_int_equal(8, req.query_param_count);
    assert_query(&req, 0, "relationship_class", "Product%20Owner");
    assert_query(&req, 1, "relationship_class_version", "3");
    assert_query(&req, 2, "entity_a_id", "a%2F1");
    assert_query(&req, 3, "entity_b_id", "b");
    assert_query(&req, 4, "limit", "100");
    assert_query(&req, 5, "cursor", "TjIw%3D%3D");
    assert_query(&req, 6, "filter", "status%20%3D%3D%20%27active%27");
    assert_query(&req, 7, "sort", "createdAt%3Adesc%2Cid");
}

static void list_query_omits_empty_strings(void** state)
{
    (void)state;
    pubnub_http_request_t      req      = make_request();
    const pn_data_sync_param_t params[] = {
        PN_DS_PARAM_STR("entity_class", "c"),
        PN_DS_PARAM_STR("entity_class_level", ""),
    };
    const pn_data_sync_list_t list = {
        .params      = params,
        .param_count = 2,
        .cursor      = "",
        .filter_fast = "x == 1",
        .filter      = PUBNUB_CLEAR_VALUE,
        .sort        = "",
    };

    assert_int_equal(PUBNUB_OK, pn_data_sync_add_list_params(&req, &list));
    assert_int_equal(3, req.query_param_count);
    assert_query(&req, 0, "entity_class", "c");
    assert_query(&req, 1, "limit", "20");
    assert_query(&req, 2, "filter_fast", "x%20%3D%3D%201");
}

/* ---- Response validators -------------------------------------------------- */

static void standard_validator_requires_2xx_object(void** state)
{
    (void)state;
    const uint8_t obj[] = " \r\n{\"data\":{}}";
    const uint8_t arr[] = "[]";

    assert_int_equal(PUBNUB_OK,
                     pn_data_sync_response_validator(obj, sizeof(obj) - 1, 200));
    assert_int_equal(PUBNUB_OK,
                     pn_data_sync_response_validator(obj, sizeof(obj) - 1, 201));
    assert_int_equal(PUBNUB_ERR_SERVER,
                     pn_data_sync_response_validator(arr, sizeof(arr) - 1, 200));
    assert_int_equal(PUBNUB_ERR_SERVER,
                     pn_data_sync_response_validator(obj, 3, 200));
    assert_int_equal(PUBNUB_ERR_SERVER,
                     pn_data_sync_response_validator(NULL, 0, 200));
    assert_int_equal(PUBNUB_ERR_SERVER,
                     pn_data_sync_response_validator(obj, sizeof(obj) - 1, 412));
    assert_int_equal(PUBNUB_ERR_SERVER,
                     pn_data_sync_response_validator(obj, sizeof(obj) - 1, 302));
}

static void remove_validator_accepts_empty_or_object(void** state)
{
    (void)state;
    const uint8_t obj[]  = "{\"status\":200}";
    const uint8_t ws[]   = "  \n";
    const uint8_t junk[] = "ok";

    assert_int_equal(PUBNUB_OK,
                     pn_data_sync_remove_response_validator(NULL, 0, 204));
    assert_int_equal(
        PUBNUB_OK, pn_data_sync_remove_response_validator(ws, sizeof(ws) - 1, 200));
    assert_int_equal(
        PUBNUB_OK,
        pn_data_sync_remove_response_validator(obj, sizeof(obj) - 1, 200));
    assert_int_equal(
        PUBNUB_ERR_SERVER,
        pn_data_sync_remove_response_validator(junk, sizeof(junk) - 1, 200));
    assert_int_equal(
        PUBNUB_ERR_SERVER,
        pn_data_sync_remove_response_validator(obj, sizeof(obj) - 1, 404));
}

/* ---- Request bodies ------------------------------------------------------- */

static void create_entity_document_matches_go_field_order(void** state)
{
    (void)state;
    body_buf_t                 b;
    const pn_data_sync_field_t fields[] = {
        PN_DS_STR("id", "e1"),
        PN_DS_STR("entityClass", "product"),
        PN_DS_INT("entityClassVersion", 2),
        PN_DS_STR("entityClassLevel", "SubKey"),
        PN_DS_STR("status", "active"),
    };

    body_init(&b);
    assert_int_equal(PUBNUB_OK,
                     pn_data_sync_build_document(pn_serialization_default(),
                                                 NULL,
                                                 fields,
                                                 PN_DS_COUNT(fields),
                                                 "{\"price\":89.99}",
                                                 0,
                                                 NULL,
                                                 &b.buf));
    assert_string_equal(
        "{\"data\":{\"id\":\"e1\",\"entityClass\":\"product\","
        "\"entityClassVersion\":2,\"entityClassLevel\":\"SubKey\","
        "\"status\":\"active\",\"payload\":{\"price\":89.99}}}",
        body_str(&b));
}

static void document_omits_unset_strings_but_keeps_version(void** state)
{
    (void)state;
    body_buf_t                 b;
    const pn_data_sync_field_t fields[] = {
        PN_DS_STR("entityClass", NULL),
        PN_DS_INT("entityClassVersion", 1),
        PN_DS_STR("entityClassLevel", ""),
        PN_DS_STR("status", PUBNUB_CLEAR_VALUE),
    };

    body_init(&b);
    assert_int_equal(PUBNUB_OK,
                     pn_data_sync_build_document(pn_serialization_default(),
                                                 NULL,
                                                 fields,
                                                 PN_DS_COUNT(fields),
                                                 NULL,
                                                 0,
                                                 NULL,
                                                 &b.buf));
    assert_string_equal("{\"data\":{\"entityClassVersion\":1}}", body_str(&b));
}

static void document_raw_payload_honours_explicit_length(void** state)
{
    (void)state;
    body_buf_t b;
    const pn_data_sync_field_t fields[] = {PN_DS_INT("relationshipClassVersion", 1)};
    const char raw[] = "{}TRAILING";

    body_init(&b);
    assert_int_equal(
        PUBNUB_OK,
        pn_data_sync_build_document(
            pn_serialization_default(), NULL, fields, 1, raw, 2, NULL, &b.buf));
    assert_string_equal(
        "{\"data\":{\"relationshipClassVersion\":1,\"payload\":{}}}", body_str(&b));
}

static void document_tree_payload_is_embedded(void** state)
{
    (void)state;
    body_buf_t                 b;
    const pn_data_sync_field_t fields[] = {PN_DS_INT("entityClassVersion", 1)};
    pubnub_json_value_t* tree = parse_json("{\"name\":\"Retro\",\"stock\":12}");

    body_init(&b);
    assert_int_equal(
        PUBNUB_OK,
        pn_data_sync_build_document(
            pn_serialization_default(), NULL, fields, 1, NULL, 0, tree, &b.buf));
    assert_string_equal("{\"data\":{\"entityClassVersion\":1,\"payload\":{"
                        "\"name\":\"Retro\",\"stock\":12}}}",
                        body_str(&b));
}

static void document_reports_too_small_buffer(void** state)
{
    (void)state;
    uint8_t                    tiny[8];
    pubnub_buffer_t            buf      = {.data = tiny, .cap = sizeof(tiny)};
    const pn_data_sync_field_t fields[] = {PN_DS_STR("entityClass", "product")};

    assert_int_equal(
        PUBNUB_ERR_BUFFER_TOO_SMALL,
        pn_data_sync_build_document(
            pn_serialization_default(), NULL, fields, 1, NULL, 0, NULL, &buf));
}

static void patch_emits_value_only_for_add_replace_test(void** state)
{
    (void)state;
    body_buf_t                        b;
    const pubnub_data_sync_patch_op_t ops[] = {
        {.op         = PUBNUB_DATA_SYNC_PATCH_ADD,
         .path       = "/payload/a",
         .value_tree = parse_json("{\"k\":\"v\"}")},
        {.op         = PUBNUB_DATA_SYNC_PATCH_REMOVE,
         .path       = "/payload/b",
         .value_tree = parse_json("{\"unused\":1}")},
        {.op = PUBNUB_DATA_SYNC_PATCH_REPLACE, .path = "/payload/c"},
        {.op = PUBNUB_DATA_SYNC_PATCH_TEST, .path = "/payload/d", .value = "false"},
        {.op = PUBNUB_DATA_SYNC_PATCH_REPLACE, .path = "/payload/e", .value = "0"},
        {.op = PUBNUB_DATA_SYNC_PATCH_MOVE, .path = "/payload/f", .from = "/payload/g"},
        {.op    = PUBNUB_DATA_SYNC_PATCH_COPY,
         .path  = "/payload/h",
         .from  = "/payload/i",
         .value = "\"ignored\""},
        {.op = PUBNUB_DATA_SYNC_PATCH_ADD, .path = "", .value = "{}", .from = "/x"},
    };

    body_init(&b);
    assert_int_equal(
        PUBNUB_OK,
        pn_data_sync_build_patch(
            pn_serialization_default(), NULL, ops, PN_DS_COUNT(ops), &b.buf));
    assert_string_equal(
        "[{\"op\":\"add\",\"path\":\"/payload/a\",\"value\":{\"k\":\"v\"}},"
        "{\"op\":\"remove\",\"path\":\"/payload/b\"},"
        "{\"op\":\"replace\",\"path\":\"/payload/c\",\"value\":null},"
        "{\"op\":\"test\",\"path\":\"/payload/d\",\"value\":false},"
        "{\"op\":\"replace\",\"path\":\"/payload/e\",\"value\":0},"
        "{\"op\":\"move\",\"path\":\"/payload/f\",\"from\":\"/payload/g\"},"
        "{\"op\":\"copy\",\"path\":\"/payload/h\",\"from\":\"/payload/i\"},"
        "{\"op\":\"add\",\"path\":\"\",\"value\":{},\"from\":\"/x\"}]",
        body_str(&b));
}

/* ---- Validation helpers --------------------------------------------------- */

static void version_bounds(void** state)
{
    (void)state;
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_version(0, 1));
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_version(0, 0));
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_version(1, 1));
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_version(0x7FFFFFFFU, 1));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_data_sync_check_version(0x80000000U, 0));
}

static void class_level_values(void** state)
{
    (void)state;
    assert_int_equal(
        PUBNUB_OK,
        pn_data_sync_check_class_level(PUBNUB_DATA_SYNC_CLASS_LEVEL_UNSET));
    assert_int_equal(
        PUBNUB_OK,
        pn_data_sync_check_class_level(PUBNUB_DATA_SYNC_CLASS_LEVEL_SUBKEY));
    assert_int_equal(
        PUBNUB_ERR_INVALID_ARGUMENT,
        pn_data_sync_check_class_level((pubnub_data_sync_class_level_t)3));
    assert_null(pn_data_sync_class_level_str(PUBNUB_DATA_SYNC_CLASS_LEVEL_UNSET));
    assert_string_equal(
        "Global", pn_data_sync_class_level_str(PUBNUB_DATA_SYNC_CLASS_LEVEL_GLOBAL));
    assert_string_equal(
        "SubKey", pn_data_sync_class_level_str(PUBNUB_DATA_SYNC_CLASS_LEVEL_SUBKEY));
}

static void payload_inputs(void** state)
{
    (void)state;
    pubnub_json_value_t* tree = (pubnub_json_value_t*)(void*)&tree;

    assert_int_equal(PUBNUB_OK, pn_data_sync_check_payload(NULL, 0, NULL));
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_payload("{}", 0, NULL));
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_payload(NULL, 0, tree));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_data_sync_check_payload("{}", 0, tree));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_data_sync_check_payload("", 0, NULL));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_data_sync_check_payload(PUBNUB_CLEAR_VALUE, 0, NULL));
}

static void patch_rules(void** state)
{
    (void)state;
    pubnub_json_value_t*        tree = (pubnub_json_value_t*)(void*)&tree;
    pubnub_data_sync_patch_op_t op;

    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_patch(NULL, 1));
    memset(&op, 0, sizeof(op));
    op.op   = PUBNUB_DATA_SYNC_PATCH_REMOVE;
    op.path = "/payload/a";
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_patch(&op, 0));
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_patch(&op, 1));

    op.op = (pubnub_data_sync_patch_op_type_t)0;
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_patch(&op, 1));
    op.op = (pubnub_data_sync_patch_op_type_t)7;
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_patch(&op, 1));

    op.op   = PUBNUB_DATA_SYNC_PATCH_ADD;
    op.path = NULL;
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_patch(&op, 1));
    op.path = "";
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_patch(&op, 1));

    op.value      = "1";
    op.value_tree = tree;
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_patch(&op, 1));
    op.value_tree = NULL;
    op.value      = "";
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_patch(&op, 1));
    op.value = PUBNUB_CLEAR_VALUE;
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_patch(&op, 1));
    op.value = NULL;

    op.op = PUBNUB_DATA_SYNC_PATCH_MOVE;
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_patch(&op, 1));
    op.from = "";
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_patch(&op, 1));
    op.from = "/payload/b";
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_patch(&op, 1));
    op.op = PUBNUB_DATA_SYNC_PATCH_COPY;
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_patch(&op, 1));
}

static void filters_are_exclusive(void** state)
{
    (void)state;
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_filters(NULL, NULL));
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_filters("a", NULL));
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_filters("", "b"));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_data_sync_check_filters("a", "b"));
}

/* ---- Response parsing (Go SDK fixtures) ---------------------------------- */

static void parse_entity_reads_every_field(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    pubnub_json_value_t*             tree   = parse_json(
        "{\"status\":200,\"data\":{\"id\":\"entity-abc\",\"entityClass\":"
                      "\"vehicle\","
                      "\"entityClassVersion\":1,\"entityClassLevel\":\"SubKey\","
                      "\"entityClassExtendsRef\":\"base\",\"status\":\"active\","
                      "\"payload\":{\"make\":\"Toyota\"},\"createdAt\":\"2021-01-01T00:00:00."
                      "000Z\","
                      "\"updatedAt\":\"2021-01-02T00:00:00.000Z\",\"eTag\":\"BfklQ...\","
                      "\"expiresAt\":\"2021-02-01T00:00:00.000Z\"}}");
    pubnub_data_sync_entity_t e;

    pn_data_sync_parse_entity(
        serial, pn_data_sync_data_member(serial, tree, PUBNUB_JSON_OBJECT), &e);
    assert_view(e.id, "entity-abc");
    assert_view(e.entity_class, "vehicle");
    assert_int_equal(1, e.entity_class_version);
    assert_view(e.entity_class_level, "SubKey");
    assert_view(e.entity_class_extends_ref, "base");
    assert_view(e.status, "active");
    assert_view(e.created_at, "2021-01-01T00:00:00.000Z");
    assert_view(e.updated_at, "2021-01-02T00:00:00.000Z");
    assert_view(e.etag, "BfklQ...");
    assert_view(e.expires_at, "2021-02-01T00:00:00.000Z");
    assert_non_null(e.payload);
    assert_int_equal(PUBNUB_JSON_OBJECT, serial->value_type(e.payload));
    serial->value_destroy(serial, tree);
}

static void parse_relationship_and_null_payload(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    pubnub_json_value_t*             tree   = parse_json(
        "{\"status\":201,\"data\":{\"id\":\"r-123\",\"entityAId\":\"u123\","
                      "\"entityBId\":\"s456\",\"relationshipClass\":\"ProductOwner\","
                      "\"relationshipClassVersion\":-4,\"status\":\"active\",\"payload\":"
                      "null,"
                      "\"createdAt\":\"2021-01-01T00:00:00.000Z\","
                      "\"updatedAt\":\"2021-01-02T00:00:00.000Z\",\"eTag\":\"1\","
                      "\"expiresAt\":null}}");
    pubnub_data_sync_relationship_t r;

    pn_data_sync_parse_relationship(
        serial, pn_data_sync_data_member(serial, tree, PUBNUB_JSON_OBJECT), &r);
    assert_view(r.id, "r-123");
    assert_view(r.entity_a_id, "u123");
    assert_view(r.entity_b_id, "s456");
    assert_view(r.relationship_class, "ProductOwner");
    assert_int_equal(0, r.relationship_class_version);
    assert_view(r.status, "active");
    assert_view(r.created_at, "2021-01-01T00:00:00.000Z");
    assert_view(r.updated_at, "2021-01-02T00:00:00.000Z");
    assert_view(r.etag, "1");
    assert_null(r.expires_at.ptr);
    assert_null(r.payload);
    serial->value_destroy(serial, tree);
}

static void parse_page_reads_meta_and_links(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    pubnub_json_value_t*             tree   = parse_json(
        "{\"data\":[{\"id\":\"i789\"},{\"id\":\"i790\"}],"
                      "\"links\":{\"self\":\"/self\",\"next\":\"/next\"},"
                      "\"meta\":{\"has_next\":true,\"next_cursor\":\"TjIw\",\"limit\":20}}");
    pubnub_data_sync_page_t page;

    pn_data_sync_parse_page(serial, tree, &page);
    assert_int_equal(2, page.count);
    assert_int_equal(20, page.limit);
    assert_int_equal(1, page.has_next);
    assert_view(page.next_cursor, "TjIw");
    assert_view(page.self_link, "/self");
    assert_view(page.next_link, "/next");
    serial->value_destroy(serial, tree);
}

static void parse_tolerates_missing_and_mistyped_members(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    pubnub_json_value_t*             tree =
        parse_json("{\"data\":{\"id\":7},\"meta\":{\"has_next\":1}}");
    pubnub_data_sync_entity_t e;
    pubnub_data_sync_page_t   page;

    assert_null(pn_data_sync_data_member(serial, tree, PUBNUB_JSON_ARRAY));
    pn_data_sync_parse_entity(
        serial, pn_data_sync_data_member(serial, tree, PUBNUB_JSON_OBJECT), &e);
    assert_int_equal(0, e.id.len);
    assert_null(e.payload);

    pn_data_sync_parse_page(serial, tree, &page);
    assert_int_equal(0, page.count);
    assert_int_equal(0, page.has_next);

    pn_data_sync_parse_entity(serial, NULL, &e);
    assert_int_equal(0, e.entity_class_version);
    serial->value_destroy(serial, tree);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(path_collection_has_five_segments),
        cmocka_unit_test(path_item_percent_encodes_the_id),
        cmocka_unit_test(path_rejects_invalid_arguments),
        cmocka_unit_test(list_query_minimal_sends_class_and_default_limit),
        cmocka_unit_test(list_query_full_keeps_go_order_and_encodes),
        cmocka_unit_test(list_query_omits_empty_strings),
        cmocka_unit_test(standard_validator_requires_2xx_object),
        cmocka_unit_test(remove_validator_accepts_empty_or_object),
        cmocka_unit_test(create_entity_document_matches_go_field_order),
        cmocka_unit_test(document_omits_unset_strings_but_keeps_version),
        cmocka_unit_test(document_raw_payload_honours_explicit_length),
        cmocka_unit_test(document_tree_payload_is_embedded),
        cmocka_unit_test(document_reports_too_small_buffer),
        cmocka_unit_test(patch_emits_value_only_for_add_replace_test),
        cmocka_unit_test(version_bounds),
        cmocka_unit_test(class_level_values),
        cmocka_unit_test(payload_inputs),
        cmocka_unit_test(patch_rules),
        cmocka_unit_test(filters_are_exclusive),
        cmocka_unit_test(parse_entity_reads_every_field),
        cmocka_unit_test(parse_relationship_and_null_payload),
        cmocka_unit_test(parse_page_reads_meta_and_links),
        cmocka_unit_test(parse_tolerates_missing_and_mistyped_members),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
