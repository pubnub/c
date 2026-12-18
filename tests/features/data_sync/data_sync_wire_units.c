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

static void every_family_has_its_collection_and_content_type(void** state)
{
    (void)state;

    static const struct {
        pn_data_sync_family_t family;
        const char*           collection;
        const char*           content_type;
    } k_expected[] = {
        {PN_DATA_SYNC_FAMILY_ENTITY,
         "entities",      "application/vnd.pubnub.objects.entity+json;version=1"      },
        {PN_DATA_SYNC_FAMILY_RELATIONSHIP,
         "relationships", "application/vnd.pubnub.objects.relationship+json;version=1"},
        {PN_DATA_SYNC_FAMILY_USER,
         "users",         "application/vnd.pubnub.objects.user+json;version=1"        },
        {PN_DATA_SYNC_FAMILY_CHANNEL,
         "channels",      "application/vnd.pubnub.objects.channel+json;version=1"     },
        {PN_DATA_SYNC_FAMILY_MEMBERSHIP,
         "memberships",   "application/vnd.pubnub.objects.membership+json;version=1"  },
    };

    size_t i;

    assert_int_equal(PN_DATA_SYNC_FAMILY_COUNT, PN_DS_COUNT(k_expected));
    for (i = 0; i < PN_DS_COUNT(k_expected); ++i) {
        const pn_data_sync_resource_t* res =
            &pn_data_sync_resources[k_expected[i].family];
        pubnub_http_request_t req = make_request();

        assert_string_equal(k_expected[i].collection, res->collection);
        assert_int_equal(strlen(k_expected[i].collection), res->collection_len);
        assert_string_equal(k_expected[i].content_type, res->content_type);
        assert_int_equal(
            PUBNUB_OK,
            pn_data_sync_build_path(&req, "sub-c", k_expected[i].family, "id-1"));
        assert_int_equal(6, req.path_segment_count);
        assert_view(req.path_segments[4], k_expected[i].collection);
        assert_view(req.path_segments[5], "id-1");
    }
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

static void patch_emits_rfc_members_per_operation(void** state)
{
    (void)state;
    body_buf_t                        b;
    const pubnub_data_sync_patch_op_t ops[] = {
        {.op         = PUBNUB_DATA_SYNC_PATCH_ADD,
         .path       = "/payload/a",
         .value_tree = parse_json("{\"k\":\"v\"}")},
        {.op         = PUBNUB_DATA_SYNC_PATCH_REMOVE,
         .path       = "/payload/b",
         .from       = "/ignored",
         .value_tree = parse_json("{\"unused\":1}")},
        PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT("/payload/c", PUBNUB_CLEAR_VALUE),
        PUBNUB_DATA_SYNC_PATCH_TEST_INIT("/payload/d", "false"),
        PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT("/payload/e", "0"),
        PUBNUB_DATA_SYNC_PATCH_MOVE_INIT("/payload/g", "/payload/f"),
        {.op    = PUBNUB_DATA_SYNC_PATCH_COPY,
         .path  = "/payload/h",
         .from  = "/payload/i",
         .value = "\"ignored\""},
        {.op = PUBNUB_DATA_SYNC_PATCH_ADD, .path = "", .value = "{}", .from = "/ignored"},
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
        "{\"op\":\"add\",\"path\":\"\",\"value\":{}}]",
        body_str(&b));
}

static void patch_escapes_special_characters(void** state)
{
    (void)state;
    body_buf_t                        b;
    const pubnub_data_sync_patch_op_t ops[] = {
        PUBNUB_DATA_SYNC_PATCH_ADD_INIT("/payload/q\"b\\s/n\nt\tc\x01", "1"),
        PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT("/payload/\xc3\xa9t\xc3\xa9",
                                            "\"\xe2\x82\xac\""),
        PUBNUB_DATA_SYNC_PATCH_COPY_INIT("/payload/a~1b", "/payload/c~0d"),
        PUBNUB_DATA_SYNC_PATCH_TEST_INIT("/payload/s",
                                         "\"line\\n \\\"q\\\" \\u0041\""),
    };

    body_init(&b);
    assert_int_equal(
        PUBNUB_OK,
        pn_data_sync_build_patch(
            pn_serialization_default(), NULL, ops, PN_DS_COUNT(ops), &b.buf));
    /* Paths are JSON-escaped (UTF-8 passes through); raw values and the
     * ~0 / ~1 pointer escapes are sent verbatim. */
    assert_string_equal(
        "[{\"op\":\"add\",\"path\":\"/payload/q\\\"b\\\\s/n\\nt\\tc\\u0001\","
        "\"value\":1},"
        "{\"op\":\"replace\",\"path\":\"/payload/\xc3\xa9t\xc3\xa9\","
        "\"value\":\"\xe2\x82\xac\"},"
        "{\"op\":\"copy\",\"path\":\"/payload/c~0d\",\"from\":\"/payload/"
        "a~1b\"},"
        "{\"op\":\"test\",\"path\":\"/payload/s\","
        "\"value\":\"line\\n \\\"q\\\" \\u0041\"}]",
        body_str(&b));
}

static void patch_nested_paths_and_every_value_kind(void** state)
{
    (void)state;
    body_buf_t                        b;
    const pubnub_data_sync_patch_op_t ops[] = {
        PUBNUB_DATA_SYNC_PATCH_ADD_INIT("/payload/a/b/0", "\"s\""),
        PUBNUB_DATA_SYNC_PATCH_ADD_INIT("/payload/tags/-", "-1.5e3"),
        PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT("/payload/f/on", "true"),
        PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT("/payload/f/off", "false"),
        PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT("/payload/raw", "null"),
        PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT("/payload/clear", PUBNUB_CLEAR_VALUE),
        PUBNUB_DATA_SYNC_PATCH_ADD_INIT("/payload/obj", "{\"k\":[1,{\"x\":null}]}"),
        PUBNUB_DATA_SYNC_PATCH_ADD_INIT("/payload/arr", "[]"),
        PUBNUB_DATA_SYNC_PATCH_ADD_INIT("/payload/sp", "{ \"a\" : 1 }"),
        {.op         = PUBNUB_DATA_SYNC_PATCH_ADD,
                                          .path       = "/payload/t/0/deep",
                                          .value_tree = parse_json("[1,\"two\",{\"three\":null}]")},
        {.op        = PUBNUB_DATA_SYNC_PATCH_TEST,
                                          .path      = "/payload/n",
                                          .value     = "123456",
                                          .value_len = 3},
    };

    body_init(&b);
    assert_int_equal(
        PUBNUB_OK,
        pn_data_sync_build_patch(
            pn_serialization_default(), NULL, ops, PN_DS_COUNT(ops), &b.buf));
    assert_string_equal(
        "[{\"op\":\"add\",\"path\":\"/payload/a/b/0\",\"value\":\"s\"},"
        "{\"op\":\"add\",\"path\":\"/payload/tags/-\",\"value\":-1.5e3},"
        "{\"op\":\"replace\",\"path\":\"/payload/f/on\",\"value\":true},"
        "{\"op\":\"replace\",\"path\":\"/payload/f/off\",\"value\":false},"
        "{\"op\":\"replace\",\"path\":\"/payload/raw\",\"value\":null},"
        "{\"op\":\"replace\",\"path\":\"/payload/clear\",\"value\":null},"
        "{\"op\":\"add\",\"path\":\"/payload/"
        "obj\",\"value\":{\"k\":[1,{\"x\":null}]}},"
        "{\"op\":\"add\",\"path\":\"/payload/arr\",\"value\":[]},"
        "{\"op\":\"add\",\"path\":\"/payload/sp\",\"value\":{ \"a\" : 1 }},"
        "{\"op\":\"add\",\"path\":\"/payload/t/0/deep\","
        "\"value\":[1,\"two\",{\"three\":null}]},"
        "{\"op\":\"test\",\"path\":\"/payload/n\",\"value\":123}]",
        body_str(&b));
}

static void patch_rejects_invalid_operations(void** state)
{
    (void)state;
    pubnub_serialization_provider_t*  serial = pn_serialization_default();
    body_buf_t                        b;
    const pubnub_data_sync_patch_op_t valid =
        PUBNUB_DATA_SYNC_PATCH_REMOVE_INIT("/a");
    const pubnub_data_sync_patch_op_t ops[] = {
        {.op         = PUBNUB_DATA_SYNC_PATCH_ADD,
         .path       = "/payload/a",
         .value_tree = parse_json("{\"k\":1}")},
        PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT("/payload/b", NULL),
        {.op         = PUBNUB_DATA_SYNC_PATCH_REMOVE,
         .path       = "/payload/c",
         .value_tree = parse_json("[]")       },
    };

    body_init(&b);
    /* Nothing is built, and every tree is still consumed: the sanitizer
     * builds flag a leak or a double free. */
    assert_int_equal(
        PUBNUB_ERR_INVALID_ARGUMENT,
        pn_data_sync_build_patch(serial, NULL, ops, PN_DS_COUNT(ops), &b.buf));
    assert_int_equal(0, b.buf.len);
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_data_sync_build_patch(serial, NULL, NULL, 1, &b.buf));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_data_sync_build_patch(serial, NULL, &valid, 0, &b.buf));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_data_sync_build_patch(serial, NULL, &valid, 1, NULL));
    assert_int_equal(0, b.buf.len);
}

static void patch_reports_too_small_fixed_buffer(void** state)
{
    (void)state;
    uint8_t                           tiny[16];
    pubnub_buffer_t                   buf = {.data = tiny, .cap = sizeof(tiny)};
    const pubnub_data_sync_patch_op_t ops[] = {
        {.op         = PUBNUB_DATA_SYNC_PATCH_ADD,
         .path       = "/payload/a",
         .value_tree = parse_json("{\"k\":\"v\"}")},
    };

    assert_int_equal(
        PUBNUB_ERR_BUFFER_TOO_SMALL,
        pn_data_sync_build_patch(pn_serialization_default(), NULL, ops, 1, &buf));
    assert_int_equal(0, buf.len);
}

/* Allocator whose purpose buffers grow in place, up to a fixed limit. */
typedef struct capped_alloc {
    pubnub_allocator_provider_t base;
    uint8_t                     storage[512];
    size_t                      limit;
    int                         grows;
} capped_alloc_t;

static int capped_buf_grow(pubnub_allocator_provider_t* self,
                           pubnub_buffer_t*             buf,
                           const size_t                 new_cap)
{
    capped_alloc_t* a = (capped_alloc_t*)self;

    if (new_cap > a->limit) {
        return -1;
    }
    ++a->grows;
    buf->cap = new_cap;
    return 0;
}

static void capped_init(capped_alloc_t* a, const size_t limit, pubnub_buffer_t* buf)
{
    memset(a, 0, sizeof(*a));
    a->base.buf_grow = capped_buf_grow;
    a->limit         = limit;
    buf->data        = a->storage;
    buf->cap         = 16;
    buf->len         = 0;
}

static void patch_grows_within_allocator_limit(void** state)
{
    (void)state;
    static const char k_expected[] =
        "[{\"op\":\"replace\",\"path\":\"/payload/title\","
        "\"value\":\"A title long enough to need growth\"},"
        "{\"op\":\"add\",\"path\":\"/payload/tags/-\",\"value\":\"sale\"},"
        "{\"op\":\"remove\",\"path\":\"/payload/promo\"},"
        "{\"op\":\"move\",\"path\":\"/payload/new\",\"from\":\"/payload/"
        "old\"}]";
    const pubnub_data_sync_patch_op_t ops[] = {
        PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT(
            "/payload/title", "\"A title long enough to need growth\""),
        PUBNUB_DATA_SYNC_PATCH_ADD_INIT("/payload/tags/-", "\"sale\""),
        PUBNUB_DATA_SYNC_PATCH_REMOVE_INIT("/payload/promo"),
        PUBNUB_DATA_SYNC_PATCH_MOVE_INIT("/payload/old", "/payload/new"),
    };
    capped_alloc_t  alloc;
    pubnub_buffer_t buf;

    /* The body needs 256 bytes: doubling from 16 stops at the 128 limit. */
    capped_init(&alloc, 128, &buf);
    assert_int_equal(
        PUBNUB_ERR_BUFFER_TOO_SMALL,
        pn_data_sync_build_patch(
            pn_serialization_default(), &alloc.base, ops, PN_DS_COUNT(ops), &buf));
    assert_int_equal(3, alloc.grows);
    assert_int_equal(0, buf.len);

    capped_init(&alloc, sizeof(alloc.storage), &buf);
    assert_int_equal(
        PUBNUB_OK,
        pn_data_sync_build_patch(
            pn_serialization_default(), &alloc.base, ops, PN_DS_COUNT(ops), &buf));
    assert_int_equal(4, alloc.grows);
    assert_int_equal(256, buf.cap);
    assert_int_equal(sizeof(k_expected) - 1U, buf.len);
    assert_memory_equal(k_expected, buf.data, buf.len);
}

static void document_tree_payload_grows_within_allocator_limit(void** state)
{
    (void)state;
    static const char k_expected[] =
        "{\"data\":{\"entityClassVersion\":1,"
        "\"payload\":{\"name\":\"Retro\",\"stock\":12}}}";
    const pn_data_sync_field_t fields[] = {PN_DS_INT("entityClassVersion", 1)};
    capped_alloc_t             alloc;
    pubnub_buffer_t            buf;

    /* The members before the tree fit in 64 bytes; the tree does not, and
     * the buffer may not double to 128. The tree is still consumed. */
    capped_init(&alloc, 64, &buf);
    assert_int_equal(PUBNUB_ERR_BUFFER_TOO_SMALL,
                     pn_data_sync_build_document(
                         pn_serialization_default(),
                         &alloc.base,
                         fields,
                         1,
                         NULL,
                         0,
                         parse_json("{\"name\":\"Retro\",\"stock\":12}"),
                         &buf));
    assert_int_equal(2, alloc.grows);
    assert_int_equal(0, buf.len);

    /* Serializing the tree into the remaining space fails, so the buffer
     * doubles and the tree is serialized again after the members. */
    capped_init(&alloc, sizeof(alloc.storage), &buf);
    assert_int_equal(PUBNUB_OK,
                     pn_data_sync_build_document(
                         pn_serialization_default(),
                         &alloc.base,
                         fields,
                         1,
                         NULL,
                         0,
                         parse_json("{\"name\":\"Retro\",\"stock\":12}"),
                         &buf));
    assert_int_equal(3, alloc.grows);
    assert_int_equal(128, buf.cap);
    assert_int_equal(sizeof(k_expected) - 1U, buf.len);
    assert_memory_equal(k_expected, buf.data, buf.len);
}

/* String members are escaped by the body writer itself; the result must
 * match what the active serialization provider produces for the same
 * document, byte for byte, for every non-NUL byte value. */
static void document_string_escaping_matches_serializer(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    char                             text[256];
    uint8_t                          expected[BODY_CAP];
    size_t                           expected_len = 0;
    body_buf_t                       b;
    pubnub_json_value_t*             root;
    pubnub_json_value_t*             data;
    int                              c;

    for (c = 1; c < 256; ++c) {
        text[c - 1] = (char)c;
    }
    text[255] = '\0';

    root = serial->value_create_object(serial);
    data = serial->value_create_object(serial);
    assert_non_null(root);
    assert_non_null(data);
    assert_int_equal(PUBNUB_OK,
                     serial->object_set(serial,
                                        data,
                                        "status",
                                        6,
                                        serial->value_create_string(
                                            serial, text, strlen(text))));
    assert_int_equal(PUBNUB_OK, serial->object_set(serial, root, "data", 4, data));
    assert_int_equal(
        PUBNUB_OK,
        serial->serialize(serial, root, expected, sizeof(expected), &expected_len));
    serial->value_destroy(serial, root);

    {
        const pn_data_sync_field_t fields[] = {PN_DS_STR("status", text)};
        body_init(&b);
        assert_int_equal(PUBNUB_OK,
                         pn_data_sync_build_document(
                             serial, NULL, fields, 1, NULL, 0, NULL, &b.buf));
    }
    assert_int_equal(expected_len, b.buf.len);
    assert_memory_equal(expected, b.buf.data, expected_len);
    /* Spot-check the escapes the providers agree on. */
    assert_non_null(strstr(body_str(&b), "\\u0001"));
    assert_non_null(strstr(body_str(&b), "\\b\\t\\n\\u000b\\f\\r"));
    assert_non_null(strstr(body_str(&b), "\\u001f !\\\"#"));
    assert_non_null(strstr(body_str(&b), "[\\\\]"));
}

/* ---- JSON Pointer ---------------------------------------------------------- */

static void json_pointer_syntax(void** state)
{
    (void)state;
    static const char* const k_valid[] = {
        "",
        "/",
        "//",
        "/payload",
        "/payload/a~0b",
        "/payload/a~1b",
        "/payload/~01",
        "/payload/tags/-",
        "/payload/tags/0",
        "/payload/\xc3\xa9",
        "/payload/a b\"c\\d",
    };
    static const char* const k_invalid[] = {
        "payload",
        " /payload",
        "~0",
        "/payload/a~",
        "/payload/a~2",
        "/payload/~x",
        "/a~0~",
    };
    size_t i;

    for (i = 0; i < PN_DS_COUNT(k_valid); ++i) {
        assert_int_equal(PUBNUB_OK, pn_data_sync_check_json_pointer(k_valid[i]));
    }
    for (i = 0; i < PN_DS_COUNT(k_invalid); ++i) {
        assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                         pn_data_sync_check_json_pointer(k_invalid[i]));
    }
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_data_sync_check_json_pointer(NULL));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_data_sync_check_json_pointer(PUBNUB_CLEAR_VALUE));
}

static void json_pointer_append_escapes_tokens(void** state)
{
    (void)state;
    char   buf[64];
    size_t len = 0;

    /* With a length the current content is not read. */
    buf[0] = 'X';
    assert_int_equal(
        PUBNUB_OK,
        pubnub_data_sync_json_pointer_append(buf, sizeof(buf), &len, "payload"));
    assert_string_equal("/payload", buf);
    assert_int_equal(8, len);
    assert_int_equal(
        PUBNUB_OK,
        pubnub_data_sync_json_pointer_append(buf, sizeof(buf), &len, "a/b~c"));
    assert_string_equal("/payload/a~1b~0c", buf);
    assert_int_equal(strlen(buf), len);
    assert_int_equal(
        PUBNUB_OK,
        pubnub_data_sync_json_pointer_append(buf, sizeof(buf), &len, "~1"));
    assert_string_equal("/payload/a~1b~0c/~01", buf);
    assert_int_equal(strlen(buf), len);

    /* Without a length the pointer is measured. */
    assert_int_equal(
        PUBNUB_OK,
        pubnub_data_sync_json_pointer_append(buf, sizeof(buf), NULL, "-"));
    assert_string_equal("/payload/a~1b~0c/~01/-", buf);
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_json_pointer(buf));

    /* Empty tokens, UTF-8 and JSON specials are appended unchanged. */
    buf[0] = '\0';
    assert_int_equal(
        PUBNUB_OK, pubnub_data_sync_json_pointer_append(buf, sizeof(buf), NULL, ""));
    assert_string_equal("/", buf);
    assert_int_equal(PUBNUB_OK,
                     pubnub_data_sync_json_pointer_append(
                         buf, sizeof(buf), NULL, "\xc3\xa9 \"q\"\\"));
    assert_string_equal("//\xc3\xa9 \"q\"\\", buf);
}

static void json_pointer_append_reports_exhaustion(void** state)
{
    (void)state;
    char   buf[8] = "/ab";
    size_t len    = 3;

    /* "/ab/cd~0" plus the NUL needs 9 bytes. */
    assert_int_equal(
        PUBNUB_ERR_BUFFER_TOO_SMALL,
        pubnub_data_sync_json_pointer_append(buf, sizeof(buf), &len, "cd~"));
    assert_string_equal("/ab", buf);
    assert_int_equal(3, len);

    /* "/ab/c~1" plus the NUL fills the buffer exactly. */
    assert_int_equal(
        PUBNUB_OK,
        pubnub_data_sync_json_pointer_append(buf, sizeof(buf), &len, "c/"));
    assert_string_equal("/ab/c~1", buf);
    assert_int_equal(7, len);
    assert_int_equal(
        PUBNUB_ERR_BUFFER_TOO_SMALL,
        pubnub_data_sync_json_pointer_append(buf, sizeof(buf), &len, ""));
    assert_string_equal("/ab/c~1", buf);
    assert_int_equal(7, len);

    assert_int_equal(
        PUBNUB_ERR_INVALID_ARGUMENT,
        pubnub_data_sync_json_pointer_append(NULL, sizeof(buf), NULL, "a"));
    assert_int_equal(
        PUBNUB_ERR_INVALID_ARGUMENT,
        pubnub_data_sync_json_pointer_append(buf, sizeof(buf), NULL, NULL));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_data_sync_json_pointer_append(buf, 0, NULL, "a"));
    len = sizeof(buf);
    assert_int_equal(
        PUBNUB_ERR_INVALID_ARGUMENT,
        pubnub_data_sync_json_pointer_append(buf, sizeof(buf), &len, "a"));
    memset(buf, 'x', sizeof(buf));
    assert_int_equal(
        PUBNUB_ERR_INVALID_ARGUMENT,
        pubnub_data_sync_json_pointer_append(buf, sizeof(buf), NULL, "a"));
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

static void assert_patch_op(const pubnub_res_t                 expected,
                            const pubnub_data_sync_patch_op_t* op)
{
    assert_int_equal(expected, pn_data_sync_check_patch(op, 1));
}

static void patch_rules(void** state)
{
    (void)state;
    static const pubnub_data_sync_patch_op_type_t k_value_ops[] = {
        PUBNUB_DATA_SYNC_PATCH_ADD,
        PUBNUB_DATA_SYNC_PATCH_REPLACE,
        PUBNUB_DATA_SYNC_PATCH_TEST,
    };
    static const pubnub_data_sync_patch_op_type_t k_from_ops[] = {
        PUBNUB_DATA_SYNC_PATCH_MOVE,
        PUBNUB_DATA_SYNC_PATCH_COPY,
    };
    pubnub_json_value_t*        tree = (pubnub_json_value_t*)(void*)&tree;
    pubnub_data_sync_patch_op_t op;
    pubnub_data_sync_patch_op_t pair[2];
    size_t                      i;

    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_patch(NULL, 1));
    memset(&op, 0, sizeof(op));
    op.op   = PUBNUB_DATA_SYNC_PATCH_REMOVE;
    op.path = "/payload/a";
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_patch(&op, 0));
    assert_patch_op(PUBNUB_OK, &op);

    op.op = (pubnub_data_sync_patch_op_type_t)0;
    assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
    op.op = (pubnub_data_sync_patch_op_type_t)7;
    assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);

    /* The path is a required RFC 6901 pointer; empty is the document. */
    op.op   = PUBNUB_DATA_SYNC_PATCH_REMOVE;
    op.path = NULL;
    assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
    op.path = PUBNUB_CLEAR_VALUE;
    assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
    op.path = "payload/a";
    assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
    op.path = "/payload/a~2";
    assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
    op.path = "";
    assert_patch_op(PUBNUB_OK, &op);

    /* REMOVE ignores the value inputs, but setting both stays an error. */
    op.value = "";
    assert_patch_op(PUBNUB_OK, &op);
    op.value      = "1";
    op.value_tree = tree;
    assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
    op.value      = NULL;
    op.value_tree = NULL;

    for (i = 0; i < PN_DS_COUNT(k_value_ops); ++i) {
        op.op   = k_value_ops[i];
        op.path = "/payload/a";
        assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op); /* no value */
        op.value = "";
        assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
        op.value = "\"\"";
        assert_patch_op(PUBNUB_OK, &op);
        op.value = "null";
        assert_patch_op(PUBNUB_OK, &op);
        op.value = PUBNUB_CLEAR_VALUE;
        assert_patch_op(PUBNUB_OK, &op);
        op.value     = "{}x";
        op.value_len = 2;
        assert_patch_op(PUBNUB_OK, &op);
        op.value_len  = 0;
        op.value_tree = tree;
        assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op); /* both */
        op.value = NULL;
        assert_patch_op(PUBNUB_OK, &op);
        op.value_tree = NULL;
    }

    for (i = 0; i < PN_DS_COUNT(k_from_ops); ++i) {
        op.op   = k_from_ops[i];
        op.path = "/payload/b";
        op.from = NULL;
        assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
        op.from = "";
        assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
        op.from = PUBNUB_CLEAR_VALUE;
        assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
        op.from = "payload/a";
        assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
        op.from = "/payload/a~";
        assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
        op.from = "/payload/a";
        assert_patch_op(PUBNUB_OK, &op);
        op.value = ""; /* ignored */
        assert_patch_op(PUBNUB_OK, &op);
        op.value = NULL;
    }

    /* MOVE cannot target a child of its source; COPY can. */
    op.from = "/payload/a";
    op.path = "/payload/a/b";
    assert_patch_op(PUBNUB_OK, &op);
    op.op = PUBNUB_DATA_SYNC_PATCH_MOVE;
    assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
    op.path = "/payload/a";
    assert_patch_op(PUBNUB_OK, &op);
    op.path = "/payload/ab";
    assert_patch_op(PUBNUB_OK, &op);
    op.path = "/payload/a~1b";
    assert_patch_op(PUBNUB_OK, &op);
    op.from = "/payload/a~1b";
    op.path = "/payload/a~1b/c";
    assert_patch_op(PUBNUB_ERR_INVALID_ARGUMENT, &op);
    op.from = "/payload/a/b";
    op.path = "/payload/a";
    assert_patch_op(PUBNUB_OK, &op);

    /* One invalid operation rejects the whole array. */
    memset(pair, 0, sizeof(pair));
    pair[0].op    = PUBNUB_DATA_SYNC_PATCH_REPLACE;
    pair[0].path  = "/payload/a";
    pair[0].value = "1";
    pair[1].op    = PUBNUB_DATA_SYNC_PATCH_ADD;
    pair[1].path  = "/payload/b";
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, pn_data_sync_check_patch(pair, 2));
    pair[1].value = "2";
    assert_int_equal(PUBNUB_OK, pn_data_sync_check_patch(pair, 2));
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

static void parse_membership_reads_every_field(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    pubnub_json_value_t*             tree   = parse_json(
        "{\"status\":201,\"data\":{\"id\":\"m-123\",\"channelId\":\"general\","
                      "\"userId\":\"alice\",\"relationshipClass\":\"Membership\","
                      "\"relationshipClassVersion\":1,\"status\":\"active\","
                      "\"payload\":{\"role\":\"moderator\"},\"eTag\":\"1\","
                      "\"createdAt\":\"2021-01-01T00:00:00.000Z\","
                      "\"updatedAt\":\"2021-01-02T00:00:00.000Z\","
                      "\"expiresAt\":\"2021-02-01T00:00:00.000Z\"}}");
    pubnub_data_sync_membership_t m;

    pn_data_sync_parse_membership(
        serial, pn_data_sync_data_member(serial, tree, PUBNUB_JSON_OBJECT), &m);
    assert_view(m.id, "m-123");
    assert_view(m.channel_id, "general");
    assert_view(m.user_id, "alice");
    assert_view(m.relationship_class, "Membership");
    assert_int_equal(1, m.relationship_class_version);
    assert_view(m.status, "active");
    assert_view(m.etag, "1");
    assert_view(m.created_at, "2021-01-01T00:00:00.000Z");
    assert_view(m.updated_at, "2021-01-02T00:00:00.000Z");
    assert_view(m.expires_at, "2021-02-01T00:00:00.000Z");
    assert_non_null(m.payload);
    assert_int_equal(PUBNUB_JSON_OBJECT, serial->value_type(m.payload));

    /* A missing node yields a zeroed membership. */
    pn_data_sync_parse_membership(serial, NULL, &m);
    assert_int_equal(0, m.id.len);
    assert_null(m.payload);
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
        cmocka_unit_test(every_family_has_its_collection_and_content_type),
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
        cmocka_unit_test(patch_emits_rfc_members_per_operation),
        cmocka_unit_test(patch_escapes_special_characters),
        cmocka_unit_test(patch_nested_paths_and_every_value_kind),
        cmocka_unit_test(patch_rejects_invalid_operations),
        cmocka_unit_test(patch_reports_too_small_fixed_buffer),
        cmocka_unit_test(patch_grows_within_allocator_limit),
        cmocka_unit_test(document_tree_payload_grows_within_allocator_limit),
        cmocka_unit_test(document_string_escaping_matches_serializer),
        cmocka_unit_test(json_pointer_syntax),
        cmocka_unit_test(json_pointer_append_escapes_tokens),
        cmocka_unit_test(json_pointer_append_reports_exhaustion),
        cmocka_unit_test(version_bounds),
        cmocka_unit_test(class_level_values),
        cmocka_unit_test(payload_inputs),
        cmocka_unit_test(patch_rules),
        cmocka_unit_test(filters_are_exclusive),
        cmocka_unit_test(parse_entity_reads_every_field),
        cmocka_unit_test(parse_relationship_and_null_payload),
        cmocka_unit_test(parse_membership_reads_every_field),
        cmocka_unit_test(parse_page_reads_meta_and_links),
        cmocka_unit_test(parse_tolerates_missing_and_mistyped_members),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
