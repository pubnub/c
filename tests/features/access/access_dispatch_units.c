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
#include "pubnub/features/access.h"
#include "pubnub/future.h"
#include "pubnub/providers/transport.h"
#include "pubnub/providers/transport_types.h"

#include "core/core_internal.h"
#include "core/runtime/request_internal.h"
#include "core/runtime/request_pool_internal.h"

static pubnub_transport_handle_t* chain_send(pubnub_transport_provider_t* self,
                                             pubnub_http_request_t*  request,
                                             pubnub_http_response_t* response)
{
    (void)self;
    (void)request;
    (void)response;
    return NULL;
}

static int chain_poll(pubnub_transport_provider_t* self, unsigned int timeout_ms)
{
    (void)self;
    (void)timeout_ms;
    return 0;
}

static void chain_cancel(pubnub_transport_provider_t* self,
                         pubnub_transport_handle_t*   handle)
{
    (void)self;
    (void)handle;
}

static pubnub_transport_provider_t s_chain_transport = {
    .send              = chain_send,
    .poll              = chain_poll,
    .cancel            = chain_cancel,
    .init              = NULL,
    .deinit            = NULL,
    .set_dns_servers   = NULL,
    .set_tls_ca_bundle = NULL,
    .set_tls_verify    = NULL,
};

static pubnub_config_t chain_only_config(void)
{
    pubnub_config_t cfg = pubnub_config_defaults();
    cfg.subscribe_key   = "sub-test";
    cfg.publish_key     = "pub-test";
    cfg.user_id         = "tester";
    cfg.transport       = &s_chain_transport;
    return cfg;
}

/*
 * Token from the PubNub Python SDK test suite. Contains:
 * - v=2, t=1632335843, ttl=1440
 * - uuid="myauthuuid1"
 * - res.chan.ch1=255, res.grp.cg1=255, res.uuid.uuid1=255
 * - pat.uuid.^$=1
 * - meta={score:100, color:"red", author:"pandu"}
 */
static const char* const TEST_TOKEN =
    "qEF2AkF0GmFLd-NDdHRsGQWgQ3Jlc6VEY2hhbqFjY2gxGP9DZ3JwoWNj"
    "ZzEY_0N1c3KgQ3NwY6BEdXVpZKFldXVpZDEY_0NwYXSlRGNoYW6gQ2dycK"
    "BDdXNyoENzcGOgRHV1aWShYl4kAURtZXRho2VzY29yZRhkZWNvbG9yY3Jl"
    "ZGZhdXRob3JlcGFuZHVEdXVpZGtteWF1dGh1dWlkMUNzaWdYIP2vlxHik0"
    "EPZwtgYxAW3-LsBaX_WgWdYvtAXpYbKll3";

static void parse_token_indexed_channels(void** state)
{
    (void)state;
    pubnub_config_t   cfg = chain_only_config();
    pubnub_context_t* ctx = pubnub_create(&cfg);
    assert_non_null(ctx);

    pubnub_parse_token_opts_t opts = PUBNUB_PARSE_TOKEN_OPTS_INIT;
    opts.token                     = TEST_TOKEN;

    pubnub_parsed_token_t parsed = {0};
    pubnub_res_t          rc     = pubnub_parse_token(ctx, &opts, &parsed);
    assert_int_equal(PUBNUB_OK, rc);

    assert_int_equal(2, parsed.version);
    assert_int_equal(1440, parsed.ttl);
    assert_true(parsed.authorized_uuid.len > 0);
    assert_memory_equal(parsed.authorized_uuid.ptr, "myauthuuid1", 11);

    /* Exact channel resources: ch1=255. */
    assert_int_equal(1, parsed.channel_count);
    pubnub_parsed_token_resource_t ch = pubnub_parsed_token_channel_at(ctx, 0);
    assert_int_equal(3, ch.name.len);
    assert_memory_equal(ch.name.ptr, "ch1", 3);
    assert_int_equal(255, ch.permissions);

    /* Exact group resources: cg1=255. */
    assert_int_equal(1, parsed.group_count);
    pubnub_parsed_token_resource_t grp = pubnub_parsed_token_group_at(ctx, 0);
    assert_int_equal(3, grp.name.len);
    assert_memory_equal(grp.name.ptr, "cg1", 3);
    assert_int_equal(255, grp.permissions);

    /* Exact UUID resources: uuid1=255. */
    assert_int_equal(1, parsed.uuid_count);
    pubnub_parsed_token_resource_t uid = pubnub_parsed_token_uuid_at(ctx, 0);
    assert_int_equal(5, uid.name.len);
    assert_memory_equal(uid.name.ptr, "uuid1", 5);
    assert_int_equal(255, uid.permissions);

    /* Pattern UUID: ^$=1. */
    assert_int_equal(1, parsed.uuid_pattern_count);
    pubnub_parsed_token_resource_t pat =
        pubnub_parsed_token_uuid_pattern_at(ctx, 0);
    assert_int_equal(2, pat.name.len);
    assert_memory_equal(pat.name.ptr, "^$", 2);
    assert_int_equal(1, pat.permissions);

    pubnub_destroy(ctx);
}

static void parse_token_invalid_base64_returns_error(void** state)
{
    (void)state;
    pubnub_config_t   cfg = chain_only_config();
    pubnub_context_t* ctx = pubnub_create(&cfg);
    assert_non_null(ctx);

    pubnub_parse_token_opts_t opts = PUBNUB_PARSE_TOKEN_OPTS_INIT;
    opts.token                     = "!!!not-valid-base64-at-all@@@###$$$";

    pubnub_parsed_token_t parsed = {0};
    pubnub_res_t          rc     = pubnub_parse_token(ctx, &opts, &parsed);
    assert_int_not_equal(PUBNUB_OK, rc);

    pubnub_destroy(ctx);
}

static void parse_token_null_token_returns_error(void** state)
{
    (void)state;
    pubnub_config_t   cfg = chain_only_config();
    pubnub_context_t* ctx = pubnub_create(&cfg);
    assert_non_null(ctx);

    pubnub_parse_token_opts_t opts = PUBNUB_PARSE_TOKEN_OPTS_INIT;
    opts.token                     = NULL;

    pubnub_parsed_token_t parsed = {0};
    pubnub_res_t          rc     = pubnub_parse_token(ctx, &opts, &parsed);
    assert_int_not_equal(PUBNUB_OK, rc);

    pubnub_destroy(ctx);
}

/*
 * Category tokens (CBOR, base64url):
 * - CAT_BOTH:      v=2 t=1000 ttl=60 cat={chan:32, uuid:32}
 * - CAT_UUID_ONLY: v=2 t=1000 ttl=60 cat={uuid:32}
 * - CAT_NONE:      v=2 t=1000 ttl=60
 */
static const char* const TEST_TOKEN_CAT_BOTH =
    "pGF2AmF0GQPoY3R0bBg8Y2NhdKJkY2hhbhggZHV1aWQYIA";
static const char* const TEST_TOKEN_CAT_UUID_ONLY =
    "pGF2AmF0GQPoY3R0bBg8Y2NhdKFkdXVpZBgg";
static const char* const TEST_TOKEN_CAT_NONE = "o2F2AmF0GQPoY3R0bBg8";

static void parse_token_category_permissions_exposed(void** state)
{
    (void)state;
    pubnub_config_t   cfg = chain_only_config();
    pubnub_context_t* ctx = pubnub_create(&cfg);
    assert_non_null(ctx);

    pubnub_parse_token_opts_t opts = PUBNUB_PARSE_TOKEN_OPTS_INIT;
    opts.token                     = TEST_TOKEN_CAT_BOTH;

    pubnub_parsed_token_t parsed = {0};
    assert_int_equal(PUBNUB_OK, pubnub_parse_token(ctx, &opts, &parsed));
    assert_int_equal(32, (int)parsed.channels_category_permissions);
    assert_int_equal(32, (int)parsed.uuids_category_permissions);
    assert_int_equal(0, parsed.channel_count);
    assert_int_equal(0, parsed.uuid_count);

    pubnub_destroy(ctx);
}

static void parse_token_category_reparse_replaces_previous(void** state)
{
    (void)state;
    pubnub_config_t   cfg = chain_only_config();
    pubnub_context_t* ctx = pubnub_create(&cfg);
    assert_non_null(ctx);

    pubnub_parse_token_opts_t opts   = PUBNUB_PARSE_TOKEN_OPTS_INIT;
    pubnub_parsed_token_t     parsed = {0};

    opts.token = TEST_TOKEN_CAT_BOTH;
    assert_int_equal(PUBNUB_OK, pubnub_parse_token(ctx, &opts, &parsed));
    assert_int_equal(32, (int)parsed.channels_category_permissions);
    assert_int_equal(32, (int)parsed.uuids_category_permissions);

    opts.token = TEST_TOKEN_CAT_UUID_ONLY;
    assert_int_equal(PUBNUB_OK, pubnub_parse_token(ctx, &opts, &parsed));
    assert_int_equal(0, (int)parsed.channels_category_permissions);
    assert_int_equal(32, (int)parsed.uuids_category_permissions);

    opts.token = TEST_TOKEN_CAT_NONE;
    assert_int_equal(PUBNUB_OK, pubnub_parse_token(ctx, &opts, &parsed));
    assert_int_equal(0, (int)parsed.channels_category_permissions);
    assert_int_equal(0, (int)parsed.uuids_category_permissions);

    pubnub_destroy(ctx);
}

static void parse_token_failure_zeroes_category_result(void** state)
{
    (void)state;
    pubnub_config_t   cfg = chain_only_config();
    pubnub_context_t* ctx = pubnub_create(&cfg);
    assert_non_null(ctx);

    pubnub_parse_token_opts_t opts   = PUBNUB_PARSE_TOKEN_OPTS_INIT;
    pubnub_parsed_token_t     parsed = {0};

    opts.token = TEST_TOKEN_CAT_BOTH;
    assert_int_equal(PUBNUB_OK, pubnub_parse_token(ctx, &opts, &parsed));
    assert_int_equal(32, (int)parsed.channels_category_permissions);

    /* Reuse the dirty result object with an undecodable token. */
    opts.token = "!!!not-valid-base64-at-all@@@###$$$";
    assert_int_not_equal(PUBNUB_OK, pubnub_parse_token(ctx, &opts, &parsed));
    assert_int_equal(0, (int)parsed.channels_category_permissions);
    assert_int_equal(0, (int)parsed.uuids_category_permissions);

    pubnub_destroy(ctx);
}

/*
 * Data Sync token, encoded with the Python cbor2 library in the server's
 * layout (byte-string top-level and section keys, text resource names):
 * - v=2, t=1700000000, ttl=60, uuid="user-123", sig=32 bytes
 * - res: chan{channel-X:225}, grp{}, uuid{}, usr{u1:120, u2:32}, spc{},
 *        datasync:entities{order-456:96},
 *        datasync:relationships{user.A:channel.X:32},
 *        datasync:memberships{user-123:channel-X:32}
 * - pat: chan{}, grp{}, uuid{^u$:32}, usr{u-.*:32}, spc{},
 *        datasync:entities{order-*:32}
 * - meta: see TEST_TOKEN_DATA_SYNC_META; its "pn-projections" mixes valid
 *   entries with malformed ones (unknown kind, empty ID, empty or
 *   non-string name, missing prefix) that must be skipped.
 */
static const char* const TEST_TOKEN_DATA_SYNC =
    "qEF2AkF0GmVT8QBDdHRsGDxDcmVzqERjaGFuoWljaGFubmVsLVgY4UNncnCgRHV1"
    "aWSgQ3VzcqJidTEYeGJ1MhggQ3NwY6BRZGF0YXN5bmM6ZW50aXRpZXOhaW9yZGVy"
    "LTQ1NhhgVmRhdGFzeW5jOnJlbGF0aW9uc2hpcHOhcHVzZXIuQTpjaGFubmVsLlgY"
    "IFRkYXRhc3luYzptZW1iZXJzaGlwc6FydXNlci0xMjM6Y2hhbm5lbC1YGCBDcGF0"
    "pkRjaGFuoENncnCgRHV1aWShY151JBggQ3VzcqFkdS0uKhggQ3NwY6BRZGF0YXN5"
    "bmM6ZW50aXRpZXOhZ29yZGVyLSoYIERtZXRhpWthcHBfdmVyc2lvbmMyLjBkZmxh"
    "Z_VkbGlzdIQBIfb7QAAAAAAAAABmbmVzdGVkoWFrYnYKbnBuLXByb2plY3Rpb25z"
    "o2NyZXOneBhkYXRhc3luYzplbnRpdGllczp1c2VyLkFlYWRtaW5yZGF0YXN5bmM6"
    "dW5rbm93bjp4ZHNraXB4J2RhdGFzeW5jOnJlbGF0aW9uc2hpcHM6dXNlci5BOmNo"
    "YW5uZWwuWGVhZG1pbnJkYXRhc3luYzplbnRpdGllczpkc2tpcHRkYXRhc3luYzp1"
    "c2VyczplbXB0eWB1ZGF0YXN5bmM6Y2hhbm5lbHM6bnVtB3gbZGF0YXN5bmM6Y2hh"
    "bm5lbHM6Y2hhbm5lbC1YaW1vZGVyYXRvcmNwYXSiZG5vcGVkc2tpcHVkYXRhc3lu"
    "Yzp1c2Vyczp1c2VyLiprX19kZWZhdWx0X19lZXh0cmEBRHV1aWRodXNlci0xMjND"
    "c2lnWCAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHw";

/* The token's metadata as rendered by the SDK (the CBOR double 2.0 prints
 * as an integer). */
static const char* const TEST_TOKEN_DATA_SYNC_META =
    "{\"app_version\":\"2.0\",\"flag\":true,\"list\":[1,-2,null,2],"
    "\"nested\":{\"k\":\"v\\n\"},\"pn-projections\":{\"res\":{"
    "\"datasync:entities:user.A\":\"admin\",\"datasync:unknown:x\":\"skip\","
    "\"datasync:relationships:user.A:channel.X\":\"admin\","
    "\"datasync:entities:\":\"skip\",\"datasync:users:empty\":\"\","
    "\"datasync:channels:num\":7,\"datasync:channels:channel-X\":"
    "\"moderator\"},\"pat\":{\"nope\":\"skip\",\"datasync:users:user.*\":"
    "\"__default__\"},\"extra\":1}}";

static void expect_resource(pubnub_parsed_token_resource_t res,
                            const char*                    name,
                            uint32_t                       permissions)
{
    assert_int_equal(strlen(name), res.name.len);
    assert_memory_equal(name, res.name.ptr, res.name.len);
    assert_int_equal(permissions, res.permissions);
}

static void expect_projection(pubnub_parsed_token_data_sync_projection_t p,
                              pubnub_access_data_sync_resource_t resource,
                              const char*                        id,
                              const char*                        projection,
                              uint8_t                            is_pattern)
{
    assert_int_equal(resource, p.resource);
    assert_int_equal(strlen(id), p.id.len);
    assert_memory_equal(id, p.id.ptr, p.id.len);
    assert_int_equal(strlen(projection), p.projection.len);
    assert_memory_equal(projection, p.projection.ptr, p.projection.len);
    assert_int_equal(is_pattern, p.is_pattern);
}

static void parse_token_data_sync_scopes(void** state)
{
    (void)state;
    pubnub_config_t           cfg    = chain_only_config();
    pubnub_context_t*         ctx    = pubnub_create(&cfg);
    pubnub_parse_token_opts_t opts   = PUBNUB_PARSE_TOKEN_OPTS_INIT;
    pubnub_parsed_token_t     parsed = {0};

    assert_non_null(ctx);
    opts.token = TEST_TOKEN_DATA_SYNC;
    assert_int_equal(PUBNUB_OK, pubnub_parse_token(ctx, &opts, &parsed));

    assert_int_equal(60, (int)parsed.ttl);
    assert_int_equal(1, (int)parsed.channel_count);
    assert_int_equal(0, (int)parsed.uuid_count);
    assert_int_equal(2, (int)parsed.user_count);
    assert_int_equal(1, (int)parsed.data_sync_entity_count);
    assert_int_equal(1, (int)parsed.data_sync_relationship_count);
    assert_int_equal(1, (int)parsed.data_sync_membership_count);
    assert_int_equal(1, (int)parsed.uuid_pattern_count);
    assert_int_equal(1, (int)parsed.user_pattern_count);
    assert_int_equal(1, (int)parsed.data_sync_entity_pattern_count);
    assert_int_equal(0, (int)parsed.data_sync_relationship_pattern_count);
    assert_int_equal(0, (int)parsed.data_sync_membership_pattern_count);

    /* Data Sync channels use the regular channel scope. */
    expect_resource(pubnub_parsed_token_channel_at(ctx, 0), "channel-X", 225);
    /* Data Sync users live in "usr", never in legacy "uuid". */
    expect_resource(pubnub_parsed_token_user_at(ctx, 0), "u1", 120);
    expect_resource(pubnub_parsed_token_user_at(ctx, 1), "u2", 32);
    assert_null(pubnub_parsed_token_user_at(ctx, 2).name.ptr);
    assert_null(pubnub_parsed_token_uuid_at(ctx, 0).name.ptr);
    expect_resource(pubnub_parsed_token_data_sync_entity_at(ctx, 0), "order-456", 96);
    expect_resource(pubnub_parsed_token_data_sync_relationship_at(ctx, 0),
                    "user.A:channel.X",
                    32);
    expect_resource(pubnub_parsed_token_data_sync_membership_at(ctx, 0),
                    "user-123:channel-X",
                    32);
    expect_resource(pubnub_parsed_token_user_pattern_at(ctx, 0), "u-.*", 32);
    expect_resource(
        pubnub_parsed_token_data_sync_entity_pattern_at(ctx, 0), "order-*", 32);
    assert_null(
        pubnub_parsed_token_data_sync_relationship_pattern_at(ctx, 0).name.ptr);
    assert_null(pubnub_parsed_token_data_sync_membership_pattern_at(ctx, 0).name.ptr);

    pubnub_destroy(ctx);
}

static void parse_token_data_sync_projections_and_meta(void** state)
{
    (void)state;
    pubnub_config_t           cfg    = chain_only_config();
    pubnub_context_t*         ctx    = pubnub_create(&cfg);
    pubnub_parse_token_opts_t opts   = PUBNUB_PARSE_TOKEN_OPTS_INIT;
    pubnub_parsed_token_t     parsed = {0};

    assert_non_null(ctx);
    opts.token = TEST_TOKEN_DATA_SYNC;
    assert_int_equal(PUBNUB_OK, pubnub_parse_token(ctx, &opts, &parsed));

    /* Only well-formed entries count: exact resources first, then
     * patterns, each in token order. */
    assert_int_equal(4, (int)parsed.data_sync_projection_count);
    expect_projection(pubnub_parsed_token_data_sync_projection_at(ctx, 0),
                      PUBNUB_ACCESS_DATA_SYNC_ENTITIES,
                      "user.A",
                      "admin",
                      0);
    expect_projection(pubnub_parsed_token_data_sync_projection_at(ctx, 1),
                      PUBNUB_ACCESS_DATA_SYNC_RELATIONSHIPS,
                      "user.A:channel.X",
                      "admin",
                      0);
    expect_projection(pubnub_parsed_token_data_sync_projection_at(ctx, 2),
                      PUBNUB_ACCESS_DATA_SYNC_CHANNELS,
                      "channel-X",
                      "moderator",
                      0);
    expect_projection(pubnub_parsed_token_data_sync_projection_at(ctx, 3),
                      PUBNUB_ACCESS_DATA_SYNC_USERS,
                      "user.*",
                      PUBNUB_ACCESS_DATA_SYNC_DEFAULT_PROJECTION,
                      1);
    assert_int_equal(PUBNUB_ACCESS_DATA_SYNC_UNKNOWN,
                     pubnub_parsed_token_data_sync_projection_at(ctx, 4).resource);
    assert_null(pubnub_parsed_token_data_sync_projection_at(ctx, 4).id.ptr);
    assert_null(pubnub_parsed_token_data_sync_projection_at(ctx, SIZE_MAX).id.ptr);
    assert_null(pubnub_parsed_token_data_sync_projection_at(NULL, 0).id.ptr);

    /* The full metadata, including members the SDK does not interpret. */
    assert_int_equal(strlen(TEST_TOKEN_DATA_SYNC_META), parsed.meta.len);
    assert_memory_equal(TEST_TOKEN_DATA_SYNC_META, parsed.meta.ptr, parsed.meta.len);
    assert_int_equal('\0', parsed.meta.ptr[parsed.meta.len]);

    pubnub_destroy(ctx);
}

static void parse_token_legacy_token_has_no_data_sync_scopes(void** state)
{
    (void)state;
    static const char expected_meta[] =
        "{\"score\":100,\"color\":\"red\",\"author\":\"pandu\"}";
    pubnub_config_t           cfg    = chain_only_config();
    pubnub_context_t*         ctx    = pubnub_create(&cfg);
    pubnub_parse_token_opts_t opts   = PUBNUB_PARSE_TOKEN_OPTS_INIT;
    pubnub_parsed_token_t     parsed = {0};

    assert_non_null(ctx);
    opts.token = TEST_TOKEN;
    assert_int_equal(PUBNUB_OK, pubnub_parse_token(ctx, &opts, &parsed));

    /* The token carries empty "usr"/"spc" maps; nothing else changes. */
    assert_int_equal(0, (int)parsed.user_count);
    assert_int_equal(0, (int)parsed.user_pattern_count);
    assert_int_equal(0, (int)parsed.data_sync_entity_count);
    assert_int_equal(0, (int)parsed.data_sync_projection_count);
    assert_null(pubnub_parsed_token_user_at(ctx, 0).name.ptr);
    assert_int_equal(sizeof(expected_meta) - 1U, parsed.meta.len);
    assert_memory_equal(expected_meta, parsed.meta.ptr, parsed.meta.len);

    /* A token without metadata yields an empty view; re-parsing replaces
     * the cached state (the previous projections disappear). */
    opts.token = TEST_TOKEN_DATA_SYNC;
    assert_int_equal(PUBNUB_OK, pubnub_parse_token(ctx, &opts, &parsed));
    opts.token = TEST_TOKEN_CAT_NONE;
    assert_int_equal(PUBNUB_OK, pubnub_parse_token(ctx, &opts, &parsed));
    assert_null(parsed.meta.ptr);
    assert_int_equal(0, (int)parsed.meta.len);
    assert_int_equal(0, (int)parsed.data_sync_projection_count);
    assert_null(pubnub_parsed_token_data_sync_projection_at(ctx, 0).id.ptr);

    pubnub_destroy(ctx);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(parse_token_indexed_channels),
        cmocka_unit_test(parse_token_invalid_base64_returns_error),
        cmocka_unit_test(parse_token_null_token_returns_error),
        cmocka_unit_test(parse_token_category_permissions_exposed),
        cmocka_unit_test(parse_token_category_reparse_replaces_previous),
        cmocka_unit_test(parse_token_failure_zeroes_category_result),
        cmocka_unit_test(parse_token_data_sync_scopes),
        cmocka_unit_test(parse_token_data_sync_projections_and_meta),
        cmocka_unit_test(parse_token_legacy_token_has_no_data_sync_scopes),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
