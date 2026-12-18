/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file examples/access/grant_token_data_sync.c
 * @brief Grant a token for Data Sync resources, then inspect it locally.
 *
 * Data Sync users are granted through the @c users scope (the legacy
 * @c uuids scope does not authorize them), Data Sync channels through the
 * regular @c channels scope, and entities, relationships, and memberships
 * through their own scopes. Projections choose which projection the token
 * holder sees for a resource; they refine granted resources and cannot be
 * granted alone.
 *
 * Build: cmake --build build/full --target example_access_grant_token_data_sync
 * Run:   ./build/full/examples/access/example_access_grant_token_data_sync
 */

// snippet.accessGrantTokenDataSync

#include "pubnub/pubnub.h"

#include <stdio.h>
#include <string.h>
// snippet.hide

static void print_data_sync_token(pubnub_context_t* ctx, pubnub_string_view_t token);

// snippet.show

int main(void)
{
    /* 1. Configure and create the client. */
    pubnub_config_t cfg = pubnub_config_defaults();
    cfg.publish_key     = "demo";
    cfg.subscribe_key   = "demo";
    cfg.secret_key      = "demo";
    cfg.user_id         = "admin-user";

    pubnub_context_t* ctx = pubnub_create(&cfg);
    if (NULL == ctx) {
        printf("pubnub_create failed\n");
        return 1;
    }

    /* 2. Describe the permissions. Users and Data Sync scopes accept only
     * PUBNUB_ACCESS_DATA_SYNC_MASK bits (get, create, update, delete). */
    const pubnub_access_resource_permission_t channels[] = {
        {"channel-X", PUBNUB_ACCESS_READ | PUBNUB_ACCESS_GET | PUBNUB_ACCESS_JOIN},
    };
    const pubnub_access_resource_permission_t users[] = {
        {"user-123", PUBNUB_ACCESS_GET | PUBNUB_ACCESS_UPDATE},
    };
    const pubnub_access_resource_permission_t entities[] = {
        {"order-456", PUBNUB_ACCESS_GET | PUBNUB_ACCESS_UPDATE},
    };
    const pubnub_access_resource_permission_t memberships[] = {
        {"user-123:channel-X", PUBNUB_ACCESS_GET},
    };
    const pubnub_access_resource_permission_t entity_patterns[] = {
        {"order-.*", PUBNUB_ACCESS_GET},
    };
    const pubnub_access_data_sync_projection_t projections[] = {
        {.resource   = PUBNUB_ACCESS_DATA_SYNC_ENTITIES,
         .id         = "order-456",
         .projection = "admin",
         .is_pattern = 0},
        {.resource   = PUBNUB_ACCESS_DATA_SYNC_ENTITIES,
         .id         = "order-.*",
         .projection = PUBNUB_ACCESS_DATA_SYNC_DEFAULT_PROJECTION,
         .is_pattern = 1},
    };

    pubnub_grant_token_opts_t opts      = PUBNUB_GRANT_TOKEN_OPTS_INIT;
    opts.ttl                            = 60;
    opts.authorized_uuid                = "user-123";
    opts.channels                       = channels;
    opts.channel_count                  = 1;
    opts.users                          = users;
    opts.user_count                     = 1;
    opts.data_sync_entities             = entities;
    opts.data_sync_entity_count         = 1;
    opts.data_sync_memberships          = memberships;
    opts.data_sync_membership_count     = 1;
    opts.data_sync_entity_patterns      = entity_patterns;
    opts.data_sync_entity_pattern_count = 1;
    opts.data_sync_projections          = projections;
    opts.data_sync_projection_count     = 2;
    /* Projections are merged into "pn-projections" in the token metadata;
     * other metadata members are kept as they are. */
    opts.meta = "{\"app_version\":\"2.0\"}";

    pubnub_future_t fut = pubnub_grant_token(ctx, &opts);

    /* 3. Wait for the response. */
    while (!pubnub_future_is_ready(fut)) {
        pubnub_process(ctx);
    }

    /* 4. Read and print the result. */
    const pubnub_res_t status = pubnub_future_status(fut);
    if (PUBNUB_OK == status) {
        pubnub_grant_token_result_t r = pubnub_grant_token_result(fut);
        printf("Token: %.*s\n", (int)r.token.len, r.token.ptr);
        // snippet.hide
        print_data_sync_token(ctx, r.token);
        // snippet.show
    } else {
        pubnub_string_view_t err = pubnub_response_error_message(fut);
        printf("Grant failed: %s (%.*s)\n",
               pubnub_res_str(status),
               (int)err.len,
               err.ptr);
    }

    /* 5. Cleanup. */
    pubnub_future_release(fut);
    pubnub_destroy(ctx);
    return 0;
}

// snippet.end

// snippet.accessParseTokenDataSync

/* Decode a token locally and print its Data Sync users, entities, and
 * projections, plus the raw metadata. */
static void print_data_sync_token(pubnub_context_t* ctx, pubnub_string_view_t token)
{
    char buf[1024];

    if (token.len >= sizeof(buf)) {
        printf("Token too long for this example\n");
        return;
    }
    memcpy(buf, token.ptr, token.len);
    buf[token.len] = '\0';

    pubnub_parsed_token_t     result = {0};
    pubnub_parse_token_opts_t opts   = PUBNUB_PARSE_TOKEN_OPTS_INIT;
    opts.token                       = buf;
    if (PUBNUB_OK != pubnub_parse_token(ctx, &opts, &result)) {
        printf("Parse failed\n");
        return;
    }

    for (size_t i = 0; i < result.user_count; ++i) {
        pubnub_parsed_token_resource_t r = pubnub_parsed_token_user_at(ctx, i);
        printf("  user[%zu]: %.*s perms=0x%x\n",
               i,
               (int)r.name.len,
               r.name.ptr,
               r.permissions);
    }
    for (size_t i = 0; i < result.data_sync_entity_count; ++i) {
        pubnub_parsed_token_resource_t r =
            pubnub_parsed_token_data_sync_entity_at(ctx, i);
        printf("  entity[%zu]: %.*s perms=0x%x\n",
               i,
               (int)r.name.len,
               r.name.ptr,
               r.permissions);
    }
    for (size_t i = 0; i < result.data_sync_projection_count; ++i) {
        pubnub_parsed_token_data_sync_projection_t p =
            pubnub_parsed_token_data_sync_projection_at(ctx, i);
        printf("  projection[%zu]: kind=%d %s=%.*s -> %.*s\n",
               i,
               (int)p.resource,
               p.is_pattern ? "pattern" : "id",
               (int)p.id.len,
               p.id.ptr,
               (int)p.projection.len,
               p.projection.ptr);
    }
    if (0 < result.meta.len) {
        printf("  meta=%.*s\n", (int)result.meta.len, result.meta.ptr);
    }
}

// snippet.end
