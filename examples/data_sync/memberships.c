/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file examples/data_sync/memberships.c
 * @brief Data Sync users, channels and memberships: create a user and a
 *        channel, link them with a membership, list the channel's
 *        members, update both endpoints conditionally, and remove
 *        everything again.
 *
 * Prerequisites: a keyset with Data Sync enabled. The example uses the
 * global User, Channel and Membership classes (version 1); payloads
 * must match the class schema. Replace the class names with classes
 * provisioned on your keyset if needed; the SDK cannot create classes.
 *
 * Environment:
 *   PUBNUB_SUBSCRIBE_KEY  Data Sync keyset subscribe key.
 *   PUBNUB_SECRET_KEY     Optional; signs requests on Access Manager
 *                         keysets (server-side use only).
 *   PUBNUB_USER_ID        Optional client user ID.
 *
 * Build: cmake --build build/full --target example_data_sync_memberships
 * Run:   ./build/full/examples/data_sync/example_data_sync_memberships
 */

#include "pubnub/pubnub.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define USER_ID       "user-ada"
#define CHANNEL_ID    "channel-lobby"
#define MEMBERSHIP_ID "membership-ada-lobby"

/** printf arguments for "%.*s" that tolerate an empty (NULL) view. */
#define VIEW_ARGS(v) (int)(v).len, ((NULL != (v).ptr) ? (v).ptr : "")

static const char* env_or_default(const char* name, const char* fallback)
{
    const char* value = getenv(name);
    return (NULL != value && '\0' != value[0]) ? value : fallback;
}

/** Print the SDK result, HTTP status and raw response body of a failure. */
static void print_failure(const char*           what,
                          const pubnub_future_t fut,
                          const pubnub_res_t    rc)
{
    const pubnub_string_view_t body = pubnub_response_body(fut);
    printf("%s failed: %s (HTTP %d) %.*s\n",
           what,
           pubnub_res_str(rc),
           pubnub_response_status_code(fut),
           VIEW_ARGS(body));
}

/** Keep an ETag: result views die with pubnub_future_release(). */
static void keep_etag(const pubnub_string_view_t etag, char* out, const size_t cap)
{
    out[0] = '\0';
    if (NULL != etag.ptr && etag.len < cap) {
        memcpy(out, etag.ptr, etag.len);
        out[etag.len] = '\0';
    }
}

int main(void)
{
    pubnub_config_t cfg = pubnub_config_defaults();
    cfg.subscribe_key   = env_or_default("PUBNUB_SUBSCRIBE_KEY", "demo");
    cfg.secret_key      = env_or_default("PUBNUB_SECRET_KEY", NULL);
    cfg.user_id         = env_or_default("PUBNUB_USER_ID", "example-data-sync");

    pubnub_context_t* ctx = pubnub_create(&cfg);
    if (NULL == ctx) {
        printf("pubnub_create failed\n");
        return 1;
    }
    char user_etag[128]    = {0};
    char channel_etag[128] = {0};

    // snippet.dataSyncCreateUser
    {
        pubnub_data_sync_create_user_opts_t opts =
            PUBNUB_DATA_SYNC_CREATE_USER_OPTS_INIT;
        opts.id                   = USER_ID;
        opts.entity_class         = "User";
        opts.entity_class_level   = PUBNUB_DATA_SYNC_CLASS_LEVEL_GLOBAL;
        opts.entity_class_version = 1;
        opts.status               = "active";
        opts.payload              = "{\"name\":\"Ada\",\"type\":\"member\"}";

        pubnub_future_t    fut = pubnub_data_sync_create_user(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            const pubnub_data_sync_user_t u =
                pubnub_data_sync_create_user_result(fut);
            printf("Created user %.*s (%.*s)\n",
                   VIEW_ARGS(u.id),
                   VIEW_ARGS(u.entity_class));
            keep_etag(u.etag, user_etag, sizeof(user_etag));
        } else {
            print_failure("create_user", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    // snippet.dataSyncCreateChannel
    {
        pubnub_data_sync_create_channel_opts_t opts =
            PUBNUB_DATA_SYNC_CREATE_CHANNEL_OPTS_INIT;
        opts.id                   = CHANNEL_ID;
        opts.entity_class         = "Channel";
        opts.entity_class_level   = PUBNUB_DATA_SYNC_CLASS_LEVEL_GLOBAL;
        opts.entity_class_version = 1;
        opts.payload              = "{\"name\":\"Lobby\",\"type\":\"public\"}";

        pubnub_future_t    fut = pubnub_data_sync_create_channel(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            const pubnub_data_sync_channel_t c =
                pubnub_data_sync_create_channel_result(fut);
            printf("Created channel %.*s\n", VIEW_ARGS(c.id));
            keep_etag(c.etag, channel_etag, sizeof(channel_etag));
        } else {
            print_failure("create_channel", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    // snippet.dataSyncCreateMembership
    {
        /* The membership class is always the global Membership class. */
        pubnub_data_sync_create_membership_opts_t opts =
            PUBNUB_DATA_SYNC_CREATE_MEMBERSHIP_OPTS_INIT;
        opts.id                         = MEMBERSHIP_ID;
        opts.channel_id                 = CHANNEL_ID;
        opts.user_id                    = USER_ID;
        opts.relationship_class_version = 1;
        opts.status                     = "active";

        pubnub_future_t    fut = pubnub_data_sync_create_membership(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            const pubnub_data_sync_membership_t m =
                pubnub_data_sync_create_membership_result(fut);
            printf("Linked user %.*s to channel %.*s as %.*s\n",
                   VIEW_ARGS(m.user_id),
                   VIEW_ARGS(m.channel_id),
                   VIEW_ARGS(m.id));
        } else {
            print_failure("create_membership", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    // snippet.dataSyncGetMemberships
    {
        /* Lists can trail recent writes; a membership created a moment ago
         * may not be listed yet. */
        pubnub_data_sync_get_memberships_opts_t opts =
            PUBNUB_DATA_SYNC_GET_MEMBERSHIPS_OPTS_INIT;
        opts.channel_id = CHANNEL_ID; /* members of the lobby */
        opts.limit      = 20;

        pubnub_future_t    fut = pubnub_data_sync_get_memberships(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            const pubnub_data_sync_page_t page =
                pubnub_data_sync_get_memberships_result(fut);
            printf("%u member(s) of %s%s\n",
                   (unsigned)page.count,
                   CHANNEL_ID,
                   page.has_next ? " (more pages available)" : "");
            for (uint32_t i = 0; i < page.count; ++i) {
                const pubnub_data_sync_membership_t m =
                    pubnub_data_sync_get_memberships_result_membership_at(fut, i);
                printf("  %.*s (%.*s)\n", VIEW_ARGS(m.user_id), VIEW_ARGS(m.status));
            }
        } else {
            print_failure("get_memberships", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    // snippet.dataSyncUpdateChannel
    {
        /* JSON Patch changes only the listed paths; if_match rejects the
         * patch when the channel changed since it was read. */
        const pubnub_data_sync_patch_op_t ops[] = {
            {.op    = PUBNUB_DATA_SYNC_PATCH_REPLACE,
             .path  = "/payload/name",
             .value = "\"Main Lobby\""},
        };
        pubnub_data_sync_update_channel_opts_t opts =
            PUBNUB_DATA_SYNC_UPDATE_CHANNEL_OPTS_INIT;
        opts.id              = CHANNEL_ID;
        opts.operations      = ops;
        opts.operation_count = sizeof(ops) / sizeof(ops[0]);
        opts.if_match        = channel_etag; /* empty: unconditional */

        pubnub_future_t    fut = pubnub_data_sync_update_channel(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            const pubnub_data_sync_channel_t c =
                pubnub_data_sync_update_channel_result(fut);
            printf("Patched channel %.*s, new etag %.*s\n",
                   VIEW_ARGS(c.id),
                   VIEW_ARGS(c.etag));
        } else if (412 == pubnub_response_status_code(fut)) {
            printf("update_channel rejected: it changed since it was read\n");
        } else {
            print_failure("update_channel", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    // snippet.dataSyncSetUser
    {
        /* Set replaces every writable field: anything omitted here (for
         * example status) is reset. */
        pubnub_data_sync_set_user_opts_t opts = PUBNUB_DATA_SYNC_SET_USER_OPTS_INIT;
        opts.id                   = USER_ID;
        opts.entity_class_version = 1;
        opts.status               = "active";
        opts.payload  = "{\"name\":\"Ada Lovelace\",\"type\":\"member\"}";
        opts.if_match = user_etag; /* empty: unconditional upsert */

        pubnub_future_t    fut = pubnub_data_sync_set_user(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            const pubnub_data_sync_user_t u = pubnub_data_sync_set_user_result(fut);
            printf("Replaced user %.*s\n", VIEW_ARGS(u.id));
        } else if (412 == pubnub_response_status_code(fut)) {
            printf("set_user rejected: it changed since it was read\n");
        } else {
            print_failure("set_user", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    // snippet.dataSyncRemoveMembership
    {
        /* Removing a membership leaves the user and the channel in place. */
        pubnub_data_sync_remove_membership_opts_t opts =
            PUBNUB_DATA_SYNC_REMOVE_MEMBERSHIP_OPTS_INIT;
        opts.id = MEMBERSHIP_ID;

        pubnub_future_t    fut = pubnub_data_sync_remove_membership(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            printf("Removed membership %s\n", MEMBERSHIP_ID);
        } else {
            print_failure("remove_membership", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    // snippet.dataSyncRemoveUser
    {
        /* Removing a user also removes its memberships. */
        pubnub_data_sync_remove_user_opts_t opts =
            PUBNUB_DATA_SYNC_REMOVE_USER_OPTS_INIT;
        opts.id = USER_ID;

        pubnub_future_t    fut = pubnub_data_sync_remove_user(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            printf("Removed user %s\n", USER_ID);
        } else {
            print_failure("remove_user", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    {
        pubnub_data_sync_remove_channel_opts_t opts =
            PUBNUB_DATA_SYNC_REMOVE_CHANNEL_OPTS_INIT;
        opts.id = CHANNEL_ID;

        pubnub_future_t    fut = pubnub_data_sync_remove_channel(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK != rc) {
            print_failure("remove_channel", fut, rc);
        }
        pubnub_future_release(fut);
    }

    pubnub_destroy(ctx);
    return 0;
}
