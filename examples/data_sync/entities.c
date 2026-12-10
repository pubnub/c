/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file examples/data_sync/entities.c
 * @brief Data Sync entity lifecycle: create, read, list with pagination,
 *        conditional JSON Patch update, and remove.
 *
 * Prerequisites: a keyset with Data Sync enabled and an entity class
 * named "product" (version 1) whose schema accepts the payload used
 * below. Classes are provisioned outside the SDK.
 *
 * Environment:
 *   PUBNUB_SUBSCRIBE_KEY  Data Sync keyset subscribe key.
 *   PUBNUB_SECRET_KEY     Optional; signs requests on Access Manager
 *                         keysets (server-side use only).
 *   PUBNUB_USER_ID        Optional client user ID.
 *
 * Build: cmake --build build/full --target example_data_sync_entities
 * Run:   ./build/full/examples/data_sync/example_data_sync_entities
 */

#include "pubnub/pubnub.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ENTITY_ID    "product-sneaker-42"
#define ENTITY_CLASS "product"

/** printf arguments for "%.*s" that tolerate an empty (NULL) view. */
#define VIEW_ARGS(v) (int)(v).len, ((NULL != (v).ptr) ? (v).ptr : "")

static const char* env_or_default(const char* name, const char* fallback)
{
    const char* value = getenv(name);
    return (NULL != value && '\0' != value[0]) ? value : fallback;
}

/** Copy a view into a NUL-terminated buffer; returns 0 when it does not fit. */
static int copy_view(char* dst, const size_t cap, const pubnub_string_view_t v)
{
    if (NULL == v.ptr || v.len >= cap) {
        dst[0] = '\0';
        return 0;
    }
    memcpy(dst, v.ptr, v.len);
    dst[v.len] = '\0';
    return 1;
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
           (int)body.len,
           (NULL != body.ptr) ? body.ptr : "");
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
    pubnub_serialization_provider_t* serial    = pubnub_serialization(ctx);
    char                             etag[128] = {0};

    // snippet.dataSyncCreateEntity
    {
        pubnub_data_sync_create_entity_opts_t opts =
            PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT;
        opts.id                   = ENTITY_ID;
        opts.entity_class         = ENTITY_CLASS;
        opts.entity_class_version = 1;
        opts.payload =
            "{\"name\":\"Retro Sneaker\",\"price\":89.99,\"stock\":12}";

        pubnub_future_t    fut = pubnub_data_sync_create_entity(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            const pubnub_data_sync_entity_t e =
                pubnub_data_sync_create_entity_result(fut);
            printf("Created %.*s (%.*s v%u)\n",
                   VIEW_ARGS(e.id),
                   VIEW_ARGS(e.entity_class),
                   (unsigned)e.entity_class_version);
        } else {
            print_failure("create_entity", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    // snippet.dataSyncGetEntity
    {
        pubnub_data_sync_get_entity_opts_t opts =
            PUBNUB_DATA_SYNC_GET_ENTITY_OPTS_INIT;
        opts.id = ENTITY_ID;

        pubnub_future_t    fut = pubnub_data_sync_get_entity(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            const pubnub_data_sync_entity_t e =
                pubnub_data_sync_get_entity_result(fut);
            int stock = -1;

            /* The payload is a JSON tree owned by the future; walk it with
             * the context's serializer before releasing the future. */
            if (NULL != e.payload && NULL != serial) {
                const pubnub_json_value_t* node =
                    serial->object_get(e.payload, "stock", 5);
                if (NULL != node) {
                    (void)serial->value_as_int(node, &stock);
                }
            }
            /* Keep the ETag: views die with pubnub_future_release(). */
            (void)copy_view(etag, sizeof(etag), e.etag);
            printf("Read %.*s: stock=%d etag=%s\n", VIEW_ARGS(e.id), stock, etag);
        } else {
            print_failure("get_entity", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    // snippet.dataSyncGetEntities
    {
        char     cursor[512] = {0};
        uint32_t total       = 0;
        int      more        = 1;

        while (more) {
            pubnub_data_sync_get_entities_opts_t opts =
                PUBNUB_DATA_SYNC_GET_ENTITIES_OPTS_INIT;
            opts.entity_class = ENTITY_CLASS;
            opts.limit        = 20;
            opts.cursor       = cursor; /* empty on the first page: omitted */

            pubnub_future_t    fut = pubnub_data_sync_get_entities(ctx, &opts);
            const pubnub_res_t rc  = pubnub_await(fut);
            if (PUBNUB_OK != rc) {
                print_failure("get_entities", fut, rc);
                pubnub_future_release(fut);
                break;
            }

            const pubnub_data_sync_page_t page =
                pubnub_data_sync_get_entities_result(fut);
            for (uint32_t i = 0; i < page.count; ++i) {
                const pubnub_data_sync_entity_t e =
                    pubnub_data_sync_get_entities_result_entity_at(fut, i);
                printf("  %.*s\n", VIEW_ARGS(e.id));
            }
            total += page.count;
            /* Copy the cursor before the release invalidates the view. */
            more = page.has_next
                && copy_view(cursor, sizeof(cursor), page.next_cursor);
            pubnub_future_release(fut);
        }
        printf("Listed %u entities\n", (unsigned)total);
    }
    // snippet.end

    // snippet.dataSyncUpdateEntity
    {
        /* The operations apply atomically, in order. if_match makes the
         * whole patch conditional on the ETag read above. */
        const pubnub_data_sync_patch_op_t ops[] = {
            {.op    = PUBNUB_DATA_SYNC_PATCH_REPLACE,
             .path  = "/payload/stock",
             .value = "8"         },
            {.op    = PUBNUB_DATA_SYNC_PATCH_ADD,
             .path  = "/payload/tags",
             .value = "[\"sale\"]"},
        };
        pubnub_data_sync_update_entity_opts_t opts =
            PUBNUB_DATA_SYNC_UPDATE_ENTITY_OPTS_INIT;
        opts.id              = ENTITY_ID;
        opts.operations      = ops;
        opts.operation_count = sizeof(ops) / sizeof(ops[0]);
        opts.if_match = etag; /* empty when the read failed: unconditional */

        pubnub_future_t    fut = pubnub_data_sync_update_entity(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            const pubnub_data_sync_entity_t e =
                pubnub_data_sync_update_entity_result(fut);
            printf("Patched %.*s, new etag %.*s\n",
                   VIEW_ARGS(e.id),
                   VIEW_ARGS(e.etag));
        } else if (412 == pubnub_response_status_code(fut)) {
            printf("update_entity rejected: the entity changed since it was "
                   "read\n");
        } else {
            print_failure("update_entity", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    // snippet.dataSyncRemoveEntity
    {
        pubnub_data_sync_remove_entity_opts_t opts =
            PUBNUB_DATA_SYNC_REMOVE_ENTITY_OPTS_INIT;
        opts.id = ENTITY_ID;

        pubnub_future_t    fut = pubnub_data_sync_remove_entity(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            printf("Removed %s\n", ENTITY_ID);
        } else {
            print_failure("remove_entity", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    pubnub_destroy(ctx);
    return 0;
}
