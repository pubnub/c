/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file examples/data_sync/relationships.c
 * @brief Data Sync relationship lifecycle: link two entities, list the
 *        links of entity A, replace the relationship conditionally, and
 *        remove everything again.
 *
 * Prerequisites: a keyset with Data Sync enabled, an entity class named
 * "product" (version 1) and a relationship class named
 * "ProductAccessory" (version 1) whose entity A and entity B classes are
 * both "product". Replace the names with classes provisioned on your
 * keyset; the SDK cannot create classes.
 *
 * Environment:
 *   PUBNUB_SUBSCRIBE_KEY  Data Sync keyset subscribe key.
 *   PUBNUB_SECRET_KEY     Optional; signs requests on Access Manager
 *                         keysets (server-side use only).
 *   PUBNUB_USER_ID        Optional client user ID.
 *
 * Build: cmake --build build/full --target example_data_sync_relationships
 * Run:   ./build/full/examples/data_sync/example_data_sync_relationships
 */

#include "pubnub/pubnub.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ENTITY_CLASS       "product"
#define RELATIONSHIP_CLASS "ProductAccessory"
#define SNEAKER_ID         "product-sneaker-42"
#define LACES_ID           "product-laces-7"
#define RELATIONSHIP_ID    "rel-sneaker-42-laces-7"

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

/** Create one "product" entity and report the outcome. */
static void create_product(pubnub_context_t* ctx, const char* id, const char* payload)
{
    pubnub_data_sync_create_entity_opts_t opts =
        PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT;
    opts.id                   = id;
    opts.entity_class         = ENTITY_CLASS;
    opts.entity_class_version = 1;
    opts.payload              = payload;

    pubnub_future_t    fut = pubnub_data_sync_create_entity(ctx, &opts);
    const pubnub_res_t rc  = pubnub_await(fut);
    if (PUBNUB_OK == rc) {
        printf("Created entity %s\n", id);
    } else {
        print_failure("create_entity", fut, rc);
    }
    pubnub_future_release(fut);
}

/** Remove one entity; the server also removes relationships that use it. */
static void remove_product(pubnub_context_t* ctx, const char* id)
{
    pubnub_data_sync_remove_entity_opts_t opts =
        PUBNUB_DATA_SYNC_REMOVE_ENTITY_OPTS_INIT;
    opts.id = id;

    pubnub_future_t    fut = pubnub_data_sync_remove_entity(ctx, &opts);
    const pubnub_res_t rc  = pubnub_await(fut);
    if (PUBNUB_OK != rc) {
        print_failure("remove_entity", fut, rc);
    }
    pubnub_future_release(fut);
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
    char etag[128] = {0};

    create_product(ctx,
                   SNEAKER_ID,
                   "{\"name\":\"Retro Sneaker\",\"price\":89.99,\"stock\":12}");
    create_product(ctx, LACES_ID, "{\"name\":\"Laces\",\"price\":4.99,\"stock\":300}");

    // snippet.dataSyncCreateRelationship
    {
        pubnub_data_sync_create_relationship_opts_t opts =
            PUBNUB_DATA_SYNC_CREATE_RELATIONSHIP_OPTS_INIT;
        opts.id                         = RELATIONSHIP_ID;
        opts.entity_a_id                = SNEAKER_ID;
        opts.entity_b_id                = LACES_ID;
        opts.relationship_class         = RELATIONSHIP_CLASS;
        opts.relationship_class_version = 1;
        opts.payload                    = "{\"since\":\"2026-07-13\"}";

        pubnub_future_t fut = pubnub_data_sync_create_relationship(ctx, &opts);
        const pubnub_res_t rc = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            const pubnub_data_sync_relationship_t r =
                pubnub_data_sync_create_relationship_result(fut);
            printf("Linked %.*s -> %.*s as %.*s\n",
                   VIEW_ARGS(r.entity_a_id),
                   VIEW_ARGS(r.entity_b_id),
                   VIEW_ARGS(r.id));
            /* Keep the ETag: views die with pubnub_future_release(). */
            if (r.etag.len < sizeof(etag) && NULL != r.etag.ptr) {
                memcpy(etag, r.etag.ptr, r.etag.len);
                etag[r.etag.len] = '\0';
            }
        } else {
            print_failure("create_relationship", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    // snippet.dataSyncGetRelationships
    {
        pubnub_data_sync_get_relationships_opts_t opts =
            PUBNUB_DATA_SYNC_GET_RELATIONSHIPS_OPTS_INIT;
        opts.relationship_class = RELATIONSHIP_CLASS;
        opts.entity_a_id = SNEAKER_ID; /* only links that start at the sneaker */
        opts.limit = 20;

        pubnub_future_t    fut = pubnub_data_sync_get_relationships(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            const pubnub_data_sync_page_t page =
                pubnub_data_sync_get_relationships_result(fut);
            printf("%u relationship(s) from %s%s\n",
                   (unsigned)page.count,
                   SNEAKER_ID,
                   page.has_next ? " (more pages available)" : "");
            for (uint32_t i = 0; i < page.count; ++i) {
                const pubnub_data_sync_relationship_t r =
                    pubnub_data_sync_get_relationships_result_relationship_at(fut, i);
                printf("  %.*s -> %.*s\n", VIEW_ARGS(r.id), VIEW_ARGS(r.entity_b_id));
            }
        } else {
            print_failure("get_relationships", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    // snippet.dataSyncSetRelationship
    {
        /* Set replaces every writable field: anything omitted here (for
         * example status) is reset. if_match turns the replace into a
         * conditional update of the version read above. */
        pubnub_data_sync_set_relationship_opts_t opts =
            PUBNUB_DATA_SYNC_SET_RELATIONSHIP_OPTS_INIT;
        opts.id                         = RELATIONSHIP_ID;
        opts.relationship_class_version = 1;
        opts.payload                    = "{\"since\":\"2026-08-01\"}";
        opts.if_match = etag; /* empty: unconditional upsert */

        pubnub_future_t    fut = pubnub_data_sync_set_relationship(ctx, &opts);
        const pubnub_res_t rc  = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            const pubnub_data_sync_relationship_t r =
                pubnub_data_sync_set_relationship_result(fut);
            printf("Replaced %.*s, new etag %.*s\n",
                   VIEW_ARGS(r.id),
                   VIEW_ARGS(r.etag));
        } else if (412 == pubnub_response_status_code(fut)) {
            printf("set_relationship rejected: it changed since it was read\n");
        } else {
            print_failure("set_relationship", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    // snippet.dataSyncRemoveRelationship
    {
        pubnub_data_sync_remove_relationship_opts_t opts =
            PUBNUB_DATA_SYNC_REMOVE_RELATIONSHIP_OPTS_INIT;
        opts.id = RELATIONSHIP_ID;

        pubnub_future_t fut = pubnub_data_sync_remove_relationship(ctx, &opts);
        const pubnub_res_t rc = pubnub_await(fut);
        if (PUBNUB_OK == rc) {
            printf("Removed relationship %s\n", RELATIONSHIP_ID);
        } else {
            print_failure("remove_relationship", fut, rc);
        }
        pubnub_future_release(fut);
    }
    // snippet.end

    remove_product(ctx, SNEAKER_ID);
    remove_product(ctx, LACES_ID);

    pubnub_destroy(ctx);
    return 0;
}
