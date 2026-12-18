/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file examples/data_sync/events.c
 * @brief Data Sync events: subscribe to an entity's channel, then create,
 *        patch and remove the entity and print the create, update and
 *        delete events it publishes.
 *
 * Data Sync publishes a resource's events on a channel named after the
 * resource ID. They reach the listener's on_data_sync callback, where
 * pubnub_subscribe_event_data_sync() decodes the event and
 * pubnub_subscribe_data_sync_entity() the entity it carries. Every view is
 * valid only inside the callback; copy what you need to keep.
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
 * Build: cmake --build build/full --target example_data_sync_events
 * Run:   ./build/full/examples/data_sync/example_data_sync_events
 */

#include "pubnub/pubnub.h"

#include "../example_common.h"

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define ENTITY_ID       "product-events-demo"
#define ENTITY_CLASS    "product"
#define EXPECTED_EVENTS 3
#define WAIT_SECONDS    10.0

/** printf arguments for "%.*s" that tolerate an empty (NULL) view. */
#define VIEW_ARGS(v) (int)(v).len, ((NULL != (v).ptr) ? (v).ptr : "")

/** State shared between the callbacks and main. */
typedef struct app_state {
    pubnub_context_t* ctx;
    int               connected;
    int               events;
} app_state_t;

static const char* env_or_default(const char* name, const char* fallback)
{
    const char* value = getenv(name);
    return (NULL != value && '\0' != value[0]) ? value : fallback;
}

static void on_status(const pubnub_subscribe_status_event_t* event, void* user_data)
{
    app_state_t* state = (app_state_t*)user_data;
    if (PUBNUB_SUBSCRIBE_STATUS_CONNECTED == event->status) {
        state->connected = 1;
    }
}

// snippet.dataSyncEventsListener
static void on_data_sync(const pubnub_subscribe_event_t* event, void* user_data)
{
    app_state_t*                       state = (app_state_t*)user_data;
    pubnub_subscribe_data_sync_event_t ds;
    pubnub_data_sync_entity_t          entity;

    if (PUBNUB_OK != pubnub_subscribe_event_data_sync(state->ctx, event, &ds)) {
        return;
    }
    state->events++;

    switch (ds.event) {
    case PUBNUB_DATA_SYNC_EVENT_CREATE:
    case PUBNUB_DATA_SYNC_EVENT_UPDATE:
        /* Create and update events carry the resource as its projection
         * publishes it. */
        if (PUBNUB_OK
            == pubnub_subscribe_data_sync_entity(state->ctx, &ds, &entity)) {
            pubnub_serialization_provider_t* serial =
                pubnub_serialization(state->ctx);
            int stock = -1;

            if (NULL != entity.payload && NULL != serial) {
                const pubnub_json_value_t* node =
                    serial->object_get(entity.payload, "stock", 5);
                if (NULL != node) {
                    (void)serial->value_as_int(node, &stock);
                }
            }
            printf("%s %.*s (%.*s v%u): status=%.*s etag=%.*s stock=%d\n",
                   PUBNUB_DATA_SYNC_EVENT_CREATE == ds.event ? "Created" : "Updated",
                   VIEW_ARGS(entity.id),
                   VIEW_ARGS(entity.entity_class),
                   (unsigned)entity.entity_class_version,
                   VIEW_ARGS(entity.status),
                   VIEW_ARGS(entity.etag),
                   stock);
        }
        break;
    case PUBNUB_DATA_SYNC_EVENT_DELETE:
        /* Delete events carry only the identifiers. */
        printf("Removed %.*s at %.*s\n", VIEW_ARGS(ds.id), VIEW_ARGS(ds.deleted_at));
        break;
    default: break;
    }
}

// snippet.end

/** Await a REST call, report a failure and release the future. */
static void run(const char* what, const pubnub_future_t fut)
{
    const pubnub_res_t rc = pubnub_await(fut);
    if (PUBNUB_OK != rc) {
        const pubnub_string_view_t body = pubnub_response_body(fut);
        printf("%s failed: %s (HTTP %d) %.*s\n",
               what,
               pubnub_res_str(rc),
               pubnub_response_status_code(fut),
               VIEW_ARGS(body));
    }
    pubnub_future_release(fut);
}

/** Drive the event loop until @p *counter reaches @p target or time is up. */
static int pump_until(pubnub_context_t* ctx, const int* counter, const int target)
{
    const time_t start = time(NULL);
    while (*counter < target) {
        pubnub_process(ctx);
        if (difftime(time(NULL), start) > WAIT_SECONDS) {
            return 0;
        }
        PUBNUB_EXAMPLE_SLEEP_MS(10);
    }
    return 1;
}

int main(void)
{
    app_state_t     state     = {NULL, 0, 0};
    pubnub_config_t cfg       = pubnub_config_defaults();
    int             exit_code = 1;

    cfg.subscribe_key = env_or_default("PUBNUB_SUBSCRIBE_KEY", "demo");
    cfg.secret_key    = env_or_default("PUBNUB_SECRET_KEY", NULL);
    cfg.user_id       = env_or_default("PUBNUB_USER_ID", "example-data-sync");

    state.ctx = pubnub_create(&cfg);
    if (NULL == state.ctx) {
        printf("pubnub_create failed\n");
        return 1;
    }

    pubnub_subscribe_listener_t listener = {
        .on_status    = on_status,
        .user_data    = &state,
        .on_data_sync = on_data_sync,
    };
    const pubnub_listener_handle_t lh = pubnub_add_listener(state.ctx, &listener);
    if (PUBNUB_LISTENER_HANDLE_INVALID == lh) {
        printf("pubnub_add_listener failed\n");
        pubnub_destroy(state.ctx);
        return 1;
    }

    /* The entity's events arrive on the channel named after its ID. */
    pubnub_entity_t       entity = pubnub_channel(state.ctx, ENTITY_ID);
    pubnub_subscription_t sub =
        (NULL != entity) ? pubnub_subscription_create(entity, NULL) : NULL;
    pubnub_entity_destroy(entity);
    if (NULL == sub || PUBNUB_OK != pubnub_subscription_subscribe(sub)) {
        printf("Subscribing to %s failed\n", ENTITY_ID);
        goto cleanup;
    }
    if (!pump_until(state.ctx, &state.connected, 1)) {
        printf("Subscribe handshake timed out\n");
        goto cleanup;
    }

    {
        pubnub_data_sync_create_entity_opts_t opts =
            PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT;
        opts.id                   = ENTITY_ID;
        opts.entity_class         = ENTITY_CLASS;
        opts.entity_class_version = 1;
        opts.payload =
            "{\"name\":\"Retro Sneaker\",\"price\":89.99,\"stock\":12}";
        run("create_entity", pubnub_data_sync_create_entity(state.ctx, &opts));
    }
    {
        const pubnub_data_sync_patch_op_t ops[] = {
            PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT("/payload/stock", "8"),
        };
        pubnub_data_sync_update_entity_opts_t opts =
            PUBNUB_DATA_SYNC_UPDATE_ENTITY_OPTS_INIT;
        opts.id              = ENTITY_ID;
        opts.operations      = ops;
        opts.operation_count = sizeof(ops) / sizeof(ops[0]);
        run("update_entity", pubnub_data_sync_update_entity(state.ctx, &opts));
    }
    {
        pubnub_data_sync_remove_entity_opts_t opts =
            PUBNUB_DATA_SYNC_REMOVE_ENTITY_OPTS_INIT;
        opts.id = ENTITY_ID;
        run("remove_entity", pubnub_data_sync_remove_entity(state.ctx, &opts));
    }

    (void)pump_until(state.ctx, &state.events, EXPECTED_EVENTS);
    printf("Received %d/%d events\n", state.events, EXPECTED_EVENTS);
    exit_code = (EXPECTED_EVENTS == state.events) ? 0 : 1;

    pubnub_subscription_unsubscribe(sub);
cleanup:
    pubnub_subscription_destroy(sub);
    pubnub_remove_listener(state.ctx, lh);
    pubnub_destroy(state.ctx);
    return exit_code;
}
