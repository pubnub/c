/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "subscribe_effects.h"

#if !PUBNUB_ENABLE_SUBSCRIBE
#error "subscribe_effects.c requires PUBNUB_ENABLE_SUBSCRIBE=ON - this " \
    "translation unit has no meaning without the subscribe feature."
#endif

#include "subscribe_event_queue.h"
#include "subscribe_manager_internal.h"
#include "subscribe_wire_internal.h"

#include "core/core_internal.h"
#include "core/pn_lock.h"
#include "core/protocol_common/pn_url_encode.h"
#include "core/runtime/pending_queue_internal.h"
#include "core/runtime/pipeline_internal.h"
#include "core/runtime/request_internal.h"
#include "core/runtime/request_pool_internal.h"

#include "pubnub/providers/transport.h"

#include <string.h>

/**
 * @brief Consecutive malformed batches tolerated before RECEIVE_FAILURE.
 *
 * A malformed batch is dropped whole, but the cursor still advances so it is not replayed.
 */
#define PN_SUBSCRIBE_MALFORMED_CEILING ((uint8_t)3)

#if PUBNUB_CFG_MAX_LOG_MESSAGE_SIZE > 0
/** @brief Human-readable name for an EE state (debug logging). */
static const char* pn_sub_state_str(pn_subscribe_ee_state_t s)
{
    switch (s) {
    case PN_SUBSCRIBE_STATE_UNSUBSCRIBED: return "UNSUBSCRIBED";
    case PN_SUBSCRIBE_STATE_HANDSHAKING: return "HANDSHAKING";
    case PN_SUBSCRIBE_STATE_HANDSHAKE_FAILED: return "HANDSHAKE_FAILED";
    case PN_SUBSCRIBE_STATE_HANDSHAKE_STOPPED: return "HANDSHAKE_STOPPED";
    case PN_SUBSCRIBE_STATE_RECEIVING: return "RECEIVING";
    case PN_SUBSCRIBE_STATE_RECEIVE_FAILED: return "RECEIVE_FAILED";
    case PN_SUBSCRIBE_STATE_RECEIVE_STOPPED: return "RECEIVE_STOPPED";
    default: return "?";
    }
}

/** @brief Human-readable name for an EE event type (debug logging). */
static const char* pn_sub_event_str(pn_subscribe_ee_event_type_t e)
{
    switch (e) {
    case PN_SUB_EVENT_SUBSCRIPTION_CHANGED: return "SUBSCRIPTION_CHANGED";
    case PN_SUB_EVENT_SUBSCRIPTION_RESTORED: return "SUBSCRIPTION_RESTORED";
    case PN_SUB_EVENT_HANDSHAKE_SUCCESS: return "HANDSHAKE_SUCCESS";
    case PN_SUB_EVENT_HANDSHAKE_FAILURE: return "HANDSHAKE_FAILURE";
    case PN_SUB_EVENT_RECEIVE_SUCCESS: return "RECEIVE_SUCCESS";
    case PN_SUB_EVENT_RECEIVE_FAILURE: return "RECEIVE_FAILURE";
    case PN_SUB_EVENT_DISCONNECT: return "DISCONNECT";
    case PN_SUB_EVENT_RECONNECT: return "RECONNECT";
    case PN_SUB_EVENT_UNSUBSCRIBE_ALL: return "UNSUBSCRIBE_ALL";
    case PN_SUB_EVENT_ORIGIN_CHANGED: return "ORIGIN_CHANGED";
    default: return "?";
    }
}

/** @brief Human-readable name for an EE effect type (trace logging). */
static const char* pn_sub_effect_str(pn_subscribe_ee_effect_type_t t)
{
    switch (t) {
    case PN_SUB_EE_EFFECT_NONE: return "NONE";
    case PN_SUB_EE_EFFECT_HANDSHAKE: return "HANDSHAKE";
    case PN_SUB_EE_EFFECT_RECEIVE_MESSAGES: return "RECEIVE_MESSAGES";
    case PN_SUB_EE_EFFECT_CANCEL_HANDSHAKE: return "CANCEL_HANDSHAKE";
    case PN_SUB_EE_EFFECT_CANCEL_RECEIVE: return "CANCEL_RECEIVE";
    case PN_SUB_EE_EFFECT_EMIT_STATUS: return "EMIT_STATUS";
    case PN_SUB_EE_EFFECT_EMIT_MESSAGES: return "EMIT_MESSAGES";
    default: return "?";
    }
}

/** @brief Human-readable name for an EE status category (trace logging). */
static const char* pn_sub_status_str(pn_subscribe_ee_status_t s)
{
    switch (s) {
    case PN_SUB_EE_STATUS_CONNECTED: return "CONNECTED";
    case PN_SUB_EE_STATUS_DISCONNECTED: return "DISCONNECTED";
    case PN_SUB_EE_STATUS_DISCONNECTED_UNEXPECTEDLY:
        return "DISCONNECTED_UNEXPECTEDLY";
    case PN_SUB_EE_STATUS_CONNECTION_ERROR: return "CONNECTION_ERROR";
    case PN_SUB_EE_STATUS_SUBSCRIPTION_CHANGED: return "SUBSCRIPTION_CHANGED";
    default: return "?";
    }
}
#endif /* PUBNUB_CFG_MAX_LOG_MESSAGE_SIZE > 0 */

#if PUBNUB_ENABLE_CRYPTO
/* Forward declaration — avoids cross-feature include coupling.
 * The definition lives in src/features/crypto/crypto_api.c. */
pubnub_res_t pn_crypto_module_decrypt_from_base64(pubnub_crypto_module_t* module,
                                                  const char* base64,
                                                  size_t      base64_len,
                                                  uint8_t**   output,
                                                  size_t*     output_len,
                                                  pubnub_allocator_provider_t* alloc);
#endif

/**
 * @brief Build wire inputs and dispatch state from the manager's
 *        current channel registry and context configuration.
 *
 * Allocates encoded channel/channel-group strings via the allocator
 * and wraps them in a dispatch state struct. The caller attaches the
 * dispatch state to the pending entry so the strings remain valid
 * through transport dispatch and are freed on slot release.
 *
 * @param mgr       Subscribe manager (non-NULL).
 * @param out       Wire inputs struct to fill (output).
 * @param out_state Receives the allocated dispatch state on success
 *                  (caller must attach to entry or free on failure).
 * @return PUBNUB_OK on success, or an error code.
 */
static pubnub_res_t build_wire_inputs(pn_subscribe_manager_t*         mgr,
                                      pn_subscribe_wire_inputs_t*     out,
                                      pn_subscribe_dispatch_state_t** out_state)
{
    const pubnub_config_t*         config = pn_context_config(mgr->ctx);
    pubnub_allocator_provider_t*   alloc;
    char*                          raw_channels;
    char*                          raw_groups;
    char*                          encoded_channels = NULL;
    char*                          encoded_groups   = NULL;
    pn_subscribe_dispatch_state_t* ds;

    if (NULL == config) {
        return PUBNUB_ERR_NOT_INITIALIZED;
    }

    alloc = pn_context_allocator(mgr->ctx);
    if (NULL == alloc) {
        return PUBNUB_ERR_NOT_INITIALIZED;
    }

    /* Build raw channel string (unencoded). */
    raw_channels = pn_subscribe_build_channel_string_alloc(mgr, alloc);

    /* Build raw channel-group string (unencoded, may be NULL). */
    raw_groups = pn_subscribe_build_channel_group_string_alloc(mgr, alloc);

    /* A string is NULL when it has nothing to name or its allocation failed.
     * After a failure, the request must not go out without those names. */
    if ((NULL == raw_channels && pn_subscribe_has_channels(mgr))
        || (NULL == raw_groups && pn_subscribe_has_channel_groups(mgr))) {
        if (NULL != raw_channels) {
            PN_FREE(alloc, raw_channels);
        }
        if (NULL != raw_groups) {
            PN_FREE(alloc, raw_groups);
        }
        return PUBNUB_ERR_OUT_OF_MEMORY;
    }

    /* If no channels AND no groups, nothing to subscribe to. */
    if (NULL == raw_channels && NULL == raw_groups) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    /* Encode channels. If raw_channels is NULL (only groups), use
     * "," placeholder per PubNub protocol. */
    if (NULL != raw_channels) {
        encoded_channels = pn_url_encode_alloc_n((const uint8_t*)raw_channels,
                                                 strlen(raw_channels),
                                                 alloc,
                                                 PN_ENCODE_KEEP_COMMAS);
        PN_FREE(alloc, raw_channels);
        if (NULL == encoded_channels) {
            if (NULL != raw_groups) {
                PN_FREE(alloc, raw_groups);
            }
            return PUBNUB_ERR_OUT_OF_MEMORY;
        }
    } else {
        /* Allocate a "," placeholder. */
        encoded_channels = (char*)PN_ALLOC(alloc, 2, 1);
        if (NULL == encoded_channels) {
            if (NULL != raw_groups) {
                PN_FREE(alloc, raw_groups);
            }
            return PUBNUB_ERR_OUT_OF_MEMORY;
        }
        encoded_channels[0] = ',';
        encoded_channels[1] = '\0';
    }

    /* Encode channel-groups (if present). */
    if (NULL != raw_groups) {
        encoded_groups = pn_url_encode_alloc_n((const uint8_t*)raw_groups,
                                               strlen(raw_groups),
                                               alloc,
                                               PN_ENCODE_KEEP_COMMAS);
        PN_FREE(alloc, raw_groups);
        if (NULL == encoded_groups) {
            PN_FREE(alloc, encoded_channels);
            return PUBNUB_ERR_OUT_OF_MEMORY;
        }
    }

    /* Allocate the dispatch state struct (takes ownership of both
     * encoded strings on success; frees them on failure). */
    ds = pn_channel_dispatch_state_create(encoded_channels, encoded_groups, alloc);
    if (NULL == ds) {
        return PUBNUB_ERR_OUT_OF_MEMORY;
    }

    /* Populate wire inputs — views point into dispatch-state-owned
     * buffers, valid until the dispatch state is cleaned up. */
    out->channels       = encoded_channels;
    out->channel_groups = encoded_groups;
    out->subscribe_key  = config->subscribe_key;
    out->filter_expr    = config->filter_expression;
    out->heartbeat_sec  = config->presence_timeout;
    out->timeout_ms     = config->non_transaction_timeout_ms;

    *out_state = ds;
    return PUBNUB_OK;
}

/**
 * @brief Parse and apply cursor from a successful subscribe response.
 *
 * Extracts the cursor (timetoken + region) from the response body and
 * updates mgr->cursor under the context lock. Frees the parsed tree.
 *
 * @retval 1 A valid cursor (non-empty timetoken) was parsed and applied.
 * @retval 0 The body was empty, unparsable, or carried no usable cursor
 *           (for example a bare `{}` handshake reply).
 */
static int apply_response_cursor(pn_subscribe_manager_t*     mgr,
                                 const pn_request_t*         request,
                                 pubnub_platform_provider_t* platform,
                                 pubnub_lock_t*              lock)
{
    pubnub_serialization_provider_t* serial;
    pn_subscribe_parsed_response_t   parsed;
    pubnub_res_t                     prc;
    int                              applied = 0;

    if (NULL == request || 0 == request->http_response.body_len) {
        return 0;
    }

    serial = pn_context_serialization(mgr->ctx);
    if (NULL == serial) {
        return 0;
    }

    memset(&parsed, 0, sizeof(parsed));
    prc = pn_subscribe_parse_response(serial,
                                      pn_context_logger(mgr->ctx),
                                      request->http_response.body,
                                      request->http_response.body_len,
                                      &parsed);
    if (PUBNUB_OK == prc && 0 != parsed.cursor.timetoken_len) {
        pn_ctx_lock(platform, lock);
        if (mgr->restore_cursor_valid) {
            /* Restore path: keep the user-supplied timetoken, adopt the
             * region from the handshake response for server affinity. */
            mgr->cursor.region        = parsed.cursor.region;
            mgr->restore_cursor_valid = 0;
        } else {
            mgr->cursor = parsed.cursor;
        }
        pn_ctx_unlock(platform, lock);
        applied = 1;
    }

    if (NULL != parsed._tree) {
        serial->value_destroy(serial, parsed._tree);
    }

    return applied;
}

/**
 * @brief Push an event, surfacing a warning and error status on overflow.
 *
 * Acquires the context lock only for the bounded push, then (outside the
 * lock) logs a warning and emits a CONNECTION_ERROR status carrying
 * PUBNUB_ERR_QUEUE_FULL when the fixed-capacity queue was full and the
 * event was dropped. Emitting the status outside the lock keeps listener
 * callbacks off the lock-held path.
 *
 * @param mgr   Manager (non-NULL).
 * @param event Event to enqueue (copied).
 */
static void pn_subscribe_push_event_or_report(pn_subscribe_manager_t* mgr,
                                              const pn_subscribe_ee_event_t* event)
{
    pubnub_platform_provider_t* platform = pn_context_platform(mgr->ctx);
    pubnub_lock_t*              lock     = pn_context_mutex_mem(mgr->ctx);
    pn_subscribe_ee_effect_t    overflow;
    int                         pushed;

    pn_ctx_lock(platform, lock);
    pushed = pn_subscribe_event_queue_push(&mgr->event_queue, event);
    pn_ctx_unlock(platform, lock);
    if (pushed) {
        return;
    }

    PN_LOG_WARN(mgr->ctx,
                "[sub EE] event queue full (cap %d): event dropped",
                (int)PUBNUB_CFG_SUBSCRIBE_EVENT_QUEUE_SIZE);

    memset(&overflow, 0, sizeof(overflow));
    overflow.type   = PN_SUB_EE_EFFECT_EMIT_STATUS;
    overflow.status = PN_SUB_EE_STATUS_CONNECTION_ERROR;
    overflow.reason = PUBNUB_ERR_QUEUE_FULL;
    pn_subscribe_emit_status(mgr, &overflow);
}

/**
 * @brief Internal completion callback for subscribe requests.
 *
 * Maps the transport result into an event engine event and pushes it
 * into the manager's event queue for processing on the next tick.
 *
 * Called from pn_request_deliver_notification() which runs OUTSIDE the
 * context lock. We acquire the lock around event queue access and
 * cursor/state reads.
 */
static void pn_subscribe_on_complete(pn_request_t* request,
                                     pubnub_res_t  status,
                                     void*         user_data)
{
    pn_subscribe_manager_t*     mgr = (pn_subscribe_manager_t*)user_data;
    pubnub_platform_provider_t* platform;
    pubnub_lock_t*              lock;
    pn_subscribe_ee_event_t     event;
    uint32_t                    dispatch_sequence;
    uint16_t                    dispatch_origin_generation;
    int                         is_handshake;

    if (NULL == mgr) {
        return;
    }

    if (mgr->draining) {
        return;
    }

    /* Cancelled requests do not generate events — the cancel
     * effect already drives state via DISCONNECT or channel
     * change events. */
    if (PUBNUB_ERR_CANCELLED == status) {
        (void)request;
        return;
    }

    platform = pn_context_platform(mgr->ctx);
    lock     = pn_context_mutex_mem(mgr->ctx);

    memset(&event, 0, sizeof(event));

    /* Read the EE state under lock to decide event type. */
    pn_ctx_lock(platform, lock);
    is_handshake = (PN_SUBSCRIBE_STATE_HANDSHAKING == mgr->ee_state);
    dispatch_origin_generation = mgr->dispatch_origin_generation;
    dispatch_sequence          = mgr->dispatch_sequence;
    pn_ctx_unlock(platform, lock);

    if (PUBNUB_OK == status) {
        event.type = is_handshake ? PN_SUB_EVENT_HANDSHAKE_SUCCESS
                                  : PN_SUB_EVENT_RECEIVE_SUCCESS;
        /* Handshake success has no EMIT_MESSAGES effect, so the cursor
         * must be extracted here. For receive success, emit_messages
         * updates the cursor before RECEIVE_MESSAGES dispatches. */
        if (is_handshake && !apply_response_cursor(mgr, request, platform, lock)) {
            /* A bare `{}` or otherwise cursorless handshake reply must
             * not report CONNECTED: with no timetoken the receive loop
             * would stall forever. Convert it to a handshake failure so
             * the EE moves to HANDSHAKE_FAILED and reconnects. */
            event.type           = PN_SUB_EVENT_HANDSHAKE_FAILURE;
            event.failure_reason = PUBNUB_ERR_SERIALIZATION;
            if (NULL != request) {
                event.http_status_code =
                    (uint16_t)request->http_response.status_code;
            }
        }
    } else {
        event.type           = is_handshake ? PN_SUB_EVENT_HANDSHAKE_FAILURE
                                            : PN_SUB_EVENT_RECEIVE_FAILURE;
        event.failure_reason = status;
        if (NULL != request) {
            event.http_status_code = (uint16_t)request->http_response.status_code;
        }

        /* Failure caused by an origin change is not the connection's fault;
         * the generation is read after the failure so that change is seen. */
        if (dispatch_origin_generation != pn_context_origin_generation(mgr->ctx)) {
            memset(&event, 0, sizeof(event));
            event.type       = PN_SUB_EVENT_ORIGIN_CHANGED;
            event.generation = dispatch_sequence;
        }
    }

    pn_subscribe_push_event_or_report(mgr, &event);
}

/**
 * @brief Push a failure event for a request that was not sent.
 *
 * @param mgr          Manager (non-NULL).
 * @param is_handshake Non-zero to push a handshake failure, zero for a
 *                     receive failure.
 * @param reason       Why the request could not be sent.
 */
static void push_dispatch_failure_event(pn_subscribe_manager_t* mgr,
                                        int                     is_handshake,
                                        pubnub_res_t            reason)
{
    pubnub_platform_provider_t* platform = pn_context_platform(mgr->ctx);
    pubnub_lock_t*              lock     = pn_context_mutex_mem(mgr->ctx);
    pn_subscribe_ee_event_t     evt      = {0};

    evt.type           = is_handshake ? PN_SUB_EVENT_HANDSHAKE_FAILURE
                                      : PN_SUB_EVENT_RECEIVE_FAILURE;
    evt.request_unsent = 1;
    evt.failure_reason = reason;

    pn_ctx_lock(platform, lock);
    evt.generation = mgr->dispatch_sequence;
    pn_ctx_unlock(platform, lock);
    pn_subscribe_push_event_or_report(mgr, &evt);
}

/**
 * @brief Release the previous long-poll's slot ahead of a re-dispatch.
 *
 * Clears the manager's active-slot record. A previous request that still
 * waits in the pending queue is dropped; one that was promoted is followed
 * to its pool slot. When that slot has completed, its transport handle is
 * cancelled and the slot released (cancel first, so the retry middleware
 * still finds its tracking slot).
 *
 * @param mgr  Manager (non-NULL).
 * @param pool Request pool (non-NULL).
 */
static void release_previous_slot(pn_subscribe_manager_t* mgr, pn_request_pool_t* pool)
{
    pubnub_platform_provider_t* platform = pn_context_platform(mgr->ctx);
    pubnub_lock_t*              lock     = pn_context_mutex_mem(mgr->ctx);
    const uint16_t              cap      = pn_context_pool_capacity(mgr->ctx);
    uint16_t                    prev_slot;
    uint16_t                    prev_generation;
    pn_request_t*               old;

    pn_ctx_lock(platform, lock);
    prev_slot                   = mgr->active_slot_id;
    prev_generation             = mgr->active_slot_generation;
    mgr->active_slot_id         = PUBNUB_SLOT_ID_INVALID;
    mgr->active_slot_generation = 0;
    pn_ctx_unlock(platform, lock);

    if (PUBNUB_SLOT_ID_INVALID != prev_slot && prev_slot >= cap) {
        pn_pending_ref_t ref = pn_context_pending_cancel_or_resolve(
            mgr->ctx, prev_slot, prev_generation, 1);

        prev_slot = (PN_PENDING_REF_REAL == ref.kind) ? ref.real_slot
                                                      : PUBNUB_SLOT_ID_INVALID;
    }
    if (prev_slot >= cap) {
        return;
    }

    old = pn_request_pool_get(pool, prev_slot);
    if (NULL != old && pn_request_is_ready(old)) {
        pn_context_release_terminal_slot(mgr->ctx, prev_slot, PN_GENERATION_ANY);
    }
}

/**
 * @brief Build and dispatch a subscribe request via the pending queue path.
 *
 * Called from effect execution (outside the context lock). Uses
 * pn_dispatch_or_enqueue so pool exhaustion enqueues rather than
 * triggering an immediate EE failure. Synthesizes a failure event when
 * the request cannot be built, or both pool and pending queue are full.
 *
 * @param mgr          Manager (non-NULL).
 * @param is_handshake 1 for handshake (tt=0), 0 for receive with cursor.
 */
static void dispatch_subscribe_request(pn_subscribe_manager_t* mgr, int is_handshake)
{
    pn_request_pool_t*             pool     = pn_context_request_pool(mgr->ctx);
    pubnub_platform_provider_t*    platform = pn_context_platform(mgr->ctx);
    pubnub_lock_t*                 lock     = pn_context_mutex_mem(mgr->ctx);
    pn_subscribe_wire_inputs_t     inputs;
    pn_subscribe_dispatch_state_t* dispatch_state = NULL;
    pn_pending_entry_t*            entry          = NULL;
    pn_subscribe_cursor_t          cursor_copy;
    pubnub_future_t                future;
    uint16_t                       origin_generation;
    char                           host[PUBNUB_CFG_MAX_HOSTNAME_LEN];
    pubnub_res_t                   rc;

    if (NULL == pool) {
        return;
    }

    /* The previous response is already consumed; releasing it now lets a
     * keep-alive transport hand its connection to the successor. */
    release_previous_slot(mgr, pool);

    /* Build wire inputs under lock (reads channel registry) and
     * allocate the dispatch state with encoded strings.
     * Allocator calls under lock are acceptable: supported allocators
     * (stdlib, arena bump) are O(1) non-blocking, and the registry
     * must be stable across the two-pass compute+write sequence. */
    memset(&inputs, 0, sizeof(inputs));

    pn_ctx_lock(platform, lock);
    rc = build_wire_inputs(mgr, &inputs, &dispatch_state);
    pn_ctx_unlock(platform, lock);

    if (PUBNUB_OK != rc) {
        goto reap;
    }

    /* Host and generation come from one locked snapshot, so the stored
     * generation always names the host the request is built with. */
    rc = pn_context_origin_snapshot(mgr->ctx, host, sizeof(host), &origin_generation);
    if (PUBNUB_OK != rc) {
        goto reap;
    }

    /* Acquire a prep-pool entry for the subscribe HTTP request. */
    entry = pn_prep_acquire(mgr->ctx);
    if (NULL == entry) {
        rc = PUBNUB_ERR_QUEUE_FULL;
        goto reap;
    }

    rc = pn_request_set_host(&entry->http_request, host);
    if (PUBNUB_OK != rc) {
        goto reap;
    }

    /* Build the HTTP request via wire layer (pure computation). */
    pn_ctx_lock(platform, lock);
    cursor_copy = mgr->cursor;
    if (!is_handshake) {
        /* For a receive dispatch that follows SUBSCRIPTION_RESTORED
         * directly (RECEIVING → RECEIVING path), the restored timetoken
         * is already in mgr->cursor.  Clear the flag so a future
         * handshake triggered by an unrelated event does not
         * accidentally suppress its own cursor. */
        mgr->restore_cursor_valid = 0;
    }
    pn_ctx_unlock(platform, lock);

    if (is_handshake) {
        rc = pn_subscribe_build_handshake(&entry->http_request, &inputs);
    } else {
        rc = pn_subscribe_build_receive(&entry->http_request, &inputs, &cursor_copy);
    }

    if (PUBNUB_OK != rc) {
        goto reap;
    }

    entry->feature_id            = (uint8_t)PUBNUB_FEATURE_SUBSCRIBE;
    entry->response_validator    = pn_subscribe_response_validator;
    entry->on_complete           = pn_subscribe_on_complete;
    entry->user_data             = mgr;
    entry->feature_state         = dispatch_state;
    entry->feature_state_cleanup = pn_channel_dispatch_state_cleanup;

    future = pn_dispatch_or_enqueue(mgr->ctx, entry);

    /* Dispatch consumed the prep entry and took ownership of the dispatch
     * state (cleaning both up on the drop path). The reap epilogue must
     * not double-free them. */
    entry          = NULL;
    dispatch_state = NULL;

    if (PUBNUB_IN_PROGRESS != future.status) {
        /* Both pool and pending queue are full or context not
         * initialized. */
        rc = future.status;
        goto reap;
    }

    pn_ctx_lock(platform, lock);
    mgr->active_slot_id             = future.slot_id;
    mgr->active_slot_generation     = future.generation;
    mgr->dispatch_origin_generation = origin_generation;
    mgr->dispatch_sequence++;
    pn_ctx_unlock(platform, lock);

reap:
    if (NULL != entry) {
        pn_prep_release(mgr->ctx, entry);
    }
    if (NULL != dispatch_state) {
        pn_channel_dispatch_state_cleanup(dispatch_state,
                                          pn_context_allocator(mgr->ctx));
    }
    if (PUBNUB_OK != rc) {
        push_dispatch_failure_event(mgr, is_handshake, rc);
    }
}

/**
 * @brief Cancel the in-flight or pending subscribe request if one exists.
 *
 * Uses atomic-claim pattern: reads and clears active_slot_id in one
 * critical section, then operates on the claimed slot outside the
 * lock. Handles two cases: real pool slots (< capacity) and pending-
 * range slots (>= capacity).
 *
 * Idempotent: no-op when no request is active.
 */
static void cancel_active_request(pn_subscribe_manager_t* mgr)
{
    pubnub_platform_provider_t* platform = pn_context_platform(mgr->ctx);
    pubnub_lock_t*              lock     = pn_context_mutex_mem(mgr->ctx);
    uint16_t                    slot_id;
    uint16_t                    slot_generation;
    uint16_t                    abort_generation = PN_GENERATION_ANY;

    /* Atomic claim: read + clear in one critical section. Once
     * cleared, no concurrent path can observe the stale value. */
    pn_ctx_lock(platform, lock);
    slot_id                     = mgr->active_slot_id;
    slot_generation             = mgr->active_slot_generation;
    mgr->active_slot_id         = PUBNUB_SLOT_ID_INVALID;
    mgr->active_slot_generation = 0;
    pn_ctx_unlock(platform, lock);

    if (PUBNUB_SLOT_ID_INVALID == slot_id) {
        return;
    }

    pn_request_pool_t* pool = pn_context_request_pool(mgr->ctx);
    if (NULL == pool) {
        return;
    }

    if (slot_id >= pn_context_pool_capacity(mgr->ctx)) {
        /* Pending-range id: cancel the queued request (callbacks fire
         * outside the lock), or follow it to the pool slot it was promoted
         * into and tear that down below. */
        pn_pending_ref_t ref = pn_context_pending_cancel_or_resolve(
            mgr->ctx, slot_id, slot_generation, 1);

        if (PN_PENDING_REF_REAL != ref.kind) {
            return;
        }
        slot_id          = ref.real_slot;
        abort_generation = ref.real_generation;
    }

    /* Real pool slot. */
    pn_request_t* slot = pn_request_pool_get(pool, slot_id);
    if (NULL == slot) {
        return;
    }
    if (PN_GENERATION_ANY != abort_generation
        && abort_generation != slot->generation) {
        return;
    }

    if (PN_REQUEST_PENDING == slot->state || PN_REQUEST_IN_FLIGHT == slot->state) {
        pn_request_abort(
            mgr->ctx, slot_id, abort_generation, PUBNUB_ERR_CANCELLED, 1);
    }

    /* pn_request_is_ready covers both COMPLETE and COMPLETING: the atomic
     * readiness gate is set before deliver_notification fires on_complete,
     * so the slot may still be COMPLETING inside the callback chain. */
    if (pn_request_is_ready(slot)) {
        pn_context_release_terminal_slot(mgr->ctx, slot_id, PN_GENERATION_ANY);
    }
}

/**
 * @brief Decrypt and dispatch a single message to listeners.
 *
 * @param mgr          Subscribe manager.
 * @param event        Parsed event.
 * @param serial       Serialization provider.
 * @param crypto_mod   Crypto module (may be NULL).
 * @param crypto_alloc Allocator for decryption (may be NULL).
 */
static void dispatch_single_message(pn_subscribe_manager_t*          mgr,
                                    pubnub_subscribe_event_t*        event,
                                    pubnub_serialization_provider_t* serial,
                                    pubnub_crypto_module_t*          crypto_mod,
                                    pubnub_allocator_provider_t* crypto_alloc)
{
    pubnub_json_value_t* decrypted_tree = NULL;

#if PUBNUB_ENABLE_CRYPTO
    /* Attempt decryption for regular messages and file events with
     * string payloads. */
    if (NULL != crypto_mod && NULL != crypto_alloc
        && (PUBNUB_SUBSCRIBE_MESSAGE == event->type
            || PUBNUB_SUBSCRIBE_FILE == event->type)
        && NULL != event->payload && NULL != serial && NULL != serial->value_type
        && NULL != serial->value_as_string && NULL != serial->parse
        && PUBNUB_JSON_STRING == serial->value_type(event->payload)) {
        size_t      cipher_len = 0;
        const char* cipher_ptr =
            serial->value_as_string(event->payload, &cipher_len);
        if (NULL != cipher_ptr && cipher_len > 2) {
            uint8_t*     dec_buf = NULL;
            size_t       dec_len = 0;
            pubnub_res_t dec_rc  = pn_crypto_module_decrypt_from_base64(
                crypto_mod, cipher_ptr, cipher_len, &dec_buf, &dec_len, crypto_alloc);
            if (PUBNUB_OK == dec_rc && NULL != dec_buf && dec_len > 0) {
                decrypted_tree = serial->parse(serial, dec_buf, dec_len);
                PN_FREE(crypto_alloc, dec_buf);
                if (NULL != decrypted_tree) {
                    event->payload = decrypted_tree;
                }
            } else if (NULL != dec_buf) {
                PN_FREE(crypto_alloc, dec_buf);
            }
        }
    }
#else
    (void)crypto_mod;
    (void)crypto_alloc;
#endif

    pn_subscribe_emit_message(mgr, event);

    if (NULL != decrypted_tree) {
        serial->value_destroy(serial, decrypted_tree);
    }
}

/** @brief Parse a small unsigned integer from raw bytes following "r":. */
static uint32_t pn_subscribe_parse_region(const uint8_t* scan, size_t avail)
{
    size_t i;
    for (i = 0; i + 3 < avail && i < 32; i++) {
        if ('"' == scan[i] && 'r' == scan[i + 1] && '"' == scan[i + 2]
            && ':' == scan[i + 3]) {
            size_t   j   = i + 4;
            uint32_t val = 0;
            while (j < avail && '0' <= scan[j] && scan[j] <= '9') {
                val = val * 10 + (uint32_t)(scan[j] - '0');
                j++;
            }
            return val;
        }
    }
    return 0;
}

/**
 * @brief Extract the subscribe cursor from a raw response body without
 *        allocating memory.
 *
 * @warning Relies on the subscribe V2 wire format placing the cursor object
 *          ("t":{}) before the messages array; the first match is taken as
 *          the envelope cursor, not a user payload.
 *
 * @param body     Raw HTTP response body (borrowed, may not be
 *                 NUL-terminated).
 * @param body_len Body length in bytes.
 * @param out      Cursor to populate on success (non-NULL).
 * @return PUBNUB_OK on success, PUBNUB_ERR_SERIALIZATION if the
 *         pattern is not found or the timetoken is malformed.
 */
static pubnub_res_t pn_subscribe_extract_cursor_raw(const uint8_t* body,
                                                    size_t         body_len,
                                                    pn_subscribe_cursor_t* out)
{
    /* Needle: "t":{"t":" — marks the cursor object in the envelope. */
    static const char needle[]   = "\"t\":{\"t\":\"";
    const size_t      needle_len = sizeof(needle) - 1; /* 10 bytes */
    const uint8_t*    pos;
    const uint8_t*    end;

    if (NULL == body || 0 == body_len || NULL == out) {
        return PUBNUB_ERR_SERIALIZATION;
    }

    /* Minimum viable response: needle + 17-digit tt + closing quote. */
    if (body_len < needle_len + 17 + 1) {
        return PUBNUB_ERR_SERIALIZATION;
    }

    /* Linear scan for the needle byte pattern. */
    pos = body;
    end = body + body_len - (needle_len + 17);

    while (pos <= end) {
        const uint8_t* candidate;
        size_t         remaining;

        candidate =
            (const uint8_t*)memchr(pos, '"', (size_t)(body + body_len - pos));
        if (NULL == candidate) {
            return PUBNUB_ERR_SERIALIZATION;
        }

        remaining = (size_t)(body + body_len - candidate);
        if (remaining < needle_len + 17 + 1) {
            return PUBNUB_ERR_SERIALIZATION;
        }

        if (0 == memcmp(candidate, needle, needle_len)) {
            /* Found the pattern — extract up to 19 digits. */
            const uint8_t* tt_start = candidate + needle_len;
            size_t         tt_avail = (size_t)(body + body_len - tt_start);
            size_t         tt_len   = 0;
            const uint8_t* r_scan;
            size_t         r_avail;

            while (tt_len < 19 && tt_len < tt_avail && '0' <= tt_start[tt_len]
                   && tt_start[tt_len] <= '9') {
                tt_len++;
            }

            /* PubNub timetokens are exactly 17 decimal digits. */
            if (17 != tt_len) {
                return PUBNUB_ERR_SERIALIZATION;
            }

            /* Verify the closing quote follows the digits. */
            if (tt_len >= tt_avail || '"' != tt_start[tt_len]) {
                return PUBNUB_ERR_SERIALIZATION;
            }

            /* Copy timetoken into output. */
            memcpy(out->timetoken, tt_start, 17);
            out->timetoken[17] = '\0';
            out->timetoken_len = 17;

            /* Extract region integer from the bytes after the timetoken. */
            r_scan      = tt_start + 17 + 1; /* past '"' */
            r_avail     = (size_t)(body + body_len - r_scan);
            out->region = pn_subscribe_parse_region(r_scan, r_avail);

            return PUBNUB_OK;
        }

        /* Advance past this '"' and continue scanning. */
        pos = candidate + 1;
    }

    return PUBNUB_ERR_SERIALIZATION;
}

/**
 * @brief Drop a malformed batch and trip RECEIVE_FAILURE on a sustained run.
 *
 * The cursor has already advanced past the batch, so the stream cannot stall.
 *
 * @param mgr    Subscribe manager owning the malformed-run counter.
 * @param serial Serialization provider used to free the parsed tree.
 * @param tree   Parsed response tree to destroy; may be NULL.
 */
static void handle_malformed_batch(pn_subscribe_manager_t*          mgr,
                                   pubnub_serialization_provider_t* serial,
                                   pubnub_json_value_t*             tree)
{
    PN_LOG_ERROR_ENTRY(
        mgr->ctx,
        (int)PUBNUB_ERR_SERIALIZATION,
        "subscribe batch dropped: message missing channel, cursor advanced",
        NULL);

    if (NULL != tree) {
        serial->value_destroy(serial, tree);
    }

    if (++mgr->consecutive_malformed >= PN_SUBSCRIBE_MALFORMED_CEILING) {
        pn_subscribe_ee_event_t fail_evt;
        PN_LOG_ERROR_ENTRY(mgr->ctx,
                           (int)PUBNUB_ERR_SERIALIZATION,
                           "subscribe: too many malformed batches, failing "
                           "receive",
                           NULL);
        memset(&fail_evt, 0, sizeof(fail_evt));
        fail_evt.type           = PN_SUB_EVENT_RECEIVE_FAILURE;
        fail_evt.failure_reason = PUBNUB_ERR_SERIALIZATION;
        pn_subscribe_push_event_or_report(mgr, &fail_evt);
        mgr->consecutive_malformed = 0;
    }
}

/**
 * @brief Handle a failed full parse of the subscribe response.
 *
 * Tries zero-alloc cursor extraction to step past the batch; when that also
 * fails, pushes a receive-failure event so the state machine reconnects
 * with a fresh cursor instead of replaying the stale one.
 *
 * @param mgr      Subscribe manager (non-NULL).
 * @param slot     Completed request slot holding the response body.
 * @param platform Platform provider used for the context lock.
 * @param lock     Context lock memory.
 */
static void handle_parse_failure(pn_subscribe_manager_t*     mgr,
                                 const pn_request_t*         slot,
                                 pubnub_platform_provider_t* platform,
                                 pubnub_lock_t*              lock)
{
    pn_subscribe_cursor_t fallback_cursor;
    memset(&fallback_cursor, 0, sizeof(fallback_cursor));
    if (PUBNUB_OK
        == pn_subscribe_extract_cursor_raw(slot->http_response.body,
                                           slot->http_response.body_len,
                                           &fallback_cursor)) {
        PN_LOG_ERROR_ENTRY(
            mgr->ctx,
            (int)PUBNUB_ERR_SERIALIZATION,
            "subscribe batch dropped: parse OOM, cursor advanced",
            NULL);
        pn_ctx_lock(platform, lock);
        mgr->cursor = fallback_cursor;
        pn_ctx_unlock(platform, lock);
    } else {
        pn_subscribe_ee_event_t fail_evt;
        PN_LOG_ERROR_ENTRY(
            mgr->ctx,
            (int)PUBNUB_ERR_SERIALIZATION,
            "subscribe parse failed, cursor extraction also failed",
            NULL);
        memset(&fail_evt, 0, sizeof(fail_evt));
        fail_evt.type           = PN_SUB_EVENT_RECEIVE_FAILURE;
        fail_evt.failure_reason = PUBNUB_ERR_SERIALIZATION;
        pn_subscribe_push_event_or_report(mgr, &fail_evt);
    }
}

/**
 * @brief Process messages from the completed subscribe response.
 *
 * Parses the response body, updates the cursor, and dispatches each message
 * to registered listeners. A response containing a message without a usable
 * channel is dropped as a whole batch, but the cursor still advances.
 *
 * @param mgr Subscribe manager (non-NULL).
 */
static void emit_messages(pn_subscribe_manager_t* mgr)
{
    pubnub_platform_provider_t*      platform = pn_context_platform(mgr->ctx);
    pubnub_lock_t*                   lock     = pn_context_mutex_mem(mgr->ctx);
    pubnub_serialization_provider_t* serial   = NULL;
    pubnub_crypto_module_t*          crypto_mod   = NULL;
    pubnub_allocator_provider_t*     crypto_alloc = NULL;
    pn_subscribe_parsed_response_t   parsed       = {0};
    pn_request_pool_t*               pool         = NULL;
    pn_request_t*                    slot         = NULL;
    uint16_t                         slot_id;
    pubnub_res_t                     rc;

    pool = pn_context_request_pool(mgr->ctx);
    if (NULL == pool) {
        return;
    }

    pn_ctx_lock(platform, lock);
    slot_id = mgr->active_slot_id;
    if (PUBNUB_SLOT_ID_INVALID != slot_id
        && slot_id >= pn_context_pool_capacity(mgr->ctx)) {
        /* Dispatched through the pending queue: continue with the pool slot
         * it was promoted into. Remembered so later lookups skip the map. */
        pn_pending_ref_t ref = pn_context_pending_resolve_locked(
            mgr->ctx, slot_id, mgr->active_slot_generation);

        if (PN_PENDING_REF_REAL == ref.kind) {
            slot_id                     = ref.real_slot;
            mgr->active_slot_id         = ref.real_slot;
            mgr->active_slot_generation = ref.real_generation;
        } else {
            slot_id = PUBNUB_SLOT_ID_INVALID;
        }
    }
    pn_ctx_unlock(platform, lock);

    if (PUBNUB_SLOT_ID_INVALID == slot_id) {
        return;
    }

    slot = pn_request_pool_get(pool, slot_id);
    if (NULL == slot) {
        return;
    }

    /* Only process if the slot has completed successfully. */
    if (!pn_request_is_ready(slot)) {
        return;
    }
    if (NULL == slot->http_response.body || 0 == slot->http_response.body_len) {
        return;
    }

    /* Parse response body outside the lock (serialization provider). */
    serial = pn_context_serialization(mgr->ctx);
    if (NULL == serial) {
        return;
    }

    rc = pn_subscribe_parse_response(serial,
                                     pn_context_logger(mgr->ctx),
                                     slot->http_response.body,
                                     slot->http_response.body_len,
                                     &parsed);

    if (PUBNUB_OK != rc) {
        handle_parse_failure(mgr, slot, platform, lock);
        return;
    }

    /* The cursor MUST advance even on a malformed batch: otherwise a
     * malformed response would replay forever (infinite stall). */
    pn_ctx_lock(platform, lock);
    mgr->cursor = parsed.cursor;
    pn_ctx_unlock(platform, lock);

    if (parsed.malformed) {
        handle_malformed_batch(mgr, serial, parsed._tree);
        return;
    }

    mgr->consecutive_malformed = 0;

#if PUBNUB_ENABLE_CRYPTO
    /* Resolve crypto module once for the entire batch. */
    crypto_mod = pn_context_crypto_module(mgr->ctx);
    if (NULL != crypto_mod) {
        crypto_alloc = pn_context_allocator(mgr->ctx);
    }
#endif

    /* Dispatch messages to all registered listeners (outside lock). */
    {
        uint16_t i;
        for (i = 0; i < parsed.message_count; i++) {
            dispatch_single_message(
                mgr, &parsed.messages[i], serial, crypto_mod, crypto_alloc);
        }
    }

    /* Destroy the parsed tree — string views are now invalid. */
    if (NULL != parsed._tree) {
        serial->value_destroy(serial, parsed._tree);
    }
}

void pn_subscribe_execute_effect(pn_subscribe_manager_t*         mgr,
                                 const pn_subscribe_ee_effect_t* effect)
{
    if (NULL == mgr || NULL == effect) {
        return;
    }

    if (PN_SUB_EE_EFFECT_EMIT_STATUS == effect->type) {
        PN_LOG_TRACE(mgr->ctx,
                     "[sub EE] effect: %s (%s)",
                     pn_sub_effect_str(effect->type),
                     pn_sub_status_str(effect->status));
    } else {
        PN_LOG_TRACE(
            mgr->ctx, "[sub EE] effect: %s", pn_sub_effect_str(effect->type));
    }

    switch (effect->type) {
    case PN_SUB_EE_EFFECT_NONE: break;

    case PN_SUB_EE_EFFECT_HANDSHAKE: dispatch_subscribe_request(mgr, 1); break;

    case PN_SUB_EE_EFFECT_RECEIVE_MESSAGES:
        dispatch_subscribe_request(mgr, 0);
        break;

    case PN_SUB_EE_EFFECT_CANCEL_HANDSHAKE:
    case PN_SUB_EE_EFFECT_CANCEL_RECEIVE: cancel_active_request(mgr); break;

    case PN_SUB_EE_EFFECT_EMIT_STATUS:
        pn_subscribe_emit_status(mgr, effect);
        break;

    case PN_SUB_EE_EFFECT_EMIT_MESSAGES: emit_messages(mgr); break;
    }
}

void pn_subscribe_execute_effects(pn_subscribe_manager_t* mgr,
                                  const pn_subscribe_ee_transition_result_t* result)
{
    uint8_t i;

    if (NULL == mgr || NULL == result) {
        return;
    }

    /* Execute EMIT_MESSAGES first — response data must be consumed
     * while the slot is still valid (before cancel releases it). */
    for (i = 0; i < result->effect_count; i++) {
        if (PN_SUB_EE_EFFECT_EMIT_MESSAGES == result->effects[i].type) {
            pn_subscribe_execute_effect(mgr, &result->effects[i]);
        }
    }

    /* Execute cancel effects to release the old slot before
     * dispatching a new request. */
    for (i = 0; i < result->effect_count; i++) {
        pn_subscribe_ee_effect_type_t t = result->effects[i].type;
        if (PN_SUB_EE_EFFECT_CANCEL_HANDSHAKE == t
            || PN_SUB_EE_EFFECT_CANCEL_RECEIVE == t) {
            pn_subscribe_execute_effect(mgr, &result->effects[i]);
        }
    }

    /* Execute remaining effects in order. */
    for (i = 0; i < result->effect_count; i++) {
        pn_subscribe_ee_effect_type_t t = result->effects[i].type;
        if (PN_SUB_EE_EFFECT_CANCEL_HANDSHAKE == t
            || PN_SUB_EE_EFFECT_CANCEL_RECEIVE == t
            || PN_SUB_EE_EFFECT_EMIT_MESSAGES == t) {
            continue; /* Already executed above. */
        }
        pn_subscribe_execute_effect(mgr, &result->effects[i]);
    }
}

void pn_subscribe_tick(pn_subscribe_manager_t* mgr)
{
    pubnub_platform_provider_t* platform;
    pubnub_lock_t*              lock;

    if (NULL == mgr) {
        return;
    }

    platform = pn_context_platform(mgr->ctx);
    lock     = pn_context_mutex_mem(mgr->ctx);

    /* Drain event queue through the state machine one event at a time.
     * Pop + transition + state update under lock. */
    for (;;) {
        pn_subscribe_ee_event_t             event;
        pn_subscribe_ee_transition_result_t result;
        pn_subscribe_ee_state_t             prev_state;

        pn_ctx_lock(platform, lock);
        if (!pn_subscribe_event_queue_pop(&mgr->event_queue, &event)) {
            pn_ctx_unlock(platform, lock);
            break;
        }

        /* Discard stale SUBSCRIPTION_CHANGED/RESTORED events — only the
         * latest mutation matters. Exception: subscriptions_empty must
         * always reach UNSUBSCRIBED so a later subscribe re-handshakes. */
        if ((PN_SUB_EVENT_SUBSCRIPTION_CHANGED == event.type
             || PN_SUB_EVENT_SUBSCRIPTION_RESTORED == event.type)
            && !event.subscriptions_empty
            && (int32_t)(event.generation - mgr->subscription_generation) < 0) {
            pn_ctx_unlock(platform, lock);
            continue;
        }

        /* An origin-change notice is void once a newer request exists: that
         * request was built against the current origin. So is the failure of
         * a request that was never sent: the newer one replaces it. */
        if ((PN_SUB_EVENT_ORIGIN_CHANGED == event.type || event.request_unsent)
            && event.generation != mgr->dispatch_sequence) {
            pn_ctx_unlock(platform, lock);
            continue;
        }

        /* Transition is pure computation: O(1), no I/O. */
        prev_state = mgr->ee_state;
        result     = pn_subscribe_ee_transition(mgr->ee_state, &event);

        /* Apply state transition. */
        mgr->ee_state = result.new_state;

        /* Update public connection state to reflect the new EE state. */
        switch (mgr->ee_state) {
        case PN_SUBSCRIBE_STATE_UNSUBSCRIBED:
            mgr->connection_state = PUBNUB_SUBSCRIBE_IDLE;
            /* restore_cursor_valid intentionally NOT cleared here — a saved
             * restore cursor must survive the UNSUBSCRIBED state so that
             * restore() → subscribe() → reconnect() delivers the correct
             * timetoken. The flag is consumed at dispatch (receive path) or
             * apply_response_cursor (handshake path). */
            break;
        case PN_SUBSCRIBE_STATE_HANDSHAKING:
            mgr->connection_state = PUBNUB_SUBSCRIBE_CONNECTING;
            break;
        case PN_SUBSCRIBE_STATE_RECEIVING:
            mgr->connection_state = PUBNUB_SUBSCRIBE_CONNECTED;
            break;
        case PN_SUBSCRIBE_STATE_HANDSHAKE_FAILED:
        case PN_SUBSCRIBE_STATE_RECEIVE_FAILED:
            mgr->connection_state = PUBNUB_SUBSCRIBE_RECONNECTING;
            break;
        case PN_SUBSCRIBE_STATE_HANDSHAKE_STOPPED:
        case PN_SUBSCRIBE_STATE_RECEIVE_STOPPED:
            mgr->connection_state = PUBNUB_SUBSCRIBE_DISCONNECTED;
            break;
        }

        pn_ctx_unlock(platform, lock);

        /* Log after unlock — logger is a provider, must not be called
         * under the context lock. All three args are stack-local. */
        PN_LOG_DEBUG(mgr->ctx,
                     "[sub EE] %s + %s -> %s",
                     pn_sub_state_str(prev_state),
                     pn_sub_event_str(event.type),
                     pn_sub_state_str(result.new_state));
        (void)prev_state;

        /* Execute side-effects OUTSIDE the lock — effects perform
         * transport I/O, cancel operations, and invoke listener
         * callbacks which must not be called under lock. */
        if (result.effect_count > 0) {
            pn_subscribe_execute_effects(mgr, &result);

            /* A listener that reconnects at once would fail again at once.
             * Leave that attempt to the next tick, so that this one ends. */
            if (event.request_unsent) {
                break;
            }
        }
    }
}

int pn_subscribe_feature_tick(void* state)
{
    pn_subscribe_manager_t* mgr = (pn_subscribe_manager_t*)state;
    if (NULL == mgr) {
        return 0;
    }

    pubnub_platform_provider_t* platform = pn_context_platform(mgr->ctx);
    pubnub_lock_t*              lock     = pn_context_mutex_mem(mgr->ctx);

    /* Check if there is work to do (under lock for consistent read). */
    pn_ctx_lock(platform, lock);
    int idle = (PN_SUBSCRIBE_STATE_UNSUBSCRIBED == mgr->ee_state
                && !pn_subscribe_event_queue_has_events(&mgr->event_queue));
    pn_ctx_unlock(platform, lock);

    if (idle) {
        return 0;
    }

    pn_subscribe_tick(mgr);

    /* Return whether the subscribe EE is still active. */
    pn_ctx_lock(platform, lock);
    int active = (PN_SUBSCRIBE_STATE_UNSUBSCRIBED != mgr->ee_state);
    pn_ctx_unlock(platform, lock);

    return active;
}
