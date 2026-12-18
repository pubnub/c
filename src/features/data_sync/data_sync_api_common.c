/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "data_sync_internal.h"

#include "core/clear_value_internal.h"
#include "core/core_internal.h"
#include "core/runtime/middleware/middleware_internal.h"
#include "core/runtime/request_internal.h"
#include "pubnub/pubnub_compat.h"

#include <limits.h>
#include <string.h>

PUBNUB_STATIC_ASSERT(sizeof(pubnub_data_sync_entity_t) <= 256,
                     "pubnub_data_sync_entity_t exceeds embedded stack budget");
PUBNUB_STATIC_ASSERT(
    sizeof(pubnub_data_sync_relationship_t) <= 256,
    "pubnub_data_sync_relationship_t exceeds embedded stack budget");
PUBNUB_STATIC_ASSERT(
    sizeof(pubnub_data_sync_membership_t) <= 256,
    "pubnub_data_sync_membership_t exceeds embedded stack budget");

/* ---- Validation --------------------------------------------------------- */

pubnub_res_t pn_data_sync_check_version(const uint32_t version, const int required)
{
    if ((0 != required && 0U == version) || version > (uint32_t)INT_MAX) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    return PUBNUB_OK;
}

pubnub_res_t pn_data_sync_check_class_level(const pubnub_data_sync_class_level_t level)
{
    return ((unsigned)level <= (unsigned)PUBNUB_DATA_SYNC_CLASS_LEVEL_SUBKEY)
             ? PUBNUB_OK
             : PUBNUB_ERR_INVALID_ARGUMENT;
}

const char* pn_data_sync_class_level_str(const pubnub_data_sync_class_level_t level)
{
    switch (level) {
    case PUBNUB_DATA_SYNC_CLASS_LEVEL_GLOBAL: return "Global";
    case PUBNUB_DATA_SYNC_CLASS_LEVEL_SUBKEY: return "SubKey";
    default: return NULL;
    }
}

pubnub_res_t pn_data_sync_check_payload(const char*  payload,
                                        const size_t payload_len,
                                        const pubnub_json_value_t* payload_value)
{
    if (NULL == payload) {
        return PUBNUB_OK;
    }
    if (NULL != payload_value || PN_IS_CLEAR_VALUE(payload)
        || (0U == payload_len && '\0' == payload[0])) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    return PUBNUB_OK;
}

/**
 * Validate the value of an ADD, REPLACE or TEST operation: a tree, the
 * clear-value marker (JSON null) or non-empty raw JSON.
 */
static pubnub_res_t check_patch_value(const pubnub_data_sync_patch_op_t* op)
{
    if (NULL != op->value_tree || PN_IS_CLEAR_VALUE(op->value)) {
        return PUBNUB_OK;
    }
    if (NULL == op->value || (0U == op->value_len && '\0' == op->value[0])) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    return PUBNUB_OK;
}

/** Return non-zero when JSON Pointer @p prefix addresses an ancestor of @p path. */
static int is_proper_prefix(const char* prefix, const char* path)
{
    const size_t len = strlen(prefix);
    return 0 == strncmp(prefix, path, len) && '/' == path[len];
}

/**
 * Validate the source of a MOVE or COPY operation. RFC 6902 forbids
 * moving a location into one of its own children.
 */
static pubnub_res_t check_patch_from(const pubnub_data_sync_patch_op_t* op)
{
    if (!pn_data_sync_is_set(op->from)
        || PUBNUB_OK != pn_data_sync_check_json_pointer(op->from)) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    if (PUBNUB_DATA_SYNC_PATCH_MOVE == op->op
        && is_proper_prefix(op->from, op->path)) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    return PUBNUB_OK;
}

pubnub_res_t pn_data_sync_check_patch(const pubnub_data_sync_patch_op_t* ops,
                                      const size_t                       count)
{
    size_t i;

    if (NULL == ops || 0U == count) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    for (i = 0; i < count; ++i) {
        const pubnub_data_sync_patch_op_t* op = &ops[i];
        pubnub_res_t                       rc;

        if ((NULL != op->value && NULL != op->value_tree)
            || PUBNUB_OK != pn_data_sync_check_json_pointer(op->path)) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        switch (op->op) {
        case PUBNUB_DATA_SYNC_PATCH_ADD:
        case PUBNUB_DATA_SYNC_PATCH_REPLACE:
        case PUBNUB_DATA_SYNC_PATCH_TEST: rc = check_patch_value(op); break;
        case PUBNUB_DATA_SYNC_PATCH_MOVE:
        case PUBNUB_DATA_SYNC_PATCH_COPY: rc = check_patch_from(op); break;
        case PUBNUB_DATA_SYNC_PATCH_REMOVE: rc = PUBNUB_OK; break;
        default: rc = PUBNUB_ERR_INVALID_ARGUMENT; break;
        }
        if (PUBNUB_OK != rc) {
            return rc;
        }
    }
    return PUBNUB_OK;
}

pubnub_res_t pn_data_sync_check_filters(const char* filter_fast, const char* filter)
{
    return (pn_data_sync_is_set(filter_fast) && pn_data_sync_is_set(filter))
             ? PUBNUB_ERR_INVALID_ARGUMENT
             : PUBNUB_OK;
}

/* ---- Engine ------------------------------------------------------------- */

/** Return non-zero for methods that carry a request body. */
static int method_has_body(const pubnub_http_method_t method)
{
    return PUBNUB_HTTP_POST == method || PUBNUB_HTTP_PUT == method
        || PUBNUB_HTTP_PATCH == method;
}

/**
 * Serialize the call body into the state's buffer and attach it, with
 * its Content-Type, to @p req. Consumes the call's trees on every path.
 */
static pubnub_res_t attach_body(pubnub_serialization_provider_t* serial,
                                const pn_feature_prep_t*         prep,
                                pn_data_sync_state_t*            state,
                                const pn_data_sync_call_t*       call)
{
    pubnub_http_request_t* req = &prep->entry->http_request;
    const char*            content_type;
    pubnub_res_t           rc;

    if (PUBNUB_HTTP_PATCH == call->method) {
        rc           = pn_data_sync_build_patch(serial,
                                      prep->allocator,
                                      call->operations,
                                      call->operation_count,
                                      &state->body_buf);
        content_type = PN_DATA_SYNC_PATCH_CONTENT_TYPE;
    } else {
        rc           = pn_data_sync_build_document(serial,
                                         prep->allocator,
                                         call->fields,
                                         call->field_count,
                                         call->payload,
                                         call->payload_len,
                                         call->payload_value,
                                         &state->body_buf);
        content_type = pn_data_sync_resources[call->family].content_type;
    }
    if (PUBNUB_OK != rc) {
        return rc;
    }
    req->body     = state->body_buf.data;
    req->body_len = state->body_buf.len;
    return pn_request_add_header_static(req, "Content-Type", content_type);
}

pubnub_future_t pn_data_sync_execute(pubnub_context_t*          ctx,
                                     const pn_data_sync_call_t* call,
                                     const pubnub_res_t         precheck)
{
    pubnub_serialization_provider_t* serial = pn_context_serialization(ctx);
    pn_feature_prep_t                prep;
    pn_data_sync_state_t*            state;
    pubnub_http_request_t*           req;
    /* Caller trees stay ours to discard until a body builder takes them. */
    int          trees_pending = 1;
    pubnub_res_t rc            = precheck;

    if (PUBNUB_OK == rc
        && (NULL == call || call->family >= (uint8_t)PN_DATA_SYNC_FAMILY_COUNT)) {
        rc = PUBNUB_ERR_INVALID_ARGUMENT;
    }
    if (PUBNUB_OK != rc) {
        PN_LOG_ERROR_ENTRY(ctx, (int)rc, pubnub_res_str(rc), NULL);
        if (NULL != call) {
            pn_data_sync_discard_trees(
                serial, call->payload_value, call->operations, call->operation_count);
        }
        return pn_failed_future(rc);
    }

    rc = pn_feature_prepare(ctx,
                            (uint8_t)PUBNUB_FEATURE_DATA_SYNC,
                            sizeof(pn_data_sync_state_t),
                            pn_data_sync_state_cleanup,
                            (PUBNUB_HTTP_DELETE == call->method)
                                ? pn_data_sync_remove_response_validator
                                : pn_data_sync_response_validator,
                            call->method,
                            call->timeout_ms,
                            &prep);
    if (PUBNUB_OK != rc) {
        PN_LOG_ERROR_ENTRY(ctx, (int)rc, pubnub_res_str(rc), NULL);
        pn_data_sync_discard_trees(
            serial, call->payload_value, call->operations, call->operation_count);
        return pn_failed_future(rc);
    }
    state         = (pn_data_sync_state_t*)prep.state;
    state->family = call->family;
    req           = &prep.entry->http_request;

    rc = pn_data_sync_build_path(
        req, prep.cfg->subscribe_key, (pn_data_sync_family_t)call->family, call->id);
    if (PUBNUB_OK != rc) {
        goto cleanup;
    }

    if (NULL != call->list) {
        rc = pn_data_sync_add_list_params(req, call->list);
    } else if (method_has_body(call->method)) {
        if (NULL == serial || NULL == serial->serialize
            || NULL == prep.allocator->buf_acquire) {
            rc = PUBNUB_ERR_PROVIDER_MISSING;
            goto cleanup;
        }
        state->body_buf =
            prep.allocator->buf_acquire(prep.allocator, PUBNUB_BUF_OBJ);
        if (NULL == state->body_buf.data || 0U == state->body_buf.cap) {
            rc = PUBNUB_ERR_OUT_OF_MEMORY;
            goto cleanup;
        }
        trees_pending = 0;
        rc            = attach_body(serial, &prep, state, call);
    }
    if (PUBNUB_OK != rc) {
        goto cleanup;
    }

    if (pn_data_sync_is_set(call->if_match)) {
        rc = pn_request_add_if_match(req, call->if_match);
        if (PUBNUB_OK != rc) {
            goto cleanup;
        }
    }

    return pn_dispatch_or_enqueue(ctx, prep.entry);

cleanup:
    pn_feature_prep_release(ctx, &prep);
    PN_LOG_ERROR_ENTRY(ctx, (int)rc, pubnub_res_str(rc), NULL);
    if (0 != trees_pending) {
        pn_data_sync_discard_trees(
            serial, call->payload_value, call->operations, call->operation_count);
    }
    return pn_failed_future(rc);
}

/* ---- Operations shared by every family ---------------------------------- */

pubnub_future_t pn_data_sync_get_by_id(pubnub_context_t*           ctx,
                                       const pn_data_sync_family_t family,
                                       const char*                 id,
                                       const uint32_t              timeout_ms)
{
    const pn_data_sync_call_t call = {
        .family     = (uint8_t)family,
        .method     = PUBNUB_HTTP_GET,
        .timeout_ms = timeout_ms,
        .id         = id,
    };
    return pn_data_sync_execute(ctx, &call, pn_data_sync_require(id));
}

pubnub_future_t pn_data_sync_update_by_id(pubnub_context_t*           ctx,
                                          const pn_data_sync_family_t family,
                                          const char*                 id,
                                          const pubnub_data_sync_patch_op_t* ops,
                                          const size_t   count,
                                          const char*    if_match,
                                          const uint32_t timeout_ms)
{
    const pn_data_sync_call_t call = {
        .family          = (uint8_t)family,
        .method          = PUBNUB_HTTP_PATCH,
        .timeout_ms      = timeout_ms,
        .id              = id,
        .if_match        = if_match,
        .operations      = ops,
        .operation_count = count,
    };
    pubnub_res_t rc = pn_data_sync_require(id);
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_patch(ops, count);
    }
    return pn_data_sync_execute(ctx, &call, rc);
}

pubnub_future_t pn_data_sync_remove_by_id(pubnub_context_t*           ctx,
                                          const pn_data_sync_family_t family,
                                          const char*                 id,
                                          const char*                 if_match,
                                          const uint32_t timeout_ms)
{
    const pn_data_sync_call_t call = {
        .family     = (uint8_t)family,
        .method     = PUBNUB_HTTP_DELETE,
        .timeout_ms = timeout_ms,
        .id         = id,
        .if_match   = if_match,
    };
    return pn_data_sync_execute(ctx, &call, pn_data_sync_require(id));
}

/* ---- Result resolution -------------------------------------------------- */

/**
 * Resolve the parsed response root of a successful Data Sync future of
 * @p family. Returns NULL when the future is not ready, failed, belongs
 * to another feature or family, or the body cannot be parsed.
 */
static pubnub_json_value_t* resolve_tree(const pubnub_future_t       future,
                                         const pn_data_sync_family_t family,
                                         pubnub_serialization_provider_t** out_serial,
                                         pn_data_sync_state_t** out_state)
{
    pn_request_t*                    slot = pn_ready_slot_for_future(future);
    pn_data_sync_state_t*            state;
    pubnub_serialization_provider_t* serial;

    if (NULL == slot || PUBNUB_OK != slot->result) {
        return NULL;
    }
    state = (pn_data_sync_state_t*)pn_request_feature_state_for(
        slot, PUBNUB_FEATURE_DATA_SYNC);
    if (NULL == state || (uint8_t)family != state->family) {
        return NULL;
    }
    serial = pn_context_serialization(future.ctx);
    if (NULL == serial) {
        return NULL;
    }
    *out_serial = serial;
    if (NULL != out_state) {
        *out_state = state;
    }
    return pn_request_get_parsed_body(slot, serial);
}

pubnub_json_value_t* pn_data_sync_result_object(const pubnub_future_t future,
                                                const pn_data_sync_family_t family,
                                                pubnub_serialization_provider_t** out_serial)
{
    pubnub_serialization_provider_t* serial = NULL;
    pubnub_json_value_t* tree = resolve_tree(future, family, &serial, NULL);

    if (NULL == tree) {
        return NULL;
    }
    *out_serial = serial;
    return pn_data_sync_data_member(serial, tree, PUBNUB_JSON_OBJECT);
}

pubnub_data_sync_page_t pn_data_sync_result_page(const pubnub_future_t future,
                                                 const pn_data_sync_family_t family)
{
    pubnub_data_sync_page_t          page;
    pubnub_serialization_provider_t* serial = NULL;
    pubnub_json_value_t* tree = resolve_tree(future, family, &serial, NULL);

    pn_data_sync_parse_page(serial, tree, &page);
    return page;
}

pubnub_json_value_t* pn_data_sync_result_item(const pubnub_future_t future,
                                              const pn_data_sync_family_t family,
                                              const size_t index,
                                              pubnub_serialization_provider_t** out_serial)
{
    pubnub_serialization_provider_t* serial = NULL;
    pn_data_sync_state_t*            state  = NULL;
    pubnub_json_value_t* tree = resolve_tree(future, family, &serial, &state);
    pubnub_json_value_t* data;

    if (NULL == tree) {
        return NULL;
    }
    data = pn_data_sync_data_member(serial, tree, PUBNUB_JSON_ARRAY);
    if (NULL == data) {
        return NULL;
    }
    *out_serial = serial;
    return pn_json_array_cursor_get(
        serial, data, index, &state->iter_cache, &state->iter_pos, &state->iter_valid);
}
