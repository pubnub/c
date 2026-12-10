/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "data_sync_internal.h"

/** Parse the `data` object of a single-relationship result. */
static pubnub_data_sync_relationship_t relationship_result(const pubnub_future_t future)
{
    pubnub_data_sync_relationship_t  relationship;
    pubnub_serialization_provider_t* serial = NULL;
    const pubnub_json_value_t*       data   = pn_data_sync_result_object(
        future, PN_DATA_SYNC_FAMILY_RELATIONSHIP, &serial);

    pn_data_sync_parse_relationship(serial, data, &relationship);
    return relationship;
}

pubnub_future_t pubnub_data_sync_create_relationship(
    pubnub_context_t*                                  ctx,
    const pubnub_data_sync_create_relationship_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pn_data_sync_field_t fields[] = {
        PN_DS_STR("id", opts->id),
        PN_DS_STR("entityAId", opts->entity_a_id),
        PN_DS_STR("entityBId", opts->entity_b_id),
        PN_DS_STR("relationshipClass", opts->relationship_class),
        PN_DS_INT("relationshipClassVersion", opts->relationship_class_version),
        PN_DS_STR("status", opts->status),
    };
    const pn_data_sync_call_t call = {
        .family        = (uint8_t)PN_DATA_SYNC_FAMILY_RELATIONSHIP,
        .method        = PUBNUB_HTTP_POST,
        .timeout_ms    = opts->timeout_ms,
        .fields        = fields,
        .field_count   = PN_DS_COUNT(fields),
        .payload       = opts->payload,
        .payload_len   = opts->payload_len,
        .payload_value = opts->payload_value,
    };
    pubnub_res_t rc = pn_data_sync_require(opts->entity_a_id);
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_require(opts->entity_b_id);
    }
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_require(opts->relationship_class);
    }
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_version(opts->relationship_class_version, 1);
    }
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_payload(
            opts->payload, opts->payload_len, opts->payload_value);
    }
    return pn_data_sync_execute(ctx, &call, rc);
}

pubnub_data_sync_relationship_t
pubnub_data_sync_create_relationship_result(pubnub_future_t future)
{
    return relationship_result(future);
}

pubnub_future_t pubnub_data_sync_get_relationship(
    pubnub_context_t*                               ctx,
    const pubnub_data_sync_get_relationship_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pn_data_sync_call_t call = {
        .family     = (uint8_t)PN_DATA_SYNC_FAMILY_RELATIONSHIP,
        .method     = PUBNUB_HTTP_GET,
        .timeout_ms = opts->timeout_ms,
        .id         = opts->id,
    };
    return pn_data_sync_execute(ctx, &call, pn_data_sync_require(opts->id));
}

pubnub_data_sync_relationship_t
pubnub_data_sync_get_relationship_result(pubnub_future_t future)
{
    return relationship_result(future);
}

pubnub_future_t pubnub_data_sync_get_relationships(
    pubnub_context_t*                                ctx,
    const pubnub_data_sync_get_relationships_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pn_data_sync_param_t params[] = {
        PN_DS_PARAM_STR("relationship_class", opts->relationship_class),
        PN_DS_PARAM_INT("relationship_class_version",
                        opts->relationship_class_version),
        PN_DS_PARAM_STR("entity_a_id", opts->entity_a_id),
        PN_DS_PARAM_STR("entity_b_id", opts->entity_b_id),
    };
    const pn_data_sync_list_t list = {
        .params      = params,
        .param_count = PN_DS_COUNT(params),
        .limit       = opts->limit,
        .cursor      = opts->cursor,
        .filter_fast = opts->filter_fast,
        .filter      = opts->filter,
        .sort        = opts->sort,
    };
    const pn_data_sync_call_t call = {
        .family     = (uint8_t)PN_DATA_SYNC_FAMILY_RELATIONSHIP,
        .method     = PUBNUB_HTTP_GET,
        .timeout_ms = opts->timeout_ms,
        .list       = &list,
    };
    pubnub_res_t rc = pn_data_sync_require(opts->relationship_class);
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_version(opts->relationship_class_version, 0);
    }
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_filters(opts->filter_fast, opts->filter);
    }
    return pn_data_sync_execute(ctx, &call, rc);
}

pubnub_data_sync_page_t pubnub_data_sync_get_relationships_result(pubnub_future_t future)
{
    return pn_data_sync_result_page(future, PN_DATA_SYNC_FAMILY_RELATIONSHIP);
}

pubnub_data_sync_relationship_t
pubnub_data_sync_get_relationships_result_relationship_at(pubnub_future_t future,
                                                          size_t index)
{
    pubnub_data_sync_relationship_t  relationship;
    pubnub_serialization_provider_t* serial = NULL;
    const pubnub_json_value_t*       item   = pn_data_sync_result_item(
        future, PN_DATA_SYNC_FAMILY_RELATIONSHIP, index, &serial);

    pn_data_sync_parse_relationship(serial, item, &relationship);
    return relationship;
}

pubnub_future_t pubnub_data_sync_set_relationship(
    pubnub_context_t*                               ctx,
    const pubnub_data_sync_set_relationship_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pn_data_sync_field_t fields[] = {
        PN_DS_STR("entityAId", opts->entity_a_id),
        PN_DS_STR("entityBId", opts->entity_b_id),
        PN_DS_STR("relationshipClass", opts->relationship_class),
        PN_DS_INT("relationshipClassVersion", opts->relationship_class_version),
        PN_DS_STR("status", opts->status),
    };
    const pn_data_sync_call_t call = {
        .family        = (uint8_t)PN_DATA_SYNC_FAMILY_RELATIONSHIP,
        .method        = PUBNUB_HTTP_PUT,
        .timeout_ms    = opts->timeout_ms,
        .id            = opts->id,
        .if_match      = opts->if_match,
        .fields        = fields,
        .field_count   = PN_DS_COUNT(fields),
        .payload       = opts->payload,
        .payload_len   = opts->payload_len,
        .payload_value = opts->payload_value,
    };
    pubnub_res_t rc = pn_data_sync_require(opts->id);
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_version(opts->relationship_class_version, 1);
    }
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_payload(
            opts->payload, opts->payload_len, opts->payload_value);
    }
    return pn_data_sync_execute(ctx, &call, rc);
}

pubnub_data_sync_relationship_t
pubnub_data_sync_set_relationship_result(pubnub_future_t future)
{
    return relationship_result(future);
}

pubnub_future_t pubnub_data_sync_update_relationship(
    pubnub_context_t*                                  ctx,
    const pubnub_data_sync_update_relationship_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pn_data_sync_call_t call = {
        .family          = (uint8_t)PN_DATA_SYNC_FAMILY_RELATIONSHIP,
        .method          = PUBNUB_HTTP_PATCH,
        .timeout_ms      = opts->timeout_ms,
        .id              = opts->id,
        .if_match        = opts->if_match,
        .operations      = opts->operations,
        .operation_count = opts->operation_count,
    };
    pubnub_res_t rc = pn_data_sync_require(opts->id);
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_patch(opts->operations, opts->operation_count);
    }
    return pn_data_sync_execute(ctx, &call, rc);
}

pubnub_data_sync_relationship_t
pubnub_data_sync_update_relationship_result(pubnub_future_t future)
{
    return relationship_result(future);
}

pubnub_future_t pubnub_data_sync_remove_relationship(
    pubnub_context_t*                                  ctx,
    const pubnub_data_sync_remove_relationship_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pn_data_sync_call_t call = {
        .family     = (uint8_t)PN_DATA_SYNC_FAMILY_RELATIONSHIP,
        .method     = PUBNUB_HTTP_DELETE,
        .timeout_ms = opts->timeout_ms,
        .id         = opts->id,
        .if_match   = opts->if_match,
    };
    return pn_data_sync_execute(ctx, &call, pn_data_sync_require(opts->id));
}
