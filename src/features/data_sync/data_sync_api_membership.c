/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "data_sync_internal.h"

/** Parse the `data` object of a single-membership result. */
static pubnub_data_sync_membership_t membership_result(const pubnub_future_t future)
{
    pubnub_data_sync_membership_t    membership;
    pubnub_serialization_provider_t* serial = NULL;
    const pubnub_json_value_t*       data =
        pn_data_sync_result_object(future, PN_DATA_SYNC_FAMILY_MEMBERSHIP, &serial);

    pn_data_sync_parse_membership(serial, data, &membership);
    return membership;
}

pubnub_future_t pubnub_data_sync_create_membership(
    pubnub_context_t*                                ctx,
    const pubnub_data_sync_create_membership_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pn_data_sync_field_t fields[] = {
        PN_DS_STR("id", opts->id),
        PN_DS_STR("channelId", opts->channel_id),
        PN_DS_STR("userId", opts->user_id),
        PN_DS_INT("relationshipClassVersion", opts->relationship_class_version),
        PN_DS_STR("status", opts->status),
    };
    const pn_data_sync_call_t call = {
        .family        = (uint8_t)PN_DATA_SYNC_FAMILY_MEMBERSHIP,
        .method        = PUBNUB_HTTP_POST,
        .timeout_ms    = opts->timeout_ms,
        .fields        = fields,
        .field_count   = PN_DS_COUNT(fields),
        .payload       = opts->payload,
        .payload_len   = opts->payload_len,
        .payload_value = opts->payload_value,
    };
    pubnub_res_t rc = pn_data_sync_require(opts->channel_id);
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_require(opts->user_id);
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

pubnub_data_sync_membership_t
pubnub_data_sync_create_membership_result(pubnub_future_t future)
{
    return membership_result(future);
}

pubnub_future_t
pubnub_data_sync_get_membership(pubnub_context_t* ctx,
                                const pubnub_data_sync_get_membership_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return pn_data_sync_get_by_id(
        ctx, PN_DATA_SYNC_FAMILY_MEMBERSHIP, opts->id, opts->timeout_ms);
}

pubnub_data_sync_membership_t pubnub_data_sync_get_membership_result(pubnub_future_t future)
{
    return membership_result(future);
}

pubnub_future_t pubnub_data_sync_get_memberships(
    pubnub_context_t*                              ctx,
    const pubnub_data_sync_get_memberships_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pn_data_sync_param_t params[] = {
        PN_DS_PARAM_STR("user_id", opts->user_id),
        PN_DS_PARAM_STR("channel_id", opts->channel_id),
        PN_DS_PARAM_INT("relationship_class_version",
                        opts->relationship_class_version),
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
        .family     = (uint8_t)PN_DATA_SYNC_FAMILY_MEMBERSHIP,
        .method     = PUBNUB_HTTP_GET,
        .timeout_ms = opts->timeout_ms,
        .list       = &list,
    };
    pubnub_res_t rc =
        pn_data_sync_check_version(opts->relationship_class_version, 0);
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_filters(opts->filter_fast, opts->filter);
    }
    return pn_data_sync_execute(ctx, &call, rc);
}

pubnub_data_sync_page_t pubnub_data_sync_get_memberships_result(pubnub_future_t future)
{
    return pn_data_sync_result_page(future, PN_DATA_SYNC_FAMILY_MEMBERSHIP);
}

pubnub_data_sync_membership_t
pubnub_data_sync_get_memberships_result_membership_at(pubnub_future_t future,
                                                      size_t          index)
{
    pubnub_data_sync_membership_t    membership;
    pubnub_serialization_provider_t* serial = NULL;
    const pubnub_json_value_t*       item   = pn_data_sync_result_item(
        future, PN_DATA_SYNC_FAMILY_MEMBERSHIP, index, &serial);

    pn_data_sync_parse_membership(serial, item, &membership);
    return membership;
}

pubnub_future_t
pubnub_data_sync_set_membership(pubnub_context_t* ctx,
                                const pubnub_data_sync_set_membership_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pn_data_sync_field_t fields[] = {
        PN_DS_STR("channelId", opts->channel_id),
        PN_DS_STR("userId", opts->user_id),
        PN_DS_INT("relationshipClassVersion", opts->relationship_class_version),
        PN_DS_STR("status", opts->status),
    };
    const pn_data_sync_call_t call = {
        .family        = (uint8_t)PN_DATA_SYNC_FAMILY_MEMBERSHIP,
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

pubnub_data_sync_membership_t pubnub_data_sync_set_membership_result(pubnub_future_t future)
{
    return membership_result(future);
}

pubnub_future_t pubnub_data_sync_update_membership(
    pubnub_context_t*                                ctx,
    const pubnub_data_sync_update_membership_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return pn_data_sync_update_by_id(ctx,
                                     PN_DATA_SYNC_FAMILY_MEMBERSHIP,
                                     opts->id,
                                     opts->operations,
                                     opts->operation_count,
                                     opts->if_match,
                                     opts->timeout_ms);
}

pubnub_data_sync_membership_t
pubnub_data_sync_update_membership_result(pubnub_future_t future)
{
    return membership_result(future);
}

pubnub_future_t pubnub_data_sync_remove_membership(
    pubnub_context_t*                                ctx,
    const pubnub_data_sync_remove_membership_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return pn_data_sync_remove_by_id(
        ctx, PN_DATA_SYNC_FAMILY_MEMBERSHIP, opts->id, opts->if_match, opts->timeout_ms);
}
