/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "data_sync_internal.h"

pubnub_future_t
pubnub_data_sync_create_user(pubnub_context_t*                          ctx,
                             const pubnub_data_sync_create_user_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pubnub_data_sync_create_entity_opts_t entity = {
        .id                   = opts->id,
        .entity_class         = opts->entity_class,
        .entity_class_version = opts->entity_class_version,
        .entity_class_level   = opts->entity_class_level,
        .status               = opts->status,
        .payload              = opts->payload,
        .payload_len          = opts->payload_len,
        .payload_value        = opts->payload_value,
        .timeout_ms           = opts->timeout_ms,
    };
    return pn_data_sync_entity_create(ctx, PN_DATA_SYNC_FAMILY_USER, &entity, 0);
}

pubnub_data_sync_user_t pubnub_data_sync_create_user_result(pubnub_future_t future)
{
    return pn_data_sync_entity_result(future, PN_DATA_SYNC_FAMILY_USER);
}

pubnub_future_t pubnub_data_sync_get_user(pubnub_context_t* ctx,
                                          const pubnub_data_sync_get_user_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return pn_data_sync_get_by_id(
        ctx, PN_DATA_SYNC_FAMILY_USER, opts->id, opts->timeout_ms);
}

pubnub_data_sync_user_t pubnub_data_sync_get_user_result(pubnub_future_t future)
{
    return pn_data_sync_entity_result(future, PN_DATA_SYNC_FAMILY_USER);
}

pubnub_future_t pubnub_data_sync_get_users(pubnub_context_t* ctx,
                                           const pubnub_data_sync_get_users_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pubnub_data_sync_get_entities_opts_t entity = {
        .entity_class         = opts->entity_class,
        .entity_class_version = opts->entity_class_version,
        .entity_class_level   = opts->entity_class_level,
        .limit                = opts->limit,
        .cursor               = opts->cursor,
        .filter_fast          = opts->filter_fast,
        .filter               = opts->filter,
        .sort                 = opts->sort,
        .timeout_ms           = opts->timeout_ms,
    };
    return pn_data_sync_entity_list(ctx, PN_DATA_SYNC_FAMILY_USER, &entity, 0);
}

pubnub_data_sync_page_t pubnub_data_sync_get_users_result(pubnub_future_t future)
{
    return pn_data_sync_result_page(future, PN_DATA_SYNC_FAMILY_USER);
}

pubnub_data_sync_user_t pubnub_data_sync_get_users_result_user_at(pubnub_future_t future,
                                                                  size_t index)
{
    return pn_data_sync_entity_result_at(future, PN_DATA_SYNC_FAMILY_USER, index);
}

pubnub_future_t pubnub_data_sync_set_user(pubnub_context_t* ctx,
                                          const pubnub_data_sync_set_user_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pubnub_data_sync_set_entity_opts_t entity = {
        .id                   = opts->id,
        .entity_class         = opts->entity_class,
        .entity_class_version = opts->entity_class_version,
        .entity_class_level   = opts->entity_class_level,
        .status               = opts->status,
        .payload              = opts->payload,
        .payload_len          = opts->payload_len,
        .payload_value        = opts->payload_value,
        .if_match             = opts->if_match,
        .timeout_ms           = opts->timeout_ms,
    };
    return pn_data_sync_entity_set(ctx, PN_DATA_SYNC_FAMILY_USER, &entity);
}

pubnub_data_sync_user_t pubnub_data_sync_set_user_result(pubnub_future_t future)
{
    return pn_data_sync_entity_result(future, PN_DATA_SYNC_FAMILY_USER);
}

pubnub_future_t
pubnub_data_sync_update_user(pubnub_context_t*                          ctx,
                             const pubnub_data_sync_update_user_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return pn_data_sync_update_by_id(ctx,
                                     PN_DATA_SYNC_FAMILY_USER,
                                     opts->id,
                                     opts->operations,
                                     opts->operation_count,
                                     opts->if_match,
                                     opts->timeout_ms);
}

pubnub_data_sync_user_t pubnub_data_sync_update_user_result(pubnub_future_t future)
{
    return pn_data_sync_entity_result(future, PN_DATA_SYNC_FAMILY_USER);
}

pubnub_future_t
pubnub_data_sync_remove_user(pubnub_context_t*                          ctx,
                             const pubnub_data_sync_remove_user_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return pn_data_sync_remove_by_id(
        ctx, PN_DATA_SYNC_FAMILY_USER, opts->id, opts->if_match, opts->timeout_ms);
}
