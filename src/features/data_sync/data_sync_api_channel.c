/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "data_sync_internal.h"

pubnub_future_t
pubnub_data_sync_create_channel(pubnub_context_t* ctx,
                                const pubnub_data_sync_create_channel_opts_t* opts)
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
    return pn_data_sync_entity_create(ctx, PN_DATA_SYNC_FAMILY_CHANNEL, &entity, 0);
}

pubnub_data_sync_channel_t pubnub_data_sync_create_channel_result(pubnub_future_t future)
{
    return pn_data_sync_entity_result(future, PN_DATA_SYNC_FAMILY_CHANNEL);
}

pubnub_future_t
pubnub_data_sync_get_channel(pubnub_context_t*                          ctx,
                             const pubnub_data_sync_get_channel_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return pn_data_sync_get_by_id(
        ctx, PN_DATA_SYNC_FAMILY_CHANNEL, opts->id, opts->timeout_ms);
}

pubnub_data_sync_channel_t pubnub_data_sync_get_channel_result(pubnub_future_t future)
{
    return pn_data_sync_entity_result(future, PN_DATA_SYNC_FAMILY_CHANNEL);
}

pubnub_future_t
pubnub_data_sync_get_channels(pubnub_context_t*                           ctx,
                              const pubnub_data_sync_get_channels_opts_t* opts)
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
    return pn_data_sync_entity_list(ctx, PN_DATA_SYNC_FAMILY_CHANNEL, &entity, 0);
}

pubnub_data_sync_page_t pubnub_data_sync_get_channels_result(pubnub_future_t future)
{
    return pn_data_sync_result_page(future, PN_DATA_SYNC_FAMILY_CHANNEL);
}

pubnub_data_sync_channel_t
pubnub_data_sync_get_channels_result_channel_at(pubnub_future_t future, size_t index)
{
    return pn_data_sync_entity_result_at(future, PN_DATA_SYNC_FAMILY_CHANNEL, index);
}

pubnub_future_t
pubnub_data_sync_set_channel(pubnub_context_t*                          ctx,
                             const pubnub_data_sync_set_channel_opts_t* opts)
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
    return pn_data_sync_entity_set(ctx, PN_DATA_SYNC_FAMILY_CHANNEL, &entity);
}

pubnub_data_sync_channel_t pubnub_data_sync_set_channel_result(pubnub_future_t future)
{
    return pn_data_sync_entity_result(future, PN_DATA_SYNC_FAMILY_CHANNEL);
}

pubnub_future_t
pubnub_data_sync_update_channel(pubnub_context_t* ctx,
                                const pubnub_data_sync_update_channel_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return pn_data_sync_update_by_id(ctx,
                                     PN_DATA_SYNC_FAMILY_CHANNEL,
                                     opts->id,
                                     opts->operations,
                                     opts->operation_count,
                                     opts->if_match,
                                     opts->timeout_ms);
}

pubnub_data_sync_channel_t pubnub_data_sync_update_channel_result(pubnub_future_t future)
{
    return pn_data_sync_entity_result(future, PN_DATA_SYNC_FAMILY_CHANNEL);
}

pubnub_future_t
pubnub_data_sync_remove_channel(pubnub_context_t* ctx,
                                const pubnub_data_sync_remove_channel_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return pn_data_sync_remove_by_id(
        ctx, PN_DATA_SYNC_FAMILY_CHANNEL, opts->id, opts->if_match, opts->timeout_ms);
}
