/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "data_sync_internal.h"

/* ---- Entity-shaped helpers (entities, users, channels) ------------------ */

pubnub_future_t
pn_data_sync_entity_create(pubnub_context_t*                            ctx,
                           const pn_data_sync_family_t                  family,
                           const pubnub_data_sync_create_entity_opts_t* opts,
                           const int class_required)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pn_data_sync_field_t fields[] = {
        PN_DS_STR("id", opts->id),
        PN_DS_STR("entityClass", opts->entity_class),
        PN_DS_INT("entityClassVersion", opts->entity_class_version),
        PN_DS_STR("entityClassLevel",
                  pn_data_sync_class_level_str(opts->entity_class_level)),
        PN_DS_STR("status", opts->status),
    };
    const pn_data_sync_call_t call = {
        .family        = (uint8_t)family,
        .method        = PUBNUB_HTTP_POST,
        .timeout_ms    = opts->timeout_ms,
        .fields        = fields,
        .field_count   = PN_DS_COUNT(fields),
        .payload       = opts->payload,
        .payload_len   = opts->payload_len,
        .payload_value = opts->payload_value,
    };
    pubnub_res_t rc = (0 != class_required)
                        ? pn_data_sync_require(opts->entity_class)
                        : PUBNUB_OK;
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_version(opts->entity_class_version, 1);
    }
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_class_level(opts->entity_class_level);
    }
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_payload(
            opts->payload, opts->payload_len, opts->payload_value);
    }
    return pn_data_sync_execute(ctx, &call, rc);
}

pubnub_future_t pn_data_sync_entity_set(pubnub_context_t*           ctx,
                                        const pn_data_sync_family_t family,
                                        const pubnub_data_sync_set_entity_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pn_data_sync_field_t fields[] = {
        PN_DS_STR("entityClass", opts->entity_class),
        PN_DS_INT("entityClassVersion", opts->entity_class_version),
        PN_DS_STR("entityClassLevel",
                  pn_data_sync_class_level_str(opts->entity_class_level)),
        PN_DS_STR("status", opts->status),
    };
    const pn_data_sync_call_t call = {
        .family        = (uint8_t)family,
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
        rc = pn_data_sync_check_version(opts->entity_class_version, 1);
    }
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_class_level(opts->entity_class_level);
    }
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_payload(
            opts->payload, opts->payload_len, opts->payload_value);
    }
    return pn_data_sync_execute(ctx, &call, rc);
}

pubnub_future_t pn_data_sync_entity_list(pubnub_context_t*           ctx,
                                         const pn_data_sync_family_t family,
                                         const pubnub_data_sync_get_entities_opts_t* opts,
                                         const int class_required)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }

    const pn_data_sync_param_t params[] = {
        PN_DS_PARAM_STR("entity_class", opts->entity_class),
        PN_DS_PARAM_INT("entity_class_version", opts->entity_class_version),
        PN_DS_PARAM_STR("entity_class_level",
                        pn_data_sync_class_level_str(opts->entity_class_level)),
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
        .family     = (uint8_t)family,
        .method     = PUBNUB_HTTP_GET,
        .timeout_ms = opts->timeout_ms,
        .list       = &list,
    };
    pubnub_res_t rc = (0 != class_required)
                        ? pn_data_sync_require(opts->entity_class)
                        : PUBNUB_OK;
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_version(opts->entity_class_version, 0);
    }
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_class_level(opts->entity_class_level);
    }
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_filters(opts->filter_fast, opts->filter);
    }
    return pn_data_sync_execute(ctx, &call, rc);
}

pubnub_data_sync_entity_t pn_data_sync_entity_result(const pubnub_future_t future,
                                                     const pn_data_sync_family_t family)
{
    pubnub_data_sync_entity_t        entity;
    pubnub_serialization_provider_t* serial = NULL;
    const pubnub_json_value_t*       data =
        pn_data_sync_result_object(future, family, &serial);

    pn_data_sync_parse_entity(serial, data, &entity);
    return entity;
}

pubnub_data_sync_entity_t pn_data_sync_entity_result_at(const pubnub_future_t future,
                                                        const pn_data_sync_family_t family,
                                                        const size_t index)
{
    pubnub_data_sync_entity_t        entity;
    pubnub_serialization_provider_t* serial = NULL;
    const pubnub_json_value_t*       item =
        pn_data_sync_result_item(future, family, index, &serial);

    pn_data_sync_parse_entity(serial, item, &entity);
    return entity;
}

/* ---- Custom entities ---------------------------------------------------- */

pubnub_future_t
pubnub_data_sync_create_entity(pubnub_context_t* ctx,
                               const pubnub_data_sync_create_entity_opts_t* opts)
{
    return pn_data_sync_entity_create(ctx, PN_DATA_SYNC_FAMILY_ENTITY, opts, 1);
}

pubnub_data_sync_entity_t pubnub_data_sync_create_entity_result(pubnub_future_t future)
{
    return pn_data_sync_entity_result(future, PN_DATA_SYNC_FAMILY_ENTITY);
}

pubnub_future_t pubnub_data_sync_get_entity(pubnub_context_t* ctx,
                                            const pubnub_data_sync_get_entity_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return pn_data_sync_get_by_id(
        ctx, PN_DATA_SYNC_FAMILY_ENTITY, opts->id, opts->timeout_ms);
}

pubnub_data_sync_entity_t pubnub_data_sync_get_entity_result(pubnub_future_t future)
{
    return pn_data_sync_entity_result(future, PN_DATA_SYNC_FAMILY_ENTITY);
}

pubnub_future_t
pubnub_data_sync_get_entities(pubnub_context_t*                           ctx,
                              const pubnub_data_sync_get_entities_opts_t* opts)
{
    return pn_data_sync_entity_list(ctx, PN_DATA_SYNC_FAMILY_ENTITY, opts, 1);
}

pubnub_data_sync_page_t pubnub_data_sync_get_entities_result(pubnub_future_t future)
{
    return pn_data_sync_result_page(future, PN_DATA_SYNC_FAMILY_ENTITY);
}

pubnub_data_sync_entity_t
pubnub_data_sync_get_entities_result_entity_at(pubnub_future_t future, size_t index)
{
    return pn_data_sync_entity_result_at(future, PN_DATA_SYNC_FAMILY_ENTITY, index);
}

pubnub_future_t pubnub_data_sync_set_entity(pubnub_context_t* ctx,
                                            const pubnub_data_sync_set_entity_opts_t* opts)
{
    return pn_data_sync_entity_set(ctx, PN_DATA_SYNC_FAMILY_ENTITY, opts);
}

pubnub_data_sync_entity_t pubnub_data_sync_set_entity_result(pubnub_future_t future)
{
    return pn_data_sync_entity_result(future, PN_DATA_SYNC_FAMILY_ENTITY);
}

pubnub_future_t
pubnub_data_sync_update_entity(pubnub_context_t* ctx,
                               const pubnub_data_sync_update_entity_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return pn_data_sync_update_by_id(ctx,
                                     PN_DATA_SYNC_FAMILY_ENTITY,
                                     opts->id,
                                     opts->operations,
                                     opts->operation_count,
                                     opts->if_match,
                                     opts->timeout_ms);
}

pubnub_data_sync_entity_t pubnub_data_sync_update_entity_result(pubnub_future_t future)
{
    return pn_data_sync_entity_result(future, PN_DATA_SYNC_FAMILY_ENTITY);
}

pubnub_future_t
pubnub_data_sync_remove_entity(pubnub_context_t* ctx,
                               const pubnub_data_sync_remove_entity_opts_t* opts)
{
    if (NULL == opts) {
        return pn_data_sync_execute(ctx, NULL, PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return pn_data_sync_remove_by_id(
        ctx, PN_DATA_SYNC_FAMILY_ENTITY, opts->id, opts->if_match, opts->timeout_ms);
}
