/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file data_sync_api_subscribe.c
 * @brief Typed resource decoders for Data Sync subscribe events.
 *
 * The subscribe layer validates and decodes the event envelope; these
 * functions read the resource from the event's @c data object with the
 * same parsers the REST results use, then apply the class from the event
 * metadata.
 */

#include "data_sync_internal.h"

#include "core/core_internal.h"

#include <string.h>

#if PUBNUB_ENABLE_SUBSCRIBE

#include "pubnub/features/subscribe_types.h"

/** Bit of resource kind @p kind in a carries_resource() mask. */
#define PN_DS_KIND_BIT(kind) (1U << (unsigned)(kind))

/**
 * @brief Check that @p event carries a resource of an accepted kind.
 *
 * @param event Decoded event (non-NULL).
 * @param kinds Accepted kinds, as PN_DS_KIND_BIT() values.
 * @return Non-zero for a create or update event of an accepted kind.
 */
static int carries_resource(const struct pubnub_subscribe_data_sync_event* event,
                            const unsigned kinds)
{
    const unsigned kind = (unsigned)event->resource_type;

    if (PUBNUB_DATA_SYNC_EVENT_CREATE != event->event
        && PUBNUB_DATA_SYNC_EVENT_UPDATE != event->event) {
        return 0;
    }
    return kind <= (unsigned)PUBNUB_DATA_SYNC_RESOURCE_MEMBERSHIP
        && 0U != (kinds & PN_DS_KIND_BIT(kind)) && NULL != event->data;
}

/** Replace @p dst with @p src when the event metadata carried it. */
static void apply_view(pubnub_string_view_t* dst, const pubnub_string_view_t src)
{
    if (0 != src.len) {
        *dst = src;
    }
}

pubnub_res_t pubnub_subscribe_data_sync_entity(
    pubnub_context_t*                              ctx,
    const struct pubnub_subscribe_data_sync_event* event,
    pubnub_data_sync_entity_t*                     out)
{
    pubnub_serialization_provider_t* serial;

    if (NULL == ctx || NULL == event || NULL == out) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    if (!carries_resource(event,
                          PN_DS_KIND_BIT(PUBNUB_DATA_SYNC_RESOURCE_ENTITY)
                              | PN_DS_KIND_BIT(PUBNUB_DATA_SYNC_RESOURCE_USER)
                              | PN_DS_KIND_BIT(PUBNUB_DATA_SYNC_RESOURCE_CHANNEL))) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    serial = pn_context_serialization(ctx);
    if (NULL == serial) {
        return PUBNUB_ERR_SERIALIZATION;
    }

    pn_data_sync_parse_entity(serial, event->data, out);
    apply_view(&out->entity_class, event->class_name);
    apply_view(&out->entity_class_level, event->class_level);
    if (0U != event->class_version) {
        out->entity_class_version = event->class_version;
    }
    return PUBNUB_OK;
}

pubnub_res_t pubnub_subscribe_data_sync_relationship(
    pubnub_context_t*                              ctx,
    const struct pubnub_subscribe_data_sync_event* event,
    pubnub_data_sync_relationship_t*               out)
{
    pubnub_serialization_provider_t* serial;

    if (NULL == ctx || NULL == event || NULL == out) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    if (!carries_resource(
            event, PN_DS_KIND_BIT(PUBNUB_DATA_SYNC_RESOURCE_RELATIONSHIP))) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    serial = pn_context_serialization(ctx);
    if (NULL == serial) {
        return PUBNUB_ERR_SERIALIZATION;
    }

    pn_data_sync_parse_relationship(serial, event->data, out);
    apply_view(&out->relationship_class, event->class_name);
    if (0U != event->class_version) {
        out->relationship_class_version = event->class_version;
    }
    return PUBNUB_OK;
}

pubnub_res_t pubnub_subscribe_data_sync_membership(
    pubnub_context_t*                              ctx,
    const struct pubnub_subscribe_data_sync_event* event,
    pubnub_data_sync_membership_t*                 out)
{
    pubnub_serialization_provider_t* serial;

    if (NULL == ctx || NULL == event || NULL == out) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    if (!carries_resource(event,
                          PN_DS_KIND_BIT(PUBNUB_DATA_SYNC_RESOURCE_MEMBERSHIP))) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    serial = pn_context_serialization(ctx);
    if (NULL == serial) {
        return PUBNUB_ERR_SERIALIZATION;
    }

    pn_data_sync_parse_membership(serial, event->data, out);
    apply_view(&out->relationship_class, event->class_name);
    if (0U != event->class_version) {
        out->relationship_class_version = event->class_version;
    }
    return PUBNUB_OK;
}

#endif /* PUBNUB_ENABLE_SUBSCRIBE */
