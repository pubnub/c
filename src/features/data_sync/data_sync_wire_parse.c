/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "data_sync_internal.h"

#include <string.h>

/** Read string member @p key of @p obj into @p out (untouched otherwise). */
static void read_view(const pubnub_serialization_provider_t* serial,
                      const pubnub_json_value_t*             obj,
                      const char*                            key,
                      const size_t                           key_len,
                      pubnub_string_view_t*                  out)
{
    const pubnub_json_value_t* node = serial->object_get(obj, key, key_len);
    if (NULL != node) {
        size_t      len = 0;
        const char* ptr = serial->value_as_string(node, &len);
        if (NULL != ptr) {
            out->ptr = ptr;
            out->len = len;
        }
    }
}

/** Read a non-negative integer member; 0 when absent or not an integer. */
static uint32_t read_u32(const pubnub_serialization_provider_t* serial,
                         const pubnub_json_value_t*             obj,
                         const char*                            key,
                         const size_t                           key_len)
{
    const pubnub_json_value_t* node = serial->object_get(obj, key, key_len);
    int                        v    = 0;

    if (NULL == node || NULL == serial->value_as_int
        || PUBNUB_OK != serial->value_as_int(node, &v) || v < 0) {
        return 0U;
    }
    return (uint32_t)v;
}

/** Borrow the @c payload member; NULL when absent or JSON null. */
static const pubnub_json_value_t*
read_payload(const pubnub_serialization_provider_t* serial,
             const pubnub_json_value_t*             obj)
{
    const pubnub_json_value_t* node = serial->object_get(obj, "payload", 7);
    if (NULL != node && NULL != serial->value_type
        && PUBNUB_JSON_NULL == serial->value_type(node)) {
        return NULL;
    }
    return node;
}

/** Return non-zero when @p serial can walk objects and read strings. */
static int can_read(const pubnub_serialization_provider_t* serial)
{
    return NULL != serial && NULL != serial->object_get
        && NULL != serial->value_as_string;
}

void pn_data_sync_parse_entity(pubnub_serialization_provider_t* serial,
                               const pubnub_json_value_t*       node,
                               pubnub_data_sync_entity_t*       out)
{
    if (NULL == out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (NULL == node || !can_read(serial)) {
        return;
    }
    read_view(serial, node, "id", 2, &out->id);
    read_view(serial, node, "status", 6, &out->status);
    read_view(serial, node, "entityClass", 11, &out->entity_class);
    read_view(serial, node, "entityClassLevel", 16, &out->entity_class_level);
    read_view(serial, node, "entityClassExtendsRef", 21, &out->entity_class_extends_ref);
    read_view(serial, node, "createdAt", 9, &out->created_at);
    read_view(serial, node, "updatedAt", 9, &out->updated_at);
    read_view(serial, node, "eTag", 4, &out->etag);
    read_view(serial, node, "expiresAt", 9, &out->expires_at);
    out->entity_class_version = read_u32(serial, node, "entityClassVersion", 18);
    out->payload = read_payload(serial, node);
}

void pn_data_sync_parse_relationship(pubnub_serialization_provider_t* serial,
                                     const pubnub_json_value_t*       node,
                                     pubnub_data_sync_relationship_t* out)
{
    if (NULL == out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (NULL == node || !can_read(serial)) {
        return;
    }
    read_view(serial, node, "id", 2, &out->id);
    read_view(serial, node, "entityAId", 9, &out->entity_a_id);
    read_view(serial, node, "entityBId", 9, &out->entity_b_id);
    read_view(serial, node, "status", 6, &out->status);
    read_view(serial, node, "relationshipClass", 17, &out->relationship_class);
    read_view(serial, node, "createdAt", 9, &out->created_at);
    read_view(serial, node, "updatedAt", 9, &out->updated_at);
    read_view(serial, node, "eTag", 4, &out->etag);
    read_view(serial, node, "expiresAt", 9, &out->expires_at);
    out->relationship_class_version =
        read_u32(serial, node, "relationshipClassVersion", 24);
    out->payload = read_payload(serial, node);
}

void pn_data_sync_parse_membership(pubnub_serialization_provider_t* serial,
                                   const pubnub_json_value_t*       node,
                                   pubnub_data_sync_membership_t*   out)
{
    if (NULL == out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (NULL == node || !can_read(serial)) {
        return;
    }
    read_view(serial, node, "id", 2, &out->id);
    read_view(serial, node, "channelId", 9, &out->channel_id);
    read_view(serial, node, "userId", 6, &out->user_id);
    read_view(serial, node, "status", 6, &out->status);
    read_view(serial, node, "relationshipClass", 17, &out->relationship_class);
    read_view(serial, node, "createdAt", 9, &out->created_at);
    read_view(serial, node, "updatedAt", 9, &out->updated_at);
    read_view(serial, node, "eTag", 4, &out->etag);
    read_view(serial, node, "expiresAt", 9, &out->expires_at);
    out->relationship_class_version =
        read_u32(serial, node, "relationshipClassVersion", 24);
    out->payload = read_payload(serial, node);
}

pubnub_json_value_t* pn_data_sync_data_member(pubnub_serialization_provider_t* serial,
                                              const pubnub_json_value_t* tree,
                                              const pubnub_json_type_t   type)
{
    pubnub_json_value_t* data;

    if (NULL == tree || NULL == serial || NULL == serial->object_get
        || NULL == serial->value_type) {
        return NULL;
    }
    data = serial->object_get(tree, "data", 4);
    return (NULL != data && type == serial->value_type(data)) ? data : NULL;
}

void pn_data_sync_parse_page(pubnub_serialization_provider_t* serial,
                             const pubnub_json_value_t*       tree,
                             pubnub_data_sync_page_t*         out)
{
    const pubnub_json_value_t* data;
    const pubnub_json_value_t* meta;
    const pubnub_json_value_t* links;

    if (NULL == out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (NULL == tree || !can_read(serial)) {
        return;
    }

    data = pn_data_sync_data_member(serial, tree, PUBNUB_JSON_ARRAY);
    if (NULL != data && NULL != serial->array_size) {
        const size_t n = serial->array_size(data);
        out->count     = (n > (size_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)n;
    }

    meta = serial->object_get(tree, "meta", 4);
    if (NULL != meta) {
        const pubnub_json_value_t* has_next =
            serial->object_get(meta, "has_next", 8);
        int truthy = 0;

        read_view(serial, meta, "next_cursor", 11, &out->next_cursor);
        out->limit = read_u32(serial, meta, "limit", 5);
        if (NULL != has_next && NULL != serial->value_as_bool
            && PUBNUB_OK == serial->value_as_bool(has_next, &truthy)) {
            out->has_next = (uint8_t)(0 != truthy);
        }
    }

    links = serial->object_get(tree, "links", 5);
    if (NULL != links) {
        read_view(serial, links, "self", 4, &out->self_link);
        read_view(serial, links, "next", 4, &out->next_link);
    }
}
