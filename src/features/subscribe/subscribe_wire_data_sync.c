/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file subscribe_wire_data_sync.c
 * @brief Validation and decoding of Data Sync (type 5) subscribe payloads.
 *
 * Shared by the subscribe response parser, which drops events that do not
 * decode before any listener sees them, and by
 * pubnub_subscribe_event_data_sync(), which decodes delivered events.
 *
 * Version 1.0 payload:
 * @code
 * {"version": "1.0",
 *  "metadata": {"source": "data-sync",
 *               "event": "create" | "update" | "delete",
 *               "type": "entity" | "relationship" | "user" | "channel"
 *                       | "membership",
 *               "className": "...", "classVersion": 1, "classLevel": "..."},
 *  "data": {"id": "...", ...}}
 * @endcode
 */

#include "subscribe_wire_internal.h"

#if !PUBNUB_ENABLE_SUBSCRIBE
#error "subscribe_wire_data_sync.c requires PUBNUB_ENABLE_SUBSCRIBE=ON - " \
    "this translation unit has no meaning without the subscribe feature."
#endif

#include <string.h>

/** Presence and JSON type of an object member. */
typedef enum pn_ds_member {
    /** Absent, or JSON null. */
    PN_DS_MEMBER_ABSENT = 0,
    /** Present with the expected type. */
    PN_DS_MEMBER_PRESENT,
    /** Present with another type. */
    PN_DS_MEMBER_WRONG_TYPE
} pn_ds_member_t;

/** Wire name of an enum value. */
typedef struct pn_ds_name {
    const char* name;
    size_t      len;
    int         value;
} pn_ds_name_t;

/** Optional string member of create and update data, with its log reason. */
typedef struct pn_ds_text_field {
    const char* key;
    size_t      key_len;
    const char* reason;
} pn_ds_text_field_t;

static const pn_ds_name_t s_actions[] = {
    {"create", 6, (int)PUBNUB_DATA_SYNC_EVENT_CREATE},
    {"update", 6, (int)PUBNUB_DATA_SYNC_EVENT_UPDATE},
    {"delete", 6, (int)PUBNUB_DATA_SYNC_EVENT_DELETE},
};

static const pn_ds_name_t s_kinds[] = {
    {"entity",       6,  (int)PUBNUB_DATA_SYNC_RESOURCE_ENTITY      },
    {"relationship", 12, (int)PUBNUB_DATA_SYNC_RESOURCE_RELATIONSHIP},
    {"user",         4,  (int)PUBNUB_DATA_SYNC_RESOURCE_USER        },
    {"channel",      7,  (int)PUBNUB_DATA_SYNC_RESOURCE_CHANNEL     },
    {"membership",   10, (int)PUBNUB_DATA_SYNC_RESOURCE_MEMBERSHIP  },
};

static const pn_ds_text_field_t s_system_fields[] = {
    {"status",    6, "invalid status"   },
    {"createdAt", 9, "invalid createdAt"},
    {"updatedAt", 9, "invalid updatedAt"},
    {"eTag",      4, "invalid eTag"     },
    {"expiresAt", 9, "invalid expiresAt"},
};

/** Return non-zero when @p sv holds exactly the @p len bytes of @p lit. */
static int view_is(const pubnub_string_view_t sv, const char* lit, const size_t len)
{
    return sv.len == len && NULL != sv.ptr && 0 == memcmp(sv.ptr, lit, len);
}

/** Map @p sv through @p table; 0 (the UNKNOWN value) when not listed. */
static int lookup_name(const pn_ds_name_t*        table,
                       const size_t               count,
                       const pubnub_string_view_t sv)
{
    for (size_t i = 0; i < count; ++i) {
        if (view_is(sv, table[i].name, table[i].len)) {
            return table[i].value;
        }
    }
    return 0;
}

/** Read string member @p key; @p out is written only when PRESENT. */
static pn_ds_member_t read_string(pubnub_serialization_provider_t* serial,
                                  const pubnub_json_value_t*       obj,
                                  const char*                      key,
                                  const size_t                     key_len,
                                  pubnub_string_view_t*            out)
{
    const pubnub_json_value_t* node = serial->object_get(obj, key, key_len);
    const char*                ptr;
    size_t                     len = 0;

    if (NULL == node || PUBNUB_JSON_NULL == serial->value_type(node)) {
        return PN_DS_MEMBER_ABSENT;
    }
    ptr = serial->value_as_string(node, &len);
    if (NULL == ptr) {
        return PN_DS_MEMBER_WRONG_TYPE;
    }
    out->ptr = ptr;
    out->len = len;
    return PN_DS_MEMBER_PRESENT;
}

/** Read object member @p key; @p out is NULL unless PRESENT. */
static pn_ds_member_t read_object(pubnub_serialization_provider_t* serial,
                                  const pubnub_json_value_t*       obj,
                                  const char*                      key,
                                  const size_t                     key_len,
                                  const pubnub_json_value_t**      out)
{
    const pubnub_json_value_t* node = serial->object_get(obj, key, key_len);
    pubnub_json_type_t         type;

    *out = NULL;
    if (NULL == node) {
        return PN_DS_MEMBER_ABSENT;
    }
    type = serial->value_type(node);
    if (PUBNUB_JSON_NULL == type) {
        return PN_DS_MEMBER_ABSENT;
    }
    if (PUBNUB_JSON_OBJECT != type) {
        return PN_DS_MEMBER_WRONG_TYPE;
    }
    *out = node;
    return PN_DS_MEMBER_PRESENT;
}

/** Log why an event is not delivered and return @p outcome. */
static pn_data_sync_event_decode_t reject(pubnub_logger_provider_t* log,
                                          const pn_data_sync_event_decode_t outcome,
                                          const char* reason)
{
    (void)log;
    (void)reason;

    if (PN_DATA_SYNC_EVENT_UNSUPPORTED == outcome) {
        PUBNUB_LOG(
            log, PUBNUB_LOG_LEVEL_DEBUG, "Ignoring Data Sync event: %s", reason);
    } else {
        PUBNUB_LOG(log,
                   PUBNUB_LOG_LEVEL_WARNING,
                   "Dropping malformed Data Sync event: %s",
                   reason);
    }
    return outcome;
}

/**
 * @brief Read one linked-resource ID of a relationship or membership.
 *
 * The server always sends linked IDs. Create and update events without one
 * are malformed; delete events are still delivered with the view left
 * empty, so the identifying @c id is not lost.
 *
 * @return Non-zero when the event remains deliverable.
 */
static int read_link(pubnub_serialization_provider_t* serial,
                     pubnub_logger_provider_t*        log,
                     const pubnub_json_value_t*       data,
                     const char*                      key,
                     const size_t                     key_len,
                     const int                        is_delete,
                     pubnub_string_view_t*            out)
{
    (void)log;

    if (PN_DS_MEMBER_PRESENT == read_string(serial, data, key, key_len, out)) {
        return 1;
    }
    if (is_delete) {
        PUBNUB_LOG(log,
                   PUBNUB_LOG_LEVEL_WARNING,
                   "Data Sync delete event without a valid %s",
                   key);
        return 1;
    }
    PUBNUB_LOG(log,
               PUBNUB_LOG_LEVEL_WARNING,
               "Dropping malformed Data Sync event: invalid %s",
               key);
    return 0;
}

/** Read the linked IDs of relationships and memberships (others: no-op). */
static int read_links(pubnub_serialization_provider_t*    serial,
                      pubnub_logger_provider_t*           log,
                      const pubnub_json_value_t*          data,
                      const int                           is_delete,
                      pubnub_subscribe_data_sync_event_t* out)
{
    switch (out->resource_type) {
    case PUBNUB_DATA_SYNC_RESOURCE_RELATIONSHIP:
        return read_link(serial, log, data, "entityAId", 9, is_delete, &out->entity_a_id)
            && read_link(serial, log, data, "entityBId", 9, is_delete, &out->entity_b_id);
    case PUBNUB_DATA_SYNC_RESOURCE_MEMBERSHIP:
        return read_link(serial, log, data, "channelId", 9, is_delete, &out->channel_id)
            && read_link(serial, log, data, "userId", 6, is_delete, &out->user_id);
    default: return 1;
    }
}

/** Decode the @c metadata object into @p out. */
static pn_data_sync_event_decode_t
decode_metadata(pubnub_serialization_provider_t*    serial,
                pubnub_logger_provider_t*           log,
                const pubnub_json_value_t*          metadata,
                pubnub_subscribe_data_sync_event_t* out)
{
    const pubnub_json_value_t* node;
    pubnub_string_view_t       sv  = {NULL, 0};
    int                        num = 0;

    if (PN_DS_MEMBER_PRESENT != read_string(serial, metadata, "source", 6, &sv)) {
        return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "invalid source");
    }
    if (!view_is(sv, "data-sync", 9)) {
        return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "unexpected source");
    }

    if (PN_DS_MEMBER_PRESENT != read_string(serial, metadata, "event", 5, &sv)) {
        return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "invalid event");
    }
    out->event = (pubnub_data_sync_event_type_t)lookup_name(
        s_actions, sizeof(s_actions) / sizeof(s_actions[0]), sv);
    if (PUBNUB_DATA_SYNC_EVENT_UNKNOWN == out->event) {
        return reject(log, PN_DATA_SYNC_EVENT_UNSUPPORTED, "unsupported event");
    }

    if (PN_DS_MEMBER_PRESENT != read_string(serial, metadata, "type", 4, &sv)) {
        return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "invalid type");
    }
    out->resource_type = (pubnub_data_sync_resource_type_t)lookup_name(
        s_kinds, sizeof(s_kinds) / sizeof(s_kinds[0]), sv);
    if (PUBNUB_DATA_SYNC_RESOURCE_UNKNOWN == out->resource_type) {
        return reject(log, PN_DATA_SYNC_EVENT_UNSUPPORTED, "unsupported type");
    }

    if (PN_DS_MEMBER_WRONG_TYPE
        == read_string(serial, metadata, "className", 9, &out->class_name)) {
        return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "invalid className");
    }
    if (PN_DS_MEMBER_WRONG_TYPE
        == read_string(serial, metadata, "classLevel", 10, &out->class_level)) {
        return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "invalid classLevel");
    }

    node = serial->object_get(metadata, "classVersion", 12);
    if (NULL != node && PUBNUB_JSON_NULL != serial->value_type(node)) {
        if (PUBNUB_OK != serial->value_as_int(node, &num) || num < 0) {
            return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "invalid classVersion");
        }
        out->class_version = (uint32_t)num;
    }
    return PN_DATA_SYNC_EVENT_DECODED;
}

pn_data_sync_event_decode_t
pn_subscribe_data_sync_decode(pubnub_serialization_provider_t*    serial,
                              pubnub_logger_provider_t*           log,
                              const pubnub_json_value_t*          payload,
                              pubnub_subscribe_data_sync_event_t* out)
{
    const pubnub_json_value_t*  metadata = NULL;
    const pubnub_json_value_t*  data     = NULL;
    pubnub_string_view_t        version  = {NULL, 0};
    pn_ds_member_t              member;
    pn_data_sync_event_decode_t rc;

    memset(out, 0, sizeof(*out));

    if (NULL == serial || NULL == serial->object_get || NULL == serial->value_type
        || NULL == serial->value_as_string || NULL == serial->value_as_int) {
        return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "serializer lacks readers");
    }
    if (NULL == payload || PUBNUB_JSON_OBJECT != serial->value_type(payload)) {
        return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "payload is not an object");
    }

    member = read_string(serial, payload, "version", 7, &version);
    if (PN_DS_MEMBER_WRONG_TYPE == member) {
        return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "invalid version");
    }
    if (PN_DS_MEMBER_ABSENT == member) {
        return reject(log, PN_DATA_SYNC_EVENT_UNSUPPORTED, "no version");
    }
    if (!view_is(version, "1.0", 3)) {
        return reject(log, PN_DATA_SYNC_EVENT_UNSUPPORTED, "unsupported version");
    }

    if (PN_DS_MEMBER_PRESENT
        != read_object(serial, payload, "metadata", 8, &metadata)) {
        return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "invalid metadata");
    }
    rc = decode_metadata(serial, log, metadata, out);
    if (PN_DATA_SYNC_EVENT_DECODED != rc) {
        return rc;
    }

    if (PN_DS_MEMBER_PRESENT != read_object(serial, payload, "data", 4, &data)) {
        return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "invalid data");
    }
    out->data = data;

    if (PN_DS_MEMBER_PRESENT != read_string(serial, data, "id", 2, &out->id)) {
        return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "invalid id");
    }

    if (PUBNUB_DATA_SYNC_EVENT_DELETE == out->event) {
        if (PN_DS_MEMBER_WRONG_TYPE
            == read_string(serial, data, "deletedAt", 9, &out->deleted_at)) {
            return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "invalid deletedAt");
        }
        (void)read_links(serial, log, data, 1, out);
        return PN_DATA_SYNC_EVENT_DECODED;
    }

    for (size_t i = 0; i < sizeof(s_system_fields) / sizeof(s_system_fields[0]);
         ++i) {
        pubnub_string_view_t ignored = {NULL, 0};
        if (PN_DS_MEMBER_WRONG_TYPE
            == read_string(serial,
                           data,
                           s_system_fields[i].key,
                           s_system_fields[i].key_len,
                           &ignored)) {
            return reject(
                log, PN_DATA_SYNC_EVENT_MALFORMED, s_system_fields[i].reason);
        }
    }
    if (PN_DS_MEMBER_WRONG_TYPE
        == read_object(serial, data, "payload", 7, &out->payload)) {
        return reject(log, PN_DATA_SYNC_EVENT_MALFORMED, "invalid payload");
    }
    if (!read_links(serial, log, data, 0, out)) {
        return PN_DATA_SYNC_EVENT_MALFORMED;
    }
    return PN_DATA_SYNC_EVENT_DECODED;
}
