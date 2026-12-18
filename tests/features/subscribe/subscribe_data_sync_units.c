/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file subscribe_data_sync_units.c
 * @brief Unit tests for Data Sync (type 5) subscribe events.
 *
 * Covers the shared decoder (every resource kind and action, minimal and
 * projection-limited payloads, unsupported and malformed events with
 * their log levels), the response-parser gate that drops undecodable
 * events while keeping their neighbors, and the public
 * pubnub_subscribe_event_data_sync() accessor. Fixtures follow the Go
 * SDK's Data Sync subscribe tests.
 */

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* cmocka must come after the std headers. */
#include <cmocka.h>

#include "pubnub/client.h"
#include "pubnub/error.h"
#include "pubnub/features/subscribe.h"
#include "pubnub/features/subscribe_types.h"
#include "pubnub/providers/allocator.h"
#include "pubnub/providers/logger.h"
#include "pubnub/providers/serialization.h"
#include "pubnub/providers/transport.h"
#include "pubnub/providers/transport_types.h"

#include "features/subscribe/subscribe_wire_internal.h"

extern pubnub_serialization_provider_t* pn_serialization_default(void);

/* ------------------------------------------------------------------ */
/* Fixtures                                                            */
/* ------------------------------------------------------------------ */

/** Version 1.0 event with source "data-sync"; @p meta and @p data are the
 *  remaining members of the metadata and data objects. */
#define DS_EVENT(meta, data)                                            \
    "{\"version\":\"1.0\",\"metadata\":{\"source\":\"data-sync\"," meta \
    "},\"data\":{" data "}}"

static const char k_entity_create[] =
    DS_EVENT("\"event\":\"create\",\"type\":\"entity\","
             "\"className\":\"user:adminUser:\",\"classVersion\":1",
             "\"id\":\"i789\",\"updatedAt\":\"2021-01-01T00:00:00.000Z\","
             "\"createdAt\":\"2021-01-01T00:00:00.000Z\",\"eTag\":\"1\","
             "\"status\":\"active\",\"expiresAt\":\"2021-01-01T00:00:00.000Z\","
             "\"payload\":{\"name\":\"Adam\",\"email\":\"adam@malpa.com\"}");

static const char k_relationship_update[] = DS_EVENT(
    "\"event\":\"update\",\"type\":\"relationship\","
    "\"className\":\"membership\",\"classVersion\":2",
    "\"id\":\"r-123\",\"entityAId\":\"channel-1\",\"entityBId\":\"user-1\","
    "\"status\":\"active\",\"createdAt\":\"2021-01-01T00:00:00.000Z\","
    "\"updatedAt\":\"2021-01-02T00:00:00.000Z\",\"eTag\":\"2\","
    "\"payload\":{\"role\":\"admin\"}");

static const char k_user_create[] = DS_EVENT(
    "\"event\":\"create\",\"type\":\"user\",\"className\":\"User\","
    "\"classLevel\":\"Global\",\"classVersion\":1",
    "\"id\":\"user-alice\",\"updatedAt\":\"2026-07-03T09:15:00Z\","
    "\"createdAt\":\"2026-07-03T09:15:00Z\",\"eTag\":\"1\","
    "\"status\":\"active\",\"payload\":{\"email\":\"alice@acme.test\"}");

static const char k_channel_update[] = DS_EVENT(
    "\"event\":\"update\",\"type\":\"channel\",\"className\":\"LiveSale\","
    "\"classLevel\":\"SubKey\",\"classVersion\":2",
    "\"id\":\"channel-summer-sale\",\"status\":\"live\","
    "\"createdAt\":\"2026-07-03T09:15:00Z\","
    "\"updatedAt\":\"2026-07-03T10:00:00Z\",\"eTag\":\"2\","
    "\"payload\":{\"name\":\"Summer Sale\"}");

static const char k_membership_create[] =
    DS_EVENT("\"event\":\"create\",\"type\":\"membership\","
             "\"className\":\"Membership\",\"classLevel\":\"Global\","
             "\"classVersion\":1",
             "\"id\":\"membership-alice-sale\",\"status\":\"active\","
             "\"eTag\":\"d4e5f6\",\"createdAt\":\"2026-07-03T09:15:00Z\","
             "\"updatedAt\":\"2026-07-03T09:15:00Z\","
             "\"channelId\":\"channel-summer-sale\",\"userId\":\"user-alice\","
             "\"payload\":{\"role\":\"viewer\"}");

static const char k_membership_delete[] = DS_EVENT(
    "\"event\":\"delete\",\"type\":\"membership\","
    "\"className\":\"Membership\",\"classLevel\":\"Global\","
    "\"classVersion\":1",
    "\"id\":\"membership-alice-sale\",\"deletedAt\":\"2026-07-03T09:20:00Z\","
    "\"channelId\":\"channel-summer-sale\",\"userId\":\"user-alice\"");

static const char k_relationship_delete[] =
    DS_EVENT("\"event\":\"delete\",\"type\":\"relationship\","
             "\"className\":\"membership\",\"classLevel\":\"SubKey\","
             "\"classVersion\":2",
             "\"id\":\"r-123\",\"deletedAt\":\"2026-11-24T11:46:23.078443Z\","
             "\"entityAId\":\"channel-1\",\"entityBId\":\"user-1\"");

/* ------------------------------------------------------------------ */
/* Log capture                                                         */
/* ------------------------------------------------------------------ */

#define MAX_LOGS 8
#define LOG_CAP  256

/** Marker placed in malformed fields; it must never reach a log line. */
#define LEAK_MARKER "LEAK-7f3a"

typedef struct logged {
    pubnub_log_level_t level;
    char               message[LOG_CAP];
} logged_t;

static logged_t s_logs[MAX_LOGS];
static int      s_log_count;

static void capture_log(struct pubnub_logger_provider* self,
                        const pubnub_log_entry_t*      entry)
{
    (void)self;
    if (PUBNUB_LOG_ENTRY_TEXT != entry->type || MAX_LOGS <= s_log_count) {
        return;
    }
    s_logs[s_log_count].level = entry->level;
    snprintf(s_logs[s_log_count].message,
             LOG_CAP,
             "%s",
             ((const pubnub_log_entry_text_t*)entry)->message);
    s_log_count++;
}

static void capture_set_level(struct pubnub_logger_provider* self,
                              pubnub_log_level_t             min_level)
{
    (void)self;
    (void)min_level;
}

static pubnub_logger_provider_t s_logger = {
    .log       = capture_log,
    .set_level = capture_set_level,
};

static void reset_logs(void)
{
    memset(s_logs, 0, sizeof(s_logs));
    s_log_count = 0;
}

/** Non-zero when log lines of @p level are compiled in. */
static int logs_on(const pubnub_log_level_t level)
{
#if PUBNUB_CFG_MAX_LOG_MESSAGE_SIZE > 0
    return PUBNUB_LOG_LEVEL_ENABLED(level);
#else
    (void)level;
    return 0;
#endif
}

/**
 * Assert that @p expected_count lines were captured, all at @p level and
 * none echoing LEAK_MARKER. When @p level is compiled out nothing may be
 * captured, which also proves no other level was used.
 */
static void assert_logs(const int expected_count, const pubnub_log_level_t level)
{
    for (int i = 0; i < s_log_count; ++i) {
        assert_int_equal(level, s_logs[i].level);
        assert_null(strstr(s_logs[i].message, LEAK_MARKER));
    }
    assert_int_equal(logs_on(level) ? expected_count : 0, s_log_count);
}

/** Number of captured lines at @p level. */
static int count_logs(const pubnub_log_level_t level)
{
    int n = 0;
    for (int i = 0; i < s_log_count; ++i) {
        n += (level == s_logs[i].level) ? 1 : 0;
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

typedef struct decoded {
    pubnub_json_value_t*               tree;
    pubnub_subscribe_data_sync_event_t ev;
    pn_data_sync_event_decode_t        rc;
} decoded_t;

/**
 * Decode @p payload_json as the "d" node of an event. The JSON is wrapped
 * in an object first so non-object payloads parse with every provider.
 */
static void decode(const char* payload_json, decoded_t* out)
{
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    const size_t                     cap    = strlen(payload_json) + 8;
    char*                            body   = (char*)malloc(cap);

    assert_non_null(serial);
    assert_non_null(body);
    snprintf(body, cap, "{\"d\":%s}", payload_json);
    out->tree = serial->parse(serial, (const uint8_t*)body, strlen(body));
    free(body);
    assert_non_null(out->tree);

    reset_logs();
    out->rc = pn_subscribe_data_sync_decode(
        serial, &s_logger, serial->object_get(out->tree, "d", 1), &out->ev);
}

static void release(decoded_t* d)
{
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    serial->value_destroy(serial, d->tree);
    d->tree = NULL;
}

static void assert_view(const pubnub_string_view_t sv, const char* expected)
{
    const size_t len = strlen(expected);
    assert_int_equal(len, sv.len);
    if (len > 0) {
        assert_non_null(sv.ptr);
        assert_memory_equal(expected, sv.ptr, len);
    }
}

/** Assert string member @p key of @p obj equals @p expected. */
static void assert_member(const pubnub_json_value_t* obj,
                          const char*                key,
                          const char*                expected)
{
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    const pubnub_json_value_t*       node;
    const char*                      ptr;
    size_t                           len = 0;

    assert_non_null(obj);
    node = serial->object_get(obj, key, strlen(key));
    assert_non_null(node);
    ptr = serial->value_as_string(node, &len);
    assert_non_null(ptr);
    assert_int_equal(strlen(expected), len);
    assert_memory_equal(expected, ptr, len);
}

static void assert_no_links(const pubnub_subscribe_data_sync_event_t* ev)
{
    assert_int_equal(0, ev->entity_a_id.len);
    assert_int_equal(0, ev->entity_b_id.len);
    assert_int_equal(0, ev->channel_id.len);
    assert_int_equal(0, ev->user_id.len);
}

/* ------------------------------------------------------------------ */
/* Decoder: supported events                                           */
/* ------------------------------------------------------------------ */

static void test_decode_entity_create(void** state)
{
    (void)state;
    decoded_t d;
    decode(k_entity_create, &d);

    assert_int_equal(PN_DATA_SYNC_EVENT_DECODED, d.rc);
    assert_int_equal(PUBNUB_DATA_SYNC_EVENT_CREATE, d.ev.event);
    assert_int_equal(PUBNUB_DATA_SYNC_RESOURCE_ENTITY, d.ev.resource_type);
    assert_view(d.ev.class_name, "user:adminUser:");
    assert_int_equal(1, d.ev.class_version);
    assert_view(d.ev.class_level, "");
    assert_view(d.ev.id, "i789");
    assert_view(d.ev.deleted_at, "");
    assert_no_links(&d.ev);
    assert_non_null(d.ev.data);
    assert_member(d.ev.data, "eTag", "1");
    assert_member(d.ev.payload, "name", "Adam");
    assert_member(d.ev.payload, "email", "adam@malpa.com");
    /* Delivery fields are the caller's to fill. */
    assert_int_equal(0, d.ev.channel.len);
    assert_int_equal(0, d.ev.subscription.len);
    assert_int_equal(0, d.ev.timetoken.len);
    assert_logs(0, PUBNUB_LOG_LEVEL_WARNING);
    release(&d);
}

static void test_decode_relationship_update(void** state)
{
    (void)state;
    decoded_t d;
    decode(k_relationship_update, &d);

    assert_int_equal(PN_DATA_SYNC_EVENT_DECODED, d.rc);
    assert_int_equal(PUBNUB_DATA_SYNC_EVENT_UPDATE, d.ev.event);
    assert_int_equal(PUBNUB_DATA_SYNC_RESOURCE_RELATIONSHIP, d.ev.resource_type);
    assert_view(d.ev.class_name, "membership");
    assert_int_equal(2, d.ev.class_version);
    assert_view(d.ev.id, "r-123");
    assert_view(d.ev.entity_a_id, "channel-1");
    assert_view(d.ev.entity_b_id, "user-1");
    assert_view(d.ev.channel_id, "");
    assert_view(d.ev.user_id, "");
    assert_member(d.ev.payload, "role", "admin");
    release(&d);
}

static void test_decode_user_create(void** state)
{
    (void)state;
    decoded_t d;
    decode(k_user_create, &d);

    assert_int_equal(PN_DATA_SYNC_EVENT_DECODED, d.rc);
    assert_int_equal(PUBNUB_DATA_SYNC_EVENT_CREATE, d.ev.event);
    assert_int_equal(PUBNUB_DATA_SYNC_RESOURCE_USER, d.ev.resource_type);
    assert_view(d.ev.class_name, "User");
    assert_view(d.ev.class_level, "Global");
    assert_int_equal(1, d.ev.class_version);
    assert_view(d.ev.id, "user-alice");
    assert_no_links(&d.ev);
    assert_member(d.ev.payload, "email", "alice@acme.test");
    release(&d);
}

static void test_decode_channel_update(void** state)
{
    (void)state;
    decoded_t d;
    decode(k_channel_update, &d);

    assert_int_equal(PN_DATA_SYNC_EVENT_DECODED, d.rc);
    assert_int_equal(PUBNUB_DATA_SYNC_EVENT_UPDATE, d.ev.event);
    assert_int_equal(PUBNUB_DATA_SYNC_RESOURCE_CHANNEL, d.ev.resource_type);
    assert_view(d.ev.class_name, "LiveSale");
    assert_view(d.ev.class_level, "SubKey");
    assert_int_equal(2, d.ev.class_version);
    assert_view(d.ev.id, "channel-summer-sale");
    assert_member(d.ev.payload, "name", "Summer Sale");
    release(&d);
}

static void test_decode_membership_create(void** state)
{
    (void)state;
    decoded_t d;
    decode(k_membership_create, &d);

    assert_int_equal(PN_DATA_SYNC_EVENT_DECODED, d.rc);
    assert_int_equal(PUBNUB_DATA_SYNC_EVENT_CREATE, d.ev.event);
    assert_int_equal(PUBNUB_DATA_SYNC_RESOURCE_MEMBERSHIP, d.ev.resource_type);
    assert_view(d.ev.class_name, "Membership");
    assert_view(d.ev.class_level, "Global");
    assert_view(d.ev.id, "membership-alice-sale");
    assert_view(d.ev.channel_id, "channel-summer-sale");
    assert_view(d.ev.user_id, "user-alice");
    assert_view(d.ev.entity_a_id, "");
    assert_view(d.ev.entity_b_id, "");
    assert_member(d.ev.payload, "role", "viewer");
    release(&d);
}

static void test_decode_membership_delete(void** state)
{
    (void)state;
    decoded_t d;
    decode(k_membership_delete, &d);

    assert_int_equal(PN_DATA_SYNC_EVENT_DECODED, d.rc);
    assert_int_equal(PUBNUB_DATA_SYNC_EVENT_DELETE, d.ev.event);
    assert_int_equal(PUBNUB_DATA_SYNC_RESOURCE_MEMBERSHIP, d.ev.resource_type);
    assert_view(d.ev.id, "membership-alice-sale");
    assert_view(d.ev.deleted_at, "2026-07-03T09:20:00Z");
    assert_view(d.ev.channel_id, "channel-summer-sale");
    assert_view(d.ev.user_id, "user-alice");
    assert_view(d.ev.entity_a_id, "");
    assert_null(d.ev.payload);
    assert_non_null(d.ev.data);
    assert_logs(0, PUBNUB_LOG_LEVEL_WARNING);
    release(&d);
}

static void test_decode_relationship_delete(void** state)
{
    (void)state;
    decoded_t d;
    decode(k_relationship_delete, &d);

    assert_int_equal(PN_DATA_SYNC_EVENT_DECODED, d.rc);
    assert_int_equal(PUBNUB_DATA_SYNC_EVENT_DELETE, d.ev.event);
    assert_int_equal(PUBNUB_DATA_SYNC_RESOURCE_RELATIONSHIP, d.ev.resource_type);
    assert_view(d.ev.class_name, "membership");
    assert_view(d.ev.class_level, "SubKey");
    assert_int_equal(2, d.ev.class_version);
    assert_view(d.ev.id, "r-123");
    assert_view(d.ev.deleted_at, "2026-11-24T11:46:23.078443Z");
    assert_view(d.ev.entity_a_id, "channel-1");
    assert_view(d.ev.entity_b_id, "user-1");
    assert_view(d.ev.channel_id, "");
    assert_view(d.ev.user_id, "");
    assert_null(d.ev.payload);
    assert_logs(0, PUBNUB_LOG_LEVEL_WARNING);
    release(&d);
}

/* Every resource kind with every action: identifiers, links and payload
 * presence follow the action. */
static void test_decode_every_kind_and_action(void** state)
{
    (void)state;

    static const char rel_links[] =
        ",\"entityAId\":\"a-1\",\"entityBId\":\"b-1\"";
    static const char mem_links[] = ",\"channelId\":\"c-1\",\"userId\":\"u-1\"";
    static const char create_fields[] =
        ",\"status\":\"active\",\"payload\":{\"k\":\"v\"}";
    static const char update_fields[] =
        ",\"eTag\":\"2\",\"payload\":{\"k\":\"v\"}";
    static const char delete_fields[] =
        ",\"deletedAt\":\"2026-01-01T00:00:00Z\"";

    static const struct {
        const char*                      type;
        pubnub_data_sync_resource_type_t kind;
        const char*                      links;
    } kinds[] = {
        {"entity",       PUBNUB_DATA_SYNC_RESOURCE_ENTITY,       ""       },
        {"relationship", PUBNUB_DATA_SYNC_RESOURCE_RELATIONSHIP, rel_links},
        {"user",         PUBNUB_DATA_SYNC_RESOURCE_USER,         ""       },
        {"channel",      PUBNUB_DATA_SYNC_RESOURCE_CHANNEL,      ""       },
        {"membership",   PUBNUB_DATA_SYNC_RESOURCE_MEMBERSHIP,   mem_links},
    };

    static const struct {
        const char*                   name;
        pubnub_data_sync_event_type_t action;
        const char*                   fields;
    } actions[] = {
        {"create", PUBNUB_DATA_SYNC_EVENT_CREATE, create_fields},
        {"update", PUBNUB_DATA_SYNC_EVENT_UPDATE, update_fields},
        {"delete", PUBNUB_DATA_SYNC_EVENT_DELETE, delete_fields},
    };

    for (size_t k = 0; k < sizeof(kinds) / sizeof(kinds[0]); ++k) {
        for (size_t a = 0; a < sizeof(actions) / sizeof(actions[0]); ++a) {
            char      json[512];
            decoded_t d;

            snprintf(json,
                     sizeof(json),
                     "{\"version\":\"1.0\",\"metadata\":{\"source\":"
                     "\"data-sync\",\"event\":\"%s\",\"type\":\"%s\","
                     "\"className\":\"C\",\"classVersion\":3},"
                     "\"data\":{\"id\":\"id-1\"%s%s}}",
                     actions[a].name,
                     kinds[k].type,
                     kinds[k].links,
                     actions[a].fields);
            decode(json, &d);

            if (PN_DATA_SYNC_EVENT_DECODED != d.rc) {
                fail_msg(
                    "%s %s: outcome %d", actions[a].name, kinds[k].type, (int)d.rc);
            }
            assert_int_equal(actions[a].action, d.ev.event);
            assert_int_equal(kinds[k].kind, d.ev.resource_type);
            assert_view(d.ev.class_name, "C");
            assert_int_equal(3, d.ev.class_version);
            assert_view(d.ev.id, "id-1");
            assert_view(d.ev.entity_a_id,
                        PUBNUB_DATA_SYNC_RESOURCE_RELATIONSHIP == kinds[k].kind
                            ? "a-1"
                            : "");
            assert_view(d.ev.entity_b_id,
                        PUBNUB_DATA_SYNC_RESOURCE_RELATIONSHIP == kinds[k].kind
                            ? "b-1"
                            : "");
            assert_view(d.ev.channel_id,
                        PUBNUB_DATA_SYNC_RESOURCE_MEMBERSHIP == kinds[k].kind
                            ? "c-1"
                            : "");
            assert_view(d.ev.user_id,
                        PUBNUB_DATA_SYNC_RESOURCE_MEMBERSHIP == kinds[k].kind
                            ? "u-1"
                            : "");
            if (PUBNUB_DATA_SYNC_EVENT_DELETE == actions[a].action) {
                assert_view(d.ev.deleted_at, "2026-01-01T00:00:00Z");
                assert_null(d.ev.payload);
            } else {
                assert_view(d.ev.deleted_at, "");
                assert_member(d.ev.payload, "k", "v");
            }
            assert_logs(0, PUBNUB_LOG_LEVEL_WARNING);
            release(&d);
        }
    }
}

/* A delete event carrying only the identifier decodes; everything optional
 * is empty. */
static void test_decode_minimal_delete(void** state)
{
    (void)state;
    decoded_t d;
    decode(DS_EVENT("\"event\":\"delete\",\"type\":\"entity\"", "\"id\":\"x\""), &d);

    assert_int_equal(PN_DATA_SYNC_EVENT_DECODED, d.rc);
    assert_int_equal(PUBNUB_DATA_SYNC_EVENT_DELETE, d.ev.event);
    assert_int_equal(PUBNUB_DATA_SYNC_RESOURCE_ENTITY, d.ev.resource_type);
    assert_view(d.ev.id, "x");
    assert_view(d.ev.class_name, "");
    assert_view(d.ev.class_level, "");
    assert_int_equal(0, d.ev.class_version);
    assert_view(d.ev.deleted_at, "");
    assert_no_links(&d.ev);
    assert_null(d.ev.payload);
    assert_logs(0, PUBNUB_LOG_LEVEL_WARNING);
    release(&d);
}

/* The server always sends linked IDs, so a delete without one is still
 * delivered (its id matters most) and each gap is logged once. */
static void test_decode_delete_with_invalid_links_is_delivered(void** state)
{
    (void)state;

    static const char rel_b_only[] = "\"id\":\"r-1\",\"entityBId\":\"user-1\"";
    static const char rel_b_bad[] =
        "\"id\":\"r-1\",\"entityAId\":\"channel-1\",\"entityBId\":7";
    static const char rel_none[] = "\"id\":\"r-1\"";
    static const char mem_user_only[] =
        "\"id\":\"m-1\",\"userId\":\"user-alice\"";
    static const char mem_user_bad[] =
        "\"id\":\"m-1\",\"channelId\":\"channel-summer-sale\",\"userId\":true";

    static const struct {
        const char* type;
        const char* data;
        const char* entity_a;
        const char* entity_b;
        const char* channel;
        const char* user;
        int         warnings;
    } cases[] = {
        {"relationship", rel_b_only,    "",          "user-1", "",                    "",           1},
        {"relationship", rel_b_bad,     "channel-1", "",       "",                    "",           1},
        {"relationship", rel_none,      "",          "",       "",                    "",           2},
        {"membership",   mem_user_only, "",          "",       "",                    "user-alice", 1},
        {"membership",   mem_user_bad,  "",          "",       "channel-summer-sale", "",           1},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        char      json[384];
        decoded_t d;

        snprintf(json,
                 sizeof(json),
                 "{\"version\":\"1.0\",\"metadata\":{\"source\":\"data-sync\","
                 "\"event\":\"delete\",\"type\":\"%s\",\"className\":"
                 "\"Membership\",\"classVersion\":1},\"data\":{%s}}",
                 cases[i].type,
                 cases[i].data);
        decode(json, &d);

        if (PN_DATA_SYNC_EVENT_DECODED != d.rc) {
            fail_msg("case %u: outcome %d", (unsigned)i, (int)d.rc);
        }
        assert_int_equal(PUBNUB_DATA_SYNC_EVENT_DELETE, d.ev.event);
        assert_true(0 < d.ev.id.len);
        assert_view(d.ev.entity_a_id, cases[i].entity_a);
        assert_view(d.ev.entity_b_id, cases[i].entity_b);
        assert_view(d.ev.channel_id, cases[i].channel);
        assert_view(d.ev.user_id, cases[i].user);
        assert_logs(cases[i].warnings, PUBNUB_LOG_LEVEL_WARNING);
        release(&d);
    }
}

/* A projection publishes a subset of the payload and may omit system
 * fields; the payload node is exposed exactly as received. */
static void test_decode_projection_payload_preserved(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    decoded_t                        d;
    decode(DS_EVENT("\"event\":\"update\",\"type\":\"user\",\"className\":"
                    "\"User\",\"classLevel\":\"Global\",\"classVersion\":1",
                    "\"id\":\"user-alice\",\"payload\":{\"name\":\"Alice\","
                    "\"nested\":{\"tier\":\"gold\"}}"),
           &d);

    assert_int_equal(PN_DATA_SYNC_EVENT_DECODED, d.rc);
    assert_member(d.ev.payload, "name", "Alice");
    assert_null(serial->object_get(d.ev.payload, "email", 5));
    assert_member(serial->object_get(d.ev.payload, "nested", 6), "tier", "gold");
    assert_null(serial->object_get(d.ev.data, "status", 6));
    assert_null(serial->object_get(d.ev.data, "eTag", 4));
    release(&d);
}

/* JSON null reads as absent for optional members. */
static void test_decode_null_optionals_are_absent(void** state)
{
    (void)state;
    decoded_t d;
    decode(
        DS_EVENT("\"event\":\"create\",\"type\":\"entity\",\"className\":null,"
                 "\"classLevel\":null,\"classVersion\":null",
                 "\"id\":\"e-1\",\"status\":null,\"createdAt\":null,"
                 "\"updatedAt\":null,\"eTag\":null,\"expiresAt\":null,"
                 "\"payload\":null"),
        &d);

    assert_int_equal(PN_DATA_SYNC_EVENT_DECODED, d.rc);
    assert_view(d.ev.class_name, "");
    assert_view(d.ev.class_level, "");
    assert_int_equal(0, d.ev.class_version);
    assert_null(d.ev.payload);
    assert_logs(0, PUBNUB_LOG_LEVEL_WARNING);
    release(&d);
}

/* ------------------------------------------------------------------ */
/* Decoder: unsupported and malformed events                          */
/* ------------------------------------------------------------------ */

/* Events from a newer schema are well-formed but not understood: ignored
 * with a debug line, never a warning. */
static void test_decode_unsupported_events_ignored(void** state)
{
    (void)state;
    static const char* const cases[] = {
        "{\"metadata\":{\"source\":\"data-sync\",\"event\":\"create\","
        "\"type\":\"entity\"},\"data\":{\"id\":\"i789\"}}",
        "{\"version\":null,\"metadata\":{},\"data\":{}}",
        "{\"version\":\"3.0\",\"metadata\":{\"source\":\"data-sync\","
        "\"event\":\"create\",\"type\":\"entity\"},\"data\":{\"id\":\"i789\"}}",
        "{\"version\":\"1.0." LEAK_MARKER "\"}",
        DS_EVENT("\"event\":\"" LEAK_MARKER "\",\"type\":\"entity\"", "\"id\":\"x\""),
        DS_EVENT("\"event\":\"create\",\"type\":\"uuid\"", "\"id\":\"i789\""),
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        decoded_t d;
        decode(cases[i], &d);
        if (PN_DATA_SYNC_EVENT_UNSUPPORTED != d.rc) {
            fail_msg("case %u: outcome %d", (unsigned)i, (int)d.rc);
        }
        assert_logs(1, PUBNUB_LOG_LEVEL_DEBUG);
        release(&d);
    }
}

/* Structural problems drop the event with one warning that never echoes
 * payload bytes. */
static void test_decode_malformed_events_dropped(void** state)
{
    (void)state;
    static const char* const cases[] = {
        /* Payload shape and version. */
        "\"not-a-datasync-payload\"",
        "42",
        "[1,2]",
        "null",
        "{\"version\":1.0}",
        /* Metadata. */
        "{\"version\":\"1.0\",\"data\":{\"id\":\"i789\"}}",
        "{\"version\":\"1.0\",\"metadata\":\"" LEAK_MARKER "\",\"data\":{}}",
        "{\"version\":\"1.0\",\"metadata\":null,\"data\":{}}",
        "{\"version\":\"1.0\",\"metadata\":{\"event\":\"create\",\"type\":"
        "\"entity\"},\"data\":{\"id\":\"i789\"}}",
        "{\"version\":\"1.0\",\"metadata\":{\"source\":\"" LEAK_MARKER
        "\",\"event\":\"create\",\"type\":\"entity\"},\"data\":{\"id\":"
        "\"i789\"}}",
        "{\"version\":\"1.0\",\"metadata\":{\"source\":\"objects\",\"event\":"
        "\"create\",\"type\":\"entity\"},\"data\":{\"id\":\"i789\"}}",
        "{\"version\":\"1.0\",\"metadata\":{\"source\":7,\"event\":\"create\","
        "\"type\":\"entity\"},\"data\":{\"id\":\"i789\"}}",
        DS_EVENT("\"event\":42,\"type\":\"entity\"", "\"id\":\"i789\""),
        DS_EVENT("\"type\":\"entity\"", "\"id\":\"i789\""),
        DS_EVENT("\"event\":\"create\"", "\"id\":\"i789\""),
        DS_EVENT("\"event\":\"create\",\"type\":[]", "\"id\":\"i789\""),
        DS_EVENT("\"event\":\"create\",\"type\":\"entity\",\"className\":5",
                 "\"id\":\"p\""),
        DS_EVENT("\"event\":\"create\",\"type\":\"entity\",\"className\":"
                 "\"Product\",\"classLevel\":1,\"classVersion\":1",
                 "\"id\":\"product-1\""),
        DS_EVENT(
            "\"event\":\"create\",\"type\":\"entity\",\"classVersion\":\"1\"",
            "\"id\":\"p\""),
        DS_EVENT("\"event\":\"create\",\"type\":\"entity\",\"classVersion\":-1",
                 "\"id\":\"p\""),
        DS_EVENT(
            "\"event\":\"create\",\"type\":\"entity\",\"classVersion\":1.5",
            "\"id\":\"p\""),
        /* Data. */
        "{\"version\":\"1.0\",\"metadata\":{\"source\":\"data-sync\",\"event\":"
        "\"create\",\"type\":\"entity\"}}",
        "{\"version\":\"1.0\",\"metadata\":{\"source\":\"data-sync\",\"event\":"
        "\"create\",\"type\":\"entity\"},\"data\":null}",
        "{\"version\":\"1.0\",\"metadata\":{\"source\":\"data-sync\",\"event\":"
        "\"create\",\"type\":\"entity\"},\"data\":[\"" LEAK_MARKER "\"]}",
        DS_EVENT("\"event\":\"create\",\"type\":\"entity\"", "\"status\":\"active\""),
        DS_EVENT("\"event\":\"delete\",\"type\":\"entity\"", "\"id\":12"),
        DS_EVENT("\"event\":\"create\",\"type\":\"entity\"",
                 "\"id\":\"p\",\"status\":1"),
        DS_EVENT("\"event\":\"create\",\"type\":\"entity\"",
                 "\"id\":\"p\",\"createdAt\":1"),
        DS_EVENT("\"event\":\"update\",\"type\":\"entity\"",
                 "\"id\":\"p\",\"updatedAt\":false"),
        DS_EVENT("\"event\":\"update\",\"type\":\"user\"", "\"id\":\"p\",\"eTag\":{}"),
        DS_EVENT("\"event\":\"update\",\"type\":\"channel\"",
                 "\"id\":\"p\",\"expiresAt\":[]"),
        DS_EVENT("\"event\":\"create\",\"type\":\"entity\",\"className\":"
                 "\"user:adminUser:\",\"classVersion\":1",
                 "\"id\":\"i789\",\"payload\":\"" LEAK_MARKER "\""),
        DS_EVENT("\"event\":\"update\",\"type\":\"entity\"",
                 "\"id\":\"i789\",\"payload\":[1]"),
        DS_EVENT("\"event\":\"delete\",\"type\":\"entity\"",
                 "\"id\":\"i789\",\"deletedAt\":0"),
        /* Linked IDs of create and update events. */
        DS_EVENT("\"event\":\"create\",\"type\":\"relationship\",\"className\":"
                 "\"membership\",\"classVersion\":1",
                 "\"id\":\"r-1\",\"entityBId\":\"user-1\""),
        DS_EVENT("\"event\":\"update\",\"type\":\"relationship\"",
                 "\"id\":\"r-1\",\"entityAId\":\"a\",\"entityBId\":2"),
        DS_EVENT("\"event\":\"create\",\"type\":\"membership\",\"className\":"
                 "\"Membership\",\"classVersion\":1",
                 "\"id\":\"m-1\",\"userId\":\"user-alice\""),
        DS_EVENT("\"event\":\"create\",\"type\":\"membership\",\"className\":"
                 "\"Membership\",\"classVersion\":1",
                 "\"id\":\"m-1\",\"channelId\":\"channel-summer-sale\""),
        DS_EVENT("\"event\":\"update\",\"type\":\"membership\"",
                 "\"id\":\"m-1\",\"channelId\":null,\"userId\":\"u\""),
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        decoded_t d;
        decode(cases[i], &d);
        if (PN_DATA_SYNC_EVENT_MALFORMED != d.rc) {
            fail_msg("case %u: outcome %d", (unsigned)i, (int)d.rc);
        }
        assert_logs(1, PUBNUB_LOG_LEVEL_WARNING);
        release(&d);
    }
}

static void test_decode_missing_payload_or_readers_is_malformed(void** state)
{
    (void)state;
    pubnub_serialization_provider_t*   serial = pn_serialization_default();
    pubnub_serialization_provider_t    crippled;
    pubnub_subscribe_data_sync_event_t ev;
    decoded_t                          d;

    reset_logs();
    assert_int_equal(PN_DATA_SYNC_EVENT_MALFORMED,
                     pn_subscribe_data_sync_decode(serial, NULL, NULL, &ev));
    assert_int_equal(PN_DATA_SYNC_EVENT_MALFORMED,
                     pn_subscribe_data_sync_decode(NULL, &s_logger, NULL, &ev));

    decode(k_entity_create, &d);
    assert_int_equal(PN_DATA_SYNC_EVENT_DECODED, d.rc);
    crippled              = *serial;
    crippled.value_as_int = NULL;
    assert_int_equal(PN_DATA_SYNC_EVENT_MALFORMED,
                     pn_subscribe_data_sync_decode(
                         &crippled, NULL, serial->object_get(d.tree, "d", 1), &ev));
    release(&d);
}

/* ------------------------------------------------------------------ */
/* Response-parser gate                                                */
/* ------------------------------------------------------------------ */

/** Parse a subscribe response; the caller destroys @c out->_tree. */
static void parse_body(const char* body, pn_subscribe_parsed_response_t* out)
{
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    memset(out, 0, sizeof(*out));
    reset_logs();
    assert_int_equal(PUBNUB_OK,
                     pn_subscribe_parse_response(
                         serial, &s_logger, (const uint8_t*)body, strlen(body), out));
}

static void destroy_parsed(pn_subscribe_parsed_response_t* out)
{
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    serial->value_destroy(serial, out->_tree);
}

/* Channel, subscription match and timetoken travel with the event. */
static void test_gate_delivers_valid_event_with_envelope(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_body(
        "{\"t\":{\"t\":\"17000000000000000\",\"r\":4},\"m\":[{\"a\":\"1\","
        "\"f\":0,\"e\":5,\"i\":\"server\",\"p\":{\"t\":"
        "\"15078947309567840\",\"r\":4},\"k\":\"sub-key\","
        "\"c\":\"entity-channel\",\"b\":\"channel-group\",\"d\":"
        "" DS_EVENT("\"event\":\"create\",\"type\":\"entity\"",
                    "\"id\":\"i789\"") "}]}",
        &out);

    assert_int_equal(0, out.malformed);
    assert_int_equal(1, out.message_count);
    assert_int_equal(PUBNUB_SUBSCRIBE_DATA_SYNC, out.messages[0].type);
    assert_view(out.messages[0].channel, "entity-channel");
    assert_view(out.messages[0].subscription, "channel-group");
    assert_view(out.messages[0].timetoken, "15078947309567840");
    assert_non_null(out.messages[0].payload);
    assert_string_equal("17000000000000000", out.cursor.timetoken);
    assert_logs(0, PUBNUB_LOG_LEVEL_WARNING);
    destroy_parsed(&out);
}

/* Every kind and action passes the gate on its own. */
static void test_gate_accepts_every_kind_and_action(void** state)
{
    (void)state;
    static const char* const events[] = {
        k_entity_create,
        k_relationship_update,
        k_user_create,
        k_channel_update,
        k_membership_create,
        k_membership_delete,
        k_relationship_delete,
        DS_EVENT("\"event\":\"update\",\"type\":\"entity\"", "\"id\":\"e\""),
        DS_EVENT("\"event\":\"delete\",\"type\":\"entity\"", "\"id\":\"e\""),
        DS_EVENT("\"event\":\"create\",\"type\":\"relationship\"",
                 "\"id\":\"r\",\"entityAId\":\"a\",\"entityBId\":\"b\""),
        DS_EVENT("\"event\":\"delete\",\"type\":\"user\"", "\"id\":\"u\""),
        DS_EVENT("\"event\":\"update\",\"type\":\"user\"", "\"id\":\"u\""),
        DS_EVENT("\"event\":\"create\",\"type\":\"channel\"", "\"id\":\"c\""),
        DS_EVENT("\"event\":\"delete\",\"type\":\"channel\"", "\"id\":\"c\""),
        DS_EVENT("\"event\":\"update\",\"type\":\"membership\"",
                 "\"id\":\"m\",\"channelId\":\"c\",\"userId\":\"u\""),
    };

    for (size_t i = 0; i < sizeof(events) / sizeof(events[0]); ++i) {
        const size_t                   cap  = strlen(events[i]) + 64;
        char*                          body = (char*)malloc(cap);
        pn_subscribe_parsed_response_t out;

        assert_non_null(body);
        snprintf(body,
                 cap,
                 "{\"t\":{\"t\":\"1\",\"r\":0},\"m\":[{\"c\":\"ch\",\"e\":5,"
                 "\"d\":%s}]}",
                 events[i]);
        parse_body(body, &out);
        free(body);
        if (1 != out.message_count) {
            fail_msg("event %u was not delivered", (unsigned)i);
        }
        assert_int_equal(PUBNUB_SUBSCRIBE_DATA_SYNC, out.messages[0].type);
        destroy_parsed(&out);
    }
}

/* Undecodable Data Sync events are skipped like unknown types: the other
 * event types around them keep their order and the cursor advances. */
static void test_gate_mixed_batch_keeps_neighbors(void** state)
{
    (void)state;
    static const char ds_create[] =
        DS_EVENT("\"event\":\"create\",\"type\":\"entity\"", "\"id\":\"ds-1\"");
    static const char ds_delete[] =
        DS_EVENT("\"event\":\"delete\",\"type\":\"membership\"",
                 "\"id\":\"ds-2\",\"channelId\":\"c\",\"userId\":\"u\"");
    static const char bad_source[] =
        "{\"version\":\"1.0\",\"metadata\":{\"source\":\"objects\","
        "\"event\":\"create\",\"type\":\"entity\"},\"data\":{\"id\":\"x\"}}";
    static const char future_version[] =
        "{\"version\":\"2.0\",\"metadata\":{},\"data\":{}}";
    char                           body[1024];
    pn_subscribe_parsed_response_t out;

    if (PUBNUB_CFG_SUBSCRIBE_MAX_BATCH_SIZE < 8) {
        skip();
    }
    snprintf(
        body,
        sizeof(body),
        "{\"t\":{\"t\":\"99\",\"r\":2},\"m\":["
        "{\"c\":\"m\",\"d\":{\"text\":\"hi\"}},"
        "{\"c\":\"ds-1\",\"e\":5,\"d\":%s},"
        "{\"c\":\"bad-source\",\"e\":5,\"d\":%s},"
        "{\"c\":\"s\",\"e\":1,\"d\":\"sig\"},"
        "{\"c\":\"future\",\"e\":5,\"d\":%s},"
        "{\"c\":\"ds-2\",\"e\":5,\"d\":%s},"
        "{\"c\":\"f\",\"e\":4,\"d\":{\"file\":{\"id\":\"1\",\"name\":\"n\"}}},"
        "{\"c\":\"o\",\"e\":2,\"d\":{\"event\":\"set\",\"type\":\"uuid\"}}]}",
        ds_create,
        bad_source,
        future_version,
        ds_delete);
    parse_body(body, &out);

    assert_int_equal(0, out.malformed);
    assert_int_equal(6, out.message_count);
    assert_int_equal(PUBNUB_SUBSCRIBE_MESSAGE, out.messages[0].type);
    assert_view(out.messages[0].channel, "m");
    assert_int_equal(PUBNUB_SUBSCRIBE_DATA_SYNC, out.messages[1].type);
    assert_view(out.messages[1].channel, "ds-1");
    assert_int_equal(PUBNUB_SUBSCRIBE_SIGNAL, out.messages[2].type);
    assert_view(out.messages[2].channel, "s");
    assert_int_equal(PUBNUB_SUBSCRIBE_DATA_SYNC, out.messages[3].type);
    assert_view(out.messages[3].channel, "ds-2");
    assert_int_equal(PUBNUB_SUBSCRIBE_FILE, out.messages[4].type);
    assert_int_equal(PUBNUB_SUBSCRIBE_APP_CONTEXT, out.messages[5].type);
    assert_string_equal("99", out.cursor.timetoken);
    assert_int_equal(2, out.cursor.region);
    /* One warning for the wrong source, one debug line for the version. */
    assert_int_equal(logs_on(PUBNUB_LOG_LEVEL_WARNING) ? 1 : 0,
                     count_logs(PUBNUB_LOG_LEVEL_WARNING));
    assert_int_equal(logs_on(PUBNUB_LOG_LEVEL_DEBUG) ? 1 : 0,
                     count_logs(PUBNUB_LOG_LEVEL_DEBUG));
    assert_int_equal(count_logs(PUBNUB_LOG_LEVEL_WARNING)
                         + count_logs(PUBNUB_LOG_LEVEL_DEBUG),
                     s_log_count);
    destroy_parsed(&out);
}

static void test_gate_skips_non_object_and_missing_payload(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_body("{\"t\":{\"t\":\"7\",\"r\":0},\"m\":["
               "{\"c\":\"a\",\"e\":5,\"d\":\"x\"},"
               "{\"c\":\"b\",\"e\":5},"
               "{\"c\":\"c\",\"d\":\"kept\"}]}",
               &out);

    assert_int_equal(0, out.malformed);
    assert_int_equal(1, out.message_count);
    assert_view(out.messages[0].channel, "c");
    assert_string_equal("7", out.cursor.timetoken);
    destroy_parsed(&out);
}

/* A dropped Data Sync event does not soften the whole-batch rule for an
 * element without a channel. */
static void test_gate_skip_then_missing_channel_rejects_batch(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_body("{\"t\":{\"t\":\"8\",\"r\":0},\"m\":["
               "{\"c\":\"a\",\"e\":5,\"d\":{}},"
               "{\"e\":5,\"d\":" DS_EVENT(
                   "\"event\":\"create\",\"type\":\"entity\"", "\"id\":\"x\"") "}]}",
               &out);

    assert_int_equal(1, out.malformed);
    assert_int_equal(0, out.message_count);
    assert_string_equal("8", out.cursor.timetoken);
    destroy_parsed(&out);
}

/* ------------------------------------------------------------------ */
/* Public accessor                                                     */
/* ------------------------------------------------------------------ */

#if !PUBNUB_CFG_NO_HEAP

extern pubnub_allocator_provider_t* pn_allocator_default(void);
extern pubnub_platform_provider_t*  pn_platform_default(void);

static char s_handle_backing;

static pubnub_transport_handle_t* mock_send(pubnub_transport_provider_t* self,
                                            pubnub_http_request_t*  request,
                                            pubnub_http_response_t* response)
{
    (void)self;
    (void)request;
    (void)response;
    return (pubnub_transport_handle_t*)&s_handle_backing;
}

static int mock_poll(pubnub_transport_provider_t* self, uint32_t timeout_ms)
{
    (void)self;
    (void)timeout_ms;
    return 0;
}

static void mock_cancel(pubnub_transport_provider_t* self,
                        pubnub_transport_handle_t*   handle)
{
    (void)self;
    (void)handle;
}

static pubnub_transport_provider_t s_mock_transport = {
    .send              = mock_send,
    .poll              = mock_poll,
    .cancel            = mock_cancel,
    .set_tls_ca_bundle = NULL,
    .set_tls_verify    = NULL,
};

static pubnub_context_t* create_ctx(void)
{
    pubnub_config_t cfg = pubnub_config_defaults();
    cfg.subscribe_key   = "sub-c-key";
    cfg.user_id         = "user-1";
    cfg.allocator       = pn_allocator_default();
    cfg.transport       = &s_mock_transport;
    cfg.serialization   = pn_serialization_default();
    cfg.platform        = pn_platform_default();

    pubnub_context_t* ctx = pubnub_create(&cfg);
    assert_non_null(ctx);
    return ctx;
}

static int is_zeroed(const pubnub_subscribe_data_sync_event_t* ev)
{
    static const pubnub_subscribe_data_sync_event_t zero = {0};
    return 0 == memcmp(&zero, ev, sizeof(zero));
}

static void test_accessor_rejects_invalid_arguments(void** state)
{
    (void)state;
    pubnub_context_t*                  ctx = create_ctx();
    pubnub_subscribe_event_t           ev  = {0};
    pubnub_subscribe_data_sync_event_t out;

    ev.type = PUBNUB_SUBSCRIBE_DATA_SYNC;
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_event_data_sync(NULL, &ev, &out));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_event_data_sync(ctx, NULL, &out));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_event_data_sync(ctx, &ev, NULL));

    memset(&out, 0xA5, sizeof(out));
    ev.type = PUBNUB_SUBSCRIBE_APP_CONTEXT;
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_event_data_sync(ctx, &ev, &out));
    assert_true(is_zeroed(&out));

    pubnub_destroy(ctx);
}

/* Events delivered by the parser decode, with the delivery fields taken
 * from the subscribe envelope. */
static void test_accessor_decodes_delivered_event(void** state)
{
    (void)state;
    pubnub_context_t*                  ctx = create_ctx();
    pn_subscribe_parsed_response_t     out;
    pubnub_subscribe_data_sync_event_t ds;

    parse_body("{\"t\":{\"t\":\"2\",\"r\":0},\"m\":[{\"c\":\"user-alice\","
               "\"b\":\"user-*\",\"e\":5,\"p\":{\"t\":\"15078947309567840\"},"
               "\"d\":" DS_EVENT("\"event\":\"create\",\"type\":\"membership\","
                                 "\"className\":\"Membership\",\"classLevel\":"
                                 "\"Global\",\"classVersion\":1",
                                 "\"id\":\"membership-alice-sale\","
                                 "\"channelId\":\"channel-summer-sale\","
                                 "\"userId\":\"user-alice\",\"payload\":"
                                 "{\"role\":\"viewer\"}") "}]}",
               &out);
    assert_int_equal(1, out.message_count);

    assert_int_equal(
        PUBNUB_OK, pubnub_subscribe_event_data_sync(ctx, &out.messages[0], &ds));
    assert_int_equal(PUBNUB_DATA_SYNC_EVENT_CREATE, ds.event);
    assert_int_equal(PUBNUB_DATA_SYNC_RESOURCE_MEMBERSHIP, ds.resource_type);
    assert_view(ds.channel, "user-alice");
    assert_view(ds.subscription, "user-*");
    assert_view(ds.timetoken, "15078947309567840");
    assert_view(ds.class_name, "Membership");
    assert_view(ds.class_level, "Global");
    assert_int_equal(1, ds.class_version);
    assert_view(ds.id, "membership-alice-sale");
    assert_view(ds.channel_id, "channel-summer-sale");
    assert_view(ds.user_id, "user-alice");
    assert_member(ds.payload, "role", "viewer");

    destroy_parsed(&out);
    pubnub_destroy(ctx);
}

/* A DATA_SYNC event that bypassed the parser and does not decode yields a
 * serialization error and a zeroed output. */
static void test_accessor_rejects_undecodable_payload(void** state)
{
    (void)state;
    pubnub_context_t*                  ctx = create_ctx();
    pubnub_subscribe_event_t           ev  = {0};
    pubnub_subscribe_data_sync_event_t ds;
    decoded_t                          d;

    decode("{\"version\":\"1.0\",\"metadata\":{\"source\":\"objects\","
           "\"event\":\"create\",\"type\":\"entity\"},\"data\":{\"id\":\"x\"}}",
           &d);
    ev.type    = PUBNUB_SUBSCRIBE_DATA_SYNC;
    ev.channel = (pubnub_string_view_t){"ch", 2};
    ev.payload = pn_serialization_default()->object_get(d.tree, "d", 1);

    assert_int_equal(PUBNUB_ERR_SERIALIZATION,
                     pubnub_subscribe_event_data_sync(ctx, &ev, &ds));
    assert_true(is_zeroed(&ds));

    ev.payload = NULL;
    assert_int_equal(PUBNUB_ERR_SERIALIZATION,
                     pubnub_subscribe_event_data_sync(ctx, &ev, &ds));
    assert_true(is_zeroed(&ds));

    release(&d);
    pubnub_destroy(ctx);
}

#endif /* !PUBNUB_CFG_NO_HEAP */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Decoder: supported events. */
        cmocka_unit_test(test_decode_entity_create),
        cmocka_unit_test(test_decode_relationship_update),
        cmocka_unit_test(test_decode_user_create),
        cmocka_unit_test(test_decode_channel_update),
        cmocka_unit_test(test_decode_membership_create),
        cmocka_unit_test(test_decode_membership_delete),
        cmocka_unit_test(test_decode_relationship_delete),
        cmocka_unit_test(test_decode_every_kind_and_action),
        cmocka_unit_test(test_decode_minimal_delete),
        cmocka_unit_test(test_decode_delete_with_invalid_links_is_delivered),
        cmocka_unit_test(test_decode_projection_payload_preserved),
        cmocka_unit_test(test_decode_null_optionals_are_absent),
        /* Decoder: unsupported and malformed events. */
        cmocka_unit_test(test_decode_unsupported_events_ignored),
        cmocka_unit_test(test_decode_malformed_events_dropped),
        cmocka_unit_test(test_decode_missing_payload_or_readers_is_malformed),
        /* Response-parser gate. */
        cmocka_unit_test(test_gate_delivers_valid_event_with_envelope),
        cmocka_unit_test(test_gate_accepts_every_kind_and_action),
        cmocka_unit_test(test_gate_mixed_batch_keeps_neighbors),
        cmocka_unit_test(test_gate_skips_non_object_and_missing_payload),
        cmocka_unit_test(test_gate_skip_then_missing_channel_rejects_batch),
#if !PUBNUB_CFG_NO_HEAP
        /* Public accessor. */
        cmocka_unit_test(test_accessor_rejects_invalid_arguments),
        cmocka_unit_test(test_accessor_decodes_delivered_event),
        cmocka_unit_test(test_accessor_rejects_undecodable_payload),
#endif
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
