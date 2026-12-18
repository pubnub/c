/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file data_sync_events_units.c
 * @brief Unit tests for the typed Data Sync subscribe event decoders.
 *
 * Each test runs the documented flow: parse a subscribe response, decode
 * the delivered event with pubnub_subscribe_event_data_sync(), then read
 * the resource with pubnub_subscribe_data_sync_entity(),
 * pubnub_subscribe_data_sync_relationship() or
 * pubnub_subscribe_data_sync_membership().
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
#include "pubnub/features/data_sync.h"
#include "pubnub/features/subscribe.h"
#include "pubnub/features/subscribe_types.h"
#include "pubnub/providers/allocator.h"
#include "pubnub/providers/serialization.h"
#include "pubnub/providers/transport.h"
#include "pubnub/providers/transport_types.h"

#include "features/subscribe/subscribe_wire_internal.h"

#if !PUBNUB_CFG_NO_HEAP

extern pubnub_serialization_provider_t* pn_serialization_default(void);
extern pubnub_allocator_provider_t*     pn_allocator_default(void);
extern pubnub_platform_provider_t*      pn_platform_default(void);

/** Version 1.0 Data Sync event; @p meta and @p data are the remaining
 *  members of the metadata and data objects. */
#define DS_EVENT(meta, data)                                            \
    "{\"version\":\"1.0\",\"metadata\":{\"source\":\"data-sync\"," meta \
    "},\"data\":{" data "}}"

/* ------------------------------------------------------------------ */
/* Context and fixture helpers                                         */
/* ------------------------------------------------------------------ */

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

/** A context plus one decoded Data Sync event backed by @c parsed. */
typedef struct fixture {
    pubnub_context_t*                  ctx;
    pn_subscribe_parsed_response_t     parsed;
    pubnub_subscribe_data_sync_event_t ev;
} fixture_t;

/** Deliver @p event_json on channel "res-1" and decode the event. */
static void deliver(const char* event_json, fixture_t* fx)
{
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    pubnub_config_t                  cfg    = pubnub_config_defaults();
    const size_t                     cap    = strlen(event_json) + 96;
    char*                            body   = (char*)malloc(cap);

    cfg.subscribe_key = "sub-c-key";
    cfg.user_id       = "user-1";
    cfg.allocator     = pn_allocator_default();
    cfg.transport     = &s_mock_transport;
    cfg.serialization = serial;
    cfg.platform      = pn_platform_default();
    fx->ctx           = pubnub_create(&cfg);
    assert_non_null(fx->ctx);

    assert_non_null(body);
    snprintf(body,
             cap,
             "{\"t\":{\"t\":\"1\",\"r\":0},\"m\":[{\"c\":\"res-1\",\"e\":5,"
             "\"p\":{\"t\":\"17000000000000001\"},\"d\":%s}]}",
             event_json);
    memset(&fx->parsed, 0, sizeof(fx->parsed));
    assert_int_equal(
        PUBNUB_OK,
        pn_subscribe_parse_response(
            serial, NULL, (const uint8_t*)body, strlen(body), &fx->parsed));
    free(body);
    assert_int_equal(1, fx->parsed.message_count);
    assert_int_equal(PUBNUB_OK,
                     pubnub_subscribe_event_data_sync(
                         fx->ctx, &fx->parsed.messages[0], &fx->ev));
}

static void teardown_fixture(fixture_t* fx)
{
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    serial->value_destroy(serial, fx->parsed._tree);
    pubnub_destroy(fx->ctx);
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

static void assert_member(const struct pubnub_json_value* obj,
                          const char*                     key,
                          const char*                     expected)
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

/** Assert the two decoders that do not match the event's kind refuse it
 *  and leave their output zeroed. */
static void assert_other_decoders_refuse(fixture_t* fx,
                                         const pubnub_data_sync_resource_type_t kind)
{
    static const pubnub_data_sync_entity_t       zero_entity = {0};
    static const pubnub_data_sync_relationship_t zero_rel    = {0};
    static const pubnub_data_sync_membership_t   zero_mem    = {0};
    pubnub_data_sync_entity_t                    entity;
    pubnub_data_sync_relationship_t              rel;
    pubnub_data_sync_membership_t                mem;
    const int is_entity = PUBNUB_DATA_SYNC_RESOURCE_ENTITY == kind
                       || PUBNUB_DATA_SYNC_RESOURCE_USER == kind
                       || PUBNUB_DATA_SYNC_RESOURCE_CHANNEL == kind;

    memset(&entity, 0xA5, sizeof(entity));
    memset(&rel, 0xA5, sizeof(rel));
    memset(&mem, 0xA5, sizeof(mem));
    if (!is_entity) {
        assert_int_equal(
            PUBNUB_ERR_INVALID_ARGUMENT,
            pubnub_subscribe_data_sync_entity(fx->ctx, &fx->ev, &entity));
        assert_memory_equal(&zero_entity, &entity, sizeof(entity));
    }
    if (PUBNUB_DATA_SYNC_RESOURCE_RELATIONSHIP != kind) {
        assert_int_equal(
            PUBNUB_ERR_INVALID_ARGUMENT,
            pubnub_subscribe_data_sync_relationship(fx->ctx, &fx->ev, &rel));
        assert_memory_equal(&zero_rel, &rel, sizeof(rel));
    }
    if (PUBNUB_DATA_SYNC_RESOURCE_MEMBERSHIP != kind) {
        assert_int_equal(
            PUBNUB_ERR_INVALID_ARGUMENT,
            pubnub_subscribe_data_sync_membership(fx->ctx, &fx->ev, &mem));
        assert_memory_equal(&zero_mem, &mem, sizeof(mem));
    }
}

/* ------------------------------------------------------------------ */
/* Create and update events                                            */
/* ------------------------------------------------------------------ */

static void test_entity_create_decodes_entity(void** state)
{
    (void)state;
    fixture_t                 fx;
    pubnub_data_sync_entity_t entity;

    deliver(
        DS_EVENT("\"event\":\"create\",\"type\":\"entity\",\"className\":"
                 "\"user:adminUser:\",\"classVersion\":1",
                 "\"id\":\"i789\",\"updatedAt\":\"2021-01-01T00:00:00.000Z\","
                 "\"createdAt\":\"2021-01-01T00:00:00.000Z\",\"eTag\":\"1\","
                 "\"status\":\"active\",\"expiresAt\":"
                 "\"2021-01-01T00:00:00.000Z\",\"payload\":{\"name\":"
                 "\"Adam\",\"email\":\"adam@malpa.com\"}"),
        &fx);

    assert_int_equal(PUBNUB_OK,
                     pubnub_subscribe_data_sync_entity(fx.ctx, &fx.ev, &entity));
    assert_view(entity.id, "i789");
    assert_view(entity.status, "active");
    assert_view(entity.entity_class, "user:adminUser:");
    assert_int_equal(1, entity.entity_class_version);
    assert_view(entity.entity_class_level, "");
    assert_view(entity.etag, "1");
    assert_view(entity.created_at, "2021-01-01T00:00:00.000Z");
    assert_view(entity.updated_at, "2021-01-01T00:00:00.000Z");
    assert_view(entity.expires_at, "2021-01-01T00:00:00.000Z");
    assert_member(entity.payload, "name", "Adam");
    assert_member(entity.payload, "email", "adam@malpa.com");
    assert_ptr_equal(fx.ev.payload, entity.payload);
    assert_other_decoders_refuse(&fx, PUBNUB_DATA_SYNC_RESOURCE_ENTITY);
    teardown_fixture(&fx);
}

static void test_user_create_decodes_entity(void** state)
{
    (void)state;
    fixture_t               fx;
    pubnub_data_sync_user_t user;

    deliver(
        DS_EVENT("\"event\":\"create\",\"type\":\"user\",\"className\":"
                 "\"User\",\"classLevel\":\"Global\",\"classVersion\":1",
                 "\"id\":\"user-alice\",\"updatedAt\":\"2026-07-03T09:15:00Z\","
                 "\"createdAt\":\"2026-07-03T09:15:00Z\",\"eTag\":\"1\","
                 "\"status\":\"active\",\"payload\":{\"email\":"
                 "\"alice@acme.test\"}"),
        &fx);

    assert_int_equal(PUBNUB_OK,
                     pubnub_subscribe_data_sync_entity(fx.ctx, &fx.ev, &user));
    assert_view(user.id, "user-alice");
    assert_view(user.entity_class, "User");
    assert_view(user.entity_class_level, "Global");
    assert_int_equal(1, user.entity_class_version);
    assert_member(user.payload, "email", "alice@acme.test");
    assert_other_decoders_refuse(&fx, PUBNUB_DATA_SYNC_RESOURCE_USER);
    teardown_fixture(&fx);
}

static void test_channel_update_decodes_entity(void** state)
{
    (void)state;
    fixture_t                  fx;
    pubnub_data_sync_channel_t channel;

    deliver(
        DS_EVENT("\"event\":\"update\",\"type\":\"channel\",\"className\":"
                 "\"LiveSale\",\"classLevel\":\"SubKey\",\"classVersion\":2",
                 "\"id\":\"channel-summer-sale\",\"status\":\"live\","
                 "\"createdAt\":\"2026-07-03T09:15:00Z\","
                 "\"updatedAt\":\"2026-07-03T10:00:00Z\",\"eTag\":\"2\","
                 "\"payload\":{\"name\":\"Summer Sale\"}"),
        &fx);

    assert_int_equal(PUBNUB_OK,
                     pubnub_subscribe_data_sync_entity(fx.ctx, &fx.ev, &channel));
    assert_view(channel.id, "channel-summer-sale");
    assert_view(channel.status, "live");
    assert_view(channel.entity_class, "LiveSale");
    assert_view(channel.entity_class_level, "SubKey");
    assert_int_equal(2, channel.entity_class_version);
    assert_view(channel.etag, "2");
    assert_member(channel.payload, "name", "Summer Sale");
    assert_other_decoders_refuse(&fx, PUBNUB_DATA_SYNC_RESOURCE_CHANNEL);
    teardown_fixture(&fx);
}

static void test_relationship_update_decodes_relationship(void** state)
{
    (void)state;
    fixture_t                       fx;
    pubnub_data_sync_relationship_t rel;

    deliver(
        DS_EVENT("\"event\":\"update\",\"type\":\"relationship\","
                 "\"className\":\"membership\",\"classVersion\":2",
                 "\"id\":\"r-123\",\"entityAId\":\"channel-1\","
                 "\"entityBId\":\"user-1\",\"status\":\"active\","
                 "\"createdAt\":\"2021-01-01T00:00:00.000Z\","
                 "\"updatedAt\":\"2021-01-02T00:00:00.000Z\",\"eTag\":\"2\","
                 "\"payload\":{\"role\":\"admin\"}"),
        &fx);

    assert_int_equal(
        PUBNUB_OK, pubnub_subscribe_data_sync_relationship(fx.ctx, &fx.ev, &rel));
    assert_view(rel.id, "r-123");
    assert_view(rel.entity_a_id, "channel-1");
    assert_view(rel.entity_b_id, "user-1");
    assert_view(rel.status, "active");
    assert_view(rel.relationship_class, "membership");
    assert_int_equal(2, rel.relationship_class_version);
    assert_view(rel.created_at, "2021-01-01T00:00:00.000Z");
    assert_view(rel.updated_at, "2021-01-02T00:00:00.000Z");
    assert_view(rel.etag, "2");
    assert_member(rel.payload, "role", "admin");
    assert_other_decoders_refuse(&fx, PUBNUB_DATA_SYNC_RESOURCE_RELATIONSHIP);
    teardown_fixture(&fx);
}

static void test_membership_create_decodes_membership(void** state)
{
    (void)state;
    fixture_t                     fx;
    pubnub_data_sync_membership_t mem;

    deliver(
        DS_EVENT("\"event\":\"create\",\"type\":\"membership\","
                 "\"className\":\"Membership\",\"classLevel\":\"Global\","
                 "\"classVersion\":1",
                 "\"id\":\"membership-alice-sale\",\"status\":\"active\","
                 "\"eTag\":\"d4e5f6\",\"createdAt\":\"2026-07-03T09:15:00Z\","
                 "\"updatedAt\":\"2026-07-03T09:15:00Z\","
                 "\"channelId\":\"channel-summer-sale\","
                 "\"userId\":\"user-alice\",\"payload\":{\"role\":\"viewer\"}"),
        &fx);

    assert_int_equal(PUBNUB_OK,
                     pubnub_subscribe_data_sync_membership(fx.ctx, &fx.ev, &mem));
    assert_view(mem.id, "membership-alice-sale");
    assert_view(mem.channel_id, "channel-summer-sale");
    assert_view(mem.user_id, "user-alice");
    assert_view(mem.status, "active");
    assert_view(mem.relationship_class, "Membership");
    assert_int_equal(1, mem.relationship_class_version);
    assert_view(mem.etag, "d4e5f6");
    assert_member(mem.payload, "role", "viewer");
    assert_other_decoders_refuse(&fx, PUBNUB_DATA_SYNC_RESOURCE_MEMBERSHIP);
    teardown_fixture(&fx);
}

/* Event metadata names the class; class fields inside data fill in only
 * what the metadata leaves out. */
static void test_metadata_class_takes_precedence(void** state)
{
    (void)state;
    fixture_t                 fx;
    pubnub_data_sync_entity_t entity;

    deliver(
        DS_EVENT("\"event\":\"update\",\"type\":\"entity\",\"className\":"
                 "\"FromMeta\",\"classVersion\":4",
                 "\"id\":\"e-1\",\"entityClass\":\"FromData\","
                 "\"entityClassVersion\":9,\"entityClassLevel\":\"SubKey\""),
        &fx);
    assert_int_equal(PUBNUB_OK,
                     pubnub_subscribe_data_sync_entity(fx.ctx, &fx.ev, &entity));
    assert_view(entity.entity_class, "FromMeta");
    assert_int_equal(4, entity.entity_class_version);
    assert_view(entity.entity_class_level, "SubKey");
    teardown_fixture(&fx);

    deliver(DS_EVENT("\"event\":\"update\",\"type\":\"entity\"",
                     "\"id\":\"e-1\",\"entityClass\":\"FromData\","
                     "\"entityClassVersion\":9"),
            &fx);
    assert_int_equal(PUBNUB_OK,
                     pubnub_subscribe_data_sync_entity(fx.ctx, &fx.ev, &entity));
    assert_view(entity.entity_class, "FromData");
    assert_int_equal(9, entity.entity_class_version);
    teardown_fixture(&fx);
}

/* A projection-limited payload decodes as received; absent system fields
 * stay empty. */
static void test_projection_payload_preserved(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    fixture_t                        fx;
    pubnub_data_sync_membership_t    mem;

    deliver(DS_EVENT("\"event\":\"update\",\"type\":\"membership\","
                     "\"className\":\"Membership\",\"classVersion\":1",
                     "\"id\":\"m-1\",\"channelId\":\"c-1\",\"userId\":\"u-1\","
                     "\"payload\":{\"role\":\"viewer\"}"),
            &fx);

    assert_int_equal(PUBNUB_OK,
                     pubnub_subscribe_data_sync_membership(fx.ctx, &fx.ev, &mem));
    assert_member(mem.payload, "role", "viewer");
    assert_null(serial->object_get(mem.payload, "notes", 5));
    assert_view(mem.status, "");
    assert_view(mem.etag, "");
    assert_view(mem.created_at, "");
    teardown_fixture(&fx);
}

/* ------------------------------------------------------------------ */
/* Events without a resource and invalid arguments                     */
/* ------------------------------------------------------------------ */

/* Delete events carry only identifiers, so every decoder refuses them. */
static void test_delete_events_carry_no_resource(void** state)
{
    (void)state;
    static const char* const deletes[] = {
        DS_EVENT("\"event\":\"delete\",\"type\":\"entity\"", "\"id\":\"e\""),
        DS_EVENT("\"event\":\"delete\",\"type\":\"user\"", "\"id\":\"u\""),
        DS_EVENT("\"event\":\"delete\",\"type\":\"channel\"", "\"id\":\"c\""),
        DS_EVENT("\"event\":\"delete\",\"type\":\"relationship\"",
                 "\"id\":\"r\",\"entityAId\":\"a\",\"entityBId\":\"b\""),
        DS_EVENT("\"event\":\"delete\",\"type\":\"membership\"",
                 "\"id\":\"m\",\"channelId\":\"c\",\"userId\":\"u\""),
    };

    for (size_t i = 0; i < sizeof(deletes) / sizeof(deletes[0]); ++i) {
        fixture_t                       fx;
        pubnub_data_sync_entity_t       entity;
        pubnub_data_sync_relationship_t rel;
        pubnub_data_sync_membership_t   mem;

        deliver(deletes[i], &fx);
        assert_int_equal(PUBNUB_DATA_SYNC_EVENT_DELETE, fx.ev.event);
        assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                         pubnub_subscribe_data_sync_entity(fx.ctx, &fx.ev, &entity));
        assert_int_equal(
            PUBNUB_ERR_INVALID_ARGUMENT,
            pubnub_subscribe_data_sync_relationship(fx.ctx, &fx.ev, &rel));
        assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                         pubnub_subscribe_data_sync_membership(fx.ctx, &fx.ev, &mem));
        assert_view(entity.id, "");
        assert_view(rel.id, "");
        assert_view(mem.id, "");
        teardown_fixture(&fx);
    }
}

static void test_invalid_arguments_rejected(void** state)
{
    (void)state;
    fixture_t                          fx;
    pubnub_data_sync_entity_t          entity;
    pubnub_data_sync_relationship_t    rel;
    pubnub_data_sync_membership_t      mem;
    pubnub_subscribe_data_sync_event_t blank = {0};

    deliver(DS_EVENT("\"event\":\"create\",\"type\":\"entity\"", "\"id\":\"e\""),
            &fx);

    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_data_sync_entity(NULL, &fx.ev, &entity));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_data_sync_entity(fx.ctx, NULL, &entity));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_data_sync_entity(fx.ctx, &fx.ev, NULL));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_data_sync_relationship(NULL, &fx.ev, &rel));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_data_sync_relationship(fx.ctx, NULL, &rel));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_data_sync_relationship(fx.ctx, &fx.ev, NULL));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_data_sync_membership(NULL, &fx.ev, &mem));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_data_sync_membership(fx.ctx, NULL, &mem));
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_data_sync_membership(fx.ctx, &fx.ev, NULL));

    /* A zero-initialized event was never decoded. */
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_data_sync_entity(fx.ctx, &blank, &entity));
    blank.event         = PUBNUB_DATA_SYNC_EVENT_CREATE;
    blank.resource_type = PUBNUB_DATA_SYNC_RESOURCE_ENTITY;
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_data_sync_entity(fx.ctx, &blank, &entity));
    blank.resource_type = (pubnub_data_sync_resource_type_t)200;
    blank.data          = fx.ev.data;
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pubnub_subscribe_data_sync_entity(fx.ctx, &blank, &entity));
    teardown_fixture(&fx);
}

#endif /* !PUBNUB_CFG_NO_HEAP */

int main(void)
{
#if !PUBNUB_CFG_NO_HEAP
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_entity_create_decodes_entity),
        cmocka_unit_test(test_user_create_decodes_entity),
        cmocka_unit_test(test_channel_update_decodes_entity),
        cmocka_unit_test(test_relationship_update_decodes_relationship),
        cmocka_unit_test(test_membership_create_decodes_membership),
        cmocka_unit_test(test_metadata_class_takes_precedence),
        cmocka_unit_test(test_projection_payload_preserved),
        cmocka_unit_test(test_delete_events_carry_no_resource),
        cmocka_unit_test(test_invalid_arguments_rejected),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
#else
    return 0;
#endif
}
