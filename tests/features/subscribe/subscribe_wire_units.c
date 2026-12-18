/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file subscribe_wire_units.c
 * @brief Unit tests for subscribe wire-level helpers.
 *
 * Tests the URL/path builders (handshake + receive) and the response
 * validator. Parser tests use the real cJSON serialization provider
 * since the parser depends on the vtable to traverse the tree.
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

#include "pubnub/error.h"
#include "pubnub/providers/serialization.h"
#include "pubnub/providers/transport_types.h"

/* Internal wire declarations. */
#include "features/subscribe/subscribe_wire_internal.h"

/* Provided by the linked serialization provider. */
extern pubnub_serialization_provider_t* pn_serialization_default(void);

static pubnub_http_request_t make_request(void)
{
    pubnub_http_request_t req;
    memset(&req, 0, sizeof(req));
    return req;
}

static void test_build_handshake_basic(void** state)
{
    (void)state;
    pubnub_http_request_t request = make_request();

    pn_subscribe_wire_inputs_t inputs = {
        .subscribe_key  = "sub-c-key",
        .channels       = "my-channel",
        .channel_groups = NULL,
        .filter_expr    = NULL,
        .heartbeat_sec  = 0,
        .timeout_ms     = 310000,
    };

    pubnub_res_t rc = pn_subscribe_build_handshake(&request, &inputs);
    assert_int_equal(PUBNUB_OK, rc);

    /* Path: /v2/subscribe/sub-c-key/my-channel/0 */
    assert_int_equal(5, request.path_segment_count);
    assert_memory_equal(request.path_segments[0].ptr, "v2", 2);
    assert_memory_equal(request.path_segments[1].ptr, "subscribe", 9);
    assert_memory_equal(request.path_segments[2].ptr, "sub-c-key", 9);
    assert_memory_equal(request.path_segments[3].ptr, "my-channel", 10);
    assert_memory_equal(request.path_segments[4].ptr, "0", 1);

    /* Must have tt=0 query param. */
    assert_true(request.query_param_count >= 1);
    assert_memory_equal(request.query_params[0].key.ptr, "tt", 2);
    assert_memory_equal(request.query_params[0].value.ptr, "0", 1);

    assert_int_equal(PUBNUB_HTTP_GET, request.method);
    assert_int_equal(310000, request.timeout_ms);
}

static void test_build_handshake_with_filter(void** state)
{
    (void)state;
    pubnub_http_request_t request = make_request();

    pn_subscribe_wire_inputs_t inputs = {
        .subscribe_key  = "sub-c-key",
        .channels       = "ch1,ch2",
        .channel_groups = NULL,
        .filter_expr    = "uuid != 'bot'",
        .heartbeat_sec  = 0,
        .timeout_ms     = 310000,
    };

    pubnub_res_t rc = pn_subscribe_build_handshake(&request, &inputs);
    assert_int_equal(PUBNUB_OK, rc);

    /* Find filter-expr among query params. */
    int found = 0;
    for (unsigned int i = 0; i < request.query_param_count; i++) {
        if (11 == request.query_params[i].key.len
            && 0 == memcmp(request.query_params[i].key.ptr, "filter-expr", 11)) {
            found = 1;
            assert_non_null(request.query_params[i].value.ptr);
            break;
        }
    }
    assert_int_equal(1, found);
}

static void test_build_handshake_with_groups(void** state)
{
    (void)state;
    pubnub_http_request_t request = make_request();

    pn_subscribe_wire_inputs_t inputs = {
        .subscribe_key  = "sub-c-key",
        .channels       = "ch1",
        .channel_groups = "grp1,grp2",
        .filter_expr    = NULL,
        .heartbeat_sec  = 0,
        .timeout_ms     = 310000,
    };

    pubnub_res_t rc = pn_subscribe_build_handshake(&request, &inputs);
    assert_int_equal(PUBNUB_OK, rc);

    /* Find channel-group among query params. PN_ENCODE_KEEP_COMMAS
     * encodes reserved chars but preserves commas as delimiters. */
    int found = 0;
    for (unsigned int i = 0; i < request.query_param_count; i++) {
        if (13 == request.query_params[i].key.len
            && 0 == memcmp(request.query_params[i].key.ptr, "channel-group", 13)) {
            found = 1;
            assert_memory_equal(request.query_params[i].value.ptr, "grp1,grp2", 9);
            break;
        }
    }
    assert_int_equal(1, found);
}

static void test_build_handshake_with_heartbeat(void** state)
{
    (void)state;
    pubnub_http_request_t request = make_request();

    pn_subscribe_wire_inputs_t inputs = {
        .subscribe_key  = "sub-c-key",
        .channels       = "ch1",
        .channel_groups = NULL,
        .filter_expr    = NULL,
        .heartbeat_sec  = 300,
        .timeout_ms     = 310000,
    };

    pubnub_res_t rc = pn_subscribe_build_handshake(&request, &inputs);
    assert_int_equal(PUBNUB_OK, rc);

    /* Find heartbeat among query params. */
    int found = 0;
    for (unsigned int i = 0; i < request.query_param_count; i++) {
        if (9 == request.query_params[i].key.len
            && 0 == memcmp(request.query_params[i].key.ptr, "heartbeat", 9)) {
            found = 1;
            assert_memory_equal(request.query_params[i].value.ptr, "300", 3);
            break;
        }
    }
    assert_int_equal(1, found);
}

static void test_build_receive_with_cursor(void** state)
{
    (void)state;
    pubnub_http_request_t request = make_request();

    pn_subscribe_wire_inputs_t inputs = {
        .subscribe_key  = "sub-c-key",
        .channels       = "chat",
        .channel_groups = NULL,
        .filter_expr    = NULL,
        .heartbeat_sec  = 0,
        .timeout_ms     = 310000,
    };

    pn_subscribe_cursor_t cursor = {0};
    memcpy(cursor.timetoken, "17001234567890123", 17);
    cursor.timetoken_len = 17;
    cursor.region        = 42;

    pubnub_res_t rc = pn_subscribe_build_receive(&request, &inputs, &cursor);
    assert_int_equal(PUBNUB_OK, rc);

    /* tt must be the cursor timetoken. */
    int tt_found = 0;
    int tr_found = 0;
    for (unsigned int i = 0; i < request.query_param_count; i++) {
        if (2 == request.query_params[i].key.len
            && 0 == memcmp(request.query_params[i].key.ptr, "tt", 2)) {
            tt_found = 1;
            assert_memory_equal(
                request.query_params[i].value.ptr, "17001234567890123", 17);
        }
        if (2 == request.query_params[i].key.len
            && 0 == memcmp(request.query_params[i].key.ptr, "tr", 2)) {
            tr_found = 1;
            assert_memory_equal(request.query_params[i].value.ptr, "42", 2);
        }
    }
    assert_int_equal(1, tt_found);
    assert_int_equal(1, tr_found);
}

static void test_build_receive_zero_region_omits_tr(void** state)
{
    (void)state;
    pubnub_http_request_t request = make_request();

    pn_subscribe_wire_inputs_t inputs = {
        .subscribe_key  = "sub-c-key",
        .channels       = "chat",
        .channel_groups = NULL,
        .filter_expr    = NULL,
        .heartbeat_sec  = 0,
        .timeout_ms     = 310000,
    };

    pn_subscribe_cursor_t cursor = {0};
    memcpy(cursor.timetoken, "17001234567890123", 17);
    cursor.timetoken_len = 17;
    cursor.region        = 0;

    pubnub_res_t rc = pn_subscribe_build_receive(&request, &inputs, &cursor);
    assert_int_equal(PUBNUB_OK, rc);

    /* tr must NOT appear when region is 0. */
    for (unsigned int i = 0; i < request.query_param_count; i++) {
        if (2 == request.query_params[i].key.len
            && 0 == memcmp(request.query_params[i].key.ptr, "tr", 2)) {
            fail_msg("tr query param should be omitted when region is 0");
        }
    }
}

static void test_build_handshake_null_request(void** state)
{
    (void)state;
    pn_subscribe_wire_inputs_t inputs = {
        .subscribe_key = "sub-c-key",
        .channels      = "ch",
    };
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_subscribe_build_handshake(NULL, &inputs));
}

static void test_build_handshake_null_inputs(void** state)
{
    (void)state;
    pubnub_http_request_t request = make_request();
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_subscribe_build_handshake(&request, NULL));
}

static void test_build_handshake_null_subscribe_key(void** state)
{
    (void)state;
    pubnub_http_request_t      request = make_request();
    pn_subscribe_wire_inputs_t inputs  = {
         .subscribe_key = NULL,
         .channels      = "ch",
    };
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_subscribe_build_handshake(&request, &inputs));
}

static void test_build_handshake_null_channels(void** state)
{
    (void)state;
    pubnub_http_request_t      request = make_request();
    pn_subscribe_wire_inputs_t inputs  = {
         .subscribe_key = "sub-c-key",
         .channels      = NULL,
    };
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_subscribe_build_handshake(&request, &inputs));
}

static void test_build_receive_null_cursor(void** state)
{
    (void)state;
    pubnub_http_request_t      request = make_request();
    pn_subscribe_wire_inputs_t inputs  = {
         .subscribe_key = "sub-c-key",
         .channels      = "ch",
    };
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_subscribe_build_receive(&request, &inputs, NULL));
}

static void test_build_receive_empty_timetoken(void** state)
{
    (void)state;
    pubnub_http_request_t      request = make_request();
    pn_subscribe_wire_inputs_t inputs  = {
         .subscribe_key = "sub-c-key",
         .channels      = "ch",
    };
    pn_subscribe_cursor_t cursor = {0};
    /* timetoken_len = 0 → invalid. */
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT,
                     pn_subscribe_build_receive(&request, &inputs, &cursor));
}

static void test_response_validator_valid_object(void** state)
{
    (void)state;
    const uint8_t body[] =
        "{\"t\":{\"t\":\"17001234567890123\",\"r\":1},\"m\":[]}";
    assert_int_equal(
        PUBNUB_OK, pn_subscribe_response_validator(body, sizeof(body) - 1, 200));
}

static void test_response_validator_http_403(void** state)
{
    (void)state;
    const uint8_t body[] = "{\"error\":true}";
    assert_int_equal(PUBNUB_ERR_SERVER,
                     pn_subscribe_response_validator(body, sizeof(body) - 1, 403));
}

static void test_response_validator_http_500(void** state)
{
    (void)state;
    const uint8_t body[] = "{\"error\":\"internal\"}";
    assert_int_equal(PUBNUB_ERR_SERVER,
                     pn_subscribe_response_validator(body, sizeof(body) - 1, 500));
}

static void test_response_validator_not_json_object(void** state)
{
    (void)state;
    const uint8_t body[] = "[1,\"Sent\"]";
    assert_int_equal(PUBNUB_ERR_SERIALIZATION,
                     pn_subscribe_response_validator(body, sizeof(body) - 1, 200));
}

static void test_response_validator_empty_body(void** state)
{
    (void)state;
    assert_int_equal(PUBNUB_ERR_SERIALIZATION,
                     pn_subscribe_response_validator(NULL, 0, 200));
}

static void test_response_validator_too_short(void** state)
{
    (void)state;
    const uint8_t body[] = "{}";
    assert_int_equal(PUBNUB_ERR_SERIALIZATION,
                     pn_subscribe_response_validator(body, sizeof(body) - 1, 200));
}

static void test_response_validator_leading_whitespace(void** state)
{
    (void)state;
    const uint8_t body[] = "  \t{\"t\":{\"t\":\"0\",\"r\":0},\"m\":[]}";
    assert_int_equal(
        PUBNUB_OK, pn_subscribe_response_validator(body, sizeof(body) - 1, 200));
}

static void test_parse_response_basic_envelope(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] =
        "{\"t\":{\"t\":\"17001234567890123\",\"r\":42},\"m\":[]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(17, out.cursor.timetoken_len);
    assert_memory_equal(out.cursor.timetoken, "17001234567890123", 17);
    assert_int_equal(42, out.cursor.region);
    assert_int_equal(0, out.message_count);
    assert_int_equal(0, out.truncated);

    serial->value_destroy(serial, out._tree);
}

static void test_parse_response_with_messages(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] =
        "{\"t\":{\"t\":\"17001234567890124\",\"r\":1},"
        "\"m\":[{\"c\":\"chat\",\"d\":\"hello\",\"i\":\"user1\","
        "\"p\":{\"t\":\"17001234567890100\",\"r\":1}}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(1, out.message_count);

    /* Verify first message fields. */
    assert_int_equal(PUBNUB_SUBSCRIBE_MESSAGE, out.messages[0].type);
    assert_int_equal(4, out.messages[0].channel.len);
    assert_memory_equal(out.messages[0].channel.ptr, "chat", 4);
    assert_non_null(out.messages[0].payload);
    size_t      msg_len = 0;
    const char* msg_str =
        serial->value_as_string(out.messages[0].payload, &msg_len);
    assert_non_null(msg_str);
    assert_int_equal(5, msg_len);
    assert_memory_equal(msg_str, "hello", 5);
    assert_int_equal(5, out.messages[0].publisher.len);
    assert_memory_equal(out.messages[0].publisher.ptr, "user1", 5);

    serial->value_destroy(serial, out._tree);
}

static void test_parse_response_all_event_fields(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    /* A single message carrying every documented wire field:
     * e (type), f (flags), c (channel), b (subscription),
     * i (publisher), cmt (custom message type), d (payload),
     * u (user metadata), and p.t (publish timetoken). */
    const char body[] =
        "{\"t\":{\"t\":\"17001234567890300\",\"r\":7},"
        "\"m\":[{\"e\":0,\"f\":513,\"c\":\"room-42\",\"b\":\"room-*\","
        "\"i\":\"alice\",\"cmt\":\"text\",\"d\":\"hi there\","
        "\"u\":{\"lang\":\"en\"},"
        "\"p\":{\"t\":\"17001234567890299\",\"r\":7}}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(1, out.message_count);

    const pubnub_subscribe_event_t* ev = &out.messages[0];
    assert_int_equal(PUBNUB_SUBSCRIBE_MESSAGE, ev->type);
    assert_int_equal(513, ev->flags);
    assert_int_equal(7, ev->channel.len);
    assert_memory_equal(ev->channel.ptr, "room-42", 7);
    assert_int_equal(6, ev->subscription.len);
    assert_memory_equal(ev->subscription.ptr, "room-*", 6);
    assert_int_equal(5, ev->publisher.len);
    assert_memory_equal(ev->publisher.ptr, "alice", 5);
    assert_int_equal(4, ev->custom_message_type.len);
    assert_memory_equal(ev->custom_message_type.ptr, "text", 4);
    assert_int_equal(17, ev->timetoken.len);
    assert_memory_equal(ev->timetoken.ptr, "17001234567890299", 17);

    assert_non_null(ev->payload);
    size_t      plen = 0;
    const char* pstr = serial->value_as_string(ev->payload, &plen);
    assert_non_null(pstr);
    assert_int_equal(8, plen);
    assert_memory_equal(pstr, "hi there", 8);

    assert_non_null(ev->user_metadata);

    serial->value_destroy(serial, out._tree);
}

/* Parse a single-message envelope and assert its decoded event type. */
static void parse_and_assert_type(const char*                     body,
                                  pubnub_subscribe_message_type_t expected)
{
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(1, out.message_count);
    assert_int_equal(expected, out.messages[0].type);

    serial->value_destroy(serial, out._tree);
}

static void test_parse_response_type_message_default(void** state)
{
    (void)state;
    /* "e" absent -> defaults to MESSAGE. */
    parse_and_assert_type("{\"t\":{\"t\":\"1\",\"r\":0},"
                          "\"m\":[{\"c\":\"ch\",\"d\":\"m\"}]}",
                          PUBNUB_SUBSCRIBE_MESSAGE);
}

static void test_parse_response_type_signal(void** state)
{
    (void)state;
    parse_and_assert_type("{\"t\":{\"t\":\"1\",\"r\":0},"
                          "\"m\":[{\"e\":1,\"c\":\"sig-ch\",\"d\":\"ping\"}]}",
                          PUBNUB_SUBSCRIBE_SIGNAL);
}

static void test_parse_response_type_app_context(void** state)
{
    (void)state;
    parse_and_assert_type("{\"t\":{\"t\":\"1\",\"r\":0},"
                          "\"m\":[{\"e\":2,\"c\":\"obj-ch\",\"d\":{}}]}",
                          PUBNUB_SUBSCRIBE_APP_CONTEXT);
}

static void test_parse_response_type_message_action(void** state)
{
    (void)state;
    parse_and_assert_type("{\"t\":{\"t\":\"1\",\"r\":0},"
                          "\"m\":[{\"e\":3,\"c\":\"act-ch\",\"d\":{}}]}",
                          PUBNUB_SUBSCRIBE_MESSAGE_ACTION);
}

static void test_parse_response_type_file(void** state)
{
    (void)state;
    parse_and_assert_type("{\"t\":{\"t\":\"1\",\"r\":0},"
                          "\"m\":[{\"e\":4,\"c\":\"file-ch\",\"d\":{}}]}",
                          PUBNUB_SUBSCRIBE_FILE);
}

static void test_parse_response_missing_optional_fields(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    /* Only channel and payload present; every optional field omitted. */
    const char body[] = "{\"t\":{\"t\":\"17001234567890301\",\"r\":0},"
                        "\"m\":[{\"c\":\"bare-ch\",\"d\":\"x\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(1, out.message_count);

    const pubnub_subscribe_event_t* ev = &out.messages[0];
    assert_int_equal(PUBNUB_SUBSCRIBE_MESSAGE, ev->type);
    assert_int_equal(0, ev->flags);
    assert_int_equal(7, ev->channel.len);
    assert_memory_equal(ev->channel.ptr, "bare-ch", 7);
    /* "b" absent: subscription falls back to the raw channel value. */
    assert_int_equal(7, ev->subscription.len);
    assert_memory_equal(ev->subscription.ptr, "bare-ch", 7);
    /* Other absent optional views default to zero-length. */
    assert_int_equal(0, ev->publisher.len);
    assert_int_equal(0, ev->custom_message_type.len);
    assert_int_equal(0, ev->timetoken.len);
    assert_null(ev->user_metadata);
    assert_non_null(ev->payload);

    serial->value_destroy(serial, out._tree);
}

static void test_parse_response_empty_message_list(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] =
        "{\"t\":{\"t\":\"17001234567890302\",\"r\":3},\"m\":[]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.message_count);
    assert_int_equal(0, out.truncated);
    /* Cursor still advances even with no messages. */
    assert_int_equal(17, out.cursor.timetoken_len);
    assert_memory_equal(out.cursor.timetoken, "17001234567890302", 17);
    assert_int_equal(3, out.cursor.region);

    serial->value_destroy(serial, out._tree);
}

static void test_parse_response_multiple_messages(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890303\",\"r\":1},"
                        "\"m\":[{\"c\":\"ch-a\",\"d\":\"a\"},"
                        "{\"c\":\"ch-b\",\"d\":\"b\"},"
                        "{\"c\":\"ch-c\",\"d\":\"c\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(3, out.message_count);
    assert_memory_equal(out.messages[0].channel.ptr, "ch-a", 4);
    assert_memory_equal(out.messages[1].channel.ptr, "ch-b", 4);
    assert_memory_equal(out.messages[2].channel.ptr, "ch-c", 4);

    serial->value_destroy(serial, out._tree);
}

static void test_parse_response_channel_distinct_from_subscription(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    /* "c" is the concrete channel, "b" is the subscription match
     * pattern (wildcard or group). They must be surfaced separately. */
    const char body[] = "{\"t\":{\"t\":\"17001234567890304\",\"r\":0},"
                        "\"m\":[{\"c\":\"room.lobby\",\"b\":\"room.*\","
                        "\"d\":\"hey\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(1, out.message_count);

    const pubnub_subscribe_event_t* ev = &out.messages[0];
    assert_int_equal(10, ev->channel.len);
    assert_memory_equal(ev->channel.ptr, "room.lobby", 10);
    assert_int_equal(6, ev->subscription.len);
    assert_memory_equal(ev->subscription.ptr, "room.*", 6);
    /* The two views must not alias the same bytes. */
    assert_int_not_equal(ev->channel.len, ev->subscription.len);

    serial->value_destroy(serial, out._tree);
}

static void test_parse_response_presence_channel(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    /* Presence channel: type becomes PRESENCE and the channel view loses
     * the suffix; with "b" absent, subscription keeps the raw channel. */
    const char body[] = "{\"t\":{\"t\":\"17001234567890125\",\"r\":0},"
                        "\"m\":[{\"c\":\"chat-pnpres\",\"d\":\"join\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(1, out.message_count);
    assert_int_equal(PUBNUB_SUBSCRIBE_PRESENCE, out.messages[0].type);
    /* Channel is "chat" with -pnpres stripped. */
    assert_int_equal(4, out.messages[0].channel.len);
    assert_memory_equal(out.messages[0].channel.ptr, "chat", 4);
    /* Subscription keeps the raw "chat-pnpres" (b<-c fallback, no strip). */
    assert_int_equal(11, out.messages[0].subscription.len);
    assert_memory_equal(out.messages[0].subscription.ptr, "chat-pnpres", 11);

    serial->value_destroy(serial, out._tree);
}

/* Presence event with an explicit wildcard "b" keeps the raw subscription
 * (including -pnpres) while the channel view is narrowed to its base. */
static void test_parse_response_presence_subscription_raw(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890126\",\"r\":0},"
                        "\"m\":[{\"c\":\"room-pnpres\",\"b\":\"room.*-pnpres\","
                        "\"d\":\"join\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(1, out.message_count);
    assert_int_equal(PUBNUB_SUBSCRIBE_PRESENCE, out.messages[0].type);
    assert_int_equal(4, out.messages[0].channel.len);
    assert_memory_equal(out.messages[0].channel.ptr, "room", 4);
    assert_int_equal(13, out.messages[0].subscription.len);
    assert_memory_equal(out.messages[0].subscription.ptr, "room.*-pnpres", 13);

    serial->value_destroy(serial, out._tree);
}

/* An exact-length "-pnpres" channel (no base) is NOT treated as a presence
 * suffix: the base must be non-empty (len > 7). */
static void test_parse_response_bare_pnpres_not_stripped(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890127\",\"r\":0},"
                        "\"m\":[{\"c\":\"-pnpres\",\"d\":\"x\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(1, out.message_count);
    assert_int_equal(PUBNUB_SUBSCRIBE_MESSAGE, out.messages[0].type);
    assert_int_equal(7, out.messages[0].channel.len);
    assert_memory_equal(out.messages[0].channel.ptr, "-pnpres", 7);

    serial->value_destroy(serial, out._tree);
}

static void test_parse_response_malformed_body(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "not json at all";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_ERR_SERIALIZATION, rc);
    assert_null(out._tree);
}

static void test_parse_response_missing_cursor(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    /* Valid JSON object but no "t" cursor field. */
    const char body[] = "{\"m\":[]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_ERR_SERIALIZATION, rc);
}

static void test_parse_response_rejects_non_digit_cursor(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    /* A MITM/compromised server returns a short non-numeric timetoken
     * that would otherwise be spliced verbatim into the tt= param. */
    const char body[] = "{\"t\":{\"t\":\"1700abc\",\"r\":1},\"m\":[]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_ERR_SERIALIZATION, rc);
    assert_null(out._tree);
}

static void test_parse_response_rejects_symbol_cursor(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    /* Path-traversal / delimiter bytes must never reach the query. */
    const char body[] = "{\"t\":{\"t\":\"170/../\",\"r\":1},\"m\":[]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_ERR_SERIALIZATION, rc);
    assert_null(out._tree);
}

static void test_parse_response_accepts_17_digit_cursor(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] =
        "{\"t\":{\"t\":\"17001234567890123\",\"r\":7},\"m\":[]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(17, out.cursor.timetoken_len);
    assert_memory_equal(out.cursor.timetoken, "17001234567890123", 17);
    assert_int_equal(7, out.cursor.region);

    serial->value_destroy(serial, out._tree);
}

static void test_parse_response_null_serial(void** state)
{
    (void)state;
    const char body[] = "{\"t\":{\"t\":\"0\",\"r\":0},\"m\":[]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        NULL, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_ERR_SERIALIZATION, rc);
}

static void test_parse_response_null_body(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t rc = pn_subscribe_parse_response(serial, NULL, NULL, 0, &out);

    assert_int_equal(PUBNUB_ERR_SERIALIZATION, rc);
}

static void test_parse_response_null_out(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"0\",\"r\":0},\"m\":[]}";

    pubnub_res_t rc = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), NULL);

    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, rc);
}

/* A message without a usable "c" marks the whole batch malformed: PUBNUB_OK,
 * no messages, malformed set, cursor kept, tree still returned to destroy. */
static void test_parse_response_missing_channel_marks_malformed(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890400\",\"r\":2},"
                        "\"m\":[{\"d\":\"x\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.message_count);
    assert_int_equal(1, out.malformed);
    assert_non_null(out._tree);
    /* Cursor still extracted so the next request steps over the batch. */
    assert_int_equal(17, out.cursor.timetoken_len);
    assert_memory_equal(out.cursor.timetoken, "17001234567890400", 17);
    assert_int_equal(2, out.cursor.region);

    serial->value_destroy(serial, out._tree);
}

/* One bad message between good ones drops the whole batch (whole-bulk
 * drop): no event survives, only the cursor. */
static void test_parse_response_good_bad_good_drops_all(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890401\",\"r\":0},"
                        "\"m\":[{\"c\":\"ch-a\",\"d\":\"a\"},"
                        "{\"d\":\"b\"},"
                        "{\"c\":\"ch-c\",\"d\":\"c\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.message_count);
    assert_int_equal(1, out.malformed);
    assert_int_equal(17, out.cursor.timetoken_len);

    serial->value_destroy(serial, out._tree);
}

/* An empty-string "c" cannot route and is treated as malformed. */
static void test_parse_response_empty_channel_marks_malformed(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890402\",\"r\":0},"
                        "\"m\":[{\"c\":\"\",\"d\":\"x\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.message_count);
    assert_int_equal(1, out.malformed);

    serial->value_destroy(serial, out._tree);
}

/* A non-string "c" (number) cannot be read as a name — malformed. */
static void test_parse_response_numeric_channel_marks_malformed(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890403\",\"r\":0},"
                        "\"m\":[{\"c\":42,\"d\":\"x\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.message_count);
    assert_int_equal(1, out.malformed);

    serial->value_destroy(serial, out._tree);
}

/* A non-string "c" (object) is malformed. */
static void test_parse_response_object_channel_marks_malformed(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890404\",\"r\":0},"
                        "\"m\":[{\"c\":{\"x\":1},\"d\":\"x\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.message_count);
    assert_int_equal(1, out.malformed);

    serial->value_destroy(serial, out._tree);
}

/* A JSON null "c" is malformed. */
static void test_parse_response_null_channel_marks_malformed(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890405\",\"r\":0},"
                        "\"m\":[{\"c\":null,\"d\":\"x\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.message_count);
    assert_int_equal(1, out.malformed);

    serial->value_destroy(serial, out._tree);
}

/* A non-object element in "m" (number) is malformed. */
static void test_parse_response_numeric_element_marks_malformed(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890406\",\"r\":0},"
                        "\"m\":[42]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.message_count);
    assert_int_equal(1, out.malformed);

    serial->value_destroy(serial, out._tree);
}

/* A non-object element in "m" (array) is malformed. */
static void test_parse_response_array_element_marks_malformed(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890407\",\"r\":0},"
                        "\"m\":[[1,2,3]]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.message_count);
    assert_int_equal(1, out.malformed);

    serial->value_destroy(serial, out._tree);
}

/* A non-object element in "m" (string) is malformed. */
static void test_parse_response_string_element_marks_malformed(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890408\",\"r\":0},"
                        "\"m\":[\"not-an-object\"]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.message_count);
    assert_int_equal(1, out.malformed);

    serial->value_destroy(serial, out._tree);
}

/* A JSON null element in "m" is malformed. */
static void test_parse_response_null_element_marks_malformed(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890409\",\"r\":0},"
                        "\"m\":[null]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.message_count);
    assert_int_equal(1, out.malformed);

    serial->value_destroy(serial, out._tree);
}

/* A present "b" with a missing "c" is still malformed — the channel is
 * what routes, not the subscription match. */
static void test_parse_response_b_present_c_missing_marks_malformed(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890410\",\"r\":0},"
                        "\"m\":[{\"b\":\"the-group\",\"d\":\"x\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.message_count);
    assert_int_equal(1, out.malformed);

    serial->value_destroy(serial, out._tree);
}

/* An empty-string "b" with a valid "c" is NOT malformed: the subscription
 * falls back to the raw channel and the message is kept. */
static void test_parse_response_empty_b_falls_back_to_channel(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890411\",\"r\":0},"
                        "\"m\":[{\"c\":\"room\",\"b\":\"\",\"d\":\"x\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.malformed);
    assert_int_equal(1, out.message_count);
    assert_int_equal(4, out.messages[0].channel.len);
    assert_memory_equal(out.messages[0].channel.ptr, "room", 4);
    assert_int_equal(4, out.messages[0].subscription.len);
    assert_memory_equal(out.messages[0].subscription.ptr, "room", 4);

    serial->value_destroy(serial, out._tree);
}

/* A presence channel "x-pnpres" with no "b": channel narrows to "x",
 * subscription keeps the raw suffixed value. */
static void test_parse_response_presence_no_b_keeps_raw(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    const char body[] = "{\"t\":{\"t\":\"17001234567890412\",\"r\":0},"
                        "\"m\":[{\"c\":\"x-pnpres\",\"d\":\"join\"}]}";

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.malformed);
    assert_int_equal(1, out.message_count);
    assert_int_equal(PUBNUB_SUBSCRIBE_PRESENCE, out.messages[0].type);
    assert_int_equal(1, out.messages[0].channel.len);
    assert_memory_equal(out.messages[0].channel.ptr, "x", 1);
    assert_int_equal(8, out.messages[0].subscription.len);
    assert_memory_equal(out.messages[0].subscription.ptr, "x-pnpres", 8);

    serial->value_destroy(serial, out._tree);
}

/* Build a batch body with `good` well-formed messages, optionally
 * followed by one channel-less (bad) message. Caller frees. */
static char* build_batch_body(size_t good, int trailing_bad)
{
    size_t cap = 128 + good * 24;
    char*  buf = (char*)malloc(cap);
    size_t off;
    size_t i;

    assert_non_null(buf);
    off = (size_t)snprintf(
        buf, cap, "{\"t\":{\"t\":\"17009999999999999\",\"r\":0},\"m\":[");
    for (i = 0; i < good; ++i) {
        off += (size_t)snprintf(buf + off,
                                cap - off,
                                "%s{\"c\":\"ch\",\"d\":\"x\"}",
                                (0 == i) ? "" : ",");
    }
    if (trailing_bad) {
        off += (size_t)snprintf(
            buf + off, cap - off, "%s{\"d\":\"x\"}", (0 == good) ? "" : ",");
    }
    snprintf(buf + off, cap - off, "]}");
    return buf;
}

/* Exactly MAX_BATCH_SIZE good messages parse fully with no truncation and
 * no malformed flag. */
static void test_parse_response_full_batch_no_truncation(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    char* body = build_batch_body(PUBNUB_CFG_SUBSCRIBE_MAX_BATCH_SIZE, 0);

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.malformed);
    assert_int_equal(0, out.truncated);
    assert_int_equal(PUBNUB_CFG_SUBSCRIBE_MAX_BATCH_SIZE, out.message_count);

    serial->value_destroy(serial, out._tree);
    free(body);
}

/* A bad element located ONLY beyond the batch cap is never inspected:
 * the response truncates (malformed stays 0, count == cap). */
static void test_parse_response_bad_beyond_cap_not_inspected(void** state)
{
    (void)state;
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);

    /* cap good messages + 1 trailing bad == cap+1 elements; the bad one
     * sits at index cap, outside [0,cap). */
    char* body = build_batch_body(PUBNUB_CFG_SUBSCRIBE_MAX_BATCH_SIZE, 1);

    pn_subscribe_parsed_response_t out = {0};
    pubnub_res_t                   rc  = pn_subscribe_parse_response(
        serial, NULL, (const uint8_t*)body, strlen(body), &out);

    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(0, out.malformed);
    assert_int_equal(1, out.truncated);
    assert_int_equal(PUBNUB_CFG_SUBSCRIBE_MAX_BATCH_SIZE, out.message_count);

    serial->value_destroy(serial, out._tree);
    free(body);
}

static void parse_ok(const char* body, pn_subscribe_parsed_response_t* out)
{
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    assert_non_null(serial);
    memset(out, 0, sizeof(*out));
    assert_int_equal(PUBNUB_OK,
                     pn_subscribe_parse_response(
                         serial, NULL, (const uint8_t*)body, strlen(body), out));
}

static void destroy_tree(pn_subscribe_parsed_response_t* out)
{
    pubnub_serialization_provider_t* serial = pn_serialization_default();
    serial->value_destroy(serial, out->_tree);
}

static void test_parse_response_unknown_type_positive_skipped(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_ok("{\"t\":{\"t\":\"42\",\"r\":3},"
             "\"m\":[{\"c\":\"ch\",\"e\":6,\"d\":\"x\"}]}",
             &out);
    assert_int_equal(0, out.malformed);
    assert_int_equal(0, out.message_count);
    assert_string_equal("42", out.cursor.timetoken);
    assert_int_equal(3, out.cursor.region);
    destroy_tree(&out);
}

static void test_parse_response_unknown_type_negative_skipped(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_ok("{\"t\":{\"t\":\"42\",\"r\":0},"
             "\"m\":[{\"c\":\"ch\",\"e\":-5,\"d\":\"x\"}]}",
             &out);
    assert_int_equal(0, out.malformed);
    assert_int_equal(0, out.message_count);
    destroy_tree(&out);
}

static void test_parse_response_unknown_type_non_numeric_skipped(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_ok("{\"t\":{\"t\":\"42\",\"r\":0},"
             "\"m\":[{\"c\":\"ch\",\"e\":\"abc\",\"d\":\"x\"}]}",
             &out);
    assert_int_equal(0, out.malformed);
    assert_int_equal(0, out.message_count);
    destroy_tree(&out);
}

static void test_parse_response_unknown_type_neighbors_preserved(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_ok("{\"t\":{\"t\":\"99\",\"r\":1},\"m\":["
             "{\"c\":\"a\",\"d\":\"1\"},"
             "{\"c\":\"bad1\",\"e\":7},"
             "{\"c\":\"b\",\"e\":1,\"d\":\"2\"},"
             "{\"c\":\"bad2\",\"e\":\"zz\"},"
             "{\"c\":\"c\",\"e\":4,\"d\":\"3\"}]}",
             &out);
    assert_int_equal(0, out.malformed);
    assert_int_equal(3, out.message_count);
    assert_int_equal(1, out.messages[0].channel.len);
    assert_memory_equal(out.messages[0].channel.ptr, "a", 1);
    assert_int_equal(PUBNUB_SUBSCRIBE_MESSAGE, out.messages[0].type);
    assert_memory_equal(out.messages[1].channel.ptr, "b", 1);
    assert_int_equal(PUBNUB_SUBSCRIBE_SIGNAL, out.messages[1].type);
    assert_memory_equal(out.messages[2].channel.ptr, "c", 1);
    assert_int_equal(PUBNUB_SUBSCRIBE_FILE, out.messages[2].type);
    assert_string_equal("99", out.cursor.timetoken);
    destroy_tree(&out);
}

static void test_parse_response_skipped_event_does_not_leak_fields(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_ok("{\"t\":{\"t\":\"5\",\"r\":0},\"m\":["
             "{\"c\":\"bad\",\"e\":9,\"f\":512,\"b\":\"wild.*\","
             "\"i\":\"pub\",\"cmt\":\"kind\",\"p\":{\"t\":\"777\"},"
             "\"d\":\"x\",\"u\":{}},"
             "{\"c\":\"ok\",\"d\":\"y\"}]}",
             &out);
    assert_int_equal(1, out.message_count);
    assert_memory_equal(out.messages[0].channel.ptr, "ok", 2);
    assert_int_equal(0, out.messages[0].flags);
    assert_int_equal(PUBNUB_SUBSCRIBE_MESSAGE, out.messages[0].type);
    assert_int_equal(2, out.messages[0].subscription.len);
    assert_memory_equal(out.messages[0].subscription.ptr, "ok", 2);
    assert_int_equal(0, out.messages[0].publisher.len);
    assert_int_equal(0, out.messages[0].custom_message_type.len);
    assert_int_equal(0, out.messages[0].timetoken.len);
    assert_null(out.messages[0].user_metadata);
    destroy_tree(&out);
}

static void test_parse_response_unknown_type_then_missing_channel_rejects(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_ok("{\"t\":{\"t\":\"5\",\"r\":0},\"m\":["
             "{\"c\":\"a\",\"d\":\"1\"},"
             "{\"c\":\"bad\",\"e\":9},"
             "{\"d\":\"nochannel\"}]}",
             &out);
    assert_int_equal(1, out.malformed);
    assert_int_equal(0, out.message_count);
    assert_string_equal("5", out.cursor.timetoken);
    destroy_tree(&out);
}

static void test_parse_response_unknown_type_then_non_object_rejects(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_ok("{\"t\":{\"t\":\"5\",\"r\":0},\"m\":["
             "{\"c\":\"bad\",\"e\":9},"
             "\"str\"]}",
             &out);
    assert_int_equal(1, out.malformed);
    assert_int_equal(0, out.message_count);
    assert_string_equal("5", out.cursor.timetoken);
    destroy_tree(&out);
}

static void test_parse_response_presence_unknown_event_type_skipped(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_ok("{\"t\":{\"t\":\"1\",\"r\":0},\"m\":["
             "{\"c\":\"x-pnpres\",\"e\":9}]}",
             &out);
    assert_int_equal(0, out.malformed);
    assert_int_equal(0, out.message_count);
    assert_string_equal("1", out.cursor.timetoken);
    destroy_tree(&out);
}

static void test_parse_response_presence_non_integer_event_type_skipped(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_ok("{\"t\":{\"t\":\"1\",\"r\":0},\"m\":["
             "{\"c\":\"x-pnpres\",\"e\":\"abc\"}]}",
             &out);
    assert_int_equal(0, out.malformed);
    assert_int_equal(0, out.message_count);
    destroy_tree(&out);
}

static void test_parse_response_presence_without_event_type_is_presence(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_ok("{\"t\":{\"t\":\"1\",\"r\":0},\"m\":["
             "{\"c\":\"x-pnpres\"}]}",
             &out);
    assert_int_equal(0, out.malformed);
    assert_int_equal(1, out.message_count);
    assert_int_equal(PUBNUB_SUBSCRIBE_PRESENCE, (int)out.messages[0].type);
    assert_int_equal(1, out.messages[0].channel.len);
    assert_memory_equal(out.messages[0].channel.ptr, "x", 1);
    assert_int_equal(8, out.messages[0].subscription.len);
    destroy_tree(&out);
}

/* A known "e" decides the type even on a -pnpres channel; the channel view is
 * narrowed only for the implied presence type, so it keeps the suffix here. */
static void test_parse_response_presence_known_event_type_signal(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_ok("{\"t\":{\"t\":\"1\",\"r\":0},\"m\":["
             "{\"c\":\"x-pnpres\",\"e\":1}]}",
             &out);
    assert_int_equal(1, out.message_count);
    assert_int_equal(PUBNUB_SUBSCRIBE_SIGNAL, (int)out.messages[0].type);
    assert_int_equal(8, out.messages[0].channel.len);
    assert_memory_equal(out.messages[0].channel.ptr, "x-pnpres", 8);
    destroy_tree(&out);
}

static void test_parse_response_presence_event_type_zero_is_message(void** state)
{
    (void)state;
    pn_subscribe_parsed_response_t out;
    parse_ok("{\"t\":{\"t\":\"1\",\"r\":0},\"m\":["
             "{\"c\":\"x-pnpres\",\"e\":0}]}",
             &out);
    assert_int_equal(1, out.message_count);
    assert_int_equal(PUBNUB_SUBSCRIBE_MESSAGE, (int)out.messages[0].type);
    assert_int_equal(8, out.messages[0].channel.len);
    destroy_tree(&out);
}

static void test_parse_response_known_types_accepted(void** state)
{
    (void)state;
    int e;
    /* Type 5 (Data Sync) also needs a valid payload; it is covered by
     * subscribe_data_sync_units.c. */
    for (e = 0; e <= 4; ++e) {
        char                           body[128];
        pn_subscribe_parsed_response_t out;
        snprintf(body,
                 sizeof(body),
                 "{\"t\":{\"t\":\"1\",\"r\":0},"
                 "\"m\":[{\"c\":\"ch\",\"e\":%d,\"d\":\"m\"}]}",
                 e);
        parse_ok(body, &out);
        assert_int_equal(1, out.message_count);
        assert_int_equal(e, (int)out.messages[0].type);
        destroy_tree(&out);
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Handshake builder */
        cmocka_unit_test(test_build_handshake_basic),
        cmocka_unit_test(test_build_handshake_with_filter),
        cmocka_unit_test(test_build_handshake_with_groups),
        cmocka_unit_test(test_build_handshake_with_heartbeat),
        /* Receive builder */
        cmocka_unit_test(test_build_receive_with_cursor),
        cmocka_unit_test(test_build_receive_zero_region_omits_tr),
        /* Null/invalid inputs */
        cmocka_unit_test(test_build_handshake_null_request),
        cmocka_unit_test(test_build_handshake_null_inputs),
        cmocka_unit_test(test_build_handshake_null_subscribe_key),
        cmocka_unit_test(test_build_handshake_null_channels),
        cmocka_unit_test(test_build_receive_null_cursor),
        cmocka_unit_test(test_build_receive_empty_timetoken),
        /* Response validator */
        cmocka_unit_test(test_response_validator_valid_object),
        cmocka_unit_test(test_response_validator_http_403),
        cmocka_unit_test(test_response_validator_http_500),
        cmocka_unit_test(test_response_validator_not_json_object),
        cmocka_unit_test(test_response_validator_empty_body),
        cmocka_unit_test(test_response_validator_too_short),
        cmocka_unit_test(test_response_validator_leading_whitespace),
        /* Response parser */
        cmocka_unit_test(test_parse_response_basic_envelope),
        cmocka_unit_test(test_parse_response_with_messages),
        cmocka_unit_test(test_parse_response_all_event_fields),
        cmocka_unit_test(test_parse_response_type_message_default),
        cmocka_unit_test(test_parse_response_type_signal),
        cmocka_unit_test(test_parse_response_type_app_context),
        cmocka_unit_test(test_parse_response_type_message_action),
        cmocka_unit_test(test_parse_response_type_file),
        cmocka_unit_test(test_parse_response_missing_optional_fields),
        cmocka_unit_test(test_parse_response_empty_message_list),
        cmocka_unit_test(test_parse_response_multiple_messages),
        cmocka_unit_test(test_parse_response_channel_distinct_from_subscription),
        cmocka_unit_test(test_parse_response_presence_channel),
        cmocka_unit_test(test_parse_response_presence_subscription_raw),
        cmocka_unit_test(test_parse_response_bare_pnpres_not_stripped),
        cmocka_unit_test(test_parse_response_malformed_body),
        cmocka_unit_test(test_parse_response_missing_cursor),
        cmocka_unit_test(test_parse_response_rejects_non_digit_cursor),
        cmocka_unit_test(test_parse_response_rejects_symbol_cursor),
        cmocka_unit_test(test_parse_response_accepts_17_digit_cursor),
        cmocka_unit_test(test_parse_response_null_serial),
        cmocka_unit_test(test_parse_response_null_body),
        cmocka_unit_test(test_parse_response_null_out),
        /* Malformed-batch handling (whole-bulk drop). */
        cmocka_unit_test(test_parse_response_missing_channel_marks_malformed),
        cmocka_unit_test(test_parse_response_good_bad_good_drops_all),
        cmocka_unit_test(test_parse_response_empty_channel_marks_malformed),
        cmocka_unit_test(test_parse_response_numeric_channel_marks_malformed),
        cmocka_unit_test(test_parse_response_object_channel_marks_malformed),
        cmocka_unit_test(test_parse_response_null_channel_marks_malformed),
        cmocka_unit_test(test_parse_response_numeric_element_marks_malformed),
        cmocka_unit_test(test_parse_response_array_element_marks_malformed),
        cmocka_unit_test(test_parse_response_string_element_marks_malformed),
        cmocka_unit_test(test_parse_response_null_element_marks_malformed),
        cmocka_unit_test(test_parse_response_b_present_c_missing_marks_malformed),
        cmocka_unit_test(test_parse_response_empty_b_falls_back_to_channel),
        cmocka_unit_test(test_parse_response_presence_no_b_keeps_raw),
        cmocka_unit_test(test_parse_response_full_batch_no_truncation),
        cmocka_unit_test(test_parse_response_bad_beyond_cap_not_inspected),

        /* Unknown event-type skipping. */
        cmocka_unit_test(test_parse_response_unknown_type_positive_skipped),
        cmocka_unit_test(test_parse_response_unknown_type_negative_skipped),
        cmocka_unit_test(test_parse_response_unknown_type_non_numeric_skipped),
        cmocka_unit_test(test_parse_response_unknown_type_neighbors_preserved),
        cmocka_unit_test(test_parse_response_skipped_event_does_not_leak_fields),
        cmocka_unit_test(test_parse_response_unknown_type_then_missing_channel_rejects),
        cmocka_unit_test(test_parse_response_unknown_type_then_non_object_rejects),
        cmocka_unit_test(test_parse_response_presence_unknown_event_type_skipped),
        cmocka_unit_test(test_parse_response_presence_non_integer_event_type_skipped),
        cmocka_unit_test(test_parse_response_presence_without_event_type_is_presence),
        cmocka_unit_test(test_parse_response_presence_known_event_type_signal),
        cmocka_unit_test(test_parse_response_presence_event_type_zero_is_message),
        cmocka_unit_test(test_parse_response_known_types_accepted),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
