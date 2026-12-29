/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::fetch_messages / delete_messages / message_counts through the real
 * SDK on the mock transport, with wire parity against the direct C call on a
 * second context and result parity against the C accessors (see
 * publish_units.cpp for the approach). Literal values are asserted as well, so
 * a test cannot pass by comparing a wrong value with itself.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <condition_variable>
#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "cpp/core/feature_fixture.hpp"

using pubnub::Client;
using pubnub::DeleteMessagesOptions;
using pubnub::DeleteMessagesResult;
using pubnub::FetchMessagesOptions;
using pubnub::FetchMessagesResult;
using pubnub::Json;
using pubnub::MessageCountsOptions;
using pubnub::MessageCountsResult;
using pubnub::Result;
using pubnub::StringView;

/* ---- replies ---- */

static const char* const kFetchOne =
    "{\"status\":200,\"error\":false,\"error_message\":\"\",\"channels\":{"
    "\"ch\":["
    "{\"message\":{\"text\":\"hi\",\"n\":1},\"timetoken\":"
    "\"17000000000000001\","
    "\"uuid\":\"alice\",\"meta\":{\"k\":\"v\"},\"message_type\":null,"
    "\"custom_message_type\":\"greeting\"},"
    "{\"message\":\"plain\",\"timetoken\":\"17000000000000002\",\"message_"
    "type\":2},"
    "{\"message\":null,\"timetoken\":\"17000000000000003\"},"
    "{\"message\":{\"message\":\"look\",\"file\":{\"id\":\"fid\",\"name\":\"a."
    "txt\"}},"
    "\"timetoken\":\"17000000000000004\",\"message_type\":4,\"uuid\":\"bob\"}"
    "]},\"more\":{\"url\":\"/x\",\"start\":\"17000000000000009\",\"max\":4}}";

static const char* const kFetchMulti =
    "{\"status\":200,\"error\":false,\"error_message\":\"\",\"channels\":{"
    "\"c1\":[{\"message\":1,\"timetoken\":\"11\"}],\"c2\":[],\"c3\":\"nope\","
    "\"c4\":[{\"message\":[1,2],\"timetoken\":\"12\",\"uuid\":\"u4\"},"
    "{\"message\":{\"a\":{\"b\":true}},\"timetoken\":\"13\"}]}}";

static const char* const kFetchActions =
    "{\"status\":200,\"error\":false,\"error_message\":\"\",\"channels\":{"
    "\"one\":["
    "{\"message\":\"m1\",\"timetoken\":\"21\",\"actions\":{\"reaction\":{"
    "\"smile\":"
    "[{\"uuid\":\"bob\",\"actionTimetoken\":\"22\"}]}}},"
    "{\"message\":\"m2\",\"timetoken\":\"23\",\"actions\":5},"
    "{\"message\":\"m3\",\"timetoken\":\"24\"}]}}";

static const char* const kDeleteOk =
    "{\"status\":200,\"error\":false,\"error_message\":\"\",\"payload\":{}}";

static const char* const kCounts =
    "{\"status\":200,\"error\":false,\"error_message\":\"\",\"channels\":{"
    "\"a\":3,\"b\":0,\"c\":\"x\",\"d\":-1,\"e\":12}}";

static const char* const kForbidden =
    "{\"status\":403,\"error\":true,\"error_message\":\"Forbidden\","
    "\"service\":\"Access Manager\"}";

static void set_reply(FeatureFixture& fx, int status, const char* body)
{
    fx.state.status_code = status;
    fx.state.body        = body;
}

static void set_reply(ParityRig& rig, int status, const char* body)
{
    set_reply(rig.wrapper_fx, status, body);
    set_reply(rig.c_fx, status, body);
}

static pubnub_res_t c_code(pubnub_future_t future)
{
    const pubnub_res_t code = pubnub_await(future);
    pubnub_future_release(future);
    return code;
}

static void assert_wire(ParityRig& rig, MockRequestRecord* out)
{
    MockRequestRecord w;
    MockRequestRecord c;
    rig.expect_one_request_each(&w, &c);
    assert_same_wire(w, c);
    *out = w;
}

static std::string view_text(pubnub_string_view_t v)
{
    return v.ptr != nullptr ? std::string(v.ptr, v.len) : std::string();
}

static std::string json_text(Client& client, const Json& json)
{
    Result<std::string> text = json.serialize(client.serialization());
    assert_true(text.ok());
    return text.value();
}

static std::string opt_json(Client& client, bool present, const Json& json)
{
    return present ? json_text(client, json) : std::string("~");
}

static std::string c_json(Client& client, const pubnub_json_value_t* node)
{
    return node != nullptr
             ? pubnub::JsonView(client.serialization(), node).to_string()
             : std::string("~");
}

/* ---- result dumps: the same text from the wrapper result and from the C accessors ---- */

static std::string dump(Client& client, const FetchMessagesResult& r)
{
    std::string out =
        "next=" + r.next() + " n=" + std::to_string(r.channel_count());
    for (const pubnub::FetchMessagesChannel& ch : r.channels()) {
        out += " [" + ch.name() + "|" + std::to_string(ch.message_count()) + "|";
        for (const pubnub::HistoryMessage& m : ch.messages()) {
            out += "tt=" + m.timetoken() + ",u=" + m.uuid()
                 + ",m=" + opt_json(client, m.has_message(), m.message())
                 + ",meta=" + opt_json(client, m.has_meta(), m.meta())
                 + ",cmt=" + m.custom_message_type() + ",et="
                 + std::to_string(static_cast<int>(m.event_type())) + ",cr="
                 + std::to_string(static_cast<int>(m.crypto_result())) + ",f="
                 + (m.file().present() ? m.file().id() + "/" + m.file().name()
                                             + "/" + m.file().message()
                                       : std::string("~"))
                 + ",a=" + opt_json(client, m.has_actions(), m.actions()) + ";";
        }
        out += "]";
    }
    return out;
}

static std::string dump_c_fetch(Client& client, pubnub_future_t f)
{
    const pubnub_fetch_messages_result_t r = pubnub_fetch_messages_result(f);
    std::string                          out =
        "next=" + view_text(r.next) + " n=" + std::to_string(r.channel_count);
    for (std::size_t c = 0; c < r.channel_count; ++c) {
        const pubnub_fetch_messages_channel_result_t ch =
            pubnub_fetch_messages_result_channel_at(f, c);
        out += " [" + view_text(ch.name) + "|"
             + std::to_string(ch.message_count) + "|";
        for (std::size_t m = 0; m < ch.message_count; ++m) {
            const pubnub_history_message_result_t msg =
                pubnub_fetch_messages_result_message_at(f, c, m);
            out += "tt=" + view_text(msg.timetoken) + ",u=" + view_text(msg.uuid)
                 + ",m=" + c_json(client, msg.message)
                 + ",meta=" + c_json(client, msg.meta)
                 + ",cmt=" + view_text(msg.custom_message_type)
                 + ",et=" + std::to_string(static_cast<int>(msg.event_type))
                 + ",cr=" + std::to_string(static_cast<int>(msg.crypto_result));
            const pubnub_history_file_result_t file =
                pubnub_fetch_messages_result_file_at(f, c, m);
            out += ",f=";
            if (file.id.ptr != nullptr || file.name.ptr != nullptr
                || file.message.ptr != nullptr) {
                out += view_text(file.id) + "/" + view_text(file.name) + "/"
                     + view_text(file.message);
            } else {
                out += "~";
            }
            out += ",a="
                 + c_json(client, pubnub_fetch_messages_result_actions_at(f, c, m))
                 + ";";
        }
        out += "]";
    }
    return out;
}

static std::string dump(const MessageCountsResult& r)
{
    std::string out = std::to_string(r.channel_count());
    for (const pubnub::MessageCountsChannel& c : r.channels()) {
        out += "|" + c.name() + "=" + std::to_string(c.count());
    }
    return out;
}

static std::string dump_c_counts(pubnub_future_t f)
{
    const pubnub_message_counts_result_t r   = pubnub_message_counts_result(f);
    std::string                          out = std::to_string(r.channel_count);
    for (std::size_t i = 0; i < r.channel_count; ++i) {
        const pubnub_message_counts_channel_result_t e =
            pubnub_message_counts_result_channel_at(f, i);
        out += "|" + view_text(e.name) + "=" + std::to_string(e.count);
    }
    return out;
}

/* ---- fetch_messages ---- */

static FetchMessagesOptions fetch_opts()
{
    FetchMessagesOptions o;
    o.channels = "ch";
    return o;
}

/** PUBNUB_FETCH_MESSAGES_OPTS_INIT spelled out (its designated initializers are C-only). */
static pubnub_fetch_messages_opts_t fetch_c_init()
{
    pubnub_fetch_messages_opts_t c = pubnub_fetch_messages_opts_t();
    c.include_uuid                 = 1;
    c.include_message_type         = 1;
    return c;
}

static pubnub_fetch_messages_opts_t fetch_c()
{
    pubnub_fetch_messages_opts_t c = fetch_c_init();
    c.channels                     = "ch";
    return c;
}

/** Runs both sides, checks wire parity and result-dump parity; returns the wrapper request. */
static MockRequestRecord run_fetch(const FetchMessagesOptions&         w,
                                   const pubnub_fetch_messages_opts_t& c,
                                   const char*                         body,
                                   std::string*                        dump_out)
{
    ParityRig rig;
    set_reply(rig, 200, body);
    Result<FetchMessagesResult> res = rig.wrapper.fetch_messages(w).await();
    assert_true(res.ok());
    pubnub_future_t f = pubnub_fetch_messages(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const std::string c_dump = dump_c_fetch(rig.c, f);
    pubnub_future_release(f);
    const std::string w_dump = dump(rig.wrapper, res.value());
    assert_string_equal(w_dump.c_str(), c_dump.c_str());
    if (dump_out != nullptr) {
        *dump_out = w_dump;
    }
    MockRequestRecord r;
    assert_wire(rig, &r);
    return r;
}

static void fetch_defaults_match_c_init_on_the_wire(void** state)
{
    (void)state;
    const MockRequestRecord r =
        run_fetch(fetch_opts(), fetch_c(), kFetchOne, nullptr);
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(r.path.c_str(), "/v3/history/sub-key/sub-key/channel/ch");
    /* PUBNUB_FETCH_MESSAGES_OPTS_INIT: uuid and message type on, the rest off. */
    assert_string_equal(r.param("include_uuid").c_str(), "true");
    assert_string_equal(r.param("include_message_type").c_str(), "true");
    assert_string_equal(r.param("string_message_token").c_str(), "true");
    assert_false(r.has_param("max"));
    assert_false(r.has_param("start"));
    assert_false(r.has_param("end"));
    assert_false(r.has_param("reverse"));
    assert_false(r.has_param("include_meta"));
    assert_false(r.has_param("include_custom_message_type"));
    assert_true(r.has_param("pnsdk"));
    assert_false(r.has_body);
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);
}

static void fetch_every_option_reaches_the_wire(void** state)
{
    (void)state;
    FetchMessagesOptions w         = fetch_opts();
    w.channels                     = "a,b c";
    w.start                        = "17000000000000001";
    w.end                          = "17000000000000009";
    w.count                        = 25;
    w.reverse                      = true;
    w.include_meta                 = true;
    w.include_uuid                 = false;
    w.include_message_type         = false;
    w.include_custom_message_type  = true;
    w.timeout_ms                   = 4321;
    pubnub_fetch_messages_opts_t c = fetch_c();
    c.channels                     = "a,b c";
    c.start                        = "17000000000000001";
    c.end                          = "17000000000000009";
    c.count                        = 25;
    c.reverse                      = 1;
    c.include_meta                 = 1;
    c.include_uuid                 = 0;
    c.include_message_type         = 0;
    c.include_custom_message_type  = 1;
    c.timeout_ms                   = 4321;
    const MockRequestRecord r      = run_fetch(w, c, kFetchMulti, nullptr);
    assert_string_equal(r.path.c_str(),
                        "/v3/history/sub-key/sub-key/channel/a,b%20c");
    assert_string_equal(r.param("start").c_str(), "17000000000000001");
    assert_string_equal(r.param("end").c_str(), "17000000000000009");
    assert_string_equal(r.param("max").c_str(), "25");
    assert_string_equal(r.param("reverse").c_str(), "true");
    assert_string_equal(r.param("include_meta").c_str(), "true");
    assert_false(r.has_param("include_uuid"));
    assert_false(r.has_param("include_message_type"));
    assert_string_equal(r.param("include_custom_message_type").c_str(), "true");
    assert_int_equal(r.timeout_ms, 4321);

    /* The largest count the C field holds. */
    w.count = 65535;
    c.count = 65535;
    assert_string_equal(
        run_fetch(w, c, kFetchMulti, nullptr).param("max").c_str(), "65535");
}

static void fetch_with_actions_uses_the_actions_endpoint(void** state)
{
    (void)state;
    FetchMessagesOptions w         = fetch_opts();
    w.channels                     = "one";
    w.include_message_actions      = true;
    pubnub_fetch_messages_opts_t c = fetch_c();
    c.channels                     = "one";
    c.include_message_actions      = 1;
    std::string             d;
    const MockRequestRecord r = run_fetch(w, c, kFetchActions, &d);
    assert_string_equal(r.path.c_str(),
                        "/v3/history-with-actions/sub-key/sub-key/channel/one");
    assert_string_equal(d.c_str(),
                        "next= n=1 [one|3|"
                        "tt=21,u=,m=\"m1\",meta=~,cmt=,et=-2,cr=0,f=~,"
                        "a={\"reaction\":{\"smile\":[{\"uuid\":\"bob\","
                        "\"actionTimetoken\":\"22\"}]}};"
                        "tt=23,u=,m=\"m2\",meta=~,cmt=,et=-2,cr=0,f=~,a=~;"
                        "tt=24,u=,m=\"m3\",meta=~,cmt=,et=-2,cr=0,f=~,a=~;]");

    pubnub::FetchMessagesResult res;
    {
        ParityRig rig;
        set_reply(rig, 200, kFetchActions);
        res = rig.wrapper.fetch_messages(w).await().take();
    }
    const pubnub::HistoryMessage& m = res.channel(0).message(0);
    assert_true(m.has_actions());
    assert_true(m.actions().is_object());
    assert_string_equal(
        m.actions()["reaction"]["smile"][0]["uuid"].as_string().value().c_str(),
        "bob");
    /* Actions that are not an object, and a missing member, read as no actions. */
    assert_false(res.channel(0).message(1).has_actions());
    assert_true(res.channel(0).message(1).actions().is_null());
    assert_false(res.channel(0).message(2).has_actions());
}

static void fetch_result_values(void** state)
{
    (void)state;
    std::string d;
    run_fetch(fetch_opts(), fetch_c(), kFetchOne, &d);
    assert_string_equal(
        d.c_str(),
        "next=17000000000000009 n=1 [ch|4|"
        "tt=17000000000000001,u=alice,m={\"text\":\"hi\",\"n\":1},meta={\"k\":"
        "\"v\"},"
        "cmt=greeting,et=0,cr=0,f=~,a=~;"
        "tt=17000000000000002,u=,m=\"plain\",meta=~,cmt=,et=2,cr=0,f=~,a=~;"
        "tt=17000000000000003,u=,m=null,meta=~,cmt=,et=-2,cr=0,f=~,a=~;"
        "tt=17000000000000004,u=bob,m={\"message\":\"look\",\"file\":{\"id\":"
        "\"fid\","
        "\"name\":\"a.txt\"}},meta=~,cmt=,et=4,cr=0,f=fid/a.txt/look,a=~;]");

    /* The result outlives the client, its context and the C future. */
    FetchMessagesResult kept;
    {
        FeatureFixture fx;
        set_reply(fx, 200, kFetchOne);
        Client client = fx.make();
        kept          = client.fetch_messages(fetch_opts()).await().take();
    }
    assert_string_equal(kept.next().c_str(), "17000000000000009");
    assert_int_equal(kept.channel_count(), 1);
    const pubnub::FetchMessagesChannel& ch = kept.channel(0);
    assert_string_equal(ch.name().c_str(), "ch");
    assert_int_equal(ch.message_count(), 4);

    const pubnub::HistoryMessage& m0 = ch.message(0);
    assert_true(m0.has_message());
    assert_string_equal(m0.message()["text"].as_string().value().c_str(), "hi");
    assert_int_equal(m0.message()["n"].as_int().value(), 1);
    assert_string_equal(m0.timetoken().c_str(), "17000000000000001");
    assert_string_equal(m0.uuid().c_str(), "alice");
    assert_true(m0.has_meta());
    assert_string_equal(m0.meta()["k"].as_string().value().c_str(), "v");
    assert_string_equal(m0.custom_message_type().c_str(), "greeting");
    assert_int_equal(m0.event_type(), PUBNUB_EVENT_TYPE_MESSAGE);
    assert_int_equal(m0.crypto_result(), PUBNUB_OK);
    assert_false(m0.file().present());
    assert_false(m0.has_actions());

    /* A string payload, a JSON null payload, no message type at all. */
    assert_true(ch.message(1).message().is_string());
    assert_string_equal(ch.message(1).message().as_string().value().c_str(),
                        "plain");
    assert_int_equal(ch.message(1).event_type(), PUBNUB_EVENT_TYPE_OBJECTS);
    assert_false(ch.message(1).has_meta());
    assert_true(ch.message(2).has_message());
    assert_true(ch.message(2).message().is_null());
    assert_int_equal(ch.message(2).event_type(), PUBNUB_EVENT_TYPE_UNKNOWN);

    /* File message: the file is on the message and reachable through the channel. */
    const pubnub::HistoryFile& f = ch.file(3);
    assert_true(f.present());
    assert_string_equal(f.id().c_str(), "fid");
    assert_string_equal(f.name().c_str(), "a.txt");
    assert_string_equal(f.message().c_str(), "look");
    assert_true(&f == &ch.message(3).file());
    assert_int_equal(ch.message(3).event_type(), PUBNUB_EVENT_TYPE_FILE);
    assert_false(ch.file(0).present());

    /* Out of range reads as empty, like the zeroed C structs. */
    assert_false(ch.message(4).has_message());
    assert_string_equal(ch.message(99).timetoken().c_str(), "");
    assert_int_equal(ch.message(99).event_type(), PUBNUB_EVENT_TYPE_UNKNOWN);
    assert_false(ch.file(99).present());
    assert_string_equal(kept.channel(1).name().c_str(), "");
    assert_int_equal(kept.channel(1).message_count(), 0);
}

static void fetch_multiple_channels_and_empty_pages(void** state)
{
    (void)state;
    std::string d;
    run_fetch(fetch_opts(), fetch_c(), kFetchMulti, &d);
    assert_string_equal(
        d.c_str(),
        "next= n=4 [c1|1|tt=11,u=,m=1,meta=~,cmt=,et=-2,cr=0,f=~,a=~;]"
        " [c2|0|] [c3|0|]"
        " [c4|2|tt=12,u=u4,m=[1,2],meta=~,cmt=,et=-2,cr=0,f=~,a=~;"
        "tt=13,u=,m={\"a\":{\"b\":true}},meta=~,cmt=,et=-2,cr=0,f=~,a=~;]");

    ParityRig rig;
    set_reply(rig, 200, kFetchMulti);
    FetchMessagesResult r =
        rig.wrapper.fetch_messages(fetch_opts()).await().take();
    assert_int_equal(r.channel_count(), 4);
    /* No "more" block: no continuation. */
    assert_string_equal(r.next().c_str(), "");
    assert_string_equal(r.channel(0).name().c_str(), "c1");
    assert_string_equal(r.channel(1).name().c_str(), "c2");
    assert_int_equal(r.channel(1).message_count(), 0);
    /* A channel whose value is not an array has no messages. */
    assert_string_equal(r.channel(2).name().c_str(), "c3");
    assert_int_equal(r.channel(2).message_count(), 0);
    assert_string_equal(r.channel(3).name().c_str(), "c4");
    assert_true(r.channel(3).message(1).message()["a"]["b"].as_bool().value());
    assert_int_equal(r.channel(0).message(0).message().as_int().value(), 1);
}

static void fetch_missing_and_malformed_fields_read_like_c(void** state)
{
    (void)state;

    struct Case {
        const char* body;
        const char* expected;
    };

    const char* const zero = "tt=,u=,m=~,meta=~,cmt=,et=-2,cr=0,f=~,a=~;";
    const std::string three =
        std::string("next= n=1 [c|3|") + zero + zero + zero + "]";

    const Case cases[] = {
        {"{\"status\":200}",                                                         "next= n=0"                                                     },
        {"{\"channels\":{}}",                                                        "next= n=0"                                                     },
        {"{\"channels\":[1]}",                                                       "next= n=0"                                                     },
        {"{\"channels\":5,\"more\":{\"start\":\"9\"}}",                              "next= n=0"                                                     },
        {"{\"channels\":{\"c\":5}}",                                                 "next= n=1 [c|0|]"                                              },
        {"{\"channels\":{\"c\":[1,\"x\",{}]}}",                                      three.c_str()                                                   },
        {"{\"channels\":{\"c\":[]},\"more\":{\"start\":5}}",                         "next= n=1 [c|0|]"                                              },
        {"{\"channels\":{\"c\":[]},\"more\":{\"start\":\"\"}}",                      "next= n=1 [c|0|]"                                              },
        {"{\"channels\":{\"c\":[]},\"more\":[\"9\"]}",                               "next= n=1 [c|0|]"                                              },
        {"{\"channels\":{\"c\":[]},\"more\":{\"start\":\"7\"}}",                     "next=7 n=1 [c|0|]"                                             },
        {"[1,2]",                                                                    "next= n=0"                                                     },
        {"{\"channels\":{\"c\":[{\"message\":\"m\",\"timetoken\":7,\"uuid\":8,"
         "\"custom_message_type\":9,\"message_type\":\"x\",\"meta\":3}]}}", "next= n=1 [c|1|tt=,u=,m=\"m\",meta=3,cmt=,et=-2,cr=0,f=~,a=~;]"},
    };
    for (const Case& cs : cases) {
        std::string d;
        run_fetch(fetch_opts(), fetch_c(), cs.body, &d);
        if (d != cs.expected) {
            print_error("body: %s\n got: %s\n", cs.body, d.c_str());
        }
        assert_string_equal(d.c_str(), cs.expected);
    }
}

static void fetch_invalid_json_reply_matches_c(void** state)
{
    (void)state;
    ParityRig rig;
    set_reply(rig, 200, "this is not json");
    Result<FetchMessagesResult> res =
        rig.wrapper.fetch_messages(fetch_opts()).await();
    const pubnub_fetch_messages_opts_t c_opts = fetch_c();
    pubnub_future_t f = pubnub_fetch_messages(rig.c.native_handle(), &c_opts);
    const pubnub_res_t c_res = pubnub_await(f);
    const std::string  c_dump =
        c_res == PUBNUB_OK ? dump_c_fetch(rig.c, f) : std::string();
    const std::string c_msg = view_text(pubnub_response_error_message(f));
    pubnub_future_release(f);

    assert_int_equal(code_of(res), c_res);
    if (c_res == PUBNUB_OK) {
        /* C accessors see an unparsable body as zeros; the wrapper copies exactly that. */
        assert_string_equal(dump(rig.wrapper, res.value()).c_str(), c_dump.c_str());
        assert_string_equal(c_dump.c_str(), "next= n=0");
    } else {
        assert_string_equal(res.error().message(), c_msg.c_str());
    }
}

static void server_error_fills_the_error_for_all_three_calls(void** state)
{
    (void)state;
    {
        ParityRig rig;
        set_reply(rig, 403, kForbidden);
        Result<FetchMessagesResult> res =
            rig.wrapper.fetch_messages(fetch_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        assert_int_equal(res.error().http_status(), 403);
        const pubnub_fetch_messages_opts_t c = fetch_c();
        pubnub_future_t f = pubnub_fetch_messages(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        assert_int_equal(pubnub_response_status_code(f), 403);
        const std::string m = view_text(pubnub_response_error_message(f));
        assert_string_equal(m.c_str(), res.error().message());
        pubnub_future_release(f);
        assert_int_equal(rig.wrapper_fx.state.cancels.load(),
                         rig.wrapper_fx.state.sends.load());
    }
    {
        ParityRig rig;
        set_reply(rig, 403, kForbidden);
        DeleteMessagesOptions w;
        w.channel = "ch";
        Result<DeleteMessagesResult> res = rig.wrapper.delete_messages(w).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        assert_int_equal(res.error().http_status(), 403);
        pubnub_delete_messages_opts_t c = pubnub_delete_messages_opts_t();
        c.channel                       = "ch";
        pubnub_future_t f = pubnub_delete_messages(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        const std::string m = view_text(pubnub_response_error_message(f));
        assert_string_equal(m.c_str(), res.error().message());
        pubnub_future_release(f);
    }
    {
        ParityRig rig;
        set_reply(rig, 404, kForbidden);
        MessageCountsOptions w;
        w.channels                      = "ch";
        w.timetoken                     = "1";
        Result<MessageCountsResult> res = rig.wrapper.message_counts(w).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        pubnub_message_counts_opts_t c = pubnub_message_counts_opts_t();
        c.channels                     = "ch";
        c.timetoken                    = "1";
        pubnub_future_t f = pubnub_message_counts(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        /* The error carries the status of the service envelope (403, from the body) while the
         * HTTP line said 404; the C accessors expose both and the wrapper must agree with them. */
        assert_int_equal(res.error().http_status(), 403);
        assert_int_equal(pubnub_response_status_code(f), 404);
        const std::string m = view_text(pubnub_response_error_message(f));
        assert_string_equal(m.c_str(), res.error().message());
        pubnub_future_release(f);
    }
}

/* ---- delete_messages ---- */

static void delete_wire_and_result(void** state)
{
    (void)state;
    {
        ParityRig rig;
        set_reply(rig, 200, kDeleteOk);
        DeleteMessagesOptions w;
        w.channel = "ch";
        assert_true(rig.wrapper.delete_messages(w).await().ok());
        pubnub_delete_messages_opts_t c = pubnub_delete_messages_opts_t();
        c.channel                       = "ch";
        assert_int_equal(c_code(pubnub_delete_messages(rig.c.native_handle(), &c)),
                         PUBNUB_OK);
        MockRequestRecord r;
        assert_wire(rig, &r);
        assert_int_equal(r.method, PUBNUB_HTTP_DELETE);
        assert_string_equal(r.path.c_str(),
                            "/v3/history/sub-key/sub-key/channel/ch");
        assert_false(r.has_param("start"));
        assert_false(r.has_param("end"));
        assert_false(r.has_body);
    }
    {
        ParityRig rig;
        set_reply(rig, 200, kDeleteOk);
        DeleteMessagesOptions w;
        w.channel    = "a b,c";
        w.start      = "17000000000000001";
        w.end        = "17000000000000009";
        w.timeout_ms = 987;
        assert_true(rig.wrapper.delete_messages(w).await().ok());
        pubnub_delete_messages_opts_t c = pubnub_delete_messages_opts_t();
        c.channel                       = "a b,c";
        c.start                         = "17000000000000001";
        c.end                           = "17000000000000009";
        c.timeout_ms                    = 987;
        assert_int_equal(c_code(pubnub_delete_messages(rig.c.native_handle(), &c)),
                         PUBNUB_OK);
        MockRequestRecord r;
        assert_wire(rig, &r);
        assert_string_equal(r.path.c_str(),
                            "/v3/history/sub-key/sub-key/channel/a%20b,c");
        assert_string_equal(r.param("start").c_str(), "17000000000000001");
        assert_string_equal(r.param("end").c_str(), "17000000000000009");
        assert_int_equal(r.timeout_ms, 987);
    }
    {
        /* The C API has no delete result accessor: success is an empty result for any 200 body. */
        FeatureFixture fx;
        set_reply(fx, 200, "not even json");
        Client                client = fx.make();
        DeleteMessagesOptions w;
        w.channel = "ch";
        assert_true(client.delete_messages(w).await().ok());
    }
}

/* ---- message_counts ---- */

static MessageCountsOptions counts_opts()
{
    MessageCountsOptions o;
    o.channels  = "a,b";
    o.timetoken = "17000000000000001";
    return o;
}

static pubnub_message_counts_opts_t counts_c()
{
    pubnub_message_counts_opts_t c = pubnub_message_counts_opts_t();
    c.channels                     = "a,b";
    c.timetoken                    = "17000000000000001";
    return c;
}

static MockRequestRecord run_counts(const MessageCountsOptions&         w,
                                    const pubnub_message_counts_opts_t& c,
                                    const char*                         body,
                                    std::string* dump_out)
{
    ParityRig rig;
    set_reply(rig, 200, body);
    Result<MessageCountsResult> res = rig.wrapper.message_counts(w).await();
    assert_true(res.ok());
    pubnub_future_t f = pubnub_message_counts(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const std::string c_dump = dump_c_counts(f);
    pubnub_future_release(f);
    const std::string w_dump = dump(res.value());
    assert_string_equal(w_dump.c_str(), c_dump.c_str());
    if (dump_out != nullptr) {
        *dump_out = w_dump;
    }
    MockRequestRecord r;
    assert_wire(rig, &r);
    return r;
}

static void counts_wire_forms(void** state)
{
    (void)state;
    MockRequestRecord r = run_counts(counts_opts(), counts_c(), kCounts, nullptr);
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(r.path.c_str(),
                        "/v3/history/sub-key/sub-key/message-counts/a,b");
    assert_string_equal(r.param("timetoken").c_str(), "17000000000000001");
    assert_false(r.has_param("channelsTimetoken"));
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);

    MessageCountsOptions w         = counts_opts();
    w.timetoken                    = StringView();
    w.channels_timetokens          = "17000000000000001,17000000000000002";
    w.timeout_ms                   = 1234;
    pubnub_message_counts_opts_t c = counts_c();
    c.timetoken                    = nullptr;
    c.channels_timetokens          = "17000000000000001,17000000000000002";
    c.timeout_ms                   = 1234;
    r                              = run_counts(w, c, kCounts, nullptr);
    assert_false(r.has_param("timetoken"));
    assert_string_equal(r.param("channelsTimetoken").c_str(),
                        "17000000000000001,17000000000000002");
    assert_int_equal(r.timeout_ms, 1234);
}

static void counts_result_values(void** state)
{
    (void)state;
    std::string d;
    run_counts(counts_opts(), counts_c(), kCounts, &d);
    /* c is no number, d is negative: both read as 0, like the C accessor. */
    assert_string_equal(d.c_str(), "5|a=3|b=0|c=0|d=0|e=12");

    ParityRig rig;
    set_reply(rig, 200, kCounts);
    MessageCountsResult r =
        rig.wrapper.message_counts(counts_opts()).await().take();
    assert_int_equal(r.channel_count(), 5);
    assert_string_equal(r.channel(0).name().c_str(), "a");
    assert_int_equal(r.channel(0).count(), 3);
    assert_int_equal(r.channel(4).count(), 12);
    assert_string_equal(r.channel(5).name().c_str(), "");
    assert_int_equal(r.channel(5).count(), 0);

    struct Case {
        const char* body;
        const char* expected;
    };

    const Case cases[] = {
        {"{\"status\":200}",                      "0"        },
        {"{\"channels\":{}}",                     "0"        },
        {"{\"channels\":[1]}",                    "0"        },
        {"{\"channels\":{\"a\":1.5,\"b\":null}}", "2|a=0|b=0"},
        {"[1,2]",                                 "0"        },
    };
    for (const Case& cs : cases) {
        std::string dd;
        run_counts(counts_opts(), counts_c(), cs.body, &dd);
        if (dd != cs.expected) {
            print_error("body: %s\n got: %s\n", cs.body, dd.c_str());
        }
        assert_string_equal(dd.c_str(), cs.expected);
    }
}

static void counts_invalid_json_reply_matches_c(void** state)
{
    (void)state;
    ParityRig rig;
    set_reply(rig, 200, "this is not json");
    Result<MessageCountsResult> res =
        rig.wrapper.message_counts(counts_opts()).await();
    const pubnub_message_counts_opts_t c_opts = counts_c();
    pubnub_future_t f = pubnub_message_counts(rig.c.native_handle(), &c_opts);
    const pubnub_res_t c_res = pubnub_await(f);
    const std::string  c_dump =
        c_res == PUBNUB_OK ? dump_c_counts(f) : std::string();
    pubnub_future_release(f);
    assert_int_equal(code_of(res), c_res);
    if (c_res == PUBNUB_OK) {
        assert_string_equal(dump(res.value()).c_str(), c_dump.c_str());
        assert_string_equal(c_dump.c_str(), "0");
    }
}

/* ---- validation, leaks, lifecycle (all three calls) ---- */

struct Rejection {
    const char*           name;
    int                   call; /* 0 fetch, 1 delete, 2 counts */
    FetchMessagesOptions  fetch;
    DeleteMessagesOptions del;
    MessageCountsOptions  counts;
    pubnub_res_t          code;
};

static std::vector<Rejection> rejections()
{
    std::vector<Rejection> out;
    auto add_fetch = [&out](const char* name, const FetchMessagesOptions& o) {
        Rejection r;
        r.name  = name;
        r.call  = 0;
        r.fetch = o;
        r.code  = PUBNUB_ERR_INVALID_ARGUMENT;
        out.push_back(r);
    };
    auto add_del = [&out](const char* name, const DeleteMessagesOptions& o) {
        Rejection r;
        r.name = name;
        r.call = 1;
        r.del  = o;
        r.code = PUBNUB_ERR_INVALID_ARGUMENT;
        out.push_back(r);
    };
    auto add_counts = [&out](const char* name, const MessageCountsOptions& o) {
        Rejection r;
        r.name   = name;
        r.call   = 2;
        r.counts = o;
        r.code   = PUBNUB_ERR_INVALID_ARGUMENT;
        out.push_back(r);
    };

    FetchMessagesOptions f;
    add_fetch("fetch nothing", f);
    f.channels = "";
    add_fetch("fetch empty channels", f);
    f.channels = StringView("\0abc", 4);
    add_fetch("fetch leading NUL channels", f);
    f.channels                = "a,b";
    f.include_message_actions = true;
    add_fetch("fetch actions with two channels", f);
    f.channels = "a,";
    add_fetch("fetch actions with trailing comma", f);
    f.channels                = "ok";
    f.include_message_actions = false;
    f.start                   = "not-a-timetoken";
    add_fetch("fetch malformed start (rejected by C)", f);
    f.start = "";
    add_fetch("fetch empty start (rejected by C)", f);
    f.start = StringView();
    f.end   = "12x";
    add_fetch("fetch malformed end (rejected by C)", f);

    DeleteMessagesOptions d;
    add_del("delete nothing", d);
    d.channel = "";
    add_del("delete empty channel", d);
    d.channel = StringView("\0abc", 4);
    add_del("delete leading NUL channel", d);
    d.channel = "ok";
    d.start   = "nope";
    add_del("delete malformed start (rejected by C)", d);
    d.start = StringView();
    d.end   = "";
    add_del("delete empty end (rejected by C)", d);

    MessageCountsOptions m;
    add_counts("counts nothing", m);
    m.channels  = "";
    m.timetoken = "1";
    add_counts("counts empty channels", m);
    m.channels  = "a";
    m.timetoken = StringView();
    add_counts("counts no timetoken", m);
    m.timetoken           = "1";
    m.channels_timetokens = "1";
    add_counts("counts both timetokens", m);
    m.timetoken           = StringView();
    m.channels_timetokens = "";
    add_counts("counts empty list (rejected by C)", m);
    m.channels_timetokens = "1,,2";
    add_counts("counts list with empty segment (rejected by C)", m);
    m.channels_timetokens = "1,";
    add_counts("counts list with trailing comma (rejected by C)", m);
    m.channels_timetokens = StringView();
    m.timetoken           = "abc";
    add_counts("counts malformed timetoken (rejected by C)", m);
    return out;
}

static pubnub_res_t run_rejection(Client& client, const Rejection& r)
{
    switch (r.call) {
    case 0: return code_of(client.fetch_messages(r.fetch).await());
    case 1: return code_of(client.delete_messages(r.del).await());
    default: return code_of(client.message_counts(r.counts).await());
    }
}

/** The direct C call for the same rejection case. */
static pubnub_res_t run_rejection_c(Client& client, const Rejection& r)
{
    pubnub_context_t* ctx = client.native_handle();
    switch (r.call) {
    case 0: {
        pubnub_fetch_messages_opts_t c = fetch_c_init();
        c.channels                     = r.fetch.channels.data();
        c.start                        = r.fetch.start.data();
        c.end                          = r.fetch.end.data();
        c.include_message_actions = r.fetch.include_message_actions ? 1 : 0;
        return c_code(pubnub_fetch_messages(ctx, &c));
    }
    case 1: {
        pubnub_delete_messages_opts_t c = pubnub_delete_messages_opts_t();
        c.channel                       = r.del.channel.data();
        c.start                         = r.del.start.data();
        c.end                           = r.del.end.data();
        return c_code(pubnub_delete_messages(ctx, &c));
    }
    default: {
        pubnub_message_counts_opts_t c = pubnub_message_counts_opts_t();
        c.channels                     = r.counts.channels.data();
        c.timetoken                    = r.counts.timetoken.data();
        c.channels_timetokens          = r.counts.channels_timetokens.data();
        return c_code(pubnub_message_counts(ctx, &c));
    }
    }
}

static void rejected_input_reports_the_documented_error_and_matches_c(void** state)
{
    (void)state;
    FeatureFixture wfx;
    Client         wrapper = wfx.make();
    FeatureFixture cfx;
    Client         c = cfx.make();
    for (const Rejection& r : rejections()) {
        const pubnub_res_t got = run_rejection(wrapper, r);
        if (got != r.code) {
            print_error("case: %s\n", r.name);
        }
        assert_int_equal(got, r.code);
        /* The direct C call on the second context says the same (incl. the cases only C checks). */
        const pubnub_res_t twin = run_rejection_c(c, r);
        if (twin != got) {
            print_error("case: %s (C says %d)\n", r.name, static_cast<int>(twin));
        }
        assert_int_equal(twin, got);
    }
    assert_int_equal(wfx.state.sends.load(), 0);
    assert_int_equal(cfx.state.sends.load(), 0);
}

static void rejected_input_does_not_leak_a_future_slot(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();

    auto      issue = [&client] { return client.fetch_messages(fetch_opts()); };
    const int before = measure_capacity(fx.state, issue);
    assert_true(before > 0);
    const int sends_before = fx.state.sends.load();
    for (int round = 0; round < before + 2; ++round) {
        for (const Rejection& r : rejections()) {
            assert_false(run_rejection(client, r) == PUBNUB_OK);
        }
    }
    assert_int_equal(fx.state.sends.load(), sends_before);
    assert_int_equal(measure_capacity(fx.state, issue), before);
}

static void embedded_nul_cuts_the_text_like_c(void** state)
{
    (void)state;
    /* The C layer reads a C string: text after an embedded NUL is ignored. */
    FetchMessagesOptions w         = fetch_opts();
    w.channels                     = StringView("a\0b", 3);
    pubnub_fetch_messages_opts_t c = fetch_c();
    c.channels                     = "a";
    const MockRequestRecord r      = run_fetch(w, c, kFetchMulti, nullptr);
    assert_string_equal(r.path.c_str(), "/v3/history/sub-key/sub-key/channel/a");

    /* A non-null empty view next to a timetoken counts as "set" for counts, as in C. */
    MessageCountsOptions mw = counts_opts();
    mw.channels_timetokens  = "";
    assert_int_equal(code_of(FeatureFixture().make().message_counts(mw).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
}

static void queue_full_returns_an_immediate_error_future(void** state)
{
    (void)state;
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.fetch_messages(fetch_opts());
        });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            DeleteMessagesOptions o;
            o.channel = "ch";
            return client.delete_messages(o);
        });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.message_counts(counts_opts());
        });
    }
}

static void moved_from_client_gives_an_error_future(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();
    Client         moved(std::move(client));

    DeleteMessagesOptions d;
    d.channel = "ch";
    // NOLINTBEGIN(clang-analyzer-cplusplus.Move): moved-from contract
    assert_int_equal(code_of(client.fetch_messages(fetch_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.delete_messages(d).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.message_counts(counts_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    // NOLINTEND(clang-analyzer-cplusplus.Move)
    assert_int_equal(fx.state.sends.load(), 0);
    assert_true(moved.fetch_messages(fetch_opts()).await().ok());
}

static void result_is_copied_before_the_slot_is_reused(void** state)
{
    (void)state;
    FeatureFixture fx;
    set_reply(fx, 200, kFetchOne);
    Client client = fx.make();

    pubnub::Future<FetchMessagesResult> first =
        client.fetch_messages(fetch_opts());
    const std::uint32_t         slot = first.native_handle().slot_id;
    Result<FetchMessagesResult> a    = std::move(first).await();
    assert_true(a.ok());

    set_reply(fx, 200, kFetchMulti);
    pubnub::Future<FetchMessagesResult> second =
        client.fetch_messages(fetch_opts());
    assert_int_equal(second.native_handle().slot_id, slot);
    Result<FetchMessagesResult> b = std::move(second).await();
    assert_true(b.ok());
    assert_int_equal(b.value().channel_count(), 4);
    assert_int_equal(a.value().channel_count(), 1);
    assert_string_equal(a.value().channel(0).message(0).uuid().c_str(), "alice");
    assert_string_equal(
        a.value().channel(0).message(0).message()["text"].as_string().value().c_str(),
        "hi");
}

struct HistoryThenProbe {
    std::mutex              mu;
    std::condition_variable cv;
    int                     calls = 0;
    pubnub_res_t            code  = PUBNUB_OK;
    std::string             first_uuid;

    void record(const Result<FetchMessagesResult>& r)
    {
        std::lock_guard<std::mutex> lock(mu);
        ++calls;
        code = code_of(r);
        if (r.ok() && r.value().channel_count() > 0) {
            first_uuid = r.value().channel(0).message(0).uuid();
        }
        cv.notify_all();
    }

    bool wait_calls(int expected)
    {
        return wait_until(mu, cv, [this, expected] { return calls >= expected; });
    }
};

static void then_delivers_once_with_a_copied_result(void** state)
{
    (void)state;
    FeatureFixture   fx;
    HistoryThenProbe probe;
    set_reply(fx, 200, kFetchOne);
    {
        Client client = fx.make();
        assert_true(client.fetch_messages(fetch_opts())
                        .then([&probe](Result<FetchMessagesResult> r) {
                            probe.record(r);
                        })
                        .ok());
        assert_true(probe.wait_calls(1));
        assert_true(client.fetch_messages(fetch_opts()).await().ok());
    }
    assert_int_equal(probe.calls, 1);
    assert_int_equal(probe.code, PUBNUB_OK);
    assert_string_equal(probe.first_uuid.c_str(), "alice");
}

/* ---- accessors on temporaries ---- */

static FetchMessagesResult fetch_temporary(const char* body)
{
    FeatureFixture fx;
    set_reply(fx, 200, body);
    Client client = fx.make();
    return client.fetch_messages(fetch_opts()).await().take();
}

static MessageCountsResult counts_temporary()
{
    FeatureFixture fx;
    set_reply(fx, 200, kCounts);
    Client client = fx.make();
    return client.message_counts(counts_opts()).await().take();
}

static void accessors_on_temporaries_return_owned_values(void** state)
{
    (void)state;
    /* Under cpp-asan a const-reference accessor on these temporaries is a use-after-free. */
    const pubnub::HistoryMessage m =
        fetch_temporary(kFetchOne).channel(0).message(0);
    assert_string_equal(m.uuid().c_str(), "alice");
    const pubnub::HistoryFile f = fetch_temporary(kFetchOne).channel(0).file(3);
    assert_string_equal(f.name().c_str(), "a.txt");
    /* HistoryMessage::file() on a temporary message (rvalue form). */
    const pubnub::HistoryFile mf =
        fetch_temporary(kFetchOne).channel(0).message(3).file();
    assert_string_equal(mf.id().c_str(), "fid");
    assert_string_equal(mf.message().c_str(), "look");
    assert_string_equal(
        fetch_temporary(kFetchOne).channel(0).message(3).file().name().c_str(),
        "a.txt");
    assert_string_equal(fetch_temporary(kFetchOne)
                            .channel(0)
                            .message(1)
                            .message()
                            .as_string()
                            .value()
                            .c_str(),
                        "plain");
    assert_string_equal(fetch_temporary(kFetchOne).channel(9).name().c_str(), "");

    std::string uuids;
    for (const pubnub::HistoryMessage& each :
         fetch_temporary(kFetchOne).channel(0).messages()) {
        uuids += each.uuid() + ",";
    }
    assert_string_equal(uuids.c_str(), "alice,,,bob,");
    std::string names;
    for (const pubnub::FetchMessagesChannel& each :
         fetch_temporary(kFetchMulti).channels()) {
        names += each.name() + ",";
    }
    assert_string_equal(names.c_str(), "c1,c2,c3,c4,");

    assert_int_equal(counts_temporary().channel(4).count(), 12);
    assert_string_equal(counts_temporary().channel(99).name().c_str(), "");
    std::uint32_t total = 0;
    for (const pubnub::MessageCountsChannel& each : counts_temporary().channels()) {
        total += each.count();
    }
    assert_int_equal(total, 15);
}

static void accessors_on_a_named_result_still_reference_it(void** state)
{
    (void)state;
    const FetchMessagesResult r = fetch_temporary(kFetchMulti);
    assert_true(&r.channel(3) == &r.channels()[3]);
    assert_true(&r.channel(3).message(1) == &r.channel(3).messages()[1]);
    assert_true(&r.channel(3).file(1) == &r.channel(3).message(1).file());
    const MessageCountsResult c = counts_temporary();
    assert_true(&c.channel(1) == &c.channels()[1]);
}

#if PUBNUB_ENABLE_CRYPTO
static std::string encrypt_to_base64(pubnub_crypto_module_t* module, const char* plain)
{
    char*              out = nullptr;
    std::size_t        len = 0;
    const pubnub_res_t rc  = pubnub_crypto_module_encrypt_to_base64(
        module,
        reinterpret_cast<const std::uint8_t*>(plain),
        std::strlen(plain),
        &out,
        &len);
    assert_int_equal(rc, PUBNUB_OK);
    assert_non_null(out);
    std::string text(out, len);
    pubnub_crypto_module_free(module, out);
    return text;
}

static void encrypted_history_is_decrypted_and_each_payload_is_kept(void** state)
{
    (void)state;
    pubnub_crypto_module_t* module = pubnub_crypto_module_legacy("key", 0, nullptr);
    assert_non_null(module);

    /* Message 0 and 1 decrypt; message 2 is a string that is no ciphertext. The C layer keeps
     * only the latest decrypted payload, so the wrapper must copy each one right away. */
    const std::string body =
        "{\"channels\":{\"ch\":[{\"message\":\""
        + encrypt_to_base64(module, "{\"text\":\"one\"}")
        + "\",\"timetoken\":\"1\"},{\"message\":\""
        + encrypt_to_base64(module, "[7,8,9]") + "\",\"timetoken\":\"2\"},{\"message\":\"not-a-ciphertext!\",\"timetoken\":\"3\"}]}}";

    {
        /* The rig (and so both clients) must go before the module they borrow. */
        ParityRig rig(module);
        set_reply(rig, 200, body.c_str());
        Result<FetchMessagesResult> res =
            rig.wrapper.fetch_messages(fetch_opts()).await();
        assert_true(res.ok());
        const pubnub_fetch_messages_opts_t c = fetch_c();
        pubnub_future_t f = pubnub_fetch_messages(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_OK);
        const std::string c_dump = dump_c_fetch(rig.c, f);
        pubnub_future_release(f);
        const std::string w_dump = dump(rig.wrapper, res.value());
        assert_string_equal(w_dump.c_str(), c_dump.c_str());

        const pubnub::FetchMessagesChannel& ch = res.value().channel(0);
        assert_int_equal(ch.message_count(), 3);
        assert_int_equal(ch.message(0).crypto_result(), PUBNUB_OK);
        assert_string_equal(
            ch.message(0).message()["text"].as_string().value().c_str(), "one");
        assert_int_equal(ch.message(1).crypto_result(), PUBNUB_OK);
        assert_int_equal(ch.message(1).message()[2].as_int().value(), 9);
        assert_int_equal(ch.message(2).crypto_result(), PUBNUB_ERR_CRYPTO);
        assert_string_equal(ch.message(2).message().as_string().value().c_str(),
                            "not-a-ciphertext!");

        /* Without a module the same reply is plain strings and crypto_result stays OK. */
        ParityRig plain;
        set_reply(plain, 200, body.c_str());
        FetchMessagesResult p =
            plain.wrapper.fetch_messages(fetch_opts()).await().take();
        assert_int_equal(p.channel(0).message(0).crypto_result(), PUBNUB_OK);
        assert_true(p.channel(0).message(0).message().is_string());
    }

    pubnub_crypto_module_destroy(module);
}
#endif

#if PUBNUB_ENABLE_CRYPTO
static void encrypted_file_messages_are_all_kept(void** state)
{
    (void)state;
    pubnub_crypto_module_t* module = pubnub_crypto_module_legacy("key", 0, nullptr);
    assert_non_null(module);

    /* Two encrypted file messages and an encrypted text message in one reply.
     * The C layer keeps a single decrypted file tree (history_api.c replaces it
     * on every file_at call), so the views file_at hands out for entry 0 are
     * freed by the call for entry 1: the wrapper must copy each file's id, name
     * and message before asking for the next one. */
    const std::string body =
        "{\"channels\":{\"ch\":[{\"message\":\""
        + encrypt_to_base64(
            module,
            "{\"message\":\"look one\",\"file\":{\"id\":\"fid1\","
            "\"name\":\"one.txt\"}}")
        + "\",\"timetoken\":\"1\",\"message_type\":4},{\"message\":\""
        + encrypt_to_base64(
            module,
            "{\"message\":\"look two\",\"file\":{\"id\":\"fid2\","
            "\"name\":\"two.bin\"}}")
        + "\",\"timetoken\":\"2\",\"message_type\":4},{\"message\":\""
        + encrypt_to_base64(module, "{\"t\":1}") + "\",\"timetoken\":\"3\"}]}}";

    {
        /* The rig (and so both clients) must go before the module they borrow. */
        ParityRig rig(module);
        set_reply(rig, 200, body.c_str());
        FetchMessagesResult res =
            rig.wrapper.fetch_messages(fetch_opts()).await().take();
        const pubnub_fetch_messages_opts_t c = fetch_c();
        pubnub_future_t f = pubnub_fetch_messages(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_OK);
        const std::string c_dump = dump_c_fetch(rig.c, f);
        pubnub_future_release(f);
        assert_string_equal(dump(rig.wrapper, res).c_str(), c_dump.c_str());
        /* The dump contains the file triples, so C parity pins them as well. */
        assert_true(c_dump.find("f=fid1/one.txt/look one,") != std::string::npos);
        assert_true(c_dump.find("f=fid2/two.bin/look two,") != std::string::npos);

        const pubnub::FetchMessagesChannel& ch = res.channel(0);
        assert_int_equal(ch.message_count(), 3);
        /* file(0) is still intact after the C layer moved on to files 1 and 2. */
        assert_true(ch.file(0).present());
        assert_string_equal(ch.file(0).id().c_str(), "fid1");
        assert_string_equal(ch.file(0).name().c_str(), "one.txt");
        assert_string_equal(ch.file(0).message().c_str(), "look one");
        assert_true(ch.file(1).present());
        assert_string_equal(ch.file(1).id().c_str(), "fid2");
        assert_string_equal(ch.file(1).name().c_str(), "two.bin");
        assert_string_equal(ch.file(1).message().c_str(), "look two");
        /* A decrypted payload without a file member is not a file message. */
        assert_false(ch.file(2).present());
        assert_int_equal(ch.message(0).event_type(), PUBNUB_EVENT_TYPE_FILE);
        assert_int_equal(ch.message(0).crypto_result(), PUBNUB_OK);
        assert_string_equal(
            ch.message(0).message()["file"]["id"].as_string().value().c_str(),
            "fid1");
        assert_string_equal(
            ch.message(1).message()["file"]["name"].as_string().value().c_str(),
            "two.bin");
        assert_int_equal(ch.message(2).message()["t"].as_int().value(), 1);
    }

    pubnub_crypto_module_destroy(module);
}
#endif

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(fetch_defaults_match_c_init_on_the_wire),
        cmocka_unit_test(fetch_every_option_reaches_the_wire),
        cmocka_unit_test(fetch_with_actions_uses_the_actions_endpoint),
        cmocka_unit_test(fetch_result_values),
        cmocka_unit_test(fetch_multiple_channels_and_empty_pages),
        cmocka_unit_test(fetch_missing_and_malformed_fields_read_like_c),
        cmocka_unit_test(fetch_invalid_json_reply_matches_c),
        cmocka_unit_test(server_error_fills_the_error_for_all_three_calls),
        cmocka_unit_test(delete_wire_and_result),
        cmocka_unit_test(counts_wire_forms),
        cmocka_unit_test(counts_result_values),
        cmocka_unit_test(counts_invalid_json_reply_matches_c),
        cmocka_unit_test(rejected_input_reports_the_documented_error_and_matches_c),
        cmocka_unit_test(rejected_input_does_not_leak_a_future_slot),
        cmocka_unit_test(embedded_nul_cuts_the_text_like_c),
        cmocka_unit_test(queue_full_returns_an_immediate_error_future),
        cmocka_unit_test(moved_from_client_gives_an_error_future),
        cmocka_unit_test(result_is_copied_before_the_slot_is_reused),
        cmocka_unit_test(then_delivers_once_with_a_copied_result),
        cmocka_unit_test(accessors_on_temporaries_return_owned_values),
        cmocka_unit_test(accessors_on_a_named_result_still_reference_it),
#if PUBNUB_ENABLE_CRYPTO
        cmocka_unit_test(encrypted_history_is_decrypted_and_each_payload_is_kept),
        cmocka_unit_test(encrypted_file_messages_are_all_kept),
#endif
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
