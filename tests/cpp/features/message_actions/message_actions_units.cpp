/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::add_message_action / get_message_actions / remove_message_action
 * through the real SDK on the mock transport, with wire parity against the
 * direct C call on a second context and result parity against the C accessors
 * (see publish_units.cpp for the approach). Literal values are asserted as
 * well, so a test cannot pass by comparing a wrong value with itself.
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
#include <type_traits>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "cpp/core/feature_fixture.hpp"

using pubnub::AddMessageActionOptions;
using pubnub::AddMessageActionResult;
using pubnub::Client;
using pubnub::GetMessageActionsOptions;
using pubnub::GetMessageActionsResult;
using pubnub::RemoveMessageActionOptions;
using pubnub::RemoveMessageActionResult;
using pubnub::Result;
using pubnub::StringView;

/* ---- replies ---- */

static const char* const kMtt = "17000000000000001";
static const char* const kAtt = "17000000000000002";

static const char* const kAddReply =
    "{\"status\":200,\"data\":{\"type\":\"reaction\",\"value\":\"smiley_face\","
    "\"uuid\":\"cpp-test-user\",\"actionTimetoken\":\"17000000000000002\","
    "\"messageTimetoken\":\"17000000000000001\"}}";

static const char* const kGetReply =
    "{\"status\":200,\"data\":["
    "{\"type\":\"reaction\",\"value\":\"smile\",\"uuid\":\"alice\","
    "\"actionTimetoken\":\"17000000000000010\",\"messageTimetoken\":"
    "\"17000000000000001\"},"
    "{\"type\":\"receipt\",\"value\":\"read\",\"uuid\":\"bob\","
    "\"actionTimetoken\":\"17000000000000011\",\"messageTimetoken\":"
    "\"17000000000000003\"}],"
    "\"more\":{\"url\":\"/"
    "x\",\"start\":\"17000000000000050\",\"end\":\"17000000000000060\","
    "\"limit\":\"2\"}}";

static const char* const kRemoveReply = "{\"status\":200,\"data\":{}}";

static const char* const kForbidden = "{\"status\":403,\"error\":{\"message\":"
                                      "\"Forbidden\",\"source\":\"actions\"}}";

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

/* ---- result dumps ---- */

static std::string dump(const pubnub::MessageAction& a)
{
    return a.type() + "/" + a.value() + "/" + a.uuid() + "/"
         + a.action_timetoken() + "/" + a.message_timetoken();
}

static std::string dump_c(const pubnub_message_action_t& a)
{
    return view_text(a.type) + "/" + view_text(a.value) + "/"
         + view_text(a.uuid) + "/" + view_text(a.action_timetoken) + "/"
         + view_text(a.message_timetoken);
}

static std::string dump(const GetMessageActionsResult& r)
{
    std::string out = std::to_string(r.action_count()) + "|"
                    + (r.has_more() ? "1" : "0") + "|" + r.more_start() + "|"
                    + r.more_end() + "|" + std::to_string(r.more_limit());
    for (const pubnub::MessageAction& a : r.actions()) {
        out += "|" + dump(a);
    }
    return out;
}

static std::string dump_c_get(pubnub_future_t f)
{
    const pubnub_get_message_actions_result_t r =
        pubnub_get_message_actions_result(f);
    std::string out = std::to_string(r.count) + "|" + (r.has_more != 0 ? "1" : "0")
                    + "|" + view_text(r.more_start) + "|"
                    + view_text(r.more_end) + "|" + std::to_string(r.more_limit);
    for (std::size_t i = 0; i < r.count; ++i) {
        out += "|" + dump_c(pubnub_get_message_actions_result_action_at(f, i));
    }
    return out;
}

/* ---- add_message_action ---- */

static AddMessageActionOptions add_opts()
{
    AddMessageActionOptions o;
    o.channel           = "ch";
    o.message_timetoken = kMtt;
    o.type              = "reaction";
    o.value             = "smiley_face";
    return o;
}

static pubnub_add_message_action_opts_t add_c()
{
    pubnub_add_message_action_opts_t c = pubnub_add_message_action_opts_t();
    c.channel                          = "ch";
    c.message_timetoken                = kMtt;
    c.type                             = "reaction";
    c.value                            = "smiley_face";
    return c;
}

static MockRequestRecord run_add(const AddMessageActionOptions&          w,
                                 const pubnub_add_message_action_opts_t& c,
                                 const char*                             body,
                                 std::string* dump_out)
{
    ParityRig rig;
    set_reply(rig, 200, body);
    Result<AddMessageActionResult> res = rig.wrapper.add_message_action(w).await();
    assert_true(res.ok());
    pubnub_future_t f = pubnub_add_message_action(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const std::string c_dump = dump_c(pubnub_add_message_action_result(f).action);
    pubnub_future_release(f);
    const std::string w_dump = dump(res.value().action());
    assert_string_equal(w_dump.c_str(), c_dump.c_str());
    if (dump_out != nullptr) {
        *dump_out = w_dump;
    }
    MockRequestRecord r;
    assert_wire(rig, &r);
    return r;
}

static void add_wire_and_result(void** state)
{
    (void)state;
    std::string             d;
    const MockRequestRecord r = run_add(add_opts(), add_c(), kAddReply, &d);
    assert_int_equal(r.method, PUBNUB_HTTP_POST);
    assert_string_equal(
        r.path.c_str(),
        "/v1/message-actions/sub-key/channel/ch/message/17000000000000001");
    assert_true(r.has_body);
    assert_string_equal(r.body.c_str(),
                        "{\"type\":\"reaction\",\"value\":\"smiley_face\"}");
    assert_true(r.has_header("Content-Type"));
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);
    assert_string_equal(
        d.c_str(), "reaction/smiley_face/cpp-test-user/17000000000000002/17000000000000001");

    /* The result is owning and outlives the client. */
    AddMessageActionResult kept;
    {
        FeatureFixture fx;
        set_reply(fx, 200, kAddReply);
        Client client = fx.make();
        kept          = client.add_message_action(add_opts()).await().take();
    }
    assert_string_equal(kept.action().type().c_str(), "reaction");
    assert_string_equal(kept.action().value().c_str(), "smiley_face");
    assert_string_equal(kept.action().uuid().c_str(), "cpp-test-user");
    assert_string_equal(kept.action().action_timetoken().c_str(),
                        "17000000000000002");
    assert_string_equal(kept.action().message_timetoken().c_str(),
                        "17000000000000001");
}

static void add_every_option_reaches_the_wire(void** state)
{
    (void)state;
    AddMessageActionOptions w = add_opts();
    w.channel                 = "a b/c";
    w.type       = "123456789012345"; /* the longest accepted type: 15 bytes */
    w.value      = "say \"hi\"\n";
    w.timeout_ms = 4321;
    pubnub_add_message_action_opts_t c = add_c();
    c.channel                          = "a b/c";
    c.type                             = "123456789012345";
    c.value                            = "say \"hi\"\n";
    c.timeout_ms                       = 4321;
    const MockRequestRecord r          = run_add(w, c, kAddReply, nullptr);
    /* The channel is fully percent-encoded, '/' included. */
    assert_string_equal(
        r.path.c_str(), "/v1/message-actions/sub-key/channel/a%20b%2Fc/message/17000000000000001");
    assert_string_equal(
        r.body.c_str(),
        "{\"type\":\"123456789012345\",\"value\":\"say \\\"hi\\\"\\n\"}");
    assert_int_equal(r.timeout_ms, 4321);
}

static void add_embedded_nul_cuts_the_text_like_c(void** state)
{
    (void)state;
    AddMessageActionOptions w          = add_opts();
    w.value                            = StringView("a\0b", 3);
    w.type                             = StringView("t\0u", 3);
    pubnub_add_message_action_opts_t c = add_c();
    c.value                            = "a";
    c.type                             = "t";
    const MockRequestRecord r          = run_add(w, c, kAddReply, nullptr);
    assert_string_equal(r.body.c_str(), "{\"type\":\"t\",\"value\":\"a\"}");
}

static void add_missing_and_malformed_fields_read_like_c(void** state)
{
    (void)state;

    struct Case {
        const char* body;
        const char* expected;
    };

    const Case cases[] = {
        {"{\"status\":200}",                                                  "////" },
        {"{\"data\":5}",                                                      "////" },
        {"{\"data\":{}}",                                                     "////" },
        {"{\"data\":{\"type\":\"t\"}}",                                       "t////"},
        {"{\"data\":{\"type\":7,\"value\":null,\"uuid\":[1]}}",               "////" },
        {"{\"data\":{\"actionTimetoken\":\"9\",\"messageTimetoken\":\"8\"}}",
         "///9/8"                                                                    },
        {"[1]",                                                               "////" },
    };
    for (const Case& cs : cases) {
        std::string d;
        run_add(add_opts(), add_c(), cs.body, &d);
        if (d != cs.expected) {
            print_error("body: %s\n got: %s\n", cs.body, d.c_str());
        }
        assert_string_equal(d.c_str(), cs.expected);
    }
}

/* ---- get_message_actions ---- */

static GetMessageActionsOptions get_opts()
{
    GetMessageActionsOptions o;
    o.channel = "ch";
    return o;
}

static pubnub_get_message_actions_opts_t get_c()
{
    pubnub_get_message_actions_opts_t c = pubnub_get_message_actions_opts_t();
    c.channel                           = "ch";
    return c;
}

static MockRequestRecord run_get(const GetMessageActionsOptions&          w,
                                 const pubnub_get_message_actions_opts_t& c,
                                 const char*                              body,
                                 std::string* dump_out)
{
    ParityRig rig;
    set_reply(rig, 200, body);
    Result<GetMessageActionsResult> res =
        rig.wrapper.get_message_actions(w).await();
    assert_true(res.ok());
    pubnub_future_t f = pubnub_get_message_actions(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const std::string c_dump = dump_c_get(f);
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

static void get_defaults_and_options_on_the_wire(void** state)
{
    (void)state;
    MockRequestRecord r = run_get(get_opts(), get_c(), kGetReply, nullptr);
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(r.path.c_str(), "/v1/message-actions/sub-key/channel/ch");
    assert_false(r.has_param("start"));
    assert_false(r.has_param("end"));
    assert_false(r.has_param("limit"));
    assert_true(r.has_param("pnsdk"));
    assert_false(r.has_body);
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);

    GetMessageActionsOptions w          = get_opts();
    w.channel                           = "a b";
    w.start                             = "17000000000000050";
    w.end                               = "17000000000000001";
    w.limit                             = 7;
    w.timeout_ms                        = 2468;
    pubnub_get_message_actions_opts_t c = get_c();
    c.channel                           = "a b";
    c.start                             = "17000000000000050";
    c.end                               = "17000000000000001";
    c.limit                             = 7;
    c.timeout_ms                        = 2468;
    r                                   = run_get(w, c, kGetReply, nullptr);
    assert_string_equal(r.path.c_str(), "/v1/message-actions/sub-key/channel/a%20b");
    assert_string_equal(r.param("start").c_str(), "17000000000000050");
    assert_string_equal(r.param("end").c_str(), "17000000000000001");
    assert_string_equal(r.param("limit").c_str(), "7");
    assert_int_equal(r.timeout_ms, 2468);
}

static void get_result_values_and_page_fields(void** state)
{
    (void)state;
    std::string d;
    run_get(get_opts(), get_c(), kGetReply, &d);
    assert_string_equal(
        d.c_str(),
        "2|1|17000000000000050|17000000000000060|2"
        "|reaction/smile/alice/17000000000000010/17000000000000001"
        "|receipt/read/bob/17000000000000011/17000000000000003");

    GetMessageActionsResult kept;
    {
        FeatureFixture fx;
        set_reply(fx, 200, kGetReply);
        Client client = fx.make();
        kept          = client.get_message_actions(get_opts()).await().take();
    }
    assert_int_equal(kept.action_count(), 2);
    assert_true(kept.has_more());
    assert_string_equal(kept.more_start().c_str(), "17000000000000050");
    assert_string_equal(kept.more_end().c_str(), "17000000000000060");
    assert_int_equal(kept.more_limit(), 2);
    assert_string_equal(kept.action(0).type().c_str(), "reaction");
    assert_string_equal(kept.action(0).value().c_str(), "smile");
    assert_string_equal(kept.action(0).uuid().c_str(), "alice");
    assert_string_equal(kept.action(1).type().c_str(), "receipt");
    assert_string_equal(kept.action(1).message_timetoken().c_str(),
                        "17000000000000003");
    /* Out of range reads as an empty action, like the zeroed C struct. */
    assert_string_equal(kept.action(2).type().c_str(), "");
    assert_string_equal(kept.action(99).action_timetoken().c_str(), "");
}

static void get_missing_and_malformed_fields_read_like_c(void** state)
{
    (void)state;

    struct Case {
        const char* body;
        const char* expected;
    };

    const Case cases[] = {
        {"{\"status\":200}",                                 "0|0|||0"           },
        {"{\"data\":[]}",                                    "0|0|||0"           },
        {"{\"data\":{}}",                                    "0|0|||0"           },
        {"{\"data\":5,\"more\":{}}",                         "0|0|||0"           },
        {"{\"data\":[],\"more\":{}}",                        "0|1|||0"           },
        {"{\"data\":[],\"more\":[1]}",                       "0|0|||0"           },
        {"{\"data\":[{}]}",                                  "1|0|||0|////"      },
        {"{\"data\":[5,{\"type\":\"t\"}]}",                  "2|0|||0|////|t////"},
        {"{\"data\":[],\"more\":{\"limit\":\"12\"}}",        "0|1|||12"          },
        {"{\"data\":[],\"more\":{\"limit\":\"12ab\"}}",      "0|1|||12"          },
        {"{\"data\":[],\"more\":{\"limit\":\"abc\"}}",       "0|1|||0"           },
        {"{\"data\":[],\"more\":{\"limit\":5,\"start\":6}}", "0|1|||0"           },
        {"[1]",                                              "0|0|||0"           },
    };
    for (const Case& cs : cases) {
        std::string d;
        run_get(get_opts(), get_c(), cs.body, &d);
        if (d != cs.expected) {
            print_error("body: %s\n got: %s\n", cs.body, d.c_str());
        }
        assert_string_equal(d.c_str(), cs.expected);
    }
}

/* ---- remove_message_action ---- */

static RemoveMessageActionOptions remove_opts()
{
    RemoveMessageActionOptions o;
    o.channel           = "ch";
    o.message_timetoken = kMtt;
    o.action_timetoken  = kAtt;
    return o;
}

static pubnub_remove_message_action_opts_t remove_c()
{
    pubnub_remove_message_action_opts_t c = pubnub_remove_message_action_opts_t();
    c.channel           = "ch";
    c.message_timetoken = kMtt;
    c.action_timetoken  = kAtt;
    return c;
}

static void remove_wire_and_result(void** state)
{
    (void)state;
    {
        ParityRig rig;
        set_reply(rig, 200, kRemoveReply);
        assert_true(rig.wrapper.remove_message_action(remove_opts()).await().ok());
        const pubnub_remove_message_action_opts_t c = remove_c();
        assert_int_equal(
            c_code(pubnub_remove_message_action(rig.c.native_handle(), &c)),
            PUBNUB_OK);
        MockRequestRecord r;
        assert_wire(rig, &r);
        assert_int_equal(r.method, PUBNUB_HTTP_DELETE);
        assert_string_equal(r.path.c_str(),
                            "/v1/message-actions/sub-key/channel/ch/message/"
                            "17000000000000001/action/17000000000000002");
        assert_false(r.has_body);
    }
    {
        ParityRig rig;
        set_reply(rig, 200, kRemoveReply);
        RemoveMessageActionOptions w = remove_opts();
        w.channel                    = "a b/c";
        w.timeout_ms                 = 777;
        assert_true(rig.wrapper.remove_message_action(w).await().ok());
        pubnub_remove_message_action_opts_t c = remove_c();
        c.channel                             = "a b/c";
        c.timeout_ms                          = 777;
        assert_int_equal(
            c_code(pubnub_remove_message_action(rig.c.native_handle(), &c)),
            PUBNUB_OK);
        MockRequestRecord r;
        assert_wire(rig, &r);
        assert_string_equal(
            r.path.c_str(),
            "/v1/message-actions/sub-key/channel/a%20b%2Fc/message/"
            "17000000000000001/action/17000000000000002");
        assert_int_equal(r.timeout_ms, 777);
    }
    {
        /* The C API has no remove result accessor: success is an empty result. */
        FeatureFixture fx;
        set_reply(fx, 207, kRemoveReply);
        Client client = fx.make();
        assert_true(client.remove_message_action(remove_opts()).await().ok());
    }
}

/* ---- errors common to the three calls ---- */

static void invalid_json_reply_matches_c(void** state)
{
    (void)state;
    {
        ParityRig rig;
        set_reply(rig, 200, "this is not json");
        Result<GetMessageActionsResult> res =
            rig.wrapper.get_message_actions(get_opts()).await();
        const pubnub_get_message_actions_opts_t c_opts = get_c();
        pubnub_future_t                         f =
            pubnub_get_message_actions(rig.c.native_handle(), &c_opts);
        const pubnub_res_t c_res = pubnub_await(f);
        const std::string  c_dump =
            c_res == PUBNUB_OK ? dump_c_get(f) : std::string();
        pubnub_future_release(f);
        assert_int_equal(code_of(res), c_res);
        if (c_res == PUBNUB_OK) {
            assert_string_equal(dump(res.value()).c_str(), c_dump.c_str());
            assert_string_equal(c_dump.c_str(), "0|0|||0");
        }
    }
    {
        ParityRig rig;
        set_reply(rig, 200, "this is not json");
        Result<AddMessageActionResult> res =
            rig.wrapper.add_message_action(add_opts()).await();
        const pubnub_add_message_action_opts_t c_opts = add_c();
        pubnub_future_t                        f =
            pubnub_add_message_action(rig.c.native_handle(), &c_opts);
        const pubnub_res_t c_res = pubnub_await(f);
        const std::string  c_dump =
            c_res == PUBNUB_OK ? dump_c(pubnub_add_message_action_result(f).action)
                               : std::string();
        pubnub_future_release(f);
        assert_int_equal(code_of(res), c_res);
        if (c_res == PUBNUB_OK) {
            assert_string_equal(dump(res.value().action()).c_str(), c_dump.c_str());
            assert_string_equal(c_dump.c_str(), "////");
        }
    }
}

static void server_error_fills_the_error_for_all_three_calls(void** state)
{
    (void)state;
    {
        ParityRig rig;
        set_reply(rig, 403, kForbidden);
        Result<AddMessageActionResult> res =
            rig.wrapper.add_message_action(add_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        assert_int_equal(res.error().http_status(), 403);
        const pubnub_add_message_action_opts_t c = add_c();
        pubnub_future_t f = pubnub_add_message_action(rig.c.native_handle(), &c);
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
        set_reply(rig, 404, kForbidden);
        Result<GetMessageActionsResult> res =
            rig.wrapper.get_message_actions(get_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        /* The error carries the status of the service envelope (403, from the body); the HTTP
         * line said 404 and the C accessor still reports that. */
        assert_int_equal(res.error().http_status(), 403);
        const pubnub_get_message_actions_opts_t c = get_c();
        pubnub_future_t f = pubnub_get_message_actions(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        assert_int_equal(pubnub_response_status_code(f), 404);
        const std::string m = view_text(pubnub_response_error_message(f));
        assert_string_equal(m.c_str(), res.error().message());
        pubnub_future_release(f);
    }
    {
        ParityRig rig;
        set_reply(rig, 403, kForbidden);
        Result<RemoveMessageActionResult> res =
            rig.wrapper.remove_message_action(remove_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        const pubnub_remove_message_action_opts_t c = remove_c();
        pubnub_future_t                           f =
            pubnub_remove_message_action(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        const std::string m = view_text(pubnub_response_error_message(f));
        assert_string_equal(m.c_str(), res.error().message());
        pubnub_future_release(f);
    }
    {
        /* A 200 whose body carries an error object is a failure too, as in C. */
        ParityRig rig;
        set_reply(rig, 200, "{\"status\":400,\"error\":{\"message\":\"bad\"}}");
        Result<AddMessageActionResult> res =
            rig.wrapper.add_message_action(add_opts()).await();
        const pubnub_add_message_action_opts_t c = add_c();
        assert_int_equal(
            code_of(res),
            c_code(pubnub_add_message_action(rig.c.native_handle(), &c)));
    }
}

/* ---- validation, leaks, lifecycle ---- */

struct Rejection {
    const char*                name;
    int                        call; /* 0 add, 1 get, 2 remove */
    AddMessageActionOptions    add;
    GetMessageActionsOptions   get;
    RemoveMessageActionOptions remove;
};

static std::vector<Rejection> rejections()
{
    std::vector<Rejection> out;
    auto add_add = [&out](const char* name, const AddMessageActionOptions& o) {
        Rejection r;
        r.name = name;
        r.call = 0;
        r.add  = o;
        out.push_back(r);
    };
    auto add_get = [&out](const char* name, const GetMessageActionsOptions& o) {
        Rejection r;
        r.name = name;
        r.call = 1;
        r.get  = o;
        out.push_back(r);
    };
    auto add_remove = [&out](const char* name, const RemoveMessageActionOptions& o) {
        Rejection r;
        r.name   = name;
        r.call   = 2;
        r.remove = o;
        out.push_back(r);
    };

    AddMessageActionOptions a = add_opts();
    a.channel                 = StringView();
    add_add("add no channel", a);
    a.channel = "";
    add_add("add empty channel", a);
    a.channel = StringView("\0abc", 4);
    add_add("add leading NUL channel", a);
    a                   = add_opts();
    a.message_timetoken = StringView();
    add_add("add no message timetoken", a);
    a.message_timetoken = "";
    add_add("add empty message timetoken", a);
    a.message_timetoken = "12ab";
    add_add("add malformed message timetoken (rejected by C)", a);
    a      = add_opts();
    a.type = StringView();
    add_add("add no type", a);
    a.type = "";
    add_add("add empty type", a);
    a.type = "1234567890123456"; /* 16 bytes */
    add_add("add type of 16 bytes", a);
    a       = add_opts();
    a.value = StringView();
    add_add("add no value", a);
    a.value = "";
    add_add("add empty value", a);

    GetMessageActionsOptions g;
    add_get("get nothing", g);
    g.channel = "";
    add_get("get empty channel", g);
    g.channel = "ok";
    g.start   = "x";
    add_get("get malformed start (rejected by C)", g);
    g.start = StringView();
    g.end   = "";
    add_get("get empty end (rejected by C)", g);

    RemoveMessageActionOptions r = remove_opts();
    r.channel                    = StringView();
    add_remove("remove no channel", r);
    r.channel = "";
    add_remove("remove empty channel", r);
    r                   = remove_opts();
    r.message_timetoken = StringView();
    add_remove("remove no message timetoken", r);
    r.message_timetoken = "";
    add_remove("remove empty message timetoken", r);
    r                  = remove_opts();
    r.action_timetoken = StringView();
    add_remove("remove no action timetoken", r);
    r.action_timetoken = "";
    add_remove("remove empty action timetoken", r);
    r.action_timetoken = "bad";
    add_remove("remove malformed action timetoken (rejected by C)", r);
    r                   = remove_opts();
    r.message_timetoken = "bad";
    add_remove("remove malformed message timetoken (rejected by C)", r);
    return out;
}

static pubnub_res_t run_rejection(Client& client, const Rejection& r)
{
    switch (r.call) {
    case 0: return code_of(client.add_message_action(r.add).await());
    case 1: return code_of(client.get_message_actions(r.get).await());
    default: return code_of(client.remove_message_action(r.remove).await());
    }
}

static pubnub_res_t run_rejection_c(Client& client, const Rejection& r)
{
    pubnub_context_t* ctx = client.native_handle();
    switch (r.call) {
    case 0: {
        pubnub_add_message_action_opts_t c = pubnub_add_message_action_opts_t();
        c.channel                          = r.add.channel.data();
        c.message_timetoken                = r.add.message_timetoken.data();
        c.type                             = r.add.type.data();
        c.value                            = r.add.value.data();
        return c_code(pubnub_add_message_action(ctx, &c));
    }
    case 1: {
        pubnub_get_message_actions_opts_t c = pubnub_get_message_actions_opts_t();
        c.channel = r.get.channel.data();
        c.start   = r.get.start.data();
        c.end     = r.get.end.data();
        return c_code(pubnub_get_message_actions(ctx, &c));
    }
    default: {
        pubnub_remove_message_action_opts_t c =
            pubnub_remove_message_action_opts_t();
        c.channel           = r.remove.channel.data();
        c.message_timetoken = r.remove.message_timetoken.data();
        c.action_timetoken  = r.remove.action_timetoken.data();
        return c_code(pubnub_remove_message_action(ctx, &c));
    }
    }
}

static void rejected_input_is_invalid_argument_and_matches_c(void** state)
{
    (void)state;
    FeatureFixture wfx;
    Client         wrapper = wfx.make();
    FeatureFixture cfx;
    Client         c = cfx.make();
    for (const Rejection& r : rejections()) {
        const pubnub_res_t got = run_rejection(wrapper, r);
        if (got != PUBNUB_ERR_INVALID_ARGUMENT) {
            print_error("case: %s\n", r.name);
        }
        assert_int_equal(got, PUBNUB_ERR_INVALID_ARGUMENT);
        /* The direct C call on the second context says the same, including the cases that only
         * the C layer checks after it started (malformed timetokens). */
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

    auto issue = [&client] { return client.get_message_actions(get_opts()); };
    const int before = measure_capacity(fx.state, issue);
    assert_true(before > 0);
    const int sends_before = fx.state.sends.load();
    for (int round = 0; round < before + 2; ++round) {
        for (const Rejection& r : rejections()) {
            assert_int_equal(run_rejection(client, r), PUBNUB_ERR_INVALID_ARGUMENT);
        }
    }
    assert_int_equal(fx.state.sends.load(), sends_before);
    assert_int_equal(measure_capacity(fx.state, issue), before);
}

static void queue_full_returns_an_immediate_error_future(void** state)
{
    (void)state;
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.add_message_action(add_opts());
        });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.get_message_actions(get_opts());
        });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.remove_message_action(remove_opts());
        });
    }
}

static void moved_from_client_gives_an_error_future(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();
    Client         moved(std::move(client));

    // NOLINTBEGIN(clang-analyzer-cplusplus.Move): moved-from contract
    assert_int_equal(code_of(client.add_message_action(add_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.get_message_actions(get_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.remove_message_action(remove_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    // NOLINTEND(clang-analyzer-cplusplus.Move)
    assert_int_equal(fx.state.sends.load(), 0);
    assert_true(moved.add_message_action(add_opts()).await().ok());
}

static void result_is_copied_before_the_slot_is_reused(void** state)
{
    (void)state;
    FeatureFixture fx;
    set_reply(fx, 200, kGetReply);
    Client client = fx.make();

    pubnub::Future<GetMessageActionsResult> first =
        client.get_message_actions(get_opts());
    const std::uint32_t             slot = first.native_handle().slot_id;
    Result<GetMessageActionsResult> a    = std::move(first).await();
    assert_true(a.ok());

    set_reply(fx, 200, "{\"data\":[]}");
    pubnub::Future<GetMessageActionsResult> second =
        client.get_message_actions(get_opts());
    assert_int_equal(second.native_handle().slot_id, slot);
    Result<GetMessageActionsResult> b = std::move(second).await();
    assert_true(b.ok());
    assert_int_equal(b.value().action_count(), 0);
    assert_false(b.value().has_more());
    assert_int_equal(a.value().action_count(), 2);
    assert_string_equal(a.value().action(1).uuid().c_str(), "bob");
    assert_string_equal(a.value().more_start().c_str(), "17000000000000050");
}

struct ActionsThenProbe {
    std::mutex              mu;
    std::condition_variable cv;
    int                     calls = 0;
    pubnub_res_t            code  = PUBNUB_OK;
    std::string             first_uuid;

    void record(const Result<GetMessageActionsResult>& r)
    {
        std::lock_guard<std::mutex> lock(mu);
        ++calls;
        code = code_of(r);
        if (r.ok() && r.value().action_count() > 0) {
            first_uuid = r.value().action(0).uuid();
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
    ActionsThenProbe probe;
    set_reply(fx, 200, kGetReply);
    {
        Client client = fx.make();
        assert_true(client.get_message_actions(get_opts())
                        .then([&probe](Result<GetMessageActionsResult> r) {
                            probe.record(r);
                        })
                        .ok());
        assert_true(probe.wait_calls(1));
        assert_true(client.get_message_actions(get_opts()).await().ok());
    }
    assert_int_equal(probe.calls, 1);
    assert_int_equal(probe.code, PUBNUB_OK);
    assert_string_equal(probe.first_uuid.c_str(), "alice");
}

static GetMessageActionsResult get_temporary()
{
    FeatureFixture fx;
    set_reply(fx, 200, kGetReply);
    Client client = fx.make();
    return client.get_message_actions(get_opts()).await().take();
}

static AddMessageActionResult add_temporary()
{
    FeatureFixture fx;
    set_reply(fx, 200, kAddReply);
    Client client = fx.make();
    return client.add_message_action(add_opts()).await().take();
}

static void accessors_on_temporaries_return_owned_values(void** state)
{
    (void)state;
    /* Under cpp-asan a const-reference accessor on these temporaries is a use-after-free. */
    const pubnub::MessageAction a = get_temporary().action(1);
    assert_string_equal(a.uuid().c_str(), "bob");
    assert_string_equal(get_temporary().action(9).type().c_str(), "");
    assert_string_equal(add_temporary().action().value().c_str(), "smiley_face");
    const pubnub::MessageAction added = add_temporary().action();
    assert_string_equal(added.uuid().c_str(), "cpp-test-user");

    std::string uuids;
    for (const pubnub::MessageAction& each : get_temporary().actions()) {
        uuids += each.uuid() + ",";
    }
    assert_string_equal(uuids.c_str(), "alice,bob,");
}

static void accessors_on_a_named_result_still_reference_it(void** state)
{
    (void)state;
    const GetMessageActionsResult r = get_temporary();
    assert_true(&r.action(1) == &r.actions()[1]);
    const AddMessageActionResult a = add_temporary();
    /* The lvalue form hands out a reference (no copy); the rvalue form a value. */
    static_assert(std::is_reference<decltype(a.action())>::value,
                  "lvalue form is a reference");
    static_assert(!std::is_reference<decltype(add_temporary().action())>::value,
                  "rvalue form is a value");
    assert_string_equal(a.action().uuid().c_str(), "cpp-test-user");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(add_wire_and_result),
        cmocka_unit_test(add_every_option_reaches_the_wire),
        cmocka_unit_test(add_embedded_nul_cuts_the_text_like_c),
        cmocka_unit_test(add_missing_and_malformed_fields_read_like_c),
        cmocka_unit_test(get_defaults_and_options_on_the_wire),
        cmocka_unit_test(get_result_values_and_page_fields),
        cmocka_unit_test(get_missing_and_malformed_fields_read_like_c),
        cmocka_unit_test(remove_wire_and_result),
        cmocka_unit_test(invalid_json_reply_matches_c),
        cmocka_unit_test(server_error_fills_the_error_for_all_three_calls),
        cmocka_unit_test(rejected_input_is_invalid_argument_and_matches_c),
        cmocka_unit_test(rejected_input_does_not_leak_a_future_slot),
        cmocka_unit_test(queue_full_returns_an_immediate_error_future),
        cmocka_unit_test(moved_from_client_gives_an_error_future),
        cmocka_unit_test(result_is_copied_before_the_slot_is_reused),
        cmocka_unit_test(then_delivers_once_with_a_copied_result),
        cmocka_unit_test(accessors_on_temporaries_return_owned_values),
        cmocka_unit_test(accessors_on_a_named_result_still_reference_it),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
