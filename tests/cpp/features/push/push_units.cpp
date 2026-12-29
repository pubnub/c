/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::push_add_channels / push_remove_channels / push_list_channels /
 * push_remove_device through the real SDK on the mock transport, with wire
 * parity against the direct C call on a second context and result parity
 * against the C accessors (see publish_units.cpp for the approach). Literal
 * values are asserted as well, so a test cannot pass by comparing a wrong value
 * with itself.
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

using pubnub::Client;
using pubnub::PushAddChannelsOptions;
using pubnub::PushAddChannelsResult;
using pubnub::PushEnvironment;
using pubnub::PushGateway;
using pubnub::PushListChannelsOptions;
using pubnub::PushListChannelsResult;
using pubnub::PushRemoveChannelsOptions;
using pubnub::PushRemoveChannelsResult;
using pubnub::PushRemoveDeviceOptions;
using pubnub::PushRemoveDeviceResult;
using pubnub::Result;
using pubnub::StringView;

/* ---- replies ---- */

static const char* const kMutationReply = "[1,\"Modified Channels\"]";
static const char* const kListReply     = "[\"ch1\",\"ch2\",\"a b\"]";
static const char* const kForbidden = "{\"status\":403,\"error\":{\"message\":"
                                      "\"Forbidden\",\"source\":\"push\"}}";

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

/* ---- option builders (APNs2 with a topic unless a test says otherwise) ---- */

static PushAddChannelsOptions add_opts()
{
    PushAddChannelsOptions o;
    o.device   = "dev0123";
    o.gateway  = PushGateway::Apns2;
    o.channels = "ch1,ch2";
    o.topic    = "com.example.app";
    return o;
}

static pubnub_push_add_channels_opts_t add_c()
{
    pubnub_push_add_channels_opts_t c = pubnub_push_add_channels_opts_t();
    c.device                          = "dev0123";
    c.gateway                         = PUBNUB_PUSH_APNS2;
    c.channels                        = "ch1,ch2";
    c.topic                           = "com.example.app";
    return c;
}

static PushRemoveChannelsOptions remove_opts()
{
    PushRemoveChannelsOptions o;
    o.device   = "dev0123";
    o.gateway  = PushGateway::Apns2;
    o.channels = "ch1,ch2";
    o.topic    = "com.example.app";
    return o;
}

static pubnub_push_remove_channels_opts_t remove_c()
{
    pubnub_push_remove_channels_opts_t c = pubnub_push_remove_channels_opts_t();
    c.device                             = "dev0123";
    c.gateway                            = PUBNUB_PUSH_APNS2;
    c.channels                           = "ch1,ch2";
    c.topic                              = "com.example.app";
    return c;
}

static PushListChannelsOptions list_opts()
{
    PushListChannelsOptions o;
    o.device  = "dev0123";
    o.gateway = PushGateway::Apns2;
    o.topic   = "com.example.app";
    return o;
}

static pubnub_push_list_channels_opts_t list_c()
{
    pubnub_push_list_channels_opts_t c = pubnub_push_list_channels_opts_t();
    c.device                           = "dev0123";
    c.gateway                          = PUBNUB_PUSH_APNS2;
    c.topic                            = "com.example.app";
    return c;
}

static PushRemoveDeviceOptions device_opts()
{
    PushRemoveDeviceOptions o;
    o.device  = "dev0123";
    o.gateway = PushGateway::Apns2;
    o.topic   = "com.example.app";
    return o;
}

static pubnub_push_remove_device_opts_t device_c()
{
    pubnub_push_remove_device_opts_t c = pubnub_push_remove_device_opts_t();
    c.device                           = "dev0123";
    c.gateway                          = PUBNUB_PUSH_APNS2;
    c.topic                            = "com.example.app";
    return c;
}

/* ---- list dumps ---- */

static std::string dump(const PushListChannelsResult& r)
{
    std::string out = std::to_string(r.channel_count());
    for (const std::string& each : r.channels()) {
        out += "|" + each;
    }
    return out;
}

static std::string dump_c_list(pubnub_future_t f)
{
    const pubnub_push_list_channels_result_t r =
        pubnub_push_list_channels_result(f);
    std::string out = std::to_string(r.channel_count);
    for (std::size_t i = 0; i < r.channel_count; ++i) {
        out += "|" + view_text(pubnub_push_list_channels_result_channel_at(f, i));
    }
    return out;
}

/* ---- runners: wrapper on one context, direct C call on the other ---- */

static MockRequestRecord run_add(const PushAddChannelsOptions&          w,
                                 const pubnub_push_add_channels_opts_t& c)
{
    ParityRig rig;
    set_reply(rig, 200, kMutationReply);
    assert_true(rig.wrapper.push_add_channels(w).await().ok());
    assert_int_equal(c_code(pubnub_push_add_channels(rig.c.native_handle(), &c)),
                     PUBNUB_OK);
    MockRequestRecord r;
    assert_wire(rig, &r);
    return r;
}

static MockRequestRecord run_remove(const PushRemoveChannelsOptions&          w,
                                    const pubnub_push_remove_channels_opts_t& c)
{
    ParityRig rig;
    set_reply(rig, 200, kMutationReply);
    assert_true(rig.wrapper.push_remove_channels(w).await().ok());
    assert_int_equal(c_code(pubnub_push_remove_channels(rig.c.native_handle(), &c)),
                     PUBNUB_OK);
    MockRequestRecord r;
    assert_wire(rig, &r);
    return r;
}

static MockRequestRecord run_list(const PushListChannelsOptions&          w,
                                  const pubnub_push_list_channels_opts_t& c,
                                  const char*                             body,
                                  std::string* dump_out)
{
    ParityRig rig;
    set_reply(rig, 200, body);
    Result<PushListChannelsResult> res = rig.wrapper.push_list_channels(w).await();
    assert_true(res.ok());
    pubnub_future_t f = pubnub_push_list_channels(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const std::string c_dump = dump_c_list(f);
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

static MockRequestRecord run_device(const PushRemoveDeviceOptions&          w,
                                    const pubnub_push_remove_device_opts_t& c)
{
    ParityRig rig;
    set_reply(rig, 200, kMutationReply);
    assert_true(rig.wrapper.push_remove_device(w).await().ok());
    assert_int_equal(c_code(pubnub_push_remove_device(rig.c.native_handle(), &c)),
                     PUBNUB_OK);
    MockRequestRecord r;
    assert_wire(rig, &r);
    return r;
}

/* ---- wire ---- */

static void add_wire_apns2_and_fcm(void** state)
{
    (void)state;
    MockRequestRecord r = run_add(add_opts(), add_c());
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(r.path.c_str(),
                        "/v2/push/sub-key/sub-key/devices-apns2/dev0123");
    assert_string_equal(r.param("type").c_str(), "apns2");
    assert_string_equal(r.param("environment").c_str(), "development");
    assert_string_equal(r.param("topic").c_str(), "com.example.app");
    assert_string_equal(r.param("add").c_str(), "ch1,ch2");
    assert_false(r.has_param("remove"));
    assert_false(r.has_body);
    assert_true(r.has_param("pnsdk"));
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);

    PushAddChannelsOptions w          = add_opts();
    w.gateway                         = PushGateway::Fcm;
    w.device                          = "fcm:token_1";
    w.channels                        = "x y,z/w";
    w.topic                           = StringView();
    w.timeout_ms                      = 4321;
    pubnub_push_add_channels_opts_t c = add_c();
    c.gateway                         = PUBNUB_PUSH_FCM;
    c.device                          = "fcm:token_1";
    c.channels                        = "x y,z/w";
    c.topic                           = nullptr;
    c.timeout_ms                      = 4321;
    r                                 = run_add(w, c);
    assert_string_equal(r.path.c_str(),
                        "/v1/push/sub-key/sub-key/devices/fcm:token_1");
    assert_string_equal(r.param("type").c_str(), "fcm");
    /* APNs-only parameters are not sent for FCM, even when set. */
    assert_false(r.has_param("environment"));
    assert_false(r.has_param("topic"));
    assert_string_equal(r.param("add").c_str(), "x%20y,z%2Fw");
    assert_int_equal(r.timeout_ms, 4321);

    /* FCM ignores a topic and an environment that are set. */
    w.topic       = "ignored";
    w.environment = PushEnvironment::Production;
    c.topic       = "ignored";
    c.environment = PUBNUB_PUSH_ENV_PRODUCTION;
    r             = run_add(w, c);
    assert_false(r.has_param("environment"));
    assert_false(r.has_param("topic"));
}

static void apns2_environment_and_topic_reach_the_wire(void** state)
{
    (void)state;
    PushAddChannelsOptions w          = add_opts();
    w.environment                     = PushEnvironment::Production;
    w.topic                           = "a b/c";
    pubnub_push_add_channels_opts_t c = add_c();
    c.environment                     = PUBNUB_PUSH_ENV_PRODUCTION;
    c.topic                           = "a b/c";
    MockRequestRecord r               = run_add(w, c);
    assert_string_equal(r.param("environment").c_str(), "production");
    assert_string_equal(r.param("topic").c_str(), "a%20b%2Fc");

    /* An empty topic is not null: C forwards it. */
    w.topic = "";
    c.topic = "";
    r       = run_add(w, c);
    assert_true(r.has_param("topic"));
    assert_string_equal(r.param("topic").c_str(), "");
}

static void remove_channels_wire(void** state)
{
    (void)state;
    MockRequestRecord r = run_remove(remove_opts(), remove_c());
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(r.path.c_str(),
                        "/v2/push/sub-key/sub-key/devices-apns2/dev0123");
    assert_string_equal(r.param("remove").c_str(), "ch1,ch2");
    assert_false(r.has_param("add"));
    assert_string_equal(r.param("type").c_str(), "apns2");

    PushRemoveChannelsOptions w          = remove_opts();
    w.gateway                            = PushGateway::Fcm;
    w.channels                           = "q r";
    w.timeout_ms                         = 99;
    pubnub_push_remove_channels_opts_t c = remove_c();
    c.gateway                            = PUBNUB_PUSH_FCM;
    c.channels                           = "q r";
    c.timeout_ms                         = 99;
    r                                    = run_remove(w, c);
    assert_string_equal(r.path.c_str(), "/v1/push/sub-key/sub-key/devices/dev0123");
    assert_string_equal(r.param("remove").c_str(), "q%20r");
    assert_string_equal(r.param("type").c_str(), "fcm");
    assert_int_equal(r.timeout_ms, 99);

    w.environment = PushEnvironment::Production;
    w.gateway     = PushGateway::Apns2;
    c.environment = PUBNUB_PUSH_ENV_PRODUCTION;
    c.gateway     = PUBNUB_PUSH_APNS2;
    r             = run_remove(w, c);
    assert_string_equal(r.param("environment").c_str(), "production");
}

static void list_wire_and_result(void** state)
{
    (void)state;
    std::string       d;
    MockRequestRecord r = run_list(list_opts(), list_c(), kListReply, &d);
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(r.path.c_str(),
                        "/v2/push/sub-key/sub-key/devices-apns2/dev0123");
    assert_string_equal(r.param("type").c_str(), "apns2");
    assert_string_equal(r.param("topic").c_str(), "com.example.app");
    assert_false(r.has_param("start"));
    assert_false(r.has_param("count"));
    assert_false(r.has_param("add"));
    assert_false(r.has_param("remove"));
    assert_false(r.has_body);
    assert_string_equal(d.c_str(), "3|ch1|ch2|a b");

    PushListChannelsOptions w          = list_opts();
    w.gateway                          = PushGateway::Fcm;
    w.start                            = "cursor 1";
    w.count                            = 25;
    w.timeout_ms                       = 1357;
    pubnub_push_list_channels_opts_t c = list_c();
    c.gateway                          = PUBNUB_PUSH_FCM;
    c.start                            = "cursor 1";
    c.count                            = 25;
    c.timeout_ms                       = 1357;
    r                                  = run_list(w, c, kListReply, nullptr);
    assert_string_equal(r.path.c_str(), "/v1/push/sub-key/sub-key/devices/dev0123");
    assert_string_equal(r.param("start").c_str(), "cursor%201");
    assert_string_equal(r.param("count").c_str(), "25");
    assert_int_equal(r.timeout_ms, 1357);

    /* An empty cursor sends nothing; a count above the maximum is clamped by C. */
    w.start = "";
    c.start = "";
    w.count = 5000;
    c.count = 5000;
    r       = run_list(w, c, kListReply, nullptr);
    assert_false(r.has_param("start"));
    assert_string_equal(r.param("count").c_str(), "1000");

    w.gateway     = PushGateway::Apns2;
    w.environment = PushEnvironment::Production;
    c.gateway     = PUBNUB_PUSH_APNS2;
    c.environment = PUBNUB_PUSH_ENV_PRODUCTION;
    r             = run_list(w, c, kListReply, nullptr);
    assert_string_equal(r.param("environment").c_str(), "production");

    /* The result is owning and outlives the client. */
    PushListChannelsResult kept;
    {
        FeatureFixture fx;
        set_reply(fx, 200, kListReply);
        Client client = fx.make();
        kept          = client.push_list_channels(list_opts()).await().take();
    }
    assert_int_equal(kept.channel_count(), 3);
    assert_string_equal(kept.channel(0).c_str(), "ch1");
    assert_string_equal(kept.channel(1).c_str(), "ch2");
    assert_string_equal(kept.channel(2).c_str(), "a b");
    assert_string_equal(kept.channel(3).c_str(), "");
    assert_string_equal(kept.channel(1000).c_str(), "");
}

static void remove_device_wire(void** state)
{
    (void)state;
    MockRequestRecord r = run_device(device_opts(), device_c());
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(
        r.path.c_str(), "/v2/push/sub-key/sub-key/devices-apns2/dev0123/remove");
    assert_string_equal(r.param("type").c_str(), "apns2");
    assert_string_equal(r.param("environment").c_str(), "development");
    assert_false(r.has_param("add"));
    assert_false(r.has_param("remove"));

    PushRemoveDeviceOptions w          = device_opts();
    w.gateway                          = PushGateway::Fcm;
    w.timeout_ms                       = 31;
    pubnub_push_remove_device_opts_t c = device_c();
    c.gateway                          = PUBNUB_PUSH_FCM;
    c.timeout_ms                       = 31;
    r                                  = run_device(w, c);
    assert_string_equal(r.path.c_str(),
                        "/v1/push/sub-key/sub-key/devices/dev0123/remove");
    assert_int_equal(r.timeout_ms, 31);

    w.gateway     = PushGateway::Apns2;
    w.environment = PushEnvironment::Production;
    c.gateway     = PUBNUB_PUSH_APNS2;
    c.environment = PUBNUB_PUSH_ENV_PRODUCTION;
    r             = run_device(w, c);
    assert_string_equal(r.param("environment").c_str(), "production");
}

static void embedded_nul_cuts_the_text_like_c(void** state)
{
    (void)state;
    PushAddChannelsOptions w          = add_opts();
    w.channels                        = StringView("a\0b", 3);
    w.device                          = StringView("d\0e", 3);
    w.topic                           = StringView("t\0u", 3);
    pubnub_push_add_channels_opts_t c = add_c();
    c.channels                        = "a";
    c.device                          = "d";
    c.topic                           = "t";
    const MockRequestRecord r         = run_add(w, c);
    assert_string_equal(r.param("add").c_str(), "a");
    assert_string_equal(r.path.c_str(), "/v2/push/sub-key/sub-key/devices-apns2/d");
    assert_string_equal(r.param("topic").c_str(), "t");
}

static void list_missing_and_malformed_fields_read_like_c(void** state)
{
    (void)state;

    struct Case {
        const char* body;
        const char* expected;
    };

    /* An entry that is no string counts but reads as an empty name. */
    const Case cases[] = {
        {"[]",                   "0"      },
        {"[\"a\",5,null,\"b\"]", "4|a|||b"},
        {"[\"\"]",               "1|"     },
        {"[ \"x\" ]",            "1|x"    },
    };
    for (const Case& cs : cases) {
        std::string d;
        run_list(list_opts(), list_c(), cs.body, &d);
        if (d != cs.expected) {
            print_error("body: %s\n got: %s\n", cs.body, d.c_str());
        }
        assert_string_equal(d.c_str(), cs.expected);
    }
}

/* ---- error replies ---- */

/** Wrapper and C on the same list reply: same code and, on success, same dump. */
static pubnub_res_t list_reply_matches_c(int          status,
                                         const char*  body,
                                         std::string* dump_out)
{
    ParityRig rig;
    set_reply(rig, status, body);
    Result<PushListChannelsResult> res =
        rig.wrapper.push_list_channels(list_opts()).await();
    const pubnub_push_list_channels_opts_t c_opts = list_c();
    pubnub_future_t f = pubnub_push_list_channels(rig.c.native_handle(), &c_opts);
    const pubnub_res_t c_res = pubnub_await(f);
    const std::string c_dump = c_res == PUBNUB_OK ? dump_c_list(f) : std::string();
    pubnub_future_release(f);
    assert_int_equal(code_of(res), c_res);
    if (c_res == PUBNUB_OK) {
        assert_string_equal(dump(res.value()).c_str(), c_dump.c_str());
        if (dump_out != nullptr) {
            *dump_out = c_dump;
        }
    }
    return code_of(res);
}

static void invalid_json_reply_matches_c(void** state)
{
    (void)state;
    /* The list validator wants a JSON array; anything else is a server failure in C and here. */
    const char* const not_arrays[] = {"this is not json", "{\"a\":1}", "", "5", "[0]"};
    for (const char* body : not_arrays) {
        const pubnub_res_t code = list_reply_matches_c(200, body, nullptr);
        if (code != PUBNUB_ERR_SERVER) {
            print_error("body: %s code: %d\n", body, static_cast<int>(code));
        }
        assert_int_equal(code, PUBNUB_ERR_SERVER);
    }
    /* An array that starts like one but is cut off passes the probe; C then reads what it can. */
    std::string d;
    list_reply_matches_c(200, "[\"a\",", &d);
    list_reply_matches_c(200, "[\"a\"", &d);

    /* Mutations: a "[0" status array is a failure, any other body passes, as in C. */
    const char* const bodies[] = {"this is not json", "[0,\"no\"]", "[1]", "{}", ""};
    for (const char* body : bodies) {
        ParityRig rig;
        set_reply(rig, 200, body);
        const pubnub_push_add_channels_opts_t c = add_c();
        const pubnub_res_t                    w_code =
            code_of(rig.wrapper.push_add_channels(add_opts()).await());
        const pubnub_res_t c_res =
            c_code(pubnub_push_add_channels(rig.c.native_handle(), &c));
        if (w_code != c_res) {
            print_error("body: %s\n", body);
        }
        assert_int_equal(w_code, c_res);
    }
    {
        ParityRig rig;
        set_reply(rig, 200, "[0,\"no\"]");
        assert_int_equal(
            code_of(rig.wrapper.push_remove_device(device_opts()).await()),
            PUBNUB_ERR_SERVER);
    }
}

static void server_error_fills_the_error_for_all_four_calls(void** state)
{
    (void)state;
    {
        ParityRig rig;
        set_reply(rig, 403, kForbidden);
        Result<PushAddChannelsResult> res =
            rig.wrapper.push_add_channels(add_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        assert_int_equal(res.error().http_status(), 403);
        assert_string_equal(res.error().message(), "Forbidden");
        const pubnub_push_add_channels_opts_t c = add_c();
        pubnub_future_t f = pubnub_push_add_channels(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        assert_int_equal(pubnub_response_status_code(f), 403);
        assert_string_equal(view_text(pubnub_response_error_message(f)).c_str(),
                            res.error().message());
        pubnub_future_release(f);
        assert_int_equal(rig.wrapper_fx.state.cancels.load(),
                         rig.wrapper_fx.state.sends.load());
    }
    {
        ParityRig rig;
        set_reply(rig, 403, kForbidden);
        Result<PushRemoveChannelsResult> res =
            rig.wrapper.push_remove_channels(remove_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        const pubnub_push_remove_channels_opts_t c = remove_c();
        pubnub_future_t f = pubnub_push_remove_channels(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        assert_string_equal(view_text(pubnub_response_error_message(f)).c_str(),
                            res.error().message());
        pubnub_future_release(f);
    }
    {
        ParityRig rig;
        set_reply(rig, 404, kForbidden);
        Result<PushListChannelsResult> res =
            rig.wrapper.push_list_channels(list_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        /* The error carries the status of the service envelope (403, from the body); the HTTP
         * line said 404 and the C accessor still reports that. */
        assert_int_equal(res.error().http_status(), 403);
        const pubnub_push_list_channels_opts_t c = list_c();
        pubnub_future_t f = pubnub_push_list_channels(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        assert_int_equal(pubnub_response_status_code(f), 404);
        assert_string_equal(view_text(pubnub_response_error_message(f)).c_str(),
                            res.error().message());
        pubnub_future_release(f);
    }
    {
        ParityRig rig;
        set_reply(rig, 403, kForbidden);
        Result<PushRemoveDeviceResult> res =
            rig.wrapper.push_remove_device(device_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        const pubnub_push_remove_device_opts_t c = device_c();
        pubnub_future_t f = pubnub_push_remove_device(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        assert_string_equal(view_text(pubnub_response_error_message(f)).c_str(),
                            res.error().message());
        pubnub_future_release(f);
    }
}

/* ---- validation, leaks, lifecycle ---- */

struct Rejection {
    const char* name;
    int         call; /* 0 add, 1 remove channels, 2 list, 3 remove device */
    PushAddChannelsOptions    add;
    PushRemoveChannelsOptions remove;
    PushListChannelsOptions   list;
    PushRemoveDeviceOptions   device;
};

/* Every call rejects a missing device and (APNs2) a missing topic; add and remove also channels. */
static std::vector<Rejection> rejections()
{
    std::vector<Rejection> out;
    const StringView bad[] = {StringView(), StringView(""), StringView("\0abc", 4)};
    for (int i = 0; i < 3; ++i) {
        Rejection r;
        r.name       = "add device";
        r.call       = 0;
        r.add        = add_opts();
        r.add.device = bad[i];
        out.push_back(r);
        r.name         = "add channels";
        r.add          = add_opts();
        r.add.channels = bad[i];
        out.push_back(r);

        Rejection q;
        q.name          = "remove device";
        q.call          = 1;
        q.remove        = remove_opts();
        q.remove.device = bad[i];
        out.push_back(q);
        q.name            = "remove channels";
        q.remove          = remove_opts();
        q.remove.channels = bad[i];
        out.push_back(q);

        Rejection l;
        l.name        = "list device";
        l.call        = 2;
        l.list        = list_opts();
        l.list.device = bad[i];
        out.push_back(l);

        Rejection d;
        d.name          = "remove-device device";
        d.call          = 3;
        d.device        = device_opts();
        d.device.device = bad[i];
        out.push_back(d);
    }
    /* APNs2 needs a topic (null is rejected; the gateway enum default is APNs2). */
    Rejection r;
    r.name      = "add no topic";
    r.call      = 0;
    r.add       = add_opts();
    r.add.topic = StringView();
    out.push_back(r);
    Rejection q;
    q.name         = "remove no topic";
    q.call         = 1;
    q.remove       = remove_opts();
    q.remove.topic = StringView();
    out.push_back(q);
    Rejection l;
    l.name       = "list no topic";
    l.call       = 2;
    l.list       = list_opts();
    l.list.topic = StringView();
    out.push_back(l);
    Rejection d;
    d.name         = "remove-device no topic";
    d.call         = 3;
    d.device       = device_opts();
    d.device.topic = StringView();
    out.push_back(d);
    return out;
}

static pubnub_res_t run_rejection(Client& client, const Rejection& r)
{
    switch (r.call) {
    case 0: return code_of(client.push_add_channels(r.add).await());
    case 1: return code_of(client.push_remove_channels(r.remove).await());
    case 2: return code_of(client.push_list_channels(r.list).await());
    default: return code_of(client.push_remove_device(r.device).await());
    }
}

static pubnub_res_t run_rejection_c(Client& client, const Rejection& r)
{
    pubnub_context_t* ctx = client.native_handle();
    switch (r.call) {
    case 0: {
        pubnub_push_add_channels_opts_t c = pubnub_push_add_channels_opts_t();
        c.device                          = r.add.device.data();
        c.gateway                         = PUBNUB_PUSH_APNS2;
        c.channels                        = r.add.channels.data();
        c.topic                           = r.add.topic.data();
        return c_code(pubnub_push_add_channels(ctx, &c));
    }
    case 1: {
        pubnub_push_remove_channels_opts_t c =
            pubnub_push_remove_channels_opts_t();
        c.device   = r.remove.device.data();
        c.gateway  = PUBNUB_PUSH_APNS2;
        c.channels = r.remove.channels.data();
        c.topic    = r.remove.topic.data();
        return c_code(pubnub_push_remove_channels(ctx, &c));
    }
    case 2: {
        pubnub_push_list_channels_opts_t c = pubnub_push_list_channels_opts_t();
        c.device                           = r.list.device.data();
        c.gateway                          = PUBNUB_PUSH_APNS2;
        c.topic                            = r.list.topic.data();
        return c_code(pubnub_push_list_channels(ctx, &c));
    }
    default: {
        pubnub_push_remove_device_opts_t c = pubnub_push_remove_device_opts_t();
        c.device                           = r.device.device.data();
        c.gateway                          = PUBNUB_PUSH_APNS2;
        c.topic                            = r.device.topic.data();
        return c_code(pubnub_push_remove_device(ctx, &c));
    }
    }
}

static void rejected_input_is_invalid_argument_and_matches_c(void** state)
{
    (void)state;
    FeatureFixture               wfx;
    Client                       wrapper = wfx.make();
    FeatureFixture               cfx;
    Client                       c   = cfx.make();
    const std::vector<Rejection> all = rejections();
    assert_int_equal(all.size(), 22);
    for (const Rejection& r : all) {
        const pubnub_res_t got = run_rejection(wrapper, r);
        if (got != PUBNUB_ERR_INVALID_ARGUMENT) {
            print_error("case: %s\n", r.name);
        }
        assert_int_equal(got, PUBNUB_ERR_INVALID_ARGUMENT);
        const pubnub_res_t twin = run_rejection_c(c, r);
        if (twin != got) {
            print_error("case: %s (C says %d)\n", r.name, static_cast<int>(twin));
        }
        assert_int_equal(twin, got);
    }
    assert_int_equal(wfx.state.sends.load(), 0);
    assert_int_equal(cfx.state.sends.load(), 0);
}

static void what_c_forwards_is_not_rejected(void** state)
{
    (void)state;
    /* FCM does not need a topic; a channel-less list/remove-device is fine; an empty topic and
     * an unknown gateway value are forwarded (C treats any non-APNs2 value as FCM). */
    FeatureFixture fx;
    set_reply(fx, 200, kMutationReply);
    Client client = fx.make();

    PushAddChannelsOptions a = add_opts();
    a.gateway                = PushGateway::Fcm;
    a.topic                  = StringView();
    assert_true(client.push_add_channels(a).await().ok());

    // The wrapper maps an unknown gateway like C does; an enum class has a
    // fixed underlying type, so the out-of-range cast is defined.
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
    a.gateway = static_cast<PushGateway>(7);
    assert_true(client.push_add_channels(a).await().ok());
    const MockRequestRecord odd = fx.state.last_request();
    assert_string_equal(odd.param("type").c_str(), "fcm");

    PushRemoveDeviceOptions d = device_opts();
    d.topic                   = "";
    assert_true(client.push_remove_device(d).await().ok());
    assert_int_equal(fx.state.sends.load(), 3);
}

static void rejected_input_does_not_leak_a_future_slot(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();

    auto issue = [&client] { return client.push_list_channels(list_opts()); };
    const int before = measure_capacity(fx.state, issue);
    assert_true(before > 0);
    const int                    sends_before = fx.state.sends.load();
    const std::vector<Rejection> all          = rejections();
    for (int round = 0; round < before + 2; ++round) {
        for (const Rejection& r : all) {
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
            return client.push_add_channels(add_opts());
        });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.push_remove_channels(remove_opts());
        });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.push_list_channels(list_opts());
        });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.push_remove_device(device_opts());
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
    assert_int_equal(code_of(client.push_add_channels(add_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.push_remove_channels(remove_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.push_list_channels(list_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.push_remove_device(device_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    // NOLINTEND(clang-analyzer-cplusplus.Move)
    assert_int_equal(fx.state.sends.load(), 0);
    assert_true(moved.push_add_channels(add_opts()).await().ok());
}

static void result_is_copied_before_the_slot_is_reused(void** state)
{
    (void)state;
    FeatureFixture fx;
    set_reply(fx, 200, kListReply);
    Client client = fx.make();

    pubnub::Future<PushListChannelsResult> first =
        client.push_list_channels(list_opts());
    const std::uint32_t            slot = first.native_handle().slot_id;
    Result<PushListChannelsResult> a    = std::move(first).await();
    assert_true(a.ok());

    set_reply(fx, 200, "[\"zz\"]");
    pubnub::Future<PushListChannelsResult> second =
        client.push_list_channels(list_opts());
    assert_int_equal(second.native_handle().slot_id, slot);
    Result<PushListChannelsResult> b = std::move(second).await();
    assert_true(b.ok());
    assert_int_equal(b.value().channel_count(), 1);
    assert_string_equal(b.value().channel(0).c_str(), "zz");
    assert_int_equal(a.value().channel_count(), 3);
    assert_string_equal(a.value().channel(2).c_str(), "a b");
}

struct ListThenProbe {
    std::mutex              mu;
    std::condition_variable cv;
    int                     calls = 0;
    pubnub_res_t            code  = PUBNUB_OK;
    std::string             first;

    void record(const Result<PushListChannelsResult>& r)
    {
        std::lock_guard<std::mutex> lock(mu);
        ++calls;
        code = code_of(r);
        if (r.ok() && r.value().channel_count() > 0) {
            first = r.value().channel(0);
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
    FeatureFixture fx;
    ListThenProbe  probe;
    set_reply(fx, 200, kListReply);
    {
        Client client = fx.make();
        assert_true(client.push_list_channels(list_opts())
                        .then([&probe](Result<PushListChannelsResult> r) {
                            probe.record(r);
                        })
                        .ok());
        assert_true(probe.wait_calls(1));
        assert_true(client.push_list_channels(list_opts()).await().ok());
    }
    assert_int_equal(probe.calls, 1);
    assert_int_equal(probe.code, PUBNUB_OK);
    assert_string_equal(probe.first.c_str(), "ch1");
}

static PushListChannelsResult list_temporary()
{
    FeatureFixture fx;
    set_reply(fx, 200, kListReply);
    Client client = fx.make();
    return client.push_list_channels(list_opts()).await().take();
}

static void accessors_on_temporaries_return_owned_values(void** state)
{
    (void)state;
    /* Under cpp-asan a const-reference accessor on these temporaries is a use-after-free. */
    const std::string second = list_temporary().channel(1);
    assert_string_equal(second.c_str(), "ch2");
    assert_string_equal(list_temporary().channel(99).c_str(), "");

    std::string all;
    for (const std::string& each : list_temporary().channels()) {
        all += each + ";";
    }
    assert_string_equal(all.c_str(), "ch1;ch2;a b;");
}

static void accessors_on_a_named_result_still_reference_it(void** state)
{
    (void)state;
    const PushListChannelsResult r = list_temporary();
    assert_true(&r.channel(1) == &r.channels()[1]);
    static_assert(std::is_reference<decltype(r.channel(0))>::value,
                  "lvalue form is a reference");
    static_assert(!std::is_reference<decltype(list_temporary().channel(0))>::value,
                  "rvalue form is a value");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(add_wire_apns2_and_fcm),
        cmocka_unit_test(apns2_environment_and_topic_reach_the_wire),
        cmocka_unit_test(remove_channels_wire),
        cmocka_unit_test(list_wire_and_result),
        cmocka_unit_test(remove_device_wire),
        cmocka_unit_test(embedded_nul_cuts_the_text_like_c),
        cmocka_unit_test(list_missing_and_malformed_fields_read_like_c),
        cmocka_unit_test(invalid_json_reply_matches_c),
        cmocka_unit_test(server_error_fills_the_error_for_all_four_calls),
        cmocka_unit_test(rejected_input_is_invalid_argument_and_matches_c),
        cmocka_unit_test(what_c_forwards_is_not_rejected),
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
