/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::channel_group_add_channels / channel_group_remove_channels /
 * channel_group_list_channels / channel_group_remove through the real SDK on
 * the mock transport, with wire parity against the direct C call on a second
 * context and result parity against the C accessors (see publish_units.cpp for
 * the approach). Literal values are asserted as well, so a test cannot pass by
 * comparing a wrong value with itself.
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

using pubnub::ChannelGroupAddOptions;
using pubnub::ChannelGroupAddResult;
using pubnub::ChannelGroupListOptions;
using pubnub::ChannelGroupListResult;
using pubnub::ChannelGroupRemoveGroupOptions;
using pubnub::ChannelGroupRemoveGroupResult;
using pubnub::ChannelGroupRemoveOptions;
using pubnub::ChannelGroupRemoveResult;
using pubnub::Client;
using pubnub::Result;
using pubnub::StringView;

/* ---- replies ---- */

static const char* const kOkReply =
    "{\"status\":200,\"message\":\"OK\","
    "\"service\":\"channel-registry\",\"error\":false}";

static const char* const kListReply =
    "{\"status\":200,\"payload\":{\"group\":\"g\",\"channels\":[\"ch1\","
    "\"ch2\",\"a b\"]},"
    "\"service\":\"channel-registry\",\"error\":false}";

static const char* const kForbidden = "{\"status\":403,\"error\":{\"message\":"
                                      "\"Forbidden\",\"source\":\"groups\"}}";

static const char* const kGroupPath =
    "/v1/channel-registration/sub-key/sub-key/channel-group/g";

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

/* ---- option builders ---- */

static ChannelGroupAddOptions add_opts()
{
    ChannelGroupAddOptions o;
    o.channel_group = "g";
    o.channels      = "ch1,ch2";
    return o;
}

static pubnub_channel_group_add_opts_t add_c()
{
    pubnub_channel_group_add_opts_t c = pubnub_channel_group_add_opts_t();
    c.channel_group                   = "g";
    c.channels                        = "ch1,ch2";
    return c;
}

static ChannelGroupRemoveOptions remove_opts()
{
    ChannelGroupRemoveOptions o;
    o.channel_group = "g";
    o.channels      = "ch1,ch2";
    return o;
}

static pubnub_channel_group_remove_opts_t remove_c()
{
    pubnub_channel_group_remove_opts_t c = pubnub_channel_group_remove_opts_t();
    c.channel_group                      = "g";
    c.channels                           = "ch1,ch2";
    return c;
}

static ChannelGroupListOptions list_opts()
{
    ChannelGroupListOptions o;
    o.channel_group = "g";
    return o;
}

static pubnub_channel_group_list_opts_t list_c()
{
    pubnub_channel_group_list_opts_t c = pubnub_channel_group_list_opts_t();
    c.channel_group                    = "g";
    return c;
}

static ChannelGroupRemoveGroupOptions group_opts()
{
    ChannelGroupRemoveGroupOptions o;
    o.channel_group = "g";
    return o;
}

static pubnub_channel_group_remove_group_opts_t group_c()
{
    pubnub_channel_group_remove_group_opts_t c =
        pubnub_channel_group_remove_group_opts_t();
    c.channel_group = "g";
    return c;
}

/* ---- list dumps ---- */

static std::string dump(const ChannelGroupListResult& r)
{
    std::string out = std::to_string(r.channel_count());
    for (const std::string& each : r.channels()) {
        out += "|" + each;
    }
    return out;
}

static std::string dump_c_list(pubnub_future_t f)
{
    const pubnub_channel_group_list_result_t r =
        pubnub_channel_group_list_result(f);
    std::string out = std::to_string(r.count);
    for (std::size_t i = 0; i < r.count; ++i) {
        out += "|" + view_text(pubnub_channel_group_list_result_channel_at(f, i));
    }
    return out;
}

/* ---- runners: wrapper on one context, direct C call on the other ---- */

static MockRequestRecord run_add(const ChannelGroupAddOptions&          w,
                                 const pubnub_channel_group_add_opts_t& c,
                                 pubnub_res_t* code_out = nullptr)
{
    ParityRig rig;
    set_reply(rig, 200, kOkReply);
    const pubnub_res_t w_code =
        code_of(rig.wrapper.channel_group_add_channels(w).await());
    const pubnub_res_t c_res =
        c_code(pubnub_channel_group_add_channels(rig.c.native_handle(), &c));
    assert_int_equal(w_code, c_res);
    if (code_out != nullptr) {
        *code_out = w_code;
    }
    MockRequestRecord r;
    assert_wire(rig, &r);
    return r;
}

static MockRequestRecord run_remove(const ChannelGroupRemoveOptions&          w,
                                    const pubnub_channel_group_remove_opts_t& c)
{
    ParityRig rig;
    set_reply(rig, 200, kOkReply);
    assert_true(rig.wrapper.channel_group_remove_channels(w).await().ok());
    assert_int_equal(
        c_code(pubnub_channel_group_remove_channels(rig.c.native_handle(), &c)),
        PUBNUB_OK);
    MockRequestRecord r;
    assert_wire(rig, &r);
    return r;
}

static MockRequestRecord run_list(const ChannelGroupListOptions&          w,
                                  const pubnub_channel_group_list_opts_t& c,
                                  const char*                             body,
                                  std::string* dump_out)
{
    ParityRig rig;
    set_reply(rig, 200, body);
    Result<ChannelGroupListResult> res =
        rig.wrapper.channel_group_list_channels(w).await();
    assert_true(res.ok());
    pubnub_future_t f =
        pubnub_channel_group_list_channels(rig.c.native_handle(), &c);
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

static MockRequestRecord run_group(const ChannelGroupRemoveGroupOptions& w,
                                   const pubnub_channel_group_remove_group_opts_t& c)
{
    ParityRig rig;
    set_reply(rig, 200, kOkReply);
    assert_true(rig.wrapper.channel_group_remove(w).await().ok());
    assert_int_equal(c_code(pubnub_channel_group_remove(rig.c.native_handle(), &c)),
                     PUBNUB_OK);
    MockRequestRecord r;
    assert_wire(rig, &r);
    return r;
}

/* ---- wire and results ---- */

static void add_wire(void** state)
{
    (void)state;
    MockRequestRecord r = run_add(add_opts(), add_c());
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(r.path.c_str(), kGroupPath);
    assert_string_equal(r.param("add").c_str(), "ch1,ch2");
    assert_false(r.has_param("remove"));
    assert_false(r.has_body);
    assert_true(r.has_param("pnsdk"));
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);

    ChannelGroupAddOptions w          = add_opts();
    w.channel_group                   = "a b/c";
    w.channels                        = "x y,z/w,\xc3\xa9";
    w.timeout_ms                      = 4321;
    pubnub_channel_group_add_opts_t c = add_c();
    c.channel_group                   = "a b/c";
    c.channels                        = "x y,z/w,\xc3\xa9";
    c.timeout_ms                      = 4321;
    r                                 = run_add(w, c);
    /* The group is fully percent-encoded; the channel list keeps its commas. */
    assert_string_equal(
        r.path.c_str(),
        "/v1/channel-registration/sub-key/sub-key/channel-group/a%20b%2Fc");
    assert_string_equal(r.param("add").c_str(), "x%20y,z%2Fw,%C3%A9");
    assert_int_equal(r.timeout_ms, 4321);
}

static void remove_channels_wire(void** state)
{
    (void)state;
    MockRequestRecord r = run_remove(remove_opts(), remove_c());
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(r.path.c_str(), kGroupPath);
    assert_string_equal(r.param("remove").c_str(), "ch1,ch2");
    assert_false(r.has_param("add"));
    assert_false(r.has_body);

    ChannelGroupRemoveOptions w          = remove_opts();
    w.channels                           = "q r";
    w.timeout_ms                         = 99;
    pubnub_channel_group_remove_opts_t c = remove_c();
    c.channels                           = "q r";
    c.timeout_ms                         = 99;
    r                                    = run_remove(w, c);
    assert_string_equal(r.param("remove").c_str(), "q%20r");
    assert_int_equal(r.timeout_ms, 99);
}

static void list_wire_and_result(void** state)
{
    (void)state;
    std::string       d;
    MockRequestRecord r = run_list(list_opts(), list_c(), kListReply, &d);
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(r.path.c_str(), kGroupPath);
    assert_false(r.has_param("add"));
    assert_false(r.has_param("remove"));
    assert_false(r.has_body);
    assert_string_equal(d.c_str(), "3|ch1|ch2|a b");

    ChannelGroupListOptions w          = list_opts();
    w.timeout_ms                       = 1357;
    pubnub_channel_group_list_opts_t c = list_c();
    c.timeout_ms                       = 1357;
    r                                  = run_list(w, c, kListReply, nullptr);
    assert_int_equal(r.timeout_ms, 1357);

    /* The result is owning and outlives the client. */
    ChannelGroupListResult kept;
    {
        FeatureFixture fx;
        set_reply(fx, 200, kListReply);
        Client client = fx.make();
        kept = client.channel_group_list_channels(list_opts()).await().take();
    }
    assert_int_equal(kept.channel_count(), 3);
    assert_string_equal(kept.channel(0).c_str(), "ch1");
    assert_string_equal(kept.channel(1).c_str(), "ch2");
    assert_string_equal(kept.channel(2).c_str(), "a b");
    assert_string_equal(kept.channel(3).c_str(), "");
    assert_string_equal(kept.channel(1000).c_str(), "");
}

static void remove_group_wire(void** state)
{
    (void)state;
    MockRequestRecord r = run_group(group_opts(), group_c());
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(
        r.path.c_str(),
        "/v1/channel-registration/sub-key/sub-key/channel-group/g/remove");
    assert_false(r.has_param("add"));
    assert_false(r.has_param("remove"));

    ChannelGroupRemoveGroupOptions w           = group_opts();
    w.channel_group                            = "a/b";
    w.timeout_ms                               = 31;
    pubnub_channel_group_remove_group_opts_t c = group_c();
    c.channel_group                            = "a/b";
    c.timeout_ms                               = 31;
    r                                          = run_group(w, c);
    assert_string_equal(
        r.path.c_str(),
        "/v1/channel-registration/sub-key/sub-key/channel-group/a%2Fb/remove");
    assert_int_equal(r.timeout_ms, 31);
}

static void add_embedded_nul_cuts_the_text_like_c(void** state)
{
    (void)state;
    ChannelGroupAddOptions w          = add_opts();
    w.channels                        = StringView("a\0b", 3);
    w.channel_group                   = StringView("g\0h", 3);
    pubnub_channel_group_add_opts_t c = add_c();
    c.channels                        = "a";
    c.channel_group                   = "g";
    const MockRequestRecord r         = run_add(w, c);
    assert_string_equal(r.param("add").c_str(), "a");
    assert_string_equal(r.path.c_str(), kGroupPath);
}

static void list_missing_and_malformed_fields_read_like_c(void** state)
{
    (void)state;

    struct Case {
        const char* body;
        const char* expected;
    };

    /* Reads of a 200 reply the C layer accepts; an entry that is no string counts but is empty. */
    const Case cases[] = {
        {"{\"payload\":{\"channels\":[]}}",                   "0"      },
        {"{\"payload\":{\"channels\":[\"a\",5,null,\"b\"]}}", "4|a|||b"},
        {"{\"payload\":{\"channels\":[\"\"]}}",               "1|"     },
        {"{\"status\":200,\"error\":false}",                  "0"      },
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

/**
 * Wrapper and C on the same body: the wrapper's code (and, for a list, its
 * dump) equals the C one. Returns the wrapper's code.
 */
static pubnub_res_t list_reply_matches_c(int          status,
                                         const char*  body,
                                         std::string* dump_out)
{
    ParityRig rig;
    set_reply(rig, status, body);
    Result<ChannelGroupListResult> res =
        rig.wrapper.channel_group_list_channels(list_opts()).await();
    const pubnub_channel_group_list_opts_t c_opts = list_c();
    pubnub_future_t                        f =
        pubnub_channel_group_list_channels(rig.c.native_handle(), &c_opts);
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
    /* Bodies the C layer cannot read as the list shape: the accessors read zero
     * channels or the call fails; the wrapper reports exactly what C does. */
    const char* const bodies[] = {"this is not json",
                                  "{\"payload\":5}",
                                  "{\"payload\":{\"channels\":\"x\"}}",
                                  "[1]",
                                  ""};
    for (const char* body : bodies) {
        std::string        d;
        const pubnub_res_t code = list_reply_matches_c(200, body, &d);
        /* Literal: C reads each of these 200 bodies as a successful, empty list. */
        if (code != PUBNUB_OK) {
            print_error("body: [%s] code: %d\n", body, static_cast<int>(code));
        }
        assert_int_equal(code, PUBNUB_OK);
        assert_string_equal(d.c_str(), "0");
    }
    /* Mutations accept any 200 body, as in C. */
    ParityRig rig;
    set_reply(rig, 200, "this is not json");
    const pubnub_channel_group_add_opts_t c = add_c();
    assert_int_equal(
        code_of(rig.wrapper.channel_group_add_channels(add_opts()).await()),
        c_code(pubnub_channel_group_add_channels(rig.c.native_handle(), &c)));
}

static void server_error_fills_the_error_for_all_four_calls(void** state)
{
    (void)state;
    {
        ParityRig rig;
        set_reply(rig, 403, kForbidden);
        Result<ChannelGroupAddResult> res =
            rig.wrapper.channel_group_add_channels(add_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        assert_int_equal(res.error().http_status(), 403);
        assert_string_equal(res.error().message(), "Forbidden");
        const pubnub_channel_group_add_opts_t c = add_c();
        pubnub_future_t                       f =
            pubnub_channel_group_add_channels(rig.c.native_handle(), &c);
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
        Result<ChannelGroupRemoveResult> res =
            rig.wrapper.channel_group_remove_channels(remove_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        const pubnub_channel_group_remove_opts_t c = remove_c();
        pubnub_future_t                          f =
            pubnub_channel_group_remove_channels(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        assert_string_equal(view_text(pubnub_response_error_message(f)).c_str(),
                            res.error().message());
        pubnub_future_release(f);
    }
    {
        ParityRig rig;
        set_reply(rig, 404, kForbidden);
        Result<ChannelGroupListResult> res =
            rig.wrapper.channel_group_list_channels(list_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        /* The error carries the status of the service envelope (403, from the body); the HTTP
         * line said 404 and the C accessor still reports that. */
        assert_int_equal(res.error().http_status(), 403);
        const pubnub_channel_group_list_opts_t c = list_c();
        pubnub_future_t                        f =
            pubnub_channel_group_list_channels(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        assert_int_equal(pubnub_response_status_code(f), 404);
        assert_string_equal(view_text(pubnub_response_error_message(f)).c_str(),
                            res.error().message());
        pubnub_future_release(f);
    }
    {
        ParityRig rig;
        set_reply(rig, 403, kForbidden);
        Result<ChannelGroupRemoveGroupResult> res =
            rig.wrapper.channel_group_remove(group_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        const pubnub_channel_group_remove_group_opts_t c = group_c();
        pubnub_future_t f = pubnub_channel_group_remove(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        assert_string_equal(view_text(pubnub_response_error_message(f)).c_str(),
                            res.error().message());
        pubnub_future_release(f);
    }
    {
        /* A 200 whose body flags "error":true is a failure too, as in C. */
        const char* const flagged = "{\"error\":true,\"message\":\"bad\"}";
        assert_int_equal(list_reply_matches_c(200, flagged, nullptr),
                         PUBNUB_ERR_SERVER);
        ParityRig rig;
        set_reply(rig, 200, flagged);
        const pubnub_channel_group_add_opts_t c = add_c();
        assert_int_equal(
            code_of(rig.wrapper.channel_group_add_channels(add_opts()).await()),
            c_code(pubnub_channel_group_add_channels(rig.c.native_handle(), &c)));
    }
}

/* ---- validation, leaks, lifecycle ---- */

struct Rejection {
    const char* name;
    int         call; /* 0 add, 1 remove channels, 2 list, 3 remove group */
    ChannelGroupAddOptions         add;
    ChannelGroupRemoveOptions      remove;
    ChannelGroupListOptions        list;
    ChannelGroupRemoveGroupOptions group;
};

static std::vector<Rejection> rejections()
{
    std::vector<Rejection> out;
    const StringView bad[] = {StringView(), StringView(""), StringView("\0abc", 4)};
    for (int i = 0; i < 3; ++i) {
        Rejection r;
        r.name              = "add";
        r.call              = 0;
        r.add               = add_opts();
        r.add.channel_group = bad[i];
        out.push_back(r);
        r.add          = add_opts();
        r.add.channels = bad[i];
        out.push_back(r);

        Rejection q;
        q.name                 = "remove channels";
        q.call                 = 1;
        q.remove               = remove_opts();
        q.remove.channel_group = bad[i];
        out.push_back(q);
        q.remove          = remove_opts();
        q.remove.channels = bad[i];
        out.push_back(q);

        Rejection l;
        l.name               = "list";
        l.call               = 2;
        l.list               = list_opts();
        l.list.channel_group = bad[i];
        out.push_back(l);

        Rejection g;
        g.name                = "remove group";
        g.call                = 3;
        g.group               = group_opts();
        g.group.channel_group = bad[i];
        out.push_back(g);
    }
    return out;
}

static pubnub_res_t run_rejection(Client& client, const Rejection& r)
{
    switch (r.call) {
    case 0: return code_of(client.channel_group_add_channels(r.add).await());
    case 1:
        return code_of(client.channel_group_remove_channels(r.remove).await());
    case 2: return code_of(client.channel_group_list_channels(r.list).await());
    default: return code_of(client.channel_group_remove(r.group).await());
    }
}

static pubnub_res_t run_rejection_c(Client& client, const Rejection& r)
{
    pubnub_context_t* ctx = client.native_handle();
    switch (r.call) {
    case 0: {
        pubnub_channel_group_add_opts_t c = pubnub_channel_group_add_opts_t();
        c.channel_group                   = r.add.channel_group.data();
        c.channels                        = r.add.channels.data();
        return c_code(pubnub_channel_group_add_channels(ctx, &c));
    }
    case 1: {
        pubnub_channel_group_remove_opts_t c =
            pubnub_channel_group_remove_opts_t();
        c.channel_group = r.remove.channel_group.data();
        c.channels      = r.remove.channels.data();
        return c_code(pubnub_channel_group_remove_channels(ctx, &c));
    }
    case 2: {
        pubnub_channel_group_list_opts_t c = pubnub_channel_group_list_opts_t();
        c.channel_group                    = r.list.channel_group.data();
        return c_code(pubnub_channel_group_list_channels(ctx, &c));
    }
    default: {
        pubnub_channel_group_remove_group_opts_t c =
            pubnub_channel_group_remove_group_opts_t();
        c.channel_group = r.group.channel_group.data();
        return c_code(pubnub_channel_group_remove(ctx, &c));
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
    assert_int_equal(all.size(), 18);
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

static void rejected_input_does_not_leak_a_future_slot(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();

    auto issue = [&client] {
        return client.channel_group_list_channels(list_opts());
    };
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
            return client.channel_group_add_channels(add_opts());
        });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.channel_group_remove_channels(remove_opts());
        });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.channel_group_list_channels(list_opts());
        });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.channel_group_remove(group_opts());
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
    assert_int_equal(code_of(client.channel_group_add_channels(add_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(
        code_of(client.channel_group_remove_channels(remove_opts()).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(
        code_of(client.channel_group_list_channels(list_opts()).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.channel_group_remove(group_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    // NOLINTEND(clang-analyzer-cplusplus.Move)
    assert_int_equal(fx.state.sends.load(), 0);
    assert_true(moved.channel_group_add_channels(add_opts()).await().ok());
}

static void result_is_copied_before_the_slot_is_reused(void** state)
{
    (void)state;
    FeatureFixture fx;
    set_reply(fx, 200, kListReply);
    Client client = fx.make();

    pubnub::Future<ChannelGroupListResult> first =
        client.channel_group_list_channels(list_opts());
    const std::uint32_t            slot = first.native_handle().slot_id;
    Result<ChannelGroupListResult> a    = std::move(first).await();
    assert_true(a.ok());

    set_reply(fx, 200, "{\"payload\":{\"channels\":[\"zz\"]}}");
    pubnub::Future<ChannelGroupListResult> second =
        client.channel_group_list_channels(list_opts());
    assert_int_equal(second.native_handle().slot_id, slot);
    Result<ChannelGroupListResult> b = std::move(second).await();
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

    void record(const Result<ChannelGroupListResult>& r)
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
        assert_true(client.channel_group_list_channels(list_opts())
                        .then([&probe](Result<ChannelGroupListResult> r) {
                            probe.record(r);
                        })
                        .ok());
        assert_true(probe.wait_calls(1));
        assert_true(client.channel_group_list_channels(list_opts()).await().ok());
    }
    assert_int_equal(probe.calls, 1);
    assert_int_equal(probe.code, PUBNUB_OK);
    assert_string_equal(probe.first.c_str(), "ch1");
}

static ChannelGroupListResult list_temporary()
{
    FeatureFixture fx;
    set_reply(fx, 200, kListReply);
    Client client = fx.make();
    return client.channel_group_list_channels(list_opts()).await().take();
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
    const ChannelGroupListResult r = list_temporary();
    assert_true(&r.channel(1) == &r.channels()[1]);
    static_assert(std::is_reference<decltype(r.channel(0))>::value,
                  "lvalue form is a reference");
    static_assert(!std::is_reference<decltype(list_temporary().channel(0))>::value,
                  "rvalue form is a value");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(add_wire),
        cmocka_unit_test(remove_channels_wire),
        cmocka_unit_test(list_wire_and_result),
        cmocka_unit_test(remove_group_wire),
        cmocka_unit_test(add_embedded_nul_cuts_the_text_like_c),
        cmocka_unit_test(list_missing_and_malformed_fields_read_like_c),
        cmocka_unit_test(invalid_json_reply_matches_c),
        cmocka_unit_test(server_error_fills_the_error_for_all_four_calls),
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
