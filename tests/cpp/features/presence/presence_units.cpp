/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::here_now / where_now / set_state / get_state through the real SDK on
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
#include <limits>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "cpp/core/feature_fixture.hpp"

using pubnub::Client;
using pubnub::GetStateOptions;
using pubnub::GetStateResult;
using pubnub::HereNowOptions;
using pubnub::HereNowResult;
using pubnub::Json;
using pubnub::Result;
using pubnub::SetStateOptions;
using pubnub::SetStateResult;
using pubnub::StringView;
using pubnub::WhereNowOptions;
using pubnub::WhereNowResult;

/* ---- replies ---- */

static const char* const kHereNowSingle =
    "{\"status\":200,\"message\":\"OK\",\"service\":\"Presence\","
    "\"occupancy\":2,\"uuids\":[\"alice\",\"bob\"]}";

static const char* const kHereNowSingleState =
    "{\"status\":200,\"message\":\"OK\",\"service\":\"Presence\","
    "\"occupancy\":3,\"uuids\":[{\"uuid\":\"alice\",\"state\":{\"mood\":"
    "\"happy\","
    "\"n\":[1,2],\"deep\":{\"ok\":true}}},{\"uuid\":\"bob\"},"
    "{\"uuid\":\"carol\",\"state\":null},\"dave\"]}";

static const char* const kHereNowMulti =
    "{\"status\":200,\"message\":\"OK\",\"service\":\"Presence\",\"payload\":{"
    "\"channels\":{\"c1\":{\"occupancy\":7,\"uuids\":[\"x\"]},"
    "\"c2\":{\"occupancy\":0,\"uuids\":[]},\"c3\":{\"occupancy\":1}},"
    "\"total_channels\":5,\"total_occupancy\":8}}";

static const char* const kWhereNow =
    "{\"status\":200,\"message\":\"OK\",\"service\":\"Presence\","
    "\"payload\":{\"channels\":[\"c1\",\"c2\",7,\"c3\"]}}";

static const char* const kStateSingle =
    "{\"status\":200,\"message\":\"OK\",\"service\":\"Presence\","
    "\"uuid\":\"cpp-test-user\",\"channel\":\"ignored\","
    "\"payload\":{\"mood\":\"happy\",\"score\":42}}";

static const char* const kStateMulti =
    "{\"status\":200,\"message\":\"OK\",\"service\":\"Presence\","
    "\"uuid\":\"cpp-test-user\",\"payload\":{\"channels\":{\"c1\":{\"a\":1},"
    "\"c2\":{\"b\":\"x\"},\"c3\":null}}}";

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
    return v.ptr != nullptr ? std::string(v.ptr, v.len) : std::string("~");
}

static std::string json_text(Client& client, const Json& json)
{
    Result<std::string> text = json.serialize(client.serialization());
    assert_true(text.ok());
    return text.value();
}

/* ---- result dumps: the same text from the wrapper result and from the C accessors ---- */

static std::string dump(Client& client, const HereNowResult& r)
{
    std::string out = std::to_string(r.total_occupancy()) + "/"
                    + std::to_string(r.total_channels()) + "/"
                    + std::to_string(r.channel_count());
    for (const pubnub::HereNowChannel& ch : r.channels()) {
        out += " [" + ch.name() + "|" + std::to_string(ch.occupancy()) + "|";
        for (const pubnub::HereNowOccupant& o : ch.occupants()) {
            out += o.uuid() + "="
                 + (o.has_state() ? json_text(client, o.state()) : "~") + ";";
        }
        out += "]";
    }
    return out;
}

static std::string dump_c_here_now(pubnub_future_t f)
{
    const pubnub_here_now_result_t r   = pubnub_here_now_result(f);
    std::string                    out = std::to_string(r.total_occupancy) + "/"
                                       + std::to_string(r.total_channels) + "/"
                                       + std::to_string(r.channel_count);
    for (std::size_t c = 0; c < r.channel_count; ++c) {
        const pubnub_here_now_channel_result_t ch =
            pubnub_here_now_result_channel_at(f, c);
        std::string name =
            ch.name.ptr != nullptr ? view_text(ch.name) : std::string();
        out += " [" + name + "|" + std::to_string(ch.occupancy) + "|";
        for (std::size_t o = 0; o < ch.occupant_count; ++o) {
            const pubnub_here_now_occupant_result_t occ =
                pubnub_here_now_result_occupant_at(f, c, o);
            std::string uuid =
                occ.uuid.ptr != nullptr ? view_text(occ.uuid) : std::string();
            out += uuid + "="
                 + (occ.state.ptr != nullptr ? view_text(occ.state) : "~") + ";";
        }
        out += "]";
    }
    return out;
}

static std::string dump(const WhereNowResult& r)
{
    std::string out = std::to_string(r.channel_count());
    for (const std::string& c : r.channels()) {
        out += "|" + c;
    }
    return out;
}

static std::string dump_c_where_now(pubnub_future_t f)
{
    const pubnub_where_now_result_t r   = pubnub_where_now_result(f);
    std::string                     out = std::to_string(r.channel_count);
    for (std::size_t i = 0; i < r.channel_count; ++i) {
        const pubnub_string_view_t v = pubnub_where_now_result_channel_at(f, i);
        out += "|" + (v.ptr != nullptr ? view_text(v) : std::string());
    }
    return out;
}

static std::string dump(Client& client, const GetStateResult& r)
{
    std::string out = std::to_string(r.channel_count());
    for (const pubnub::GetStateChannel& c : r.channels()) {
        out += "|" + c.name() + "="
             + (c.has_state() ? json_text(client, c.state()) : "~");
    }
    return out;
}

static std::string dump_c_get_state(Client& client, pubnub_future_t f)
{
    const pubnub_get_state_result_t r   = pubnub_get_state_result(f);
    std::string                     out = std::to_string(r.channel_count);
    for (std::size_t i = 0; i < r.channel_count; ++i) {
        const pubnub_get_state_channel_result_t e =
            pubnub_get_state_result_channel_at(f, i);
        std::string name =
            e.channel.ptr != nullptr ? view_text(e.channel) : std::string();
        out += "|" + name + "=";
        if (e.state == nullptr) {
            out += "~";
        } else {
            out += pubnub::JsonView(client.serialization(), e.state).to_string();
        }
    }
    return out;
}

/* ---- here_now ---- */

static HereNowOptions here_opts()
{
    HereNowOptions o;
    o.channels = "ch";
    return o;
}

static pubnub_here_now_opts_t here_c()
{
    pubnub_here_now_opts_t c = pubnub_here_now_opts_t();
    c.channels               = "ch";
    c.include_uuids          = 1;
    return c;
}

/** Runs both sides, checks wire parity and result-dump parity; returns the wrapper request. */
static MockRequestRecord run_here_now(const HereNowOptions&         w,
                                      const pubnub_here_now_opts_t& c,
                                      const char*                   body,
                                      std::string*                  dump_out)
{
    ParityRig rig;
    set_reply(rig, 200, body);
    Result<HereNowResult> res = rig.wrapper.here_now(w).await();
    assert_true(res.ok());
    pubnub_future_t f = pubnub_here_now(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const std::string c_dump = dump_c_here_now(f);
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

static void here_now_defaults_match_c_init_on_the_wire(void** state)
{
    (void)state;
    const MockRequestRecord r =
        run_here_now(here_opts(), here_c(), kHereNowSingle, nullptr);
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(r.path.c_str(), "/v2/presence/sub-key/sub-key/channel/ch");
    assert_false(r.has_param("disable_uuids"));
    assert_false(r.has_param("state"));
    assert_false(r.has_param("limit"));
    assert_false(r.has_param("offset"));
    assert_false(r.has_param("channel-group"));
    assert_true(r.has_param("pnsdk"));
    assert_false(r.has_body);
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);
}

static void here_now_every_option_reaches_the_wire(void** state)
{
    (void)state;
    HereNowOptions w          = here_opts();
    w.channels                = "a,b";
    w.channel_groups          = "g1,g2";
    w.include_uuids           = false;
    w.include_state           = true;
    w.limit                   = 5;
    w.offset                  = 10;
    w.timeout_ms              = 4321;
    pubnub_here_now_opts_t c  = here_c();
    c.channels                = "a,b";
    c.channel_groups          = "g1,g2";
    c.include_uuids           = 0;
    c.include_state           = 1;
    c.limit                   = 5;
    c.offset                  = 10;
    c.timeout_ms              = 4321;
    const MockRequestRecord r = run_here_now(w, c, kHereNowMulti, nullptr);
    assert_string_equal(r.path.c_str(), "/v2/presence/sub-key/sub-key/channel/a,b");
    assert_string_equal(r.param("disable_uuids").c_str(), "1");
    assert_string_equal(r.param("state").c_str(), "1");
    assert_string_equal(r.param("limit").c_str(), "5");
    assert_string_equal(r.param("offset").c_str(), "10");
    assert_string_equal(r.param("channel-group").c_str(), "g1,g2");
    assert_int_equal(r.timeout_ms, 4321);
}

static void here_now_groups_only_has_no_channel_segment(void** state)
{
    (void)state;
    HereNowOptions w          = HereNowOptions();
    w.channel_groups          = "g1";
    pubnub_here_now_opts_t c  = here_c();
    c.channels                = nullptr;
    c.channel_groups          = "g1";
    const MockRequestRecord r = run_here_now(w, c, kHereNowMulti, nullptr);
    assert_string_equal(r.path.c_str(), "/v2/presence/sub-key/sub-key");
    assert_string_equal(r.param("channel-group").c_str(), "g1");

    /* An empty channels view next to groups is the same as a null one. */
    w.channels = "";
    c.channels = "";
    assert_string_equal(run_here_now(w, c, kHereNowMulti, nullptr).path.c_str(),
                        "/v2/presence/sub-key/sub-key");
}

static void here_now_single_channel_result(void** state)
{
    (void)state;
    std::string d;
    run_here_now(here_opts(), here_c(), kHereNowSingle, &d);
    assert_string_equal(d.c_str(), "2/1/1 [|2|alice=~;bob=~;]");

    ParityRig rig;
    set_reply(rig, 200, kHereNowSingle);
    HereNowResult r = rig.wrapper.here_now(here_opts()).await().take();
    assert_int_equal(r.total_occupancy(), 2);
    assert_int_equal(r.total_channels(), 1);
    assert_int_equal(r.channel_count(), 1);
    assert_string_equal(r.channel(0).name().c_str(), "");
    assert_int_equal(r.channel(0).occupancy(), 2);
    assert_int_equal(r.channel(0).occupant_count(), 2);
    assert_string_equal(r.channel(0).occupant(0).uuid().c_str(), "alice");
    assert_string_equal(r.channel(0).occupant(1).uuid().c_str(), "bob");
    assert_false(r.channel(0).occupant(1).has_state());
    assert_true(r.channel(0).occupant(1).state().is_null());
}

static void here_now_occupant_state_is_an_owning_json(void** state)
{
    (void)state;
    std::string d;
    run_here_now(here_opts(), here_c(), kHereNowSingleState, &d);
    assert_string_equal(
        d.c_str(),
        "3/1/1 "
        "[|3|alice={\"mood\":\"happy\",\"n\":[1,2],\"deep\":{\"ok\":true}};"
        "bob=~;carol=null;dave=~;]");

    HereNowResult kept;
    {
        FeatureFixture fx;
        set_reply(fx, 200, kHereNowSingleState);
        Client client = fx.make();
        kept          = client.here_now(here_opts()).await().take();
    }
    /* The client, its context and the C future are gone: the values are still readable. */
    const pubnub::HereNowChannel& ch = kept.channel(0);
    assert_int_equal(ch.occupant_count(), 4);
    const pubnub::HereNowOccupant& alice = ch.occupant(0);
    assert_true(alice.has_state());
    assert_true(alice.state().is_object());
    assert_string_equal(alice.state()["mood"].as_string().value().c_str(), "happy");
    assert_int_equal(alice.state()["n"][1].as_int().value(), 2);
    assert_int_equal(alice.state()["n"].size(), 2);
    assert_true(alice.state()["deep"]["ok"].as_bool().value());
    Json expected = Json::object();
    Json deep     = Json::object();
    deep.set("ok", Json(true));
    expected.set("mood", Json("happy"));
    expected.set("n", Json::array({1, 2}));
    expected.set("deep", deep);
    assert_true(alice.state() == expected);
    assert_false(ch.occupant(1).has_state());
    /* A JSON null state is a state that is null, not a missing one. */
    assert_true(ch.occupant(2).has_state());
    assert_true(ch.occupant(2).state().is_null());
    assert_string_equal(ch.occupant(3).uuid().c_str(), "dave");
    assert_false(ch.occupant(3).has_state());
    /* Out of range reads as empty, like the zeroed C struct. */
    assert_string_equal(ch.occupant(4).uuid().c_str(), "");
    assert_false(ch.occupant(99).has_state());
    assert_int_equal(kept.channel(1).occupant_count(), 0);
}

static void here_now_occupant_state_over_4096_bytes_is_dropped_like_c(void** state)
{
    (void)state;
    /* serialize_state in the C layer gives up on a state larger than its 4096-byte cap, so the
     * occupant reads as having no state; the wrapper must report the same, not a truncation. */
    const std::string fits(3000, 'a');
    const std::string big(5000, 'b');
    const std::string body =
        "{\"occupancy\":2,\"uuids\":[{\"uuid\":\"small\",\"state\":{\"v\":\""
        + fits + "\"}},{\"uuid\":\"big\",\"state\":{\"v\":\"" + big + "\"}}]}";

    std::string d;
    run_here_now(here_opts(), here_c(), body.c_str(), &d);
    const std::string expected = "2/1/1 [|2|small={\"v\":\"" + fits + "\"};big=~;]";
    assert_true(d == expected);

    ParityRig rig;
    set_reply(rig, 200, body.c_str());
    HereNowResult r = rig.wrapper.here_now(here_opts()).await().take();
    assert_int_equal(r.channel(0).occupant_count(), 2);
    assert_string_equal(r.channel(0).occupant(1).uuid().c_str(), "big");
    assert_false(r.channel(0).occupant(1).has_state());
    assert_true(r.channel(0).occupant(1).state().is_null());
    assert_true(r.channel(0).occupant(0).has_state());
    assert_int_equal(
        r.channel(0).occupant(0).state()["v"].as_string().value().size(), 3000);
}

static void here_now_state_the_wrapper_cannot_copy_reads_as_missing(void** state)
{
    (void)state;
    /* The extractor builds has_state from detail::parse_json_text, which must
     * tell "text that parsed to JSON null" (true) from "text that could not be
     * parsed or copied" (false). A reply cannot reach the failing branch with
     * the cJSON provider (its nesting cap is far below kJsonMaxDepth and the C
     * layer re-serializes what it parsed), so the helper is driven directly,
     * including with a provider whose parse always fails. */
    FeatureFixture                   fx;
    Client                           client = fx.make();
    pubnub_serialization_provider_t* real   = client.serialization();

    Json out = Json(7);
    assert_false(pubnub::detail::parse_json_text(real, {"{bad", 4}, &out));
    assert_true(out == Json(7));
    assert_false(pubnub::detail::parse_json_text(real, {nullptr, 0}, &out));
    assert_false(pubnub::detail::parse_json_text(nullptr, {"1", 1}, &out));
    assert_true(out == Json(7));

    assert_true(pubnub::detail::parse_json_text(real, {"null", 4}, &out));
    assert_true(out.is_null());
    assert_true(pubnub::detail::parse_json_text(real, {"{\"a\":[1,2]}", 11}, &out));
    assert_int_equal(out["a"][1].as_int().value(), 2);

    pubnub_serialization_provider_t failing = *real;
    failing.parse = [](pubnub_serialization_provider_t*,
                       const std::uint8_t*,
                       std::size_t) -> pubnub_json_value_t* { return nullptr; };
    out           = Json(7);
    assert_false(pubnub::detail::parse_json_text(&failing, {"{}", 2}, &out));
    assert_true(out == Json(7));

    /* And through a reply: a state that is a real JSON null stays a state. */
    ParityRig rig;
    set_reply(rig, 200, "{\"occupancy\":1,\"uuids\":[{\"uuid\":\"n\",\"state\":null}]}");
    HereNowResult r = rig.wrapper.here_now(here_opts()).await().take();
    assert_true(r.channel(0).occupant(0).has_state());
    assert_true(r.channel(0).occupant(0).state().is_null());
}

static void here_now_multi_channel_and_page_fields(void** state)
{
    (void)state;
    std::string d;
    run_here_now(here_opts(), here_c(), kHereNowMulti, &d);
    assert_string_equal(d.c_str(), "8/5/3 [c1|7|x=~;] [c2|0|] [c3|1|]");

    ParityRig rig;
    set_reply(rig, 200, kHereNowMulti);
    HereNowResult r = rig.wrapper.here_now(here_opts()).await().take();
    /* Totals are the server's, not the page: 5 channels exist, 3 are listed. */
    assert_int_equal(r.total_channels(), 5);
    assert_int_equal(r.channel_count(), 3);
    assert_int_equal(r.total_occupancy(), 8);
    assert_string_equal(r.channel(0).name().c_str(), "c1");
    /* occupancy 7 although only one occupant is listed (limit/offset page). */
    assert_int_equal(r.channel(0).occupancy(), 7);
    assert_int_equal(r.channel(0).occupant_count(), 1);
    assert_string_equal(r.channel(1).name().c_str(), "c2");
    /* c3 has an occupancy but no uuids member at all. */
    assert_int_equal(r.channel(2).occupancy(), 1);
    assert_int_equal(r.channel(2).occupant_count(), 0);
    assert_string_equal(r.channel(3).name().c_str(), "");
}

static void here_now_missing_and_malformed_fields_read_like_c(void** state)
{
    (void)state;

    struct Case {
        const char* body;
        const char* expected;
    };

    const Case cases[] = {
        {"{\"status\":200,\"message\":\"OK\"}",                         "0/0/0"       },
        {"{\"occupancy\":0}",                                           "0/1/1 [|0|]" },
        {"{\"occupancy\":-4,\"uuids\":\"nope\"}",                       "0/1/1 [|0|]" },
        {"{\"payload\":{}}",                                            "0/0/0"       },
        {"{\"payload\":{\"channels\":{},\"total_channels\":1}}",        "0/1/0"       },
        {"{\"payload\":{\"channels\":[1],\"total_occupancy\":3}}",      "3/0/0"       },
        {"{\"payload\":{\"channels\":{\"c\":5}}}",                      "0/0/1 [c|0|]"},
        {"{\"occupancy\":1,\"uuids\":[7,{\"state\":{}},{\"uuid\":3}]}",
         "1/1/1 [|1|=~;="
         "{};=~;]"                                                                    },
        {"[1,2]",                                                       "0/0/0"       },
    };
    for (const Case& cs : cases) {
        std::string d;
        run_here_now(here_opts(), here_c(), cs.body, &d);
        if (d != cs.expected) {
            print_error("body: %s\n got: %s\n", cs.body, d.c_str());
        }
        assert_string_equal(d.c_str(), cs.expected);
    }
}

static void here_now_invalid_json_reply_matches_c(void** state)
{
    (void)state;
    ParityRig rig;
    set_reply(rig, 200, "this is not json");
    Result<HereNowResult> res = rig.wrapper.here_now(here_opts()).await();
    const pubnub_here_now_opts_t c_opts = here_c();
    pubnub_future_t    f     = pubnub_here_now(rig.c.native_handle(), &c_opts);
    const pubnub_res_t c_res = pubnub_await(f);
    const std::string  c_dump =
        c_res == PUBNUB_OK ? dump_c_here_now(f) : std::string();
    const pubnub_string_view_t c_msg      = pubnub_response_error_message(f);
    const std::string          c_msg_text = view_text(c_msg);
    pubnub_future_release(f);

    assert_int_equal(code_of(res), c_res);
    if (c_res == PUBNUB_OK) {
        /* C accessors see an unparsable body as zeros; the wrapper copies exactly that. */
        assert_string_equal(dump(rig.wrapper, res.value()).c_str(), c_dump.c_str());
        assert_string_equal(c_dump.c_str(), "0/0/0");
    } else {
        assert_string_equal(res.error().message(), c_msg_text.c_str());
    }
}

static void here_now_server_error_fills_the_error(void** state)
{
    (void)state;
    ParityRig rig;
    set_reply(rig,
              403,
              "{\"status\":403,\"error\":true,\"message\":\"Forbidden\","
              "\"service\":\"Access Manager\"}");
    Result<HereNowResult> res = rig.wrapper.here_now(here_opts()).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
    assert_int_equal(res.error().http_status(), 403);
    assert_string_equal(res.error().message(), "Forbidden");
    assert_string_equal(res.error().service_error().service.c_str(),
                        "Access Manager");

    const pubnub_here_now_opts_t c_opts = here_c();
    pubnub_future_t f = pubnub_here_now(rig.c.native_handle(), &c_opts);
    assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
    assert_int_equal(pubnub_response_status_code(f), 403);
    const std::string m = view_text(pubnub_response_error_message(f));
    assert_string_equal(m.c_str(), res.error().message());
    pubnub_future_release(f);
    assert_int_equal(rig.wrapper_fx.state.cancels.load(),
                     rig.wrapper_fx.state.sends.load());
}

/* ---- where_now ---- */

static MockRequestRecord run_where_now(const WhereNowOptions&         w,
                                       const pubnub_where_now_opts_t& c,
                                       const char*                    body,
                                       std::string*                   dump_out)
{
    ParityRig rig;
    set_reply(rig, 200, body);
    Result<WhereNowResult> res = rig.wrapper.where_now(w).await();
    assert_true(res.ok());
    pubnub_future_t f = pubnub_where_now(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const std::string c_dump = dump_c_where_now(f);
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

static void where_now_default_uuid_is_the_context_user(void** state)
{
    (void)state;
    std::string             d;
    const MockRequestRecord r =
        run_where_now(WhereNowOptions(), pubnub_where_now_opts_t(), kWhereNow, &d);
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(r.path.c_str(),
                        "/v2/presence/sub-key/sub-key/uuid/cpp-test-user");
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);
    /* The non-string entry keeps its slot as an empty name (C returns a zero view). */
    assert_string_equal(d.c_str(), "4|c1|c2||c3");

    ParityRig rig;
    set_reply(rig, 200, kWhereNow);
    WhereNowResult res = rig.wrapper.where_now(WhereNowOptions()).await().take();
    assert_int_equal(res.channel_count(), 4);
    assert_string_equal(res.channel(0).c_str(), "c1");
    assert_string_equal(res.channel(3).c_str(), "c3");
    assert_string_equal(res.channel(2).c_str(), "");
    assert_string_equal(res.channel(4).c_str(), "");
}

static void where_now_uuid_and_timeout_reach_the_wire(void** state)
{
    (void)state;
    WhereNowOptions w;
    w.uuid                    = "user/42 é";
    w.timeout_ms              = 3210;
    pubnub_where_now_opts_t c = pubnub_where_now_opts_t();
    c.uuid                    = "user/42 é";
    c.timeout_ms              = 3210;
    const MockRequestRecord r = run_where_now(w, c, kWhereNow, nullptr);
    assert_string_equal(r.path.c_str(),
                        "/v2/presence/sub-key/sub-key/uuid/user%2F42%20%C3%A9");
    assert_int_equal(r.timeout_ms, 3210);

    /* A non-null empty view is an empty uuid, not the default (as "" in C). */
    WhereNowOptions we;
    we.uuid                    = "";
    pubnub_where_now_opts_t ce = pubnub_where_now_opts_t();
    ce.uuid                    = "";
    assert_string_equal(run_where_now(we, ce, kWhereNow, nullptr).path.c_str(),
                        "/v2/presence/sub-key/sub-key/uuid/");

    /* Embedded NUL: the C layer reads up to it, so does the wrapper. */
    WhereNowOptions wn;
    wn.uuid                    = StringView("ab\0cd", 5);
    pubnub_where_now_opts_t cn = pubnub_where_now_opts_t();
    cn.uuid                    = "ab";
    assert_string_equal(run_where_now(wn, cn, kWhereNow, nullptr).path.c_str(),
                        "/v2/presence/sub-key/sub-key/uuid/ab");
}

static void where_now_missing_fields_read_like_c(void** state)
{
    (void)state;
    const char* bodies[] = {"{\"status\":200}",
                            "{\"payload\":{}}",
                            "{\"payload\":{\"channels\":\"x\"}}",
                            "{\"payload\":{\"channels\":[]}}",
                            "[]"};
    for (const char* body : bodies) {
        std::string d;
        run_where_now(WhereNowOptions(), pubnub_where_now_opts_t(), body, &d);
        assert_string_equal(d.c_str(), "0");
    }
}

static void where_now_invalid_json_and_server_error_match_c(void** state)
{
    (void)state;
    {
        ParityRig rig;
        set_reply(rig, 200, "{broken");
        Result<WhereNowResult> res =
            rig.wrapper.where_now(WhereNowOptions()).await();
        const pubnub_where_now_opts_t c_default = pubnub_where_now_opts_t();
        pubnub_future_t f = pubnub_where_now(rig.c.native_handle(), &c_default);
        const pubnub_res_t c_res = pubnub_await(f);
        pubnub_future_release(f);
        assert_int_equal(code_of(res), c_res);
        if (res.ok()) {
            assert_int_equal(res.value().channel_count(), 0);
        }
    }
    {
        ParityRig rig;
        set_reply(rig, 400, "{\"status\":400,\"error\":true,\"message\":\"Invalid uuid\"}");
        Result<WhereNowResult> res =
            rig.wrapper.where_now(WhereNowOptions()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        assert_int_equal(res.error().http_status(), 400);
        assert_string_equal(res.error().message(), "Invalid uuid");
        const pubnub_where_now_opts_t c_default = pubnub_where_now_opts_t();
        pubnub_future_t f = pubnub_where_now(rig.c.native_handle(), &c_default);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        const std::string m = view_text(pubnub_response_error_message(f));
        assert_string_equal(m.c_str(), res.error().message());
        pubnub_future_release(f);
    }
}

/* ---- set_state ---- */

static SetStateOptions set_opts()
{
    SetStateOptions o;
    o.channels = "ch";
    o.state    = "{\"mood\":\"happy\"}";
    return o;
}

static pubnub_set_state_opts_t set_c()
{
    pubnub_set_state_opts_t c = pubnub_set_state_opts_t();
    c.channels                = "ch";
    c.state                   = "{\"mood\":\"happy\"}";
    return c;
}

static MockRequestRecord run_set_state(const SetStateOptions&         w,
                                       const pubnub_set_state_opts_t& c,
                                       const char*                    body,
                                       std::string*                   state_out)
{
    ParityRig rig;
    set_reply(rig, 200, body);
    Result<SetStateResult> res = rig.wrapper.set_state(w).await();
    assert_true(res.ok());
    pubnub_future_t f = pubnub_set_state(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const pubnub_set_state_result_t raw = pubnub_set_state_result(f);
    const std::string               c_state =
        raw.state == nullptr
            ? std::string("~")
            : pubnub::JsonView(rig.c.serialization(), raw.state).to_string();
    pubnub_future_release(f);
    const std::string w_state = res.value().has_state()
                                  ? json_text(rig.wrapper, res.value().state())
                                  : std::string("~");
    assert_string_equal(w_state.c_str(), c_state.c_str());
    if (state_out != nullptr) {
        *state_out = w_state;
    }
    MockRequestRecord r;
    assert_wire(rig, &r);
    return r;
}

static void set_state_defaults_match_c_on_the_wire(void** state)
{
    (void)state;
    std::string             s;
    const MockRequestRecord r =
        run_set_state(set_opts(), set_c(), kStateSingle, &s);
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(
        r.path.c_str(),
        "/v2/presence/sub-key/sub-key/channel/ch/uuid/cpp-test-user/data");
    assert_string_equal(r.param("state").c_str(), "%7B%22mood%22%3A%22happy%22%7D");
    assert_false(r.has_param("channel-group"));
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);
    assert_string_equal(s.c_str(), "{\"mood\":\"happy\",\"score\":42}");
}

static void set_state_groups_timeout_and_targets(void** state)
{
    (void)state;
    SetStateOptions w         = set_opts();
    w.channels                = "a,b";
    w.channel_groups          = "g1,g2";
    w.timeout_ms              = 2468;
    pubnub_set_state_opts_t c = set_c();
    c.channels                = "a,b";
    c.channel_groups          = "g1,g2";
    c.timeout_ms              = 2468;
    MockRequestRecord r       = run_set_state(w, c, kStateSingle, nullptr);
    assert_string_equal(
        r.path.c_str(),
        "/v2/presence/sub-key/sub-key/channel/a,b/uuid/cpp-test-user/data");
    assert_string_equal(r.param("channel-group").c_str(), "g1,g2");
    assert_int_equal(r.timeout_ms, 2468);

    /* Groups only: the C layer puts "," in the channel segment. */
    w.channels = StringView();
    c.channels = nullptr;
    r          = run_set_state(w, c, kStateSingle, nullptr);
    assert_string_equal(
        r.path.c_str(),
        "/v2/presence/sub-key/sub-key/channel/,/uuid/cpp-test-user/data");
}

static void set_state_json_equals_raw_text_on_the_wire(void** state)
{
    (void)state;
    Json value{
        {"mood",  "happy"},
        {"score", 42     },
    };
    FeatureFixture fx;
    set_reply(fx, 200, kStateSingle);
    Client              client = fx.make();
    Result<std::string> text   = value.serialize(client.serialization());
    assert_true(text.ok());

    SetStateOptions raw  = set_opts();
    raw.state            = text.value();
    SetStateOptions tree = set_opts();
    tree.state           = StringView();
    tree.state_value     = &value;
    assert_true(client.set_state(raw).await().ok());
    assert_true(client.set_state(tree).await().ok());
    assert_int_equal(fx.state.request_count(), 2);
    assert_same_wire(fx.state.request_at(0), fx.state.request_at(1));
    assert_string_equal(fx.state.request_at(1).param("state").c_str(),
                        "%7B%22mood%22%3A%22happy%22%2C%22score%22%3A42%7D");

    /* And against the direct C call with a tree on a second context. */
    ParityRig                        rig;
    pubnub_serialization_provider_t* serial = rig.c.serialization();
    Result<pubnub::detail::JsonTree> ctree  = value.to_tree(serial);
    assert_true(ctree.ok());
    pubnub_set_state_opts_t c = pubnub_set_state_opts_t();
    c.channels                = "ch";
    c.state_value             = ctree.value().get();
    assert_true(rig.wrapper.set_state(tree).await().ok());
    assert_int_equal(c_code(pubnub_set_state(rig.c.native_handle(), &c)), PUBNUB_OK);
    MockRequestRecord r;
    assert_wire(rig, &r);
}

static void set_state_text_is_length_counted_and_empty_is_forwarded(void** state)
{
    (void)state;
    static const char buffer[] = "{\"a\":1}XYZ";
    SetStateOptions   w        = set_opts();
    w.state                    = StringView(buffer, 7);
    pubnub_set_state_opts_t c  = set_c();
    c.state                    = buffer;
    c.state_len                = 7;
    assert_string_equal(
        run_set_state(w, c, kStateSingle, nullptr).param("state").c_str(),
        "%7B%22a%22%3A1%7D");

    /* Embedded NUL travels as %00 on both sides. */
    static const char nul_state[] = {'{', 'a', '\0', 'b', '}'};
    w.state                       = StringView(nul_state, sizeof nul_state);
    c.state                       = nul_state;
    c.state_len                   = sizeof nul_state;
    assert_string_equal(
        run_set_state(w, c, kStateSingle, nullptr).param("state").c_str(),
        "%7Ba%00b%7D");

    /* A non-null empty text is not rejected: C forwards state= and the server decides. */
    for (int variant = 0; variant < 2; ++variant) {
        w.state     = variant == 0 ? StringView("") : StringView(buffer, 0);
        c.state     = "";
        c.state_len = 0;
        const MockRequestRecord r = run_set_state(w, c, kStateSingle, nullptr);
        assert_true(r.has_param("state"));
        assert_string_equal(r.param("state").c_str(), "");
    }
}

static void set_state_result_forms(void** state)
{
    (void)state;
    std::string s;
    run_set_state(set_opts(), set_c(), "{\"status\":200,\"message\":\"OK\"}", &s);
    assert_string_equal(s.c_str(), "~");
    run_set_state(set_opts(), set_c(), "{\"payload\":{\"x\":[true,null,1.5]}}", &s);
    assert_string_equal(s.c_str(), "{\"x\":[true,null,1.5]}");

    ParityRig rig;
    set_reply(rig, 200, kStateSingle);
    SetStateResult r = rig.wrapper.set_state(set_opts()).await().take();
    assert_true(r.has_state());
    assert_string_equal(r.state()["mood"].as_string().value().c_str(), "happy");
    assert_int_equal(r.state()["score"].as_int().value(), 42);
    set_reply(rig, 200, "{\"payload\":null}");
    SetStateResult n = rig.wrapper.set_state(set_opts()).await().take();
    assert_true(n.has_state());
    assert_true(n.state().is_null());
    set_reply(rig, 200, "{}");
    assert_false(rig.wrapper.set_state(set_opts()).await().take().has_state());
}

static void set_state_invalid_json_reply_and_server_error_match_c(void** state)
{
    (void)state;
    {
        ParityRig rig;
        set_reply(rig, 200, "not json at all");
        Result<SetStateResult> res = rig.wrapper.set_state(set_opts()).await();
        const pubnub_set_state_opts_t c_opts = set_c();
        pubnub_future_t    f = pubnub_set_state(rig.c.native_handle(), &c_opts);
        const pubnub_res_t c_res = pubnub_await(f);
        pubnub_future_release(f);
        assert_int_equal(code_of(res), c_res);
        if (res.ok()) {
            assert_false(res.value().has_state());
        }
    }
    {
        ParityRig rig;
        set_reply(rig,
                  400,
                  "{\"status\":400,\"error\":true,\"message\":\"Invalid JSON\","
                  "\"service\":\"Presence\"}");
        SetStateOptions w          = set_opts();
        w.state                    = "{not json";
        pubnub_set_state_opts_t c  = set_c();
        c.state                    = "{not json";
        Result<SetStateResult> res = rig.wrapper.set_state(w).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        assert_int_equal(res.error().http_status(), 400);
        pubnub_future_t f = pubnub_set_state(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        const std::string m = view_text(pubnub_response_error_message(f));
        assert_string_equal(m.c_str(), res.error().message());
        pubnub_future_release(f);
        MockRequestRecord r;
        assert_wire(rig, &r);
        assert_string_equal(r.param("state").c_str(), "%7Bnot%20json");
    }
}

/* ---- get_state ---- */

static GetStateOptions get_opts()
{
    GetStateOptions o;
    o.channels = "ch";
    return o;
}

static pubnub_get_state_opts_t get_c()
{
    pubnub_get_state_opts_t c = pubnub_get_state_opts_t();
    c.channels                = "ch";
    return c;
}

static MockRequestRecord run_get_state(const GetStateOptions&         w,
                                       const pubnub_get_state_opts_t& c,
                                       const char*                    body,
                                       std::string*                   dump_out)
{
    ParityRig rig;
    set_reply(rig, 200, body);
    Result<GetStateResult> res = rig.wrapper.get_state(w).await();
    assert_true(res.ok());
    pubnub_future_t f = pubnub_get_state(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const std::string c_dump = dump_c_get_state(rig.c, f);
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

static void get_state_defaults_match_c_on_the_wire(void** state)
{
    (void)state;
    std::string             d;
    const MockRequestRecord r =
        run_get_state(get_opts(), get_c(), kStateSingle, &d);
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(
        r.path.c_str(),
        "/v2/presence/sub-key/sub-key/channel/ch/uuid/cpp-test-user");
    assert_false(r.has_param("channel-group"));
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);
    /* Single channel: the C layer names the entry from the request, not from the reply. */
    assert_string_equal(d.c_str(), "1|ch={\"mood\":\"happy\",\"score\":42}");
}

static void get_state_options_reach_the_wire(void** state)
{
    (void)state;
    GetStateOptions w         = get_opts();
    w.channels                = "a,b";
    w.channel_groups          = "g1";
    w.uuid                    = "other user";
    w.timeout_ms              = 1357;
    pubnub_get_state_opts_t c = get_c();
    c.channels                = "a,b";
    c.channel_groups          = "g1";
    c.uuid                    = "other user";
    c.timeout_ms              = 1357;
    std::string             d;
    const MockRequestRecord r = run_get_state(w, c, kStateMulti, &d);
    assert_string_equal(
        r.path.c_str(),
        "/v2/presence/sub-key/sub-key/channel/a,b/uuid/other%20user");
    assert_string_equal(r.param("channel-group").c_str(), "g1");
    assert_int_equal(r.timeout_ms, 1357);
    assert_string_equal(d.c_str(), "3|c1={\"a\":1}|c2={\"b\":\"x\"}|c3=null");

    /* Groups only. */
    w.channels = StringView();
    c.channels = nullptr;
    assert_string_equal(
        run_get_state(w, c, kStateMulti, nullptr).path.c_str(),
        "/v2/presence/sub-key/sub-key/channel/,/uuid/other%20user");
}

static void get_state_result_values(void** state)
{
    (void)state;
    ParityRig rig;
    set_reply(rig, 200, kStateMulti);
    GetStateOptions w = get_opts();
    w.channels        = "c1,c2,c3";
    GetStateResult r  = rig.wrapper.get_state(w).await().take();
    assert_int_equal(r.channel_count(), 3);
    assert_string_equal(r.channel(0).name().c_str(), "c1");
    assert_true(r.channel(0).has_state());
    assert_int_equal(r.channel(0).state()["a"].as_int().value(), 1);
    assert_string_equal(r.channel(1).state()["b"].as_string().value().c_str(), "x");
    assert_true(r.channel(2).has_state());
    assert_true(r.channel(2).state().is_null());
    assert_string_equal(r.channel(3).name().c_str(), "");
    assert_false(r.channel(3).has_state());

    /* Without the "channels" wrapper the payload map itself is the channel map (C fallback). */
    std::string             d;
    pubnub_get_state_opts_t c = get_c();
    c.channels                = "c1,c2,c3";
    run_get_state(w, c, "{\"payload\":{\"c1\":{\"k\":1}}}", &d);
    assert_string_equal(d.c_str(), "1|c1={\"k\":1}");
}

static void get_state_missing_fields_read_like_c(void** state)
{
    (void)state;
    const char*     bodies[]  = {"{\"status\":200}",
                                 "{\"payload\":{\"channels\":{}}}",
                                 "{\"payload\":5}",
                                 "[]"};
    GetStateOptions w         = get_opts();
    w.channels                = "a,b";
    pubnub_get_state_opts_t c = get_c();
    c.channels                = "a,b";
    for (const char* body : bodies) {
        std::string d;
        run_get_state(w, c, body, &d);
        assert_string_equal(d.c_str(), "0");
    }
    /* Single channel with no payload: still no entry. */
    std::string d;
    run_get_state(get_opts(), get_c(), "{\"status\":200}", &d);
    assert_string_equal(d.c_str(), "0");
}

static void get_state_invalid_json_and_server_error_match_c(void** state)
{
    (void)state;
    {
        ParityRig rig;
        set_reply(rig, 200, "<<<");
        Result<GetStateResult> res = rig.wrapper.get_state(get_opts()).await();
        const pubnub_get_state_opts_t c_opts = get_c();
        pubnub_future_t    f = pubnub_get_state(rig.c.native_handle(), &c_opts);
        const pubnub_res_t c_res = pubnub_await(f);
        pubnub_future_release(f);
        assert_int_equal(code_of(res), c_res);
        if (res.ok()) {
            assert_int_equal(res.value().channel_count(), 0);
        }
    }
    {
        ParityRig rig;
        set_reply(rig, 404, "{\"status\":404,\"error\":true,\"message\":\"No such\"}");
        Result<GetStateResult> res = rig.wrapper.get_state(get_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        assert_int_equal(res.error().http_status(), 404);
        assert_string_equal(res.error().message(), "No such");
    }
}

/* ---- validation, leaks, lifecycle (all four calls) ---- */

struct Rejection {
    const char*     name;
    int             call; /* 0 here_now, 1 set_state, 2 get_state */
    HereNowOptions  here;
    SetStateOptions set;
    GetStateOptions get;
    pubnub_res_t    code;
};

static std::vector<Rejection> rejections(const Json& nan_tree, const Json& tree)
{
    std::vector<Rejection> out;
    const std::string      backing = "chXY";
    auto                   add_here =
        [&out](const char* name, const HereNowOptions& o, pubnub_res_t code) {
            Rejection r;
            r.name = name;
            r.call = 0;
            r.here = o;
            r.code = code;
            out.push_back(r);
        };
    auto add_set =
        [&out](const char* name, const SetStateOptions& o, pubnub_res_t code) {
            Rejection r;
            r.name = name;
            r.call = 1;
            r.set  = o;
            r.code = code;
            out.push_back(r);
        };
    auto add_get =
        [&out](const char* name, const GetStateOptions& o, pubnub_res_t code) {
            Rejection r;
            r.name = name;
            r.call = 2;
            r.get  = o;
            r.code = code;
            out.push_back(r);
        };
    const pubnub_res_t inv = PUBNUB_ERR_INVALID_ARGUMENT;

    HereNowOptions h;
    add_here("here_now nothing", h, inv);
    h.channels = "";
    add_here("here_now empty channels", h, inv);
    h.channels       = StringView(backing.data(), 0);
    h.channel_groups = "";
    add_here("here_now empty both", h, inv);
    h.channels       = StringView("\0abc", 4);
    h.channel_groups = StringView();
    add_here("here_now leading NUL channels", h, inv);

    SetStateOptions s = set_opts();
    s.channels        = StringView();
    add_set("set_state no target", s, inv);
    s.channels = "";
    add_set("set_state empty target", s, inv);
    s       = set_opts();
    s.state = StringView();
    add_set("set_state no state", s, inv);
    s             = set_opts();
    s.state_value = &tree;
    add_set("set_state both forms", s, inv);
    s             = set_opts();
    s.state       = StringView();
    s.state_value = &nan_tree;
    add_set("set_state tree conversion failure", s, PUBNUB_ERR_SERIALIZATION);

    GetStateOptions g;
    add_get("get_state nothing", g, inv);
    g.channels = "";
    g.uuid     = "u";
    add_get("get_state empty channels", g, inv);
    return out;
}

static pubnub_res_t run_rejection(Client& client, const Rejection& r)
{
    switch (r.call) {
    case 0: return code_of(client.here_now(r.here).await());
    case 1: return code_of(client.set_state(r.set).await());
    default: return code_of(client.get_state(r.get).await());
    }
}

static void rejected_input_reports_the_documented_error(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();
    const Json nan_tree = Json::array({std::numeric_limits<double>::quiet_NaN()});
    const Json tree{
        {"a", 1}
    };
    for (const Rejection& r : rejections(nan_tree, tree)) {
        const pubnub_res_t got = run_rejection(client, r);
        if (got != r.code) {
            print_error("case: %s\n", r.name);
        }
        assert_int_equal(got, r.code);
    }
    assert_int_equal(fx.state.sends.load(), 0);
}

static void local_rejections_are_exactly_the_ones_c_makes(void** state)
{
    (void)state;
    /* Each wrapper rejection has a direct C twin that returns the same code. */
    FeatureFixture         fx;
    Client                 client = fx.make();
    pubnub_context_t*      ctx    = client.native_handle();
    pubnub_here_now_opts_t h      = pubnub_here_now_opts_t();
    assert_int_equal(c_code(pubnub_here_now(ctx, &h)), PUBNUB_ERR_INVALID_ARGUMENT);
    h.channels = "\0abc";
    assert_int_equal(c_code(pubnub_here_now(ctx, &h)), PUBNUB_ERR_INVALID_ARGUMENT);
    pubnub_set_state_opts_t s = set_c();
    s.channels                = nullptr;
    assert_int_equal(c_code(pubnub_set_state(ctx, &s)), PUBNUB_ERR_INVALID_ARGUMENT);
    s       = set_c();
    s.state = nullptr;
    assert_int_equal(c_code(pubnub_set_state(ctx, &s)), PUBNUB_ERR_INVALID_ARGUMENT);
    pubnub_get_state_opts_t g = pubnub_get_state_opts_t();
    assert_int_equal(c_code(pubnub_get_state(ctx, &g)), PUBNUB_ERR_INVALID_ARGUMENT);
    g.channels = "";
    assert_int_equal(c_code(pubnub_get_state(ctx, &g)), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(fx.state.sends.load(), 0);

    /* What C forwards, the wrapper forwards: empty state text, null/empty uuid. */
    SetStateOptions w = set_opts();
    w.state           = "";
    assert_true(client.set_state(w).await().ok());
    assert_int_equal(fx.state.sends.load(), 1);
}

static void rejected_input_does_not_leak_a_future_slot(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();
    const Json nan_tree = Json::array({std::numeric_limits<double>::quiet_NaN()});
    const Json tree{
        {"a", 1}
    };

    auto      issue  = [&client] { return client.here_now(here_opts()); };
    const int before = measure_capacity(fx.state, issue);
    assert_true(before > 0);
    const int sends_before = fx.state.sends.load();
    for (int round = 0; round < before + 2; ++round) {
        for (const Rejection& r : rejections(nan_tree, tree)) {
            assert_false(run_rejection(client, r) == PUBNUB_OK);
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
        assert_queue_full_then_recovers(
            fx.state, [&client] { return client.here_now(here_opts()); });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.where_now(WhereNowOptions());
        });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(
            fx.state, [&client] { return client.set_state(set_opts()); });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make();
        assert_queue_full_then_recovers(
            fx.state, [&client] { return client.get_state(get_opts()); });
    }
}

static void moved_from_client_gives_an_error_future(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();
    Client         moved(std::move(client));

    // NOLINTBEGIN(clang-analyzer-cplusplus.Move): moved-from contract
    assert_int_equal(code_of(client.here_now(here_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.where_now(WhereNowOptions()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.set_state(set_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.get_state(get_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    // NOLINTEND(clang-analyzer-cplusplus.Move)
    assert_int_equal(fx.state.sends.load(), 0);
    assert_true(moved.here_now(here_opts()).await().ok());
}

static void result_is_copied_before_the_slot_is_reused(void** state)
{
    (void)state;
    FeatureFixture fx;
    set_reply(fx, 200, kHereNowSingleState);
    Client client = fx.make();

    pubnub::Future<HereNowResult> first = client.here_now(here_opts());
    const std::uint32_t           slot  = first.native_handle().slot_id;
    Result<HereNowResult>         a     = std::move(first).await();
    assert_true(a.ok());

    set_reply(fx, 200, kHereNowSingle);
    pubnub::Future<HereNowResult> second = client.here_now(here_opts());
    assert_int_equal(second.native_handle().slot_id, slot);
    Result<HereNowResult> b = std::move(second).await();
    assert_true(b.ok());
    assert_int_equal(b.value().total_occupancy(), 2);
    assert_int_equal(a.value().total_occupancy(), 3);
    assert_string_equal(
        a.value().channel(0).occupant(0).state()["mood"].as_string().value().c_str(),
        "happy");
}

struct PresenceThenProbe {
    std::mutex              mu;
    std::condition_variable cv;
    int                     calls = 0;
    pubnub_res_t            code  = PUBNUB_OK;
    std::string             first_name;

    void record(const Result<GetStateResult>& r)
    {
        std::lock_guard<std::mutex> lock(mu);
        ++calls;
        code = code_of(r);
        if (r.ok() && r.value().channel_count() > 0) {
            first_name = r.value().channel(0).name();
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
    FeatureFixture    fx;
    PresenceThenProbe probe;
    set_reply(fx, 200, kStateSingle);
    {
        Client client = fx.make();
        assert_true(
            client.get_state(get_opts())
                .then([&probe](Result<GetStateResult> r) { probe.record(r); })
                .ok());
        assert_true(probe.wait_calls(1));
        assert_true(client.get_state(get_opts()).await().ok());
    }
    assert_int_equal(probe.calls, 1);
    assert_int_equal(probe.code, PUBNUB_OK);
    assert_string_equal(probe.first_name.c_str(), "ch");
}

static void state_conversion_failure_sends_nothing(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();
    const Json     deep   = [] {
        Json j = Json::array();
        for (int i = 0; i < 200; ++i) {
            j = Json::array({j});
        }
        return j;
    }();
    SetStateOptions w = set_opts();
    w.state           = StringView();
    w.state_value     = &deep;
    assert_int_equal(code_of(client.set_state(w).await()), PUBNUB_ERR_SERIALIZATION);
    assert_int_equal(fx.state.sends.load(), 0);
}

/* ---- accessors on temporaries (the owning object dies before the end of the expression) ---- */

static HereNowResult here_now_temporary(const char* body)
{
    FeatureFixture fx;
    set_reply(fx, 200, body);
    Client client = fx.make();
    return client.here_now(here_opts()).await().take();
}

static WhereNowResult where_now_temporary()
{
    FeatureFixture fx;
    set_reply(fx, 200, kWhereNow);
    Client client = fx.make();
    return client.where_now(WhereNowOptions()).await().take();
}

static GetStateResult get_state_temporary()
{
    FeatureFixture fx;
    set_reply(fx, 200, kStateMulti);
    Client          client = fx.make();
    GetStateOptions o      = get_opts();
    o.channels             = "c1,c2,c3";
    return client.get_state(o).await().take();
}

static void accessors_on_temporaries_return_owned_values(void** state)
{
    (void)state;
    /* Under cpp-asan a const-reference accessor on these temporaries is a use-after-free. */
    const pubnub::HereNowChannel ch =
        here_now_temporary(kHereNowSingleState).channel(0);
    assert_int_equal(ch.occupant_count(), 4);
    const pubnub::HereNowOccupant occ =
        here_now_temporary(kHereNowSingleState).channel(0).occupant(0);
    assert_string_equal(occ.uuid().c_str(), "alice");
    assert_string_equal(occ.state()["mood"].as_string().value().c_str(), "happy");
    assert_string_equal(
        here_now_temporary(kHereNowMulti).channel(99).name().c_str(), "");

    std::string names;
    for (const pubnub::HereNowChannel& c :
         here_now_temporary(kHereNowMulti).channels()) {
        names += c.name() + ",";
    }
    assert_string_equal(names.c_str(), "c1,c2,c3,");
    std::string uuids;
    for (const pubnub::HereNowOccupant& o :
         here_now_temporary(kHereNowSingleState).channel(0).occupants()) {
        uuids += o.uuid() + ",";
    }
    assert_string_equal(uuids.c_str(), "alice,bob,carol,dave,");

    assert_string_equal(where_now_temporary().channel(1).c_str(), "c2");
    assert_string_equal(where_now_temporary().channel(50).c_str(), "");
    std::string where;
    for (const std::string& c : where_now_temporary().channels()) {
        where += c + ",";
    }
    assert_string_equal(where.c_str(), "c1,c2,,c3,");

    assert_string_equal(get_state_temporary().channel(1).name().c_str(), "c2");
    const Json expected_a{
        {"a", 1}
    };
    assert_true(get_state_temporary().channel(0).state() == expected_a);
    assert_false(get_state_temporary().channel(50).has_state());
    std::string states;
    for (const pubnub::GetStateChannel& c : get_state_temporary().channels()) {
        states += c.name() + (c.has_state() ? "+" : "-") + ",";
    }
    assert_string_equal(states.c_str(), "c1+,c2+,c3+,");
}

static void accessors_on_a_named_result_still_reference_it(void** state)
{
    (void)state;
    /* The lvalue form must not copy: it is the cheap path for big results. */
    const HereNowResult r = here_now_temporary(kHereNowMulti);
    assert_true(&r.channel(0) == &r.channels()[0]);
    assert_true(&r.channel(0).occupant(0) == &r.channel(0).occupants()[0]);
    const WhereNowResult w = where_now_temporary();
    assert_true(&w.channel(1) == &w.channels()[1]);
    const GetStateResult g = get_state_temporary();
    assert_true(&g.channel(1) == &g.channels()[1]);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(here_now_occupant_state_over_4096_bytes_is_dropped_like_c),
        cmocka_unit_test(here_now_state_the_wrapper_cannot_copy_reads_as_missing),
        cmocka_unit_test(accessors_on_temporaries_return_owned_values),
        cmocka_unit_test(accessors_on_a_named_result_still_reference_it),
        cmocka_unit_test(here_now_defaults_match_c_init_on_the_wire),
        cmocka_unit_test(here_now_every_option_reaches_the_wire),
        cmocka_unit_test(here_now_groups_only_has_no_channel_segment),
        cmocka_unit_test(here_now_single_channel_result),
        cmocka_unit_test(here_now_occupant_state_is_an_owning_json),
        cmocka_unit_test(here_now_multi_channel_and_page_fields),
        cmocka_unit_test(here_now_missing_and_malformed_fields_read_like_c),
        cmocka_unit_test(here_now_invalid_json_reply_matches_c),
        cmocka_unit_test(here_now_server_error_fills_the_error),
        cmocka_unit_test(where_now_default_uuid_is_the_context_user),
        cmocka_unit_test(where_now_uuid_and_timeout_reach_the_wire),
        cmocka_unit_test(where_now_missing_fields_read_like_c),
        cmocka_unit_test(where_now_invalid_json_and_server_error_match_c),
        cmocka_unit_test(set_state_defaults_match_c_on_the_wire),
        cmocka_unit_test(set_state_groups_timeout_and_targets),
        cmocka_unit_test(set_state_json_equals_raw_text_on_the_wire),
        cmocka_unit_test(set_state_text_is_length_counted_and_empty_is_forwarded),
        cmocka_unit_test(set_state_result_forms),
        cmocka_unit_test(set_state_invalid_json_reply_and_server_error_match_c),
        cmocka_unit_test(get_state_defaults_match_c_on_the_wire),
        cmocka_unit_test(get_state_options_reach_the_wire),
        cmocka_unit_test(get_state_result_values),
        cmocka_unit_test(get_state_missing_fields_read_like_c),
        cmocka_unit_test(get_state_invalid_json_and_server_error_match_c),
        cmocka_unit_test(rejected_input_reports_the_documented_error),
        cmocka_unit_test(local_rejections_are_exactly_the_ones_c_makes),
        cmocka_unit_test(rejected_input_does_not_leak_a_future_slot),
        cmocka_unit_test(queue_full_returns_an_immediate_error_future),
        cmocka_unit_test(moved_from_client_gives_an_error_future),
        cmocka_unit_test(result_is_copied_before_the_slot_is_reused),
        cmocka_unit_test(then_delivers_once_with_a_copied_result),
        cmocka_unit_test(state_conversion_failure_sends_nothing),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
