/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::get_all_channel_metadata / get_channel_metadata / set_channel_metadata /
 * remove_channel_metadata through the real SDK on the mock transport, with wire parity against
 * the direct C call on a second context and result parity against the C accessors. Ownership of
 * custom_value is covered in ownership_units.cpp.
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
#include "cpp/features/app_context/app_context_fixture.hpp"

using pubnub::AppContextInclude;
using pubnub::Client;
using pubnub::GetAllChannelMetadataOptions;
using pubnub::GetAllChannelMetadataResult;
using pubnub::GetChannelMetadataOptions;
using pubnub::GetChannelMetadataResult;
using pubnub::Json;
using pubnub::RemoveChannelMetadataOptions;
using pubnub::RemoveChannelMetadataResult;
using pubnub::Result;
using pubnub::SetChannelMetadataOptions;
using pubnub::SetChannelMetadataResult;
using pubnub::StringView;

static bool contains(const std::string& text, const char* part)
{
    return text.find(part) != std::string::npos;
}

static void assert_channel_one(const pubnub::ChannelMetadata& c, const char* n)
{
    const std::string s(n);
    assert_string_equal(c.id.c_str(), ("c-" + s).c_str());
    assert_string_equal(c.name.c_str(), ("cname" + s).c_str());
    assert_string_equal(c.description.c_str(), ("desc" + s).c_str());
    assert_string_equal(c.type.c_str(), ("ctype" + s).c_str());
    assert_string_equal(c.status.c_str(), ("cstat" + s).c_str());
    assert_string_equal(c.updated.c_str(),
                        ("2025-02-0" + s + "T01:02:03Z").c_str());
    assert_string_equal(c.etag.c_str(), ("cetag" + s).c_str());
    assert_true(c.custom
                == (Json{
                    {"x", true        },
                    {"i", std::atoi(n)}
    }));
}

static void get_all_wire_and_result(void** state)
{
    (void)state;
    GetAllChannelMetadataOptions o;
    o.include    = AppContextInclude::Custom | AppContextInclude::Status
                 | AppContextInclude::TotalCount;
    o.limit      = 11;
    o.start      = "s-cur";
    o.end        = "e-cur";
    o.filter     = "type == 'x'";
    o.sort       = "updated:desc";
    o.timeout_ms = 1357;
    Pair<GetAllChannelMetadataResult> p = run_pair<GetAllChannelMetadataResult>(
        page_reply(channel_obj("1"), channel_obj("2")),
        [&o](Client& c) { return c.get_all_channel_metadata(o); },
        [&o](pubnub_context_t* ctx) {
            pubnub_get_all_channel_metadata_opts_t c =
                pubnub_get_all_channel_metadata_opts_t();
            c.include    = o.include;
            c.limit      = 11;
            c.start      = "s-cur";
            c.end        = "e-cur";
            c.filter     = "type == 'x'";
            c.sort       = "updated:desc";
            c.timeout_ms = 1357;
            return pubnub_get_all_channel_metadata(ctx, &c);
        },
        [](pubnub_future_t f) {
            const pubnub_app_context_page_t page =
                pubnub_get_all_channel_metadata_result(f);
            std::string out = dump_c(page);
            for (std::uint32_t i = 0; i < page.count; ++i) {
                out += "#"
                     + dump_c(pubnub_get_all_channel_metadata_result_channel_at(
                         f, i));
            }
            return out;
        });
    assert_int_equal(p.wire.method, PUBNUB_HTTP_GET);
    assert_true(contains(p.wire.path, "/channels"));
    assert_string_equal(p.wire.param("limit").c_str(), "11");
    assert_string_equal(p.wire.param("start").c_str(), "s-cur");
    assert_string_equal(p.wire.param("end").c_str(), "e-cur");
    assert_string_equal(p.wire.param("count").c_str(), "true");
    assert_true(p.wire.has_param("filter"));
    assert_true(p.wire.has_param("sort"));
    assert_int_equal(p.wire.timeout_ms, 1357);

    const GetAllChannelMetadataResult& r = p.result.value();
    assert_int_equal(r.page().total_count, 42);
    assert_string_equal(r.page().next.c_str(), "NEXT-C");
    assert_string_equal(r.page().prev.c_str(), "PREV-C");
    assert_int_equal(r.channel_count(), 2);
    assert_channel_one(r.channel(0), "1");
    assert_channel_one(r.channel(1), "2");
    assert_string_equal(r.channel(2).id.c_str(), "");
    std::string wrapper_dump = dump(r.page());
    for (const pubnub::ChannelMetadata& c : r.channels()) {
        wrapper_dump += "#" + dump(c);
    }
    assert_string_equal(wrapper_dump.c_str(), p.c_dump.c_str());
}

static void get_all_defaults_send_no_optional_parameter(void** state)
{
    (void)state;
    Pair<GetAllChannelMetadataResult> p = run_pair<GetAllChannelMetadataResult>(
        page_reply(channel_obj("1"), channel_obj("2")),
        [](Client& c) {
            return c.get_all_channel_metadata(GetAllChannelMetadataOptions());
        },
        [](pubnub_context_t* ctx) {
            pubnub_get_all_channel_metadata_opts_t c =
                pubnub_get_all_channel_metadata_opts_t();
            return pubnub_get_all_channel_metadata(ctx, &c);
        },
        [](pubnub_future_t f) {
            return dump_c(pubnub_get_all_channel_metadata_result(f));
        });
    assert_false(p.wire.has_param("include"));
    assert_false(p.wire.has_param("limit"));
    assert_false(p.wire.has_param("count"));
}

static void get_wire_and_result(void** state)
{
    (void)state;
    GetChannelMetadataOptions o;
    o.channel    = "ch-1";
    o.include    = AppContextInclude::Custom | AppContextInclude::Type;
    o.timeout_ms = 246;
    Pair<GetChannelMetadataResult> p = run_pair<GetChannelMetadataResult>(
        one_reply(channel_obj("3")),
        [&o](Client& c) { return c.get_channel_metadata(o); },
        [&o](pubnub_context_t* ctx) {
            pubnub_get_channel_metadata_opts_t c =
                pubnub_get_channel_metadata_opts_t();
            c.channel    = "ch-1";
            c.include    = o.include;
            c.timeout_ms = 246;
            return pubnub_get_channel_metadata(ctx, &c);
        },
        [](pubnub_future_t f) {
            return dump_c(pubnub_get_channel_metadata_result(f));
        });
    assert_true(contains(p.wire.path, "channels/ch-1"));
    assert_true(contains(p.wire.param("include"), "type"));
    assert_int_equal(p.wire.timeout_ms, 246);
    assert_channel_one(p.result.value().metadata(), "3");
    assert_string_equal(dump(p.result.value().metadata()).c_str(),
                        p.c_dump.c_str());
}

static SetChannelMetadataOptions full_set()
{
    SetChannelMetadataOptions o;
    o.channel     = "ch-2";
    o.name        = "N-ame";
    o.description = "D-esc";
    o.type        = "T-ype";
    o.status      = "S-tat";
    o.custom      = "{\"raw\":{\"deep\":true}}";
    o.include     = AppContextInclude::Custom | AppContextInclude::Status;
    o.if_match    = "etag-7";
    o.timeout_ms  = 864;
    return o;
}

static void set_wire_all_fields_and_result(void** state)
{
    (void)state;
    const SetChannelMetadataOptions o = full_set();
    Pair<SetChannelMetadataResult>  p = run_pair<SetChannelMetadataResult>(
        one_reply(channel_obj("4")),
        [&o](Client& c) { return c.set_channel_metadata(o); },
        [&o](pubnub_context_t* ctx) {
            pubnub_set_channel_metadata_opts_t c =
                pubnub_set_channel_metadata_opts_t();
            c.channel     = "ch-2";
            c.name        = "N-ame";
            c.description = "D-esc";
            c.type        = "T-ype";
            c.status      = "S-tat";
            c.custom      = "{\"raw\":{\"deep\":true}}";
            c.include     = o.include;
            c.if_match    = "etag-7";
            c.timeout_ms  = 864;
            return pubnub_set_channel_metadata(ctx, &c);
        },
        [](pubnub_future_t f) {
            return dump_c(pubnub_set_channel_metadata_result(f));
        });
    assert_int_equal(p.wire.method, PUBNUB_HTTP_PATCH);
    assert_true(contains(p.wire.path, "channels/ch-2"));
    assert_true(contains(p.wire.body, "\"name\":\"N-ame\""));
    assert_true(contains(p.wire.body, "\"description\":\"D-esc\""));
    assert_true(contains(p.wire.body, "\"type\":\"T-ype\""));
    assert_true(contains(p.wire.body, "\"status\":\"S-tat\""));
    assert_true(contains(p.wire.body, "\"custom\":{\"raw\":{\"deep\":true}}"));
    assert_true(p.wire.has_header("If-Match"));
    assert_int_equal(p.wire.timeout_ms, 864);
    assert_channel_one(p.result.value().metadata(), "4");
    assert_string_equal(dump(p.result.value().metadata()).c_str(),
                        p.c_dump.c_str());
}

static void set_json_custom_matches_a_c_tree(void** state)
{
    (void)state;
    const Json custom{
        {"a", Json::array({1, 2})},
        {"b", "text"             }
    };
    SetChannelMetadataOptions o;
    o.channel      = "ch-3";
    o.description  = "J";
    o.custom_value = &custom;

    ParityRig rig;
    set_reply(rig, 200, one_reply(channel_obj("5")));
    assert_true(rig.wrapper.set_channel_metadata(o).await().ok());

    pubnub::Result<pubnub::detail::JsonTree> tree =
        custom.to_tree(pubnub_serialization(rig.c.native_handle()));
    assert_true(tree.ok());
    pubnub_set_channel_metadata_opts_t c = pubnub_set_channel_metadata_opts_t();
    c.channel                            = "ch-3";
    c.description                        = "J";
    c.custom_value = tree.value().release(); /* C owns it now */
    c.include      = PUBNUB_APP_CONTEXT_INCLUDE_CUSTOM;
    assert_int_equal(c_code(pubnub_set_channel_metadata(rig.c.native_handle(), &c)),
                     PUBNUB_OK);

    MockRequestRecord w;
    MockRequestRecord cr;
    rig.expect_one_request_each(&w, &cr);
    assert_same_wire(w, cr);
    assert_true(contains(w.body, "\"custom\":{\"a\":[1,2],\"b\":\"text\"}"));
}

static void set_clear_marker_sends_nulls(void** state)
{
    (void)state;
    SetChannelMetadataOptions o;
    o.channel                        = "ch-4";
    o.name                           = pubnub::clear_value();
    o.description                    = pubnub::clear_value();
    o.type                           = pubnub::clear_value();
    o.status                         = pubnub::clear_value();
    o.custom                         = pubnub::clear_value();
    Pair<SetChannelMetadataResult> p = run_pair<SetChannelMetadataResult>(
        one_reply(channel_obj("6")),
        [&o](Client& c) { return c.set_channel_metadata(o); },
        [](pubnub_context_t* ctx) {
            pubnub_set_channel_metadata_opts_t c =
                pubnub_set_channel_metadata_opts_t();
            c.channel     = "ch-4";
            c.name        = PUBNUB_CLEAR_VALUE;
            c.description = PUBNUB_CLEAR_VALUE;
            c.type        = PUBNUB_CLEAR_VALUE;
            c.status      = PUBNUB_CLEAR_VALUE;
            c.custom      = PUBNUB_CLEAR_VALUE;
            c.include     = PUBNUB_APP_CONTEXT_INCLUDE_CUSTOM;
            return pubnub_set_channel_metadata(ctx, &c);
        },
        [](pubnub_future_t f) {
            return dump_c(pubnub_set_channel_metadata_result(f));
        });
    assert_true(contains(p.wire.body, "\"name\":null"));
    assert_true(contains(p.wire.body, "\"description\":null"));
    assert_true(contains(p.wire.body, "\"type\":null"));
    assert_true(contains(p.wire.body, "\"status\":null"));
    assert_true(contains(p.wire.body, "\"custom\":null"));
}

static void embedded_nul_and_empty_text_follow_c(void** state)
{
    (void)state;
    const char                embedded[] = {'a', 'b', '\0', 'z', 'z'};
    SetChannelMetadataOptions o;
    o.channel                        = "ch-5";
    o.name                           = "";
    o.description                    = StringView(embedded, sizeof embedded);
    Pair<SetChannelMetadataResult> p = run_pair<SetChannelMetadataResult>(
        one_reply(channel_obj("7")),
        [&o](Client& c) { return c.set_channel_metadata(o); },
        [](pubnub_context_t* ctx) {
            pubnub_set_channel_metadata_opts_t c =
                pubnub_set_channel_metadata_opts_t();
            c.channel     = "ch-5";
            c.name        = "";
            c.description = "ab";
            c.include     = PUBNUB_APP_CONTEXT_INCLUDE_CUSTOM;
            return pubnub_set_channel_metadata(ctx, &c);
        },
        [](pubnub_future_t f) {
            return dump_c(pubnub_set_channel_metadata_result(f));
        });
    assert_true(contains(p.wire.body, "\"name\":\"\""));
    assert_true(contains(p.wire.body, "\"description\":\"ab\""));
    assert_false(contains(p.wire.body, "zz"));
    assert_false(contains(p.wire.body, "\"type\""));
}

static void remove_wire_and_result(void** state)
{
    (void)state;
    RemoveChannelMetadataOptions o;
    o.channel                           = "ch-6";
    o.timeout_ms                        = 321;
    Pair<RemoveChannelMetadataResult> p = run_pair<RemoveChannelMetadataResult>(
        "{\"status\":200,\"data\":null}",
        [&o](Client& c) { return c.remove_channel_metadata(o); },
        [](pubnub_context_t* ctx) {
            pubnub_remove_channel_metadata_opts_t c =
                pubnub_remove_channel_metadata_opts_t();
            c.channel    = "ch-6";
            c.timeout_ms = 321;
            return pubnub_remove_channel_metadata(ctx, &c);
        },
        [](pubnub_future_t) { return std::string(); });
    assert_int_equal(p.wire.method, PUBNUB_HTTP_DELETE);
    assert_true(contains(p.wire.path, "channels/ch-6"));
    assert_int_equal(p.wire.timeout_ms, 321);
}

/* ---- rejections: the same inputs C rejects, with the same code and no send ---- */

struct Case {
    const char* name;
    StringView  channel;
    bool        with_both_custom;
};

static std::vector<Case> rejected_cases()
{
    std::vector<Case> out;
    out.push_back({"null channel", StringView(), false});
    out.push_back({"empty channel", StringView(""), false});
    out.push_back({"channel starting with NUL", StringView("\0x", 2), false});
    return out;
}

static void rejected_channel_matches_c_and_sends_nothing(void** state)
{
    (void)state;
    AcFixture wfx;
    Client    w = wfx.make();
    AcFixture cfx;
    Client    cc = cfx.make();
    for (const Case& k : rejected_cases()) {
        const char*               chan = k.channel.data();
        GetChannelMetadataOptions g;
        g.channel = k.channel;
        assert_int_equal(code_of(w.get_channel_metadata(g).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        pubnub_get_channel_metadata_opts_t cg =
            pubnub_get_channel_metadata_opts_t();
        cg.channel = chan;
        assert_int_equal(
            c_code(pubnub_get_channel_metadata(cc.native_handle(), &cg)),
            PUBNUB_ERR_INVALID_ARGUMENT);

        SetChannelMetadataOptions s;
        s.channel = k.channel;
        assert_int_equal(code_of(w.set_channel_metadata(s).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        pubnub_set_channel_metadata_opts_t cs =
            pubnub_set_channel_metadata_opts_t();
        cs.channel = chan;
        assert_int_equal(
            c_code(pubnub_set_channel_metadata(cc.native_handle(), &cs)),
            PUBNUB_ERR_INVALID_ARGUMENT);

        RemoveChannelMetadataOptions r;
        r.channel = k.channel;
        assert_int_equal(code_of(w.remove_channel_metadata(r).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        pubnub_remove_channel_metadata_opts_t cr =
            pubnub_remove_channel_metadata_opts_t();
        cr.channel = chan;
        assert_int_equal(
            c_code(pubnub_remove_channel_metadata(cc.native_handle(), &cr)),
            PUBNUB_ERR_INVALID_ARGUMENT);
    }
    /* Both custom forms with a good channel. */
    const Json custom{
        {"a", 1}
    };
    SetChannelMetadataOptions both;
    both.channel      = "ch";
    both.custom       = "{}";
    both.custom_value = &custom;
    assert_int_equal(code_of(w.set_channel_metadata(both).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(wfx.state.sends.load(), 0);
    assert_int_equal(cfx.state.sends.load(), 0);
}

static void what_c_forwards_is_not_rejected(void** state)
{
    (void)state;
    /* A channel that merely contains odd characters is encoded and sent, as in C. */
    ParityRig rig;
    set_reply(rig, 200, one_reply(channel_obj("1")));
    GetChannelMetadataOptions g;
    g.channel = "a b/c?d";
    assert_true(rig.wrapper.get_channel_metadata(g).await().ok());
    pubnub_get_channel_metadata_opts_t c = pubnub_get_channel_metadata_opts_t();
    c.channel                            = "a b/c?d";
    c.include                            = PUBNUB_APP_CONTEXT_INCLUDE_CUSTOM;
    assert_int_equal(c_code(pubnub_get_channel_metadata(rig.c.native_handle(), &c)),
                     PUBNUB_OK);
    MockRequestRecord w;
    MockRequestRecord cr;
    rig.expect_one_request_each(&w, &cr);
    assert_same_wire(w, cr);
    assert_false(contains(w.path, "a b"));
}

/* ---- failing and malformed replies ---- */

static void malformed_replies_read_like_c(void** state)
{
    (void)state;

    struct Reply {
        const char*  body;
        int          http;
        pubnub_res_t code;
        const char*  id;
    };

    const Reply replies[] = {
        {"{}",                        200, PUBNUB_OK,         "" },
        {"{\"data\":{\"id\":\"q\"}}", 200, PUBNUB_OK,         "q"},
        {"{\"data\":{\"id\":false}}", 200, PUBNUB_OK,         "" },
        {"{\"data\":\"text\"}",       200, PUBNUB_OK,         "" },
        {"[]",                        200, PUBNUB_ERR_SERVER, "" },
        {"",                          200, PUBNUB_ERR_SERVER, "" },
        {"{\"data\":{\"id\":\"q\"}}", 500, PUBNUB_ERR_SERVER, "" },
    };
    for (const Reply& r : replies) {
        ParityRig rig;
        set_reply(rig, r.http, r.body);
        GetChannelMetadataOptions g;
        g.channel = "c";
        Result<GetChannelMetadataResult> got =
            rig.wrapper.get_channel_metadata(g).await();
        pubnub_get_channel_metadata_opts_t c =
            pubnub_get_channel_metadata_opts_t();
        c.channel = "c";
        const pubnub_future_t f =
            pubnub_get_channel_metadata(rig.c.native_handle(), &c);
        const pubnub_res_t c_res = pubnub_await(f);
        std::string        c_id;
        if (c_res == PUBNUB_OK) {
            c_id = view_text(pubnub_get_channel_metadata_result(f).id);
        }
        pubnub_future_release(f);
        assert_int_equal(code_of(got), r.code);
        assert_int_equal(c_res, r.code);
        if (r.code == PUBNUB_OK) {
            assert_string_equal(got.value().metadata().id.c_str(), r.id);
            assert_string_equal(c_id.c_str(), r.id);
        }
    }
}

static void server_error_fills_the_error_for_all_four_calls(void** state)
{
    (void)state;
    AcFixture fx;
    set_reply(fx, 403, kForbiddenReply);
    Client                    client = fx.make();
    GetChannelMetadataOptions g;
    g.channel = "c";
    SetChannelMetadataOptions s;
    s.channel = "c";
    RemoveChannelMetadataOptions r;
    r.channel = "c";
    Result<GetAllChannelMetadataResult> a =
        client.get_all_channel_metadata(GetAllChannelMetadataOptions()).await();
    assert_int_equal(code_of(a), PUBNUB_ERR_SERVER);
    assert_int_equal(a.error().http_status(), 403);
    assert_true(std::strstr(a.error().message(), "Forbidden") != nullptr);
    assert_int_equal(code_of(client.get_channel_metadata(g).await()),
                     PUBNUB_ERR_SERVER);
    assert_int_equal(code_of(client.set_channel_metadata(s).await()),
                     PUBNUB_ERR_SERVER);
    assert_int_equal(code_of(client.remove_channel_metadata(r).await()),
                     PUBNUB_ERR_SERVER);
}

/* ---- slots, queue, moved-from ---- */

static void queue_full_returns_an_immediate_error_future(void** state)
{
    (void)state;
    {
        AcFixture fx;
        Client    client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.get_all_channel_metadata(GetAllChannelMetadataOptions());
        });
    }
    {
        AcFixture fx;
        Client    client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            GetChannelMetadataOptions o;
            o.channel = "c";
            return client.get_channel_metadata(o);
        });
    }
    {
        AcFixture fx;
        Client    client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            SetChannelMetadataOptions o;
            o.channel = "c";
            o.name    = "n";
            return client.set_channel_metadata(o);
        });
    }
    {
        AcFixture fx;
        Client    client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            RemoveChannelMetadataOptions o;
            o.channel = "c";
            return client.remove_channel_metadata(o);
        });
    }
}

static void rejected_input_does_not_leak_a_future_slot(void** state)
{
    (void)state;
    AcFixture fx;
    Client    client = fx.make();
    auto      issue  = [&client] {
        GetChannelMetadataOptions o;
        o.channel = "c";
        return client.get_channel_metadata(o);
    };
    const int before = measure_capacity(fx.state, issue);
    assert_true(before > 0);
    const int sends_before = fx.state.sends.load();
    for (int round = 0; round < before + 2; ++round) {
        for (const Case& k : rejected_cases()) {
            SetChannelMetadataOptions o;
            o.channel = k.channel;
            assert_int_equal(code_of(client.set_channel_metadata(o).await()),
                             PUBNUB_ERR_INVALID_ARGUMENT);
        }
    }
    assert_int_equal(fx.state.sends.load(), sends_before);
    assert_int_equal(measure_capacity(fx.state, issue), before);
}

static void moved_from_client_gives_an_error_future(void** state)
{
    (void)state;
    AcFixture                 fx;
    Client                    client = fx.make();
    Client                    moved(std::move(client));
    GetChannelMetadataOptions g;
    g.channel = "c";
    SetChannelMetadataOptions s;
    s.channel = "c";
    RemoveChannelMetadataOptions r;
    r.channel = "c";
    // NOLINTBEGIN(clang-analyzer-cplusplus.Move): moved-from contract
    assert_int_equal(
        code_of(client.get_all_channel_metadata(GetAllChannelMetadataOptions()).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.get_channel_metadata(g).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.set_channel_metadata(s).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.remove_channel_metadata(r).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    /* NOT_INITIALIZED wins over INVALID_ARGUMENT. */
    assert_int_equal(
        code_of(client.get_channel_metadata(GetChannelMetadataOptions()).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    // NOLINTEND(clang-analyzer-cplusplus.Move)
    assert_int_equal(fx.state.sends.load(), 0);
    assert_true(moved.get_channel_metadata(g).await().ok());
}

/* ---- result lifetime ---- */

static GetAllChannelMetadataResult list_temporary()
{
    AcFixture fx;
    set_reply(fx, 200, page_reply(channel_obj("1"), channel_obj("2")));
    Client client = fx.make();
    return client.get_all_channel_metadata(GetAllChannelMetadataOptions())
        .await()
        .take();
}

static void result_is_copied_before_the_slot_is_reused(void** state)
{
    (void)state;
    AcFixture fx;
    set_reply(fx, 200, page_reply(channel_obj("1"), channel_obj("2")));
    Client client = fx.make();

    pubnub::Future<GetAllChannelMetadataResult> first =
        client.get_all_channel_metadata(GetAllChannelMetadataOptions());
    const std::uint32_t                 slot = first.native_handle().slot_id;
    Result<GetAllChannelMetadataResult> a    = std::move(first).await();
    assert_true(a.ok());
    set_reply(fx, 200, page_reply(channel_obj("3"), channel_obj("4")));
    pubnub::Future<GetAllChannelMetadataResult> second =
        client.get_all_channel_metadata(GetAllChannelMetadataOptions());
    assert_int_equal(second.native_handle().slot_id, slot);
    Result<GetAllChannelMetadataResult> b = std::move(second).await();
    assert_true(b.ok());
    assert_channel_one(b.value().channel(0), "3");
    assert_channel_one(a.value().channel(0), "1");
    assert_channel_one(a.value().channel(1), "2");
}

struct ChannelThenProbe {
    std::mutex              mu;
    std::condition_variable cv;
    int                     calls = 0;
    pubnub_res_t            code  = PUBNUB_OK;
    std::string             id;

    void record(const Result<GetChannelMetadataResult>& r)
    {
        std::lock_guard<std::mutex> lock(mu);
        ++calls;
        code = code_of(r);
        if (r.ok()) {
            id = r.value().metadata().id;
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
    AcFixture        fx;
    ChannelThenProbe probe;
    set_reply(fx, 200, one_reply(channel_obj("9")));
    GetChannelMetadataOptions g;
    g.channel = "c";
    {
        Client client = fx.make();
        assert_true(client.get_channel_metadata(g)
                        .then([&probe](Result<GetChannelMetadataResult> r) {
                            probe.record(r);
                        })
                        .ok());
        assert_true(probe.wait_calls(1));
        assert_true(client.get_channel_metadata(g).await().ok());
    }
    assert_int_equal(probe.calls, 1);
    assert_int_equal(probe.code, PUBNUB_OK);
    assert_string_equal(probe.id.c_str(), "c-9");
}

static void accessors_on_temporaries_return_owned_values(void** state)
{
    (void)state;
    /* Under cpp-asan a const-reference accessor on these temporaries is a use-after-free. */
    const std::string second = list_temporary().channel(1).name;
    assert_string_equal(second.c_str(), "cname2");
    assert_string_equal(list_temporary().channel(99).name.c_str(), "");
    assert_string_equal(list_temporary().page().prev.c_str(), "PREV-C");
    std::string all;
    for (const pubnub::ChannelMetadata& each : list_temporary().channels()) {
        all += each.id + ";";
    }
    assert_string_equal(all.c_str(), "c-1;c-2;");

    const GetAllChannelMetadataResult r = list_temporary();
    static_assert(std::is_reference<decltype(r.channel(0))>::value,
                  "lvalue form is a reference");
    static_assert(!std::is_reference<decltype(list_temporary().channel(0))>::value,
                  "rvalue form is a value");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(get_all_wire_and_result),
        cmocka_unit_test(get_all_defaults_send_no_optional_parameter),
        cmocka_unit_test(get_wire_and_result),
        cmocka_unit_test(set_wire_all_fields_and_result),
        cmocka_unit_test(set_json_custom_matches_a_c_tree),
        cmocka_unit_test(set_clear_marker_sends_nulls),
        cmocka_unit_test(embedded_nul_and_empty_text_follow_c),
        cmocka_unit_test(remove_wire_and_result),
        cmocka_unit_test(rejected_channel_matches_c_and_sends_nothing),
        cmocka_unit_test(what_c_forwards_is_not_rejected),
        cmocka_unit_test(malformed_replies_read_like_c),
        cmocka_unit_test(server_error_fills_the_error_for_all_four_calls),
        cmocka_unit_test(queue_full_returns_an_immediate_error_future),
        cmocka_unit_test(rejected_input_does_not_leak_a_future_slot),
        cmocka_unit_test(moved_from_client_gives_an_error_future),
        cmocka_unit_test(result_is_copied_before_the_slot_is_reused),
        cmocka_unit_test(then_delivers_once_with_a_copied_result),
        cmocka_unit_test(accessors_on_temporaries_return_owned_values),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
