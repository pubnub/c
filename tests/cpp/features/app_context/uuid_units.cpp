/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::get_all_uuid_metadata / get_uuid_metadata / set_uuid_metadata /
 * remove_uuid_metadata through the real SDK on the mock transport, with wire
 * parity against the direct C call on a second context and result parity
 * against the C accessors (see publish_units.cpp for the approach). Literal
 * values are asserted as well, so a test cannot pass by comparing a wrong value
 * with itself. Ownership of custom_value is covered in ownership_units.cpp.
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
using pubnub::GetAllUuidMetadataOptions;
using pubnub::GetAllUuidMetadataResult;
using pubnub::GetUuidMetadataOptions;
using pubnub::GetUuidMetadataResult;
using pubnub::Json;
using pubnub::RemoveUuidMetadataOptions;
using pubnub::RemoveUuidMetadataResult;
using pubnub::Result;
using pubnub::SetUuidMetadataOptions;
using pubnub::SetUuidMetadataResult;
using pubnub::StringView;

static bool contains(const std::string& text, const char* part)
{
    return text.find(part) != std::string::npos;
}

static void assert_uuid_one(const pubnub::UuidMetadata& u, const char* n)
{
    const std::string s(n);
    assert_string_equal(u.id.c_str(), ("u-" + s).c_str());
    assert_string_equal(u.name.c_str(), ("name" + s).c_str());
    assert_string_equal(u.external_id.c_str(), ("ext" + s).c_str());
    assert_string_equal(u.profile_url.c_str(), ("http://p/" + s).c_str());
    assert_string_equal(u.email.c_str(), (s + "@mail.x").c_str());
    assert_string_equal(u.type.c_str(), ("utype" + s).c_str());
    assert_string_equal(u.status.c_str(), ("ustat" + s).c_str());
    assert_string_equal(u.updated.c_str(),
                        ("2024-01-0" + s + "T03:04:05Z").c_str());
    assert_string_equal(u.etag.c_str(), ("uetag" + s).c_str());
    assert_true(u.custom
                == (Json{
                    {"k", "v" + s     },
                    {"n", std::atoi(n)}
    }));
}

/* ---- get_all ---- */

static void get_all_wire_and_result(void** state)
{
    (void)state;
    GetAllUuidMetadataOptions o;
    o.include    = AppContextInclude::Custom | AppContextInclude::Type
                 | AppContextInclude::TotalCount;
    o.limit      = 25;
    o.start      = "cur-start";
    o.end        = "cur-end";
    o.filter     = "name like 'a*'";
    o.sort       = "name:asc";
    o.timeout_ms = 4321;

    Pair<GetAllUuidMetadataResult> p = run_pair<GetAllUuidMetadataResult>(
        page_reply(uuid_obj("1"), uuid_obj("2")),
        [&o](Client& c) { return c.get_all_uuid_metadata(o); },
        [&o](pubnub_context_t* ctx) {
            pubnub_get_all_uuid_metadata_opts_t c =
                pubnub_get_all_uuid_metadata_opts_t();
            c.include    = o.include;
            c.limit      = o.limit;
            c.start      = "cur-start";
            c.end        = "cur-end";
            c.filter     = "name like 'a*'";
            c.sort       = "name:asc";
            c.timeout_ms = 4321;
            return pubnub_get_all_uuid_metadata(ctx, &c);
        },
        [](pubnub_future_t f) {
            const pubnub_app_context_page_t page =
                pubnub_get_all_uuid_metadata_result(f);
            std::string out = dump_c(page);
            for (std::uint32_t i = 0; i < page.count; ++i) {
                out += "#"
                     + dump_c(pubnub_get_all_uuid_metadata_result_uuid_at(f, i));
            }
            return out;
        });

    assert_int_equal(p.wire.method, PUBNUB_HTTP_GET);
    assert_true(contains(p.wire.path, "/uuids"));
    assert_string_equal(p.wire.param("limit").c_str(), "25");
    assert_string_equal(p.wire.param("start").c_str(), "cur-start");
    assert_string_equal(p.wire.param("end").c_str(), "cur-end");
    assert_true(p.wire.has_param("filter"));
    assert_string_equal(p.wire.param("sort").c_str(), "name%3Aasc");
    assert_string_equal(p.wire.param("count").c_str(), "true");
    assert_true(contains(p.wire.param("include"), "custom"));
    assert_true(contains(p.wire.param("include"), "type"));
    assert_int_equal(p.wire.timeout_ms, 4321);

    const GetAllUuidMetadataResult& r = p.result.value();
    assert_int_equal(r.page().total_count, 42);
    assert_string_equal(r.page().next.c_str(), "NEXT-C");
    assert_string_equal(r.page().prev.c_str(), "PREV-C");
    assert_int_equal(r.page().count, 2);
    assert_int_equal(r.uuid_count(), 2);
    assert_uuid_one(r.uuid(0), "1");
    assert_uuid_one(r.uuid(1), "2");
    assert_string_equal(r.uuid(2).id.c_str(), "");
    std::string wrapper_dump = dump(r.page());
    for (const pubnub::UuidMetadata& u : r.uuids()) {
        wrapper_dump += "#" + dump(u);
    }
    assert_string_equal(wrapper_dump.c_str(), p.c_dump.c_str());
}

static void get_all_defaults_send_no_optional_parameter(void** state)
{
    (void)state;
    Pair<GetAllUuidMetadataResult> p = run_pair<GetAllUuidMetadataResult>(
        page_reply(uuid_obj("1"), uuid_obj("2")),
        [](Client& c) {
            return c.get_all_uuid_metadata(GetAllUuidMetadataOptions());
        },
        [](pubnub_context_t* ctx) {
            pubnub_get_all_uuid_metadata_opts_t c =
                pubnub_get_all_uuid_metadata_opts_t();
            return pubnub_get_all_uuid_metadata(ctx, &c);
        },
        [](pubnub_future_t f) {
            return dump_c(pubnub_get_all_uuid_metadata_result(f));
        });
    /* Only the SDK's own parameters remain: nothing optional is sent for a zero option. */
    assert_false(p.wire.has_param("include"));
    assert_false(p.wire.has_param("limit"));
    assert_false(p.wire.has_param("start"));
    assert_false(p.wire.has_param("end"));
    assert_false(p.wire.has_param("filter"));
    assert_false(p.wire.has_param("sort"));
    assert_false(p.wire.has_param("count"));
}

/* ---- get ---- */

static void get_wire_and_result(void** state)
{
    (void)state;
    GetUuidMetadataOptions o;
    o.uuid       = "uu-1";
    o.include    = AppContextInclude::Custom | AppContextInclude::Status;
    o.timeout_ms = 777;
    Pair<GetUuidMetadataResult> p = run_pair<GetUuidMetadataResult>(
        one_reply(uuid_obj("3")),
        [&o](Client& c) { return c.get_uuid_metadata(o); },
        [&o](pubnub_context_t* ctx) {
            pubnub_get_uuid_metadata_opts_t c = pubnub_get_uuid_metadata_opts_t();
            c.uuid       = "uu-1";
            c.include    = o.include;
            c.timeout_ms = 777;
            return pubnub_get_uuid_metadata(ctx, &c);
        },
        [](pubnub_future_t f) {
            return dump_c(pubnub_get_uuid_metadata_result(f));
        });
    assert_true(contains(p.wire.path, "uuids/uu-1"));
    assert_true(contains(p.wire.param("include"), "status"));
    assert_int_equal(p.wire.timeout_ms, 777);
    assert_uuid_one(p.result.value().metadata(), "3");
    assert_string_equal(dump(p.result.value().metadata()).c_str(),
                        p.c_dump.c_str());
}

static void get_without_uuid_uses_the_context_user(void** state)
{
    (void)state;
    Pair<GetUuidMetadataResult> p = run_pair<GetUuidMetadataResult>(
        one_reply(uuid_obj("4")),
        [](Client& c) { return c.get_uuid_metadata(GetUuidMetadataOptions()); },
        [](pubnub_context_t* ctx) {
            pubnub_get_uuid_metadata_opts_t c = pubnub_get_uuid_metadata_opts_t();
            c.include = PUBNUB_APP_CONTEXT_INCLUDE_CUSTOM;
            return pubnub_get_uuid_metadata(ctx, &c);
        },
        [](pubnub_future_t f) {
            return dump_c(pubnub_get_uuid_metadata_result(f));
        });
    assert_true(contains(p.wire.path, "uuids/cpp-test-user"));
    /* The default include of the option struct is the C default: custom. */
    assert_string_equal(p.wire.param("include").c_str(), "custom");
}

/* ---- set ---- */

static SetUuidMetadataOptions full_set()
{
    SetUuidMetadataOptions o;
    o.uuid        = "uu-2";
    o.name        = "N-ame";
    o.external_id = "E-xt";
    o.profile_url = "http://pr/o";
    o.email       = "m@a.il";
    o.type        = "T-ype";
    o.status      = "S-tat";
    o.custom      = "{\"raw\":[1,2]}";
    o.include     = AppContextInclude::Custom | AppContextInclude::Type;
    o.if_match    = "etag-42";
    o.timeout_ms  = 999;
    return o;
}

static pubnub_set_uuid_metadata_opts_t full_set_c()
{
    pubnub_set_uuid_metadata_opts_t c = pubnub_set_uuid_metadata_opts_t();
    c.uuid                            = "uu-2";
    c.name                            = "N-ame";
    c.external_id                     = "E-xt";
    c.profile_url                     = "http://pr/o";
    c.email                           = "m@a.il";
    c.type                            = "T-ype";
    c.status                          = "S-tat";
    c.custom                          = "{\"raw\":[1,2]}";
    c.include = PUBNUB_APP_CONTEXT_INCLUDE_CUSTOM | PUBNUB_APP_CONTEXT_INCLUDE_TYPE;
    c.if_match   = "etag-42";
    c.timeout_ms = 999;
    return c;
}

static void set_wire_all_fields_and_result(void** state)
{
    (void)state;
    const SetUuidMetadataOptions o = full_set();
    Pair<SetUuidMetadataResult>  p = run_pair<SetUuidMetadataResult>(
        one_reply(uuid_obj("5")),
        [&o](Client& c) { return c.set_uuid_metadata(o); },
        [](pubnub_context_t* ctx) {
            const pubnub_set_uuid_metadata_opts_t c = full_set_c();
            return pubnub_set_uuid_metadata(ctx, &c);
        },
        [](pubnub_future_t f) {
            return dump_c(pubnub_set_uuid_metadata_result(f));
        });
    assert_int_equal(p.wire.method, PUBNUB_HTTP_PATCH);
    assert_true(contains(p.wire.path, "uuids/uu-2"));
    assert_true(contains(p.wire.body, "\"name\":\"N-ame\""));
    assert_true(contains(p.wire.body, "\"externalId\":\"E-xt\""));
    assert_true(contains(p.wire.body, "\"profileUrl\":\"http://pr/o\""));
    assert_true(contains(p.wire.body, "\"email\":\"m@a.il\""));
    assert_true(contains(p.wire.body, "\"type\":\"T-ype\""));
    assert_true(contains(p.wire.body, "\"status\":\"S-tat\""));
    assert_true(contains(p.wire.body, "\"custom\":{\"raw\":[1,2]}"));
    assert_true(p.wire.has_header("If-Match"));
    assert_int_equal(p.wire.timeout_ms, 999);
    assert_uuid_one(p.result.value().metadata(), "5");
    assert_string_equal(dump(p.result.value().metadata()).c_str(),
                        p.c_dump.c_str());
}

static void set_json_custom_matches_a_c_tree(void** state)
{
    (void)state;
    const Json custom{
        {"a", 1                       },
        {"b", Json::array({"x", true})}
    };
    SetUuidMetadataOptions o;
    o.uuid         = "uu-3";
    o.name         = "J";
    o.custom_value = &custom;

    ParityRig rig;
    set_reply(rig, 200, one_reply(uuid_obj("6")));
    assert_true(rig.wrapper.set_uuid_metadata(o).await().ok());

    pubnub::Result<pubnub::detail::JsonTree> tree =
        custom.to_tree(pubnub_serialization(rig.c.native_handle()));
    assert_true(tree.ok());
    pubnub_set_uuid_metadata_opts_t c = pubnub_set_uuid_metadata_opts_t();
    c.uuid                            = "uu-3";
    c.name                            = "J";
    c.custom_value = tree.value().release(); /* C owns it now */
    c.include      = PUBNUB_APP_CONTEXT_INCLUDE_CUSTOM;
    assert_int_equal(c_code(pubnub_set_uuid_metadata(rig.c.native_handle(), &c)),
                     PUBNUB_OK);

    MockRequestRecord w;
    MockRequestRecord cr;
    rig.expect_one_request_each(&w, &cr);
    assert_same_wire(w, cr);
    assert_true(contains(w.body, "\"custom\":{\"a\":1,\"b\":[\"x\",true]}"));
}

static void set_clear_marker_sends_nulls(void** state)
{
    (void)state;
    SetUuidMetadataOptions o;
    o.uuid        = "uu-4";
    o.name        = pubnub::clear_value();
    o.external_id = pubnub::clear_value();
    o.profile_url = pubnub::clear_value();
    o.email       = pubnub::clear_value();
    o.type        = pubnub::clear_value();
    o.status      = pubnub::clear_value();
    o.custom      = pubnub::clear_value();
    /* A view built from the marker pointer alone (size 0) is the sentinel as well. */
    SetUuidMetadataOptions bare = o;
    bare.name                   = StringView(pubnub::clear_value_marker());

    Pair<SetUuidMetadataResult> p = run_pair<SetUuidMetadataResult>(
        one_reply(uuid_obj("7")),
        [&o](Client& c) { return c.set_uuid_metadata(o); },
        [](pubnub_context_t* ctx) {
            pubnub_set_uuid_metadata_opts_t c = pubnub_set_uuid_metadata_opts_t();
            c.uuid        = "uu-4";
            c.name        = PUBNUB_CLEAR_VALUE;
            c.external_id = PUBNUB_CLEAR_VALUE;
            c.profile_url = PUBNUB_CLEAR_VALUE;
            c.email       = PUBNUB_CLEAR_VALUE;
            c.type        = PUBNUB_CLEAR_VALUE;
            c.status      = PUBNUB_CLEAR_VALUE;
            c.custom      = PUBNUB_CLEAR_VALUE;
            c.include     = PUBNUB_APP_CONTEXT_INCLUDE_CUSTOM;
            return pubnub_set_uuid_metadata(ctx, &c);
        },
        [](pubnub_future_t f) {
            return dump_c(pubnub_set_uuid_metadata_result(f));
        });
    assert_true(contains(p.wire.body, "\"name\":null"));
    assert_true(contains(p.wire.body, "\"externalId\":null"));
    assert_true(contains(p.wire.body, "\"profileUrl\":null"));
    assert_true(contains(p.wire.body, "\"email\":null"));
    assert_true(contains(p.wire.body, "\"type\":null"));
    assert_true(contains(p.wire.body, "\"status\":null"));
    assert_true(contains(p.wire.body, "\"custom\":null"));

    AcFixture fx;
    Client    client = fx.make();
    assert_true(client.set_uuid_metadata(bare).await().ok());
    assert_true(contains(fx.state.request_at(0).body, "\"name\":null"));
}

static void set_empty_text_differs_from_null_and_nul_cuts_like_c(void** state)
{
    (void)state;
    const char             embedded[] = {'a', 'b', 'c', '\0', 'd', 'e', 'f'};
    SetUuidMetadataOptions o;
    o.uuid = "uu-5";
    o.name = ""; /* empty, not null: sent as "" */
    o.email = StringView(embedded, sizeof embedded); /* C string: cut at the NUL */
    Pair<SetUuidMetadataResult> p = run_pair<SetUuidMetadataResult>(
        one_reply(uuid_obj("8")),
        [&o](Client& c) { return c.set_uuid_metadata(o); },
        [](pubnub_context_t* ctx) {
            pubnub_set_uuid_metadata_opts_t c = pubnub_set_uuid_metadata_opts_t();
            c.uuid    = "uu-5";
            c.name    = "";
            c.email   = "abc";
            c.include = PUBNUB_APP_CONTEXT_INCLUDE_CUSTOM;
            return pubnub_set_uuid_metadata(ctx, &c);
        },
        [](pubnub_future_t f) {
            return dump_c(pubnub_set_uuid_metadata_result(f));
        });
    assert_true(contains(p.wire.body, "\"name\":\"\""));
    assert_true(contains(p.wire.body, "\"email\":\"abc\""));
    assert_false(contains(p.wire.body, "def"));
    assert_false(contains(p.wire.body, "externalId"));
}

static void set_both_custom_forms_are_rejected_like_c(void** state)
{
    (void)state;
    const Json custom{
        {"a", 1}
    };
    SetUuidMetadataOptions o;
    o.uuid         = "uu-6";
    o.custom       = "{\"a\":1}";
    o.custom_value = &custom;

    FeatureFixture wfx;
    Client         wrapper = wfx.make();
    FeatureFixture cfx;
    Client         c = cfx.make();
    assert_int_equal(code_of(wrapper.set_uuid_metadata(o).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    pubnub::Result<pubnub::detail::JsonTree> tree =
        custom.to_tree(pubnub_serialization(c.native_handle()));
    pubnub_set_uuid_metadata_opts_t cc = pubnub_set_uuid_metadata_opts_t();
    cc.uuid                            = "uu-6";
    cc.custom                          = "{\"a\":1}";
    cc.custom_value                    = tree.value().release();
    assert_int_equal(c_code(pubnub_set_uuid_metadata(c.native_handle(), &cc)),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(wfx.state.sends.load(), 0);
    assert_int_equal(cfx.state.sends.load(), 0);
}

/* ---- remove ---- */

static void remove_wire_and_result(void** state)
{
    (void)state;
    RemoveUuidMetadataOptions o;
    o.uuid                           = "uu-7";
    o.timeout_ms                     = 555;
    Pair<RemoveUuidMetadataResult> p = run_pair<RemoveUuidMetadataResult>(
        "{\"status\":200,\"data\":null}",
        [&o](Client& c) { return c.remove_uuid_metadata(o); },
        [](pubnub_context_t* ctx) {
            pubnub_remove_uuid_metadata_opts_t c =
                pubnub_remove_uuid_metadata_opts_t();
            c.uuid       = "uu-7";
            c.timeout_ms = 555;
            return pubnub_remove_uuid_metadata(ctx, &c);
        },
        [](pubnub_future_t) { return std::string(); });
    assert_int_equal(p.wire.method, PUBNUB_HTTP_DELETE);
    assert_true(contains(p.wire.path, "uuids/uu-7"));
    assert_int_equal(p.wire.timeout_ms, 555);

    /* Without a uuid the context user is removed, as in C. */
    AcFixture fx;
    Client    client = fx.make();
    assert_true(
        client.remove_uuid_metadata(RemoveUuidMetadataOptions()).await().ok());
    assert_true(contains(fx.state.request_at(0).path, "uuids/cpp-test-user"));
}

/* ---- malformed and failing replies ---- */

struct Reply {
    const char*  name;
    const char*  body;
    int          http;
    pubnub_res_t code;
    const char*  id;
};

static void malformed_replies_read_like_c(void** state)
{
    (void)state;
    const Reply replies[] = {
        {"empty object",        "{}",                        200, PUBNUB_OK,         "" },
        {"id only",             "{\"data\":{\"id\":\"x\"}}", 200, PUBNUB_OK,         "x"},
        {"id is a number",      "{\"data\":{\"id\":5}}",     200, PUBNUB_OK,         "" },
        {"data is an array",    "{\"data\":[1]}",            200, PUBNUB_OK,         "" },
        {"data is a number",    "{\"data\":5}",              200, PUBNUB_OK,         "" },
        {"array reply",         "[1]",                       200, PUBNUB_ERR_SERVER, "" },
        {"empty body",          "",                          200, PUBNUB_ERR_SERVER, "" },
        {"plain text",          "oops",                      200, PUBNUB_ERR_SERVER, "" },
        {"http 404 with json",  "{\"data\":{\"id\":\"x\"}}", 404, PUBNUB_ERR_SERVER, "" },
        {"unterminated object", "{\"data\":{\"id\":\"x\"",   200, PUBNUB_OK,         "" },
    };
    for (const Reply& r : replies) {
        ParityRig rig;
        set_reply(rig, r.http, r.body);
        Result<GetUuidMetadataResult> got =
            rig.wrapper.get_uuid_metadata(GetUuidMetadataOptions()).await();
        pubnub_get_uuid_metadata_opts_t c = pubnub_get_uuid_metadata_opts_t();
        const pubnub_future_t           f =
            pubnub_get_uuid_metadata(rig.c.native_handle(), &c);
        const pubnub_res_t c_res = pubnub_await(f);
        std::string        c_id;
        if (c_res == PUBNUB_OK) {
            c_id = view_text(pubnub_get_uuid_metadata_result(f).id);
        }
        pubnub_future_release(f);
        if (code_of(got) != r.code || c_res != r.code) {
            print_error("case: %s (wrapper %d, C %d)\n",
                        r.name,
                        static_cast<int>(code_of(got)),
                        static_cast<int>(c_res));
        }
        assert_int_equal(code_of(got), r.code);
        assert_int_equal(c_res, r.code);
        if (r.code == PUBNUB_OK) {
            assert_string_equal(got.value().metadata().id.c_str(), r.id);
            assert_string_equal(c_id.c_str(), r.id);
        }
    }
}

static void list_with_a_short_data_array_copies_what_c_reports(void** state)
{
    (void)state;
    AcFixture fx;
    set_reply(fx,
              200,
              "{\"totalCount\":9,\"data\":[" + uuid_obj("1") + ",5,{\"id\":\"z\"}]}");
    Client                           client = fx.make();
    Result<GetAllUuidMetadataResult> got =
        client.get_all_uuid_metadata(GetAllUuidMetadataOptions()).await();
    assert_true(got.ok());
    const GetAllUuidMetadataResult& r = got.value();
    assert_int_equal(r.page().count, 3);
    assert_int_equal(r.page().total_count, 9);
    assert_string_equal(r.page().next.c_str(), "");
    assert_uuid_one(r.uuid(0), "1");
    assert_string_equal(r.uuid(1).id.c_str(), "");
    assert_string_equal(r.uuid(2).id.c_str(), "z");
    assert_true(r.uuid(2).custom.is_null());
}

static void server_error_fills_the_error_for_all_four_calls(void** state)
{
    (void)state;
    AcFixture fx;
    set_reply(fx, 403, kForbiddenReply);
    Client client = fx.make();

    Result<GetAllUuidMetadataResult> a =
        client.get_all_uuid_metadata(GetAllUuidMetadataOptions()).await();
    assert_int_equal(code_of(a), PUBNUB_ERR_SERVER);
    assert_int_equal(a.error().http_status(), 403);
    assert_true(std::strstr(a.error().message(), "Forbidden") != nullptr);
    assert_int_equal(
        code_of(client.get_uuid_metadata(GetUuidMetadataOptions()).await()),
        PUBNUB_ERR_SERVER);
    SetUuidMetadataOptions s;
    s.name = "n";
    assert_int_equal(code_of(client.set_uuid_metadata(s).await()),
                     PUBNUB_ERR_SERVER);
    assert_int_equal(
        code_of(client.remove_uuid_metadata(RemoveUuidMetadataOptions()).await()),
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
            return client.get_all_uuid_metadata(GetAllUuidMetadataOptions());
        });
    }
    {
        AcFixture fx;
        Client    client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.get_uuid_metadata(GetUuidMetadataOptions());
        });
    }
    {
        AcFixture fx;
        Client    client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            SetUuidMetadataOptions o;
            o.name = "n";
            return client.set_uuid_metadata(o);
        });
    }
    {
        AcFixture fx;
        Client    client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.remove_uuid_metadata(RemoveUuidMetadataOptions());
        });
    }
}

static void rejected_input_does_not_leak_a_future_slot(void** state)
{
    (void)state;
    AcFixture fx;
    Client    client = fx.make();
    auto      issue  = [&client] {
        return client.get_uuid_metadata(GetUuidMetadataOptions());
    };
    const int before = measure_capacity(fx.state, issue);
    assert_true(before > 0);
    const int  sends_before = fx.state.sends.load();
    const Json custom{
        {"a", 1}
    };
    for (int round = 0; round < before + 2; ++round) {
        SetUuidMetadataOptions o;
        o.custom       = "{}";
        o.custom_value = &custom;
        assert_int_equal(code_of(client.set_uuid_metadata(o).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
    }
    assert_int_equal(fx.state.sends.load(), sends_before);
    assert_int_equal(measure_capacity(fx.state, issue), before);
}

static void moved_from_client_gives_an_error_future(void** state)
{
    (void)state;
    AcFixture fx;
    Client    client = fx.make();
    Client    moved(std::move(client));
    // NOLINTBEGIN(clang-analyzer-cplusplus.Move): moved-from contract
    assert_int_equal(
        code_of(client.get_all_uuid_metadata(GetAllUuidMetadataOptions()).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(
        code_of(client.get_uuid_metadata(GetUuidMetadataOptions()).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(
        code_of(client.set_uuid_metadata(SetUuidMetadataOptions()).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(
        code_of(client.remove_uuid_metadata(RemoveUuidMetadataOptions()).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    // NOLINTEND(clang-analyzer-cplusplus.Move)
    assert_int_equal(fx.state.sends.load(), 0);
    assert_true(moved.get_uuid_metadata(GetUuidMetadataOptions()).await().ok());
}

/* ---- result lifetime ---- */

static void result_is_copied_before_the_slot_is_reused(void** state)
{
    (void)state;
    AcFixture fx;
    set_reply(fx, 200, page_reply(uuid_obj("1"), uuid_obj("2")));
    Client client = fx.make();

    pubnub::Future<GetAllUuidMetadataResult> first =
        client.get_all_uuid_metadata(GetAllUuidMetadataOptions());
    const std::uint32_t              slot = first.native_handle().slot_id;
    Result<GetAllUuidMetadataResult> a    = std::move(first).await();
    assert_true(a.ok());

    set_reply(fx, 200, page_reply(uuid_obj("3"), uuid_obj("4")));
    pubnub::Future<GetAllUuidMetadataResult> second =
        client.get_all_uuid_metadata(GetAllUuidMetadataOptions());
    assert_int_equal(second.native_handle().slot_id, slot);
    Result<GetAllUuidMetadataResult> b = std::move(second).await();
    assert_true(b.ok());
    assert_uuid_one(b.value().uuid(0), "3");
    assert_uuid_one(a.value().uuid(0), "1");
    assert_uuid_one(a.value().uuid(1), "2");
}

struct IdThenProbe {
    std::mutex              mu;
    std::condition_variable cv;
    int                     calls = 0;
    pubnub_res_t            code  = PUBNUB_OK;
    std::string             id;

    void record(const Result<GetUuidMetadataResult>& r)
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
    AcFixture   fx;
    IdThenProbe probe;
    set_reply(fx, 200, one_reply(uuid_obj("9")));
    {
        Client client = fx.make();
        assert_true(client.get_uuid_metadata(GetUuidMetadataOptions())
                        .then([&probe](Result<GetUuidMetadataResult> r) {
                            probe.record(r);
                        })
                        .ok());
        assert_true(probe.wait_calls(1));
        assert_true(client.get_uuid_metadata(GetUuidMetadataOptions()).await().ok());
    }
    assert_int_equal(probe.calls, 1);
    assert_int_equal(probe.code, PUBNUB_OK);
    assert_string_equal(probe.id.c_str(), "u-9");
}

static GetAllUuidMetadataResult list_temporary()
{
    AcFixture fx;
    set_reply(fx, 200, page_reply(uuid_obj("1"), uuid_obj("2")));
    Client client = fx.make();
    return client.get_all_uuid_metadata(GetAllUuidMetadataOptions()).await().take();
}

static void accessors_on_temporaries_return_owned_values(void** state)
{
    (void)state;
    /* Under cpp-asan a const-reference accessor on these temporaries is a use-after-free. */
    const std::string second = list_temporary().uuid(1).name;
    assert_string_equal(second.c_str(), "name2");
    assert_string_equal(list_temporary().uuid(99).name.c_str(), "");
    assert_string_equal(list_temporary().page().next.c_str(), "NEXT-C");

    std::string all;
    for (const pubnub::UuidMetadata& each : list_temporary().uuids()) {
        all += each.id + ";";
    }
    assert_string_equal(all.c_str(), "u-1;u-2;");
}

static void accessors_on_a_named_result_still_reference_it(void** state)
{
    (void)state;
    const GetAllUuidMetadataResult r = list_temporary();
    assert_true(&r.uuid(1) == &r.uuids()[1]);
    static_assert(std::is_reference<decltype(r.uuid(0))>::value,
                  "lvalue form is a reference");
    static_assert(!std::is_reference<decltype(list_temporary().uuid(0))>::value,
                  "rvalue form is a value");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(get_all_wire_and_result),
        cmocka_unit_test(get_all_defaults_send_no_optional_parameter),
        cmocka_unit_test(get_wire_and_result),
        cmocka_unit_test(get_without_uuid_uses_the_context_user),
        cmocka_unit_test(set_wire_all_fields_and_result),
        cmocka_unit_test(set_json_custom_matches_a_c_tree),
        cmocka_unit_test(set_clear_marker_sends_nulls),
        cmocka_unit_test(set_empty_text_differs_from_null_and_nul_cuts_like_c),
        cmocka_unit_test(set_both_custom_forms_are_rejected_like_c),
        cmocka_unit_test(remove_wire_and_result),
        cmocka_unit_test(malformed_replies_read_like_c),
        cmocka_unit_test(list_with_a_short_data_array_copies_what_c_reports),
        cmocka_unit_test(server_error_fills_the_error_for_all_four_calls),
        cmocka_unit_test(queue_full_returns_an_immediate_error_future),
        cmocka_unit_test(rejected_input_does_not_leak_a_future_slot),
        cmocka_unit_test(moved_from_client_gives_an_error_future),
        cmocka_unit_test(result_is_copied_before_the_slot_is_reused),
        cmocka_unit_test(then_delivers_once_with_a_copied_result),
        cmocka_unit_test(accessors_on_temporaries_return_owned_values),
        cmocka_unit_test(accessors_on_a_named_result_still_reference_it),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
