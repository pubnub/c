/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::get_memberships / set_memberships / get_channel_members /
 * set_channel_members through the real SDK on the mock transport, with wire
 * parity against the direct C call on a second context and result parity
 * against the C accessors. Ownership of the per-item custom_value trees is
 * covered in ownership_units.cpp.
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
using pubnub::GetChannelMembersOptions;
using pubnub::GetChannelMembersResult;
using pubnub::GetMembershipsOptions;
using pubnub::GetMembershipsResult;
using pubnub::Json;
using pubnub::MemberInput;
using pubnub::MembershipInput;
using pubnub::Result;
using pubnub::SetChannelMembersOptions;
using pubnub::SetChannelMembersResult;
using pubnub::SetMembershipsOptions;
using pubnub::SetMembershipsResult;
using pubnub::StringView;

static bool contains(const std::string& text, const char* part)
{
    return text.find(part) != std::string::npos;
}

static void assert_membership_one(const pubnub::Membership& m, const char* n)
{
    const std::string s(n);
    assert_string_equal(m.channel.id.c_str(), ("c-" + s).c_str());
    assert_string_equal(m.channel.name.c_str(), ("cname" + s).c_str());
    assert_string_equal(m.channel.description.c_str(), ("desc" + s).c_str());
    assert_string_equal(m.channel.type.c_str(), ("ctype" + s).c_str());
    assert_string_equal(m.channel.status.c_str(), ("cstat" + s).c_str());
    assert_string_equal(m.channel.etag.c_str(), ("cetag" + s).c_str());
    assert_string_equal(m.status.c_str(), ("mstat" + s).c_str());
    assert_string_equal(m.type.c_str(), ("mtype" + s).c_str());
    assert_string_equal(m.updated.c_str(),
                        ("2026-03-0" + s + "T00:00:00Z").c_str());
    assert_string_equal(m.etag.c_str(), ("metag" + s).c_str());
    assert_true(m.custom
                == (Json{
                    {"m", std::atoi(n)}
    }));
    assert_true(m.channel.custom
                == (Json{
                    {"x", true        },
                    {"i", std::atoi(n)}
    }));
}

static void assert_member_one(const pubnub::Member& m, const char* n)
{
    const std::string s(n);
    assert_string_equal(m.uuid.id.c_str(), ("u-" + s).c_str());
    assert_string_equal(m.uuid.name.c_str(), ("name" + s).c_str());
    assert_string_equal(m.uuid.external_id.c_str(), ("ext" + s).c_str());
    assert_string_equal(m.uuid.profile_url.c_str(), ("http://p/" + s).c_str());
    assert_string_equal(m.uuid.email.c_str(), (s + "@mail.x").c_str());
    assert_string_equal(m.uuid.type.c_str(), ("utype" + s).c_str());
    assert_string_equal(m.uuid.status.c_str(), ("ustat" + s).c_str());
    assert_string_equal(m.uuid.etag.c_str(), ("uetag" + s).c_str());
    assert_string_equal(m.status.c_str(), ("bstat" + s).c_str());
    assert_string_equal(m.type.c_str(), ("btype" + s).c_str());
    assert_string_equal(m.updated.c_str(),
                        ("2027-04-0" + s + "T00:00:00Z").c_str());
    assert_string_equal(m.etag.c_str(), ("betag" + s).c_str());
    assert_true(m.custom
                == (Json{
                    {"b", std::atoi(n)}
    }));
    assert_true(m.uuid.custom
                == (Json{
                    {"k", "v" + s     },
                    {"n", std::atoi(n)}
    }));
}

/* C-side tree for the same Json, built with the C context's provider and handed to C. */
static pubnub_json_value_t* c_tree(Client& c, const Json& json)
{
    pubnub::Result<pubnub::detail::JsonTree> tree =
        json.to_tree(pubnub_serialization(c.native_handle()));
    assert_true(tree.ok());
    return tree.value().release();
}

static std::string c_memberships_dump(pubnub_future_t f, bool set)
{
    const pubnub_app_context_page_t page =
        set ? pubnub_set_memberships_result(f) : pubnub_get_memberships_result(f);
    std::string out = dump_c(page);
    for (std::uint32_t i = 0; i < page.count; ++i) {
        out += "#"
             + dump_c(set ? pubnub_set_memberships_result_membership_at(f, i)
                          : pubnub_get_memberships_result_membership_at(f, i));
    }
    return out;
}

static std::string c_members_dump(pubnub_future_t f, bool set)
{
    const pubnub_app_context_page_t page =
        set ? pubnub_set_channel_members_result(f)
            : pubnub_get_channel_members_result(f);
    std::string out = dump_c(page);
    for (std::uint32_t i = 0; i < page.count; ++i) {
        out += "#"
             + dump_c(set ? pubnub_set_channel_members_result_member_at(f, i)
                          : pubnub_get_channel_members_result_member_at(f, i));
    }
    return out;
}

template <class R> static std::string wrapper_dump(const R& r)
{
    std::string out = dump(r.page());
    for (std::size_t i = 0; i < r.size(); ++i) {
        out += "#" + dump(r.at(i));
    }
    return out;
}

/* ---- memberships ---- */

static const std::uint32_t kAllInclude =
    AppContextInclude::Custom | AppContextInclude::Type
    | AppContextInclude::Status | AppContextInclude::TotalCount
    | AppContextInclude::Channel | AppContextInclude::ChannelCustom
    | AppContextInclude::ChannelType | AppContextInclude::ChannelStatus;

static void get_memberships_wire_and_result(void** state)
{
    (void)state;
    GetMembershipsOptions o;
    o.uuid                       = "uu-9";
    o.include                    = kAllInclude;
    o.limit                      = 7;
    o.start                      = "st";
    o.end                        = "en";
    o.filter                     = "channel.name like 'a*'";
    o.sort                       = "channel.updated";
    o.timeout_ms                 = 1234;
    Pair<GetMembershipsResult> p = run_pair<GetMembershipsResult>(
        page_reply(membership_obj("1"), membership_obj("2")),
        [&o](Client& c) { return c.get_memberships(o); },
        [](pubnub_context_t* ctx) {
            pubnub_get_memberships_opts_t c = pubnub_get_memberships_opts_t();
            c.uuid                          = "uu-9";
            c.include                       = kAllInclude;
            c.limit                         = 7;
            c.start                         = "st";
            c.end                           = "en";
            c.filter                        = "channel.name like 'a*'";
            c.sort                          = "channel.updated";
            c.timeout_ms                    = 1234;
            return pubnub_get_memberships(ctx, &c);
        },
        [](pubnub_future_t f) { return c_memberships_dump(f, false); });
    assert_int_equal(p.wire.method, PUBNUB_HTTP_GET);
    assert_true(contains(p.wire.path, "uuids/uu-9/channels"));
    assert_string_equal(p.wire.param("limit").c_str(), "7");
    assert_string_equal(p.wire.param("start").c_str(), "st");
    assert_string_equal(p.wire.param("end").c_str(), "en");
    assert_string_equal(p.wire.param("count").c_str(), "true");
    assert_true(contains(p.wire.param("include"), "channel.custom"));
    assert_true(p.wire.has_param("filter"));
    assert_true(p.wire.has_param("sort"));
    assert_int_equal(p.wire.timeout_ms, 1234);

    const GetMembershipsResult& r = p.result.value();
    assert_int_equal(r.page().total_count, 42);
    assert_string_equal(r.page().next.c_str(), "NEXT-C");
    assert_int_equal(r.membership_count(), 2);
    assert_membership_one(r.membership(0), "1");
    assert_membership_one(r.membership(1), "2");
    assert_string_equal(r.membership(2).channel.id.c_str(), "");
    assert_string_equal(wrapper_dump(r).c_str(), p.c_dump.c_str());
}

static void get_memberships_default_uses_the_context_user(void** state)
{
    (void)state;
    Pair<GetMembershipsResult> p = run_pair<GetMembershipsResult>(
        page_reply(membership_obj("1"), membership_obj("2")),
        [](Client& c) { return c.get_memberships(GetMembershipsOptions()); },
        [](pubnub_context_t* ctx) {
            pubnub_get_memberships_opts_t c = pubnub_get_memberships_opts_t();
            return pubnub_get_memberships(ctx, &c);
        },
        [](pubnub_future_t f) { return c_memberships_dump(f, false); });
    assert_true(contains(p.wire.path, "uuids/cpp-test-user/channels"));
    assert_false(p.wire.has_param("include"));
    assert_false(p.wire.has_param("limit"));
}

static void set_memberships_wire_and_result(void** state)
{
    (void)state;
    const Json custom{
        {"lvl",  3                      },
        {"tags", Json::array({"a", "b"})}
    };
    SetMembershipsOptions o;
    o.uuid = "uu-8";
    MembershipInput a;
    a.channel_id = "ch-a";
    a.status     = "s-a";
    a.type       = "t-a";
    a.custom     = "{\"raw\":1}";
    MembershipInput b;
    b.channel_id   = "ch-b";
    b.custom_value = &custom;
    MembershipInput c3;
    c3.channel_id = "ch-c";
    c3.status     = pubnub::clear_value();
    c3.type       = pubnub::clear_value();
    c3.custom     = pubnub::clear_value();
    o.set.push_back(a);
    o.set.push_back(b);
    o.set.push_back(c3);
    o.remove.push_back("ch-x");
    o.remove.push_back("ch-y");
    o.include    = kAllInclude;
    o.limit      = 3;
    o.timeout_ms = 4321;

    ParityRig rig;
    set_reply(rig, 200, page_reply(membership_obj("3"), membership_obj("4")));
    Result<SetMembershipsResult> got = rig.wrapper.set_memberships(o).await();
    assert_true(got.ok());

    pubnub_membership_input_t ci[3];
    std::memset(ci, 0, sizeof ci);
    ci[0].channel_id   = "ch-a";
    ci[0].status       = "s-a";
    ci[0].type         = "t-a";
    ci[0].custom       = "{\"raw\":1}";
    ci[1].channel_id   = "ch-b";
    ci[1].custom_value = c_tree(rig.c, custom);
    ci[2].channel_id   = "ch-c";
    ci[2].status       = PUBNUB_CLEAR_VALUE;
    ci[2].type         = PUBNUB_CLEAR_VALUE;
    ci[2].custom       = PUBNUB_CLEAR_VALUE;
    pubnub_membership_input_t cr[2];
    std::memset(cr, 0, sizeof cr);
    cr[0].channel_id                = "ch-x";
    cr[1].channel_id                = "ch-y";
    pubnub_set_memberships_opts_t c = pubnub_set_memberships_opts_t();
    c.uuid                          = "uu-8";
    c.set                           = ci;
    c.set_count                     = 3;
    c.remove                        = cr;
    c.remove_count                  = 2;
    c.include                       = kAllInclude;
    c.limit                         = 3;
    c.timeout_ms                    = 4321;
    const pubnub_future_t f = pubnub_set_memberships(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const std::string c_dump = c_memberships_dump(f, true);
    pubnub_future_release(f);

    MockRequestRecord w;
    MockRequestRecord cw;
    rig.expect_one_request_each(&w, &cw);
    assert_same_wire(w, cw);
    assert_int_equal(w.method, PUBNUB_HTTP_PATCH);
    assert_true(contains(w.path, "uuids/uu-8/channels"));
    assert_true(contains(w.body, "\"channel\":{\"id\":\"ch-a\"}"));
    assert_true(contains(w.body, "\"status\":\"s-a\""));
    assert_true(contains(w.body, "\"type\":\"t-a\""));
    assert_true(contains(w.body, "\"custom\":{\"raw\":1}"));
    assert_true(contains(w.body, "\"custom\":{\"lvl\":3,\"tags\":[\"a\",\"b\"]}"));
    assert_true(contains(w.body, "\"status\":null"));
    assert_true(contains(w.body, "\"custom\":null"));
    assert_true(contains(w.body, "\"delete\":["));
    assert_true(contains(w.body, "{\"channel\":{\"id\":\"ch-x\"}}"));
    assert_true(contains(w.body, "{\"channel\":{\"id\":\"ch-y\"}}"));
    assert_int_equal(w.timeout_ms, 4321);

    const SetMembershipsResult& r = got.value();
    assert_int_equal(r.membership_count(), 2);
    assert_membership_one(r.membership(0), "3");
    assert_membership_one(r.membership(1), "4");
    assert_string_equal(wrapper_dump(r).c_str(), c_dump.c_str());
}

static void set_memberships_only_set_or_only_remove(void** state)
{
    (void)state;
    for (int only_remove = 0; only_remove < 2; ++only_remove) {
        SetMembershipsOptions o;
        if (only_remove) {
            o.remove.push_back("ch-r");
        } else {
            MembershipInput a;
            a.channel_id = "ch-s";
            o.set.push_back(a);
        }
        ParityRig rig;
        set_reply(rig, 200, page_reply(membership_obj("1"), membership_obj("2")));
        assert_true(rig.wrapper.set_memberships(o).await().ok());
        pubnub_membership_input_t item;
        std::memset(&item, 0, sizeof item);
        item.channel_id                 = only_remove ? "ch-r" : "ch-s";
        pubnub_set_memberships_opts_t c = pubnub_set_memberships_opts_t();
        if (only_remove) {
            c.remove       = &item;
            c.remove_count = 1;
        } else {
            c.set       = &item;
            c.set_count = 1;
        }
        assert_int_equal(c_code(pubnub_set_memberships(rig.c.native_handle(), &c)),
                         PUBNUB_OK);
        MockRequestRecord w;
        MockRequestRecord cw;
        rig.expect_one_request_each(&w, &cw);
        assert_same_wire(w, cw);
        assert_int_equal(contains(w.body, "\"delete\""), only_remove);
        assert_int_equal(contains(w.body, "\"set\""), !only_remove);
    }
}

static void set_memberships_rejections_match_c(void** state)
{
    (void)state;
    AcFixture  wfx;
    Client     w = wfx.make();
    AcFixture  cfx;
    Client     cc = cfx.make();
    const Json custom{
        {"a", 1}
    };

    /* Nothing to do. */
    assert_int_equal(code_of(w.set_memberships(SetMembershipsOptions()).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    const pubnub_set_memberships_opts_t nothing = pubnub_set_memberships_opts_t();
    assert_int_equal(c_code(pubnub_set_memberships(cc.native_handle(), &nothing)),
                     PUBNUB_ERR_INVALID_ARGUMENT);

    /* One entry names its custom data twice. */
    SetMembershipsOptions both;
    MembershipInput       ok;
    ok.channel_id = "fine";
    MembershipInput twice;
    twice.channel_id   = "bad";
    twice.custom       = "{}";
    twice.custom_value = &custom;
    both.set.push_back(ok);
    both.set.push_back(twice);
    assert_int_equal(code_of(w.set_memberships(both).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    pubnub_membership_input_t items[2];
    std::memset(items, 0, sizeof items);
    items[0].channel_id             = "fine";
    items[1].channel_id             = "bad";
    items[1].custom                 = "{}";
    items[1].custom_value           = c_tree(cc, custom);
    pubnub_set_memberships_opts_t c = pubnub_set_memberships_opts_t();
    c.set                           = items;
    c.set_count                     = 2;
    assert_int_equal(c_code(pubnub_set_memberships(cc.native_handle(), &c)),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(wfx.state.sends.load(), 0);
    assert_int_equal(cfx.state.sends.load(), 0);
}

static void set_memberships_null_ids_fail_like_c(void** state)
{
    (void)state;
    for (int in_remove = 0; in_remove < 2; ++in_remove) {
        AcFixture             wfx;
        Client                w = wfx.make();
        AcFixture             cfx;
        Client                cc = cfx.make();
        SetMembershipsOptions o;
        MembershipInput       good;
        good.channel_id = "ok";
        MembershipInput none; /* null channel_id */
        if (in_remove) {
            o.set.push_back(good);
            o.remove.push_back(StringView());
        } else {
            o.set.push_back(good);
            o.set.push_back(none);
        }
        const pubnub_res_t got = code_of(w.set_memberships(o).await());

        pubnub_membership_input_t items[2];
        std::memset(items, 0, sizeof items);
        items[0].channel_id = "ok";
        pubnub_membership_input_t rem;
        std::memset(&rem, 0, sizeof rem);
        pubnub_set_memberships_opts_t c = pubnub_set_memberships_opts_t();
        c.set                           = items;
        c.set_count                     = in_remove ? 1 : 2;
        if (in_remove) {
            c.remove       = &rem;
            c.remove_count = 1;
        }
        const pubnub_res_t twin =
            c_code(pubnub_set_memberships(cc.native_handle(), &c));
        assert_int_equal(got, PUBNUB_ERR_INVALID_ARGUMENT);
        assert_int_equal(twin, got);
        assert_int_equal(wfx.state.sends.load(), 0);
        assert_int_equal(cfx.state.sends.load(), 0);
    }
}

/* ---- members ---- */

static void get_channel_members_wire_and_result(void** state)
{
    (void)state;
    GetChannelMembersOptions o;
    o.channel = "ch-m";
    o.include = AppContextInclude::Custom | AppContextInclude::Uuid
              | AppContextInclude::UuidCustom | AppContextInclude::UuidType
              | AppContextInclude::UuidStatus | AppContextInclude::TotalCount;
    o.limit   = 9;
    o.start   = "ms";
    o.end     = "me";
    o.filter  = "uuid.name like 'b*'";
    o.sort    = "uuid.name:desc";
    o.timeout_ms                    = 2468;
    Pair<GetChannelMembersResult> p = run_pair<GetChannelMembersResult>(
        page_reply(member_obj("1"), member_obj("2")),
        [&o](Client& c) { return c.get_channel_members(o); },
        [&o](pubnub_context_t* ctx) {
            pubnub_get_channel_members_opts_t c =
                pubnub_get_channel_members_opts_t();
            c.channel    = "ch-m";
            c.include    = o.include;
            c.limit      = 9;
            c.start      = "ms";
            c.end        = "me";
            c.filter     = "uuid.name like 'b*'";
            c.sort       = "uuid.name:desc";
            c.timeout_ms = 2468;
            return pubnub_get_channel_members(ctx, &c);
        },
        [](pubnub_future_t f) { return c_members_dump(f, false); });
    assert_true(contains(p.wire.path, "channels/ch-m/uuids"));
    assert_string_equal(p.wire.param("limit").c_str(), "9");
    assert_true(contains(p.wire.param("include"), "uuid.custom"));
    assert_string_equal(p.wire.param("count").c_str(), "true");
    assert_int_equal(p.wire.timeout_ms, 2468);

    const GetChannelMembersResult& r = p.result.value();
    assert_int_equal(r.page().total_count, 42);
    assert_string_equal(r.page().prev.c_str(), "PREV-C");
    assert_int_equal(r.member_count(), 2);
    assert_member_one(r.member(0), "1");
    assert_member_one(r.member(1), "2");
    assert_string_equal(r.member(5).uuid.id.c_str(), "");
    assert_string_equal(wrapper_dump(r).c_str(), p.c_dump.c_str());
}

static void set_channel_members_wire_and_result(void** state)
{
    (void)state;
    const Json custom{
        {"role", "admin"},
        {"n",    7      }
    };
    SetChannelMembersOptions o;
    o.channel = "ch-z";
    MemberInput a;
    a.uuid_id = "uu-a";
    a.status  = "s-a";
    a.type    = "t-a";
    a.custom  = "{\"raw\":2}";
    MemberInput b;
    b.uuid_id      = "uu-b";
    b.custom_value = &custom;
    o.set.push_back(a);
    o.set.push_back(b);
    o.remove.push_back("uu-x");
    o.include    = AppContextInclude::Custom | AppContextInclude::Uuid;
    o.limit      = 2;
    o.timeout_ms = 1111;

    ParityRig rig;
    set_reply(rig, 200, page_reply(member_obj("3"), member_obj("4")));
    Result<SetChannelMembersResult> got =
        rig.wrapper.set_channel_members(o).await();
    assert_true(got.ok());

    pubnub_member_input_t ci[2];
    std::memset(ci, 0, sizeof ci);
    ci[0].uuid_id      = "uu-a";
    ci[0].status       = "s-a";
    ci[0].type         = "t-a";
    ci[0].custom       = "{\"raw\":2}";
    ci[1].uuid_id      = "uu-b";
    ci[1].custom_value = c_tree(rig.c, custom);
    pubnub_member_input_t cr;
    std::memset(&cr, 0, sizeof cr);
    cr.uuid_id                          = "uu-x";
    pubnub_set_channel_members_opts_t c = pubnub_set_channel_members_opts_t();
    c.channel                           = "ch-z";
    c.set                               = ci;
    c.set_count                         = 2;
    c.remove                            = &cr;
    c.remove_count                      = 1;
    c.include                           = o.include;
    c.limit                             = 2;
    c.timeout_ms                        = 1111;
    const pubnub_future_t f =
        pubnub_set_channel_members(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const std::string c_dump = c_members_dump(f, true);
    pubnub_future_release(f);

    MockRequestRecord w;
    MockRequestRecord cw;
    rig.expect_one_request_each(&w, &cw);
    assert_same_wire(w, cw);
    assert_int_equal(w.method, PUBNUB_HTTP_PATCH);
    assert_true(contains(w.path, "channels/ch-z/uuids"));
    assert_true(contains(w.body, "\"uuid\":{\"id\":\"uu-a\"}"));
    assert_true(contains(w.body, "\"uuid\":{\"id\":\"uu-b\"}"));
    assert_true(contains(w.body, "\"custom\":{\"raw\":2}"));
    assert_true(contains(w.body, "\"custom\":{\"role\":\"admin\",\"n\":7}"));
    assert_true(contains(w.body, "\"delete\":[{\"uuid\":{\"id\":\"uu-x\"}}]"));
    assert_int_equal(w.timeout_ms, 1111);

    const SetChannelMembersResult& r = got.value();
    assert_int_equal(r.member_count(), 2);
    assert_member_one(r.member(0), "3");
    assert_member_one(r.member(1), "4");
    assert_string_equal(wrapper_dump(r).c_str(), c_dump.c_str());
}

static void member_rejections_match_c(void** state)
{
    (void)state;
    AcFixture  wfx;
    Client     w = wfx.make();
    AcFixture  cfx;
    Client     cc = cfx.make();
    const Json custom{
        {"a", 1}
    };
    const StringView channels[] = {
        StringView(), StringView(""), StringView("\0x", 2)};
    for (std::size_t i = 0; i < 3; ++i) {
        GetChannelMembersOptions g;
        g.channel = channels[i];
        assert_int_equal(code_of(w.get_channel_members(g).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        pubnub_get_channel_members_opts_t cg = pubnub_get_channel_members_opts_t();
        cg.channel = channels[i].data();
        assert_int_equal(c_code(pubnub_get_channel_members(cc.native_handle(), &cg)),
                         PUBNUB_ERR_INVALID_ARGUMENT);

        SetChannelMembersOptions s;
        s.channel = channels[i];
        MemberInput m;
        m.uuid_id = "u";
        s.set.push_back(m);
        assert_int_equal(code_of(w.set_channel_members(s).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        pubnub_member_input_t mi;
        std::memset(&mi, 0, sizeof mi);
        mi.uuid_id = "u";
        pubnub_set_channel_members_opts_t cs = pubnub_set_channel_members_opts_t();
        cs.channel   = channels[i].data();
        cs.set       = &mi;
        cs.set_count = 1;
        assert_int_equal(c_code(pubnub_set_channel_members(cc.native_handle(), &cs)),
                         PUBNUB_ERR_INVALID_ARGUMENT);
    }
    SetChannelMembersOptions empty;
    empty.channel = "ch";
    assert_int_equal(code_of(w.set_channel_members(empty).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    pubnub_set_channel_members_opts_t ce = pubnub_set_channel_members_opts_t();
    ce.channel                           = "ch";
    assert_int_equal(c_code(pubnub_set_channel_members(cc.native_handle(), &ce)),
                     PUBNUB_ERR_INVALID_ARGUMENT);

    SetChannelMembersOptions twice;
    twice.channel = "ch";
    MemberInput bad;
    bad.uuid_id      = "u";
    bad.custom       = "{}";
    bad.custom_value = &custom;
    twice.set.push_back(bad);
    assert_int_equal(code_of(w.set_channel_members(twice).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    pubnub_member_input_t bi;
    std::memset(&bi, 0, sizeof bi);
    bi.uuid_id                           = "u";
    bi.custom                            = "{}";
    bi.custom_value                      = c_tree(cc, custom);
    pubnub_set_channel_members_opts_t ct = pubnub_set_channel_members_opts_t();
    ct.channel                           = "ch";
    ct.set                               = &bi;
    ct.set_count                         = 1;
    assert_int_equal(c_code(pubnub_set_channel_members(cc.native_handle(), &ct)),
                     PUBNUB_ERR_INVALID_ARGUMENT);

    /* A null uuid_id is forwarded and rejected by C once it builds the body. */
    SetChannelMembersOptions none;
    none.channel = "ch";
    none.set.push_back(MemberInput());
    assert_int_equal(code_of(w.set_channel_members(none).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(wfx.state.sends.load(), 0);
    assert_int_equal(cfx.state.sends.load(), 0);
}

/* ---- failing and malformed replies ---- */

static void malformed_list_replies_read_like_c(void** state)
{
    (void)state;

    struct Reply {
        const char*   body;
        pubnub_res_t  code;
        std::uint32_t count;
        std::uint32_t total;
        const char*   next;
        const char*   first_channel;
    };

    const Reply replies[] = {
        {"{}",                                                          PUBNUB_OK,         0, 0, "",  ""},
        {"{\"data\":[]}",                                               PUBNUB_OK,         0, 0, "",  ""},
        {"{\"data\":[{}]}",                                             PUBNUB_OK,         1, 0, "",  ""},
        {"{\"data\":[{\"channel\":{\"id\":\"q\"}}],\"totalCount\":-4}",
         PUBNUB_OK,                                                                        1,
         0,                                                                                      "",
         "q"                                                                                            },
        {"{\"data\":[1],\"totalCount\":\"x\",\"next\":5}",              PUBNUB_OK,         1, 0, "",  ""},
        {"{\"data\":{},\"next\":\"n\",\"totalCount\":3}",               PUBNUB_OK,         0, 3, "n", ""},
        {"[]",                                                          PUBNUB_ERR_SERVER, 0, 0, "",  ""},
        {"",                                                            PUBNUB_ERR_SERVER, 0, 0, "",  ""},
    };
    for (const Reply& r : replies) {
        ParityRig rig;
        set_reply(rig, 200, r.body);
        Result<GetMembershipsResult> got =
            rig.wrapper.get_memberships(GetMembershipsOptions()).await();
        pubnub_get_memberships_opts_t c = pubnub_get_memberships_opts_t();
        const pubnub_future_t         f =
            pubnub_get_memberships(rig.c.native_handle(), &c);
        const pubnub_res_t c_res = pubnub_await(f);
        std::string        c_dump;
        if (c_res == PUBNUB_OK) {
            c_dump = c_memberships_dump(f, false);
        }
        pubnub_future_release(f);
        if (code_of(got) != r.code) {
            print_error("body: %s\n", r.body);
        }
        assert_int_equal(code_of(got), r.code);
        assert_int_equal(c_res, r.code);
        if (r.code == PUBNUB_OK) {
            assert_int_equal(got.value().page().count, r.count);
            assert_int_equal(got.value().page().total_count, r.total);
            assert_string_equal(got.value().page().next.c_str(), r.next);
            assert_string_equal(got.value().membership(0).channel.id.c_str(),
                                r.first_channel);
            assert_string_equal(wrapper_dump(got.value()).c_str(), c_dump.c_str());
        }
    }
}

static void server_error_fills_the_error(void** state)
{
    (void)state;
    AcFixture fx;
    set_reply(fx, 403, kForbiddenReply);
    Client                       client = fx.make();
    Result<GetMembershipsResult> a =
        client.get_memberships(GetMembershipsOptions()).await();
    assert_int_equal(code_of(a), PUBNUB_ERR_SERVER);
    assert_int_equal(a.error().http_status(), 403);
    assert_true(std::strstr(a.error().message(), "Forbidden") != nullptr);
    SetMembershipsOptions s;
    s.remove.push_back("c");
    assert_int_equal(code_of(client.set_memberships(s).await()), PUBNUB_ERR_SERVER);
    GetChannelMembersOptions g;
    g.channel = "c";
    assert_int_equal(code_of(client.get_channel_members(g).await()),
                     PUBNUB_ERR_SERVER);
    SetChannelMembersOptions m;
    m.channel = "c";
    m.remove.push_back("u");
    assert_int_equal(code_of(client.set_channel_members(m).await()),
                     PUBNUB_ERR_SERVER);
}

/* ---- slots, queue, moved-from ---- */

static void queue_full_returns_an_immediate_error_future(void** state)
{
    (void)state;
    const Json custom{
        {"a", 1}
    };
    {
        AcFixture fx;
        Client    client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            return client.get_memberships(GetMembershipsOptions());
        });
    }
    {
        AcFixture fx;
        Client    client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client, &custom] {
            SetMembershipsOptions o;
            MembershipInput       m;
            m.channel_id   = "c";
            m.custom_value = &custom;
            o.set.push_back(m);
            return client.set_memberships(o);
        });
    }
    {
        AcFixture fx;
        Client    client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client] {
            GetChannelMembersOptions o;
            o.channel = "c";
            return client.get_channel_members(o);
        });
    }
    {
        AcFixture fx;
        Client    client = fx.make();
        assert_queue_full_then_recovers(fx.state, [&client, &custom] {
            SetChannelMembersOptions o;
            o.channel = "c";
            MemberInput m;
            m.uuid_id      = "u";
            m.custom_value = &custom;
            o.set.push_back(m);
            return client.set_channel_members(o);
        });
    }
}

static void rejected_input_does_not_leak_a_future_slot(void** state)
{
    (void)state;
    AcFixture fx;
    Client    client = fx.make();
    auto      issue  = [&client] {
        GetChannelMembersOptions o;
        o.channel = "c";
        return client.get_channel_members(o);
    };
    const int before = measure_capacity(fx.state, issue);
    assert_true(before > 0);
    const int  sends_before = fx.state.sends.load();
    const Json custom{
        {"a", 1}
    };
    for (int round = 0; round < before + 2; ++round) {
        SetMembershipsOptions a;
        assert_int_equal(code_of(client.set_memberships(a).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        SetChannelMembersOptions b;
        b.channel = "c";
        MemberInput m;
        m.uuid_id      = "u";
        m.custom       = "{}";
        m.custom_value = &custom;
        b.set.push_back(m);
        assert_int_equal(code_of(client.set_channel_members(b).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        /* Forwarded to C, which rejects it after taking and releasing a slot. */
        SetChannelMembersOptions n;
        n.channel = "c";
        n.set.push_back(MemberInput());
        assert_int_equal(code_of(client.set_channel_members(n).await()),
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
        code_of(client.get_memberships(GetMembershipsOptions()).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(
        code_of(client.set_memberships(SetMembershipsOptions()).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(
        code_of(client.get_channel_members(GetChannelMembersOptions()).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(
        code_of(client.set_channel_members(SetChannelMembersOptions()).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    // NOLINTEND(clang-analyzer-cplusplus.Move)
    assert_int_equal(fx.state.sends.load(), 0);
    GetChannelMembersOptions g;
    g.channel = "c";
    assert_true(moved.get_channel_members(g).await().ok());
}

/* ---- result lifetime ---- */

static GetChannelMembersResult members_temporary()
{
    AcFixture fx;
    set_reply(fx, 200, page_reply(member_obj("1"), member_obj("2")));
    Client                   client = fx.make();
    GetChannelMembersOptions g;
    g.channel = "c";
    return client.get_channel_members(g).await().take();
}

static void result_is_copied_before_the_slot_is_reused(void** state)
{
    (void)state;
    AcFixture fx;
    set_reply(fx, 200, page_reply(member_obj("1"), member_obj("2")));
    Client                   client = fx.make();
    GetChannelMembersOptions g;
    g.channel = "c";
    pubnub::Future<GetChannelMembersResult> first = client.get_channel_members(g);
    const std::uint32_t             slot = first.native_handle().slot_id;
    Result<GetChannelMembersResult> a    = std::move(first).await();
    assert_true(a.ok());
    set_reply(fx, 200, page_reply(member_obj("3"), member_obj("4")));
    pubnub::Future<GetChannelMembersResult> second = client.get_channel_members(g);
    assert_int_equal(second.native_handle().slot_id, slot);
    Result<GetChannelMembersResult> b = std::move(second).await();
    assert_true(b.ok());
    assert_member_one(b.value().member(0), "3");
    assert_member_one(a.value().member(0), "1");
    assert_member_one(a.value().member(1), "2");
}

struct MembersThenProbe {
    std::mutex              mu;
    std::condition_variable cv;
    int                     calls = 0;
    pubnub_res_t            code  = PUBNUB_OK;
    std::string             first;

    void record(const Result<GetChannelMembersResult>& r)
    {
        std::lock_guard<std::mutex> lock(mu);
        ++calls;
        code = code_of(r);
        if (r.ok()) {
            first = r.value().member(0).uuid.id;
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
    MembersThenProbe probe;
    set_reply(fx, 200, page_reply(member_obj("5"), member_obj("6")));
    GetChannelMembersOptions g;
    g.channel = "c";
    {
        Client client = fx.make();
        assert_true(client.get_channel_members(g)
                        .then([&probe](Result<GetChannelMembersResult> r) {
                            probe.record(r);
                        })
                        .ok());
        assert_true(probe.wait_calls(1));
        assert_true(client.get_channel_members(g).await().ok());
    }
    assert_int_equal(probe.calls, 1);
    assert_int_equal(probe.code, PUBNUB_OK);
    assert_string_equal(probe.first.c_str(), "u-5");
}

static void accessors_on_temporaries_return_owned_values(void** state)
{
    (void)state;
    /* Under cpp-asan a const-reference accessor on these temporaries is a use-after-free. */
    const std::string second = members_temporary().member(1).uuid.name;
    assert_string_equal(second.c_str(), "name2");
    assert_string_equal(members_temporary().member(99).uuid.name.c_str(), "");
    assert_string_equal(members_temporary().page().next.c_str(), "NEXT-C");
    std::string all;
    for (const pubnub::Member& each : members_temporary().members()) {
        all += each.uuid.id + ";";
    }
    assert_string_equal(all.c_str(), "u-1;u-2;");

    const GetChannelMembersResult r = members_temporary();
    static_assert(std::is_reference<decltype(r.member(0))>::value,
                  "lvalue form is a reference");
    static_assert(!std::is_reference<decltype(members_temporary().member(0))>::value,
                  "rvalue form is a value");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(get_memberships_wire_and_result),
        cmocka_unit_test(get_memberships_default_uses_the_context_user),
        cmocka_unit_test(set_memberships_wire_and_result),
        cmocka_unit_test(set_memberships_only_set_or_only_remove),
        cmocka_unit_test(set_memberships_rejections_match_c),
        cmocka_unit_test(set_memberships_null_ids_fail_like_c),
        cmocka_unit_test(get_channel_members_wire_and_result),
        cmocka_unit_test(set_channel_members_wire_and_result),
        cmocka_unit_test(member_rejections_match_c),
        cmocka_unit_test(malformed_list_replies_read_like_c),
        cmocka_unit_test(server_error_fills_the_error),
        cmocka_unit_test(queue_full_returns_an_immediate_error_future),
        cmocka_unit_test(rejected_input_does_not_leak_a_future_slot),
        cmocka_unit_test(moved_from_client_gives_an_error_future),
        cmocka_unit_test(result_is_copied_before_the_slot_is_reused),
        cmocka_unit_test(then_delivers_once_with_a_copied_result),
        cmocka_unit_test(accessors_on_temporaries_return_owned_values),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
