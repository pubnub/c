/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Shared pieces of the App Context wrapper tests: reply bodies with distinct
 * literal values per field (so a swapped field cannot pass), dumps of wrapper
 * values and C views for parity, and a runner that issues the wrapper call on
 * one context and the direct C call on a second one.
 *
 * Includers must have pulled in pubnub.hpp, the standard headers, cmocka.h and
 * cpp/core/feature_fixture.hpp, in that order.
 */

#ifndef PUBNUB_TESTS_CPP_APP_CONTEXT_FIXTURE_HPP
#define PUBNUB_TESTS_CPP_APP_CONTEXT_FIXTURE_HPP

#include <string>
#include <utility>
#include <vector>

/* ---- reply bodies: every field carries its own value ---- */

inline std::string uuid_obj(const std::string& n)
{
    return "{\"id\":\"u-" + n + "\",\"name\":\"name" + n
         + "\",\"externalId\":\"ext" + n + "\",\"profileUrl\":\"http://p/" + n
         + "\",\"email\":\"" + n + "@mail.x\",\"type\":\"utype" + n
         + "\",\"status\":\"ustat" + n + "\",\"custom\":{\"k\":\"v" + n
         + "\",\"n\":" + n + "},\"updated\":\"2024-01-0" + n
         + "T03:04:05Z\",\"eTag\":\"uetag" + n + "\"}";
}

inline std::string channel_obj(const std::string& n)
{
    return "{\"id\":\"c-" + n + "\",\"name\":\"cname" + n + "\",\"description\":\"desc"
         + n + "\",\"type\":\"ctype" + n + "\",\"status\":\"cstat" + n
         + "\",\"custom\":{\"x\":true,\"i\":" + n + "},\"updated\":\"2025-02-0"
         + n + "T01:02:03Z\",\"eTag\":\"cetag" + n + "\"}";
}

inline std::string membership_obj(const std::string& n)
{
    return "{\"channel\":" + channel_obj(n) + ",\"status\":\"mstat" + n
         + "\",\"type\":\"mtype" + n + "\",\"custom\":{\"m\":" + n
         + "},\"updated\":\"2026-03-0" + n + "T00:00:00Z\",\"eTag\":\"metag" + n
         + "\"}";
}

inline std::string member_obj(const std::string& n)
{
    return "{\"uuid\":" + uuid_obj(n) + ",\"status\":\"bstat" + n
         + "\",\"type\":\"btype" + n + "\",\"custom\":{\"b\":" + n
         + "},\"updated\":\"2027-04-0" + n + "T00:00:00Z\",\"eTag\":\"betag" + n
         + "\"}";
}

inline std::string one_reply(const std::string& obj)
{
    return "{\"status\":200,\"data\":" + obj + "}";
}

inline std::string page_reply(const std::string& a, const std::string& b)
{
    return "{\"status\":200,\"totalCount\":42,\"next\":\"NEXT-C\",\"prev\":"
           "\"PREV-C\","
           "\"data\":["
         + a + "," + b + "]}";
}

static const char* const kForbiddenReply =
    "{\"status\":403,\"error\":{\"message\":\"Forbidden\",\"source\":"
    "\"objects\"}}";

/* ---- reply and C helpers ---- */

inline void set_reply(FeatureFixture& fx, int status, const std::string& body)
{
    fx.state.status_code = status;
    fx.state.body        = body;
}

inline void set_reply(ParityRig& rig, int status, const std::string& body)
{
    set_reply(rig.wrapper_fx, status, body);
    set_reply(rig.c_fx, status, body);
}

inline pubnub_res_t c_code(pubnub_future_t future)
{
    const pubnub_res_t code = pubnub_await(future);
    pubnub_future_release(future);
    return code;
}

inline std::string view_text(pubnub_string_view_t v)
{
    return v.ptr != nullptr ? std::string(v.ptr, v.len) : std::string();
}

/** A fixture whose transport answers with an App Context style object instead of a publish reply. */
struct AcFixture : FeatureFixture {
    AcFixture()
    {
        state.body = "{\"status\":200,\"data\":{}}";
    }
};

/* ---- dumps (custom data is asserted separately) ---- */

inline std::string dump(const pubnub::UuidMetadata& u)
{
    return u.id + "|" + u.name + "|" + u.external_id + "|" + u.profile_url + "|"
         + u.email + "|" + u.type + "|" + u.status + "|" + u.updated + "|" + u.etag;
}

inline std::string dump_c(const pubnub_uuid_metadata_t& u)
{
    return view_text(u.id) + "|" + view_text(u.name) + "|"
         + view_text(u.external_id) + "|" + view_text(u.profile_url) + "|"
         + view_text(u.email) + "|" + view_text(u.type) + "|" + view_text(u.status)
         + "|" + view_text(u.updated) + "|" + view_text(u.etag);
}

inline std::string dump(const pubnub::ChannelMetadata& c)
{
    return c.id + "|" + c.name + "|" + c.description + "|" + c.type + "|"
         + c.status + "|" + c.updated + "|" + c.etag;
}

inline std::string dump_c(const pubnub_channel_metadata_t& c)
{
    return view_text(c.id) + "|" + view_text(c.name) + "|"
         + view_text(c.description) + "|" + view_text(c.type) + "|"
         + view_text(c.status) + "|" + view_text(c.updated) + "|"
         + view_text(c.etag);
}

inline std::string dump(const pubnub::Membership& m)
{
    return dump(m.channel) + "#" + m.status + "|" + m.type + "|" + m.updated
         + "|" + m.etag;
}

inline std::string dump_c(const pubnub_membership_t& m)
{
    return dump_c(m.channel) + "#" + view_text(m.status) + "|" + view_text(m.type)
         + "|" + view_text(m.updated) + "|" + view_text(m.etag);
}

inline std::string dump(const pubnub::Member& m)
{
    return dump(m.uuid) + "#" + m.status + "|" + m.type + "|" + m.updated + "|"
         + m.etag;
}

inline std::string dump_c(const pubnub_member_t& m)
{
    return dump_c(m.uuid) + "#" + view_text(m.status) + "|" + view_text(m.type)
         + "|" + view_text(m.updated) + "|" + view_text(m.etag);
}

inline std::string dump(const pubnub::AppContextPage& p)
{
    return std::to_string(p.total_count) + "|" + p.next + "|" + p.prev + "|"
         + std::to_string(p.count);
}

inline std::string dump_c(const pubnub_app_context_page_t& p)
{
    return std::to_string(p.total_count) + "|" + view_text(p.next) + "|"
         + view_text(p.prev) + "|" + std::to_string(p.count);
}

/* ---- parity runner ---- */

template <class T> struct Pair {
    MockRequestRecord wire;
    pubnub::Result<T> result;
    std::string       c_dump;

    Pair(const MockRequestRecord& w, pubnub::Result<T> r, std::string d)
        : wire(w), result(std::move(r)), c_dump(std::move(d))
    {
    }
};

/**
 * Wrapper call on one context, direct C call on the other, both answered with
 * @p body. Asserts both succeed and put the same bytes on the wire; the C
 * side's result is dumped by @p dump before its future is released.
 */
template <class T, class WCall, class CCall, class CDump>
inline Pair<T> run_pair(const std::string& body, WCall w, CCall c, CDump dump_fn)
{
    ParityRig rig;
    set_reply(rig, 200, body);
    pubnub::Result<T> r = w(rig.wrapper).await();
    assert_true(r.ok());
    const pubnub_future_t f = c(rig.c.native_handle());
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const std::string d = dump_fn(f);
    pubnub_future_release(f);
    MockRequestRecord wr;
    MockRequestRecord cr;
    rig.expect_one_request_each(&wr, &cr);
    assert_same_wire(wr, cr);
    return Pair<T>(wr, std::move(r), d);
}

#endif /* PUBNUB_TESTS_CPP_APP_CONTEXT_FIXTURE_HPP */
