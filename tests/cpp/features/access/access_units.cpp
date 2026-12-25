/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::grant_token / revoke_token / parse_token through the real SDK on the
 * mock transport, with wire parity against the direct C call on a second
 * context and result parity against the C accessors (see publish_units.cpp for
 * the approach). Literal values are asserted as well, so a test cannot pass by
 * comparing a wrong value with itself.
 *
 * Access Manager requests are signed: the query carries `timestamp` and
 * `signature`. The two contexts may send in different seconds, so the wire
 * comparison drops those two parameters, requires them on both sides, and
 * compares the signatures only when the timestamps agree.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <atomic>
#include <condition_variable>
#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "cpp/core/feature_fixture.hpp"

using pubnub::AccessPermission;
using pubnub::Client;
using pubnub::GrantTokenOptions;
using pubnub::GrantTokenResult;
using pubnub::ParsedToken;
using pubnub::ParsedTokenResource;
using pubnub::ResourcePermission;
using pubnub::Result;
using pubnub::RevokeTokenOptions;
using pubnub::RevokeTokenResult;
using pubnub::StringView;

static const char* const kSecret = "sec-key";

/* ---- replies ---- */

static const char* const kGrantReply =
    "{\"data\":{\"message\":\"Success\",\"token\":\"tok123\"},\"service\":"
    "\"Access "
    "Manager\",\"status\":200}";

static const char* const kRevokeReply =
    "{\"data\":{\"message\":\"Success\"},\"service\":\"Access "
    "Manager\",\"status\":200}";

static const char* const kForbidden = "{\"status\":403,\"error\":{\"message\":"
                                      "\"Forbidden\",\"source\":\"pam\"}}";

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

static std::string view_text(pubnub_string_view_t v)
{
    return v.ptr != nullptr ? std::string(v.ptr, v.len) : std::string();
}

/* ---- wire comparison without the time-dependent signature ---- */

static std::string drop_param(const std::string& query, const std::string& key)
{
    std::string out;
    std::size_t pos = 0;
    while (pos <= query.size()) {
        std::size_t end = query.find('&', pos);
        if (end == std::string::npos) {
            end = query.size();
        }
        const std::string pair = query.substr(pos, end - pos);
        if (pair.compare(0, key.size() + 1, key + "=") != 0 && !pair.empty()) {
            out += (out.empty() ? "" : "&") + pair;
        }
        pos = end + 1;
    }
    return out;
}

static void assert_same_signed_wire(const MockRequestRecord& w,
                                    const MockRequestRecord& c)
{
    assert_int_equal(w.has_param("timestamp"), c.has_param("timestamp"));
    assert_int_equal(w.has_param("signature"), c.has_param("signature"));
    if (w.param("timestamp") == c.param("timestamp")) {
        assert_string_equal(w.param("signature").c_str(),
                            c.param("signature").c_str());
    }
    MockRequestRecord wn = w;
    MockRequestRecord cn = c;
    wn.query = drop_param(drop_param(w.query, "timestamp"), "signature");
    cn.query = drop_param(drop_param(c.query, "timestamp"), "signature");
    assert_same_wire(wn, cn);
}

static void assert_wire(ParityRig& rig, MockRequestRecord* out)
{
    MockRequestRecord w;
    MockRequestRecord c;
    rig.expect_one_request_each(&w, &c);
    assert_same_signed_wire(w, c);
    *out = w;
}

/* ---- option builders ---- */

static GrantTokenOptions grant_opts()
{
    GrantTokenOptions o;
    o.ttl = 60;
    o.channels.push_back(ResourcePermission(
        "ch1", AccessPermission::read | AccessPermission::write));
    return o;
}

static pubnub_access_resource_permission_t c_perm(const char*   name,
                                                  std::uint32_t perms)
{
    pubnub_access_resource_permission_t p = pubnub_access_resource_permission_t();
    p.name        = name;
    p.permissions = perms;
    return p;
}

static const pubnub_access_resource_permission_t kCh1[] = {
    {"ch1", 3}
};

static pubnub_grant_token_opts_t grant_c()
{
    pubnub_grant_token_opts_t c = pubnub_grant_token_opts_t();
    c.ttl                       = 60;
    c.channels                  = kCh1;
    c.channel_count             = 1;
    return c;
}

/** Test oracle: the C options for any wrapper options, built independently of the header. */
struct CGrant {
    std::vector<pubnub_access_resource_permission_t> lists[6];
    std::string                                      authorized_uuid;
    std::string                                      meta;
    pubnub_grant_token_opts_t                        c;

    explicit CGrant(const GrantTokenOptions& o) : c(pubnub_grant_token_opts_t())
    {
        const std::vector<ResourcePermission>* src[6] = {&o.channels,
                                                         &o.groups,
                                                         &o.uuids,
                                                         &o.channel_patterns,
                                                         &o.group_patterns,
                                                         &o.uuid_patterns};
        for (int i = 0; i < 6; ++i) {
            for (const ResourcePermission& p : *src[i]) {
                lists[i].push_back(c_perm(p.name.data(), p.permissions));
            }
        }
        c.ttl                   = o.ttl;
        c.channels              = lists[0].empty() ? nullptr : lists[0].data();
        c.channel_count         = lists[0].size();
        c.groups                = lists[1].empty() ? nullptr : lists[1].data();
        c.group_count           = lists[1].size();
        c.uuids                 = lists[2].empty() ? nullptr : lists[2].data();
        c.uuid_count            = lists[2].size();
        c.channel_patterns      = lists[3].empty() ? nullptr : lists[3].data();
        c.channel_pattern_count = lists[3].size();
        c.group_patterns        = lists[4].empty() ? nullptr : lists[4].data();
        c.group_pattern_count   = lists[4].size();
        c.uuid_patterns         = lists[5].empty() ? nullptr : lists[5].data();
        c.uuid_pattern_count    = lists[5].size();
        c.channels_category_permissions = o.channels_category_permissions;
        c.uuids_category_permissions    = o.uuids_category_permissions;
        c.authorized_uuid               = o.authorized_uuid.data();
        c.meta                          = o.meta.data();
        c.timeout_ms                    = o.timeout_ms;
    }
};

/* ---- runners: wrapper on one context, direct C call on the other ---- */

static MockRequestRecord run_grant(const GrantTokenOptions&         w,
                                   const pubnub_grant_token_opts_t& c,
                                   const char*                      body,
                                   std::string*  token_out = nullptr,
                                   pubnub_res_t* code_out  = nullptr)
{
    ParityRig rig(nullptr, kSecret);
    set_reply(rig, 200, body);
    Result<GrantTokenResult> res = rig.wrapper.grant_token(w).await();
    pubnub_future_t          f = pubnub_grant_token(rig.c.native_handle(), &c);
    const pubnub_res_t       c_res = pubnub_await(f);
    assert_int_equal(code_of(res), c_res);
    if (c_res == PUBNUB_OK) {
        const std::string c_token = view_text(pubnub_grant_token_result(f).token);
        assert_string_equal(res.value().token().c_str(), c_token.c_str());
        if (token_out != nullptr) {
            *token_out = c_token;
        }
    }
    pubnub_future_release(f);
    if (code_out != nullptr) {
        *code_out = c_res;
    }
    MockRequestRecord r;
    if (c_res != PUBNUB_OK) {
        /* A grant C cannot build is sent by neither side. */
        assert_int_equal(rig.wrapper_fx.state.request_count(), 0);
        assert_int_equal(rig.c_fx.state.request_count(), 0);
        return r;
    }
    assert_wire(rig, &r);
    return r;
}

static MockRequestRecord run_grant_oracle(const GrantTokenOptions& w,
                                          std::string*  token_out = nullptr,
                                          pubnub_res_t* code_out  = nullptr)
{
    const CGrant c(w);
    return run_grant(w, c.c, kGrantReply, token_out, code_out);
}

static MockRequestRecord run_revoke(const RevokeTokenOptions&         w,
                                    const pubnub_revoke_token_opts_t& c)
{
    ParityRig rig(nullptr, kSecret);
    set_reply(rig, 200, kRevokeReply);
    assert_true(rig.wrapper.revoke_token(w).await().ok());
    assert_int_equal(c_code(pubnub_revoke_token(rig.c.native_handle(), &c)),
                     PUBNUB_OK);
    MockRequestRecord r;
    assert_wire(rig, &r);
    return r;
}

static pubnub_revoke_token_opts_t revoke_c(const char* token)
{
    pubnub_revoke_token_opts_t c = pubnub_revoke_token_opts_t();
    c.token                      = token;
    return c;
}

/* ---- grant_token: wire and result ---- */

static void grant_minimal_wire_and_result(void** state)
{
    (void)state;
    std::string token;
    MockRequestRecord r = run_grant(grant_opts(), grant_c(), kGrantReply, &token);
    assert_int_equal(r.method, PUBNUB_HTTP_POST);
    assert_string_equal(r.path.c_str(), "/v3/pam/sub-key/grant");
    assert_true(r.has_body);
    assert_string_equal(
        r.body.c_str(),
        "{\"ttl\":60,\"permissions\":{\"resources\":{\"channels\":{\"ch1\":3},"
        "\"groups\":{},\"uuids\":{}}}}");
    assert_true(r.has_param("signature"));
    assert_true(r.has_param("timestamp"));
    assert_true(r.has_param("pnsdk"));
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);
    assert_string_equal(token.c_str(), "tok123");
}

/** Stable storage for the pattern names (views must outlive the call). */
static const std::vector<std::string>& patterns()
{
    static const std::vector<std::string> names = {"^a1$",
                                                   "^a2$",
                                                   "^a3$",
                                                   "^a4$",
                                                   "^b1$",
                                                   "^b2$",
                                                   "^b3$",
                                                   "^b4$",
                                                   "^b5$",
                                                   "^c1$",
                                                   "^c2$",
                                                   "^c3$",
                                                   "^c4$",
                                                   "^c5$",
                                                   "^c6$"};
    return names;
}

static void grant_full_wire(void** state)
{
    (void)state;
    GrantTokenOptions w;
    w.ttl = 43200;
    /* Every list has a different length (1..6), so a count wired to the wrong list shows. */
    w.channels.push_back(ResourcePermission(
        "c 2/x", AccessPermission::write | AccessPermission::manage));
    w.groups.push_back(ResourcePermission("g1", AccessPermission::manage));
    w.groups.push_back(ResourcePermission("g2", AccessPermission::read));
    w.uuids.push_back(ResourcePermission(
        "u1", AccessPermission::get | AccessPermission::update));
    w.uuids.push_back(ResourcePermission("u2", AccessPermission::get));
    w.uuids.push_back(ResourcePermission("u3", AccessPermission::update));
    for (int i = 1; i <= 4; ++i) {
        w.channel_patterns.push_back(ResourcePermission(
            patterns().at(0 + i - 1).c_str(), AccessPermission::read));
    }
    for (int i = 1; i <= 5; ++i) {
        w.group_patterns.push_back(ResourcePermission(
            patterns().at(4 + i - 1).c_str(), AccessPermission::del));
    }
    for (int i = 1; i <= 6; ++i) {
        w.uuid_patterns.push_back(ResourcePermission(
            patterns().at(9 + i - 1).c_str(), AccessPermission::join));
    }
    w.channels_category_permissions = AccessPermission::get;
    w.uuids_category_permissions    = AccessPermission::get;
    w.authorized_uuid               = "auth-user";
    w.meta                          = "{\"k\":\"v\"}";
    w.timeout_ms                    = 4321;

    std::string       token;
    MockRequestRecord r = run_grant_oracle(w, &token);
    assert_string_equal(
        r.body.c_str(),
        "{\"ttl\":43200,\"permissions\":{\"resources\":{"
        "\"channels\":{\"c 2/x\":6},"
        "\"groups\":{\"g1\":4,\"g2\":1},"
        "\"uuids\":{\"u1\":96,\"u2\":32,\"u3\":64}},"
        "\"patterns\":{"
        "\"channels\":{\"^a1$\":1,\"^a2$\":1,\"^a3$\":1,\"^a4$\":1},"
        "\"groups\":{\"^b1$\":8,\"^b2$\":8,\"^b3$\":8,\"^b4$\":8,\"^b5$\":8},"
        "\"uuids\":{\"^c1$\":128,\"^c2$\":128,\"^c3$\":128,\"^c4$\":128,"
        "\"^c5$\":128,\"^c6$\":128}},"
        "\"meta\":{\"k\":\"v\"},"
        "\"uuid\":\"auth-user\",\"categories\":{\"channels\":"
        "32,\"uuids\":32}}}");
    assert_int_equal(r.timeout_ms, 4321);
    assert_string_equal(token.c_str(), "tok123");
}

static void grant_ttl_boundaries_are_forwarded(void** state)
{
    (void)state;
    GrantTokenOptions w = grant_opts();
    w.ttl               = 1;
    MockRequestRecord r = run_grant_oracle(w);
    assert_true(r.body.find("\"ttl\":1,") != std::string::npos);
    w.ttl = 43200;
    r     = run_grant_oracle(w);
    assert_true(r.body.find("\"ttl\":43200,") != std::string::npos);
}

static void grant_only_category_permission_is_enough(void** state)
{
    (void)state;
    GrantTokenOptions w;
    w.ttl                        = 5;
    w.uuids_category_permissions = AccessPermission::get;
    pubnub_res_t      code       = PUBNUB_ERR_INTERNAL;
    MockRequestRecord r          = run_grant_oracle(w, nullptr, &code);
    assert_int_equal(code, PUBNUB_OK);
    assert_string_equal(
        r.body.c_str(),
        "{\"ttl\":5,\"permissions\":{\"categories\":{\"uuids\":32}}}");
}

static void grant_text_fields_follow_c_string_rules(void** state)
{
    (void)state;
    /* Embedded NUL cuts the text like C, for names and the uuid. */
    GrantTokenOptions w = grant_opts();
    w.channels[0].name  = StringView("a\0b", 3);
    w.authorized_uuid   = StringView("u\0v", 3);
    MockRequestRecord r = run_grant_oracle(w);
    assert_true(r.body.find("\"channels\":{\"a\":3}") != std::string::npos);
    assert_true(r.body.find("\"uuid\":\"u\"") != std::string::npos);

    /* An empty name is forwarded as an empty key. */
    w                  = grant_opts();
    w.channels[0].name = StringView("");
    r                  = run_grant_oracle(w);
    assert_true(r.body.find("\"channels\":{\"\":3}") != std::string::npos);

    /* An empty authorized uuid is forwarded as the empty string, not as "unset". */
    w                 = grant_opts();
    w.authorized_uuid = StringView("");
    r                 = run_grant_oracle(w);
    assert_true(r.body.find("\"uuid\":\"\"") != std::string::npos);

    /* A null name and invalid or empty meta: whatever C answers, the wrapper answers. */
    w                  = grant_opts();
    w.channels[0].name = StringView();
    pubnub_res_t code  = PUBNUB_OK;
    (void)run_grant_oracle(w, nullptr, &code);
    assert_int_not_equal(code, PUBNUB_OK);

    w      = grant_opts();
    w.meta = "not json";
    (void)run_grant_oracle(w, nullptr, &code);
    assert_int_not_equal(code, PUBNUB_OK);

    w      = grant_opts();
    w.meta = StringView("");
    (void)run_grant_oracle(w, nullptr, &code);
    assert_int_not_equal(code, PUBNUB_OK);
}

static void grant_missing_and_malformed_reply_reads_like_c(void** state)
{
    (void)state;
    const char* const bodies[] = {"this is not json",
                                  "{\"data\":5}",
                                  "{\"data\":{\"token\":5}}",
                                  "{\"data\":{}}",
                                  "[1]",
                                  "",
                                  "{\"status\":200,\"data\":{\"token\":\"\"}}"};
    for (const char* body : bodies) {
        std::string  token = "unset";
        pubnub_res_t code  = PUBNUB_ERR_INTERNAL;
        (void)run_grant(grant_opts(), grant_c(), body, &token, &code);
        /* run_grant proved wrapper == C for code and token; pin the literals: C reads each
         * of these 200 bodies as a successful grant whose token is empty. */
        if (code != PUBNUB_OK) {
            print_error("body: [%s] code: %d\n", body, static_cast<int>(code));
        }
        assert_int_equal(code, PUBNUB_OK);
        assert_string_equal(token.c_str(), "");
    }
}

/* ---- grant_token: validation ---- */

struct GrantRejection {
    const char*       name;
    GrantTokenOptions opts;
};

static std::vector<GrantRejection> grant_rejections()
{
    std::vector<GrantRejection> out;
    GrantRejection              r;

    r.name     = "ttl 0";
    r.opts     = grant_opts();
    r.opts.ttl = 0;
    out.push_back(r);

    r.name     = "ttl 43201";
    r.opts     = grant_opts();
    r.opts.ttl = 43201;
    out.push_back(r);

    r.name     = "no permission";
    r.opts     = GrantTokenOptions();
    r.opts.ttl = 60;
    out.push_back(r);

    r.name                               = "channel category READ";
    r.opts                               = grant_opts();
    r.opts.channels_category_permissions = AccessPermission::read;
    out.push_back(r);

    r.name = "uuid category GET|READ";
    r.opts = grant_opts();
    r.opts.uuids_category_permissions =
        AccessPermission::get | AccessPermission::read;
    out.push_back(r);
    return out;
}

static pubnub_res_t grant_code_c(Client& client, const GrantTokenOptions& o)
{
    const CGrant c(o);
    return c_code(pubnub_grant_token(client.native_handle(), &c.c));
}

static void rejected_grant_is_invalid_argument_and_matches_c(void** state)
{
    (void)state;
    FeatureFixture                    wfx;
    Client                            wrapper = wfx.make(nullptr, kSecret);
    FeatureFixture                    cfx;
    Client                            c   = cfx.make(nullptr, kSecret);
    const std::vector<GrantRejection> all = grant_rejections();
    for (const GrantRejection& r : all) {
        const pubnub_res_t got = code_of(wrapper.grant_token(r.opts).await());
        if (got != PUBNUB_ERR_INVALID_ARGUMENT) {
            print_error("case: %s\n", r.name);
        }
        assert_int_equal(got, PUBNUB_ERR_INVALID_ARGUMENT);
        assert_int_equal(grant_code_c(c, r.opts), got);
    }
    assert_int_equal(wfx.state.sends.load(), 0);
    assert_int_equal(cfx.state.sends.load(), 0);
}

static void grant_and_revoke_without_secret_key_match_c(void** state)
{
    (void)state;
    FeatureFixture wfx;
    Client         wrapper = wfx.make();
    FeatureFixture cfx;
    Client         c = cfx.make();
    assert_int_equal(code_of(wrapper.grant_token(grant_opts()).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(grant_code_c(c, grant_opts()), PUBNUB_ERR_INVALID_ARGUMENT);
    RevokeTokenOptions r;
    r.token = "tok";
    assert_int_equal(code_of(wrapper.revoke_token(r).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    const pubnub_revoke_token_opts_t rc = revoke_c("tok");
    assert_int_equal(c_code(pubnub_revoke_token(c.native_handle(), &rc)),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(wfx.state.sends.load(), 0);
}

static void rejected_grant_does_not_leak_a_future_slot(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make(nullptr, kSecret);
    auto      issue  = [&client] { return client.grant_token(grant_opts()); };
    const int before = measure_capacity(fx.state, issue);
    assert_true(before > 0);
    const int                         sends_before = fx.state.sends.load();
    const std::vector<GrantRejection> all          = grant_rejections();
    for (int round = 0; round < before + 2; ++round) {
        for (const GrantRejection& r : all) {
            assert_int_equal(code_of(client.grant_token(r.opts).await()),
                             PUBNUB_ERR_INVALID_ARGUMENT);
        }
    }
    assert_int_equal(fx.state.sends.load(), sends_before);
    assert_int_equal(measure_capacity(fx.state, issue), before);

    /* The C layer rejects a missing secret key after it took a slot: nothing may stay taken. */
    FeatureFixture bare_fx;
    Client         bare = bare_fx.make();
    for (int round = 0; round < before + 2; ++round) {
        assert_int_equal(code_of(bare.grant_token(grant_opts()).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        RevokeTokenOptions r;
        r.token = "tok";
        assert_int_equal(code_of(bare.revoke_token(r).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
    }
}

static void grant_without_publish_key_is_rejected_like_c(void** state)
{
    (void)state;
    /* Capacity of a fully configured client, to size the leak loop. */
    FeatureFixture full_fx;
    Client         full = full_fx.make(nullptr, kSecret);
    const int      cap  = measure_capacity(
        full_fx.state, [&full] { return full.grant_token(grant_opts()); });
    assert_true(cap > 0);

    FeatureFixture wfx;
    Client         wrapper = wfx.make(nullptr, kSecret, false);
    FeatureFixture cfx;
    Client         c = cfx.make(nullptr, kSecret, false);
    for (int round = 0; round < cap + 2; ++round) {
        assert_int_equal(code_of(wrapper.grant_token(grant_opts()).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        assert_int_equal(grant_code_c(c, grant_opts()), PUBNUB_ERR_INVALID_ARGUMENT);
    }
    assert_int_equal(wfx.state.sends.load(), 0);
    assert_int_equal(cfx.state.sends.load(), 0);

    /* Revoke needs only the secret key, so it goes through on the same client, in C too. */
    set_reply(wfx, 200, kRevokeReply);
    set_reply(cfx, 200, kRevokeReply);
    RevokeTokenOptions r;
    r.token                             = "tok";
    const pubnub_revoke_token_opts_t rc = revoke_c("tok");
    assert_int_equal(code_of(wrapper.revoke_token(r).await()), PUBNUB_OK);
    assert_int_equal(c_code(pubnub_revoke_token(c.native_handle(), &rc)), PUBNUB_OK);
    assert_int_equal(wfx.state.sends.load(), 1);
}

/* ---- revoke_token ---- */

static void revoke_wire_and_result(void** state)
{
    (void)state;
    RevokeTokenOptions w;
    w.token             = "p0Tok-en_1";
    MockRequestRecord r = run_revoke(w, revoke_c("p0Tok-en_1"));
    assert_int_equal(r.method, PUBNUB_HTTP_DELETE);
    assert_string_equal(r.path.c_str(), "/v3/pam/sub-key/grant/p0Tok-en_1");
    assert_false(r.has_body);
    assert_true(r.has_param("signature"));
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);

    w.token                      = "a b/c+d=";
    w.timeout_ms                 = 77;
    pubnub_revoke_token_opts_t c = revoke_c("a b/c+d=");
    c.timeout_ms                 = 77;
    r                            = run_revoke(w, c);
    assert_string_equal(r.path.c_str(), "/v3/pam/sub-key/grant/a%20b%2Fc%2Bd%3D");
    assert_int_equal(r.timeout_ms, 77);

    /* Embedded NUL cuts the token like C. */
    w.token      = StringView("ab\0cd", 5);
    w.timeout_ms = 0;
    r            = run_revoke(w, revoke_c("ab"));
    assert_string_equal(r.path.c_str(), "/v3/pam/sub-key/grant/ab");
}

static void revoke_rejects_empty_token_like_c(void** state)
{
    (void)state;
    FeatureFixture wfx;
    Client         wrapper = wfx.make(nullptr, kSecret);
    FeatureFixture cfx;
    Client         c = cfx.make(nullptr, kSecret);

    const StringView bad[] = {StringView(), StringView(""), StringView("\0abc", 4)};
    const char* const cbad[] = {nullptr, "", ""};
    for (int i = 0; i < 3; ++i) {
        RevokeTokenOptions r;
        r.token = bad[i];
        assert_int_equal(code_of(wrapper.revoke_token(r).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        const pubnub_revoke_token_opts_t co = revoke_c(cbad[i]);
        assert_int_equal(c_code(pubnub_revoke_token(c.native_handle(), &co)),
                         PUBNUB_ERR_INVALID_ARGUMENT);
    }
    assert_int_equal(wfx.state.sends.load(), 0);
}

static void server_error_fills_the_error_for_grant_and_revoke(void** state)
{
    (void)state;
    {
        ParityRig rig(nullptr, kSecret);
        set_reply(rig, 403, kForbidden);
        Result<GrantTokenResult> res =
            rig.wrapper.grant_token(grant_opts()).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        assert_int_equal(res.error().http_status(), 403);
        assert_string_equal(res.error().message(), "Forbidden");
        const pubnub_grant_token_opts_t c = grant_c();
        pubnub_future_t f = pubnub_grant_token(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        assert_int_equal(pubnub_response_status_code(f), 403);
        assert_string_equal(view_text(pubnub_response_error_message(f)).c_str(),
                            res.error().message());
        pubnub_future_release(f);
        assert_int_equal(rig.wrapper_fx.state.cancels.load(),
                         rig.wrapper_fx.state.sends.load());
    }
    {
        ParityRig rig(nullptr, kSecret);
        set_reply(rig, 403, kForbidden);
        RevokeTokenOptions w;
        w.token                       = "tok";
        Result<RevokeTokenResult> res = rig.wrapper.revoke_token(w).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        const pubnub_revoke_token_opts_t c = revoke_c("tok");
        pubnub_future_t f = pubnub_revoke_token(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        assert_string_equal(view_text(pubnub_response_error_message(f)).c_str(),
                            res.error().message());
        pubnub_future_release(f);
    }
    {
        /* A 200 whose body flags "error":true is a failure too, as in C. */
        const char* const flagged = "{\"error\":true,\"message\":\"bad\"}";
        ParityRig         rig(nullptr, kSecret);
        set_reply(rig, 200, flagged);
        const pubnub_grant_token_opts_t c = grant_c();
        assert_int_equal(code_of(rig.wrapper.grant_token(grant_opts()).await()),
                         c_code(pubnub_grant_token(rig.c.native_handle(), &c)));
    }
}

/* ---- queue, lifecycle ---- */

static void queue_full_returns_an_immediate_error_future(void** state)
{
    (void)state;
    {
        FeatureFixture fx;
        Client         client = fx.make(nullptr, kSecret);
        assert_queue_full_then_recovers(
            fx.state, [&client] { return client.grant_token(grant_opts()); });
    }
    {
        FeatureFixture fx;
        Client         client = fx.make(nullptr, kSecret);
        assert_queue_full_then_recovers(fx.state, [&client] {
            RevokeTokenOptions r;
            r.token = "tok";
            return client.revoke_token(r);
        });
    }
}

static void moved_from_client_gives_an_error(void** state)
{
    (void)state;
    FeatureFixture     fx;
    Client             client = fx.make(nullptr, kSecret);
    Client             moved(std::move(client));
    RevokeTokenOptions r;
    r.token = "tok";
    // NOLINTBEGIN(clang-analyzer-cplusplus.Move): moved-from contract
    assert_int_equal(code_of(client.grant_token(grant_opts()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.revoke_token(r).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.parse_token("abc")), PUBNUB_ERR_NOT_INITIALIZED);
    // NOLINTEND(clang-analyzer-cplusplus.Move)
    assert_int_equal(fx.state.sends.load(), 0);
    assert_true(moved.grant_token(grant_opts()).await().ok());
}

static void grant_result_is_copied_before_the_slot_is_reused(void** state)
{
    (void)state;
    FeatureFixture fx;
    set_reply(fx, 200, kGrantReply);
    Client client = fx.make(nullptr, kSecret);

    pubnub::Future<GrantTokenResult> first = client.grant_token(grant_opts());
    const std::uint32_t              slot  = first.native_handle().slot_id;
    Result<GrantTokenResult>         a     = std::move(first).await();
    assert_true(a.ok());

    set_reply(fx, 200, "{\"data\":{\"token\":\"second\"}}");
    pubnub::Future<GrantTokenResult> second = client.grant_token(grant_opts());
    assert_int_equal(second.native_handle().slot_id, slot);
    Result<GrantTokenResult> b = std::move(second).await();
    assert_true(b.ok());
    assert_string_equal(b.value().token().c_str(), "second");
    assert_string_equal(a.value().token().c_str(), "tok123");
}

static void then_delivers_once_with_a_copied_token(void** state)
{
    (void)state;
    FeatureFixture          fx;
    std::mutex              mu;
    std::condition_variable cv;
    int                     calls = 0;
    pubnub_res_t            code  = PUBNUB_ERR_INTERNAL;
    std::string             token;
    set_reply(fx, 200, kGrantReply);
    {
        Client client = fx.make(nullptr, kSecret);
        assert_true(client.grant_token(grant_opts())
                        .then([&](Result<GrantTokenResult> r) {
                            std::lock_guard<std::mutex> lock(mu);
                            ++calls;
                            code = code_of(r);
                            if (r.ok()) {
                                token = r.value().token();
                            }
                            cv.notify_all();
                        })
                        .ok());
        assert_true(wait_until(mu, cv, [&] { return calls >= 1; }));
        assert_true(client.grant_token(grant_opts()).await().ok());
    }
    assert_int_equal(calls, 1);
    assert_int_equal(code, PUBNUB_OK);
    assert_string_equal(token.c_str(), "tok123");
}

static GrantTokenResult grant_temporary()
{
    FeatureFixture fx;
    set_reply(fx, 200, kGrantReply);
    Client client = fx.make(nullptr, kSecret);
    return client.grant_token(grant_opts()).await().take();
}

static void token_accessor_is_safe_on_temporaries(void** state)
{
    (void)state;
    /* Under cpp-asan a const-reference accessor on this temporary is a use-after-free. */
    const std::string t = grant_temporary().token();
    assert_string_equal(t.c_str(), "tok123");
    const GrantTokenResult r = grant_temporary();
    assert_true(&r.token() == &r.token());
    static_assert(std::is_reference<decltype(r.token())>::value,
                  "lvalue form is a reference");
    static_assert(!std::is_reference<decltype(grant_temporary().token())>::value,
                  "rvalue form is a value");
}

/* ---- parse_token ---- */

static void put_head(std::string& o, unsigned major, std::uint64_t n)
{
    const char m = static_cast<char>(major << 5U);
    if (n < 24) {
        o += static_cast<char>(m | static_cast<char>(n));
    } else if (n < 256) {
        o += static_cast<char>(m | 24);
        o += static_cast<char>(n);
    } else if (n < 65536) {
        o += static_cast<char>(m | 25);
        o += static_cast<char>(n >> 8U);
        o += static_cast<char>(n & 0xffU);
    } else {
        o += static_cast<char>(m | 26);
        for (int shift = 24; shift >= 0; shift -= 8) {
            o += static_cast<char>((n >> static_cast<unsigned>(shift)) & 0xffU);
        }
    }
}

static void put_text(std::string& o, const std::string& s)
{
    put_head(o, 3, s.size());
    o += s;
}

static void put_uint(std::string& o, std::uint64_t n)
{
    put_head(o, 0, n);
}

using Entries = std::vector<std::pair<std::string, std::uint32_t>>;

static void put_entries(std::string& o, const Entries& e)
{
    put_head(o, 5, e.size());
    for (const auto& each : e) {
        put_text(o, each.first);
        put_uint(o, each.second);
    }
}

static std::string base64url(const std::string& raw)
{
    static const char* const alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    std::size_t i = 0;
    for (; i + 2 < raw.size(); i += 3) {
        const unsigned v = (static_cast<unsigned char>(raw[i]) << 16U)
                         | (static_cast<unsigned char>(raw[i + 1]) << 8U)
                         | static_cast<unsigned char>(raw[i + 2]);
        out += alphabet[(v >> 18U) & 63U];
        out += alphabet[(v >> 12U) & 63U];
        out += alphabet[(v >> 6U) & 63U];
        out += alphabet[v & 63U];
    }
    if (raw.size() - i == 1) {
        const unsigned v = static_cast<unsigned char>(raw[i]) << 16U;
        out += alphabet[(v >> 18U) & 63U];
        out += alphabet[(v >> 12U) & 63U];
    } else if (raw.size() - i == 2) {
        const unsigned v = (static_cast<unsigned char>(raw[i]) << 16U)
                         | (static_cast<unsigned char>(raw[i + 1]) << 8U);
        out += alphabet[(v >> 18U) & 63U];
        out += alphabet[(v >> 12U) & 63U];
        out += alphabet[(v >> 6U) & 63U];
    }
    return out;
}

/** A CBOR token like the service issues (text keys). @p tag changes ttl and the first channel. */
static std::string make_token(unsigned           ttl,
                              const std::string& first_channel,
                              bool               with_uuid = true)
{
    std::string o;
    put_head(o, 5, with_uuid ? 7 : 6);
    put_text(o, "v");
    put_uint(o, 2);
    put_text(o, "t");
    put_uint(o, 1700000000ULL);
    put_text(o, "ttl");
    put_uint(o, ttl);
    if (with_uuid) {
        put_text(o, "uuid");
        put_text(o, "auth-user");
    }
    put_text(o, "res");
    put_head(o, 5, 3);
    put_text(o, "chan");
    put_entries(o,
                Entries{
                    {first_channel, 3},
                    {"ch2",         7}
    });
    put_text(o, "grp");
    put_entries(o,
                Entries{
                    {"g1", 1}
    });
    put_text(o, "uuid");
    put_entries(o,
                Entries{
                    {"u1", 32}
    });
    put_text(o, "pat");
    put_head(o, 5, 3);
    put_text(o, "chan");
    put_entries(o,
                Entries{
                    {"^c.*$", 1},
                    {"^d.*$", 2}
    });
    put_text(o, "grp");
    put_entries(o,
                Entries{
                    {"^g.*$", 8}
    });
    put_text(o, "uuid");
    put_entries(o,
                Entries{
                    {"^u.*$", 128}
    });
    put_text(o, "cat");
    put_head(o, 5, 2);
    put_text(o, "chan");
    put_uint(o, 32);
    put_text(o, "uuid");
    /* Different from the channel value, so swapped category fields show. */
    put_uint(o, 0);
    return base64url(o);
}

static std::string res_text(const char*                             tag,
                            const std::vector<ParsedTokenResource>& list)
{
    std::string out = std::string(tag) + std::to_string(list.size()) + ":";
    for (const ParsedTokenResource& r : list) {
        out += r.name + "=" + std::to_string(r.permissions) + ";";
    }
    return out;
}

static std::string dump(const ParsedToken& t)
{
    return "v" + std::to_string(t.version()) + " t" + std::to_string(t.timestamp())
         + " ttl" + std::to_string(t.ttl()) + " uuid[" + t.authorized_uuid()
         + "] cat" + std::to_string(t.channels_category_permissions()) + "/"
         + std::to_string(t.uuids_category_permissions()) + " "
         + res_text("ch", t.channels()) + " " + res_text("gr", t.groups()) + " "
         + res_text("uu", t.uuids()) + " " + res_text("pc", t.channel_patterns())
         + " " + res_text("pg", t.group_patterns()) + " "
         + res_text("pu", t.uuid_patterns());
}

using CAt = pubnub_parsed_token_resource_t (*)(pubnub_context_t*, std::size_t);

static std::string
c_res_text(pubnub_context_t* ctx, const char* tag, CAt at, std::uint32_t count)
{
    std::string out = std::string(tag) + std::to_string(count) + ":";
    for (std::uint32_t i = 0; i < count; ++i) {
        const pubnub_parsed_token_resource_t r = at(ctx, i);
        out += view_text(r.name) + "=" + std::to_string(r.permissions) + ";";
    }
    return out;
}

/** The same dump from the C parse and accessors; fills @p code with the C status. */
static std::string dump_c(pubnub_context_t* ctx, const char* token, pubnub_res_t* code)
{
    pubnub_parse_token_opts_t o = pubnub_parse_token_opts_t();
    o.token                     = token;
    pubnub_parsed_token_t t     = pubnub_parsed_token_t();
    *code                       = pubnub_parse_token(ctx, &o, &t);
    if (*code != PUBNUB_OK) {
        return std::string();
    }
    return "v" + std::to_string(t.version) + " t" + std::to_string(t.timestamp)
         + " ttl" + std::to_string(t.ttl) + " uuid[" + view_text(t.authorized_uuid)
         + "] cat" + std::to_string(t.channels_category_permissions) + "/"
         + std::to_string(t.uuids_category_permissions) + " "
         + c_res_text(ctx, "ch", &pubnub_parsed_token_channel_at, t.channel_count)
         + " "
         + c_res_text(ctx, "gr", &pubnub_parsed_token_group_at, t.group_count) + " "
         + c_res_text(ctx, "uu", &pubnub_parsed_token_uuid_at, t.uuid_count) + " "
         + c_res_text(ctx,
                      "pc",
                      &pubnub_parsed_token_channel_pattern_at,
                      t.channel_pattern_count)
         + " "
         + c_res_text(ctx, "pg", &pubnub_parsed_token_group_pattern_at, t.group_pattern_count)
         + " "
         + c_res_text(
               ctx, "pu", &pubnub_parsed_token_uuid_pattern_at, t.uuid_pattern_count);
}

static void parse_token_reads_every_field_like_c(void** state)
{
    (void)state;
    ParityRig         rig(nullptr, kSecret);
    const std::string token = make_token(60, "ch1");

    Result<ParsedToken> res = rig.wrapper.parse_token(token);
    assert_true(res.ok());
    pubnub_res_t c_res = PUBNUB_ERR_INTERNAL;
    const std::string c_dump = dump_c(rig.c.native_handle(), token.c_str(), &c_res);
    assert_int_equal(c_res, PUBNUB_OK);
    assert_string_equal(dump(res.value()).c_str(), c_dump.c_str());

    const ParsedToken& t = res.value();
    assert_string_equal(
        dump(t).c_str(),
        "v2 t1700000000 ttl60 uuid[auth-user] cat32/0 ch2:ch1=3;ch2=7; "
        "gr1:g1=1; "
        "uu1:u1=32; pc2:^c.*$=1;^d.*$=2; pg1:^g.*$=8; pu1:^u.*$=128;");
    assert_int_equal(t.version(), 2);
    assert_true(t.timestamp() == 1700000000ULL);
    assert_int_equal(t.ttl(), 60);
    assert_string_equal(t.authorized_uuid().c_str(), "auth-user");
    assert_int_equal(t.channels_category_permissions(), AccessPermission::get);
    assert_int_equal(t.uuids_category_permissions(), 0);

    /* Indexed accessors: in range, and the empty entry out of range like the C ones. */
    assert_string_equal(t.channel(1).name.c_str(), "ch2");
    assert_int_equal(t.channel(1).permissions, 7);
    assert_string_equal(t.group(0).name.c_str(), "g1");
    assert_string_equal(t.uuid(0).name.c_str(), "u1");
    assert_string_equal(t.channel_pattern(1).name.c_str(), "^d.*$");
    assert_string_equal(t.group_pattern(0).name.c_str(), "^g.*$");
    assert_string_equal(t.uuid_pattern(0).name.c_str(), "^u.*$");
    assert_string_equal(t.channel(2).name.c_str(), "");
    assert_int_equal(t.channel(2).permissions, 0);
    assert_string_equal(t.uuid_pattern(99).name.c_str(), "");
}

static void parse_token_without_uuid_has_an_empty_authorized_uuid(void** state)
{
    (void)state;
    ParityRig           rig;
    const std::string   token = make_token(5, "x", false);
    Result<ParsedToken> res   = rig.wrapper.parse_token(token);
    assert_true(res.ok());
    pubnub_res_t code = PUBNUB_ERR_INTERNAL;
    const std::string c_dump = dump_c(rig.c.native_handle(), token.c_str(), &code);
    assert_int_equal(code, PUBNUB_OK);
    assert_string_equal(dump(res.value()).c_str(), c_dump.c_str());
    assert_string_equal(res.value().authorized_uuid().c_str(), "");
    assert_int_equal(res.value().ttl(), 5);
}

static void parse_token_result_survives_the_next_parse_and_the_client(void** state)
{
    (void)state;
    ParsedToken kept;
    {
        FeatureFixture fx;
        Client         client = fx.make();
        kept = client.parse_token(make_token(60, "first")).take();
        /* The C view of the first parse is gone after the next one; the copy must not be. */
        Result<ParsedToken> second = client.parse_token(make_token(7, "second"));
        assert_true(second.ok());
        assert_int_equal(second.value().ttl(), 7);
        assert_string_equal(second.value().channel(0).name.c_str(), "second");
    }
    assert_int_equal(kept.ttl(), 60);
    assert_string_equal(kept.channel(0).name.c_str(), "first");
    assert_string_equal(kept.authorized_uuid().c_str(), "auth-user");
}

static void parse_token_failures_match_c(void** state)
{
    (void)state;
    FeatureFixture wfx;
    Client         wrapper = wfx.make();
    FeatureFixture cfx;
    Client         c = cfx.make();

    struct Case {
        StringView  token;
        const char* c_token;
    };

    const Case cases[] = {
        {StringView(), nullptr},
        {StringView(""), ""},
        {StringView("\0abc", 4), ""},
        {"!!!not-a-token!!!", "!!!not-a-token!!!"},
        {"AAAA", "AAAA"},
        {"gA", "gA"},
        {"oQ", "oQ"},
    };
    for (const Case& cs : cases) {
        Result<ParsedToken> res   = wrapper.parse_token(cs.token);
        pubnub_res_t        c_res = PUBNUB_OK;
        (void)dump_c(c.native_handle(), cs.c_token, &c_res);
        assert_int_not_equal(c_res, PUBNUB_OK);
        assert_int_equal(code_of(res), c_res);
    }
    assert_int_equal(code_of(wrapper.parse_token(StringView())),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(code_of(wrapper.parse_token(StringView(""))),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(code_of(wrapper.parse_token("!!!not-a-token!!!")),
                     PUBNUB_ERR_SERIALIZATION);
    /* A failed parse leaves the context usable and sends nothing. */
    assert_true(wrapper.parse_token(make_token(1, "ok")).ok());
    assert_int_equal(wfx.state.sends.load(), 0);
}

static void parsed_token_accessors_on_temporaries_return_owned_values(void** state)
{
    (void)state;
    FeatureFixture    fx;
    Client            client = fx.make();
    const std::string token  = make_token(60, "ch1");
    auto              temp   = [&] { return client.parse_token(token).take(); };

    /* Under cpp-asan a const-reference accessor on these temporaries is a use-after-free. */
    const std::string name = temp().channel(0).name;
    assert_string_equal(name.c_str(), "ch1");
    std::string all;
    for (const ParsedTokenResource& r : temp().channels()) {
        all += r.name + ";";
    }
    assert_string_equal(all.c_str(), "ch1;ch2;");
    assert_string_equal(temp().authorized_uuid().c_str(), "auth-user");

    const ParsedToken named = temp();
    assert_true(&named.channel(1) == &named.channels()[1]);
    static_assert(std::is_reference<decltype(named.channel(0))>::value,
                  "lvalue is a reference");
    static_assert(!std::is_reference<decltype(temp().channel(0))>::value,
                  "rvalue is a value");
    static_assert(!std::is_reference<decltype(temp().channels())>::value,
                  "rvalue is a value");
    static_assert(!std::is_reference<decltype(temp().authorized_uuid())>::value,
                  "rvalue is a value");
}

static void concurrent_parse_token_calls_are_serialized(void** state)
{
    (void)state;
    FeatureFixture    fx;
    Client            client = fx.make();
    const std::string a      = make_token(11, "alpha");
    const std::string b      = make_token(22, "beta");
    std::atomic<int>  bad(0);

    auto worker = [&](const std::string& token, unsigned ttl, const char* first) {
        for (int i = 0; i < 300; ++i) {
            Result<ParsedToken> r = client.parse_token(token);
            if (!r.ok() || r.value().ttl() != ttl || r.value().channels().size() != 2
                || r.value().channel(0).name != first) {
                ++bad;
            }
        }
    };
    std::thread t1(worker, std::cref(a), 11U, "alpha");
    std::thread t2(worker, std::cref(b), 22U, "beta");
    t1.join();
    t2.join();
    assert_int_equal(bad.load(), 0);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(grant_minimal_wire_and_result),
        cmocka_unit_test(grant_full_wire),
        cmocka_unit_test(grant_ttl_boundaries_are_forwarded),
        cmocka_unit_test(grant_only_category_permission_is_enough),
        cmocka_unit_test(grant_text_fields_follow_c_string_rules),
        cmocka_unit_test(grant_missing_and_malformed_reply_reads_like_c),
        cmocka_unit_test(rejected_grant_is_invalid_argument_and_matches_c),
        cmocka_unit_test(grant_and_revoke_without_secret_key_match_c),
        cmocka_unit_test(rejected_grant_does_not_leak_a_future_slot),
        cmocka_unit_test(grant_without_publish_key_is_rejected_like_c),
        cmocka_unit_test(revoke_wire_and_result),
        cmocka_unit_test(revoke_rejects_empty_token_like_c),
        cmocka_unit_test(server_error_fills_the_error_for_grant_and_revoke),
        cmocka_unit_test(queue_full_returns_an_immediate_error_future),
        cmocka_unit_test(moved_from_client_gives_an_error),
        cmocka_unit_test(grant_result_is_copied_before_the_slot_is_reused),
        cmocka_unit_test(then_delivers_once_with_a_copied_token),
        cmocka_unit_test(token_accessor_is_safe_on_temporaries),
        cmocka_unit_test(parse_token_reads_every_field_like_c),
        cmocka_unit_test(parse_token_without_uuid_has_an_empty_authorized_uuid),
        cmocka_unit_test(parse_token_result_survives_the_next_parse_and_the_client),
        cmocka_unit_test(parse_token_failures_match_c),
        cmocka_unit_test(parsed_token_accessors_on_temporaries_return_owned_values),
        cmocka_unit_test(concurrent_parse_token_calls_are_serialized),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
