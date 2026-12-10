/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::publish through the real SDK on the mock transport.
 *
 * Wire parity: most tests run the wrapper call on one context and the equivalent direct C call
 * (pubnub_publish with pubnub_publish_opts_t) on a second one, then compare every field the
 * transport saw (ParityRig / assert_same_wire) and additionally pin the literal wire values the
 * C layer is documented to produce. Rejected inputs are proved not to leak a future slot by
 * comparing the number of requests the client accepts before and after (measure_capacity).
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "cpp/core/feature_fixture.hpp"

using pubnub::Client;
using pubnub::Json;
using pubnub::PublishCompress;
using pubnub::PublishMethod;
using pubnub::PublishOptions;
using pubnub::PublishResult;
using pubnub::PublishStore;
using pubnub::Result;
using pubnub::StringView;

static const char* const kPrefix = "/publish/pub-key/sub-key/0/ch/0";
static const char* const kToken  = "17000000000000000";

static PublishOptions base_opts()
{
    PublishOptions opts;
    opts.channel = "ch";
    opts.message = "\"hello\"";
    return opts;
}

static pubnub_publish_opts_t base_c_opts()
{
    /* Value-initialized: all zero, the same as PUBNUB_PUBLISH_OPTS_INIT, without the C++
     * missing-field-initializers warning that macro triggers. */
    pubnub_publish_opts_t c = pubnub_publish_opts_t();
    c.channel               = "ch";
    c.message               = "\"hello\"";
    return c;
}

/*
 * Runs @p w on the wrapper and @p c through the C API on separate contexts, asserts both succeed
 * with the same timetoken and the same wire request, and returns that request.
 */
static MockRequestRecord run_both(const PublishOptions&        w,
                                  const pubnub_publish_opts_t& c,
                                  pubnub_crypto_module_t* crypto_module = nullptr)
{
    ParityRig             rig(crypto_module);
    Result<PublishResult> res = rig.wrapper.publish(w).await();
    assert_true(res.ok());
    std::string c_token;
    assert_int_equal(c_finish(pubnub_publish(rig.c.native_handle(), &c),
                              &pubnub_publish_result_timetoken,
                              &c_token),
                     PUBNUB_OK);
    assert_string_equal(res.value().timetoken().c_str(), c_token.c_str());
    assert_string_equal(res.value().timetoken().c_str(), kToken);

    MockRequestRecord w_wire;
    MockRequestRecord c_wire;
    rig.expect_one_request_each(&w_wire, &c_wire);
    assert_same_wire(w_wire, c_wire);
    return w_wire;
}

static void defaults_match_c_init_on_the_wire(void** state)
{
    (void)state;
    /* PublishOptions with only channel and message set is what PUBNUB_PUBLISH_OPTS_INIT gives. */
    const MockRequestRecord r = run_both(base_opts(), base_c_opts());
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(r.path.c_str(),
                        "/publish/pub-key/sub-key/0/ch/0/%22hello%22");
    assert_false(r.has_body);
    assert_int_equal(r.compress_body, 0);
    assert_false(r.has_param("store"));
    assert_false(r.has_param("ttl"));
    assert_false(r.has_param("meta"));
    assert_false(r.has_param("custom_message_type"));
    assert_true(r.has_param("pnsdk"));
    /* No override: the context's transaction timeout applies. */
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);
}

static void store_values_reach_the_wire(void** state)
{
    (void)state;

    struct Row {
        PublishStore           wrapper;
        pubnub_publish_store_t c;
        const char*            expected; /* nullptr: the parameter is absent */
    };

    const Row rows[] = {
        {PublishStore::AccountDefault, PUBNUB_PUBLISH_STORE_ACCOUNT_DEFAULT, nullptr},
        {PublishStore::Yes,            PUBNUB_PUBLISH_STORE_YES,             "1"    },
        {PublishStore::No,             PUBNUB_PUBLISH_STORE_NO,              "0"    },
    };
    for (const Row& row : rows) {
        PublishOptions        w   = base_opts();
        pubnub_publish_opts_t c   = base_c_opts();
        w.store                   = row.wrapper;
        c.store                   = row.c;
        const MockRequestRecord r = run_both(w, c);
        if (row.expected == nullptr) {
            assert_false(r.has_param("store"));
        } else {
            assert_true(r.has_param("store"));
            assert_string_equal(r.param("store").c_str(), row.expected);
        }
    }
}

static void ttl_reaches_the_wire_unless_store_is_no(void** state)
{
    (void)state;

    struct Row {
        PublishStore           wrapper;
        pubnub_publish_store_t c;
        bool                   ttl_sent;
    };

    const Row rows[] = {
        {PublishStore::AccountDefault, PUBNUB_PUBLISH_STORE_ACCOUNT_DEFAULT, true },
        {PublishStore::Yes,            PUBNUB_PUBLISH_STORE_YES,             true },
        {PublishStore::No,             PUBNUB_PUBLISH_STORE_NO,              false},
    };
    for (const Row& row : rows) {
        PublishOptions        w   = base_opts();
        pubnub_publish_opts_t c   = base_c_opts();
        w.store                   = row.wrapper;
        w.ttl                     = 24;
        c.store                   = row.c;
        c.ttl                     = 24;
        const MockRequestRecord r = run_both(w, c);
        assert_int_equal(r.has_param("ttl"), row.ttl_sent);
        if (row.ttl_sent) {
            assert_string_equal(r.param("ttl").c_str(), "24");
        }
    }
}

static void meta_text_reaches_the_wire(void** state)
{
    (void)state;
    PublishOptions        w   = base_opts();
    pubnub_publish_opts_t c   = base_c_opts();
    w.meta                    = "{\"k\":1}";
    c.meta                    = "{\"k\":1}";
    const MockRequestRecord r = run_both(w, c);
    assert_string_equal(r.param("meta").c_str(), "%7B%22k%22%3A1%7D");
}

static void meta_length_counted_view_is_honoured(void** state)
{
    (void)state;
    /* The view covers 7 bytes of a longer buffer that is not NUL-terminated there. */
    static const char     buffer[] = "{\"k\":1}trailing";
    PublishOptions        w        = base_opts();
    pubnub_publish_opts_t c        = base_c_opts();
    w.meta                         = StringView(buffer, 7);
    c.meta                         = buffer;
    c.meta_len                     = 7;
    const MockRequestRecord r      = run_both(w, c);
    assert_string_equal(r.param("meta").c_str(), "%7B%22k%22%3A1%7D");
}

static void meta_json_equals_meta_text(void** state)
{
    (void)state;
    Json meta{
        {"k", 1}
    };
    PublishOptions        w   = base_opts();
    pubnub_publish_opts_t c   = base_c_opts();
    w.meta_value              = &meta;
    c.meta                    = "{\"k\":1}";
    const MockRequestRecord r = run_both(w, c);
    assert_string_equal(r.param("meta").c_str(), "%7B%22k%22%3A1%7D");
}

static void custom_message_type_reaches_the_wire(void** state)
{
    (void)state;
    PublishOptions        w   = base_opts();
    pubnub_publish_opts_t c   = base_c_opts();
    w.custom_message_type     = "my-type";
    c.custom_message_type     = "my-type";
    const MockRequestRecord r = run_both(w, c);
    assert_string_equal(r.param("custom_message_type").c_str(), "my-type");
}

static void post_sends_the_message_as_body(void** state)
{
    (void)state;
    PublishOptions        w   = base_opts();
    pubnub_publish_opts_t c   = base_c_opts();
    w.method                  = PublishMethod::Post;
    w.compress                = PublishCompress::No;
    c.method                  = PUBNUB_PUBLISH_METHOD_POST;
    c.compress                = PUBNUB_PUBLISH_COMPRESS_NO;
    const MockRequestRecord r = run_both(w, c);
    assert_int_equal(r.method, PUBNUB_HTTP_POST);
    assert_string_equal(r.path.c_str(), kPrefix);
    assert_true(r.has_body);
    assert_string_equal(r.body.c_str(), "\"hello\"");
    assert_true(r.has_header("Content-Type"));
    assert_false(r.has_header("Content-Encoding"));
    assert_int_equal(r.compress_body, 0);
}

static void compress_follows_the_c_semantics(void** state)
{
    (void)state;

    struct Row {
        PublishMethod             method;
        pubnub_publish_method_t   c_method;
        PublishCompress           compress;
        pubnub_publish_compress_t c_compress;
    };

    const Row rows[] = {
        {PublishMethod::Post,
         PUBNUB_PUBLISH_METHOD_POST, PublishCompress::Default,
         PUBNUB_PUBLISH_COMPRESS_DEFAULT},
        {PublishMethod::Post,
         PUBNUB_PUBLISH_METHOD_POST, PublishCompress::Yes,
         PUBNUB_PUBLISH_COMPRESS_YES    },
        {PublishMethod::Post,
         PUBNUB_PUBLISH_METHOD_POST, PublishCompress::No,
         PUBNUB_PUBLISH_COMPRESS_NO     },
        /* GET has no body, so a compress request is ignored. */
        {PublishMethod::Get,
         PUBNUB_PUBLISH_METHOD_GET,  PublishCompress::Yes,
         PUBNUB_PUBLISH_COMPRESS_YES    },
    };
    for (const Row& row : rows) {
        PublishOptions        w   = base_opts();
        pubnub_publish_opts_t c   = base_c_opts();
        w.method                  = row.method;
        w.compress                = row.compress;
        c.method                  = row.c_method;
        c.compress                = row.c_compress;
        const MockRequestRecord r = run_both(w, c);

        const bool compressed = PUBNUB_ENABLE_REQUEST_COMPRESSION
                             && row.method == PublishMethod::Post
                             && row.compress != PublishCompress::No;
        assert_int_equal(r.compress_body, compressed ? 1 : 0);
        assert_int_equal(r.has_header("Content-Encoding"), compressed);
    }
}

static void timeout_override_reaches_the_request(void** state)
{
    (void)state;
    PublishOptions        w            = base_opts();
    pubnub_publish_opts_t c            = base_c_opts();
    w.timeout_ms                       = 7777;
    c.timeout_ms                       = 7777;
    const MockRequestRecord overridden = run_both(w, c);
    assert_int_equal(overridden.timeout_ms, 7777);

    const MockRequestRecord defaulted = run_both(base_opts(), base_c_opts());
    assert_int_not_equal(defaulted.timeout_ms, 7777);
}

static void length_counted_message_is_honoured(void** state)
{
    (void)state;
    /* Five bytes of a longer buffer: the quoted string, without the trailing text. */
    static const char     buffer[] = "\"abc\"XYZ";
    PublishOptions        w        = base_opts();
    pubnub_publish_opts_t c        = base_c_opts();
    w.message                      = StringView(buffer, 5);
    c.message                      = buffer;
    c.message_len                  = 5;
    const MockRequestRecord r      = run_both(w, c);
    assert_string_equal(r.path.c_str(), "/publish/pub-key/sub-key/0/ch/0/%22abc%22");
}

static void all_options_together_match_c(void** state)
{
    (void)state;
    Json meta{
        {"region", "eu"}
    };
    PublishOptions w      = base_opts();
    w.method              = PublishMethod::Post;
    w.compress            = PublishCompress::Yes;
    w.store               = PublishStore::Yes;
    w.ttl                 = 6;
    w.meta_value          = &meta;
    w.custom_message_type = "text-message";
    w.timeout_ms          = 4321;

    pubnub_publish_opts_t c = base_c_opts();
    c.method                = PUBNUB_PUBLISH_METHOD_POST;
    c.compress              = PUBNUB_PUBLISH_COMPRESS_YES;
    c.store                 = PUBNUB_PUBLISH_STORE_YES;
    c.ttl                   = 6;
    c.meta                  = "{\"region\":\"eu\"}";
    c.custom_message_type   = "text-message";
    c.timeout_ms            = 4321;

    const MockRequestRecord r = run_both(w, c);
    assert_string_equal(r.param("store").c_str(), "1");
    assert_string_equal(r.param("ttl").c_str(), "6");
    assert_string_equal(r.param("custom_message_type").c_str(), "text-message");
    assert_int_equal(r.timeout_ms, 4321);
}

static void json_message_equals_raw_message_on_the_wire(void** state)
{
    (void)state;
    Json value{
        {"name", "x y \"q\""},
        {"n",    42         },
        {"ok",   true       },
        {"list", {1, 2}     },
        {"none", nullptr    },
    };

    for (const PublishMethod method : {PublishMethod::Get, PublishMethod::Post}) {
        /* Reference text: what the context's serialization provider makes of the same tree. */
        FeatureFixture      fx;
        Client              client = fx.make();
        Result<std::string> text =
            value.serialize(pubnub_serialization(client.native_handle()));
        assert_true(text.ok());

        PublishOptions raw = base_opts();
        raw.method         = method;
        raw.compress = PublishCompress::No; /* keep the POST body readable */
        raw.message  = text.value();
        PublishOptions tree = base_opts();
        tree.method         = method;
        tree.compress       = PublishCompress::No;
        tree.message        = StringView();
        tree.message_value  = &value;

        assert_true(client.publish(raw).await().ok());
        assert_true(client.publish(tree).await().ok());
        assert_int_equal(fx.state.request_count(), 2);
        assert_same_wire(fx.state.request_at(0), fx.state.request_at(1));
        if (method == PublishMethod::Post) {
            assert_true(fx.state.request_at(1).body == text.value());
        }
    }

    /* Absolute check for a small tree. */
    Json small{
        {"a", 1}
    };
    PublishOptions w          = base_opts();
    w.message                 = StringView();
    w.message_value           = &small;
    pubnub_publish_opts_t c   = base_c_opts();
    c.message                 = "{\"a\":1}";
    const MockRequestRecord r = run_both(w, c);
    assert_string_equal(r.path.c_str(),
                        "/publish/pub-key/sub-key/0/ch/0/%7B%22a%22%3A1%7D");
}

static void json_tree_is_borrowed_for_the_call_only(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();
    fx.state.set_hold(true);

    pubnub::Future<PublishResult> fut;
    {
        Json value{
            {"a", 1}
        };
        PublishOptions opts = base_opts();
        opts.method         = PublishMethod::Post;
        opts.compress = PublishCompress::No; /* keep the POST body readable */
        opts.message  = StringView();
        opts.message_value = &value;
        fut                = client.publish(opts);
        /* The tree the wrapper built is already gone; `value` dies at the end of this block. */
    }
    assert_true(fut.valid());
    assert_int_equal(fut.status(), PUBNUB_IN_PROGRESS);
    assert_true(fx.state.request_at(0).body == "{\"a\":1}");

    fx.state.set_hold(false);
    Result<PublishResult> res = std::move(fut).await();
    assert_true(res.ok());
    assert_true(fx.state.request_at(0).body == "{\"a\":1}");
}

/* ------------------------------------------------------------------------------------------ */
/* Rejected input */
/* ------------------------------------------------------------------------------------------ */

struct Rejection {
    const char*    name;
    PublishOptions options;
    pubnub_res_t   code;
};

static std::vector<Rejection> rejections(const Json& nan_tree)
{
    std::vector<Rejection> out;
    const std::string      backing = "chXY";
    Json                   tree{
        {"a", 1}
    };

    {
        PublishOptions o = base_opts();
        o.channel        = StringView();
        out.push_back({"null channel", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    {
        PublishOptions o = base_opts();
        o.channel        = "";
        out.push_back({"empty channel", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    {
        /* Non-null, empty, and followed by text: C must see "" and not read "chXY". */
        PublishOptions o = base_opts();
        o.channel        = StringView(backing.data(), 0);
        out.push_back({"empty substring channel", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    {
        PublishOptions o = base_opts();
        o.message_value  = &tree;
        out.push_back({"both message forms", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    {
        PublishOptions o = base_opts();
        o.message        = StringView();
        out.push_back({"no message", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    {
        PublishOptions o = base_opts();
        o.meta           = "{}";
        o.meta_value     = &tree;
        out.push_back({"both meta forms", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    {
        PublishOptions o = base_opts();
        o.message        = StringView();
        o.message_value  = &nan_tree;
        out.push_back(
            {"message tree conversion failure", o, PUBNUB_ERR_SERIALIZATION});
    }
    {
        PublishOptions o = base_opts();
        o.meta_value     = &nan_tree;
        out.push_back({"meta tree conversion failure", o, PUBNUB_ERR_SERIALIZATION});
    }
    {
        PublishOptions o = base_opts();
        // An enum class has a fixed underlying type, so the out-of-range value is defined and the
        // wrapper must reject it at runtime (same for store and compress below).
        // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
        o.method = static_cast<PublishMethod>(99);
        out.push_back({"method out of range", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    {
        PublishOptions o = base_opts();
        // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): see the method case above
        o.store = static_cast<PublishStore>(99);
        out.push_back({"store out of range", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    {
        PublishOptions o = base_opts();
        // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): see the method case above
        o.compress = static_cast<PublishCompress>(99);
        out.push_back({"compress out of range", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    return out;
}

static void rejected_input_reports_the_documented_error(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();
    const Json nan_tree = Json::array({std::numeric_limits<double>::quiet_NaN()});

    for (const Rejection& r : rejections(nan_tree)) {
        Result<PublishResult> res = client.publish(r.options).await();
        if (res.ok() || res.error().code() != r.code) {
            print_error("case: %s\n", r.name);
        }
        assert_false(res.ok());
        assert_int_equal(res.error().code(), r.code);
    }
    assert_int_equal(fx.state.sends.load(), 0);
}

static void rejected_input_does_not_leak_a_future_slot(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();
    const Json nan_tree = Json::array({std::numeric_limits<double>::quiet_NaN()});

    auto      issue  = [&client] { return client.publish(base_opts()); };
    const int before = measure_capacity(fx.state, issue);
    assert_true(before > 0);
    const int sends_before = fx.state.sends.load();

    /* More rounds than the client has slots: a single leak per round would exhaust it. */
    for (int round = 0; round < before + 2; ++round) {
        for (const Rejection& r : rejections(nan_tree)) {
            Result<PublishResult> res = client.publish(r.options).await();
            assert_false(res.ok());
        }
    }
    assert_int_equal(fx.state.sends.load(), sends_before);
    assert_int_equal(measure_capacity(fx.state, issue), before);
}

static void invalid_json_text_is_forwarded_and_rejected_by_the_server(void** state)
{
    (void)state;
    /* The wrapper does not parse message text (the C layer does not either): the server decides. */
    FeatureFixture fx;
    fx.state.status_code = 400;
    fx.state.body        = "[0,\"Invalid JSON\",\"17000000000000000\"]";
    Client client        = fx.make();

    PublishOptions opts       = base_opts();
    opts.message              = "{not json";
    Result<PublishResult> res = client.publish(opts).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
    assert_int_equal(res.error().http_status(), 400);
    assert_string_equal(fx.state.request_at(0).path.c_str(),
                        "/publish/pub-key/sub-key/0/ch/0/%7Bnot%20json");

    /* Same request through C on the same context: the same status and message. */
    pubnub_publish_opts_t c = base_c_opts();
    c.message               = "{not json";
    pubnub_future_t f       = pubnub_publish(client.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
    assert_int_equal(pubnub_response_status_code(f), 400);
    const pubnub_string_view_t m = pubnub_response_error_message(f);
    assert_string_equal(std::string(m.ptr, m.len).c_str(), res.error().message());
    pubnub_future_release(f);
}

static void service_error_response_fills_the_error(void** state)
{
    (void)state;
    FeatureFixture fx;
    fx.state.status_code = 403;
    fx.state.body = "{\"status\":403,\"error\":true,\"message\":\"Forbidden\","
                    "\"service\":\"Access Manager\","
                    "\"payload\":{\"channels\":[\"ch1\",\"ch2\"]}}";
    Client client = fx.make();

    Result<PublishResult> res = client.publish(base_opts()).await();
    assert_false(res.ok());
    const pubnub::Error& err = res.error();
    assert_int_equal(err.code(), PUBNUB_ERR_SERVER);
    assert_int_equal(err.http_status(), 403);
    assert_string_equal(err.message(), "Forbidden");
    assert_true(err.service_error().error_flag);
    assert_string_equal(err.service_error().service.c_str(), "Access Manager");
    assert_int_equal(err.service_error().channel_count(), 2);
    assert_string_equal(err.service_error().channel_at(0).c_str(), "ch1");
    assert_string_equal(err.service_error().channel_at(1).c_str(), "ch2");
    /* The failed request's slot was released (the completed request's handle is reclaimed). */
    assert_int_equal(fx.state.cancels.load(), fx.state.sends.load());
}

static void logical_error_in_a_200_response_is_a_server_error(void** state)
{
    (void)state;
    FeatureFixture fx;
    fx.state.body = "[0,\"Error message\"]";
    Client client = fx.make();

    Result<PublishResult> res = client.publish(base_opts()).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
    assert_int_equal(res.error().http_status(), 200);
}

static void result_is_copied_before_the_slot_is_reused(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();

    pubnub::Future<PublishResult> first = client.publish(base_opts());
    const std::uint32_t           slot  = first.native_handle().slot_id;
    Result<PublishResult>         a     = std::move(first).await();
    assert_true(a.ok());
    assert_string_equal(a.value().timetoken().c_str(), kToken);

    /* The next request reuses the released slot and its response overwrites the old body. */
    fx.state.body                        = "[1,\"Sent\",\"17999999999999999\"]";
    pubnub::Future<PublishResult> second = client.publish(base_opts());
    assert_int_equal(second.native_handle().slot_id, slot);
    Result<PublishResult> b = std::move(second).await();
    assert_true(b.ok());
    assert_string_equal(b.value().timetoken().c_str(), "17999999999999999");
    assert_string_equal(a.value().timetoken().c_str(), kToken);
}

static void result_outlives_the_client(void** state)
{
    (void)state;
    FeatureFixture fx;
    PublishResult  kept("");
    {
        Client client = fx.make();
        kept          = client.publish(base_opts()).await().take();
    }
    assert_string_equal(kept.timetoken().c_str(), kToken);
}

static void then_delivers_once(void** state)
{
    (void)state;
    FeatureFixture fx;
    ThenProbe      probe;
    {
        Client client = fx.make();
        assert_true(
            client.publish(base_opts())
                .then([&probe](Result<PublishResult> r) { probe.record(r); })
                .ok());
        assert_true(probe.wait_calls(1));
        /* A second request after the first delivery: still exactly one delivery for the first. */
        assert_true(client.publish(base_opts()).await().ok());
    }
    /* Client destruction joined the SDK thread: nothing can still arrive. */
    assert_int_equal(probe.count(), 1);
    assert_int_equal(probe.code, PUBNUB_OK);
    assert_string_equal(probe.timetoken.c_str(), kToken);
}

static void then_delivers_the_server_error_once(void** state)
{
    (void)state;
    FeatureFixture fx;
    fx.state.status_code = 403;
    fx.state.body = "{\"status\":403,\"error\":true,\"message\":\"Forbidden\"}";
    ThenProbe probe;
    {
        Client client = fx.make();
        assert_true(
            client.publish(base_opts())
                .then([&probe](Result<PublishResult> r) { probe.record(r); })
                .ok());
        assert_true(probe.wait_calls(1));
    }
    assert_int_equal(probe.count(), 1);
    assert_int_equal(probe.code, PUBNUB_ERR_SERVER);
}

static void moved_from_client_gives_an_error_future(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();
    Client         moved(std::move(client));

    // NOLINTNEXTLINE(clang-analyzer-cplusplus.Move): moved-from contract
    pubnub::Future<PublishResult> fut = client.publish(base_opts());
    assert_true(fut.valid());
    Result<PublishResult> res = std::move(fut).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(fx.state.sends.load(), 0);

    /* The moved-to client still works. */
    assert_true(moved.publish(base_opts()).await().ok());
}

static void missing_publish_key_is_rejected(void** state)
{
    (void)state;
    FeatureFixture fx;
    pubnub::Config cfg     = mock_config(&fx.transport);
    cfg.publish_key        = StringView();
    Result<Client> created = Client::create(std::move(cfg));
    assert_true(created.ok());
    Client client = created.take();

    Result<PublishResult> res = client.publish(base_opts()).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(fx.state.sends.load(), 0);
}

static const char* const kInvalidJsonBody =
    "[0,\"Invalid JSON\",\"17000000000000000\"]";

/*
 * Both sides get a 400 for the same request: the wrapper and the direct C call must fail with
 * the same server error and put the same request on the wire. Returns that request.
 */
static MockRequestRecord run_both_server_rejects(const PublishOptions&        w,
                                                 const pubnub_publish_opts_t& c)
{
    ParityRig rig;
    for (FeatureFixture* fx : {&rig.wrapper_fx, &rig.c_fx}) {
        fx->state.status_code = 400;
        fx->state.body        = kInvalidJsonBody;
    }
    Result<PublishResult> res = rig.wrapper.publish(w).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
    assert_int_equal(res.error().http_status(), 400);

    pubnub_future_t f = pubnub_publish(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
    assert_int_equal(pubnub_response_status_code(f), 400);
    const pubnub_string_view_t m = pubnub_response_error_message(f);
    assert_string_equal(std::string(m.ptr, m.len).c_str(), res.error().message());
    pubnub_future_release(f);

    MockRequestRecord w_wire;
    MockRequestRecord c_wire;
    rig.expect_one_request_each(&w_wire, &c_wire);
    assert_same_wire(w_wire, c_wire);
    return w_wire;
}

static void empty_text_payload_is_forwarded_like_c(void** state)
{
    (void)state;
    /* A non-null empty view is the text form: the C layer only checks null versus non-null. */
    static const char backing[] = "\"m\"";
    for (const PublishMethod method : {PublishMethod::Get, PublishMethod::Post}) {
        for (int variant = 0; variant < 2; ++variant) {
            PublishOptions w = base_opts();
            w.method         = method;
            w.compress       = PublishCompress::No;
            w.message = variant == 0 ? StringView("") : StringView(backing, 0);

            pubnub_publish_opts_t c = base_c_opts();
            c.method = method == PublishMethod::Get ? PUBNUB_PUBLISH_METHOD_GET
                                                    : PUBNUB_PUBLISH_METHOD_POST;
            c.compress = PUBNUB_PUBLISH_COMPRESS_NO;
            c.message  = "";

            const MockRequestRecord r = run_both_server_rejects(w, c);
            if (method == PublishMethod::Get) {
                assert_string_equal(r.path.c_str(),
                                    "/publish/pub-key/sub-key/0/ch/0/");
            } else {
                assert_string_equal(r.path.c_str(), kPrefix);
                assert_int_equal(r.body.size(), 0);
            }
        }
    }
}

#if PUBNUB_ENABLE_CRYPTO
static void crypto_module_encrypts_like_c(void** state)
{
    (void)state;
    /* Static IV: the ciphertext, hence the whole request, is reproducible. */
    pubnub_crypto_module_t* module = pubnub_crypto_module_legacy("key", 0, nullptr);
    assert_non_null(module);

    const MockRequestRecord plain = run_both(base_opts(), base_c_opts());
    const MockRequestRecord hello = run_both(base_opts(), base_c_opts(), module);
    assert_true(hello.path != plain.path);

    /* An empty text is encrypted into a non-empty literal, as C does. */
    PublishOptions w              = base_opts();
    w.message                     = "";
    pubnub_publish_opts_t c       = base_c_opts();
    c.message                     = "";
    const MockRequestRecord empty = run_both(w, c, module);
    assert_true(empty.path.size() > std::strlen(kPrefix) + 1);

    pubnub_crypto_module_destroy(module);
}
#endif

static void embedded_nul_is_carried_by_length(void** state)
{
    (void)state;
    static const char message[] = {'"', 'a', '\0', 'b', '"'};
    static const char meta[]    = {
        '{', '"', 'k', '"', ':', '"', 'x', '\0', 'y', '"', '}'};
    PublishOptions        w   = base_opts();
    pubnub_publish_opts_t c   = base_c_opts();
    w.message                 = StringView(message, sizeof message);
    w.meta                    = StringView(meta, sizeof meta);
    c.message                 = message;
    c.message_len             = sizeof message;
    c.meta                    = meta;
    c.meta_len                = sizeof meta;
    const MockRequestRecord r = run_both(w, c);
    assert_string_equal(r.path.c_str(),
                        "/publish/pub-key/sub-key/0/ch/0/%22a%00b%22");
    assert_string_equal(r.param("meta").c_str(), "%7B%22k%22%3A%22x%00y%22%7D");
}

static void empty_optional_text_reaches_the_wire_as_empty(void** state)
{
    (void)state;
    static const char backing[] = "abc";
    for (int variant = 0; variant < 2; ++variant) {
        const StringView empty =
            variant == 0 ? StringView("") : StringView(backing, 0);
        PublishOptions        w   = base_opts();
        pubnub_publish_opts_t c   = base_c_opts();
        w.meta                    = empty;
        w.custom_message_type     = empty;
        c.meta                    = "";
        c.custom_message_type     = "";
        const MockRequestRecord r = run_both(w, c);
        assert_true(r.has_param("meta"));
        assert_string_equal(r.param("meta").c_str(), "");
        assert_true(r.has_param("custom_message_type"));
        assert_string_equal(r.param("custom_message_type").c_str(), "");
    }
}

static void oversized_meta_value_propagates_the_c_error(void** state)
{
    (void)state;
    /* The meta tree is serialized into a fixed buffer; a larger one fails inside the C call. */
    ParityRig rig;
    Json      big{
        {"k", std::string(5000, 'x')}
    };
    PublishOptions w = base_opts();
    w.meta_value     = &big;

    Result<PublishResult> res = rig.wrapper.publish(w).await();
    assert_false(res.ok());

    Result<pubnub::detail::JsonTree> tree =
        big.to_tree(pubnub_serialization(rig.c.native_handle()));
    assert_true(tree.ok());
    pubnub_publish_opts_t c = base_c_opts();
    c.meta_value            = tree.value().get();
    const pubnub_res_t c_code =
        c_finish(pubnub_publish(rig.c.native_handle(), &c), nullptr, nullptr);
    assert_int_not_equal(c_code, PUBNUB_OK);
    assert_int_equal(res.error().code(), c_code);
    assert_int_equal(rig.wrapper_fx.state.sends.load(), 0);
    assert_int_equal(rig.c_fx.state.sends.load(), 0);

    auto      issue  = [&rig] { return rig.wrapper.publish(base_opts()); };
    const int before = measure_capacity(rig.wrapper_fx.state, issue);
    assert_true(before > 0);
    for (int round = 0; round < before + 2; ++round) {
        assert_false(rig.wrapper.publish(w).await().ok());
    }
    assert_int_equal(measure_capacity(rig.wrapper_fx.state, issue), before);
}

static void queue_full_returns_an_immediate_error_future(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();
    assert_queue_full_then_recovers(
        fx.state, [&client] { return client.publish(base_opts()); });
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(defaults_match_c_init_on_the_wire),
        cmocka_unit_test(store_values_reach_the_wire),
        cmocka_unit_test(ttl_reaches_the_wire_unless_store_is_no),
        cmocka_unit_test(meta_text_reaches_the_wire),
        cmocka_unit_test(meta_length_counted_view_is_honoured),
        cmocka_unit_test(meta_json_equals_meta_text),
        cmocka_unit_test(custom_message_type_reaches_the_wire),
        cmocka_unit_test(post_sends_the_message_as_body),
        cmocka_unit_test(compress_follows_the_c_semantics),
        cmocka_unit_test(timeout_override_reaches_the_request),
        cmocka_unit_test(length_counted_message_is_honoured),
        cmocka_unit_test(all_options_together_match_c),
        cmocka_unit_test(json_message_equals_raw_message_on_the_wire),
        cmocka_unit_test(json_tree_is_borrowed_for_the_call_only),
        cmocka_unit_test(rejected_input_reports_the_documented_error),
        cmocka_unit_test(rejected_input_does_not_leak_a_future_slot),
        cmocka_unit_test(invalid_json_text_is_forwarded_and_rejected_by_the_server),
        cmocka_unit_test(service_error_response_fills_the_error),
        cmocka_unit_test(logical_error_in_a_200_response_is_a_server_error),
        cmocka_unit_test(result_is_copied_before_the_slot_is_reused),
        cmocka_unit_test(result_outlives_the_client),
        cmocka_unit_test(then_delivers_once),
        cmocka_unit_test(then_delivers_the_server_error_once),
        cmocka_unit_test(moved_from_client_gives_an_error_future),
        cmocka_unit_test(missing_publish_key_is_rejected),
        cmocka_unit_test(empty_text_payload_is_forwarded_like_c),
#if PUBNUB_ENABLE_CRYPTO
        cmocka_unit_test(crypto_module_encrypts_like_c),
#endif
        cmocka_unit_test(embedded_nul_is_carried_by_length),
        cmocka_unit_test(empty_optional_text_reaches_the_wire_as_empty),
        cmocka_unit_test(oversized_meta_value_propagates_the_c_error),
        cmocka_unit_test(queue_full_returns_an_immediate_error_future),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
