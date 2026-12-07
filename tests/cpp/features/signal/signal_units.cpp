/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::signal through the real SDK on the mock transport, with wire parity against the direct
 * C call on a second context (see publish_units.cpp for the approach).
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
using pubnub::Result;
using pubnub::SignalOptions;
using pubnub::SignalResult;
using pubnub::StringView;

static const char* const kToken = "17000000000000000";

static SignalOptions base_opts()
{
    SignalOptions opts;
    opts.channel = "ch";
    opts.message = "\"hi\"";
    return opts;
}

static pubnub_signal_opts_t base_c_opts()
{
    /* All zero, the same as PUBNUB_SIGNAL_OPTS_INIT (that macro warns in C++). */
    pubnub_signal_opts_t c = pubnub_signal_opts_t();
    c.channel              = "ch";
    c.message              = "\"hi\"";
    return c;
}

static MockRequestRecord run_both(const SignalOptions&        w,
                                  const pubnub_signal_opts_t& c)
{
    ParityRig            rig;
    Result<SignalResult> res = rig.wrapper.signal(w).await();
    assert_true(res.ok());
    std::string c_token;
    assert_int_equal(c_finish(pubnub_signal(rig.c.native_handle(), &c),
                              &pubnub_signal_result_timetoken,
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
    const MockRequestRecord r = run_both(base_opts(), base_c_opts());
    assert_int_equal(r.method, PUBNUB_HTTP_GET);
    assert_string_equal(r.path.c_str(), "/signal/pub-key/sub-key/0/ch/0/%22hi%22");
    assert_false(r.has_body);
    assert_false(r.has_param("custom_message_type"));
    assert_true(r.has_param("pnsdk"));
    /* No override: the context's transaction timeout applies. */
    assert_int_equal(r.timeout_ms, pubnub::Config().transaction_timeout_ms);
}

static void custom_message_type_reaches_the_wire(void** state)
{
    (void)state;
    SignalOptions        w    = base_opts();
    pubnub_signal_opts_t c    = base_c_opts();
    w.custom_message_type     = "typing";
    c.custom_message_type     = "typing";
    const MockRequestRecord r = run_both(w, c);
    assert_string_equal(r.param("custom_message_type").c_str(), "typing");
}

static void timeout_override_reaches_the_request(void** state)
{
    (void)state;
    SignalOptions        w = base_opts();
    pubnub_signal_opts_t c = base_c_opts();
    w.timeout_ms           = 7777;
    c.timeout_ms           = 7777;
    assert_int_equal(run_both(w, c).timeout_ms, 7777);
    assert_int_not_equal(run_both(base_opts(), base_c_opts()).timeout_ms, 7777);
}

static void length_counted_message_is_honoured(void** state)
{
    (void)state;
    static const char    buffer[] = "\"abc\"XYZ";
    SignalOptions        w        = base_opts();
    pubnub_signal_opts_t c        = base_c_opts();
    w.message                     = StringView(buffer, 5);
    c.message                     = buffer;
    c.message_len                 = 5;
    const MockRequestRecord r     = run_both(w, c);
    assert_string_equal(r.path.c_str(), "/signal/pub-key/sub-key/0/ch/0/%22abc%22");
}

static void json_message_equals_raw_message_on_the_wire(void** state)
{
    (void)state;
    Json value{
        {"type", "typing"},
        {"seq",  1       },
    };
    FeatureFixture      fx;
    Client              client = fx.make();
    Result<std::string> text =
        value.serialize(pubnub_serialization(client.native_handle()));
    assert_true(text.ok());

    SignalOptions raw  = base_opts();
    raw.message        = text.value();
    SignalOptions tree = base_opts();
    tree.message       = StringView();
    tree.message_value = &value;
    assert_true(client.signal(raw).await().ok());
    assert_true(client.signal(tree).await().ok());
    assert_int_equal(fx.state.request_count(), 2);
    assert_same_wire(fx.state.request_at(0), fx.state.request_at(1));

    Json small{
        {"a", 1}
    };
    SignalOptions w        = base_opts();
    w.message              = StringView();
    w.message_value        = &small;
    pubnub_signal_opts_t c = base_c_opts();
    c.message              = "{\"a\":1}";
    assert_string_equal(run_both(w, c).path.c_str(),
                        "/signal/pub-key/sub-key/0/ch/0/%7B%22a%22%3A1%7D");
}

struct Rejection {
    const char*   name;
    SignalOptions options;
    pubnub_res_t  code;
};

static std::vector<Rejection> rejections(const Json& nan_tree)
{
    std::vector<Rejection> out;
    const std::string      backing = "chXY";
    Json                   tree{
        {"a", 1}
    };
    {
        SignalOptions o = base_opts();
        o.channel       = StringView();
        out.push_back({"null channel", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    {
        SignalOptions o = base_opts();
        o.channel       = "";
        out.push_back({"empty channel", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    {
        SignalOptions o = base_opts();
        o.channel       = StringView(backing.data(), 0);
        out.push_back({"empty substring channel", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    {
        SignalOptions o = base_opts();
        o.message_value = &tree;
        out.push_back({"both message forms", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    {
        SignalOptions o = base_opts();
        o.message       = StringView();
        out.push_back({"no message", o, PUBNUB_ERR_INVALID_ARGUMENT});
    }
    {
        SignalOptions o = base_opts();
        o.message       = StringView();
        o.message_value = &nan_tree;
        out.push_back(
            {"message tree conversion failure", o, PUBNUB_ERR_SERIALIZATION});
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
        Result<SignalResult> res = client.signal(r.options).await();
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

    auto      issue  = [&client] { return client.signal(base_opts()); };
    const int before = measure_capacity(fx.state, issue);
    assert_true(before > 0);
    const int sends_before = fx.state.sends.load();
    for (int round = 0; round < before + 2; ++round) {
        for (const Rejection& r : rejections(nan_tree)) {
            assert_false(client.signal(r.options).await().ok());
        }
    }
    assert_int_equal(fx.state.sends.load(), sends_before);
    assert_int_equal(measure_capacity(fx.state, issue), before);
}

static void invalid_json_text_is_forwarded_and_rejected_by_the_server(void** state)
{
    (void)state;
    FeatureFixture fx;
    fx.state.status_code = 400;
    fx.state.body        = "[0,\"Invalid JSON\",\"17000000000000000\"]";
    Client client        = fx.make();

    SignalOptions opts       = base_opts();
    opts.message             = "{not json";
    Result<SignalResult> res = client.signal(opts).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
    assert_int_equal(res.error().http_status(), 400);
    assert_string_equal(fx.state.request_at(0).path.c_str(),
                        "/signal/pub-key/sub-key/0/ch/0/%7Bnot%20json");

    pubnub_signal_opts_t c = base_c_opts();
    c.message              = "{not json";
    pubnub_future_t f      = pubnub_signal(client.native_handle(), &c);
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
                    "\"payload\":{\"channels\":[\"ch1\"]}}";
    Client client = fx.make();

    Result<SignalResult> res = client.signal(base_opts()).await();
    assert_false(res.ok());
    const pubnub::Error& err = res.error();
    assert_int_equal(err.code(), PUBNUB_ERR_SERVER);
    assert_int_equal(err.http_status(), 403);
    assert_string_equal(err.message(), "Forbidden");
    assert_true(err.service_error().error_flag);
    assert_string_equal(err.service_error().service.c_str(), "Access Manager");
    assert_int_equal(err.service_error().channel_count(), 1);
    assert_string_equal(err.service_error().channel_at(0).c_str(), "ch1");
    assert_int_equal(fx.state.cancels.load(), fx.state.sends.load());
}

static void result_is_copied_before_the_slot_is_reused(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();

    pubnub::Future<SignalResult> first = client.signal(base_opts());
    const std::uint32_t          slot  = first.native_handle().slot_id;
    Result<SignalResult>         a     = std::move(first).await();
    assert_true(a.ok());

    fx.state.body                       = "[1,\"Sent\",\"17999999999999999\"]";
    pubnub::Future<SignalResult> second = client.signal(base_opts());
    assert_int_equal(second.native_handle().slot_id, slot);
    Result<SignalResult> b = std::move(second).await();
    assert_true(b.ok());
    assert_string_equal(b.value().timetoken().c_str(), "17999999999999999");
    assert_string_equal(a.value().timetoken().c_str(), kToken);
}

static void result_outlives_the_client(void** state)
{
    (void)state;
    FeatureFixture fx;
    SignalResult   kept("");
    {
        Client client = fx.make();
        kept          = client.signal(base_opts()).await().take();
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
            client.signal(base_opts())
                .then([&probe](Result<SignalResult> r) { probe.record(r); })
                .ok());
        assert_true(probe.wait_calls(1));
        assert_true(client.signal(base_opts()).await().ok());
    }
    assert_int_equal(probe.count(), 1);
    assert_int_equal(probe.code, PUBNUB_OK);
    assert_string_equal(probe.timetoken.c_str(), kToken);
}

static void moved_from_client_gives_an_error_future(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();
    Client         moved(std::move(client));

    // NOLINTNEXTLINE(clang-analyzer-cplusplus.Move): moved-from contract
    Result<SignalResult> res = client.signal(base_opts()).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(fx.state.sends.load(), 0);
    assert_true(moved.signal(base_opts()).await().ok());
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

    Result<SignalResult> res = client.signal(base_opts()).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(fx.state.sends.load(), 0);
}

static void empty_text_payload_is_forwarded_like_c(void** state)
{
    (void)state;
    /* A non-null empty view is the text form: the C layer only checks null versus non-null. */
    static const char backing[] = "\"m\"";
    for (int variant = 0; variant < 2; ++variant) {
        ParityRig rig;
        for (FeatureFixture* fx : {&rig.wrapper_fx, &rig.c_fx}) {
            fx->state.status_code = 400;
            fx->state.body = "[0,\"Invalid JSON\",\"17000000000000000\"]";
        }
        SignalOptions w = base_opts();
        w.message = variant == 0 ? StringView("") : StringView(backing, 0);
        pubnub_signal_opts_t c = base_c_opts();
        c.message              = "";

        Result<SignalResult> res = rig.wrapper.signal(w).await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_SERVER);
        assert_int_equal(res.error().http_status(), 400);

        pubnub_future_t f = pubnub_signal(rig.c.native_handle(), &c);
        assert_int_equal(pubnub_await(f), PUBNUB_ERR_SERVER);
        assert_int_equal(pubnub_response_status_code(f), 400);
        pubnub_future_release(f);

        MockRequestRecord w_wire;
        MockRequestRecord c_wire;
        rig.expect_one_request_each(&w_wire, &c_wire);
        assert_same_wire(w_wire, c_wire);
        assert_string_equal(w_wire.path.c_str(), "/signal/pub-key/sub-key/0/ch/0/");
    }
}

static void embedded_nul_is_carried_by_length(void** state)
{
    (void)state;
    static const char    message[] = {'"', 'a', '\0', 'b', '"'};
    SignalOptions        w         = base_opts();
    pubnub_signal_opts_t c         = base_c_opts();
    w.message                      = StringView(message, sizeof message);
    c.message                      = message;
    c.message_len                  = sizeof message;
    assert_string_equal(run_both(w, c).path.c_str(),
                        "/signal/pub-key/sub-key/0/ch/0/%22a%00b%22");
}

static void empty_custom_message_type_reaches_the_wire_as_empty(void** state)
{
    (void)state;
    static const char backing[] = "abc";
    for (int variant = 0; variant < 2; ++variant) {
        SignalOptions        w = base_opts();
        pubnub_signal_opts_t c = base_c_opts();
        w.custom_message_type =
            variant == 0 ? StringView("") : StringView(backing, 0);
        c.custom_message_type     = "";
        const MockRequestRecord r = run_both(w, c);
        assert_true(r.has_param("custom_message_type"));
        assert_string_equal(r.param("custom_message_type").c_str(), "");
    }
}

static void queue_full_returns_an_immediate_error_future(void** state)
{
    (void)state;
    FeatureFixture fx;
    Client         client = fx.make();
    assert_queue_full_then_recovers(
        fx.state, [&client] { return client.signal(base_opts()); });
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(defaults_match_c_init_on_the_wire),
        cmocka_unit_test(custom_message_type_reaches_the_wire),
        cmocka_unit_test(timeout_override_reaches_the_request),
        cmocka_unit_test(length_counted_message_is_honoured),
        cmocka_unit_test(json_message_equals_raw_message_on_the_wire),
        cmocka_unit_test(rejected_input_reports_the_documented_error),
        cmocka_unit_test(rejected_input_does_not_leak_a_future_slot),
        cmocka_unit_test(invalid_json_text_is_forwarded_and_rejected_by_the_server),
        cmocka_unit_test(service_error_response_fills_the_error),
        cmocka_unit_test(result_is_copied_before_the_slot_is_reused),
        cmocka_unit_test(result_outlives_the_client),
        cmocka_unit_test(then_delivers_once),
        cmocka_unit_test(moved_from_client_gives_an_error_future),
        cmocka_unit_test(missing_publish_key_is_rejected),
        cmocka_unit_test(empty_text_payload_is_forwarded_like_c),
        cmocka_unit_test(embedded_nul_is_carried_by_length),
        cmocka_unit_test(empty_custom_message_type_reaches_the_wire_as_empty),
        cmocka_unit_test(queue_full_returns_an_immediate_error_future),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
