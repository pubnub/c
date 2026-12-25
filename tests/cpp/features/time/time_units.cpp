/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::time through the real SDK on the mock transport, with wire parity against the direct C
 * call on a second context (see publish_units.cpp for the approach).
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "cpp/core/feature_fixture.hpp"

using pubnub::Client;
using pubnub::Result;
using pubnub::TimeResult;

static const char* const kBody  = "[17123456789012345]";
static const char* const kToken = "17123456789012345";

static void request_matches_c_on_the_wire(void** state)
{
    (void)state;
    ParityRig rig;
    rig.wrapper_fx.state.body = kBody;
    rig.c_fx.state.body       = kBody;

    Result<TimeResult> res = rig.wrapper.time().await();
    assert_true(res.ok());
    std::string c_token;
    assert_int_equal(c_finish(pubnub_time(rig.c.native_handle()),
                              &pubnub_time_result_timetoken,
                              &c_token),
                     PUBNUB_OK);
    assert_string_equal(res.value().timetoken().c_str(), kToken);
    assert_string_equal(c_token.c_str(), kToken);

    MockRequestRecord w;
    MockRequestRecord c;
    rig.expect_one_request_each(&w, &c);
    assert_same_wire(w, c);
    assert_int_equal(w.method, PUBNUB_HTTP_GET);
    assert_string_equal(w.path.c_str(), "/time/0");
    assert_false(w.has_body);
    assert_true(w.has_param("pnsdk"));
    assert_int_equal(w.compress_body, 0);
}

static void server_error_fills_the_error(void** state)
{
    (void)state;
    FeatureFixture fx;
    /* A 4xx: a 5xx would be retried with backoff by the SDK and not complete promptly. */
    fx.state.status_code = 400;
    fx.state.body =
        "{\"status\":400,\"error\":true,\"message\":\"Bad Request\","
        "\"service\":\"Time\"}";
    Client client = fx.make();

    Result<TimeResult> res = client.time().await();
    assert_false(res.ok());
    const pubnub::Error& err = res.error();
    assert_int_equal(err.code(), PUBNUB_ERR_SERVER);
    assert_int_equal(err.http_status(), 400);
    assert_string_equal(err.message(), "Bad Request");
    assert_string_equal(err.service_error().service.c_str(), "Time");
    assert_int_equal(fx.state.cancels.load(), fx.state.sends.load());
}

static void malformed_body_is_an_error(void** state)
{
    (void)state;
    const char* const bodies[] = {"", "[]", "{\"t\":1}", "[\"x\"]", "garbage"};
    for (const char* body : bodies) {
        FeatureFixture fx;
        fx.state.body = body;
        Client client = fx.make();

        Result<TimeResult> res = client.time().await();
        if (res.ok()) {
            print_error("body: %s\n", body);
        }
        assert_false(res.ok());

        /* The direct C call reports the same code. */
        assert_int_equal(c_finish(pubnub_time(client.native_handle()),
                                  &pubnub_time_result_timetoken,
                                  nullptr),
                         res.error().code());
    }
}

static void result_is_copied_before_the_slot_is_reused(void** state)
{
    (void)state;
    FeatureFixture fx;
    fx.state.body = kBody;
    Client client = fx.make();

    pubnub::Future<TimeResult> first = client.time();
    const std::uint32_t        slot  = first.native_handle().slot_id;
    Result<TimeResult>         a     = std::move(first).await();
    assert_true(a.ok());

    fx.state.body                     = "[17999999999999999]";
    pubnub::Future<TimeResult> second = client.time();
    assert_int_equal(second.native_handle().slot_id, slot);
    Result<TimeResult> b = std::move(second).await();
    assert_true(b.ok());
    assert_string_equal(b.value().timetoken().c_str(), "17999999999999999");
    assert_string_equal(a.value().timetoken().c_str(), kToken);
}

static void result_outlives_the_client(void** state)
{
    (void)state;
    FeatureFixture fx;
    fx.state.body = kBody;
    TimeResult kept("");
    {
        Client client = fx.make();
        kept          = client.time().await().take();
    }
    assert_string_equal(kept.timetoken().c_str(), kToken);
}

static void then_delivers_once(void** state)
{
    (void)state;
    FeatureFixture fx;
    fx.state.body = kBody;
    ThenProbe probe;
    {
        Client client = fx.make();
        assert_true(client.time()
                        .then([&probe](Result<TimeResult> r) { probe.record(r); })
                        .ok());
        assert_true(probe.wait_calls(1));
        assert_true(client.time().await().ok());
    }
    assert_int_equal(probe.count(), 1);
    assert_int_equal(probe.code, PUBNUB_OK);
    assert_string_equal(probe.timetoken.c_str(), kToken);
}

static void moved_from_client_gives_an_error_future_without_leaking(void** state)
{
    (void)state;
    FeatureFixture fx;
    fx.state.body = kBody;
    Client client = fx.make();

    auto      issue  = [&client] { return client.time(); };
    const int before = measure_capacity(fx.state, issue);
    assert_true(before > 0);

    Client moved(std::move(client));
    for (int i = 0; i < before + 2; ++i) {
        // NOLINTNEXTLINE(clang-analyzer-cplusplus.Move): moved-from contract
        Result<TimeResult> res = client.time().await();
        assert_false(res.ok());
        assert_int_equal(res.error().code(), PUBNUB_ERR_NOT_INITIALIZED);
    }
    assert_int_equal(fx.state.sends.load(), before);

    auto issue_moved = [&moved] { return moved.time(); };
    assert_int_equal(measure_capacity(fx.state, issue_moved), before);
}

static void queue_full_returns_an_immediate_error_future(void** state)
{
    (void)state;
    FeatureFixture fx;
    fx.state.body = kBody;
    Client client = fx.make();
    assert_queue_full_then_recovers(fx.state, [&client] { return client.time(); });
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(request_matches_c_on_the_wire),
        cmocka_unit_test(server_error_fills_the_error),
        cmocka_unit_test(malformed_body_is_an_error),
        cmocka_unit_test(result_is_copied_before_the_slot_is_reused),
        cmocka_unit_test(result_outlives_the_client),
        cmocka_unit_test(then_delivers_once),
        cmocka_unit_test(moved_from_client_gives_an_error_future_without_leaking),
        cmocka_unit_test(queue_full_returns_an_immediate_error_future),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
