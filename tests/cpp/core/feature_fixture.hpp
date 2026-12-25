/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Shared pieces of the feature wrapper tests (publish, signal, time, ...):
 *
 *  - FeatureFixture: one mock transport plus the Client created on it.
 *  - ParityRig: two independent contexts with the same configuration. The wrapper call runs on
 *    one and the equivalent direct C call on the other, then assert_same_wire compares every
 *    field the transport saw. This is the "parity with direct C calls" check: the wrapper must
 *    put exactly the bytes on the wire that the C layer encodes for the same options.
 *  - measure_capacity: counts how many requests a client accepts before PUBNUB_ERR_QUEUE_FULL,
 *    so a test can show that rejected calls did not leak a future slot.
 *  - ThenProbe: records a then() delivery and lets the test wait for it without sleeping.
 *
 * Includers must have pulled in pubnub.hpp, the standard headers and cmocka.h, in that order.
 */

#ifndef PUBNUB_TESTS_CPP_FEATURE_FIXTURE_HPP
#define PUBNUB_TESTS_CPP_FEATURE_FIXTURE_HPP

#include <condition_variable>
#include <mutex>
#include <string>
#include <vector>

#include "cpp/core/mock_transport.hpp"

struct FeatureFixture {
    MockTransportState state;
    MockTransport      transport;

    FeatureFixture()
    {
        mock_transport_init(&transport, &state);
    }

    /**
     * @p crypto_module (optional, borrowed, must outlive the client) is set as the raw module;
     * @p secret_key (optional, borrowed C string literal) enables the Access Manager calls;
     * @p with_publish_key false leaves the publish key unset.
     */
    pubnub::Client make(pubnub_crypto_module_t* crypto_module    = nullptr,
                        const char*             secret_key       = nullptr,
                        bool                    with_publish_key = true)
    {
        pubnub::Config cfg = mock_config(&transport);
        cfg.crypto_module  = crypto_module;
        if (!with_publish_key) {
            cfg.publish_key = pubnub::StringView();
        }
        if (secret_key != nullptr) {
            cfg.secret_key = secret_key;
        }
        pubnub::Result<pubnub::Client> created =
            pubnub::Client::create(std::move(cfg));
        assert_true(created.ok());
        return created.take();
    }
};

/** Two contexts with equal configuration: `wrapper` for the C++ call, `c` for the direct C call. */
struct ParityRig {
    FeatureFixture wrapper_fx;
    FeatureFixture c_fx;
    pubnub::Client wrapper;
    pubnub::Client c;

    explicit ParityRig(pubnub_crypto_module_t* crypto_module = nullptr,
                       const char*             secret_key    = nullptr)
        : wrapper(wrapper_fx.make(crypto_module, secret_key)),
          c(c_fx.make(crypto_module, secret_key))
    {
    }

    /** The one request each side sent; fails if either did not send exactly one. */
    void expect_one_request_each(MockRequestRecord* w, MockRequestRecord* cc)
    {
        assert_int_equal(wrapper_fx.state.request_count(), 1);
        assert_int_equal(c_fx.state.request_count(), 1);
        *w  = wrapper_fx.state.request_at(0);
        *cc = c_fx.state.request_at(0);
    }
};

/** Field-by-field wire comparison; every mismatch names the field. */
inline void assert_same_wire(const MockRequestRecord& wrapper,
                             const MockRequestRecord& c)
{
    assert_int_equal(wrapper.method, c.method);
    assert_string_equal(wrapper.path.c_str(), c.path.c_str());
    assert_string_equal(wrapper.query.c_str(), c.query.c_str());
    assert_int_equal(wrapper.headers.size(), c.headers.size());
    for (std::size_t i = 0; i < wrapper.headers.size(); ++i) {
        assert_string_equal(wrapper.headers[i].first.c_str(),
                            c.headers[i].first.c_str());
        assert_string_equal(wrapper.headers[i].second.c_str(),
                            c.headers[i].second.c_str());
    }
    assert_int_equal(wrapper.has_body, c.has_body);
    assert_int_equal(wrapper.body.size(), c.body.size());
    assert_true(wrapper.body == c.body);
    assert_int_equal(wrapper.compress_body, c.compress_body);
    assert_int_equal(wrapper.timeout_ms, c.timeout_ms);
}

/** Awaits and releases a raw C future; returns its status and copies the timetoken if asked. */
inline pubnub_res_t c_finish(pubnub_future_t future,
                             pubnub_timetoken_t (*timetoken)(pubnub_future_t),
                             std::string* out)
{
    const pubnub_res_t status = pubnub_await(future);
    if (status == PUBNUB_OK && out != nullptr && timetoken != nullptr) {
        pubnub_timetoken_t tt = timetoken(future);
        out->assign(tt.ptr != nullptr ? tt.ptr : "", tt.len);
    }
    pubnub_future_release(future);
    return status;
}

template <class T> inline pubnub_res_t code_of(const pubnub::Result<T>& result)
{
    return result.ok() ? PUBNUB_OK : result.error().code();
}

/**
 * How many requests @p issue (a callable returning a Future) is accepted before the client
 * reports PUBNUB_ERR_QUEUE_FULL. The transport holds completions while counting, so every accepted
 * request occupies a slot; all of them are completed and released before returning.
 */
template <class Issue>
inline int measure_capacity(MockTransportState& state, Issue issue)
{
    using Fut = decltype(issue());
    std::vector<Fut> held;
    state.set_hold(true);
    const int kBound = 4096;
    for (int i = 0; i < kBound; ++i) {
        Fut f = issue();
        if (f.status() == PUBNUB_ERR_QUEUE_FULL) {
            break;
        }
        held.push_back(std::move(f));
    }
    state.set_hold(false);
    const int accepted = static_cast<int>(held.size());
    for (Fut& f : held) {
        (void)std::move(f).await();
    }
    assert_true(accepted < kBound);
    return accepted;
}

/**
 * Fills the client's slots and pending queue (completions held), then checks the next call comes
 * back as an immediate PUBNUB_ERR_QUEUE_FULL future that stays so while full, and that the client
 * serves requests again once the held ones complete.
 */
template <class Issue>
inline void assert_queue_full_then_recovers(MockTransportState& state, Issue issue)
{
    using Fut = decltype(issue());
    std::vector<Fut> held;
    state.set_hold(true);
    const std::size_t kBound = 4096;
    for (;;) {
        Fut f = issue();
        if (f.status() == PUBNUB_ERR_QUEUE_FULL) {
            break;
        }
        held.push_back(std::move(f));
        assert_true(held.size() < kBound);
    }
    assert_true(!held.empty());

    Fut full = issue();
    assert_true(full.ready());
    assert_int_equal(full.status(), PUBNUB_ERR_QUEUE_FULL);
    assert_int_equal(code_of(std::move(full).await()), PUBNUB_ERR_QUEUE_FULL);

    state.set_hold(false);
    for (Fut& f : held) {
        (void)std::move(f).await();
    }
    assert_true(issue().await().ok());
}

/** Records then() deliveries (count, status, timetoken text) from the SDK thread. */
struct ThenProbe {
    std::mutex              mu;
    std::condition_variable cv;
    int                     calls = 0;
    pubnub_res_t            code  = PUBNUB_OK;
    std::string             timetoken;

    template <class T> void record(const pubnub::Result<T>& result)
    {
        std::lock_guard<std::mutex> lock(mu);
        ++calls;
        code = code_of(result);
        if (result.ok()) {
            timetoken = result.value().timetoken();
        }
        cv.notify_all();
    }

    bool wait_calls(int expected)
    {
        return wait_until(mu, cv, [this, expected] { return calls >= expected; });
    }

    int count()
    {
        std::lock_guard<std::mutex> lock(mu);
        return calls;
    }
};

#endif /* PUBNUB_TESTS_CPP_FEATURE_FIXTURE_HPP */
