/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Future<T> lifetime tests over a real context and the mock transport: await,
 * then (SDK thread, inline, teardown), cancel, immediate errors, exactly-once
 * release, moves, error filling and the publish feature wrapper (raw and Json
 * payloads).
 *
 * Release is observed through the transport: a completed request keeps its
 * transport handle until pubnub_future_release reclaims the slot, so `cancels
 * == sends` after completion proves the release. Unsent requests are proved
 * released by slot reuse (no PUBNUB_ERR_QUEUE_FULL after more issues than the
 * pool and pending queue hold). This executable is built with PUBNUB_CPP_TESTING,
 * so every wrapper release goes through pubnub::testing::on_future_release
 * (defined below) into spy_release, which records the future and forwards to
 * pubnub_future_release: "exactly once" is counted directly rather than inferred.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

/* The throw mode this target claims (see tests/cpp/CMakeLists.txt). */
#ifdef PUBNUB_CPP_TEST_EXPECT_THROWS
static_assert(PN_CPP_THROWS == PUBNUB_CPP_TEST_EXPECT_THROWS,
              "PN_CPP_THROWS must match the mode this target claims");
#endif

#if !defined(PUBNUB_CPP_TESTING)
#error "future_units.cpp needs the PUBNUB_CPP_TESTING release seam (see tests/cpp/CMakeLists.txt)"
#endif

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "mock_transport.hpp"

using pubnub::Client;
using pubnub::Future;
using pubnub::Json;
using pubnub::PublishOptions;
using pubnub::PublishResult;
using pubnub::Result;

/* Every future the wrapper released, in order. */
struct ReleaseSpy {
    std::mutex                   mu;
    std::vector<pubnub_future_t> released;
};

static ReleaseSpy g_spy;

static void spy_release(pubnub_future_t future)
{
    {
        std::lock_guard<std::mutex> lock(g_spy.mu);
        g_spy.released.push_back(future);
    }
    /* Outside the lock: releasing a queued future may run a callback that releases again. */
    pubnub_future_release(future);
}

void pubnub::testing::on_future_release(pubnub_future_t future) noexcept
{
    spy_release(future);
}

static int spy_total()
{
    std::lock_guard<std::mutex> lock(g_spy.mu);
    return static_cast<int>(g_spy.released.size());
}

/* Releases of exactly this future (same context, slot and generation). */
static int spy_count_of(pubnub_future_t future)
{
    std::lock_guard<std::mutex> lock(g_spy.mu);
    int                         n = 0;
    for (const pubnub_future_t& f : g_spy.released) {
        if (f.ctx == future.ctx && f.slot_id == future.slot_id
            && f.generation == future.generation) {
            ++n;
        }
    }
    return n;
}

/* Releases of futures that carried the immediate status @p status. */
static int spy_count_status(pubnub_res_t status)
{
    std::lock_guard<std::mutex> lock(g_spy.mu);
    int                         n = 0;
    for (const pubnub_future_t& f : g_spy.released) {
        if (f.status == status) {
            ++n;
        }
    }
    return n;
}

static std::atomic<int> g_extracts{0};

static int reset_counters(void** state)
{
    (void)state;
    std::lock_guard<std::mutex> lock(g_spy.mu);
    g_spy.released.clear();
    g_extracts = 0;
    return 0;
}

static const char* const kTimetoken = "17000000000000000";

/** More issues than the in-flight pool and the pending queue can hold together. */
static const int kOverCapacity =
    2 * (PUBNUB_CFG_MAX_IN_FLIGHT_REQUESTS + PUBNUB_CFG_MAX_PENDING_REQUESTS) + 2;

struct Fixture {
    MockTransportState state;
    MockTransport      transport;

    Fixture()
    {
        mock_transport_init(&transport, &state);
    }

    Client make()
    {
        Result<Client> created = Client::create(mock_config(&transport));
        assert_true(created.ok());
        return created.take();
    }
};

static PublishOptions publish_opts()
{
    PublishOptions opts;
    opts.channel = "ch";
    opts.message = "\"hello\"";
    return opts;
}

/* Probe result type with a counting extractor, used to prove which completions read results. */
struct Probe {
    std::string timetoken;
};

static Probe probe_extract(pubnub_future_t future)
{
    ++g_extracts;
    pubnub_timetoken_t tt = pubnub_publish_result_timetoken(future);
    Probe              p;
    if (tt.ptr != nullptr) {
        p.timetoken.assign(tt.ptr, tt.len);
    }
    return p;
}

static pubnub_future_t raw_publish(Client& client)
{
    pubnub_publish_opts_t opts = pubnub_publish_opts_t();
    opts.channel               = "ch";
    opts.message               = "1";
    return pubnub_publish(client.native_handle(), &opts);
}

/* Shared record a callable reports into; `destroyed` counts the callable's own destruction. */
struct Tracker {
    std::mutex              mu;
    std::condition_variable cv;
    int                     calls     = 0;
    int                     destroyed = 0;
    pubnub_res_t            code      = PUBNUB_OK;
    std::string             timetoken;
    std::thread::id         thread;
    /* Filled by callables that act on the Client from inside the callback. */
    pubnub_res_t inner    = PUBNUB_OK;
    int          finished = 0;

    bool wait_calls(int n)
    {
        return wait_until(mu, cv, [this, n] { return calls == n; });
    }

    bool wait_destroyed(int n)
    {
        return wait_until(mu, cv, [this, n] { return destroyed == n; });
    }
};

/* Move-only token: only the instance that was never moved from counts its destruction. */
class Token {
  public:
    explicit Token(Tracker* t) : t_(t) {}

    Token(Token&& other) noexcept : t_(other.t_)
    {
        other.t_ = nullptr;
    }

    Token(const Token&)            = delete;
    Token& operator=(const Token&) = delete;
    Token& operator=(Token&&)      = delete;

    ~Token()
    {
        if (t_ != nullptr) {
            std::lock_guard<std::mutex> lock(t_->mu);
            ++t_->destroyed;
            t_->cv.notify_all();
        }
    }

    Tracker* get() const
    {
        return t_;
    }

  private:
    Tracker* t_;
};

/* Move-only callable (C++11 lambdas cannot capture by move). */
template <class T> struct Recorder {
    Token token;

    void operator()(Result<T> result)
    {
        Tracker*                    t = token.get();
        std::lock_guard<std::mutex> lock(t->mu);
        ++t->calls;
        t->thread = std::this_thread::get_id();
        t->code   = result.ok() ? PUBNUB_OK : result.error().code();
        if (result.ok()) {
            t->timetoken = timetoken_of(result.value());
        }
        t->cv.notify_all();
    }

    static std::string timetoken_of(const PublishResult& r)
    {
        return r.timetoken();
    }

    static std::string timetoken_of(const Probe& p)
    {
        return p.timetoken;
    }
};

template <class T> static Recorder<T> recorder(Tracker* t)
{
    return Recorder<T>{Token(t)};
}

static void await_returns_timetoken_and_releases_once(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();

    Future<PublishResult> fut = client.publish(publish_opts());
    const pubnub_future_t raw = fut.native_handle();
    assert_false(fut.ready());
    Result<PublishResult> res = std::move(fut).await();
    assert_true(res.ok());
    assert_string_equal(res.value().timetoken().c_str(), kTimetoken);
    assert_int_equal(spy_count_of(raw), 1);
    assert_int_equal(spy_total(), 1);
    assert_int_equal(fx.state.sends.load(), 1);
    /* No background thread: the release ran on this thread and reclaimed the handle. */
    assert_int_equal(fx.state.cancels.load(), 1);
}

static void awaits_reuse_slots(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();

    for (int i = 0; i < kOverCapacity; ++i) {
        Result<PublishResult> res = client.publish(publish_opts()).await();
        assert_true(res.ok());
    }
    assert_int_equal(spy_total(), kOverCapacity);
    assert_int_equal(spy_count_status(PUBNUB_ERR_QUEUE_FULL), 0);
    assert_int_equal(fx.state.sends.load(), kOverCapacity);
    assert_int_equal(fx.state.cancels.load(), kOverCapacity);
}

static void then_runs_once_on_sdk_thread(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();
    Tracker tracker;

    fx.state.set_hold(true);
    Future<PublishResult> fut = client.publish(publish_opts());
    assert_true(std::move(fut).then(recorder<PublishResult>(&tracker)).ok());
    fx.state.set_hold(false);

    assert_true(tracker.wait_destroyed(1));
    {
        std::lock_guard<std::mutex> lock(tracker.mu);
        assert_int_equal(tracker.calls, 1);
        assert_int_equal(tracker.code, PUBNUB_OK);
        assert_string_equal(tracker.timetoken.c_str(), kTimetoken);
        assert_true(tracker.thread != std::this_thread::get_id());
    }
    /* Released before the callable ran, which happened before it was destroyed. */
    assert_int_equal(spy_total(), 1);
    /* The deferred release is reclaimed by the SDK thread: the handle is cancelled. */
    assert_true(wait_counter(fx.state.cancels, 1));
    assert_int_equal(fx.state.sends.load(), 1);
}

static void then_on_ready_future_fires_inline(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();

    /* Start the SDK thread with a first callback so the second future completes on its own. */
    Tracker first;
    assert_true(
        client.publish(publish_opts()).then(recorder<PublishResult>(&first)).ok());
    assert_true(first.wait_destroyed(1));

    Future<PublishResult> fut = client.publish(publish_opts());
    const auto            deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!fut.ready() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::yield();
    }
    assert_true(fut.ready());
    assert_true(reset_counters(nullptr) == 0);

    Tracker tracker;
    assert_true(std::move(fut).then(recorder<PublishResult>(&tracker)).ok());
    /* Fired inline before then() returned, on this thread. */
    assert_int_equal(spy_total(), 1);
    std::lock_guard<std::mutex> lock(tracker.mu);
    assert_int_equal(tracker.calls, 1);
    assert_int_equal(tracker.destroyed, 1);
    assert_int_equal(tracker.code, PUBNUB_OK);
    assert_string_equal(tracker.timetoken.c_str(), kTimetoken);
    assert_true(tracker.thread == std::this_thread::get_id());
}

static void destroying_client_cancels_pending_then(void** state)
{
    (void)state;
    Fixture fx;
    Tracker tracker;
    fx.state.set_hold(true);
    {
        Client        client = fx.make();
        Future<Probe> fut(raw_publish(client), &probe_extract);
        assert_true(std::move(fut).then(recorder<Probe>(&tracker)).ok());
        /* The SDK thread picked the request up; it stays in flight (held) until teardown. */
        assert_true(wait_counter(fx.state.sends, 1));
        std::lock_guard<std::mutex> lock(tracker.mu);
        assert_int_equal(tracker.calls, 0);
    } /* fut (consumed) is destroyed before client, as the lifetime rule requires */

    std::lock_guard<std::mutex> lock(tracker.mu);
    assert_int_equal(tracker.calls, 1);
    assert_int_equal(tracker.destroyed, 1);
    assert_int_equal(tracker.code, PUBNUB_ERR_CANCELLED);
    assert_true(tracker.thread == std::this_thread::get_id());
    /* A cancelled completion never reads result data, and its future is still released once. */
    assert_int_equal(g_extracts.load(), 0);
    assert_int_equal(spy_total(), 1);
}

#if PN_CPP_HAS_EXCEPTIONS
struct Thrower {
    Token token;

    void operator()(Result<PublishResult>)
    {
        {
            Tracker*                    t = token.get();
            std::lock_guard<std::mutex> lock(t->mu);
            ++t->calls;
        }
        throw std::runtime_error("callable failure");
    }
};

static void throwing_callable_is_contained(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();
    Tracker tracker;

    fx.state.set_hold(true);
    assert_true(client.publish(publish_opts()).then(Thrower{Token(&tracker)}).ok());
    fx.state.set_hold(false);

    assert_true(tracker.wait_destroyed(1));
    {
        std::lock_guard<std::mutex> lock(tracker.mu);
        assert_int_equal(tracker.calls, 1);
    }
    /* The future was still released, and the SDK thread is still serving requests. */
    assert_int_equal(spy_total(), 1);
    assert_true(wait_counter(fx.state.cancels, 1));
    Result<PublishResult> res = client.publish(publish_opts()).await();
    assert_true(res.ok());
}
#endif

static void queue_full_future_reports_and_releases(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();
    fx.state.set_hold(true);

    std::vector<Future<PublishResult>> held;
    Future<PublishResult>              full;
    for (int i = 0; i < kOverCapacity; ++i) {
        Future<PublishResult> fut = client.publish(publish_opts());
        if (fut.status() != PUBNUB_IN_PROGRESS) {
            full = std::move(fut);
            break;
        }
        held.push_back(std::move(fut));
    }
    assert_true(full.valid());
    assert_true(full.ready());
    assert_int_equal(full.status(), PUBNUB_ERR_QUEUE_FULL);
    assert_int_equal(spy_total(), 0);
    Result<PublishResult> res = std::move(full).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_QUEUE_FULL);
    assert_int_equal(spy_count_status(PUBNUB_ERR_QUEUE_FULL), 1);
    assert_int_equal(spy_total(), 1);

    /* then() on an immediate-error future runs the callable inline, once. */
    Tracker tracker;
    assert_true(
        client.publish(publish_opts()).then(recorder<PublishResult>(&tracker)).ok());
    {
        std::lock_guard<std::mutex> lock(tracker.mu);
        assert_int_equal(tracker.calls, 1);
        assert_int_equal(tracker.destroyed, 1);
        assert_int_equal(tracker.code, PUBNUB_ERR_QUEUE_FULL);
        assert_true(tracker.thread == std::this_thread::get_id());
    }
    assert_int_equal(spy_count_status(PUBNUB_ERR_QUEUE_FULL), 2);
    assert_int_equal(spy_total(), 2);

    /* Releasing the held futures frees capacity again. */
    const int held_count = static_cast<int>(held.size());
    held.clear();
    assert_int_equal(spy_total(), 2 + held_count);
    Future<PublishResult> again = client.publish(publish_opts());
    assert_int_equal(again.status(), PUBNUB_IN_PROGRESS);
}

static void invalid_argument_future_reports(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();

    PublishOptions opts       = publish_opts();
    opts.channel              = pubnub::StringView();
    Future<PublishResult> fut = client.publish(opts);
    assert_true(fut.ready());
    assert_int_equal(fut.status(), PUBNUB_ERR_INVALID_ARGUMENT);
    Result<PublishResult> res = std::move(fut).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(spy_count_status(PUBNUB_ERR_INVALID_ARGUMENT), 1);
    assert_int_equal(spy_total(), 1);

    Tracker tracker;
    assert_true(client.publish(opts).then(recorder<PublishResult>(&tracker)).ok());
    assert_int_equal(spy_count_status(PUBNUB_ERR_INVALID_ARGUMENT), 2);
    assert_int_equal(spy_total(), 2);
    std::lock_guard<std::mutex> lock(tracker.mu);
    assert_int_equal(tracker.calls, 1);
    assert_int_equal(tracker.destroyed, 1);
    assert_int_equal(tracker.code, PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(fx.state.sends.load(), 0);
}

static void second_then_returns_error(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();
    Tracker first;
    Tracker second;

    Future<PublishResult> fut = client.publish(publish_opts());
    assert_true(std::move(fut).then(recorder<PublishResult>(&first)).ok());
    // NOLINTNEXTLINE(bugprone-use-after-move): a consumed future must reject a second then()
    Result<void> again = std::move(fut).then(recorder<PublishResult>(&second));
    assert_false(again.ok());
    assert_int_equal(again.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
    {
        /* The rejected callable was dropped without running. */
        std::lock_guard<std::mutex> lock(second.mu);
        assert_int_equal(second.calls, 0);
        assert_int_equal(second.destroyed, 1);
    }
    assert_true(first.wait_destroyed(1));
    assert_int_equal(spy_total(), 1);
    std::lock_guard<std::mutex> lock(first.mu);
    assert_int_equal(first.calls, 1);
}

static void cancel_pending_future_then_await(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();
    fx.state.set_hold(true);

    Future<Probe> fut(raw_publish(client), &probe_extract);
    assert_true(fut.cancel().ok());
    /* cancel() does not release: the future is still owned. */
    assert_true(fut.valid());
    assert_int_equal(spy_total(), 0);
    Result<Probe> res = std::move(fut).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_CANCELLED);
    assert_int_equal(g_extracts.load(), 0);
    assert_int_equal(spy_total(), 1);

    /* The slot is free again: a later request completes. */
    fx.state.set_hold(false);
    assert_true(client.publish(publish_opts()).await().ok());
}

static void cancel_pending_future_then_callback(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();
    Tracker tracker;
    fx.state.set_hold(true);

    Future<PublishResult> fut = client.publish(publish_opts());
    assert_true(fut.cancel().ok());
    assert_true(std::move(fut).then(recorder<PublishResult>(&tracker)).ok());
    assert_true(tracker.wait_destroyed(1));
    assert_int_equal(spy_total(), 1);
    std::lock_guard<std::mutex> lock(tracker.mu);
    assert_int_equal(tracker.calls, 1);
    assert_int_equal(tracker.code, PUBNUB_ERR_CANCELLED);
}

static void unawaited_future_releases_on_destruction(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();
    fx.state.set_hold(true);

    for (int i = 0; i < kOverCapacity; ++i) {
        Future<PublishResult> fut = client.publish(publish_opts());
        assert_int_equal(fut.status(), PUBNUB_IN_PROGRESS);
        const pubnub_future_t raw = fut.native_handle();
        {
            Future<PublishResult> dropped(std::move(fut));
        }
        assert_int_equal(spy_count_of(raw), 1);
    }
    /* Every issue got a slot, so each destructor gave its slot back. */
    assert_int_equal(spy_total(), kOverCapacity);
}

static void moved_from_future_returns_errors(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();
    Tracker tracker;

    Future<PublishResult> a = client.publish(publish_opts());
    Future<PublishResult> b(std::move(a));
    // NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move): moved-from contract
    assert_false(a.valid());
    assert_int_equal(a.status(), PUBNUB_ERR_INVALID_ARGUMENT);
    Result<void> cancelled = a.cancel();
    assert_false(cancelled.ok());
    assert_int_equal(cancelled.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
    Result<void> then_res = std::move(a).then(recorder<PublishResult>(&tracker));
    assert_false(then_res.ok());
    assert_int_equal(then_res.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
    Result<PublishResult> awaited = std::move(a).await();
    // NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
    assert_false(awaited.ok());
    assert_int_equal(awaited.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
    {
        std::lock_guard<std::mutex> lock(tracker.mu);
        assert_int_equal(tracker.calls, 0);
        assert_int_equal(tracker.destroyed, 1);
    }
    /* Nothing on the moved-from object reached C. */
    assert_int_equal(spy_total(), 0);

    assert_true(b.valid());
    assert_true(std::move(b).await().ok());
    assert_int_equal(spy_total(), 1);
    assert_int_equal(fx.state.cancels.load(), 1);
}

static void future_move_assignment_releases_and_self_move_is_safe(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();

    Future<PublishResult>  f     = client.publish(publish_opts());
    const pubnub_future_t  first = f.native_handle();
    Future<PublishResult>& alias = f;
    f                            = std::move(alias);
    assert_true(f.valid());
    assert_int_equal(spy_total(), 0);

    /* Assigning over a live future releases it; the replacement still awaits. */
    f = client.publish(publish_opts());
    assert_int_equal(spy_count_of(first), 1);
    assert_int_equal(spy_total(), 1);
    assert_true(std::move(f).await().ok());
    assert_int_equal(spy_total(), 2);
    /* Both requests were sent; both handles are reclaimed once their releases land. */
    assert_int_equal(fx.state.sends.load(), 2);
    assert_true(wait_counter(fx.state.cancels, 2));
}

#if PN_CPP_HAS_EXCEPTIONS
static Probe throwing_extract(pubnub_future_t future)
{
    (void)future;
    ++g_extracts;
    throw std::runtime_error("extractor failure");
}

static Probe bad_alloc_extract(pubnub_future_t future)
{
    (void)future;
    throw std::bad_alloc();
}

static void throwing_extractor_becomes_error(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();

    Result<Probe> res =
        Future<Probe>(raw_publish(client), &throwing_extract).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_INTERNAL);
    assert_int_equal(g_extracts.load(), 1);
    assert_int_equal(spy_total(), 1);

    Result<Probe> oom =
        Future<Probe>(raw_publish(client), &bad_alloc_extract).await();
    assert_false(oom.ok());
    assert_int_equal(oom.error().code(), PUBNUB_ERR_OUT_OF_MEMORY);
    assert_int_equal(spy_total(), 2);

    Tracker tracker;
    fx.state.set_hold(true);
    Future<Probe> fut(raw_publish(client), &throwing_extract);
    assert_true(std::move(fut).then(recorder<Probe>(&tracker)).ok());
    fx.state.set_hold(false);
    assert_true(tracker.wait_destroyed(1));
    assert_int_equal(spy_total(), 3);
    std::lock_guard<std::mutex> lock(tracker.mu);
    assert_int_equal(tracker.calls, 1);
    assert_int_equal(tracker.code, PUBNUB_ERR_INTERNAL);
}
#endif

static void future_survives_client_move(void** state)
{
    (void)state;
    Fixture            fx;
    MockTransportState other_state;
    MockTransport      other_transport;
    mock_transport_init(&other_transport, &other_state);

    Client         first = fx.make();
    Result<Client> made  = Client::create(mock_config(&other_transport));
    assert_true(made.ok());
    Client second = made.take();

    Future<PublishResult> fut = first.publish(publish_opts());
    second                    = std::move(first);
    Result<PublishResult> res = std::move(fut).await();
    assert_true(res.ok());
    assert_string_equal(res.value().timetoken().c_str(), kTimetoken);
}

static void server_error_carries_service_details(void** state)
{
    (void)state;
    Fixture fx;
    fx.state.status_code = 403;
    fx.state.body = "{\"status\":403,\"error\":true,\"message\":\"Forbidden\","
                    "\"service\":\"Access Manager\","
                    "\"payload\":{\"channels\":[\"ch1\",\"ch2\"]}}";
    Client client = fx.make();

    Result<PublishResult> res = client.publish(publish_opts()).await();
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
    assert_int_equal(fx.state.cancels.load(), 1);
}

static void json_payload_matches_raw_payload(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();

    PublishOptions raw = publish_opts();
    raw.message        = "{\"a\":1}";
    assert_true(client.publish(raw).await().ok());
    const std::string raw_path = fx.state.last_path();

    Json value{
        {"a", 1}
    };
    PublishOptions tree = publish_opts();
    tree.message        = pubnub::StringView();
    tree.message_value  = &value;
    assert_true(client.publish(tree).await().ok());
    assert_string_equal(fx.state.last_path().c_str(), raw_path.c_str());

    /* Both payload forms at once is rejected before any C call. */
    PublishOptions both            = publish_opts();
    both.message_value             = &value;
    Result<PublishResult> rejected = client.publish(both).await();
    assert_false(rejected.ok());
    assert_int_equal(rejected.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(fx.state.sends.load(), 2);
}

static pubnub_res_t code_of(const Result<void>& r)
{
    return r.ok() ? PUBNUB_OK : r.error().code();
}

template <class T> static pubnub_res_t code_of(const Result<T>& r)
{
    return r.ok() ? PUBNUB_OK : r.error().code();
}

/* Blocks inside the callback: the wrapper must refuse instead of hanging the SDK thread. */
struct AwaitInside {
    Client*  client;
    Tracker* t;

    void operator()(Result<PublishResult> outer)
    {
        Result<PublishResult> inner = client->publish(publish_opts()).await();
        std::lock_guard<std::mutex> lock(t->mu);
        t->code   = code_of(outer);
        t->inner  = code_of(inner);
        t->thread = std::this_thread::get_id();
        ++t->calls;
        t->cv.notify_all();
    }
};

static void await_inside_then_returns_error(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();
    Tracker tracker;

    assert_true(
        client.publish(publish_opts()).then(AwaitInside{&client, &tracker}).ok());
    assert_true(tracker.wait_calls(1));
    {
        std::lock_guard<std::mutex> lock(tracker.mu);
        assert_int_equal(tracker.code, PUBNUB_OK);
        assert_int_equal(tracker.inner, PUBNUB_ERR_INVALID_ARGUMENT);
        assert_true(tracker.thread != std::this_thread::get_id());
    }
    /* The outer future and the refused inner one were each released once. */
    assert_int_equal(spy_total(), 2);

    /* Outside a callback await() still blocks normally. */
    assert_true(client.publish(publish_opts()).await().ok());
}

/* Starts another request with then() from inside a callback. */
struct ChainInside {
    Client*  client;
    Tracker* outer;
    Tracker* inner;

    void operator()(Result<PublishResult> result)
    {
        Result<void> reg =
            client->publish(publish_opts()).then(recorder<PublishResult>(inner));
        std::lock_guard<std::mutex> lock(outer->mu);
        outer->code  = code_of(result);
        outer->inner = code_of(reg);
        ++outer->calls;
        outer->cv.notify_all();
    }
};

static void then_inside_then_is_reentrant(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();
    Tracker outer;
    Tracker inner;

    assert_true(client.publish(publish_opts())
                    .then(ChainInside{&client, &outer, &inner})
                    .ok());
    assert_true(outer.wait_calls(1));
    assert_true(inner.wait_destroyed(1));
    {
        std::lock_guard<std::mutex> lock(outer.mu);
        assert_int_equal(outer.code, PUBNUB_OK);
        assert_int_equal(outer.inner, PUBNUB_OK);
    }
    {
        std::lock_guard<std::mutex> lock(inner.mu);
        assert_int_equal(inner.calls, 1);
        assert_int_equal(inner.code, PUBNUB_OK);
        assert_string_equal(inner.timetoken.c_str(), kTimetoken);
    }
    assert_int_equal(spy_total(), 2);
}

/* Deletes the (already consumed) Future object it was registered through. */
struct DeleteConsumed {
    Future<PublishResult>* fut;
    Token                  token;

    void operator()(Result<PublishResult>)
    {
        delete fut;
    }
};

static void consumed_future_destroyed_inside_callable(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();
    Tracker tracker;

    fx.state.set_hold(true);
    Future<PublishResult>* fut =
        new Future<PublishResult>(client.publish(publish_opts()));
    // NOLINTNEXTLINE(clang-analyzer-cplusplus.NewDeleteLeaks): the continuation deletes fut
    assert_true(std::move(*fut).then(DeleteConsumed{fut, Token(&tracker)}).ok());
    fx.state.set_hold(false);
    assert_true(tracker.wait_destroyed(1));
    /* Only the trampoline released; the consumed object's destructor did not. */
    assert_int_equal(spy_total(), 1);
}

/*
 * The supported pattern for a callable that may still run while its Client is
 * destroyed: it touches only state it shares with the test, never the Client
 * (whose lifetime has ended once the destructor starts). It signals that it is
 * running, then waits until pubnub_destroy wakes the SDK thread before joining
 * it, which proves destruction began while it was still running.
 */
struct RunsAcrossDestruction {
    MockTransportState* transport;
    Tracker*            t;

    void operator()(Result<PublishResult> result)
    {
        int baseline = 0;
        {
            std::lock_guard<std::mutex> lock(transport->mu);
            baseline = transport->wakes.load();
        }
        {
            std::lock_guard<std::mutex> lock(t->mu);
            t->code = code_of(result);
            ++t->calls;
            t->cv.notify_all();
        }
        bool saw_teardown = false;
        {
            std::unique_lock<std::mutex> lock(transport->mu);
            saw_teardown = transport->cv.wait_for(
                lock, std::chrono::seconds(10), [this, baseline] {
                    return transport->wakes.load() > baseline;
                });
        }
        std::lock_guard<std::mutex> lock(t->mu);
        t->inner = saw_teardown ? PUBNUB_OK : PUBNUB_ERR_TIMEOUT;
        ++t->finished;
    }
};

static void destruction_waits_for_running_callable(void** state)
{
    (void)state;
    Fixture fx;
    Tracker tracker;
    {
        Client client = fx.make();
        /* Hold the reply until then() is attached: a future that is already
         * complete fires the callable inline on this thread, which would then
         * wait for a teardown wake that this thread can never send. */
        fx.state.set_hold(true);
        assert_true(client.publish(publish_opts())
                        .then(RunsAcrossDestruction{&fx.state, &tracker})
                        .ok());
        fx.state.set_hold(false);
        assert_true(tracker.wait_calls(1));
    } /* pubnub_destroy joins the SDK thread, so it returns only after the callable */

    std::lock_guard<std::mutex> lock(tracker.mu);
    assert_int_equal(tracker.calls, 1);
    assert_int_equal(tracker.code, PUBNUB_OK);
    /* The callable saw destruction begin and finished before the destructor returned. */
    assert_int_equal(tracker.inner, PUBNUB_OK);
    assert_int_equal(tracker.finished, 1);
}

static void null_extractor_is_internal_error(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();

    Result<Probe> res = Future<Probe>(raw_publish(client), nullptr).await();
    assert_int_equal(code_of(res), PUBNUB_ERR_INTERNAL);
    assert_int_equal(spy_total(), 1);

    Tracker tracker;
    fx.state.set_hold(true);
    assert_true(Future<Probe>(raw_publish(client), nullptr)
                    .then(recorder<Probe>(&tracker))
                    .ok());
    fx.state.set_hold(false);
    assert_true(tracker.wait_destroyed(1));
    assert_int_equal(spy_total(), 2);
    std::lock_guard<std::mutex> lock(tracker.mu);
    assert_int_equal(tracker.calls, 1);
    assert_int_equal(tracker.code, PUBNUB_ERR_INTERNAL);
}

static void empty_substring_channel_is_not_read_past(void** state)
{
    (void)state;
    Fixture fx;
    Client  client = fx.make();

    /* Non-null and empty, but data()[0] is not NUL: C must see "" rather than "ch". */
    const std::string backing = "ch";
    PublishOptions    opts    = publish_opts();
    opts.channel              = pubnub::StringView(backing.data(), 0);

    pubnub_publish_opts_t c = pubnub_publish_opts_t();
    c.channel               = "";
    c.message               = "\"hello\"";
    Future<Probe>      expected(pubnub_publish(client.native_handle(), &c),
                                &probe_extract);
    const pubnub_res_t expected_code = code_of(std::move(expected).await());
    assert_int_not_equal(expected_code, PUBNUB_OK);

    assert_int_equal(code_of(client.publish(opts).await()), expected_code);
    assert_int_equal(fx.state.sends.load(), 0);
}

/* Every test starts with an empty release record and extractor count. */
#define FUTURE_TEST(fn) cmocka_unit_test_setup(fn, reset_counters)

int main(void)
{
    const struct CMUnitTest tests[] = {
        FUTURE_TEST(await_returns_timetoken_and_releases_once),
        FUTURE_TEST(awaits_reuse_slots),
        FUTURE_TEST(then_runs_once_on_sdk_thread),
        FUTURE_TEST(then_on_ready_future_fires_inline),
        FUTURE_TEST(destroying_client_cancels_pending_then),
#if PN_CPP_HAS_EXCEPTIONS
        FUTURE_TEST(throwing_callable_is_contained),
        FUTURE_TEST(throwing_extractor_becomes_error),
#endif
        FUTURE_TEST(queue_full_future_reports_and_releases),
        FUTURE_TEST(invalid_argument_future_reports),
        FUTURE_TEST(second_then_returns_error),
        FUTURE_TEST(cancel_pending_future_then_await),
        FUTURE_TEST(cancel_pending_future_then_callback),
        FUTURE_TEST(unawaited_future_releases_on_destruction),
        FUTURE_TEST(moved_from_future_returns_errors),
        FUTURE_TEST(future_move_assignment_releases_and_self_move_is_safe),
        FUTURE_TEST(future_survives_client_move),
        FUTURE_TEST(server_error_carries_service_details),
        FUTURE_TEST(json_payload_matches_raw_payload),
        FUTURE_TEST(await_inside_then_returns_error),
        FUTURE_TEST(then_inside_then_is_reentrant),
        FUTURE_TEST(consumed_future_destroyed_inside_callable),
        FUTURE_TEST(destruction_waits_for_running_callable),
        FUTURE_TEST(null_extractor_is_internal_error),
        FUTURE_TEST(empty_substring_channel_is_not_read_past),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
