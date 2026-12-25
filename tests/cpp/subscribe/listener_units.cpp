/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Listener unit tests. Events travel end to end: the mock transport answers the
 * handshake and long-polls, the real subscribe engine decodes them and listener
 * callbacks run on the SDK background thread.
 *
 * Covered: payload views and copy(), delivery per listener level
 * (context-global, per-subscription, per-set; status only on context-global),
 * removal stops delivery, the destructor drains an in-flight callback,
 * destruction from inside the own callback, a throwing callback, a full
 * listener registry, await() refused inside a listener and the moved-from
 * token.
 *
 * This executable is built with PUBNUB_CPP_TESTING, which enables the internal
 * hooks pubnub::testing::listener_storage_count() and
 * pubnub::testing::listener_drain_hook().
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

/* The throw mode this target claims (see tests/cpp/CMakeLists.txt). */
#ifdef PUBNUB_CPP_TEST_EXPECT_THROWS
static_assert(PN_CPP_THROWS == PUBNUB_CPP_TEST_EXPECT_THROWS,
              "PN_CPP_THROWS must match the mode this target claims");
#endif

#include <atomic>
#include <condition_variable>
#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstring>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "cpp/subscribe/subscribe_fixture.hpp"

using pubnub::Client;
using pubnub::Entity;
using pubnub::Json;
using pubnub::Listener;
using pubnub::ListenerCallbacks;
using pubnub::MessageEvent;
using pubnub::Result;
using pubnub::Subscription;
using pubnub::SubscriptionOptions;
using pubnub::SubscriptionSet;

static_assert(!std::is_copy_constructible<Listener>::value, "Listener is move-only");
static_assert(std::is_nothrow_move_constructible<Listener>::value, "noexcept move");

/* PUBNUB_CPP_TESTING also routes future releases through this seam; plain forwarding here. */
namespace pubnub {
namespace testing {
void on_future_release(pubnub_future_t future) noexcept
{
    pubnub_future_release(future);
}
} // namespace testing
} // namespace pubnub

/** Live listener storage blocks (wrapper-internal counter, PUBNUB_CPP_TESTING only). */
static int storage()
{
    return pubnub::testing::listener_storage_count().load();
}

static int reset_storage(void** state)
{
    (void)state;
    /* A failed test longjmps past its destructors and may leave blocks behind; start clean so
     * one failure does not cascade. Each test that checks storage asserts its own counts. */
    pubnub::testing::listener_storage_count().store(0);
    pubnub::testing::listener_drain_hook().store(nullptr);
    return 0;
}

static void message_payload_views_and_copy(void** state)
{
    (void)state;
    SubFixture fx;
    Json       kept;
    {
        Client       client = fx.make();
        Recorder     rec;
        std::string  text;
        std::int64_t number = 0;
        std::string  channel;
        std::string  publisher;
        bool         meta_absent = false;

        ListenerCallbacks cb;
        cb.on_message = [&](const MessageEvent& e) {
            Result<std::string>  t = e.message["text"].as_string();
            Result<std::int64_t> n = e.message["n"].as_int();
            text        = t.ok() ? t.value() : std::string("<error>");
            number      = n.ok() ? n.value() : -1;
            channel     = e.channel.to_string();
            publisher   = e.publisher.to_string();
            meta_absent = !e.user_metadata.valid();
            kept        = e.message.copy();
            rec.add(rec.messages, "seen");
        };
        cb.on_status = [&rec](const pubnub::StatusEvent& e) {
            rec.add_status(e.status);
        };
        Listener listener = client.add_listener(cb).take();

        Entity       chat = client.channel("chat").take();
        Subscription sub  = Subscription::create(chat).take();
        assert_true(sub.subscribe().ok());
        assert_true(rec.wait_status(PUBNUB_SUBSCRIBE_STATUS_CONNECTED));

        fx.push({sub_message(
            "chat", "{\"text\":\"hi\",\"n\":42,\"nested\":{\"k\":[1,2]}}")});
        assert_true(rec.wait_messages(1));

        assert_string_equal(text.c_str(), "hi");
        assert_int_equal(number, 42);
        assert_string_equal(channel.c_str(), "chat");
        assert_string_equal(publisher.c_str(), "publisher-1");
        assert_true(meta_absent);

        /* Callbacks run on the SDK background thread, never on the test thread. */
        std::lock_guard<std::mutex> lock(rec.mu);
        for (const std::thread::id& id : rec.threads) {
            assert_true(id != std::this_thread::get_id());
        }
    }
    /* Client destruction freed the retired listener block. */
    assert_int_equal(storage(), 0);
    /* The owning copy outlives the callback, the event buffers and the Client. */
    assert_true(kept.is_object());
    assert_string_equal(kept["text"].as_string().value().c_str(), "hi");
    assert_int_equal(kept["n"].as_int().value(), 42);
    assert_int_equal(kept["nested"]["k"][1].as_int().value(), 2);
}

static void signal_and_presence_events(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();
    Recorder   rec;
    Listener   listener = client.add_listener(recording_callbacks(rec)).take();

    Entity              chat = client.channel("chat").take();
    SubscriptionOptions opts;
    opts.with_presence = true;
    Subscription sub   = Subscription::create(chat, opts).take();
    assert_true(sub.subscribe().ok());
    assert_true(rec.wait_status(PUBNUB_SUBSCRIBE_STATUS_CONNECTED));

    fx.push({sub_message("chat", "\"ping\"", 1),
             sub_presence_join("chat", "user-2")});
    assert_true(wait_until(rec.mu, rec.cv, [&rec] {
        return rec.signals.size() == 1 && rec.presence.size() == 1;
    }));
    std::lock_guard<std::mutex> lock(rec.mu);
    assert_string_equal(rec.signals[0].c_str(), "chat:\"ping\"");
    assert_string_equal(rec.presence[0].c_str(), "chat:user-2");
    assert_int_equal(rec.messages.size(), 0);
}

static void listener_levels_and_status_scope(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();
    Recorder   global_rec;
    Recorder   sub_rec;
    Recorder   set_rec;

    Entity          chat = client.channel("chat").take();
    Entity          news = client.channel("news").take();
    Subscription    a    = Subscription::create(chat).take();
    Subscription    b    = Subscription::create(news).take();
    SubscriptionSet set  = client.subscription_set().take();
    assert_true(set.add(b).ok());

    Listener global = client.add_listener(recording_callbacks(global_rec)).take();
    /* on_status is set on both bound levels too: they must never see a status event. */
    Result<Listener> on_sub = a.add_listener(recording_callbacks(sub_rec));
    Result<Listener> on_set = set.add_listener(recording_callbacks(set_rec));
    assert_true(on_sub.ok());
    assert_true(on_set.ok());

    assert_true(a.subscribe().ok());
    assert_true(set.subscribe().ok());
    assert_true(global_rec.wait_status(PUBNUB_SUBSCRIBE_STATUS_CONNECTED));

    fx.push({sub_message("chat", "1"), sub_message("news", "2")});
    assert_true(global_rec.wait_messages(2));
    assert_true(sub_rec.wait_messages(1));
    assert_true(set_rec.wait_messages(1));

    /* A later event proves no extra delivery is still on its way to the bound levels. */
    fx.push({sub_message("chat", "3")});
    assert_true(global_rec.wait_messages(3));
    assert_true(sub_rec.wait_messages(2));

    {
        std::lock_guard<std::mutex> lock(sub_rec.mu);
        assert_int_equal(sub_rec.messages.size(), 2);
        assert_string_equal(sub_rec.messages[0].c_str(), "chat:1");
        assert_string_equal(sub_rec.messages[1].c_str(), "chat:3");
    }
    {
        std::lock_guard<std::mutex> lock(set_rec.mu);
        assert_int_equal(set_rec.messages.size(), 1);
        assert_string_equal(set_rec.messages[0].c_str(), "news:2");
    }
    assert_true(global_rec.status_count() >= 1);
    assert_int_equal(sub_rec.status_count(), 0);
    assert_int_equal(set_rec.status_count(), 0);
}

static void destroyed_listener_gets_no_more_events(void** state)
{
    (void)state;
    SubFixture                fx;
    Client                    client = fx.make();
    Recorder                  first_rec;
    Recorder                  second_rec;
    std::unique_ptr<Listener> first(
        new Listener(client.add_listener(recording_callbacks(first_rec)).take()));
    Listener second = client.add_listener(recording_callbacks(second_rec)).take();

    Entity       chat = client.channel("chat").take();
    Subscription sub  = Subscription::create(chat).take();
    assert_true(sub.subscribe().ok());
    assert_true(second_rec.wait_status(PUBNUB_SUBSCRIBE_STATUS_CONNECTED));

    fx.push({sub_message("chat", "1")});
    assert_true(first_rec.wait_messages(1));
    assert_true(second_rec.wait_messages(1));

    first.reset();
    fx.push({sub_message("chat", "2")});
    /* Both listeners see an event in one dispatch pass, so once the second has
     * it the first would have had it too. */
    assert_true(second_rec.wait_messages(2));
    assert_int_equal(first_rec.message_count(), 1);
}

/* Drain test: the hook reports that the destructor is about to block on the in-flight call. */
static std::mutex              g_hook_mu;
static std::condition_variable g_hook_cv;
static int                     g_drain_waits = 0;

static void on_drain_wait()
{
    std::lock_guard<std::mutex> lock(g_hook_mu);
    ++g_drain_waits;
    g_hook_cv.notify_all();
}

/** One ordered record of events from any thread, with the thread each came from. */
struct OrderLog {
    std::mutex                   mu;
    std::condition_variable      cv;
    std::vector<std::string>     events;
    std::vector<std::thread::id> threads;

    void add(const std::string& what)
    {
        std::lock_guard<std::mutex> lock(mu);
        events.push_back(what);
        threads.push_back(std::this_thread::get_id());
        cv.notify_all();
    }

    bool wait_size(std::size_t count)
    {
        return wait_until(
            mu, cv, [this, count] { return events.size() >= count; });
    }
};

/** Records @c what into an OrderLog when destroyed: shows when the wrapper frees a callable. */
struct LogOnDestroy {
    OrderLog*   log;
    const char* what;

    LogOnDestroy(OrderLog* l, const char* w) : log(l), what(w) {}

    ~LogOnDestroy()
    {
        log->add(what);
    }
};

enum class DrainLevel { Context, Subscription, Set };

/**
 * Drain at one listener level: the callback blocks on a gate, the destructor runs on the test
 * thread and must return only after the callback returned and the callable was destroyed (on
 * the test thread, before the destructor returned).
 */
static void run_drain(DrainLevel level)
{
    SubFixture fx;
    Client     client = fx.make();
    Recorder   rec;
    Listener   status = client.add_listener(recording_callbacks(rec)).take();

    Entity          chat = client.channel("chat").take();
    Subscription    sub  = Subscription::create(chat).take();
    SubscriptionSet set  = client.subscription_set().take();
    assert_true(set.add(sub).ok());

    std::mutex              mu;
    std::condition_variable cv;
    bool                    entered = false;
    bool                    release = false;
    OrderLog                log;

    std::shared_ptr<LogOnDestroy> notice =
        std::make_shared<LogOnDestroy>(&log, "callable-destroyed");
    ListenerCallbacks cb;
    cb.on_message = [&, notice](const MessageEvent&) {
        {
            std::unique_lock<std::mutex> lock(mu);
            entered = true;
            cv.notify_all();
            cv.wait(lock, [&] { return release; });
        }
        log.add("callback-returned");
    };
    /* Declared after its owner (sub / set), so it is destroyed before it. */
    std::unique_ptr<Listener> listener;
    switch (level) {
    case DrainLevel::Context:
        listener.reset(new Listener(client.add_listener(cb).take()));
        break;
    case DrainLevel::Subscription:
        listener.reset(new Listener(sub.add_listener(cb).take()));
        break;
    case DrainLevel::Set:
        listener.reset(new Listener(set.add_listener(cb).take()));
        break;
    }
    cb     = ListenerCallbacks();
    notice = nullptr; /* the wrapper's copy is the last owner */

    assert_true(level == DrainLevel::Set ? set.subscribe().ok()
                                         : sub.subscribe().ok());
    assert_true(rec.wait_status(PUBNUB_SUBSCRIBE_STATUS_CONNECTED));
    fx.push({sub_message("chat", "1")});
    assert_true(wait_until(mu, cv, [&] { return entered; }));

    {
        std::lock_guard<std::mutex> lock(g_hook_mu);
        g_drain_waits = 0;
    }
    pubnub::testing::listener_drain_hook().store(&on_drain_wait);

    /* Opens the gate only once the destructor reports it is blocked (bounded: a destructor that
     * does not wait never reports, and the order assertion below then fails). */
    std::thread releaser([&] {
        {
            std::unique_lock<std::mutex> lock(g_hook_mu);
            g_hook_cv.wait_for(lock, std::chrono::seconds(5), [] {
                return g_drain_waits > 0;
            });
        }
        std::lock_guard<std::mutex> lock(mu);
        release = true;
        cv.notify_all();
    });

    listener.reset(); /* must not return before the callback returned and the callable died */
    log.add("destructor-returned");
    releaser.join();
    pubnub::testing::listener_drain_hook().store(nullptr);

    std::lock_guard<std::mutex> lock(log.mu);
    assert_int_equal(log.events.size(), 3);
    assert_string_equal(log.events[0].c_str(), "callback-returned");
    assert_string_equal(log.events[1].c_str(), "callable-destroyed");
    assert_string_equal(log.events[2].c_str(), "destructor-returned");
    assert_true(log.threads[0] != std::this_thread::get_id()); /* the SDK thread */
    assert_true(log.threads[1]
                == std::this_thread::get_id()); /* freed by the remover */
    std::lock_guard<std::mutex> hook_lock(g_hook_mu);
    assert_int_equal(g_drain_waits, 1);
}

static void destructor_waits_for_in_flight_callback(void** state)
{
    (void)state;
    run_drain(DrainLevel::Context);
}

static void subscription_listener_destructor_drains(void** state)
{
    (void)state;
    run_drain(DrainLevel::Subscription);
}

static void set_listener_destructor_drains(void** state)
{
    (void)state;
    run_drain(DrainLevel::Set);
}

static void destroy_from_own_callback(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();
    Recorder   witness;
    OrderLog   log;

    std::unique_ptr<Listener>     self;
    std::shared_ptr<LogOnDestroy> notice =
        std::make_shared<LogOnDestroy>(&log, "callable-destroyed");
    ListenerCallbacks cb;
    cb.on_message = [&self, &log, notice](const MessageEvent&) {
        self.reset(); /* removes this very listener from inside its callback */
        log.add("reset-returned");
    };
    self.reset(new Listener(client.add_listener(cb).take()));
    cb             = ListenerCallbacks();
    notice         = nullptr; /* the wrapper's copy is the last owner */
    Listener other = client.add_listener(recording_callbacks(witness)).take();

    Entity       chat = client.channel("chat").take();
    Subscription sub  = Subscription::create(chat).take();
    assert_true(sub.subscribe().ok());
    assert_true(witness.wait_status(PUBNUB_SUBSCRIBE_STATUS_CONNECTED));

    fx.push({sub_message("chat", "1")});
    /* No deadlock, and the callable is freed only once its own invocation has returned. */
    assert_true(log.wait_size(2));

    fx.push({sub_message("chat", "2")});
    assert_true(witness.wait_messages(2));
    std::lock_guard<std::mutex> lock(log.mu);
    assert_int_equal(log.events.size(), 2);
    assert_string_equal(log.events[0].c_str(), "reset-returned");
    assert_string_equal(log.events[1].c_str(), "callable-destroyed");
    assert_true(log.threads[0] == log.threads[1]); /* both on the SDK thread */
    assert_true(log.threads[1] != std::this_thread::get_id());
}

/* Removing listener B from inside listener A's callback: B is not in flight, so it is torn down
 * at once on the SDK thread, and B's already selected call in the same pass is skipped. */
static void remove_other_listener_from_callback(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();
    Recorder   rec;
    OrderLog   log;

    std::unique_ptr<Listener> b;
    ListenerCallbacks         a_cb;
    a_cb.on_message = [&b, &log](const MessageEvent&) {
        if (b) {
            b.reset();
            log.add("b-removed");
        }
        log.add("a-saw");
    };
    a_cb.on_status = [&rec](const pubnub::StatusEvent& e) {
        rec.add_status(e.status);
    };
    /* A registers first, so C dispatches to it before B within one pass. */
    Listener a = client.add_listener(a_cb).take();

    std::shared_ptr<LogOnDestroy> notice =
        std::make_shared<LogOnDestroy>(&log, "b-destroyed");
    ListenerCallbacks b_cb;
    b_cb.on_message = [&log, notice](const MessageEvent&) { log.add("b-saw"); };
    b.reset(new Listener(client.add_listener(b_cb).take()));
    b_cb   = ListenerCallbacks();
    notice = nullptr;

    Entity       chat = client.channel("chat").take();
    Subscription sub  = Subscription::create(chat).take();
    assert_true(sub.subscribe().ok());
    assert_true(rec.wait_status(PUBNUB_SUBSCRIBE_STATUS_CONNECTED));

    fx.push({sub_message("chat", "1")});
    assert_true(log.wait_size(3));
    fx.push({sub_message("chat", "2")});
    assert_true(log.wait_size(4));

    std::lock_guard<std::mutex> lock(log.mu);
    assert_int_equal(log.events.size(), 4);
    assert_string_equal(log.events[0].c_str(), "b-destroyed");
    assert_string_equal(log.events[1].c_str(), "b-removed");
    assert_string_equal(log.events[2].c_str(), "a-saw");
    assert_string_equal(log.events[3].c_str(), "a-saw");
}

/* Handle reuse right after the C remove: the hook registers a new listener, which takes the
 * freed C slot, so the registry frees the removed block. The removal must not touch it again. */
static Client*                g_reuse_client = nullptr;
static std::vector<Listener>* g_reuse_added  = nullptr;
static bool                   g_reuse_armed  = false;

static void on_after_c_remove()
{
    if (!g_reuse_armed) {
        return;
    }
    g_reuse_armed = false;
    ListenerCallbacks cb;
    cb.on_message          = [](const MessageEvent&) {};
    Result<Listener> added = g_reuse_client->add_listener(cb);
    assert_true(added.ok());
    g_reuse_added->push_back(added.take());
}

static void handle_reuse_right_after_remove(void** state)
{
    (void)state;
    SubFixture fx;
    {
        Client                client = fx.make();
        std::vector<Listener> added;
        g_reuse_client = &client;
        g_reuse_added  = &added;

        ListenerCallbacks cb;
        cb.on_message  = [](const MessageEvent&) {};
        Listener first = client.add_listener(cb).take();
        assert_int_equal(storage(), 1);

        pubnub::testing::listener_after_c_remove_hook().store(&on_after_c_remove);
        g_reuse_armed = true;
        assert_true(first.remove().ok());
        pubnub::testing::listener_after_c_remove_hook().store(nullptr);

        /* The new registration reused the handle and freed the old block. */
        assert_int_equal(added.size(), 1);
        assert_true(added[0].valid());
        assert_int_equal(storage(), 1);
        added.clear();
        g_reuse_client = nullptr;
        g_reuse_added  = nullptr;
    }
    assert_int_equal(storage(), 0);
}

/*
 * The supported concurrency (see Client "Thread safety"): one application
 * thread adds and removes transient listeners while messages keep being
 * dispatched, and the SDK thread adds and removes listeners from inside a
 * listener callback. Deliveries to the application thread's transient listeners
 * prove that dispatch overlapped their registration and removal. The loop is
 * bounded by a deadline; nothing sleeps for ordering.
 */
static void add_remove_while_dispatching(void** state)
{
    (void)state;
    SubFixture fx;
    {
        Client   client = fx.make();
        Recorder rec;

        std::atomic<int> transient_deliveries(0);
        std::atomic<int> sdk_cycles(0);
        std::atomic<int> failures(0);
        /* Removals made during a dispatch pass keep their C slot until the pass ends, so a burst
         * of cycles can briefly fill the registry: PUBNUB_ERR_LIMIT_REACHED on add is expected
         * capacity behavior, counted apart from real failures. */
        std::atomic<int>  busy(0);
        ListenerCallbacks transient;
        transient.on_message = [&transient_deliveries](const MessageEvent&) {
            ++transient_deliveries;
        };

        /* The driver runs on the SDK thread: one add/remove cycle per delivered message. */
        ListenerCallbacks driver = recording_callbacks(rec);
        driver.on_message = [&client, &transient, &sdk_cycles, &failures, &busy](
                                const MessageEvent&) {
            Result<Listener> l = client.add_listener(transient);
            if (!l.ok()) {
                ++(l.error().code() == PUBNUB_ERR_LIMIT_REACHED ? busy : failures);
                return;
            }
            if (!l.value().remove().ok()) {
                ++failures;
                return;
            }
            ++sdk_cycles;
        };
        Listener     d    = client.add_listener(driver).take();
        Entity       chat = client.channel("chat").take();
        Subscription sub  = Subscription::create(chat).take();
        assert_true(sub.subscribe().ok());
        assert_true(rec.wait_status(PUBNUB_SUBSCRIBE_STATUS_CONNECTED));

        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(10);
        int app_cycles = 0;
        while (std::chrono::steady_clock::now() < deadline
               && (app_cycles < 50 || transient_deliveries.load() == 0)) {
            Result<Listener> l = (app_cycles % 2 == 0)
                                   ? client.add_listener(transient)
                                   : sub.add_listener(transient);
            if (!l.ok()) {
                ++(l.error().code() == PUBNUB_ERR_LIMIT_REACHED ? busy : failures);
                continue;
            }
            fx.push({sub_message("chat", std::to_string(app_cycles))});
            if (!l.value().remove().ok()) {
                ++failures;
            }
            ++app_cycles;
        }
        /* The driver registered first, so in every pass it runs before any transient listener:
         * a transient delivery implies a driver cycle in the same pass. */
        assert_int_equal(failures.load(), 0);
        assert_true(app_cycles >= 50);
        assert_true(transient_deliveries.load() > 0);
        assert_true(sdk_cycles.load() > 0);
        assert_true(storage() <= PUBNUB_CFG_MAX_SUBSCRIBE_LISTENERS);
    }
    assert_int_equal(storage(), 0);
}

/*
 * Callables that own the listener's owner: the only std::shared_ptr to the
 * Client (or to the Subscription) lives in the callback's captured state, and
 * the token is destroyed on the application thread. Destroying the callables
 * destroys the owner, so it must happen after the C remove that uses the
 * owner's handle.
 */
static void callable_owning_the_client(void** state)
{
    (void)state;
    SubFixture              fx;
    std::shared_ptr<Client> client = std::make_shared<Client>(fx.make());

    ListenerCallbacks cb;
    cb.on_message = [client](const MessageEvent&) {};
    std::unique_ptr<Listener> listener(
        new Listener(client->add_listener(cb).take()));
    cb                          = ListenerCallbacks();
    std::weak_ptr<Client> watch = client;
    client.reset(); /* the callable holds the last reference */
    assert_false(watch.expired());

    listener.reset(); /* removes, then destroys the callable and with it the Client */
    assert_true(watch.expired());
    assert_int_equal(storage(), 0);
}

static void callable_owning_the_subscription(void** state)
{
    (void)state;
    SubFixture                    fx;
    Client                        client = fx.make();
    Entity                        chat   = client.channel("chat").take();
    std::shared_ptr<Subscription> sub =
        std::make_shared<Subscription>(Subscription::create(chat).take());
    assert_true(sub->subscribe().ok());

    ListenerCallbacks cb;
    cb.on_message = [sub](const MessageEvent&) {};
    std::unique_ptr<Listener> listener(new Listener(sub->add_listener(cb).take()));
    cb                                = ListenerCallbacks();
    std::weak_ptr<Subscription> watch = sub;
    sub.reset();

    listener.reset(); /* removes, then destroys the callable and with it the Subscription */
    assert_true(watch.expired());
    std::size_t           count = 0;
    pubnub_subscription_t out[PUBNUB_CFG_MAX_SUBSCRIPTIONS];
    assert_int_equal(
        pubnub_subscriptions(
            client.native_handle(), out, PUBNUB_CFG_MAX_SUBSCRIPTIONS, &count),
        PUBNUB_OK);
    assert_int_equal(count, 0);
}

#if PUBNUB_ENABLE_PUBLISH
/* A then() callable on the SDK thread adds and removes listeners while the
 * application thread does the same on the same Client. */
static void add_listener_from_then_callable(void** state)
{
    (void)state;
    SubFixture fx;
    {
        Client                  client = fx.make();
        std::mutex              mu;
        std::condition_variable cv;
        bool                    done   = false;
        int                     sdk_ok = 0;
        std::thread::id         sdk_thread;

        pubnub::PublishOptions opts;
        opts.channel = "chat";
        opts.message = "\"hi\"";
        /* Hold the reply until then() is attached, so the callable runs on the SDK thread. */
        fx.state.set_hold(true);
        assert_true(client.publish(opts)
                        .then([&](Result<pubnub::PublishResult>) {
                            int ok = 0;
                            for (int i = 0; i < 100; ++i) {
                                ListenerCallbacks cb;
                                cb.on_message      = [](const MessageEvent&) {};
                                Result<Listener> l = client.add_listener(cb);
                                if (l.ok() && l.value().remove().ok()) {
                                    ++ok;
                                }
                            }
                            std::lock_guard<std::mutex> lock(mu);
                            sdk_ok     = ok;
                            sdk_thread = std::this_thread::get_id();
                            done       = true;
                            cv.notify_all();
                        })
                        .ok());
        fx.state.set_hold(false);

        int app_ok = 0;
        for (int i = 0; i < 100; ++i) {
            ListenerCallbacks cb;
            cb.on_message      = [](const MessageEvent&) {};
            Result<Listener> l = client.add_listener(cb);
            if (l.ok() && l.value().remove().ok()) {
                ++app_ok;
            }
        }
        assert_true(wait_until(mu, cv, [&] { return done; }));
        assert_int_equal(app_ok, 100);
        std::lock_guard<std::mutex> lock(mu);
        assert_int_equal(sdk_ok, 100);
        assert_true(sdk_thread != std::this_thread::get_id());
        assert_true(storage() <= PUBNUB_CFG_MAX_SUBSCRIBE_LISTENERS);
    }
    assert_int_equal(storage(), 0);
}
#endif

#if PN_CPP_HAS_EXCEPTIONS
static void throwing_callback_is_contained(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();
    Recorder   rec;

    ListenerCallbacks cb;
    cb.on_message = [&rec](const MessageEvent& e) {
        rec.add(rec.messages, e.message.to_string());
        throw std::runtime_error("listener failure");
    };
    cb.on_status = [&rec](const pubnub::StatusEvent& e) {
        rec.add_status(e.status);
        throw 42;
    };
    Listener listener = client.add_listener(cb).take();

    Entity       chat = client.channel("chat").take();
    Subscription sub  = Subscription::create(chat).take();
    assert_true(sub.subscribe().ok());
    assert_true(rec.wait_status(PUBNUB_SUBSCRIBE_STATUS_CONNECTED));
    fx.push({sub_message("chat", "1")});
    assert_true(rec.wait_messages(1));
    /* The SDK thread survived both throws and keeps delivering. */
    fx.push({sub_message("chat", "2")});
    assert_true(rec.wait_messages(2));
}
#endif

static void registry_full_reports_and_frees(void** state)
{
    (void)state;
    SubFixture fx;
    {
        Client                client = fx.make();
        Recorder              rec;
        std::vector<Listener> listeners;
        for (int i = 0; i < PUBNUB_CFG_MAX_SUBSCRIBE_LISTENERS; ++i) {
            Result<Listener> l = client.add_listener(recording_callbacks(rec));
            assert_true(l.ok());
            listeners.push_back(l.take());
        }
        assert_int_equal(storage(), PUBNUB_CFG_MAX_SUBSCRIBE_LISTENERS);

        Result<Listener> full = client.add_listener(recording_callbacks(rec));
        assert_false(full.ok());
        assert_int_equal(full.error().code(), PUBNUB_ERR_LIMIT_REACHED);
        /* The rejected registration's storage is gone at once. */
        assert_int_equal(storage(), PUBNUB_CFG_MAX_SUBSCRIBE_LISTENERS);

        /* Bound levels share the registry. */
        Entity       chat = client.channel("chat").take();
        Subscription sub  = Subscription::create(chat).take();
        assert_int_equal(sub.add_listener(recording_callbacks(rec)).error().code(),
                         PUBNUB_ERR_LIMIT_REACHED);
        assert_int_equal(storage(), PUBNUB_CFG_MAX_SUBSCRIBE_LISTENERS);

        /* A removed listener frees its slot; reusing it frees the retired storage. */
        listeners.pop_back();
        Result<Listener> again = sub.add_listener(recording_callbacks(rec));
        assert_true(again.ok());
        assert_int_equal(storage(), PUBNUB_CFG_MAX_SUBSCRIBE_LISTENERS);
        again = Result<Listener>(Listener());
        listeners.clear();
    }
    /* Client destruction frees whatever storage was still retired. */
    assert_int_equal(storage(), 0);
}

#if PUBNUB_ENABLE_PUBLISH
static void await_refused_inside_listener(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();
    Recorder   rec;
    int        code = PUBNUB_OK;

    ListenerCallbacks cb;
    cb.on_message = [&](const MessageEvent&) {
        pubnub::PublishOptions opts;
        opts.channel                    = "chat";
        opts.message                    = "\"echo\"";
        Result<pubnub::PublishResult> r = client.publish(opts).await();
        code                            = r.ok() ? PUBNUB_OK : r.error().code();
        rec.add(rec.messages, "done");
    };
    cb.on_status = [&rec](const pubnub::StatusEvent& e) {
        rec.add_status(e.status);
    };
    Listener listener = client.add_listener(cb).take();

    Entity       chat = client.channel("chat").take();
    Subscription sub  = Subscription::create(chat).take();
    assert_true(sub.subscribe().ok());
    assert_true(rec.wait_status(PUBNUB_SUBSCRIBE_STATUS_CONNECTED));
    fx.push({sub_message("chat", "1")});
    assert_true(rec.wait_messages(1));
    std::lock_guard<std::mutex> lock(rec.mu);
    assert_int_equal(code, PUBNUB_ERR_INVALID_ARGUMENT);
}
#endif

static void moved_from_listener_returns_errors(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();
    Recorder   rec;

    Listener original = client.add_listener(recording_callbacks(rec)).take();
    assert_true(original.valid());
    Listener moved(std::move(original));
    // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move): moved-from contract
    assert_false(original.valid());
    assert_int_equal(original.remove().error().code(), PUBNUB_ERR_NOT_INITIALIZED);

    Listener& alias = moved;
    moved           = std::move(alias); /* self-move keeps the registration */
    assert_true(moved.valid());

    assert_true(moved.remove().ok());
    assert_false(moved.valid());
    assert_int_equal(moved.remove().error().code(), PUBNUB_ERR_NOT_INITIALIZED);

    /* Moved-from owners refuse new listeners. */
    Entity       chat = client.channel("chat").take();
    Subscription sub  = Subscription::create(chat).take();
    Subscription taken(std::move(sub));
    assert_int_equal(sub.add_listener(recording_callbacks(rec)).error().code(), // NOLINT
                     PUBNUB_ERR_NOT_INITIALIZED);
    SubscriptionSet set = client.subscription_set().take();
    SubscriptionSet set_taken(std::move(set));
    assert_int_equal(set.add_listener(recording_callbacks(rec)).error().code(), // NOLINT
                     PUBNUB_ERR_NOT_INITIALIZED);
    /* A moved-from Client (its own instance: the children above must not outlive theirs). */
    Client other = fx.make();
    Client gone(std::move(other));
    assert_int_equal(other.add_listener(recording_callbacks(rec)).error().code(), // NOLINT
                     PUBNUB_ERR_NOT_INITIALIZED);
}

/**
 * Children created before a Client move keep working after it: both listener
 * levels still get events (the registry they hold is shared, not recreated by
 * the move) and the storage blocks are freed once everything is destroyed. @p
 * assign picks move assignment over move construction.
 */
static void run_client_move_with_live_children(bool assign)
{
    SubFixture fx;
    Recorder   ctx_rec;
    Recorder   sub_rec;
    {
        Client origin = fx.make();
        /* Destination of the move, declared before the children so they die first. */
        std::unique_ptr<Client> holder;
        if (assign) {
            holder.reset(new Client(fx.make()));
        }

        Listener ctx_listener =
            origin.add_listener(recording_callbacks(ctx_rec)).take();
        Entity       chat = origin.channel("chat").take();
        Subscription sub  = Subscription::create(chat).take();
        Listener     sub_listener =
            sub.add_listener(recording_callbacks(sub_rec)).take();
        assert_true(sub.subscribe().ok());
        assert_true(ctx_rec.wait_status(PUBNUB_SUBSCRIBE_STATUS_CONNECTED));

        /* The Client moves while the children are live. */
        if (assign) {
            *holder = std::move(origin);
        } else {
            holder.reset(new Client(std::move(origin)));
        }
        // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move): moved-from contract
        assert_true(origin.native_handle() == nullptr);

        fx.push({sub_message("chat", "\"after-move\"")});
        assert_true(ctx_rec.wait_messages(1));
        assert_true(sub_rec.wait_messages(1));
        assert_string_equal(ctx_rec.messages[0].c_str(), "chat:\"after-move\"");
        assert_string_equal(sub_rec.messages[0].c_str(), "chat:\"after-move\"");

        /* Children go first (declared after the Clients), then the Clients. */
        assert_true(sub_listener.remove().ok());
        assert_true(ctx_listener.remove().ok());
    }
    assert_int_equal(storage(), 0);
}

static void client_move_construct_keeps_children_working(void** state)
{
    (void)state;
    run_client_move_with_live_children(false);
}

static void client_move_assign_keeps_children_working(void** state)
{
    (void)state;
    run_client_move_with_live_children(true);
}

#define LISTENER_TEST(fn) cmocka_unit_test_setup(fn, reset_storage)

int main(void)
{
    const struct CMUnitTest tests[] = {
        LISTENER_TEST(message_payload_views_and_copy),
        LISTENER_TEST(signal_and_presence_events),
        LISTENER_TEST(listener_levels_and_status_scope),
        LISTENER_TEST(destroyed_listener_gets_no_more_events),
        LISTENER_TEST(destructor_waits_for_in_flight_callback),
        LISTENER_TEST(subscription_listener_destructor_drains),
        LISTENER_TEST(set_listener_destructor_drains),
        LISTENER_TEST(destroy_from_own_callback),
        LISTENER_TEST(remove_other_listener_from_callback),
        LISTENER_TEST(handle_reuse_right_after_remove),
        LISTENER_TEST(add_remove_while_dispatching),
        LISTENER_TEST(callable_owning_the_subscription),
        LISTENER_TEST(callable_owning_the_client),
#if PUBNUB_ENABLE_PUBLISH
        LISTENER_TEST(add_listener_from_then_callable),
#endif
#if PN_CPP_HAS_EXCEPTIONS
        LISTENER_TEST(throwing_callback_is_contained),
#endif
        LISTENER_TEST(registry_full_reports_and_frees),
#if PUBNUB_ENABLE_PUBLISH
        LISTENER_TEST(await_refused_inside_listener),
#endif
        LISTENER_TEST(moved_from_listener_returns_errors),
        LISTENER_TEST(client_move_construct_keeps_children_working),
        LISTENER_TEST(client_move_assign_keeps_children_working),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
