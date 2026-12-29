/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/* Platform provider adapter: the SDK thread, locks and clocks run on the C++ platform. */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstring>
#include <memory>
#include <utility>

#include <cmocka.h>

#include "provider_fixture.hpp"

using pubnub::Client;
using pubnub::Result;

static Client make_client(std::shared_ptr<pubnub::Platform> platform,
                          MockTransport*                    transport)
{
    pubnub::Config cfg = mock_config(transport);
    cfg.platform(std::move(platform));
    Result<Client> created = Client::create(std::move(cfg));
    assert_true(created.ok());
    return created.take();
}

/* A publish starts the SDK thread through thread_create; teardown joins it through thread_join. */
static void platform_serves_sdk_thread_and_locks(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    EventLog                      events;
    std::shared_ptr<TestPlatform> platform =
        std::make_shared<TestPlatform>(&events);
    {
        Client client = make_client(platform, &transport);
        assert_int_equal(platform->create_lock_calls.load(), 1);
        assert_int_equal(platform->locks_constructed.load(), 1);
        const pubnub::detail::ProviderBlock* block =
            client.provider_block_for_testing();
        assert_true(vtable_is_first(block->platform));
        assert_non_null(block->platform.c.lock_init);
        assert_non_null(block->platform.c.thread_create);
        assert_non_null(block->platform.c.thread_is_current);
        Result<pubnub::PublishResult> sent = publish_and_wait(client, "1");
        assert_true(sent.ok());
        assert_int_equal(platform->threads_created.load(), 1);
        assert_true(platform->acquires.load() > 0);
        assert_true(platform->monotonic.load() > 0);
        assert_int_equal(platform->threads_joined.load(), 0);
    }
    assert_int_equal(platform->threads_joined.load(), 1);
    assert_true(platform->is_current_calls.load() >= 1);
    assert_int_equal(platform->locks_destroyed.load(), 1);
    assert_int_equal(platform->acquires.load(), platform->releases.load());
    assert_int_equal(events.index_of("platform.dtor"), -1);
}

static void platform_absent_capabilities_leave_slots_null(void** state)
{
    (void)state;
    TestPlatform                    minimal(nullptr, 0U);
    pubnub::detail::PlatformAdapter a;
    a.bind(minimal);
    assert_non_null(a.c.monotonic_ms);
    assert_non_null(a.c.wall_clock_ms);
    assert_non_null(a.c.sleep_ms);
    assert_non_null(a.c.random_bytes);
    assert_null(a.c.secure_zero);
    assert_null(a.c.lock_size);
    assert_null(a.c.lock_init);
    assert_null(a.c.lock_destroy);
    assert_null(a.c.lock_acquire);
    assert_null(a.c.lock_release);
    assert_null(a.c.thread_create);
    assert_null(a.c.thread_join);
    assert_null(a.c.thread_is_current);
    assert_null(a.c.file_load);

    TestPlatform groups(
        nullptr, pubnub::Platform::cap_locks | pubnub::Platform::cap_threads);
    pubnub::detail::PlatformAdapter b;
    b.bind(groups);
    assert_non_null(b.c.lock_size);
    assert_non_null(b.c.lock_init);
    assert_non_null(b.c.lock_destroy);
    assert_non_null(b.c.lock_acquire);
    assert_non_null(b.c.lock_release);
    assert_non_null(b.c.thread_create);
    assert_non_null(b.c.thread_join);
    assert_null(b.c.thread_is_current);
    assert_null(b.c.secure_zero);
    assert_null(b.c.file_load);
    assert_true(b.c.lock_size(&b.c) >= sizeof(void*));

    /* A platform without the optional groups still makes a context (no lock, no SDK thread). */
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    Client client =
        make_client(std::make_shared<TestPlatform>(nullptr, 0U), &transport);
    assert_non_null(client.native_handle());
}

/* The lock entries drive a Lock object kept in SDK-allocated storage. */
static void platform_lock_entries_use_sdk_storage(void** state)
{
    (void)state;
    TestPlatform                    platform;
    pubnub::detail::PlatformAdapter a;
    a.bind(platform);
    const std::size_t size    = a.c.lock_size(&a.c);
    void*             storage = std::malloc(size);
    pubnub_lock_t*    lock    = static_cast<pubnub_lock_t*>(storage);
    assert_int_equal(a.c.lock_init(&a.c, lock), 0);
    a.c.lock_acquire(&a.c, lock);
    a.c.lock_release(&a.c, lock);
    a.c.lock_destroy(&a.c, lock);
    std::free(storage);
    assert_int_equal(platform.acquires.load(), 1);
    assert_int_equal(platform.releases.load(), 1);
    assert_int_equal(platform.locks_destroyed.load(), 1);

    platform.fail_create_lock = true;
    storage                   = std::malloc(size);
    assert_int_not_equal(
        a.c.lock_init(&a.c, static_cast<pubnub_lock_t*>(storage)), 0);
    std::free(storage);
}

/* file_load copies the bytes into a buffer from the allocator the SDK passes. */
static void platform_file_load_uses_the_given_allocator(void** state)
{
    (void)state;
    TestPlatform                     platform;
    pubnub::detail::PlatformAdapter  a;
    CountingAllocator                alloc;
    pubnub::detail::AllocatorAdapter alloc_adapter;
    a.bind(platform);
    alloc_adapter.bind(alloc);

    std::uint8_t* data = nullptr;
    std::size_t   len  = 0;
    assert_int_equal(
        a.c.file_load(&a.c, "/virtual/file", &alloc_adapter.c, &data, &len),
        PUBNUB_OK);
    assert_int_equal(len, 4);
    assert_memory_equal(data, "data", 4);
    assert_int_equal(alloc.live_blocks.load(), 1);
    alloc_adapter.c.free(&alloc_adapter.c, data);
    assert_int_equal(alloc.live_blocks.load(), 0);

    data = reinterpret_cast<std::uint8_t*>(&len);
    assert_int_equal(a.c.file_load(&a.c, "/missing", &alloc_adapter.c, &data, &len),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_null(data);
    assert_int_equal(len, 0);
}

#if PN_CPP_HAS_EXCEPTIONS
static void platform_throws_map_to_the_c_convention(void** state)
{
    (void)state;
    TestPlatform                     platform;
    pubnub::detail::PlatformAdapter  a;
    CountingAllocator                alloc;
    pubnub::detail::AllocatorAdapter alloc_adapter;
    a.bind(platform);
    alloc_adapter.bind(alloc);
    platform.throw_all = true;

    assert_int_equal(a.c.wall_clock_ms(&a.c), 0);
    a.c.sleep_ms(&a.c, 1);
    std::uint8_t buf[4] = {1, 2, 3, 4};
    assert_int_not_equal(a.c.random_bytes(&a.c, buf, sizeof buf), 0);
    a.c.secure_zero(&a.c, buf, sizeof buf);
    const std::uint8_t zero[4] = {0, 0, 0, 0};
    assert_memory_equal(buf, zero, sizeof buf);
    void* storage = std::malloc(a.c.lock_size(&a.c));
    assert_int_not_equal(
        a.c.lock_init(&a.c, static_cast<pubnub_lock_t*>(storage)), 0);
    std::free(storage);
    assert_null(a.c.thread_create(&a.c, &alloc_adapter.c, [](void*) {}, nullptr));
    int dummy = 0;
    assert_int_equal(a.c.thread_is_current(&a.c, &dummy), 0);
    std::uint8_t* data = nullptr;
    std::size_t   len  = 0;
    assert_int_equal(
        a.c.file_load(&a.c, "/virtual/file", &alloc_adapter.c, &data, &len),
        PUBNUB_ERR_INTERNAL);
    assert_null(data);
    assert_int_equal(alloc.live_blocks.load(), 0);
}
#endif

/* One platform serves two clients; the second keeps its SDK thread after the first is gone. */
static void platform_shared_by_two_clients(void** state)
{
    (void)state;
    MockTransportState st_a;
    MockTransport      transport_a;
    mock_transport_init(&transport_a, &st_a);
    MockTransportState st_b;
    MockTransport      transport_b;
    mock_transport_init(&transport_b, &st_b);
    std::shared_ptr<TestPlatform> platform = std::make_shared<TestPlatform>();
    std::weak_ptr<TestPlatform>   watch    = platform;

    Client b = make_client(platform, &transport_b);
    {
        Client a = make_client(platform, &transport_a);
        assert_true(publish_and_wait(a, "1").ok());
        assert_true(publish_and_wait(b, "2").ok());
    }
    platform.reset();
    assert_false(watch.expired());
    assert_true(publish_and_wait(b, "3").ok());
    std::shared_ptr<TestPlatform> alive = watch.lock();
    assert_int_equal(alive->threads_created.load(), 2);
    assert_int_equal(alive->threads_joined.load(), 1);
}

/* The entries without a safe fallback are noexcept in the interface, so overrides must be too. */
static_assert(noexcept(std::declval<pubnub::Platform&>().monotonic_ms()),
              "monotonic_ms must be noexcept");
static_assert(noexcept(std::declval<pubnub::Platform&>().thread_join(nullptr)),
              "thread_join must be noexcept");
static_assert(noexcept(std::declval<pubnub::Platform::Lock&>().acquire()),
              "Lock::acquire must be noexcept");
static_assert(noexcept(std::declval<pubnub::Platform::Lock&>().release()),
              "Lock::release must be noexcept");

/* A failing create_lock fails the creation; no lock exists, so none is used or destroyed. */
static void platform_failed_lock_creation_cleans_up(void** state)
{
    (void)state;
    for (int mode = 0; mode < (PN_CPP_HAS_EXCEPTIONS ? 2 : 1); ++mode) {
        MockTransportState st;
        MockTransport      transport;
        mock_transport_init(&transport, &st);
        std::shared_ptr<TestPlatform> platform = std::make_shared<TestPlatform>();
        if (mode == 0) {
            platform->fail_create_lock = true;
        } else {
            platform->throw_create_lock = true;
        }
        pubnub::Config cfg = mock_config(&transport);
        cfg.platform(platform);
        Result<Client> created = Client::create(std::move(cfg));
        assert_false(created.ok());
        assert_int_equal(created.error().code(), PUBNUB_ERR_NOT_INITIALIZED);
        assert_int_equal(platform->create_lock_calls.load(), 1);
        assert_int_equal(platform->locks_constructed.load(), 0);
        assert_int_equal(platform->locks_destroyed.load(), 0);
        assert_int_equal(platform->acquires.load(), 0);
        assert_int_equal(platform->releases.load(), 0);
        assert_int_equal(platform->threads_created.load(), 0);
        assert_int_equal(platform.use_count(), 1);
    }
}

/* With no optional entry the SDK runs without lock and thread; await drives the
 * request and sleeps through the platform between ticks. */
static void platform_without_capabilities_publishes_through_await(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    /* The first poll leaves the request pending, so the await loop ticks, sleeps, ticks again. */
    int polls_seen = 0;
    st.responder   = [&polls_seen](const std::string&, const std::string&) {
        MockReply reply;
        reply.respond = ++polls_seen > 1;
        reply.body    = "[1,\"Sent\",\"17000000000000000\"]";
        return reply;
    };
    std::shared_ptr<TestPlatform> platform =
        std::make_shared<TestPlatform>(nullptr, 0U);
    {
        Client client = make_client(platform, &transport);
        const pubnub::detail::ProviderBlock* block =
            client.provider_block_for_testing();
        assert_true(vtable_is_first(block->platform));
        assert_null(block->platform.c.lock_init);
        assert_null(block->platform.c.thread_create);
        assert_null(block->platform.c.file_load);
        assert_true(publish_await(client, "1").ok());
        assert_true(platform->sleeps.load() > 0);
        assert_true(platform->monotonic.load() > 0);
    }
    assert_int_equal(platform->threads_created.load(), 0);
    assert_int_equal(platform->create_lock_calls.load(), 0);
    assert_int_equal(platform->is_current_calls.load(), 0);
}

/* The logger manager stamps entries with the platform's wall clock. */
static void platform_wall_clock_reached_through_logging(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    std::shared_ptr<TestPlatform> platform = std::make_shared<TestPlatform>();
    pubnub::Config                cfg      = mock_config(&transport);
    cfg.log_level                          = PUBNUB_LOG_LEVEL_INFO;
    cfg.platform(platform);
    cfg.logger(std::make_shared<TestLogger>());
    Result<Client> created = Client::create(std::move(cfg));
    assert_true(created.ok());
    const int before = platform->wall_clock.load();
    pubnub_log_text(created.value().native_handle(), PUBNUB_LOG_LEVEL_INFO, "stamp");
    assert_true(platform->wall_clock.load() > before);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(platform_serves_sdk_thread_and_locks),
        cmocka_unit_test(platform_absent_capabilities_leave_slots_null),
        cmocka_unit_test(platform_lock_entries_use_sdk_storage),
        cmocka_unit_test(platform_file_load_uses_the_given_allocator),
#if PN_CPP_HAS_EXCEPTIONS
        cmocka_unit_test(platform_throws_map_to_the_c_convention),
#endif
        cmocka_unit_test(platform_shared_by_two_clients),
        cmocka_unit_test(platform_failed_lock_creation_cleans_up),
        cmocka_unit_test(platform_without_capabilities_publishes_through_await),
        cmocka_unit_test(platform_wall_clock_reached_through_logging),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
