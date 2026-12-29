/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Provider ownership in Client: destruction order against pubnub_destroy, conflicts between a
 * raw C provider and a C++ provider, precedence over the build default, failed creation.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "provider_fixture.hpp"

using pubnub::Client;
using pubnub::Result;

static bool starts_with(const std::string& text, const char* prefix)
{
    return text.compare(0, std::strlen(prefix), prefix) == 0;
}

/* Index of the first event starting with @p prefix, or -1. */
static int first_with(const std::vector<std::string>& events, const char* prefix)
{
    for (std::size_t i = 0; i < events.size(); ++i) {
        if (starts_with(events[i], prefix)) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

struct AllProviders {
    EventLog                           events;
    MockTransportState                 st;
    std::shared_ptr<TestLogger>        logger;
    std::shared_ptr<TestPlatform>      platform;
    std::shared_ptr<CountingAllocator> allocator;
    CppTransport*                      transport;
    TestSerialization*                 json;
    XorCrypto*                         crypto;

    AllProviders()
        : logger(std::make_shared<TestLogger>(&events)),
          platform(std::make_shared<TestPlatform>(&events)),
          allocator(std::make_shared<CountingAllocator>(&events)),
          transport(new CppTransport(&st, &events, CppTransport::kAll)),
          json(new TestSerialization(&events)), crypto(new XorCrypto(&events))
    {
    }

    pubnub::Config config()
    {
        pubnub::Config cfg = provider_config();
        cfg.logger(logger);
        cfg.platform(platform);
        cfg.allocator(allocator);
        cfg.transport(std::unique_ptr<pubnub::Transport>(transport));
        cfg.serialization(std::unique_ptr<pubnub::Serialization>(json));
#if PUBNUB_ENABLE_CRYPTO
        cfg.crypto(std::unique_ptr<pubnub::Crypto>(crypto));
#else
        delete crypto;
#endif
        return cfg;
    }

    /** Drops the test's references so the Client holds the last ones. */
    void release_shared()
    {
        logger.reset();
        platform.reset();
        allocator.reset();
    }
};

/* pubnub_destroy (deinit and join) completes before any provider object is released. */
static void providers_are_released_after_pubnub_destroy(void** state)
{
    (void)state;
    AllProviders all;
    {
        Result<Client> created = Client::create(all.config());
        assert_true(created.ok());
        Client client = created.take();
        /* The context block is the allocator's: its free marks the end of pubnub_destroy. */
        all.allocator->watch(client.native_handle());
        const pubnub::detail::ProviderBlock* block =
            client.provider_block_for_testing();
        assert_true(vtable_is_first(block->logger));
        assert_true(vtable_is_first(block->platform));
        assert_true(vtable_is_first(block->allocator));
        assert_true(vtable_is_first(block->transport));
        assert_true(vtable_is_first(block->serialization));
        assert_true(vtable_is_first(block->crypto));
        all.release_shared();
        assert_true(publish_and_wait(client, "\"x\"").ok());
    }
    const std::vector<std::string> events = all.events.snapshot();
    const int join       = first_with(events, "platform.thread_join");
    const int t_deinit   = first_with(events, "transport.deinit");
    const int s_deinit   = first_with(events, "serialization.deinit");
    const int lock       = first_with(events, "lock.destroy");
    const int destroyed  = first_with(events, "context.destroyed");
    const int first_dtor = [&events] {
        for (std::size_t i = 0; i < events.size(); ++i) {
#if !PUBNUB_ENABLE_CRYPTO
            /* Without crypto the unused XorCrypto is deleted while the config is built. */
            if (starts_with(events[i], "crypto.dtor")) {
                continue;
            }
#endif
            if (events[i].find(".dtor") != std::string::npos) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }();
    /* Inside pubnub_destroy: join first, then deinits and the lock, then the context free. */
    assert_true(join >= 0);
    assert_true(t_deinit > join);
    assert_true(s_deinit > join);
    assert_true(lock > join);
    assert_true(destroyed > t_deinit);
    assert_true(destroyed > s_deinit);
    assert_true(destroyed > lock);
    /* After pubnub_destroy returned: every provider object is released. */
    assert_true(first_dtor > destroyed);
#if PUBNUB_ENABLE_CRYPTO
    assert_true(destroyed > first_with(events, "crypto.deinit"));
    assert_true(first_with(events, "crypto.dtor") > destroyed);
#endif
    assert_true(first_with(events, "transport.dtor") >= 0);
    assert_true(first_with(events, "serialization.dtor live=0") >= 0);
    assert_true(first_with(events, "logger.dtor") >= 0);
    assert_true(first_with(events, "platform.dtor") >= 0);
    /* The allocator saw every block back (context, crypto module) before it was released. */
    assert_true(first_with(events, "allocator.dtor live=0 buffers=0") >= 0);
}

/* A raw C provider and a C++ provider for the same family is an error; nothing is created. */
static void raw_and_cpp_provider_for_one_family_conflict(void** state)
{
    (void)state;
    static pubnub_logger_provider_t        raw_logger;
    static pubnub_platform_provider_t      raw_platform;
    static pubnub_allocator_provider_t     raw_allocator;
    static pubnub_transport_provider_t     raw_transport;
    static pubnub_serialization_provider_t raw_serialization;

    for (int family = 0; family < 5; ++family) {
        AllProviders   all;
        pubnub::Config cfg = all.config();
        switch (family) {
        case 0: cfg.c_logger = &raw_logger; break;
        case 1: cfg.c_platform = &raw_platform; break;
        case 2: cfg.c_allocator = &raw_allocator; break;
        case 3: cfg.c_transport = &raw_transport; break;
        default: cfg.c_serialization = &raw_serialization; break;
        }
        Result<Client> created = Client::create(std::move(cfg));
        assert_false(created.ok());
        assert_int_equal(created.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
        assert_int_equal(all.allocator->allocs.load(), 0);
        assert_int_equal(first_with(all.events.snapshot(), "transport.init"), -1);
        assert_true(first_with(all.events.snapshot(), "transport.dtor") >= 0);
        assert_int_equal(all.logger.use_count(), 1);
    }
}

/* A C++ provider replaces the build default of its family only. */
static void cpp_provider_overrides_the_build_default(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    Result<Client> plain = Client::create(mock_config(&transport));
    assert_true(plain.ok());

    pubnub::Config cfg = mock_config(&transport);
    cfg.serialization(
        std::unique_ptr<pubnub::Serialization>(new TestSerialization()));
    Result<Client> custom = Client::create(std::move(cfg));
    assert_true(custom.ok());
    assert_ptr_not_equal(custom.value().serialization(),
                         plain.value().serialization());
    assert_non_null(custom.value().serialization());
}

/* A creation that fails inside pubnub_create unwinds every provider and returns all memory. */
static void failed_creation_releases_everything(void** state)
{
    (void)state;
    AllProviders all;
    all.platform->fail_create_lock = true;
    Result<Client> created         = Client::create(all.config());
    assert_false(created.ok());
    assert_int_equal(created.error().code(), PUBNUB_ERR_NOT_INITIALIZED);
    const std::vector<std::string> events = all.events.snapshot();
    assert_true(first_with(events, "transport.deinit") >= 0);
    assert_true(first_with(events, "transport.dtor")
                > first_with(events, "transport.deinit"));
    assert_true(first_with(events, "serialization.dtor live=0") >= 0);
#if PUBNUB_ENABLE_CRYPTO
    assert_true(first_with(events, "crypto.dtor") >= 0);
#endif
    assert_true(all.allocator->allocs.load() > 0);
    assert_int_equal(all.allocator->live_blocks.load(), 0);
    assert_int_equal(all.logger.use_count(), 1);
    assert_int_equal(all.platform.use_count(), 1);
    assert_int_equal(all.allocator.use_count(), 1);
}

/* A moved-from Config keeps no provider; a reused config would otherwise share them. */
static void config_moves_providers(void** state)
{
    (void)state;
    MockTransportState st;
    pubnub::Config     cfg = provider_config();
    CppTransport*      raw = new CppTransport(&st);
    cfg.transport(std::unique_ptr<pubnub::Transport>(raw));
    assert_ptr_equal(cfg.transport(), raw);
    pubnub::Config moved(std::move(cfg));
    assert_ptr_equal(moved.transport(), raw);
    assert_null(cfg.transport()); // NOLINT(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(providers_are_released_after_pubnub_destroy),
        cmocka_unit_test(raw_and_cpp_provider_for_one_family_conflict),
        cmocka_unit_test(cpp_provider_overrides_the_build_default),
        cmocka_unit_test(failed_creation_releases_everything),
        cmocka_unit_test(config_moves_providers),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
