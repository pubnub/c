/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/* Logger provider adapter: SDK entries reach the C++ logger, optional slot, throws, sharing. */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <memory>
#include <utility>

#include <cmocka.h>

#include "provider_fixture.hpp"

using pubnub::Client;
using pubnub::Result;

static Client make_client(std::shared_ptr<pubnub::Logger> logger,
                          MockTransport*                  transport)
{
    pubnub::Config cfg = mock_config(transport);
    cfg.log_level      = PUBNUB_LOG_LEVEL_INFO;
    cfg.logger(std::move(logger));
    Result<Client> created = Client::create(std::move(cfg));
    assert_true(created.ok());
    return created.take();
}

/* pubnub_create logs through the C vtable; the entry arrives at the C++ virtual. */
static void logger_receives_sdk_entries(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    std::shared_ptr<TestLogger> logger = std::make_shared<TestLogger>();
    {
        Client client = make_client(logger, &transport);
        assert_true(logger->saw("PubNub context initialized"));
        pubnub_log_text(client.native_handle(), PUBNUB_LOG_LEVEL_INFO, "from-app");
        assert_true(logger->saw("from-app"));
    }
    /* The Client held its own reference; ours is the last one now. */
    assert_int_equal(logger.use_count(), 1);
}

static void logger_optional_slot_follows_capability(void** state)
{
    (void)state;
    TestLogger                    plain;
    pubnub::detail::LoggerAdapter a;
    a.bind(plain);
    assert_non_null(a.c.log);
    assert_null(a.c.set_level);
    assert_ptr_equal(a.obj, &plain);
    assert_ptr_equal(reinterpret_cast<void*>(&a), reinterpret_cast<void*>(&a.c));

    TestLogger leveled(nullptr, pubnub::Logger::cap_set_level);
    pubnub::detail::LoggerAdapter b;
    b.bind(leveled);
    assert_non_null(b.c.set_level);
    b.c.set_level(&b.c, PUBNUB_LOG_LEVEL_WARNING);
    assert_int_equal(leveled.set_levels.load(), 1);
    assert_int_equal(leveled.last_level.load(), PUBNUB_LOG_LEVEL_WARNING);
}

/* Client::set_log_level reaches the C++ set_level through the logger manager. */
static void logger_set_level_reached_through_client(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    std::shared_ptr<TestLogger> logger =
        std::make_shared<TestLogger>(nullptr, pubnub::Logger::cap_set_level);
    Client    client = make_client(logger, &transport);
    const int before = logger->set_levels.load();
    assert_true(client.set_log_level(PUBNUB_LOG_LEVEL_ERROR).ok());
    assert_true(logger->set_levels.load() > before);
    assert_int_equal(logger->last_level.load(), PUBNUB_LOG_LEVEL_ERROR);
}

#if PN_CPP_HAS_EXCEPTIONS
static void logger_throw_does_not_unwind_into_c(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    std::shared_ptr<TestLogger> logger =
        std::make_shared<TestLogger>(nullptr, pubnub::Logger::cap_set_level);
    logger->throw_log       = true;
    logger->throw_set_level = true;
    Client client           = make_client(logger, &transport);
    pubnub_log_text(client.native_handle(), PUBNUB_LOG_LEVEL_INFO, "dropped");
    assert_true(logger->logs.load() > 0);
    assert_true(client.set_log_level(PUBNUB_LOG_LEVEL_WARNING).ok());
    Result<pubnub::PublishResult> sent = publish_and_wait(client, "1");
    assert_true(sent.ok());
    assert_false(logger->saw("dropped"));

    /* The SDK keeps the logger: once it stops throwing, entries and level changes arrive. */
    logger->throw_log       = false;
    logger->throw_set_level = false;
    assert_true(client.set_log_level(PUBNUB_LOG_LEVEL_INFO).ok());
    assert_int_equal(logger->last_level.load(), PUBNUB_LOG_LEVEL_INFO);
    pubnub_log_text(client.native_handle(), PUBNUB_LOG_LEVEL_INFO, "after");
    assert_true(logger->saw("after"));
}
#endif

/* The Client's own adapter: vtable first, set_level slot follows the capability. */
static void logger_client_adapter_slots(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    std::shared_ptr<TestLogger> logger = std::make_shared<TestLogger>();
    Client                      client = make_client(logger, &transport);
    const pubnub::detail::ProviderBlock* block =
        client.provider_block_for_testing();
    assert_non_null(block);
    assert_true(vtable_is_first(block->logger));
    assert_ptr_equal(block->logger.obj, logger.get());
    assert_non_null(block->logger.c.log);
    assert_null(block->logger.c.set_level);
    /* No other family was given, so their adapters stay unbound. */
    assert_null(block->transport.c.send);
    assert_null(block->platform.c.monotonic_ms);
}

/* One logger serves two clients and keeps serving the second after the first is gone. */
static void logger_shared_by_two_clients(void** state)
{
    (void)state;
    MockTransportState st_a;
    MockTransport      transport_a;
    mock_transport_init(&transport_a, &st_a);
    MockTransportState st_b;
    MockTransport      transport_b;
    mock_transport_init(&transport_b, &st_b);
    EventLog                    events;
    std::shared_ptr<TestLogger> logger = std::make_shared<TestLogger>(&events);
    std::weak_ptr<TestLogger>   watch  = logger;

    Client b = make_client(logger, &transport_b);
    {
        Client a = make_client(logger, &transport_a);
        pubnub_log_text(a.native_handle(), PUBNUB_LOG_LEVEL_INFO, "from-a");
    }
    logger.reset();
    assert_false(watch.expired());
    pubnub_log_text(b.native_handle(), PUBNUB_LOG_LEVEL_INFO, "from-b");
    std::shared_ptr<TestLogger> alive = watch.lock();
    assert_true(alive->saw("from-a"));
    assert_true(alive->saw("from-b"));
    alive.reset();
    assert_int_equal(events.index_of("logger.dtor"), -1);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(logger_receives_sdk_entries),
        cmocka_unit_test(logger_optional_slot_follows_capability),
        cmocka_unit_test(logger_set_level_reached_through_client),
#if PN_CPP_HAS_EXCEPTIONS
        cmocka_unit_test(logger_throw_does_not_unwind_into_c),
#endif
        cmocka_unit_test(logger_shared_by_two_clients),
        cmocka_unit_test(logger_client_adapter_slots),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
