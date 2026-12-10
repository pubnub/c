/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/* Allocator provider adapter: the context's memory comes from the C++ allocator. */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <memory>
#include <string>
#include <utility>

#include <cmocka.h>

#include "provider_fixture.hpp"

using pubnub::Client;
using pubnub::Result;

static Client make_client(std::shared_ptr<pubnub::Allocator> allocator,
                          MockTransport*                     transport)
{
    pubnub::Config cfg = mock_config(transport);
    cfg.allocator(std::move(allocator));
    Result<Client> created = Client::create(std::move(cfg));
    assert_true(created.ok());
    return created.take();
}

/* Every SDK allocation of the context goes through the C++ allocator and is returned to it. */
static void allocator_serves_the_context(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    EventLog                           events;
    std::shared_ptr<CountingAllocator> alloc =
        std::make_shared<CountingAllocator>(&events);
    {
        Client client = make_client(alloc, &transport);
        assert_true(alloc->allocs.load() > 0);
        assert_true(alloc->live_blocks.load() > 0);
        const int before = alloc->allocs.load();
        assert_true(publish_and_wait(client, "1").ok());
        /* The request (and the SDK thread's bookkeeping) allocated through it too. */
        assert_true(alloc->allocs.load() > before);
    }
    assert_int_equal(alloc->live_blocks.load(), 0);
    assert_int_equal(alloc->live_buffers.load(), 0);
    assert_int_equal(alloc->buf_acquires.load(), alloc->buf_releases.load());

    /* The Client dropped its reference after pubnub_destroy freed the context. */
    alloc.reset();
    std::vector<std::string> seen = events.snapshot();
    assert_int_equal(seen.size(), 1);
    assert_string_equal(seen[0].c_str(), "allocator.dtor live=0 buffers=0");
}

/* init/deinit are never set; realloc and buf_grow follow the capabilities. */
static void allocator_slots_follow_capabilities(void** state)
{
    (void)state;
    CountingAllocator                plain(nullptr, 0U);
    pubnub::detail::AllocatorAdapter a;
    a.bind(plain);
    assert_non_null(a.c.alloc);
    assert_non_null(a.c.free);
    assert_non_null(a.c.buf_acquire);
    assert_non_null(a.c.buf_release);
    assert_null(a.c.realloc);
    assert_null(a.c.buf_grow);
    assert_null(a.c.init);
    assert_null(a.c.deinit);

    CountingAllocator                full;
    pubnub::detail::AllocatorAdapter b;
    b.bind(full);
    assert_non_null(b.c.realloc);
    assert_non_null(b.c.buf_grow);
    assert_null(b.c.init);
    assert_null(b.c.deinit);

    void* p = b.c.alloc(&b.c, 8, 64);
    assert_non_null(p);
    assert_int_equal(reinterpret_cast<std::uintptr_t>(p) % 64U, 0);
    p = b.c.realloc(&b.c, p, 8, 32, 0);
    assert_non_null(p);
    b.c.free(&b.c, p);
    b.c.free(&b.c, nullptr); /* C contract: NULL is a no-op; not forwarded */
    assert_int_equal(full.frees.load(), 1);
    pubnub_buffer_t buf = b.c.buf_acquire(&b.c, PUBNUB_BUF_SCRATCH);
    assert_non_null(buf.data);
    assert_int_equal(buf.purpose, PUBNUB_BUF_SCRATCH);
    assert_int_equal(b.c.buf_grow(&b.c, &buf, buf.cap * 2U), 0);
    b.c.buf_release(&b.c, &buf);
    assert_null(buf.data);
    assert_int_equal(full.live_blocks.load(), 0);
    assert_int_equal(full.live_buffers.load(), 0);
}

#if PN_CPP_HAS_EXCEPTIONS
static void allocator_throws_map_to_the_c_convention(void** state)
{
    (void)state;
    CountingAllocator                alloc;
    pubnub::detail::AllocatorAdapter a;
    a.bind(alloc);
    void* kept      = a.c.alloc(&a.c, 16, 0);
    alloc.throw_all = true;
    assert_null(a.c.alloc(&a.c, 16, 0));
    assert_null(a.c.realloc(&a.c, kept, 16, 32, 0));
    // NOLINTBEGIN(clang-analyzer-unix.Malloc): throw_all is an atomic the analyzer does not
    // model, so it explores the path where the throwing allocator still returned a buffer.
    pubnub_buffer_t buf = a.c.buf_acquire(&a.c, PUBNUB_BUF_RX);
    assert_null(buf.data);
    assert_int_equal(buf.cap, 0);
    assert_int_equal(buf.purpose, PUBNUB_BUF_RX);
    pubnub_buffer_t other = pubnub_buffer_t();
    assert_int_not_equal(a.c.buf_grow(&a.c, &other, 64), 0);
    // NOLINTEND(clang-analyzer-unix.Malloc)
    a.c.free(&a.c, kept); /* swallowed; the block leaks */
    alloc.throw_all = false;
    assert_int_equal(alloc.live_blocks.load(), 1);
    a.c.free(&a.c, kept);
    assert_int_equal(alloc.live_blocks.load(), 0);

    /* The SDK survives an allocator that throws: creation fails cleanly. */
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    std::shared_ptr<CountingAllocator> throwing =
        std::make_shared<CountingAllocator>();
    throwing->throw_all = true;
    pubnub::Config cfg  = mock_config(&transport);
    cfg.allocator(throwing);
    Result<Client> created = Client::create(std::move(cfg));
    assert_false(created.ok());
    assert_int_equal(throwing.use_count(), 1);
}
#endif

/* A failing creation returns every allocation to the allocator. */
static void allocator_create_failure_does_not_leak(void** state)
{
    (void)state;
    MockTransportState                 st;
    std::shared_ptr<CountingAllocator> alloc =
        std::make_shared<CountingAllocator>();
    EventLog                      events;
    std::unique_ptr<CppTransport> transport(
        new CppTransport(&st, &events, pubnub::Transport::cap_lifecycle));
    transport->fail_init = true;

    pubnub::Config cfg = provider_config();
    cfg.allocator(alloc);
    cfg.transport(std::move(transport));
    Result<Client> created = Client::create(std::move(cfg));
    assert_false(created.ok());
    assert_int_equal(created.error().code(), PUBNUB_ERR_NOT_INITIALIZED);
    assert_true(alloc->allocs.load() > 0);
    assert_int_equal(alloc->live_blocks.load(), 0);
    assert_int_equal(alloc.use_count(), 1);
    assert_true(events.index_of("transport.init") >= 0);
    assert_true(events.index_of("transport.dtor")
                > events.index_of("transport.init"));
}

/* One allocator serves two clients; destroying the first leaves the second working. */
static void allocator_shared_by_two_clients(void** state)
{
    (void)state;
    MockTransportState st_a;
    MockTransport      transport_a;
    mock_transport_init(&transport_a, &st_a);
    MockTransportState st_b;
    MockTransport      transport_b;
    mock_transport_init(&transport_b, &st_b);
    std::shared_ptr<CountingAllocator> alloc =
        std::make_shared<CountingAllocator>();

    Client b = make_client(alloc, &transport_b);
    {
        Client a = make_client(alloc, &transport_a);
        assert_true(publish_and_wait(a, "1").ok());
    }
    const int live_b = alloc->live_blocks.load();
    assert_true(live_b > 0);
    assert_true(publish_and_wait(b, "2").ok());
    b = Client(std::move(b));
    assert_true(publish_and_wait(b, "3").ok());
    {
        Client gone(std::move(b));
    }
    assert_int_equal(alloc->live_blocks.load(), 0);
}

/* The Client's own adapter: vtable first, init/deinit NULL; without cap_realloc
 * the SDK serves a whole publish without ever reaching realloc. */
static void allocator_client_adapter_slots(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    std::shared_ptr<CountingAllocator> alloc =
        std::make_shared<CountingAllocator>(nullptr, 0U);
    Client client = make_client(alloc, &transport);
    const pubnub::detail::ProviderBlock* block =
        client.provider_block_for_testing();
    assert_true(vtable_is_first(block->allocator));
    assert_ptr_equal(block->allocator.obj, alloc.get());
    assert_null(block->allocator.c.init);
    assert_null(block->allocator.c.deinit);
    assert_null(block->allocator.c.realloc);
    assert_null(block->allocator.c.buf_grow);
    assert_true(publish_and_wait(client, "1").ok());
    assert_int_equal(alloc->reallocs.load(), 0);

    /* 0 and 1 mean the fundamental alignment. */
    void* p = block->allocator.c.alloc(
        const_cast<pubnub_allocator_provider_t*>(&block->allocator.c), 3, 0);
    assert_int_equal(
        reinterpret_cast<std::uintptr_t>(p) % alignof(std::max_align_t), 0);
    block->allocator.c.free(
        const_cast<pubnub_allocator_provider_t*>(&block->allocator.c), p);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(allocator_serves_the_context),
        cmocka_unit_test(allocator_slots_follow_capabilities),
#if PN_CPP_HAS_EXCEPTIONS
        cmocka_unit_test(allocator_throws_map_to_the_c_convention),
#endif
        cmocka_unit_test(allocator_create_failure_does_not_leak),
        cmocka_unit_test(allocator_shared_by_two_clients),
        cmocka_unit_test(allocator_client_adapter_slots),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
