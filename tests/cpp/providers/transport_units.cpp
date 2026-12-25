/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/* Transport provider adapter: a publish is served end to end by the C++ transport. */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include <cmocka.h>

#include "provider_fixture.hpp"

using pubnub::Client;
using pubnub::Result;

static Client make_client(CppTransport* transport)
{
    pubnub::Config cfg = provider_config();
    cfg.transport(std::unique_ptr<pubnub::Transport>(transport));
    Result<Client> created = Client::create(std::move(cfg));
    assert_true(created.ok());
    return created.take();
}

/* send/poll run on the SDK thread through the C vtable, cancel releases the completed request. */
static void transport_serves_a_publish(void** state)
{
    (void)state;
    MockTransportState st;
    EventLog           events;
    CppTransport* transport = new CppTransport(&st, &events, CppTransport::kAll);
    {
        Client client = make_client(transport);
        assert_int_equal(transport->inits.load(), 1);
        assert_true(transport->has_deps.load());
        Result<pubnub::PublishResult> sent = publish_and_wait(client, "\"hi\"");
        assert_true(sent.ok());
        assert_string_equal(sent.value().timetoken().c_str(), "17000000000000000");
        assert_int_equal(transport->sends.load(), 1);
        assert_true(transport->polls.load() > 0);
        assert_true(transport->never_polled_on(std::this_thread::get_id()));
        assert_true(st.last_path().find("/publish/pub-key/sub-key/0/ch/0/") == 0);
        /* The completed request is released through cancel once its future is gone. */
        assert_true(wait_counter(st.cancels, 1));
    }
    /* The C++ transport forwards to the inner mock, whose counters outlive it: cancel reached
     * the virtual, and teardown woke the SDK thread through wake before joining it. */
    assert_int_equal(st.cancels.load(), 1);
    assert_true(st.wakes.load() > 0);
    /* The transport was deinitialized inside pubnub_destroy and destroyed only after it. */
    const int deinit = events.index_of("transport.deinit");
    const int dtor   = events.index_of("transport.dtor");
    assert_true(deinit >= 0);
    assert_true(dtor > deinit);
}

/* Without cap_wake the SDK never calls wake: teardown and dispatch fall back to the poll timeout. */
static void transport_without_wake_is_never_woken(void** state)
{
    (void)state;
    MockTransportState st;
    {
        Client client = make_client(new CppTransport(&st, nullptr, 0U));
        const pubnub::detail::ProviderBlock* block =
            client.provider_block_for_testing();
        assert_true(vtable_is_first(block->transport));
        assert_ptr_equal(block->transport.obj, block->transport_object.get());
        assert_null(block->transport.c.wake);
        assert_null(block->transport.c.init);
        assert_null(block->transport.c.set_tls_verify);
        assert_true(publish_and_wait(client, "1").ok());
    }
    assert_int_equal(st.wakes.load(), 0);
    assert_int_equal(st.cancels.load(), 1);
}

static void transport_slots_follow_capabilities(void** state)
{
    (void)state;
    MockTransportState               st;
    CppTransport                     minimal(&st, nullptr, 0U);
    pubnub::detail::TransportAdapter a;
    a.bind(minimal);
    assert_non_null(a.c.send);
    assert_non_null(a.c.poll);
    assert_non_null(a.c.cancel);
    assert_null(a.c.wake);
    assert_null(a.c.init);
    assert_null(a.c.deinit);
    assert_null(a.c.set_dns_servers);
    assert_null(a.c.set_tls_ca_bundle);
    assert_null(a.c.set_tls_verify);
    assert_true(vtable_is_first(a));

    CppTransport waking(&st, nullptr, pubnub::Transport::cap_wake);
    pubnub::detail::TransportAdapter w;
    w.bind(waking);
    assert_non_null(w.c.wake);
    w.c.wake(&w.c);
    assert_int_equal(waking.wakes.load(), 1);

    /* End to end: without the TLS capabilities the setters report NOT_SUPPORTED; without the
     * DNS capability the SDK only stores the servers (PUBNUB_OK, C NULL-slot rule). */
    CppTransport* bare   = new CppTransport(&st, nullptr, 0U);
    Client        client = make_client(bare);
    Result<void>  ca     = client.set_tls_ca_bundle("pem");
    assert_false(ca.ok());
    assert_int_equal(ca.error().code(), PUBNUB_ERR_NOT_SUPPORTED);
    Result<void> verify = client.set_tls_skip_verify(true);
    assert_false(verify.ok());
    assert_int_equal(verify.error().code(), PUBNUB_ERR_NOT_SUPPORTED);
    assert_true(client.set_dns_servers("8.8.8.8", pubnub::StringView()).ok());
    assert_int_equal(bare->ca_calls.load(), 0);
    assert_int_equal(bare->verify_calls.load(), 0);
    assert_int_equal(bare->dns_calls.load(), 0);
}

static void transport_optional_entries_reach_the_virtuals(void** state)
{
    (void)state;
    MockTransportState st;
    CppTransport* transport = new CppTransport(&st, nullptr, CppTransport::kAll);
    Client client = make_client(transport);
    assert_true(client.set_tls_ca_bundle("pem").ok());
    assert_true(client.set_tls_skip_verify(true).ok());
    assert_true(client.set_dns_servers("8.8.8.8", pubnub::StringView()).ok());
    assert_int_equal(transport->ca_calls.load(), 1);
    assert_int_equal(transport->verify_calls.load(), 1);
    assert_true(transport->last_skip_verify.load());
    assert_int_equal(transport->dns_calls.load(), 1);
    assert_string_equal(transport->last_dns.c_str(), "8.8.8.8");
}

/* A transport that refuses a request without setting completion still reports an error. */
static void transport_null_send_sets_http_error(void** state)
{
    (void)state;
    MockTransportState               st;
    CppTransport                     transport(&st);
    pubnub::detail::TransportAdapter a;
    a.bind(transport);
    transport.fail_send             = true;
    pubnub_http_request_t  request  = pubnub_http_request_t();
    pubnub_http_response_t response = pubnub_http_response_t();
    assert_null(a.c.send(&a.c, &request, &response));
    assert_int_equal(response.completion, PUBNUB_HTTP_ERROR);
    assert_int_equal(response.transport_error, PUBNUB_ERR_TRANSPORT);
}

#if PN_CPP_HAS_EXCEPTIONS
static void transport_throws_map_to_the_c_convention(void** state)
{
    (void)state;
    MockTransportState st;
    CppTransport       transport(&st, nullptr, CppTransport::kAll);
    pubnub::detail::TransportAdapter a;
    a.bind(transport);
    transport.throw_send            = true;
    transport.throw_poll            = true;
    transport.throw_cancel          = true;
    transport.throw_init            = true;
    pubnub_http_request_t  request  = pubnub_http_request_t();
    pubnub_http_response_t response = pubnub_http_response_t();
    assert_null(a.c.send(&a.c, &request, &response));
    assert_int_equal(response.completion, PUBNUB_HTTP_ERROR);
    assert_int_equal(response.transport_error, PUBNUB_ERR_TRANSPORT);
    assert_true(a.c.poll(&a.c, 0) < 0);
    a.c.cancel(&a.c, nullptr);
    pubnub_provider_deps_t deps = pubnub_provider_deps_t();
    assert_int_not_equal(a.c.init(&a.c, &deps), 0);

    /* End to end: a throwing send fails the publish instead of unwinding through the SDK. */
    CppTransport* throwing               = new CppTransport(&st);
    throwing->throw_send                 = true;
    Client                        client = make_client(throwing);
    Result<pubnub::PublishResult> sent   = publish_and_wait(client, "1");
    assert_false(sent.ok());
    assert_int_equal(throwing->sends.load(), 1);
}
#endif

/* The SDK keeps calling the adapter by address while the Client object moves. */
static void transport_survives_client_move_during_request(void** state)
{
    (void)state;
    MockTransportState st;
    CppTransport*      transport = new CppTransport(&st);
    TestSerialization* json      = new TestSerialization();
    pubnub::Config     cfg       = provider_config();
    cfg.transport(std::unique_ptr<pubnub::Transport>(transport));
    cfg.serialization(std::unique_ptr<pubnub::Serialization>(json));
    Result<Client> created = Client::create(std::move(cfg));
    assert_true(created.ok());
    Client                           first  = created.take();
    pubnub_serialization_provider_t* serial = first.serialization();

    /* Start the SDK thread, then hold the next request in flight on it. */
    assert_true(publish_and_wait(first, "0").ok());
    st.set_hold(true);

    struct Done {
        std::mutex              mu;
        std::condition_variable cv;
        bool                    done = false;
        bool                    ok   = false;
    } done;

    pubnub::PublishOptions opts;
    opts.channel = "ch";
    opts.message = "1";
    assert_true(first.publish(opts)
                    .then([&done](Result<pubnub::PublishResult> r) {
                        std::lock_guard<std::mutex> lock(done.mu);
                        done.ok   = r.ok();
                        done.done = true;
                        done.cv.notify_all();
                    })
                    .ok());
    assert_true(wait_counter(st.sends, 2));
    const int parses_before = json->parses.load();

    /* Move the Client twice while the SDK thread polls the held request. */
    Client             second(std::move(first));
    MockTransportState other;
    Client             third = make_client(new CppTransport(&other));
    third                    = std::move(second);
    assert_ptr_equal(third.serialization(), serial);

    st.set_hold(false);
    assert_true(wait_until(done.mu, done.cv, [&done] { return done.done; }));
    assert_true(done.ok);
    assert_int_equal(transport->sends.load(), 2);
    /* The response was parsed by the C++ provider through the unmoved adapter. */
    assert_true(json->parses.load() > parses_before);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(transport_serves_a_publish),
        cmocka_unit_test(transport_without_wake_is_never_woken),
        cmocka_unit_test(transport_slots_follow_capabilities),
        cmocka_unit_test(transport_optional_entries_reach_the_virtuals),
        cmocka_unit_test(transport_null_send_sets_http_error),
#if PN_CPP_HAS_EXCEPTIONS
        cmocka_unit_test(transport_throws_map_to_the_c_convention),
#endif
        cmocka_unit_test(transport_survives_client_move_during_request),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
