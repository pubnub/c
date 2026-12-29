/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/* Client unit tests: creation, failure, move semantics and the context setters. */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

/* The throw mode this target claims (see tests/cpp/CMakeLists.txt). */
#ifdef PUBNUB_CPP_TEST_EXPECT_THROWS
static_assert(PN_CPP_THROWS == PUBNUB_CPP_TEST_EXPECT_THROWS,
              "PN_CPP_THROWS must match the mode this target claims");
#endif

#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstring>
#include <string>
#include <utility>

#include <cmocka.h>

#include "mock_transport.hpp"

using pubnub::Client;
using pubnub::Result;
using pubnub::StringView;

struct ClientFixture {
    MockTransportState state;
    MockTransport      transport;

    ClientFixture()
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

static void assert_view(StringView view, const char* expected)
{
    if (expected == nullptr) {
        assert_true(view.is_null());
        return;
    }
    assert_false(view.is_null());
    assert_string_equal(view.to_string().c_str(), expected);
}

static void client_create_and_destroy(void** state)
{
    (void)state;
    ClientFixture fx;
    {
        Client client = fx.make();
        assert_non_null(client.native_handle());
        assert_view(client.get_user_id(), "cpp-test-user");
        assert_string_equal(pubnub_get_user_id(client.native_handle()),
                            "cpp-test-user");
    }
    /* Nothing was issued, so the transport saw no request. */
    assert_int_equal(fx.state.sends.load(), 0);
}

static void client_create_fails_with_incomplete_provider(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      broken;
    mock_transport_init(&broken, &st);
    broken.vtable.send =
        nullptr; /* required entry missing: pubnub_create returns NULL */

    Result<Client> created = Client::create(mock_config(&broken));
    assert_false(created.ok());
    assert_int_equal(created.error().code(), PUBNUB_ERR_NOT_INITIALIZED);
    assert_true(std::strlen(created.error().message()) > 0);
}

static void client_config_strings_are_copied(void** state)
{
    (void)state;
    ClientFixture  fx;
    std::string    user    = "temporary-user";
    pubnub::Config cfg     = mock_config(&fx.transport);
    cfg.user_id            = user;
    Result<Client> created = Client::create(std::move(cfg));
    assert_true(created.ok());
    Client client = created.take();
    user.assign(user.size(), 'x');
    assert_view(client.get_user_id(), "temporary-user");
}

static void assert_not_initialized(const Result<void>& r)
{
    assert_false(r.ok());
    assert_int_equal(r.error().code(), PUBNUB_ERR_NOT_INITIALIZED);
}

static void client_moved_from_returns_errors(void** state)
{
    (void)state;
    ClientFixture     fx;
    Client            source = fx.make();
    pubnub_context_t* raw    = source.native_handle();

    Client target(std::move(source));
    assert_ptr_equal(target.native_handle(), raw);
    // NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move): moved-from contract
    assert_null(source.native_handle());
    assert_not_initialized(source.set_auth_token("token"));
    assert_not_initialized(source.set_user_id("user"));
    assert_not_initialized(source.set_log_level(PUBNUB_LOG_LEVEL_INFO));
    assert_not_initialized(source.set_origin("example.com"));
    assert_not_initialized(source.set_dns_servers("8.8.8.8", StringView()));
    assert_not_initialized(source.set_tls_ca_bundle(StringView()));
    assert_not_initialized(source.set_tls_skip_verify(false));
    assert_true(source.get_user_id().is_null());
    assert_true(source.get_auth_token().is_null());
    assert_true(source.get_origin().is_null());
    assert_null(source.serialization());

    pubnub::PublishOptions opts;
    opts.channel                              = "ch";
    opts.message                              = "1";
    pubnub::Future<pubnub::PublishResult> fut = source.publish(opts);
    // NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
    assert_true(fut.ready());
    assert_int_equal(fut.status(), PUBNUB_ERR_NOT_INITIALIZED);
    Result<pubnub::PublishResult> res = std::move(fut).await();
    assert_false(res.ok());
    assert_int_equal(res.error().code(), PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(fx.state.sends.load(), 0);

    /* The target still works. */
    assert_true(target.set_user_id("after-move").ok());
    assert_view(target.get_user_id(), "after-move");
}

static void client_move_assignment_and_self_move(void** state)
{
    (void)state;
    ClientFixture      fx;
    MockTransportState other_state;
    MockTransport      other_transport;
    mock_transport_init(&other_transport, &other_state);

    Client         a       = fx.make();
    Result<Client> created = Client::create(mock_config(&other_transport));
    assert_true(created.ok());
    Client            b     = created.take();
    pubnub_context_t* raw_a = a.native_handle();

    b = std::move(a); /* destroys b's own context first */
    assert_ptr_equal(b.native_handle(), raw_a);
    // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move): moved-from contract
    assert_null(a.native_handle());

    Client& alias = b;
    b             = std::move(alias);
    assert_ptr_equal(b.native_handle(), raw_a);
    assert_true(b.set_user_id("still-alive").ok());
}

static void client_setters_reach_the_context(void** state)
{
    (void)state;
    ClientFixture     fx;
    Client            client = fx.make();
    pubnub_context_t* ctx    = client.native_handle();

    assert_true(client.set_user_id("user-2").ok());
    assert_string_equal(pubnub_get_user_id(ctx), "user-2");

    Result<void> empty_user = client.set_user_id("");
    assert_false(empty_user.ok());
    assert_int_equal(empty_user.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_view(client.get_user_id(), "user-2");

    assert_true(client.set_auth_token("token-1").ok());
    assert_view(client.get_auth_token(), "token-1");
    assert_true(client.set_auth_token(StringView()).ok());
    assert_true(client.get_auth_token().is_null());

    assert_true(client.set_origin("example.pubnub.test").ok());
    assert_view(client.get_origin(), "example.pubnub.test");

    assert_true(client.set_log_level(PUBNUB_LOG_LEVEL_NONE).ok());
    assert_ptr_equal(client.serialization(), pubnub_serialization(ctx));

    /* The mock transport has none of the optional DNS/TLS entries, so compare with the C call. */
    const pubnub_res_t dns_c = pubnub_set_dns_servers(ctx, "8.8.8.8", nullptr);
    Result<void>       dns   = client.set_dns_servers("8.8.8.8", StringView());
    assert_int_equal(dns.ok() ? PUBNUB_OK : dns.error().code(), dns_c);

    const pubnub_res_t ca_c = pubnub_set_tls_ca_bundle(ctx, nullptr);
    Result<void>       ca   = client.set_tls_ca_bundle(StringView());
    assert_int_equal(ca.ok() ? PUBNUB_OK : ca.error().code(), ca_c);

    const pubnub_res_t skip_c = pubnub_set_tls_skip_verify(ctx, 0);
    Result<void>       skip   = client.set_tls_skip_verify(false);
    assert_int_equal(skip.ok() ? PUBNUB_OK : skip.error().code(), skip_c);
}

static pubnub_res_t code_of(const Result<void>& r)
{
    return r.ok() ? PUBNUB_OK : r.error().code();
}

/* A non-null empty view need not be NUL-terminated: the setters must pass "" to C. */
static void client_empty_substring_views_are_not_read_past(void** state)
{
    (void)state;
    ClientFixture     fx;
    Client            client = fx.make();
    pubnub_context_t* ctx    = client.native_handle();

    const std::string backing = "tail-text";
    const StringView empty(backing.data() + 5, 0); /* data()[0] == 't', not NUL */

    const pubnub_res_t user_c = pubnub_set_user_id(ctx, "");
    assert_int_equal(code_of(client.set_user_id(empty)), user_c);
    assert_view(client.get_user_id(), "cpp-test-user");

    const pubnub_res_t token_c       = pubnub_set_auth_token(ctx, "");
    const std::string  token_after_c = client.get_auth_token().is_null()
                                         ? "<null>"
                                         : client.get_auth_token().to_string();
    assert_true(client.set_auth_token("other").ok());
    assert_int_equal(code_of(client.set_auth_token(empty)), token_c);
    assert_string_equal(client.get_auth_token().is_null()
                            ? "<null>"
                            : client.get_auth_token().to_string().c_str(),
                        token_after_c.c_str());

    const pubnub_res_t origin_c       = pubnub_set_origin(ctx, "");
    const std::string  origin_after_c = client.get_origin().to_string();
    assert_true(client.set_origin("example.pubnub.test").ok());
    assert_int_equal(code_of(client.set_origin(empty)), origin_c);
    assert_string_equal(client.get_origin().to_string().c_str(),
                        origin_after_c.c_str());
}

/* Config string fields: a non-null empty substring view must reach C as "", like a literal "". */
static void client_config_empty_substring_views_are_not_read_past(void** state)
{
    (void)state;
    ClientFixture     fx;
    const std::string backing = "tail-text";
    const StringView empty(backing.data() + 5, 0); /* data()[0] == 't', not NUL */

    pubnub::Config literal  = mock_config(&fx.transport);
    literal.auth_token      = "";
    literal.origin          = "";
    Result<Client> expected = Client::create(std::move(literal));
    assert_true(expected.ok());

    pubnub::Config view    = mock_config(&fx.transport);
    view.auth_token        = empty;
    view.origin            = empty;
    Result<Client> created = Client::create(std::move(view));
    assert_true(created.ok());

    const Client& a = expected.value();
    const Client& b = created.value();
    assert_int_equal(a.get_auth_token().is_null(), b.get_auth_token().is_null());
    assert_string_equal(a.get_auth_token().to_string().c_str(),
                        b.get_auth_token().to_string().c_str());
    assert_string_equal(a.get_origin().to_string().c_str(),
                        b.get_origin().to_string().c_str());
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(client_create_and_destroy),
        cmocka_unit_test(client_create_fails_with_incomplete_provider),
        cmocka_unit_test(client_config_strings_are_copied),
        cmocka_unit_test(client_moved_from_returns_errors),
        cmocka_unit_test(client_move_assignment_and_self_move),
        cmocka_unit_test(client_setters_reach_the_context),
        cmocka_unit_test(client_empty_substring_views_are_not_read_past),
        cmocka_unit_test(client_config_empty_substring_views_are_not_read_past),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
