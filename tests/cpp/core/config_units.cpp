/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/* Config unit tests: defaults mirror the C defaults and to_c() round-trips every field. */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <cstddef>
#include <cstdarg>
#include <csetjmp>
#include <cstring>
#include <string>

#include <cmocka.h>

#include <pubnub/cpp/pubnub.hpp>

static void assert_opt_str(const char* actual, const char* expected)
{
    if (expected == nullptr) {
        assert_null(actual);
    } else {
        assert_non_null(actual);
        assert_string_equal(actual, expected);
    }
}

static void assert_configs_equal(const pubnub_config_t& a, const pubnub_config_t& b)
{
    assert_opt_str(a.subscribe_key, b.subscribe_key);
    assert_opt_str(a.publish_key, b.publish_key);
    assert_opt_str(a.secret_key, b.secret_key);
    assert_opt_str(a.pnsdk_suffix, b.pnsdk_suffix);
    assert_opt_str(a.pnsdk_override, b.pnsdk_override);
    assert_opt_str(a.user_id, b.user_id);
    assert_opt_str(a.auth_token, b.auth_token);
    assert_opt_str(a.origin, b.origin);
    assert_opt_str(a.dns_primary, b.dns_primary);
    assert_opt_str(a.dns_secondary, b.dns_secondary);
    assert_int_equal(a.transaction_timeout_ms, b.transaction_timeout_ms);
    assert_int_equal(a.non_transaction_timeout_ms, b.non_transaction_timeout_ms);
    assert_int_equal(a.retry_configuration.policy, b.retry_configuration.policy);
    assert_int_equal(a.retry_configuration.delay_ms, b.retry_configuration.delay_ms);
    assert_int_equal(a.retry_configuration.maximum_delay_ms,
                     b.retry_configuration.maximum_delay_ms);
    assert_int_equal(a.retry_configuration.maximum_retry,
                     b.retry_configuration.maximum_retry);
    assert_int_equal(a.retry_configuration.maximum_retry_after_ms,
                     b.retry_configuration.maximum_retry_after_ms);
    assert_int_equal(a.retry_configuration.excluded_endpoints,
                     b.retry_configuration.excluded_endpoints);
    assert_int_equal(a.presence_timeout, b.presence_timeout);
    assert_int_equal(a.heartbeat_interval, b.heartbeat_interval);
    assert_opt_str(a.filter_expression, b.filter_expression);
    assert_int_equal(a.suppress_leave_events, b.suppress_leave_events);
    assert_int_equal(a.proxy.type, b.proxy.type);
    assert_int_equal(a.proxy.auth, b.proxy.auth);
    assert_opt_str(a.proxy.host, b.proxy.host);
    assert_int_equal(a.proxy.port, b.proxy.port);
    assert_opt_str(a.proxy.username, b.proxy.username);
    assert_opt_str(a.proxy.password, b.proxy.password);
    assert_int_equal(a.tcp_keepalive.enabled, b.tcp_keepalive.enabled);
    assert_int_equal(a.tcp_keepalive.idle_sec, b.tcp_keepalive.idle_sec);
    assert_int_equal(a.tcp_keepalive.interval_sec, b.tcp_keepalive.interval_sec);
    assert_int_equal(a.tcp_keepalive.probe_count, b.tcp_keepalive.probe_count);
    assert_ptr_equal(a.allocator, b.allocator);
    assert_ptr_equal(a.transport, b.transport);
    assert_ptr_equal(a.serialization, b.serialization);
    assert_ptr_equal(a.platform, b.platform);
    assert_ptr_equal(a.crypto_module, b.crypto_module);
    assert_ptr_equal(a.logger, b.logger);
    assert_int_equal(a.log_level, b.log_level);
}

static void config_default_equals_c_defaults(void** state)
{
    (void)state;
    pubnub::Config  cfg;
    pubnub_config_t c        = cfg.to_c();
    pubnub_config_t defaults = pubnub_config_defaults();
    assert_configs_equal(c, defaults);
}

static void config_fields_round_trip(void** state)
{
    (void)state;
    std::string key = "sub-key";

    pubnub::Config cfg;
    cfg.subscribe_key              = key;
    cfg.publish_key                = "pub-key";
    cfg.user_id                    = "user-1";
    cfg.auth_token                 = pubnub::StringView();
    cfg.transaction_timeout_ms     = 1234;
    cfg.non_transaction_timeout_ms = 5678;
    cfg.suppress_leave_events      = true;
    cfg.log_level                  = PUBNUB_LOG_LEVEL_ERROR;
    cfg.retry_configuration.policy = PUBNUB_RETRY_LINEAR;

    pubnub_config_t c = cfg.to_c();
    assert_ptr_equal(c.subscribe_key, key.c_str());
    assert_string_equal(c.publish_key, "pub-key");
    assert_string_equal(c.user_id, "user-1");
    assert_null(c.auth_token);
    assert_int_equal(c.transaction_timeout_ms, 1234);
    assert_int_equal(c.non_transaction_timeout_ms, 5678);
    assert_int_equal(c.suppress_leave_events, 1);
    assert_int_equal(c.log_level, PUBNUB_LOG_LEVEL_ERROR);
    assert_int_equal(c.retry_configuration.policy, PUBNUB_RETRY_LINEAR);

    pubnub::Config again(c);
    assert_configs_equal(again.to_c(), c);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(config_default_equals_c_defaults),
        cmocka_unit_test(config_fields_round_trip),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
