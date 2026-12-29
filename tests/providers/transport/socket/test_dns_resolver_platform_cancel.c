/* Copyright (c) 2024-2026 PubNub Inc. */

/**
 * @file test_dns_resolver_platform_cancel.c
 * @brief Tests that the DNS resolver cancels the platform lookup when its
 *        deadline passes and at deinit in any state, and that a platform
 * without a cancel function is unaffected.
 *
 * The platform DNS ops are mocks: a lookup that stays pending, a cancel that
 * counts its calls and a monotonic clock that the test sets. No network and no
 * real platform resolver.
 *
 * Built only with the platform resolver (PUBNUB_ENABLE_CUSTOM_DNS == 0) on
 * POSIX hosts.
 */

#include "pubnub/config.h"

#if !PUBNUB_ENABLE_CUSTOM_DNS && !defined(_WIN32)

#include "providers/transport/socket/dns/dns_resolver.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>

/** @brief The resolver's per-lookup deadline (PN_DNS_SERVER_TIMEOUT_MS). */
#define PN_TEST_RESOLVER_TIMEOUT_MS 2000U

/** @brief Time at which every lookup starts. */
#define PN_TEST_T0_MS 1000U

/** @brief Mock controls and counters. */
static struct {
    unsigned cancel_calls; /**< Calls of the mock cancel. */
    int      poll_result;  /**< Value returned by the mock poll. */
    uint64_t now_ms;       /**< Value returned by the mock clock. */
} g_mock;

/** @brief Resolver under test (static: the struct is large). */
static pn_dns_resolver_t g_resolver;

static uint64_t mock_monotonic_ms(struct pubnub_platform_provider* self)
{
    (void)self;
    return g_mock.now_ms;
}

static int mock_random_bytes(struct pubnub_platform_provider* self,
                             uint8_t*                         buf,
                             size_t                           len)
{
    (void)self;
    for (size_t i = 0; i < len; ++i) {
        buf[i] = (uint8_t)(i ^ 0xA5);
    }
    return 0;
}

static struct pubnub_platform_provider g_platform = {
    .monotonic_ms = mock_monotonic_ms,
    .random_bytes = mock_random_bytes,
};

static size_t mock_dns_state_size(const pn_socket_platform_ops_t* self)
{
    (void)self;
    return 16U;
}

static int mock_dns_state_init(const pn_socket_platform_ops_t* self, void* dns_ctx)
{
    (void)self;
    (void)dns_ctx;
    return 0;
}

static int mock_dns_resolve_start(const pn_socket_platform_ops_t* self,
                                  void*                           dns_ctx,
                                  const char*                     hostname,
                                  uint32_t                        timeout_ms)
{
    (void)self;
    (void)dns_ctx;
    (void)hostname;
    (void)timeout_ms;
    return 0;
}

static int mock_dns_resolve_poll(const pn_socket_platform_ops_t* self, void* dns_ctx)
{
    (void)self;
    (void)dns_ctx;
    return g_mock.poll_result;
}

static int mock_dns_resolve_get_results(const pn_socket_platform_ops_t* self,
                                        void*                           dns_ctx,
                                        pn_sockaddr_t*                  addrs,
                                        size_t  max_addrs,
                                        size_t* out_count)
{
    (void)self;
    (void)dns_ctx;

    if (max_addrs < 1U) {
        return -1;
    }
    memset(&addrs[0], 0, sizeof(addrs[0]));
    addrs[0].family       = PN_AF_INET;
    addrs[0].addr.ipv4[0] = 10;
    addrs[0].addr.ipv4[3] = 1;
    *out_count            = 1U;
    return 0;
}

static void mock_dns_resolve_cancel(const pn_socket_platform_ops_t* self,
                                    void*                           dns_ctx)
{
    (void)self;
    (void)dns_ctx;
    ++g_mock.cancel_calls;
}

/** @brief Platform ops with a counting cancel. */
static const pn_socket_platform_ops_t g_ops_with_cancel = {
    .dns_state_size          = mock_dns_state_size,
    .dns_state_init          = mock_dns_state_init,
    .dns_resolve_start       = mock_dns_resolve_start,
    .dns_resolve_poll        = mock_dns_resolve_poll,
    .dns_resolve_get_results = mock_dns_resolve_get_results,
    .dns_resolve_cancel      = mock_dns_resolve_cancel,
};

/** @brief Platform ops without a cancel (synchronous resolvers). */
static const pn_socket_platform_ops_t g_ops_no_cancel = {
    .dns_state_size          = mock_dns_state_size,
    .dns_state_init          = mock_dns_state_init,
    .dns_resolve_start       = mock_dns_resolve_start,
    .dns_resolve_poll        = mock_dns_resolve_poll,
    .dns_resolve_get_results = mock_dns_resolve_get_results,
    .dns_resolve_cancel      = NULL,
};

/** @brief Reset the mock and initialize the resolver with @p ops at T0. */
static void resolver_setup(const pn_socket_platform_ops_t* ops, int poll_result)
{
    memset(&g_mock, 0, sizeof(g_mock));
    g_mock.poll_result = poll_result;
    g_mock.now_ms      = PN_TEST_T0_MS;

    assert_int_equal(0, pn_dns_resolver_init(&g_resolver, ops, &g_platform));
    assert_int_equal(PN_DNS_STATE_IDLE, pn_dns_resolver_state(&g_resolver));
}

/** @brief Start a lookup that stays pending. */
static void start_pending(void)
{
    assert_int_equal(0, pn_dns_resolver_start(&g_resolver, "host.test"));
    assert_int_equal(PN_DNS_STATE_QUERY_SENT, pn_dns_resolver_state(&g_resolver));
}

/** @brief Tick before the deadline (still waiting), then past it (failed). */
static void tick_past_deadline(void)
{
    g_mock.now_ms = PN_TEST_T0_MS + PN_TEST_RESOLVER_TIMEOUT_MS - 1U;
    assert_int_equal(PN_DNS_STATE_WAITING, pn_dns_resolver_tick(&g_resolver));
    assert_int_equal(0, (int)g_mock.cancel_calls);

    g_mock.now_ms = PN_TEST_T0_MS + PN_TEST_RESOLVER_TIMEOUT_MS + 1U;
    assert_int_equal(PN_DNS_STATE_FAILED, pn_dns_resolver_tick(&g_resolver));
    assert_int_equal(PN_DNS_STATE_FAILED, pn_dns_resolver_state(&g_resolver));
}

/**
 * @brief Deinit twice. With a cancel, the first deinit calls it; the second
 * call is harmless. Without a cancel, no counter moves.
 */
static void deinit_twice(int has_cancel)
{
    unsigned before = g_mock.cancel_calls;

    pn_dns_resolver_deinit(&g_resolver);
    if (has_cancel) {
        assert_true(g_mock.cancel_calls > before);
    } else {
        assert_int_equal((int)before, (int)g_mock.cancel_calls);
    }

    unsigned after_first = g_mock.cancel_calls;
    pn_dns_resolver_deinit(&g_resolver);
    assert_true(g_mock.cancel_calls >= after_first);
}

/**
 * @brief T-8: a pending lookup past the resolver deadline fails and the
 * platform lookup is cancelled exactly once.
 */
static void test_cancel_at_deadline(void** state)
{
    (void)state;

    resolver_setup(&g_ops_with_cancel, 0);
    start_pending();
    tick_past_deadline();
    assert_int_equal(1, (int)g_mock.cancel_calls);

    /* A tick in the failed state does not cancel again. */
    assert_int_equal(PN_DNS_STATE_FAILED, pn_dns_resolver_tick(&g_resolver));
    assert_int_equal(1, (int)g_mock.cancel_calls);

    deinit_twice(1);
}

/** @brief T-8: deinit cancels the platform lookup in the IDLE state. */
static void test_cancel_at_deinit_idle(void** state)
{
    (void)state;

    resolver_setup(&g_ops_with_cancel, 0);
    deinit_twice(1);
}

/** @brief T-8: deinit cancels the platform lookup in the DONE state. */
static void test_cancel_at_deinit_done(void** state)
{
    (void)state;

    resolver_setup(&g_ops_with_cancel, 1);
    assert_int_equal(0, pn_dns_resolver_start(&g_resolver, "host.test"));
    assert_int_equal(PN_DNS_STATE_DONE, pn_dns_resolver_state(&g_resolver));
    deinit_twice(1);
}

/** @brief T-8: deinit cancels the platform lookup in a pending state. */
static void test_cancel_at_deinit_pending(void** state)
{
    (void)state;

    resolver_setup(&g_ops_with_cancel, 0);
    start_pending();
    deinit_twice(1);
}

/** @brief T-8: a platform with no cancel function is unaffected in every flow. */
static void test_null_cancel_flows(void** state)
{
    (void)state;

    /* Deadline. */
    resolver_setup(&g_ops_no_cancel, 0);
    start_pending();
    tick_past_deadline();
    deinit_twice(0);

    /* IDLE. */
    resolver_setup(&g_ops_no_cancel, 0);
    deinit_twice(0);

    /* DONE. */
    resolver_setup(&g_ops_no_cancel, 1);
    assert_int_equal(0, pn_dns_resolver_start(&g_resolver, "host.test"));
    assert_int_equal(PN_DNS_STATE_DONE, pn_dns_resolver_state(&g_resolver));
    deinit_twice(0);

    /* Pending. */
    resolver_setup(&g_ops_no_cancel, 0);
    start_pending();
    deinit_twice(0);

    assert_int_equal(0, (int)g_mock.cancel_calls);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_cancel_at_deadline),
        cmocka_unit_test(test_cancel_at_deinit_idle),
        cmocka_unit_test(test_cancel_at_deinit_done),
        cmocka_unit_test(test_cancel_at_deinit_pending),
        cmocka_unit_test(test_null_cancel_flows),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}

#endif /* !PUBNUB_ENABLE_CUSTOM_DNS && !_WIN32 */
