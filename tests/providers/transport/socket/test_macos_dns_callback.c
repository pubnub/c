/* Copyright (c) 2024-2026 PubNub Inc. */

/**
 * @file test_macos_dns_callback.c
 * @brief Regression tests: the macOS platform resolver must report completion
 *        only after both the IPv4 and the IPv6 query have delivered their final
 *        answer, and the result must keep IPv4 addresses first.
 *
 * The file includes posix_socket_ops.c directly to reach the file-static
 * macos_dns_callback and macos_dns_resolve_get_results. The tests drive the
 * callback with scripted flags and sockaddrs: no DNSService call and no
 * network. They never call macos_dns_resolve_start or macos_dns_resolve_poll,
 * because those operate on real DNSServiceRef values.
 *
 * One cmocka case is built per target, selected by the compile definition
 * PN_MACOS_DNS_CASE:
 *   1 - IPv6 answers arrive first, then IPv4 answers (T-1).
 *   2 - a no-record error for one family, the other family answers (T-2).
 *   3 - more IPv6 answers than the list holds, then IPv4 answers (T-3).
 *
 * The whole file is Apple-only.
 */

#if defined(__APPLE__)

#ifndef PN_MACOS_DNS_CASE
#error "PN_MACOS_DNS_CASE must be defined as 1, 2 or 3"
#endif

#include "providers/transport/socket/platform/posix_socket_ops.c"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>

/** @brief Distinct non-NULL sentinels naming the two queries. */
#define PN_TEST_V4_REF ((DNSServiceRef)(uintptr_t)0x4444U)
#define PN_TEST_V6_REF ((DNSServiceRef)(uintptr_t)0x6666U)

/** @brief Half of the result list: the IPv6 cap and the IPv4 room. */
#define PN_TEST_HALF ((size_t)(PUBNUB_CFG_MAX_DNS_RESULTS / 2U))

/** @brief Shared state (static: the address list is large). */
static pn_macos_dns_state_t g_st;

/** @brief Zero the state and name the two queries. */
static void state_reset(pn_macos_dns_state_t* st)
{
    memset(st, 0, sizeof(*st));
    st->v4_ref = PN_TEST_V4_REF;
    st->v6_ref = PN_TEST_V6_REF;
}

/** @brief Flags of a positive answer; the last of a batch has no MoreComing. */
static DNSServiceFlags answer_flags(int last)
{
    return (DNSServiceFlags)(kDNSServiceFlagsAdd
                             | (last ? 0 : kDNSServiceFlagsMoreComing));
}

/** @brief Deliver one IPv4 answer on the IPv4 query. */
static void feed_v4(pn_macos_dns_state_t* st, uint8_t id, int last)
{
    struct sockaddr_in sin;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr =
        htonl((10UL << 24) | (0UL << 16) | (0UL << 8) | (unsigned long)id);

    macos_dns_callback(st->v4_ref,
                       answer_flags(last),
                       0,
                       kDNSServiceErr_NoError,
                       "h",
                       (const struct sockaddr*)&sin,
                       0,
                       st);
}

/** @brief Deliver one IPv6 answer on the IPv6 query. */
static void feed_v6(pn_macos_dns_state_t* st, uint8_t id, int last)
{
    struct sockaddr_in6 sin6;

    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family           = AF_INET6;
    sin6.sin6_addr.s6_addr[0]  = 0x20;
    sin6.sin6_addr.s6_addr[1]  = 0x01;
    sin6.sin6_addr.s6_addr[15] = id;

    macos_dns_callback(st->v6_ref,
                       answer_flags(last),
                       0,
                       kDNSServiceErr_NoError,
                       "h",
                       (const struct sockaddr*)&sin6,
                       0,
                       st);
}

/** @brief Deliver the final "no such record" error of one query. */
static void feed_no_record(pn_macos_dns_state_t* st, DNSServiceRef ref)
{
    struct sockaddr_in6 zero;

    memset(&zero, 0, sizeof(zero));

    macos_dns_callback(
        ref, 0, 0, kDNSServiceErr_NoSuchRecord, "h", (const struct sockaddr*)&zero, 0, st);
}

/** @brief Fetch the result list; fails the test when the lookup is not usable. */
static size_t fetch_results(pn_macos_dns_state_t* st, pn_sockaddr_t* out)
{
    size_t count = 0;

    assert_int_equal(0,
                     macos_dns_resolve_get_results(
                         NULL, st, out, PUBNUB_CFG_MAX_DNS_RESULTS, &count));
    assert_true(count <= PUBNUB_CFG_MAX_DNS_RESULTS);
    return count;
}

/** @brief Assert the first @p v4_n entries are IPv4 and the rest are IPv6. */
static void assert_v4_first(const pn_sockaddr_t* out, size_t count, size_t v4_n)
{
    assert_true(v4_n <= count);
    for (size_t i = 0; i < v4_n; ++i) {
        assert_int_equal(PN_AF_INET, out[i].family);
    }
    for (size_t i = v4_n; i < count; ++i) {
        assert_int_equal(PN_AF_INET6, out[i].family);
    }
}

#if PN_MACOS_DNS_CASE == 1

/**
 * @brief T-1: IPv6 answers arrive first and end their query; the lookup is not
 *        complete until the IPv4 query is final, and IPv4 entries come first.
 */
static void test_macos_dns_ipv6_first(void** state)
{
    (void)state;

    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }
    assert_true(PN_TEST_HALF > 0);

    pn_sockaddr_t out[PUBNUB_CFG_MAX_DNS_RESULTS];
    state_reset(&g_st);

    for (size_t i = 0; i < PN_TEST_HALF; ++i) {
        feed_v6(&g_st, (uint8_t)(i + 1U), (i + 1U == PN_TEST_HALF));
    }

    /* The IPv4 query has not answered: the lookup must still be pending. */
    assert_int_equal(0, g_st.complete);

    for (size_t i = 0; i < PN_TEST_HALF; ++i) {
        feed_v4(&g_st, (uint8_t)(i + 1U), (i + 1U == PN_TEST_HALF));
    }

    assert_int_equal(1, g_st.complete);
    assert_int_equal(0, g_st.error);

    size_t count = fetch_results(&g_st, out);
    assert_int_equal((int)(2U * PN_TEST_HALF), (int)count);
    assert_v4_first(out, count, PN_TEST_HALF);
}

#elif PN_MACOS_DNS_CASE == 2

/**
 * @brief T-2: one family ends with a no-record error while the other family
 *        answers; the error neither ends nor fails the lookup.
 */
static void test_macos_dns_no_record(void** state)
{
    (void)state;

    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }
    assert_true(PN_TEST_HALF > 0);

    pn_sockaddr_t out[PUBNUB_CFG_MAX_DNS_RESULTS];

    /* IPv4-only host: IPv6 reports no record first, then IPv4 answers. */
    state_reset(&g_st);
    feed_no_record(&g_st, g_st.v6_ref);
    assert_int_equal(0, g_st.complete);
    assert_int_equal(0, g_st.error);

    for (size_t i = 0; i < PN_TEST_HALF; ++i) {
        feed_v4(&g_st, (uint8_t)(i + 1U), (i + 1U == PN_TEST_HALF));
    }
    assert_int_equal(1, g_st.complete);
    assert_int_equal(0, g_st.error);

    size_t count = fetch_results(&g_st, out);
    assert_int_equal((int)PN_TEST_HALF, (int)count);
    assert_v4_first(out, count, PN_TEST_HALF);

    /* Mirror, IPv6-only host: IPv4 reports no record first, then IPv6 answers. */
    state_reset(&g_st);
    feed_no_record(&g_st, g_st.v4_ref);
    assert_int_equal(0, g_st.complete);
    assert_int_equal(0, g_st.error);

    for (size_t i = 0; i < PN_TEST_HALF; ++i) {
        feed_v6(&g_st, (uint8_t)(i + 1U), (i + 1U == PN_TEST_HALF));
    }
    assert_int_equal(1, g_st.complete);
    assert_int_equal(0, g_st.error);

    count = fetch_results(&g_st, out);
    assert_int_equal((int)PN_TEST_HALF, (int)count);
    for (size_t i = 0; i < count; ++i) {
        assert_int_equal(PN_AF_INET6, out[i].family);
    }
}

#elif PN_MACOS_DNS_CASE == 3

/**
 * @brief T-3: more IPv6 answers than the list holds still leave room for IPv4
 *        answers; the list bound is kept and IPv4 entries come first.
 */
static void test_macos_dns_ipv6_cap(void** state)
{
    (void)state;

    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }
    assert_true(PN_TEST_HALF > 0);

    pn_sockaddr_t out[PUBNUB_CFG_MAX_DNS_RESULTS];
    state_reset(&g_st);

    /* More IPv6 answers than half of the list, delivered as one batch. */
    for (size_t i = 0; i < PUBNUB_CFG_MAX_DNS_RESULTS; ++i) {
        feed_v6(&g_st,
                (uint8_t)(i + 1U),
                (i + 1U == (size_t)PUBNUB_CFG_MAX_DNS_RESULTS));
    }

    /* The IPv4 query has not answered: the lookup must still be pending. */
    assert_int_equal(0, g_st.complete);

    for (size_t i = 0; i < PN_TEST_HALF; ++i) {
        feed_v4(&g_st, (uint8_t)(i + 1U), (i + 1U == PN_TEST_HALF));
    }

    assert_int_equal(1, g_st.complete);
    assert_int_equal(0, g_st.error);

    size_t count = fetch_results(&g_st, out);
    assert_true(count <= PUBNUB_CFG_MAX_DNS_RESULTS);

    size_t v4_n = 0;
    while (v4_n < count && PN_AF_INET == out[v4_n].family) {
        ++v4_n;
    }
    assert_true(v4_n >= PN_TEST_HALF);
    assert_v4_first(out, count, v4_n);
}

#else
#error "PN_MACOS_DNS_CASE must be 1, 2 or 3"
#endif

int main(void)
{
    const struct CMUnitTest tests[] = {
#if PN_MACOS_DNS_CASE == 1
        cmocka_unit_test(test_macos_dns_ipv6_first),
#elif PN_MACOS_DNS_CASE == 2
        cmocka_unit_test(test_macos_dns_no_record),
#else
        cmocka_unit_test(test_macos_dns_ipv6_cap),
#endif
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}

#endif /* __APPLE__ */
