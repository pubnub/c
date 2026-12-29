/* Copyright (c) 2024-2026 PubNub Inc. */

/**
 * @file test_macos_dns_completion.c
 * @brief Tests of the macOS platform resolver completion rules: one
 * dual-protocol query, completion at the first batch end that holds an IPv4
 * address, a bounded wait for IPv4 after an IPv6-only batch, removal callbacks
 *        and late callbacks.
 *
 * The file includes posix_socket_ops.c directly to reach the file-static
 * macos_dns_begin, macos_dns_settle, macos_dns_callback,
 * macos_dns_resolve_get_results and macos_dns_resolve_cancel. The tests drive
 * the callback with scripted flags and sockaddrs and pass the time to settle as
 * an argument: no DNSService call, no clock and no network. They never call
 * macos_dns_resolve_start or macos_dns_resolve_poll, because those operate on
 * real DNSServiceRef values.
 *
 * One cmocka case is built per target, selected by the compile definition
 * PN_MACOS_DNS_CASE:
 *   1 - A-only host completes at the IPv4 batch end (T-1).
 *   2 - AAAA-only host completes at the IPv4 no-record callback (T-2).
 *   3 - IPv6 batch first, IPv4 answers later (T-3).
 *   4 - grace of 500 ms and cap of three quarters of the timeout (T-4).
 *   5 - both families without a record fail, no report stays pending (T-5).
 *   6 - removal callbacks (T-6).
 *   7 - callbacks after completion change nothing (T-7).
 *   8 - cancel on zeroed, repeated and completed state (T-9).
 *   9 - failed clock read at begin: no cap, the IPv4 wait still applies (T-1).
 *  10 - failed clock read in settle: complete with the entries, arm nothing (T-2).
 *
 * The state holds a non-NULL sentinel as service_ref in the cases that deliver
 * callbacks. The sentinel is not a real DNSServiceRef: no case passes it to
 * cancel or release.
 *
 * The whole file is Apple-only.
 */

#if defined(__APPLE__)

#if !defined(PN_MACOS_DNS_CASE)
#error "PN_MACOS_DNS_CASE must be defined as 1 to 10"
#elif PN_MACOS_DNS_CASE < 1 || PN_MACOS_DNS_CASE > 10
#error "PN_MACOS_DNS_CASE must be 1 to 10"
#endif

#include "providers/transport/socket/platform/posix_socket_ops.c"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>

/** @brief Marks helpers that only some of the eight cases use. */
#define PN_TEST_UNUSED __attribute__((unused))

/** @brief Non-NULL sentinel naming the one query. Never a real ref. */
#define PN_TEST_REF ((DNSServiceRef)(uintptr_t)0x5151U)

/** @brief Half of the result list: the IPv6 cap and the IPv4 room. */
#define PN_TEST_HALF ((size_t)(PUBNUB_CFG_MAX_DNS_RESULTS / 2U))

/** @brief Resolver lookup timeout handed to begin (the cap is 1500 ms). */
#define PN_TEST_TIMEOUT_MS 2000U

/** @brief Shared state (static: the address list is large). */
static pn_macos_dns_state_t g_st;

/** @brief Zero the state, set the sentinel and begin a lookup at time 0. */
static void state_reset(pn_macos_dns_state_t* st, uint32_t timeout_ms)
{
    memset(st, 0, sizeof(*st));
    st->service_ref = PN_TEST_REF;
    macos_dns_begin(st, 0, timeout_ms);
}

/** @brief Flags of a positive answer; the last of a batch has no MoreComing. */
static DNSServiceFlags answer_flags(int last)
{
    return (DNSServiceFlags)(kDNSServiceFlagsAdd
                             | (last ? 0 : kDNSServiceFlagsMoreComing));
}

/** @brief Deliver one IPv4 callback with the given flags (no error). */
static void deliver_v4(pn_macos_dns_state_t* st, DNSServiceFlags flags, uint8_t id)
{
    struct sockaddr_in sin;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family      = AF_INET;
    sin.sin_addr.s_addr = htonl((uint32_t)((10UL << 24) | (unsigned long)id));

    macos_dns_callback(PN_TEST_REF,
                       flags,
                       0,
                       kDNSServiceErr_NoError,
                       "h",
                       (const struct sockaddr*)&sin,
                       0,
                       st);
}

/** @brief Deliver one IPv6 callback with the given flags (no error). */
static void deliver_v6(pn_macos_dns_state_t* st, DNSServiceFlags flags, uint8_t id)
{
    struct sockaddr_in6 sin6;

    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family           = AF_INET6;
    sin6.sin6_addr.s6_addr[0]  = 0x20;
    sin6.sin6_addr.s6_addr[1]  = 0x01;
    sin6.sin6_addr.s6_addr[15] = id;

    macos_dns_callback(PN_TEST_REF,
                       flags,
                       0,
                       kDNSServiceErr_NoError,
                       "h",
                       (const struct sockaddr*)&sin6,
                       0,
                       st);
}

/** @brief Deliver one positive IPv4 answer. */
static void feed_v4(pn_macos_dns_state_t* st, uint8_t id, int last)
{
    deliver_v4(st, answer_flags(last), id);
}

/** @brief Deliver one positive IPv6 answer. */
static void feed_v6(pn_macos_dns_state_t* st, uint8_t id, int last)
{
    deliver_v6(st, answer_flags(last), id);
}

/** @brief Deliver a removal (no Add, no error, no MoreComing) of an IPv4 address. */
PN_TEST_UNUSED static void remove_v4(pn_macos_dns_state_t* st, uint8_t id)
{
    deliver_v4(st, 0, id);
}

/** @brief Deliver a removal (no Add, no error, no MoreComing) of an IPv6 address. */
PN_TEST_UNUSED static void remove_v6(pn_macos_dns_state_t* st, uint8_t id)
{
    deliver_v6(st, 0, id);
}

/** @brief Deliver @p n IPv4 answers with ids first..first+n-1; the last ends the batch. */
static void feed_v4_batch(pn_macos_dns_state_t* st, uint8_t first, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        feed_v4(st, (uint8_t)(first + i), (i + 1U == n));
    }
}

/** @brief Deliver @p n IPv6 answers with ids first..first+n-1; the last ends the batch. */
static void feed_v6_batch(pn_macos_dns_state_t* st, uint8_t first, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        feed_v6(st, (uint8_t)(first + i), (i + 1U == n));
    }
}

/** @brief Deliver the final no-record error of one family (AF_INET or AF_INET6). */
static void feed_no_record(pn_macos_dns_state_t* st, int family)
{
    if (AF_INET == family) {
        struct sockaddr_in zero;

        memset(&zero, 0, sizeof(zero));
        zero.sin_family = AF_INET;
        macos_dns_callback(PN_TEST_REF,
                           kDNSServiceFlagsAdd,
                           0,
                           kDNSServiceErr_NoSuchRecord,
                           "h",
                           (const struct sockaddr*)&zero,
                           0,
                           st);
    } else {
        struct sockaddr_in6 zero;

        memset(&zero, 0, sizeof(zero));
        zero.sin6_family = AF_INET6;
        macos_dns_callback(PN_TEST_REF,
                           kDNSServiceFlagsAdd,
                           0,
                           kDNSServiceErr_NoSuchRecord,
                           "h",
                           (const struct sockaddr*)&zero,
                           0,
                           st);
    }
}

/** @brief Fetch the result list of a completed lookup. */
static size_t fetch_results(pn_macos_dns_state_t* st, pn_sockaddr_t* out)
{
    size_t count = 0;

    assert_int_equal(1, st->complete);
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

/**
 * @brief Assert a lookup completed with success holding exactly @p v4_n IPv4
 *        entries followed by @p v6_n IPv6 entries.
 */
static void assert_completed(pn_macos_dns_state_t* st, size_t v4_n, size_t v6_n)
{
    pn_sockaddr_t out[PUBNUB_CFG_MAX_DNS_RESULTS];

    assert_int_equal(1, st->complete);
    assert_int_equal(0, st->error);
    assert_int_equal((int)(v4_n + v6_n), (int)st->count);
    assert_int_equal((int)v4_n, (int)st->v4_count);

    size_t count = fetch_results(st, out);
    assert_int_equal((int)(v4_n + v6_n), (int)count);
    assert_v4_first(out, count, v4_n);
}

/** @brief Id (last byte) of an IPv4 entry. */
PN_TEST_UNUSED static int v4_id(const pn_sockaddr_t* addr)
{
    assert_int_equal(PN_AF_INET, addr->family);
    return (int)addr->addr.ipv4[3];
}

/** @brief Id (last byte) of an IPv6 entry. */
PN_TEST_UNUSED static int v6_id(const pn_sockaddr_t* addr)
{
    assert_int_equal(PN_AF_INET6, addr->family);
    return (int)addr->addr.ipv6[15];
}

#if PN_MACOS_DNS_CASE == 1

/**
 * @brief T-1: an A-only host completes at its IPv4 batch end, without waiting
 *        for the IPv6 family and without any timer.
 */
static void test_macos_dns_v4_batch(void** state)
{
    (void)state;

    state_reset(&g_st, PN_TEST_TIMEOUT_MS);

    feed_v4_batch(&g_st, 1, 2);
    assert_int_equal(1, macos_dns_settle(&g_st, 0));
    assert_completed(&g_st, 2, 0);

    /* The IPv6 family reports no record afterwards: nothing changes. */
    feed_no_record(&g_st, AF_INET6);
    assert_completed(&g_st, 2, 0);
}

#elif PN_MACOS_DNS_CASE == 2

/**
 * @brief T-2: an AAAA-only host completes at the IPv4 no-record callback, with
 *        only IPv6 entries and no wait.
 */
static void test_macos_dns_v4_none(void** state)
{
    (void)state;

    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }
    assert_true(PN_TEST_HALF > 0);

    state_reset(&g_st, PN_TEST_TIMEOUT_MS);

    feed_v6_batch(&g_st, 1, PN_TEST_HALF);
    feed_no_record(&g_st, AF_INET);

    assert_int_equal(1, macos_dns_settle(&g_st, 0));
    assert_completed(&g_st, 0, PN_TEST_HALF);
}

#elif PN_MACOS_DNS_CASE == 3

/**
 * @brief T-3: the original defect. An IPv6 batch end must not complete the
 *        lookup; IPv4 answers that follow give a list with IPv4 first, IPv6
 *        capped at half the list and the bound kept.
 */
static void test_macos_dns_v6_first(void** state)
{
    (void)state;

    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }
    assert_true(PN_TEST_HALF > 0);

    pn_sockaddr_t out[PUBNUB_CFG_MAX_DNS_RESULTS];

    state_reset(&g_st, PN_TEST_TIMEOUT_MS);

    /* More IPv6 answers than half of the list, delivered as one batch. */
    for (size_t i = 0; i < PUBNUB_CFG_MAX_DNS_RESULTS; ++i) {
        feed_v6(&g_st,
                (uint8_t)(i + 1U),
                (i + 1U == (size_t)PUBNUB_CFG_MAX_DNS_RESULTS));
    }

    assert_int_equal(0, macos_dns_settle(&g_st, 0));
    assert_int_equal(0, g_st.complete);

    feed_v4_batch(&g_st, 1, PN_TEST_HALF);

    assert_int_equal(1, macos_dns_settle(&g_st, 100));
    assert_int_equal(1, g_st.complete);
    assert_int_equal(0, g_st.error);
    assert_int_equal((int)PN_TEST_HALF, (int)g_st.v4_count);

    size_t count = fetch_results(&g_st, out);
    assert_true(count <= PUBNUB_CFG_MAX_DNS_RESULTS);

    size_t v4_n = 0;
    while (v4_n < count && PN_AF_INET == out[v4_n].family) {
        ++v4_n;
    }
    assert_int_equal((int)PN_TEST_HALF, (int)v4_n);
    assert_v4_first(out, count, v4_n);
    assert_true((count - v4_n) <= PN_TEST_HALF);
}

#elif PN_MACOS_DNS_CASE == 4

/**
 * @brief T-4: an IPv6-only list completes 500 ms after its batch end and never
 *        later than three quarters of the lookup timeout; timeout 0 means no cap.
 */
static void test_macos_dns_grace_cap(void** state)
{
    (void)state;

    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }
    assert_true(PN_TEST_HALF > 0);

    /* Grace: armed at the batch end seen at time 0. */
    state_reset(&g_st, PN_TEST_TIMEOUT_MS);
    feed_v6_batch(&g_st, 1, PN_TEST_HALF);
    assert_int_equal(0, macos_dns_settle(&g_st, 0));
    assert_int_equal(0, macos_dns_settle(&g_st, 499));
    assert_int_equal(0, g_st.complete);
    assert_int_equal(1, macos_dns_settle(&g_st, 500));
    assert_completed(&g_st, 0, PN_TEST_HALF);

    /* Cap: a batch seen at 1400 arms the grace at the cap (1500), not 1900. */
    state_reset(&g_st, PN_TEST_TIMEOUT_MS);
    feed_v6_batch(&g_st, 1, PN_TEST_HALF);
    assert_int_equal(0, macos_dns_settle(&g_st, 1400));
    assert_int_equal(0, macos_dns_settle(&g_st, 1499));
    assert_int_equal(0, g_st.complete);
    assert_int_equal(1, macos_dns_settle(&g_st, 1500));
    assert_completed(&g_st, 0, PN_TEST_HALF);

    /* Timeout 0: no cap, the grace is still 500 ms. */
    state_reset(&g_st, 0);
    feed_v6_batch(&g_st, 1, PN_TEST_HALF);
    assert_int_equal(0, macos_dns_settle(&g_st, 0));
    assert_int_equal(1, macos_dns_settle(&g_st, 500));
    assert_completed(&g_st, 0, PN_TEST_HALF);
}

#elif PN_MACOS_DNS_CASE == 5

/**
 * @brief T-5: both families without a record fail at once; with no report at
 *        all the lookup stays pending (the resolver deadline ends it).
 */
static void test_macos_dns_both_none(void** state)
{
    (void)state;

    state_reset(&g_st, PN_TEST_TIMEOUT_MS);
    feed_no_record(&g_st, AF_INET);
    feed_no_record(&g_st, AF_INET6);

    assert_int_equal(-1, macos_dns_settle(&g_st, 0));
    assert_int_equal(1, g_st.complete);
    assert_int_equal(1, g_st.error);

    state_reset(&g_st, PN_TEST_TIMEOUT_MS);
    assert_int_equal(0, macos_dns_settle(&g_st, 10000));
    assert_int_equal(0, g_st.complete);
}

#elif PN_MACOS_DNS_CASE == 6

/**
 * @brief T-6: a callback without Add removes one matching address, keeps the
 *        list dense, and an unmatched removal changes nothing.
 */
static void test_macos_dns_remove(void** state)
{
    (void)state;

    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }
    assert_true(PN_TEST_HALF > 1);

    /* A and B (IPv4), C (IPv6); removing A leaves B then C. */
    state_reset(&g_st, PN_TEST_TIMEOUT_MS);
    feed_v4(&g_st, 1, 0);
    feed_v4(&g_st, 2, 0);
    feed_v6(&g_st, 3, 1);
    assert_int_equal(3, (int)g_st.count);
    assert_int_equal(2, (int)g_st.v4_count);

    remove_v4(&g_st, 1);
    assert_int_equal(2, (int)g_st.count);
    assert_int_equal(1, (int)g_st.v4_count);
    assert_int_equal(2, v4_id(&g_st.addrs[0]));
    assert_int_equal(3, v6_id(&g_st.addrs[1]));

    /* Removal of unknown addresses changes nothing. */
    remove_v4(&g_st, 9);
    remove_v6(&g_st, 9);
    assert_int_equal(2, (int)g_st.count);
    assert_int_equal(1, (int)g_st.v4_count);
    assert_int_equal(2, v4_id(&g_st.addrs[0]));
    assert_int_equal(3, v6_id(&g_st.addrs[1]));

    /* A added twice and removed once: one A remains. */
    state_reset(&g_st, PN_TEST_TIMEOUT_MS);
    feed_v4(&g_st, 1, 0);
    feed_v4(&g_st, 1, 1);
    assert_int_equal(2, (int)g_st.count);
    remove_v4(&g_st, 1);
    assert_int_equal(1, (int)g_st.count);
    assert_int_equal(1, (int)g_st.v4_count);
    assert_int_equal(1, v4_id(&g_st.addrs[0]));

    /* IPv6 at the cap: a further answer is refused, a removal makes room. */
    state_reset(&g_st, PN_TEST_TIMEOUT_MS);
    for (size_t i = 0; i < PN_TEST_HALF; ++i) {
        feed_v6(&g_st, (uint8_t)(i + 1U), 0);
    }
    assert_int_equal((int)PN_TEST_HALF, (int)g_st.count);
    feed_v6(&g_st, (uint8_t)(PN_TEST_HALF + 1U), 0);
    assert_int_equal((int)PN_TEST_HALF, (int)g_st.count);

    remove_v6(&g_st, 1);
    assert_int_equal((int)(PN_TEST_HALF - 1U), (int)g_st.count);
    feed_v6(&g_st, (uint8_t)(PN_TEST_HALF + 1U), 1);
    assert_int_equal((int)PN_TEST_HALF, (int)g_st.count);
    assert_int_equal((int)(PN_TEST_HALF + 1U),
                     v6_id(&g_st.addrs[PN_TEST_HALF - 1U]));
    assert_int_equal(0, (int)g_st.v4_count);
}

#elif PN_MACOS_DNS_CASE == 7

/**
 * @brief T-7: callbacks that arrive after the lookup completed change nothing.
 */
static void test_macos_dns_late_callback(void** state)
{
    (void)state;

    pn_sockaddr_t before[PUBNUB_CFG_MAX_DNS_RESULTS];

    state_reset(&g_st, PN_TEST_TIMEOUT_MS);
    feed_v4_batch(&g_st, 1, 2);
    assert_int_equal(1, macos_dns_settle(&g_st, 0));
    assert_completed(&g_st, 2, 0);

    memcpy(before, g_st.addrs, 2U * sizeof(pn_sockaddr_t));

    feed_v4(&g_st, 3, 1);
    remove_v4(&g_st, 1);

    assert_int_equal(1, g_st.complete);
    assert_int_equal(0, g_st.error);
    assert_int_equal(2, (int)g_st.count);
    assert_int_equal(2, (int)g_st.v4_count);
    assert_int_equal(0, memcmp(before, g_st.addrs, 2U * sizeof(pn_sockaddr_t)));
}

#elif PN_MACOS_DNS_CASE == 8

/**
 * @brief T-9: cancel is safe on a zeroed state, twice in a row and after a
 *        completed lookup (service_ref NULL). Expected to pass on unchanged
 *        code; ASan runs it. The state never holds the sentinel here, because
 *        cancel releases a real ref.
 */
static void test_macos_dns_cancel_idempotent(void** state)
{
    (void)state;

    memset(&g_st, 0, sizeof(g_st));
    macos_dns_resolve_cancel(NULL, &g_st);
    macos_dns_resolve_cancel(NULL, &g_st);

    memset(&g_st, 0, sizeof(g_st));
    macos_dns_begin(&g_st, 0, PN_TEST_TIMEOUT_MS);
    g_st.complete    = 1;
    g_st.count       = 1;
    g_st.service_ref = NULL;
    macos_dns_resolve_cancel(NULL, &g_st);
    macos_dns_resolve_cancel(NULL, &g_st);

    assert_true(NULL == g_st.service_ref);
}

#elif PN_MACOS_DNS_CASE == 9

/**
 * @brief T-1: a failed clock read at begin (UINT64_MAX) leaves no cap and the
 *        500 ms IPv4 wait still applies when later reads succeed.
 */
static void test_macos_dns_clock_start(void** state)
{
    (void)state;

    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }
    assert_true(PN_TEST_HALF > 0);

    memset(&g_st, 0, sizeof(g_st));
    g_st.service_ref = PN_TEST_REF;
    macos_dns_begin(&g_st, UINT64_MAX, PN_TEST_TIMEOUT_MS);

    /* The failed read must not produce a (wrapped) cap. */
    assert_true(0 == g_st.cap_ms);

    feed_v6_batch(&g_st, 1, PN_TEST_HALF);

    /* The grace is armed at 1000 + 500 and nothing completes before it. */
    assert_int_equal(0, macos_dns_settle(&g_st, 1000));
    assert_true(1500 == g_st.grace_end_ms);
    assert_int_equal(0, g_st.complete);
    assert_int_equal(0, macos_dns_settle(&g_st, 1499));
    assert_int_equal(0, g_st.complete);

    assert_int_equal(1, macos_dns_settle(&g_st, 1500));
    assert_completed(&g_st, 0, PN_TEST_HALF);
}

#elif PN_MACOS_DNS_CASE == 10

/**
 * @brief T-2: a failed clock read in settle (UINT64_MAX) completes with the
 *        entries and arms no grace; an empty list stays pending.
 */
static void test_macos_dns_clock_settle(void** state)
{
    (void)state;

    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }
    assert_true(PN_TEST_HALF > 0);

    /* IPv6 list, then a failed read: complete with the entries. */
    state_reset(&g_st, PN_TEST_TIMEOUT_MS);
    assert_true(1500 == g_st.cap_ms);
    feed_v6_batch(&g_st, 1, PN_TEST_HALF);

    assert_int_equal(1, macos_dns_settle(&g_st, UINT64_MAX));
    /* Key assertion first: no grace may be derived from the failed read. */
    assert_true(0 == g_st.grace_end_ms);
    assert_true(1500 == g_st.cap_ms);
    assert_int_equal(1, g_st.complete);
    assert_int_equal(0, g_st.error);
    assert_completed(&g_st, 0, PN_TEST_HALF);

    /* No entries and no report: stays pending, the resolver deadline decides. */
    state_reset(&g_st, PN_TEST_TIMEOUT_MS);
    assert_int_equal(0, macos_dns_settle(&g_st, UINT64_MAX));
    assert_int_equal(0, g_st.complete);
    assert_true(0 == g_st.grace_end_ms);
}

#endif

int main(void)
{
    const struct CMUnitTest tests[] = {
#if PN_MACOS_DNS_CASE == 1
        cmocka_unit_test(test_macos_dns_v4_batch),
#elif PN_MACOS_DNS_CASE == 2
        cmocka_unit_test(test_macos_dns_v4_none),
#elif PN_MACOS_DNS_CASE == 3
        cmocka_unit_test(test_macos_dns_v6_first),
#elif PN_MACOS_DNS_CASE == 4
        cmocka_unit_test(test_macos_dns_grace_cap),
#elif PN_MACOS_DNS_CASE == 5
        cmocka_unit_test(test_macos_dns_both_none),
#elif PN_MACOS_DNS_CASE == 6
        cmocka_unit_test(test_macos_dns_remove),
#elif PN_MACOS_DNS_CASE == 7
        cmocka_unit_test(test_macos_dns_late_callback),
#elif PN_MACOS_DNS_CASE == 8
        cmocka_unit_test(test_macos_dns_cancel_idempotent),
#elif PN_MACOS_DNS_CASE == 9
        cmocka_unit_test(test_macos_dns_clock_start),
#elif PN_MACOS_DNS_CASE == 10
        cmocka_unit_test(test_macos_dns_clock_settle),
#else
#error "PN_MACOS_DNS_CASE has no test"
#endif
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}

#endif /* __APPLE__ */
