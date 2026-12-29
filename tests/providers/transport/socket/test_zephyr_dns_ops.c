/* Copyright (c) 2024-2026 PubNub Inc. */

/**
 * @file test_zephyr_dns_ops.c
 * @brief Host tests of the Zephyr platform DNS (zephyr_dns_resolve_*) against a
 *        fake Zephyr DNS API and a recording spinlock.
 *
 * The file includes zephyr_socket_ops.c directly, under the compile definitions
 * __ZEPHYR__ and CONFIG_NET_IPV6, with the stub headers of zephyr_stub/ first
 * on the include path. It is built twice: without CONFIG_SMP and with it (the
 * production file has a global ops table, so one executable cannot hold both).
 * The static state type pn_zephyr_dns_state_t is visible here; the tests read
 * its fields (count, complete, queries_pending, dns_id_a, dns_id_aaaa)
 * directly and call the static zephyr_dns_resolve_* functions directly.
 *
 * The zephyr_dns_resolve_* functions are exercised in these cases:
 *   a - A answers synchronously, AAAA submit fails: complete (T-3, T-4).
 *   b - A pending, AAAA submit fails, A delivered later: complete (T-3, T-4).
 *   c - cancel after a completed lookup clears the ids, no cancel call.
 *   c2 - start after a completed lookup cancels nothing.
 *   d - SMP only: exact spinlock accounting of a completed lookup (T-4).
 *   e - SMP only: two threads deliver answers while the main thread polls.
 *   f - two threads deliver the final ALLDONE of the two queries.
 *   g - SMP only: two threads deliver failures (error field).
 *   h - SMP only: cancel on the SDK thread while the callback thread delivers.
 * The ids (dns_id_a, dns_id_aaaa) are written by the SDK thread only and the
 * callback never reads them, so h is the only test that touches them while a
 * second thread runs.
 */

#if !defined(__ZEPHYR__)
#error "__ZEPHYR__ must be defined by the build for this test"
#endif
#if !defined(CONFIG_NET_IPV6)
#error "CONFIG_NET_IPV6 must be defined by the build for this test"
#endif
#if defined(_WIN32)
#error "The Zephyr host test does not build on Windows"
#endif

#include <zephyr/net/dns_resolve.h>
#include <zephyr/net/socket.h>
#include <zephyr/sys/atomic.h>

#include "zephyr_fake.h"

#include "providers/transport/socket/platform/zephyr_socket_ops.c"

#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>

/** @brief Marks helpers that only some builds use. */
#define PN_TEST_UNUSED __attribute__((unused))

/** @brief Query ids the fake reports. */
#define ID_A     11U
#define ID_AAAA  22U
#define ID_A2    33U
#define ID_AAAA2 44U

/** @brief Bound of the spin loops that wait for another thread. */
#define SPIN_LIMIT 20000000L

static pn_zephyr_dns_state_t g_st;

static const pn_socket_platform_ops_t* ops(void)
{
    return &pn_zephyr_socket_ops;
}

static int setup(void** state)
{
    (void)state;
    memset(&g_st, 0, sizeof(g_st));
    zfake_reset();
    return 0;
}

/** @brief Script a successful submit with @p id (no synchronous event yet). */
static void script_ok(struct zfake_script* s, uint16_t id)
{
    s->rc = 0;
    s->id = id;
}

static int start_lookup(void)
{
    return zephyr_dns_resolve_start(ops(), &g_st, "h", 2000U);
}

static void ev(enum dns_query_type     type,
               enum dns_resolve_status status,
               int                     family,
               uint8_t                 id)
{
    struct zfake_event e;

    e.status = status;
    e.family = family;
    e.id     = id;
    assert_int_equal(0, zfake_deliver(type, &e));
}

static void answer_v4(uint8_t id)
{
    ev(DNS_QUERY_TYPE_A, DNS_EAI_INPROGRESS, AF_INET, id);
}

static void answer_v6(uint8_t id)
{
    ev(DNS_QUERY_TYPE_AAAA, DNS_EAI_INPROGRESS, AF_INET6, id);
}

static void alldone(enum dns_query_type type)
{
    ev(type, DNS_EAI_ALLDONE, 0, 0);
}

/** @brief Read the results into @p out and return the count. */
static size_t results(pn_sockaddr_t* out)
{
    size_t n = 0;

    assert_int_equal(0,
                     zephyr_dns_resolve_get_results(
                         ops(), &g_st, out, PUBNUB_CFG_MAX_DNS_RESULTS, &n));
    assert_true(n <= PUBNUB_CFG_MAX_DNS_RESULTS);
    return n;
}

static void assert_v4(const pn_sockaddr_t* a, uint8_t id)
{
    assert_int_equal(PN_AF_INET, a->family);
    assert_int_equal(10, a->addr.ipv4[0]);
    assert_int_equal(0, a->addr.ipv4[1]);
    assert_int_equal(0, a->addr.ipv4[2]);
    assert_int_equal((int)id, a->addr.ipv4[3]);
}

static void assert_v6(const pn_sockaddr_t* a, uint8_t id)
{
    assert_int_equal(PN_AF_INET6, a->family);
    assert_int_equal(0x20, a->addr.ipv6[0]);
    assert_int_equal(0x01, a->addr.ipv6[1]);
    assert_int_equal((int)id, a->addr.ipv6[15]);
}

/** @brief Fake lock state is sane on the calling thread. */
static void assert_lock_clean(void)
{
    assert_int_equal(0, zfake_lock_violation());
    assert_int_equal(0, zfake_lock_depth());
    assert_int_equal((int)zfake_lock_acquisitions(), (int)zfake_lock_releases());
}

/** @brief Both queries answered and finished through the recorded callbacks. */
static void complete_both(void)
{
    script_ok(&g_zfake_dns.a, ID_A);
    script_ok(&g_zfake_dns.aaaa, ID_AAAA);
    assert_int_equal(0, start_lookup());
    assert_int_equal(0, zephyr_dns_resolve_poll(ops(), &g_st));

    answer_v4(1);
    answer_v4(2);
    alldone(DNS_QUERY_TYPE_A);
    answer_v6(3);
    alldone(DNS_QUERY_TYPE_AAAA);
    assert_int_equal(1, zephyr_dns_resolve_poll(ops(), &g_st));
}

/** @brief (a) A answers synchronously, the AAAA submit fails. */
static void test_zephyr_dns_a_sync_aaaa_submit_fails(void** state)
{
    (void)state;
    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }

    pn_sockaddr_t out[PUBNUB_CFG_MAX_DNS_RESULTS];

    script_ok(&g_zfake_dns.a, ID_A);
    zfake_script_add(&g_zfake_dns.a, DNS_EAI_INPROGRESS, AF_INET, 1);
    zfake_script_add(&g_zfake_dns.a, DNS_EAI_INPROGRESS, AF_INET, 2);
    zfake_script_add(&g_zfake_dns.a, DNS_EAI_ALLDONE, 0, 0);
    g_zfake_dns.aaaa.rc = -1;

    assert_int_equal(0, start_lookup());
    assert_int_equal(2, (int)g_zfake_dns.call_count);

    assert_int_equal(1, zephyr_dns_resolve_poll(ops(), &g_st));
    assert_int_equal(1, (int)g_st.complete);
    assert_int_equal(0, (int)g_st.queries_pending);

    assert_int_equal(2, (int)results(out));
    assert_v4(&out[0], 1);
    assert_v4(&out[1], 2);
    assert_lock_clean();
}

/** @brief (b) A pending, AAAA submit fails, A delivered afterwards. */
static void test_zephyr_dns_a_pending_aaaa_submit_fails(void** state)
{
    (void)state;
    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }

    pn_sockaddr_t out[PUBNUB_CFG_MAX_DNS_RESULTS];

    script_ok(&g_zfake_dns.a, ID_A);
    g_zfake_dns.aaaa.rc = -1;

    assert_int_equal(0, start_lookup());
    assert_int_equal(0, zephyr_dns_resolve_poll(ops(), &g_st));
    assert_int_equal(0, (int)g_st.complete);

    answer_v4(1);
    answer_v4(2);
    assert_int_equal(0, zephyr_dns_resolve_poll(ops(), &g_st));
    alldone(DNS_QUERY_TYPE_A);

    assert_int_equal(1, zephyr_dns_resolve_poll(ops(), &g_st));
    assert_int_equal(1, (int)g_st.complete);
    assert_int_equal(0, (int)g_st.queries_pending);
    assert_int_equal(2, (int)results(out));
    assert_v4(&out[0], 1);
    assert_v4(&out[1], 2);
    assert_lock_clean();
}

/** @brief (c) cancel after a completed lookup clears the ids and cancels nothing. */
static void test_zephyr_dns_cancel_after_complete(void** state)
{
    (void)state;
    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }

    complete_both();

    zephyr_dns_resolve_cancel(ops(), &g_st);
    assert_int_equal(0, (int)g_st.dns_id_a);
    assert_int_equal(0, (int)g_st.dns_id_aaaa);
    assert_int_equal(0, (int)g_zfake_dns.cancel_calls);

    /* Idempotent. */
    zephyr_dns_resolve_cancel(ops(), &g_st);
    assert_int_equal(0, (int)g_zfake_dns.cancel_calls);
    assert_lock_clean();
}

/** @brief (c2) start after a completed lookup cancels the old ids never. */
static void test_zephyr_dns_start_after_complete(void** state)
{
    (void)state;
    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }

    complete_both();

    script_ok(&g_zfake_dns.a, ID_A2);
    script_ok(&g_zfake_dns.aaaa, ID_AAAA2);
    assert_int_equal(0, start_lookup());
    assert_int_equal(0, (int)g_zfake_dns.cancel_calls);
    assert_int_equal((int)ID_A2, (int)g_st.dns_id_a);
    assert_int_equal((int)ID_AAAA2, (int)g_st.dns_id_aaaa);
    assert_int_equal(0, (int)g_st.complete);
    assert_int_equal(2, (int)g_st.queries_pending);
    assert_lock_clean();
}

#if defined(CONFIG_SMP)

/** @brief (d) spinlock accounting of a completed lookup. */
static void test_zephyr_dns_smp_lock_accounting(void** state)
{
    (void)state;
    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }

    pn_sockaddr_t out[PUBNUB_CFG_MAX_DNS_RESULTS];

    script_ok(&g_zfake_dns.a, ID_A);
    script_ok(&g_zfake_dns.aaaa, ID_AAAA);
    assert_int_equal(0, start_lookup());
    assert_int_equal(0, (int)zfake_lock_acquisitions());

    /* One acquisition per delivered answer; a non-final ALLDONE takes none. */
    answer_v4(1);
    answer_v4(2);
    assert_int_equal(2, (int)zfake_lock_acquisitions());
    alldone(DNS_QUERY_TYPE_A);
    assert_int_equal(2, (int)zfake_lock_acquisitions());
    assert_int_equal(0, (int)g_st.complete);
    answer_v6(3);
    assert_int_equal(3, (int)zfake_lock_acquisitions());

    /* The final ALLDONE sorts once under the lock, then completes. */
    alldone(DNS_QUERY_TYPE_AAAA);
    assert_int_equal(1, (int)g_st.complete);
    assert_int_equal(4, (int)zfake_lock_acquisitions());

    /* poll reads count under the lock, once. */
    assert_int_equal(1, zephyr_dns_resolve_poll(ops(), &g_st));
    assert_int_equal(5, (int)zfake_lock_acquisitions());

    /* get_results copies count and addrs under the lock, once. */
    assert_int_equal(3, (int)results(out));
    assert_int_equal(6, (int)zfake_lock_acquisitions());

    assert_v4(&out[0], 1);
    assert_v4(&out[1], 2);
    assert_v6(&out[2], 3);
    assert_lock_clean();
}

#endif /* CONFIG_SMP */

/** @brief Argument of a thread that delivers events of one query. */
struct deliver_arg {
    enum dns_query_type type;
    struct zfake_event  events[ZFAKE_MAX_EVENTS];
    size_t              count;
    int*                gate;
    int                 violation;
    int                 depth_left;
};

static void gate_wait(const int* gate)
{
    for (long i = 0; i < SPIN_LIMIT && 0 == __atomic_load_n(gate, __ATOMIC_SEQ_CST);
         ++i) {
        if (0 == (i & 0xFF)) {
            sched_yield();
        }
    }
}

static void* deliver_thread(void* p)
{
    struct deliver_arg* arg = (struct deliver_arg*)p;

    gate_wait(arg->gate);
    for (size_t i = 0; i < arg->count; ++i) {
        (void)zfake_deliver(arg->type, &arg->events[i]);
    }
    arg->depth_left = zfake_lock_depth();
    return NULL;
}

static void arg_add(struct deliver_arg*     arg,
                    enum dns_resolve_status status,
                    int                     family,
                    uint8_t                 id)
{
    if (arg->count < ZFAKE_MAX_EVENTS) {
        arg->events[arg->count].status = status;
        arg->events[arg->count].family = family;
        arg->events[arg->count].id     = id;
        arg->count++;
    }
}

static void arg_init(struct deliver_arg* arg, enum dns_query_type type, int* gate)
{
    memset(arg, 0, sizeof(*arg));
    arg->type = type;
    arg->gate = gate;
}

/** @brief Start both queries without events, so the threads deliver them. */
static void start_two(void)
{
    script_ok(&g_zfake_dns.a, ID_A);
    script_ok(&g_zfake_dns.aaaa, ID_AAAA);
    assert_int_equal(0, start_lookup());
    assert_int_equal(2, (int)g_st.queries_pending);
}

#if defined(CONFIG_SMP)

/** @brief (e) two threads deliver answers while the main thread polls. */
static void test_zephyr_dns_smp_concurrent_answers(void** state)
{
    (void)state;
    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }

    pn_sockaddr_t      out[PUBNUB_CFG_MAX_DNS_RESULTS];
    struct deliver_arg a;
    struct deliver_arg b;
    pthread_t          ta;
    pthread_t          tb;
    int                gate   = 0;
    int                polled = 0;

    start_two();
    arg_init(&a, DNS_QUERY_TYPE_A, &gate);
    arg_add(&a, DNS_EAI_INPROGRESS, AF_INET, 1);
    arg_add(&a, DNS_EAI_INPROGRESS, AF_INET, 2);
    arg_add(&a, DNS_EAI_ALLDONE, 0, 0);
    arg_init(&b, DNS_QUERY_TYPE_AAAA, &gate);
    arg_add(&b, DNS_EAI_INPROGRESS, AF_INET6, 3);
    arg_add(&b, DNS_EAI_ALLDONE, 0, 0);

    assert_int_equal(0, pthread_create(&ta, NULL, deliver_thread, &a));
    assert_int_equal(0, pthread_create(&tb, NULL, deliver_thread, &b));
    __atomic_store_n(&gate, 1, __ATOMIC_SEQ_CST);

    for (long i = 0; i < SPIN_LIMIT && 0 == polled; ++i) {
        polled = zephyr_dns_resolve_poll(ops(), &g_st);
        if (0 == (i & 0xFF)) {
            sched_yield();
        }
    }
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);

    assert_int_equal(1, polled);
    assert_int_equal(0, a.depth_left);
    assert_int_equal(0, b.depth_left);
    assert_int_equal(3, (int)results(out));
    /* The two threads store the answers in either order and the production sort
       is not stable: only the family partition and the address sets are fixed. */
    assert_int_equal(PN_AF_INET, out[0].family);
    assert_int_equal(PN_AF_INET, out[1].family);
    assert_int_equal(PN_AF_INET6, out[2].family);
    assert_true(1 == out[0].addr.ipv4[3] || 2 == out[0].addr.ipv4[3]);
    if (1 == out[0].addr.ipv4[3]) {
        assert_v4(&out[0], 1);
        assert_v4(&out[1], 2);
    } else {
        assert_v4(&out[0], 2);
        assert_v4(&out[1], 1);
    }
    assert_v6(&out[2], 3);
    assert_lock_clean();
}

/** @brief (g) two threads deliver failures: error, counter and completion. */
static void test_zephyr_dns_smp_concurrent_errors(void** state)
{
    (void)state;
    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }

    struct deliver_arg a;
    struct deliver_arg b;
    pthread_t          ta;
    pthread_t          tb;
    int                gate = 0;

    start_two();
    arg_init(&a, DNS_QUERY_TYPE_A, &gate);
    arg_add(&a, DNS_EAI_FAIL, 0, 0);
    arg_init(&b, DNS_QUERY_TYPE_AAAA, &gate);
    arg_add(&b, DNS_EAI_FAIL, 0, 0);

    assert_int_equal(0, pthread_create(&ta, NULL, deliver_thread, &a));
    assert_int_equal(0, pthread_create(&tb, NULL, deliver_thread, &b));
    __atomic_store_n(&gate, 1, __ATOMIC_SEQ_CST);
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);

    assert_int_equal(1, (int)g_st.complete);
    assert_int_equal(1, (int)g_st.error);
    assert_int_equal(0, (int)g_st.queries_pending);
    assert_int_equal(-1, zephyr_dns_resolve_poll(ops(), &g_st));
    assert_lock_clean();
}

/** @brief (h) cancel on the SDK thread while the callback thread delivers. */
static void test_zephyr_dns_smp_cancel_during_delivery(void** state)
{
    (void)state;
    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }

    struct deliver_arg a;
    struct deliver_arg b;
    pthread_t          ta;
    pthread_t          tb;
    int                gate = 0;

    start_two();
    arg_init(&a, DNS_QUERY_TYPE_A, &gate);
    arg_add(&a, DNS_EAI_INPROGRESS, AF_INET, 1);
    arg_add(&a, DNS_EAI_ALLDONE, 0, 0);
    arg_init(&b, DNS_QUERY_TYPE_AAAA, &gate);
    arg_add(&b, DNS_EAI_INPROGRESS, AF_INET6, 3);
    arg_add(&b, DNS_EAI_ALLDONE, 0, 0);

    assert_int_equal(0, pthread_create(&ta, NULL, deliver_thread, &a));
    assert_int_equal(0, pthread_create(&tb, NULL, deliver_thread, &b));
    __atomic_store_n(&gate, 1, __ATOMIC_SEQ_CST);
    zephyr_dns_resolve_cancel(ops(), &g_st);
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);

    /* The fake cancel does not stop the scripted delivery: it completes. */
    assert_int_equal(1, (int)g_st.complete);
    assert_int_equal(2, (int)g_st.count);
    assert_true(g_zfake_dns.cancel_calls <= 2U);
    assert_lock_clean();
}

#endif /* CONFIG_SMP */

/** @brief (f) two threads deliver the final ALLDONE of both queries. */
static void test_zephyr_dns_concurrent_alldone(void** state)
{
    (void)state;
    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }

    pn_sockaddr_t      out[PUBNUB_CFG_MAX_DNS_RESULTS];
    struct deliver_arg a;
    struct deliver_arg b;
    pthread_t          ta;
    pthread_t          tb;
    int                gate = 0;

    start_two();
    /* The answers arrive on the calling thread before the race. */
    answer_v4(1);
    answer_v6(3);

    arg_init(&a, DNS_QUERY_TYPE_A, &gate);
    arg_add(&a, DNS_EAI_ALLDONE, 0, 0);
    arg_init(&b, DNS_QUERY_TYPE_AAAA, &gate);
    arg_add(&b, DNS_EAI_ALLDONE, 0, 0);

    assert_int_equal(0, pthread_create(&ta, NULL, deliver_thread, &a));
    assert_int_equal(0, pthread_create(&tb, NULL, deliver_thread, &b));
    __atomic_store_n(&gate, 1, __ATOMIC_SEQ_CST);
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);

    /* Exactly one of the two decrements saw 1: the counter is exactly 0. */
    assert_int_equal(0, (int)g_st.queries_pending);
    assert_int_equal(1, (int)g_st.complete);
    assert_int_equal(1, zephyr_dns_resolve_poll(ops(), &g_st));
    assert_int_equal(2, (int)results(out));
    assert_v4(&out[0], 1);
    assert_v6(&out[1], 3);
    assert_lock_clean();
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_zephyr_dns_a_sync_aaaa_submit_fails, setup),
        cmocka_unit_test_setup(test_zephyr_dns_a_pending_aaaa_submit_fails, setup),
        cmocka_unit_test_setup(test_zephyr_dns_cancel_after_complete, setup),
        cmocka_unit_test_setup(test_zephyr_dns_start_after_complete, setup),
#if defined(CONFIG_SMP)
        cmocka_unit_test_setup(test_zephyr_dns_smp_lock_accounting, setup),
        cmocka_unit_test_setup(test_zephyr_dns_smp_concurrent_answers, setup),
        cmocka_unit_test_setup(test_zephyr_dns_smp_concurrent_errors, setup),
        cmocka_unit_test_setup(test_zephyr_dns_smp_cancel_during_delivery, setup),
#endif
        cmocka_unit_test_setup(test_zephyr_dns_concurrent_alldone, setup),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
