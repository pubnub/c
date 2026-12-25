/* Copyright (c) 2024-2026 PubNub Inc. */

/**
 * @file test_dns_udp_ipv4_first.c
 * @brief Tests that the built-in UDP DNS resolver keeps IPv6 entries at half of
 *        the result list and returns the list with IPv4 entries first, also for
 *        a partial result at the timeout.
 *
 * The mock UDP DNS server answers with at most one record per family and cannot
 * order the two answers, so these tests use scripted socket ops instead: the
 * resolver sends its A and AAAA queries into a capture buffer, and the test
 * builds each response from the captured query (same transaction id and
 * question) with the wanted number of AAAA and A records, then queues it for
 * the resolver's recvfrom. Time is injected through the platform provider.
 *
 * Built only with the built-in resolver (PUBNUB_ENABLE_CUSTOM_DNS == 1) on
 * POSIX hosts, and needs IPv6 enabled (the AAAA query exists only then).
 */

#include "pubnub/config.h"

#if PUBNUB_ENABLE_CUSTOM_DNS && !defined(_WIN32)

#include "providers/transport/socket/dns/dns_resolver.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>

/** @brief Half of the result list: the IPv6 cap and the IPv4 room. */
#define PN_TEST_HALF ((size_t)(PUBNUB_CFG_MAX_DNS_RESULTS / 2U))

/** @brief Largest scripted packet. */
#define PN_TEST_PKT_MAX 512U

/** @brief Time at which every lookup starts. */
#define PN_TEST_T0_MS 1000U

/** @brief The resolver's per-server deadline (PN_DNS_SERVER_TIMEOUT_MS). */
#define PN_TEST_RESOLVER_TIMEOUT_MS 2000U

/** @brief Index of the A query / AAAA query in the capture buffer. */
#define PN_TEST_Q_A    0U
#define PN_TEST_Q_AAAA 1U

/** @brief One scripted packet. */
typedef struct {
    uint8_t data[PN_TEST_PKT_MAX];
    size_t  len;
} test_packet_t;

/** @brief Scripted socket and clock state. */
static struct {
    uint8_t  query[2][PN_TEST_PKT_MAX]; /**< Captured A and AAAA queries. */
    size_t   query_len[2];
    unsigned sent;                      /**< Queries captured so far. */
    test_packet_t rx[4];                /**< Responses queued for recvfrom. */
    unsigned      rx_count;             /**< Responses queued. */
    unsigned      rx_next;              /**< Next response to hand out. */
    uint64_t      now_ms; /**< Value returned by the mock clock. */
} g_script;

/** @brief Resolver under test (static: the struct is large). */
static pn_dns_resolver_t g_resolver;

static pn_socket_t mock_socket_create(const pn_socket_platform_ops_t* self,
                                      uint16_t                        family,
                                      int                             dgram)
{
    (void)self;
    (void)dgram;
    return (PN_AF_INET6 == family) ? (pn_socket_t)101 : (pn_socket_t)100;
}

static void mock_socket_destroy(const pn_socket_platform_ops_t* self, pn_socket_t sock)
{
    (void)self;
    (void)sock;
}

static int mock_socket_set_nonblocking(const pn_socket_platform_ops_t* self,
                                       pn_socket_t                     sock)
{
    (void)self;
    (void)sock;
    return 0;
}

static int mock_socket_sendto(const pn_socket_platform_ops_t* self,
                              pn_socket_t                     sock,
                              const uint8_t*                  data,
                              size_t                          len,
                              const pn_sockaddr_t*            addr)
{
    (void)self;
    (void)sock;
    (void)addr;

    if (g_script.sent < 2U && len <= PN_TEST_PKT_MAX) {
        memcpy(g_script.query[g_script.sent], data, len);
        g_script.query_len[g_script.sent] = len;
    }
    ++g_script.sent;
    return (int)len;
}

static int mock_socket_recvfrom(const pn_socket_platform_ops_t* self,
                                pn_socket_t                     sock,
                                uint8_t*                        buf,
                                size_t                          len,
                                pn_sockaddr_t*                  addr)
{
    (void)self;
    (void)sock;

    if (g_script.rx_next >= g_script.rx_count) {
        return 0;
    }

    const test_packet_t* pkt = &g_script.rx[g_script.rx_next++];
    if (pkt->len > len) {
        return -1;
    }
    memcpy(buf, pkt->data, pkt->len);

    /* The reply comes from the queried server. */
    memset(addr, 0, sizeof(*addr));
    addr->family       = PN_AF_INET;
    addr->port         = 53;
    addr->addr.ipv4[0] = 127;
    addr->addr.ipv4[3] = 1;
    return (int)pkt->len;
}

static const pn_socket_platform_ops_t g_ops = {
    .socket_create          = mock_socket_create,
    .socket_destroy         = mock_socket_destroy,
    .socket_set_nonblocking = mock_socket_set_nonblocking,
    .socket_sendto          = mock_socket_sendto,
    .socket_recvfrom        = mock_socket_recvfrom,
};

static uint64_t mock_monotonic_ms(struct pubnub_platform_provider* self)
{
    (void)self;
    return g_script.now_ms;
}

static int mock_random_bytes(struct pubnub_platform_provider* self,
                             uint8_t*                         buf,
                             size_t                           len)
{
    (void)self;
    for (size_t i = 0; i < len; ++i) {
        buf[i] = (uint8_t)(i + 1U);
    }
    return 0;
}

static struct pubnub_platform_provider g_platform = {
    .monotonic_ms = mock_monotonic_ms,
    .random_bytes = mock_random_bytes,
};

/** @brief Append the fixed part of an answer record: owner pointer, type, class, TTL. */
static size_t put_record_head(uint8_t* out, uint8_t type_low)
{
    size_t n = 0;

    out[n++] = 0xC0; /* Owner: pointer to the question name at offset 12. */
    out[n++] = 0x0C;
    out[n++] = 0x00;
    out[n++] = type_low;
    out[n++] = 0x00; /* Class IN. */
    out[n++] = 0x01;
    out[n++] = 0x00; /* TTL 60. */
    out[n++] = 0x00;
    out[n++] = 0x00;
    out[n++] = 0x3C;
    return n;
}

/**
 * @brief Queue a response built from a captured query: the question is echoed,
 *        then @p n_v6 AAAA records, then @p n_v4 A records.
 *
 * The transaction id is the id of the captured query, so the resolver matches
 * the packet to the A query (@p query_idx 0) or the AAAA query (1). Both record
 * types are accepted by the decoder whichever query the id belongs to.
 */
static void queue_response(unsigned query_idx, size_t n_v6, size_t n_v4)
{
    test_packet_t* pkt = &g_script.rx[g_script.rx_count++];
    size_t         len = g_script.query_len[query_idx];

    assert_true(len >= 12U);
    assert_true((len + (n_v6 * 28U) + (n_v4 * 16U)) <= PN_TEST_PKT_MAX);

    memcpy(pkt->data, g_script.query[query_idx], len);
    pkt->data[2] = 0x81; /* Response, recursion available. */
    pkt->data[3] = 0x80;
    pkt->data[6] = (uint8_t)((n_v6 + n_v4) >> 8);
    pkt->data[7] = (uint8_t)(n_v6 + n_v4);

    for (size_t i = 0; i < n_v6; ++i) {
        len += put_record_head(&pkt->data[len], 0x1C);
        pkt->data[len++] = 0x00; /* RDLENGTH 16. */
        pkt->data[len++] = 0x10;
        memset(&pkt->data[len], 0, 16);
        pkt->data[len + 0]  = 0x20; /* 2001:db8::<id> */
        pkt->data[len + 1]  = 0x01;
        pkt->data[len + 2]  = 0x0D;
        pkt->data[len + 3]  = 0xB8;
        pkt->data[len + 15] = (uint8_t)(i + 1U);
        len += 16U;
    }
    for (size_t i = 0; i < n_v4; ++i) {
        len += put_record_head(&pkt->data[len], 0x01);
        pkt->data[len++] = 0x00; /* RDLENGTH 4. */
        pkt->data[len++] = 0x04;
        pkt->data[len++] = 10;   /* 10.0.0.<id> */
        pkt->data[len++] = 0;
        pkt->data[len++] = 0;
        pkt->data[len++] = (uint8_t)(i + 1U);
    }

    pkt->len = len;
}

/** @brief Reset the script, init the resolver and send both queries at T0. */
static void resolver_setup(void)
{
    memset(&g_script, 0, sizeof(g_script));
    g_script.now_ms = PN_TEST_T0_MS;

    assert_int_equal(0, pn_dns_resolver_init(&g_resolver, &g_ops, &g_platform));

    g_resolver.servers[0].family       = PN_AF_INET;
    g_resolver.servers[0].port         = 53;
    g_resolver.servers[0].addr.ipv4[0] = 127;
    g_resolver.servers[0].addr.ipv4[3] = 1;
    g_resolver.server_count            = 1;
    /* Mark valid so start() does not refresh the server list. */
    g_resolver.server_list_invalid      = 0;
    g_resolver.server_list_timestamp_ms = g_script.now_ms;

    assert_int_equal(0, pn_dns_resolver_start(&g_resolver, "host.test"));
    assert_int_equal(2, (int)g_script.sent);
}

/** @brief Number of leading IPv4 entries. */
static size_t leading_v4(const pn_sockaddr_t* out, size_t count)
{
    size_t n = 0;

    while (n < count && PN_AF_INET == out[n].family) {
        ++n;
    }
    return n;
}

/** @brief Assert the entries after the first @p v4_n are all IPv6. */
static void assert_tail_v6(const pn_sockaddr_t* out, size_t count, size_t v4_n)
{
    assert_true(v4_n <= count);
    for (size_t i = v4_n; i < count; ++i) {
        assert_int_equal(PN_AF_INET6, out[i].family);
    }
}

/**
 * @brief Case A: an AAAA response with PUBNUB_CFG_MAX_DNS_RESULTS records
 *        arrives before the A response. The final list holds the IPv4 entries
 *        first and at most half of the list is IPv6.
 */
static void test_udp_aaaa_before_a(void** state)
{
    (void)state;

    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }

    pn_sockaddr_t out[PUBNUB_CFG_MAX_DNS_RESULTS];
    size_t        count = 0;

    resolver_setup();
    queue_response(PN_TEST_Q_AAAA, PUBNUB_CFG_MAX_DNS_RESULTS, 0);
    queue_response(PN_TEST_Q_A, 0, PN_TEST_HALF);

    /* The AAAA response alone does not complete the lookup. */
    assert_int_not_equal(PN_DNS_STATE_DONE, pn_dns_resolver_tick(&g_resolver));
    assert_int_equal(PN_DNS_STATE_DONE, pn_dns_resolver_tick(&g_resolver));

    assert_int_equal(0,
                     pn_dns_resolver_get_results(
                         &g_resolver, out, PUBNUB_CFG_MAX_DNS_RESULTS, &count));
    assert_true(count <= PUBNUB_CFG_MAX_DNS_RESULTS);

    size_t v4_n = leading_v4(out, count);
    assert_int_equal((int)PN_TEST_HALF, (int)v4_n);
    assert_tail_v6(out, count, v4_n);
    assert_true((count - v4_n) <= PN_TEST_HALF);

    pn_dns_resolver_deinit(&g_resolver);
}

/** @brief Case B: only AAAA answers; all of them (up to the IPv6 cap) are kept. */
static void test_udp_only_aaaa(void** state)
{
    (void)state;

    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }

    pn_sockaddr_t out[PUBNUB_CFG_MAX_DNS_RESULTS];
    size_t        count = 0;

    resolver_setup();
    queue_response(PN_TEST_Q_AAAA, PN_TEST_HALF, 0);
    queue_response(PN_TEST_Q_A, 0, 0);

    assert_int_not_equal(PN_DNS_STATE_DONE, pn_dns_resolver_tick(&g_resolver));
    assert_int_equal(PN_DNS_STATE_DONE, pn_dns_resolver_tick(&g_resolver));

    assert_int_equal(0,
                     pn_dns_resolver_get_results(
                         &g_resolver, out, PUBNUB_CFG_MAX_DNS_RESULTS, &count));
    assert_int_equal((int)PN_TEST_HALF, (int)count);
    assert_tail_v6(out, count, 0);
}

/**
 * @brief Case C: a partial result at the timeout (one family never answered) is
 *        sorted IPv4 first. The single response carries IPv6 records before
 * IPv4 records on the wire.
 */
static void test_udp_partial_at_timeout(void** state)
{
    (void)state;

    if (!PUBNUB_ENABLE_IPV6) {
        skip();
    }

    pn_sockaddr_t out[PUBNUB_CFG_MAX_DNS_RESULTS];
    size_t        count = 0;

    resolver_setup();
    queue_response(PN_TEST_Q_A, PN_TEST_HALF, 2);

    /* The response is read; the AAAA answer is still missing. */
    assert_int_not_equal(PN_DNS_STATE_DONE, pn_dns_resolver_tick(&g_resolver));

    /* Past the deadline the partial result completes the lookup. */
    g_script.now_ms = PN_TEST_T0_MS + PN_TEST_RESOLVER_TIMEOUT_MS + 1U;
    assert_int_equal(PN_DNS_STATE_DONE, pn_dns_resolver_tick(&g_resolver));

    assert_int_equal(0,
                     pn_dns_resolver_get_results(
                         &g_resolver, out, PUBNUB_CFG_MAX_DNS_RESULTS, &count));
    assert_true(count <= PUBNUB_CFG_MAX_DNS_RESULTS);

    size_t v4_n = leading_v4(out, count);
    assert_int_equal(2, (int)v4_n);
    assert_tail_v6(out, count, v4_n);

    pn_dns_resolver_deinit(&g_resolver);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_udp_aaaa_before_a),
        cmocka_unit_test(test_udp_only_aaaa),
        cmocka_unit_test(test_udp_partial_at_timeout),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}

#endif /* PUBNUB_ENABLE_CUSTOM_DNS && !_WIN32 */
