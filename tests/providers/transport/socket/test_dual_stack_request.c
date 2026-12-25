/* Copyright (c) 2024-2026 PubNub Inc. */

/**
 * @file test_dual_stack_request.c
 * @brief Regression test: a request to a dual-stack host succeeds over IPv4
 *        when every IPv6 connect returns "network unreachable".
 *
 * The resolver cache holds the scripted lookup result: IPv6 entries first, then
 * IPv4 entries. The mock platform ops fail every IPv6 connect with
 * -ENETUNREACH and accept every IPv4 connect. The test sends one plain-HTTP
 * request through the socket transport provider vtable and polls until the
 * request completes, then checks the completion and the families passed to
 * socket_connect.
 *
 * The request is expected to succeed on unchanged code: the connection state
 * machine already skips the unreachable family when the list holds IPv4
 * entries.
 */

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include <errno.h>

#include "pubnub/config.h"
#include "pubnub/error.h"
#include "pubnub/providers/allocator.h"
#include "pubnub/providers/platform.h"
#include "pubnub/providers/transport.h"
#include "pubnub/providers/transport_types.h"

#include "providers/transport/socket/dns/dns_resolver.h"
#include "providers/transport/socket/transport_socket_internal.h"

/** Host of the scripted dual-stack lookup. */
#define TEST_HOST "dual-stack.example.test"

/** Capacity of the connect-family log. */
#define TEST_CONNECT_LOG 64

/** Fixed-size RX buffer slots. */
#define TEST_RX_SIZE  4096
#define TEST_RX_SLOTS 16

static uint8_t g_rx_storage[TEST_RX_SLOTS][TEST_RX_SIZE];
static int     g_rx_used[TEST_RX_SLOTS];

/** Mock control state. */
static struct {
    pn_socket_t    next_socket;
    uint64_t       now_ms;
    const uint8_t* recv_data;
    size_t         recv_len;
    size_t         recv_off;

    /* Families passed to socket_connect, in call order, and the results. */
    uint16_t families[TEST_CONNECT_LOG];
    int      results[TEST_CONNECT_LOG];
    size_t   connect_calls;
} g_mock;

static void mock_reset(void)
{
    memset(&g_mock, 0, sizeof(g_mock));
    memset(g_rx_used, 0, sizeof(g_rx_used));
    g_mock.next_socket = 42;
    g_mock.now_ms      = 1000000;
}

/* --- Mock platform ops --- */

static pn_socket_t mock_socket_create(const pn_socket_platform_ops_t* self,
                                      uint16_t                        family,
                                      int                             dgram)
{
    (void)self;
    (void)family;
    (void)dgram;
    return g_mock.next_socket++;
}

static void mock_socket_destroy(const pn_socket_platform_ops_t* self, pn_socket_t sock)
{
    (void)self;
    (void)sock;
}

/** Network unreachable for IPv6, immediate success for IPv4. */
static int mock_socket_connect(const pn_socket_platform_ops_t* self,
                               pn_socket_t                     sock,
                               const pn_sockaddr_t*            addr)
{
    int rc = (PN_AF_INET6 == addr->family) ? -ENETUNREACH : 1;

    (void)self;
    (void)sock;
    if (g_mock.connect_calls < TEST_CONNECT_LOG) {
        g_mock.families[g_mock.connect_calls] = addr->family;
        g_mock.results[g_mock.connect_calls]  = rc;
    }
    g_mock.connect_calls++;
    return rc;
}

static int mock_socket_check_connect(const pn_socket_platform_ops_t* self,
                                     pn_socket_t                     sock)
{
    (void)self;
    (void)sock;
    return 1;
}

static int mock_socket_send(const pn_socket_platform_ops_t* self,
                            pn_socket_t                     sock,
                            const uint8_t*                  data,
                            size_t                          len)
{
    (void)self;
    (void)sock;
    (void)data;
    return (int)len;
}

static int mock_socket_recv(const pn_socket_platform_ops_t* self,
                            pn_socket_t                     sock,
                            uint8_t*                        buf,
                            size_t                          len)
{
    size_t avail;

    (void)self;
    (void)sock;
    if (NULL == g_mock.recv_data || g_mock.recv_off >= g_mock.recv_len) {
        return 0;
    }
    avail = g_mock.recv_len - g_mock.recv_off;
    if (avail > len) {
        avail = len;
    }
    memcpy(buf, g_mock.recv_data + g_mock.recv_off, avail);
    g_mock.recv_off += avail;
    return (int)avail;
}

static int mock_socket_sendto(const pn_socket_platform_ops_t* self,
                              pn_socket_t                     sock,
                              const uint8_t*                  data,
                              size_t                          len,
                              const pn_sockaddr_t*            addr)
{
    (void)self;
    (void)sock;
    (void)data;
    (void)addr;
    return (int)len;
}

static int mock_socket_recvfrom(const pn_socket_platform_ops_t* self,
                                pn_socket_t                     sock,
                                uint8_t*                        buf,
                                size_t                          cap,
                                pn_sockaddr_t*                  addr)
{
    (void)self;
    (void)sock;
    (void)buf;
    (void)cap;
    (void)addr;
    return 0;
}

static int mock_socket_set_nonblocking(const pn_socket_platform_ops_t* self,
                                       pn_socket_t                     sock)
{
    (void)self;
    (void)sock;
    return 0;
}

static int mock_socket_set_keepalive(const pn_socket_platform_ops_t* self,
                                     pn_socket_t                     sock,
                                     const pubnub_tcp_keepalive_config_t* config)
{
    (void)self;
    (void)sock;
    (void)config;
    return 0;
}

static int mock_poll_init(const pn_socket_platform_ops_t* self,
                          pn_poll_set_t*                  poll_set)
{
    (void)self;
    memset(poll_set, 0, sizeof(*poll_set));
    return 0;
}

static void mock_poll_deinit(const pn_socket_platform_ops_t* self,
                             pn_poll_set_t*                  poll_set)
{
    (void)self;
    (void)poll_set;
}

static int mock_poll_add(const pn_socket_platform_ops_t* self,
                         pn_poll_set_t*                  poll_set,
                         pn_socket_t                     sock,
                         uint8_t                         events)
{
    (void)self;
    (void)poll_set;
    (void)sock;
    (void)events;
    return 0;
}

static int mock_poll_modify(const pn_socket_platform_ops_t* self,
                            pn_poll_set_t*                  poll_set,
                            pn_socket_t                     sock,
                            uint8_t                         events)
{
    (void)self;
    (void)poll_set;
    (void)sock;
    (void)events;
    return 0;
}

static int mock_poll_remove(const pn_socket_platform_ops_t* self,
                            pn_poll_set_t*                  poll_set,
                            pn_socket_t                     sock)
{
    (void)self;
    (void)poll_set;
    (void)sock;
    return 0;
}

static int mock_poll_wait(const pn_socket_platform_ops_t* self,
                          pn_poll_set_t*                  poll_set,
                          int                             timeout_ms)
{
    (void)self;
    (void)poll_set;
    (void)timeout_ms;
    return 1;
}

static size_t mock_poll_ready_count(const pn_socket_platform_ops_t* self,
                                    const pn_poll_set_t*            poll_set)
{
    (void)self;
    (void)poll_set;
    return 0;
}

static int mock_poll_get_ready(const pn_socket_platform_ops_t* self,
                               const pn_poll_set_t*            poll_set,
                               size_t                          index,
                               pn_socket_t*                    out_sock,
                               uint8_t*                        out_events)
{
    (void)self;
    (void)poll_set;
    (void)index;
    (void)out_sock;
    (void)out_events;
    return -22;
}

static int mock_dns_discover_servers(const pn_socket_platform_ops_t* self,
                                     pn_sockaddr_t*                  servers,
                                     size_t                          capacity,
                                     size_t*                         out_count)
{
    (void)self;
    (void)capacity;
    servers[0].family       = PN_AF_INET;
    servers[0].port         = 53;
    servers[0].addr.ipv4[0] = 8;
    servers[0].addr.ipv4[1] = 8;
    servers[0].addr.ipv4[2] = 8;
    servers[0].addr.ipv4[3] = 8;
    *out_count              = 1;
    return 0;
}

static pn_socket_platform_ops_t g_ops = {
    .socket_create          = mock_socket_create,
    .socket_destroy         = mock_socket_destroy,
    .socket_connect         = mock_socket_connect,
    .socket_check_connect   = mock_socket_check_connect,
    .socket_send            = mock_socket_send,
    .socket_recv            = mock_socket_recv,
    .socket_sendto          = mock_socket_sendto,
    .socket_recvfrom        = mock_socket_recvfrom,
    .socket_set_nonblocking = mock_socket_set_nonblocking,
    .socket_set_keepalive   = mock_socket_set_keepalive,
    .poll_init              = mock_poll_init,
    .poll_deinit            = mock_poll_deinit,
    .poll_add               = mock_poll_add,
    .poll_modify            = mock_poll_modify,
    .poll_remove            = mock_poll_remove,
    .poll_wait              = mock_poll_wait,
    .poll_ready_count       = mock_poll_ready_count,
    .poll_get_ready         = mock_poll_get_ready,
    .dns_discover_servers   = mock_dns_discover_servers,
};

/* --- Mock platform and allocator providers --- */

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

static void* mock_alloc(struct pubnub_allocator_provider* self, size_t size, size_t align)
{
    (void)self;
    (void)align;
    return malloc(size);
}

static void* mock_realloc(struct pubnub_allocator_provider* self,
                          void*                             ptr,
                          size_t                            old_size,
                          size_t                            new_size,
                          size_t                            align)
{
    (void)self;
    (void)old_size;
    (void)align;
    return realloc(ptr, new_size);
}

static void mock_free(struct pubnub_allocator_provider* self, void* ptr)
{
    (void)self;
    free(ptr);
}

static pubnub_buffer_t mock_buf_acquire(struct pubnub_allocator_provider* self,
                                        pubnub_buf_purpose_t purpose)
{
    pubnub_buffer_t buf = {0};

    (void)self;
    for (int i = 0; i < TEST_RX_SLOTS; ++i) {
        if (!g_rx_used[i]) {
            g_rx_used[i] = 1;
            buf.data     = g_rx_storage[i];
            buf.cap      = TEST_RX_SIZE;
            buf.len      = 0;
            buf.purpose  = purpose;
            break;
        }
    }
    return buf;
}

static void mock_buf_release(struct pubnub_allocator_provider* self,
                             pubnub_buffer_t*                  buf)
{
    (void)self;
    for (int i = 0; i < TEST_RX_SLOTS; ++i) {
        if (buf->data == g_rx_storage[i] && g_rx_used[i]) {
            g_rx_used[i] = 0;
            return;
        }
    }
}

static int mock_buf_grow(struct pubnub_allocator_provider* self,
                         pubnub_buffer_t*                  buf,
                         size_t                            new_cap)
{
    (void)self;
    (void)buf;
    (void)new_cap;
    return -1;
}

static pubnub_allocator_provider_t g_allocator = {
    .alloc       = mock_alloc,
    .realloc     = mock_realloc,
    .free        = mock_free,
    .buf_acquire = mock_buf_acquire,
    .buf_release = mock_buf_release,
    .buf_grow    = mock_buf_grow,
};

/**
 * @brief Script the lookup result of TEST_HOST: half of the list holds IPv6
 *        entries first, then half holds IPv4 entries (at least one of each).
 *
 * Writes the resolver cache directly, so the send resolves without any DNS
 * traffic.
 *
 * @return Number of IPv6 entries placed first.
 */
static size_t script_dual_stack_lookup(pubnub_transport_provider_t* tp)
{
    pn_socket_transport_t* t     = (pn_socket_transport_t*)tp;
    pn_dns_cache_entry_t*  entry = &t->resolver.cache[0];
    size_t                 half  = (size_t)(PUBNUB_CFG_MAX_DNS_RESULTS / 2U);
    size_t                 n     = 0;

    if (0 == half) {
        half = 1;
    }

    memset(entry, 0, sizeof(*entry));
    strncpy(entry->hostname, TEST_HOST, PUBNUB_CFG_MAX_HOSTNAME_LEN - 1);

    for (size_t i = 0; i < half && n < PUBNUB_CFG_MAX_DNS_RESULTS; ++i, ++n) {
        entry->addrs[n].family        = PN_AF_INET6;
        entry->addrs[n].port          = 0;
        entry->addrs[n].addr.ipv6[0]  = 0x20;
        entry->addrs[n].addr.ipv6[1]  = 0x01;
        entry->addrs[n].addr.ipv6[15] = (uint8_t)(i + 1U);
    }
    for (size_t i = 0; i < half && n < PUBNUB_CFG_MAX_DNS_RESULTS; ++i, ++n) {
        entry->addrs[n].family       = PN_AF_INET;
        entry->addrs[n].port         = 0;
        entry->addrs[n].addr.ipv4[0] = 203;
        entry->addrs[n].addr.ipv4[1] = 0;
        entry->addrs[n].addr.ipv4[2] = 113;
        entry->addrs[n].addr.ipv4[3] = (uint8_t)(i + 1U);
    }

    entry->addr_count   = n;
    entry->ttl_sec      = 3600;
    entry->timestamp_ms = g_mock.now_ms;

    return half;
}

/**
 * @brief Test: IPv6-first list, IPv6 connect unreachable, the request
 *        completes over IPv4.
 */
static void test_dual_stack_request(void** state)
{
    static const char response_text[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest";

    (void)state;
    mock_reset();
    g_mock.recv_data = (const uint8_t*)response_text;
    g_mock.recv_len  = strlen(response_text);

    pubnub_transport_provider_t* tp =
        pn_socket_transport_create(&g_ops, NULL, NULL, NULL, &g_allocator);
    assert_non_null(tp);

    pubnub_provider_deps_t deps = {0};
    deps.allocator              = &g_allocator;
    deps.platform               = &g_platform;
    deps.logger                 = NULL;
    assert_int_equal(0, tp->init(tp, &deps));

    size_t v6_first = script_dual_stack_lookup(tp);
    assert_true(v6_first > 0);

    pubnub_http_request_t request = {0};
    request.method                = PUBNUB_HTTP_GET;
    request.host                  = TEST_HOST;
    request.secure                = 0;
    request.path_segments[0].ptr  = "/time/0";
    request.path_segments[0].len  = 7;
    request.path_segment_count    = 1;
    request.timeout_ms            = 5000;

    pubnub_http_response_t     response = {0};
    pubnub_transport_handle_t* handle   = tp->send(tp, &request, &response);
    assert_non_null(handle);

    int completed = 0;
    for (int i = 0; i < 50 && 0 == completed; ++i) {
        completed = tp->poll(tp, 0);
    }

    /* The request completed successfully. */
    assert_true(completed >= 1);
    assert_int_equal(PUBNUB_HTTP_COMPLETE, response.completion);
    assert_int_equal(200, response.status_code);

    /* IPv6 was tried first and failed as unreachable. */
    assert_true(g_mock.connect_calls >= 2);
    assert_true(g_mock.connect_calls <= TEST_CONNECT_LOG);
    assert_int_equal(PN_AF_INET6, g_mock.families[0]);
    assert_int_equal(-ENETUNREACH, g_mock.results[0]);

    /* The connect that succeeded used an IPv4 address. */
    size_t last = g_mock.connect_calls - 1U;
    assert_int_equal(PN_AF_INET, g_mock.families[last]);
    assert_true(g_mock.results[last] >= 0);

    /* No IPv6 connect succeeded. */
    for (size_t i = 0; i < g_mock.connect_calls; ++i) {
        if (PN_AF_INET6 == g_mock.families[i]) {
            assert_int_equal(-ENETUNREACH, g_mock.results[i]);
        }
    }

    tp->deinit(tp);
    pn_socket_transport_destroy(tp, &g_allocator);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_dual_stack_request),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
