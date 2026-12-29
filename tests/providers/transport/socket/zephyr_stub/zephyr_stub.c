/* Copyright (c) 2024-2026 PubNub Inc. */

/**
 * @file zephyr_stub.c
 * @brief Definitions of the Zephyr symbols that zephyr_socket_ops.c references:
 *        the scriptable DNS fake, the recording spinlock, and no-op zsock_*
 *        functions and k_msleep. See zephyr_fake.h.
 *
 * Not modelled: eventfd (CONFIG_EVENTFD stays undefined), the socketpair
 * wake path, dns_resolve_get_default (CONFIG_DNS_RESOLVER stays undefined),
 * and the callback that real dns_cancel_addr_info delivers with
 * DNS_EAI_CANCELED. The cancel fake only counts.
 */

#include "zephyr_fake.h"

#include <errno.h>
#include <pthread.h>
#include <string.h>

#include <netinet/in.h>
#include <sys/socket.h>

#include <zephyr/net/dns_resolve.h>
#include <zephyr/net/socket.h>
#include <zephyr/spinlock.h>

struct zfake_dns g_zfake_dns;

static pthread_mutex_t g_lock_mutex = PTHREAD_MUTEX_INITIALIZER;
static unsigned        g_lock_acquisitions;
static unsigned        g_lock_releases;
static int             g_lock_violation;
static __thread int    t_lock_depth;

void zfake_reset(void)
{
    memset(&g_zfake_dns, 0, sizeof(g_zfake_dns));
    __atomic_store_n(&g_lock_acquisitions, 0U, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_lock_releases, 0U, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_lock_violation, 0, __ATOMIC_SEQ_CST);
    t_lock_depth = 0;
}

void zfake_script_add(struct zfake_script*    script,
                      enum dns_resolve_status status,
                      int                     family,
                      uint8_t                 id)
{
    if (script->count < ZFAKE_MAX_EVENTS) {
        script->events[script->count].status = status;
        script->events[script->count].family = family;
        script->events[script->count].id     = id;
        script->count++;
    }
}

/** @brief Call @p cb with the address or the bare status of @p ev. */
static void fake_invoke(dns_resolve_cb_t          cb,
                        void*                     user_data,
                        const struct zfake_event* ev)
{
    struct dns_addrinfo info;

    if (DNS_EAI_INPROGRESS != ev->status) {
        cb(ev->status, NULL, user_data);
        return;
    }

    memset(&info, 0, sizeof(info));
    if (AF_INET == ev->family) {
        struct sockaddr_in sin;

        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr =
            htonl((uint32_t)((10UL << 24) | (unsigned long)ev->id));
        memcpy(&info.ai_addr_storage, &sin, sizeof(sin));
        info.ai_addrlen = sizeof(sin);
        info.ai_family  = AF_INET;
    } else {
        struct sockaddr_in6 sin6;

        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family           = AF_INET6;
        sin6.sin6_addr.s6_addr[0]  = 0x20;
        sin6.sin6_addr.s6_addr[1]  = 0x01;
        sin6.sin6_addr.s6_addr[15] = ev->id;
        memcpy(&info.ai_addr_storage, &sin6, sizeof(sin6));
        info.ai_addrlen = sizeof(sin6);
        info.ai_family  = AF_INET6;
    }
    cb(DNS_EAI_INPROGRESS, &info, user_data);
}

int zfake_deliver(enum dns_query_type type, const struct zfake_event* ev)
{
    for (size_t i = g_zfake_dns.call_count; i > 0; --i) {
        const struct zfake_call* call = &g_zfake_dns.calls[i - 1U];

        if (call->type == type && NULL != call->cb) {
            fake_invoke(call->cb, call->user_data, ev);
            return 0;
        }
    }
    return -1;
}

int dns_get_addr_info(const char*         query,
                      enum dns_query_type type,
                      uint16_t*           dns_id,
                      dns_resolve_cb_t    cb,
                      void*               user_data,
                      int32_t             timeout)
{
    const struct zfake_script* script =
        (DNS_QUERY_TYPE_A == type) ? &g_zfake_dns.a : &g_zfake_dns.aaaa;

    (void)query;
    (void)timeout;

    if (g_zfake_dns.call_count < ZFAKE_MAX_CALLS) {
        struct zfake_call* call = &g_zfake_dns.calls[g_zfake_dns.call_count++];

        call->type      = type;
        call->cb        = cb;
        call->user_data = user_data;
        call->rc        = script->rc;
    }

    if (0 != script->rc) {
        return script->rc;
    }

    *dns_id = script->id;
    for (size_t i = 0; i < script->count; ++i) {
        fake_invoke(cb, user_data, &script->events[i]);
    }
    return 0;
}

int dns_cancel_addr_info(uint16_t dns_id)
{
    if (g_zfake_dns.cancel_calls < ZFAKE_MAX_CALLS) {
        g_zfake_dns.cancel_ids[g_zfake_dns.cancel_calls] = dns_id;
    }
    g_zfake_dns.cancel_calls++;
    return 0;
}

k_spinlock_key_t k_spin_lock(struct k_spinlock* lock)
{
    k_spinlock_key_t key = {0U};

    (void)lock;
    if (t_lock_depth > 0) {
        /* Non-recursive lock taken again: record and do not block. */
        __atomic_store_n(&g_lock_violation, 1, __ATOMIC_SEQ_CST);
    } else {
        pthread_mutex_lock(&g_lock_mutex);
    }
    t_lock_depth++;
    __atomic_fetch_add(&g_lock_acquisitions, 1U, __ATOMIC_SEQ_CST);
    return key;
}

void k_spin_unlock(struct k_spinlock* lock, k_spinlock_key_t key)
{
    (void)lock;
    (void)key;
    if (t_lock_depth <= 0) {
        __atomic_store_n(&g_lock_violation, 1, __ATOMIC_SEQ_CST);
        return;
    }
    t_lock_depth--;
    __atomic_fetch_add(&g_lock_releases, 1U, __ATOMIC_SEQ_CST);
    if (0 == t_lock_depth) {
        pthread_mutex_unlock(&g_lock_mutex);
    }
}

unsigned zfake_lock_acquisitions(void)
{
    return __atomic_load_n(&g_lock_acquisitions, __ATOMIC_SEQ_CST);
}

unsigned zfake_lock_releases(void)
{
    return __atomic_load_n(&g_lock_releases, __ATOMIC_SEQ_CST);
}

int zfake_lock_violation(void)
{
    return __atomic_load_n(&g_lock_violation, __ATOMIC_SEQ_CST);
}

int zfake_lock_depth(void)
{
    return t_lock_depth;
}

int32_t k_msleep(int32_t ms)
{
    (void)ms;
    return 0;
}

int zsock_socket(int family, int type, int proto)
{
    (void)family;
    (void)type;
    (void)proto;
    errno = ENOSYS;
    return -1;
}

int zsock_close(int sock)
{
    (void)sock;
    return 0;
}

int zsock_connect(int sock, const struct sockaddr* addr, socklen_t addrlen)
{
    (void)sock;
    (void)addr;
    (void)addrlen;
    errno = ENOSYS;
    return -1;
}

ssize_t zsock_send(int sock, const void* buf, size_t len, int flags)
{
    (void)sock;
    (void)buf;
    (void)len;
    (void)flags;
    errno = ENOSYS;
    return -1;
}

ssize_t zsock_recv(int sock, void* buf, size_t max_len, int flags)
{
    (void)sock;
    (void)buf;
    (void)max_len;
    (void)flags;
    errno = ENOSYS;
    return -1;
}

ssize_t zsock_sendto(int                    sock,
                     const void*            buf,
                     size_t                 len,
                     int                    flags,
                     const struct sockaddr* dest_addr,
                     socklen_t              addrlen)
{
    (void)sock;
    (void)buf;
    (void)len;
    (void)flags;
    (void)dest_addr;
    (void)addrlen;
    errno = ENOSYS;
    return -1;
}

ssize_t zsock_recvfrom(int              sock,
                       void*            buf,
                       size_t           max_len,
                       int              flags,
                       struct sockaddr* src_addr,
                       socklen_t*       addrlen)
{
    (void)sock;
    (void)buf;
    (void)max_len;
    (void)flags;
    (void)src_addr;
    (void)addrlen;
    errno = ENOSYS;
    return -1;
}

int zsock_setsockopt(int sock, int level, int optname, const void* optval, socklen_t optlen)
{
    (void)sock;
    (void)level;
    (void)optname;
    (void)optval;
    (void)optlen;
    return 0;
}

int zsock_getsockopt(int sock, int level, int optname, void* optval, socklen_t* optlen)
{
    (void)sock;
    (void)level;
    (void)optname;
    (void)optval;
    (void)optlen;
    return 0;
}

int zsock_ioctl(int fd, unsigned long request, ...)
{
    (void)fd;
    (void)request;
    return 0;
}

int zsock_poll(struct zsock_pollfd* fds, int nfds, int timeout)
{
    (void)fds;
    (void)nfds;
    (void)timeout;
    return 0;
}

int zsock_socketpair(int family, int type, int proto, int* sv)
{
    (void)family;
    (void)type;
    (void)proto;
    (void)sv;
    errno = ENOSYS;
    return -1;
}
