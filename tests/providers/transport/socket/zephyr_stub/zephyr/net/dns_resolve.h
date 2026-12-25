/* Copyright (c) 2024-2026 PubNub Inc. */

/**
 * @file dns_resolve.h
 * @brief Host stub of the Zephyr DNS resolver API used by zephyr_socket_ops.c
 *        (dns_get_addr_info and dns_cancel_addr_info). The enumerator values
 *        are distinct and negative like Zephyr's; the code only compares them.
 */

#ifndef PN_ZEPHYR_STUB_NET_DNS_RESOLVE_H
#define PN_ZEPHYR_STUB_NET_DNS_RESOLVE_H

#include <stdint.h>

#include <netinet/in.h>
#include <sys/socket.h>

#include <zephyr/kernel.h>

enum dns_resolve_status {
    DNS_EAI_BADFLAGS   = -1,
    DNS_EAI_NONAME     = -2,
    DNS_EAI_AGAIN      = -3,
    DNS_EAI_FAIL       = -4,
    DNS_EAI_NODATA     = -5,
    DNS_EAI_MEMORY     = -6,
    DNS_EAI_SYSTEM     = -7,
    DNS_EAI_SERVICE    = -8,
    DNS_EAI_INPROGRESS = -100,
    DNS_EAI_ALLDONE    = -101,
    DNS_EAI_CANCELED   = -102,
};

enum dns_query_type {
    DNS_QUERY_TYPE_A    = 1,
    DNS_QUERY_TYPE_AAAA = 28,
};

/**
 * @brief Result record. The address is a struct sockaddr that lives in storage
 *        large enough for a sockaddr_in6, as in Zephyr.
 */
struct dns_addrinfo {
    union {
        struct sockaddr         ai_addr;
        struct sockaddr_storage ai_addr_storage;
    };

    socklen_t ai_addrlen;
    uint8_t   ai_family;
};

typedef void (*dns_resolve_cb_t)(enum dns_resolve_status status,
                                 struct dns_addrinfo*    info,
                                 void*                   user_data);

int dns_get_addr_info(const char*         query,
                      enum dns_query_type type,
                      uint16_t*           dns_id,
                      dns_resolve_cb_t    cb,
                      void*               user_data,
                      int32_t             timeout);

int dns_cancel_addr_info(uint16_t dns_id);

#endif /* PN_ZEPHYR_STUB_NET_DNS_RESOLVE_H */
