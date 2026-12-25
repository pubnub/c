/* Copyright (c) 2024-2026 PubNub Inc. */

/**
 * @file zephyr_fake.h
 * @brief Test-visible controls of the Zephyr stub: a scriptable DNS API and a
 *        recording spinlock. Defined in zephyr_stub.c.
 *
 * DNS: each query type (A, AAAA) has a script: the return code of
 * dns_get_addr_info, the id it reports, and events delivered synchronously
 * through the callback before the call returns. Every call records its type,
 * callback and user_data, so a test can deliver events later with
 * zfake_deliver. A scripted nonzero return code never invokes the callback.
 *
 * Spinlock: a mutex with per-thread depth. Counters are atomic. Locking again
 * on the same thread, or unlocking without a lock, sets the violation flag
 * (and never blocks).
 */

#ifndef PN_ZEPHYR_FAKE_H
#define PN_ZEPHYR_FAKE_H

#include <stddef.h>
#include <stdint.h>

#include <zephyr/net/dns_resolve.h>

#define ZFAKE_MAX_EVENTS 8U
#define ZFAKE_MAX_CALLS  8U

/** @brief One callback invocation: status, and an address for INPROGRESS. */
struct zfake_event {
    enum dns_resolve_status status;
    int     family; /**< AF_INET or AF_INET6 (INPROGRESS only). */
    uint8_t id;     /**< Last byte of the address. */
};

/** @brief Behavior of dns_get_addr_info for one query type. */
struct zfake_script {
    int      rc; /**< Return code of the submit. */
    uint16_t id; /**< Query id reported when rc is 0. */
    size_t   count;
    struct zfake_event events[ZFAKE_MAX_EVENTS]; /**< Delivered before return. */
};

/** @brief Record of one dns_get_addr_info call. */
struct zfake_call {
    enum dns_query_type type;
    dns_resolve_cb_t    cb;
    void*               user_data;
    int                 rc;
};

struct zfake_dns {
    struct zfake_script a;
    struct zfake_script aaaa;
    struct zfake_call   calls[ZFAKE_MAX_CALLS];
    size_t              call_count;
    unsigned            cancel_calls;
    uint16_t            cancel_ids[ZFAKE_MAX_CALLS];
};

extern struct zfake_dns g_zfake_dns;

/** @brief Clear the DNS scripts and records and the spinlock counters. */
void zfake_reset(void);

/** @brief Append an event to a script (ignored when full). */
void zfake_script_add(struct zfake_script*    script,
                      enum dns_resolve_status status,
                      int                     family,
                      uint8_t                 id);

/**
 * @brief Invoke the callback of the last recorded call of @p type with @p ev.
 * @return 0 on delivery, -1 when no such call was recorded.
 */
int zfake_deliver(enum dns_query_type type, const struct zfake_event* ev);

/** @brief Spinlock acquisitions since the last reset (all threads). */
unsigned zfake_lock_acquisitions(void);

/** @brief Spinlock releases since the last reset (all threads). */
unsigned zfake_lock_releases(void);

/** @brief Nonzero when a re-entry or an unlock without a lock happened. */
int zfake_lock_violation(void);

/** @brief Lock depth of the calling thread (0 when no lock is held). */
int zfake_lock_depth(void);

#endif /* PN_ZEPHYR_FAKE_H */
