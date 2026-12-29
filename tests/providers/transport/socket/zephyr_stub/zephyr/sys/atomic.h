/* Copyright (c) 2024-2026 PubNub Inc. */

/**
 * @file atomic.h
 * @brief Host stub of the Zephyr atomic API used by zephyr_socket_ops.c.
 *
 * The shapes follow Zephyr 4.3 (atomic_t is a long, atomic_set and atomic_sub
 * return the previous value). The functions use the compiler's __atomic
 * builtins so the two-thread tests are race-free under ThreadSanitizer.
 */

#ifndef PN_ZEPHYR_STUB_SYS_ATOMIC_H
#define PN_ZEPHYR_STUB_SYS_ATOMIC_H

typedef long     atomic_t;
typedef atomic_t atomic_val_t;

static inline atomic_val_t atomic_get(const atomic_t* target)
{
    return __atomic_load_n(target, __ATOMIC_SEQ_CST);
}

static inline atomic_val_t atomic_set(atomic_t* target, atomic_val_t value)
{
    return __atomic_exchange_n(target, value, __ATOMIC_SEQ_CST);
}

static inline atomic_val_t atomic_sub(atomic_t* target, atomic_val_t value)
{
    return __atomic_fetch_sub(target, value, __ATOMIC_SEQ_CST);
}

#endif /* PN_ZEPHYR_STUB_SYS_ATOMIC_H */
