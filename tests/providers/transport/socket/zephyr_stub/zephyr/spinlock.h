/* Copyright (c) 2024-2026 PubNub Inc. */

/**
 * @file spinlock.h
 * @brief Host stub of the Zephyr spinlock API used by zephyr_socket_ops.c.
 *
 * The functions are defined in zephyr_stub.c as a recording fake: a mutex plus
 * per-thread depth, acquisition and release counts, and a violation flag for
 * re-entry and imbalance (see zephyr_fake.h).
 */

#ifndef PN_ZEPHYR_STUB_SPINLOCK_H
#define PN_ZEPHYR_STUB_SPINLOCK_H

struct k_spinlock {
    int unused; /**< C forbids an empty struct. */
};

typedef struct {
    unsigned int key;
} k_spinlock_key_t;

k_spinlock_key_t k_spin_lock(struct k_spinlock* lock);
void             k_spin_unlock(struct k_spinlock* lock, k_spinlock_key_t key);

#endif /* PN_ZEPHYR_STUB_SPINLOCK_H */
