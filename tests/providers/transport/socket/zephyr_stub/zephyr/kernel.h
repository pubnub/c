/* Copyright (c) 2024-2026 PubNub Inc. */

/**
 * @file kernel.h
 * @brief Host stub of the part of zephyr/kernel.h that zephyr_socket_ops.c
 *        reaches through the networking headers: the spinlock and k_msleep.
 */

#ifndef PN_ZEPHYR_STUB_KERNEL_H
#define PN_ZEPHYR_STUB_KERNEL_H

#include <stdint.h>

#include <zephyr/spinlock.h>

int32_t k_msleep(int32_t ms);

#endif /* PN_ZEPHYR_STUB_KERNEL_H */
