/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Global allocation hooks shared by the C++ ownership and lifetime tests.
 *
 * Every operator new form allocates with malloc through counted_alloc, and
 * every operator delete form frees with free, so each new has a matching free.
 * All forms are defined (plain, array, sized, std::nothrow) because a sanitizer
 * runtime that finds one form undefined supplies its own definition, which then
 * collides with the ones here at link time (TSan) or frees memory that this
 * file allocated with another family (ASan alloc-dealloc-mismatch).
 *
 * Include this header from exactly one translation unit per test binary: it
 * defines the replacement functions and g_fail_after, which are not inline.
 * Include it after pubnub/cpp/pubnub.hpp (PN_CPP_HAS_EXCEPTIONS) and before any
 * code that reads g_fail_after.
 */
#ifndef PUBNUB_TESTS_CPP_SUPPORT_ALLOC_HOOKS_HPP
#define PUBNUB_TESTS_CPP_SUPPORT_ALLOC_HOOKS_HPP

#include <cstddef>
#include <cstdlib>
#include <new>

#if PN_CPP_HAS_EXCEPTIONS
/*
 * Allocation failure injection: the Nth operator new call on the arming thread
 * throws. Only the arming thread counts, so the SDK thread is unaffected.
 */
static thread_local long g_fail_after = -1;

static void* counted_alloc(std::size_t size)
{
    if (g_fail_after >= 0) {
        if (g_fail_after == 0) {
            g_fail_after = -1;
            throw std::bad_alloc();
        }
        --g_fail_after;
    }
    void* p = std::malloc(size != 0 ? size : 1);
    if (p == nullptr) {
        throw std::bad_alloc();
    }
    return p;
}

void* operator new(std::size_t size)
{
    return counted_alloc(size);
}

void* operator new[](std::size_t size)
{
    return counted_alloc(size);
}

void* operator new(std::size_t size, const std::nothrow_t&) noexcept
{
    try {
        return counted_alloc(size);
    } catch (...) {
        return nullptr;
    }
}

void* operator new[](std::size_t size, const std::nothrow_t&) noexcept
{
    try {
        return counted_alloc(size);
    } catch (...) {
        return nullptr;
    }
}

void operator delete(void* p) noexcept
{
    std::free(p);
}

void operator delete[](void* p) noexcept
{
    std::free(p);
}

void operator delete(void* p, std::size_t) noexcept
{
    std::free(p);
}

void operator delete[](void* p, std::size_t) noexcept
{
    std::free(p);
}

void operator delete(void* p, const std::nothrow_t&) noexcept
{
    std::free(p);
}

void operator delete[](void* p, const std::nothrow_t&) noexcept
{
    std::free(p);
}
#endif /* PN_CPP_HAS_EXCEPTIONS */

#endif /* PUBNUB_TESTS_CPP_SUPPORT_ALLOC_HOOKS_HPP */
