/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Global operator new/delete replacements with failure injection; see
 * alloc_hooks.hpp. Link this file into exactly one translation unit set per
 * test binary (pubnub_add_cpp_alloc_hooks does).
 */
#include <pubnub/cpp/pubnub.hpp>

#include "cpp/support/alloc_hooks.hpp"

#if PN_CPP_HAS_EXCEPTIONS

#include <cstddef>
#include <cstdlib>
#include <new>

thread_local long g_fail_after = -1;

#if !PUBNUB_TEST_UNDER_TSAN

namespace {

void* counted_alloc(std::size_t size)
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

} // namespace

// The standard library headers name this parameter differently per implementation (libc++ uses
// __sz, libstdc++ leaves it unnamed), so no single name satisfies the check everywhere.
// NOLINTBEGIN(readability-inconsistent-declaration-parameter-name)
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

// NOLINTEND(readability-inconsistent-declaration-parameter-name)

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

#endif /* !PUBNUB_TEST_UNDER_TSAN */

#endif /* PN_CPP_HAS_EXCEPTIONS */
