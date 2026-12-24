/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Allocation failure injection shared by the C++ ownership and lifetime tests.
 *
 * The replacement operator new/delete forms live in alloc_hooks.cpp, which a
 * test target links through pubnub_add_cpp_alloc_hooks (tests/cpp/CMakeLists.txt).
 * Every operator new form allocates with malloc through counted_alloc, and every
 * operator delete form frees with free, so each new has a matching free. All
 * forms are defined (plain, array, sized, std::nothrow) because a sanitizer
 * runtime that finds one form undefined supplies its own definition, which then
 * collides with the ones here at link time or frees memory that this file
 * allocated with another family (ASan alloc-dealloc-mismatch).
 *
 * Under ThreadSanitizer (PUBNUB_TEST_UNDER_TSAN is 1) the TSan runtime already
 * provides operator new/delete, so alloc_hooks.cpp replaces nothing and
 * PUBNUB_TEST_ALLOC_FAILURE_INJECTION is 0: tests that depend on a failing
 * allocator compile out their bodies and report themselves as skipped.
 *
 * Include this header after pubnub/cpp/pubnub.hpp (PN_CPP_HAS_EXCEPTIONS).
 * PUBNUB_TEST_UNDER_TSAN is set to 0 or 1 by the build for every target that
 * links alloc_hooks.cpp.
 */
#ifndef PUBNUB_TESTS_CPP_SUPPORT_ALLOC_HOOKS_HPP
#define PUBNUB_TESTS_CPP_SUPPORT_ALLOC_HOOKS_HPP

#if PN_CPP_HAS_EXCEPTIONS
/*
 * Allocation failure injection: the Nth operator new call on the arming thread
 * throws. Only the arming thread counts, so the SDK thread is unaffected.
 * Defined in alloc_hooks.cpp; stays -1 (never armed) when the hooks are absent.
 */
extern thread_local long g_fail_after;
#endif

/* 1 when the replaced allocator can fail on demand (exceptions on, not under TSan). */
#if PN_CPP_HAS_EXCEPTIONS && !PUBNUB_TEST_UNDER_TSAN
#define PUBNUB_TEST_ALLOC_FAILURE_INJECTION 1
#else
#define PUBNUB_TEST_ALLOC_FAILURE_INJECTION 0
#endif

#endif /* PUBNUB_TESTS_CPP_SUPPORT_ALLOC_HOOKS_HPP */
