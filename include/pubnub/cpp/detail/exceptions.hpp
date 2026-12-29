/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file detail/exceptions.hpp
 * @brief Single detection point for exception support and the throw policy (internal).
 *
 * Two compile-time facts, no runtime switch:
 *  - @c PN_CPP_HAS_EXCEPTIONS is 1 when the compiler has exceptions enabled (@c __cpp_exceptions,
 *    @c __EXCEPTIONS or @c _CPPUNWIND) and 0 otherwise. Handlers that contain a throw from user code
 *    (providers, callbacks, extractors) follow this macro, so nothing a user throws ever unwinds
 *    through a C frame, whatever the option below says.
 *  - @c PUBNUB_CPP_EXCEPTIONS is the CMake option of the same name, passed to every consumer of the
 *    @c pubnub::cpp target as a compile definition (1 when ON). When it is not defined (headers used
 *    without the CMake target) it is 0.
 *
 * @c PN_CPP_THROWS is the effective policy: 1 only when the option is ON and
 * @c PN_CPP_HAS_EXCEPTIONS is 1. The wrapper raises an exception of its own only when
 * @c PN_CPP_THROWS is 1; in every other combination it reports failures through @c Result and
 * terminates where it would otherwise have to throw. Option ON with a compiler that has no
 * exceptions configures with a warning and behaves as OFF.
 *
 * Per-entry policy (also stated on each entry's header comment):
 *  - @c Result<T>::value(), @c take(): throw @c pubnub::Error when @c PN_CPP_THROWS is 1 and the
 *    result is a failure; otherwise @c std::terminate. Check @c ok() first to stay exception-free.
 *  - @c Result<T> move assignment: a throw from @c T's move constructor propagates when
 *    @c PN_CPP_THROWS is 1; otherwise it is contained and the target is left a failure.
 *  - Every other public wrapper call reports failures through @c Result and never throws. That
 *    includes @c std::bad_alloc from the wrapper's own standard-container allocations: with
 *    exceptions enabled and @c PN_CPP_THROWS 0 the call returns a failure with
 *    @c PUBNUB_ERR_OUT_OF_MEMORY (@c PN_CPP_CATCHES_BAD_ALLOC below); with @c PN_CPP_THROWS 1 the
 *    @c std::bad_alloc propagates; without exceptions a failed allocation terminates. Copying a
 *    value type (@c Error, @c Json, result types, string accessors) has no failure channel and
 *    behaves like the standard container it holds (see the Errors decision in
 *    docs/engineering/cpp-wrapper.md).
 *  - A throw from a user provider, callback, extractor or @c Future::then callable is contained
 *    (dropped, mapped to the documented fallback or error value) whenever exceptions are enabled,
 *    in both modes; @c noexcept virtuals terminate. Tests that depend on exceptions use these
 *    macros so they are compiled out in a @c -fno-exceptions build.
 */

#ifndef PUBNUB_CPP_DETAIL_EXCEPTIONS_HPP
#define PUBNUB_CPP_DETAIL_EXCEPTIONS_HPP

#if defined(__cpp_exceptions) || defined(__EXCEPTIONS) || defined(_CPPUNWIND)
#define PN_CPP_HAS_EXCEPTIONS 1
#else
#define PN_CPP_HAS_EXCEPTIONS 0
#endif

#ifndef PUBNUB_CPP_EXCEPTIONS
#define PUBNUB_CPP_EXCEPTIONS 0
#endif

#if PUBNUB_CPP_EXCEPTIONS && PN_CPP_HAS_EXCEPTIONS
#define PN_CPP_THROWS 1
#else
#define PN_CPP_THROWS 0
#endif

/**
 * 1 when the wrapper must turn @c std::bad_alloc from its own
 * standard-container allocations into a @c Result failure (@c
 * PUBNUB_ERR_OUT_OF_MEMORY): exceptions exist but the option is OFF. With @c
 * PN_CPP_THROWS the @c std::bad_alloc propagates; without exceptions nothing
 * can be caught (a failed allocation terminates).
 */
#if PN_CPP_HAS_EXCEPTIONS && !PN_CPP_THROWS
#define PN_CPP_CATCHES_BAD_ALLOC 1
#else
#define PN_CPP_CATCHES_BAD_ALLOC 0
#endif

#endif /* PUBNUB_CPP_DETAIL_EXCEPTIONS_HPP */
