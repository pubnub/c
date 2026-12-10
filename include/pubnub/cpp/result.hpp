/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file result.hpp
 * @brief Value-or-error return type of the wrapper. It never throws on its own.
 *
 * A wrapper call that allocates a standard container reports @c std::bad_alloc as a failure with
 * @c PUBNUB_ERR_OUT_OF_MEMORY unless @c PN_CPP_THROWS is 1 (see detail/exceptions.hpp).
 *
 * @c value() and @c take() on a failed result throw @c pubnub::Error only when
 * the CMake option
 * @c PUBNUB_CPP_EXCEPTIONS is ON and the compiler has exceptions enabled (@c
 * PN_CPP_THROWS, see detail/exceptions.hpp); in every other combination they
 * call @c std::terminate. Check @c ok() first to stay exception-free. Move
 * assignment rethrows a throw from @c T's move constructor only when @c
 * PN_CPP_THROWS is 1; otherwise it contains it and leaves the target a failure.
 */

#ifndef PUBNUB_CPP_RESULT_HPP
#define PUBNUB_CPP_RESULT_HPP

#include <new>
#include <type_traits>
#include <utility>

#include "pubnub/error.h"

#include "pubnub/cpp/detail/exceptions.hpp"
#include "pubnub/cpp/error.hpp"

namespace pubnub {

namespace detail {

#if PN_CPP_THROWS
/**
 * Rethrows the exception being handled. Kept out of @c Result's move assignment, whose exception
 * specification is @c noexcept for a nothrow-movable @c T: there the path is dead, and a direct
 * @c throw; in that function draws MSVC warning C4297.
 */
[[noreturn]] inline void rethrow_current()
{
    throw;
}
#endif

} // namespace detail

/**
 * @brief Holds either a @c T or an @c Error.
 *
 * A failed result always holds an @c Error; a successful one holds a default @c Error (code
 * @c PUBNUB_OK). Constructing from a bare @c pubnub_res_t is deleted so an error code can never
 * silently become a value of an integral @c T.
 */
template <class T> class Result {
  public:
    Result(const T& value) : ok_(true)
    {
        ::new (static_cast<void*>(&storage_)) T(value);
    }

    Result(T&& value) : ok_(true)
    {
        ::new (static_cast<void*>(&storage_)) T(std::move(value));
    }

    Result(Error error) : ok_(false), error_(std::move(error)) {}

    Result(pubnub_res_t) = delete;

    Result(const Result& other) : ok_(other.ok_), error_(other.error_)
    {
        if (ok_) {
            ::new (static_cast<void*>(&storage_)) T(*other.ptr());
        }
    }

    Result(Result&& other) noexcept(std::is_nothrow_move_constructible<T>::value)
        : ok_(other.ok_), error_(std::move(other.error_))
    {
        if (ok_) {
            ::new (static_cast<void*>(&storage_)) T(std::move(*other.ptr()));
        }
    }

    Result& operator=(const Result& other)
    {
        if (this != &other) {
            Result copy(other);
            *this = std::move(copy);
        }
        return *this;
    }

    Result& operator=(Result&& other) noexcept(
        std::is_nothrow_move_constructible<T>::value)
    {
        if (this != &other) {
            // destroy() leaves ok_ == false, so no destructor can run on an unbuilt T.
            destroy();
            if (other.ok_) {
#if PN_CPP_HAS_EXCEPTIONS
                try {
                    ::new (static_cast<void*>(&storage_))
                        T(std::move(*other.ptr()));
                } catch (...) {
                    // Strong enough: this is now a failure with an honest error, not a ghost value.
                    const Error failure(
                        PUBNUB_ERR_INTERNAL,
                        "moving the value during assignment threw");
                    error_ = failure;
#if PN_CPP_THROWS
                    detail::rethrow_current();
#else
                    return *this; // ok_ stays false: a failure, never a ghost value
#endif
                }
#else
                ::new (static_cast<void*>(&storage_)) T(std::move(*other.ptr()));
#endif
                ok_ = true; // only after the value exists
            }
            error_ = std::move(other.error_);
        }

        return *this;
    }

    ~Result()

    {
        destroy();
    }

    bool ok() const noexcept
    {
        return ok_;
    }

    explicit operator bool() const noexcept
    {
        return ok_;
    }

    /** The failure, or a default (@c PUBNUB_OK) error when this result holds a value. */
    const Error& error() const noexcept
    {
        return error_;
    }

    T& value() &
    {
        require_value();
        return *ptr();
    }

    const T& value() const&
    {
        require_value();
        return *ptr();
    }

    T&& value() &&
    {
        require_value();
        return std::move(*ptr());
    }

    /** Moves the value out; this result keeps a moved-from value. */
    T take()
    {
        require_value();
        return std::move(*ptr());
    }

  private:
    T* ptr() noexcept
    {
        return reinterpret_cast<T*>(&storage_);
    }

    const T* ptr() const noexcept
    {
        return reinterpret_cast<const T*>(&storage_);
    }

    void require_value() const
    {
        if (!ok_) {
            detail::raise(error_);
        }
    }

    void destroy() noexcept
    {
        if (ok_) {
            ptr()->~T();
            ok_ = false;
        }
    }

    alignas(T) unsigned char storage_[sizeof(T)];
    bool  ok_;
    Error error_;
};

/** Success-or-error for operations that return nothing. */
template <> class Result<void> {
  public:
    Result() noexcept : ok_(true) {}

    Result(Error error) : ok_(false), error_(std::move(error)) {}

    Result(pubnub_res_t) = delete;

    bool ok() const noexcept
    {
        return ok_;
    }

    explicit operator bool() const noexcept
    {
        return ok_;
    }

    const Error& error() const noexcept
    {
        return error_;
    }

    /** Throws @c Error (or terminates; see file comment and @c PN_CPP_THROWS) on failure. */
    void value() const
    {
        if (!ok_) {
            detail::raise(error_);
        }
    }

    void take() const
    {
        value();
    }

  private:
    bool  ok_;
    Error error_;
};

namespace detail {

/** Failure @c Result for an allocation failure; built without allocating (empty message). */
template <class R> R alloc_failure_result()
{
    return R(Error(PUBNUB_ERR_OUT_OF_MEMORY, std::string()));
}

/**
 * @brief Runs @p body and, when @c PN_CPP_CATCHES_BAD_ALLOC, turns @c std::bad_alloc into a
 * failure @c Result with @c PUBNUB_ERR_OUT_OF_MEMORY.
 *
 * @p body must hold every owning resource in RAII objects, so unwinding releases it. With
 * @c PN_CPP_THROWS 1 or without exceptions this is a plain call.
 */
template <class R, class Body> R guard_alloc(Body&& body)
{
#if PN_CPP_CATCHES_BAD_ALLOC
    try {
        return std::forward<Body>(body)();
    } catch (const std::bad_alloc&) {
        return alloc_failure_result<R>();
    }
#else
    return std::forward<Body>(body)();
#endif
}

} // namespace detail

} // namespace pubnub

#endif /* PUBNUB_CPP_RESULT_HPP */
