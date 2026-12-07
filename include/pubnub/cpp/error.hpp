/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file error.hpp
 * @brief Error value carried by @c Result and, with @c PUBNUB_CPP_EXCEPTIONS ON, thrown by
 * @c Result::value().
 *
 * Throw policy: see detail/exceptions.hpp. Only @c Result::value() / @c take() throw this type, and
 * only when the CMake option @c PUBNUB_CPP_EXCEPTIONS is ON and the compiler has exceptions.
 *
 * Mapping follows docs/engineering/25-error-classification-rules.md: the @c
 * pubnub_res_t code is kept as is (HTTP error classes all arrive as @c
 * PUBNUB_ERR_SERVER) and the HTTP status plus the normalized service-error
 * envelope travel next to it in @c ServiceError.
 */

#ifndef PUBNUB_CPP_ERROR_HPP
#define PUBNUB_CPP_ERROR_HPP

#include <cstddef>
#include <exception>
#include <new>
#include <string>
#include <utility>
#include <vector>

#include "pubnub/error.h"

#include "pubnub/cpp/detail/exceptions.hpp"

namespace pubnub {

/** One validation detail of a service error (copied out of the C future). */
struct ServiceErrorDetail {
    std::string message;
    std::string location;
};

/**
 * @brief Copy of the normalized service-error envelope (@c pubnub_service_error_t).
 *
 * Everything is copied, so it stays valid after the C future is released. Fields the server did
 * not supply are zero or empty.
 */
class ServiceError {
  public:
    ServiceError() = default;

    /**
     * HTTP-equivalent body status. When filled from a future and the body carries none, this is
     * the HTTP status code of the response; 0 if no response was received.
     */
    int status = 0;
    /** True when the body unambiguously signals failure. */
    bool error_flag = false;
    /** Endpoint-specific sub-code, or 0. */
    int         code = 0;
    std::string service;
    std::string message;
    std::string source;

    std::vector<ServiceErrorDetail> details;
    std::vector<std::string>        channels;

    std::size_t detail_count() const noexcept
    {
        return details.size();
    }

    std::size_t channel_count() const noexcept
    {
        return channels.size();
    }

    /** Detail at @p index; an out-of-range index yields an empty detail. */
    ServiceErrorDetail detail_at(std::size_t index) const
    {
        return index < details.size() ? details[index] : ServiceErrorDetail();
    }

    /** Channel at @p index; an out-of-range index yields an empty string. */
    std::string channel_at(std::size_t index) const
    {
        return index < channels.size() ? channels[index] : std::string();
    }
};

/**
 * @brief Failure description: the C result code, a message and optional service-error details.
 *
 * Derives from @c std::exception so @c Result::value() can throw it. @c message() is the
 * @c pubnub_res_str text unless the producer supplied a more specific one. A default-constructed
 * @c Error carries @c PUBNUB_OK.
 */
class Error : public std::exception {
  public:
    // With PN_CPP_CATCHES_BAD_ALLOC a failed message allocation leaves an empty message and
    // (for a failure code) PUBNUB_ERR_OUT_OF_MEMORY instead of throwing; see fail_alloc().
    Error() : code_(PUBNUB_OK)
    {
        set_default_message();
    }

    explicit Error(pubnub_res_t code) : code_(code)
    {
        set_default_message();
    }

    Error(pubnub_res_t code, std::string message)
        : code_(code), message_(std::move(message))
    {
    }

    /** Literal message; the string is built here, so an allocation failure is contained. */
#if PN_CPP_CATCHES_BAD_ALLOC
    Error(pubnub_res_t code, const char* message) : code_(code)
    {
        try {
            message_ = message;
        } catch (const std::bad_alloc&) {
            fail_alloc();
        }
    }
#else
    Error(pubnub_res_t code, const char* message)
        : code_(code), message_(message)
    {
    }
#endif

    Error(pubnub_res_t code, ServiceError service)
        : code_(code), service_(std::move(service))
    {
        if (service_.message.empty()) {
            set_default_message();
            return;
        }
#if PN_CPP_CATCHES_BAD_ALLOC
        try {
            message_ = service_.message;
        } catch (const std::bad_alloc&) {
            fail_alloc();
        }
#else
        message_ = service_.message;
#endif
    }

    /** Explicit @p message (used as is, even when empty) plus the service-error envelope. */
    Error(pubnub_res_t code, std::string message, ServiceError service)
        : code_(code), message_(std::move(message)), service_(std::move(service))
    {
    }

    /**
     * Copy; with @c PN_CPP_CATCHES_BAD_ALLOC an allocation failure yields an error with
     * @c PUBNUB_ERR_OUT_OF_MEMORY and no text instead of throwing, so returning a stored error
     * (@c Result copy, @c return result.error()) stays exception-free.
     */
#if PN_CPP_CATCHES_BAD_ALLOC
    Error(const Error& other) : std::exception(other), code_(other.code_)
    {
        try {
            message_ = other.message_;
            service_ = other.service_;
        } catch (const std::bad_alloc&) {
            fail_alloc();
        }
    }
#else
    Error(const Error& other)
        : std::exception(other), code_(other.code_), message_(other.message_),
          service_(other.service_)
    {
    }
#endif

    Error(Error&&) noexcept = default;

    Error& operator=(const Error& other)
    {
        if (this != &other) {
            Error copy(other);
            *this = std::move(copy);
        }
        return *this;
    }

    Error& operator=(Error&&) noexcept = default;

    ~Error() override = default;

    pubnub_res_t code() const noexcept
    {
        return code_;
    }

    /** NUL-terminated, valid while this object lives. */
    const char* message() const noexcept
    {
        return message_.c_str();
    }

    const char* what() const noexcept override
    {
        return message_.c_str();
    }

    /** Service-error envelope; default (all zero or empty) when the server sent none. */
    const ServiceError& service_error() const noexcept
    {
        return service_;
    }

    /**
     * Status of the service-error envelope (the @c status member of the reply body); when the
     * envelope has none, the HTTP status line; 0 when there was no response. It can differ from
     * the HTTP status line (a body saying 403 on a 404 response);
     * @c pubnub_response_status_code reports the line.
     */
    int http_status() const noexcept
    {
        return service_.status;
    }

  private:
    void set_default_message()
    {
#if PN_CPP_CATCHES_BAD_ALLOC
        try {
            message_ = default_message(code_);
        } catch (const std::bad_alloc&) {
            fail_alloc();
        }
#else
        message_ = default_message(code_);
#endif
    }

    /** Allocation failure while building the error: keep it a failure, drop the text. */
    void fail_alloc() noexcept
    {
        if (code_ != PUBNUB_OK) {
            code_ = PUBNUB_ERR_OUT_OF_MEMORY;
        }
        message_.clear();
        service_ = ServiceError();
    }

    static std::string default_message(pubnub_res_t code)
    {
        const char* text = pubnub_res_str(code);
        if (text != nullptr && text[0] != '\0') {
            return text;
        }
        // PUBNUB_CFG_RES_STR == 0 builds return "" for every code.
        return "PubNub result code " + std::to_string(static_cast<int>(code));
    }

    pubnub_res_t code_;
    std::string  message_;
    ServiceError service_;
};

namespace detail {

/**
 * @brief Raises @p error as an exception, or terminates when @c PN_CPP_THROWS is 0.
 *
 * Never returns. This is the only place the wrapper raises an exception of its own (the other is
 * the move-assignment rethrow in @c Result), so a build with @c PUBNUB_CPP_EXCEPTIONS OFF or
 * @c -fno-exceptions compiles every other path unchanged.
 */
[[noreturn]] inline void raise(const Error& error)
{
#if PN_CPP_THROWS
    // Error carries std::string members, so copying it into the exception
    // object may throw std::bad_alloc; raise is not noexcept, so the caller
    // then sees std::bad_alloc instead of this Error (nothing terminates). This
    // is the PN_CPP_THROWS == 1 path, where bad_alloc propagates by design.
    // NOLINTNEXTLINE(bugprone-exception-copy-constructor-throws,cert-err60-cpp)
    throw error;
#else
    static_cast<void>(error);
    std::terminate();
#endif
}

} // namespace detail

} // namespace pubnub

#endif /* PUBNUB_CPP_ERROR_HPP */
