/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file providers/logger.hpp
 * @brief C++ logger provider interface, adapted to @c pubnub_logger_provider_t.
 */

#ifndef PUBNUB_CPP_PROVIDERS_LOGGER_HPP
#define PUBNUB_CPP_PROVIDERS_LOGGER_HPP

#include "pubnub/providers/logger.h"

namespace pubnub {

/** Severity level (@c PUBNUB_LOG_LEVEL_* values). */
using LogLevel = pubnub_log_level_t;

/**
 * @brief One structured log entry (@c pubnub_log_entry_t base of the concrete entry types).
 *
 * @c type tells which concrete C struct it starts (@c pubnub_log_entry_text_t, ..._object_t,
 * ..._error_t, ..._net_request_t, ..._net_response_t); cast the address to read its fields.
 */
using LogEntry = pubnub_log_entry_t;

/**
 * @brief Logger provider: receives the SDK's structured log entries.
 *
 * Given to @c Config::logger as a @c std::shared_ptr. Each @c Client keeps its own reference
 * and its own adapter to the C vtable, so one logger may serve several clients and outlives every
 * @c Client that uses it. The SDK registers it next to the build's default logger (the C
 * @c cfg.logger semantics); it is called from @c pubnub_create until @c pubnub_destroy returns.
 *
 * Threads: @c log() runs on whichever thread logs: application threads inside SDK calls, the SDK
 * background thread, and the threads running @c Client::create and the @c Client destructor. The
 * SDK fans out without a lock, so calls overlap even for a single @c Client, and they overlap
 * across clients that share the logger. Implementations must be thread-safe.
 *
 * @c log() and @c set_level() may run while the SDK holds the context lock: they must not call
 * any PubNub function (C or C++) on any client; doing so can deadlock. Safe work: formatting into
 * a local buffer, writing to a stream, handing the text to another thread.
 *
 * Optional entries: @c set_level is reached only when @c capabilities() reports
 * @c cap_set_level; otherwise the C slot stays @c NULL and the SDK filters by level itself.
 *
 * Entries are never called from interrupt context and may block, but must not call PubNub
 * functions.
 *
 * Errors: neither entry has an error channel. An exception thrown by @c log() or @c set_level()
 * is caught at the C boundary and the entry (or the level change) is dropped.
 */
class Logger {
  public:
    /** Optional C entries this logger implements (bit flags for @c capabilities()). */
    enum Capability : unsigned {
        /** @c set_level() is implemented (C @c set_level slot). */
        cap_set_level = 1U << 0U
    };

    virtual ~Logger() = default;

    /**
     * @brief Optional entries implemented by this logger.
     *
     * Read once when a @c Client is created; must return the same value for the logger's life.
     */
    virtual unsigned capabilities() const noexcept
    {
        return 0U;
    }

    /**
     * @brief Emits @p entry (C @c log).
     *
     * @p entry and everything it points to are borrowed for this call only; copy what you keep.
     */
    virtual void log(const LogEntry& entry) = 0;

    /**
     * @brief Sets the minimum level to accept (C @c set_level); needs @c cap_set_level.
     *
     * The base version does nothing; it is never reached unless @c cap_set_level is reported.
     */
    virtual void set_level(LogLevel min_level)
    {
        (void)min_level;
    }

  protected:
    Logger()                         = default;
    Logger(const Logger&)            = default;
    Logger& operator=(const Logger&) = default;
};

} // namespace pubnub

#endif /* PUBNUB_CPP_PROVIDERS_LOGGER_HPP */
