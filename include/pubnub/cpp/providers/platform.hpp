/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file providers/platform.hpp
 * @brief C++ platform provider interface, adapted to @c pubnub_platform_provider_t.
 */

#ifndef PUBNUB_CPP_PROVIDERS_PLATFORM_HPP
#define PUBNUB_CPP_PROVIDERS_PLATFORM_HPP

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "pubnub/error.h"
#include "pubnub/providers/platform.h"

#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/**
 * @brief Platform provider: clocks, sleep, randomness, locks, threads and file loading.
 *
 * Given to @c Config::platform as a @c std::shared_ptr. Each @c Client keeps its own reference
 * and its own adapter to the C vtable, so one platform may serve several clients and outlives every
 * @c Client that uses it. It is called from @c pubnub_create until @c pubnub_destroy returns.
 *
 * Threads: every entry may run on any thread that calls into the SDK, on the SDK background
 * thread, and concurrently, both within one @c Client and across clients sharing the platform.
 * Implementations must be thread-safe. None of them may call PubNub functions: the SDK calls
 * several of them while it holds the context lock.
 *
 * Required entries: @c monotonic_ms, @c wall_clock_ms, @c sleep_ms and @c random_bytes.
 *
 * Optional entries are declared with @c capabilities(). An entry that is not declared leaves its
 * C slot @c NULL, which the SDK treats as a protocol, not as a no-op:
 * - @c cap_locks: @c create_lock(). Without it the context has no lock, so concurrent use of one
 *   @c Client from several threads (including the SDK thread) is the application's
 *   responsibility; the wrapper's @c Future and listener model assumes a lock.
 * - @c cap_threads: @c thread_create() and @c thread_join(). Without them there is no SDK
 *   background thread: @c Future::await drives its request on the calling thread, and a
 *   @c Future::then callable of a pending request does not run before the @c Client is destroyed
 *   (nothing polls the transport for it).
 * - @c cap_thread_is_current: @c thread_is_current(); without it teardown joins unconditionally.
 * - @c cap_secure_zero: @c secure_zero(); without it the SDK zeroes with a volatile loop.
 * - @c cap_file_load: @c file_load(); without it sending a file by path reports
 *   @c PUBNUB_ERR_NOT_SUPPORTED.
 * The C lock group (five entries) and thread group (two entries) are all-or-nothing; one flag per
 * group keeps the adapter from ever producing a partial group.
 *
 * Entries are never called from interrupt context and may block, but must not call PubNub
 * functions.
 *
 * Errors: each entry documents what a thrown exception becomes. Exceptions never cross into C.
 * Entries where no safe fallback exists (@c monotonic_ms, @c Lock::acquire, @c Lock::release,
 * @c thread_join) are declared @c noexcept, so an override must be @c noexcept too and a throw
 * from it calls @c std::terminate.
 *
 * Memory: each @c Client with @c cap_locks holds one @c Lock created by @c create_lock(), so one
 * C++ heap allocation per context (the implementation's lock object) on top of the
 * pointer-sized slot the SDK allocates through its allocator.
 */
class Platform {
  public:
    /** Optional C entries this platform implements (bit flags for @c capabilities()). */
    enum Capability : unsigned {
        /** @c secure_zero() (C @c secure_zero). */
        cap_secure_zero = 1U << 0U,
        /** @c create_lock() (C lock group: @c lock_size .. @c lock_release). */
        cap_locks = 1U << 1U,
        /** @c thread_create() and @c thread_join() (C thread group). */
        cap_threads = 1U << 2U,
        /** @c thread_is_current() (C @c thread_is_current). */
        cap_thread_is_current = 1U << 3U,
        /** @c file_load() (C @c file_load). */
        cap_file_load = 1U << 4U
    };

    /**
     * @brief One non-recursive lock created by @c create_lock().
     *
     * The SDK reserves storage for a pointer to it, sized by the adapter, so
     * implementations do not deal with SDK-allocated memory. Acquiring a lock
     * the calling thread already holds is undefined behavior. Both members are
     * @c noexcept (a throw calls @c std::terminate: the SDK cannot continue
     * without mutual exclusion). The SDK destroys the lock, through this
     * virtual destructor, on context teardown; a lock whose creation failed is
     * never destroyed (there is none).
     */
    class Lock {
      public:
        virtual ~Lock() = default;
        /** Blocks until the lock is held (C @c lock_acquire). */
        virtual void acquire() noexcept = 0;
        /** Releases the lock (C @c lock_release). */
        virtual void release() noexcept = 0;

      protected:
        Lock()                       = default;
        Lock(const Lock&)            = default;
        Lock& operator=(const Lock&) = default;
    };

    /** Entry point that @c thread_create() must run once on the new thread. */
    using ThreadEntry = void (*)(void*);

    virtual ~Platform() = default;

    /**
     * @brief Optional entries implemented by this platform.
     *
     * Read once when a @c Client is created; must return the same value for the platform's life.
     */
    virtual unsigned capabilities() const noexcept
    {
        return 0U;
    }

    /**
     * @brief Monotonic milliseconds since an arbitrary point (C @c monotonic_ms).
     *
     * Must never decrease. @c noexcept: no value would keep the SDK's deadlines correct after a
     * failure, so a throw calls @c std::terminate.
     */
    virtual pubnub_milliseconds_t monotonic_ms() noexcept = 0;

    /**
     * @brief Milliseconds since the Unix epoch, or 0 when unknown (C @c wall_clock_ms).
     *
     * A throw becomes 0 (the C "unavailable" value).
     */
    virtual pubnub_milliseconds_t wall_clock_ms() = 0;

    /** @brief Sleeps at least @p ms milliseconds (C @c sleep_ms). A throw ends the sleep early. */
    virtual void sleep_ms(std::uint32_t ms) = 0;

    /**
     * @brief Fills @p buf with @p len random bytes (C @c random_bytes).
     *
     * @return @c true on success. A throw counts as failure.
     */
    virtual bool random_bytes(std::uint8_t* buf, std::size_t len) = 0;

    /**
     * @brief Zeroes @p buf in a way the compiler keeps (C @c secure_zero); needs
     *        @c cap_secure_zero.
     *
     * A throw makes the adapter zero the buffer itself with a volatile loop. The base version
     * does the same and is reached only when @c cap_secure_zero is reported.
     */
    virtual void secure_zero(void* buf, std::size_t len)
    {
        volatile unsigned char* p = static_cast<volatile unsigned char*>(buf);
        for (std::size_t i = 0; i < len; ++i) {
            p[i] = 0;
        }
    }

    /**
     * @brief Creates one non-recursive lock (C @c lock_init); needs @c cap_locks.
     *
     * Called once per @c Client, while the context is created. @c nullptr or a throw makes
     * @c Client::create fail. The base version returns @c nullptr.
     */
    virtual std::unique_ptr<Lock> create_lock()
    {
        return std::unique_ptr<Lock>();
    }

    /**
     * @brief Starts a thread that runs @p entry(@p arg) once (C @c thread_create); needs
     *        @c cap_threads.
     *
     * Called with the context lock held, by the first call that needs the SDK background thread.
     * The C @c allocator argument is not forwarded: allocate the handle as you like.
     *
     * @return Opaque non-null handle passed later to @c thread_join(), or @c nullptr on failure.
     *         A throw counts as failure. The base version returns @c nullptr.
     */
    virtual void* thread_create(ThreadEntry entry, void* arg)
    {
        (void)entry;
        (void)arg;
        return nullptr;
    }

    /**
     * @brief Waits for the thread of @p handle to end and frees the handle (C
     * @c thread_join); needs @c cap_threads.
     *
     * Called exactly once per successful @c thread_create(), by the thread
     * destroying the @c Client. @c noexcept: the SDK would otherwise free
     * memory the thread still uses, so a throw calls @c std::terminate.
     */
    virtual void thread_join(void* handle) noexcept
    {
        (void)handle;
    }

    /**
     * @brief Whether @p handle is the calling thread (C @c thread_is_current); needs
     *        @c cap_thread_is_current.
     *
     * Used before the teardown join to avoid a self-join. A throw becomes @c false (join).
     */
    virtual bool thread_is_current(void* handle)
    {
        (void)handle;
        return false;
    }

    /**
     * @brief Reads the whole file at @p path (C @c file_load); needs @c cap_file_load.
     *
     * @p path is NUL-terminated and borrowed for the call. The adapter copies the bytes into a
     * buffer from the SDK allocator, as the C contract requires. Return
     * @c PUBNUB_ERR_INVALID_ARGUMENT for a missing or unreadable file and @c PUBNUB_ERR_INTERNAL
     * for an I/O error; a throw becomes @c PUBNUB_ERR_INTERNAL. The base version returns
     * @c PUBNUB_ERR_NOT_SUPPORTED.
     */
    virtual Result<std::vector<std::uint8_t>> file_load(StringView path)
    {
        (void)path;
        return Error(PUBNUB_ERR_NOT_SUPPORTED);
    }

  protected:
    Platform()                           = default;
    Platform(const Platform&)            = default;
    Platform& operator=(const Platform&) = default;
};

} // namespace pubnub

#endif /* PUBNUB_CPP_PROVIDERS_PLATFORM_HPP */
