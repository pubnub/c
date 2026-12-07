/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file providers/allocator.hpp
 * @brief C++ allocator provider interface, adapted to @c pubnub_allocator_provider_t.
 */

#ifndef PUBNUB_CPP_PROVIDERS_ALLOCATOR_HPP
#define PUBNUB_CPP_PROVIDERS_ALLOCATOR_HPP

#include <cstddef>

#include "pubnub/providers/allocator.h"

namespace pubnub {

/** Purpose-tagged buffer descriptor (@c pubnub_buffer_t); @c data is owned by the allocator. */
using Buffer = pubnub_buffer_t;

/** Purpose tag of a @c Buffer (@c PUBNUB_BUF_* values). */
using BufferPurpose = pubnub_buf_purpose_t;

/**
 * @brief Heap-style allocator provider for the SDK's memory.
 *
 * Given to @c Config::allocator as a @c std::shared_ptr. Each @c Client keeps
 * its own reference and its own adapter, so one allocator may serve several
 * clients. It serves the context itself (allocated by @c pubnub_create, freed
 * by @c pubnub_destroy) and every internal allocation, and it outlives every @c
 * Client that uses it.
 *
 * The C @c init / @c deinit entries are not part of this interface and the
 * adapter leaves them
 * @c NULL: the SDK calls them once per context, so a shared allocator would see
 * repeated calls. Do any setup in the constructor. Arena and static-pool
 * allocators are not supported by the wrapper (the build rejects @c
 * PUBNUB_PROVIDER_ALLOCATOR=arena); this interface is for allocators that can
 * serve any size at any time.
 *
 * Threads: every entry may run on any thread that calls into the SDK and on the
 * SDK background thread, concurrently, and memory allocated on one thread may
 * be freed on another. Implementations must be thread-safe. They must not call
 * PubNub functions (the SDK allocates while it holds the context lock).
 *
 * Optional entries, declared with @c capabilities(); an undeclared entry leaves
 * its C slot
 * @c NULL, which changes SDK behavior: without @c cap_realloc the SDK
 * reallocates with alloc + copy + free, and without @c cap_buf_grow a request
 * to grow a buffer fails with
 * @c PUBNUB_ERR_BUFFER_TOO_SMALL.
 *
 * Entries are never called from interrupt context and may block, but must not
 * call PubNub functions.
 *
 * Errors: a throw from @c alloc or @c realloc becomes @c nullptr, from @c
 * buf_acquire an empty buffer, from @c buf_grow a failure; a throw from @c free
 * or @c buf_release is swallowed (the memory leaks).
 */
class Allocator {
  public:
    /** Optional C entries this allocator implements (bit flags for @c capabilities()). */
    enum Capability : unsigned {
        /** @c realloc() (C @c realloc). */
        cap_realloc = 1U << 0U,
        /** @c buf_grow() (C @c buf_grow). */
        cap_buf_grow = 1U << 1U
    };

    virtual ~Allocator() = default;

    /**
     * @brief Optional entries implemented by this allocator.
     *
     * Read once when a @c Client is created; must return the same value for the allocator's life.
     */
    virtual unsigned capabilities() const noexcept
    {
        return 0U;
    }

    /**
     * @brief Allocates @p size bytes aligned to @p align (C @c alloc).
     *
     * @p align is a power of two, or 0 / 1, which mean "suitably aligned for any fundamental type"
     * (at least @c alignof(std::max_align_t)).
     * @return A block aligned to @p align, or @c nullptr (never a less-aligned block).
     */
    virtual void* alloc(std::size_t size, std::size_t align) = 0;

    /**
     * @brief Resizes @p ptr from @p old_size to @p new_size bytes (C @c realloc); needs
     *        @c cap_realloc.
     *
     * @return The (possibly moved) block, or @c nullptr on failure (then @p ptr stays valid).
     *         The base version returns @c nullptr.
     */
    virtual void* realloc(void*       ptr,
                          std::size_t old_size,
                          std::size_t new_size,
                          std::size_t align)
    {
        (void)ptr;
        (void)old_size;
        (void)new_size;
        (void)align;
        return nullptr;
    }

    /** @brief Frees @p ptr from @c alloc or @c realloc (C @c free); never called with @c nullptr. */
    virtual void free(void* ptr) = 0;

    /**
     * @brief Returns a buffer for @p purpose (C @c buf_acquire).
     *
     * On success @c data is non-null, @c len is 0 and @c cap is the capacity. On failure @c data
     * is @c nullptr and @c cap is 0. @c purpose must be set to @p purpose.
     */
    virtual Buffer buf_acquire(BufferPurpose purpose) = 0;

    /** @brief Releases a buffer from @c buf_acquire (C @c buf_release); reset its fields. */
    virtual void buf_release(Buffer& buf) = 0;

    /**
     * @brief Grows @p buf to at least @p new_cap bytes, updating it (C @c buf_grow); needs
     *        @c cap_buf_grow.
     *
     * @return @c true on success. The base version returns @c false.
     */
    virtual bool buf_grow(Buffer& buf, std::size_t new_cap)
    {
        (void)buf;
        (void)new_cap;
        return false;
    }

  protected:
    Allocator()                            = default;
    Allocator(const Allocator&)            = default;
    Allocator& operator=(const Allocator&) = default;
};

} // namespace pubnub

#endif /* PUBNUB_CPP_PROVIDERS_ALLOCATOR_HPP */
