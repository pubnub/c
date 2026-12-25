/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file detail/keepalive.hpp
 * @brief Memory a C request keeps reading after the call returned (internal).
 *
 * Most C entry points copy their input before they return. A few composed
 * operations (today only
 * @c pubnub_send_file) keep a borrowed pointer in their per-request state and
 * read it in a later step, on the SDK thread. A @c Keepalive owns a
 * wrapper-made copy of such memory, and its presence on a @c Future also marks
 * the request as composed (a dropped @c Future cancels the request and waits,
 * see @c Future). The @c Future owns the @c Keepalive until the request reaches
 * a terminal state; @c then() passes it to the callable's block.
 *
 * A composed request publishes the C readiness gate (and the @c pubnub_async
 * completion) with its last step only (@c multi_step, core @c
 * pn_request_finish_multi_step), so @c pubnub_future_is_ready already means
 * "the whole chain is over" and @c settled() defaults to it.
 */

#ifndef PUBNUB_CPP_DETAIL_KEEPALIVE_HPP
#define PUBNUB_CPP_DETAIL_KEEPALIVE_HPP

#include <atomic>
#include <cstddef>
#include <memory>

#include "pubnub/future.h"

namespace pubnub {
namespace detail {

/** Polymorphic owner; the derived class holds the memory. Deleted through this base. */
class Keepalive {
  public:
    Keepalive(const Keepalive&)            = delete;
    Keepalive& operator=(const Keepalive&) = delete;

    virtual ~Keepalive() = default;

    /**
     * True when the request behind @p future is over for good, so nothing reads
     * the memory any more.
     */
    virtual bool settled(pubnub_future_t future) const noexcept
    {
        return pubnub_future_is_ready(future);
    }

  protected:
    Keepalive() = default;

  private:
    friend void        park(std::unique_ptr<Keepalive> keepalive) noexcept;
    friend std::size_t parked_count() noexcept;

    Keepalive* parked_next_ = nullptr;
};

/** Head of the parked list (a function-local static, so it is reachable until exit). */
inline std::atomic<Keepalive*>& parked_head() noexcept
{
    static std::atomic<Keepalive*> head(nullptr);
    return head;
}

/**
 * @brief Gives up ownership of @p keepalive on purpose, for good (last resort).
 *
 * Used only when the memory may still be read and the caller cannot wait for
 * the request: on the SDK thread inside a wrapper callable the thread that
 * would service the cancellation is the caller itself. A leak is safer there
 * than a use after free. The object stays reachable from a static list, so leak
 * checkers do not report it.
 */
inline void park(std::unique_ptr<Keepalive> keepalive) noexcept
{
    Keepalive* raw = keepalive.release();
    if (raw == nullptr) {
        return;
    }
    Keepalive* head = parked_head().load();
    do {
        raw->parked_next_ = head;
    } while (!parked_head().compare_exchange_weak(head, raw));
}

/** Number of parked objects (for tests). */
inline std::size_t parked_count() noexcept
{
    std::size_t count = 0;
    for (const Keepalive* k = parked_head().load(); k != nullptr;
         k                  = k->parked_next_) {
        ++count;
    }
    return count;
}

} // namespace detail
} // namespace pubnub

#endif /* PUBNUB_CPP_DETAIL_KEEPALIVE_HPP */
