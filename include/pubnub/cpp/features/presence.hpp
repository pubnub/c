/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file features/presence.hpp
 * @brief Presence queries and state: @c Client::here_now, @c where_now, @c set_state and
 *        @c get_state with their options and owning results (@c PUBNUB_ENABLE_PRESENCE).
 *
 * @c presence.h has no public heartbeat call (heartbeats are driven internally by subscribe),
 * so none is wrapped.
 *
 * Every result is an owning value copied out of the C future before it is released: strings
 * become @c std::string and every JSON state becomes an owning @c Json, so a result has no tie to
 * the @c Client or the request slot and may outlive both.
 *
 * Lifetime of accessors: an accessor that returns a reference (@c state(), @c name(),
 * @c uuid() and the like) refers into the object it was called on, so it is valid while that
 * object lives. The accessors that reach a sub-object (@c channel(), @c channels(),
 * @c occupant(), @c occupants()) come in two forms: on an lvalue or const object they return a
 * const reference; on an rvalue they return the element by value (moved out), so a chained call
 * on a temporary result and a range-for over the @c channels() of a temporary never dangle. Bind
 * a result to a name before keeping a reference from a leaf accessor.
 *
 * Like the C accessors, a result is built from whatever the reply holds: a successful reply whose
 * body lacks the expected members yields an empty result (zero counts, no channels), not an
 * error. A reply the SDK reports as a failure arrives as an error through @c await() / @c then().
 */

#ifndef PUBNUB_CPP_FEATURES_PRESENCE_HPP
#define PUBNUB_CPP_FEATURES_PRESENCE_HPP

#include "pubnub/config.h"

#if PUBNUB_ENABLE_PRESENCE

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "pubnub/error.h"
#include "pubnub/features/presence.h"
#include "pubnub/future.h"
#include "pubnub/providers/serialization.h"

#include "pubnub/cpp/client.hpp"
#include "pubnub/cpp/detail/callback_store.hpp"
#include "pubnub/cpp/detail/json_copy.hpp"
#include "pubnub/cpp/detail/payload.hpp"
#include "pubnub/cpp/future.hpp"
#include "pubnub/cpp/json.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/**
 * @brief Mirror of @c pubnub_here_now_opts_t with the same defaults
 *        (@c PUBNUB_HERE_NOW_OPTS_INIT: UUIDs included, state excluded).
 *
 * Borrowed for the @c Client::here_now call only. @c channels and @c
 * channel_groups are comma-separated lists; at least one must be non-empty. The
 * C layer reads both as C strings, so a non-empty view must be NUL-terminated
 * and text after an embedded NUL is ignored; a null view is "not set" and a
 * non-null empty view is an empty list.
 *
 * Threading: a plain value; use it from one thread at a time.
 */
struct HereNowOptions {
    /** Comma-separated channel names. */
    StringView channels;
    /** Comma-separated channel-group names. */
    StringView channel_groups;
    /** Include the occupant UUIDs (sends @c disable_uuids=1 when false). */
    bool include_uuids = true;
    /** Include per-occupant state objects. */
    bool include_state = false;
    /** Occupants per channel to return; 0 is the server default (100); clamped to 1000. */
    std::uint32_t limit = 0;
    /** Zero-based index of the first occupant to return. */
    std::uint32_t offset = 0;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::where_now.
 *
 * Borrowed for the call only. A null @c uuid selects the context's own user id;
 * a non-null empty view is forwarded as an empty uuid (the same as passing @c
 * "" to C). The view must be NUL-terminated when non-empty.
 */
struct WhereNowOptions {
    /** User id to look up; null selects the context's own. */
    StringView uuid;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::set_state.
 *
 * Borrowed for the call only. At least one of @c channels / @c channel_groups
 * must be non-empty and exactly one of @c state (raw JSON object text,
 * length-counted: it may contain NUL bytes; a non-null empty view is forwarded
 * as an empty state) and @c state_value (a @c Json converted for the call) must
 * be set. The state is always set for the context's own user id.
 */
struct SetStateOptions {
    /** Comma-separated channel names (NUL-terminated when non-empty). */
    StringView channels;
    /** Comma-separated channel-group names (NUL-terminated when non-empty). */
    StringView channel_groups;
    /** Raw JSON text of the state object; mutually exclusive with @c state_value. */
    StringView state;
    /** State as a @c Json value; mutually exclusive with @c state. Borrowed for the call. */
    const Json* state_value = nullptr;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::get_state.
 *
 * Borrowed for the call only. At least one of @c channels / @c channel_groups
 * must be non-empty. A null @c uuid selects the context's own user id.
 */
struct GetStateOptions {
    /** Comma-separated channel names (NUL-terminated when non-empty). */
    StringView channels;
    /** Comma-separated channel-group names (NUL-terminated when non-empty). */
    StringView channel_groups;
    /** User id to query; null selects the context's own. */
    StringView uuid;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief One occupant of a channel in a here-now reply.
 *
 * Owning value. @c uuid is empty when the reply carried no usable uuid (for
 * example when UUIDs were not requested). @c state is the occupant's state as
 * an owning @c Json; @c has_state tells a missing state from a JSON null. The C
 * layer re-serializes occupant state into a bounded buffer and drops a state
 * larger than 4096 bytes serialized; such an occupant reads as having no state.
 */
class HereNowOccupant {
  public:
    HereNowOccupant() = default;

    HereNowOccupant(std::string uuid, bool has_state, Json state)
        : uuid_(std::move(uuid)), has_state_(has_state), state_(std::move(state))
    {
    }

    /** Occupant user id. */
    const std::string& uuid() const noexcept
    {
        return uuid_;
    }

    /**
     * True when the reply carried a state for this occupant and it was copied. A state the
     * provider cannot parse again (or that nests past @c kJsonMaxDepth) reads as missing, never
     * as a JSON null; a state that is JSON @c null gives true with a null @c state().
     */
    bool has_state() const noexcept
    {
        return has_state_;
    }

    /** Occupant state; null @c Json when @c has_state() is false. */
    const Json& state() const noexcept
    {
        return state_;
    }

  private:
    std::string uuid_;
    bool        has_state_ = false;
    Json        state_;
};

/** One channel of a here-now reply with its occupancy and the occupants listed in this page. */
class HereNowChannel {
  public:
    HereNowChannel() = default;

    HereNowChannel(std::string                  name,
                   std::uint32_t                occupancy,
                   std::vector<HereNowOccupant> occupants)
        : name_(std::move(name)), occupancy_(occupancy),
          occupants_(std::move(occupants))
    {
    }

    /** Channel name; empty for the single-channel reply shape, which does not name the channel. */
    const std::string& name() const noexcept
    {
        return name_;
    }

    /** Occupancy the server reported (may exceed @c occupant_count() when paginated). */
    std::uint32_t occupancy() const noexcept
    {
        return occupancy_;
    }

    /** Number of occupants listed in this reply. */
    std::size_t occupant_count() const noexcept
    {
        return occupants_.size();
    }

    /** Occupant at @p index; an empty occupant when out of range (as the C accessor's zeros). */
    const HereNowOccupant& occupant(std::size_t index) const& noexcept
    {
        return index < occupants_.size() ? occupants_[index] : empty_occupant();
    }

    /** Rvalue form: the occupant by value, so it does not dangle on a temporary. */
    HereNowOccupant occupant(std::size_t index) &&
    {
        return index < occupants_.size() ? std::move(occupants_[index])
                                         : HereNowOccupant();
    }

    /** All occupants listed in this reply. */
    const std::vector<HereNowOccupant>& occupants() const& noexcept
    {
        return occupants_;
    }

    /** Rvalue form: the vector by value, so a range-for over a temporary is safe. */
    std::vector<HereNowOccupant> occupants() &&
    {
        return std::move(occupants_);
    }

  private:
    static const HereNowOccupant& empty_occupant() noexcept
    {
        static const HereNowOccupant instance;
        return instance;
    }

    std::string                  name_;
    std::uint32_t                occupancy_ = 0;
    std::vector<HereNowOccupant> occupants_;
};

/** Result of @c Client::here_now: totals across the queried channels plus the listed channels. */
class HereNowResult {
  public:
    HereNowResult() = default;

    HereNowResult(std::uint32_t               total_occupancy,
                  std::uint32_t               total_channels,
                  std::vector<HereNowChannel> channels)
        : total_occupancy_(total_occupancy), total_channels_(total_channels),
          channels_(std::move(channels))
    {
    }

    /** Total occupancy across all channels. */
    std::uint32_t total_occupancy() const noexcept
    {
        return total_occupancy_;
    }

    /** Total number of channels the server reported. */
    std::uint32_t total_channels() const noexcept
    {
        return total_channels_;
    }

    /** Number of channels with detail in this reply. */
    std::size_t channel_count() const noexcept
    {
        return channels_.size();
    }

    /** Channel at @p index; an empty channel when out of range. */
    const HereNowChannel& channel(std::size_t index) const& noexcept
    {
        return index < channels_.size() ? channels_[index] : empty_channel();
    }

    /** Rvalue form: the channel by value, so it does not dangle on a temporary. */
    HereNowChannel channel(std::size_t index) &&
    {
        return index < channels_.size() ? std::move(channels_[index])
                                        : HereNowChannel();
    }

    /** All channels with detail in this reply. */
    const std::vector<HereNowChannel>& channels() const& noexcept
    {
        return channels_;
    }

    /** Rvalue form: the vector by value, so a range-for over a temporary is safe. */
    std::vector<HereNowChannel> channels() &&
    {
        return std::move(channels_);
    }

  private:
    static const HereNowChannel& empty_channel() noexcept
    {
        static const HereNowChannel instance;
        return instance;
    }

    std::uint32_t               total_occupancy_ = 0;
    std::uint32_t               total_channels_  = 0;
    std::vector<HereNowChannel> channels_;
};

/** Result of @c Client::where_now: the channels the user is present on. */
class WhereNowResult {
  public:
    WhereNowResult() = default;

    explicit WhereNowResult(std::vector<std::string> channels)
        : channels_(std::move(channels))
    {
    }

    /** Number of channels. */
    std::size_t channel_count() const noexcept
    {
        return channels_.size();
    }

    /** Channel name at @p index; empty when out of range or when the entry was no string. */
    const std::string& channel(std::size_t index) const& noexcept
    {
        static const std::string empty;
        return index < channels_.size() ? channels_[index] : empty;
    }

    /** Rvalue form: the name by value, so it does not dangle on a temporary. */
    std::string channel(std::size_t index) &&
    {
        return index < channels_.size() ? std::move(channels_[index])
                                        : std::string();
    }

    /** All channel names. */
    const std::vector<std::string>& channels() const& noexcept
    {
        return channels_;
    }

    /** Rvalue form: the vector by value, so a range-for over a temporary is safe. */
    std::vector<std::string> channels() &&
    {
        return std::move(channels_);
    }

  private:
    std::vector<std::string> channels_;
};

/** Result of @c Client::set_state: the state the server confirmed. */
class SetStateResult {
  public:
    SetStateResult() = default;

    SetStateResult(bool has_state, Json state)
        : has_state_(has_state), state_(std::move(state))
    {
    }

    /** True when the server echoed a state object. */
    bool has_state() const noexcept
    {
        return has_state_;
    }

    /** The echoed state; null @c Json when @c has_state() is false. */
    const Json& state() const noexcept
    {
        return state_;
    }

  private:
    bool has_state_ = false;
    Json state_;
};

/** One channel entry of a get-state reply. */
class GetStateChannel {
  public:
    GetStateChannel() = default;

    GetStateChannel(std::string name, bool has_state, Json state)
        : name_(std::move(name)), has_state_(has_state), state_(std::move(state))
    {
    }

    /** Channel name. */
    const std::string& name() const noexcept
    {
        return name_;
    }

    /** True when a state is set for this channel. */
    bool has_state() const noexcept
    {
        return has_state_;
    }

    /** The state object; null @c Json when @c has_state() is false. */
    const Json& state() const noexcept
    {
        return state_;
    }

  private:
    std::string name_;
    bool        has_state_ = false;
    Json        state_;
};

/** Result of @c Client::get_state: one entry per channel with state. */
class GetStateResult {
  public:
    GetStateResult() = default;

    explicit GetStateResult(std::vector<GetStateChannel> channels)
        : channels_(std::move(channels))
    {
    }

    /** Number of channel entries. */
    std::size_t channel_count() const noexcept
    {
        return channels_.size();
    }

    /** Entry at @p index; an empty entry when out of range. */
    const GetStateChannel& channel(std::size_t index) const& noexcept
    {
        return index < channels_.size() ? channels_[index] : empty_channel();
    }

    /** Rvalue form: the entry by value, so it does not dangle on a temporary. */
    GetStateChannel channel(std::size_t index) &&
    {
        return index < channels_.size() ? std::move(channels_[index])
                                        : GetStateChannel();
    }

    /** All channel entries. */
    const std::vector<GetStateChannel>& channels() const& noexcept
    {
        return channels_;
    }

    /** Rvalue form: the vector by value, so a range-for over a temporary is safe. */
    std::vector<GetStateChannel> channels() &&
    {
        return std::move(channels_);
    }

  private:
    static const GetStateChannel& empty_channel() noexcept
    {
        static const GetStateChannel instance;
        return instance;
    }

    std::vector<GetStateChannel> channels_;
};

namespace detail {

/** Extractor for @c Future<HereNowResult>. */
inline HereNowResult extract_here_now_result(pubnub_future_t future)
{
    pubnub_serialization_provider_t* serial = pubnub_serialization(future.ctx);
    const pubnub_here_now_result_t   totals = pubnub_here_now_result(future);

    std::vector<HereNowChannel> channels;
    channels.reserve(totals.channel_count);
    for (std::size_t c = 0; c < totals.channel_count; ++c) {
        const pubnub_here_now_channel_result_t raw =
            pubnub_here_now_result_channel_at(future, c);
        std::vector<HereNowOccupant> occupants;
        occupants.reserve(raw.occupant_count);
        for (std::size_t o = 0; o < raw.occupant_count; ++o) {
            const pubnub_here_now_occupant_result_t occ =
                pubnub_here_now_result_occupant_at(future, c, o);
            // has_state is true only when the state text was parsed and copied: a text the
            // provider cannot parse reads as a missing state, never as a JSON null.
            Json       state;
            const bool has_state = parse_json_text(serial, occ.state, &state);
            occupants.push_back(HereNowOccupant(
                copy_view(occ.uuid), has_state, std::move(state)));
        }
        channels.push_back(HereNowChannel(
            copy_view(raw.name), raw.occupancy, std::move(occupants)));
    }
    return HereNowResult(
        totals.total_occupancy, totals.total_channels, std::move(channels));
}

/** Extractor for @c Future<WhereNowResult>. */
inline WhereNowResult extract_where_now_result(pubnub_future_t future)
{
    const pubnub_where_now_result_t raw = pubnub_where_now_result(future);
    std::vector<std::string>        channels;
    channels.reserve(raw.channel_count);
    for (std::size_t i = 0; i < raw.channel_count; ++i) {
        channels.push_back(copy_view(pubnub_where_now_result_channel_at(future, i)));
    }
    return WhereNowResult(std::move(channels));
}

/** Extractor for @c Future<SetStateResult>. */
inline SetStateResult extract_set_state_result(pubnub_future_t future)
{
    const pubnub_set_state_result_t raw = pubnub_set_state_result(future);
    Json                            state;
    if (!copy_json_node(pubnub_serialization(future.ctx), raw.state, &state)) {
        return SetStateResult();
    }
    return SetStateResult(true, std::move(state));
}

/** Extractor for @c Future<GetStateResult>. */
inline GetStateResult extract_get_state_result(pubnub_future_t future)
{
    pubnub_serialization_provider_t* serial = pubnub_serialization(future.ctx);
    const pubnub_get_state_result_t  raw    = pubnub_get_state_result(future);
    std::vector<GetStateChannel>     channels;
    channels.reserve(raw.channel_count);
    for (std::size_t i = 0; i < raw.channel_count; ++i) {
        const pubnub_get_state_channel_result_t entry =
            pubnub_get_state_result_channel_at(future, i);
        Json       state;
        const bool has_state = copy_json_node(serial, entry.state, &state);
        channels.push_back(GetStateChannel(
            copy_view(entry.channel), has_state, std::move(state)));
    }
    return GetStateResult(std::move(channels));
}

/**
 * True when @p list holds at least one byte before its first NUL, which is exactly the "not
 * NULL and not empty" test the C layer applies to its channel and group lists.
 */
inline bool has_list_text(StringView list) noexcept
{
    const char* text = c_text(list);
    return text != nullptr && text[0] != '\0';
}

} // namespace detail

/**
 * @brief Issues @c pubnub_here_now; see @c Future for completion, release and threading.
 *
 * A failure known before sending comes back as a future that is already complete and takes no
 * request slot: @c PUBNUB_ERR_NOT_INITIALIZED for a moved-from @c Client,
 * @c PUBNUB_ERR_INVALID_ARGUMENT when both @c channels and @c channel_groups are empty or null
 * (the C layer rejects the same), and the errors of the C call itself such as
 * @c PUBNUB_ERR_QUEUE_FULL. Server and transport failures arrive through @c await() / @c then().
 */
inline Future<HereNowResult> Client::here_now(const HereNowOptions& options)
{
    using F = Future<HereNowResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_here_now_result);
    }
    if (!detail::has_list_text(options.channels)
        && !detail::has_list_text(options.channel_groups)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_here_now_result);
    }

    pubnub_here_now_opts_t c = pubnub_here_now_opts_t();
    c.channels               = detail::c_text(options.channels);
    c.channel_groups         = detail::c_text(options.channel_groups);
    c.include_uuids          = options.include_uuids ? 1 : 0;
    c.include_state          = options.include_state ? 1 : 0;
    c.limit                  = options.limit;
    c.offset                 = options.offset;
    c.timeout_ms             = options.timeout_ms;
    return F(pubnub_here_now(ctx_, &c), &detail::extract_here_now_result);
}

/**
 * @brief Issues @c pubnub_where_now; see @c Future for completion, release and threading.
 *
 * A moved-from @c Client returns an already complete future carrying
 * @c PUBNUB_ERR_NOT_INITIALIZED. There is no other local check: the C layer accepts any uuid.
 */
inline Future<WhereNowResult> Client::where_now(const WhereNowOptions& options)
{
    using F = Future<WhereNowResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_where_now_result);
    }
    pubnub_where_now_opts_t c = pubnub_where_now_opts_t();
    c.uuid                    = detail::c_text(options.uuid);
    c.timeout_ms              = options.timeout_ms;
    return F(pubnub_where_now(ctx_, &c), &detail::extract_where_now_result);
}

/**
 * @brief Issues @c pubnub_set_state; see @c Future for completion, release and threading.
 *
 * A failure known before sending comes back as a future that is already complete and takes no
 * request slot: @c PUBNUB_ERR_NOT_INITIALIZED for a moved-from @c Client,
 * @c PUBNUB_ERR_INVALID_ARGUMENT when neither or both of @c state / @c state_value are set or no
 * channel or group is given (the C layer rejects the same; nothing is converted or sent),
 * @c Json conversion errors, and the errors of the C call itself. Raw @c state text is not
 * parsed (neither here nor in C): invalid JSON reaches the server, which rejects it.
 */
inline Future<SetStateResult> Client::set_state(const SetStateOptions& options)
{
    using F = Future<SetStateResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_set_state_result);
    }
    if (options.state.is_null() == (options.state_value == nullptr)
        || (!detail::has_list_text(options.channels)
            && !detail::has_list_text(options.channel_groups))) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_set_state_result);
    }

    Result<detail::JsonTree> tree =
        detail::optional_tree(options.state_value, pubnub_serialization(ctx_));
    if (!tree.ok()) {
        return F::failed(tree.error().code(), &detail::extract_set_state_result);
    }

    pubnub_set_state_opts_t c = pubnub_set_state_opts_t();
    c.channels                = detail::c_text(options.channels);
    c.channel_groups          = detail::c_text(options.channel_groups);
    c.state                   = detail::c_text(options.state);
    c.state_len               = options.state.size();
    c.state_value             = tree.value().get();
    c.timeout_ms              = options.timeout_ms;

    // The tree is borrowed by pubnub_set_state and destroyed by its guard after it returns.
    return F(pubnub_set_state(ctx_, &c), &detail::extract_set_state_result);
}

/**
 * @brief Issues @c pubnub_get_state; see @c Future for completion, release and threading.
 *
 * A failure known before sending comes back as a future that is already complete and takes no
 * request slot: @c PUBNUB_ERR_NOT_INITIALIZED for a moved-from @c Client,
 * @c PUBNUB_ERR_INVALID_ARGUMENT when both @c channels and @c channel_groups are empty or null
 * (the C layer rejects the same), and the errors of the C call itself.
 */
inline Future<GetStateResult> Client::get_state(const GetStateOptions& options)
{
    using F = Future<GetStateResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_get_state_result);
    }
    if (!detail::has_list_text(options.channels)
        && !detail::has_list_text(options.channel_groups)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_get_state_result);
    }

    pubnub_get_state_opts_t c = pubnub_get_state_opts_t();
    c.channels                = detail::c_text(options.channels);
    c.channel_groups          = detail::c_text(options.channel_groups);
    c.uuid                    = detail::c_text(options.uuid);
    c.timeout_ms              = options.timeout_ms;
    return F(pubnub_get_state(ctx_, &c), &detail::extract_get_state_result);
}

} // namespace pubnub

#endif /* PUBNUB_ENABLE_PRESENCE */

#endif /* PUBNUB_CPP_FEATURES_PRESENCE_HPP */
