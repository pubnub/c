/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file features/channel_groups.hpp
 * @brief Channel groups: @c Client::channel_group_add_channels, @c
 * channel_group_remove_channels,
 *        @c channel_group_list_channels and @c channel_group_remove with their
 * options and owning results (@c PUBNUB_ENABLE_CHANNEL_GROUPS).
 *
 * Every result is an owning value copied out of the C future before it is
 * released, so it has no tie to the @c Client or the request slot and may
 * outlive both. The add, remove-channels and remove-group calls have no C
 * result accessor: success carries no data and their results are empty classes.
 *
 * Like the C accessors, the list result is built from whatever the reply holds:
 * a 200 reply without a @c payload.channels array reads as zero channels, and
 * an entry that is no string reads as an empty name (it still counts). Server
 * failures arrive as errors through @c await() /
 * @c then().
 *
 * Accessor lifetime follows the rule of the presence header: @c channel() / @c
 * channels() return a const reference on an lvalue and the element by value on
 * an rvalue. A @c const rvalue (for example a function returning @c const
 * ChannelGroupListResult, or @c std::move of a const object) binds the lvalue
 * form, so a reference taken from it dangles once that temporary ends; copy the
 * result out of a const temporary first.
 *
 * Moved-from @c Client: @c PUBNUB_ERR_NOT_INITIALIZED is reported before the
 * arguments are checked, so it wins over @c PUBNUB_ERR_INVALID_ARGUMENT.
 */

#ifndef PUBNUB_CPP_FEATURES_CHANNEL_GROUPS_HPP
#define PUBNUB_CPP_FEATURES_CHANNEL_GROUPS_HPP

#include "pubnub/config.h"

#if PUBNUB_ENABLE_CHANNEL_GROUPS

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "pubnub/error.h"
#include "pubnub/features/channel_groups.h"
#include "pubnub/future.h"

#include "pubnub/cpp/client.hpp"
#include "pubnub/cpp/detail/callback_store.hpp"
#include "pubnub/cpp/future.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/**
 * @brief Options of @c Client::channel_group_add_channels (mirror of
 *        @c pubnub_channel_group_add_opts_t).
 *
 * Borrowed for the call only; the C side copies what it keeps. The C layer
 * reads every string as a C string, so a non-empty view must be NUL-terminated
 * and text after an embedded NUL is ignored. Both strings are required and
 * non-empty.
 */
struct ChannelGroupAddOptions {
    /** Channel group to add to. */
    StringView channel_group;
    /** Comma-separated channel names to add, for example "ch1,ch2". */
    StringView channels;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::channel_group_remove_channels (mirror of
 *        @c pubnub_channel_group_remove_opts_t).
 *
 * Borrowed for the call only; strings follow the rules of @c ChannelGroupAddOptions.
 */
struct ChannelGroupRemoveOptions {
    /** Channel group to remove from. */
    StringView channel_group;
    /** Comma-separated channel names to remove. */
    StringView channels;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::channel_group_list_channels (mirror of
 *        @c pubnub_channel_group_list_opts_t).
 *
 * Borrowed for the call only; @c channel_group is required and non-empty.
 */
struct ChannelGroupListOptions {
    /** Channel group to list. */
    StringView channel_group;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::channel_group_remove (mirror of
 *        @c pubnub_channel_group_remove_group_opts_t).
 *
 * Borrowed for the call only; @c channel_group is required and non-empty.
 */
struct ChannelGroupRemoveGroupOptions {
    /** Channel group to delete. */
    StringView channel_group;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** Result of @c Client::channel_group_add_channels. The C API has no result accessor. */
class ChannelGroupAddResult {};

/** Result of @c Client::channel_group_remove_channels. The C API has no result accessor. */
class ChannelGroupRemoveResult {};

/** Result of @c Client::channel_group_remove. The C API has no result accessor. */
class ChannelGroupRemoveGroupResult {};

/** Result of @c Client::channel_group_list_channels: the channels of the group. */
class ChannelGroupListResult {
  public:
    /** An empty list (zero channels). */
    ChannelGroupListResult() = default;

    /** A list holding @p channels, in order; built by the wrapper from the C accessors. */
    explicit ChannelGroupListResult(std::vector<std::string> channels)
        : channels_(std::move(channels))
    {
    }

    /** Number of channels (entries that are no string count and read as empty names). */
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

namespace detail {

/** Extractor for @c Future<ChannelGroupAddResult>: there is nothing to copy. */
inline ChannelGroupAddResult extract_channel_group_add_result(pubnub_future_t)
{
    return ChannelGroupAddResult();
}

/** Extractor for @c Future<ChannelGroupRemoveResult>: there is nothing to copy. */
inline ChannelGroupRemoveResult extract_channel_group_remove_result(pubnub_future_t)
{
    return ChannelGroupRemoveResult();
}

/** Extractor for @c Future<ChannelGroupRemoveGroupResult>: there is nothing to copy. */
inline ChannelGroupRemoveGroupResult extract_channel_group_remove_group_result(pubnub_future_t)
{
    return ChannelGroupRemoveGroupResult();
}

/** Extractor for @c Future<ChannelGroupListResult>; copies every name before the release. */
inline ChannelGroupListResult extract_channel_group_list_result(pubnub_future_t future)
{
    const pubnub_channel_group_list_result_t raw =
        pubnub_channel_group_list_result(future);
    std::vector<std::string> channels;
    channels.reserve(raw.count);
    for (std::size_t i = 0; i < raw.count; ++i) {
        channels.push_back(
            copy_view(pubnub_channel_group_list_result_channel_at(future, i)));
    }
    return ChannelGroupListResult(std::move(channels));
}

} // namespace detail

/**
 * @brief Issues @c pubnub_channel_group_add_channels; see @c Future for completion, release and
 *        threading.
 *
 * A failure known before sending comes back as a future that is already complete and takes no
 * request slot: @c PUBNUB_ERR_NOT_INITIALIZED for a moved-from @c Client and
 * @c PUBNUB_ERR_INVALID_ARGUMENT when @c channel_group or @c channels is null or empty (the C layer
 * rejects the same, see @c channel_groups_dispatch in channel_groups_api.c), and the errors of the
 * C call itself such as @c PUBNUB_ERR_QUEUE_FULL.
 */
inline Future<ChannelGroupAddResult>
Client::channel_group_add_channels(const ChannelGroupAddOptions& options)
{
    using F = Future<ChannelGroupAddResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_channel_group_add_result);
    }
    if (!detail::has_c_text(options.channel_group)
        || !detail::has_c_text(options.channels)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_channel_group_add_result);
    }

    pubnub_channel_group_add_opts_t c = pubnub_channel_group_add_opts_t();
    c.channel_group                   = detail::c_text(options.channel_group);
    c.channels                        = detail::c_text(options.channels);
    c.timeout_ms                      = options.timeout_ms;
    return F(pubnub_channel_group_add_channels(ctx_, &c),
             &detail::extract_channel_group_add_result);
}

/**
 * @brief Issues @c pubnub_channel_group_remove_channels; see @c Future for completion, release
 *        and threading.
 *
 * Failures known before sending are the same as for @c channel_group_add_channels.
 */
inline Future<ChannelGroupRemoveResult>
Client::channel_group_remove_channels(const ChannelGroupRemoveOptions& options)
{
    using F = Future<ChannelGroupRemoveResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_channel_group_remove_result);
    }
    if (!detail::has_c_text(options.channel_group)
        || !detail::has_c_text(options.channels)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_channel_group_remove_result);
    }

    pubnub_channel_group_remove_opts_t c = pubnub_channel_group_remove_opts_t();
    c.channel_group = detail::c_text(options.channel_group);
    c.channels      = detail::c_text(options.channels);
    c.timeout_ms    = options.timeout_ms;
    return F(pubnub_channel_group_remove_channels(ctx_, &c),
             &detail::extract_channel_group_remove_result);
}

/**
 * @brief Issues @c pubnub_channel_group_list_channels; see @c Future for completion, release and
 *        threading.
 *
 * A moved-from @c Client returns an already complete future carrying
 * @c PUBNUB_ERR_NOT_INITIALIZED and a null or empty @c channel_group gives
 * @c PUBNUB_ERR_INVALID_ARGUMENT (the C layer rejects the same); neither takes a request slot.
 */
inline Future<ChannelGroupListResult>
Client::channel_group_list_channels(const ChannelGroupListOptions& options)
{
    using F = Future<ChannelGroupListResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_channel_group_list_result);
    }
    if (!detail::has_c_text(options.channel_group)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_channel_group_list_result);
    }

    pubnub_channel_group_list_opts_t c = pubnub_channel_group_list_opts_t();
    c.channel_group                    = detail::c_text(options.channel_group);
    c.timeout_ms                       = options.timeout_ms;
    return F(pubnub_channel_group_list_channels(ctx_, &c),
             &detail::extract_channel_group_list_result);
}

/**
 * @brief Issues @c pubnub_channel_group_remove, which deletes the whole group; see @c Future for
 *        completion, release and threading.
 *
 * Failures known before sending are the same as for @c channel_group_list_channels.
 */
inline Future<ChannelGroupRemoveGroupResult>
Client::channel_group_remove(const ChannelGroupRemoveGroupOptions& options)
{
    using F = Future<ChannelGroupRemoveGroupResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_channel_group_remove_group_result);
    }
    if (!detail::has_c_text(options.channel_group)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_channel_group_remove_group_result);
    }

    pubnub_channel_group_remove_group_opts_t c =
        pubnub_channel_group_remove_group_opts_t();
    c.channel_group = detail::c_text(options.channel_group);
    c.timeout_ms    = options.timeout_ms;
    return F(pubnub_channel_group_remove(ctx_, &c),
             &detail::extract_channel_group_remove_group_result);
}

} // namespace pubnub

#endif /* PUBNUB_ENABLE_CHANNEL_GROUPS */

#endif /* PUBNUB_CPP_FEATURES_CHANNEL_GROUPS_HPP */
