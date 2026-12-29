/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file features/history.hpp
 * @brief Message history: @c Client::fetch_messages, @c delete_messages and @c message_counts with
 *        their options and owning results (@c PUBNUB_ENABLE_HISTORY).
 *
 * Every result is an owning value copied out of the C future before it is released: strings become
 * @c std::string and every JSON payload (message, meta, actions) becomes an owning @c Json, so a
 * result has no tie to the @c Client or the request slot and may outlive both. Each message is
 * copied right after the C accessor returned it, which matters when a crypto module is configured:
 * the C layer keeps only one decrypted payload alive at a time (and a second one for file info).
 *
 * Cost: file information is read for every entry, so with a crypto module configured each string
 * message costs one extra decrypt attempt (the one @c pubnub_fetch_messages_result_file_at makes
 * to see whether it is an encrypted file message) on top of the payload decryption. Without a
 * module there is no extra work beyond walking the entries.
 *
 * Like the C accessors, a result is built from whatever the reply holds: a successful reply whose
 * body lacks the expected members yields an empty result (no channels, no messages), not an error.
 * A reply the SDK reports as a failure arrives as an error through @c await() / @c then().
 *
 * Accessor lifetime follows the rule of the presence header: sub-object accessors (@c channel(),
 * @c message(), @c messages(), ...) return a const reference on an lvalue and the element by value
 * on an rvalue; leaf getters return const references that are valid while their object lives.
 */

/*
 * Lifetime notes that go with the accessor rule above.
 *
 * A leaf getter taken from a temporary object (for example
 * result.channel(0).message(0).text() on an rvalue chain, where each
 * sub-object accessor returned by value) refers into that temporary and
 * dangles at the end of the full expression: copy the value out in the same
 * expression, or name the object first. A const rvalue (a function returning a
 * const result, or std::move of a const object) binds the lvalue form of the
 * sub-object accessors, with the same consequence.
 *
 * Moved-from Client: PUBNUB_ERR_NOT_INITIALIZED is reported before the
 * arguments are checked, so it wins over PUBNUB_ERR_INVALID_ARGUMENT.
 */

#ifndef PUBNUB_CPP_FEATURES_HISTORY_HPP
#define PUBNUB_CPP_FEATURES_HISTORY_HPP

#include "pubnub/config.h"

#if PUBNUB_ENABLE_HISTORY

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "pubnub/error.h"
#include "pubnub/features/history.h"
#include "pubnub/future.h"
#include "pubnub/providers/serialization.h"
#include "pubnub/types.h"

#include "pubnub/cpp/client.hpp"
#include "pubnub/cpp/detail/callback_store.hpp"
#include "pubnub/cpp/detail/json_copy.hpp"
#include "pubnub/cpp/future.hpp"
#include "pubnub/cpp/json.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/**
 * @brief Mirror of @c pubnub_fetch_messages_opts_t with the same defaults
 *        (@c PUBNUB_FETCH_MESSAGES_OPTS_INIT: UUID and message type included).
 *
 * Borrowed for the @c Client::fetch_messages call only. The C layer reads every
 * string as a C string, so a non-empty view must be NUL-terminated and text
 * after an embedded NUL is ignored; a null view is "not set". @c channels is a
 * comma-separated list and must not be empty. Message actions can be included
 * for a single channel only. @c start / @c end are decimal timetokens; the C
 * layer rejects a malformed one with @c PUBNUB_ERR_INVALID_ARGUMENT after the
 * call started (the future is complete and holds no request slot).
 */
struct FetchMessagesOptions {
    /** Comma-separated channel names; at least one byte. */
    StringView channels;
    /** Timetoken to fetch from (exclusive); null for none. */
    StringView start;
    /** Timetoken to fetch up to (inclusive); null for none. */
    StringView end;
    /** Messages per channel; 0 is the server default. */
    std::uint16_t count = 0;
    /** Oldest first when true. */
    bool reverse = false;
    /** Include message meta. */
    bool include_meta = false;
    /** Include the publisher uuid. */
    bool include_uuid = true;
    /** Include the message type. */
    bool include_message_type = true;
    /** Include the custom message type. */
    bool include_custom_message_type = false;
    /** Include message actions; requires exactly one channel (no comma in @c channels). */
    bool include_message_actions = false;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::delete_messages (mirror of @c pubnub_delete_messages_opts_t).
 *
 * Borrowed for the call only; strings follow the rules of @c FetchMessagesOptions. @c channel is a
 * single channel and must not be empty.
 */
struct DeleteMessagesOptions {
    /** Channel to delete from; at least one byte. */
    StringView channel;
    /** Timetoken to delete from (inclusive); null for none. */
    StringView start;
    /** Timetoken to delete up to (exclusive); null for none. */
    StringView end;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::message_counts (mirror of @c pubnub_message_counts_opts_t).
 *
 * Borrowed for the call only; strings follow the rules of @c FetchMessagesOptions. Exactly one of
 * @c timetoken (one timetoken for every channel) and @c channels_timetokens (comma-separated, one
 * per channel) must be set; a non-null empty view counts as set.
 */
struct MessageCountsOptions {
    /** Comma-separated channel names; at least one byte. */
    StringView channels;
    /** One timetoken for all channels. */
    StringView timetoken;
    /** Comma-separated timetokens, one per channel. */
    StringView channels_timetokens;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief File reference of a history entry that announces a shared file.
 *
 * Owning value. @c present() is false for an entry that is not a file message
 * (the C accessor then returns all-empty views).
 */
class HistoryFile {
  public:
    HistoryFile() = default;

    HistoryFile(std::string id, std::string name, std::string message, bool present)
        : id_(std::move(id)), name_(std::move(name)),
          message_(std::move(message)), present_(present)
    {
    }

    /** True when the entry carried file information. */
    bool present() const noexcept
    {
        return present_;
    }

    /** File id. */
    const std::string& id() const noexcept
    {
        return id_;
    }

    /** File name. */
    const std::string& name() const noexcept
    {
        return name_;
    }

    /** Text the sender attached to the file; empty when none. */
    const std::string& message() const noexcept
    {
        return message_;
    }

  private:
    std::string id_;
    std::string name_;
    std::string message_;
    bool        present_ = false;
};

/**
 * @brief One message of a history reply.
 *
 * Owning value. Payload, meta and actions are owning @c Json; the matching @c has_*() tells a
 * missing member from a JSON null. A member the wrapper cannot copy (nesting past
 * @c kJsonMaxDepth) reads as missing. @c event_type() is @c PUBNUB_EVENT_TYPE_UNKNOWN when the
 * reply carried no message type. @c crypto_result() is @c PUBNUB_ERR_CRYPTO when a crypto module is
 * configured, the payload looked encrypted and could not be decrypted (the payload is then the
 * undecrypted text), @c PUBNUB_OK otherwise.
 */
class HistoryMessage {
  public:
    HistoryMessage() = default;

    /** All members of one entry; see the accessors. */
    struct Parts {
        bool                has_message = false;
        Json                message;
        std::string         timetoken;
        std::string         uuid;
        bool                has_meta = false;
        Json                meta;
        std::string         custom_message_type;
        pubnub_event_type_t event_type    = PUBNUB_EVENT_TYPE_UNKNOWN;
        pubnub_res_t        crypto_result = PUBNUB_OK;
        bool                has_actions   = false;
        Json                actions;
        HistoryFile         file;
    };

    explicit HistoryMessage(Parts parts) : p_(std::move(parts)) {}

    /** True when the entry has a payload. */
    bool has_message() const noexcept
    {
        return p_.has_message;
    }

    /** The message payload; null @c Json when @c has_message() is false. */
    const Json& message() const noexcept
    {
        return p_.message;
    }

    /** Publish timetoken (decimal text); empty when missing. */
    const std::string& timetoken() const noexcept
    {
        return p_.timetoken;
    }

    /** Publisher user id; empty when not requested or missing. */
    const std::string& uuid() const noexcept
    {
        return p_.uuid;
    }

    /** True when the entry carried meta. */
    bool has_meta() const noexcept
    {
        return p_.has_meta;
    }

    /** The meta; null @c Json when @c has_meta() is false. */
    const Json& meta() const noexcept
    {
        return p_.meta;
    }

    /** Custom message type; empty when none. */
    const std::string& custom_message_type() const noexcept
    {
        return p_.custom_message_type;
    }

    /** Message type as the C layer reports it. */
    pubnub_event_type_t event_type() const noexcept
    {
        return p_.event_type;
    }

    /** Decryption outcome, see the class description. */
    pubnub_res_t crypto_result() const noexcept
    {
        return p_.crypto_result;
    }

    /** True when the entry carried an actions object (history-with-actions fetch). */
    bool has_actions() const noexcept
    {
        return p_.has_actions;
    }

    /** The actions object keyed by action type; null @c Json when @c has_actions() is false. */
    const Json& actions() const noexcept
    {
        return p_.actions;
    }

    /** File reference; @c present() is false when the entry is not a file message. */
    const HistoryFile& file() const& noexcept
    {
        return p_.file;
    }

    /** Rvalue form: the file by value, so it does not dangle on a temporary. */
    HistoryFile file() &&
    {
        return std::move(p_.file);
    }

  private:
    Parts p_;
};

/** One channel of a fetch-messages reply with the messages listed for it. */
class FetchMessagesChannel {
  public:
    FetchMessagesChannel() = default;

    FetchMessagesChannel(std::string name, std::vector<HistoryMessage> messages)
        : name_(std::move(name)), messages_(std::move(messages))
    {
    }

    /** Channel name. */
    const std::string& name() const noexcept
    {
        return name_;
    }

    /** Number of messages listed for this channel. */
    std::size_t message_count() const noexcept
    {
        return messages_.size();
    }

    /** Message at @p index; an empty message when out of range. */
    const HistoryMessage& message(std::size_t index) const& noexcept
    {
        return index < messages_.size() ? messages_[index] : empty_message();
    }

    /** Rvalue form: the message by value, so it does not dangle on a temporary. */
    HistoryMessage message(std::size_t index) &&
    {
        return index < messages_.size() ? std::move(messages_[index])
                                        : HistoryMessage();
    }

    /** File reference of the message at @p index; not present when out of range. */
    const HistoryFile& file(std::size_t index) const& noexcept
    {
        return message(index).file();
    }

    /** Rvalue form: the file by value, so it does not dangle on a temporary. */
    HistoryFile file(std::size_t index) &&
    {
        return std::move(*this).message(index).file();
    }

    /** All messages listed for this channel. */
    const std::vector<HistoryMessage>& messages() const& noexcept
    {
        return messages_;
    }

    /** Rvalue form: the vector by value, so a range-for over a temporary is safe. */
    std::vector<HistoryMessage> messages() &&
    {
        return std::move(messages_);
    }

  private:
    static const HistoryMessage& empty_message() noexcept
    {
        static const HistoryMessage instance;
        return instance;
    }

    std::string                 name_;
    std::vector<HistoryMessage> messages_;
};

/**
 * @brief Result of @c Client::fetch_messages.
 *
 * @c next() is the continuation timetoken of the reply's @c more block; empty
 * when the server sent none (no further page).
 */
class FetchMessagesResult {
  public:
    FetchMessagesResult() = default;

    FetchMessagesResult(std::string next, std::vector<FetchMessagesChannel> channels)
        : next_(std::move(next)), channels_(std::move(channels))
    {
    }

    /** Timetoken to pass as @c start of the next page; empty when there is none. */
    const std::string& next() const noexcept
    {
        return next_;
    }

    /** Number of channels in the reply. */
    std::size_t channel_count() const noexcept
    {
        return channels_.size();
    }

    /** Channel at @p index; an empty channel when out of range. */
    const FetchMessagesChannel& channel(std::size_t index) const& noexcept
    {
        return index < channels_.size() ? channels_[index] : empty_channel();
    }

    /** Rvalue form: the channel by value, so it does not dangle on a temporary. */
    FetchMessagesChannel channel(std::size_t index) &&
    {
        return index < channels_.size() ? std::move(channels_[index])
                                        : FetchMessagesChannel();
    }

    /** All channels in the reply, in reply order. */
    const std::vector<FetchMessagesChannel>& channels() const& noexcept
    {
        return channels_;
    }

    /** Rvalue form: the vector by value, so a range-for over a temporary is safe. */
    std::vector<FetchMessagesChannel> channels() &&
    {
        return std::move(channels_);
    }

  private:
    static const FetchMessagesChannel& empty_channel() noexcept
    {
        static const FetchMessagesChannel instance;
        return instance;
    }

    std::string                       next_;
    std::vector<FetchMessagesChannel> channels_;
};

/**
 * @brief Result of @c Client::delete_messages.
 *
 * The C API has no result accessor for a delete: success carries no data.
 */
class DeleteMessagesResult {};

/** One channel entry of a message-counts reply. */
class MessageCountsChannel {
  public:
    MessageCountsChannel() = default;

    MessageCountsChannel(std::string name, std::uint32_t count)
        : name_(std::move(name)), count_(count)
    {
    }

    /** Channel name. */
    const std::string& name() const noexcept
    {
        return name_;
    }

    /** Messages after the requested timetoken; 0 when the reply held no usable number. */
    std::uint32_t count() const noexcept
    {
        return count_;
    }

  private:
    std::string   name_;
    std::uint32_t count_ = 0;
};

/** Result of @c Client::message_counts: one entry per channel in reply order. */
class MessageCountsResult {
  public:
    MessageCountsResult() = default;

    explicit MessageCountsResult(std::vector<MessageCountsChannel> channels)
        : channels_(std::move(channels))
    {
    }

    /** Number of channel entries. */
    std::size_t channel_count() const noexcept
    {
        return channels_.size();
    }

    /** Entry at @p index; an empty entry when out of range. */
    const MessageCountsChannel& channel(std::size_t index) const& noexcept
    {
        return index < channels_.size() ? channels_[index] : empty_channel();
    }

    /** Rvalue form: the entry by value, so it does not dangle on a temporary. */
    MessageCountsChannel channel(std::size_t index) &&
    {
        return index < channels_.size() ? std::move(channels_[index])
                                        : MessageCountsChannel();
    }

    /** All channel entries. */
    const std::vector<MessageCountsChannel>& channels() const& noexcept
    {
        return channels_;
    }

    /** Rvalue form: the vector by value, so a range-for over a temporary is safe. */
    std::vector<MessageCountsChannel> channels() &&
    {
        return std::move(channels_);
    }

  private:
    static const MessageCountsChannel& empty_channel() noexcept
    {
        static const MessageCountsChannel instance;
        return instance;
    }

    std::vector<MessageCountsChannel> channels_;
};

namespace detail {

/** Extractor for @c Future<FetchMessagesResult>; copies every message before the next accessor. */
inline FetchMessagesResult extract_fetch_messages_result(pubnub_future_t future)
{
    pubnub_serialization_provider_t* serial = pubnub_serialization(future.ctx);
    const pubnub_fetch_messages_result_t page =
        pubnub_fetch_messages_result(future);

    std::vector<FetchMessagesChannel> channels;
    channels.reserve(page.channel_count);
    for (std::size_t c = 0; c < page.channel_count; ++c) {
        const pubnub_fetch_messages_channel_result_t chan =
            pubnub_fetch_messages_result_channel_at(future, c);
        std::vector<HistoryMessage> messages;
        messages.reserve(chan.message_count);
        for (std::size_t m = 0; m < chan.message_count; ++m) {
            // The decrypted payload behind raw.message lives only until the next accessor call.
            const pubnub_history_message_result_t raw =
                pubnub_fetch_messages_result_message_at(future, c, m);
            HistoryMessage::Parts parts;
            parts.has_message = copy_json_node(serial, raw.message, &parts.message);
            parts.timetoken = copy_view(raw.timetoken);
            parts.uuid      = copy_view(raw.uuid);
            parts.has_meta  = copy_json_node(serial, raw.meta, &parts.meta);
            parts.custom_message_type = copy_view(raw.custom_message_type);
            parts.event_type          = raw.event_type;
            parts.crypto_result       = raw.crypto_result;

            const pubnub_history_file_result_t file =
                pubnub_fetch_messages_result_file_at(future, c, m);
            parts.file = HistoryFile(copy_view(file.id),
                                     copy_view(file.name),
                                     copy_view(file.message),
                                     file.id.ptr != nullptr || file.name.ptr != nullptr
                                         || file.message.ptr != nullptr);

            parts.has_actions = copy_json_node(
                serial,
                pubnub_fetch_messages_result_actions_at(future, c, m),
                &parts.actions);
            messages.push_back(HistoryMessage(std::move(parts)));
        }
        channels.push_back(
            FetchMessagesChannel(copy_view(chan.name), std::move(messages)));
    }
    return FetchMessagesResult(copy_view(page.next), std::move(channels));
}

/** Extractor for @c Future<DeleteMessagesResult>: there is nothing to copy. */
inline DeleteMessagesResult extract_delete_messages_result(pubnub_future_t)
{
    return DeleteMessagesResult();
}

/** Extractor for @c Future<MessageCountsResult>. */
inline MessageCountsResult extract_message_counts_result(pubnub_future_t future)
{
    const pubnub_message_counts_result_t page =
        pubnub_message_counts_result(future);
    std::vector<MessageCountsChannel> channels;
    channels.reserve(page.channel_count);
    for (std::size_t i = 0; i < page.channel_count; ++i) {
        const pubnub_message_counts_channel_result_t raw =
            pubnub_message_counts_result_channel_at(future, i);
        channels.push_back(MessageCountsChannel(copy_view(raw.name), raw.count));
    }
    return MessageCountsResult(std::move(channels));
}

/** True when the NUL-terminated text of @p list contains a comma (the C @c has_comma test). */
inline bool list_has_comma(StringView list) noexcept
{
    const char* text = c_text(list);
    return text != nullptr && std::strchr(text, ',') != nullptr;
}

} // namespace detail

/**
 * @brief Issues @c pubnub_fetch_messages; see @c Future for completion, release and threading.
 *
 * A failure known before sending comes back as a future that is already complete and takes no
 * request slot: @c PUBNUB_ERR_NOT_INITIALIZED for a moved-from @c Client,
 * @c PUBNUB_ERR_INVALID_ARGUMENT when @c channels is null or empty or when message actions are
 * requested for several channels (the C layer rejects the same, history_api.c checks at the top of
 * @c pubnub_fetch_messages), and the errors of the C call itself such as
 * @c PUBNUB_ERR_QUEUE_FULL or, for a malformed @c start / @c end, @c PUBNUB_ERR_INVALID_ARGUMENT.
 * Server and transport failures arrive through @c await() / @c then().
 */
inline Future<FetchMessagesResult>
Client::fetch_messages(const FetchMessagesOptions& options)
{
    using F = Future<FetchMessagesResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_fetch_messages_result);
    }
    if (!detail::has_c_text(options.channels)
        || (options.include_message_actions
            && detail::list_has_comma(options.channels))) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_fetch_messages_result);
    }

    pubnub_fetch_messages_opts_t c = pubnub_fetch_messages_opts_t();
    c.channels                     = detail::c_text(options.channels);
    c.start                        = detail::c_text(options.start);
    c.end                          = detail::c_text(options.end);
    c.count                        = options.count;
    c.reverse                      = options.reverse ? 1 : 0;
    c.include_meta                 = options.include_meta ? 1 : 0;
    c.include_uuid                 = options.include_uuid ? 1 : 0;
    c.include_message_type         = options.include_message_type ? 1 : 0;
    c.include_custom_message_type = options.include_custom_message_type ? 1 : 0;
    c.include_message_actions     = options.include_message_actions ? 1 : 0;
    c.timeout_ms                  = options.timeout_ms;
    return F(pubnub_fetch_messages(ctx_, &c),
             &detail::extract_fetch_messages_result);
}

/**
 * @brief Issues @c pubnub_delete_messages; see @c Future for completion, release and threading.
 *
 * A moved-from @c Client returns an already complete future carrying
 * @c PUBNUB_ERR_NOT_INITIALIZED, and a null or empty @c channel gives
 * @c PUBNUB_ERR_INVALID_ARGUMENT (the C layer rejects the same); neither takes a request slot. A
 * malformed @c start / @c end is rejected by the C call with @c PUBNUB_ERR_INVALID_ARGUMENT.
 */
inline Future<DeleteMessagesResult>
Client::delete_messages(const DeleteMessagesOptions& options)
{
    using F = Future<DeleteMessagesResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_delete_messages_result);
    }
    if (!detail::has_c_text(options.channel)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_delete_messages_result);
    }

    pubnub_delete_messages_opts_t c = pubnub_delete_messages_opts_t();
    c.channel                       = detail::c_text(options.channel);
    c.start                         = detail::c_text(options.start);
    c.end                           = detail::c_text(options.end);
    c.timeout_ms                    = options.timeout_ms;
    return F(pubnub_delete_messages(ctx_, &c),
             &detail::extract_delete_messages_result);
}

/**
 * @brief Issues @c pubnub_message_counts; see @c Future for completion, release and threading.
 *
 * A failure known before sending comes back as a future that is already complete and takes no
 * request slot: @c PUBNUB_ERR_NOT_INITIALIZED for a moved-from @c Client and
 * @c PUBNUB_ERR_INVALID_ARGUMENT when @c channels is null or empty or when not exactly one of
 * @c timetoken / @c channels_timetokens is set (the C layer rejects the same). Malformed
 * timetokens are rejected by the C call itself.
 */
inline Future<MessageCountsResult>
Client::message_counts(const MessageCountsOptions& options)
{
    using F = Future<MessageCountsResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_message_counts_result);
    }
    if (!detail::has_c_text(options.channels)
        || options.timetoken.is_null() == options.channels_timetokens.is_null()) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_message_counts_result);
    }

    pubnub_message_counts_opts_t c = pubnub_message_counts_opts_t();
    c.channels                     = detail::c_text(options.channels);
    c.timetoken                    = detail::c_text(options.timetoken);
    c.channels_timetokens = detail::c_text(options.channels_timetokens);
    c.timeout_ms          = options.timeout_ms;
    return F(pubnub_message_counts(ctx_, &c),
             &detail::extract_message_counts_result);
}

} // namespace pubnub

#endif /* PUBNUB_ENABLE_HISTORY */

#endif /* PUBNUB_CPP_FEATURES_HISTORY_HPP */
