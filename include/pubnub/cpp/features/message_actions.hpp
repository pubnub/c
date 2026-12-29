/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file features/message_actions.hpp
 * @brief Message actions: @c Client::add_message_action, @c get_message_actions and
 *        @c remove_message_action with their options and owning results
 *        (@c PUBNUB_ENABLE_MESSAGE_ACTIONS).
 *
 * Every result is an owning value copied out of the C future before it is released, so it has no
 * tie to the @c Client or the request slot and may outlive both.
 *
 * Like the C accessors, a result is built from whatever the reply holds: an add reply without a
 * usable @c data object, or a get reply without a @c data array, makes the C accessors return
 * zeros and the wrapper copies exactly that (empty strings, no actions). Server failures arrive as
 * errors through @c await() / @c then().
 *
 * Accessor lifetime follows the rule of the presence header: @c action() / @c actions() return a
 * const reference on an lvalue and the element by value on an rvalue.
 */

/*
 * Lifetime notes that go with the accessor rule above.
 *
 * A const rvalue (a function returning a const result, or std::move of a const
 * object) binds the lvalue form, so a reference taken from it dangles once that
 * temporary ends; copy the result out of a const temporary first.
 *
 * Moved-from Client: PUBNUB_ERR_NOT_INITIALIZED is reported before the
 * arguments are checked, so it wins over PUBNUB_ERR_INVALID_ARGUMENT.
 */

#ifndef PUBNUB_CPP_FEATURES_MESSAGE_ACTIONS_HPP
#define PUBNUB_CPP_FEATURES_MESSAGE_ACTIONS_HPP

#include "pubnub/config.h"

#if PUBNUB_ENABLE_MESSAGE_ACTIONS

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "pubnub/error.h"
#include "pubnub/features/message_actions.h"
#include "pubnub/future.h"
#include "pubnub/types.h"

#include "pubnub/cpp/client.hpp"
#include "pubnub/cpp/detail/callback_store.hpp"
#include "pubnub/cpp/future.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/**
 * @brief Options of @c Client::add_message_action (mirror of
 *        @c pubnub_add_message_action_opts_t).
 *
 * Borrowed for the call only. The C layer reads every string as a C string, so
 * a non-empty view must be NUL-terminated and text after an embedded NUL is
 * ignored. All four strings are required and non-empty; @c type is at most 15
 * bytes. @c message_timetoken must be a decimal timetoken: the C layer rejects
 * a malformed one with @c PUBNUB_ERR_INVALID_ARGUMENT after the call started
 * (the future is complete and holds no request slot).
 */
struct AddMessageActionOptions {
    /** Channel of the message. */
    StringView channel;
    /** Timetoken of the message to attach the action to. */
    StringView message_timetoken;
    /** Action type, for example "reaction"; at most 15 bytes. */
    StringView type;
    /** Action value, for example "smiley_face". */
    StringView value;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::get_message_actions (mirror of
 *        @c pubnub_get_message_actions_opts_t).
 *
 * Borrowed for the call only; strings follow the rules of @c
 * AddMessageActionOptions. @c channel must not be empty; @c start / @c end are
 * decimal timetokens (a malformed one is rejected by the C call); a null view
 * means "not set".
 */
struct GetMessageActionsOptions {
    /** Channel to read actions from. */
    StringView channel;
    /** Action timetoken to read from; null for none. */
    StringView start;
    /** Action timetoken to read up to; null for none. */
    StringView end;
    /** Maximum number of actions; 0 is the server default. */
    std::uint32_t limit = 0;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::remove_message_action (mirror of
 *        @c pubnub_remove_message_action_opts_t).
 *
 * Borrowed for the call only; strings follow the rules of @c
 * AddMessageActionOptions. All three strings are required and non-empty.
 */
struct RemoveMessageActionOptions {
    /** Channel of the message. */
    StringView channel;
    /** Timetoken of the message the action is attached to. */
    StringView message_timetoken;
    /** Timetoken of the action to remove. */
    StringView action_timetoken;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** One message action. Owning value; a member the reply did not carry is empty. */
class MessageAction {
  public:
    MessageAction() = default;

    MessageAction(std::string type,
                  std::string value,
                  std::string uuid,
                  std::string action_timetoken,
                  std::string message_timetoken)
        : type_(std::move(type)), value_(std::move(value)),
          uuid_(std::move(uuid)), action_timetoken_(std::move(action_timetoken)),
          message_timetoken_(std::move(message_timetoken))
    {
    }

    /** Action type, for example "reaction". */
    const std::string& type() const noexcept
    {
        return type_;
    }

    /** Action value, for example "smiley_face". */
    const std::string& value() const noexcept
    {
        return value_;
    }

    /** User id that added the action. */
    const std::string& uuid() const noexcept
    {
        return uuid_;
    }

    /** Timetoken at which the action was added (decimal text). */
    const std::string& action_timetoken() const noexcept
    {
        return action_timetoken_;
    }

    /** Timetoken of the message the action belongs to (decimal text). */
    const std::string& message_timetoken() const noexcept
    {
        return message_timetoken_;
    }

  private:
    std::string type_;
    std::string value_;
    std::string uuid_;
    std::string action_timetoken_;
    std::string message_timetoken_;
};

/** Result of @c Client::add_message_action: the action the server stored. */
class AddMessageActionResult {
  public:
    AddMessageActionResult() = default;

    explicit AddMessageActionResult(MessageAction action)
        : action_(std::move(action))
    {
    }

    /** The stored action. */
    const MessageAction& action() const& noexcept
    {
        return action_;
    }

    /** Rvalue form: the action by value, so it does not dangle on a temporary. */
    MessageAction action() &&
    {
        return std::move(action_);
    }

  private:
    MessageAction action_;
};

/**
 * @brief Result of @c Client::get_message_actions: one page of actions.
 *
 * When @c has_more() is true the reply held a @c more block: pass @c more_start() as @c start (and
 * @c more_limit() as @c limit) of the next call to read the next page.
 */
class GetMessageActionsResult {
  public:
    GetMessageActionsResult() = default;

    /** Page-level fields of the reply. */
    struct Page {
        bool          has_more = false;
        std::string   more_start;
        std::string   more_end;
        std::uint32_t more_limit = 0;
    };

    GetMessageActionsResult(std::vector<MessageAction> actions, Page page)
        : actions_(std::move(actions)), page_(std::move(page))
    {
    }

    /** Number of actions in this page. */
    std::size_t action_count() const noexcept
    {
        return actions_.size();
    }

    /** Action at @p index; an empty action when out of range. */
    const MessageAction& action(std::size_t index) const& noexcept
    {
        return index < actions_.size() ? actions_[index] : empty_action();
    }

    /** Rvalue form: the action by value, so it does not dangle on a temporary. */
    MessageAction action(std::size_t index) &&
    {
        return index < actions_.size() ? std::move(actions_[index])
                                       : MessageAction();
    }

    /** All actions in this page. */
    const std::vector<MessageAction>& actions() const& noexcept
    {
        return actions_;
    }

    /** Rvalue form: the vector by value, so a range-for over a temporary is safe. */
    std::vector<MessageAction> actions() &&
    {
        return std::move(actions_);
    }

    /** True when the server reported more actions than this page holds. */
    bool has_more() const noexcept
    {
        return page_.has_more;
    }

    /** Start timetoken of the next page; empty when the reply gave none. */
    const std::string& more_start() const noexcept
    {
        return page_.more_start;
    }

    /** End timetoken of the next page; empty when the reply gave none. */
    const std::string& more_end() const noexcept
    {
        return page_.more_end;
    }

    /** Limit of the next page; 0 when the reply gave none. */
    std::uint32_t more_limit() const noexcept
    {
        return page_.more_limit;
    }

  private:
    static const MessageAction& empty_action() noexcept
    {
        static const MessageAction instance;
        return instance;
    }

    std::vector<MessageAction> actions_;
    Page                       page_;
};

/**
 * @brief Result of @c Client::remove_message_action.
 *
 * The C API has no result accessor for a remove: success carries no data.
 */
class RemoveMessageActionResult {};

namespace detail {

/** Copies a C action (views valid until release) into an owning @c MessageAction. */
inline MessageAction copy_message_action(const pubnub_message_action_t& raw)
{
    return MessageAction(copy_view(raw.type),
                         copy_view(raw.value),
                         copy_view(raw.uuid),
                         copy_view(raw.action_timetoken),
                         copy_view(raw.message_timetoken));
}

/** Extractor for @c Future<AddMessageActionResult>. */
inline AddMessageActionResult extract_add_message_action_result(pubnub_future_t future)
{
    return AddMessageActionResult(
        copy_message_action(pubnub_add_message_action_result(future).action));
}

/** Extractor for @c Future<GetMessageActionsResult>. */
inline GetMessageActionsResult extract_get_message_actions_result(pubnub_future_t future)
{
    const pubnub_get_message_actions_result_t raw =
        pubnub_get_message_actions_result(future);
    std::vector<MessageAction> actions;
    actions.reserve(raw.count);
    for (std::size_t i = 0; i < raw.count; ++i) {
        actions.push_back(copy_message_action(
            pubnub_get_message_actions_result_action_at(future, i)));
    }
    GetMessageActionsResult::Page page;
    page.has_more   = raw.has_more != 0;
    page.more_start = copy_view(raw.more_start);
    page.more_end   = copy_view(raw.more_end);
    page.more_limit = raw.more_limit;
    return GetMessageActionsResult(std::move(actions), std::move(page));
}

/** Extractor for @c Future<RemoveMessageActionResult>: there is nothing to copy. */
inline RemoveMessageActionResult extract_remove_message_action_result(pubnub_future_t)
{
    return RemoveMessageActionResult();
}

} // namespace detail

/**
 * @brief Issues @c pubnub_add_message_action; see @c Future for completion, release and threading.
 *
 * A failure known before sending comes back as a future that is already complete and takes no
 * request slot: @c PUBNUB_ERR_NOT_INITIALIZED for a moved-from @c Client and
 * @c PUBNUB_ERR_INVALID_ARGUMENT when @c channel, @c message_timetoken, @c type or @c value is null
 * or empty or @c type is longer than 15 bytes (the C layer rejects the same, see the checks at the
 * top of @c pubnub_add_message_action in message_actions_api.c). A malformed @c message_timetoken
 * is rejected by the C call itself.
 */
inline Future<AddMessageActionResult>
Client::add_message_action(const AddMessageActionOptions& options)
{
    using F = Future<AddMessageActionResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_add_message_action_result);
    }
    if (!detail::has_c_text(options.channel)
        || !detail::has_c_text(options.message_timetoken)
        || !detail::has_c_text(options.type) || !detail::has_c_text(options.value)
        || std::strlen(detail::c_text(options.type)) > 15) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_add_message_action_result);
    }

    pubnub_add_message_action_opts_t c = pubnub_add_message_action_opts_t();
    c.channel                          = detail::c_text(options.channel);
    c.message_timetoken = detail::c_text(options.message_timetoken);
    c.type              = detail::c_text(options.type);
    c.value             = detail::c_text(options.value);
    c.timeout_ms        = options.timeout_ms;
    return F(pubnub_add_message_action(ctx_, &c),
             &detail::extract_add_message_action_result);
}

/**
 * @brief Issues @c pubnub_get_message_actions; see @c Future for completion, release and threading.
 *
 * A moved-from @c Client returns an already complete future carrying
 * @c PUBNUB_ERR_NOT_INITIALIZED, and a null or empty @c channel gives
 * @c PUBNUB_ERR_INVALID_ARGUMENT (the C layer rejects the same); neither takes a request slot. A
 * malformed @c start / @c end is rejected by the C call itself.
 */
inline Future<GetMessageActionsResult>
Client::get_message_actions(const GetMessageActionsOptions& options)
{
    using F = Future<GetMessageActionsResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_get_message_actions_result);
    }
    if (!detail::has_c_text(options.channel)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_get_message_actions_result);
    }

    pubnub_get_message_actions_opts_t c = pubnub_get_message_actions_opts_t();
    c.channel                           = detail::c_text(options.channel);
    c.start                             = detail::c_text(options.start);
    c.end                               = detail::c_text(options.end);
    c.limit                             = options.limit;
    c.timeout_ms                        = options.timeout_ms;
    return F(pubnub_get_message_actions(ctx_, &c),
             &detail::extract_get_message_actions_result);
}

/**
 * @brief Issues @c pubnub_remove_message_action; see @c Future for completion, release and
 *        threading.
 *
 * A moved-from @c Client returns an already complete future carrying
 * @c PUBNUB_ERR_NOT_INITIALIZED, and a null or empty @c channel, @c message_timetoken or
 * @c action_timetoken gives @c PUBNUB_ERR_INVALID_ARGUMENT (the C layer rejects the same); neither
 * takes a request slot. A malformed timetoken is rejected by the C call itself.
 */
inline Future<RemoveMessageActionResult>
Client::remove_message_action(const RemoveMessageActionOptions& options)
{
    using F = Future<RemoveMessageActionResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_remove_message_action_result);
    }
    if (!detail::has_c_text(options.channel)
        || !detail::has_c_text(options.message_timetoken)
        || !detail::has_c_text(options.action_timetoken)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_remove_message_action_result);
    }

    pubnub_remove_message_action_opts_t c = pubnub_remove_message_action_opts_t();
    c.channel           = detail::c_text(options.channel);
    c.message_timetoken = detail::c_text(options.message_timetoken);
    c.action_timetoken  = detail::c_text(options.action_timetoken);
    c.timeout_ms        = options.timeout_ms;
    return F(pubnub_remove_message_action(ctx_, &c),
             &detail::extract_remove_message_action_result);
}

} // namespace pubnub

#endif /* PUBNUB_ENABLE_MESSAGE_ACTIONS */

#endif /* PUBNUB_CPP_FEATURES_MESSAGE_ACTIONS_HPP */
