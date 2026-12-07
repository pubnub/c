/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file client.hpp
 * @brief Move-only owner of a PubNub context (@c pubnub_create / @c pubnub_destroy).
 */

#ifndef PUBNUB_CPP_CLIENT_HPP
#define PUBNUB_CPP_CLIENT_HPP

#include <string>

#include "pubnub/client.h"
#include "pubnub/config.h"
#include "pubnub/error.h"

#include <new>
#include <utility>

#include "pubnub/cpp/config.hpp"
#include "pubnub/cpp/detail/provider_adapter.hpp"
#include "pubnub/cpp/error.hpp"
#include "pubnub/cpp/future.hpp"
#include "pubnub/cpp/providers/logger.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

#if PUBNUB_ENABLE_CRYPTO
#include "pubnub/features/crypto.h"
#endif

#if PUBNUB_ENABLE_SUBSCRIBE
#include <vector>

#include "pubnub/cpp/listener.hpp"
#endif

namespace pubnub {

#if PUBNUB_ENABLE_PUBLISH
struct PublishOptions;
class PublishResult;
#endif

#if PUBNUB_ENABLE_SIGNAL
struct SignalOptions;
class SignalResult;
#endif

#if PUBNUB_ENABLE_TIME
class TimeResult;
#endif

#if PUBNUB_ENABLE_PRESENCE
struct HereNowOptions;
class HereNowResult;
struct WhereNowOptions;
class WhereNowResult;
struct SetStateOptions;
class SetStateResult;
struct GetStateOptions;
class GetStateResult;
#endif

#if PUBNUB_ENABLE_HISTORY
struct FetchMessagesOptions;
class FetchMessagesResult;
struct DeleteMessagesOptions;
class DeleteMessagesResult;
struct MessageCountsOptions;
class MessageCountsResult;
#endif

#if PUBNUB_ENABLE_MESSAGE_ACTIONS
struct AddMessageActionOptions;
class AddMessageActionResult;
struct GetMessageActionsOptions;
class GetMessageActionsResult;
struct RemoveMessageActionOptions;
class RemoveMessageActionResult;
#endif

#if PUBNUB_ENABLE_CHANNEL_GROUPS
struct ChannelGroupAddOptions;
class ChannelGroupAddResult;
struct ChannelGroupRemoveOptions;
class ChannelGroupRemoveResult;
struct ChannelGroupListOptions;
class ChannelGroupListResult;
struct ChannelGroupRemoveGroupOptions;
class ChannelGroupRemoveGroupResult;
#endif

#if PUBNUB_ENABLE_PUSH_NOTIFICATIONS
struct PushAddChannelsOptions;
class PushAddChannelsResult;
struct PushRemoveChannelsOptions;
class PushRemoveChannelsResult;
struct PushListChannelsOptions;
class PushListChannelsResult;
struct PushRemoveDeviceOptions;
class PushRemoveDeviceResult;
#endif

#if PUBNUB_ENABLE_FILES
struct SendFileOptions;
class SendFileResult;
struct ListFilesOptions;
class ListFilesResult;
struct DeleteFileOptions;
class DeleteFileResult;
struct DownloadFileOptions;
class DownloadFileResult;
struct PublishFileMessageOptions;
class PublishFileMessageResult;
struct GetFileUrlOptions;
#endif

#if PUBNUB_ENABLE_PAM
struct GrantTokenOptions;
class GrantTokenResult;
struct RevokeTokenOptions;
class RevokeTokenResult;
class ParsedToken;
#endif

#if PUBNUB_ENABLE_APP_CONTEXT
struct GetAllUuidMetadataOptions;
class GetAllUuidMetadataResult;
struct GetUuidMetadataOptions;
class GetUuidMetadataResult;
struct SetUuidMetadataOptions;
class SetUuidMetadataResult;
struct RemoveUuidMetadataOptions;
class RemoveUuidMetadataResult;
struct GetAllChannelMetadataOptions;
class GetAllChannelMetadataResult;
struct GetChannelMetadataOptions;
class GetChannelMetadataResult;
struct SetChannelMetadataOptions;
class SetChannelMetadataResult;
struct RemoveChannelMetadataOptions;
class RemoveChannelMetadataResult;
struct GetMembershipsOptions;
class GetMembershipsResult;
struct SetMembershipsOptions;
class SetMembershipsResult;
struct GetChannelMembersOptions;
class GetChannelMembersResult;
struct SetChannelMembersOptions;
class SetChannelMembersResult;
#endif

#if PUBNUB_ENABLE_SUBSCRIBE
class Entity;
class SubscriptionSet;
class SubscriptionRef;
class SubscriptionSetRef;
#endif

/**
 * @brief Owns one context created with @c pubnub_create; @c pubnub_destroy runs in the destructor.
 *
 * Creation deep-copies every config string, so the strings a @c Config views may go away once
 * @c create() returns. Raw C provider pointers in @c Config stay borrowed and must outlive the
 * @c Client.
 *
 * C++ providers (see @c Config): the @c Client owns one heap block holding an adapter per
 * C++ provider and the provider references; the SDK stores the adapter addresses, so moving a
 * @c Client keeps them valid. The block is released only after @c pubnub_destroy has returned
 * (the SDK thread is joined and every provider @c deinit has run): a per-context provider is
 * destroyed then, a shared one loses this @c Client's reference.
 *
 * Destruction order contract: every child (@c Future, @c Entity, @c Subscription,
 * @c SubscriptionSet, @c Listener and any later handle derived from the context) must be
 * destroyed before its @c Client. Children hold the raw @c pubnub_context_t* (and the subscribe
 * children the listener registry below), so moving a @c Client keeps them valid. Destruction
 * joins the SDK background thread, then runs every pending @c Future::then callable once with
 * @c PUBNUB_ERR_CANCELLED on the destroying thread; no callback fires after the destructor
 * returns. Destroying a @c Client from one of its own callables or listeners (the SDK thread) is
 * a contract violation.
 *
 * Subscribe builds (@c PUBNUB_ENABLE_SUBSCRIBE): the @c Client also owns the control blocks of
 * all listeners registered on its context at any level and frees those that remain after
 * @c pubnub_destroy has returned (see @c Listener).
 *
 * Use from callbacks: a @c Future::then callable may call setters and start new requests with
 * @c then(), but must not block in @c Future::await() (it would stall the SDK thread that has to
 * complete the request; the wrapper refuses it, see @c await()).
 *
 * Destroy a @c Client only when no callable will touch it any more: its lifetime ends when the
 * destructor starts, while @c pubnub_destroy may still be joining the SDK thread and a callable
 * running there. That join makes destruction wait for such a callable, so it may keep using state
 * of its own, but not this @c Client or any @c Future / handle derived from it. A callable that
 * receives @c PUBNUB_ERR_CANCELLED from @c Client destruction (it runs on the destroying thread)
 * must not use the @c Client or anything derived from it either.
 *
 * Moved-from state: @c native_handle() is @c nullptr, setters return
 * @c PUBNUB_ERR_NOT_INITIALIZED, getters return a null view and feature calls return a future
 * that carries @c PUBNUB_ERR_NOT_INITIALIZED. Destroying it is a no-op.
 *
 * String parameters are borrowed for the call only; the SDK deep-copies what it keeps. A null view
 * passes @c NULL and a non-null empty view passes @c "" (it is never read). Because the C setters
 * take @c const char*, every non-empty view must be NUL-terminated at @c data()[size()] (always
 * true for views of @c const char* and @c std::string, not for arbitrary substrings).
 *
 * Thread safety: as for the C context; a @c Client object itself is not synchronized. The C rule
 * (client.h) is that separate contexts may be used concurrently and that concurrent use of one
 * context from several application threads needs external synchronization. Calls from SDK-thread
 * callbacks (a @c Future::then callable or a listener callback) are the documented exception:
 * the C API states they are safe while application threads keep using the context (every entry
 * point takes the context lock), and the wrapper keeps that promise. Its own shared state (the
 * listener registry and each listener control block) is internally locked, so, for example,
 * @c Subscription::add_listener in a @c then callable while another thread destroys a different
 * @c Listener of this @c Client is supported. Calls on one @c Client from several application
 * threads at once still follow the C rule and need external synchronization; one wrapper object
 * (a @c Listener, @c Subscription, ...) must never be used from two threads at once.
 */
class Client {
  public:
    /**
     * @brief Creates a context from @p config, taking its C++ providers.
     *
     * Errors, checked in this order:
     * - @c PUBNUB_ERR_INVALID_ARGUMENT: a family has both a C++ provider and a raw C provider.
     * - @c PUBNUB_ERR_NOT_SUPPORTED: a C++ cryptor in a build without @c PUBNUB_ENABLE_CRYPTO.
     * - @c PUBNUB_ERR_OUT_OF_MEMORY: the provider block, the crypto module or the listener
     *   registry could not be allocated.
     * - @c PUBNUB_ERR_NOT_INITIALIZED: @c pubnub_create failed (allocation failure, an
     *   incomplete provider, or a provider @c init that failed); the precise reason is logged.
     * On any error nothing stays alive: per-context providers are destroyed, shared ones are
     * released, and every SDK allocation has been returned.
     */
    static Result<Client> create(Config config)
    {
        const char* conflict = provider_conflict(config);
        if (conflict != nullptr) {
            return detail::guard_alloc<Error>([conflict]() -> Error {
                return Error(
                    PUBNUB_ERR_INVALID_ARGUMENT,
                    std::string(conflict)
                        + ": both a C++ provider and a raw C provider are set");
            });
        }
#if !PUBNUB_ENABLE_CRYPTO
        if (config.crypto_) {
            return Error(PUBNUB_ERR_NOT_SUPPORTED,
                         "a C++ cryptor needs PUBNUB_ENABLE_CRYPTO");
        }
#endif
        pubnub_config_t        c         = config.to_c();
        detail::ProviderBlock* providers = nullptr;
        if (config.logger_ || config.platform_ || config.allocator_
            || config.transport_ || config.serialization_ || config.crypto_) {
            providers = new (std::nothrow) detail::ProviderBlock();
            if (providers == nullptr) {
                return Error(PUBNUB_ERR_OUT_OF_MEMORY);
            }
            if (!adopt_providers(config, *providers, c)) {
                delete providers;
                return Error(PUBNUB_ERR_OUT_OF_MEMORY,
                             "crypto module allocation failed");
            }
        }
        pubnub_context_t* ctx = pubnub_create(&c);
        if (ctx == nullptr) {
            delete providers;
            return Error(PUBNUB_ERR_NOT_INITIALIZED,
                         "pubnub_create failed (allocation failure, incomplete "
                         "provider or provider init failure; the reason is "
                         "logged)");
        }
#if PUBNUB_ENABLE_SUBSCRIBE
        detail::ListenerRegistry* listeners = detail::ListenerRegistry::create();
        if (listeners == nullptr) {
            pubnub_destroy(ctx);
            delete providers;
            return Error(PUBNUB_ERR_OUT_OF_MEMORY);
        }
        return Result<Client>(Client(ctx, listeners, providers));
#else
        return Result<Client>(Client(ctx, providers));
#endif
    }

    Client(const Client&)            = delete;
    Client& operator=(const Client&) = delete;

    Client(Client&& other) noexcept
        : ctx_(other.ctx_), providers_(other.providers_)
    {
        other.ctx_       = nullptr;
        other.providers_ = nullptr;
#if PUBNUB_ENABLE_SUBSCRIBE
        // The member exists only with the feature, so it cannot join the initializer list.
        // NOLINTNEXTLINE(cppcoreguidelines-prefer-member-initializer)
        listeners_       = other.listeners_;
        other.listeners_ = nullptr;
#endif
    }

    /** Destroys the owned context first (same contract as the destructor). Self-move is a no-op. */
    Client& operator=(Client&& other) noexcept
    {
        if (this != &other) {
            reset();
            ctx_             = other.ctx_;
            other.ctx_       = nullptr;
            providers_       = other.providers_;
            other.providers_ = nullptr;
#if PUBNUB_ENABLE_SUBSCRIBE
            listeners_       = other.listeners_;
            other.listeners_ = nullptr;
#endif
        }
        return *this;
    }

    ~Client()
    {
        reset();
    }

#if defined(PUBNUB_CPP_TESTING)
    /** Internal test seam (see detail/callback_store.hpp): this Client's adapter block. */
    const detail::ProviderBlock* provider_block_for_testing() const noexcept
    {
        return providers_;
    }
#endif

    /** Borrowed raw context for C interop; @c nullptr when moved from. Do not destroy it. */
    pubnub_context_t* native_handle() const noexcept
    {
        return ctx_;
    }

    /** @c pubnub_set_auth_token; a null view clears the token. */
    Result<void> set_auth_token(StringView token)
    {
        return ctx_ ? check(pubnub_set_auth_token(ctx_, detail::c_text(token)))
                    : empty_error();
    }

    /** @c pubnub_set_user_id; an empty or null id is @c PUBNUB_ERR_INVALID_ARGUMENT. */
    Result<void> set_user_id(StringView user_id)
    {
        return ctx_ ? check(pubnub_set_user_id(ctx_, detail::c_text(user_id)))
                    : empty_error();
    }

    /** @c pubnub_set_log_level. */
    Result<void> set_log_level(LogLevel level)
    {
        return ctx_ ? check(pubnub_set_log_level(
                          ctx_, static_cast<unsigned int>(level)))
                    : empty_error();
    }

    /** @c pubnub_set_origin; a null or empty view restores the build default. */
    Result<void> set_origin(StringView origin)
    {
        return ctx_ ? check(pubnub_set_origin(ctx_, detail::c_text(origin)))
                    : empty_error();
    }

    /** @c pubnub_set_dns_servers; a null @p primary clears both servers. */
    Result<void> set_dns_servers(StringView primary, StringView secondary)
    {
        return ctx_
                 ? check(pubnub_set_dns_servers(
                       ctx_, detail::c_text(primary), detail::c_text(secondary)))
                 : empty_error();
    }

    /** @c pubnub_set_tls_ca_bundle; a null view reverts to the system store. */
    Result<void> set_tls_ca_bundle(StringView ca_pem)
    {
        return ctx_
                 ? check(pubnub_set_tls_ca_bundle(ctx_, detail::c_text(ca_pem)))
                 : empty_error();
    }

    /** @c pubnub_set_tls_skip_verify. Development and testing only. */
    Result<void> set_tls_skip_verify(bool skip_verify)
    {
        return ctx_ ? check(pubnub_set_tls_skip_verify(ctx_, skip_verify ? 1 : 0))
                    : empty_error();
    }

    /** @c pubnub_get_user_id; borrowed until the next @c set_user_id or destruction. */
    StringView get_user_id() const noexcept
    {
        return ctx_ ? StringView(pubnub_get_user_id(ctx_)) : StringView();
    }

    /** @c pubnub_get_auth_token; borrowed until the next @c set_auth_token or destruction. */
    StringView get_auth_token() const noexcept
    {
        return ctx_ ? StringView(pubnub_get_auth_token(ctx_)) : StringView();
    }

    /** @c pubnub_get_origin; borrowed until the next @c set_origin or destruction. */
    StringView get_origin() const noexcept
    {
        return ctx_ ? StringView(pubnub_get_origin(ctx_)) : StringView();
    }

    /**
     * @brief Context serialization provider used to convert @c Json payloads.
     *
     * Borrowed for the context lifetime; @c nullptr when moved from. Interop only.
     */
    pubnub_serialization_provider_t* serialization() const noexcept
    {
        return ctx_ ? pubnub_serialization(ctx_) : nullptr;
    }

#if PUBNUB_ENABLE_PUBLISH
    /** @c pubnub_publish; defined in pubnub/cpp/features/publish.hpp. */
    Future<PublishResult> publish(const PublishOptions& options);
#endif

#if PUBNUB_ENABLE_SIGNAL
    /** @c pubnub_signal; defined in pubnub/cpp/features/signal.hpp. */
    Future<SignalResult> signal(const SignalOptions& options);
#endif

#if PUBNUB_ENABLE_TIME
    /** @c pubnub_time; defined in pubnub/cpp/features/time.hpp. */
    Future<TimeResult> time();
#endif

#if PUBNUB_ENABLE_PRESENCE
    /** @c pubnub_here_now; defined in pubnub/cpp/features/presence.hpp. */
    Future<HereNowResult> here_now(const HereNowOptions& options);
    /** @c pubnub_where_now; defined in pubnub/cpp/features/presence.hpp. */
    Future<WhereNowResult> where_now(const WhereNowOptions& options);
    /** @c pubnub_set_state; defined in pubnub/cpp/features/presence.hpp. */
    Future<SetStateResult> set_state(const SetStateOptions& options);
    /** @c pubnub_get_state; defined in pubnub/cpp/features/presence.hpp. */
    Future<GetStateResult> get_state(const GetStateOptions& options);
#endif

#if PUBNUB_ENABLE_HISTORY
    /** @c pubnub_fetch_messages; defined in pubnub/cpp/features/history.hpp. */
    Future<FetchMessagesResult> fetch_messages(const FetchMessagesOptions& options);
    /** @c pubnub_delete_messages; defined in pubnub/cpp/features/history.hpp. */
    Future<DeleteMessagesResult> delete_messages(const DeleteMessagesOptions& options);
    /** @c pubnub_message_counts; defined in pubnub/cpp/features/history.hpp. */
    Future<MessageCountsResult> message_counts(const MessageCountsOptions& options);
#endif

#if PUBNUB_ENABLE_MESSAGE_ACTIONS
    /** @c pubnub_add_message_action; defined in pubnub/cpp/features/message_actions.hpp. */
    Future<AddMessageActionResult>
    add_message_action(const AddMessageActionOptions& options);
    /** @c pubnub_get_message_actions; defined in pubnub/cpp/features/message_actions.hpp. */
    Future<GetMessageActionsResult>
    get_message_actions(const GetMessageActionsOptions& options);
    /** @c pubnub_remove_message_action; defined in pubnub/cpp/features/message_actions.hpp. */
    Future<RemoveMessageActionResult>
    remove_message_action(const RemoveMessageActionOptions& options);
#endif

#if PUBNUB_ENABLE_CHANNEL_GROUPS
    /** @c pubnub_channel_group_add_channels; defined in pubnub/cpp/features/channel_groups.hpp. */
    Future<ChannelGroupAddResult>
    channel_group_add_channels(const ChannelGroupAddOptions& options);
    /** @c pubnub_channel_group_remove_channels; defined in features/channel_groups.hpp. */
    Future<ChannelGroupRemoveResult>
    channel_group_remove_channels(const ChannelGroupRemoveOptions& options);
    /** @c pubnub_channel_group_list_channels; defined in features/channel_groups.hpp. */
    Future<ChannelGroupListResult>
    channel_group_list_channels(const ChannelGroupListOptions& options);
    /** @c pubnub_channel_group_remove (deletes the group); defined in features/channel_groups.hpp. */
    Future<ChannelGroupRemoveGroupResult>
    channel_group_remove(const ChannelGroupRemoveGroupOptions& options);
#endif

#if PUBNUB_ENABLE_PUSH_NOTIFICATIONS
    /** @c pubnub_push_add_channels; defined in pubnub/cpp/features/push.hpp. */
    Future<PushAddChannelsResult> push_add_channels(const PushAddChannelsOptions& options);
    /** @c pubnub_push_remove_channels; defined in pubnub/cpp/features/push.hpp. */
    Future<PushRemoveChannelsResult>
    push_remove_channels(const PushRemoveChannelsOptions& options);
    /** @c pubnub_push_list_channels; defined in pubnub/cpp/features/push.hpp. */
    Future<PushListChannelsResult>
    push_list_channels(const PushListChannelsOptions& options);
    /** @c pubnub_push_remove_device; defined in pubnub/cpp/features/push.hpp. */
    Future<PushRemoveDeviceResult>
    push_remove_device(const PushRemoveDeviceOptions& options);
#endif

#if PUBNUB_ENABLE_FILES
    /** @c pubnub_send_file (upload and publish); defined in pubnub/cpp/features/files.hpp. */
    Future<SendFileResult> send_file(const SendFileOptions& options);
    /** @c pubnub_list_files; defined in pubnub/cpp/features/files.hpp. */
    Future<ListFilesResult> list_files(const ListFilesOptions& options);
    /** @c pubnub_delete_file; defined in pubnub/cpp/features/files.hpp. */
    Future<DeleteFileResult> delete_file(const DeleteFileOptions& options);
    /** @c pubnub_download_file; defined in pubnub/cpp/features/files.hpp. */
    Future<DownloadFileResult> download_file(const DownloadFileOptions& options);
    /** @c pubnub_publish_file_message; defined in pubnub/cpp/features/files.hpp. */
    Future<PublishFileMessageResult>
    publish_file_message(const PublishFileMessageOptions& options);
    /** @c pubnub_get_file_url (local, no request); defined in features/files.hpp. */
    Result<std::string> get_file_url(const GetFileUrlOptions& options);
#endif

#if PUBNUB_ENABLE_PAM
    /** @c pubnub_grant_token; defined in pubnub/cpp/features/access.hpp. */
    Future<GrantTokenResult> grant_token(const GrantTokenOptions& options);
    /** @c pubnub_revoke_token; defined in pubnub/cpp/features/access.hpp. */
    Future<RevokeTokenResult> revoke_token(const RevokeTokenOptions& options);
    /**
     * @c pubnub_parse_token (local, no request); defined in pubnub/cpp/features/access.hpp. The
     * result is copied, so it outlives later parses.
     */
    Result<ParsedToken> parse_token(StringView token);
#endif

#if PUBNUB_ENABLE_APP_CONTEXT
    /**
     * App Context entry points; defined in pubnub/cpp/features/app_context.hpp. Each one
     * mirrors the C function of the same name (@c pubnub_get_all_uuid_metadata, ...).
     */
    Future<GetAllUuidMetadataResult>
    get_all_uuid_metadata(const GetAllUuidMetadataOptions& options);
    Future<GetUuidMetadataResult> get_uuid_metadata(const GetUuidMetadataOptions& options);
    Future<SetUuidMetadataResult> set_uuid_metadata(const SetUuidMetadataOptions& options);
    Future<RemoveUuidMetadataResult>
    remove_uuid_metadata(const RemoveUuidMetadataOptions& options);
    Future<GetAllChannelMetadataResult>
    get_all_channel_metadata(const GetAllChannelMetadataOptions& options);
    Future<GetChannelMetadataResult>
    get_channel_metadata(const GetChannelMetadataOptions& options);
    Future<SetChannelMetadataResult>
    set_channel_metadata(const SetChannelMetadataOptions& options);
    Future<RemoveChannelMetadataResult>
    remove_channel_metadata(const RemoveChannelMetadataOptions& options);
    Future<GetMembershipsResult> get_memberships(const GetMembershipsOptions& options);
    Future<SetMembershipsResult> set_memberships(const SetMembershipsOptions& options);
    Future<GetChannelMembersResult>
    get_channel_members(const GetChannelMembersOptions& options);
    Future<SetChannelMembersResult>
    set_channel_members(const SetChannelMembersOptions& options);
#endif

#if PUBNUB_ENABLE_SUBSCRIBE
    /* Subscribe entry points; defined in pubnub/cpp/subscribe.hpp. */

    /** @c pubnub_channel: channel entity (child of this @c Client). */
    Result<Entity> channel(StringView name);
    /** @c pubnub_channel_group: channel group entity. */
    Result<Entity> channel_group(StringView name);
    /** @c pubnub_channel_metadata: App Context channel metadata entity. */
    Result<Entity> channel_metadata_entity(StringView id);
    /** @c pubnub_user_metadata: App Context user metadata entity. */
    Result<Entity> user_metadata_entity(StringView id);
    /** @c pubnub_subscription_set_create: empty subscription set. */
    Result<SubscriptionSet> subscription_set();
    /** @c pubnub_add_listener: context-global listener (data and status events). */
    Result<Listener> add_listener(ListenerCallbacks callbacks);
    /** @c pubnub_subscribe_disconnect. */
    Result<void> subscribe_disconnect();
    /** @c pubnub_subscribe_reconnect. */
    Result<void> subscribe_reconnect();
    /** @c pubnub_subscribe_restore; a null or empty view keeps the stored cursor. */
    Result<void> subscribe_restore(StringView timetoken);
    /** @c pubnub_subscribe_unsubscribe_all. */
    Result<void> subscribe_unsubscribe_all();
    /** @c pubnub_subscribe_state; @c PUBNUB_SUBSCRIBE_IDLE when moved from. */
    ConnectionState subscribe_state() const noexcept;
    /** @c pubnub_subscriptions: borrowed views of the subscribed subscriptions. */
    Result<std::vector<SubscriptionRef>> subscriptions();
    /** @c pubnub_subscription_sets: borrowed views of the subscribed subscription sets. */
    Result<std::vector<SubscriptionSetRef>> subscription_sets();
#endif

  private:
#if PUBNUB_ENABLE_SUBSCRIBE
    Client(pubnub_context_t*         ctx,
           detail::ListenerRegistry* listeners,
           detail::ProviderBlock*    providers) noexcept
        : ctx_(ctx), providers_(providers), listeners_(listeners)
    {
    }
#else
    Client(pubnub_context_t* ctx, detail::ProviderBlock* providers) noexcept
        : ctx_(ctx), providers_(providers)
    {
    }
#endif

    /** Name of the first family set both as a C++ and as a raw C provider, or @c nullptr. */
    static const char* provider_conflict(const Config& config) noexcept
    {
        if (config.logger_ && config.c_logger != nullptr) {
            return "logger";
        }
        if (config.platform_ && config.c_platform != nullptr) {
            return "platform";
        }
        if (config.allocator_ && config.c_allocator != nullptr) {
            return "allocator";
        }
        if (config.transport_ && config.c_transport != nullptr) {
            return "transport";
        }
        if (config.serialization_ && config.c_serialization != nullptr) {
            return "serialization";
        }
        if (config.crypto_ && config.crypto_module != nullptr) {
            return "crypto";
        }
        return nullptr;
    }

    /**
     * Moves the C++ providers of @p config into @p block, binds their adapters
     * and points the C provider fields of @p c at them. @return @c false when
     * the crypto module (the only allocation here) could not be created.
     */
    static bool adopt_providers(Config&                config,
                                detail::ProviderBlock& block,
                                pubnub_config_t&       c) noexcept
    {
        if (config.allocator_) {
            block.allocator_object = std::move(config.allocator_);
            block.allocator.bind(*block.allocator_object);
            c.allocator = &block.allocator.c;
        }
        if (config.platform_) {
            block.platform_object = std::move(config.platform_);
            block.platform.bind(*block.platform_object);
            c.platform = &block.platform.c;
        }
        if (config.logger_) {
            block.logger_object = std::move(config.logger_);
            block.logger.bind(*block.logger_object);
            c.logger = &block.logger.c;
        }
        if (config.transport_) {
            block.transport_object = std::move(config.transport_);
            block.transport.bind(*block.transport_object);
            c.transport = &block.transport.c;
        }
        if (config.serialization_) {
            block.serialization_object = std::move(config.serialization_);
            block.serialization.bind(*block.serialization_object);
            c.serialization = &block.serialization.c;
        }
#if PUBNUB_ENABLE_CRYPTO
        if (config.crypto_) {
            block.crypto_object = std::move(config.crypto_);
            block.crypto.bind(*block.crypto_object);
            // The C config takes a module, not a cryptor: wrap this one as its only cryptor.
            // The module borrows the cryptor; both live in this block.
            block.crypto_module = pubnub_crypto_module_create(
                &block.crypto.c, nullptr, 0, c.allocator);
            if (block.crypto_module == nullptr) {
                return false;
            }
            c.crypto_module = block.crypto_module;
        }
#endif
        return true;
    }

    void reset() noexcept
    {
        // ctx_ is cleared only after pubnub_destroy returns: until its join of the SDK thread
        // completes, a callable may still be running there, and writing ctx_ earlier would race
        // with it. Teardown callbacks run on this thread after the join.
        if (ctx_ != nullptr) {
            pubnub_destroy(ctx_);
            ctx_ = nullptr;
        }
#if PUBNUB_ENABLE_SUBSCRIBE
        // Only now can no C dispatch reach a listener control block.
        delete listeners_;
        listeners_ = nullptr;
#endif
        // Last: the SDK used the providers until pubnub_destroy freed the context.
        delete providers_;
        providers_ = nullptr;
    }

    static Result<void> check(pubnub_res_t rc)
    {
        if (rc == PUBNUB_OK) {
            return Result<void>();
        }
        return Error(rc);
    }

    static Error empty_error()
    {
        return Error(PUBNUB_ERR_NOT_INITIALIZED,
                     "Client holds no context (moved from)");
    }

    pubnub_context_t* ctx_;
    /** Owned adapters and C++ providers; @c nullptr without C++ providers or when moved from. */
    detail::ProviderBlock* providers_ = nullptr;
#if PUBNUB_ENABLE_SUBSCRIBE
    /** Owned; @c nullptr exactly when @c ctx_ is. */
    detail::ListenerRegistry* listeners_ = nullptr;
#endif
};

} // namespace pubnub

#endif /* PUBNUB_CPP_CLIENT_HPP */
