/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file features/access.hpp
 * @brief Access Manager: @c Client::grant_token, @c revoke_token and @c
 * parse_token with their options and owning results (@c PUBNUB_ENABLE_PAM).
 *
 * PAM needs a secret key in the process, so it belongs in trusted server-side
 * code only (see
 * @c pubnub/features/access.h). The calls need @c Config::secret_key (grant
 * also @c publish_key); without them the C layer answers @c
 * PUBNUB_ERR_INVALID_ARGUMENT and so does the wrapper.
 *
 * Every result is an owning value copied out of the C future (or, for @c
 * parse_token, out of the context's parse cache) before it can be released or
 * replaced, so it has no tie to the
 * @c Client or the request slot and may outlive both.
 *
 * Validation is the C layer's: the wrapper forwards the options and reports
 * what C reports
 * (@c pubnub_grant_token in access_api.c checks @c ttl in 1..43200, at least
 * one resource, pattern or category permission, and category bits other than @c
 * AccessPermission::get; it then needs the secret and publish keys. @c
 * pubnub_revoke_token needs a non-empty token and the secret key). A failure
 * known before sending is an already complete future that takes no request
 * slot.
 *
 * Accessor lifetime follows the rule of the presence header: accessors return a
 * const reference on an lvalue and the value by value on an rvalue. A @c const
 * rvalue binds the lvalue form, so a reference taken from it dangles once that
 * temporary ends; copy it out of a const temporary first.
 */

#ifndef PUBNUB_CPP_FEATURES_ACCESS_HPP
#define PUBNUB_CPP_FEATURES_ACCESS_HPP

#include "pubnub/config.h"

#if PUBNUB_ENABLE_PAM

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "pubnub/error.h"
#include "pubnub/features/access.h"
#include "pubnub/future.h"

#include "pubnub/cpp/client.hpp"
#include "pubnub/cpp/detail/callback_store.hpp"
#include "pubnub/cpp/error.hpp"
#include "pubnub/cpp/future.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/**
 * @brief Permission bits (C @c PUBNUB_ACCESS_*); combine with bitwise OR into a
 *        @c std::uint32_t.
 */
struct AccessPermission {
    enum : std::uint32_t {
        /** Read messages and presence events. */
        read = PUBNUB_ACCESS_READ,
        /** Publish messages. */
        write = PUBNUB_ACCESS_WRITE,
        /** Add and remove channels in channel groups. */
        manage = PUBNUB_ACCESS_MANAGE,
        /** Delete messages from history (C @c PUBNUB_ACCESS_DELETE; @c delete is a keyword). */
        del = PUBNUB_ACCESS_DELETE,
        /** Create resources (App Context). */
        create = PUBNUB_ACCESS_CREATE,
        /** Read resource metadata (App Context). */
        get = PUBNUB_ACCESS_GET,
        /** Update resource metadata (App Context). */
        update = PUBNUB_ACCESS_UPDATE,
        /** Join a channel (presence). */
        join = PUBNUB_ACCESS_JOIN
    };
};

/**
 * @brief A resource name with its permission bits (mirror of
 *        @c pubnub_access_resource_permission_t).
 *
 * Borrowed for the call only. The name is read as a C string, so a non-empty
 * view must be NUL-terminated and text after an embedded NUL is ignored. For a
 * pattern the name is a regular expression such as @c "^chat\\..*$". A null
 * name is forwarded as C does and fails the grant.
 */
struct ResourcePermission {
    /** Resource name or regular expression pattern. */
    StringView name;
    /** OR of @c AccessPermission bits. */
    std::uint32_t permissions = 0;

    ResourcePermission() = default;

    /** Builds an entry from a name and permission bits. */
    ResourcePermission(StringView resource, std::uint32_t bits)
        : name(resource), permissions(bits)
    {
    }
};

/**
 * @brief Options of @c Client::grant_token (mirror of @c pubnub_grant_token_opts_t).
 *
 * Borrowed for the call only; the C side copies what it keeps. At least one list or category
 * permission must be set. Text fields are read as C strings (see @c ResourcePermission).
 */
struct GrantTokenOptions {
    /** Token time-to-live in minutes, 1 to 43200 (required). */
    std::uint32_t ttl = 0;
    /** Exact channel permissions. */
    std::vector<ResourcePermission> channels;
    /** Exact channel-group permissions. */
    std::vector<ResourcePermission> groups;
    /** Exact user id permissions. */
    std::vector<ResourcePermission> uuids;
    /** Channel name patterns (regular expressions, matched by the server). */
    std::vector<ResourcePermission> channel_patterns;
    /** Channel-group name patterns. */
    std::vector<ResourcePermission> group_patterns;
    /** User id patterns. */
    std::vector<ResourcePermission> uuid_patterns;
    /** Category permission for all channels; 0 or exactly @c AccessPermission::get. */
    std::uint32_t channels_category_permissions = 0;
    /** Category permission for all user ids; 0 or exactly @c AccessPermission::get. */
    std::uint32_t uuids_category_permissions = 0;
    /** Restrict the token to this user id; a null view leaves it unrestricted. */
    StringView authorized_uuid;
    /** JSON metadata embedded in the token; null for none. Invalid JSON fails the grant. */
    StringView meta;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::revoke_token (mirror of @c pubnub_revoke_token_opts_t).
 *
 * Borrowed for the call only. @c token is required and non-empty; a non-empty view must be
 * NUL-terminated and text after an embedded NUL is ignored.
 */
struct RevokeTokenOptions {
    /** Token to revoke. */
    StringView token;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** Result of @c Client::grant_token: the issued token. */
class GrantTokenResult {
  public:
    GrantTokenResult() = default;

    /** Builds a result holding @p token. */
    explicit GrantTokenResult(std::string token) : token_(std::move(token)) {}

    /**
     * The issued token. Empty when the reply held no readable token string, as
     * with the C accessor.
     */
    const std::string& token() const& noexcept
    {
        return token_;
    }

    /** Rvalue form: the token by value, so it does not dangle on a temporary. */
    std::string token() &&
    {
        return std::move(token_);
    }

  private:
    std::string token_;
};

/** Result of @c Client::revoke_token. The C API has no result accessor. */
class RevokeTokenResult {};

/** One resource of a parsed token: its name and permission bits (copied). */
struct ParsedTokenResource {
    /** Resource name or pattern. */
    std::string name;
    /** OR of @c AccessPermission bits. */
    std::uint32_t permissions = 0;
};

class ParsedToken;

namespace detail {
struct ParsedTokenFill;
}

/**
 * @brief A decoded access token (C @c pubnub_parsed_token_t with its resource
 * lists), copied.
 *
 * The lists hold as many entries as the token reports; an entry the C accessor
 * cannot read (it returns the zero value) is an empty name with no permissions,
 * so the sizes equal the C counts.
 */
class ParsedToken {
  public:
    ParsedToken() = default;

    /** Token format version. */
    std::int32_t version() const noexcept
    {
        return version_;
    }

    /** Creation time, Unix seconds. */
    std::uint64_t timestamp() const noexcept
    {
        return timestamp_;
    }

    /** Time-to-live in minutes. */
    std::uint32_t ttl() const noexcept
    {
        return ttl_;
    }

    /** Authorized user id; empty when the token carries none. */
    const std::string& authorized_uuid() const& noexcept
    {
        return authorized_uuid_;
    }

    /** Rvalue form: the user id by value. */
    std::string authorized_uuid() &&
    {
        return std::move(authorized_uuid_);
    }

    /** Category permission for all channels (@c AccessPermission::get or 0). */
    std::uint32_t channels_category_permissions() const noexcept
    {
        return channels_category_;
    }

    /** Category permission for all user ids (@c AccessPermission::get or 0). */
    std::uint32_t uuids_category_permissions() const noexcept
    {
        return uuids_category_;
    }

    /** Exact channel permissions. */
    const std::vector<ParsedTokenResource>& channels() const& noexcept
    {
        return channels_;
    }

    /** Rvalue form: the list by value. */
    std::vector<ParsedTokenResource> channels() &&
    {
        return std::move(channels_);
    }

    /** Exact channel-group permissions. */
    const std::vector<ParsedTokenResource>& groups() const& noexcept
    {
        return groups_;
    }

    /** Rvalue form: the list by value. */
    std::vector<ParsedTokenResource> groups() &&
    {
        return std::move(groups_);
    }

    /** Exact user id permissions. */
    const std::vector<ParsedTokenResource>& uuids() const& noexcept
    {
        return uuids_;
    }

    /** Rvalue form: the list by value. */
    std::vector<ParsedTokenResource> uuids() &&
    {
        return std::move(uuids_);
    }

    /** Channel patterns. */
    const std::vector<ParsedTokenResource>& channel_patterns() const& noexcept
    {
        return channel_patterns_;
    }

    /** Rvalue form: the list by value. */
    std::vector<ParsedTokenResource> channel_patterns() &&
    {
        return std::move(channel_patterns_);
    }

    /** Channel-group patterns. */
    const std::vector<ParsedTokenResource>& group_patterns() const& noexcept
    {
        return group_patterns_;
    }

    /** Rvalue form: the list by value. */
    std::vector<ParsedTokenResource> group_patterns() &&
    {
        return std::move(group_patterns_);
    }

    /** User id patterns. */
    const std::vector<ParsedTokenResource>& uuid_patterns() const& noexcept
    {
        return uuid_patterns_;
    }

    /** Rvalue form: the list by value. */
    std::vector<ParsedTokenResource> uuid_patterns() &&
    {
        return std::move(uuid_patterns_);
    }

    /** Exact channel at @p index; the empty entry when out of range (as the C accessor). */
    const ParsedTokenResource& channel(std::size_t index) const& noexcept
    {
        return at(channels_, index);
    }

    /** Rvalue form: the entry by value. */
    ParsedTokenResource channel(std::size_t index) &&
    {
        return take(channels_, index);
    }

    /** Exact channel group at @p index; the empty entry when out of range. */
    const ParsedTokenResource& group(std::size_t index) const& noexcept
    {
        return at(groups_, index);
    }

    /** Rvalue form: the entry by value. */
    ParsedTokenResource group(std::size_t index) &&
    {
        return take(groups_, index);
    }

    /** Exact user id at @p index; the empty entry when out of range. */
    const ParsedTokenResource& uuid(std::size_t index) const& noexcept
    {
        return at(uuids_, index);
    }

    /** Rvalue form: the entry by value. */
    ParsedTokenResource uuid(std::size_t index) &&
    {
        return take(uuids_, index);
    }

    /** Channel pattern at @p index; the empty entry when out of range. */
    const ParsedTokenResource& channel_pattern(std::size_t index) const& noexcept
    {
        return at(channel_patterns_, index);
    }

    /** Rvalue form: the entry by value. */
    ParsedTokenResource channel_pattern(std::size_t index) &&
    {
        return take(channel_patterns_, index);
    }

    /** Channel-group pattern at @p index; the empty entry when out of range. */
    const ParsedTokenResource& group_pattern(std::size_t index) const& noexcept
    {
        return at(group_patterns_, index);
    }

    /** Rvalue form: the entry by value. */
    ParsedTokenResource group_pattern(std::size_t index) &&
    {
        return take(group_patterns_, index);
    }

    /** User id pattern at @p index; the empty entry when out of range. */
    const ParsedTokenResource& uuid_pattern(std::size_t index) const& noexcept
    {
        return at(uuid_patterns_, index);
    }

    /** Rvalue form: the entry by value. */
    ParsedTokenResource uuid_pattern(std::size_t index) &&
    {
        return take(uuid_patterns_, index);
    }

  private:
    friend struct detail::ParsedTokenFill;

    static const ParsedTokenResource& at(const std::vector<ParsedTokenResource>& list,
                                         std::size_t index) noexcept
    {
        static const ParsedTokenResource empty;
        return index < list.size() ? list[index] : empty;
    }

    static ParsedTokenResource take(std::vector<ParsedTokenResource>& list,
                                    std::size_t                       index)
    {
        return index < list.size() ? std::move(list[index])
                                   : ParsedTokenResource();
    }

    std::int32_t                     version_   = 0;
    std::uint64_t                    timestamp_ = 0;
    std::uint32_t                    ttl_       = 0;
    std::string                      authorized_uuid_;
    std::uint32_t                    channels_category_ = 0;
    std::uint32_t                    uuids_category_    = 0;
    std::vector<ParsedTokenResource> channels_;
    std::vector<ParsedTokenResource> groups_;
    std::vector<ParsedTokenResource> uuids_;
    std::vector<ParsedTokenResource> channel_patterns_;
    std::vector<ParsedTokenResource> group_patterns_;
    std::vector<ParsedTokenResource> uuid_patterns_;
};

namespace detail {

/** Extractor for @c Future<GrantTokenResult>; copies the token before the release. */
inline GrantTokenResult extract_grant_token_result(pubnub_future_t future)
{
    return GrantTokenResult(copy_view(pubnub_grant_token_result(future).token));
}

/** Extractor for @c Future<RevokeTokenResult>: there is nothing to copy. */
inline RevokeTokenResult extract_revoke_token_result(pubnub_future_t)
{
    return RevokeTokenResult();
}

/** C resource array built from one option list for one call (names stay borrowed). */
class CResourceList {
  public:
    explicit CResourceList(const std::vector<ResourcePermission>& source)
    {
#if PN_CPP_CATCHES_BAD_ALLOC
        try {
            fill(source);
        } catch (const std::bad_alloc&) {
            items_.clear();
            alloc_failed_ = true;
        }
#else
        fill(source);
#endif
    }

    /** True when the list could not be allocated (only with @c PN_CPP_CATCHES_BAD_ALLOC). */
    bool alloc_failed() const noexcept
    {
        return alloc_failed_;
    }

    /** First entry, or null for an empty list (the C side treats a zero count as empty). */
    const pubnub_access_resource_permission_t* data() const noexcept
    {
        return items_.empty() ? nullptr : items_.data();
    }

    /** Number of entries. */
    std::size_t size() const noexcept
    {
        return items_.size();
    }

  private:
    void fill(const std::vector<ResourcePermission>& source)
    {
        items_.reserve(source.size());
        for (const ResourcePermission& each : source) {
            pubnub_access_resource_permission_t item =
                pubnub_access_resource_permission_t();
            item.name        = c_text(each.name);
            item.permissions = each.permissions;
            items_.push_back(item);
        }
    }

    std::vector<pubnub_access_resource_permission_t> items_;
    bool                                             alloc_failed_ = false;
};

/**
 * Serializes @c pubnub_parse_token with the reads of its cache. The C parse
 * replaces the per-context cache that the indexed accessors read without a lock
 * (access.h: not thread-safe against another parse on the same context), so two
 * threads parsing on one @c Client would free the tree under the other's
 * accessor reads. One process-wide lock keeps the wrapper safe; parsing is
 * local and short.
 */
inline std::mutex& parse_token_mutex()
{
    static std::mutex mutex;
    return mutex;
}

/** Copies one indexed resource list out of the context cache. */
inline std::vector<ParsedTokenResource> copy_resources(
    pubnub_context_t* ctx,
    std::uint32_t     count,
    pubnub_parsed_token_resource_t (*at)(pubnub_context_t*, std::size_t))
{
    std::vector<ParsedTokenResource> out;
    out.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        const pubnub_parsed_token_resource_t raw = at(ctx, i);
        ParsedTokenResource                  each;
        each.name        = copy_view(raw.name);
        each.permissions = raw.permissions;
        out.push_back(std::move(each));
    }
    return out;
}

/** Fills a @c ParsedToken from a successful parse; the caller holds @c parse_token_mutex. */
struct ParsedTokenFill {
    static ParsedToken copy(pubnub_context_t* ctx, const pubnub_parsed_token_t& raw)
    {
        ParsedToken t;
        t.version_           = raw.version;
        t.timestamp_         = raw.timestamp;
        t.ttl_               = raw.ttl;
        t.authorized_uuid_   = copy_view(raw.authorized_uuid);
        t.channels_category_ = raw.channels_category_permissions;
        t.uuids_category_    = raw.uuids_category_permissions;
        t.channels_ =
            copy_resources(ctx, raw.channel_count, &pubnub_parsed_token_channel_at);
        t.groups_ =
            copy_resources(ctx, raw.group_count, &pubnub_parsed_token_group_at);
        t.uuids_ =
            copy_resources(ctx, raw.uuid_count, &pubnub_parsed_token_uuid_at);
        t.channel_patterns_ = copy_resources(
            ctx, raw.channel_pattern_count, &pubnub_parsed_token_channel_pattern_at);
        t.group_patterns_ = copy_resources(
            ctx, raw.group_pattern_count, &pubnub_parsed_token_group_pattern_at);
        t.uuid_patterns_ = copy_resources(
            ctx, raw.uuid_pattern_count, &pubnub_parsed_token_uuid_pattern_at);
        return t;
    }
};

} // namespace detail

/**
 * @brief Issues @c pubnub_grant_token; see @c Future for completion, release and threading.
 *
 * A moved-from @c Client returns an already complete future carrying
 * @c PUBNUB_ERR_NOT_INITIALIZED. Every other failure known before sending is the C layer's (see
 * the file comment) and takes no request slot; @c PUBNUB_ERR_QUEUE_FULL is the C call's own.
 */
inline Future<GrantTokenResult> Client::grant_token(const GrantTokenOptions& options)
{
    using F = Future<GrantTokenResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_grant_token_result);
    }

    const detail::CResourceList channels(options.channels);
    const detail::CResourceList groups(options.groups);
    const detail::CResourceList uuids(options.uuids);
    const detail::CResourceList channel_patterns(options.channel_patterns);
    const detail::CResourceList group_patterns(options.group_patterns);
    const detail::CResourceList uuid_patterns(options.uuid_patterns);
    if (channels.alloc_failed() || groups.alloc_failed() || uuids.alloc_failed()
        || channel_patterns.alloc_failed() || group_patterns.alloc_failed()
        || uuid_patterns.alloc_failed()) {
        return F::failed(PUBNUB_ERR_OUT_OF_MEMORY,
                         &detail::extract_grant_token_result);
    }

    pubnub_grant_token_opts_t c     = pubnub_grant_token_opts_t();
    c.ttl                           = options.ttl;
    c.channels                      = channels.data();
    c.channel_count                 = channels.size();
    c.groups                        = groups.data();
    c.group_count                   = groups.size();
    c.uuids                         = uuids.data();
    c.uuid_count                    = uuids.size();
    c.channel_patterns              = channel_patterns.data();
    c.channel_pattern_count         = channel_patterns.size();
    c.group_patterns                = group_patterns.data();
    c.group_pattern_count           = group_patterns.size();
    c.uuid_patterns                 = uuid_patterns.data();
    c.uuid_pattern_count            = uuid_patterns.size();
    c.channels_category_permissions = options.channels_category_permissions;
    c.uuids_category_permissions    = options.uuids_category_permissions;
    c.authorized_uuid               = detail::c_text(options.authorized_uuid);
    c.meta                          = detail::c_text(options.meta);
    c.timeout_ms                    = options.timeout_ms;
    return F(pubnub_grant_token(ctx_, &c), &detail::extract_grant_token_result);
}

/**
 * @brief Issues @c pubnub_revoke_token; see @c Future for completion, release and threading.
 *
 * Failures known before sending are the same as for @c grant_token (the C layer rejects a null or
 * empty token and a missing secret key).
 */
inline Future<RevokeTokenResult> Client::revoke_token(const RevokeTokenOptions& options)
{
    using F = Future<RevokeTokenResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_revoke_token_result);
    }

    pubnub_revoke_token_opts_t c = pubnub_revoke_token_opts_t();
    c.token                      = detail::c_text(options.token);
    c.timeout_ms                 = options.timeout_ms;
    return F(pubnub_revoke_token(ctx_, &c), &detail::extract_revoke_token_result);
}

/**
 * @brief Decodes @p token locally (@c pubnub_parse_token) into an owning @c ParsedToken.
 *
 * No request is sent. The C result views into the context's parse cache; they are copied here
 * under a process-wide lock before the next parse can replace them, so the result stays valid
 * after any later call. Calls from several threads, also on one @c Client, are serialized.
 *
 * Errors: @c PUBNUB_ERR_NOT_INITIALIZED for a moved-from @c Client (checked first),
 * @c PUBNUB_ERR_INVALID_ARGUMENT for a null or empty token (the C layer rejects the same),
 * @c PUBNUB_ERR_SERIALIZATION for a token that is not valid base64url CBOR,
 * @c PUBNUB_ERR_OUT_OF_MEMORY. A non-empty view must be NUL-terminated; text after an embedded
 * NUL is ignored.
 */
inline Result<ParsedToken> Client::parse_token(StringView token)
{
    if (ctx_ == nullptr) {
        return Error(PUBNUB_ERR_NOT_INITIALIZED);
    }

    pubnub_parse_token_opts_t opts = pubnub_parse_token_opts_t();
    opts.token                     = detail::c_text(token);

    std::lock_guard<std::mutex> lock(detail::parse_token_mutex());

    pubnub_parsed_token_t raw = pubnub_parsed_token_t();
    const pubnub_res_t    rc  = pubnub_parse_token(ctx_, &opts, &raw);
    if (rc != PUBNUB_OK) {
        return Error(rc);
    }
    // The copy runs under the lock; the allocation-failure handler returns after it is released.
    return detail::guard_alloc<Result<ParsedToken>>([&]() -> Result<ParsedToken> {
        return Result<ParsedToken>(detail::ParsedTokenFill::copy(ctx_, raw));
    });
}

} // namespace pubnub

#endif /* PUBNUB_ENABLE_PAM */

#endif /* PUBNUB_CPP_FEATURES_ACCESS_HPP */
