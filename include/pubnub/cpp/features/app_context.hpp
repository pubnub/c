/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file features/app_context.hpp
 * @brief App Context (objects): UUID metadata, channel metadata, memberships
 * and channel members with their options and owning results (@c
 * PUBNUB_ENABLE_APP_CONTEXT).
 *
 * Every result is an owning value copied out of the C future before it is
 * released, so it has no tie to the @c Client or the request slot and may
 * outlive both. A field the reply does not carry reads as an empty string (or a
 * null @c Json), exactly the zero the C accessors return.
 *
 * Custom data: a set call takes the custom data either as raw JSON text (@c
 * custom, forwarded as is) or as a @c Json (@c custom_value); giving both is @c
 * PUBNUB_ERR_INVALID_ARGUMENT, as in C. The C API takes ownership of a @c
 * custom_value tree at the call and frees it on every path, success or failure
 * (verified in src/features/app_context: the body builders destroy the tree
 * when they attach it or when they fail, and the entry points discard it before
 * any early return). The wrapper therefore converts the borrowed @c Json to a
 * provider tree, hands it over and gives up its guard right after the C call
 * returned, whatever the call returned; it never destroys a tree the SDK owns
 * and never leaks one it built but did not hand over.
 *
 * Clearing a field: a field documented as clearable is cleared on the server by
 * passing
 * @c clear_value() (or any view whose data is @c clear_value_marker()); the
 * wrapper forwards the address unchanged. A null view leaves the field
 * untouched.
 *
 * Accessor lifetime follows the rule of the presence header: single accessors
 * return a const reference on an lvalue and the element by value on an rvalue.
 */

/*
 * Lifetime and argument notes that go with the accessor rule above.
 *
 * A const rvalue (a function returning a const result, or std::move of a const
 * object) binds the lvalue form, so a reference taken from it dangles once that
 * temporary ends; copy the result out of a const temporary first.
 *
 * Moved-from Client: PUBNUB_ERR_NOT_INITIALIZED is reported before the
 * arguments are checked, so it wins over PUBNUB_ERR_INVALID_ARGUMENT.
 *
 * Text views reach C as C strings: a non-empty view must be NUL-terminated at
 * data()[size()] and text after an embedded NUL is ignored. Raw custom text is
 * length-counted, so any non-empty view works there.
 */

#ifndef PUBNUB_CPP_FEATURES_APP_CONTEXT_HPP
#define PUBNUB_CPP_FEATURES_APP_CONTEXT_HPP

#include "pubnub/config.h"
#include "pubnub/types.h"

#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/**
 * @brief Address of the C clear-value sentinel (@c PUBNUB_CLEAR_VALUE).
 *
 * Static storage, never freed. The C layer compares it by address, never as text.
 */
inline const char* clear_value_marker() noexcept
{
    return pubnub_clear_value_marker;
}

/**
 * @brief View that clears a clearable App Context field (name, email, type, status, custom, ...).
 *
 * Its size is 1 so that it is never an empty view; the wrapper forwards @c data() unchanged.
 */
inline StringView clear_value() noexcept
{
    return StringView(pubnub_clear_value_marker, 1);
}

} // namespace pubnub

#if PUBNUB_ENABLE_APP_CONTEXT

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "pubnub/error.h"
#include "pubnub/features/app_context.h"
#include "pubnub/future.h"

#include "pubnub/cpp/client.hpp"
#include "pubnub/cpp/detail/callback_store.hpp"
#include "pubnub/cpp/detail/json_copy.hpp"
#include "pubnub/cpp/detail/payload.hpp"
#include "pubnub/cpp/future.hpp"
#if PUBNUB_ENABLE_SUBSCRIBE
#include "pubnub/cpp/listener.hpp"
#endif
#include "pubnub/cpp/json.hpp"
#include "pubnub/cpp/result.hpp"

namespace pubnub {

/** Bits of the @c include mask of every App Context option struct. */
struct AppContextInclude {
    /** Flag values (the @c PUBNUB_APP_CONTEXT_INCLUDE_* constants). */
    enum Flag : std::uint32_t {
        /** Return the @c custom field. */
        Custom = PUBNUB_APP_CONTEXT_INCLUDE_CUSTOM,
        /** Return the @c type field. */
        Type = PUBNUB_APP_CONTEXT_INCLUDE_TYPE,
        /** Return the @c status field. */
        Status = PUBNUB_APP_CONTEXT_INCLUDE_STATUS,
        /** Ask for the total count (sent as @c count=true, not inside @c include). */
        TotalCount = PUBNUB_APP_CONTEXT_INCLUDE_TOTAL_COUNT,
        /** Memberships and members: include the UUID object. */
        Uuid = PUBNUB_APP_CONTEXT_INCLUDE_UUID,
        /** Include the UUID object's custom data. */
        UuidCustom = PUBNUB_APP_CONTEXT_INCLUDE_UUID_CUSTOM,
        /** Include the UUID object's type. */
        UuidType = PUBNUB_APP_CONTEXT_INCLUDE_UUID_TYPE,
        /** Include the UUID object's status. */
        UuidStatus = PUBNUB_APP_CONTEXT_INCLUDE_UUID_STATUS,
        /** Memberships and members: include the channel object. */
        Channel = PUBNUB_APP_CONTEXT_INCLUDE_CHANNEL,
        /** Include the channel object's custom data. */
        ChannelCustom = PUBNUB_APP_CONTEXT_INCLUDE_CHANNEL_CUSTOM,
        /** Include the channel object's type. */
        ChannelType = PUBNUB_APP_CONTEXT_INCLUDE_CHANNEL_TYPE,
        /** Include the channel object's status. */
        ChannelStatus = PUBNUB_APP_CONTEXT_INCLUDE_CHANNEL_STATUS
    };
};

/** Owning copy of @c pubnub_uuid_metadata_t; absent fields are empty strings / null @c Json. */
struct UuidMetadata {
    /** UUID identifier. */
    std::string id;
    /** Display name. */
    std::string name;
    /** External system identifier. */
    std::string external_id;
    /** Profile image URL. */
    std::string profile_url;
    /** Email address. */
    std::string email;
    /** Application-defined type. */
    std::string type;
    /** Application-defined status. */
    std::string status;
    /** Custom data; null when absent or when it cannot be copied (raw node, too deep). */
    Json custom;
    /** Last update time (ISO 8601 text). */
    std::string updated;
    /** Entity tag, usable as @c if_match. */
    std::string etag;
};

/** Owning copy of @c pubnub_channel_metadata_t; absent fields are empty / null. */
struct ChannelMetadata {
    /** Channel identifier. */
    std::string id;
    /** Display name. */
    std::string name;
    /** Description. */
    std::string description;
    /** Application-defined type. */
    std::string type;
    /** Application-defined status. */
    std::string status;
    /** Custom data; null when absent or not copyable. */
    Json custom;
    /** Last update time (ISO 8601 text). */
    std::string updated;
    /** Entity tag, usable as @c if_match. */
    std::string etag;
};

/** Owning copy of @c pubnub_membership_t: a channel a UUID belongs to. */
struct Membership {
    /** The channel object (as far as the request included it). */
    ChannelMetadata channel;
    /** Membership status. */
    std::string status;
    /** Membership type. */
    std::string type;
    /** Membership custom data; null when absent or not copyable. */
    Json custom;
    /** Last update time. */
    std::string updated;
    /** Entity tag. */
    std::string etag;
};

/** Owning copy of @c pubnub_member_t: a UUID that belongs to a channel. */
struct Member {
    /** The UUID object (as far as the request included it). */
    UuidMetadata uuid;
    /** Membership status. */
    std::string status;
    /** Membership type. */
    std::string type;
    /** Membership custom data; null when absent or not copyable. */
    Json custom;
    /** Last update time. */
    std::string updated;
    /** Entity tag. */
    std::string etag;
};

/** Owning copy of @c pubnub_app_context_page_t. */
struct AppContextPage {
    /** Total number of objects on the server; 0 unless @c AppContextInclude::TotalCount was set. */
    std::uint32_t total_count = 0;
    /** Cursor of the next page; empty when there is none. */
    std::string next;
    /** Cursor of the previous page; empty when there is none. */
    std::string prev;
    /** Number of items on this page. */
    std::uint32_t count = 0;
};

/**
 * @brief Options of @c Client::get_all_uuid_metadata (mirror of
 *        @c pubnub_get_all_uuid_metadata_opts_t).
 *
 * Borrowed for the call only. A default-constructed value is @c PUBNUB_GET_ALL_UUID_METADATA_OPTS_INIT.
 */
struct GetAllUuidMetadataOptions {
    /** @c AppContextInclude bits; 0 asks for no optional field. */
    std::uint32_t include = 0;
    /** Maximum objects per page; 0 is the server default. */
    std::uint32_t limit = 0;
    /** Cursor to start after; null sends nothing. */
    StringView start;
    /** Cursor to end before; null sends nothing. */
    StringView end;
    /** Server-side filter expression; null sends nothing. */
    StringView filter;
    /** Sort expression such as @c "name:asc"; null sends nothing. */
    StringView sort;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::get_uuid_metadata (mirror of @c pubnub_get_uuid_metadata_opts_t).
 *
 * Borrowed for the call only. A null @c uuid means the context's user id. The default @c include
 * is @c AppContextInclude::Custom, as in C.
 */
struct GetUuidMetadataOptions {
    /** UUID to read; null uses the context user id. */
    StringView uuid;
    /** @c AppContextInclude bits. */
    std::uint32_t include = AppContextInclude::Custom;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::set_uuid_metadata (mirror of @c pubnub_set_uuid_metadata_opts_t).
 *
 * Borrowed for the call: the strings and the @c Json are converted or copied before the call
 * returns. Null text fields are not sent; @c clear_value() clears name, external_id,
 * profile_url, email, type, status and custom. @c custom and @c custom_value are mutually
 * exclusive (see the file comment for the ownership of the converted tree).
 */
struct SetUuidMetadataOptions {
    /** UUID to write; null uses the context user id. */
    StringView uuid;
    /** Display name (clearable). */
    StringView name;
    /** External identifier (clearable). */
    StringView external_id;
    /** Profile URL (clearable). */
    StringView profile_url;
    /** Email (clearable). */
    StringView email;
    /** Type (clearable). */
    StringView type;
    /** Status (clearable). */
    StringView status;
    /** Raw JSON text of the custom data (clearable); exclusive with @c custom_value. */
    StringView custom;
    /** Custom data as a @c Json, borrowed for the call; exclusive with @c custom. */
    const Json* custom_value = nullptr;
    /** @c AppContextInclude bits for the returned object (default: custom). */
    std::uint32_t include = AppContextInclude::Custom;
    /** Entity tag for a conditional update (@c If-Match); null sends no header. */
    StringView if_match;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** Options of @c Client::remove_uuid_metadata (mirror of @c pubnub_remove_uuid_metadata_opts_t). */
struct RemoveUuidMetadataOptions {
    /** UUID to remove; null uses the context user id. */
    StringView uuid;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** Options of @c Client::get_all_channel_metadata; same fields as @c GetAllUuidMetadataOptions. */
struct GetAllChannelMetadataOptions {
    /** @c AppContextInclude bits. */
    std::uint32_t include = 0;
    /** Maximum objects per page; 0 is the server default. */
    std::uint32_t limit = 0;
    /** Cursor to start after. */
    StringView start;
    /** Cursor to end before. */
    StringView end;
    /** Server-side filter expression. */
    StringView filter;
    /** Sort expression. */
    StringView sort;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** Options of @c Client::get_channel_metadata (default @c include: custom, as in C). */
struct GetChannelMetadataOptions {
    /** Channel to read (required, non-empty). */
    StringView channel;
    /** @c AppContextInclude bits. */
    std::uint32_t include = AppContextInclude::Custom;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::set_channel_metadata; rules as for @c SetUuidMetadataOptions.
 */
struct SetChannelMetadataOptions {
    /** Channel to write (required, non-empty). */
    StringView channel;
    /** Display name (clearable). */
    StringView name;
    /** Description (clearable). */
    StringView description;
    /** Type (clearable). */
    StringView type;
    /** Status (clearable). */
    StringView status;
    /** Raw JSON text of the custom data (clearable); exclusive with @c custom_value. */
    StringView custom;
    /** Custom data as a @c Json, borrowed for the call; exclusive with @c custom. */
    const Json* custom_value = nullptr;
    /** @c AppContextInclude bits for the returned object (default: custom). */
    std::uint32_t include = AppContextInclude::Custom;
    /** Entity tag for a conditional update. */
    StringView if_match;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** Options of @c Client::remove_channel_metadata. */
struct RemoveChannelMetadataOptions {
    /** Channel to remove (required, non-empty). */
    StringView channel;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** Options of @c Client::get_memberships (mirror of @c pubnub_get_memberships_opts_t). */
struct GetMembershipsOptions {
    /** UUID whose memberships to list; null uses the context user id. */
    StringView uuid;
    /** @c AppContextInclude bits. */
    std::uint32_t include = 0;
    /** Maximum entries per page; 0 is the server default. */
    std::uint32_t limit = 0;
    /** Cursor to start after. */
    StringView start;
    /** Cursor to end before. */
    StringView end;
    /** Server-side filter expression. */
    StringView filter;
    /** Sort expression. */
    StringView sort;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** One membership to add or update (mirror of @c pubnub_membership_input_t). */
struct MembershipInput {
    /** Channel identifier; a null view makes the call fail with @c PUBNUB_ERR_INVALID_ARGUMENT. */
    StringView channel_id;
    /** Membership status (clearable). */
    StringView status;
    /** Membership type (clearable). */
    StringView type;
    /** Raw JSON text of the custom data (clearable); exclusive with @c custom_value. */
    StringView custom;
    /** Custom data as a @c Json, borrowed for the call; exclusive with @c custom. */
    const Json* custom_value = nullptr;
};

/**
 * @brief Options of @c Client::set_memberships (mirror of @c pubnub_set_memberships_opts_t).
 *
 * At least one of @c set and @c remove must be non-empty. @c remove holds channel identifiers
 * only (the C layer ignores everything else of a removal).
 */
struct SetMembershipsOptions {
    /** UUID whose memberships change; null uses the context user id. */
    StringView uuid;
    /** Memberships to add or update. */
    std::vector<MembershipInput> set;
    /** Channel identifiers of memberships to remove. */
    std::vector<StringView> remove;
    /** @c AppContextInclude bits for the returned page. */
    std::uint32_t include = 0;
    /** Maximum entries per page; 0 is the server default. */
    std::uint32_t limit = 0;
    /** Cursor to start after. */
    StringView start;
    /** Cursor to end before. */
    StringView end;
    /** Server-side filter expression. */
    StringView filter;
    /** Sort expression. */
    StringView sort;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** Options of @c Client::get_channel_members (mirror of @c pubnub_get_channel_members_opts_t). */
struct GetChannelMembersOptions {
    /** Channel whose members to list (required, non-empty). */
    StringView channel;
    /** @c AppContextInclude bits. */
    std::uint32_t include = 0;
    /** Maximum entries per page; 0 is the server default. */
    std::uint32_t limit = 0;
    /** Cursor to start after. */
    StringView start;
    /** Cursor to end before. */
    StringView end;
    /** Server-side filter expression. */
    StringView filter;
    /** Sort expression. */
    StringView sort;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** One member to add or update (mirror of @c pubnub_member_input_t). */
struct MemberInput {
    /** UUID identifier; a null view makes the call fail with @c PUBNUB_ERR_INVALID_ARGUMENT. */
    StringView uuid_id;
    /** Member status (clearable). */
    StringView status;
    /** Member type (clearable). */
    StringView type;
    /** Raw JSON text of the custom data (clearable); exclusive with @c custom_value. */
    StringView custom;
    /** Custom data as a @c Json, borrowed for the call; exclusive with @c custom. */
    const Json* custom_value = nullptr;
};

/** Options of @c Client::set_channel_members; rules as for @c SetMembershipsOptions. */
struct SetChannelMembersOptions {
    /** Channel whose members change (required, non-empty). */
    StringView channel;
    /** Members to add or update. */
    std::vector<MemberInput> set;
    /** UUID identifiers of members to remove. */
    std::vector<StringView> remove;
    /** @c AppContextInclude bits for the returned page. */
    std::uint32_t include = 0;
    /** Maximum entries per page; 0 is the server default. */
    std::uint32_t limit = 0;
    /** Cursor to start after. */
    StringView start;
    /** Cursor to end before. */
    StringView end;
    /** Server-side filter expression. */
    StringView filter;
    /** Sort expression. */
    StringView sort;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

namespace detail {

/** Page plus items shared by the four list results (internal base). */
template <class Item> class AppContextItems {
  public:
    /** An empty page. */
    AppContextItems() = default;

    /** A page holding @p items, in order; built by the wrapper from the C accessors. */
    AppContextItems(AppContextPage page, std::vector<Item> items)
        : page_(std::move(page)), items_(std::move(items))
    {
    }

    /** Page fields (total count, cursors, count). */
    const AppContextPage& page() const& noexcept
    {
        return page_;
    }

    /** Rvalue form: by value. */
    AppContextPage page() &&
    {
        return std::move(page_);
    }

    /** Number of items copied. */
    std::size_t size() const noexcept
    {
        return items_.size();
    }

    /** Item at @p index; an empty item when out of range. */
    const Item& at(std::size_t index) const& noexcept
    {
        return index < items_.size() ? items_[index] : empty_item();
    }

    /** Rvalue form: by value. */
    Item at(std::size_t index) &&
    {
        return index < items_.size() ? std::move(items_[index]) : Item();
    }

    /** All items. */
    const std::vector<Item>& items() const& noexcept
    {
        return items_;
    }

    /** Rvalue form: by value. */
    std::vector<Item> items() &&
    {
        return std::move(items_);
    }

  private:
    static const Item& empty_item() noexcept
    {
        static const Item instance;
        return instance;
    }

    AppContextPage    page_;
    std::vector<Item> items_;
};

} // namespace detail

/** Result of @c Client::get_all_uuid_metadata: one page of UUID objects. */
class GetAllUuidMetadataResult : public detail::AppContextItems<UuidMetadata> {
  public:
    /** An empty page. */
    GetAllUuidMetadataResult() = default;

    /** A page holding @p uuids. */
    GetAllUuidMetadataResult(AppContextPage page, std::vector<UuidMetadata> uuids)
        : AppContextItems(std::move(page), std::move(uuids))
    {
    }

    /** Number of UUID objects on the page. */
    std::size_t uuid_count() const noexcept
    {
        return size();
    }

    /** UUID object at @p index; empty when out of range. */
    const UuidMetadata& uuid(std::size_t index) const& noexcept
    {
        return at(index);
    }

    /** Rvalue form: by value. */
    UuidMetadata uuid(std::size_t index) &&
    {
        return std::move(*this).at(index);
    }

    /** All UUID objects. */
    const std::vector<UuidMetadata>& uuids() const& noexcept
    {
        return items();
    }

    /** Rvalue form: by value. */
    std::vector<UuidMetadata> uuids() &&
    {
        return std::move(*this).items();
    }
};

/** Result of @c Client::get_all_channel_metadata: one page of channel objects. */
class GetAllChannelMetadataResult
    : public detail::AppContextItems<ChannelMetadata> {
  public:
    /** An empty page. */
    GetAllChannelMetadataResult() = default;

    /** A page holding @p channels. */
    GetAllChannelMetadataResult(AppContextPage               page,
                                std::vector<ChannelMetadata> channels)
        : AppContextItems(std::move(page), std::move(channels))
    {
    }

    /** Number of channel objects on the page. */
    std::size_t channel_count() const noexcept
    {
        return size();
    }

    /** Channel object at @p index; empty when out of range. */
    const ChannelMetadata& channel(std::size_t index) const& noexcept
    {
        return at(index);
    }

    /** Rvalue form: by value. */
    ChannelMetadata channel(std::size_t index) &&
    {
        return std::move(*this).at(index);
    }

    /** All channel objects. */
    const std::vector<ChannelMetadata>& channels() const& noexcept
    {
        return items();
    }

    /** Rvalue form: by value. */
    std::vector<ChannelMetadata> channels() &&
    {
        return std::move(*this).items();
    }
};

/** Result of @c Client::get_memberships: one page of memberships. */
class GetMembershipsResult : public detail::AppContextItems<Membership> {
  public:
    /** An empty page. */
    GetMembershipsResult() = default;

    /** A page holding @p memberships. */
    GetMembershipsResult(AppContextPage page, std::vector<Membership> memberships)
        : AppContextItems(std::move(page), std::move(memberships))
    {
    }

    /** Number of memberships on the page. */
    std::size_t membership_count() const noexcept
    {
        return size();
    }

    /** Membership at @p index; empty when out of range. */
    const Membership& membership(std::size_t index) const& noexcept
    {
        return at(index);
    }

    /** Rvalue form: by value. */
    Membership membership(std::size_t index) &&
    {
        return std::move(*this).at(index);
    }

    /** All memberships. */
    const std::vector<Membership>& memberships() const& noexcept
    {
        return items();
    }

    /** Rvalue form: by value. */
    std::vector<Membership> memberships() &&
    {
        return std::move(*this).items();
    }
};

/** Result of @c Client::set_memberships: the UUID's memberships after the change. */
class SetMembershipsResult : public detail::AppContextItems<Membership> {
  public:
    /** An empty page. */
    SetMembershipsResult() = default;

    /** A page holding @p memberships. */
    SetMembershipsResult(AppContextPage page, std::vector<Membership> memberships)
        : AppContextItems(std::move(page), std::move(memberships))
    {
    }

    /** Number of memberships on the page. */
    std::size_t membership_count() const noexcept
    {
        return size();
    }

    /** Membership at @p index; empty when out of range. */
    const Membership& membership(std::size_t index) const& noexcept
    {
        return at(index);
    }

    /** Rvalue form: by value. */
    Membership membership(std::size_t index) &&
    {
        return std::move(*this).at(index);
    }

    /** All memberships. */
    const std::vector<Membership>& memberships() const& noexcept
    {
        return items();
    }

    /** Rvalue form: by value. */
    std::vector<Membership> memberships() &&
    {
        return std::move(*this).items();
    }
};

/** Result of @c Client::get_channel_members: one page of members. */
class GetChannelMembersResult : public detail::AppContextItems<Member> {
  public:
    /** An empty page. */
    GetChannelMembersResult() = default;

    /** A page holding @p members. */
    GetChannelMembersResult(AppContextPage page, std::vector<Member> members)
        : AppContextItems(std::move(page), std::move(members))
    {
    }

    /** Number of members on the page. */
    std::size_t member_count() const noexcept
    {
        return size();
    }

    /** Member at @p index; empty when out of range. */
    const Member& member(std::size_t index) const& noexcept
    {
        return at(index);
    }

    /** Rvalue form: by value. */
    Member member(std::size_t index) &&
    {
        return std::move(*this).at(index);
    }

    /** All members. */
    const std::vector<Member>& members() const& noexcept
    {
        return items();
    }

    /** Rvalue form: by value. */
    std::vector<Member> members() &&
    {
        return std::move(*this).items();
    }
};

/** Result of @c Client::set_channel_members: the channel's members after the change. */
class SetChannelMembersResult : public detail::AppContextItems<Member> {
  public:
    /** An empty page. */
    SetChannelMembersResult() = default;

    /** A page holding @p members. */
    SetChannelMembersResult(AppContextPage page, std::vector<Member> members)
        : AppContextItems(std::move(page), std::move(members))
    {
    }

    /** Number of members on the page. */
    std::size_t member_count() const noexcept
    {
        return size();
    }

    /** Member at @p index; empty when out of range. */
    const Member& member(std::size_t index) const& noexcept
    {
        return at(index);
    }

    /** Rvalue form: by value. */
    Member member(std::size_t index) &&
    {
        return std::move(*this).at(index);
    }

    /** All members. */
    const std::vector<Member>& members() const& noexcept
    {
        return items();
    }

    /** Rvalue form: by value. */
    std::vector<Member> members() &&
    {
        return std::move(*this).items();
    }
};

namespace detail {

/** Single-object result shape shared by get/set UUID and channel results (internal base). */
template <class Item> class AppContextObject {
  public:
    /** An empty object. */
    AppContextObject() = default;

    /** Wraps @p metadata. */
    explicit AppContextObject(Item metadata) : metadata_(std::move(metadata)) {}

    /** The object (empty fields when the reply carried no data object). */
    const Item& metadata() const& noexcept
    {
        return metadata_;
    }

    /** Rvalue form: by value. */
    Item metadata() &&
    {
        return std::move(metadata_);
    }

  private:
    Item metadata_;
};

} // namespace detail

/** Result of @c Client::get_uuid_metadata. */
class GetUuidMetadataResult : public detail::AppContextObject<UuidMetadata> {
  public:
    /** An empty object. */
    GetUuidMetadataResult() = default;

    /** Wraps @p metadata. */
    explicit GetUuidMetadataResult(UuidMetadata metadata)
        : AppContextObject(std::move(metadata))
    {
    }
};

/** Result of @c Client::set_uuid_metadata: the object after the change. */
class SetUuidMetadataResult : public detail::AppContextObject<UuidMetadata> {
  public:
    /** An empty object. */
    SetUuidMetadataResult() = default;

    /** Wraps @p metadata. */
    explicit SetUuidMetadataResult(UuidMetadata metadata)
        : AppContextObject(std::move(metadata))
    {
    }
};

/** Result of @c Client::get_channel_metadata. */
class GetChannelMetadataResult : public detail::AppContextObject<ChannelMetadata> {
  public:
    /** An empty object. */
    GetChannelMetadataResult() = default;

    /** Wraps @p metadata. */
    explicit GetChannelMetadataResult(ChannelMetadata metadata)
        : AppContextObject(std::move(metadata))
    {
    }
};

/** Result of @c Client::set_channel_metadata: the object after the change. */
class SetChannelMetadataResult : public detail::AppContextObject<ChannelMetadata> {
  public:
    /** An empty object. */
    SetChannelMetadataResult() = default;

    /** Wraps @p metadata. */
    explicit SetChannelMetadataResult(ChannelMetadata metadata)
        : AppContextObject(std::move(metadata))
    {
    }
};

/** Result of @c Client::remove_uuid_metadata. The C API has no result accessor. */
class RemoveUuidMetadataResult {};

/** Result of @c Client::remove_channel_metadata. The C API has no result accessor. */
class RemoveChannelMetadataResult {};

namespace detail {

/** Text pointer of a clearable field: the sentinel address survives, other views as c_text. */
inline const char* clearable_text(StringView text) noexcept
{
    return text.data() == pubnub_clear_value_marker ? pubnub_clear_value_marker
                                                    : c_text(text);
}

inline void fill(pubnub_serialization_provider_t* serial,
                 const pubnub_channel_metadata_t& raw,
                 ChannelMetadata*                 out)
{
    out->id          = copy_view(raw.id);
    out->name        = copy_view(raw.name);
    out->description = copy_view(raw.description);
    out->type        = copy_view(raw.type);
    out->status      = copy_view(raw.status);
    copy_json_node(serial, raw.custom, &out->custom);
    out->updated = copy_view(raw.updated);
    out->etag    = copy_view(raw.etag);
}

inline void fill(pubnub_serialization_provider_t* serial,
                 const pubnub_uuid_metadata_t&    raw,
                 UuidMetadata*                    out)
{
    out->id          = copy_view(raw.id);
    out->name        = copy_view(raw.name);
    out->external_id = copy_view(raw.external_id);
    out->profile_url = copy_view(raw.profile_url);
    out->email       = copy_view(raw.email);
    out->type        = copy_view(raw.type);
    out->status      = copy_view(raw.status);
    copy_json_node(serial, raw.custom, &out->custom);
    out->updated = copy_view(raw.updated);
    out->etag    = copy_view(raw.etag);
}

inline void fill(pubnub_serialization_provider_t* serial,
                 const pubnub_membership_t&       raw,
                 Membership*                      out)
{
    fill(serial, raw.channel, &out->channel);
    out->status = copy_view(raw.status);
    out->type   = copy_view(raw.type);
    copy_json_node(serial, raw.custom, &out->custom);
    out->updated = copy_view(raw.updated);
    out->etag    = copy_view(raw.etag);
}

inline void fill(pubnub_serialization_provider_t* serial,
                 const pubnub_member_t&           raw,
                 Member*                          out)
{
    fill(serial, raw.uuid, &out->uuid);
    out->status = copy_view(raw.status);
    out->type   = copy_view(raw.type);
    copy_json_node(serial, raw.custom, &out->custom);
    out->updated = copy_view(raw.updated);
    out->etag    = copy_view(raw.etag);
}

inline AppContextPage copy_page(const pubnub_app_context_page_t& raw)
{
    AppContextPage page;
    page.total_count = raw.total_count;
    page.next        = copy_view(raw.next);
    page.prev        = copy_view(raw.prev);
    page.count       = raw.count;
    return page;
}

/** Copies every item of a list reply with the C accessor @p item_at before anything is released. */
template <class Item, class Raw, class ItemAt>
inline void copy_items(pubnub_future_t       future,
                       const AppContextPage& page,
                       ItemAt                item_at,
                       std::vector<Item>*    out)
{
    pubnub_serialization_provider_t* serial = pubnub_serialization(future.ctx);
    out->reserve(page.count);
    for (std::uint32_t i = 0; i < page.count; ++i) {
        const Raw raw = item_at(future, i);
        Item      item;
        fill(serial, raw, &item);
        out->push_back(std::move(item));
    }
}

template <class Item, class Raw, class DataAt>
inline Item copy_object(pubnub_future_t future, DataAt data)
{
    const Raw raw = data(future);
    Item      item;
    fill(pubnub_serialization(future.ctx), raw, &item);
    return item;
}

inline GetAllUuidMetadataResult extract_get_all_uuid_metadata_result(pubnub_future_t future)
{
    const AppContextPage page =
        copy_page(pubnub_get_all_uuid_metadata_result(future));
    std::vector<UuidMetadata> items;
    copy_items<UuidMetadata, pubnub_uuid_metadata_t>(
        future, page, &pubnub_get_all_uuid_metadata_result_uuid_at, &items);
    return GetAllUuidMetadataResult(page, std::move(items));
}

inline GetUuidMetadataResult extract_get_uuid_metadata_result(pubnub_future_t future)
{
    return GetUuidMetadataResult(copy_object<UuidMetadata, pubnub_uuid_metadata_t>(
        future, &pubnub_get_uuid_metadata_result));
}

inline SetUuidMetadataResult extract_set_uuid_metadata_result(pubnub_future_t future)
{
    return SetUuidMetadataResult(copy_object<UuidMetadata, pubnub_uuid_metadata_t>(
        future, &pubnub_set_uuid_metadata_result));
}

inline RemoveUuidMetadataResult extract_remove_uuid_metadata_result(pubnub_future_t)
{
    return RemoveUuidMetadataResult();
}

inline GetAllChannelMetadataResult
extract_get_all_channel_metadata_result(pubnub_future_t future)
{
    const AppContextPage page =
        copy_page(pubnub_get_all_channel_metadata_result(future));
    std::vector<ChannelMetadata> items;
    copy_items<ChannelMetadata, pubnub_channel_metadata_t>(
        future, page, &pubnub_get_all_channel_metadata_result_channel_at, &items);
    return GetAllChannelMetadataResult(page, std::move(items));
}

inline GetChannelMetadataResult extract_get_channel_metadata_result(pubnub_future_t future)
{
    return GetChannelMetadataResult(
        copy_object<ChannelMetadata, pubnub_channel_metadata_t>(
            future, &pubnub_get_channel_metadata_result));
}

inline SetChannelMetadataResult extract_set_channel_metadata_result(pubnub_future_t future)
{
    return SetChannelMetadataResult(
        copy_object<ChannelMetadata, pubnub_channel_metadata_t>(
            future, &pubnub_set_channel_metadata_result));
}

inline RemoveChannelMetadataResult extract_remove_channel_metadata_result(pubnub_future_t)
{
    return RemoveChannelMetadataResult();
}

inline GetMembershipsResult extract_get_memberships_result(pubnub_future_t future)
{
    const AppContextPage page = copy_page(pubnub_get_memberships_result(future));
    std::vector<Membership> items;
    copy_items<Membership, pubnub_membership_t>(
        future, page, &pubnub_get_memberships_result_membership_at, &items);
    return GetMembershipsResult(page, std::move(items));
}

inline SetMembershipsResult extract_set_memberships_result(pubnub_future_t future)
{
    const AppContextPage page = copy_page(pubnub_set_memberships_result(future));
    std::vector<Membership> items;
    copy_items<Membership, pubnub_membership_t>(
        future, page, &pubnub_set_memberships_result_membership_at, &items);
    return SetMembershipsResult(page, std::move(items));
}

inline GetChannelMembersResult extract_get_channel_members_result(pubnub_future_t future)
{
    const AppContextPage page =
        copy_page(pubnub_get_channel_members_result(future));
    std::vector<Member> items;
    copy_items<Member, pubnub_member_t>(
        future, page, &pubnub_get_channel_members_result_member_at, &items);
    return GetChannelMembersResult(page, std::move(items));
}

inline SetChannelMembersResult extract_set_channel_members_result(pubnub_future_t future)
{
    const AppContextPage page =
        copy_page(pubnub_set_channel_members_result(future));
    std::vector<Member> items;
    copy_items<Member, pubnub_member_t>(
        future, page, &pubnub_set_channel_members_result_member_at, &items);
    return SetChannelMembersResult(page, std::move(items));
}

/** Copies the list parameters shared by the four paged calls into a C options struct. */
template <class COptions, class Options>
inline void fill_list_params(const Options& options, COptions* c) noexcept
{
    c->include = options.include;
    c->limit   = options.limit;
    c->start   = c_text(options.start);
    c->end     = c_text(options.end);
    c->filter  = c_text(options.filter);
    c->sort    = c_text(options.sort);
}

inline void fill_input(const MembershipInput& in, pubnub_membership_input_t* c) noexcept
{
    c->channel_id = c_text(in.channel_id);
}

inline void fill_input(const MemberInput& in, pubnub_member_input_t* c) noexcept
{
    c->uuid_id = c_text(in.uuid_id);
}

inline void fill_removal(StringView id, pubnub_membership_input_t* c) noexcept
{
    c->channel_id = c_text(id);
}

inline void fill_removal(StringView id, pubnub_member_input_t* c) noexcept
{
    c->uuid_id = c_text(id);
}

/** True when an input names its custom data twice (the C layer rejects that). */
template <class Input>
inline bool custom_twice(const std::vector<Input>& inputs) noexcept
{
    for (std::size_t i = 0; i < inputs.size(); ++i) {
        if (!inputs[i].custom.is_null() && inputs[i].custom_value != nullptr) {
            return true;
        }
    }
    return false;
}

/**
 * @brief The C input arrays of one set/remove call together with the trees behind them.
 *
 * The trees are guards until @c hand_over(): after the C call returned they all belong to the
 * SDK (it consumes every set entry's tree on every path), so @c hand_over() drops the guards
 * without destroying anything. Until then a throw or an early return destroys the trees.
 */
template <class CInput, class WInput> struct RelationBatch {
    std::vector<JsonTree> trees;
    std::vector<CInput>   set;
    std::vector<CInput>   remove;

    /**
     * Converts @p inputs and @p removals; the error code, or PUBNUB_OK. An allocation failure
     * is @c PUBNUB_ERR_OUT_OF_MEMORY with @c PN_CPP_CATCHES_BAD_ALLOC; the trees built so far stay
     * guards and are destroyed with the batch.
     */
    pubnub_res_t build(const std::vector<WInput>&       inputs,
                       const std::vector<StringView>&   removals,
                       pubnub_serialization_provider_t* serial)
    {
#if PN_CPP_CATCHES_BAD_ALLOC
        try {
            return build_unchecked(inputs, removals, serial);
        } catch (const std::bad_alloc&) {
            return PUBNUB_ERR_OUT_OF_MEMORY;
        }
#else
        return build_unchecked(inputs, removals, serial);
#endif
    }

    /** Gives up every guard; call right after the C call returned, whatever it returned. */
    void hand_over() noexcept
    {
        for (std::size_t i = 0; i < trees.size(); ++i) {
            trees[i].release();
        }
    }

    const CInput* set_data() const noexcept
    {
        return set.empty() ? nullptr : set.data();
    }

    const CInput* remove_data() const noexcept
    {
        return remove.empty() ? nullptr : remove.data();
    }

  private:
    pubnub_res_t build_unchecked(const std::vector<WInput>&       inputs,
                                 const std::vector<StringView>&   removals,
                                 pubnub_serialization_provider_t* serial)
    {
        trees.reserve(inputs.size());
        set.reserve(inputs.size());
        remove.reserve(removals.size());
        for (std::size_t i = 0; i < inputs.size(); ++i) {
            const WInput& in = inputs[i];
            CInput        c  = CInput();
            fill_input(in, &c);
            c.status     = clearable_text(in.status);
            c.type       = clearable_text(in.type);
            c.custom     = clearable_text(in.custom);
            c.custom_len = in.custom.size();
            if (in.custom_value != nullptr) {
                Result<JsonTree> tree = in.custom_value->to_tree(serial);
                if (!tree.ok()) {
                    return tree.error().code();
                }
                trees.push_back(tree.take());
                c.custom_value = trees.back().get();
            }
            set.push_back(c);
        }
        for (std::size_t i = 0; i < removals.size(); ++i) {
            CInput c = CInput();
            fill_removal(removals[i], &c);
            remove.push_back(c);
        }
        return PUBNUB_OK;
    }
};

} // namespace detail

/**
 * @brief Issues @c pubnub_get_all_uuid_metadata; see @c Future for completion and threading.
 *
 * A moved-from @c Client gives @c PUBNUB_ERR_NOT_INITIALIZED; the C call's own errors (queue full,
 * ...) come back unchanged as an already complete future.
 */
inline Future<GetAllUuidMetadataResult>
Client::get_all_uuid_metadata(const GetAllUuidMetadataOptions& options)
{
    using F = Future<GetAllUuidMetadataResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_get_all_uuid_metadata_result);
    }
    pubnub_get_all_uuid_metadata_opts_t c = pubnub_get_all_uuid_metadata_opts_t();
    detail::fill_list_params(options, &c);
    c.timeout_ms = options.timeout_ms;
    return F(pubnub_get_all_uuid_metadata(ctx_, &c),
             &detail::extract_get_all_uuid_metadata_result);
}

/** Issues @c pubnub_get_uuid_metadata; errors as for @c get_all_uuid_metadata. */
inline Future<GetUuidMetadataResult>
Client::get_uuid_metadata(const GetUuidMetadataOptions& options)
{
    using F = Future<GetUuidMetadataResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_get_uuid_metadata_result);
    }
    pubnub_get_uuid_metadata_opts_t c = pubnub_get_uuid_metadata_opts_t();
    c.uuid                            = detail::c_text(options.uuid);
    c.include                         = options.include;
    c.timeout_ms                      = options.timeout_ms;
    return F(pubnub_get_uuid_metadata(ctx_, &c),
             &detail::extract_get_uuid_metadata_result);
}

/**
 * @brief Issues @c pubnub_set_uuid_metadata.
 *
 * Failures known before sending: @c PUBNUB_ERR_NOT_INITIALIZED (moved-from), and
 * @c PUBNUB_ERR_INVALID_ARGUMENT when both @c custom and @c custom_value are set (C rejects the
 * same; nothing was converted). A @c Json conversion error comes back as its code. Past that the
 * tree is handed to the SDK, which frees it on every path (see the file comment).
 */
inline Future<SetUuidMetadataResult>
Client::set_uuid_metadata(const SetUuidMetadataOptions& options)
{
    using F = Future<SetUuidMetadataResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_set_uuid_metadata_result);
    }
    if (!options.custom.is_null() && options.custom_value != nullptr) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_set_uuid_metadata_result);
    }
    Result<detail::JsonTree> tree =
        detail::optional_tree(options.custom_value, pubnub_serialization(ctx_));
    if (!tree.ok()) {
        return F::failed(tree.error().code(),
                         &detail::extract_set_uuid_metadata_result);
    }

    pubnub_set_uuid_metadata_opts_t c = pubnub_set_uuid_metadata_opts_t();
    c.uuid                            = detail::c_text(options.uuid);
    c.name                            = detail::clearable_text(options.name);
    c.external_id  = detail::clearable_text(options.external_id);
    c.profile_url  = detail::clearable_text(options.profile_url);
    c.email        = detail::clearable_text(options.email);
    c.type         = detail::clearable_text(options.type);
    c.status       = detail::clearable_text(options.status);
    c.custom       = detail::clearable_text(options.custom);
    c.custom_len   = options.custom.size();
    c.custom_value = tree.value().get();
    c.include      = options.include;
    c.if_match     = detail::c_text(options.if_match);
    c.timeout_ms   = options.timeout_ms;

    const pubnub_future_t future = pubnub_set_uuid_metadata(ctx_, &c);
    // The SDK owns the tree now, also when the call failed: drop the guard without destroying.
    tree.value().release();
    return F(future, &detail::extract_set_uuid_metadata_result);
}

/** Issues @c pubnub_remove_uuid_metadata; errors as for @c get_all_uuid_metadata. */
inline Future<RemoveUuidMetadataResult>
Client::remove_uuid_metadata(const RemoveUuidMetadataOptions& options)
{
    using F = Future<RemoveUuidMetadataResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_remove_uuid_metadata_result);
    }
    pubnub_remove_uuid_metadata_opts_t c = pubnub_remove_uuid_metadata_opts_t();
    c.uuid                               = detail::c_text(options.uuid);
    c.timeout_ms                         = options.timeout_ms;
    return F(pubnub_remove_uuid_metadata(ctx_, &c),
             &detail::extract_remove_uuid_metadata_result);
}

/** Issues @c pubnub_get_all_channel_metadata; errors as for @c get_all_uuid_metadata. */
inline Future<GetAllChannelMetadataResult>
Client::get_all_channel_metadata(const GetAllChannelMetadataOptions& options)
{
    using F = Future<GetAllChannelMetadataResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_get_all_channel_metadata_result);
    }
    pubnub_get_all_channel_metadata_opts_t c =
        pubnub_get_all_channel_metadata_opts_t();
    detail::fill_list_params(options, &c);
    c.timeout_ms = options.timeout_ms;
    return F(pubnub_get_all_channel_metadata(ctx_, &c),
             &detail::extract_get_all_channel_metadata_result);
}

/**
 * @brief Issues @c pubnub_get_channel_metadata.
 *
 * An empty or null @c channel is @c PUBNUB_ERR_INVALID_ARGUMENT (C rejects the same, before it
 * takes a slot); otherwise errors as for @c get_all_uuid_metadata.
 */
inline Future<GetChannelMetadataResult>
Client::get_channel_metadata(const GetChannelMetadataOptions& options)
{
    using F = Future<GetChannelMetadataResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_get_channel_metadata_result);
    }
    if (!detail::has_c_text(options.channel)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_get_channel_metadata_result);
    }
    pubnub_get_channel_metadata_opts_t c = pubnub_get_channel_metadata_opts_t();
    c.channel                            = detail::c_text(options.channel);
    c.include                            = options.include;
    c.timeout_ms                         = options.timeout_ms;
    return F(pubnub_get_channel_metadata(ctx_, &c),
             &detail::extract_get_channel_metadata_result);
}

/**
 * @brief Issues @c pubnub_set_channel_metadata; ownership of @c custom_value as for
 *        @c set_uuid_metadata. An empty or null @c channel, or both custom forms, is
 *        @c PUBNUB_ERR_INVALID_ARGUMENT.
 */
inline Future<SetChannelMetadataResult>
Client::set_channel_metadata(const SetChannelMetadataOptions& options)
{
    using F = Future<SetChannelMetadataResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_set_channel_metadata_result);
    }
    if (!detail::has_c_text(options.channel)
        || (!options.custom.is_null() && options.custom_value != nullptr)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_set_channel_metadata_result);
    }
    Result<detail::JsonTree> tree =
        detail::optional_tree(options.custom_value, pubnub_serialization(ctx_));
    if (!tree.ok()) {
        return F::failed(tree.error().code(),
                         &detail::extract_set_channel_metadata_result);
    }

    pubnub_set_channel_metadata_opts_t c = pubnub_set_channel_metadata_opts_t();
    c.channel                            = detail::c_text(options.channel);
    c.name                               = detail::clearable_text(options.name);
    c.description  = detail::clearable_text(options.description);
    c.type         = detail::clearable_text(options.type);
    c.status       = detail::clearable_text(options.status);
    c.custom       = detail::clearable_text(options.custom);
    c.custom_len   = options.custom.size();
    c.custom_value = tree.value().get();
    c.include      = options.include;
    c.if_match     = detail::c_text(options.if_match);
    c.timeout_ms   = options.timeout_ms;

    const pubnub_future_t future = pubnub_set_channel_metadata(ctx_, &c);
    // The SDK owns the tree now, also when the call failed: drop the guard without destroying.
    tree.value().release();
    return F(future, &detail::extract_set_channel_metadata_result);
}

/** Issues @c pubnub_remove_channel_metadata; an empty channel is INVALID_ARGUMENT as in C. */
inline Future<RemoveChannelMetadataResult>
Client::remove_channel_metadata(const RemoveChannelMetadataOptions& options)
{
    using F = Future<RemoveChannelMetadataResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_remove_channel_metadata_result);
    }
    if (!detail::has_c_text(options.channel)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_remove_channel_metadata_result);
    }
    pubnub_remove_channel_metadata_opts_t c =
        pubnub_remove_channel_metadata_opts_t();
    c.channel    = detail::c_text(options.channel);
    c.timeout_ms = options.timeout_ms;
    return F(pubnub_remove_channel_metadata(ctx_, &c),
             &detail::extract_remove_channel_metadata_result);
}

/** Issues @c pubnub_get_memberships; errors as for @c get_all_uuid_metadata. */
inline Future<GetMembershipsResult>
Client::get_memberships(const GetMembershipsOptions& options)
{
    using F = Future<GetMembershipsResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_get_memberships_result);
    }
    pubnub_get_memberships_opts_t c = pubnub_get_memberships_opts_t();
    c.uuid                          = detail::c_text(options.uuid);
    detail::fill_list_params(options, &c);
    c.timeout_ms = options.timeout_ms;
    return F(pubnub_get_memberships(ctx_, &c),
             &detail::extract_get_memberships_result);
}

/**
 * @brief Issues @c pubnub_set_memberships.
 *
 * @c PUBNUB_ERR_INVALID_ARGUMENT before anything is converted: both @c set and
 * @c remove empty, or a @c set entry with both custom forms (C rejects the
 * same). A null channel id is forwarded and rejected by C after the other
 * entries' trees were handed over and freed. Every @c set entry's tree belongs
 * to the SDK once the C call was made, whatever it returned.
 */
inline Future<SetMembershipsResult>
Client::set_memberships(const SetMembershipsOptions& options)
{
    using F = Future<SetMembershipsResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_set_memberships_result);
    }
    if ((options.set.empty() && options.remove.empty())
        || detail::custom_twice(options.set)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_set_memberships_result);
    }
    detail::RelationBatch<pubnub_membership_input_t, MembershipInput> batch;
    const pubnub_res_t                                                built =
        batch.build(options.set, options.remove, pubnub_serialization(ctx_));
    if (built != PUBNUB_OK) {
        return F::failed(built, &detail::extract_set_memberships_result);
    }

    pubnub_set_memberships_opts_t c = pubnub_set_memberships_opts_t();
    c.uuid                          = detail::c_text(options.uuid);
    c.set                           = batch.set_data();
    c.set_count                     = batch.set.size();
    c.remove                        = batch.remove_data();
    c.remove_count                  = batch.remove.size();
    detail::fill_list_params(options, &c);
    c.timeout_ms = options.timeout_ms;

    const pubnub_future_t future = pubnub_set_memberships(ctx_, &c);
    batch.hand_over();
    return F(future, &detail::extract_set_memberships_result);
}

/** Issues @c pubnub_get_channel_members; an empty channel is INVALID_ARGUMENT as in C. */
inline Future<GetChannelMembersResult>
Client::get_channel_members(const GetChannelMembersOptions& options)
{
    using F = Future<GetChannelMembersResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_get_channel_members_result);
    }
    if (!detail::has_c_text(options.channel)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_get_channel_members_result);
    }
    pubnub_get_channel_members_opts_t c = pubnub_get_channel_members_opts_t();
    c.channel                           = detail::c_text(options.channel);
    detail::fill_list_params(options, &c);
    c.timeout_ms = options.timeout_ms;
    return F(pubnub_get_channel_members(ctx_, &c),
             &detail::extract_get_channel_members_result);
}

/**
 * @brief Issues @c pubnub_set_channel_members; rules as for @c set_memberships,
 * plus an empty or null @c channel is @c PUBNUB_ERR_INVALID_ARGUMENT.
 */
inline Future<SetChannelMembersResult>
Client::set_channel_members(const SetChannelMembersOptions& options)
{
    using F = Future<SetChannelMembersResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_set_channel_members_result);
    }
    if (!detail::has_c_text(options.channel)
        || (options.set.empty() && options.remove.empty())
        || detail::custom_twice(options.set)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_set_channel_members_result);
    }
    detail::RelationBatch<pubnub_member_input_t, MemberInput> batch;
    const pubnub_res_t                                        built =
        batch.build(options.set, options.remove, pubnub_serialization(ctx_));
    if (built != PUBNUB_OK) {
        return F::failed(built, &detail::extract_set_channel_members_result);
    }

    pubnub_set_channel_members_opts_t c = pubnub_set_channel_members_opts_t();
    c.channel                           = detail::c_text(options.channel);
    c.set                               = batch.set_data();
    c.set_count                         = batch.set.size();
    c.remove                            = batch.remove_data();
    c.remove_count                      = batch.remove.size();
    detail::fill_list_params(options, &c);
    c.timeout_ms = options.timeout_ms;

    const pubnub_future_t future = pubnub_set_channel_members(ctx_, &c);
    batch.hand_over();
    return F(future, &detail::extract_set_channel_members_result);
}

#if PUBNUB_ENABLE_SUBSCRIBE

namespace detail {

/** Text of member @p key of @p object; empty when absent or not a string (as the C decoder). */
inline std::string event_text(const JsonView& object, StringView key)
{
    Result<std::string> text = object[key].as_string();
    return text.ok() ? text.take() : std::string();
}

/** Custom data of @p object copied; null when absent or not copyable. */
inline Json event_custom(const JsonView& object)
{
    const JsonView custom = object["custom"];
    if (!custom.valid()) {
        return Json();
    }
    Result<Json> copied = custom.try_copy();
    return copied.ok() ? copied.take() : Json();
}

inline void decode_event_object(const JsonView& object, UuidMetadata* out)
{
    out->id          = event_text(object, "id");
    out->name        = event_text(object, "name");
    out->external_id = event_text(object, "externalId");
    out->profile_url = event_text(object, "profileUrl");
    out->email       = event_text(object, "email");
    out->type        = event_text(object, "type");
    out->status      = event_text(object, "status");
    out->custom      = event_custom(object);
    out->updated     = event_text(object, "updated");
    out->etag        = event_text(object, "eTag");
}

inline void decode_event_object(const JsonView& object, ChannelMetadata* out)
{
    out->id          = event_text(object, "id");
    out->name        = event_text(object, "name");
    out->description = event_text(object, "description");
    out->type        = event_text(object, "type");
    out->status      = event_text(object, "status");
    out->custom      = event_custom(object);
    out->updated     = event_text(object, "updated");
    out->etag        = event_text(object, "eTag");
}

} // namespace detail

inline Result<UuidMetadata> AppContextEvent::uuid_metadata() const
{
    return detail::guard_alloc<Result<UuidMetadata>>([this]() -> Result<UuidMetadata> {
        UuidMetadata value;
        detail::decode_event_object(data, &value);
        return Result<UuidMetadata>(std::move(value));
    });
}

inline Result<ChannelMetadata> AppContextEvent::channel_metadata() const
{
    return detail::guard_alloc<Result<ChannelMetadata>>(
        [this]() -> Result<ChannelMetadata> {
            ChannelMetadata value;
            detail::decode_event_object(data, &value);
            return Result<ChannelMetadata>(std::move(value));
        });
}

inline Result<Membership> AppContextEvent::membership() const
{
    return detail::guard_alloc<Result<Membership>>([this]() -> Result<Membership> {
        Membership value;
        detail::decode_event_object(data["channel"], &value.channel);
        value.status  = detail::event_text(data, "status");
        value.type    = detail::event_text(data, "type");
        value.custom  = detail::event_custom(data);
        value.updated = detail::event_text(data, "updated");
        value.etag    = detail::event_text(data, "eTag");
        return Result<Membership>(std::move(value));
    });
}

#endif /* PUBNUB_ENABLE_SUBSCRIBE */

} // namespace pubnub

#endif /* PUBNUB_ENABLE_APP_CONTEXT */

#endif /* PUBNUB_CPP_FEATURES_APP_CONTEXT_HPP */
