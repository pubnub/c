/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file string_view.hpp
 * @brief Non-owning string view for the C++11 wrapper.
 */

#ifndef PUBNUB_CPP_STRING_VIEW_HPP
#define PUBNUB_CPP_STRING_VIEW_HPP

#include <cstddef>
#include <cstring>
#include <string>

namespace pubnub {

/**
 * @brief Non-owning view of a byte range (C++11 has no @c std::string_view).
 *
 * The viewed bytes must outlive the view. A view built from a temporary @c std::string dangles
 * once the full expression ends; that is fine for an argument of a call that only reads it.
 *
 * A default-constructed view or one built from a null @c const char* has a null @c data() and
 * zero size; this is how "unset" is expressed for optional C string parameters. A view built from
 * @c "" is empty but not null.
 *
 * Views built from @c const char* or @c std::string are NUL-terminated at @c data()[size()].
 * Views built from an explicit (pointer, size) pair carry no such guarantee, and APIs that pass
 * the pointer to C (for example @c Config) require NUL termination and say so.
 */
class StringView {
  public:
    constexpr StringView() noexcept : data_(nullptr), size_(0) {}

    /** Null pointer gives the null view; otherwise measures with @c strlen. */
    StringView(const char* text) noexcept // NOLINT(google-explicit-constructor)
        : data_(text), size_(text != nullptr ? std::strlen(text) : 0)
    {
    }

    constexpr StringView(const char* data, std::size_t size) noexcept
        : data_(data), size_(size)
    {
    }

    StringView(const std::string& text) noexcept // NOLINT(google-explicit-constructor)
        : data_(text.data()), size_(text.size())
    {
    }

    constexpr const char* data() const noexcept
    {
        return data_;
    }

    constexpr std::size_t size() const noexcept
    {
        return size_;
    }

    constexpr bool empty() const noexcept
    {
        return size_ == 0;
    }

    constexpr bool is_null() const noexcept
    {
        return data_ == nullptr;
    }

    const char* begin() const noexcept
    {
        return data_;
    }

    const char* end() const noexcept
    {
        return data_ + size_;
    }

    /** Copies the bytes into an owning string. */
    std::string to_string() const
    {
        return size_ == 0 ? std::string() : std::string(data_, size_);
    }

    int compare(const StringView& other) const noexcept
    {
        const std::size_t common = size_ < other.size_ ? size_ : other.size_;
        const int order = common == 0 ? 0 : std::memcmp(data_, other.data_, common);
        if (order != 0) {
            return order;
        }
        if (size_ == other.size_) {
            return 0;
        }
        return size_ < other.size_ ? -1 : 1;
    }

  private:
    const char* data_;
    std::size_t size_;
};

inline bool operator==(const StringView& a, const StringView& b) noexcept
{
    return a.size() == b.size() && a.compare(b) == 0;
}

inline bool operator!=(const StringView& a, const StringView& b) noexcept
{
    return !(a == b);
}

inline bool operator<(const StringView& a, const StringView& b) noexcept
{
    return a.compare(b) < 0;
}

namespace detail {

/**
 * @brief Pointer to pass for a view to a C @c const char* parameter (internal).
 *
 * A null view stays @c NULL. A non-null empty view becomes @c "", because it need not be
 * NUL-terminated and the C side would call @c strlen on it (C text parameters, and the
 * length-counted ones whose length 0 means "call strlen"). A non-empty view is passed as is,
 * so for a parameter the C side reads up to a NUL it must be NUL-terminated at
 * @c data()[size()].
 */
inline const char* c_text(StringView text) noexcept
{
    return (text.data() != nullptr && text.size() == 0) ? "" : text.data();
}

/**
 * True when @p text holds at least one byte before its first NUL: the C layer's "not NULL and not
 * empty" test for a string argument (@c NULL == s || '\0' == s[0]). A null view, an empty view
 * and a view starting with a NUL byte all give false.
 */
inline bool has_c_text(StringView text) noexcept
{
    const char* c = c_text(text);
    return c != nullptr && c[0] != '\0';
}

} // namespace detail

} // namespace pubnub

#endif /* PUBNUB_CPP_STRING_VIEW_HPP */
