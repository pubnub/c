/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file config.hpp
 * @brief C++ mirror of @c pubnub_config_t, plus the C++ provider slots.
 *
 * String fields are borrowed @c StringView values. @c pubnub_create deep-copies
 * every string it keeps, so they only need to outlive the @c to_c() result's
 * use in that call. A null view means "unset" (NULL in C) and a non-null empty
 * view becomes @c "" (it is never read). Because the C struct holds plain @c
 * const char*, each non-empty string view must be NUL-terminated at
 * @c data()[size()]; views built from @c const char* or @c std::string always
 * are, arbitrary substrings are not.
 *
 * Providers, per family, come from one of three sources:
 * - a C++ provider set with @c logger(), @c platform(), @c allocator(), @c transport(),
 *   @c serialization() or @c crypto(); the @c Client keeps it (see each setter);
 * - a raw C provider pointer in @c c_logger, @c c_platform, @c c_allocator, @c c_transport,
 *   @c c_serialization or @c crypto_module (the escape hatch). It stays borrowed: the wrapper
 *   never frees it, and it must outlive the @c Client;
 * - neither: the build's default provider for that family (@c PUBNUB_PROVIDER_*).
 * A C++ provider overrides the build default of its family only. Setting both a C++ provider and
 * the raw pointer of the same family makes @c Client::create fail with
 * @c PUBNUB_ERR_INVALID_ARGUMENT.
 *
 * A @c Config is move-only because it may own per-context providers. @c Client::create consumes
 * it.
 */

#ifndef PUBNUB_CPP_CONFIG_HPP
#define PUBNUB_CPP_CONFIG_HPP

#include <cstdint>
#include <memory>
#include <utility>

#include "pubnub/client.h"

#include "pubnub/cpp/providers/allocator.hpp"
#include "pubnub/cpp/providers/crypto.hpp"
#include "pubnub/cpp/providers/logger.hpp"
#include "pubnub/cpp/providers/platform.hpp"
#include "pubnub/cpp/providers/serialization.hpp"
#include "pubnub/cpp/providers/transport.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

class Client;

struct Config {
    StringView subscribe_key;
    StringView publish_key;
    StringView secret_key;
    StringView pnsdk_suffix;
    StringView pnsdk_override;
    StringView user_id;
    StringView auth_token;
    StringView origin;
    StringView dns_primary;
    StringView dns_secondary;

    unsigned int transaction_timeout_ms;
    unsigned int non_transaction_timeout_ms;

    pubnub_retry_configuration_t retry_configuration;

    std::uint32_t presence_timeout;
    std::uint32_t heartbeat_interval;

    StringView filter_expression;

    bool suppress_leave_events;

    /** Proxy host and credentials are borrowed C strings. */
    pubnub_proxy_config_t         proxy;
    pubnub_tcp_keepalive_config_t tcp_keepalive;

    /** Raw C providers (escape hatch): borrowed, never freed, must outlive the @c Client. */
    pubnub_allocator_provider_t*     c_allocator;
    pubnub_transport_provider_t*     c_transport;
    pubnub_serialization_provider_t* c_serialization;
    pubnub_platform_provider_t*      c_platform;
    /** Raw crypto module (C @c crypto_module): borrowed, conflicts with @c crypto(). */
    pubnub_crypto_module_t*   crypto_module;
    pubnub_logger_provider_t* c_logger;

    pubnub_log_level_t log_level;

    /** Starts from @c pubnub_config_defaults(). */
    Config() : Config(pubnub_config_defaults()) {}

    /** Starts from an arbitrary C config; its provider pointers become the raw providers. */
    explicit Config(const pubnub_config_t& c)
        : subscribe_key(c.subscribe_key), publish_key(c.publish_key),
          secret_key(c.secret_key), pnsdk_suffix(c.pnsdk_suffix),
          pnsdk_override(c.pnsdk_override), user_id(c.user_id),
          auth_token(c.auth_token), origin(c.origin),
          dns_primary(c.dns_primary), dns_secondary(c.dns_secondary),
          transaction_timeout_ms(c.transaction_timeout_ms),
          non_transaction_timeout_ms(c.non_transaction_timeout_ms),
          retry_configuration(c.retry_configuration),
          presence_timeout(c.presence_timeout),
          heartbeat_interval(c.heartbeat_interval),
          filter_expression(c.filter_expression),
          suppress_leave_events(c.suppress_leave_events != 0), proxy(c.proxy),
          tcp_keepalive(c.tcp_keepalive), c_allocator(c.allocator),
          c_transport(c.transport), c_serialization(c.serialization),
          c_platform(c.platform), crypto_module(c.crypto_module),
          c_logger(c.logger), log_level(c.log_level)
    {
    }

    Config(Config&&)                 = default;
    Config& operator=(Config&&)      = default;
    Config(const Config&)            = delete;
    Config& operator=(const Config&) = delete;
    ~Config()                        = default;

    /**
     * @brief Shared logger, registered next to the build's default logger.
     *
     * Each @c Client created from this config keeps a reference until @c pubnub_destroy has
     * returned. A null pointer clears the slot. See @c Logger for threads and errors.
     */
    Config& logger(std::shared_ptr<Logger> provider) noexcept
    {
        logger_ = std::move(provider);
        return *this;
    }

    /** @brief Shared platform; kept by each @c Client as for @c logger(). See @c Platform. */
    Config& platform(std::shared_ptr<Platform> provider) noexcept
    {
        platform_ = std::move(provider);
        return *this;
    }

    /** @brief Shared allocator; kept by each @c Client as for @c logger(). See @c Allocator. */
    Config& allocator(std::shared_ptr<Allocator> provider) noexcept
    {
        allocator_ = std::move(provider);
        return *this;
    }

    /**
     * @brief Per-context transport, owned by the @c Client created from this config.
     *
     * Destroyed after @c pubnub_destroy has returned, or by a failed @c Client::create.
     * See @c Transport.
     */
    Config& transport(std::unique_ptr<Transport> provider) noexcept
    {
        transport_ = std::move(provider);
        return *this;
    }

    /** @brief Per-context serialization; owned as for @c transport(). See @c Serialization. */
    Config& serialization(std::unique_ptr<Serialization> provider) noexcept
    {
        serialization_ = std::move(provider);
        return *this;
    }

    /**
     * @brief Per-context payload cryptor; owned as for @c transport(). See @c Crypto.
     *
     * Crypto builds only (@c PUBNUB_ENABLE_CRYPTO); otherwise @c Client::create reports
     * @c PUBNUB_ERR_NOT_SUPPORTED.
     */
    Config& crypto(std::unique_ptr<Crypto> provider) noexcept
    {
        crypto_ = std::move(provider);
        return *this;
    }

    /** The C++ logger, or null. */
    const std::shared_ptr<Logger>& logger() const noexcept
    {
        return logger_;
    }

    /** The C++ platform, or null. */
    const std::shared_ptr<Platform>& platform() const noexcept
    {
        return platform_;
    }

    /** The C++ allocator, or null. */
    const std::shared_ptr<Allocator>& allocator() const noexcept
    {
        return allocator_;
    }

    /** The C++ transport (still owned by this config), or @c nullptr. */
    Transport* transport() const noexcept
    {
        return transport_.get();
    }

    /** The C++ serialization (still owned by this config), or @c nullptr. */
    Serialization* serialization() const noexcept
    {
        return serialization_.get();
    }

    /** The C++ cryptor (still owned by this config), or @c nullptr. */
    Crypto* crypto() const noexcept
    {
        return crypto_.get();
    }

    /**
     * @brief Produces the C config. Strings and raw providers stay borrowed from this object.
     *
     * C++ providers are not represented: @c Client::create replaces the provider fields with its
     * adapters. Any C field not mirrored here keeps its @c pubnub_config_defaults() value.
     */
    pubnub_config_t to_c() const
    {
        pubnub_config_t c            = pubnub_config_defaults();
        c.subscribe_key              = detail::c_text(subscribe_key);
        c.publish_key                = detail::c_text(publish_key);
        c.secret_key                 = detail::c_text(secret_key);
        c.pnsdk_suffix               = detail::c_text(pnsdk_suffix);
        c.pnsdk_override             = detail::c_text(pnsdk_override);
        c.user_id                    = detail::c_text(user_id);
        c.auth_token                 = detail::c_text(auth_token);
        c.origin                     = detail::c_text(origin);
        c.dns_primary                = detail::c_text(dns_primary);
        c.dns_secondary              = detail::c_text(dns_secondary);
        c.transaction_timeout_ms     = transaction_timeout_ms;
        c.non_transaction_timeout_ms = non_transaction_timeout_ms;
        c.retry_configuration        = retry_configuration;
        c.presence_timeout           = presence_timeout;
        c.heartbeat_interval         = heartbeat_interval;
        c.filter_expression          = detail::c_text(filter_expression);
        c.suppress_leave_events      = suppress_leave_events ? 1 : 0;
        c.proxy                      = proxy;
        c.tcp_keepalive              = tcp_keepalive;
        c.allocator                  = c_allocator;
        c.transport                  = c_transport;
        c.serialization              = c_serialization;
        c.platform                   = c_platform;
        c.crypto_module              = crypto_module;
        c.logger                     = c_logger;
        c.log_level                  = log_level;
        return c;
    }

  private:
    friend class Client;

    std::shared_ptr<Logger>        logger_;
    std::shared_ptr<Platform>      platform_;
    std::shared_ptr<Allocator>     allocator_;
    std::unique_ptr<Transport>     transport_;
    std::unique_ptr<Serialization> serialization_;
    std::unique_ptr<Crypto>        crypto_;
};

} // namespace pubnub

#endif /* PUBNUB_CPP_CONFIG_HPP */
