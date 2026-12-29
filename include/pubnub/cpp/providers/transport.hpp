/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file providers/transport.hpp
 * @brief C++ HTTP transport provider interface, adapted to @c pubnub_transport_provider_t.
 */

#ifndef PUBNUB_CPP_PROVIDERS_TRANSPORT_HPP
#define PUBNUB_CPP_PROVIDERS_TRANSPORT_HPP

#include "pubnub/error.h"
#include "pubnub/providers/provider_deps.h"
#include "pubnub/providers/transport.h"

#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/** Structured HTTP request (@c pubnub_http_request_t); every view in it is borrowed. */
using HttpRequest = pubnub_http_request_t;

/** Structured HTTP response (@c pubnub_http_response_t) that the transport fills. */
using HttpResponse = pubnub_http_response_t;

/** Shared providers handed to per-context @c init (@c pubnub_provider_deps_t), borrowed. */
using ProviderDeps = pubnub_provider_deps_t;

/**
 * @brief Per-context HTTP transport provider.
 *
 * Given to @c Config::transport as a @c std::unique_ptr: the @c Client owns it, uses it for its
 * one context only and destroys it after @c pubnub_destroy has returned. Do not share one
 * instance between clients.
 *
 * Threads: @c send, @c poll and @c cancel are never called concurrently with each other, so they
 * need no internal locking among themselves. While the SDK background thread runs they run on
 * it. Before it has started (it starts with the first @c Future::then; until then a request is
 * sent from the calling thread, with the context lock held) and on teardown, after it was joined,
 * they run on the application thread. Only @c wake, @c set_dns_servers, @c set_tls_ca_bundle and
 * @c set_tls_verify are called from other (application) threads while @c poll may run; they must
 * be safe against it. @c init and @c deinit run on the threads creating and destroying the
 * @c Client. No entry may call PubNub functions.
 *
 * Request and response: @c send gets both by reference. The request (including the views and
 * body it points to) stays valid until the request completes or is cancelled; keep the response
 * address and fill it from @c poll. The response body stays owned by the transport and must stay
 * valid until @c cancel releases the handle (the SDK calls @c cancel for completed requests too).
 *
 * Optional entries, declared with @c capabilities(); an undeclared entry leaves its C slot
 * @c NULL: without @c cap_wake new work waits for the next poll timeout, without
 * @c cap_lifecycle no per-context init/deinit runs, without @c cap_dns_servers
 * @c Client::set_dns_servers only stores the servers (they reach the transport through
 * @c ProviderDeps at init), and without @c cap_tls_ca_bundle or @c cap_tls_verify the matching
 * @c Client setter reports @c PUBNUB_ERR_NOT_SUPPORTED.
 *
 * Entries are never called from interrupt context and may block, but must not call PubNub
 * functions.
 *
 * Errors: a throw from @c send counts as immediate failure (the adapter sets the response to
 * @c PUBNUB_HTTP_ERROR / @c PUBNUB_ERR_TRANSPORT and returns no handle), from @c poll as a fatal
 * provider error (-1), from @c init as init failure, from @c set_dns_servers as
 * @c PUBNUB_ERR_INTERNAL; a throw from @c cancel, @c wake, @c deinit or the TLS setters is
 * swallowed.
 */
class Transport {
  public:
    /** Optional C entries this transport implements (bit flags for @c capabilities()). */
    enum Capability : unsigned {
        /** @c wake() (C @c wake). */
        cap_wake = 1U << 0U,
        /** @c init() and @c deinit() (C @c init / @c deinit). */
        cap_lifecycle = 1U << 1U,
        /** @c set_dns_servers() (C @c set_dns_servers). */
        cap_dns_servers = 1U << 2U,
        /** @c set_tls_ca_bundle() (C @c set_tls_ca_bundle). */
        cap_tls_ca_bundle = 1U << 3U,
        /** @c set_tls_verify() (C @c set_tls_verify). */
        cap_tls_verify = 1U << 4U
    };

    virtual ~Transport() = default;

    /**
     * @brief Optional entries implemented by this transport.
     *
     * Read once when the @c Client is created; must return the same value for
     * the transport's life.
     */
    virtual unsigned capabilities() const noexcept
    {
        return 0U;
    }

    /**
     * @brief Starts @p request (C @c send).
     *
     * @p response is zeroed by the SDK; set its @c completion from @c poll when
     * done.
     * @return Opaque non-null handle for @c cancel, or @c nullptr on immediate
     * failure, in which case set @c response.completion to @c PUBNUB_HTTP_ERROR
     * (the adapter does it when you leave it pending).
     */
    virtual void* send(HttpRequest& request, HttpResponse& response) = 0;

    /**
     * @brief Drives I/O for at most @p timeout_ms milliseconds (C @c poll).
     *
     * 0 is a non-blocking poll. @return Requests completed during the call, or
     * negative on a fatal provider error.
     */
    virtual int poll(unsigned int timeout_ms) = 0;

    /** @brief Cancels a pending request or releases a completed one (C @c cancel). */
    virtual void cancel(void* handle) = 0;

    /**
     * @brief Ends a blocking @c poll early (C @c wake); needs @c cap_wake.
     *
     * Called from any thread at any time; a spurious wake must be harmless.
     */
    virtual void wake() {}

    /**
     * @brief Per-context setup (C @c init); needs @c cap_lifecycle.
     *
     * @p deps stays valid for the context's lifetime. @return @c false to fail @c Client::create.
     */
    virtual bool init(const ProviderDeps& deps)
    {
        (void)deps;
        return true;
    }

    /** @brief Per-context teardown (C @c deinit); needs @c cap_lifecycle. */
    virtual void deinit() {}

    /**
     * @brief Replaces the DNS servers (C @c set_dns_servers); needs @c cap_dns_servers.
     *
     * Views are NUL-terminated C strings borrowed for the call; a null @p primary reverts to
     * system DNS. @return @c PUBNUB_OK or @c PUBNUB_ERR_NOT_SUPPORTED. The base version returns
     * @c PUBNUB_ERR_NOT_SUPPORTED.
     */
    virtual pubnub_res_t set_dns_servers(StringView primary, StringView secondary)
    {
        (void)primary;
        (void)secondary;
        return PUBNUB_ERR_NOT_SUPPORTED;
    }

    /**
     * @brief Replaces the TLS CA bundle (C @c set_tls_ca_bundle); needs @c cap_tls_ca_bundle.
     *
     * @p ca_pem is a NUL-terminated PEM chain borrowed for the call (copy it), or a null view for
     * the system store.
     */
    virtual void set_tls_ca_bundle(StringView ca_pem)
    {
        (void)ca_pem;
    }

    /** @brief Skips (@c true) or enforces TLS peer verification (C @c set_tls_verify). */
    virtual void set_tls_verify(bool skip_verify)
    {
        (void)skip_verify;
    }

  protected:
    Transport()                            = default;
    Transport(const Transport&)            = default;
    Transport& operator=(const Transport&) = default;
};

} // namespace pubnub

#endif /* PUBNUB_CPP_PROVIDERS_TRANSPORT_HPP */
