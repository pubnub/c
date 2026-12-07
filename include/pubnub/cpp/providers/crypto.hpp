/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file providers/crypto.hpp
 * @brief C++ payload crypto provider (cryptor) interface, adapted to
 *        @c pubnub_crypto_provider_t.
 */

#ifndef PUBNUB_CPP_PROVIDERS_CRYPTO_HPP
#define PUBNUB_CPP_PROVIDERS_CRYPTO_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>

#include "pubnub/config.h"
#include "pubnub/error.h"
#include "pubnub/providers/crypto.h"
#include "pubnub/providers/provider_deps.h"

#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/** Ciphertext plus algorithm metadata (@c pubnub_encrypted_data_t); buffers caller-owned. */
using EncryptedData = pubnub_encrypted_data_t;

/** Shared providers handed to per-context @c init (@c pubnub_provider_deps_t), borrowed. */
using ProviderDeps = pubnub_provider_deps_t;

/**
 * @brief Per-context payload cryptor (message encryption and decryption).
 *
 * Given to @c Config::crypto as a @c std::unique_ptr (crypto builds only,
 * @c PUBNUB_ENABLE_CRYPTO). The C config has no cryptor slot, only a crypto module, so the
 * @c Client creates a module (@c pubnub_crypto_module_create) with this cryptor as its default
 * and only cryptor, passes it as the context's crypto module, and destroys the module and then the
 * cryptor after @c pubnub_destroy has returned. Do not share one instance between clients.
 *
 * Threads: entries run on application threads (encrypting a payload being published) and on the
 * SDK background thread (decrypting received messages), concurrently. Implementations must be
 * safe for concurrent calls. No entry may call PubNub functions.
 *
 * Buffers: output buffers are owned by the caller and sized from @c encrypt_size; inputs are
 * borrowed for the call.
 *
 * Optional entries, declared with @c capabilities(); an undeclared entry leaves its C slot
 * @c NULL. @c cap_lifecycle: per-context @c init / @c deinit. @c cap_hmac_sha256:
 * @c hmac_sha256, reachable only by C code that calls the cryptor vtable directly (request
 * signing uses the build's crypto provider, not this cryptor).
 *
 * Entries are never called from interrupt context and may block, but must not call PubNub
 * functions.
 *
 * Errors: a throw from @c encrypt_size becomes 0 (error), from @c encrypt, @c decrypt or
 * @c hmac_sha256 @c PUBNUB_ERR_CRYPTO, from @c init init failure; a throw from @c deinit is
 * swallowed.
 */
class Crypto {
  public:
    /** Optional C entries this cryptor implements (bit flags for @c capabilities()). */
    enum Capability : unsigned {
        /** @c hmac_sha256() (C @c hmac_sha256). */
        cap_hmac_sha256 = 1U << 0U,
        /** @c init() and @c deinit() (C @c init / @c deinit). */
        cap_lifecycle = 1U << 1U
    };

    virtual ~Crypto() = default;

    /**
     * @brief Optional entries implemented by this cryptor.
     *
     * Read once when the @c Client is created; must return the same value for
     * the cryptor's life.
     */
    virtual unsigned capabilities() const noexcept
    {
        return 0U;
    }

    /**
     * @brief 4-byte algorithm identifier (C @c identifier field), all zero for legacy.
     *
     * Copied into the C vtable once, when the @c Client is created.
     */
    virtual std::array<std::uint8_t, 4> identifier() const noexcept = 0;

    /** @brief Output bytes @c encrypt needs for @p plaintext_len bytes; 0 on error. */
    virtual std::size_t encrypt_size(std::size_t plaintext_len) = 0;

    /**
     * @brief Encrypts @p input into the caller's buffers in @p output (C @c encrypt).
     *
     * On entry @c output.data_len / @c metadata_len are the capacities; on @c PUBNUB_OK set them
     * to the bytes written.
     */
    virtual pubnub_res_t encrypt(const std::uint8_t* input,
                                 std::size_t         input_len,
                                 EncryptedData&      output) = 0;

    /**
     * @brief Decrypts @p input into @p output (C @c decrypt).
     *
     * @p output_len is the capacity on entry and the bytes written on @c PUBNUB_OK.
     */
    virtual pubnub_res_t decrypt(const EncryptedData& input,
                                 std::uint8_t*        output,
                                 std::size_t&         output_len) = 0;

    /**
     * @brief HMAC-SHA256 of @p data with @p key (C @c hmac_sha256); needs @c cap_hmac_sha256.
     *
     * @p output_len is the capacity (at least 32) on entry and 32 on @c PUBNUB_OK. The base
     * version returns @c PUBNUB_ERR_NOT_SUPPORTED.
     */
    virtual pubnub_res_t hmac_sha256(const std::uint8_t* key,
                                     std::size_t         key_len,
                                     const std::uint8_t* data,
                                     std::size_t         data_len,
                                     std::uint8_t*       output,
                                     std::size_t&        output_len)
    {
        (void)key;
        (void)key_len;
        (void)data;
        (void)data_len;
        (void)output;
        (void)output_len;
        return PUBNUB_ERR_NOT_SUPPORTED;
    }

    /** @brief Per-context setup (needs @c cap_lifecycle); @return @c false to fail creation. */
    virtual bool init(const ProviderDeps& deps)
    {
        (void)deps;
        return true;
    }

    /** @brief Per-context teardown (needs @c cap_lifecycle). */
    virtual void deinit() {}

#if PUBNUB_ENABLE_CRYPTO
    /**
     * @brief Built-in AES-CBC cryptor (identifier @c ACRH; C @c pubnub_cryptor_aes_cbc_create).
     *
     * The returned cryptor owns its C cryptor and releases it in its destructor. @p key is read
     * as a C string (non-empty views must be NUL-terminated; text after an embedded NUL is
     * ignored); a null key is @c PUBNUB_ERR_INVALID_ARGUMENT and a C failure
     * @c PUBNUB_ERR_CRYPTO. Defined in @c pubnub/cpp/features/crypto.hpp, which @c pubnub.hpp
     * includes. Crypto builds only.
     */
    static Result<std::unique_ptr<Crypto>> aes_cbc(StringView key);

    /**
     * @brief Built-in legacy cryptor (identifier all zero; C @c pubnub_cryptor_legacy_create).
     *
     * @p random_iv selects a random IV per encryption (prepended to the ciphertext) instead of
     * the static IV. Arguments, errors and definition as for @c aes_cbc. Crypto builds only.
     */
    static Result<std::unique_ptr<Crypto>> legacy(StringView key, bool random_iv);
#endif

  protected:
    Crypto()                         = default;
    Crypto(const Crypto&)            = default;
    Crypto& operator=(const Crypto&) = default;
};

} // namespace pubnub

#endif /* PUBNUB_CPP_PROVIDERS_CRYPTO_HPP */
