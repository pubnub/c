/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file features/crypto.hpp
 * @brief Payload crypto: @c CryptoModule (owner of a C crypto module), @c CryptoRef and the
 *        built-in cryptor factories @c Crypto::aes_cbc / @c Crypto::legacy (@c PUBNUB_ENABLE_CRYPTO).
 *
 * Naming: the cryptor interface of Task 5 is @c pubnub::Crypto (providers/crypto.hpp). It is the
 * only cryptor type: a built-in cryptor and a user's own implementation are both a @c Crypto, so
 * they mix freely in one @c CryptoModule. There is no separate @c CryptoProvider class.
 *
 * Ownership, verified against the C source (@c pubnub_crypto_module_create in
 * src/features/crypto/crypto_api.c sets @c owns_cryptors = 0 and @c pubnub_crypto_module_destroy
 * frees only the module struct for such a module; its header says the same): the C module
 * borrows the cryptors it is given. There is no legacy-style ownership transfer. The factories
 * @c pubnub_crypto_module_aes_cbc / @c pubnub_crypto_module_legacy are the opposite: the module
 * owns the cryptors it built and destroys them. @c CryptoModule hides the difference:
 *
 *  - @c CryptoModule::create takes its cryptors as @c std::unique_ptr, keeps them (and their C
 *    adapters) next to the C module and destroys the C module first, then the cryptors, exactly
 *    once. A failed @c create destroys the cryptors it was given.
 *  - A built-in @c Crypto owns its C cryptor (@c pubnub_cryptor_destroy in its destructor).
 *
 * The module is move-only. Moving keeps every pointer the C module holds valid (the adapters live
 * on the heap), and the moved-from object reports @c PUBNUB_ERR_NOT_INITIALIZED.
 *
 * Using a module as the @c Client's crypto: set @c Config::crypto_module to @c native_handle().
 * That pointer stays borrowed, so the module must outlive the @c Client. The context calls
 * @c init / @c deinit of the module's cryptors once per context, so a module shared by two
 * clients sees them twice; lifecycle-capable cryptors must tolerate that.
 *
 * Threads: a module has no mutable state; encrypt and decrypt may run concurrently on one module
 * if the cryptors allow it (the built-in ones do; user cryptors must, see @c Crypto).
 *
 * Allocation: every module and built-in cryptor uses the compiled-in default allocator (the C
 * entry points take an optional allocator; the wrapper passes none).
 *
 * Results are owning values copied out of C buffers, which the wrapper frees through
 * @c pubnub_crypto_module_free before returning.
 */

#ifndef PUBNUB_CPP_FEATURES_CRYPTO_HPP
#define PUBNUB_CPP_FEATURES_CRYPTO_HPP

#include "pubnub/config.h"

#if PUBNUB_ENABLE_CRYPTO

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "pubnub/error.h"
#include "pubnub/features/crypto.h"

#include "pubnub/cpp/detail/provider_adapter.hpp"
#include "pubnub/cpp/error.hpp"
#include "pubnub/cpp/providers/crypto.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

namespace detail {

/** A built-in C cryptor presented as a @c Crypto; it owns the C cryptor (internal). */
class BuiltinCryptor final : public Crypto {
  public:
    /** Takes ownership of @p cryptor (non-null). */
    explicit BuiltinCryptor(pubnub_crypto_provider_t* cryptor) noexcept
        : c_(cryptor)
    {
    }

    BuiltinCryptor(const BuiltinCryptor&)            = delete;
    BuiltinCryptor& operator=(const BuiltinCryptor&) = delete;

    ~BuiltinCryptor() override
    {
        pubnub_cryptor_destroy(c_);
    }

    unsigned capabilities() const noexcept override
    {
        unsigned caps = 0U;
        if (c_->hmac_sha256 != nullptr) {
            caps |= cap_hmac_sha256;
        }
        if (c_->init != nullptr && c_->deinit != nullptr) {
            caps |= cap_lifecycle;
        }
        return caps;
    }

    std::array<std::uint8_t, 4> identifier() const noexcept override
    {
        std::array<std::uint8_t, 4> id = {
            {0, 0, 0, 0}
        };
        std::memcpy(id.data(), c_->identifier, id.size());
        return id;
    }

    std::size_t encrypt_size(std::size_t plaintext_len) override
    {
        return c_->encrypt_size != nullptr ? c_->encrypt_size(c_, plaintext_len)
                                           : 0U;
    }

    pubnub_res_t encrypt(const std::uint8_t* input,
                         std::size_t         input_len,
                         EncryptedData&      output) override
    {
        return c_->encrypt != nullptr ? c_->encrypt(c_, input, input_len, &output)
                                      : PUBNUB_ERR_NOT_SUPPORTED;
    }

    pubnub_res_t decrypt(const EncryptedData& input,
                         std::uint8_t*        output,
                         std::size_t&         output_len) override
    {
        return c_->decrypt != nullptr
                 ? c_->decrypt(c_, &input, output, &output_len)
                 : PUBNUB_ERR_NOT_SUPPORTED;
    }

    pubnub_res_t hmac_sha256(const std::uint8_t* key,
                             std::size_t         key_len,
                             const std::uint8_t* data,
                             std::size_t         data_len,
                             std::uint8_t*       output,
                             std::size_t&        output_len) override
    {
        return c_->hmac_sha256 != nullptr
                 ? c_->hmac_sha256(c_, key, key_len, data, data_len, output, &output_len)
                 : PUBNUB_ERR_NOT_SUPPORTED;
    }

    bool init(const ProviderDeps& deps) override
    {
        return c_->init == nullptr || c_->init(c_, &deps) == 0;
    }

    void deinit() override
    {
        if (c_->deinit != nullptr) {
            c_->deinit(c_);
        }
    }

  private:
    pubnub_crypto_provider_t* c_;
};

/**
 * Wraps a freshly created C cryptor as a @c Crypto (internal). The cryptor is
 * released if the allocation of the wrapper throws, so it cannot leak.
 */
inline std::unique_ptr<Crypto> make_builtin(pubnub_crypto_provider_t* cryptor)
{
    struct Release {
        void operator()(pubnub_crypto_provider_t* each) const noexcept
        {
            pubnub_cryptor_destroy(each);
        }
    };

    std::unique_ptr<pubnub_crypto_provider_t, Release> guard(cryptor);
    std::unique_ptr<Crypto> wrapped(new BuiltinCryptor(cryptor));
    // Ownership moved to @c wrapped; the raw pointer returned here is
    // intentionally dropped. NOLINTNEXTLINE(bugprone-unused-return-value)
    guard.release();
    return wrapped;
}

/** Frees a buffer the module allocated, on every exit path (internal). */
class ModuleBuffer {
  public:
    ModuleBuffer(pubnub_crypto_module_t* module, void* ptr) noexcept
        : module_(module), ptr_(ptr)
    {
    }

    ModuleBuffer(const ModuleBuffer&)            = delete;
    ModuleBuffer& operator=(const ModuleBuffer&) = delete;

    ~ModuleBuffer()
    {
        pubnub_crypto_module_free(module_, ptr_);
    }

  private:
    pubnub_crypto_module_t* module_;
    void*                   ptr_;
};

/**
 * Everything one @c CryptoModule owns, on the heap so moves keep addresses (internal).
 *
 * The destructor body destroys the C module first; the members are destroyed afterwards, so the
 * adapters and the cryptors outlive the module that points at them.
 */
struct ModuleState {
    pubnub_crypto_module_t*              module = nullptr;
    std::unique_ptr<Crypto>              default_object;
    std::vector<std::unique_ptr<Crypto>> other_objects;
    std::vector<CryptoAdapter>           adapters;

    ModuleState() = default;

    ModuleState(const ModuleState&)            = delete;
    ModuleState& operator=(const ModuleState&) = delete;

    ~ModuleState()
    {
        pubnub_crypto_module_destroy(module);
    }
};

} // namespace detail

/**
 * @brief Non-owning view of a module's default cryptor (C
 *        @c pubnub_crypto_module_default_cryptor).
 *
 * Valid while the module it came from is alive and unmoved-from; it must not be kept past that.
 * A default-constructed or moved-from-module reference is not @c valid().
 */
class CryptoRef {
  public:
    CryptoRef() = default;

    /** Wraps @p cryptor, borrowed from a module; null gives an invalid reference. */
    explicit CryptoRef(pubnub_crypto_provider_t* cryptor) noexcept : c_(cryptor)
    {
    }

    /** True when the reference points at a cryptor. */
    bool valid() const noexcept
    {
        return c_ != nullptr;
    }

    /** The cryptor's 4-byte algorithm identifier; all zero for an invalid reference. */
    std::array<std::uint8_t, 4> identifier() const noexcept
    {
        std::array<std::uint8_t, 4> id = {
            {0, 0, 0, 0}
        };
        if (c_ != nullptr) {
            std::memcpy(id.data(), c_->identifier, id.size());
        }
        return id;
    }

    /** The cryptor's own output size for @p plaintext_len bytes (without the module header); 0 on error. */
    std::size_t encrypt_size(std::size_t plaintext_len) const
    {
        return (c_ != nullptr && c_->encrypt_size != nullptr)
                 ? c_->encrypt_size(c_, plaintext_len)
                 : 0U;
    }

    /** The borrowed C cryptor, or null. */
    pubnub_crypto_provider_t* native_handle() const noexcept
    {
        return c_;
    }

  private:
    pubnub_crypto_provider_t* c_ = nullptr;
};

/**
 * @brief Move-only owner of a @c pubnub_crypto_module_t: encrypts with its default cryptor and
 *        decrypts with the cryptor named in the message (see the file comment for ownership).
 */
class CryptoModule {
  public:
    /**
     * @brief Module with AES-CBC (identifier @c ACRH) as default and legacy and AES-256-GCM
     * (@c ACGM, decrypt only) fallbacks (C @c pubnub_crypto_module_aes_cbc).
     *
     * @p key is read as a C string: a non-empty view must be NUL-terminated and
     * text after an embedded NUL is ignored. @p random_iv selects the IV mode
     * of the legacy fallback. A null key is @c PUBNUB_ERR_INVALID_ARGUMENT (C
     * returns @c NULL for it); an empty key is forwarded. @c PUBNUB_ERR_CRYPTO
     * when C cannot build the module (allocation or key derivation).
     */
    static Result<CryptoModule> aes_cbc(StringView key, bool random_iv);

    /**
     * @brief Module with the legacy cryptor as default and AES-CBC and AES-256-GCM (@c ACGM,
     *        decrypt only) fallbacks (C @c pubnub_crypto_module_legacy). Arguments and errors as for @c aes_cbc, where
     *        @p random_iv selects the legacy IV mode for encrypting too.
     */
    static Result<CryptoModule> legacy(StringView key, bool random_iv);

    /**
     * @brief Module over the given cryptors (C @c pubnub_crypto_module_create).
     *
     * @p default_cryptor encrypts; @p others are fallbacks for decrypting, matched by the
     * identifier in the message. The module takes ownership of all of them and releases them
     * after the C module (see the file comment); on failure they are destroyed here. The
     * cryptors' @c init / @c deinit are not called by the module, only by a context that uses it.
     *
     * Errors: @c PUBNUB_ERR_INVALID_ARGUMENT for a null default cryptor, a null entry in
     * @p others (C would dereference it) or more than @c PUBNUB_CFG_CRYPTO_MAX_FALLBACK_CRYPTORS
     * fallbacks (C returns @c NULL); @c PUBNUB_ERR_OUT_OF_MEMORY when C cannot allocate.
     */
    static Result<CryptoModule> create(std::unique_ptr<Crypto> default_cryptor,
                                       std::vector<std::unique_ptr<Crypto>> others =
                                           std::vector<std::unique_ptr<Crypto>>());

    CryptoModule(CryptoModule&&) noexcept            = default;
    CryptoModule& operator=(CryptoModule&&) noexcept = default;
    CryptoModule(const CryptoModule&)                = delete;
    CryptoModule& operator=(const CryptoModule&)     = delete;
    ~CryptoModule()                                  = default;

    /** The C module for @c Config::crypto_module (borrowed; null once moved from). */
    pubnub_crypto_module_t* native_handle() const noexcept
    {
        return state_ ? state_->module : nullptr;
    }

    /** Worst-case encrypted size for @p input_len bytes (header, metadata, ciphertext); 0 on error. */
    std::size_t encrypt_size(std::size_t input_len) const
    {
        return state_
                 ? pubnub_crypto_module_encrypt_size(state_->module, input_len)
                 : 0U;
    }

    /** Worst-case base64 size including the terminating NUL; 0 on error. */
    std::size_t encrypted_base64_size(std::size_t input_len) const
    {
        return state_ ? pubnub_crypto_module_encrypted_base64_size(state_->module,
                                                                   input_len)
                      : 0U;
    }

    /**
     * @brief Encrypts into the caller's buffer (C @c pubnub_crypto_module_encrypt_buf).
     *
     * @return The bytes written. A moved-from module is @c PUBNUB_ERR_NOT_INITIALIZED; otherwise
     * the C codes: @c PUBNUB_ERR_INVALID_ARGUMENT for a null @p output or a null @p input with a
     * non-zero length, @c PUBNUB_ERR_BUFFER_TOO_SMALL when @p output_cap is below
     * @c encrypt_size, @c PUBNUB_ERR_CRYPTO.
     */
    Result<std::size_t> encrypt_into(const std::uint8_t* input,
                                     std::size_t         input_len,
                                     std::uint8_t*       output,
                                     std::size_t         output_cap) const
    {
        if (!state_) {
            return Error(PUBNUB_ERR_NOT_INITIALIZED);
        }
        std::size_t        written = 0;
        const pubnub_res_t rc      = pubnub_crypto_module_encrypt_buf(
            state_->module, input, input_len, output, output_cap, &written);
        if (rc != PUBNUB_OK) {
            return Error(rc);
        }
        return written;
    }

    /**
     * @brief Decrypts into the caller's buffer (C @c pubnub_crypto_module_decrypt_buf).
     *
     * @return The bytes written. Errors as for @c encrypt_into; the C layer also rejects a null or
     * empty @p input and an @p output_cap below @p input_len, and answers @c PUBNUB_ERR_CRYPTO
     * for data that no cryptor of the module can read.
     */
    Result<std::size_t> decrypt_into(const std::uint8_t* input,
                                     std::size_t         input_len,
                                     std::uint8_t*       output,
                                     std::size_t         output_cap) const
    {
        if (!state_) {
            return Error(PUBNUB_ERR_NOT_INITIALIZED);
        }
        std::size_t        written = 0;
        const pubnub_res_t rc      = pubnub_crypto_module_decrypt_buf(
            state_->module, input, input_len, output, output_cap, &written);
        if (rc != PUBNUB_OK) {
            return Error(rc);
        }
        return written;
    }

    /** Encrypts to a new vector (C @c pubnub_crypto_module_encrypt); errors as for @c encrypt_into. */
    Result<std::vector<std::uint8_t>> encrypt(const std::uint8_t* input,
                                              std::size_t input_len) const
    {
        if (!state_) {
            return Error(PUBNUB_ERR_NOT_INITIALIZED);
        }
        std::uint8_t*      out = nullptr;
        std::size_t        len = 0;
        const pubnub_res_t rc  = pubnub_crypto_module_encrypt(
            state_->module, input, input_len, &out, &len);
        if (rc != PUBNUB_OK) {
            return Error(rc);
        }
        const detail::ModuleBuffer release(state_->module, out);
        return copy_bytes(out, len);
    }

    /** Decrypts to a new vector (C @c pubnub_crypto_module_decrypt); errors as for @c decrypt_into. */
    Result<std::vector<std::uint8_t>> decrypt(const std::uint8_t* input,
                                              std::size_t input_len) const
    {
        if (!state_) {
            return Error(PUBNUB_ERR_NOT_INITIALIZED);
        }
        std::uint8_t*      out = nullptr;
        std::size_t        len = 0;
        const pubnub_res_t rc  = pubnub_crypto_module_decrypt(
            state_->module, input, input_len, &out, &len);
        if (rc != PUBNUB_OK) {
            return Error(rc);
        }
        const detail::ModuleBuffer release(state_->module, out);
        return copy_bytes(out, len);
    }

    /** Encrypts and base64-encodes (C @c pubnub_crypto_module_encrypt_to_base64). */
    Result<std::string> encrypt_to_base64(const std::uint8_t* input,
                                          std::size_t         input_len) const
    {
        if (!state_) {
            return Error(PUBNUB_ERR_NOT_INITIALIZED);
        }
        char*              out = nullptr;
        std::size_t        len = 0;
        const pubnub_res_t rc  = pubnub_crypto_module_encrypt_to_base64(
            state_->module, input, input_len, &out, &len);
        if (rc != PUBNUB_OK) {
            return Error(rc);
        }
        const detail::ModuleBuffer release(state_->module, out);
        return detail::guard_alloc<Result<std::string>>(
            [out, len]() -> Result<std::string> {
                return Result<std::string>(std::string(out, len));
            });
    }

    /**
     * @brief Decodes base64 and decrypts (C @c pubnub_crypto_module_decrypt_from_base64).
     *
     * The text is length-counted, so it need not be NUL-terminated and an embedded NUL is data.
     * A null or empty view is @c PUBNUB_ERR_INVALID_ARGUMENT; text that is not base64 is
     * @c PUBNUB_ERR_CRYPTO.
     */
    Result<std::vector<std::uint8_t>> decrypt_from_base64(StringView base64) const
    {
        if (!state_) {
            return Error(PUBNUB_ERR_NOT_INITIALIZED);
        }
        std::uint8_t*      out = nullptr;
        std::size_t        len = 0;
        const pubnub_res_t rc  = pubnub_crypto_module_decrypt_from_base64(
            state_->module, base64.data(), base64.size(), &out, &len);
        if (rc != PUBNUB_OK) {
            return Error(rc);
        }
        const detail::ModuleBuffer release(state_->module, out);
        return copy_bytes(out, len);
    }

    /** The default cryptor, borrowed for the module's lifetime; invalid once moved from. */
    CryptoRef default_cryptor() const noexcept
    {
        return state_
                 ? CryptoRef(pubnub_crypto_module_default_cryptor(state_->module))
                 : CryptoRef();
    }

  private:
    explicit CryptoModule(std::unique_ptr<detail::ModuleState> state) noexcept
        : state_(std::move(state))
    {
    }

    /**
     * Result for a state whose @c module the C factory just filled in. The state is allocated
     * before the factory runs, so a throwing allocation cannot leak the module the factory made;
     * a failed factory leaves @c module null and the state is simply released here.
     */
    static Result<CryptoModule> adopt(std::unique_ptr<detail::ModuleState> state)
    {
        if (state->module == nullptr) {
            return Error(PUBNUB_ERR_CRYPTO, "crypto module creation failed");
        }
        return CryptoModule(std::move(state));
    }

    /** Copies a module-owned byte range; an allocation failure is OUT_OF_MEMORY (see result.hpp). */
    static Result<std::vector<std::uint8_t>> copy_bytes(const std::uint8_t* data,
                                                        std::size_t len)
    {
        return detail::guard_alloc<Result<std::vector<std::uint8_t>>>(
            [data, len]() -> Result<std::vector<std::uint8_t>> {
                return Result<std::vector<std::uint8_t>>(
                    std::vector<std::uint8_t>(data, data + len));
            });
    }

    std::unique_ptr<detail::ModuleState> state_;
};

inline Result<CryptoModule> CryptoModule::aes_cbc(StringView key, bool random_iv)
{
    if (key.is_null()) {
        return Error(PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return detail::guard_alloc<Result<CryptoModule>>([&]() -> Result<CryptoModule> {
        std::unique_ptr<detail::ModuleState> state(new detail::ModuleState());
        state->module = pubnub_crypto_module_aes_cbc(
            detail::c_text(key), random_iv ? 1 : 0, nullptr);
        return adopt(std::move(state));
    });
}

inline Result<CryptoModule> CryptoModule::legacy(StringView key, bool random_iv)
{
    if (key.is_null()) {
        return Error(PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return detail::guard_alloc<Result<CryptoModule>>([&]() -> Result<CryptoModule> {
        std::unique_ptr<detail::ModuleState> state(new detail::ModuleState());
        state->module = pubnub_crypto_module_legacy(
            detail::c_text(key), random_iv ? 1 : 0, nullptr);
        return adopt(std::move(state));
    });
}

inline Result<CryptoModule>
CryptoModule::create(std::unique_ptr<Crypto>              default_cryptor,
                     std::vector<std::unique_ptr<Crypto>> others)
{
    if (!default_cryptor
        || others.size() > static_cast<std::size_t>(
               PUBNUB_CFG_CRYPTO_MAX_FALLBACK_CRYPTORS)) {
        return Error(PUBNUB_ERR_INVALID_ARGUMENT);
    }
    for (const std::unique_ptr<Crypto>& each : others) {
        if (!each) {
            return Error(PUBNUB_ERR_INVALID_ARGUMENT);
        }
    }

    // Every allocation runs before the C module exists, so a failure unwinds only the state
    // (which owns the cryptors and is destroyed with them); no C module can leak.
    return detail::guard_alloc<Result<CryptoModule>>([&]() -> Result<CryptoModule> {
        std::unique_ptr<detail::ModuleState> state(new detail::ModuleState());
        state->default_object = std::move(default_cryptor);
        state->other_objects  = std::move(others);
        // Sized once, before binding: the C module keeps pointers to these elements.
        state->adapters.resize(1U + state->other_objects.size());
        state->adapters[0].bind(*state->default_object);
        std::vector<pubnub_crypto_provider_t*> fallbacks;
        fallbacks.reserve(state->other_objects.size());
        for (std::size_t i = 0; i < state->other_objects.size(); ++i) {
            state->adapters[i + 1U].bind(*state->other_objects[i]);
            fallbacks.push_back(&state->adapters[i + 1U].c);
        }

        state->module = pubnub_crypto_module_create(
            &state->adapters[0].c,
            fallbacks.empty() ? nullptr : fallbacks.data(),
            fallbacks.size(),
            nullptr);
        if (state->module == nullptr) {
            return Error(PUBNUB_ERR_OUT_OF_MEMORY,
                         "crypto module allocation failed");
        }
        return CryptoModule(std::move(state));
    });
}

inline Result<std::unique_ptr<Crypto>> Crypto::aes_cbc(StringView key)
{
    if (key.is_null()) {
        return Error(PUBNUB_ERR_INVALID_ARGUMENT);
    }
    pubnub_crypto_provider_t* c =
        pubnub_cryptor_aes_cbc_create(detail::c_text(key), nullptr);
    if (c == nullptr) {
        return Error(PUBNUB_ERR_CRYPTO, "cryptor creation failed");
    }
    return detail::guard_alloc<Result<std::unique_ptr<Crypto>>>(
        [c]() -> Result<std::unique_ptr<Crypto>> {
            return Result<std::unique_ptr<Crypto>>(detail::make_builtin(c));
        });
}

inline Result<std::unique_ptr<Crypto>> Crypto::legacy(StringView key, bool random_iv)
{
    if (key.is_null()) {
        return Error(PUBNUB_ERR_INVALID_ARGUMENT);
    }
    pubnub_crypto_provider_t* c = pubnub_cryptor_legacy_create(
        detail::c_text(key), random_iv ? 1 : 0, nullptr);
    if (c == nullptr) {
        return Error(PUBNUB_ERR_CRYPTO, "cryptor creation failed");
    }
    return detail::guard_alloc<Result<std::unique_ptr<Crypto>>>(
        [c]() -> Result<std::unique_ptr<Crypto>> {
            return Result<std::unique_ptr<Crypto>>(detail::make_builtin(c));
        });
}

} // namespace pubnub

#endif /* PUBNUB_ENABLE_CRYPTO */

#endif /* PUBNUB_CPP_FEATURES_CRYPTO_HPP */
