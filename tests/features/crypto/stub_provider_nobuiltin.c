/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @brief Stub crypto provider for a build with PN_USE_BUILTIN_CRYPTO=0.
 *
 * Defines the two cryptor constructors and the destroy hook that
 * crypto_api.c references, plus the allocator default hook. It
 * deliberately does NOT define pn_cryptor_aes_gcm_create: a custom
 * provider owes the SDK no GCM implementation.
 *
 * Both cryptors are deterministic XOR transforms with different keys
 * so a test can tell which cryptor handled a payload:
 *  - default ("ACRH"): XOR 0x5A, 16 metadata bytes filled with 0xA5.
 *  - legacy (0000):    XOR 0x33, no metadata, no header.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "pubnub/error.h"
#include "pubnub/providers/allocator.h"
#include "pubnub/providers/crypto.h"

#define STUB_ACRH_KEY       0x5A
#define STUB_LEGACY_KEY     0x33
#define STUB_ACRH_META_LEN  16
#define STUB_ACRH_META_FILL 0xA5

static void stub_xor(const uint8_t* in, size_t len, uint8_t* out, uint8_t key)
{
    size_t i;
    for (i = 0; i < len; ++i) {
        out[i] = (uint8_t)(in[i] ^ key);
    }
}

static size_t stub_encrypt_size(pubnub_crypto_provider_t* self, size_t len)
{
    (void)self;
    return len;
}

static pubnub_res_t stub_acrh_encrypt(pubnub_crypto_provider_t* self,
                                      const uint8_t*            input,
                                      size_t                    input_len,
                                      pubnub_encrypted_data_t*  output)
{
    (void)self;
    if (output->data_len < input_len || NULL == output->metadata
        || output->metadata_len < STUB_ACRH_META_LEN) {
        return PUBNUB_ERR_BUFFER_TOO_SMALL;
    }
    stub_xor(input, input_len, output->data, STUB_ACRH_KEY);
    output->data_len = input_len;
    memset(output->metadata, STUB_ACRH_META_FILL, STUB_ACRH_META_LEN);
    output->metadata_len = STUB_ACRH_META_LEN;
    return PUBNUB_OK;
}

static pubnub_res_t stub_acrh_decrypt(pubnub_crypto_provider_t*      self,
                                      const pubnub_encrypted_data_t* input,
                                      uint8_t*                       output,
                                      size_t*                        output_len)
{
    (void)self;
    if (STUB_ACRH_META_LEN != input->metadata_len || *output_len < input->data_len) {
        return PUBNUB_ERR_CRYPTO;
    }
    stub_xor(input->data, input->data_len, output, STUB_ACRH_KEY);
    *output_len = input->data_len;
    return PUBNUB_OK;
}

static pubnub_res_t stub_legacy_encrypt(pubnub_crypto_provider_t* self,
                                        const uint8_t*            input,
                                        size_t                    input_len,
                                        pubnub_encrypted_data_t*  output)
{
    (void)self;
    if (output->data_len < input_len) {
        return PUBNUB_ERR_BUFFER_TOO_SMALL;
    }
    stub_xor(input, input_len, output->data, STUB_LEGACY_KEY);
    output->data_len     = input_len;
    output->metadata_len = 0;
    return PUBNUB_OK;
}

static pubnub_res_t stub_legacy_decrypt(pubnub_crypto_provider_t*      self,
                                        const pubnub_encrypted_data_t* input,
                                        uint8_t*                       output,
                                        size_t* output_len)
{
    (void)self;
    if (*output_len < input->data_len) {
        return PUBNUB_ERR_CRYPTO;
    }
    stub_xor(input->data, input->data_len, output, STUB_LEGACY_KEY);
    *output_len = input->data_len;
    return PUBNUB_OK;
}

static pubnub_crypto_provider_t*
stub_create(const uint8_t id[4],
            pubnub_res_t (*enc)(pubnub_crypto_provider_t*,
                                const uint8_t*,
                                size_t,
                                pubnub_encrypted_data_t*),
            pubnub_res_t (*dec)(pubnub_crypto_provider_t*,
                                const pubnub_encrypted_data_t*,
                                uint8_t*,
                                size_t*))
{
    pubnub_crypto_provider_t* c = (pubnub_crypto_provider_t*)malloc(sizeof(*c));
    if (NULL == c) {
        return NULL;
    }
    memset(c, 0, sizeof(*c));
    memcpy(c->identifier, id, 4);
    c->encrypt_size = stub_encrypt_size;
    c->encrypt      = enc;
    c->decrypt      = dec;
    return c;
}

pubnub_crypto_provider_t*
pubnub_cryptor_aes_cbc_create(const char*                  cipher_key,
                              pubnub_allocator_provider_t* alloc);

pubnub_crypto_provider_t* pubnub_cryptor_aes_cbc_create(const char* cipher_key,
                                                        pubnub_allocator_provider_t* alloc)
{
    static const uint8_t id[4] = {'A', 'C', 'R', 'H'};
    (void)cipher_key;
    (void)alloc;
    return stub_create(id, stub_acrh_encrypt, stub_acrh_decrypt);
}

pubnub_crypto_provider_t*
pubnub_cryptor_legacy_create(const char*                  cipher_key,
                             int                          use_random_iv,
                             pubnub_allocator_provider_t* alloc);

pubnub_crypto_provider_t* pubnub_cryptor_legacy_create(const char* cipher_key,
                                                       int use_random_iv,
                                                       pubnub_allocator_provider_t* alloc)
{
    static const uint8_t id[4] = {0, 0, 0, 0};
    (void)cipher_key;
    (void)use_random_iv;
    (void)alloc;
    return stub_create(id, stub_legacy_encrypt, stub_legacy_decrypt);
}

void pubnub_cryptor_destroy(pubnub_crypto_provider_t* cryptor);

void pubnub_cryptor_destroy(pubnub_crypto_provider_t* cryptor)
{
    free(cryptor);
}

/* crypto_api.c resolves a NULL allocator through this hook; the test
 * always passes its own allocator, so NULL here is never used. */
pubnub_allocator_provider_t* pn_allocator_default(void);

pubnub_allocator_provider_t* pn_allocator_default(void)
{
    return NULL;
}
