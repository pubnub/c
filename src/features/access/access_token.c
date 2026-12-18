/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "access_internal.h"

#if !PUBNUB_ENABLE_PAM
#error "access_token.c requires PUBNUB_ENABLE_PAM=ON - this translation "  \
    "unit has no meaning without the PAM feature. Check the CMake feature " \
    "gating in src/features/CMakeLists.txt."
#endif

#include "core/core_internal.h"
#include "core/pn_lock.h"
#include "core/protocol_common/pn_base64.h"
#include "pubnub/capabilities.h"

#include <stddef.h>
#include <string.h>

/**
 * @brief Convert base64url-encoded data to standard base64 in-place.
 *
 * Replaces `-` with `+` and `_` with `/`, then pads with `=` to
 * reach a multiple-of-4 length. The buffer must have capacity for
 * up to 3 extra padding bytes beyond @p len.
 *
 * @param buf     Mutable buffer containing base64url characters.
 * @param len     Length of the base64url data (excluding NUL).
 * @param cap     Total buffer capacity.
 * @param out_len Receives the padded length on success.
 * @return PUBNUB_OK on success, PUBNUB_ERR_BUFFER_TOO_SMALL if
 *         padding would exceed capacity.
 */
static pubnub_res_t base64url_to_base64(char* buf, size_t len, size_t cap, size_t* out_len)
{
    size_t pad_needed = (4 - (len & 3U)) & 3U;
    size_t i;

    if (len + pad_needed >= cap) {
        return PUBNUB_ERR_BUFFER_TOO_SMALL;
    }

    for (i = 0; i < len; ++i) {
        if ('-' == buf[i]) {
            buf[i] = '+';
        } else if ('_' == buf[i]) {
            buf[i] = '/';
        }
    }

    for (i = 0; i < pad_needed; ++i) {
        buf[len + i] = '=';
    }
    *out_len      = len + pad_needed;
    buf[*out_len] = '\0';

    return PUBNUB_OK;
}

/**
 * @brief Count entries in a CBOR map, or 0 if not a map / NULL.
 */
static size_t count_map_entries(const pn_cbor_value_t* map)
{
    if (NULL == map || PN_CBOR_MAP != map->type) {
        return 0;
    }
    return map->data.map.count;
}

/**
 * @brief Extract a resource permission entry at a given index from
 *        a CBOR resource map (keys are names, values are bitmasks).
 *
 * Names may be text or byte strings, matching how map keys are looked up.
 */
static pubnub_parsed_token_resource_t
get_resource_at_index(const pn_cbor_value_t* resource_map, size_t index)
{
    const pubnub_parsed_token_resource_t empty = {0};

    if (NULL == resource_map || PN_CBOR_MAP != resource_map->type) {
        return empty;
    }
    if (index >= resource_map->data.map.count) {
        return empty;
    }

    const pn_cbor_map_entry_t* entry = &resource_map->data.map.entries[index];
    if (NULL == entry->value || PN_CBOR_UINT != entry->value->type) {
        return empty;
    }

    pubnub_parsed_token_resource_t result;
    result.name.ptr = pn_cbor_string_view(entry->key, &result.name.len);
    if (NULL == result.name.ptr) {
        return empty;
    }
    result.permissions = (uint32_t)entry->value->data.uint_val;

    return result;
}

/**
 * @brief Return the @c meta."pn-projections"."res" (or "pat") map, or NULL.
 */
static const pn_cbor_value_t* get_projection_scope(const pn_cbor_value_t* root,
                                                   uint8_t is_pattern)
{
    const pn_cbor_value_t* meta  = pn_cbor_map_get(root, "meta", 4);
    const pn_cbor_value_t* block = pn_cbor_map_get(meta, "pn-projections", 14);
    const pn_cbor_value_t* scope =
        pn_cbor_map_get(block, is_pattern ? "pat" : "res", 3);

    return (NULL != scope && PN_CBOR_MAP == scope->type) ? scope : NULL;
}

/**
 * @brief Decode one projections entry (@c "datasync:<kind>:<id>" -> name).
 *
 * @return Non-zero when the entry is well-formed: a known kind prefix
 *         followed by a non-empty ID, and a non-empty string name.
 */
static int decode_projection(const pn_cbor_map_entry_t* entry,
                             uint8_t                    is_pattern,
                             pubnub_parsed_token_data_sync_projection_t* out)
{
    size_t      key_len  = 0;
    size_t      name_len = 0;
    const char* key      = pn_cbor_string_view(entry->key, &key_len);
    const char* name     = pn_cbor_string_view(entry->value, &name_len);
    int         kind;

    if (NULL == key || NULL == name || 0 == name_len) {
        return 0;
    }
    for (kind = (int)PUBNUB_ACCESS_DATA_SYNC_ENTITIES;
         kind <= (int)PUBNUB_ACCESS_DATA_SYNC_MEMBERSHIPS;
         ++kind) {
        const pubnub_access_data_sync_resource_t resource =
            (pubnub_access_data_sync_resource_t)kind;
        size_t      prefix_len = 0;
        const char* prefix = pn_access_data_sync_prefix(resource, &prefix_len);

        if (key_len > prefix_len && 0 == memcmp(key, prefix, prefix_len)) {
            out->resource = resource;
            out->id =
                (pubnub_string_view_t){key + prefix_len, key_len - prefix_len};
            out->projection = (pubnub_string_view_t){name, name_len};
            out->is_pattern = is_pattern;
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Walk the well-formed projections (exact resources, then patterns).
 *
 * @param root  Token root map.
 * @param index Projection to return, or SIZE_MAX to only count.
 * @param out   Receives the projection at @p index (may be NULL).
 * @return Number of well-formed projections visited: all of them when
 *         @p index is out of range, otherwise @p index + 1.
 */
static size_t walk_projections(const pn_cbor_value_t* root,
                               size_t                 index,
                               pubnub_parsed_token_data_sync_projection_t* out)
{
    size_t  seen = 0;
    uint8_t is_pattern;

    for (is_pattern = 0; is_pattern <= 1; ++is_pattern) {
        const pn_cbor_value_t* scope = get_projection_scope(root, is_pattern);
        size_t                 i;

        for (i = 0; NULL != scope && i < scope->data.map.count; ++i) {
            pubnub_parsed_token_data_sync_projection_t entry;

            if (!decode_projection(&scope->data.map.entries[i], is_pattern, &entry)) {
                continue;
            }
            if (seen++ == index) {
                if (NULL != out) {
                    *out = entry;
                }
                return seen;
            }
        }
    }
    return seen;
}

/**
 * @brief Navigate the CBOR tree to find a specific resource sub-map.
 *
 * Path: root -> @p section_key ("res" or "pat") -> @p type_key
 * ("chan", "grp", "uuid", "usr", or a "datasync:*" scope).
 */
static const pn_cbor_value_t* get_resource_submap(const pn_cbor_value_t* root,
                                                  const char* section_key,
                                                  size_t      section_key_len,
                                                  const char* type_key,
                                                  size_t      type_key_len)
{
    if (NULL == root) {
        return NULL;
    }

    pn_cbor_value_t* section = pn_cbor_map_get(root, section_key, section_key_len);
    if (NULL == section || PN_CBOR_MAP != section->type) {
        return NULL;
    }

    return pn_cbor_map_get(section, type_key, type_key_len);
}

/**
 * @brief Accessor helper: retrieve a resource entry from the cached
 *        parsed token for a given section/type at @p index.
 */
static pubnub_parsed_token_resource_t token_accessor(pubnub_context_t* ctx,
                                                     size_t            index,
                                                     const char* section_key,
                                                     size_t section_key_len,
                                                     const char* type_key,
                                                     size_t      type_key_len)
{
    const pubnub_parsed_token_resource_t empty = {0};

    if (NULL == ctx) {
        return empty;
    }

    const pn_access_token_state_t* state =
        (const pn_access_token_state_t*)pn_context_feature_state(
            ctx, PUBNUB_FEATURE_PAM);
    if (NULL == state || NULL == state->parsed_tree) {
        return empty;
    }

    const pn_cbor_value_t* submap = get_resource_submap(
        state->parsed_tree, section_key, section_key_len, type_key, type_key_len);

    return get_resource_at_index(submap, index);
}

/**
 * @brief Decode a base64url token string into its raw CBOR bytes.
 *
 * @param token     Base64url characters (@b borrowed).
 * @param token_len Number of characters in @p token (non-zero).
 * @param alloc     Allocator for the scratch and output buffers.
 * @param out_buf   Receives the allocator-owned decoded bytes on success.
 * @param out_len   Receives the decoded length on success.
 * @return PUBNUB_OK, PUBNUB_ERR_OUT_OF_MEMORY, or
 *         PUBNUB_ERR_SERIALIZATION when @p token is not valid base64url.
 */
static pubnub_res_t decode_token_bytes(const char*                  token,
                                       size_t                       token_len,
                                       pubnub_allocator_provider_t* alloc,
                                       uint8_t**                    out_buf,
                                       size_t*                      out_len)
{
    /* The base64url -> base64 conversion needs up to 3 pad chars + NUL. */
    const size_t work_cap = token_len + 4;
    char*        work_buf = (char*)PN_ALLOC(alloc, work_cap, 0);
    if (NULL == work_buf) {
        return PUBNUB_ERR_OUT_OF_MEMORY;
    }
    memcpy(work_buf, token, token_len);
    work_buf[token_len] = '\0';

    size_t b64_len = 0;
    pubnub_res_t rc = base64url_to_base64(work_buf, token_len, work_cap, &b64_len);
    if (PUBNUB_OK != rc) {
        PN_FREE(alloc, work_buf);
        return rc;
    }

    const size_t decoded_max = pn_base64_decoded_max_len(b64_len);
    uint8_t*     decoded_buf = (uint8_t*)PN_ALLOC(alloc, decoded_max, 0);
    if (NULL == decoded_buf) {
        PN_FREE(alloc, work_buf);
        return PUBNUB_ERR_OUT_OF_MEMORY;
    }

    size_t decoded_len = 0;
    rc = pn_base64_decode(work_buf, b64_len, decoded_buf, decoded_max, &decoded_len);
    PN_FREE(alloc, work_buf);
    if (PUBNUB_OK != rc) {
        PN_FREE(alloc, decoded_buf);
        return PUBNUB_ERR_SERIALIZATION;
    }

    *out_buf = decoded_buf;
    *out_len = decoded_len;
    return PUBNUB_OK;
}

/**
 * @brief Read the scalar token fields (@c v, @c t, @c ttl, @c uuid) and the
 *        category permissions (@c cat) into @p result.
 *
 * Fields that are absent or have an unexpected type are left untouched.
 */
static void read_token_scalars(const pn_cbor_value_t* root,
                               pubnub_parsed_token_t* result)
{
    const pn_cbor_value_t* v_node = pn_cbor_map_get(root, "v", 1);
    if (NULL != v_node && PN_CBOR_UINT == v_node->type) {
        result->version = (int32_t)v_node->data.uint_val;
    }

    const pn_cbor_value_t* t_node = pn_cbor_map_get(root, "t", 1);
    if (NULL != t_node && PN_CBOR_UINT == t_node->type) {
        result->timestamp = t_node->data.uint_val;
    }

    const pn_cbor_value_t* ttl_node = pn_cbor_map_get(root, "ttl", 3);
    if (NULL != ttl_node && PN_CBOR_UINT == ttl_node->type) {
        result->ttl = (uint32_t)ttl_node->data.uint_val;
    }

    const pn_cbor_value_t* uuid_node = pn_cbor_map_get(root, "uuid", 4);
    if (NULL != uuid_node && PN_CBOR_STRING == uuid_node->type) {
        result->authorized_uuid.ptr = uuid_node->data.string.ptr;
        result->authorized_uuid.len = uuid_node->data.string.len;
    }

    const pn_cbor_value_t* cat_node = pn_cbor_map_get(root, "cat", 3);
    const pn_cbor_value_t* cat_chan = pn_cbor_map_get(cat_node, "chan", 4);
    const pn_cbor_value_t* cat_uuid = pn_cbor_map_get(cat_node, "uuid", 4);
    if (NULL != cat_chan && PN_CBOR_UINT == cat_chan->type) {
        result->channels_category_permissions = (uint32_t)cat_chan->data.uint_val;
    }
    if (NULL != cat_uuid && PN_CBOR_UINT == cat_uuid->type) {
        result->uuids_category_permissions = (uint32_t)cat_uuid->data.uint_val;
    }
}

/**
 * @brief Number of entries in the @p key scope of a "res" / "pat" section.
 *
 * @return 0 when @p section or the scope is absent or not a map.
 */
static uint32_t scope_count(const pn_cbor_value_t* section,
                            const char*            key,
                            size_t                 key_len)
{
    return (uint32_t)count_map_entries(pn_cbor_map_get(section, key, key_len));
}

/**
 * @brief Fill the per-scope resource and pattern counts and the projection
 *        count of @p result.
 */
static void read_token_counts(const pn_cbor_value_t* root,
                              pubnub_parsed_token_t* result)
{
    const pn_cbor_value_t* res = pn_cbor_map_get(root, "res", 3);
    const pn_cbor_value_t* pat = pn_cbor_map_get(root, "pat", 3);

    result->channel_count          = scope_count(res, "chan", 4);
    result->group_count            = scope_count(res, "grp", 3);
    result->uuid_count             = scope_count(res, "uuid", 4);
    result->user_count             = scope_count(res, "usr", 3);
    result->data_sync_entity_count = scope_count(res, "datasync:entities", 17);
    result->data_sync_relationship_count =
        scope_count(res, "datasync:relationships", 22);
    result->data_sync_membership_count =
        scope_count(res, "datasync:memberships", 20);

    result->channel_pattern_count = scope_count(pat, "chan", 4);
    result->group_pattern_count   = scope_count(pat, "grp", 3);
    result->uuid_pattern_count    = scope_count(pat, "uuid", 4);
    result->user_pattern_count    = scope_count(pat, "usr", 3);
    result->data_sync_entity_pattern_count =
        scope_count(pat, "datasync:entities", 17);
    result->data_sync_relationship_pattern_count =
        scope_count(pat, "datasync:relationships", 22);
    result->data_sync_membership_pattern_count =
        scope_count(pat, "datasync:memberships", 20);

    result->data_sync_projection_count =
        (uint32_t)walk_projections(root, SIZE_MAX, NULL);
}

pubnub_res_t pn_access_parse_token_impl(const char*                  token,
                                        pubnub_allocator_provider_t* alloc,
                                        pn_access_token_state_t*     out)
{
    if (NULL == token || NULL == alloc || NULL == out) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    memset(out, 0, sizeof(*out));

    const size_t token_len = strlen(token);
    if (0 == token_len) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    uint8_t*     decoded_buf = NULL;
    size_t       decoded_len = 0;
    pubnub_res_t rc =
        decode_token_bytes(token, token_len, alloc, &decoded_buf, &decoded_len);
    if (PUBNUB_OK != rc) {
        return rc;
    }

    pn_cbor_value_t* root = pn_cbor_parse(decoded_buf, decoded_len, alloc);
    if (NULL == root || PN_CBOR_MAP != root->type) {
        pn_cbor_cleanup(root, alloc);
        PN_FREE(alloc, decoded_buf);
        return PUBNUB_ERR_SERIALIZATION;
    }

    read_token_scalars(root, &out->result);
    read_token_counts(root, &out->result);

    /* Render the whole metadata so members the SDK does not interpret stay
     * available to the caller. */
    const pn_cbor_value_t* meta_node = pn_cbor_map_get(root, "meta", 4);
    if (NULL != meta_node) {
        const size_t meta_len  = pn_cbor_to_json(meta_node, NULL, 0);
        char*        meta_json = (char*)PN_ALLOC(alloc, meta_len + 1, 0);

        if (NULL == meta_json) {
            pn_cbor_cleanup(root, alloc);
            PN_FREE(alloc, decoded_buf);
            memset(out, 0, sizeof(*out));
            return PUBNUB_ERR_OUT_OF_MEMORY;
        }
        (void)pn_cbor_to_json(meta_node, meta_json, meta_len);
        meta_json[meta_len]  = '\0';
        out->meta_json       = meta_json;
        out->result.meta.ptr = meta_json;
        out->result.meta.len = meta_len;
    }

    /*
     * Transfer ownership: the decoded buffer must remain alive because
     * CBOR string/bytes nodes alias it. Store both in the output state.
     */
    out->parsed_tree = root;
    out->decoded_buf = decoded_buf;

    return PUBNUB_OK;
}

pubnub_res_t pubnub_parse_token(pubnub_context_t*                ctx,
                                const pubnub_parse_token_opts_t* opts,
                                pubnub_parsed_token_t*           out_result)
{
    if (NULL == ctx || NULL == opts || NULL == out_result) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    if (NULL == opts->token || '\0' == opts->token[0]) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    memset(out_result, 0, sizeof(*out_result));

    pubnub_allocator_provider_t* alloc = pn_context_allocator(ctx);
    if (NULL == alloc || NULL == alloc->alloc || NULL == alloc->free) {
        return PUBNUB_ERR_NOT_INITIALIZED;
    }

    /* Decode the token. */
    pn_access_token_state_t new_state;
    pubnub_res_t rc = pn_access_parse_token_impl(opts->token, alloc, &new_state);
    if (PUBNUB_OK != rc) {
        return rc;
    }

    /* Allocate new persistent state for caching. */
    pn_access_token_state_t* cached = (pn_access_token_state_t*)PN_ALLOC(
        alloc, sizeof(pn_access_token_state_t), 0);
    if (NULL == cached) {
        pn_access_token_state_release(&new_state, alloc);
        return PUBNUB_ERR_OUT_OF_MEMORY;
    }
    memcpy(cached, &new_state, sizeof(*cached));

    /* Swap under the context lock (the background thread scans the feature
     * registry); release the previous state outside it. */
    pubnub_platform_provider_t* platform = pn_context_platform(ctx);
    pubnub_lock_t*              lock     = pn_context_mutex_mem(ctx);

    pn_ctx_lock(platform, lock);
    pn_access_token_state_t* prev =
        (pn_access_token_state_t*)pn_context_feature_state(ctx, PUBNUB_FEATURE_PAM);
    pn_context_set_feature_state(
        ctx, PUBNUB_FEATURE_PAM, cached, pn_access_token_state_cleanup);
    pn_ctx_unlock(platform, lock);

    if (NULL != prev) {
        pn_access_token_state_cleanup(prev, alloc);
    }

    *out_result = cached->result;

    return PUBNUB_OK;
}

pubnub_parsed_token_resource_t pubnub_parsed_token_channel_at(pubnub_context_t* ctx,
                                                              size_t index)
{
    return token_accessor(ctx, index, "res", 3, "chan", 4);
}

pubnub_parsed_token_resource_t pubnub_parsed_token_group_at(pubnub_context_t* ctx,
                                                            size_t index)
{
    return token_accessor(ctx, index, "res", 3, "grp", 3);
}

pubnub_parsed_token_resource_t pubnub_parsed_token_uuid_at(pubnub_context_t* ctx,
                                                           size_t index)
{
    return token_accessor(ctx, index, "res", 3, "uuid", 4);
}

pubnub_parsed_token_resource_t
pubnub_parsed_token_channel_pattern_at(pubnub_context_t* ctx, size_t index)
{
    return token_accessor(ctx, index, "pat", 3, "chan", 4);
}

pubnub_parsed_token_resource_t
pubnub_parsed_token_group_pattern_at(pubnub_context_t* ctx, size_t index)
{
    return token_accessor(ctx, index, "pat", 3, "grp", 3);
}

pubnub_parsed_token_resource_t
pubnub_parsed_token_uuid_pattern_at(pubnub_context_t* ctx, size_t index)
{
    return token_accessor(ctx, index, "pat", 3, "uuid", 4);
}

pubnub_parsed_token_resource_t pubnub_parsed_token_user_at(pubnub_context_t* ctx,
                                                           size_t index)
{
    return token_accessor(ctx, index, "res", 3, "usr", 3);
}

pubnub_parsed_token_resource_t
pubnub_parsed_token_user_pattern_at(pubnub_context_t* ctx, size_t index)
{
    return token_accessor(ctx, index, "pat", 3, "usr", 3);
}

pubnub_parsed_token_resource_t
pubnub_parsed_token_data_sync_entity_at(pubnub_context_t* ctx, size_t index)
{
    return token_accessor(ctx, index, "res", 3, "datasync:entities", 17);
}

pubnub_parsed_token_resource_t
pubnub_parsed_token_data_sync_relationship_at(pubnub_context_t* ctx, size_t index)
{
    return token_accessor(ctx, index, "res", 3, "datasync:relationships", 22);
}

pubnub_parsed_token_resource_t
pubnub_parsed_token_data_sync_membership_at(pubnub_context_t* ctx, size_t index)
{
    return token_accessor(ctx, index, "res", 3, "datasync:memberships", 20);
}

pubnub_parsed_token_resource_t
pubnub_parsed_token_data_sync_entity_pattern_at(pubnub_context_t* ctx, size_t index)
{
    return token_accessor(ctx, index, "pat", 3, "datasync:entities", 17);
}

pubnub_parsed_token_resource_t
pubnub_parsed_token_data_sync_relationship_pattern_at(pubnub_context_t* ctx,
                                                      size_t            index)
{
    return token_accessor(ctx, index, "pat", 3, "datasync:relationships", 22);
}

pubnub_parsed_token_resource_t
pubnub_parsed_token_data_sync_membership_pattern_at(pubnub_context_t* ctx,
                                                    size_t            index)
{
    return token_accessor(ctx, index, "pat", 3, "datasync:memberships", 20);
}

pubnub_parsed_token_data_sync_projection_t
pubnub_parsed_token_data_sync_projection_at(pubnub_context_t* ctx, size_t index)
{
    pubnub_parsed_token_data_sync_projection_t result = {0};

    if (NULL == ctx || SIZE_MAX == index) {
        return result;
    }

    const pn_access_token_state_t* state =
        (const pn_access_token_state_t*)pn_context_feature_state(
            ctx, PUBNUB_FEATURE_PAM);
    if (NULL == state || NULL == state->parsed_tree) {
        return result;
    }

    (void)walk_projections(state->parsed_tree, index, &result);
    return result;
}

void pn_access_token_state_release(pn_access_token_state_t*     state,
                                   pubnub_allocator_provider_t* alloc)
{
    if (NULL == state || NULL == alloc || NULL == alloc->free) {
        return;
    }

    pn_cbor_cleanup(state->parsed_tree, alloc);

    /* Free the decoded bytes buffer that CBOR nodes alias. */
    if (NULL != state->decoded_buf) {
        PN_FREE(alloc, state->decoded_buf);
    }
    if (NULL != state->meta_json) {
        PN_FREE(alloc, state->meta_json);
    }
    memset(state, 0, sizeof(*state));
}

void pn_access_token_state_cleanup(void* state, pubnub_allocator_provider_t* alloc)
{
    if (NULL == state || NULL == alloc || NULL == alloc->free) {
        return;
    }

    pn_access_token_state_release((pn_access_token_state_t*)state, alloc);
    PN_FREE(alloc, state);
}
