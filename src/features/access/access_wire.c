/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "access_internal.h"

#if !PUBNUB_ENABLE_PAM
#error "access_wire.c requires PUBNUB_ENABLE_PAM=ON"
#endif

#include "core/pn_format.h"
#include "core/protocol_common/pn_url_encode.h"
#include "core/runtime/middleware/middleware_internal.h"

#include <string.h>

/** Expand a string literal into its pointer and length (without NUL). */
#define PN_LIT(s) (s), (sizeof(s) - 1U)

/** Metadata member that carries Data Sync projections. */
static const char kProjectionsKey[] = "pn-projections";

/**
 * @brief One permission map inside a "resources" or "patterns" object.
 */
typedef struct pn_access_scope_member {
    /** JSON key of the map. */
    const char* key;
    /** Length of @c key. */
    size_t key_len;
    /** Entries to emit (borrowed, may be NULL when @c count is 0). */
    const pubnub_access_resource_permission_t* perms;
    /** Number of entries in @c perms. */
    size_t count;
    /** Non-zero to emit the map even when empty. The legacy channel, group,
     *  and UUID maps are always present so existing bodies stay unchanged. */
    uint8_t always;
} pn_access_scope_member_t;

/** Number of permission maps in a "resources" or "patterns" object. */
#define PN_ACCESS_SCOPE_MEMBERS 7U

/**
 * @brief Return non-zero when @p perms is a well-formed permissions array.
 *
 * @param perms   Entries (may be NULL only when @p count is 0).
 * @param count   Number of entries.
 * @param allowed Permission bits an entry may carry.
 */
static int pn_access_perms_valid(const pubnub_access_resource_permission_t* perms,
                                 size_t   count,
                                 uint32_t allowed)
{
    size_t i;

    if (0 == count) {
        return 1;
    }
    if (NULL == perms) {
        return 0;
    }
    for (i = 0; i < count; ++i) {
        if (NULL == perms[i].name || 0 != (perms[i].permissions & ~allowed)) {
            return 0;
        }
    }
    return 1;
}

const char* pn_access_data_sync_prefix(pubnub_access_data_sync_resource_t resource,
                                       size_t* out_len)
{
    const char* prefix = NULL;
    size_t      len    = 0;

    switch (resource) {
    case PUBNUB_ACCESS_DATA_SYNC_ENTITIES:
        prefix = "datasync:entities:";
        len    = sizeof("datasync:entities:") - 1U;
        break;
    case PUBNUB_ACCESS_DATA_SYNC_USERS:
        prefix = "datasync:users:";
        len    = sizeof("datasync:users:") - 1U;
        break;
    case PUBNUB_ACCESS_DATA_SYNC_CHANNELS:
        prefix = "datasync:channels:";
        len    = sizeof("datasync:channels:") - 1U;
        break;
    case PUBNUB_ACCESS_DATA_SYNC_RELATIONSHIPS:
        prefix = "datasync:relationships:";
        len    = sizeof("datasync:relationships:") - 1U;
        break;
    case PUBNUB_ACCESS_DATA_SYNC_MEMBERSHIPS:
        prefix = "datasync:memberships:";
        len    = sizeof("datasync:memberships:") - 1U;
        break;
    default: break;
    }
    if (NULL != out_len) {
        *out_len = len;
    }
    return prefix;
}

pubnub_res_t pn_access_grant_validate(const pubnub_grant_token_opts_t* opts)
{
    const uint32_t any = UINT32_MAX;
    const uint32_t ds  = PUBNUB_ACCESS_DATA_SYNC_MASK;
    size_t         i;

    if (NULL == opts || 0 == opts->ttl || opts->ttl > 43200U) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    if (!pn_access_perms_valid(opts->channels, opts->channel_count, any)
        || !pn_access_perms_valid(opts->groups, opts->group_count, any)
        || !pn_access_perms_valid(opts->uuids, opts->uuid_count, any)
        || !pn_access_perms_valid(
            opts->channel_patterns, opts->channel_pattern_count, any)
        || !pn_access_perms_valid(opts->group_patterns, opts->group_pattern_count, any)
        || !pn_access_perms_valid(opts->uuid_patterns, opts->uuid_pattern_count, any)
        || !pn_access_perms_valid(opts->users, opts->user_count, ds)
        || !pn_access_perms_valid(opts->user_patterns, opts->user_pattern_count, ds)
        || !pn_access_perms_valid(
            opts->data_sync_entities, opts->data_sync_entity_count, ds)
        || !pn_access_perms_valid(
            opts->data_sync_relationships, opts->data_sync_relationship_count, ds)
        || !pn_access_perms_valid(
            opts->data_sync_memberships, opts->data_sync_membership_count, ds)
        || !pn_access_perms_valid(opts->data_sync_entity_patterns,
                                  opts->data_sync_entity_pattern_count,
                                  ds)
        || !pn_access_perms_valid(opts->data_sync_relationship_patterns,
                                  opts->data_sync_relationship_pattern_count,
                                  ds)
        || !pn_access_perms_valid(opts->data_sync_membership_patterns,
                                  opts->data_sync_membership_pattern_count,
                                  ds)) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    /* Projections only refine granted resources, so they do not count. */
    if (0 == opts->channel_count && 0 == opts->group_count && 0 == opts->uuid_count
        && 0 == opts->channel_pattern_count && 0 == opts->group_pattern_count
        && 0 == opts->uuid_pattern_count && 0 == opts->user_count
        && 0 == opts->user_pattern_count && 0 == opts->data_sync_entity_count
        && 0 == opts->data_sync_relationship_count && 0 == opts->data_sync_membership_count
        && 0 == opts->data_sync_entity_pattern_count
        && 0 == opts->data_sync_relationship_pattern_count
        && 0 == opts->data_sync_membership_pattern_count
        && 0 == opts->channels_category_permissions
        && 0 == opts->uuids_category_permissions) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    if (0 != (opts->channels_category_permissions & ~PUBNUB_ACCESS_GET)
        || 0 != (opts->uuids_category_permissions & ~PUBNUB_ACCESS_GET)) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    if (opts->data_sync_projection_count > 0 && NULL == opts->data_sync_projections) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    for (i = 0; i < opts->data_sync_projection_count; ++i) {
        const pubnub_access_data_sync_projection_t* p =
            &opts->data_sync_projections[i];

        if (NULL == pn_access_data_sync_prefix(p->resource, NULL)
            || NULL == p->id || '\0' == p->id[0] || NULL == p->projection
            || '\0' == p->projection[0]) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
    }

    return PUBNUB_OK;
}

/**
 * @brief Populate a resource sub-object (channels/groups/uuids) from
 *        a permissions array.
 *
 * Each entry in @p perms becomes a key-value pair where the key is the
 * resource name and the value is the integer permission bitmask.
 *
 * @param serial      Serialization provider (borrowed).
 * @param container   Object node to populate (ownership retained by
 *                    caller).
 * @param perms       Array of resource permissions (borrowed).
 * @param count       Number of entries in @p perms.
 * @return @c PUBNUB_OK on success, or an error code.
 */
static pubnub_res_t
pn_access_populate_resource_obj(pubnub_serialization_provider_t* serial,
                                pubnub_json_value_t*             container,
                                const pubnub_access_resource_permission_t* perms,
                                size_t count)
{
    size_t i;

    for (i = 0; i < count; ++i) {
        if (NULL == perms[i].name) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        pubnub_json_value_t* val =
            serial->value_create_int(serial, (int)perms[i].permissions);
        if (NULL == val) {
            return PUBNUB_ERR_OUT_OF_MEMORY;
        }
        pubnub_res_t rc = serial->object_set(
            serial, container, perms[i].name, strlen(perms[i].name), val);
        if (PUBNUB_OK != rc) {
            serial->value_destroy(serial, val);
            return rc;
        }
    }
    return PUBNUB_OK;
}

/**
 * @brief Build a "resources" or "patterns" object and attach it to
 *        @p perms under @p key.
 *
 * Nothing is attached when every member is empty. Members flagged
 * @c always are emitted even when empty; the others only when they have
 * entries. On failure, destroys only what it created and not yet attached.
 *
 * @param serial  Serialization provider (borrowed).
 * @param perms   Permissions object to attach to (owned by caller).
 * @param key     "resources" or "patterns".
 * @param key_len Length of @p key.
 * @param members Permission maps, in emission order.
 * @param n       Number of entries in @p members.
 * @return PUBNUB_OK on success, or an error code.
 */
static pubnub_res_t pn_access_attach_scope(pubnub_serialization_provider_t* serial,
                                           pubnub_json_value_t* perms,
                                           const char*          key,
                                           size_t               key_len,
                                           const pn_access_scope_member_t* members,
                                           size_t n)
{
    pubnub_json_value_t* scope;
    pubnub_res_t         rc  = PUBNUB_OK;
    int                  any = 0;
    size_t               i;

    for (i = 0; i < n; ++i) {
        any |= (0 != members[i].count);
    }
    if (!any) {
        return PUBNUB_OK;
    }

    scope = serial->value_create_object(serial);
    if (NULL == scope) {
        return PUBNUB_ERR_OUT_OF_MEMORY;
    }
    for (i = 0; i < n && PUBNUB_OK == rc; ++i) {
        const pn_access_scope_member_t* m = &members[i];
        pubnub_json_value_t*            obj;

        if (0 == m->count && !m->always) {
            continue;
        }
        if (NULL == m->perms && m->count > 0) {
            rc = PUBNUB_ERR_INVALID_ARGUMENT;
            break;
        }
        obj = serial->value_create_object(serial);
        if (NULL == obj) {
            rc = PUBNUB_ERR_OUT_OF_MEMORY;
            break;
        }
        rc = pn_access_populate_resource_obj(serial, obj, m->perms, m->count);
        if (PUBNUB_OK == rc) {
            rc = serial->object_set(serial, scope, m->key, m->key_len, obj);
        }
        if (PUBNUB_OK != rc) {
            serial->value_destroy(serial, obj);
        }
    }
    if (PUBNUB_OK == rc) {
        rc = serial->object_set(serial, perms, key, key_len, scope);
    }
    if (PUBNUB_OK != rc) {
        serial->value_destroy(serial, scope);
    }
    return rc;
}

/**
 * @brief Attach "resources" and "patterns" objects to permissions.
 *
 * Reads every exact and pattern-based permission array from @p opts. The
 * channel, group, and UUID maps are always present in an emitted object;
 * the user and Data Sync maps only when they have entries.
 *
 * @param serial  Serialization provider (borrowed).
 * @param perms   Permissions object to attach to (owned by caller).
 * @param opts    Grant-token options struct (borrowed).
 * @return PUBNUB_OK on success, or an error code.
 */
static pubnub_res_t
pn_access_attach_resources_and_patterns(pubnub_serialization_provider_t* serial,
                                        pubnub_json_value_t*             perms,
                                        const pubnub_grant_token_opts_t* opts)
{
    pubnub_res_t rc;

    if (NULL == opts) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    {
        // clang-format off
        const pn_access_scope_member_t resources[PN_ACCESS_SCOPE_MEMBERS] = {
            {PN_LIT("channels"), opts->channels, opts->channel_count, 1},
            {PN_LIT("groups"),   opts->groups,   opts->group_count,   1},
            {PN_LIT("uuids"),    opts->uuids,    opts->uuid_count,    1},
            {PN_LIT("users"),    opts->users,    opts->user_count,    0},
            {PN_LIT("datasync:entities"),
             opts->data_sync_entities, opts->data_sync_entity_count, 0},
            {PN_LIT("datasync:relationships"),
             opts->data_sync_relationships,
             opts->data_sync_relationship_count, 0},
            {PN_LIT("datasync:memberships"),
             opts->data_sync_memberships,
             opts->data_sync_membership_count, 0},
        };
        // clang-format on
        rc = pn_access_attach_scope(
            serial, perms, PN_LIT("resources"), resources, PN_ACCESS_SCOPE_MEMBERS);
        if (PUBNUB_OK != rc) {
            return rc;
        }
    }

    {
        // clang-format off
        const pn_access_scope_member_t patterns[PN_ACCESS_SCOPE_MEMBERS] = {
            {PN_LIT("channels"),
             opts->channel_patterns, opts->channel_pattern_count, 1},
            {PN_LIT("groups"),
             opts->group_patterns, opts->group_pattern_count, 1},
            {PN_LIT("uuids"),
             opts->uuid_patterns, opts->uuid_pattern_count, 1},
            {PN_LIT("users"),
             opts->user_patterns, opts->user_pattern_count, 0},
            {PN_LIT("datasync:entities"),
             opts->data_sync_entity_patterns,
             opts->data_sync_entity_pattern_count, 0},
            {PN_LIT("datasync:relationships"),
             opts->data_sync_relationship_patterns,
             opts->data_sync_relationship_pattern_count, 0},
            {PN_LIT("datasync:memberships"),
             opts->data_sync_membership_patterns,
             opts->data_sync_membership_pattern_count, 0},
        };
        // clang-format on
        rc = pn_access_attach_scope(
            serial, perms, PN_LIT("patterns"), patterns, PN_ACCESS_SCOPE_MEMBERS);
    }
    return rc;
}

/**
 * @brief Copy one JSON value into @p dst under @p key as a raw node.
 *
 * Parsed trees cannot be re-parented portably (jsmn parse trees are
 * immutable slabs), so the value is serialized into @p scratch and wrapped
 * with @c value_create_raw, which copies the bytes.
 *
 * @return PUBNUB_OK, PUBNUB_ERR_BUFFER_TOO_SMALL when @p scratch cannot hold
 *         the value, or another error code.
 */
static pubnub_res_t pn_access_copy_member(pubnub_serialization_provider_t* serial,
                                          pubnub_json_value_t*       dst,
                                          const char*                key,
                                          size_t                     key_len,
                                          const pubnub_json_value_t* value,
                                          uint8_t*                   scratch,
                                          size_t                     cap)
{
    size_t               len = 0;
    pubnub_json_value_t* raw;
    pubnub_res_t rc = serial->serialize(serial, value, scratch, cap, &len);

    if (PUBNUB_OK != rc) {
        return rc;
    }
    raw = serial->value_create_raw(serial, scratch, len);
    if (NULL == raw) {
        return PUBNUB_ERR_OUT_OF_MEMORY;
    }
    rc = serial->object_set(serial, dst, key, key_len, raw);
    if (PUBNUB_OK != rc) {
        serial->value_destroy(serial, raw);
    }
    return rc;
}

/**
 * @brief Copy every member of @p src into @p dst, skipping @p skip_key.
 *
 * @param skip_key Key to leave out (NULL to copy everything).
 * @param out_skip Receives the skipped member's value (borrowed from
 *                 @p src), or NULL when absent. May be NULL.
 */
static pubnub_res_t pn_access_copy_members(pubnub_serialization_provider_t* serial,
                                           pubnub_json_value_t*        dst,
                                           const pubnub_json_value_t*  src,
                                           const char*                 skip_key,
                                           size_t                      skip_len,
                                           const pubnub_json_value_t** out_skip,
                                           uint8_t*                    scratch,
                                           size_t                      cap)
{
    pubnub_json_iter_t   iter;
    const char*          key     = NULL;
    size_t               key_len = 0;
    pubnub_json_value_t* value   = NULL;

    if (NULL != out_skip) {
        *out_skip = NULL;
    }
    if (!serial->object_iter_init(src, &iter)) {
        return PUBNUB_OK;
    }
    while (serial->object_iter_next(&iter, &key, &key_len, &value)) {
        pubnub_res_t rc;

        if (NULL != skip_key && key_len == skip_len
            && 0 == memcmp(key, skip_key, skip_len)) {
            if (NULL != out_skip) {
                *out_skip = value;
            }
            continue;
        }
        rc = pn_access_copy_member(serial, dst, key, key_len, value, scratch, cap);
        if (PUBNUB_OK != rc) {
            return rc;
        }
    }
    return PUBNUB_OK;
}

/**
 * @brief Build the merged "res" or "pat" projections object and attach it
 *        to @p projections.
 *
 * Starts from the caller's existing entries (when @p existing is an
 * object), then sets the SDK entries so they win on collision. Nothing is
 * attached when @p opts has no projection for this scope, which leaves any
 * copied caller value untouched.
 */
static pubnub_res_t
pn_access_attach_projection_scope(pubnub_serialization_provider_t* serial,
                                  pubnub_json_value_t*             projections,
                                  const pubnub_json_value_t*       existing,
                                  const pubnub_grant_token_opts_t* opts,
                                  uint8_t                          is_pattern,
                                  uint8_t*                         scratch,
                                  size_t                           cap)
{
    const char* const    key   = is_pattern ? "pat" : "res";
    pubnub_json_value_t* scope = NULL;
    pubnub_res_t         rc    = PUBNUB_OK;
    size_t               i;

    for (i = 0; i < opts->data_sync_projection_count && PUBNUB_OK == rc; ++i) {
        const pubnub_access_data_sync_projection_t* p =
            &opts->data_sync_projections[i];
        size_t prefix_len = 0;
        const char* prefix = pn_access_data_sync_prefix(p->resource, &prefix_len);
        size_t               id_len;
        pubnub_json_value_t* name;

        if ((0 != p->is_pattern) != (0 != is_pattern)) {
            continue;
        }
        if (NULL == prefix || NULL == p->id || NULL == p->projection) {
            rc = PUBNUB_ERR_INVALID_ARGUMENT;
            break;
        }
        if (NULL == scope) {
            const pubnub_json_value_t* prior = NULL;

            scope = serial->value_create_object(serial);
            if (NULL == scope) {
                rc = PUBNUB_ERR_OUT_OF_MEMORY;
                break;
            }
            if (NULL != existing
                && PUBNUB_JSON_OBJECT == serial->value_type(existing)) {
                prior = serial->object_get(existing, key, 3);
            }
            if (NULL != prior && PUBNUB_JSON_OBJECT == serial->value_type(prior)) {
                rc = pn_access_copy_members(
                    serial, scope, prior, NULL, 0, NULL, scratch, cap);
                if (PUBNUB_OK != rc) {
                    break;
                }
            }
        }

        /* The key is assembled in scratch; object_set copies it. */
        id_len = strlen(p->id);
        if (prefix_len > cap || id_len > cap - prefix_len) {
            rc = PUBNUB_ERR_BUFFER_TOO_SMALL;
            break;
        }
        memcpy(scratch, prefix, prefix_len);
        memcpy(scratch + prefix_len, p->id, id_len);
        name = serial->value_create_string(
            serial, p->projection, strlen(p->projection));
        if (NULL == name) {
            rc = PUBNUB_ERR_OUT_OF_MEMORY;
            break;
        }
        rc = serial->object_set(
            serial, scope, (const char*)scratch, prefix_len + id_len, name);
        if (PUBNUB_OK != rc) {
            serial->value_destroy(serial, name);
        }
    }

    if (NULL == scope) {
        return rc;
    }
    if (PUBNUB_OK == rc) {
        rc = serial->object_set(serial, projections, key, 3, scope);
    }
    if (PUBNUB_OK != rc) {
        serial->value_destroy(serial, scope);
    }
    return rc;
}

/**
 * @brief Build the token metadata with the Data Sync projections merged in.
 *
 * Mirrors the Go SDK: every member of the caller's @c meta is kept, the
 * caller's @c "pn-projections" members are kept, and the SDK entries are
 * merged into its @c "res" / @c "pat" objects (a non-object value there,
 * or a non-object @c "pn-projections", is replaced).
 *
 * @param out_meta Receives the owned metadata object on success.
 * @return PUBNUB_OK, PUBNUB_ERR_SERIALIZATION when @c meta does not parse
 *         or the provider lacks a required operation,
 *         PUBNUB_ERR_INVALID_ARGUMENT when @c meta is not an object, or
 *         another error code.
 */
static pubnub_res_t
pn_access_build_projected_meta(pubnub_serialization_provider_t* serial,
                               const pubnub_grant_token_opts_t* opts,
                               uint8_t*                         scratch,
                               size_t                           cap,
                               pubnub_json_value_t**            out_meta)
{
    pubnub_json_value_t*       parsed      = NULL;
    pubnub_json_value_t*       meta        = NULL;
    pubnub_json_value_t*       projections = NULL;
    const pubnub_json_value_t* existing    = NULL;
    pubnub_res_t               rc          = PUBNUB_OK;

    *out_meta = NULL;
    if (NULL == serial->value_create_raw || NULL == serial->value_type
        || NULL == serial->object_get || NULL == serial->object_iter_init
        || NULL == serial->object_iter_next
        || (NULL != opts->meta && NULL == serial->parse)) {
        return PUBNUB_ERR_SERIALIZATION;
    }

    if (NULL != opts->meta) {
        parsed =
            serial->parse(serial, (const uint8_t*)opts->meta, strlen(opts->meta));
        if (NULL == parsed) {
            return PUBNUB_ERR_SERIALIZATION;
        }
        if (PUBNUB_JSON_OBJECT != serial->value_type(parsed)) {
            serial->value_destroy(serial, parsed);
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
    }

    meta = serial->value_create_object(serial);
    if (NULL == meta) {
        rc = PUBNUB_ERR_OUT_OF_MEMORY;
        goto done;
    }
    if (NULL != parsed) {
        rc = pn_access_copy_members(
            serial, meta, parsed, PN_LIT(kProjectionsKey), &existing, scratch, cap);
        if (PUBNUB_OK != rc) {
            goto done;
        }
    }

    projections = serial->value_create_object(serial);
    if (NULL == projections) {
        rc = PUBNUB_ERR_OUT_OF_MEMORY;
        goto done;
    }
    if (NULL != existing && PUBNUB_JSON_OBJECT == serial->value_type(existing)) {
        rc = pn_access_copy_members(
            serial, projections, existing, NULL, 0, NULL, scratch, cap);
    }
    if (PUBNUB_OK == rc) {
        rc = pn_access_attach_projection_scope(
            serial, projections, existing, opts, 0, scratch, cap);
    }
    if (PUBNUB_OK == rc) {
        rc = pn_access_attach_projection_scope(
            serial, projections, existing, opts, 1, scratch, cap);
    }
    if (PUBNUB_OK == rc) {
        rc = serial->object_set(serial, meta, PN_LIT(kProjectionsKey), projections);
    }
    if (PUBNUB_OK != rc) {
        serial->value_destroy(serial, projections);
    }

done:
    if (NULL != parsed) {
        serial->value_destroy(serial, parsed);
    }
    if (PUBNUB_OK != rc) {
        if (NULL != meta) {
            serial->value_destroy(serial, meta);
        }
        return rc;
    }
    *out_meta = meta;
    return PUBNUB_OK;
}

/**
 * @brief Attach optional "meta" and "uuid" members to permissions.
 *
 * Without projections the caller's @c meta is parsed and attached as-is;
 * with projections it is rebuilt by @ref pn_access_build_projected_meta.
 *
 * @param serial  Serialization provider (borrowed).
 * @param perms   Permissions object to attach to (owned by caller).
 * @param opts    Grant-token options (borrowed): @c meta, @c authorized_uuid,
 *                and @c data_sync_projections are read.
 * @param scratch Scratch buffer for the projections merge.
 * @param cap     Capacity of @p scratch.
 * @return PUBNUB_OK on success, or an error code.
 */
static pubnub_res_t
pn_access_attach_meta_and_uuid(pubnub_serialization_provider_t* serial,
                               pubnub_json_value_t*             perms,
                               const pubnub_grant_token_opts_t* opts,
                               uint8_t*                         scratch,
                               size_t                           cap)
{
    pubnub_res_t         rc              = PUBNUB_OK;
    pubnub_json_value_t* meta_val        = NULL;
    pubnub_json_value_t* uuid_val        = NULL;
    const char*          meta            = opts->meta;
    const char*          authorized_uuid = opts->authorized_uuid;

    if (opts->data_sync_projection_count > 0) {
        rc = pn_access_build_projected_meta(serial, opts, scratch, cap, &meta_val);
        if (PUBNUB_OK != rc) {
            return rc;
        }
    } else if (NULL != meta) {
        if (NULL == serial->parse) {
            return PUBNUB_ERR_SERIALIZATION;
        }
        meta_val = serial->parse(serial, (const uint8_t*)meta, strlen(meta));
        if (NULL == meta_val) {
            return PUBNUB_ERR_SERIALIZATION;
        }
    }
    if (NULL != meta_val) {
        rc = serial->object_set(serial, perms, "meta", 4, meta_val);
        if (PUBNUB_OK != rc) {
            serial->value_destroy(serial, meta_val);
            return rc;
        }
    }

    if (NULL != authorized_uuid) {
        uuid_val = serial->value_create_string(
            serial, authorized_uuid, strlen(authorized_uuid));
        if (NULL == uuid_val) {
            return PUBNUB_ERR_OUT_OF_MEMORY;
        }
        rc = serial->object_set(serial, perms, "uuid", 4, uuid_val);
        if (PUBNUB_OK != rc) {
            serial->value_destroy(serial, uuid_val);
            return rc;
        }
    }

    return PUBNUB_OK;
}

/**
 * @brief Build the "categories" sub-object containing channels and uuids keys.
 *
 * @param serial        Serialization provider (borrowed).
 * @param chan_cat_perm Channels category permissions.
 * @param uuid_cat_perm UUIDs category permissions.
 * @param out_obj       Receives the owned object node on success, set to NULL
 *                      on failure.
 * @return PUBNUB_OK on success, or an error code.
 */
static pubnub_res_t pn_access_build_category_obj(pubnub_serialization_provider_t* serial,
                                                 uint32_t chan_cat_perm,
                                                 uint32_t uuid_cat_perm,
                                                 pubnub_json_value_t** out_obj)
{
    pubnub_json_value_t* scope = serial->value_create_object(serial);
    pubnub_json_value_t* val;
    pubnub_res_t         rc;

    *out_obj = NULL;

    if (NULL == scope) {
        return PUBNUB_ERR_OUT_OF_MEMORY;
    }

    if (PUBNUB_ACCESS_GET == chan_cat_perm) {
        val = serial->value_create_int(serial, (int)chan_cat_perm);
        if (NULL == val) {
            serial->value_destroy(serial, scope);
            return PUBNUB_ERR_OUT_OF_MEMORY;
        }
        rc = serial->object_set(serial, scope, "channels", 8, val);
        if (PUBNUB_OK != rc) {
            serial->value_destroy(serial, val);
            serial->value_destroy(serial, scope);
            return rc;
        }
    }
    if (PUBNUB_ACCESS_GET == uuid_cat_perm) {
        val = serial->value_create_int(serial, (int)uuid_cat_perm);
        if (NULL == val) {
            serial->value_destroy(serial, scope);
            return PUBNUB_ERR_OUT_OF_MEMORY;
        }
        rc = serial->object_set(serial, scope, "uuids", 5, val);
        if (PUBNUB_OK != rc) {
            serial->value_destroy(serial, val);
            serial->value_destroy(serial, scope);
            return rc;
        }
    }

    *out_obj = scope;
    return PUBNUB_OK;
}

pubnub_res_t pn_access_grant_build_path(pubnub_http_request_t* request,
                                        const char*            subscribe_key)
{
    if (NULL == request || NULL == subscribe_key) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    pubnub_string_view_t sub_key_view;
    pubnub_res_t         rc = pn_request_scratch_encode(
        request, subscribe_key, &sub_key_view, PN_ENCODE_NONE);
    if (PUBNUB_OK != rc) {
        return rc;
    }

    unsigned int n              = 0;
    request->path_segments[n++] = (pubnub_string_view_t){"v3", 2};
    request->path_segments[n++] = (pubnub_string_view_t){"pam", 3};
    request->path_segments[n++] = sub_key_view;
    request->path_segments[n++] = (pubnub_string_view_t){"grant", 5};
    request->path_segment_count = n;

    return PUBNUB_OK;
}

pubnub_res_t pn_access_grant_build_body(pubnub_serialization_provider_t* serial,
                                        const pubnub_grant_token_opts_t* opts,
                                        uint8_t*                         buf,
                                        size_t                           cap,
                                        size_t* out_len)
{
    pubnub_res_t         rc         = PUBNUB_OK;
    pubnub_json_value_t* root       = NULL;
    pubnub_json_value_t* ttl_val    = NULL;
    pubnub_json_value_t* perms      = NULL;
    pubnub_json_value_t* categories = NULL;

    if (NULL == serial || NULL == opts || NULL == buf || 0 == cap
        || NULL == out_len) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    if (NULL == serial->value_create_object || NULL == serial->value_create_int
        || NULL == serial->value_create_string || NULL == serial->object_set
        || NULL == serial->serialize || NULL == serial->value_destroy) {
        return PUBNUB_ERR_SERIALIZATION;
    }

    /* Root object. */
    root = serial->value_create_object(serial);
    if (NULL == root) {
        return PUBNUB_ERR_OUT_OF_MEMORY;
    }

    /* "ttl" */
    ttl_val = serial->value_create_int(serial, (int)opts->ttl);
    if (NULL == ttl_val) {
        rc = PUBNUB_ERR_OUT_OF_MEMORY;
        goto cleanup_root;
    }
    rc = serial->object_set(serial, root, "ttl", 3, ttl_val);
    if (PUBNUB_OK != rc) {
        serial->value_destroy(serial, ttl_val);
        ttl_val = NULL;
        goto cleanup_root;
    }

    /* "permissions" object */
    perms = serial->value_create_object(serial);
    if (NULL == perms) {
        rc = PUBNUB_ERR_OUT_OF_MEMORY;
        goto cleanup_root;
    }

    /* Attach "resources" and "patterns". */
    rc = pn_access_attach_resources_and_patterns(serial, perms, opts);
    if (PUBNUB_OK != rc) {
        goto cleanup_permissions;
    }

    /* Attach "meta" and "uuid". */
    rc = pn_access_attach_meta_and_uuid(serial, perms, opts, buf, cap);
    if (PUBNUB_OK != rc) {
        goto cleanup_permissions;
    }

    /* Attach categories to "permissions" object. */
    if (PUBNUB_ACCESS_GET == opts->channels_category_permissions
        || PUBNUB_ACCESS_GET == opts->uuids_category_permissions) {
        rc = pn_access_build_category_obj(serial,
                                          opts->channels_category_permissions,
                                          opts->uuids_category_permissions,
                                          &categories);
        if (PUBNUB_OK != rc) {
            goto cleanup_permissions;
        }
        rc = serial->object_set(serial, perms, "categories", 10, categories);
        if (PUBNUB_OK != rc) {
            serial->value_destroy(serial, categories);
            categories = NULL;
            goto cleanup_permissions;
        }
    }

    /* Attach permissions to root. */
    rc = serial->object_set(serial, root, "permissions", 11, perms);
    if (PUBNUB_OK != rc) {
        goto cleanup_permissions;
    }

    /* Serialize the tree into the output buffer. */
    rc = serial->serialize(serial, root, buf, cap, out_len);
    serial->value_destroy(serial, root);
    return rc;

cleanup_permissions:
    if (NULL != perms) {
        serial->value_destroy(serial, perms);
    }
cleanup_root:
    if (NULL != root) {
        serial->value_destroy(serial, root);
    }

    return rc;
}

pubnub_res_t pn_access_revoke_build_path(pubnub_http_request_t*       request,
                                         pubnub_allocator_provider_t* alloc,
                                         const char* subscribe_key,
                                         const char* token,
                                         char**      out_encoded_token)
{
    if (NULL == request || NULL == alloc || NULL == subscribe_key
        || NULL == token || NULL == out_encoded_token) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    *out_encoded_token = NULL;

    pubnub_string_view_t sub_key_view;
    pubnub_res_t         rc = pn_request_scratch_encode(
        request, subscribe_key, &sub_key_view, PN_ENCODE_NONE);
    if (PUBNUB_OK != rc) {
        return rc;
    }

    /* Tokens can be long (hundreds of bytes); use heap-allocated
     * encoding rather than the fixed scratch buffer. */
    char* encoded = pn_url_encode_alloc_n(
        (const uint8_t*)token, strlen(token), alloc, PN_ENCODE_FULL);
    if (NULL == encoded) {
        return PUBNUB_ERR_OUT_OF_MEMORY;
    }

    unsigned int n              = 0;
    request->path_segments[n++] = (pubnub_string_view_t){"v3", 2};
    request->path_segments[n++] = (pubnub_string_view_t){"pam", 3};
    request->path_segments[n++] = sub_key_view;
    request->path_segments[n++] = (pubnub_string_view_t){"grant", 5};
    request->path_segments[n++] = (pubnub_string_view_t){encoded, strlen(encoded)};
    request->path_segment_count = n;

    *out_encoded_token = encoded;
    return PUBNUB_OK;
}

pubnub_res_t pn_access_grant_response_validator(const uint8_t* body,
                                                size_t         body_len,
                                                int            http_status)
{
    (void)body;
    (void)body_len;

    if (http_status >= 400) {
        return PUBNUB_ERR_SERVER;
    }
    return PUBNUB_OK;
}

pubnub_res_t pn_access_grant_parse_response(pubnub_serialization_provider_t* serial,
                                            const pubnub_json_value_t* tree,
                                            pn_access_grant_parsed_t*  out)
{
    if (NULL == out) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    out->token = (pubnub_string_view_t){NULL, 0};

    if (NULL == serial || NULL == tree || NULL == serial->value_type
        || NULL == serial->object_get || NULL == serial->value_as_string) {
        return PUBNUB_ERR_SERIALIZATION;
    }

    if (PUBNUB_JSON_OBJECT != serial->value_type(tree)) {
        return PUBNUB_ERR_SERIALIZATION;
    }

    /* Navigate: root["data"]["token"] */
    const pubnub_json_value_t* data_node = serial->object_get(tree, "data", 4);
    if (NULL == data_node || PUBNUB_JSON_OBJECT != serial->value_type(data_node)) {
        return PUBNUB_ERR_SERIALIZATION;
    }

    const pubnub_json_value_t* token_node =
        serial->object_get(data_node, "token", 5);
    if (NULL == token_node || PUBNUB_JSON_STRING != serial->value_type(token_node)) {
        return PUBNUB_ERR_SERIALIZATION;
    }

    size_t      tok_len = 0;
    const char* tok_ptr = serial->value_as_string(token_node, &tok_len);
    if (NULL == tok_ptr) {
        return PUBNUB_ERR_SERIALIZATION;
    }

    out->token = (pubnub_string_view_t){tok_ptr, tok_len};
    return PUBNUB_OK;
}
