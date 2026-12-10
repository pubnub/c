/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#ifndef PUBNUB_FEATURE_DATA_SYNC_H
#define PUBNUB_FEATURE_DATA_SYNC_H

/**
 * @file data_sync.h
 * @brief Data Sync REST API: custom entities and relationships.
 *
 * Entities are schema-validated documents that belong to an entity class
 * defined on the keyset. Relationships link two entities (A and B) and
 * belong to a relationship class. Each resource carries server-managed
 * system fields (ID, class, version, status, timestamps, ETag) and an
 * application-defined @c payload object.
 *
 * Every operation returns a future. Successful single-resource operations
 * expose the resource through the matching @c *_result accessor; list
 * operations expose a page descriptor plus an indexed item accessor.
 *
 * @par Errors
 * Client-side validation failures complete the future with
 * @c PUBNUB_ERR_INVALID_ARGUMENT before anything is sent. Every HTTP 4xx
 * and 5xx answer completes it with @c PUBNUB_ERR_SERVER; read the HTTP
 * status with @c pubnub_response_status_code. Typical statuses are 400
 * (payload rejected by the class schema), 403 (access denied), 404
 * (resource not found), 409 (duplicate ID on create) and 412 (the
 * @c if_match ETag no longer matches the stored resource).
 *
 * @par String inputs
 * All string inputs are NUL-terminated and borrowed for the duration of
 * the call only; the SDK copies what it needs before the call returns.
 * An optional string that is @c NULL or empty is omitted from the
 * request. A required string that is @c NULL or empty fails the call
 * with @c PUBNUB_ERR_INVALID_ARGUMENT.
 *
 * @par Retry
 * Data Sync requests belong to the @c PUBNUB_ENDPOINT_DATA_SYNC group,
 * which @c pubnub_config_defaults() excludes from automatic retry.
 */

#include "pubnub/config.h"

#if PUBNUB_ENABLE_DATA_SYNC

#include "pubnub/error.h"
#include "pubnub/future.h"
#include "pubnub/types.h"

#include <stddef.h>
#include <stdint.h>

/** Forward declaration for JSON value tree nodes. */
struct pubnub_json_value;

#ifdef __cplusplus
// clang-format off
extern "C" {
// clang-format on
#endif

/** @brief Page size sent by list operations when @c limit is zero. */
#define PUBNUB_DATA_SYNC_DEFAULT_LIMIT 20U

/**
 * @brief Scope at which an entity class is defined.
 *
 * Sent as the @c entityClassLevel body field and the
 * @c entity_class_level list query parameter.
 */
typedef enum pubnub_data_sync_class_level {
    /** Not specified: the field is omitted and the server default applies. */
    PUBNUB_DATA_SYNC_CLASS_LEVEL_UNSET = 0,
    /** Class defined globally (wire value @c "Global"). */
    PUBNUB_DATA_SYNC_CLASS_LEVEL_GLOBAL = 1,
    /** Class defined per subscribe key (wire value @c "SubKey"). */
    PUBNUB_DATA_SYNC_CLASS_LEVEL_SUBKEY = 2
} pubnub_data_sync_class_level_t;

/**
 * @brief RFC 6902 JSON Patch operation type.
 *
 * Numbering starts at 1 so a zero-initialized operation is rejected with
 * @c PUBNUB_ERR_INVALID_ARGUMENT instead of being sent as a silent no-op.
 */
typedef enum pubnub_data_sync_patch_op_type {
    /** Add a value at @c path (requires a value). */
    PUBNUB_DATA_SYNC_PATCH_ADD = 1,
    /** Remove the value at @c path (no value, no from). */
    PUBNUB_DATA_SYNC_PATCH_REMOVE = 2,
    /** Replace the value at @c path (requires a value). */
    PUBNUB_DATA_SYNC_PATCH_REPLACE = 3,
    /** Move the value at @c from to @c path (requires @c from). */
    PUBNUB_DATA_SYNC_PATCH_MOVE = 4,
    /** Copy the value at @c from to @c path (requires @c from). */
    PUBNUB_DATA_SYNC_PATCH_COPY = 5,
    /** Fail the whole patch unless @c path equals the value. */
    PUBNUB_DATA_SYNC_PATCH_TEST = 6
} pubnub_data_sync_patch_op_type_t;

/**
 * @brief A single JSON Patch operation for the update operations.
 *
 * Paths address the stored resource document, so payload fields live
 * under @c "/payload/...". The operations of one update are applied
 * atomically in array order.
 *
 * @par Wire encoding
 * @c op and @c path are always sent. @c value is sent for ADD, REPLACE
 * and TEST (JSON @c null when no value is given) and never for REMOVE,
 * MOVE or COPY. @c from is sent when non-empty.
 */
typedef struct pubnub_data_sync_patch_op {
    /** Operation type (@b required). */
    pubnub_data_sync_patch_op_type_t op;

    /**
     * @brief JSON Pointer to the target location (@b required, borrowed).
     *
     * An empty string addresses the whole document.
     */
    const char* path;

    /**
     * @brief JSON Pointer to the source location (borrowed).
     *
     * @b Required (non-empty) for MOVE and COPY. Sent for any other
     * operation only when non-empty.
     *
     * @b Default: @c NULL (omitted).
     */
    const char* from;

    /**
     * @brief Operation value as raw JSON text (borrowed).
     *
     * Any JSON value: @c "\"text\"", @c "42", @c "false", @c "{}" and so
     * on. The text is sent verbatim and is not validated. Used by ADD,
     * REPLACE and TEST only; ignored by the other operations.
     *
     * @b Default: @c NULL, sent as JSON @c null.
     *
     * @attention An empty string or @c PUBNUB_CLEAR_VALUE is an error
     *            (@c PUBNUB_ERR_INVALID_ARGUMENT). Pass @c "null" or
     *            @c NULL for an explicit JSON null.
     */
    const char* value;

    /**
     * @brief Length of @c value in bytes.
     *
     * @b Default: @c 0 means "call strlen" when @c value is non-NULL.
     */
    size_t value_len;

    /**
     * @brief Operation value as a JSON value tree (ownership transfers).
     *
     * Alternative to @c value. Build with helpers from @c json_macros.h.
     *
     * @warning The SDK takes ownership of every @c value_tree in the
     *          operations array on every path, including when the call
     *          fails or is rejected, and including operations that do
     *          not carry a value (the tree is then freed unused). Never
     *          free or reuse a tree after the call returns. The only
     *          exception is a @c NULL or invalid context, or a serializer
     *          without @c value_destroy: the SDK cannot free the trees
     *          then and you keep ownership. Automatic retries re-send the
     *          already serialized body and never touch the trees.
     *
     * @attention Setting both @c value and @c value_tree is an error
     *            (@c PUBNUB_ERR_INVALID_ARGUMENT).
     */
    struct pubnub_json_value* value_tree;
} pubnub_data_sync_patch_op_t;

/**
 * @brief Entity returned by entity operations.
 *
 * All string views alias the parsed response body and are valid until
 * @c pubnub_future_release is called on the owning future. Fields not
 * present in the response (or JSON @c null) are zero-initialized.
 */
typedef struct pubnub_data_sync_entity {
    /** Unique entity identifier. */
    pubnub_string_view_t id;
    /** Lifecycle status label. */
    pubnub_string_view_t status;
    /** Entity class name. */
    pubnub_string_view_t entity_class;
    /** Entity class level (@c "Global" or @c "SubKey"). */
    pubnub_string_view_t entity_class_level;
    /** Server @c entityClassExtendsRef value; empty when absent. */
    pubnub_string_view_t entity_class_extends_ref;
    /** ISO 8601 creation timestamp. */
    pubnub_string_view_t created_at;
    /** ISO 8601 last-update timestamp. */
    pubnub_string_view_t updated_at;
    /** Entity tag for conditional writes (pass as @c if_match). */
    pubnub_string_view_t etag;
    /** ISO 8601 expiry timestamp; empty when absent or JSON null. */
    pubnub_string_view_t expires_at;
    /** Version of the entity class the payload was validated against. */
    uint32_t entity_class_version;
    /** Application-defined payload object. Walk with the serializer's
     *  @c object_get. @c NULL when absent or JSON null.
     *  Valid until pubnub_future_release(). */
    const struct pubnub_json_value* payload;
} pubnub_data_sync_entity_t;

/**
 * @brief Relationship returned by relationship operations.
 *
 * All string views alias the parsed response body and are valid until
 * @c pubnub_future_release is called on the owning future. Fields not
 * present in the response (or JSON @c null) are zero-initialized.
 */
typedef struct pubnub_data_sync_relationship {
    /** Unique relationship identifier. */
    pubnub_string_view_t id;
    /** Identifier of entity A. */
    pubnub_string_view_t entity_a_id;
    /** Identifier of entity B. */
    pubnub_string_view_t entity_b_id;
    /** Lifecycle status label. */
    pubnub_string_view_t status;
    /** Relationship class name. */
    pubnub_string_view_t relationship_class;
    /** ISO 8601 creation timestamp. */
    pubnub_string_view_t created_at;
    /** ISO 8601 last-update timestamp. */
    pubnub_string_view_t updated_at;
    /** Entity tag for conditional writes (pass as @c if_match). */
    pubnub_string_view_t etag;
    /** ISO 8601 expiry timestamp; empty when absent or JSON null. */
    pubnub_string_view_t expires_at;
    /** Version of the relationship class the payload was validated
     *  against. */
    uint32_t relationship_class_version;
    /** Application-defined payload object. Walk with the serializer's
     *  @c object_get. @c NULL when absent or JSON null.
     *  Valid until pubnub_future_release(). */
    const struct pubnub_json_value* payload;
} pubnub_data_sync_relationship_t;

/**
 * @brief Pagination metadata for list operations.
 *
 * String views alias the parsed response body and are valid until
 * @c pubnub_future_release is called on the owning future.
 */
typedef struct pubnub_data_sync_page {
    /** Cursor for the next page (pass as @c cursor on the next call). */
    pubnub_string_view_t next_cursor;
    /** Server-provided link to the current page. */
    pubnub_string_view_t self_link;
    /** Server-provided link to the next page. */
    pubnub_string_view_t next_link;
    /** Number of items in the current page (iteration bound). */
    uint32_t count;
    /** Page size applied by the server. */
    uint32_t limit;
    /** Non-zero when more items follow this page. */
    uint8_t has_next;
} pubnub_data_sync_page_t;

/**
 * @brief Options for @c pubnub_data_sync_create_entity.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT.
 *
 * @see pubnub_data_sync_create_entity
 */
typedef struct pubnub_data_sync_create_entity_opts {
    /**
     * @brief Entity identifier (borrowed).
     *
     * @b Default: @c NULL (the server generates an identifier).
     */
    const char* id;

    /** @brief Entity class name (@b required, borrowed). */
    const char* entity_class;

    /**
     * @brief Entity class version (@b required, 1 to @c INT_MAX).
     */
    uint32_t entity_class_version;

    /**
     * @brief Entity class level.
     *
     * @b Default: @c PUBNUB_DATA_SYNC_CLASS_LEVEL_UNSET (omitted).
     */
    pubnub_data_sync_class_level_t entity_class_level;

    /**
     * @brief Lifecycle status label (borrowed).
     *
     * @b Default: @c NULL (omitted).
     */
    const char* status;

    /**
     * @brief Payload as raw JSON object text (borrowed).
     *
     * Sent verbatim; the class schema validates it on the server.
     *
     * @b Default: @c NULL (omitted).
     *
     * @attention An empty string or @c PUBNUB_CLEAR_VALUE is an error
     *            (@c PUBNUB_ERR_INVALID_ARGUMENT).
     */
    const char* payload;

    /**
     * @brief Length of @c payload in bytes.
     *
     * @b Default: @c 0 means "call strlen" when @c payload is non-NULL.
     */
    size_t payload_len;

    /**
     * @brief Payload as a JSON value tree (ownership transfers).
     *
     * Alternative to @c payload. Build with helpers from
     * @c json_macros.h.
     *
     * @warning The SDK frees the tree on every path, including when the
     *          call fails or is rejected. Never free or reuse it after
     *          the call returns. The only exception is a @c NULL or
     *          invalid context, or a serializer without
     *          @c value_destroy: you keep ownership then.
     *
     * @attention Setting both @c payload and @c payload_value is an
     *            error (@c PUBNUB_ERR_INVALID_ARGUMENT).
     */
    struct pubnub_json_value* payload_value;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_create_entity_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_create_entity_opts_t. */
#define PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_get_entity.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_GET_ENTITY_OPTS_INIT.
 *
 * @see pubnub_data_sync_get_entity
 */
typedef struct pubnub_data_sync_get_entity_opts {
    /** @brief Entity identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_get_entity_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_get_entity_opts_t. */
#define PUBNUB_DATA_SYNC_GET_ENTITY_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_get_entities.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_GET_ENTITIES_OPTS_INIT.
 *
 * @see pubnub_data_sync_get_entities
 */
typedef struct pubnub_data_sync_get_entities_opts {
    /** @brief Entity class to list (@b required, borrowed). */
    const char* entity_class;

    /**
     * @brief Restrict results to one entity class version.
     *
     * @b Default: @c 0 (omitted; all versions). Must not exceed
     *             @c INT_MAX.
     */
    uint32_t entity_class_version;

    /**
     * @brief Entity class level.
     *
     * @b Default: @c PUBNUB_DATA_SYNC_CLASS_LEVEL_UNSET (omitted).
     */
    pubnub_data_sync_class_level_t entity_class_level;

    /**
     * @brief Maximum items per page (the server accepts 1 to 100).
     *
     * @b Default: @c 0 (sends @c PUBNUB_DATA_SYNC_DEFAULT_LIMIT).
     */
    uint32_t limit;

    /**
     * @brief Page cursor from a previous page's @c next_cursor (borrowed).
     *
     * Pagination is forward-only: stop when the page's @c has_next is 0.
     *
     * @b Default: @c NULL (first page).
     */
    const char* cursor;

    /**
     * @brief Strongly consistent filter expression (borrowed).
     *
     * Supports fewer conditions than @c filter.
     *
     * @b Default: @c NULL (no filter).
     *
     * @attention Setting both @c filter_fast and @c filter is an error
     *            (@c PUBNUB_ERR_INVALID_ARGUMENT).
     *
     * @note The class schema defines which payload fields each filter mode
     *       may reference, and the two sets can differ. Referencing any
     *       other field fails with HTTP 400 (@c PUBNUB_ERR_SERVER).
     */
    const char* filter_fast;

    /**
     * @brief Eventually consistent filter expression (borrowed).
     *
     * Supports richer expressions than @c filter_fast.
     *
     * @b Default: @c NULL (no filter).
     *
     * @note See @c filter_fast for field availability.
     */
    const char* filter;

    /**
     * @brief Sort expression (borrowed).
     *
     * Comma-separated @c field or @c field:direction terms, for example
     * @c "createdAt:desc,id".
     *
     * @b Default: @c NULL (server default order).
     *
     * @note Sorting by a field the class schema does not allow fails with
     *       HTTP 400 (@c PUBNUB_ERR_SERVER).
     */
    const char* sort;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_get_entities_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_get_entities_opts_t. */
#define PUBNUB_DATA_SYNC_GET_ENTITIES_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_set_entity.
 *
 * Set replaces the stored entity (HTTP PUT): writable fields that are
 * omitted, including @c payload and @c status, are reset to their
 * defaults. Use @c pubnub_data_sync_update_entity for partial changes.
 *
 * Without @c if_match, Set is an upsert: the server replaces a live
 * entity (HTTP 200) or creates a missing one (HTTP 201), and creating
 * requires @c entity_class. With @c if_match (including @c "*"), Set only
 * updates an existing entity. A supplied @c entity_class or
 * @c entity_class_level must match the stored entity (HTTP 400
 * otherwise).
 *
 * Initialize with @c PUBNUB_DATA_SYNC_SET_ENTITY_OPTS_INIT.
 *
 * @see pubnub_data_sync_set_entity
 */
typedef struct pubnub_data_sync_set_entity_opts {
    /** @brief Entity identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief Entity class name to assert (borrowed).
     *
     * @b Default: @c NULL (omitted; no class assertion).
     */
    const char* entity_class;

    /**
     * @brief Entity class version (@b required, 1 to @c INT_MAX).
     */
    uint32_t entity_class_version;

    /**
     * @brief Entity class level to assert.
     *
     * @b Default: @c PUBNUB_DATA_SYNC_CLASS_LEVEL_UNSET (omitted).
     */
    pubnub_data_sync_class_level_t entity_class_level;

    /**
     * @brief Lifecycle status label (borrowed).
     *
     * @b Default: @c NULL (omitted; the server resets it).
     */
    const char* status;

    /**
     * @brief Payload as raw JSON object text (borrowed).
     *
     * @b Default: @c NULL (omitted; the server resets the payload).
     *
     * @attention An empty string or @c PUBNUB_CLEAR_VALUE is an error
     *            (@c PUBNUB_ERR_INVALID_ARGUMENT).
     */
    const char* payload;

    /**
     * @brief Length of @c payload in bytes.
     *
     * @b Default: @c 0 means "call strlen" when @c payload is non-NULL.
     */
    size_t payload_len;

    /**
     * @brief Payload as a JSON value tree (ownership transfers).
     *
     * @warning Same ownership rules as
     *          @c pubnub_data_sync_create_entity_opts_t::payload_value.
     *
     * @attention Setting both @c payload and @c payload_value is an
     *            error (@c PUBNUB_ERR_INVALID_ARGUMENT).
     */
    struct pubnub_json_value* payload_value;

    /**
     * @brief ETag for conditional replace (borrowed).
     *
     * Sent as the @c If-Match header. The server answers 412 when the
     * stored ETag differs.
     *
     * @b Default: @c NULL (unconditional).
     */
    const char* if_match;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_set_entity_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_set_entity_opts_t. */
#define PUBNUB_DATA_SYNC_SET_ENTITY_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_update_entity.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_UPDATE_ENTITY_OPTS_INIT.
 *
 * @see pubnub_data_sync_update_entity
 */
typedef struct pubnub_data_sync_update_entity_opts {
    /** @brief Entity identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief JSON Patch operations (@b required, borrowed array).
     *
     * Every @c value_tree in the array is consumed by the call.
     */
    const pubnub_data_sync_patch_op_t* operations;

    /** @brief Number of entries in @c operations (@b required, > 0). */
    size_t operation_count;

    /**
     * @brief ETag for conditional update (borrowed).
     *
     * @b Default: @c NULL (unconditional).
     */
    const char* if_match;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_update_entity_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_update_entity_opts_t. */
#define PUBNUB_DATA_SYNC_UPDATE_ENTITY_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_remove_entity.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_REMOVE_ENTITY_OPTS_INIT.
 *
 * @see pubnub_data_sync_remove_entity
 */
typedef struct pubnub_data_sync_remove_entity_opts {
    /** @brief Entity identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief ETag for conditional removal (borrowed).
     *
     * @b Default: @c NULL (unconditional).
     */
    const char* if_match;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_remove_entity_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_remove_entity_opts_t. */
#define PUBNUB_DATA_SYNC_REMOVE_ENTITY_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_create_relationship.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_CREATE_RELATIONSHIP_OPTS_INIT.
 *
 * @see pubnub_data_sync_create_relationship
 */
typedef struct pubnub_data_sync_create_relationship_opts {
    /**
     * @brief Relationship identifier (borrowed).
     *
     * @b Default: @c NULL (the server generates an identifier).
     */
    const char* id;

    /** @brief Identifier of entity A (@b required, borrowed). */
    const char* entity_a_id;

    /** @brief Identifier of entity B (@b required, borrowed). */
    const char* entity_b_id;

    /** @brief Relationship class name (@b required, borrowed). */
    const char* relationship_class;

    /**
     * @brief Relationship class version (@b required, 1 to @c INT_MAX).
     */
    uint32_t relationship_class_version;

    /**
     * @brief Lifecycle status label (borrowed).
     *
     * @b Default: @c NULL (omitted).
     */
    const char* status;

    /**
     * @brief Payload as raw JSON object text (borrowed).
     *
     * @b Default: @c NULL (omitted).
     *
     * @attention An empty string or @c PUBNUB_CLEAR_VALUE is an error
     *            (@c PUBNUB_ERR_INVALID_ARGUMENT).
     */
    const char* payload;

    /**
     * @brief Length of @c payload in bytes.
     *
     * @b Default: @c 0 means "call strlen" when @c payload is non-NULL.
     */
    size_t payload_len;

    /**
     * @brief Payload as a JSON value tree (ownership transfers).
     *
     * @warning Same ownership rules as
     *          @c pubnub_data_sync_create_entity_opts_t::payload_value.
     *
     * @attention Setting both @c payload and @c payload_value is an
     *            error (@c PUBNUB_ERR_INVALID_ARGUMENT).
     */
    struct pubnub_json_value* payload_value;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_create_relationship_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_create_relationship_opts_t. */
#define PUBNUB_DATA_SYNC_CREATE_RELATIONSHIP_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_get_relationship.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_GET_RELATIONSHIP_OPTS_INIT.
 *
 * @see pubnub_data_sync_get_relationship
 */
typedef struct pubnub_data_sync_get_relationship_opts {
    /** @brief Relationship identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_get_relationship_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_get_relationship_opts_t. */
#define PUBNUB_DATA_SYNC_GET_RELATIONSHIP_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_get_relationships.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_GET_RELATIONSHIPS_OPTS_INIT.
 *
 * @see pubnub_data_sync_get_relationships
 */
typedef struct pubnub_data_sync_get_relationships_opts {
    /** @brief Relationship class to list (@b required, borrowed). */
    const char* relationship_class;

    /**
     * @brief Restrict results to one relationship class version.
     *
     * @b Default: @c 0 (omitted; all versions). Must not exceed
     *             @c INT_MAX.
     */
    uint32_t relationship_class_version;

    /**
     * @brief Restrict results to relationships whose entity A matches
     *        (borrowed).
     *
     * @b Default: @c NULL (omitted).
     */
    const char* entity_a_id;

    /**
     * @brief Restrict results to relationships whose entity B matches
     *        (borrowed).
     *
     * @b Default: @c NULL (omitted).
     */
    const char* entity_b_id;

    /**
     * @brief Maximum items per page (the server accepts 1 to 100).
     *
     * @b Default: @c 0 (sends @c PUBNUB_DATA_SYNC_DEFAULT_LIMIT).
     */
    uint32_t limit;

    /**
     * @brief Page cursor from a previous page's @c next_cursor (borrowed).
     *
     * Pagination is forward-only: stop when the page's @c has_next is 0.
     *
     * @b Default: @c NULL (first page).
     */
    const char* cursor;

    /**
     * @brief Strongly consistent filter expression (borrowed).
     *
     * Supports fewer conditions than @c filter.
     *
     * @b Default: @c NULL (no filter).
     *
     * @attention Setting both @c filter_fast and @c filter is an error
     *            (@c PUBNUB_ERR_INVALID_ARGUMENT).
     *
     * @note The class schema defines which payload fields each filter mode
     *       may reference, and the two sets can differ. Referencing any
     *       other field fails with HTTP 400 (@c PUBNUB_ERR_SERVER).
     */
    const char* filter_fast;

    /**
     * @brief Eventually consistent filter expression (borrowed).
     *
     * Supports richer expressions than @c filter_fast.
     *
     * @b Default: @c NULL (no filter).
     *
     * @note See @c filter_fast for field availability.
     */
    const char* filter;

    /**
     * @brief Sort expression (borrowed).
     *
     * Comma-separated @c field or @c field:direction terms, for example
     * @c "weight:desc".
     *
     * @b Default: @c NULL (server default order).
     *
     * @note Sorting by a field the class schema does not allow fails with
     *       HTTP 400 (@c PUBNUB_ERR_SERVER).
     */
    const char* sort;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_get_relationships_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_get_relationships_opts_t. */
#define PUBNUB_DATA_SYNC_GET_RELATIONSHIPS_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_set_relationship.
 *
 * Set replaces the stored relationship (HTTP PUT): writable fields that
 * are omitted, including @c payload and @c status, are reset to their
 * defaults. Use @c pubnub_data_sync_update_relationship for partial
 * changes.
 *
 * Without @c if_match, Set is an upsert: the server replaces a live
 * relationship (HTTP 200) or creates a missing one (HTTP 201), and
 * creating requires @c relationship_class, @c entity_a_id and
 * @c entity_b_id. With @c if_match (including @c "*"), Set only updates
 * an existing relationship. A supplied class or entity identifier must
 * match the stored relationship (HTTP 400 otherwise).
 *
 * Initialize with @c PUBNUB_DATA_SYNC_SET_RELATIONSHIP_OPTS_INIT.
 *
 * @see pubnub_data_sync_set_relationship
 */
typedef struct pubnub_data_sync_set_relationship_opts {
    /** @brief Relationship identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief Identifier of entity A to assert (borrowed).
     *
     * @b Default: @c NULL (omitted; no assertion).
     */
    const char* entity_a_id;

    /**
     * @brief Identifier of entity B to assert (borrowed).
     *
     * @b Default: @c NULL (omitted; no assertion).
     */
    const char* entity_b_id;

    /**
     * @brief Relationship class name to assert (borrowed).
     *
     * @b Default: @c NULL (omitted; no assertion).
     */
    const char* relationship_class;

    /**
     * @brief Relationship class version (@b required, 1 to @c INT_MAX).
     */
    uint32_t relationship_class_version;

    /**
     * @brief Lifecycle status label (borrowed).
     *
     * @b Default: @c NULL (omitted; the server resets it).
     */
    const char* status;

    /**
     * @brief Payload as raw JSON object text (borrowed).
     *
     * @b Default: @c NULL (omitted; the server resets the payload).
     *
     * @attention An empty string or @c PUBNUB_CLEAR_VALUE is an error
     *            (@c PUBNUB_ERR_INVALID_ARGUMENT).
     */
    const char* payload;

    /**
     * @brief Length of @c payload in bytes.
     *
     * @b Default: @c 0 means "call strlen" when @c payload is non-NULL.
     */
    size_t payload_len;

    /**
     * @brief Payload as a JSON value tree (ownership transfers).
     *
     * @warning Same ownership rules as
     *          @c pubnub_data_sync_create_entity_opts_t::payload_value.
     *
     * @attention Setting both @c payload and @c payload_value is an
     *            error (@c PUBNUB_ERR_INVALID_ARGUMENT).
     */
    struct pubnub_json_value* payload_value;

    /**
     * @brief ETag for conditional replace (borrowed).
     *
     * @b Default: @c NULL (unconditional).
     */
    const char* if_match;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_set_relationship_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_set_relationship_opts_t. */
#define PUBNUB_DATA_SYNC_SET_RELATIONSHIP_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_update_relationship.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_UPDATE_RELATIONSHIP_OPTS_INIT.
 *
 * @see pubnub_data_sync_update_relationship
 */
typedef struct pubnub_data_sync_update_relationship_opts {
    /** @brief Relationship identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief JSON Patch operations (@b required, borrowed array).
     *
     * Every @c value_tree in the array is consumed by the call.
     */
    const pubnub_data_sync_patch_op_t* operations;

    /** @brief Number of entries in @c operations (@b required, > 0). */
    size_t operation_count;

    /**
     * @brief ETag for conditional update (borrowed).
     *
     * @b Default: @c NULL (unconditional).
     */
    const char* if_match;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_update_relationship_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_update_relationship_opts_t. */
#define PUBNUB_DATA_SYNC_UPDATE_RELATIONSHIP_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_remove_relationship.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_REMOVE_RELATIONSHIP_OPTS_INIT.
 *
 * @see pubnub_data_sync_remove_relationship
 */
typedef struct pubnub_data_sync_remove_relationship_opts {
    /** @brief Relationship identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief ETag for conditional removal (borrowed).
     *
     * @b Default: @c NULL (unconditional).
     */
    const char* if_match;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_remove_relationship_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_remove_relationship_opts_t. */
#define PUBNUB_DATA_SYNC_REMOVE_RELATIONSHIP_OPTS_INIT {0}

/* ------------------------------------------------------------------ */
/* Entities                                                            */
/* ------------------------------------------------------------------ */

/**
 * @brief Create an entity (HTTP POST).
 *
 * @par Example
 * @code
 *   pubnub_data_sync_create_entity_opts_t opts =
 *       PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT;
 *   opts.id                   = "vehicle-1";
 *   opts.entity_class         = "vehicle";
 *   opts.entity_class_version = 1;
 *   opts.payload              = "{\"make\":\"Toyota\"}";
 *
 *   pubnub_future_t fut = pubnub_data_sync_create_entity(ctx, &opts);
 *   if (PUBNUB_OK == pubnub_await(fut)) {
 *       pubnub_data_sync_entity_t e =
 *           pubnub_data_sync_create_entity_result(fut);
 *       printf("created %.*s\n", (int)e.id.len, e.id.ptr);
 *   }
 *   pubnub_future_release(fut);
 * @endcode
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); @c payload_value is
 *             consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_create_entity_result
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_create_entity(
    pubnub_context_t*                            ctx,
    const pubnub_data_sync_create_entity_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_create_entity.
 *
 * @param future Completed future from @c pubnub_data_sync_create_entity.
 * @return Stored entity. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_entity_t
pubnub_data_sync_create_entity_result(pubnub_future_t future);

/**
 * @brief Fetch one entity by identifier (HTTP GET).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_get_entity_result
 */
PUBNUB_API pubnub_future_t
pubnub_data_sync_get_entity(pubnub_context_t*                         ctx,
                            const pubnub_data_sync_get_entity_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_get_entity.
 *
 * @param future Completed future from @c pubnub_data_sync_get_entity.
 * @return Entity. Zero-initialized if the future is not ready, carries an
 *         error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_entity_t
pubnub_data_sync_get_entity_result(pubnub_future_t future);

/**
 * @brief List entities of one class (HTTP GET).
 *
 * @par Example
 * @code
 *   pubnub_data_sync_get_entities_opts_t opts =
 *       PUBNUB_DATA_SYNC_GET_ENTITIES_OPTS_INIT;
 *   opts.entity_class = "vehicle";
 *   opts.filter       = "status == 'active'";
 *
 *   pubnub_future_t fut = pubnub_data_sync_get_entities(ctx, &opts);
 *   if (PUBNUB_OK == pubnub_await(fut)) {
 *       pubnub_data_sync_page_t page =
 *           pubnub_data_sync_get_entities_result(fut);
 *       for (uint32_t i = 0; i < page.count; ++i) {
 *           pubnub_data_sync_entity_t e =
 *               pubnub_data_sync_get_entities_result_entity_at(fut, i);
 *           printf("%.*s\n", (int)e.id.len, e.id.ptr);
 *       }
 *   }
 *   pubnub_future_release(fut);
 * @endcode
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_get_entities_result
 * @see pubnub_data_sync_get_entities_result_entity_at
 */
PUBNUB_API pubnub_future_t
pubnub_data_sync_get_entities(pubnub_context_t*                           ctx,
                              const pubnub_data_sync_get_entities_opts_t* opts);

/**
 * @brief Page metadata for @c pubnub_data_sync_get_entities.
 *
 * @param future Completed future from @c pubnub_data_sync_get_entities.
 * @return Page metadata. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_page_t
pubnub_data_sync_get_entities_result(pubnub_future_t future);

/**
 * @brief Entity at @p index of a @c pubnub_data_sync_get_entities page.
 *
 * Sequential forward iteration is O(1) per item.
 *
 * @param future Completed future from @c pubnub_data_sync_get_entities.
 * @param index  Zero-based index (must be < page.count).
 * @return Entity. Zero-initialized if the index is out of range or the
 *         future is not ready, carries an error, or belongs to another
 *         operation family.
 */
PUBNUB_API pubnub_data_sync_entity_t
pubnub_data_sync_get_entities_result_entity_at(pubnub_future_t future, size_t index);

/**
 * @brief Replace an entity (HTTP PUT).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); @c payload_value is
 *             consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_set_entity_opts_t
 * @see pubnub_data_sync_set_entity_result
 */
PUBNUB_API pubnub_future_t
pubnub_data_sync_set_entity(pubnub_context_t*                         ctx,
                            const pubnub_data_sync_set_entity_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_set_entity.
 *
 * @param future Completed future from @c pubnub_data_sync_set_entity.
 * @return Stored entity. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_entity_t
pubnub_data_sync_set_entity_result(pubnub_future_t future);

/**
 * @brief Apply JSON Patch operations to an entity (HTTP PATCH).
 *
 * @par Example
 * @code
 *   pubnub_data_sync_patch_op_t ops[] = {
 *       {.op = PUBNUB_DATA_SYNC_PATCH_TEST,    .path = "/payload/make",
 *        .value = "\"Toyota\""},
 *       {.op = PUBNUB_DATA_SYNC_PATCH_REPLACE, .path = "/payload/mileage",
 *        .value = "42000"},
 *   };
 *   pubnub_data_sync_update_entity_opts_t opts =
 *       PUBNUB_DATA_SYNC_UPDATE_ENTITY_OPTS_INIT;
 *   opts.id              = "vehicle-1";
 *   opts.operations      = ops;
 *   opts.operation_count = 2;
 *
 *   pubnub_future_t fut = pubnub_data_sync_update_entity(ctx, &opts);
 * @endcode
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); every operation's
 *             @c value_tree is consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_patch_op_t
 * @see pubnub_data_sync_update_entity_result
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_update_entity(
    pubnub_context_t*                            ctx,
    const pubnub_data_sync_update_entity_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_update_entity.
 *
 * @param future Completed future from @c pubnub_data_sync_update_entity.
 * @return Patched entity. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_entity_t
pubnub_data_sync_update_entity_result(pubnub_future_t future);

/**
 * @brief Remove an entity (HTTP DELETE).
 *
 * The server also removes the relationships that reference the entity.
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_remove_entity(
    pubnub_context_t*                            ctx,
    const pubnub_data_sync_remove_entity_opts_t* opts);

/* ------------------------------------------------------------------ */
/* Relationships                                                       */
/* ------------------------------------------------------------------ */

/**
 * @brief Create a relationship between two entities (HTTP POST).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); @c payload_value is
 *             consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_create_relationship_result
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_create_relationship(
    pubnub_context_t*                                  ctx,
    const pubnub_data_sync_create_relationship_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_create_relationship.
 *
 * @param future Completed future from
 *               @c pubnub_data_sync_create_relationship.
 * @return Stored relationship. Zero-initialized if the future is not
 *         ready, carries an error, or belongs to another operation
 *         family.
 */
PUBNUB_API pubnub_data_sync_relationship_t
pubnub_data_sync_create_relationship_result(pubnub_future_t future);

/**
 * @brief Fetch one relationship by identifier (HTTP GET).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_get_relationship_result
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_get_relationship(
    pubnub_context_t*                               ctx,
    const pubnub_data_sync_get_relationship_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_get_relationship.
 *
 * @param future Completed future from @c pubnub_data_sync_get_relationship.
 * @return Relationship. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_relationship_t
pubnub_data_sync_get_relationship_result(pubnub_future_t future);

/**
 * @brief List relationships of one class (HTTP GET).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_get_relationships_result
 * @see pubnub_data_sync_get_relationships_result_relationship_at
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_get_relationships(
    pubnub_context_t*                                ctx,
    const pubnub_data_sync_get_relationships_opts_t* opts);

/**
 * @brief Page metadata for @c pubnub_data_sync_get_relationships.
 *
 * @param future Completed future from
 *               @c pubnub_data_sync_get_relationships.
 * @return Page metadata. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_page_t
pubnub_data_sync_get_relationships_result(pubnub_future_t future);

/**
 * @brief Relationship at @p index of a
 *        @c pubnub_data_sync_get_relationships page.
 *
 * Sequential forward iteration is O(1) per item.
 *
 * @param future Completed future from
 *               @c pubnub_data_sync_get_relationships.
 * @param index  Zero-based index (must be < page.count).
 * @return Relationship. Zero-initialized if the index is out of range or
 *         the future is not ready, carries an error, or belongs to
 *         another operation family.
 */
PUBNUB_API pubnub_data_sync_relationship_t
pubnub_data_sync_get_relationships_result_relationship_at(pubnub_future_t future,
                                                          size_t index);

/**
 * @brief Replace a relationship (HTTP PUT).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); @c payload_value is
 *             consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_set_relationship_opts_t
 * @see pubnub_data_sync_set_relationship_result
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_set_relationship(
    pubnub_context_t*                               ctx,
    const pubnub_data_sync_set_relationship_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_set_relationship.
 *
 * @param future Completed future from @c pubnub_data_sync_set_relationship.
 * @return Stored relationship. Zero-initialized if the future is not
 *         ready, carries an error, or belongs to another operation
 *         family.
 */
PUBNUB_API pubnub_data_sync_relationship_t
pubnub_data_sync_set_relationship_result(pubnub_future_t future);

/**
 * @brief Apply JSON Patch operations to a relationship (HTTP PATCH).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); every operation's
 *             @c value_tree is consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_patch_op_t
 * @see pubnub_data_sync_update_relationship_result
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_update_relationship(
    pubnub_context_t*                                  ctx,
    const pubnub_data_sync_update_relationship_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_update_relationship.
 *
 * @param future Completed future from
 *               @c pubnub_data_sync_update_relationship.
 * @return Patched relationship. Zero-initialized if the future is not
 *         ready, carries an error, or belongs to another operation
 *         family.
 */
PUBNUB_API pubnub_data_sync_relationship_t
pubnub_data_sync_update_relationship_result(pubnub_future_t future);

/**
 * @brief Remove a relationship (HTTP DELETE).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_remove_relationship(
    pubnub_context_t*                                  ctx,
    const pubnub_data_sync_remove_relationship_opts_t* opts);

#ifdef __cplusplus
// clang-format off
}
// clang-format on
#endif

#endif /* PUBNUB_ENABLE_DATA_SYNC */

#endif /* PUBNUB_FEATURE_DATA_SYNC_H */
