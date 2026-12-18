/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#ifndef PUBNUB_FEATURE_DATA_SYNC_H
#define PUBNUB_FEATURE_DATA_SYNC_H

/**
 * @file data_sync.h
 * @brief Data Sync REST API: entities, relationships, users, channels and
 *        memberships.
 *
 * Entities are schema-validated documents that belong to an entity class
 * defined on the keyset. Relationships link two entities (A and B) and
 * belong to a relationship class. Users and channels are entities of the
 * global @c User and @c Channel classes or of classes derived from them.
 * Memberships are relationships of the global @c Membership class that
 * link one user to one channel. Each resource carries server-managed
 * system fields (ID, class, version, status, timestamps, ETag) and an
 * application-defined @c payload object.
 *
 * Every operation returns a future. Successful single-resource operations
 * expose the resource through the matching @c *_result accessor; list
 * operations expose a page descriptor plus an indexed item accessor.
 *
 * @par Consistency
 * List results can trail recent writes, so a list issued right after a
 * write may not include it yet. A get issued right after a create can
 * briefly answer HTTP 404, and the memberships of a removed user or
 * channel can stay readable for a short time. Retry for a short time
 * when an immediate read-back matters.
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
 * with @c PUBNUB_ERR_INVALID_ARGUMENT. JSON Patch operations have their
 * own rules, described on @c pubnub_data_sync_patch_op_t.
 *
 * @par Retry
 * Data Sync requests belong to the @c PUBNUB_ENDPOINT_DATA_SYNC group,
 * which @c pubnub_config_defaults() excludes from automatic retry.
 *
 * @par Memory on embedded builds
 * Request bodies are written straight into the request's object buffer.
 * The arena allocator cannot grow that buffer, so a body larger than
 * @c PUBNUB_CFG_OBJECT_BUFFER_SIZE fails with
 * @c PUBNUB_ERR_BUFFER_TOO_SMALL. Raw JSON strings are the cheapest
 * payload and patch values: a @c payload_value or @c value_tree built
 * with the serializer takes at least one 256-byte arena cell per node,
 * member and string copy. Each request also holds one cell of state
 * until its future is released.
 * @par
 * Responses are parsed into the arena when they complete, and the cost
 * grows with the number of JSON tokens. On 32-bit targets a 4 KB page of
 * entities with small payloads needs about 5.5 times its size while
 * parsing and keeps about 3.5 times until the future is released;
 * payloads made of many short members can need 9 to 10 times. The CMake
 * arena calculator budgets one response of
 * @c PUBNUB_CFG_RESPONSE_BUFFER_SIZE at 6 times its size. A response
 * that does not fit still completes the future with @c PUBNUB_OK, but
 * with an empty result: zero items and empty fields. Keep pages small
 * with @c limit, release list futures before the next large response
 * arrives, or set @c PUBNUB_CFG_ARENA_ALLOC_BUDGET explicitly.
 * @par
 * List filters, cursors and percent-encoded IDs need
 * @c PUBNUB_CFG_HTTP_SCRATCH_SIZE of at least 512 bytes. The build
 * raises @c PUBNUB_CFG_HTTP_MAX_QUERY_PARAMS to 13 automatically.
 *
 * @par Events
 * With subscribe enabled, resource changes arrive on the listener's
 * @c on_data_sync callback; see @c pubnub_subscribe_data_sync_event_t
 * and @c pubnub_subscribe_data_sync_entity.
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
 * atomically in array order. Initialize operations with the
 * @c PUBNUB_DATA_SYNC_PATCH_*_INIT macros or with designated
 * initializers; both leave unused members zero.
 *
 * @par Wire encoding
 * Each operation is sent with exactly the members RFC 6902 defines for
 * it: @c op and @c path always, @c value for ADD, REPLACE and TEST, and
 * @c from for MOVE and COPY. Members an operation does not define are
 * ignored. The SDK escapes the strings for the JSON body, so paths may
 * contain quotes, backslashes, control characters and UTF-8.
 *
 * @par Clearing a field
 * REMOVE deletes the field. REPLACE with @c PUBNUB_CLEAR_VALUE keeps
 * the field and sets it to JSON @c null; the class schema decides
 * whether null is accepted for that field.
 *
 * @par Validation
 * Every rule below is checked before anything is sent; a violation
 * fails the call with @c PUBNUB_ERR_INVALID_ARGUMENT.
 */
typedef struct pubnub_data_sync_patch_op {
    /** Operation type (@b required). */
    pubnub_data_sync_patch_op_type_t op;

    /**
     * @brief RFC 6901 JSON Pointer to the target location (@b required,
     *        borrowed).
     *
     * Either empty, which addresses the whole document, or a sequence of
     * @c "/"-prefixed reference tokens in which @c "~" is written as
     * @c "~0" and @c "/" as @c "~1". Array elements are addressed by
     * index (@c "/payload/tags/0") and @c "-" appends to an array
     * (@c "/payload/tags/-"). Build tokens that may contain @c "~" or
     * @c "/" with @c pubnub_data_sync_json_pointer_append.
     *
     * @attention @c NULL, @c PUBNUB_CLEAR_VALUE, a non-empty pointer
     *            that does not start with @c "/", or a @c "~" not
     *            followed by @c "0" or @c "1" is an error.
     */
    const char* path;

    /**
     * @brief RFC 6901 JSON Pointer to the source location (borrowed).
     *
     * @b Required (non-empty, same syntax as @c path) for MOVE and COPY;
     * ignored by the other operations.
     *
     * @b Default: @c NULL.
     *
     * @attention A MOVE whose @c from is a proper prefix of @c path
     *            (moving a location into one of its own children) is an
     *            error, as RFC 6902 requires. COPY has no such limit.
     */
    const char* from;

    /**
     * @brief Operation value as raw JSON text (borrowed).
     *
     * Any JSON value: @c "\"text\"", @c "42", @c "false", @c "null",
     * @c "{}", @c "[1,2]" and so on. The text is sent verbatim and is
     * not validated. Pass @c PUBNUB_CLEAR_VALUE to send JSON @c null,
     * as in App Context. Used by ADD, REPLACE and TEST only; ignored by
     * the other operations.
     *
     * @b Default: @c NULL (no value).
     *
     * @attention ADD, REPLACE and TEST require a value: @c NULL without
     *            @c value_tree, or an empty string, is an error.
     */
    const char* value;

    /**
     * @brief Length of @c value in bytes.
     *
     * @b Default: @c 0 means "call strlen" when @c value is non-NULL.
     * Ignored for @c PUBNUB_CLEAR_VALUE.
     */
    size_t value_len;

    /**
     * @brief Operation value as a JSON value tree (ownership transfers).
     *
     * Alternative to @c value; any JSON type, null included. Build with
     * helpers from @c json_macros.h.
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
     * @attention Setting both @c value and @c value_tree is an error for
     *            every operation type.
     */
    struct pubnub_json_value* value_tree;
} pubnub_data_sync_patch_op_t;

/**
 * @brief Initializer for an ADD operation.
 *
 * Usable in array initializers in C and C++. To pass a value tree
 * instead, initialize with @c NULL @p value and set @c value_tree.
 *
 * @param path  JSON Pointer to the target location.
 * @param value Raw JSON text, or @c PUBNUB_CLEAR_VALUE for JSON null.
 */
#define PUBNUB_DATA_SYNC_PATCH_ADD_INIT(path, value) \
    {PUBNUB_DATA_SYNC_PATCH_ADD, (path), NULL, (value), 0U, NULL}

/**
 * @brief Initializer for a REMOVE operation.
 *
 * @param path JSON Pointer to the location to delete.
 */
#define PUBNUB_DATA_SYNC_PATCH_REMOVE_INIT(path) \
    {PUBNUB_DATA_SYNC_PATCH_REMOVE, (path), NULL, NULL, 0U, NULL}

/**
 * @brief Initializer for a REPLACE operation.
 *
 * @param path  JSON Pointer to the existing location.
 * @param value Raw JSON text, or @c PUBNUB_CLEAR_VALUE for JSON null.
 */
#define PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT(path, value) \
    {PUBNUB_DATA_SYNC_PATCH_REPLACE, (path), NULL, (value), 0U, NULL}

/**
 * @brief Initializer for a MOVE operation.
 *
 * @param from JSON Pointer to the source location.
 * @param path JSON Pointer to the target location.
 */
#define PUBNUB_DATA_SYNC_PATCH_MOVE_INIT(from, path) \
    {PUBNUB_DATA_SYNC_PATCH_MOVE, (path), (from), NULL, 0U, NULL}

/**
 * @brief Initializer for a COPY operation.
 *
 * @param from JSON Pointer to the source location.
 * @param path JSON Pointer to the target location.
 */
#define PUBNUB_DATA_SYNC_PATCH_COPY_INIT(from, path) \
    {PUBNUB_DATA_SYNC_PATCH_COPY, (path), (from), NULL, 0U, NULL}

/**
 * @brief Initializer for a TEST operation.
 *
 * @param path  JSON Pointer to the location to compare.
 * @param value Expected raw JSON text, or @c PUBNUB_CLEAR_VALUE for
 *              JSON null.
 */
#define PUBNUB_DATA_SYNC_PATCH_TEST_INIT(path, value) \
    {PUBNUB_DATA_SYNC_PATCH_TEST, (path), NULL, (value), 0U, NULL}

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
 * @brief User returned by user operations.
 *
 * A user is an entity of the global @c User class or of a class derived
 * from it, so it has the entity layout.
 */
typedef pubnub_data_sync_entity_t pubnub_data_sync_user_t;

/**
 * @brief Channel returned by channel operations.
 *
 * A channel is an entity of the global @c Channel class or of a class
 * derived from it, so it has the entity layout.
 */
typedef pubnub_data_sync_entity_t pubnub_data_sync_channel_t;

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
 * @brief Membership returned by membership operations.
 *
 * A membership is a relationship of the global @c Membership class that
 * links one user to one channel. All string views alias the parsed
 * response body and are valid until @c pubnub_future_release is called on
 * the owning future. Fields not present in the response (or JSON
 * @c null) are zero-initialized.
 */
typedef struct pubnub_data_sync_membership {
    /** Unique membership identifier. */
    pubnub_string_view_t id;
    /** Identifier of the linked channel. */
    pubnub_string_view_t channel_id;
    /** Identifier of the linked user. */
    pubnub_string_view_t user_id;
    /** Lifecycle status label. */
    pubnub_string_view_t status;
    /** Relationship class name (@c "Membership"). */
    pubnub_string_view_t relationship_class;
    /** ISO 8601 creation timestamp. */
    pubnub_string_view_t created_at;
    /** ISO 8601 last-update timestamp. */
    pubnub_string_view_t updated_at;
    /** Entity tag for conditional writes (pass as @c if_match). */
    pubnub_string_view_t etag;
    /** ISO 8601 expiry timestamp; empty when absent or JSON null. */
    pubnub_string_view_t expires_at;
    /** Version of the Membership class the payload was validated
     *  against. */
    uint32_t relationship_class_version;
    /** Application-defined payload object. Walk with the serializer's
     *  @c object_get. @c NULL when absent or JSON null.
     *  Valid until pubnub_future_release(). */
    const struct pubnub_json_value* payload;
} pubnub_data_sync_membership_t;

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

/**
 * @brief Options for @c pubnub_data_sync_create_user.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_CREATE_USER_OPTS_INIT.
 *
 * @see pubnub_data_sync_create_user
 */
typedef struct pubnub_data_sync_create_user_opts {
    /**
     * @brief User identifier (borrowed).
     *
     * @b Default: @c NULL (the server generates an identifier).
     */
    const char* id;

    /**
     * @brief User class name (borrowed).
     *
     * Must be @c User or a class derived from it. Immutable after
     * creation.
     *
     * @b Default: @c NULL (omitted; the server uses the @c User class).
     */
    const char* entity_class;

    /**
     * @brief User class version (@b required, 1 to @c INT_MAX).
     */
    uint32_t entity_class_version;

    /**
     * @brief User class level.
     *
     * Disambiguates classes that share a name.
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
     * @brief Profile payload as raw JSON object text (borrowed).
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
     * @brief Profile payload as a JSON value tree (ownership transfers).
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
} pubnub_data_sync_create_user_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_create_user_opts_t. */
#define PUBNUB_DATA_SYNC_CREATE_USER_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_get_user.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_GET_USER_OPTS_INIT.
 *
 * @see pubnub_data_sync_get_user
 */
typedef struct pubnub_data_sync_get_user_opts {
    /** @brief User identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_get_user_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_get_user_opts_t. */
#define PUBNUB_DATA_SYNC_GET_USER_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_get_users.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_GET_USERS_OPTS_INIT.
 *
 * @see pubnub_data_sync_get_users
 */
typedef struct pubnub_data_sync_get_users_opts {
    /**
     * @brief Restrict results to one user class (borrowed).
     *
     * Must be @c User or a class derived from it.
     *
     * @b Default: @c NULL (omitted; no class filter).
     */
    const char* entity_class;

    /**
     * @brief Restrict results to one user class version.
     *
     * @b Default: @c 0 (omitted; all versions). Must not exceed
     *             @c INT_MAX.
     */
    uint32_t entity_class_version;

    /**
     * @brief User class level.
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
} pubnub_data_sync_get_users_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_get_users_opts_t. */
#define PUBNUB_DATA_SYNC_GET_USERS_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_set_user.
 *
 * Set replaces the stored user (HTTP PUT): writable fields that are
 * omitted, including @c payload and @c status, are reset to their
 * defaults. Use @c pubnub_data_sync_update_user for partial changes.
 *
 * Without @c if_match, Set is an upsert: the server replaces a live user
 * (HTTP 200) or creates a missing one (HTTP 201). A missing user created
 * without @c entity_class and @c entity_class_level gets the global
 * @c User class. With @c if_match (including @c "*"), Set only updates
 * an existing user. A supplied @c entity_class or @c entity_class_level
 * must match the stored user (HTTP 400 otherwise).
 *
 * Initialize with @c PUBNUB_DATA_SYNC_SET_USER_OPTS_INIT.
 *
 * @see pubnub_data_sync_set_user
 */
typedef struct pubnub_data_sync_set_user_opts {
    /** @brief User identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief User class name to assert or create with (borrowed).
     *
     * @b Default: @c NULL (omitted; no class assertion).
     */
    const char* entity_class;

    /**
     * @brief User class version (@b required, 1 to @c INT_MAX).
     */
    uint32_t entity_class_version;

    /**
     * @brief User class level to assert or create with.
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
     * @brief Profile payload as raw JSON object text (borrowed).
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
     * @brief Profile payload as a JSON value tree (ownership transfers).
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
} pubnub_data_sync_set_user_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_set_user_opts_t. */
#define PUBNUB_DATA_SYNC_SET_USER_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_update_user.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_UPDATE_USER_OPTS_INIT.
 *
 * @see pubnub_data_sync_update_user
 */
typedef struct pubnub_data_sync_update_user_opts {
    /** @brief User identifier (@b required, borrowed). */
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
} pubnub_data_sync_update_user_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_update_user_opts_t. */
#define PUBNUB_DATA_SYNC_UPDATE_USER_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_remove_user.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_REMOVE_USER_OPTS_INIT.
 *
 * @see pubnub_data_sync_remove_user
 */
typedef struct pubnub_data_sync_remove_user_opts {
    /** @brief User identifier (@b required, borrowed). */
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
} pubnub_data_sync_remove_user_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_remove_user_opts_t. */
#define PUBNUB_DATA_SYNC_REMOVE_USER_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_create_channel.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_CREATE_CHANNEL_OPTS_INIT.
 *
 * @see pubnub_data_sync_create_channel
 */
typedef struct pubnub_data_sync_create_channel_opts {
    /**
     * @brief Channel identifier (borrowed).
     *
     * @b Default: @c NULL (the server generates an identifier).
     */
    const char* id;

    /**
     * @brief Channel class name (borrowed).
     *
     * Must be @c Channel or a class derived from it. Immutable after
     * creation.
     *
     * @b Default: @c NULL (omitted; the server uses the @c Channel
     *             class).
     */
    const char* entity_class;

    /**
     * @brief Channel class version (@b required, 1 to @c INT_MAX).
     */
    uint32_t entity_class_version;

    /**
     * @brief Channel class level.
     *
     * Disambiguates classes that share a name.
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
} pubnub_data_sync_create_channel_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_create_channel_opts_t. */
#define PUBNUB_DATA_SYNC_CREATE_CHANNEL_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_get_channel.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_GET_CHANNEL_OPTS_INIT.
 *
 * @see pubnub_data_sync_get_channel
 */
typedef struct pubnub_data_sync_get_channel_opts {
    /** @brief Channel identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_get_channel_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_get_channel_opts_t. */
#define PUBNUB_DATA_SYNC_GET_CHANNEL_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_get_channels.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_GET_CHANNELS_OPTS_INIT.
 *
 * @see pubnub_data_sync_get_channels
 */
typedef struct pubnub_data_sync_get_channels_opts {
    /**
     * @brief Restrict results to one channel class (borrowed).
     *
     * Must be @c Channel or a class derived from it.
     *
     * @b Default: @c NULL (omitted; no class filter).
     */
    const char* entity_class;

    /**
     * @brief Restrict results to one channel class version.
     *
     * @b Default: @c 0 (omitted; all versions). Must not exceed
     *             @c INT_MAX.
     */
    uint32_t entity_class_version;

    /**
     * @brief Channel class level.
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
} pubnub_data_sync_get_channels_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_get_channels_opts_t. */
#define PUBNUB_DATA_SYNC_GET_CHANNELS_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_set_channel.
 *
 * Set replaces the stored channel (HTTP PUT): writable fields that are
 * omitted, including @c payload and @c status, are reset to their
 * defaults. Use @c pubnub_data_sync_update_channel for partial changes.
 *
 * Without @c if_match, Set is an upsert: the server replaces a live
 * channel (HTTP 200) or creates a missing one (HTTP 201). A missing
 * channel created without @c entity_class and @c entity_class_level gets
 * the global @c Channel class. With @c if_match (including @c "*"), Set
 * only updates an existing channel. A supplied @c entity_class or
 * @c entity_class_level must match the stored channel (HTTP 400
 * otherwise).
 *
 * Initialize with @c PUBNUB_DATA_SYNC_SET_CHANNEL_OPTS_INIT.
 *
 * @see pubnub_data_sync_set_channel
 */
typedef struct pubnub_data_sync_set_channel_opts {
    /** @brief Channel identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief Channel class name to assert or create with (borrowed).
     *
     * @b Default: @c NULL (omitted; no class assertion).
     */
    const char* entity_class;

    /**
     * @brief Channel class version (@b required, 1 to @c INT_MAX).
     */
    uint32_t entity_class_version;

    /**
     * @brief Channel class level to assert or create with.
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
} pubnub_data_sync_set_channel_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_set_channel_opts_t. */
#define PUBNUB_DATA_SYNC_SET_CHANNEL_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_update_channel.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_UPDATE_CHANNEL_OPTS_INIT.
 *
 * @see pubnub_data_sync_update_channel
 */
typedef struct pubnub_data_sync_update_channel_opts {
    /** @brief Channel identifier (@b required, borrowed). */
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
} pubnub_data_sync_update_channel_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_update_channel_opts_t. */
#define PUBNUB_DATA_SYNC_UPDATE_CHANNEL_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_remove_channel.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_REMOVE_CHANNEL_OPTS_INIT.
 *
 * @see pubnub_data_sync_remove_channel
 */
typedef struct pubnub_data_sync_remove_channel_opts {
    /** @brief Channel identifier (@b required, borrowed). */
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
} pubnub_data_sync_remove_channel_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_remove_channel_opts_t. */
#define PUBNUB_DATA_SYNC_REMOVE_CHANNEL_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_create_membership.
 *
 * The membership class is always the global @c Membership class, so no
 * class name is sent. The user and the channel must exist and belong to
 * the @c User and @c Channel classes or to classes derived from them;
 * linking generic entities fails with HTTP 400.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_CREATE_MEMBERSHIP_OPTS_INIT.
 *
 * @see pubnub_data_sync_create_membership
 */
typedef struct pubnub_data_sync_create_membership_opts {
    /**
     * @brief Membership identifier (borrowed).
     *
     * @b Default: @c NULL (the server generates an identifier).
     */
    const char* id;

    /** @brief Identifier of the channel (@b required, borrowed). */
    const char* channel_id;

    /** @brief Identifier of the user (@b required, borrowed). */
    const char* user_id;

    /**
     * @brief Membership class version (@b required, 1 to @c INT_MAX).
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
} pubnub_data_sync_create_membership_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_create_membership_opts_t. */
#define PUBNUB_DATA_SYNC_CREATE_MEMBERSHIP_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_get_membership.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_GET_MEMBERSHIP_OPTS_INIT.
 *
 * @see pubnub_data_sync_get_membership
 */
typedef struct pubnub_data_sync_get_membership_opts {
    /** @brief Membership identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief Per-request timeout override in milliseconds.
     *
     * @b Default: @c 0 (use context-level timeout).
     */
    uint32_t timeout_ms;
} pubnub_data_sync_get_membership_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_get_membership_opts_t. */
#define PUBNUB_DATA_SYNC_GET_MEMBERSHIP_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_get_memberships.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_GET_MEMBERSHIPS_OPTS_INIT.
 *
 * @see pubnub_data_sync_get_memberships
 */
typedef struct pubnub_data_sync_get_memberships_opts {
    /**
     * @brief Restrict results to memberships of one user (borrowed).
     *
     * @b Default: @c NULL (omitted).
     */
    const char* user_id;

    /**
     * @brief Restrict results to memberships of one channel (borrowed).
     *
     * @b Default: @c NULL (omitted).
     */
    const char* channel_id;

    /**
     * @brief Restrict results to one Membership class version.
     *
     * @b Default: @c 0 (omitted; all versions). Must not exceed
     *             @c INT_MAX.
     */
    uint32_t relationship_class_version;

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
     * @c "createdAt:desc".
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
} pubnub_data_sync_get_memberships_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_get_memberships_opts_t. */
#define PUBNUB_DATA_SYNC_GET_MEMBERSHIPS_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_set_membership.
 *
 * Set replaces the stored membership (HTTP PUT): writable fields that
 * are omitted, including @c payload and @c status, are reset to their
 * defaults. Use @c pubnub_data_sync_update_membership for partial
 * changes.
 *
 * Without @c if_match, Set is an upsert: the server replaces a live
 * membership (HTTP 200) or creates a missing one (HTTP 201), and
 * creating requires @c channel_id and @c user_id. With @c if_match
 * (including @c "*"), Set only updates an existing membership. A
 * supplied @c channel_id or @c user_id must match the stored membership
 * (HTTP 400 otherwise).
 *
 * Initialize with @c PUBNUB_DATA_SYNC_SET_MEMBERSHIP_OPTS_INIT.
 *
 * @see pubnub_data_sync_set_membership
 */
typedef struct pubnub_data_sync_set_membership_opts {
    /** @brief Membership identifier (@b required, borrowed). */
    const char* id;

    /**
     * @brief Identifier of the channel to assert or create with
     *        (borrowed).
     *
     * @b Default: @c NULL (omitted; no assertion).
     */
    const char* channel_id;

    /**
     * @brief Identifier of the user to assert or create with (borrowed).
     *
     * @b Default: @c NULL (omitted; no assertion).
     */
    const char* user_id;

    /**
     * @brief Membership class version (@b required, 1 to @c INT_MAX).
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
} pubnub_data_sync_set_membership_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_set_membership_opts_t. */
#define PUBNUB_DATA_SYNC_SET_MEMBERSHIP_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_update_membership.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_UPDATE_MEMBERSHIP_OPTS_INIT.
 *
 * @see pubnub_data_sync_update_membership
 */
typedef struct pubnub_data_sync_update_membership_opts {
    /** @brief Membership identifier (@b required, borrowed). */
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
} pubnub_data_sync_update_membership_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_update_membership_opts_t. */
#define PUBNUB_DATA_SYNC_UPDATE_MEMBERSHIP_OPTS_INIT {0}

/**
 * @brief Options for @c pubnub_data_sync_remove_membership.
 *
 * Initialize with @c PUBNUB_DATA_SYNC_REMOVE_MEMBERSHIP_OPTS_INIT.
 *
 * @see pubnub_data_sync_remove_membership
 */
typedef struct pubnub_data_sync_remove_membership_opts {
    /** @brief Membership identifier (@b required, borrowed). */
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
} pubnub_data_sync_remove_membership_opts_t;

/** @brief Zero-initializer for @c pubnub_data_sync_remove_membership_opts_t. */
#define PUBNUB_DATA_SYNC_REMOVE_MEMBERSHIP_OPTS_INIT {0}

/* ------------------------------------------------------------------ */
/* JSON Patch                                                          */
/* ------------------------------------------------------------------ */

/**
 * @brief Append one escaped reference token to an RFC 6901 JSON Pointer.
 *
 * Appends @c "/" and @p token, writing @c "~" as @c "~0" and @c "/" as
 * @c "~1", so a key that contains those characters addresses the
 * intended member. Every other byte (UTF-8, quotes, control characters)
 * is copied unchanged; the request serializer escapes it for the JSON
 * body. Array indexes and the @c "-" (append) token need no escaping.
 * Pure local computation: no allocation, no context.
 *
 * @par Example
 * @code
 *   char path[64] = "/payload";
 *
 *   // path becomes "/payload/size~1color/0"
 *   if (PUBNUB_OK != pubnub_data_sync_json_pointer_append(
 *                        path, sizeof(path), NULL, "size/color")
 *       || PUBNUB_OK != pubnub_data_sync_json_pointer_append(
 *                           path, sizeof(path), NULL, "0")) {
 *       // path does not fit the buffer
 *   }
 *   pubnub_data_sync_patch_op_t op =
 *       PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT(path, "\"XL/red\"");
 * @endcode
 *
 * @param buf      Caller-owned buffer holding the pointer built so far,
 *                 possibly empty; NUL-terminated on success.
 * @param buf_size Capacity of @p buf in bytes, NUL terminator included.
 * @param len      In: length of the pointer in @p buf, or @c NULL to
 *                 measure it (then @p buf must be NUL-terminated). Out:
 *                 the new length, excluding the NUL, on success.
 * @param token    Unescaped reference token (NUL-terminated, borrowed,
 *                 may be empty). Must not overlap @p buf.
 * @return @c PUBNUB_OK on success.
 * @retval PUBNUB_ERR_INVALID_ARGUMENT  @c NULL @p buf or @p token, zero
 *         @p buf_size, @c *len not below @p buf_size, or no NUL within
 *         @p buf_size when @p len is @c NULL.
 * @retval PUBNUB_ERR_BUFFER_TOO_SMALL  The result does not fit; @p buf
 *         and @p len are left unchanged.
 */
PUBNUB_API pubnub_res_t pubnub_data_sync_json_pointer_append(char*   buf,
                                                             size_t  buf_size,
                                                             size_t* len,
                                                             const char* token);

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
 *       PUBNUB_DATA_SYNC_PATCH_TEST_INIT("/payload/make", "\"Toyota\""),
 *       PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT("/payload/mileage", "42000"),
 *       PUBNUB_DATA_SYNC_PATCH_REPLACE_INIT("/payload/notes",
 *                                           PUBNUB_CLEAR_VALUE),
 *       PUBNUB_DATA_SYNC_PATCH_REMOVE_INIT("/payload/promo"),
 *   };
 *   pubnub_data_sync_update_entity_opts_t opts =
 *       PUBNUB_DATA_SYNC_UPDATE_ENTITY_OPTS_INIT;
 *   opts.id              = "vehicle-1";
 *   opts.operations      = ops;
 *   opts.operation_count = sizeof(ops) / sizeof(ops[0]);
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

/* ------------------------------------------------------------------ */
/* Users                                                               */
/* ------------------------------------------------------------------ */

/**
 * @brief Create a user (HTTP POST).
 *
 * @par Example
 * @code
 *   pubnub_data_sync_create_user_opts_t opts =
 *       PUBNUB_DATA_SYNC_CREATE_USER_OPTS_INIT;
 *   opts.id                   = "user-ada";
 *   opts.entity_class_version = 1;
 *   opts.payload              = "{\"name\":\"Ada\",\"type\":\"member\"}";
 *
 *   pubnub_future_t fut = pubnub_data_sync_create_user(ctx, &opts);
 *   if (PUBNUB_OK == pubnub_await(fut)) {
 *       pubnub_data_sync_user_t u =
 *           pubnub_data_sync_create_user_result(fut);
 *       printf("created %.*s\n", (int)u.id.len, u.id.ptr);
 *   }
 *   pubnub_future_release(fut);
 * @endcode
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); @c payload_value is
 *             consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_create_user_result
 */
PUBNUB_API pubnub_future_t
pubnub_data_sync_create_user(pubnub_context_t*                          ctx,
                             const pubnub_data_sync_create_user_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_create_user.
 *
 * @param future Completed future from @c pubnub_data_sync_create_user.
 * @return Stored user. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_user_t
pubnub_data_sync_create_user_result(pubnub_future_t future);

/**
 * @brief Fetch one user by identifier (HTTP GET).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_get_user_result
 */
PUBNUB_API pubnub_future_t
pubnub_data_sync_get_user(pubnub_context_t*                       ctx,
                          const pubnub_data_sync_get_user_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_get_user.
 *
 * @param future Completed future from @c pubnub_data_sync_get_user.
 * @return User. Zero-initialized if the future is not ready, carries an
 *         error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_user_t pubnub_data_sync_get_user_result(pubnub_future_t future);

/**
 * @brief List users (HTTP GET).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_get_users_result
 * @see pubnub_data_sync_get_users_result_user_at
 */
PUBNUB_API pubnub_future_t
pubnub_data_sync_get_users(pubnub_context_t*                        ctx,
                           const pubnub_data_sync_get_users_opts_t* opts);

/**
 * @brief Page metadata for @c pubnub_data_sync_get_users.
 *
 * @param future Completed future from @c pubnub_data_sync_get_users.
 * @return Page metadata. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_page_t
pubnub_data_sync_get_users_result(pubnub_future_t future);

/**
 * @brief User at @p index of a @c pubnub_data_sync_get_users page.
 *
 * Sequential forward iteration is O(1) per item.
 *
 * @param future Completed future from @c pubnub_data_sync_get_users.
 * @param index  Zero-based index (must be < page.count).
 * @return User. Zero-initialized if the index is out of range or the
 *         future is not ready, carries an error, or belongs to another
 *         operation family.
 */
PUBNUB_API pubnub_data_sync_user_t
pubnub_data_sync_get_users_result_user_at(pubnub_future_t future, size_t index);

/**
 * @brief Replace or create a user (HTTP PUT).
 *
 * @par Example
 * @code
 *   pubnub_data_sync_set_user_opts_t opts =
 *       PUBNUB_DATA_SYNC_SET_USER_OPTS_INIT;
 *   opts.id                   = "user-ada";
 *   opts.entity_class_version = 1;
 *   opts.status               = "active";
 *   opts.payload              = "{\"name\":\"Ada L.\",\"type\":\"member\"}";
 *   opts.if_match             = etag; // from an earlier read
 *
 *   pubnub_future_t fut = pubnub_data_sync_set_user(ctx, &opts);
 *   if (PUBNUB_ERR_SERVER == pubnub_await(fut)
 *       && 412 == pubnub_response_status_code(fut)) {
 *       // The user changed since it was read.
 *   }
 *   pubnub_future_release(fut);
 * @endcode
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); @c payload_value is
 *             consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_set_user_opts_t
 * @see pubnub_data_sync_set_user_result
 */
PUBNUB_API pubnub_future_t
pubnub_data_sync_set_user(pubnub_context_t*                       ctx,
                          const pubnub_data_sync_set_user_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_set_user.
 *
 * @param future Completed future from @c pubnub_data_sync_set_user.
 * @return Stored user. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_user_t pubnub_data_sync_set_user_result(pubnub_future_t future);

/**
 * @brief Apply JSON Patch operations to a user (HTTP PATCH).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); every operation's
 *             @c value_tree is consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_patch_op_t
 * @see pubnub_data_sync_update_user_result
 */
PUBNUB_API pubnub_future_t
pubnub_data_sync_update_user(pubnub_context_t*                          ctx,
                             const pubnub_data_sync_update_user_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_update_user.
 *
 * @param future Completed future from @c pubnub_data_sync_update_user.
 * @return Patched user. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_user_t
pubnub_data_sync_update_user_result(pubnub_future_t future);

/**
 * @brief Remove a user (HTTP DELETE).
 *
 * The server also removes the user's memberships; they can stay readable
 * for a short time after the call completes.
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 */
PUBNUB_API pubnub_future_t
pubnub_data_sync_remove_user(pubnub_context_t*                          ctx,
                             const pubnub_data_sync_remove_user_opts_t* opts);

/* ------------------------------------------------------------------ */
/* Channels                                                            */
/* ------------------------------------------------------------------ */

/**
 * @brief Create a channel (HTTP POST).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); @c payload_value is
 *             consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_create_channel_result
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_create_channel(
    pubnub_context_t*                             ctx,
    const pubnub_data_sync_create_channel_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_create_channel.
 *
 * @param future Completed future from @c pubnub_data_sync_create_channel.
 * @return Stored channel. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_channel_t
pubnub_data_sync_create_channel_result(pubnub_future_t future);

/**
 * @brief Fetch one channel by identifier (HTTP GET).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_get_channel_result
 */
PUBNUB_API pubnub_future_t
pubnub_data_sync_get_channel(pubnub_context_t*                          ctx,
                             const pubnub_data_sync_get_channel_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_get_channel.
 *
 * @param future Completed future from @c pubnub_data_sync_get_channel.
 * @return Channel. Zero-initialized if the future is not ready, carries
 *         an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_channel_t
pubnub_data_sync_get_channel_result(pubnub_future_t future);

/**
 * @brief List channels (HTTP GET).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_get_channels_result
 * @see pubnub_data_sync_get_channels_result_channel_at
 */
PUBNUB_API pubnub_future_t
pubnub_data_sync_get_channels(pubnub_context_t*                           ctx,
                              const pubnub_data_sync_get_channels_opts_t* opts);

/**
 * @brief Page metadata for @c pubnub_data_sync_get_channels.
 *
 * @param future Completed future from @c pubnub_data_sync_get_channels.
 * @return Page metadata. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_page_t
pubnub_data_sync_get_channels_result(pubnub_future_t future);

/**
 * @brief Channel at @p index of a @c pubnub_data_sync_get_channels page.
 *
 * Sequential forward iteration is O(1) per item.
 *
 * @param future Completed future from @c pubnub_data_sync_get_channels.
 * @param index  Zero-based index (must be < page.count).
 * @return Channel. Zero-initialized if the index is out of range or the
 *         future is not ready, carries an error, or belongs to another
 *         operation family.
 */
PUBNUB_API pubnub_data_sync_channel_t
pubnub_data_sync_get_channels_result_channel_at(pubnub_future_t future,
                                                size_t          index);

/**
 * @brief Replace or create a channel (HTTP PUT).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); @c payload_value is
 *             consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_set_channel_opts_t
 * @see pubnub_data_sync_set_channel_result
 */
PUBNUB_API pubnub_future_t
pubnub_data_sync_set_channel(pubnub_context_t*                          ctx,
                             const pubnub_data_sync_set_channel_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_set_channel.
 *
 * @param future Completed future from @c pubnub_data_sync_set_channel.
 * @return Stored channel. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_channel_t
pubnub_data_sync_set_channel_result(pubnub_future_t future);

/**
 * @brief Apply JSON Patch operations to a channel (HTTP PATCH).
 *
 * @par Example
 * @code
 *   pubnub_data_sync_patch_op_t ops[] = {
 *       {.op = PUBNUB_DATA_SYNC_PATCH_TEST, .path = "/payload/name",
 *        .value = "\"Lobby\""},
 *       {.op = PUBNUB_DATA_SYNC_PATCH_REPLACE, .path = "/payload/name",
 *        .value = "\"Main Lobby\""},
 *   };
 *   pubnub_data_sync_update_channel_opts_t opts =
 *       PUBNUB_DATA_SYNC_UPDATE_CHANNEL_OPTS_INIT;
 *   opts.id              = "channel-lobby";
 *   opts.operations      = ops;
 *   opts.operation_count = 2;
 *   opts.if_match        = etag; // from an earlier read
 *
 *   pubnub_future_t fut = pubnub_data_sync_update_channel(ctx, &opts);
 * @endcode
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); every operation's
 *             @c value_tree is consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_patch_op_t
 * @see pubnub_data_sync_update_channel_result
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_update_channel(
    pubnub_context_t*                             ctx,
    const pubnub_data_sync_update_channel_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_update_channel.
 *
 * @param future Completed future from @c pubnub_data_sync_update_channel.
 * @return Patched channel. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_channel_t
pubnub_data_sync_update_channel_result(pubnub_future_t future);

/**
 * @brief Remove a channel (HTTP DELETE).
 *
 * The server also removes the channel's memberships; they can stay
 * readable for a short time after the call completes.
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_remove_channel(
    pubnub_context_t*                             ctx,
    const pubnub_data_sync_remove_channel_opts_t* opts);

/* ------------------------------------------------------------------ */
/* Memberships                                                         */
/* ------------------------------------------------------------------ */

/**
 * @brief Link a user to a channel (HTTP POST).
 *
 * @par Example
 * @code
 *   pubnub_data_sync_create_membership_opts_t opts =
 *       PUBNUB_DATA_SYNC_CREATE_MEMBERSHIP_OPTS_INIT;
 *   opts.channel_id                 = "channel-lobby";
 *   opts.user_id                    = "user-ada";
 *   opts.relationship_class_version = 1;
 *
 *   pubnub_future_t fut = pubnub_data_sync_create_membership(ctx, &opts);
 *   if (PUBNUB_OK == pubnub_await(fut)) {
 *       pubnub_data_sync_membership_t m =
 *           pubnub_data_sync_create_membership_result(fut);
 *       printf("membership %.*s\n", (int)m.id.len, m.id.ptr);
 *   }
 *   pubnub_future_release(fut);
 * @endcode
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); @c payload_value is
 *             consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_create_membership_opts_t
 * @see pubnub_data_sync_create_membership_result
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_create_membership(
    pubnub_context_t*                                ctx,
    const pubnub_data_sync_create_membership_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_create_membership.
 *
 * @param future Completed future from
 *               @c pubnub_data_sync_create_membership.
 * @return Stored membership. Zero-initialized if the future is not
 *         ready, carries an error, or belongs to another operation
 *         family.
 */
PUBNUB_API pubnub_data_sync_membership_t
pubnub_data_sync_create_membership_result(pubnub_future_t future);

/**
 * @brief Fetch one membership by identifier (HTTP GET).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_get_membership_result
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_get_membership(
    pubnub_context_t*                             ctx,
    const pubnub_data_sync_get_membership_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_get_membership.
 *
 * @param future Completed future from @c pubnub_data_sync_get_membership.
 * @return Membership. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_membership_t
pubnub_data_sync_get_membership_result(pubnub_future_t future);

/**
 * @brief List memberships (HTTP GET).
 *
 * @par Example
 * @code
 *   pubnub_data_sync_get_memberships_opts_t opts =
 *       PUBNUB_DATA_SYNC_GET_MEMBERSHIPS_OPTS_INIT;
 *   opts.channel_id = "channel-lobby";
 *
 *   pubnub_future_t fut = pubnub_data_sync_get_memberships(ctx, &opts);
 *   if (PUBNUB_OK == pubnub_await(fut)) {
 *       pubnub_data_sync_page_t page =
 *           pubnub_data_sync_get_memberships_result(fut);
 *       for (uint32_t i = 0; i < page.count; ++i) {
 *           pubnub_data_sync_membership_t m =
 *               pubnub_data_sync_get_memberships_result_membership_at(
 *                   fut, i);
 *           printf("%.*s\n", (int)m.user_id.len, m.user_id.ptr);
 *       }
 *   }
 *   pubnub_future_release(fut);
 * @endcode
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_get_memberships_result
 * @see pubnub_data_sync_get_memberships_result_membership_at
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_get_memberships(
    pubnub_context_t*                              ctx,
    const pubnub_data_sync_get_memberships_opts_t* opts);

/**
 * @brief Page metadata for @c pubnub_data_sync_get_memberships.
 *
 * @param future Completed future from @c pubnub_data_sync_get_memberships.
 * @return Page metadata. Zero-initialized if the future is not ready,
 *         carries an error, or belongs to another operation family.
 */
PUBNUB_API pubnub_data_sync_page_t
pubnub_data_sync_get_memberships_result(pubnub_future_t future);

/**
 * @brief Membership at @p index of a
 *        @c pubnub_data_sync_get_memberships page.
 *
 * Sequential forward iteration is O(1) per item.
 *
 * @param future Completed future from @c pubnub_data_sync_get_memberships.
 * @param index  Zero-based index (must be < page.count).
 * @return Membership. Zero-initialized if the index is out of range or
 *         the future is not ready, carries an error, or belongs to
 *         another operation family.
 */
PUBNUB_API pubnub_data_sync_membership_t
pubnub_data_sync_get_memberships_result_membership_at(pubnub_future_t future,
                                                      size_t          index);

/**
 * @brief Replace or create a membership (HTTP PUT).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); @c payload_value is
 *             consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_set_membership_opts_t
 * @see pubnub_data_sync_set_membership_result
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_set_membership(
    pubnub_context_t*                             ctx,
    const pubnub_data_sync_set_membership_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_set_membership.
 *
 * @param future Completed future from @c pubnub_data_sync_set_membership.
 * @return Stored membership. Zero-initialized if the future is not
 *         ready, carries an error, or belongs to another operation
 *         family.
 */
PUBNUB_API pubnub_data_sync_membership_t
pubnub_data_sync_set_membership_result(pubnub_future_t future);

/**
 * @brief Apply JSON Patch operations to a membership (HTTP PATCH).
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required); every operation's
 *             @c value_tree is consumed.
 * @return Future handle. Release via @c pubnub_future_release.
 *
 * @see pubnub_data_sync_patch_op_t
 * @see pubnub_data_sync_update_membership_result
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_update_membership(
    pubnub_context_t*                                ctx,
    const pubnub_data_sync_update_membership_opts_t* opts);

/**
 * @brief Result for @c pubnub_data_sync_update_membership.
 *
 * @param future Completed future from
 *               @c pubnub_data_sync_update_membership.
 * @return Patched membership. Zero-initialized if the future is not
 *         ready, carries an error, or belongs to another operation
 *         family.
 */
PUBNUB_API pubnub_data_sync_membership_t
pubnub_data_sync_update_membership_result(pubnub_future_t future);

/**
 * @brief Remove a membership (HTTP DELETE).
 *
 * The linked user and channel are not affected.
 *
 * @param ctx  Initialized context (borrowed).
 * @param opts Options (borrowed, @b required).
 * @return Future handle. Release via @c pubnub_future_release.
 */
PUBNUB_API pubnub_future_t pubnub_data_sync_remove_membership(
    pubnub_context_t*                                ctx,
    const pubnub_data_sync_remove_membership_opts_t* opts);

#if PUBNUB_ENABLE_SUBSCRIBE

/** Forward declaration for the subscribe Data Sync event struct. */
struct pubnub_subscribe_data_sync_event;

/**
 * @brief Decode the entity carried by a Data Sync create or update event.
 *
 * Accepts the entity, user and channel resource kinds (users and channels
 * are entities, see @c pubnub_data_sync_user_t). The class name, level
 * and version come from the event metadata when it carries them. The
 * payload is what the resource's projection publishes and may hold only
 * part of the stored payload.
 *
 * @param ctx   Context (for serialization provider access).
 * @param event Event decoded by @c pubnub_subscribe_event_data_sync.
 * @param out   Caller-owned struct; zeroed first. Its views alias the
 *              subscribe response and are valid only until the listener
 *              callback returns.
 * @retval PUBNUB_OK on success;
 * @retval PUBNUB_ERR_INVALID_ARGUMENT if any arg is @c NULL, the event is
 *         a delete (it carries no resource) or the resource kind is not
 *         entity, user or channel;
 * @retval PUBNUB_ERR_SERIALIZATION if no serialization provider is set.
 */
PUBNUB_API pubnub_res_t pubnub_subscribe_data_sync_entity(
    pubnub_context_t*                              ctx,
    const struct pubnub_subscribe_data_sync_event* event,
    pubnub_data_sync_entity_t*                     out);

/**
 * @brief Decode the relationship carried by a Data Sync create or update
 *        event.
 *
 * The class name and version come from the event metadata when it
 * carries them.
 *
 * @param ctx   Context (for serialization provider access).
 * @param event Event decoded by @c pubnub_subscribe_event_data_sync.
 * @param out   Caller-owned struct; zeroed first. Its views alias the
 *              subscribe response and are valid only until the listener
 *              callback returns.
 * @retval PUBNUB_OK on success;
 * @retval PUBNUB_ERR_INVALID_ARGUMENT if any arg is @c NULL, the event is
 *         a delete or the resource kind is not relationship;
 * @retval PUBNUB_ERR_SERIALIZATION if no serialization provider is set.
 */
PUBNUB_API pubnub_res_t pubnub_subscribe_data_sync_relationship(
    pubnub_context_t*                              ctx,
    const struct pubnub_subscribe_data_sync_event* event,
    pubnub_data_sync_relationship_t*               out);

/**
 * @brief Decode the membership carried by a Data Sync create or update
 *        event.
 *
 * The class name and version come from the event metadata when it
 * carries them.
 *
 * @param ctx   Context (for serialization provider access).
 * @param event Event decoded by @c pubnub_subscribe_event_data_sync.
 * @param out   Caller-owned struct; zeroed first. Its views alias the
 *              subscribe response and are valid only until the listener
 *              callback returns.
 * @retval PUBNUB_OK on success;
 * @retval PUBNUB_ERR_INVALID_ARGUMENT if any arg is @c NULL, the event is
 *         a delete or the resource kind is not membership;
 * @retval PUBNUB_ERR_SERIALIZATION if no serialization provider is set.
 *
 * @code
 * static void on_data_sync(const pubnub_subscribe_event_t* ev, void* ud)
 * {
 *     pubnub_context_t*                  ctx = (pubnub_context_t*)ud;
 *     pubnub_subscribe_data_sync_event_t ds;
 *     pubnub_data_sync_membership_t      m;
 *
 *     if (PUBNUB_OK != pubnub_subscribe_event_data_sync(ctx, ev, &ds)) {
 *         return;
 *     }
 *     if (PUBNUB_OK == pubnub_subscribe_data_sync_membership(ctx, &ds, &m)) {
 *         printf("user %.*s is a member of channel %.*s\n",
 *                (int)m.user_id.len, m.user_id.ptr,
 *                (int)m.channel_id.len, m.channel_id.ptr);
 *     }
 * }
 * @endcode
 */
PUBNUB_API pubnub_res_t pubnub_subscribe_data_sync_membership(
    pubnub_context_t*                              ctx,
    const struct pubnub_subscribe_data_sync_event* event,
    pubnub_data_sync_membership_t*                 out);

#endif /* PUBNUB_ENABLE_SUBSCRIBE */

#ifdef __cplusplus
// clang-format off
}
// clang-format on
#endif

#endif /* PUBNUB_ENABLE_DATA_SYNC */

#endif /* PUBNUB_FEATURE_DATA_SYNC_H */
