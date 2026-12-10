/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#ifndef PN_DATA_SYNC_INTERNAL_H
#define PN_DATA_SYNC_INTERNAL_H

#include "pubnub/config.h"

#if !PUBNUB_ENABLE_DATA_SYNC
#error "data_sync_internal.h requires PUBNUB_ENABLE_DATA_SYNC=ON"
#endif

#include "pubnub/error.h"
#include "pubnub/features/data_sync.h"
#include "pubnub/future.h"
#include "pubnub/providers/allocator.h"
#include "pubnub/providers/serialization.h"
#include "pubnub/providers/transport_types.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
// clang-format off
extern "C" {
// clang-format on
#endif

/**
 * @brief Resource family addressed by a Data Sync call.
 *
 * Indexes @ref pn_data_sync_resources and tags the per-request state so
 * result accessors reject futures of another family.
 */
typedef enum pn_data_sync_family {
    /** Custom entities (`/entities`). */
    PN_DATA_SYNC_FAMILY_ENTITY = 0,
    /** Custom relationships (`/relationships`). */
    PN_DATA_SYNC_FAMILY_RELATIONSHIP = 1,
    /** Number of families (table size). */
    PN_DATA_SYNC_FAMILY_COUNT = 2
} pn_data_sync_family_t;

/**
 * @brief Static wire description of one resource family.
 */
typedef struct pn_data_sync_resource {
    /** Collection path segment (e.g. "entities"). */
    const char* collection;
    /** Length of @c collection. */
    size_t collection_len;
    /** Content-Type sent with POST and PUT bodies. */
    const char* content_type;
} pn_data_sync_resource_t;

/** Resource table indexed by @ref pn_data_sync_family_t. */
extern const pn_data_sync_resource_t pn_data_sync_resources[PN_DATA_SYNC_FAMILY_COUNT];

/** Content-Type sent with JSON Patch (PATCH) bodies. */
#define PN_DATA_SYNC_PATCH_CONTENT_TYPE "application/json-patch+json"

/**
 * @brief One field of a POST/PUT `data` document.
 *
 * Integer fields are always emitted. String fields are emitted only when
 * @c str is non-NULL and non-empty.
 */
typedef struct pn_data_sync_field {
    /** JSON key (static storage). */
    const char* key;
    /** Length of @c key. */
    size_t key_len;
    /** String value (borrowed); ignored when @c is_int is set. */
    const char* str;
    /** Integer value; validated to fit @c int by the caller. */
    uint32_t num;
    /** Non-zero for an integer field. */
    uint8_t is_int;
} pn_data_sync_field_t;

/** Number of elements of a fixed-size array. */
#define PN_DS_COUNT(a) (sizeof(a) / sizeof((a)[0]))

/** Initializer for an optional string document field. */
#define PN_DS_STR(k, v) {(k), sizeof(k) - 1U, (v), 0U, 0U}
/** Initializer for an always-present integer document field. */
#define PN_DS_INT(k, v) {(k), sizeof(k) - 1U, NULL, (v), 1U}

/**
 * @brief Family-specific list query parameter.
 *
 * String parameters are emitted percent-encoded when non-NULL and
 * non-empty; integer parameters are emitted when non-zero.
 */
typedef struct pn_data_sync_param {
    /** Query key (static storage). */
    const char* key;
    /** String value (borrowed); ignored when @c is_int is set. */
    const char* str;
    /** Integer value; zero omits the parameter. */
    uint32_t num;
    /** Non-zero for an integer parameter. */
    uint8_t is_int;
} pn_data_sync_param_t;

/** Initializer for an optional string list parameter. */
#define PN_DS_PARAM_STR(k, v) {(k), (v), 0U, 0U}
/** Initializer for an optional integer list parameter. */
#define PN_DS_PARAM_INT(k, v) {(k), NULL, (v), 1U}

/**
 * @brief List (collection GET) query description.
 *
 * Family parameters come first, followed by the shared pagination,
 * filter and sort parameters in Go SDK order.
 */
typedef struct pn_data_sync_list {
    /** Family-specific parameters (class, version, level / entity ids). */
    const pn_data_sync_param_t* params;
    /** Number of entries in @c params. */
    size_t param_count;
    /** Page size; 0 sends @c PUBNUB_DATA_SYNC_DEFAULT_LIMIT. */
    uint32_t limit;
    /** Page cursor (borrowed, optional). */
    const char* cursor;
    /** Fast filter expression (borrowed, optional). */
    const char* filter_fast;
    /** Full filter expression (borrowed, optional). */
    const char* filter;
    /** Sort expression (borrowed, optional). */
    const char* sort;
} pn_data_sync_list_t;

/**
 * @brief Complete description of one Data Sync request.
 *
 * Built on the stack by the public wrappers and executed by
 * @ref pn_data_sync_execute. Exactly one of the body sources applies:
 * @c fields (+ payload) for POST and PUT, @c operations for PATCH, none
 * for GET and DELETE.
 */
typedef struct pn_data_sync_call {
    /** Resource family (@ref pn_data_sync_family_t). */
    uint8_t family;
    /** HTTP method. */
    pubnub_http_method_t method;
    /** Per-request timeout override (0 = context default). */
    uint32_t timeout_ms;
    /** Resource identifier path segment; NULL addresses the collection. */
    const char* id;
    /** If-Match ETag (borrowed); NULL or empty sends no header. */
    const char* if_match;
    /** POST/PUT document fields (borrowed), emitted in array order. */
    const pn_data_sync_field_t* fields;
    /** Number of entries in @c fields. */
    size_t field_count;
    /** Raw JSON payload (borrowed, optional). */
    const char* payload;
    /** Length of @c payload (0 = strlen). */
    size_t payload_len;
    /** Payload tree (consumed on every path, optional). */
    pubnub_json_value_t* payload_value;
    /** JSON Patch operations for PATCH (borrowed; trees consumed). */
    const pubnub_data_sync_patch_op_t* operations;
    /** Number of entries in @c operations. */
    size_t operation_count;
    /** List query for collection GET; NULL otherwise. */
    const pn_data_sync_list_t* list;
} pn_data_sync_call_t;

/**
 * @brief Per-request feature state attached to the request slot.
 *
 * Zeroed by pn_feature_prepare() and released by
 * @ref pn_data_sync_state_cleanup.
 */
typedef struct pn_data_sync_state {
    /** POST/PUT/PATCH body buffer (allocator-owned). */
    pubnub_buffer_t body_buf;
    /** Cached forward cursor for O(1) sequential list item access. */
    pubnub_json_array_iter_t iter_cache;
    /** Index the cached cursor's next step returns. */
    size_t iter_pos;
    /** Non-zero when @c iter_cache is usable. */
    uint8_t iter_valid;
    /** Resource family of the request (@ref pn_data_sync_family_t). */
    uint8_t family;
} pn_data_sync_state_t;

/**
 * @brief Return non-zero when @p s is non-NULL and non-empty.
 *
 * @c PUBNUB_CLEAR_VALUE starts with a NUL byte, so it reads as empty.
 */
static inline int pn_data_sync_is_set(const char* s)
{
    return NULL != s && '\0' != s[0];
}

/**
 * @brief Validate a required string input.
 *
 * @return PUBNUB_OK when @p s is set, PUBNUB_ERR_INVALID_ARGUMENT otherwise.
 */
static inline pubnub_res_t pn_data_sync_require(const char* s)
{
    return pn_data_sync_is_set(s) ? PUBNUB_OK : PUBNUB_ERR_INVALID_ARGUMENT;
}

/* ---- Validation (data_sync_api_common.c) -------------------------------- */

/**
 * @brief Validate a class version.
 *
 * @param version  Version to check.
 * @param required Non-zero when the version must be >= 1.
 * @return PUBNUB_OK, or PUBNUB_ERR_INVALID_ARGUMENT when the version is
 *         zero while required or exceeds @c INT_MAX.
 */
pubnub_res_t pn_data_sync_check_version(uint32_t version, int required);

/**
 * @brief Validate a class level enumerator.
 *
 * @param level Level to check.
 * @return PUBNUB_OK, or PUBNUB_ERR_INVALID_ARGUMENT for an unknown value.
 */
pubnub_res_t pn_data_sync_check_class_level(pubnub_data_sync_class_level_t level);

/**
 * @brief Map a class level to its wire string.
 *
 * @param level Validated level.
 * @return "Global", "SubKey", or NULL for
 *         @c PUBNUB_DATA_SYNC_CLASS_LEVEL_UNSET.
 */
const char* pn_data_sync_class_level_str(pubnub_data_sync_class_level_t level);

/**
 * @brief Validate the payload inputs of a POST/PUT call.
 *
 * @param payload       Raw JSON (may be NULL).
 * @param payload_len   Length of @p payload (0 = strlen).
 * @param payload_value Payload tree (may be NULL).
 * @return PUBNUB_OK, or PUBNUB_ERR_INVALID_ARGUMENT when both inputs are
 *         set or the raw payload is empty / the clear-value marker.
 */
pubnub_res_t pn_data_sync_check_payload(const char* payload,
                                        size_t      payload_len,
                                        const pubnub_json_value_t* payload_value);

/**
 * @brief Validate a JSON Patch operation array.
 *
 * @param ops   Operations (may be NULL when @p count is 0).
 * @param count Number of operations.
 * @return PUBNUB_OK, or PUBNUB_ERR_INVALID_ARGUMENT for an empty array,
 *         an unknown op, a NULL path, a MOVE/COPY without @c from, both
 *         value inputs set, or an empty / clear-value raw value.
 */
pubnub_res_t pn_data_sync_check_patch(const pubnub_data_sync_patch_op_t* ops,
                                      size_t                             count);

/**
 * @brief Validate the mutually exclusive list filters.
 *
 * @param filter_fast Fast filter (may be NULL).
 * @param filter      Full filter (may be NULL).
 * @return PUBNUB_OK, or PUBNUB_ERR_INVALID_ARGUMENT when both are set.
 */
pubnub_res_t pn_data_sync_check_filters(const char* filter_fast, const char* filter);

/* ---- Engine and result resolution (data_sync_api_common.c) -------------- */

/**
 * @brief Build and dispatch a Data Sync request.
 *
 * Takes ownership of @c call->payload_value and every operation
 * @c value_tree on every path: a failed @p precheck, a preparation
 * failure, or a build failure discards them, and a successful build
 * consumes them. They stay with the caller only when the context has no
 * serializer able to destroy them.
 *
 * @param ctx      Client context (validated by pn_feature_prepare()).
 * @param call     Request description (borrowed for the call).
 * @param precheck Result of the caller's argument validation; any value
 *                 other than PUBNUB_OK fails the call with that code.
 * @return Future handle (a failed future on any error).
 */
pubnub_future_t pn_data_sync_execute(pubnub_context_t*          ctx,
                                     const pn_data_sync_call_t* call,
                                     pubnub_res_t               precheck);

/**
 * @brief Resolve the `data` object of a single-resource result.
 *
 * @param future     Future to inspect.
 * @param family     Expected resource family.
 * @param out_serial Receives the serializer for further reads.
 * @return Borrowed `data` object node, or NULL when the future is not
 *         ready, failed, belongs to another family, or has no object.
 */
pubnub_json_value_t*
pn_data_sync_result_object(pubnub_future_t                   future,
                           pn_data_sync_family_t             family,
                           pubnub_serialization_provider_t** out_serial);

/**
 * @brief Resolve the page metadata of a list result.
 *
 * @param future Future to inspect.
 * @param family Expected resource family.
 * @return Page metadata; zero-initialized on any failure.
 */
pubnub_data_sync_page_t pn_data_sync_result_page(pubnub_future_t       future,
                                                 pn_data_sync_family_t family);

/**
 * @brief Resolve one item of a list result.
 *
 * @param future     Future to inspect.
 * @param family     Expected resource family.
 * @param index      Zero-based item index.
 * @param out_serial Receives the serializer for further reads.
 * @return Borrowed item node, or NULL on any failure.
 */
pubnub_json_value_t* pn_data_sync_result_item(pubnub_future_t       future,
                                              pn_data_sync_family_t family,
                                              size_t                index,
                                              pubnub_serialization_provider_t** out_serial);

/* ---- Wire (data_sync_wire_common.c) ------------------------------------- */

/**
 * @brief Populate the request path.
 *
 * Produces `v1/datasync/subkeys/{sub_key}/{collection}[/{id}]` with the
 * identifier percent-encoded into the request scratch buffer.
 *
 * @param request       Request to modify (borrowed).
 * @param subscribe_key Subscribe key (NUL-terminated, borrowed).
 * @param family        Resource family.
 * @param id            Resource identifier, or NULL for the collection.
 * @return PUBNUB_OK, or an error code.
 */
pubnub_res_t pn_data_sync_build_path(pubnub_http_request_t* request,
                                     const char*            subscribe_key,
                                     pn_data_sync_family_t  family,
                                     const char*            id);

/**
 * @brief Append the list query parameters.
 *
 * @param request Request to modify (borrowed).
 * @param list    List description (borrowed).
 * @return PUBNUB_OK, or an error code.
 */
pubnub_res_t pn_data_sync_add_list_params(pubnub_http_request_t*     request,
                                          const pn_data_sync_list_t* list);

/**
 * @brief Response validator for GET/POST/PUT/PATCH: 2xx with a JSON
 *        object body.
 */
pubnub_res_t pn_data_sync_response_validator(const uint8_t* body,
                                             size_t         body_len,
                                             int            http_status);

/**
 * @brief Response validator for DELETE: 2xx with an empty or JSON object
 *        body.
 */
pubnub_res_t pn_data_sync_remove_response_validator(const uint8_t* body,
                                                    size_t         body_len,
                                                    int            http_status);

/**
 * @brief Release per-request feature state.
 *
 * @param state     @ref pn_data_sync_state_t pointer.
 * @param allocator Allocator that owns the state and body buffer.
 */
void pn_data_sync_state_cleanup(void* state, pubnub_allocator_provider_t* allocator);

/* ---- Request bodies (data_sync_wire_body.c) ----------------------------- */

/**
 * @brief Serialize a `{"data":{...}}` document for POST or PUT.
 *
 * Emits @p fields in order, then `payload` from @p payload_value or the
 * raw @p payload. Consumes @p payload_value on every path.
 *
 * @param serial        Serialization provider (borrowed).
 * @param alloc         Allocator for buffer growth (borrowed, may be NULL).
 * @param fields        Document fields (borrowed).
 * @param field_count   Number of fields.
 * @param payload       Raw JSON payload (borrowed, optional).
 * @param payload_len   Length of @p payload (0 = strlen).
 * @param payload_value Payload tree (consumed, optional).
 * @param body_buf      Destination buffer (non-NULL data, cap > 0); len
 *                      is set on success.
 * @return PUBNUB_OK, or an error code.
 */
pubnub_res_t pn_data_sync_build_document(pubnub_serialization_provider_t* serial,
                                         pubnub_allocator_provider_t* alloc,
                                         const pn_data_sync_field_t*  fields,
                                         size_t               field_count,
                                         const char*          payload,
                                         size_t               payload_len,
                                         pubnub_json_value_t* payload_value,
                                         pubnub_buffer_t*     body_buf);

/**
 * @brief Serialize an RFC 6902 JSON Patch array for PATCH.
 *
 * Consumes every operation @c value_tree on every path.
 *
 * @param serial   Serialization provider (borrowed).
 * @param alloc    Allocator for buffer growth (borrowed, may be NULL).
 * @param ops      Validated operations (borrowed).
 * @param count    Number of operations.
 * @param body_buf Destination buffer (non-NULL data, cap > 0); len is set
 *                 on success.
 * @return PUBNUB_OK, or an error code.
 */
pubnub_res_t pn_data_sync_build_patch(pubnub_serialization_provider_t*   serial,
                                      pubnub_allocator_provider_t*       alloc,
                                      const pubnub_data_sync_patch_op_t* ops,
                                      size_t                             count,
                                      pubnub_buffer_t* body_buf);

/**
 * @brief Destroy caller trees that were never handed to a body builder.
 *
 * No-op when @p serial is NULL or lacks @c value_destroy.
 *
 * @param serial        Serialization provider (borrowed, may be NULL).
 * @param payload_value Payload tree (consumed, may be NULL).
 * @param ops           Operations whose trees are destroyed (may be NULL).
 * @param count         Number of operations.
 */
void pn_data_sync_discard_trees(pubnub_serialization_provider_t* serial,
                                pubnub_json_value_t*             payload_value,
                                const pubnub_data_sync_patch_op_t* ops,
                                size_t                             count);

/* ---- Response parsing (data_sync_wire_parse.c) -------------------------- */

/**
 * @brief Parse an entity object.
 *
 * @param serial Serialization provider (borrowed).
 * @param node   Entity object node (borrowed, may be NULL).
 * @param out    Receives the entity; zeroed first.
 */
void pn_data_sync_parse_entity(pubnub_serialization_provider_t* serial,
                               const pubnub_json_value_t*       node,
                               pubnub_data_sync_entity_t*       out);

/**
 * @brief Parse a relationship object.
 *
 * @param serial Serialization provider (borrowed).
 * @param node   Relationship object node (borrowed, may be NULL).
 * @param out    Receives the relationship; zeroed first.
 */
void pn_data_sync_parse_relationship(pubnub_serialization_provider_t* serial,
                                     const pubnub_json_value_t*       node,
                                     pubnub_data_sync_relationship_t* out);

/**
 * @brief Parse list pagination metadata from a response root.
 *
 * Reads the `data` array size, `meta.next_cursor`, `meta.has_next`,
 * `meta.limit`, `links.self` and `links.next`.
 *
 * @param serial Serialization provider (borrowed).
 * @param tree   Response root (borrowed, may be NULL).
 * @param out    Receives the page; zeroed first.
 */
void pn_data_sync_parse_page(pubnub_serialization_provider_t* serial,
                             const pubnub_json_value_t*       tree,
                             pubnub_data_sync_page_t*         out);

/**
 * @brief Return the `data` member of a response root when it has the
 *        requested type.
 *
 * @param serial Serialization provider (borrowed).
 * @param tree   Response root (borrowed, may be NULL).
 * @param type   Required JSON type (object or array).
 * @return Borrowed node, or NULL.
 */
pubnub_json_value_t* pn_data_sync_data_member(pubnub_serialization_provider_t* serial,
                                              const pubnub_json_value_t* tree,
                                              pubnub_json_type_t         type);

#ifdef __cplusplus
// clang-format off
}
// clang-format on
#endif

#endif /* PN_DATA_SYNC_INTERNAL_H */
