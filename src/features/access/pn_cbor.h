/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @brief Minimal CBOR decoder for PubNub access tokens.
 *
 * Handles the definite-length subset that JSON-derived data uses:
 * unsigned and negative integers (types 0 and 1), byte and text strings
 * (types 2 and 3), arrays and maps (types 4 and 5), and simple values and
 * floats (type 7). Tags (type 6), indefinite lengths, and reserved
 * encodings are rejected. Token metadata is arbitrary caller JSON, so the
 * full subset is needed to parse every valid token.
 *
 * Guarantees:
 * - No recursion (iterative parser, cleanup, and renderer with explicit
 *   stacks).
 * - Bounded nesting depth (PN_CBOR_MAX_DEPTH).
 * - Bounded input size (PN_CBOR_MAX_INPUT bytes).
 * - String/bytes pointers alias the original input buffer.
 * - Map keys are never maps or arrays.
 */

#ifndef PN_CBOR_H
#define PN_CBOR_H

#include "pubnub/providers/allocator.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
// clang-format off
extern "C" {
// clang-format on
#endif

/** Maximum nesting depth of maps and arrays (the root counts as one). */
#define PN_CBOR_MAX_DEPTH 16

/** Maximum input size in bytes (PubNub tokens never exceed this). */
#define PN_CBOR_MAX_INPUT 4096

/** Simple value @c false (major type 7). */
#define PN_CBOR_SIMPLE_FALSE 20U
/** Simple value @c true (major type 7). */
#define PN_CBOR_SIMPLE_TRUE 21U
/** Simple value @c null (major type 7). */
#define PN_CBOR_SIMPLE_NULL 22U

/**
 * @brief CBOR value type discriminator.
 *
 * Values match CBOR major type numbers, except @c PN_CBOR_FLOAT, which
 * shares major type 7 with @c PN_CBOR_SIMPLE.
 */
typedef enum pn_cbor_type {
    /** Unsigned integer (major type 0). */
    PN_CBOR_UINT = 0,
    /** Negative integer (major type 1); the value is -1 - @c uint_val. */
    PN_CBOR_NEGINT = 1,
    /** Byte string (major type 2). */
    PN_CBOR_BYTES = 2,
    /** UTF-8 text string (major type 3). */
    PN_CBOR_STRING = 3,
    /** Array of values (major type 4). */
    PN_CBOR_ARRAY = 4,
    /** Map of key-value pairs (major type 5). */
    PN_CBOR_MAP = 5,
    /** Simple value such as false, true, or null (major type 7). */
    PN_CBOR_SIMPLE = 7,
    /** Half, single, or double precision float (major type 7). */
    PN_CBOR_FLOAT = 8,
    /** Sentinel for invalid/uninitialized values. */
    PN_CBOR_INVALID = 0xFF
} pn_cbor_type_t;

typedef struct pn_cbor_value pn_cbor_value_t;

/**
 * @brief Single key-value entry within a CBOR map.
 */
typedef struct pn_cbor_map_entry {
    /** Key node (any scalar type; typically a text or byte string). */
    pn_cbor_value_t* key;
    /** Value node (any supported type). */
    pn_cbor_value_t* value;
} pn_cbor_map_entry_t;

/**
 * @brief Parsed CBOR value node.
 *
 * Forms a tree: map nodes hold arrays of entries and array nodes hold
 * arrays of item pointers, each pointing to child value nodes. Leaf nodes
 * have no children. String and bytes pointers alias the original input
 * buffer and remain valid only while the input is alive.
 */
struct pn_cbor_value {
    /** Type discriminator. */
    pn_cbor_type_t type;

    /** Type-specific payload. */
    union {
        /** PN_CBOR_UINT and PN_CBOR_NEGINT: 64-bit argument. */
        uint64_t uint_val;

        /** PN_CBOR_BYTES: pointer into input buffer + length. */
        struct {
            const uint8_t* ptr;
            size_t         len;
        } bytes;

        /** PN_CBOR_STRING: pointer into input buffer + length. */
        struct {
            const char* ptr;
            size_t      len;
        } string;

        /** PN_CBOR_MAP: allocated entry array + count. */
        struct {
            pn_cbor_map_entry_t* entries;
            size_t               count;
        } map;

        /** PN_CBOR_ARRAY: allocated item pointer array + count. */
        struct {
            pn_cbor_value_t** items;
            size_t            count;
        } array;

        /** PN_CBOR_SIMPLE: simple value number (see PN_CBOR_SIMPLE_*). */
        uint8_t simple;

        /** PN_CBOR_FLOAT: value widened to double. */
        double float_val;
    } data;
};

/**
 * @brief Parse CBOR bytes into a value tree.
 *
 * Decodes a complete CBOR item from @p input. Rejects inputs larger than
 * PN_CBOR_MAX_INPUT bytes, nesting deeper than PN_CBOR_MAX_DEPTH levels,
 * map keys that are maps or arrays, trailing bytes, and every encoding
 * outside the supported subset.
 *
 * @param input     Raw CBOR bytes (borrowed; must remain valid while
 *                  the returned tree is in use).
 * @param input_len Length of @p input in bytes.
 * @param alloc     Allocator for tree nodes and child arrays.
 * @return Root value node on success, or NULL on any parse error.
 *         Call @ref pn_cbor_cleanup to free the returned tree.
 */
pn_cbor_value_t* pn_cbor_parse(const uint8_t*               input,
                               size_t                       input_len,
                               pubnub_allocator_provider_t* alloc);

/**
 * @brief Look up a key in a map node by byte content.
 *
 * Performs a linear scan of the map's entries. Matches both text
 * string keys (major type 3) and byte string keys (major type 2)
 * since PubNub tokens encode keys as byte strings for compactness.
 * Keys are compared by exact length + byte content match.
 *
 * @param map     Map node to search (must be PN_CBOR_MAP or NULL).
 * @param key     Key bytes to find (not required to be NUL-terminated).
 * @param key_len Length of @p key in bytes.
 * @return Pointer to the value node if found, or NULL if @p map is
 *         not a map or the key is absent.
 */
pn_cbor_value_t* pn_cbor_map_get(const pn_cbor_value_t* map,
                                 const char*            key,
                                 size_t                 key_len);

/**
 * @brief Return the bytes of a text or byte string node.
 *
 * @param value   Node to inspect (may be NULL).
 * @param out_len Receives the length on success (required).
 * @return Pointer to the string bytes (not NUL-terminated), or NULL when
 *         @p value is not a text or byte string.
 */
const char* pn_cbor_string_view(const pn_cbor_value_t* value, size_t* out_len);

/**
 * @brief Render a value tree as compact JSON.
 *
 * Text and byte strings become JSON strings (control characters escaped,
 * other bytes copied), simple values become @c false / @c true / @c null
 * (other simple values @c null), and non-finite floats @c null. Integral
 * floats are printed as integers; other floats with the shortest
 * round-trip precision, or as @c null when the SDK is built with the
 * minimal formatter. Map entries whose key is not a string are omitted.
 *
 * Call once with @p buf NULL to size the output, then again with a buffer
 * of at least the returned length.
 *
 * @param value Root of the tree to render (NULL renders nothing).
 * @param buf   Output buffer (may be NULL to only measure). Not
 *              NUL-terminated.
 * @param cap   Capacity of @p buf; a longer rendering is truncated to its
 *              first @p cap bytes.
 * @return Number of bytes the complete rendering needs.
 */
size_t pn_cbor_to_json(const pn_cbor_value_t* value, char* buf, size_t cap);

/**
 * @brief Free the entire parsed CBOR tree.
 *
 * Releases all allocator-owned memory (nodes and child arrays).
 * Safe to call with NULL arguments.
 *
 * @param root  Root node returned by @ref pn_cbor_parse (or NULL).
 * @param alloc Allocator used during parsing (or NULL).
 */
void pn_cbor_cleanup(pn_cbor_value_t* root, pubnub_allocator_provider_t* alloc);

#ifdef __cplusplus
// clang-format off
}
// clang-format on
#endif

#endif /* PN_CBOR_H */
