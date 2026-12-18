/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "pn_cbor.h"

#include "core/pn_format.h"
#include "pubnub/config.h"
#include "pubnub/pubnub_compat.h"

#include <float.h>
#include <stdlib.h>
#include <string.h>

PUBNUB_STATIC_ASSERT(sizeof(float) == sizeof(uint32_t)
                         && sizeof(double) == sizeof(uint64_t) && FLT_RADIX == 2
                         && FLT_MANT_DIG == 24 && DBL_MANT_DIG == 53,
                     "CBOR float decoding requires IEEE 754 binary32 float "
                     "and binary64 double");

/**
 * @brief Parse stack frame for iterative container processing.
 *
 * Each active map or array pushes one frame. The parser pops the frame
 * once all of its children have been consumed.
 */
typedef struct pn_cbor_parse_frame {
    /** Map or array node currently being filled. */
    pn_cbor_value_t* node;
    /** Number of entries (map) or items (array) remaining to parse. */
    size_t remaining;
    /** Index of the entry or item being populated. */
    size_t index;
    /** Maps only: 0 = next item is a key, 1 = next item is a value. */
    int expecting_value;
} pn_cbor_parse_frame_t;

/**
 * @brief Read cursor for bounded input traversal.
 */
typedef struct pn_cbor_cursor {
    /** Start of input buffer. */
    const uint8_t* base;
    /** Current read position offset. */
    size_t pos;
    /** Total input length. */
    size_t len;
} pn_cbor_cursor_t;

/**
 * @brief Stack frame for iterative JSON rendering.
 */
typedef struct pn_cbor_walk_frame {
    /** Map or array node being rendered. */
    const pn_cbor_value_t* node;
    /** Next entry or item index to process. */
    size_t index;
    /** Number of members already emitted (drives comma placement). */
    size_t emitted;
} pn_cbor_walk_frame_t;

/** Return non-zero for map and array nodes. */
static int pn_cbor_is_container(const pn_cbor_value_t* node)
{
    return PN_CBOR_MAP == node->type || PN_CBOR_ARRAY == node->type;
}

/** Number of children of a container node (0 for leaves). */
static size_t pn_cbor_child_count(const pn_cbor_value_t* node)
{
    if (PN_CBOR_MAP == node->type) {
        return node->data.map.count;
    }
    if (PN_CBOR_ARRAY == node->type) {
        return node->data.array.count;
    }
    return 0;
}

static pn_cbor_value_t* pn_cbor_alloc_node(pubnub_allocator_provider_t* alloc)
{
    pn_cbor_value_t* node =
        (pn_cbor_value_t*)PN_ALLOC(alloc, sizeof(pn_cbor_value_t), 0);
    if (NULL != node) {
        memset(node, 0, sizeof(*node));
        node->type = PN_CBOR_INVALID;
    }
    return node;
}

/**
 * @brief Free a node and its own child array, but not its children.
 *
 * Used for nodes whose children were never parsed or were already freed.
 */
static void pn_cbor_free_shallow(pn_cbor_value_t*             node,
                                 pubnub_allocator_provider_t* alloc)
{
    if (PN_CBOR_MAP == node->type && NULL != node->data.map.entries) {
        PN_FREE(alloc, node->data.map.entries);
    } else if (PN_CBOR_ARRAY == node->type && NULL != node->data.array.items) {
        PN_FREE(alloc, (void*)node->data.array.items);
    }
    PN_FREE(alloc, node);
}

/**
 * @brief Decode the CBOR additional info field into a uint64 value.
 *
 * Handles inline (0-23), 1-byte (24), 2-byte (25), 4-byte (26),
 * and 8-byte (27) encodings with big-endian byte order.
 *
 * @return 0 on success (advances cursor), non-zero on bounds error or a
 *         reserved / indefinite-length encoding.
 */
static int pn_cbor_decode_uint(pn_cbor_cursor_t* cursor,
                               uint8_t           additional,
                               uint64_t*         out)
{
    size_t   width;
    size_t   i;
    uint64_t value = 0;

    if (additional <= 23) {
        *out = additional;
        return 0;
    }

    switch (additional) {
    case 24: width = 1; break;
    case 25: width = 2; break;
    case 26: width = 4; break;
    case 27: width = 8; break;
    default:
        /* 28-30 reserved, 31 indefinite length: not supported. */
        return -1;
    }

    if (width > cursor->len - cursor->pos) {
        return -1;
    }
    for (i = 0; i < width; ++i) {
        value = (value << 8) | (uint64_t)cursor->base[cursor->pos + i];
    }
    cursor->pos += width;
    *out = value;
    return 0;
}

/**
 * @brief Convert IEEE 754 half-precision bits to a double.
 *
 * Builds the double's bit pattern directly so no libm call is needed;
 * subnormals are exact multiples of 2^-24.
 */
static double pn_cbor_half_to_double(uint16_t half)
{
    const uint64_t sign     = (uint64_t)(half >> 15) << 63;
    const unsigned exponent = (half >> 10) & 0x1FU;
    const uint64_t mantissa = half & 0x3FFU;
    uint64_t       bits;
    double         value;

    if (0 == exponent) {
        value = (double)mantissa / 16777216.0;
        return (0 != sign) ? -value : value;
    }
    if (0x1FU == exponent) {
        bits = sign | ((uint64_t)0x7FF << 52) | (mantissa << 42);
    } else {
        bits = sign | ((uint64_t)(exponent - 15U + 1023U) << 52) | (mantissa << 42);
    }
    memcpy(&value, &bits, sizeof(value));
    return value;
}

/**
 * @brief Decode a major type 7 item (simple value or float).
 *
 * @return 0 on success, non-zero for a malformed simple value.
 */
static int pn_cbor_decode_simple(pn_cbor_value_t* node,
                                 uint8_t          additional,
                                 uint64_t         argument)
{
    switch (additional) {
    case 24:
        /* Two-byte encodings of simple values below 32 are not
         * well-formed (RFC 8949, section 3.3). */
        if (argument < 32U) {
            return -1;
        }
        node->type        = PN_CBOR_SIMPLE;
        node->data.simple = (uint8_t)argument;
        return 0;
    case 25:
        node->type           = PN_CBOR_FLOAT;
        node->data.float_val = pn_cbor_half_to_double((uint16_t)argument);
        return 0;
    case 26: {
        const uint32_t bits = (uint32_t)argument;
        float          single;

        memcpy(&single, &bits, sizeof(single));
        node->type           = PN_CBOR_FLOAT;
        node->data.float_val = (double)single;
        return 0;
    }
    case 27:
        node->type = PN_CBOR_FLOAT;
        memcpy(&node->data.float_val, &argument, sizeof(node->data.float_val));
        return 0;
    default:
        /* 0-23: the simple value is the additional info itself. */
        node->type        = PN_CBOR_SIMPLE;
        node->data.simple = additional;
        return 0;
    }
}

/**
 * @brief Allocate a zeroed child array for a map or array node.
 *
 * @return 0 on success, non-zero on allocation failure.
 */
static int pn_cbor_alloc_children(void**                       out,
                                  size_t                       count,
                                  size_t                       elem_size,
                                  pubnub_allocator_provider_t* alloc)
{
    void* children;

    *out = NULL;
    if (0 == count) {
        return 0;
    }
    children = PN_ALLOC(alloc, count * elem_size, 0);
    if (NULL == children) {
        return -1;
    }
    memset(children, 0, count * elem_size);
    *out = children;
    return 0;
}

/**
 * @brief Decode one CBOR item at the cursor into a pre-allocated node.
 *
 * For maps and arrays, only the header is consumed (child count stored and
 * child array allocated); children are parsed by the outer iterative loop.
 *
 * @return 0 on success, non-zero on any error.
 */
static int pn_cbor_decode_item(pn_cbor_cursor_t*            cursor,
                               pn_cbor_value_t*             node,
                               pubnub_allocator_provider_t* alloc)
{
    if (cursor->pos >= cursor->len) {
        return -1;
    }

    uint8_t  header     = cursor->base[cursor->pos];
    uint8_t  major_type = (header >> 5) & 0x07;
    uint8_t  additional = header & 0x1F;
    uint64_t argument   = 0;

    cursor->pos += 1;

    if (0 != pn_cbor_decode_uint(cursor, additional, &argument)) {
        return -1;
    }

    switch (major_type) {
    case 0: /* Unsigned integer */
        node->type          = PN_CBOR_UINT;
        node->data.uint_val = argument;
        return 0;

    case 1: /* Negative integer: -1 - argument */
        node->type          = PN_CBOR_NEGINT;
        node->data.uint_val = argument;
        return 0;

    case 2: /* Byte string */
        if (argument > cursor->len - cursor->pos) {
            return -1;
        }
        node->type           = PN_CBOR_BYTES;
        node->data.bytes.ptr = cursor->base + cursor->pos;
        node->data.bytes.len = (size_t)argument;
        cursor->pos += (size_t)argument;
        return 0;

    case 3: /* Text string */
        if (argument > cursor->len - cursor->pos) {
            return -1;
        }
        node->type            = PN_CBOR_STRING;
        node->data.string.ptr = (const char*)(cursor->base + cursor->pos);
        node->data.string.len = (size_t)argument;
        cursor->pos += (size_t)argument;
        return 0;

    case 4: { /* Array */
        /* Each item needs at least 1 byte; rejecting larger counts also
         * keeps the allocation size from overflowing. */
        void* items = NULL;

        if (argument > cursor->len - cursor->pos) {
            return -1;
        }
        node->type             = PN_CBOR_ARRAY;
        node->data.array.count = (size_t)argument;
        if (0
            != pn_cbor_alloc_children(
                &items, (size_t)argument, sizeof(pn_cbor_value_t*), alloc)) {
            node->data.array.count = 0;
            return -1;
        }
        node->data.array.items = (pn_cbor_value_t**)items;
        return 0;
    }

    case 5: { /* Map */
        /* Each pair needs at least 2 bytes (1-byte key + 1-byte value). */
        void* entries = NULL;

        if (argument > (cursor->len - cursor->pos) / 2) {
            return -1;
        }
        node->type           = PN_CBOR_MAP;
        node->data.map.count = (size_t)argument;
        if (0
            != pn_cbor_alloc_children(
                &entries, (size_t)argument, sizeof(pn_cbor_map_entry_t), alloc)) {
            node->data.map.count = 0;
            return -1;
        }
        node->data.map.entries = (pn_cbor_map_entry_t*)entries;
        return 0;
    }

    case 7: /* Simple value or float */
        return pn_cbor_decode_simple(node, additional, argument);

    default:
        /* Type 6 (tag) is not produced for JSON-derived data. */
        return -1;
    }
}

/**
 * @brief Iteratively clean up a CBOR value tree without recursion.
 *
 * Uses an explicit stack to walk the tree depth-first and free nodes
 * bottom-up. Map keys are always leaves (the parser rejects container
 * keys).
 */
static void pn_cbor_cleanup_iterative(pn_cbor_value_t*             root,
                                      pubnub_allocator_provider_t* alloc)
{
    pn_cbor_value_t* nodes[PN_CBOR_MAX_DEPTH + 1];
    size_t           index[PN_CBOR_MAX_DEPTH + 1];
    int              depth = 1;

    nodes[0] = root;
    index[0] = 0;

    while (depth > 0) {
        pn_cbor_value_t* node  = nodes[depth - 1];
        pn_cbor_value_t* child = NULL;

        if (index[depth - 1] >= pn_cbor_child_count(node)) {
            /* Leaf or exhausted container — free this node. */
            pn_cbor_free_shallow(node, alloc);
            --depth;
            continue;
        }

        if (PN_CBOR_MAP == node->type) {
            pn_cbor_map_entry_t* entry = &node->data.map.entries[index[depth - 1]];

            if (NULL != entry->key) {
                PN_FREE(alloc, entry->key);
                entry->key = NULL;
            }
            child        = entry->value;
            entry->value = NULL;
        } else {
            child = node->data.array.items[index[depth - 1]];
            node->data.array.items[index[depth - 1]] = NULL;
        }
        index[depth - 1] += 1;

        if (NULL == child) {
            continue;
        }
        if (pn_cbor_child_count(child) > 0 && depth < PN_CBOR_MAX_DEPTH + 1) {
            nodes[depth] = child;
            index[depth] = 0;
            ++depth;
        } else {
            /* Leaf, empty container, or (never with parser output) a
             * tree deeper than the stack. */
            pn_cbor_free_shallow(child, alloc);
        }
    }
}

pn_cbor_value_t* pn_cbor_parse(const uint8_t*               input,
                               size_t                       input_len,
                               pubnub_allocator_provider_t* alloc)
{
    if (NULL == input || NULL == alloc || 0 == input_len) {
        return NULL;
    }

    if (input_len > PN_CBOR_MAX_INPUT) {
        return NULL;
    }

    pn_cbor_cursor_t cursor;
    cursor.base = input;
    cursor.pos  = 0;
    cursor.len  = input_len;

    /* Allocate root node. */
    pn_cbor_value_t* root = pn_cbor_alloc_node(alloc);
    if (NULL == root) {
        return NULL;
    }

    /* Decode the root item. */
    if (0 != pn_cbor_decode_item(&cursor, root, alloc)) {
        pn_cbor_free_shallow(root, alloc);
        return NULL;
    }

    /* Iterative container parsing with an explicit stack. */
    pn_cbor_parse_frame_t stack[PN_CBOR_MAX_DEPTH];
    int                   depth = 0;

    if (pn_cbor_child_count(root) > 0) {
        stack[0].node            = root;
        stack[0].remaining       = pn_cbor_child_count(root);
        stack[0].index           = 0;
        stack[0].expecting_value = 0;
        depth                    = 1;
    }

    while (depth > 0) {
        pn_cbor_parse_frame_t* frame = &stack[depth - 1];

        /* Check if the current container is fully parsed. */
        if (0 == frame->remaining && 0 == frame->expecting_value) {
            --depth;
            continue;
        }

        /* Decode the next item. */
        pn_cbor_value_t* node = pn_cbor_alloc_node(alloc);
        if (NULL == node) {
            pn_cbor_cleanup(root, alloc);
            return NULL;
        }

        if (0 != pn_cbor_decode_item(&cursor, node, alloc)) {
            pn_cbor_free_shallow(node, alloc);
            pn_cbor_cleanup(root, alloc);
            return NULL;
        }

        if (PN_CBOR_MAP == frame->node->type) {
            pn_cbor_map_entry_t* entry =
                &frame->node->data.map.entries[frame->index];

            if (0 == frame->expecting_value) {
                /* JSON-derived maps never have container keys; rejecting
                 * them keeps every key a leaf. */
                if (pn_cbor_is_container(node)) {
                    pn_cbor_free_shallow(node, alloc);
                    pn_cbor_cleanup(root, alloc);
                    return NULL;
                }
                entry->key             = node;
                frame->expecting_value = 1;
                continue;
            }
            entry->value           = node;
            frame->expecting_value = 0;
        } else {
            frame->node->data.array.items[frame->index] = node;
        }
        frame->index += 1;
        frame->remaining -= 1;

        /* An empty container is a nesting level too; only a non-empty one
         * needs a frame. */
        if (pn_cbor_is_container(node) && depth >= PN_CBOR_MAX_DEPTH) {
            pn_cbor_cleanup(root, alloc);
            return NULL;
        }
        if (pn_cbor_child_count(node) > 0) {
            stack[depth].node            = node;
            stack[depth].remaining       = pn_cbor_child_count(node);
            stack[depth].index           = 0;
            stack[depth].expecting_value = 0;
            ++depth;
        }
    }

    /* Reject trailing bytes — well-formed tokens consume all input. */
    if (cursor.pos != cursor.len) {
        pn_cbor_cleanup(root, alloc);
        return NULL;
    }

    return root;
}

pn_cbor_value_t* pn_cbor_map_get(const pn_cbor_value_t* map,
                                 const char*            key,
                                 size_t                 key_len)
{
    size_t i;

    if (NULL == map || PN_CBOR_MAP != map->type || NULL == key) {
        return NULL;
    }

    for (i = 0; i < map->data.map.count; ++i) {
        const pn_cbor_map_entry_t* entry = &map->data.map.entries[i];
        size_t                     len   = 0;
        const char*                ptr = pn_cbor_string_view(entry->key, &len);

        /* PubNub tokens use byte-string keys (major type 2) for
         * compactness; match both text and byte string types. */
        if (NULL != ptr && len == key_len && 0 == memcmp(ptr, key, key_len)) {
            return entry->value;
        }
    }
    return NULL;
}

const char* pn_cbor_string_view(const pn_cbor_value_t* value, size_t* out_len)
{
    if (NULL == value) {
        return NULL;
    }
    if (PN_CBOR_STRING == value->type) {
        *out_len = value->data.string.len;
        return value->data.string.ptr;
    }
    if (PN_CBOR_BYTES == value->type) {
        *out_len = value->data.bytes.len;
        return (const char*)value->data.bytes.ptr;
    }
    return NULL;
}

/**
 * @brief Bounded JSON output sink; counts bytes beyond capacity.
 */
typedef struct pn_cbor_json_out {
    /** Output buffer (NULL when only measuring). */
    char* buf;
    /** Capacity of @c buf. */
    size_t cap;
    /** Bytes the rendering needs so far. */
    size_t len;
} pn_cbor_json_out_t;

static void pn_cbor_json_put(pn_cbor_json_out_t* out, const char* bytes, size_t n)
{
    if (NULL != out->buf && out->len < out->cap) {
        const size_t room = out->cap - out->len;
        memcpy(out->buf + out->len, bytes, n < room ? n : room);
    }
    out->len += n;
}

static void pn_cbor_json_put_u64(pn_cbor_json_out_t* out, uint64_t value)
{
    char   digits[20];
    size_t n = 0;

    do {
        digits[sizeof(digits) - 1U - n] = (char)('0' + (int)(value % 10U));
        value /= 10U;
        ++n;
    } while (0U != value);
    pn_cbor_json_put(out, digits + sizeof(digits) - n, n);
}

static void pn_cbor_json_put_string(pn_cbor_json_out_t* out, const char* s, size_t n)
{
    static const char hex[] = "0123456789abcdef";
    size_t            run   = 0;
    size_t            i;

    pn_cbor_json_put(out, "\"", 1);
    for (i = 0; i < n; ++i) {
        const unsigned char c = (unsigned char)s[i];
        char                esc[6];
        size_t              esc_len = 2;

        if (c >= 0x20U && '"' != c && '\\' != c) {
            continue;
        }
        pn_cbor_json_put(out, s + run, i - run);
        run    = i + 1U;
        esc[0] = '\\';
        switch (c) {
        case '"': esc[1] = '"'; break;
        case '\\': esc[1] = '\\'; break;
        case '\b': esc[1] = 'b'; break;
        case '\f': esc[1] = 'f'; break;
        case '\n': esc[1] = 'n'; break;
        case '\r': esc[1] = 'r'; break;
        case '\t': esc[1] = 't'; break;
        default:
            esc[1]  = 'u';
            esc[2]  = '0';
            esc[3]  = '0';
            esc[4]  = hex[c >> 4];
            esc[5]  = hex[c & 0x0FU];
            esc_len = 6;
            break;
        }
        pn_cbor_json_put(out, esc, esc_len);
    }
    pn_cbor_json_put(out, s + run, n - run);
    pn_cbor_json_put(out, "\"", 1);
}

/** Return non-zero when @p a and @p b have identical bit patterns. */
static int pn_cbor_same_double(double a, double b)
{
    uint64_t a_bits;
    uint64_t b_bits;

    memcpy(&a_bits, &a, sizeof(a_bits));
    memcpy(&b_bits, &b, sizeof(b_bits));
    return a_bits == b_bits;
}

static void pn_cbor_json_put_double(pn_cbor_json_out_t* out, double value)
{
    uint64_t bits;

    memcpy(&bits, &value, sizeof(bits));
    if (0x7FFU == ((bits >> 52) & 0x7FFU)) {
        /* JSON has no NaN or infinity. */
        pn_cbor_json_put(out, "null", 4);
        return;
    }
    /* Integral values within the exact range of a double print as
     * integers (as Go's encoding/json does); -0.0 is not integral here
     * because its bits differ from 0.0. */
    if (value > -9007199254740992.0 && value < 9007199254740992.0
        && pn_cbor_same_double((double)(int64_t)value, value)) {
        const int64_t whole = (int64_t)value;

        if (whole < 0) {
            pn_cbor_json_put(out, "-", 1);
            pn_cbor_json_put_u64(out, (uint64_t)(-whole));
        } else {
            pn_cbor_json_put_u64(out, (uint64_t)whole);
        }
        return;
    }
#if PUBNUB_CFG_MINIMAL_FORMATTER
    /* The minimal formatter has no %g; null keeps the document valid. */
    pn_cbor_json_put(out, "null", 4);
#else
    {
        char num[32];
        int  written   = 0;
        int  precision = 15;
        int  i;

        /* Shortest precision that reads back to the same double. */
        for (; precision <= 17; ++precision) {
            written = pn_snprintf(num, sizeof(num), "%.*g", precision, value);
            if (written <= 0 || (size_t)written >= sizeof(num)) {
                pn_cbor_json_put(out, "null", 4);
                return;
            }
            if (17 == precision || pn_cbor_same_double(strtod(num, NULL), value)) {
                break;
            }
        }
        /* Locales with a decimal comma must not leak into JSON. */
        for (i = 0; i < written; ++i) {
            if (',' == num[i]) {
                num[i] = '.';
            }
        }
        pn_cbor_json_put(out, num, (size_t)written);
    }
#endif
}

/**
 * @brief Emit a scalar, or the opening bracket of a container.
 *
 * @return Non-zero when @p value is a container whose members still need
 *         to be emitted (the caller pushes a frame for it).
 */
static int pn_cbor_json_open(pn_cbor_json_out_t* out, const pn_cbor_value_t* value)
{
    switch (value->type) {
    case PN_CBOR_UINT:
        pn_cbor_json_put_u64(out, value->data.uint_val);
        return 0;
    case PN_CBOR_NEGINT:
        pn_cbor_json_put(out, "-", 1);
        if (UINT64_MAX == value->data.uint_val) {
            pn_cbor_json_put(out, "18446744073709551616", 20);
        } else {
            pn_cbor_json_put_u64(out, value->data.uint_val + 1U);
        }
        return 0;
    case PN_CBOR_BYTES:
    case PN_CBOR_STRING: {
        size_t      len = 0;
        const char* ptr = pn_cbor_string_view(value, &len);

        pn_cbor_json_put_string(out, ptr, len);
        return 0;
    }
    case PN_CBOR_FLOAT:
        pn_cbor_json_put_double(out, value->data.float_val);
        return 0;
    case PN_CBOR_SIMPLE:
        if (PN_CBOR_SIMPLE_FALSE == value->data.simple) {
            pn_cbor_json_put(out, "false", 5);
        } else if (PN_CBOR_SIMPLE_TRUE == value->data.simple) {
            pn_cbor_json_put(out, "true", 4);
        } else {
            pn_cbor_json_put(out, "null", 4);
        }
        return 0;
    case PN_CBOR_MAP: pn_cbor_json_put(out, "{", 1); return 1;
    case PN_CBOR_ARRAY: pn_cbor_json_put(out, "[", 1); return 1;
    default: pn_cbor_json_put(out, "null", 4); return 0;
    }
}

/** Emit the separator that precedes every member of a container but the
 *  first. */
static void pn_cbor_json_separator(pn_cbor_json_out_t*   out,
                                   pn_cbor_walk_frame_t* frame)
{
    /* Keep the test apart from the increment: MSVC 19.38 /O2 compiled
     * `frame->emitted++ > 0` into a test of the incremented value. */
    const size_t emitted = frame->emitted;

    if (emitted > 0) {
        pn_cbor_json_put(out, ",", 1);
    }
    frame->emitted = emitted + 1U;
}

size_t pn_cbor_to_json(const pn_cbor_value_t* value, char* buf, size_t cap)
{
    pn_cbor_json_out_t   out = {buf, cap, 0};
    pn_cbor_walk_frame_t stack[PN_CBOR_MAX_DEPTH];
    int                  depth = 0;

    if (NULL == value) {
        return 0;
    }
    if (pn_cbor_json_open(&out, value)) {
        stack[0].node    = value;
        stack[0].index   = 0;
        stack[0].emitted = 0;
        depth            = 1;
    }

    while (depth > 0) {
        pn_cbor_walk_frame_t*  frame = &stack[depth - 1];
        const pn_cbor_value_t* node  = frame->node;
        const pn_cbor_value_t* child = NULL;

        if (frame->index >= pn_cbor_child_count(node)) {
            pn_cbor_json_put(&out, PN_CBOR_MAP == node->type ? "}" : "]", 1);
            --depth;
            continue;
        }

        if (PN_CBOR_MAP == node->type) {
            const pn_cbor_map_entry_t* entry =
                &node->data.map.entries[frame->index];
            size_t      key_len = 0;
            const char* key     = pn_cbor_string_view(entry->key, &key_len);

            frame->index += 1;
            if (NULL == key || NULL == entry->value) {
                continue;
            }
            pn_cbor_json_separator(&out, frame);
            pn_cbor_json_put_string(&out, key, key_len);
            pn_cbor_json_put(&out, ":", 1);
            child = entry->value;
        } else {
            child = node->data.array.items[frame->index];
            frame->index += 1;
            pn_cbor_json_separator(&out, frame);
            if (NULL == child) {
                pn_cbor_json_put(&out, "null", 4);
                continue;
            }
        }

        if (pn_cbor_is_container(child) && depth >= PN_CBOR_MAX_DEPTH) {
            /* Never with parser output, which is bounded by the same
             * depth. */
            pn_cbor_json_put(&out, "null", 4);
        } else if (pn_cbor_json_open(&out, child)) {
            stack[depth].node    = child;
            stack[depth].index   = 0;
            stack[depth].emitted = 0;
            ++depth;
        }
    }

    return out.len;
}

void pn_cbor_cleanup(pn_cbor_value_t* root, pubnub_allocator_provider_t* alloc)
{
    if (NULL == root || NULL == alloc) {
        return;
    }
    pn_cbor_cleanup_iterative(root, alloc);
}
