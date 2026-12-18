/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* cmocka must come after the std headers. */
#include <cmocka.h>

#include "features/access/access_internal.h"
#include "features/access/pn_cbor.h"
#include "pubnub/config.h"

static void* real_alloc(pubnub_allocator_provider_t* self, size_t size, size_t align)
{
    (void)self;
    (void)align;
    return test_malloc(size);
}

static void* real_realloc(pubnub_allocator_provider_t* self,
                          void*                        ptr,
                          size_t                       old_size,
                          size_t                       new_size,
                          size_t                       align)
{
    (void)self;
    (void)old_size;
    (void)align;
    return test_realloc(ptr, new_size);
}

static void real_free(pubnub_allocator_provider_t* self, void* ptr)
{
    (void)self;
    test_free(ptr);
}

static pubnub_allocator_provider_t s_alloc = {
    .alloc   = real_alloc,
    .realloc = real_realloc,
    .free    = real_free,
};

/* ---------------------------------------------------------------
 * Group 1: CBOR Decoder Unit Tests
 * --------------------------------------------------------------- */

static void test_cbor_parse_null_input(void** state)
{
    (void)state;
    assert_null(pn_cbor_parse(NULL, 10, &s_alloc));
}

static void test_cbor_parse_null_allocator(void** state)
{
    (void)state;
    uint8_t input[] = {0x05};
    assert_null(pn_cbor_parse(input, sizeof(input), NULL));
}

static void test_cbor_parse_zero_length(void** state)
{
    (void)state;
    uint8_t input[] = {0x05};
    assert_null(pn_cbor_parse(input, 0, &s_alloc));
}

static void test_cbor_parse_uint_inline(void** state)
{
    (void)state;

    /* CBOR uint 5: major type 0, inline value 5. Byte: 0x05 */
    uint8_t          input[] = {0x05};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_UINT, root->type);
    assert_int_equal(5, (int)root->data.uint_val);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_uint_zero(void** state)
{
    (void)state;

    /* CBOR uint 0: 0x00 */
    uint8_t          input[] = {0x00};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_UINT, root->type);
    assert_int_equal(0, (int)root->data.uint_val);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_uint_23(void** state)
{
    (void)state;

    /* CBOR uint 23: 0x17 (max inline value) */
    uint8_t          input[] = {0x17};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_UINT, root->type);
    assert_int_equal(23, (int)root->data.uint_val);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_uint_1byte(void** state)
{
    (void)state;

    /* CBOR uint 42: additional=24 (1-byte follows), value=42.
     * Bytes: 0x18 0x2A */
    uint8_t          input[] = {0x18, 0x2A};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_UINT, root->type);
    assert_int_equal(42, (int)root->data.uint_val);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_uint_2byte(void** state)
{
    (void)state;

    /* CBOR uint 1000: additional=25 (2 bytes), 0x03E8.
     * Bytes: 0x19 0x03 0xE8 */
    uint8_t          input[] = {0x19, 0x03, 0xE8};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_UINT, root->type);
    assert_int_equal(1000, (int)root->data.uint_val);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_uint_4byte(void** state)
{
    (void)state;

    /* CBOR uint 1632335843 (0x614B77E3): additional=26 (4 bytes).
     * Bytes: 0x1A 0x61 0x4B 0x77 0xE3 */
    uint8_t          input[] = {0x1A, 0x61, 0x4B, 0x77, 0xE3};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_UINT, root->type);
    assert_true(1632335843ULL == root->data.uint_val);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_string(void** state)
{
    (void)state;

    /* CBOR text string "hello": 0x65 'h' 'e' 'l' 'l' 'o'
     * 0x65 = major type 3 (text), length 5 */
    uint8_t          input[] = {0x65, 'h', 'e', 'l', 'l', 'o'};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_STRING, root->type);
    assert_int_equal(5, (int)root->data.string.len);
    assert_memory_equal("hello", root->data.string.ptr, 5);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_string_empty(void** state)
{
    (void)state;

    /* CBOR text string "": 0x60 (major type 3, length 0) */
    uint8_t          input[] = {0x60};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_STRING, root->type);
    assert_int_equal(0, (int)root->data.string.len);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_bytes(void** state)
{
    (void)state;

    /* CBOR byte string (3 bytes): 0x43 0x01 0x02 0x03
     * 0x43 = major type 2 (bytes), length 3 */
    uint8_t          input[] = {0x43, 0x01, 0x02, 0x03};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_BYTES, root->type);
    assert_int_equal(3, (int)root->data.bytes.len);
    assert_int_equal(0x01, root->data.bytes.ptr[0]);
    assert_int_equal(0x02, root->data.bytes.ptr[1]);
    assert_int_equal(0x03, root->data.bytes.ptr[2]);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_bytes_empty(void** state)
{
    (void)state;

    /* CBOR byte string empty: 0x40 (major type 2, length 0) */
    uint8_t          input[] = {0x40};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_BYTES, root->type);
    assert_int_equal(0, (int)root->data.bytes.len);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_simple_map(void** state)
{
    (void)state;

    /* CBOR map {"a": 1}: 0xA1 0x61 'a' 0x01
     * 0xA1 = major type 5 (map), 1 entry
     * 0x61 = text(1)
     * 'a' = the key
     * 0x01 = uint(1) */
    uint8_t          input[] = {0xA1, 0x61, 'a', 0x01};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_MAP, root->type);
    assert_int_equal(1, (int)root->data.map.count);

    pn_cbor_value_t* val = pn_cbor_map_get(root, "a", 1);
    assert_non_null(val);
    assert_int_equal(PN_CBOR_UINT, val->type);
    assert_int_equal(1, (int)val->data.uint_val);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_map_empty(void** state)
{
    (void)state;

    /* CBOR empty map: 0xA0 (map, 0 entries) */
    uint8_t          input[] = {0xA0};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_MAP, root->type);
    assert_int_equal(0, (int)root->data.map.count);
    assert_null(root->data.map.entries);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_map_multiple_entries(void** state)
{
    (void)state;

    /* CBOR map {"x": 10, "y": 20}:
     * 0xA2 = map(2)
     * 0x61 'x' = text(1) "x"
     * 0x0A = uint(10)
     * 0x61 'y' = text(1) "y"
     * 0x14 = uint(20) */
    uint8_t          input[] = {0xA2, 0x61, 'x', 0x0A, 0x61, 'y', 0x14};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_MAP, root->type);
    assert_int_equal(2, (int)root->data.map.count);

    pn_cbor_value_t* x_val = pn_cbor_map_get(root, "x", 1);
    assert_non_null(x_val);
    assert_int_equal(10, (int)x_val->data.uint_val);

    pn_cbor_value_t* y_val = pn_cbor_map_get(root, "y", 1);
    assert_non_null(y_val);
    assert_int_equal(20, (int)y_val->data.uint_val);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_nested_map(void** state)
{
    (void)state;

    /* CBOR map {"x": {"y": 2}}:
     * 0xA1 = map(1)
     *   0x61 'x' = text(1) "x"
     *   0xA1 = map(1)
     *     0x61 'y' = text(1) "y"
     *     0x02 = uint(2) */
    uint8_t          input[] = {0xA1, 0x61, 'x', 0xA1, 0x61, 'y', 0x02};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_MAP, root->type);

    pn_cbor_value_t* inner = pn_cbor_map_get(root, "x", 1);
    assert_non_null(inner);
    assert_int_equal(PN_CBOR_MAP, inner->type);

    pn_cbor_value_t* y_val = pn_cbor_map_get(inner, "y", 1);
    assert_non_null(y_val);
    assert_int_equal(PN_CBOR_UINT, y_val->type);
    assert_int_equal(2, (int)y_val->data.uint_val);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_map_with_string_value(void** state)
{
    (void)state;

    /* CBOR map {"k": "val"}:
     * 0xA1 = map(1)
     * 0x61 'k' = text(1) "k"
     * 0x63 'v' 'a' 'l' = text(3) "val" */
    uint8_t          input[] = {0xA1, 0x61, 'k', 0x63, 'v', 'a', 'l'};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    pn_cbor_value_t* val = pn_cbor_map_get(root, "k", 1);
    assert_non_null(val);
    assert_int_equal(PN_CBOR_STRING, val->type);
    assert_int_equal(3, (int)val->data.string.len);
    assert_memory_equal("val", val->data.string.ptr, 3);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_deeply_nested(void** state)
{
    (void)state;

    /* 4 levels deep: {"a":{"b":{"c":{"d":99}}}} (see test_cbor_depth_limit
     * for the PN_CBOR_MAX_DEPTH boundary). */
    uint8_t input[] = {
        0xA1,
        0x61,
        'a', /* map(1), text(1) "a" */
        0xA1,
        0x61,
        'b', /* map(1), text(1) "b" */
        0xA1,
        0x61,
        'c', /* map(1), text(1) "c" */
        0xA1,
        0x61,
        'd',
        0x18, /* map(1), text(1) "d", uint1byte */
        0x63  /* value: 99 */
    };
    pn_cbor_value_t* root = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);

    pn_cbor_value_t* a = pn_cbor_map_get(root, "a", 1);
    assert_non_null(a);
    pn_cbor_value_t* b = pn_cbor_map_get(a, "b", 1);
    assert_non_null(b);
    pn_cbor_value_t* c = pn_cbor_map_get(b, "c", 1);
    assert_non_null(c);
    pn_cbor_value_t* d = pn_cbor_map_get(c, "d", 1);
    assert_non_null(d);
    assert_int_equal(PN_CBOR_UINT, d->type);
    assert_int_equal(99, (int)d->data.uint_val);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_array(void** state)
{
    (void)state;

    /* [1, "a", [], {}]: 0x84 0x01 0x61 'a' 0x80 0xA0 */
    uint8_t          input[] = {0x84, 0x01, 0x61, 'a', 0x80, 0xA0};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_ARRAY, root->type);
    assert_int_equal(4, (int)root->data.array.count);
    assert_int_equal(PN_CBOR_UINT, root->data.array.items[0]->type);
    assert_int_equal(1, (int)root->data.array.items[0]->data.uint_val);
    assert_int_equal(PN_CBOR_STRING, root->data.array.items[1]->type);
    assert_int_equal(PN_CBOR_ARRAY, root->data.array.items[2]->type);
    assert_int_equal(0, (int)root->data.array.items[2]->data.array.count);
    assert_int_equal(PN_CBOR_MAP, root->data.array.items[3]->type);
    assert_int_equal(0, (int)root->data.array.items[3]->data.map.count);

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_negative_int(void** state)
{
    (void)state;

    /* -1 is 0x20 (argument 0); -100 is 0x38 0x63 (argument 99). */
    uint8_t minus_one[] = {0x20};
    uint8_t minus_100[] = {0x38, 0x63};
    pn_cbor_value_t* root = pn_cbor_parse(minus_one, sizeof(minus_one), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_NEGINT, root->type);
    assert_true(0U == root->data.uint_val);
    pn_cbor_cleanup(root, &s_alloc);

    root = pn_cbor_parse(minus_100, sizeof(minus_100), &s_alloc);
    assert_non_null(root);
    assert_int_equal(PN_CBOR_NEGINT, root->type);
    assert_true(99U == root->data.uint_val);
    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_uint_8byte(void** state)
{
    (void)state;

    uint8_t input[] = {0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    pn_cbor_value_t* root = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_UINT, root->type);
    assert_true(UINT64_MAX == root->data.uint_val);
    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_parse_simple_values(void** state)
{
    (void)state;

    static const struct {
        uint8_t bytes[2];
        size_t  len;
        uint8_t simple;
    } cases[] = {
        {{0xF4, 0x00}, 1, PN_CBOR_SIMPLE_FALSE},
        {{0xF5, 0x00}, 1, PN_CBOR_SIMPLE_TRUE },
        {{0xF6, 0x00}, 1, PN_CBOR_SIMPLE_NULL },
        {{0xF7, 0x00}, 1, 23U                 }, /* undefined */
        {{0xE0, 0x00}, 1, 0U                  }, /* simple(0) */
        {{0xF8, 0x20}, 2, 32U                 }, /* one-byte simple, smallest legal */
        {{0xF8, 0xFF}, 2, 255U                }, /* one-byte simple, largest */
    };

    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        pn_cbor_value_t* root =
            pn_cbor_parse(cases[i].bytes, cases[i].len, &s_alloc);

        assert_non_null(root);
        assert_int_equal(PN_CBOR_SIMPLE, root->type);
        assert_int_equal(cases[i].simple, root->data.simple);
        pn_cbor_cleanup(root, &s_alloc);
    }
}

static void test_cbor_parse_floats(void** state)
{
    (void)state;

    static const struct {
        uint8_t bytes[9];
        size_t  len;
        double  value;
    } cases[] = {
        /* half: 1.5, -2.0, 65504 (max), 2^-24 (smallest subnormal), 0 */
        {{0xF9, 0x3E, 0x00},                                     3, 1.5                   },
        {{0xF9, 0xC0, 0x00},                                     3, -2.0                  },
        {{0xF9, 0x7B, 0xFF},                                     3, 65504.0               },
        {{0xF9, 0x00, 0x01},                                     3, 5.9604644775390625e-08},
        {{0xF9, 0x00, 0x00},                                     3, 0.0                   },
        /* single: 1.5, 100000.0 */
        {{0xFA, 0x3F, 0xC0, 0x00, 0x00},                         5, 1.5                   },
        {{0xFA, 0x47, 0xC3, 0x50, 0x00},                         5, 100000.0              },
        /* double: 1.1, -4.1 */
        {{0xFB, 0x3F, 0xF1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9A}, 9, 1.1                   },
        {{0xFB, 0xC0, 0x10, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66}, 9, -4.1                  },
    };

    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        pn_cbor_value_t* root =
            pn_cbor_parse(cases[i].bytes, cases[i].len, &s_alloc);

        assert_non_null(root);
        assert_int_equal(PN_CBOR_FLOAT, root->type);
        assert_memory_equal(&cases[i].value, &root->data.float_val, sizeof(double));
        pn_cbor_cleanup(root, &s_alloc);
    }
}

static void test_cbor_parse_half_float_specials(void** state)
{
    (void)state;
    uint8_t          inf[]      = {0xF9, 0x7C, 0x00};
    uint8_t          neg_inf[]  = {0xF9, 0xFC, 0x00};
    uint8_t          nan[]      = {0xF9, 0x7E, 0x00};
    uint8_t          neg_zero[] = {0xF9, 0x80, 0x00};
    pn_cbor_value_t* root;
    uint64_t         bits;

    root = pn_cbor_parse(inf, sizeof(inf), &s_alloc);
    assert_non_null(root);
    memcpy(&bits, &root->data.float_val, sizeof(bits));
    assert_true(UINT64_C(0x7FF0000000000000) == bits);
    pn_cbor_cleanup(root, &s_alloc);

    root = pn_cbor_parse(neg_inf, sizeof(neg_inf), &s_alloc);
    assert_non_null(root);
    memcpy(&bits, &root->data.float_val, sizeof(bits));
    assert_true(UINT64_C(0xFFF0000000000000) == bits);
    pn_cbor_cleanup(root, &s_alloc);

    root = pn_cbor_parse(nan, sizeof(nan), &s_alloc);
    assert_non_null(root);
    memcpy(&bits, &root->data.float_val, sizeof(bits));
    assert_true(UINT64_C(0x7FF0000000000000)
                == (bits & UINT64_C(0x7FF0000000000000)));
    assert_true(0U != (bits & UINT64_C(0x000FFFFFFFFFFFFF)));
    pn_cbor_cleanup(root, &s_alloc);

    root = pn_cbor_parse(neg_zero, sizeof(neg_zero), &s_alloc);
    assert_non_null(root);
    memcpy(&bits, &root->data.float_val, sizeof(bits));
    assert_true(UINT64_C(0x8000000000000000) == bits);
    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_reject_unsupported_encodings(void** state)
{
    (void)state;

    static const struct {
        uint8_t bytes[4];
        size_t  len;
    } cases[] = {
        {{0xF8, 0x1F},             2}, /* one-byte simple below 32 */
        {{0xF8},                   1}, /* truncated one-byte simple */
        {{0xFC},                   1}, /* reserved (28) */
        {{0xFD},                   1}, /* reserved (29) */
        {{0xFE},                   1}, /* reserved (30) */
        {{0xFF},                   1}, /* break outside indefinite item */
        {{0x1C},                   1}, /* reserved uint argument */
        {{0x5F, 0x41, 'a', 0xFF},  4}, /* indefinite byte string */
        {{0x7F, 0x61, 'a', 0xFF},  4}, /* indefinite text string */
        {{0x9F, 0x01, 0xFF},       3}, /* indefinite array */
        {{0xBF, 0x61, 'a', 0x01},  4}, /* indefinite map */
        {{0xF9, 0x3E},             2}, /* truncated half float */
        {{0xFA, 0x3F, 0xC0, 0x00}, 4}, /* truncated single float */
        {{0x82, 0x01},             2}, /* array shorter than its count */
        {{0xA1, 0x61, 'a'},        3}, /* map missing its value */
    };

    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        assert_null(pn_cbor_parse(cases[i].bytes, cases[i].len, &s_alloc));
    }
}

static void test_cbor_reject_oversized_counts(void** state)
{
    (void)state;

    /* Counts larger than the remaining input are rejected before any
     * child array is allocated. */
    uint8_t array_u64[] = {0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    uint8_t map_u32[] = {0xBA, 0x00, 0x00, 0x10, 0x00, 0x01, 0x02};
    uint8_t text_u64[] = {0x7B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 'a'};

    assert_null(pn_cbor_parse(array_u64, sizeof(array_u64), &s_alloc));
    assert_null(pn_cbor_parse(map_u32, sizeof(map_u32), &s_alloc));
    assert_null(pn_cbor_parse(text_u64, sizeof(text_u64), &s_alloc));
}

static void test_cbor_reject_container_keys(void** state)
{
    (void)state;

    /* Maps and arrays as keys are rejected; the partially built tree,
     * including the rejected key, is freed (cmocka checks for leaks). */
    uint8_t map_key[]    = {0xA1, 0xA1, 0x61, 'k', 0x01, 0x02};
    uint8_t array_key[]  = {0xA2, 0x61, 'a', 0x01, 0x82, 0x01, 0x02, 0x03};
    uint8_t nested_key[] = {0xA1, 0x61, 'o', 0xA1, 0x80, 0x01};

    assert_null(pn_cbor_parse(map_key, sizeof(map_key), &s_alloc));
    assert_null(pn_cbor_parse(array_key, sizeof(array_key), &s_alloc));
    assert_null(pn_cbor_parse(nested_key, sizeof(nested_key), &s_alloc));
}

static void test_cbor_parse_scalar_keys(void** state)
{
    (void)state;

    /* {1: "a", -1: "b"}: scalar non-string keys parse; lookups by string
     * do not match them. */
    uint8_t          input[] = {0xA2, 0x01, 0x61, 'a', 0x20, 0x61, 'b'};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(2, (int)root->data.map.count);
    assert_null(pn_cbor_map_get(root, "\x01", 1));
    pn_cbor_cleanup(root, &s_alloc);
}

/* Fill @p buf with @p depth nested one-element arrays around 0. */
static size_t cbor_nested_arrays(uint8_t* buf, size_t depth)
{
    memset(buf, 0x81, depth);
    buf[depth] = 0x00;
    return depth + 1U;
}

static void test_cbor_depth_limit(void** state)
{
    (void)state;
    uint8_t          buf[PN_CBOR_MAX_DEPTH + 2];
    pn_cbor_value_t* root;
    pn_cbor_value_t* node;
    size_t           len;
    size_t           i;

    len  = cbor_nested_arrays(buf, PN_CBOR_MAX_DEPTH);
    root = pn_cbor_parse(buf, len, &s_alloc);
    assert_non_null(root);
    node = root;
    for (i = 0; i < PN_CBOR_MAX_DEPTH; ++i) {
        assert_int_equal(PN_CBOR_ARRAY, node->type);
        assert_int_equal(1, (int)node->data.array.count);
        node = node->data.array.items[0];
    }
    assert_int_equal(PN_CBOR_UINT, node->type);
    pn_cbor_cleanup(root, &s_alloc);

    len = cbor_nested_arrays(buf, PN_CBOR_MAX_DEPTH + 1U);
    assert_null(pn_cbor_parse(buf, len, &s_alloc));

    /* An empty innermost container is a level too: [] at the deepest
     * allowed level parses, {} one level deeper does not. */
    len          = cbor_nested_arrays(buf, PN_CBOR_MAX_DEPTH - 1U);
    buf[len - 1] = 0x80;
    root         = pn_cbor_parse(buf, len, &s_alloc);
    assert_non_null(root);
    pn_cbor_cleanup(root, &s_alloc);

    len          = cbor_nested_arrays(buf, PN_CBOR_MAX_DEPTH);
    buf[len - 1] = 0xA0;
    assert_null(pn_cbor_parse(buf, len, &s_alloc));
}

static void test_cbor_string_view(void** state)
{
    (void)state;
    uint8_t          input[] = {0x83, 0x62, 'h', 'i', 0x42, 'y', 'o', 0x01};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);
    size_t           len     = 0;
    const char*      view;

    assert_non_null(root);
    view = pn_cbor_string_view(root->data.array.items[0], &len);
    assert_non_null(view);
    assert_int_equal(2, (int)len);
    assert_memory_equal("hi", view, 2);
    view = pn_cbor_string_view(root->data.array.items[1], &len);
    assert_non_null(view);
    assert_int_equal(2, (int)len);
    assert_memory_equal("yo", view, 2);
    assert_null(pn_cbor_string_view(root->data.array.items[2], &len));
    assert_null(pn_cbor_string_view(NULL, &len));
    pn_cbor_cleanup(root, &s_alloc);
}

/* Parse @p cbor, render it and compare with @p expected. Also checks the
 * measuring call and that a short buffer receives only a prefix. */
static void expect_cbor_json(const uint8_t* cbor, size_t cbor_len, const char* expected)
{
    pn_cbor_value_t* root = pn_cbor_parse(cbor, cbor_len, &s_alloc);
    const size_t     want = strlen(expected);
    char             out[256];
    size_t           len;

    assert_non_null(root);
    assert_true(want < sizeof(out));
    assert_int_equal(want, pn_cbor_to_json(root, NULL, 0));

    memset(out, 0x5A, sizeof(out));
    len = pn_cbor_to_json(root, out, sizeof(out));
    if (len != want || 0 != memcmp(out, expected, want)) {
        print_error("expected %s\n  actual %.*s\n", expected, (int)len, out);
        fail();
    }
    assert_int_equal(0x5A, (unsigned char)out[want]);

    if (want > 1U) {
        memset(out, 0x5A, sizeof(out));
        assert_int_equal(want, pn_cbor_to_json(root, out, want - 1U));
        assert_memory_equal(out, expected, want - 1U);
        assert_int_equal(0x5A, (unsigned char)out[want - 1U]);
    }
    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_to_json_scalars(void** state)
{
    (void)state;
    static const uint8_t u64_max[] = {
        0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    static const uint8_t n64_min[] = {
        0x3B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    static const uint8_t neg_100[] = {0x38, 0x63};
    static const uint8_t simples[] = {0x85, 0xF4, 0xF5, 0xF6, 0xF7, 0xE0};
    static const uint8_t empties[] = {0x84, 0x60, 0x40, 0x80, 0xA0};

    expect_cbor_json(u64_max, sizeof(u64_max), "18446744073709551615");
    expect_cbor_json(n64_min, sizeof(n64_min), "-18446744073709551616");
    expect_cbor_json(neg_100, sizeof(neg_100), "-100");
    expect_cbor_json(simples, sizeof(simples), "[false,true,null,null,null]");
    expect_cbor_json(empties, sizeof(empties), "[\"\",\"\",[],{}]");
}

static void test_cbor_to_json_string_escapes(void** state)
{
    (void)state;
    /* text: a " \ / \b \f \n \r \t 0x01 0x1F 0x7F, then UTF-8 "é" */
    static const uint8_t text[] = {
        0x6E, 'a', '"', '\\', '/', 0x08, 0x0C, 0x0A, 0x0D, 0x09, 0x01, 0x1F, 0x7F, 0xC3, 0xA9};

    expect_cbor_json(text,
                     sizeof(text),
                     "\"a\\\"\\\\/\\b\\f\\n\\r\\t\\u0001\\u001f\x7f\xc3\xa9\"");
}

static void test_cbor_to_json_floats(void** state)
{
    (void)state;
    /* [1.5h, 2.0h, -0.0h, inf h, -inf h, NaN h, 65504h, 2^53 d, -2^53 d,
     *  2^53+2 d] */
    static const uint8_t floats[] = {
        0x8A, 0xF9, 0x3E, 0x00, 0xF9, 0x40, 0x00, 0xF9, 0x80, 0x00,
        0xF9, 0x7C, 0x00, 0xF9, 0xFC, 0x00, 0xF9, 0x7E, 0x00, 0xF9,
        0x7B, 0xFF, 0xFB, 0x43, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xFB, 0xC3, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xFB, 0x43, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    };
    /* [0.1, 1e300, -4.1, 0.1 + 0.2] as doubles; the last one needs all
     * 17 significant digits to round-trip. */
    static const uint8_t precise[] = {
        0x84, 0xFB, 0x3F, 0xB9, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9A,
        0xFB, 0x7E, 0x37, 0xE4, 0x3C, 0x88, 0x00, 0x75, 0x9C, 0xFB,
        0xC0, 0x10, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0xFB, 0x3F,
        0xD3, 0x33, 0x33, 0x33, 0x33, 0x33, 0x34,
    };

#if PUBNUB_CFG_MINIMAL_FORMATTER
    expect_cbor_json(floats,
                     sizeof(floats),
                     "[null,2,null,null,null,null,65504,null,null,null]");
    expect_cbor_json(precise, sizeof(precise), "[null,null,null,null]");
#else
    expect_cbor_json(floats,
                     sizeof(floats),
                     "[1.5,2,-0,null,null,null,65504,9007199254740992,"
                     "-9007199254740992,9007199254740994]");
    expect_cbor_json(
        precise, sizeof(precise), "[0.1,1e+300,-4.1,0.30000000000000004]");
#endif
}

static void test_cbor_to_json_containers(void** state)
{
    (void)state;
    /* {"a": [1, {"b": h'6869'}], 7: "dropped", "c": {}, h'6b': -1} */
    static const uint8_t nested[] = {
        0xA4, 0x61, 'a',  0x82, 0x01, 0xA1, 0x61, 'b',  0x42,
        'h',  'i',  0x07, 0x67, 'd',  'r',  'o',  'p',  'p',
        'e',  'd',  0x61, 'c',  0xA0, 0x41, 'k',  0x20,
    };
    /* Non-string keys are omitted, including the first and last entry. */
    static const uint8_t first_dropped[] = {0xA2, 0x01, 0x01, 0x61, 'x', 0x02};
    static const uint8_t only_dropped[]  = {0xA1, 0xF5, 0x01};

    expect_cbor_json(
        nested, sizeof(nested), "{\"a\":[1,{\"b\":\"hi\"}],\"c\":{},\"k\":-1}");
    expect_cbor_json(first_dropped, sizeof(first_dropped), "{\"x\":2}");
    expect_cbor_json(only_dropped, sizeof(only_dropped), "{}");
}

static void test_cbor_to_json_max_depth(void** state)
{
    (void)state;
    uint8_t buf[PN_CBOR_MAX_DEPTH + 1];
    char    expected[2 * PN_CBOR_MAX_DEPTH + 2];
    size_t  len = cbor_nested_arrays(buf, PN_CBOR_MAX_DEPTH);

    memset(expected, '[', PN_CBOR_MAX_DEPTH);
    expected[PN_CBOR_MAX_DEPTH] = '0';
    memset(expected + PN_CBOR_MAX_DEPTH + 1, ']', PN_CBOR_MAX_DEPTH);
    expected[2 * PN_CBOR_MAX_DEPTH + 1] = '\0';
    expect_cbor_json(buf, len, expected);

    /* The deepest level may be an empty container; it renders as such. */
    len          = cbor_nested_arrays(buf, PN_CBOR_MAX_DEPTH - 1U);
    buf[len - 1] = 0x80;
    memset(expected, '[', PN_CBOR_MAX_DEPTH);
    memset(expected + PN_CBOR_MAX_DEPTH, ']', PN_CBOR_MAX_DEPTH);
    expected[2 * PN_CBOR_MAX_DEPTH] = '\0';
    expect_cbor_json(buf, len, expected);
}

static void test_cbor_to_json_null(void** state)
{
    (void)state;
    char out[4] = {0};

    assert_int_equal(0, pn_cbor_to_json(NULL, NULL, 0));
    assert_int_equal(0, pn_cbor_to_json(NULL, out, sizeof(out)));
}

static void test_cbor_reject_tag(void** state)
{
    (void)state;

    /* CBOR tag(0) + uint(0): 0xC0 0x00 (major type 6) */
    uint8_t          input[] = {0xC0, 0x00};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_null(root);
}

static void test_cbor_reject_oversized(void** state)
{
    (void)state;

    /* Input exceeding PN_CBOR_MAX_INPUT (4096 bytes). */
    uint8_t input[4097];
    memset(input, 0, sizeof(input));
    pn_cbor_value_t* root = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_null(root);
}

static void test_cbor_reject_truncated_string(void** state)
{
    (void)state;

    /* Claims text of length 5, but only 3 bytes available.
     * 0x65 = text(5), then only "he" */
    uint8_t          input[] = {0x65, 'h', 'e'};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_null(root);
}

static void test_cbor_reject_trailing_bytes(void** state)
{
    (void)state;

    /* uint 5 followed by garbage byte. Parser should reject. */
    uint8_t          input[] = {0x05, 0xFF};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_null(root);
}

static void test_cbor_reject_truncated_uint(void** state)
{
    (void)state;

    /* additional=25 (2-byte uint), but only 1 byte present. */
    uint8_t          input[] = {0x19, 0x03};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_null(root);
}

static void test_cbor_map_get_not_found(void** state)
{
    (void)state;

    /* Map {"a": 1} — look up "b" which doesn't exist. */
    uint8_t          input[] = {0xA1, 0x61, 'a', 0x01};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_null(pn_cbor_map_get(root, "b", 1));

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_map_get_null_map(void** state)
{
    (void)state;
    assert_null(pn_cbor_map_get(NULL, "a", 1));
}

static void test_cbor_map_get_non_map(void** state)
{
    (void)state;

    /* Try map_get on a uint node (not a map). */
    uint8_t          input[] = {0x05};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_null(pn_cbor_map_get(root, "x", 1));

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_map_get_null_key(void** state)
{
    (void)state;

    uint8_t          input[] = {0xA1, 0x61, 'a', 0x01};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_null(pn_cbor_map_get(root, NULL, 1));

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_map_get_byte_string_key(void** state)
{
    (void)state;

    /* Map with byte-string key (PubNub token format):
     * 0xA1 = map(1)
     * 0x41 'v' = byte string(1) containing 'v'
     * 0x02 = uint(2)
     *
     * pn_cbor_map_get must match byte-string keys too. */
    uint8_t          input[] = {0xA1, 0x41, 'v', 0x02};
    pn_cbor_value_t* root    = pn_cbor_parse(input, sizeof(input), &s_alloc);

    assert_non_null(root);
    assert_int_equal(PN_CBOR_MAP, root->type);

    pn_cbor_value_t* val = pn_cbor_map_get(root, "v", 1);
    assert_non_null(val);
    assert_int_equal(PN_CBOR_UINT, val->type);
    assert_int_equal(2, (int)val->data.uint_val);

    /* Non-matching key should still return NULL. */
    assert_null(pn_cbor_map_get(root, "x", 1));

    pn_cbor_cleanup(root, &s_alloc);
}

static void test_cbor_cleanup_null_safe(void** state)
{
    (void)state;

    /* Should not crash with NULL arguments. */
    pn_cbor_cleanup(NULL, &s_alloc);
    pn_cbor_cleanup(NULL, NULL);
}

#define CBOR_TEST_CAP 512U

/* Minimal CBOR writer: small maps of text or byte-string keys. */
typedef struct cbor_test_buf {
    uint8_t data[CBOR_TEST_CAP];
    size_t  len;
} cbor_test_buf_t;

static void cbor_put_byte(cbor_test_buf_t* b, uint8_t v)
{
    assert_true(b->len < CBOR_TEST_CAP);
    b->data[b->len++] = v;
}

/* Item head with an argument below 256. */
static void cbor_put_head(cbor_test_buf_t* b, uint8_t major, size_t n)
{
    assert_true(n < 256U);
    if (n < 24U) {
        cbor_put_byte(b, (uint8_t)((major << 5) | n));
    } else {
        cbor_put_byte(b, (uint8_t)((major << 5) | 24U));
        cbor_put_byte(b, (uint8_t)n);
    }
}

static void cbor_put_map(cbor_test_buf_t* b, uint8_t entries)
{
    cbor_put_head(b, 5U, entries);
}

static void cbor_put_string(cbor_test_buf_t* b, const char* s, int as_bytes)
{
    size_t n = strlen(s);
    size_t i;

    cbor_put_head(b, as_bytes ? 2U : 3U, n);
    for (i = 0; i < n; ++i) {
        cbor_put_byte(b, (uint8_t)s[i]);
    }
}

static void cbor_put_text(cbor_test_buf_t* b, const char* s)
{
    cbor_put_string(b, s, 0);
}

static void cbor_put_uint(cbor_test_buf_t* b, uint16_t v)
{
    if (v < 24U) {
        cbor_put_byte(b, (uint8_t)v);
    } else if (v < 256U) {
        cbor_put_byte(b, 0x18U);
        cbor_put_byte(b, (uint8_t)v);
    } else {
        cbor_put_byte(b, 0x19U);
        cbor_put_byte(b, (uint8_t)(v >> 8));
        cbor_put_byte(b, (uint8_t)(v & 0xFFU));
    }
}

/* Start a token map with v=2, t=1000, ttl=60 plus @p extra entries. */
static void cbor_token_begin(cbor_test_buf_t* b, uint8_t extra)
{
    memset(b, 0, sizeof(*b));
    cbor_put_map(b, (uint8_t)(3U + extra));
    cbor_put_text(b, "v");
    cbor_put_uint(b, 2);
    cbor_put_text(b, "t");
    cbor_put_uint(b, 1000);
    cbor_put_text(b, "ttl");
    cbor_put_uint(b, 60);
}

/* Unpadded base64url encoding; the token decoder restores padding. */
static void cbor_to_token(const cbor_test_buf_t* b, char* out, size_t out_cap)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t i = 0;
    size_t o = 0;

    while (i < b->len) {
        uint32_t chunk = (uint32_t)b->data[i] << 16;
        size_t   rem   = b->len - i;

        if (rem > 1U) {
            chunk |= (uint32_t)b->data[i + 1U] << 8;
        }
        if (rem > 2U) {
            chunk |= (uint32_t)b->data[i + 2U];
        }
        assert_true(o + 4U < out_cap);
        out[o++] = alphabet[(chunk >> 18) & 0x3FU];
        out[o++] = alphabet[(chunk >> 12) & 0x3FU];
        if (rem > 1U) {
            out[o++] = alphabet[(chunk >> 6) & 0x3FU];
        }
        if (rem > 2U) {
            out[o++] = alphabet[chunk & 0x3FU];
        }
        i += (rem > 3U) ? 3U : rem;
    }
    out[o] = '\0';
}

static pubnub_res_t parse_cbor_token(const cbor_test_buf_t*   b,
                                     pn_access_token_state_t* out)
{
    char token[CBOR_TEST_CAP * 2U];

    cbor_to_token(b, token, sizeof(token));
    return pn_access_parse_token_impl(token, &s_alloc, out);
}

static void release_token_state(pn_access_token_state_t* out)
{
    pn_access_token_state_release(out, &s_alloc);
    assert_null(out->parsed_tree);
    assert_null(out->decoded_buf);
    assert_null(out->meta_json);
}

/* ---------------------------------------------------------------
 * Group 2: Token Parse Integration Tests
 * --------------------------------------------------------------- */

/**
 * @brief Real token from PubNub Python SDK test suite
 *        (tests/unit/test_pam_v3.py).
 *
 * Decodes to a CBOR map with:
 *   v=2, t=1632335843, ttl=1440,
 *   uuid="myauthuuid1",
 *   res.chan.ch1=255, res.grp.cg1=255, res.uuid.uuid1=255,
 *   pat.uuid.^$=1,
 *   meta={score:100, color:"red", author:"pandu"},
 *   sig=32-byte signature
 */
static const char* const TEST_TOKEN_PYTHON_SDK =
    "qEF2AkF0GmFLd-NDdHRsGQWgQ3Jlc6VEY2hhbqFjY2gxGP9DZ3JwoWNj"
    "ZzEY_0N1c3KgQ3NwY6BEdXVpZKFldXVpZDEY_0NwYXSlRGNoYW6gQ2dycK"
    "BDdXNyoENzcGOgRHV1aWShYl4kAURtZXRho2VzY29yZRhkZWNvbG9yY3Jl"
    "ZGZhdXRob3JlcGFuZHVEdXVpZGtteWF1dGh1dWlkMUNzaWdYIP2vlxHik0"
    "EPZwtgYxAW3-LsBaX_WgWdYvtAXpYbKll3";

static void test_parse_token_cross_sdk_top_level(void** state)
{
    (void)state;
    pn_access_token_state_t out;
    memset(&out, 0, sizeof(out));

    pubnub_res_t rc =
        pn_access_parse_token_impl(TEST_TOKEN_PYTHON_SDK, &s_alloc, &out);
    assert_int_equal(PUBNUB_OK, rc);
    assert_non_null(out.parsed_tree);
    assert_non_null(out.decoded_buf);

    /* Top-level scalar fields. */
    assert_int_equal(2, out.result.version);
    assert_true(1632335843ULL == out.result.timestamp);
    assert_int_equal(1440, (int)out.result.ttl);

    /* Authorized UUID. */
    assert_int_equal(11, (int)out.result.authorized_uuid.len);
    assert_memory_equal("myauthuuid1", out.result.authorized_uuid.ptr, 11);

    release_token_state(&out);
}

static void test_parse_token_cross_sdk_resources(void** state)
{
    (void)state;
    pn_access_token_state_t out;
    memset(&out, 0, sizeof(out));

    pubnub_res_t rc =
        pn_access_parse_token_impl(TEST_TOKEN_PYTHON_SDK, &s_alloc, &out);
    assert_int_equal(PUBNUB_OK, rc);

    /* Resource counts. */
    assert_int_equal(1, (int)out.result.channel_count);
    assert_int_equal(1, (int)out.result.group_count);
    assert_int_equal(1, (int)out.result.uuid_count);

    /* Verify resource permissions via CBOR tree. */
    pn_cbor_value_t* res = pn_cbor_map_get(out.parsed_tree, "res", 3);
    assert_non_null(res);
    assert_int_equal(PN_CBOR_MAP, res->type);

    /* res.chan.ch1 = 255 (all permissions). */
    pn_cbor_value_t* chan = pn_cbor_map_get(res, "chan", 4);
    assert_non_null(chan);
    pn_cbor_value_t* ch1 = pn_cbor_map_get(chan, "ch1", 3);
    assert_non_null(ch1);
    assert_int_equal(PN_CBOR_UINT, ch1->type);
    assert_int_equal(255, (int)ch1->data.uint_val);

    /* res.grp.cg1 = 255. */
    pn_cbor_value_t* grp = pn_cbor_map_get(res, "grp", 3);
    assert_non_null(grp);
    pn_cbor_value_t* cg1 = pn_cbor_map_get(grp, "cg1", 3);
    assert_non_null(cg1);
    assert_int_equal(PN_CBOR_UINT, cg1->type);
    assert_int_equal(255, (int)cg1->data.uint_val);

    /* res.uuid.uuid1 = 255. */
    pn_cbor_value_t* uuid_map = pn_cbor_map_get(res, "uuid", 4);
    assert_non_null(uuid_map);
    pn_cbor_value_t* uuid1 = pn_cbor_map_get(uuid_map, "uuid1", 5);
    assert_non_null(uuid1);
    assert_int_equal(PN_CBOR_UINT, uuid1->type);
    assert_int_equal(255, (int)uuid1->data.uint_val);

    release_token_state(&out);
}

static void test_parse_token_cross_sdk_patterns(void** state)
{
    (void)state;
    pn_access_token_state_t out;
    memset(&out, 0, sizeof(out));

    pubnub_res_t rc =
        pn_access_parse_token_impl(TEST_TOKEN_PYTHON_SDK, &s_alloc, &out);
    assert_int_equal(PUBNUB_OK, rc);

    /* Pattern counts. */
    assert_int_equal(0, (int)out.result.channel_pattern_count);
    assert_int_equal(0, (int)out.result.group_pattern_count);
    assert_int_equal(1, (int)out.result.uuid_pattern_count);

    /* Verify pat.uuid.^$ = 1 (read only). */
    pn_cbor_value_t* pat = pn_cbor_map_get(out.parsed_tree, "pat", 3);
    assert_non_null(pat);
    pn_cbor_value_t* pat_uuid = pn_cbor_map_get(pat, "uuid", 4);
    assert_non_null(pat_uuid);
    pn_cbor_value_t* pattern = pn_cbor_map_get(pat_uuid, "^$", 2);
    assert_non_null(pattern);
    assert_int_equal(PN_CBOR_UINT, pattern->type);
    assert_int_equal(1, (int)pattern->data.uint_val);

    release_token_state(&out);
}

static void test_parse_token_cross_sdk_meta(void** state)
{
    (void)state;
    pn_access_token_state_t out;
    memset(&out, 0, sizeof(out));

    pubnub_res_t rc =
        pn_access_parse_token_impl(TEST_TOKEN_PYTHON_SDK, &s_alloc, &out);
    assert_int_equal(PUBNUB_OK, rc);

    /* meta = {score: 100, color: "red", author: "pandu"} */
    pn_cbor_value_t* meta = pn_cbor_map_get(out.parsed_tree, "meta", 4);
    assert_non_null(meta);
    assert_int_equal(PN_CBOR_MAP, meta->type);
    assert_int_equal(3, (int)meta->data.map.count);

    /* meta.score = 100. */
    pn_cbor_value_t* score = pn_cbor_map_get(meta, "score", 5);
    assert_non_null(score);
    assert_int_equal(PN_CBOR_UINT, score->type);
    assert_int_equal(100, (int)score->data.uint_val);

    /* meta.color = "red". */
    pn_cbor_value_t* color = pn_cbor_map_get(meta, "color", 5);
    assert_non_null(color);
    assert_int_equal(PN_CBOR_STRING, color->type);
    assert_int_equal(3, (int)color->data.string.len);
    assert_memory_equal("red", color->data.string.ptr, 3);

    /* meta.author = "pandu". */
    pn_cbor_value_t* author = pn_cbor_map_get(meta, "author", 6);
    assert_non_null(author);
    assert_int_equal(PN_CBOR_STRING, author->type);
    assert_int_equal(5, (int)author->data.string.len);
    assert_memory_equal("pandu", author->data.string.ptr, 5);

    /* The same metadata is exposed as JSON, in token order. */
    static const char expected[] =
        "{\"score\":100,\"color\":\"red\",\"author\":\"pandu\"}";
    assert_int_equal(sizeof(expected) - 1U, out.result.meta.len);
    assert_memory_equal(expected, out.result.meta.ptr, out.result.meta.len);
    assert_ptr_equal(out.meta_json, out.result.meta.ptr);
    assert_int_equal('\0', out.result.meta.ptr[out.result.meta.len]);

    /* The token carries empty "usr" and "spc" maps and no projections. */
    assert_int_equal(0, (int)out.result.user_count);
    assert_int_equal(0, (int)out.result.user_pattern_count);
    assert_int_equal(0, (int)out.result.data_sync_projection_count);

    release_token_state(&out);
}

static void test_parse_token_cross_sdk_signature(void** state)
{
    (void)state;
    pn_access_token_state_t out;
    memset(&out, 0, sizeof(out));

    pubnub_res_t rc =
        pn_access_parse_token_impl(TEST_TOKEN_PYTHON_SDK, &s_alloc, &out);
    assert_int_equal(PUBNUB_OK, rc);

    /* sig = 32-byte byte string (HMAC-SHA256 output). */
    pn_cbor_value_t* sig = pn_cbor_map_get(out.parsed_tree, "sig", 3);
    assert_non_null(sig);
    assert_int_equal(PN_CBOR_BYTES, sig->type);
    assert_int_equal(32, (int)sig->data.bytes.len);

    release_token_state(&out);
}

static void test_parse_token_null_rejected(void** state)
{
    (void)state;
    pn_access_token_state_t out;
    memset(&out, 0, sizeof(out));

    pubnub_res_t rc = pn_access_parse_token_impl(NULL, &s_alloc, &out);
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, rc);
}

static void test_parse_token_empty_rejected(void** state)
{
    (void)state;
    pn_access_token_state_t out;
    memset(&out, 0, sizeof(out));

    pubnub_res_t rc = pn_access_parse_token_impl("", &s_alloc, &out);
    assert_int_equal(PUBNUB_ERR_INVALID_ARGUMENT, rc);
}

static void test_parse_token_invalid_base64(void** state)
{
    (void)state;
    pn_access_token_state_t out;
    memset(&out, 0, sizeof(out));

    /* '!' is not valid base64url. */
    pubnub_res_t rc = pn_access_parse_token_impl("!!!invalid!!!", &s_alloc, &out);
    assert_int_equal(PUBNUB_ERR_SERIALIZATION, rc);
    assert_null(out.parsed_tree);
    assert_null(out.decoded_buf);
}

static void test_parse_token_invalid_cbor(void** state)
{
    (void)state;
    pn_access_token_state_t out;
    memset(&out, 0, sizeof(out));

    /* "AAAA" decodes to 3 zero bytes — not a valid CBOR map. */
    pubnub_res_t rc = pn_access_parse_token_impl("AAAA", &s_alloc, &out);
    assert_int_equal(PUBNUB_ERR_SERIALIZATION, rc);
    assert_null(out.parsed_tree);
    assert_null(out.decoded_buf);
}

static void test_parse_token_minimal_valid(void** state)
{
    (void)state;

    /* Minimal CBOR map: {"v":2, "t":1000, "ttl":60}
     *
     * CBOR hex: A3 61 76 02 61 74 19 03 E8 63 74 74 6C 18 3C
     * base64url: o2F2AmF0GQPoY3R0bBg8 */
    static const char token_b64url[] = "o2F2AmF0GQPoY3R0bBg8";

    pn_access_token_state_t out;
    memset(&out, 0, sizeof(out));

    pubnub_res_t rc = pn_access_parse_token_impl(token_b64url, &s_alloc, &out);
    assert_int_equal(PUBNUB_OK, rc);
    assert_non_null(out.parsed_tree);
    assert_int_equal(2, out.result.version);
    assert_int_equal(1000, (int)out.result.timestamp);
    assert_int_equal(60, (int)out.result.ttl);
    assert_int_equal(0, (int)out.result.channel_count);
    assert_int_equal(0, (int)out.result.authorized_uuid.len);

    release_token_state(&out);
}

static void test_parse_token_no_resources(void** state)
{
    (void)state;

    /* Token with v=1, t=500, ttl=30, no res/pat/uuid.
     *
     * CBOR: A3 61 76 01 61 74 19 01 F4 63 74 74 6C 18 1E
     * base64url: o2F2AWF0GQH0Y3R0bBge */
    static const char token[] = "o2F2AWF0GQH0Y3R0bBge";

    pn_access_token_state_t out;
    memset(&out, 0, sizeof(out));

    pubnub_res_t rc = pn_access_parse_token_impl(token, &s_alloc, &out);
    assert_int_equal(PUBNUB_OK, rc);
    assert_int_equal(1, out.result.version);
    assert_int_equal(500, (int)out.result.timestamp);
    assert_int_equal(30, (int)out.result.ttl);
    assert_int_equal(0, (int)out.result.channel_count);
    assert_int_equal(0, (int)out.result.group_count);
    assert_int_equal(0, (int)out.result.uuid_count);
    assert_int_equal(0, (int)out.result.channel_pattern_count);
    assert_int_equal(0, (int)out.result.group_pattern_count);
    assert_int_equal(0, (int)out.result.uuid_pattern_count);

    release_token_state(&out);
}

static void test_parse_token_category_both(void** state)
{
    (void)state;
    cbor_test_buf_t         b;
    pn_access_token_state_t out = {0};

    cbor_token_begin(&b, 1);
    cbor_put_text(&b, "cat");
    cbor_put_map(&b, 2);
    cbor_put_text(&b, "chan");
    cbor_put_uint(&b, 32);
    cbor_put_text(&b, "uuid");
    cbor_put_uint(&b, 32);

    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(32, (int)out.result.channels_category_permissions);
    assert_int_equal(32, (int)out.result.uuids_category_permissions);
    assert_int_equal(60, (int)out.result.ttl);
    release_token_state(&out);
}

static void test_parse_token_category_only_chan(void** state)
{
    (void)state;
    cbor_test_buf_t         b;
    pn_access_token_state_t out = {0};

    cbor_token_begin(&b, 1);
    cbor_put_text(&b, "cat");
    cbor_put_map(&b, 1);
    cbor_put_text(&b, "chan");
    cbor_put_uint(&b, 32);

    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(32, (int)out.result.channels_category_permissions);
    assert_int_equal(0, (int)out.result.uuids_category_permissions);
    release_token_state(&out);
}

static void test_parse_token_category_only_uuid(void** state)
{
    (void)state;
    cbor_test_buf_t         b;
    pn_access_token_state_t out = {0};

    cbor_token_begin(&b, 1);
    cbor_put_text(&b, "cat");
    cbor_put_map(&b, 1);
    cbor_put_text(&b, "uuid");
    cbor_put_uint(&b, 32);

    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(0, (int)out.result.channels_category_permissions);
    assert_int_equal(32, (int)out.result.uuids_category_permissions);
    release_token_state(&out);
}

static void test_parse_token_category_empty_map(void** state)
{
    (void)state;
    cbor_test_buf_t         b;
    pn_access_token_state_t out = {0};

    cbor_token_begin(&b, 1);
    cbor_put_text(&b, "cat");
    cbor_put_map(&b, 0);

    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(0, (int)out.result.channels_category_permissions);
    assert_int_equal(0, (int)out.result.uuids_category_permissions);
    release_token_state(&out);
}

static void test_parse_token_category_wrong_value_type(void** state)
{
    (void)state;
    cbor_test_buf_t         b;
    pn_access_token_state_t out = {0};

    /* Both sub-values are text, not unsigned integers. */
    cbor_token_begin(&b, 1);
    cbor_put_text(&b, "cat");
    cbor_put_map(&b, 2);
    cbor_put_text(&b, "chan");
    cbor_put_text(&b, "x");
    cbor_put_text(&b, "uuid");
    cbor_put_text(&b, "y");

    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(0, (int)out.result.channels_category_permissions);
    assert_int_equal(0, (int)out.result.uuids_category_permissions);
    release_token_state(&out);

    /* One bad sub-value must not poison its well-typed sibling. */
    cbor_token_begin(&b, 1);
    cbor_put_text(&b, "cat");
    cbor_put_map(&b, 2);
    cbor_put_text(&b, "chan");
    cbor_put_map(&b, 0);
    cbor_put_text(&b, "uuid");
    cbor_put_uint(&b, 32);

    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(0, (int)out.result.channels_category_permissions);
    assert_int_equal(32, (int)out.result.uuids_category_permissions);
    release_token_state(&out);
}

static void test_parse_token_category_not_a_map(void** state)
{
    (void)state;
    cbor_test_buf_t         b;
    pn_access_token_state_t out = {0};

    cbor_token_begin(&b, 1);
    cbor_put_text(&b, "cat");
    cbor_put_uint(&b, 32);
    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(0, (int)out.result.channels_category_permissions);
    assert_int_equal(0, (int)out.result.uuids_category_permissions);
    release_token_state(&out);

    cbor_token_begin(&b, 1);
    cbor_put_text(&b, "cat");
    cbor_put_text(&b, "chan");
    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(0, (int)out.result.channels_category_permissions);
    assert_int_equal(0, (int)out.result.uuids_category_permissions);
    release_token_state(&out);
}

static void test_parse_token_no_category_yields_zero(void** state)
{
    (void)state;
    pn_access_token_state_t out = {0};

    assert_int_equal(
        PUBNUB_OK,
        pn_access_parse_token_impl(TEST_TOKEN_PYTHON_SDK, &s_alloc, &out));
    assert_int_equal(0, (int)out.result.channels_category_permissions);
    assert_int_equal(0, (int)out.result.uuids_category_permissions);
    release_token_state(&out);
}

static void test_parse_token_category_with_resources_and_patterns(void** state)
{
    (void)state;
    cbor_test_buf_t         b;
    pn_access_token_state_t out = {0};

    /* res.uuid and pat.uuid are maps carrying their own "uuid" key; the
     * category uuid value must come from "cat", never from those. */
    cbor_token_begin(&b, 3);
    cbor_put_text(&b, "res");
    cbor_put_map(&b, 2);
    cbor_put_text(&b, "chan");
    cbor_put_map(&b, 1);
    cbor_put_text(&b, "c1");
    cbor_put_uint(&b, 255);
    cbor_put_text(&b, "uuid");
    cbor_put_map(&b, 1);
    cbor_put_text(&b, "u1");
    cbor_put_uint(&b, 255);
    cbor_put_text(&b, "pat");
    cbor_put_map(&b, 1);
    cbor_put_text(&b, "uuid");
    cbor_put_map(&b, 2);
    cbor_put_text(&b, "^a");
    cbor_put_uint(&b, 1);
    cbor_put_text(&b, "^b");
    cbor_put_uint(&b, 2);
    cbor_put_text(&b, "cat");
    cbor_put_map(&b, 2);
    cbor_put_text(&b, "chan");
    cbor_put_uint(&b, 32);
    cbor_put_text(&b, "uuid");
    cbor_put_uint(&b, 32);

    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(32, (int)out.result.channels_category_permissions);
    assert_int_equal(32, (int)out.result.uuids_category_permissions);
    assert_int_equal(1, (int)out.result.channel_count);
    assert_int_equal(1, (int)out.result.uuid_count);
    assert_int_equal(2, (int)out.result.uuid_pattern_count);
    release_token_state(&out);

    /* Only "chan" in cat: uuid category stays 0 even though pat.uuid and
     * res.uuid exist. */
    cbor_token_begin(&b, 2);
    cbor_put_text(&b, "pat");
    cbor_put_map(&b, 1);
    cbor_put_text(&b, "uuid");
    cbor_put_map(&b, 1);
    cbor_put_text(&b, "^a");
    cbor_put_uint(&b, 1);
    cbor_put_text(&b, "cat");
    cbor_put_map(&b, 1);
    cbor_put_text(&b, "chan");
    cbor_put_uint(&b, 32);

    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(32, (int)out.result.channels_category_permissions);
    assert_int_equal(0, (int)out.result.uuids_category_permissions);
    assert_int_equal(1, (int)out.result.uuid_pattern_count);
    release_token_state(&out);
}

static void test_parse_token_category_reparse_replaces_values(void** state)
{
    (void)state;
    cbor_test_buf_t         b;
    pn_access_token_state_t out = {0};

    cbor_token_begin(&b, 1);
    cbor_put_text(&b, "cat");
    cbor_put_map(&b, 2);
    cbor_put_text(&b, "chan");
    cbor_put_uint(&b, 32);
    cbor_put_text(&b, "uuid");
    cbor_put_uint(&b, 32);
    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(32, (int)out.result.channels_category_permissions);
    assert_int_equal(32, (int)out.result.uuids_category_permissions);
    release_token_state(&out);

    /* Re-parse into the same state object: a token without "cat" must not
     * inherit the earlier values. */
    cbor_token_begin(&b, 0);
    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(0, (int)out.result.channels_category_permissions);
    assert_int_equal(0, (int)out.result.uuids_category_permissions);
    release_token_state(&out);
}

static void test_parse_token_failure_zeroes_category_fields(void** state)
{
    (void)state;
    pn_access_token_state_t out = {0};

    out.result.channels_category_permissions = 32;
    out.result.uuids_category_permissions    = 32;

    assert_int_equal(PUBNUB_ERR_SERIALIZATION,
                     pn_access_parse_token_impl("AAAA", &s_alloc, &out));
    assert_int_equal(0, (int)out.result.channels_category_permissions);
    assert_int_equal(0, (int)out.result.uuids_category_permissions);
    assert_null(out.parsed_tree);
    assert_null(out.decoded_buf);

    out.result.channels_category_permissions = 32;
    out.result.uuids_category_permissions    = 32;
    assert_int_equal(PUBNUB_ERR_SERIALIZATION,
                     pn_access_parse_token_impl("!!!invalid!!!", &s_alloc, &out));
    assert_int_equal(0, (int)out.result.channels_category_permissions);
    assert_int_equal(0, (int)out.result.uuids_category_permissions);
}

/* Token with Data Sync scopes and projections; section keys and projection
 * keys are byte strings when @p as_bytes is set (the server's layout). */
static void build_data_sync_token(cbor_test_buf_t* b, int as_bytes)
{
    cbor_token_begin(b, 3);

    cbor_put_string(b, "res", as_bytes);
    cbor_put_map(b, 4);
    cbor_put_string(b, "usr", as_bytes);
    cbor_put_map(b, 2);
    cbor_put_text(b, "a");
    cbor_put_uint(b, 120);
    cbor_put_text(b, "b");
    cbor_put_uint(b, 32);
    cbor_put_string(b, "datasync:entities", as_bytes);
    cbor_put_map(b, 1);
    cbor_put_text(b, "e");
    cbor_put_uint(b, 96);
    cbor_put_string(b, "datasync:relationships", as_bytes);
    cbor_put_map(b, 1);
    cbor_put_text(b, "r");
    cbor_put_uint(b, 32);
    cbor_put_string(b, "datasync:memberships", as_bytes);
    cbor_put_map(b, 1);
    cbor_put_text(b, "m");
    cbor_put_uint(b, 32);

    cbor_put_string(b, "pat", as_bytes);
    cbor_put_map(b, 3);
    cbor_put_string(b, "usr", as_bytes);
    cbor_put_map(b, 1);
    cbor_put_text(b, "a*");
    cbor_put_uint(b, 32);
    cbor_put_string(b, "datasync:relationships", as_bytes);
    cbor_put_map(b, 1);
    cbor_put_text(b, "r*");
    cbor_put_uint(b, 32);
    cbor_put_string(b, "datasync:memberships", as_bytes);
    cbor_put_map(b, 1);
    cbor_put_text(b, "m*");
    cbor_put_uint(b, 32);

    cbor_put_string(b, "meta", as_bytes);
    cbor_put_map(b, 1);
    cbor_put_text(b, "pn-projections");
    cbor_put_map(b, 1);
    cbor_put_text(b, "res");
    cbor_put_map(b, 2);
    cbor_put_string(b, "datasync:memberships:m", as_bytes);
    cbor_put_text(b, "viewer");
    cbor_put_text(b, "datasync:users:a");
    cbor_put_string(b, "admin", as_bytes);
}

static void test_parse_token_data_sync_key_styles(void** state)
{
    (void)state;
    static const char expected_meta[] =
        "{\"pn-projections\":{\"res\":{\"datasync:memberships:m\":\"viewer\","
        "\"datasync:users:a\":\"admin\"}}}";
    int as_bytes;

    for (as_bytes = 0; as_bytes <= 1; ++as_bytes) {
        cbor_test_buf_t         b;
        pn_access_token_state_t out = {0};

        build_data_sync_token(&b, as_bytes);
        assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));

        assert_int_equal(2, (int)out.result.user_count);
        assert_int_equal(1, (int)out.result.data_sync_entity_count);
        assert_int_equal(1, (int)out.result.data_sync_relationship_count);
        assert_int_equal(1, (int)out.result.data_sync_membership_count);
        assert_int_equal(1, (int)out.result.user_pattern_count);
        assert_int_equal(0, (int)out.result.data_sync_entity_pattern_count);
        assert_int_equal(1, (int)out.result.data_sync_relationship_pattern_count);
        assert_int_equal(1, (int)out.result.data_sync_membership_pattern_count);
        assert_int_equal(0, (int)out.result.uuid_count);
        assert_int_equal(0, (int)out.result.uuid_pattern_count);
        assert_int_equal(2, (int)out.result.data_sync_projection_count);

        /* Byte strings render as JSON strings. */
        assert_int_equal(sizeof(expected_meta) - 1U, out.result.meta.len);
        assert_memory_equal(expected_meta, out.result.meta.ptr, out.result.meta.len);
        release_token_state(&out);
    }
}

static void test_parse_token_projection_containers_must_be_maps(void** state)
{
    (void)state;
    cbor_test_buf_t         b;
    pn_access_token_state_t out = {0};

    /* "pn-projections" that is not a map. */
    cbor_token_begin(&b, 1);
    cbor_put_text(&b, "meta");
    cbor_put_map(&b, 1);
    cbor_put_text(&b, "pn-projections");
    cbor_put_text(&b, "x");
    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(0, (int)out.result.data_sync_projection_count);
    assert_memory_equal(
        "{\"pn-projections\":\"x\"}", out.result.meta.ptr, out.result.meta.len);
    release_token_state(&out);

    /* A non-map "res" is ignored; "pat" still counts. */
    cbor_token_begin(&b, 1);
    cbor_put_text(&b, "meta");
    cbor_put_map(&b, 1);
    cbor_put_text(&b, "pn-projections");
    cbor_put_map(&b, 2);
    cbor_put_text(&b, "res");
    cbor_put_uint(&b, 1);
    cbor_put_text(&b, "pat");
    cbor_put_map(&b, 1);
    cbor_put_text(&b, "datasync:entities:e*");
    cbor_put_text(&b, "p");
    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(1, (int)out.result.data_sync_projection_count);
    release_token_state(&out);

    /* Metadata that is not a map is still exposed verbatim. */
    cbor_token_begin(&b, 1);
    cbor_put_text(&b, "meta");
    cbor_put_text(&b, "str");
    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_int_equal(0, (int)out.result.data_sync_projection_count);
    assert_int_equal(5, (int)out.result.meta.len);
    assert_memory_equal("\"str\"", out.result.meta.ptr, 5);
    release_token_state(&out);
}

static void test_parse_token_without_meta_has_empty_view(void** state)
{
    (void)state;
    cbor_test_buf_t         b;
    pn_access_token_state_t out = {0};

    cbor_token_begin(&b, 0);
    assert_int_equal(PUBNUB_OK, parse_cbor_token(&b, &out));
    assert_null(out.meta_json);
    assert_null(out.result.meta.ptr);
    assert_int_equal(0, (int)out.result.meta.len);
    release_token_state(&out);
}

static long s_fail_alloc_at;
static long s_alloc_calls;

static void* failing_alloc(pubnub_allocator_provider_t* self, size_t size, size_t align)
{
    (void)self;
    (void)align;
    if (s_alloc_calls++ == s_fail_alloc_at) {
        return NULL;
    }
    return test_malloc(size);
}

static pubnub_allocator_provider_t s_failing_alloc = {
    .alloc   = failing_alloc,
    .realloc = real_realloc,
    .free    = real_free,
};

static void test_parse_token_allocation_failure_at_every_point(void** state)
{
    (void)state;
    cbor_test_buf_t b;
    char            token[CBOR_TEST_CAP * 2U];
    pubnub_res_t    last_failure = PUBNUB_OK;
    long            k;

    build_data_sync_token(&b, 1);
    cbor_to_token(&b, token, sizeof(token));

    for (k = 0; k < 1000; ++k) {
        pn_access_token_state_t out;
        pubnub_res_t            rc;

        memset(&out, 0xA5, sizeof(out));
        s_alloc_calls   = 0;
        s_fail_alloc_at = k;
        rc = pn_access_parse_token_impl(token, &s_failing_alloc, &out);
        if (PUBNUB_OK == rc) {
            pn_access_token_state_release(&out, &s_failing_alloc);
            break;
        }
        /* The CBOR decoder reports allocation failures as malformed
         * input; everything else reports out-of-memory. Either way
         * nothing leaks (cmocka checks) and the output is cleared. */
        assert_true(PUBNUB_ERR_OUT_OF_MEMORY == rc
                    || PUBNUB_ERR_SERIALIZATION == rc);
        assert_null(out.parsed_tree);
        assert_null(out.decoded_buf);
        assert_null(out.meta_json);
        assert_null(out.result.meta.ptr);
        last_failure = rc;
    }
    /* Every allocation was failed once; the metadata copy is the last. */
    assert_true(k > 10);
    assert_true(k < 1000);
    assert_int_equal(PUBNUB_ERR_OUT_OF_MEMORY, last_failure);
}

static void test_token_state_cleanup_null_safe(void** state)
{
    (void)state;
    pubnub_allocator_provider_t no_free = {.alloc = real_alloc, .free = NULL};
    pn_access_token_state_t     empty   = {0};

    pn_access_token_state_cleanup(NULL, NULL);
    pn_access_token_state_cleanup(NULL, &s_alloc);
    pn_access_token_state_release(NULL, &s_alloc);
    pn_access_token_state_release(&empty, NULL);
    pn_access_token_state_release(&empty, &no_free);
    pn_access_token_state_release(&empty, &s_alloc);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Group 1: CBOR Decoder */
        cmocka_unit_test(test_cbor_parse_null_input),
        cmocka_unit_test(test_cbor_parse_null_allocator),
        cmocka_unit_test(test_cbor_parse_zero_length),
        cmocka_unit_test(test_cbor_parse_uint_inline),
        cmocka_unit_test(test_cbor_parse_uint_zero),
        cmocka_unit_test(test_cbor_parse_uint_23),
        cmocka_unit_test(test_cbor_parse_uint_1byte),
        cmocka_unit_test(test_cbor_parse_uint_2byte),
        cmocka_unit_test(test_cbor_parse_uint_4byte),
        cmocka_unit_test(test_cbor_parse_string),
        cmocka_unit_test(test_cbor_parse_string_empty),
        cmocka_unit_test(test_cbor_parse_bytes),
        cmocka_unit_test(test_cbor_parse_bytes_empty),
        cmocka_unit_test(test_cbor_parse_simple_map),
        cmocka_unit_test(test_cbor_parse_map_empty),
        cmocka_unit_test(test_cbor_parse_map_multiple_entries),
        cmocka_unit_test(test_cbor_parse_nested_map),
        cmocka_unit_test(test_cbor_parse_map_with_string_value),
        cmocka_unit_test(test_cbor_parse_deeply_nested),
        cmocka_unit_test(test_cbor_parse_array),
        cmocka_unit_test(test_cbor_parse_negative_int),
        cmocka_unit_test(test_cbor_parse_uint_8byte),
        cmocka_unit_test(test_cbor_parse_simple_values),
        cmocka_unit_test(test_cbor_parse_floats),
        cmocka_unit_test(test_cbor_parse_half_float_specials),
        cmocka_unit_test(test_cbor_reject_unsupported_encodings),
        cmocka_unit_test(test_cbor_reject_oversized_counts),
        cmocka_unit_test(test_cbor_reject_container_keys),
        cmocka_unit_test(test_cbor_parse_scalar_keys),
        cmocka_unit_test(test_cbor_depth_limit),
        cmocka_unit_test(test_cbor_string_view),
        cmocka_unit_test(test_cbor_to_json_scalars),
        cmocka_unit_test(test_cbor_to_json_string_escapes),
        cmocka_unit_test(test_cbor_to_json_floats),
        cmocka_unit_test(test_cbor_to_json_containers),
        cmocka_unit_test(test_cbor_to_json_max_depth),
        cmocka_unit_test(test_cbor_to_json_null),
        cmocka_unit_test(test_cbor_reject_tag),
        cmocka_unit_test(test_cbor_reject_oversized),
        cmocka_unit_test(test_cbor_reject_truncated_string),
        cmocka_unit_test(test_cbor_reject_trailing_bytes),
        cmocka_unit_test(test_cbor_reject_truncated_uint),
        cmocka_unit_test(test_cbor_map_get_not_found),
        cmocka_unit_test(test_cbor_map_get_null_map),
        cmocka_unit_test(test_cbor_map_get_non_map),
        cmocka_unit_test(test_cbor_map_get_null_key),
        cmocka_unit_test(test_cbor_map_get_byte_string_key),
        cmocka_unit_test(test_cbor_cleanup_null_safe),
        /* Group 2: Token Parse */
        cmocka_unit_test(test_parse_token_cross_sdk_top_level),
        cmocka_unit_test(test_parse_token_cross_sdk_resources),
        cmocka_unit_test(test_parse_token_cross_sdk_patterns),
        cmocka_unit_test(test_parse_token_cross_sdk_meta),
        cmocka_unit_test(test_parse_token_cross_sdk_signature),
        cmocka_unit_test(test_parse_token_null_rejected),
        cmocka_unit_test(test_parse_token_empty_rejected),
        cmocka_unit_test(test_parse_token_invalid_base64),
        cmocka_unit_test(test_parse_token_invalid_cbor),
        cmocka_unit_test(test_parse_token_minimal_valid),
        cmocka_unit_test(test_parse_token_no_resources),
        cmocka_unit_test(test_token_state_cleanup_null_safe),
        cmocka_unit_test(test_parse_token_data_sync_key_styles),
        cmocka_unit_test(test_parse_token_projection_containers_must_be_maps),
        cmocka_unit_test(test_parse_token_without_meta_has_empty_view),
        cmocka_unit_test(test_parse_token_allocation_failure_at_every_point),
        cmocka_unit_test(test_parse_token_category_both),
        cmocka_unit_test(test_parse_token_category_only_chan),
        cmocka_unit_test(test_parse_token_category_only_uuid),
        cmocka_unit_test(test_parse_token_category_empty_map),
        cmocka_unit_test(test_parse_token_category_wrong_value_type),
        cmocka_unit_test(test_parse_token_category_not_a_map),
        cmocka_unit_test(test_parse_token_no_category_yields_zero),
        cmocka_unit_test(test_parse_token_category_with_resources_and_patterns),
        cmocka_unit_test(test_parse_token_category_reparse_replaces_values),
        cmocka_unit_test(test_parse_token_failure_zeroes_category_fields),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
