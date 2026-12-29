/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * nlohmann adapter tests: conversions in both directions against the default
 * (cJSON) serialization provider. The same source is built a second time with
 * JSON_NOEXCEPTION and -fno-exceptions to prove the adapter never throws.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/nlohmann.hpp>
#include <pubnub/cpp/pubnub.hpp>

#include <cmath>
#include <cstddef>
#include <cstdarg>
#include <csetjmp>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#include <cmocka.h>

#include "cpp/core/ctx_fixture.hpp"

using nlohmann::json;
using pubnub::Json;
using pubnub::JsonView;

static pubnub_serialization_provider_t* serial_of(void** state)
{
    CtxFixture* fx = static_cast<CtxFixture*>(*state);
    return pubnub_serialization(fx->ctx);
}

/* Parses @p text with the provider and keeps the tree alive for the view. */
struct ParsedTree {
    pubnub::detail::JsonTree tree;
    JsonView                 view;

    ParsedTree(pubnub_serialization_provider_t* s, const char* text)
        : tree(s,
               s->parse(s,
                        reinterpret_cast<const std::uint8_t*>(text),
                        std::strlen(text))),
          view(s, tree.get())
    {
    }
};

static void from_nlohmann_nested_round_trip(void** state)
{
    (void)state;
    json source = {
        {"name",   "alice"                                         },
        {"age",    41                                              },
        {"ratio",  0.25                                            },
        {"active", true                                            },
        {"none",   nullptr                                         },
        {"list",   json::array({1, "two", json::array({3, false})})},
        {"inner",  {{"deep", {{"x", -7}}}}                         },
    };
    Json converted = pubnub::from_nlohmann(source);

    assert_true(converted.is_object());
    assert_int_equal(converted.size(), 7);
    assert_string_equal(converted["name"].as_string().value().c_str(), "alice");
    assert_true(converted["age"].as_int().value() == 41);
    assert_true(converted["ratio"].as_double().value() == 0.25);
    assert_true(converted["active"].as_bool().value());
    assert_true(converted["none"].is_null());
    assert_true(converted.find("none") != nullptr);
    assert_int_equal(converted["list"].size(), 3);
    assert_true(converted["list"][0].as_int().value() == 1);
    assert_string_equal(converted["list"][1].as_string().value().c_str(), "two");
    assert_false(converted["list"][2][1].as_bool().value());
    assert_true(converted["inner"]["deep"]["x"].as_int().value() == -7);
}

static void round_trip_through_provider_view(void** state)
{
    pubnub_serialization_provider_t* s      = serial_of(state);
    json                             source = {
        {"s",   "text with \"quotes\" and \xC3\xA9"            },
        {"i",   -123456                                        },
        {"d",   1.5                                            },
        {"b",   false                                          },
        {"n",   nullptr                                        },
        {"arr", json::array({json::object(), json::array(), 9})},
        {"obj", {{"k", {1, 2, 3}}}                             },
    };
    pubnub::Result<pubnub::detail::JsonTree> tree =
        pubnub::from_nlohmann(source).to_tree(s);
    assert_true(tree.ok());

    json back = pubnub::to_nlohmann(JsonView(s, tree.value().get()));
    assert_true(back == source);
    /* Number kinds survive the provider: whole numbers stay integers, fractions stay floats. */
    assert_true(back["i"].is_number_integer());
    assert_true(back["d"].is_number_float());
    assert_true(back["arr"][2].is_number_integer());
}

static void numbers_keep_their_kind(void** state)
{
    (void)state;
    const std::int64_t kInt64Min = std::numeric_limits<std::int64_t>::min();
    const std::int64_t kInt64Max = std::numeric_limits<std::int64_t>::max();

    Json negative = pubnub::from_nlohmann(json(kInt64Min));
    assert_true(negative.is_int());
    assert_true(negative.as_int().value() == kInt64Min);

    Json largest = pubnub::from_nlohmann(json(kInt64Max));
    assert_true(largest.is_int());
    assert_true(largest.as_int().value() == kInt64Max);

    /* Unsigned within int64 stays an integer. */
    Json small_unsigned =
        pubnub::from_nlohmann(json(static_cast<std::uint64_t>(77)));
    assert_true(small_unsigned.is_int());
    assert_true(small_unsigned.as_int().value() == 77);

    /* Unsigned above int64 has no Json integer form: it becomes a double. */
    Json huge =
        pubnub::from_nlohmann(json(static_cast<std::uint64_t>(kInt64Max) + 1U));
    assert_true(huge.is_double());
    assert_true(huge.as_double().value() == 9223372036854775808.0);

    Json real = pubnub::from_nlohmann(json(-2.75));
    assert_true(real.is_double());
    assert_true(real.as_double().value() == -2.75);

    /* A float that happens to be whole stays a double. */
    assert_true(pubnub::from_nlohmann(json(3.0)).is_double());
}

static void large_ints_arrive_from_provider(void** state)
{
    pubnub_serialization_provider_t* s = serial_of(state);

    /* Beyond the provider's int range, parsed by the cJSON provider: it stores a double, so
     * precision above 2^53 is gone before the adapter sees the node. Values it can print exactly
     * still arrive as numbers; the adapter never invents precision. */
    ParsedTree big(s, "[4000000000,-4000000000,1.0e3]");
    assert_true(big.view.valid());
    json back = pubnub::to_nlohmann(big.view);
    assert_true(back.is_array());
    assert_int_equal(back.size(), 3);
    /* cJSON prints a whole double without a fraction, so each arrives as an integer. */
    assert_true(back[0].is_number_integer());
    assert_true(back[1].is_number_integer());
    assert_true(back[2].is_number_integer());
    assert_true(back[0].get<double>() == 4000000000.0);
    assert_true(back[1].get<double>() == -4000000000.0);
    assert_true(back[2].get<double>() == 1000.0);

    /* A Json integer past the provider's int range is built as raw number text;
     * the adapter keeps the exact 64-bit value through that raw node. */
    Json exact(static_cast<std::int64_t>(9007199254740993LL));
    pubnub::Result<pubnub::detail::JsonTree> tree = exact.to_tree(s);
    assert_true(tree.ok());
    json raw_back = pubnub::to_nlohmann(JsonView(s, tree.value().get()));
    assert_true(raw_back.is_number_integer());
    assert_true(raw_back.get<std::int64_t>() == 9007199254740993LL);
}

static void non_finite_doubles_become_null(void** state)
{
    (void)state;
    json source    = json::array({std::numeric_limits<double>::quiet_NaN(),
                                  std::numeric_limits<double>::infinity(),
                                  -std::numeric_limits<double>::infinity(),
                                  1.5});
    Json converted = pubnub::from_nlohmann(source);
    assert_int_equal(converted.size(), 4);
    assert_true(converted[0].is_null());
    assert_true(converted[1].is_null());
    assert_true(converted[2].is_null());
    assert_true(converted[3].as_double().value() == 1.5);
}

static void embedded_nul_survives_into_json(void** state)
{
    const std::string with_nul("ab\0cd", 5);
    const std::string key_nul("k\0y", 3);
    json              source = json::object();
    source[key_nul]          = with_nul;
    source["plain"]          = json::array({with_nul});

    Json converted = pubnub::from_nlohmann(source);
    assert_int_equal(converted.size(), 2);
    pubnub::StringView key(key_nul.data(), key_nul.size());
    assert_true(converted.find(key) != nullptr);
    std::string text = converted[key].as_string().value();
    assert_int_equal(text.size(), 5);
    assert_true(text == with_nul);
    assert_true(converted["plain"][0].as_string().value() == with_nul);

    /* And back into nlohmann through Json -> provider tree -> view. The cJSON provider stores
     * NUL-terminated text, so key and value end at the first NUL. */
    pubnub_serialization_provider_t*         s    = serial_of(state);
    pubnub::Result<pubnub::detail::JsonTree> tree = converted.to_tree(s);
    assert_true(tree.ok());
    json back      = pubnub::to_nlohmann(JsonView(s, tree.value().get()));
    json truncated = {
        {"k",     "ab"               },
        {"plain", json::array({"ab"})}
    };
    assert_true(back == truncated);
}

static void empty_containers(void** state)
{
    pubnub_serialization_provider_t* s = serial_of(state);

    Json empty_object = pubnub::from_nlohmann(json::object());
    assert_true(empty_object.is_object());
    assert_int_equal(empty_object.size(), 0);

    Json empty_array = pubnub::from_nlohmann(json::array());
    assert_true(empty_array.is_array());
    assert_int_equal(empty_array.size(), 0);

    Json empty_string = pubnub::from_nlohmann(json(""));
    assert_true(empty_string.is_string());
    assert_int_equal(empty_string.as_string().value().size(), 0);

    ParsedTree o(s, "{}");
    json       back_object = pubnub::to_nlohmann(o.view);
    assert_true(back_object.is_object());
    assert_int_equal(back_object.size(), 0);

    ParsedTree a(s, "[[],{}]");
    json       back_array = pubnub::to_nlohmann(a.view);
    assert_true(back_array == json::parse("[[],{}]", nullptr, false));
}

/* The scalar 1 wrapped in @p levels single-element arrays. */
static json nested_arrays(unsigned levels)
{
    json value = 1;
    for (unsigned i = 0; i < levels; ++i) {
        value = json::array({value});
    }
    return value;
}

static void nesting_depth_is_bounded(void** state)
{
    (void)state;
    json moderate = nested_arrays(100);
    assert_true(pubnub::try_from_nlohmann(moderate).ok());

    /* Boundary: a scalar at nesting level kJsonMaxDepth (128 arrays around it)
     * is accepted, one more level is not. Mirrors JsonView::copy_node. */
    assert_int_equal(pubnub::kJsonMaxDepth, 128);
    json                 at_limit = nested_arrays(pubnub::kJsonMaxDepth);
    pubnub::Result<Json> accepted = pubnub::try_from_nlohmann(at_limit);
    assert_true(accepted.ok());
    assert_false(pubnub::from_nlohmann(at_limit).is_null());

    json                 one_over = nested_arrays(pubnub::kJsonMaxDepth + 1);
    pubnub::Result<Json> failed   = pubnub::try_from_nlohmann(one_over);
    assert_false(failed.ok());
    assert_int_equal(failed.error().code(), PUBNUB_ERR_SERIALIZATION);
    assert_true(pubnub::from_nlohmann(one_over).is_null());

    json too_deep = nested_arrays(pubnub::kJsonMaxDepth + 10);
    failed        = pubnub::try_from_nlohmann(too_deep);
    assert_false(failed.ok());
    assert_int_equal(failed.error().code(), PUBNUB_ERR_SERIALIZATION);
}

static void binary_and_discarded_have_no_json_form(void** state)
{
    (void)state;
    json binary = json::binary(std::vector<std::uint8_t>{1, 2, 3});
    pubnub::Result<Json> failed = pubnub::try_from_nlohmann(binary);
    assert_false(failed.ok());
    assert_int_equal(failed.error().code(), PUBNUB_ERR_NOT_SUPPORTED);
    assert_true(pubnub::from_nlohmann(binary).is_null());

    json discarded = json::parse("{", nullptr, false);
    assert_true(discarded.is_discarded());
    failed = pubnub::try_from_nlohmann(discarded);
    assert_false(failed.ok());
    assert_int_equal(failed.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_true(pubnub::from_nlohmann(discarded).is_null());

    /* A bad member fails the whole conversion; there is no partial result. */
    json mixed = {
        {"ok",  1     },
        {"bin", binary}
    };
    assert_false(pubnub::try_from_nlohmann(mixed).ok());
    assert_true(pubnub::from_nlohmann(mixed).is_null());
}

static void invalid_view_is_null(void** state)
{
    (void)state;
    pubnub::Result<json> converted = pubnub::try_to_nlohmann(JsonView());
    assert_true(converted.ok());
    assert_true(converted.value().is_null());
    assert_true(pubnub::to_nlohmann(JsonView()).is_null());

    pubnub_serialization_provider_t* s = serial_of(state);
    ParsedTree                       tree(s, "{\"a\":1}");
    JsonView                         missing = tree.view["nope"];
    assert_false(missing.valid());
    assert_true(pubnub::to_nlohmann(missing).is_null());
}

static void view_copy_is_independent_of_tree(void** state)
{
    pubnub_serialization_provider_t* s = serial_of(state);
    json                             copy;
    {
        ParsedTree tree(s, "{\"a\":[1,{\"b\":\"c\"}]}");
        copy = pubnub::to_nlohmann(tree.view["a"]);
    } /* tree destroyed here */
    assert_true(copy.is_array());
    assert_true(copy[0].get<int>() == 1);
    assert_true(copy[1]["b"].get<std::string>() == "c");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(from_nlohmann_nested_round_trip),
        cmocka_unit_test(round_trip_through_provider_view),
        cmocka_unit_test(numbers_keep_their_kind),
        cmocka_unit_test(large_ints_arrive_from_provider),
        cmocka_unit_test(non_finite_doubles_become_null),
        cmocka_unit_test(embedded_nul_survives_into_json),
        cmocka_unit_test(empty_containers),
        cmocka_unit_test(nesting_depth_is_bounded),
        cmocka_unit_test(binary_and_discarded_have_no_json_form),
        cmocka_unit_test(invalid_view_is_null),
        cmocka_unit_test(view_copy_is_independent_of_tree),
    };
    return cmocka_run_group_tests(tests, ctx_group_setup, ctx_group_teardown);
}
