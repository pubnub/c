/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/* Json / JsonView unit tests against the default (cJSON) serialization provider. */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <cmath>
#include <cstddef>
#include <cstdarg>
#include <csetjmp>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>

#include <cmocka.h>

#include <pubnub/cpp/pubnub.hpp>

#include "ctx_fixture.hpp"

using pubnub::Json;
using pubnub::JsonView;

/* Construction rules, checked at compile time. */
static_assert(std::is_constructible<Json, int>::value, "int");
static_assert(std::is_constructible<Json, long long>::value, "long long");
static_assert(std::is_constructible<Json, unsigned int>::value, "unsigned int");
static_assert(std::is_constructible<Json, double>::value, "double");
static_assert(std::is_constructible<Json, bool>::value, "bool");
static_assert(std::is_constructible<Json, const char*>::value, "const char*");
static_assert(std::is_constructible<Json, char*>::value, "char*");
static_assert(std::is_constructible<Json, std::nullptr_t>::value, "nullptr");
static_assert(!std::is_constructible<Json, int*>::value,
              "arbitrary pointers must not become bool");
static_assert(!std::is_constructible<Json, const void*>::value,
              "void pointers are rejected");
static_assert(!std::is_constructible<Json, char>::value,
              "char is ambiguous: text or number");
static_assert(!std::is_constructible<Json, wchar_t>::value,
              "wide chars are rejected");
static_assert(!std::is_constructible<Json, unsigned long long>::value,
              "unsigned 64-bit");
static_assert(!std::is_constructible<Json, unsigned long>::value
                  || sizeof(unsigned long) < 8,
              "unsigned long is rejected where it is 64-bit");
static_assert(std::is_constructible<Json, std::size_t>::value
                  == (sizeof(std::size_t) < 8),
              "size_t is accepted exactly where it is narrower than 64 bits");

static pubnub_serialization_provider_t* serial_of(void** state)
{
    CtxFixture* fx = static_cast<CtxFixture*>(*state);
    return pubnub_serialization(fx->ctx);
}

static void json_object_serializes(void** state)
{
    Json j{
        {"a", 1     },
        {"b", {1, 2}}
    };
    pubnub::Result<std::string> text = j.serialize(serial_of(state));
    assert_true(text.ok());
    assert_string_equal(text.value().c_str(), "{\"a\":1,\"b\":[1,2]}");
}

static void json_scalars_serialize(void** state)
{
    pubnub_serialization_provider_t* s = serial_of(state);
    assert_string_equal(Json().serialize(s).value().c_str(), "null");
    assert_string_equal(Json(true).serialize(s).value().c_str(), "true");
    assert_string_equal(Json(-5).serialize(s).value().c_str(), "-5");
    assert_string_equal(Json(1.5).serialize(s).value().c_str(), "1.5");
    assert_string_equal(Json("q\"x").serialize(s).value().c_str(), "\"q\\\"x\"");
    assert_string_equal(Json::array().serialize(s).value().c_str(), "[]");
    assert_string_equal(Json::object().serialize(s).value().c_str(), "{}");
}

static void json_large_int_uses_raw(void** state)
{
    Json j(static_cast<std::int64_t>(9007199254740993LL));
    assert_string_equal(j.serialize(serial_of(state)).value().c_str(),
                        "9007199254740993");
}

static void json_long_text_grows_buffer(void** state)
{
    Json j(std::string(5000, 'x'));
    auto text = j.serialize(serial_of(state));
    assert_true(text.ok());
    assert_int_equal(text.value().size(), 5002);
}

static void json_nan_and_inf_are_errors(void** state)
{
    pubnub_serialization_provider_t* s = serial_of(state);
    pubnub::Result<std::string>      nan_text =
        Json(std::numeric_limits<double>::quiet_NaN()).serialize(s);
    assert_false(nan_text.ok());
    assert_int_equal(nan_text.error().code(), PUBNUB_ERR_SERIALIZATION);

    Json nested{1, Json::array({std::numeric_limits<double>::infinity()})};
    assert_false(nested.serialize(s).ok());
    assert_false(nested.to_tree(s).ok());
}

static void json_null_provider_is_error(void** state)
{
    (void)state;
    pubnub::Result<std::string> text = Json(1).serialize(nullptr);
    assert_false(text.ok());
    assert_int_equal(text.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
}

static void json_depth_limit(void** state)
{
    pubnub_serialization_provider_t* s = serial_of(state);

    Json moderate(1);
    for (int i = 0; i < 100; ++i) {
        moderate = Json::array({moderate});
    }
    assert_true(moderate.serialize(s).ok());

    Json too_deep(1);
    for (unsigned i = 0; i < pubnub::kJsonMaxDepth + 10; ++i) {
        too_deep = Json::array({too_deep});
    }
    pubnub::Result<std::string> text = too_deep.serialize(s);
    assert_false(text.ok());
    assert_int_equal(text.error().code(), PUBNUB_ERR_SERIALIZATION);
}

static void json_accessors_and_copy_semantics(void** state)
{
    (void)state;
    Json j{
        {"k", "v"},
        {"n", 3  }
    };
    assert_true(j.is_object());
    assert_int_equal(j.size(), 2);
    assert_string_equal(j["k"].as_string().value().c_str(), "v");
    assert_int_equal(static_cast<int>(j["n"].as_int().value()), 3);
    assert_true(j["missing"].is_null());
    assert_false(j["k"].as_int().ok());
    assert_int_equal(j["k"].as_int().error().code(), PUBNUB_ERR_INVALID_ARGUMENT);

    Json copy = j;
    assert_true(copy == j);
    Json moved = std::move(copy);
    assert_true(moved == j);

    Json arr{1, 2, 3};
    assert_true(arr.is_array());
    assert_int_equal(static_cast<int>(arr[1].as_int().value()), 2);
    assert_true(arr[9].is_null());

    Json obj = Json::object();
    assert_true(obj.set("x", 1).ok());
    assert_true(obj.set("x", 2).ok());
    assert_int_equal(obj.size(), 1);
    assert_int_equal(static_cast<int>(obj["x"].as_int().value()), 2);
    assert_false(arr.set("x", 1).ok());
    assert_false(obj.push_back(1).ok());
}

static void json_view_reads_parsed_tree(void** state)
{
    pubnub_serialization_provider_t* s = serial_of(state);
    const char*                      text =
        "{\"a\":1,\"b\":[true,\"x\",2.5,null],\"c\":{\"d\":\"e\"}}";
    pubnub::detail::JsonTree tree(
        s,
        s->parse(s, reinterpret_cast<const std::uint8_t*>(text), std::strlen(text)));
    assert_non_null(tree.get());

    JsonView v(s, tree.get());
    assert_true(v.valid());
    assert_true(v.type() == pubnub::JsonType::Object);
    assert_int_equal(v.size(), 3);
    assert_int_equal(static_cast<int>(v["a"].as_int().value()), 1);
    assert_true(v["b"][0].as_bool().value());
    assert_string_equal(v["b"][1].as_string().value().c_str(), "x");
    assert_true(v["b"][2].as_double().value() == 2.5);
    assert_true(v["b"][3].is_null());
    assert_string_equal(v["c"]["d"].as_string().value().c_str(), "e");
    assert_false(v["zzz"].valid());
    assert_false(v["zzz"]["y"][3].valid());
    assert_false(v["zzz"].as_int().ok());
    assert_false(v["a"].as_string().ok());
    assert_string_equal(v.to_string().c_str(), text);

    Json copy = v.copy();
    Json expected{
        {"a", 1                                     },
        {"b", Json::array({true, "x", 2.5, nullptr})},
        {"c", {{"d", "e"}}                          }
    };
    assert_true(copy == expected);
    assert_string_equal(copy.serialize(s).value().c_str(), text);

    assert_string_equal(JsonView().to_string().c_str(), "");
    assert_true(JsonView().copy().is_null());
}

static void json_tree_is_destroyed_once(void** state)
{
    pubnub_serialization_provider_t* s = serial_of(state);
    Json                             j{
        {"a", {1, 2}}
    };
    {
        pubnub::Result<pubnub::detail::JsonTree> tree = j.to_tree(s);
        assert_true(tree.ok());
        assert_non_null(tree.value().get());
    } // scope guard destroys the tree here; a leak or double free shows under sanitizers
    pubnub::detail::JsonTree guard(s, nullptr);
    assert_null(guard.release());
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(json_object_serializes),
        cmocka_unit_test(json_scalars_serialize),
        cmocka_unit_test(json_large_int_uses_raw),
        cmocka_unit_test(json_long_text_grows_buffer),
        cmocka_unit_test(json_nan_and_inf_are_errors),
        cmocka_unit_test(json_null_provider_is_error),
        cmocka_unit_test(json_depth_limit),
        cmocka_unit_test(json_accessors_and_copy_semantics),
        cmocka_unit_test(json_view_reads_parsed_tree),
        cmocka_unit_test(json_tree_is_destroyed_once),
    };
    return cmocka_run_group_tests(tests, ctx_group_setup, ctx_group_teardown);
}
