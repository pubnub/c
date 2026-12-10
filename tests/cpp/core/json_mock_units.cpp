/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Json-to-C-tree conversion against a counting mock serialization provider: exact error codes for
 * every injected provider failure, and no leaked or double-freed node on any path.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <cstddef>
#include <cstdarg>
#include <csetjmp>
#include <cstdint>
#include <limits>
#include <string>

#include <cmocka.h>

#include "mock_serial.hpp"

using pubnub::Json;

/* Json{{"a",1},{"b",{1,2}}} builds 5 nodes, 2 object_set and 2 array_append calls. */
static Json sample()
{
    return Json{
        {"a", 1     },
        {"b", {1, 2}}
    };
}

static const int kSampleNodes   = 5;
static const int kSampleSets    = 2;
static const int kSampleAppends = 2;

static void mock_success_builds_and_frees_everything(void** state)
{
    (void)state;
    MockSerial m;
    mock_serial_init(&m, true);
    {
        pubnub::Result<pubnub::detail::JsonTree> tree = sample().to_tree(&m.vtable);
        assert_true(tree.ok());
        assert_int_equal(m.creates, kSampleNodes);
        assert_int_equal(m.set_calls, kSampleSets);
        assert_int_equal(m.append_calls, kSampleAppends);
        assert_int_equal(m.destroys, 0);

        const MockNode* root =
            reinterpret_cast<const MockNode*>(tree.value().get());
        assert_int_equal(root->type, PUBNUB_JSON_OBJECT);
        assert_int_equal(root->children.size(), 2);
        assert_string_equal(root->keys[1].c_str(), "b");
        assert_int_equal(root->children[1]->children.size(), 2);
    }
    assert_int_equal(m.outstanding(), 0);
    assert_int_equal(m.destroys, kSampleNodes);
}

static void mock_released_tree_is_not_destroyed_by_guard(void** state)
{
    (void)state;
    MockSerial m;
    mock_serial_init(&m, true);
    pubnub::Result<pubnub::detail::JsonTree> tree = Json(true).to_tree(&m.vtable);
    assert_true(tree.ok());
    pubnub_json_value_t* raw = tree.value().release();
    tree                     = pubnub::Error(
        PUBNUB_ERR_CANCELLED); /* guard runs here and must not touch the node */
    assert_int_equal(m.outstanding(), 1);
    mock_value_destroy(&m.vtable, raw);
    assert_int_equal(m.outstanding(), 0);
}

static void mock_create_null_is_out_of_memory_at_every_position(void** state)
{
    (void)state;
    for (int n = 1; n <= kSampleNodes; ++n) {
        MockSerial m;
        mock_serial_init(&m, true);
        m.fail_create_at = n;
        pubnub::Result<pubnub::detail::JsonTree> tree = sample().to_tree(&m.vtable);
        assert_false(tree.ok());
        assert_int_equal(tree.error().code(), PUBNUB_ERR_OUT_OF_MEMORY);
        assert_int_equal(m.outstanding(), 0);
    }
}

static void mock_object_set_failure_returns_provider_code_without_leak(void** state)
{
    (void)state;
    for (int n = 1; n <= kSampleSets; ++n) {
        MockSerial m;
        mock_serial_init(&m, true);
        m.fail_set_at = n;
        m.set_error   = PUBNUB_ERR_LIMIT_REACHED;
        pubnub::Result<pubnub::detail::JsonTree> tree = sample().to_tree(&m.vtable);
        assert_false(tree.ok());
        assert_int_equal(tree.error().code(), PUBNUB_ERR_LIMIT_REACHED);
        assert_int_equal(m.outstanding(), 0);
    }
}

static void mock_array_append_failure_returns_provider_code_without_leak(void** state)
{
    (void)state;
    for (int n = 1; n <= kSampleAppends; ++n) {
        MockSerial m;
        mock_serial_init(&m, true);
        m.fail_append_at = n;
        m.append_error   = PUBNUB_ERR_QUEUE_FULL;
        pubnub::Result<pubnub::detail::JsonTree> tree = sample().to_tree(&m.vtable);
        assert_false(tree.ok());
        assert_int_equal(tree.error().code(), PUBNUB_ERR_QUEUE_FULL);
        assert_int_equal(m.outstanding(), 0);
    }
}

static void mock_without_raw_rejects_out_of_int_range_integer(void** state)
{
    (void)state;
    MockSerial m;
    mock_serial_init(&m, false);
    pubnub::Result<pubnub::detail::JsonTree> tree =
        Json(static_cast<std::int64_t>(std::numeric_limits<int>::max()) + 1)
            .to_tree(&m.vtable);
    assert_false(tree.ok());
    assert_int_equal(tree.error().code(), PUBNUB_ERR_NOT_SUPPORTED);
    assert_int_equal(m.outstanding(), 0);

    /* Nested: the already built siblings must not leak either. */
    Json nested = Json::array(
        {1, Json(static_cast<std::int64_t>(std::numeric_limits<int>::min()) - 1)});
    tree = nested.to_tree(&m.vtable);
    assert_false(tree.ok());
    assert_int_equal(tree.error().code(), PUBNUB_ERR_NOT_SUPPORTED);
    assert_int_equal(m.outstanding(), 0);
}

static void mock_with_raw_emits_decimal_text(void** state)
{
    (void)state;
    MockSerial m;
    mock_serial_init(&m, true);
    {
        pubnub::Result<pubnub::detail::JsonTree> tree =
            Json(static_cast<std::int64_t>(std::numeric_limits<int>::max()) + 1)
                .to_tree(&m.vtable);
        assert_true(tree.ok());
        const MockNode* node =
            reinterpret_cast<const MockNode*>(tree.value().get());
        assert_int_equal(node->type, PUBNUB_JSON_RAW);
        assert_string_equal(node->text.c_str(), "2147483648");
    }
    assert_int_equal(m.outstanding(), 0);
}

static void mock_nan_fails_without_leak(void** state)
{
    (void)state;
    MockSerial m;
    mock_serial_init(&m, true);
    Json bad =
        Json::array({1, Json::array({std::numeric_limits<double>::quiet_NaN()})});
    pubnub::Result<pubnub::detail::JsonTree> tree = bad.to_tree(&m.vtable);
    assert_false(tree.ok());
    assert_int_equal(tree.error().code(), PUBNUB_ERR_SERIALIZATION);
    assert_int_equal(m.outstanding(), 0);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(mock_success_builds_and_frees_everything),
        cmocka_unit_test(mock_released_tree_is_not_destroyed_by_guard),
        cmocka_unit_test(mock_create_null_is_out_of_memory_at_every_position),
        cmocka_unit_test(mock_object_set_failure_returns_provider_code_without_leak),
        cmocka_unit_test(mock_array_append_failure_returns_provider_code_without_leak),
        cmocka_unit_test(mock_without_raw_rejects_out_of_int_range_integer),
        cmocka_unit_test(mock_with_raw_emits_decimal_text),
        cmocka_unit_test(mock_nan_fails_without_leak),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
