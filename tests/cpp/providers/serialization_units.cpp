/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/* Serialization provider adapter: Json publish, self-less accessors, ownership on failure. */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <string>
#include <utility>

#include <cmocka.h>

#include "provider_fixture.hpp"

using pubnub::Client;
using pubnub::Json;
using pubnub::Result;

static Client make_client(TestSerialization* json, MockTransport* transport)
{
    pubnub::Config cfg = mock_config(transport);
    cfg.serialization(std::unique_ptr<pubnub::Serialization>(json));
    Result<Client> created = Client::create(std::move(cfg));
    assert_true(created.ok());
    return created.take();
}

static const std::uint8_t* bytes(const char* text)
{
    return reinterpret_cast<const std::uint8_t*>(text);
}

/* A Json payload is built and serialized by the C++ provider; it parses the response too. */
static void serialization_serves_a_json_publish(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    EventLog           events;
    TestSerialization* json = new TestSerialization(&events);
    {
        Client client = make_client(json, &transport);
        assert_int_equal(json->inits.load(), 1);

        Json value{
            {"a", 1    },
            {"b", "two"}
        };
        pubnub::PublishOptions opts;
        opts.channel                       = "ch";
        opts.message_value                 = &value;
        Result<pubnub::PublishResult> sent = client.publish(opts).await();
        assert_true(sent.ok());
        assert_string_equal(sent.value().timetoken().c_str(), "17000000000000000");
        assert_true(json->creates.load() >= 3);
        assert_true(json->object_sets.load() >= 2);
        assert_true(json->serializes.load() >= 1);
        assert_true(json->parses.load() >= 1);
        assert_true(json->reads.load() > 0);
        /* Same request bytes as the equivalent raw JSON text. */
        const std::string tree_path = st.last_path();
        assert_true(publish_and_wait(client, "{\"a\":1,\"b\":\"two\"}").ok());
        assert_string_equal(st.last_path().c_str(), tree_path.c_str());
    }
    /* Every node was freed before the provider was deinitialized and destroyed. */
    assert_true(events.index_of("serialization.deinit") >= 0);
    assert_true(events.index_of("serialization.dtor live=0")
                > events.index_of("serialization.deinit"));
}

static void serialization_slots_follow_capabilities(void** state)
{
    (void)state;
    TestSerialization                    minimal(nullptr, 0U);
    pubnub::detail::SerializationAdapter a;
    a.bind(minimal);
    const pubnub_serialization_provider_t& c = a.c;
    assert_non_null(c.parse);
    assert_non_null(c.serialize);
    assert_non_null(c.value_destroy);
    assert_null(c.init);
    assert_null(c.deinit);
    assert_null(c.value_create_object);
    assert_null(c.value_create_array);
    assert_null(c.value_create_null);
    assert_null(c.value_create_bool);
    assert_null(c.value_create_int);
    assert_null(c.value_create_double);
    assert_null(c.value_create_string);
    assert_null(c.value_create_string_view);
    assert_null(c.value_create_raw);
    assert_null(c.object_set);
    assert_null(c.array_append);
    assert_null(c.object_remove);
    assert_null(c.array_remove);
    assert_null(c.object_reserve);
    assert_null(c.array_reserve);
    assert_null(c.value_type);
    assert_null(c.value_as_string);
    assert_null(c.value_as_int);
    assert_null(c.value_as_double);
    assert_null(c.value_as_bool);
    assert_null(c.object_get);
    assert_null(c.object_size);
    assert_null(c.array_get);
    assert_null(c.array_size);
    assert_null(c.object_iter_init);
    assert_null(c.object_iter_next);
    assert_null(c.array_iter_init);
    assert_null(c.array_iter_next);

    TestSerialization                    full;
    pubnub::detail::SerializationAdapter b;
    b.bind(full);
    assert_non_null(b.c.value_type);
    assert_non_null(b.c.array_iter_next);
    /* kAll leaves out cap_create_string_view. */
    assert_null(b.c.value_create_string_view);
}

/* The accessors that get no provider pointer dispatch through the node's owner. */
static void serialization_selfless_accessors_reach_the_owner(void** state)
{
    (void)state;
    TestSerialization                    json;
    pubnub::detail::SerializationAdapter a;
    a.bind(json);
    pubnub_serialization_provider_t* s    = &a.c;
    const char*                      text = "{\"k\":[1,\"x\",true],\"n\":null}";
    pubnub_json_value_t* root = s->parse(s, bytes(text), std::strlen(text));
    assert_non_null(root);

    assert_int_equal(s->value_type(root), PUBNUB_JSON_OBJECT);
    assert_int_equal(s->object_size(root), 2);
    pubnub_json_value_t* arr = s->object_get(root, "k", 1);
    assert_non_null(arr);
    assert_int_equal(s->array_size(arr), 3);
    int number = 0;
    assert_int_equal(s->value_as_int(s->array_get(arr, 0), &number), PUBNUB_OK);
    assert_int_equal(number, 1);
    std::size_t len = 0;
    const char* str = s->value_as_string(s->array_get(arr, 1), &len);
    assert_int_equal(len, 1);
    assert_memory_equal(str, "x", 1);
    assert_null(s->value_as_string(s->array_get(arr, 0), &len));
    int truthy = 0;
    assert_int_equal(s->value_as_bool(s->array_get(arr, 2), &truthy), PUBNUB_OK);
    assert_int_equal(truthy, 1);

    pubnub_json_iter_t iter;
    assert_int_equal(s->object_iter_init(root, &iter), 1);
    const char*          key     = nullptr;
    std::size_t          key_len = 0;
    pubnub_json_value_t* value   = nullptr;
    assert_int_equal(s->object_iter_next(&iter, &key, &key_len, &value), 1);
    assert_int_equal(key_len, 1);
    assert_memory_equal(key, "k", 1);
    assert_ptr_equal(value, arr);
    assert_int_equal(s->object_iter_next(&iter, &key, &key_len, nullptr), 1);
    assert_memory_equal(key, "n", 1);
    assert_int_equal(s->object_iter_next(&iter, nullptr, nullptr, nullptr), 0);

    pubnub_json_array_iter_t aiter;
    int                      steps = 0;
    assert_int_equal(s->array_iter_init(arr, &aiter), 1);
    while (s->array_iter_next(&aiter, &value) != 0) {
        ++steps;
    }
    assert_int_equal(steps, 3);

    /* NULL nodes are answered by the adapter without a provider to dispatch to. */
    assert_int_equal(s->value_type(nullptr), PUBNUB_JSON_NULL);
    assert_null(s->object_get(nullptr, "k", 1));
    assert_int_equal(s->array_size(nullptr), 0);
    assert_int_equal(s->object_iter_init(nullptr, &iter), 0);
    assert_int_equal(s->object_iter_next(&iter, &key, &key_len, &value), 0);
    assert_int_equal(s->value_as_int(nullptr, &number), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(s->object_iter_init(root, nullptr), 0);

    s->value_destroy(s, root);
    s->value_destroy(s, nullptr);
    assert_int_equal(json.live.load(), 0);
}

/* object_set transfers the child only on success; the caller still owns it on failure. */
static void serialization_object_set_transfers_on_success_only(void** state)
{
    (void)state;
    // NOLINTBEGIN(clang-analyzer-cplusplus.NewDeleteLeaks): nodes change owner through the
    // provider's C function table, which the analyzer cannot follow; the test asserts live == 0.
    TestSerialization                    json;
    pubnub::detail::SerializationAdapter a;
    a.bind(json);
    pubnub_serialization_provider_t* s     = &a.c;
    pubnub_json_value_t*             obj   = s->value_create_object(s);
    pubnub_json_value_t*             child = s->value_create_int(s, 5);
    json.fail_object_set                   = true;
    assert_int_equal(s->object_set(s, obj, "a", 1, child), PUBNUB_ERR_OUT_OF_MEMORY);
    assert_int_equal(s->object_size(obj), 0);
    json.fail_object_set = false;
    assert_int_equal(s->object_set(s, obj, "a", 1, nullptr),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(s->object_set(s, obj, "a", 1, child), PUBNUB_OK);
    s->value_destroy(s, obj); /* frees the attached child too */
    assert_int_equal(json.live.load(), 0);

    /* The C "length 0 means NUL-terminated" string_view form arrives measured. */
    struct Viewing : TestSerialization {
        Viewing()
            : TestSerialization(nullptr, cap_create | cap_create_string_view)
        {
        }

        pubnub::JsonNode* create_string_view(pubnub::StringView text) override
        {
            seen = text.size();
            return create_string(text);
        }

        std::size_t seen = 0;
    };

    Viewing                              viewing;
    pubnub::detail::SerializationAdapter v;
    v.bind(viewing);
    pubnub_json_value_t* aliased = v.c.value_create_string_view(&v.c, "abc", 0);
    assert_non_null(aliased);
    assert_int_equal(viewing.seen, 3);
    v.c.value_destroy(&v.c, aliased);
    assert_int_equal(viewing.live.load(), 0);
    // NOLINTEND(clang-analyzer-cplusplus.NewDeleteLeaks)
}

#if PN_CPP_HAS_EXCEPTIONS
static void serialization_throws_map_to_the_c_convention(void** state)
{
    (void)state;
    // NOLINTBEGIN(clang-analyzer-cplusplus.NewDeleteLeaks): see serialization_object_set_*.
    TestSerialization                    json;
    pubnub::detail::SerializationAdapter a;
    a.bind(json);
    pubnub_serialization_provider_t* s     = &a.c;
    pubnub_json_value_t*             obj   = s->value_create_object(s);
    pubnub_json_value_t*             child = s->value_create_int(s, 1);
    json.throw_object_set                  = true;
    assert_int_equal(s->object_set(s, obj, "a", 1, child), PUBNUB_ERR_SERIALIZATION);
    json.throw_object_set = false;

    json.throw_all = true;
    assert_null(s->parse(s, bytes("1"), 1));
    assert_null(s->value_create_object(s));
    std::uint8_t buf[8];
    std::size_t  out = 0;
    assert_int_equal(s->serialize(s, obj, buf, sizeof buf, &out),
                     PUBNUB_ERR_SERIALIZATION);
    assert_int_equal(s->value_type(obj), PUBNUB_JSON_NULL);
    int number = 0;
    assert_int_equal(s->value_as_int(child, &number), PUBNUB_ERR_SERIALIZATION);
    json.throw_all = false;

    /* The child was not attached: both are still separately owned. */
    s->value_destroy(s, child);
    s->value_destroy(s, obj);
    assert_int_equal(json.live.load(), 0);
    // NOLINTEND(clang-analyzer-cplusplus.NewDeleteLeaks)
}
#endif

static std::vector<std::string> names(std::initializer_list<const char*> list)
{
    std::vector<std::string> out;
    for (const char* name : list) {
        out.push_back(name);
    }
    return out;
}

static void assert_calls(TestSerialization&                 json,
                         std::initializer_list<const char*> expected)
{
    const std::vector<std::string> calls = json.take_calls();
    const std::vector<std::string> want  = names(expected);
    assert_int_equal(calls.size(), want.size());
    for (std::size_t i = 0; i < want.size(); ++i) {
        assert_string_equal(calls[i].c_str(), want[i].c_str());
    }
}

/* Each C slot reaches its own virtual, with its own arguments and result. */
static void serialization_each_slot_reaches_its_virtual(void** state)
{
    (void)state;
    // NOLINTBEGIN(clang-analyzer-cplusplus.NewDeleteLeaks): see serialization_object_set_*.
    TestSerialization json(nullptr,
                           TestSerialization::kAll
                               | pubnub::Serialization::cap_create_string_view);
    pubnub::detail::SerializationAdapter a;
    a.bind(json);
    pubnub_serialization_provider_t* s = &a.c;

    pubnub_json_value_t* t = s->value_create_bool(s, 1);
    assert_calls(json, {"create_bool"});
    int truthy = 0;
    assert_int_equal(s->value_as_bool(t, &truthy), PUBNUB_OK);
    assert_int_equal(truthy, 1);
    assert_calls(json, {"value_as_bool"});

    pubnub_json_value_t* i      = s->value_create_int(s, -7);
    int                  number = 0;
    assert_int_equal(s->value_as_int(i, &number), PUBNUB_OK);
    assert_int_equal(number, -7);
    assert_calls(json, {"create_int", "value_as_int"});

    pubnub_json_value_t* d    = s->value_create_double(s, 2.5);
    double               real = 0.0;
    assert_int_equal(s->value_as_double(d, &real), PUBNUB_OK);
    assert_true(real == 2.5);
    assert_int_equal(s->value_as_int(d, &number), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_calls(json, {"create_double", "value_as_double", "value_as_int"});

    pubnub_json_value_t* str       = s->value_create_string(s, "ab", 2);
    std::size_t          len       = 0;
    const char*          bytes_out = s->value_as_string(str, &len);
    assert_int_equal(len, 2);
    assert_memory_equal(bytes_out, "ab", 2);
    assert_calls(json, {"create_string", "value_as_string"});

    pubnub_json_value_t* raw = s->value_create_raw(s, bytes("[1,2]"), 5);
    assert_int_equal(s->value_type(raw), PUBNUB_JSON_RAW);
    std::uint8_t buf[16];
    std::size_t  out = 0;
    assert_int_equal(s->serialize(s, raw, buf, sizeof buf, &out), PUBNUB_OK);
    assert_int_equal(out, 5);
    assert_memory_equal(buf, "[1,2]", 5);
    assert_calls(json, {"create_raw", "value_type", "serialize"});

    pubnub_json_value_t* null_node = s->value_create_null(s);
    assert_int_equal(s->value_type(null_node), PUBNUB_JSON_NULL);
    assert_calls(json, {"create_null", "value_type"});

    pubnub_json_value_t* arr = s->value_create_array(s);
    assert_int_equal(s->array_reserve(s, arr, 4), PUBNUB_OK);
    assert_int_equal(s->array_append(s, arr, t), PUBNUB_OK);
    assert_int_equal(s->array_append(s, arr, i), PUBNUB_OK);
    assert_int_equal(s->array_size(arr), 2);
    assert_calls(
        json,
        {"create_array", "array_reserve", "array_append", "array_append", "array_size"});
    assert_int_equal(s->array_remove(s, arr, 0), PUBNUB_OK);
    assert_ptr_equal(s->array_get(arr, 0), i);
    assert_calls(json, {"array_remove", "array_get"});

    pubnub_json_value_t* obj = s->value_create_object(s);
    assert_int_equal(s->object_reserve(s, obj, 2), PUBNUB_OK);
    assert_int_equal(s->object_set(s, obj, "d", 1, d), PUBNUB_OK);
    assert_int_equal(s->object_set(s, obj, "s", 1, str), PUBNUB_OK);
    assert_int_equal(s->object_remove(s, obj, "d", 1), PUBNUB_OK);
    assert_int_equal(s->object_size(obj), 1);
    assert_ptr_equal(s->object_get(obj, "s", 1), str);
    assert_calls(json,
                 {"create_object",
                  "object_reserve",
                  "object_set",
                  "object_set",
                  "object_remove",
                  "object_size",
                  "object_get"});
    assert_int_equal(s->object_remove(s, obj, "missing", 7),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_calls(json, {"object_remove"});

    pubnub_json_value_t* view = s->value_create_string_view(s, "xyz", 3);
    assert_calls(json, {});
    assert_null(view); /* the base create_string_view: alias not available */

    s->value_destroy(s, raw);
    s->value_destroy(s, null_node);
    s->value_destroy(s, arr);
    s->value_destroy(s, obj);
    assert_int_equal(json.live.load(), 0);
    // NOLINTEND(clang-analyzer-cplusplus.NewDeleteLeaks)
}

/* Self-less accessors and iterators dispatch to the node's owner, whichever vtable is used. */
static void serialization_owner_wins_across_providers(void** state)
{
    (void)state;
    // NOLINTBEGIN(clang-analyzer-cplusplus.NewDeleteLeaks): see serialization_object_set_*.
    TestSerialization                    json_a;
    TestSerialization                    json_b;
    pubnub::detail::SerializationAdapter a;
    pubnub::detail::SerializationAdapter b;
    a.bind(json_a);
    b.bind(json_b);
    const char*          text = "{\"k\":1}";
    pubnub_json_value_t* root = a.c.parse(&a.c, bytes(text), std::strlen(text));
    json_a.take_calls();

    assert_int_equal(b.c.value_type(root), PUBNUB_JSON_OBJECT);
    assert_int_equal(b.c.object_size(root), 1);
    pubnub_json_iter_t iter;
    assert_int_equal(b.c.object_iter_init(root, &iter), 1);
    assert_int_equal(b.c.object_iter_next(&iter, nullptr, nullptr, nullptr), 1);
    assert_calls(
        json_a,
        {"value_type", "object_size", "object_iter_init", "object_iter_next"});
    assert_calls(json_b, {});

    /* Entries reached through B's own vtable refuse A's nodes and leave them untouched. */
    pubnub_json_value_t* child_b = b.c.value_create_int(&b.c, 2);
    json_b.take_calls();
    assert_int_equal(a.c.object_set(&a.c, root, "x", 1, child_b),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(b.c.object_set(&b.c, root, "x", 1, child_b),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    pubnub_json_value_t* arr_a = a.c.value_create_array(&a.c);
    assert_int_equal(a.c.array_append(&a.c, arr_a, child_b),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    std::uint8_t buf[8];
    std::size_t  out = 0;
    assert_int_equal(b.c.serialize(&b.c, root, buf, sizeof buf, &out),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    b.c.value_destroy(&b.c, root); /* not B's node: no call */
    json_a.take_calls();
    assert_calls(json_b, {});
    assert_int_equal(a.c.object_size(root), 1);
    assert_int_equal(json_b.live.load(), 1); /* child_b still owned by the caller */

    a.c.value_destroy(&a.c, arr_a);
    a.c.value_destroy(&a.c, root);
    b.c.value_destroy(&b.c, child_b);
    assert_int_equal(json_a.live.load(), 0);
    assert_int_equal(json_b.live.load(), 0);
    // NOLINTEND(clang-analyzer-cplusplus.NewDeleteLeaks)
}

/* A node from a C provider (the build default) is answered or refused, never dereferenced. */
static void serialization_rejects_foreign_c_nodes(void** state)
{
    (void)state;
    // NOLINTBEGIN(clang-analyzer-cplusplus.NewDeleteLeaks): see serialization_object_set_*.
    pubnub_config_t cfg   = pubnub_config_defaults();
    cfg.subscribe_key     = "demo";
    cfg.user_id           = "cpp-test-user";
    cfg.log_level         = PUBNUB_LOG_LEVEL_NONE;
    pubnub_context_t* ctx = pubnub_create(&cfg);
    assert_non_null(ctx);
    pubnub_serialization_provider_t* c_json = pubnub_serialization(ctx);
    assert_non_null(c_json->value_create_int);
    pubnub_json_value_t* foreign = c_json->value_create_int(c_json, 7);
    assert_non_null(foreign);

    TestSerialization                    json;
    pubnub::detail::SerializationAdapter a;
    a.bind(json);
    pubnub_json_value_t* obj = a.c.value_create_object(&a.c);
    json.take_calls();
    assert_int_equal(a.c.value_type(foreign), PUBNUB_JSON_NULL);
    int number = 0;
    assert_int_equal(a.c.value_as_int(foreign, &number),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(a.c.array_size(foreign), 0);
    assert_int_equal(a.c.object_set(&a.c, obj, "k", 1, foreign),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    a.c.value_destroy(&a.c, foreign);
    assert_calls(json, {});

    /* Still the C provider's node: it reads and frees it normally. */
    assert_int_equal(c_json->value_as_int(foreign, &number), PUBNUB_OK);
    assert_int_equal(number, 7);
    c_json->value_destroy(c_json, foreign);
    a.c.value_destroy(&a.c, obj);
    pubnub_destroy(ctx);
    // NOLINTEND(clang-analyzer-cplusplus.NewDeleteLeaks)
}

/* Without the create group, the SDK side reports a Json payload as unsupported. */
static void serialization_missing_capability_is_not_supported_end_to_end(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    TestSerialization* json = new TestSerialization(
        nullptr, TestSerialization::kAll & ~pubnub::Serialization::cap_create);
    Client                               client = make_client(json, &transport);
    const pubnub::detail::ProviderBlock* block =
        client.provider_block_for_testing();
    assert_non_null(block);
    assert_ptr_equal(client.serialization(), &block->serialization.c);
    assert_true(vtable_is_first(block->serialization));
    assert_null(block->serialization.c.value_create_object);
    assert_null(block->serialization.c.value_create_int);
    assert_non_null(block->serialization.c.object_set);

    Json value{
        {"a", 1}
    };
    pubnub::PublishOptions opts;
    opts.channel                       = "ch";
    opts.message_value                 = &value;
    Result<pubnub::PublishResult> sent = client.publish(opts).await();
    assert_false(sent.ok());
    assert_int_equal(sent.error().code(), PUBNUB_ERR_NOT_SUPPORTED);
    assert_int_equal(st.sends.load(), 0);
    /* Raw text still works: parse and read are present. */
    assert_true(publish_await(client, "1").ok());
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(serialization_serves_a_json_publish),
        cmocka_unit_test(serialization_slots_follow_capabilities),
        cmocka_unit_test(serialization_selfless_accessors_reach_the_owner),
        cmocka_unit_test(serialization_object_set_transfers_on_success_only),
#if PN_CPP_HAS_EXCEPTIONS
        cmocka_unit_test(serialization_throws_map_to_the_c_convention),
#endif
        cmocka_unit_test(serialization_each_slot_reaches_its_virtual),
        cmocka_unit_test(serialization_owner_wins_across_providers),
        cmocka_unit_test(serialization_rejects_foreign_c_nodes),
        cmocka_unit_test(serialization_missing_capability_is_not_supported_end_to_end),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
