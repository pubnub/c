/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Counting mock serialization provider for tree-conversion tests. Every node it hands out is
 * counted; every node it destroys (including the children it owns) is counted, so a test checks
 * `outstanding() == 0` to prove the wrapper neither leaked nor double-freed.
 *
 * Failure injection (all counters are 1-based, 0 means "never fail"):
 *   fail_create_at  the Nth value_create_* call returns NULL
 *   fail_set_at     the Nth object_set call returns set_error and does not take the child
 *   fail_append_at  the Nth array_append call returns append_error and does not take the item
 *   with_raw        false leaves value_create_raw NULL in the vtable
 *
 * Includers must have pulled in pubnub.hpp, the standard headers and cmocka.h, in that order.
 */

#ifndef PUBNUB_TESTS_CPP_MOCK_SERIAL_HPP
#define PUBNUB_TESTS_CPP_MOCK_SERIAL_HPP

#include <cstdint>
#include <string>
#include <vector>

struct MockNode {
    pubnub_json_type_t       type;
    int                      int_value;
    std::string              text;
    std::vector<MockNode*>   children;
    std::vector<std::string> keys;
};

struct MockSerial {
    // The vtable must stay the first member: the C trampolines get `self` back as MockSerial*.
    pubnub_serialization_provider_t vtable;

    int                    creates;
    int                    destroys;
    int                    create_calls;
    int                    set_calls;
    int                    append_calls;
    int                    fail_create_at;
    int                    fail_set_at;
    int                    fail_append_at;
    pubnub_res_t           set_error;
    pubnub_res_t           append_error;
    std::vector<MockNode*> live;

    int outstanding() const
    {
        return creates - destroys;
    }
};

static inline MockSerial* mock_of(pubnub_serialization_provider_t* self)
{
    return reinterpret_cast<MockSerial*>(self);
}

static pubnub_json_value_t* mock_make(pubnub_serialization_provider_t* self,
                                      pubnub_json_type_t               type,
                                      int         int_value,
                                      const char* text,
                                      std::size_t len)
{
    MockSerial* m = mock_of(self);
    ++m->create_calls;
    if (m->fail_create_at != 0 && m->create_calls == m->fail_create_at) {
        return nullptr;
    }
    MockNode* node  = new MockNode();
    node->type      = type;
    node->int_value = int_value;
    if (text != nullptr) {
        node->text.assign(text, len);
    }
    ++m->creates;
    return reinterpret_cast<pubnub_json_value_t*>(node);
}

static void mock_destroy_node(MockSerial* m, MockNode* node)
{
    for (MockNode* child : node->children) {
        mock_destroy_node(m, child);
    }
    ++m->destroys;
    delete node;
}

static void mock_value_destroy(pubnub_serialization_provider_t* self,
                               pubnub_json_value_t*             value)
{
    if (value != nullptr) {
        mock_destroy_node(mock_of(self), reinterpret_cast<MockNode*>(value));
    }
}

static pubnub_json_value_t* mock_create_object(pubnub_serialization_provider_t* self)
{
    return mock_make(self, PUBNUB_JSON_OBJECT, 0, nullptr, 0);
}

static pubnub_json_value_t* mock_create_array(pubnub_serialization_provider_t* self)
{
    return mock_make(self, PUBNUB_JSON_ARRAY, 0, nullptr, 0);
}

static pubnub_json_value_t* mock_create_null(pubnub_serialization_provider_t* self)
{
    return mock_make(self, PUBNUB_JSON_NULL, 0, nullptr, 0);
}

static pubnub_json_value_t* mock_create_bool(pubnub_serialization_provider_t* self,
                                             int truthy)
{
    return mock_make(self, PUBNUB_JSON_BOOL, truthy, nullptr, 0);
}

static pubnub_json_value_t* mock_create_int(pubnub_serialization_provider_t* self,
                                            int v)
{
    return mock_make(self, PUBNUB_JSON_INT, v, nullptr, 0);
}

static pubnub_json_value_t* mock_create_double(pubnub_serialization_provider_t* self,
                                               double)
{
    return mock_make(self, PUBNUB_JSON_DOUBLE, 0, nullptr, 0);
}

static pubnub_json_value_t* mock_create_string(pubnub_serialization_provider_t* self,
                                               const char* str,
                                               std::size_t len)
{
    return mock_make(self, PUBNUB_JSON_STRING, 0, str, len);
}

static pubnub_json_value_t* mock_create_raw(pubnub_serialization_provider_t* self,
                                            const std::uint8_t* bytes,
                                            std::size_t         len)
{
    return mock_make(
        self, PUBNUB_JSON_RAW, 0, reinterpret_cast<const char*>(bytes), len);
}

static pubnub_res_t mock_object_set(pubnub_serialization_provider_t* self,
                                    pubnub_json_value_t*             obj,
                                    const char*                      key,
                                    std::size_t                      key_len,
                                    pubnub_json_value_t*             child)
{
    MockSerial* m = mock_of(self);
    ++m->set_calls;
    if (m->fail_set_at != 0 && m->set_calls == m->fail_set_at) {
        return m->set_error;
    }
    MockNode* parent = reinterpret_cast<MockNode*>(obj);
    parent->keys.push_back(std::string(key, key_len));
    parent->children.push_back(reinterpret_cast<MockNode*>(child));
    return PUBNUB_OK;
}

static pubnub_res_t mock_array_append(pubnub_serialization_provider_t* self,
                                      pubnub_json_value_t*             arr,
                                      pubnub_json_value_t*             item)
{
    MockSerial* m = mock_of(self);
    ++m->append_calls;
    if (m->fail_append_at != 0 && m->append_calls == m->fail_append_at) {
        return m->append_error;
    }
    reinterpret_cast<MockNode*>(arr)->children.push_back(
        reinterpret_cast<MockNode*>(item));
    return PUBNUB_OK;
}

static void mock_serial_init(MockSerial* m, bool with_raw)
{
    *m              = MockSerial();
    m->set_error    = PUBNUB_ERR_LIMIT_REACHED;
    m->append_error = PUBNUB_ERR_LIMIT_REACHED;

    pubnub_serialization_provider_t* v = &m->vtable;
    v->value_destroy                   = mock_value_destroy;
    v->value_create_object             = mock_create_object;
    v->value_create_array              = mock_create_array;
    v->value_create_null               = mock_create_null;
    v->value_create_bool               = mock_create_bool;
    v->value_create_int                = mock_create_int;
    v->value_create_double             = mock_create_double;
    v->value_create_string             = mock_create_string;
    v->value_create_raw                = with_raw ? mock_create_raw : nullptr;
    v->object_set                      = mock_object_set;
    v->array_append                    = mock_array_append;
}

#endif /* PUBNUB_TESTS_CPP_MOCK_SERIAL_HPP */
