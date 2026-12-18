/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "ks_test_runner.h"

#include "pubnub/client.h"

#if PUBNUB_ENABLE_DATA_SYNC

#include "pubnub/features/data_sync.h"
#include "pubnub/future.h"
#include "pubnub/providers/serialization.h"
#include "pubnub/response.h"

#include "sdkconfig.h"

#include <stdio.h>
#include <string.h>

/* Classes shared with the SDK end-to-end suites: GoE2ERel links a
 * GoE2EEntity (A) to a GoE2EStatus (B). Payload numbers are integers so
 * the responses parse without PUBNUB_CFG_JSON_DOUBLE. */
#define KS_DS_ENTITY_CLASS "GoE2EEntity"
#define KS_DS_STATUS_CLASS "GoE2EStatus"
#define KS_DS_REL_CLASS    "GoE2ERel"

#define KS_DS_ENTITY_PAYLOAD                                               \
    "{\"title\":\"KS Device\",\"category\":\"tools\",\"score\":10,"        \
    "\"active\":true,\"bornOn\":\"2020-01-15\","                           \
    "\"updatedTs\":\"2026-09-01T12:00:00Z\",\"notes\":\"not searchable\"," \
    "\"address\":{\"city\":\"Portland\"},\"email\":\"ks@example.com\","    \
    "\"secret\":\"s3cret\"}"
#define KS_DS_STATUS_PAYLOAD "{\"label\":\"KS Device\"}"
#define KS_DS_REL_PAYLOAD                                                    \
    "{\"role\":\"owner\",\"kind\":\"link\",\"weight\":2,\"confirmed\":true," \
    "\"startedOn\":\"2021-03-01\",\"linkedAt\":\"2026-09-01T12:00:00Z\","    \
    "\"comment\":\"not searchable\",\"meta\":{\"region\":\"west\"},"         \
    "\"reason\":\"because\",\"secret\":\"rel-secret\"}"

/* Memberships link users and channels of the global User and Channel
 * classes (or classes derived from them). */
#define KS_DS_USER_PAYLOAD    "{\"name\":\"KS Device\",\"type\":\"member\"}"
#define KS_DS_CHANNEL_PAYLOAD "{\"name\":\"KS Lobby\",\"type\":\"public\"}"

#define KS_DS_ID_LEN   48
#define KS_DS_ETAG_LEN 96

static void ks_ds_id(const ks_runner_t* runner, const char* suffix, char* out)
{
    snprintf(out, KS_DS_ID_LEN, "iot-ks-%s-ds-%s", runner->run_id, suffix);
}

static int ks_ds_copy(pubnub_string_view_t v, char* out, size_t cap)
{
    if (NULL == v.ptr || 0 == v.len || v.len >= cap) {
        return 0;
    }
    memcpy(out, v.ptr, v.len);
    out[v.len] = '\0';
    return 1;
}

static int ks_ds_payload_is(ks_runner_t*                    runner,
                            const struct pubnub_json_value* payload,
                            const char*                     key,
                            const char*                     expected)
{
    pubnub_serialization_provider_t* serial = pubnub_serialization(runner->ctx);
    const pubnub_json_value_t*       node;
    const char*                      str;
    size_t                           len = 0;

    if (NULL == serial || NULL == payload) {
        return 0;
    }
    node = serial->object_get(payload, key, strlen(key));
    str  = (NULL != node) ? serial->value_as_string(node, &len) : NULL;
    return NULL != str && len == strlen(expected)
        && 0 == memcmp(str, expected, len);
}

/** Create an entity and copy its etag into @p etag. Returns the status. */
static pubnub_res_t ks_ds_create_entity(ks_runner_t* runner,
                                        const char*  id,
                                        const char*  entity_class,
                                        const char*  payload,
                                        char*        etag,
                                        int*         http_status)
{
    pubnub_data_sync_create_entity_opts_t opts =
        PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT;
    pubnub_future_t fut;
    pubnub_res_t    rc;

    opts.id                   = id;
    opts.entity_class         = entity_class;
    opts.entity_class_version = 1;
    opts.entity_class_level   = PUBNUB_DATA_SYNC_CLASS_LEVEL_SUBKEY;
    opts.payload              = payload;

    fut = pubnub_data_sync_create_entity(runner->ctx, &opts);
    rc = ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    *http_status = pubnub_response_status_code(fut);
    if (PUBNUB_OK == rc && NULL != etag
        && !ks_ds_copy(pubnub_data_sync_create_entity_result(fut).etag,
                       etag,
                       KS_DS_ETAG_LEN)) {
        rc = PUBNUB_ERR_INVALID_ARGUMENT;
    }
    pubnub_future_release(fut);
    return rc;
}

/** Best-effort removal used on cleanup paths. */
static void ks_ds_remove_entity(ks_runner_t* runner, const char* id)
{
    pubnub_data_sync_remove_entity_opts_t opts =
        PUBNUB_DATA_SYNC_REMOVE_ENTITY_OPTS_INIT;
    pubnub_future_t fut;

    opts.id = id;
    fut     = pubnub_data_sync_remove_entity(runner->ctx, &opts);
    (void)ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    pubnub_future_release(fut);
}

/**
 * data_sync/entity_lifecycle: create, get, patch and remove an entity,
 * using each etag to guard the next write.
 */
static ks_result_t test_data_sync_entity_lifecycle(ks_runner_t* runner)
{
    pubnub_data_sync_get_entity_opts_t gopts = PUBNUB_DATA_SYNC_GET_ENTITY_OPTS_INIT;
    pubnub_data_sync_update_entity_opts_t uopts =
        PUBNUB_DATA_SYNC_UPDATE_ENTITY_OPTS_INIT;
    pubnub_data_sync_remove_entity_opts_t ropts =
        PUBNUB_DATA_SYNC_REMOVE_ENTITY_OPTS_INIT;
    pubnub_data_sync_patch_op_t op = {0};
    pubnub_data_sync_entity_t   e;
    pubnub_future_t             fut;
    pubnub_res_t                rc;
    char                        id[KS_DS_ID_LEN];
    char                        etag[KS_DS_ETAG_LEN];
    int                         status = 0;
    int                         ok;

    ks_ds_id(runner, "ent", id);
    rc = ks_ds_create_entity(
        runner, id, KS_DS_ENTITY_CLASS, KS_DS_ENTITY_PAYLOAD, etag, &status);
    if (PUBNUB_OK != rc) {
        KS_RETURN_FAIL(
            "create entity failed: %s (HTTP %d)", pubnub_res_str(rc), status);
    }

    gopts.id = id;
    fut      = pubnub_data_sync_get_entity(runner->ctx, &gopts);
    rc = ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    e  = pubnub_data_sync_get_entity_result(fut);
    ok = PUBNUB_OK == rc
      && ks_ds_payload_is(runner, e.payload, "title", "KS Device");
    pubnub_future_release(fut);
    if (!ok) {
        ks_ds_remove_entity(runner, id);
        KS_RETURN_FAIL("get entity failed or payload mismatch: %s",
                       pubnub_res_str(rc));
    }

    op.op                 = PUBNUB_DATA_SYNC_PATCH_REPLACE;
    op.path               = "/payload/title";
    op.value              = "\"KS Patched\"";
    uopts.id              = id;
    uopts.operations      = &op;
    uopts.operation_count = 1;
    uopts.if_match        = etag;
    fut                   = pubnub_data_sync_update_entity(runner->ctx, &uopts);
    rc = ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    status = pubnub_response_status_code(fut);
    e      = pubnub_data_sync_update_entity_result(fut);
    ok     = PUBNUB_OK == rc
      && ks_ds_payload_is(runner, e.payload, "title", "KS Patched")
      && ks_ds_copy(e.etag, etag, sizeof(etag));
    pubnub_future_release(fut);
    if (!ok) {
        ks_ds_remove_entity(runner, id);
        KS_RETURN_FAIL(
            "update entity failed: %s (HTTP %d)", pubnub_res_str(rc), status);
    }

    ropts.id       = id;
    ropts.if_match = etag;
    fut            = pubnub_data_sync_remove_entity(runner->ctx, &ropts);
    rc = ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    status = pubnub_response_status_code(fut);
    pubnub_future_release(fut);
    if (PUBNUB_OK != rc) {
        ks_ds_remove_entity(runner, id);
        KS_RETURN_FAIL(
            "remove entity failed: %s (HTTP %d)", pubnub_res_str(rc), status);
    }

    KS_RETURN_PASS();
}

/**
 * data_sync/entities_list: list one page of a class and verify the page
 * metadata and item accessors parse on the device.
 */
static ks_result_t test_data_sync_entities_list(ks_runner_t* runner)
{
    pubnub_data_sync_get_entities_opts_t opts =
        PUBNUB_DATA_SYNC_GET_ENTITIES_OPTS_INIT;
    pubnub_data_sync_page_t page;
    pubnub_future_t         fut;
    pubnub_res_t            rc;
    int                     status;
    int                     ok;

    opts.entity_class       = KS_DS_ENTITY_CLASS;
    opts.entity_class_level = PUBNUB_DATA_SYNC_CLASS_LEVEL_SUBKEY;
    opts.limit              = 1;
    opts.sort               = "createdAt:desc";

    fut = pubnub_data_sync_get_entities(runner->ctx, &opts);
    rc = ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    status = pubnub_response_status_code(fut);
    page   = pubnub_data_sync_get_entities_result(fut);
    ok     = PUBNUB_OK == rc && page.count <= 1U
      && (0U == page.count
          || 0U != pubnub_data_sync_get_entities_result_entity_at(fut, 0).id.len);
    pubnub_future_release(fut);
    if (!ok) {
        KS_RETURN_FAIL(
            "list entities failed: %s (HTTP %d)", pubnub_res_str(rc), status);
    }

    KS_RETURN_PASS();
}

/**
 * data_sync/relationship_lifecycle: link two entities, read the link
 * back, then remove the link and both entities.
 */
static ks_result_t test_data_sync_relationship_lifecycle(ks_runner_t* runner)
{
    pubnub_data_sync_create_relationship_opts_t copts =
        PUBNUB_DATA_SYNC_CREATE_RELATIONSHIP_OPTS_INIT;
    pubnub_data_sync_get_relationship_opts_t gopts =
        PUBNUB_DATA_SYNC_GET_RELATIONSHIP_OPTS_INIT;
    pubnub_data_sync_remove_relationship_opts_t ropts =
        PUBNUB_DATA_SYNC_REMOVE_RELATIONSHIP_OPTS_INIT;
    pubnub_data_sync_relationship_t r;
    pubnub_future_t                 fut;
    pubnub_res_t                    rc;
    char                            a_id[KS_DS_ID_LEN];
    char                            b_id[KS_DS_ID_LEN];
    char                            id[KS_DS_ID_LEN];
    int                             status = 0;
    int                             ok;

    ks_ds_id(runner, "rel-a", a_id);
    ks_ds_id(runner, "rel-b", b_id);
    ks_ds_id(runner, "rel", id);

    rc = ks_ds_create_entity(
        runner, a_id, KS_DS_ENTITY_CLASS, KS_DS_ENTITY_PAYLOAD, NULL, &status);
    if (PUBNUB_OK != rc) {
        KS_RETURN_FAIL(
            "create entity A failed: %s (HTTP %d)", pubnub_res_str(rc), status);
    }
    rc = ks_ds_create_entity(
        runner, b_id, KS_DS_STATUS_CLASS, KS_DS_STATUS_PAYLOAD, NULL, &status);
    if (PUBNUB_OK != rc) {
        ks_ds_remove_entity(runner, a_id);
        KS_RETURN_FAIL(
            "create entity B failed: %s (HTTP %d)", pubnub_res_str(rc), status);
    }

    copts.id                         = id;
    copts.entity_a_id                = a_id;
    copts.entity_b_id                = b_id;
    copts.relationship_class         = KS_DS_REL_CLASS;
    copts.relationship_class_version = 1;
    copts.payload                    = KS_DS_REL_PAYLOAD;
    fut = pubnub_data_sync_create_relationship(runner->ctx, &copts);
    rc = ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    status = pubnub_response_status_code(fut);
    pubnub_future_release(fut);
    if (PUBNUB_OK != rc) {
        ks_ds_remove_entity(runner, b_id);
        ks_ds_remove_entity(runner, a_id);
        KS_RETURN_FAIL("create relationship failed: %s (HTTP %d)",
                       pubnub_res_str(rc),
                       status);
    }

    gopts.id = id;
    fut      = pubnub_data_sync_get_relationship(runner->ctx, &gopts);
    rc = ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    r  = pubnub_data_sync_get_relationship_result(fut);
    ok = PUBNUB_OK == rc && r.entity_a_id.len == strlen(a_id)
      && 0 == memcmp(r.entity_a_id.ptr, a_id, r.entity_a_id.len)
      && ks_ds_payload_is(runner, r.payload, "role", "owner");
    pubnub_future_release(fut);

    ropts.id = id;
    fut      = pubnub_data_sync_remove_relationship(runner->ctx, &ropts);
    if (PUBNUB_OK
        != ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS)) {
        ok = 0;
    }
    pubnub_future_release(fut);
    ks_ds_remove_entity(runner, b_id);
    ks_ds_remove_entity(runner, a_id);

    if (!ok) {
        KS_RETURN_FAIL("relationship get/remove failed: %s", pubnub_res_str(rc));
    }

    KS_RETURN_PASS();
}

static int ks_ds_view_is(pubnub_string_view_t v, const char* expected)
{
    return v.len == strlen(expected) && 0 == memcmp(v.ptr, expected, v.len);
}

/** Best-effort user removal used on cleanup paths. */
static void ks_ds_remove_user(ks_runner_t* runner, const char* id)
{
    pubnub_data_sync_remove_user_opts_t opts =
        PUBNUB_DATA_SYNC_REMOVE_USER_OPTS_INIT;
    pubnub_future_t fut;

    opts.id = id;
    fut     = pubnub_data_sync_remove_user(runner->ctx, &opts);
    (void)ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    pubnub_future_release(fut);
}

/** Best-effort channel removal used on cleanup paths. */
static void ks_ds_remove_channel(ks_runner_t* runner, const char* id)
{
    pubnub_data_sync_remove_channel_opts_t opts =
        PUBNUB_DATA_SYNC_REMOVE_CHANNEL_OPTS_INIT;
    pubnub_future_t fut;

    opts.id = id;
    fut     = pubnub_data_sync_remove_channel(runner->ctx, &opts);
    (void)ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    pubnub_future_release(fut);
}

/**
 * data_sync/membership_lifecycle: link a global user to a global channel,
 * read the membership back, then remove it and both endpoints.
 */
static ks_result_t test_data_sync_membership_lifecycle(ks_runner_t* runner)
{
    pubnub_data_sync_create_user_opts_t uopts =
        PUBNUB_DATA_SYNC_CREATE_USER_OPTS_INIT;
    pubnub_data_sync_create_channel_opts_t chopts =
        PUBNUB_DATA_SYNC_CREATE_CHANNEL_OPTS_INIT;
    pubnub_data_sync_create_membership_opts_t mopts =
        PUBNUB_DATA_SYNC_CREATE_MEMBERSHIP_OPTS_INIT;
    pubnub_data_sync_get_membership_opts_t gopts =
        PUBNUB_DATA_SYNC_GET_MEMBERSHIP_OPTS_INIT;
    pubnub_data_sync_remove_membership_opts_t ropts =
        PUBNUB_DATA_SYNC_REMOVE_MEMBERSHIP_OPTS_INIT;
    pubnub_data_sync_membership_t m;
    pubnub_future_t               fut;
    pubnub_res_t                  rc;
    char                          user_id[KS_DS_ID_LEN];
    char                          channel_id[KS_DS_ID_LEN];
    char                          id[KS_DS_ID_LEN];
    int                           status;
    int                           ok;

    ks_ds_id(runner, "usr", user_id);
    ks_ds_id(runner, "chn", channel_id);
    ks_ds_id(runner, "mem", id);

    uopts.id                   = user_id;
    uopts.entity_class         = "User";
    uopts.entity_class_version = 1;
    uopts.entity_class_level   = PUBNUB_DATA_SYNC_CLASS_LEVEL_GLOBAL;
    uopts.payload              = KS_DS_USER_PAYLOAD;
    fut = pubnub_data_sync_create_user(runner->ctx, &uopts);
    rc = ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    status = pubnub_response_status_code(fut);
    pubnub_future_release(fut);
    if (PUBNUB_OK != rc) {
        KS_RETURN_FAIL("create user failed: %s (HTTP %d)", pubnub_res_str(rc), status);
    }

    chopts.id                   = channel_id;
    chopts.entity_class         = "Channel";
    chopts.entity_class_version = 1;
    chopts.entity_class_level   = PUBNUB_DATA_SYNC_CLASS_LEVEL_GLOBAL;
    chopts.payload              = KS_DS_CHANNEL_PAYLOAD;
    fut = pubnub_data_sync_create_channel(runner->ctx, &chopts);
    rc = ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    status = pubnub_response_status_code(fut);
    pubnub_future_release(fut);
    if (PUBNUB_OK != rc) {
        ks_ds_remove_user(runner, user_id);
        KS_RETURN_FAIL(
            "create channel failed: %s (HTTP %d)", pubnub_res_str(rc), status);
    }

    mopts.id                         = id;
    mopts.user_id                    = user_id;
    mopts.channel_id                 = channel_id;
    mopts.relationship_class_version = 1;
    mopts.status                     = "active";
    fut = pubnub_data_sync_create_membership(runner->ctx, &mopts);
    rc = ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    status = pubnub_response_status_code(fut);
    pubnub_future_release(fut);
    if (PUBNUB_OK != rc) {
        ks_ds_remove_channel(runner, channel_id);
        ks_ds_remove_user(runner, user_id);
        KS_RETURN_FAIL(
            "create membership failed: %s (HTTP %d)", pubnub_res_str(rc), status);
    }

    gopts.id = id;
    fut      = pubnub_data_sync_get_membership(runner->ctx, &gopts);
    rc = ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS);
    m  = pubnub_data_sync_get_membership_result(fut);
    ok = PUBNUB_OK == rc && ks_ds_view_is(m.user_id, user_id)
      && ks_ds_view_is(m.channel_id, channel_id)
      && ks_ds_view_is(m.relationship_class, "Membership");
    pubnub_future_release(fut);

    ropts.id = id;
    fut      = pubnub_data_sync_remove_membership(runner->ctx, &ropts);
    if (PUBNUB_OK
        != ks_pump_until_ready(runner->ctx, fut, CONFIG_PUBNUB_KS_TEST_TIMEOUT_MS)) {
        ok = 0;
    }
    pubnub_future_release(fut);
    ks_ds_remove_channel(runner, channel_id);
    ks_ds_remove_user(runner, user_id);

    if (!ok) {
        KS_RETURN_FAIL("membership get/remove failed: %s", pubnub_res_str(rc));
    }

    KS_RETURN_PASS();
}

/* clang-format off */
const ks_test_entry_t ks_data_sync_tests[] = {
    {"data_sync/entity_lifecycle",       test_data_sync_entity_lifecycle,       0},
    {"data_sync/entities_list",          test_data_sync_entities_list,          0},
    {"data_sync/relationship_lifecycle", test_data_sync_relationship_lifecycle, 0},
    {"data_sync/membership_lifecycle",   test_data_sync_membership_lifecycle,   0},
};
/* clang-format on */

const size_t ks_data_sync_test_count =
    sizeof(ks_data_sync_tests) / sizeof(ks_data_sync_tests[0]);

#else  /* !PUBNUB_ENABLE_DATA_SYNC */

/* One placeholder keeps the array complete; the zero count skips it. */
const ks_test_entry_t ks_data_sync_tests[1] = {
    {NULL, NULL, 0}
};
const size_t ks_data_sync_test_count = 0;

#endif /* PUBNUB_ENABLE_DATA_SYNC */
