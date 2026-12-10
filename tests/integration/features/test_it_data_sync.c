/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "pubnub/client.h"
#include "pubnub/error.h"
#include "pubnub/features/data_sync.h"
#include "pubnub/future.h"
#include "pubnub/providers/serialization.h"
#include "pubnub/response.h"

#include "core/pn_string.h"

#include "it_channel.h"
#include "it_env.h"
#include "it_wait.h"

/* Classes provisioned on the shared Data Sync test keyset (the Go SDK e2e
 * suite uses the same schemas). GoE2ERel links a GoE2EEntity (A) to a
 * GoE2EStatus (B); GoE2EEntity requires "title" and GoE2ERel "role". */
#define DS_ENTITY_CLASS "GoE2EEntity"
#define DS_STATUS_CLASS "GoE2EStatus"
#define DS_REL_CLASS    "GoE2ERel"

/* Lists are served by an index that trails writes; gets do not. */
#define DS_LIST_WAIT_MS 15000U
#define DS_LIST_POLL_MS 250U

#define DS_MAX_TRACKED 8
#define DS_ID_LEN      96
#define DS_ETAG_LEN    128
#define DS_BODY_LEN    768

typedef struct ds_state {
    /** Admin context: signs with the secret key, so no grants are needed. */
    pubnub_context_t* ctx;
    char              user_id[80];
    /** Unique per-test prefix for ids and searchable payload values. */
    char prefix[80];
    char entities[DS_MAX_TRACKED][DS_ID_LEN];
    int  entity_count;
    char rels[DS_MAX_TRACKED][DS_ID_LEN];
    int  rel_count;
} ds_state_t;

/* ---- Helpers ------------------------------------------------------------ */

static void track(char (*list)[DS_ID_LEN], int* count, const char* id)
{
    assert_true(*count < DS_MAX_TRACKED);
    pn_strlcpy(list[*count], id, DS_ID_LEN);
    ++*count;
}

static void make_id(const ds_state_t* s, const char* suffix, char* out)
{
    const int n = snprintf(out, DS_ID_LEN, "%s-%s", s->prefix, suffix);
    assert_true(n > 0 && n < DS_ID_LEN);
}

static void copy_view(pubnub_string_view_t v, char* out, size_t cap)
{
    assert_non_null(v.ptr);
    assert_true(v.len > 0 && v.len < cap);
    memcpy(out, v.ptr, v.len);
    out[v.len] = '\0';
}

static void assert_view_eq(const char* expected, pubnub_string_view_t v)
{
    assert_int_equal((int)strlen(expected), (int)v.len);
    assert_memory_equal(expected, v.ptr, v.len);
}

/** Assert the future failed with HTTP @p status. Releases @p fut. */
static void assert_server_status(pubnub_future_t fut, int status)
{
    assert_int_equal(PUBNUB_ERR_SERVER, (int)pubnub_await(fut));
    assert_int_equal(status, pubnub_response_status_code(fut));
    pubnub_future_release(fut);
}

static void assert_payload_string(const ds_state_t*               s,
                                  const struct pubnub_json_value* payload,
                                  const char*                     key,
                                  const char*                     expected)
{
    pubnub_serialization_provider_t* serial = pubnub_serialization(s->ctx);
    const pubnub_json_value_t*       node;
    const char*                      str;
    size_t                           len = 0;

    assert_non_null(payload);
    node = serial->object_get(payload, key, strlen(key));
    assert_non_null(node);
    str = serial->value_as_string(node, &len);
    assert_non_null(str);
    assert_int_equal((int)strlen(expected), (int)len);
    assert_memory_equal(expected, str, len);
}

static void assert_payload_int(const ds_state_t*               s,
                               const struct pubnub_json_value* payload,
                               const char*                     key,
                               int                             expected)
{
    pubnub_serialization_provider_t* serial = pubnub_serialization(s->ctx);
    const pubnub_json_value_t*       node;
    int                              value = 0;

    assert_non_null(payload);
    node = serial->object_get(payload, key, strlen(key));
    assert_non_null(node);
    assert_int_equal(PUBNUB_OK, (int)serial->value_as_int(node, &value));
    assert_int_equal(expected, value);
}

static void entity_payload(const ds_state_t* s, const char* title, int score, char* out)
{
    const int n =
        snprintf(out,
                 DS_BODY_LEN,
                 "{\"title\":\"%s-%s\",\"category\":\"tools\",\"score\":%d,"
                 "\"active\":true,\"bornOn\":\"2020-01-15\","
                 "\"updatedTs\":\"2026-09-01T12:00:00Z\","
                 "\"notes\":\"not searchable\","
                 "\"address\":{\"city\":\"Portland\"},"
                 "\"email\":\"alpha@example.com\",\"secret\":\"s3cret\"}",
                 s->prefix,
                 title,
                 score);
    assert_true(n > 0 && n < DS_BODY_LEN);
}

static void rel_payload(const char* role, char* out)
{
    const int n = snprintf(out,
                           DS_BODY_LEN,
                           "{\"role\":\"%s\",\"kind\":\"link\",\"weight\":1.5,"
                           "\"confirmed\":true,\"startedOn\":\"2021-03-01\","
                           "\"linkedAt\":\"2026-09-01T12:00:00Z\","
                           "\"comment\":\"not searchable\","
                           "\"meta\":{\"region\":\"west\"},"
                           "\"reason\":\"because\",\"secret\":\"rel-secret\"}",
                           role);
    assert_true(n > 0 && n < DS_BODY_LEN);
}

/** Create a GoE2EEntity and copy its etag into @p etag (may be NULL). */
static void
create_entity(ds_state_t* s, const char* id, const char* title, int score, char* etag)
{
    pubnub_data_sync_create_entity_opts_t opts =
        PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT;
    pubnub_data_sync_entity_t e;
    pubnub_future_t           fut;
    char                      payload[DS_BODY_LEN];

    entity_payload(s, title, score, payload);
    opts.id                   = id;
    opts.entity_class         = DS_ENTITY_CLASS;
    opts.entity_class_version = 1;
    opts.entity_class_level   = PUBNUB_DATA_SYNC_CLASS_LEVEL_SUBKEY;
    opts.status               = "active";
    opts.payload              = payload;

    fut = pubnub_data_sync_create_entity(s->ctx, &opts);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    track(s->entities, &s->entity_count, id);
    e = pubnub_data_sync_create_entity_result(fut);
    assert_view_eq(id, e.id);
    if (NULL != etag) {
        copy_view(e.etag, etag, DS_ETAG_LEN);
    }
    pubnub_future_release(fut);
}

static void create_status_entity(ds_state_t* s, const char* id)
{
    pubnub_data_sync_create_entity_opts_t opts =
        PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT;
    pubnub_future_t fut;
    char            payload[DS_BODY_LEN];

    snprintf(payload, sizeof(payload), "{\"label\":\"%s-label\"}", s->prefix);
    opts.id                   = id;
    opts.entity_class         = DS_STATUS_CLASS;
    opts.entity_class_version = 1;
    opts.entity_class_level   = PUBNUB_DATA_SYNC_CLASS_LEVEL_SUBKEY;
    opts.status               = "active";
    opts.payload              = payload;

    fut = pubnub_data_sync_create_entity(s->ctx, &opts);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    track(s->entities, &s->entity_count, id);
    pubnub_future_release(fut);
}

static void create_relationship(ds_state_t* s,
                                const char* id,
                                const char* a_id,
                                const char* b_id,
                                char*       etag)
{
    pubnub_data_sync_create_relationship_opts_t opts =
        PUBNUB_DATA_SYNC_CREATE_RELATIONSHIP_OPTS_INIT;
    pubnub_data_sync_relationship_t r;
    pubnub_future_t                 fut;
    char                            payload[DS_BODY_LEN];

    rel_payload("owner", payload);
    opts.id                         = id;
    opts.entity_a_id                = a_id;
    opts.entity_b_id                = b_id;
    opts.relationship_class         = DS_REL_CLASS;
    opts.relationship_class_version = 1;
    opts.status                     = "active";
    opts.payload                    = payload;

    fut = pubnub_data_sync_create_relationship(s->ctx, &opts);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    track(s->rels, &s->rel_count, id);
    r = pubnub_data_sync_create_relationship_result(fut);
    assert_view_eq(id, r.id);
    assert_view_eq(a_id, r.entity_a_id);
    assert_view_eq(b_id, r.entity_b_id);
    assert_view_eq(DS_REL_CLASS, r.relationship_class);
    assert_int_equal(1, (int)r.relationship_class_version);
    assert_view_eq("active", r.status);
    copy_view(r.etag, etag, DS_ETAG_LEN);
    pubnub_future_release(fut);
}

/* ---- Fixtures ----------------------------------------------------------- */

static int setup(void** state)
{
    const it_env_t* env = it_env_load();
    pubnub_config_t cfg;
    ds_state_t*     s;

    SKIP_IF_NO_DS_KEYS(env);
    s = calloc(1, sizeof(*s));
    if (NULL == s) {
        return -1;
    }
    pn_strlcpy(s->user_id, it_unique_name("ds-admin"), sizeof(s->user_id));
    pn_strlcpy(s->prefix, it_unique_name("ds"), sizeof(s->prefix));

    cfg                            = pubnub_config_defaults();
    cfg.publish_key                = env->ds_publish_key;
    cfg.subscribe_key              = env->ds_subscribe_key;
    cfg.secret_key                 = env->ds_secret_key;
    cfg.user_id                    = s->user_id;
    cfg.retry_configuration.policy = PUBNUB_RETRY_NONE;

    s->ctx = pubnub_create(&cfg);
    if (NULL == s->ctx) {
        free(s);
        return -1;
    }
    pubnub_set_log_level(s->ctx, PUBNUB_LOG_LEVEL_WARNING);
    *state = s;
    return 0;
}

/* Best-effort removal; resources removed by the test itself return 404. */
static int teardown(void** state)
{
    ds_state_t* s = *state;
    int         i;

    for (i = s->rel_count - 1; i >= 0; --i) {
        pubnub_data_sync_remove_relationship_opts_t o =
            PUBNUB_DATA_SYNC_REMOVE_RELATIONSHIP_OPTS_INIT;
        pubnub_future_t fut;
        o.id = s->rels[i];
        fut  = pubnub_data_sync_remove_relationship(s->ctx, &o);
        (void)pubnub_await(fut);
        pubnub_future_release(fut);
    }
    for (i = s->entity_count - 1; i >= 0; --i) {
        pubnub_data_sync_remove_entity_opts_t o =
            PUBNUB_DATA_SYNC_REMOVE_ENTITY_OPTS_INIT;
        pubnub_future_t fut;
        o.id = s->entities[i];
        fut  = pubnub_data_sync_remove_entity(s->ctx, &o);
        (void)pubnub_await(fut);
        pubnub_future_release(fut);
    }
    pubnub_destroy(s->ctx);
    free(s);
    return 0;
}

/* ---- Entities ----------------------------------------------------------- */

static void entity_lifecycle_round_trips(void** state)
{
    ds_state_t*                           s = *state;
    pubnub_data_sync_create_entity_opts_t copts =
        PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT;
    pubnub_data_sync_get_entity_opts_t gopts = PUBNUB_DATA_SYNC_GET_ENTITY_OPTS_INIT;
    pubnub_data_sync_set_entity_opts_t sopts = PUBNUB_DATA_SYNC_SET_ENTITY_OPTS_INIT;
    pubnub_data_sync_update_entity_opts_t uopts =
        PUBNUB_DATA_SYNC_UPDATE_ENTITY_OPTS_INIT;
    pubnub_data_sync_remove_entity_opts_t ropts =
        PUBNUB_DATA_SYNC_REMOVE_ENTITY_OPTS_INIT;
    pubnub_data_sync_patch_op_t ops[2];
    pubnub_data_sync_entity_t   e;
    pubnub_future_t             fut;
    char                        id[DS_ID_LEN];
    char                        payload[DS_BODY_LEN];
    char                        title[DS_ID_LEN + 16];
    char                        title_json[DS_ID_LEN + 16];
    char                        created_etag[DS_ETAG_LEN];
    char                        etag[DS_ETAG_LEN];

    make_id(s, "ent", id);
    print_message("entity: %s", id);

    entity_payload(s, "Alpha", 10, payload);
    copts.id                   = id;
    copts.entity_class         = DS_ENTITY_CLASS;
    copts.entity_class_version = 1;
    copts.entity_class_level   = PUBNUB_DATA_SYNC_CLASS_LEVEL_SUBKEY;
    copts.status               = "active";
    copts.payload              = payload;
    fut                        = pubnub_data_sync_create_entity(s->ctx, &copts);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    track(s->entities, &s->entity_count, id);
    assert_int_equal(201, pubnub_response_status_code(fut));
    e = pubnub_data_sync_create_entity_result(fut);
    assert_view_eq(id, e.id);
    assert_view_eq(DS_ENTITY_CLASS, e.entity_class);
    assert_int_equal(1, (int)e.entity_class_version);
    assert_view_eq("SubKey", e.entity_class_level);
    assert_view_eq("active", e.status);
    assert_true(e.created_at.len > 0);
    assert_true(e.updated_at.len > 0);
    copy_view(e.etag, created_etag, sizeof(created_etag));
    pubnub_future_release(fut);

    gopts.id = id;
    fut      = pubnub_data_sync_get_entity(s->ctx, &gopts);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    e = pubnub_data_sync_get_entity_result(fut);
    assert_view_eq(id, e.id);
    snprintf(title, sizeof(title), "%s-Alpha", s->prefix);
    assert_payload_string(s, e.payload, "title", title);
    assert_payload_int(s, e.payload, "score", 10);
    pubnub_future_release(fut);

    /* Full replace guarded by the create etag. */
    entity_payload(s, "Bravo", 20, payload);
    sopts.id                   = id;
    sopts.entity_class_version = 1;
    sopts.payload              = payload;
    sopts.if_match             = created_etag;
    fut                        = pubnub_data_sync_set_entity(s->ctx, &sopts);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    assert_int_equal(200, pubnub_response_status_code(fut));
    e = pubnub_data_sync_set_entity_result(fut);
    snprintf(title, sizeof(title), "%s-Bravo", s->prefix);
    assert_payload_string(s, e.payload, "title", title);
    assert_payload_int(s, e.payload, "score", 20);
    copy_view(e.etag, etag, sizeof(etag));
    assert_string_not_equal(created_etag, etag);
    pubnub_future_release(fut);

    /* The create etag is stale now. */
    assert_server_status(pubnub_data_sync_set_entity(s->ctx, &sopts), 412);

    /* Atomic patch: the TEST guards the REPLACE. */
    snprintf(title_json, sizeof(title_json), "\"%s\"", title);
    memset(ops, 0, sizeof(ops));
    ops[0].op             = PUBNUB_DATA_SYNC_PATCH_TEST;
    ops[0].path           = "/payload/title";
    ops[0].value          = title_json;
    ops[1].op             = PUBNUB_DATA_SYNC_PATCH_REPLACE;
    ops[1].path           = "/payload/score";
    ops[1].value          = "99";
    uopts.id              = id;
    uopts.operations      = ops;
    uopts.operation_count = 2;
    uopts.if_match        = etag;
    fut                   = pubnub_data_sync_update_entity(s->ctx, &uopts);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    e = pubnub_data_sync_update_entity_result(fut);
    assert_payload_int(s, e.payload, "score", 99);
    copy_view(e.etag, etag, sizeof(etag));
    pubnub_future_release(fut);

    ropts.id       = id;
    ropts.if_match = etag;
    fut            = pubnub_data_sync_remove_entity(s->ctx, &ropts);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    pubnub_future_release(fut);

    assert_server_status(pubnub_data_sync_get_entity(s->ctx, &gopts), 404);
}

static void entity_create_reports_conflicts_and_schema_errors(void** state)
{
    ds_state_t*                           s = *state;
    pubnub_data_sync_create_entity_opts_t opts =
        PUBNUB_DATA_SYNC_CREATE_ENTITY_OPTS_INIT;
    char id[DS_ID_LEN];
    char other[DS_ID_LEN];
    char payload[DS_BODY_LEN];

    make_id(s, "dup", id);
    create_entity(s, id, "Alpha", 10, NULL);

    entity_payload(s, "Alpha", 10, payload);
    opts.id                   = id;
    opts.entity_class         = DS_ENTITY_CLASS;
    opts.entity_class_version = 1;
    opts.payload              = payload;
    assert_server_status(pubnub_data_sync_create_entity(s->ctx, &opts), 409);

    /* "title" is required by the class schema. */
    make_id(s, "untitled", other);
    opts.id      = other;
    opts.payload = "{\"category\":\"tools\",\"score\":1}";
    assert_server_status(pubnub_data_sync_create_entity(s->ctx, &opts), 400);
}

typedef struct list_probe {
    ds_state_t* s;
    const char* filter;
    uint32_t    want;
} list_probe_t;

static int entities_visible(void* arg)
{
    const list_probe_t*                  p = (const list_probe_t*)arg;
    pubnub_data_sync_get_entities_opts_t opts =
        PUBNUB_DATA_SYNC_GET_ENTITIES_OPTS_INIT;
    pubnub_future_t fut;
    int             done;

    opts.entity_class       = DS_ENTITY_CLASS;
    opts.entity_class_level = PUBNUB_DATA_SYNC_CLASS_LEVEL_SUBKEY;
    opts.filter_fast        = p->filter;
    opts.limit              = 100;
    fut                     = pubnub_data_sync_get_entities(p->s->ctx, &opts);
    done                    = PUBNUB_OK == pubnub_await(fut)
        && p->want == pubnub_data_sync_get_entities_result(fut).count;
    pubnub_future_release(fut);
    return done;
}

static void entity_list_filters_sorts_and_paginates(void** state)
{
    static const char* const k_titles[] = {"Alpha", "Bravo", "Charlie"};
    ds_state_t*              s          = *state;
    char                     filter[DS_BODY_LEN];
    char                     cursor[512] = {0};
    list_probe_t             probe;
    uint32_t                 seen      = 0;
    uint32_t                 pages     = 0;
    int                      has_next  = 1;
    int                      last_seen = 0;
    size_t                   i;
    int                      n;

    n = snprintf(
        filter,
        sizeof(filter),
        "(title == \"%s-%s\" || title == \"%s-%s\" || title == \"%s-%s\")",
        s->prefix,
        k_titles[0],
        s->prefix,
        k_titles[1],
        s->prefix,
        k_titles[2]);
    assert_true(n > 0 && n < (int)sizeof(filter));

    for (i = 0; i < 3; ++i) {
        char id[DS_ID_LEN];
        char suffix[16];
        snprintf(suffix, sizeof(suffix), "list-%u", (unsigned)i);
        make_id(s, suffix, id);
        create_entity(s, id, k_titles[i], (int)(i + 1) * 10, NULL);
    }

    probe.s      = s;
    probe.filter = filter;
    probe.want   = 3;
    assert_true(pn_test_wait_until(
        entities_visible, &probe, DS_LIST_WAIT_MS, DS_LIST_POLL_MS));

    /* Forward-only pagination, two items per page, ascending score. */
    while (has_next) {
        pubnub_data_sync_get_entities_opts_t opts =
            PUBNUB_DATA_SYNC_GET_ENTITIES_OPTS_INIT;
        pubnub_data_sync_page_t page;
        pubnub_future_t         fut;
        uint32_t                k;

        assert_true(pages < 4);
        opts.entity_class       = DS_ENTITY_CLASS;
        opts.entity_class_level = PUBNUB_DATA_SYNC_CLASS_LEVEL_SUBKEY;
        opts.filter_fast        = filter;
        opts.sort               = "score";
        opts.limit              = 2;
        opts.cursor             = ('\0' != cursor[0]) ? cursor : NULL;
        fut                     = pubnub_data_sync_get_entities(s->ctx, &opts);
        assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
        page = pubnub_data_sync_get_entities_result(fut);
        assert_true(page.count <= 2);
        for (k = 0; k < page.count; ++k) {
            pubnub_data_sync_entity_t e =
                pubnub_data_sync_get_entities_result_entity_at(fut, k);
            pubnub_serialization_provider_t* serial = pubnub_serialization(s->ctx);
            const pubnub_json_value_t* node;
            int                        score = 0;
            assert_non_null(e.payload);
            node = serial->object_get(e.payload, "score", 5);
            assert_non_null(node);
            assert_int_equal(PUBNUB_OK, (int)serial->value_as_int(node, &score));
            assert_true(score > last_seen);
            last_seen = score;
            ++seen;
        }
        has_next = page.has_next;
        if (has_next) {
            copy_view(page.next_cursor, cursor, sizeof(cursor));
        }
        ++pages;
        pubnub_future_release(fut);
    }
    assert_int_equal(3, (int)seen);
    assert_true(pages >= 2);
}

/* ---- Relationships ------------------------------------------------------ */

static void relationship_lifecycle_round_trips(void** state)
{
    ds_state_t*                              s = *state;
    pubnub_data_sync_get_relationship_opts_t gopts =
        PUBNUB_DATA_SYNC_GET_RELATIONSHIP_OPTS_INIT;
    pubnub_data_sync_set_relationship_opts_t sopts =
        PUBNUB_DATA_SYNC_SET_RELATIONSHIP_OPTS_INIT;
    pubnub_data_sync_update_relationship_opts_t uopts =
        PUBNUB_DATA_SYNC_UPDATE_RELATIONSHIP_OPTS_INIT;
    pubnub_data_sync_remove_relationship_opts_t ropts =
        PUBNUB_DATA_SYNC_REMOVE_RELATIONSHIP_OPTS_INIT;
    pubnub_data_sync_patch_op_t     op;
    pubnub_data_sync_relationship_t r;
    pubnub_future_t                 fut;
    char                            a_id[DS_ID_LEN];
    char                            b_id[DS_ID_LEN];
    char                            id[DS_ID_LEN];
    char                            payload[DS_BODY_LEN];
    char                            created_etag[DS_ETAG_LEN];
    char                            etag[DS_ETAG_LEN];

    make_id(s, "rel-a", a_id);
    make_id(s, "rel-b", b_id);
    make_id(s, "rel", id);
    print_message("relationship: %s", id);
    create_entity(s, a_id, "Alpha", 10, NULL);
    create_status_entity(s, b_id);
    create_relationship(s, id, a_id, b_id, created_etag);

    gopts.id = id;
    fut      = pubnub_data_sync_get_relationship(s->ctx, &gopts);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    r = pubnub_data_sync_get_relationship_result(fut);
    assert_view_eq(id, r.id);
    assert_payload_string(s, r.payload, "role", "owner");
    pubnub_future_release(fut);

    rel_payload("editor", payload);
    sopts.id                         = id;
    sopts.relationship_class_version = 1;
    sopts.payload                    = payload;
    sopts.if_match                   = created_etag;
    fut = pubnub_data_sync_set_relationship(s->ctx, &sopts);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    r = pubnub_data_sync_set_relationship_result(fut);
    assert_payload_string(s, r.payload, "role", "editor");
    copy_view(r.etag, etag, sizeof(etag));
    assert_string_not_equal(created_etag, etag);
    pubnub_future_release(fut);

    assert_server_status(pubnub_data_sync_set_relationship(s->ctx, &sopts), 412);

    memset(&op, 0, sizeof(op));
    op.op                 = PUBNUB_DATA_SYNC_PATCH_REPLACE;
    op.path               = "/payload/role";
    op.value              = "\"reviewer\"";
    uopts.id              = id;
    uopts.operations      = &op;
    uopts.operation_count = 1;
    uopts.if_match        = etag;
    fut = pubnub_data_sync_update_relationship(s->ctx, &uopts);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    r = pubnub_data_sync_update_relationship_result(fut);
    assert_payload_string(s, r.payload, "role", "reviewer");
    copy_view(r.etag, etag, sizeof(etag));
    pubnub_future_release(fut);

    ropts.id       = id;
    ropts.if_match = etag;
    fut            = pubnub_data_sync_remove_relationship(s->ctx, &ropts);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    pubnub_future_release(fut);

    assert_server_status(pubnub_data_sync_get_relationship(s->ctx, &gopts), 404);
}

typedef struct rel_probe {
    ds_state_t* s;
    const char* entity_a_id;
    const char* expected_id;
} rel_probe_t;

static int relationship_listed(void* arg)
{
    const rel_probe_t*                        p = (const rel_probe_t*)arg;
    pubnub_data_sync_get_relationships_opts_t opts =
        PUBNUB_DATA_SYNC_GET_RELATIONSHIPS_OPTS_INIT;
    pubnub_future_t fut;
    int             done = 0;

    opts.relationship_class = DS_REL_CLASS;
    opts.entity_a_id        = p->entity_a_id;
    fut = pubnub_data_sync_get_relationships(p->s->ctx, &opts);
    if (PUBNUB_OK == pubnub_await(fut)
        && 1U == pubnub_data_sync_get_relationships_result(fut).count) {
        pubnub_data_sync_relationship_t r =
            pubnub_data_sync_get_relationships_result_relationship_at(fut, 0);
        done = r.id.len == strlen(p->expected_id)
            && 0 == memcmp(r.id.ptr, p->expected_id, r.id.len);
    }
    pubnub_future_release(fut);
    return done;
}

static void relationship_list_by_entity_and_cascade_on_remove(void** state)
{
    ds_state_t* s = *state;
    pubnub_data_sync_get_entity_opts_t geopt = PUBNUB_DATA_SYNC_GET_ENTITY_OPTS_INIT;
    pubnub_data_sync_remove_entity_opts_t ropts =
        PUBNUB_DATA_SYNC_REMOVE_ENTITY_OPTS_INIT;
    pubnub_data_sync_get_relationship_opts_t gopts =
        PUBNUB_DATA_SYNC_GET_RELATIONSHIP_OPTS_INIT;
    pubnub_future_t fut;
    rel_probe_t     probe;
    char            a_id[DS_ID_LEN];
    char            b_id[DS_ID_LEN];
    char            id[DS_ID_LEN];
    char            etag[DS_ETAG_LEN];

    make_id(s, "cas-a", a_id);
    make_id(s, "cas-b", b_id);
    make_id(s, "cas-rel", id);
    create_entity(s, a_id, "Alpha", 10, NULL);
    create_status_entity(s, b_id);
    create_relationship(s, id, a_id, b_id, etag);

    probe.s           = s;
    probe.entity_a_id = a_id;
    probe.expected_id = id;
    assert_true(pn_test_wait_until(
        relationship_listed, &probe, DS_LIST_WAIT_MS, DS_LIST_POLL_MS));

    /* Removing entity A removes the relationships that reference it. */
    geopt.id = a_id;
    fut      = pubnub_data_sync_get_entity(s->ctx, &geopt);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    copy_view(pubnub_data_sync_get_entity_result(fut).etag, etag, sizeof(etag));
    pubnub_future_release(fut);

    ropts.id       = a_id;
    ropts.if_match = etag;
    fut            = pubnub_data_sync_remove_entity(s->ctx, &ropts);
    assert_int_equal(PUBNUB_OK, (int)pubnub_await(fut));
    pubnub_future_release(fut);

    gopts.id = id;
    assert_server_status(pubnub_data_sync_get_relationship(s->ctx, &gopts), 404);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(entity_lifecycle_round_trips, setup, teardown),
        cmocka_unit_test_setup_teardown(
            entity_create_reports_conflicts_and_schema_errors, setup, teardown),
        cmocka_unit_test_setup_teardown(
            entity_list_filters_sorts_and_paginates, setup, teardown),
        cmocka_unit_test_setup_teardown(
            relationship_lifecycle_round_trips, setup, teardown),
        cmocka_unit_test_setup_teardown(
            relationship_list_by_entity_and_cascade_on_remove, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
