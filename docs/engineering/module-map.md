# Module map

Where each feature lives, which toggle compiles it, and which tests cover it. Paths were collected
from the tree; verify with `ls` before relying on a row. `UNVERIFIED` means not checked. Read the
row for the area you touch, then the linked rule or reference. Profile and lane details:
[coverage](../../tools/harness/docs/coverage.md).

## Features

All feature code is under `src/features/<feature>/` with tests under `tests/features/<feature>/`.
Toggles are `PUBNUB_ENABLE_*`, always 0 or 1 (never test definedness; see
[conditional compilation](02-conditional-compilation.md)).

| Feature         | Key sources                                                      | Toggle                                               |
| --------------- | ---------------------------------------------------------------- | ---------------------------------------------------- |
| Publish         | `publish_api.c`, `publish_wire.c`                                | `PUBNUB_ENABLE_PUBLISH`                              |
| Signal          | `signal_api.c`, `signal_wire.c`                                  | `PUBNUB_ENABLE_SIGNAL`                               |
| Subscribe       | `subscribe_{api,manager,state,wire,effects,event_queue}.c`       | `PUBNUB_ENABLE_SUBSCRIBE`                            |
| Presence        | `presence_{api,state,effects,event_queue}.c`, `presence_wire*.c` | `PUBNUB_ENABLE_PRESENCE`                             |
| History, counts | `history_api.c`, `history_wire_{fetch,counts}.c`                 | `PUBNUB_ENABLE_HISTORY`                              |
| App Context     | `app_context_api_*.c`, `app_context_wire_*.c`                    | `PUBNUB_ENABLE_APP_CONTEXT`                          |
| Channel groups  | `channel_groups_api.c`, `channel_groups_wire*.c`                 | `PUBNUB_ENABLE_CHANNEL_GROUPS`                       |
| Push            | `push_api.c`, `push_*_wire.c`                                    | `PUBNUB_ENABLE_PUSH_NOTIFICATIONS`                   |
| Access Manager  | `access_{api,token,wire}.c`, `pn_cbor.c`                         | `PUBNUB_ENABLE_PAM`                                  |
| Message actions | `message_actions_api.c`                                          | `PUBNUB_ENABLE_MESSAGE_ACTIONS`                      |
| Files           | `files_{api,send,wire,upload}.c`                                 | `PUBNUB_ENABLE_FILES` (+ `PUBNUB_ENABLE_FILESYSTEM`) |
| Time            | `time_api.c`, `time_wire.c`                                      | `PUBNUB_ENABLE_TIME`                                 |
| Crypto          | `crypto_api.c`, `crypto_header.c`, `src/core/pn_crypto_module.c` | `PUBNUB_ENABLE_CRYPTO`                               |

## Core and providers

| Area                 | Key sources                                                                                             | Gate                                                                |
| -------------------- | ------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| Context, lifecycle   | `src/core/{client,future,error,config,clear_value,pn_feature_registry}.c`                               | `PUBNUB_CFG_NO_HEAP` gates `pubnub_create`/`destroy`                |
| Request pipeline     | `src/core/runtime/{pipeline,request,request_pool,pending_queue}.c`, `timer*.c`, `middleware/`           | `PUBNUB_CFG_PIPELINE_MAX_MIDDLEWARES`                               |
| Retry                | `src/core/runtime/middleware/retry_middleware_internal.h`                                               | `PUBNUB_ENABLE_RETRY`                                               |
| Error classification | `src/core/{error,service_error}.c`                                                                      | always on                                                           |
| JSON helpers         | `src/core/json_helpers.c`                                                                               | `PUBNUB_CFG_JSON_HELPERS`                                           |
| Curl transport       | `src/providers/transport/curl/transport_curl.c`                                                         | `PUBNUB_PROVIDER_TRANSPORT=curl`                                    |
| Socket transport     | `src/providers/transport/socket/{transport_socket,connection_fsm,http_builder,http_parser,keepalive}.c` | `PUBNUB_PROVIDER_TRANSPORT=socket`                                  |
| Socket DNS           | `.../socket/dns/{dns_resolver,dns_codec}.c`                                                             | `PUBNUB_ENABLE_CUSTOM_DNS`                                          |
| TLS, root certs      | `.../socket/tls/tls_{openssl,mbedtls,none}.c`, `tls/certs/certs_*.c`                                    | `PUBNUB_ENABLE_SECURE_TRANSPORT`; see [TLS](tls-ca-certificates.md) |
| Allocator            | `src/providers/allocator/{arena,stdlib}/`                                                               | `PUBNUB_PROVIDER_ALLOCATOR`                                         |
| Serialization        | `src/providers/serialization/{cjson,jsmn}/`                                                             | `PUBNUB_PROVIDER_SERIALIZATION`                                     |
| Crypto provider      | `src/providers/crypto/{mbedtls,openssl}/`                                                               | `PUBNUB_PROVIDER_CRYPTO`                                            |
| C++ wrapper          | `include/pubnub/cpp/`, `src/cpp/`; tests `tests/cpp/` (`cpp*` profiles)                                 | `PUBNUB_ENABLE_CPP_WRAPPER`; see [wrapper map](cpp-wrapper.md)      |
| Zephyr, ESP-IDF      | `cmake/zephyr/`, `cmake/PubnubESP.cmake`, `socket/platform/*_socket_ops.c`                              | platform provider                                                   |

## Invariants easy to break

Verified from source unless marked inference.

- `PUBNUB_CLEAR_VALUE` is a marker pointer (`include/pubnub/types.h`); `PN_IS_CLEAR_VALUE`
  (`src/core/clear_value_internal.h`) compares pointer identity, so a string-equal copy is not a
  clear.
- `PUBNUB_CFG_HTTP_MAX_QUERY_PARAMS` sizes one fixed per-request array of query parameters. Feature
  parameters and middleware parameters (up to 5 per request) share it, so a request needs its
  feature count plus 5 slots. The limit applies to a single REST call, not to all calls. A request
  that exceeds it fails with `PUBNUB_ERR_BUFFER_TOO_SMALL`. Raise it in the build when a feature
  needs more: history needs 13 (`cmake/features.cmake` raises a smaller profile value to 13);
  set_state needs 7, or 8 with the heartbeat parameter. Presence has no floor yet; profile defaults
  (10 to 12) cover it.
- `PUBNUB_CFG_MAX_REDIRECTS` must stay at least 1 when files are enabled in the embedded profile
  (`cmake/profiles.cmake`).
- Embedded profile with `ARENA_POOL_OWNER=user` and crypto on needs a caller-provided allocator
  (`cmake/profiles.cmake`).
- `PUBNUB_CFG_CRYPTO_MAX_FALLBACK_CRYPTORS` must be at least 2: the built-in modules carry the
  legacy or AES-CBC cryptor plus AES-GCM (`src/core/pn_crypto_module.h`).
- The `cjson` serialization provider requires the `stdlib` allocator (`cmake/providers.cmake`).
- Feature tick and cleanup run through `src/core/pn_feature_registry.c`; a new feature registers
  there. Lock order, cancel versus complete and free paths in `pipeline.c` and `future.c`: not
  documented here (UNVERIFIED); read the code and [concurrency](01-concurrency-and-locks.md).

- A multi-step operation (send_file) sets `multi_step` on its slot (`files_api.c`). Intermediate
  completions publish neither the readiness gate (`request.c`, `pn_request_abort`) nor the
  `pubnub_async` callback; the final step does both under the context lock through
  `pn_request_finish_multi_step` (`future.c`). `pubnub_async` keeps such a slot's `on_complete`. The
  continuation re-arms and dispatches the slot under the pool lock (`files_send.c`
  `pn_file_dispatch_step`), and the final slot state is written under it (`pn_request_settle`,
  `client.c` delivery loop). A cancel that meets a step boundary stays in `cancel_requested` until a
  step is in flight again or the slot is terminal.
- `pubnub_await` from the background thread (`thread_is_current`) or, in cooperative builds, from
  inside any tick (`tick_depth`) returns `PUBNUB_ERR_INVALID_ARGUMENT` for a pending future.
  `tick_depth` and `bg_start_pending` live in `client.c` padding (static assertions pin that);
  `pn_bg_thread_start` called while `tick_depth` is non-zero (another thread pumping, or a callback
  of this pump) records the request and returns OK, and the tick that brings the depth to zero
  starts the thread. Callers ignore the result, so a refused start would be lost. Teardown clears
  the request. `pn_process_tick_collect_deferred` takes a completing slot only with a terminal state
  (its generation clause is defensive).

## Build boundaries

| Configuration                    | Compiles                                                                   | Excludes or notes                                                       |
| -------------------------------- | -------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| bare configure                   | publish, subscribe, retry, secure transport                                | other features off; no provider default (platform provider is required) |
| `PUBNUB_PROFILE=full`            | all features; curl, cJSON, OpenSSL, stdlib allocator, POSIX platform       | thread safety on                                                        |
| `PUBNUB_PROFILE=minimal`         | publish, subscribe, retry, secure transport, compression, IPv6, proxy      | presence, history, PAM and the rest off                                 |
| `PUBNUB_PROFILE=embedded`        | publish, subscribe, retry, secure transport; socket, jsmn, arena, FreeRTOS | `NO_HEAP=1`; compression, proxy, IPv6 off; host build is not RTOS proof |
| preset `dev`                     | many features, curl/OpenSSL/cJSON, ASan and UBSan, Debug, tests            | has ctest preset                                                        |
| preset `ci-lint`                 | profile full with socket transport, tests                                  |                                                                         |
| `PUBNUB_BUILD_TESTS`             | `tests/core`, `tests/features`, `tests/providers`                          |                                                                         |
| `PUBNUB_BUILD_FUZZ_TESTS`        | `tests/fuzz`                                                               |                                                                         |
| `PUBNUB_BUILD_INTEGRATION_TESTS` | `tests/integration` (live services, keys)                                  |                                                                         |
| `PUBNUB_BUILD_CROSS_SDK_TESTS`   | `tests/cross_sdk` (needs integration tests on, Node.js, keys)              | ctest label `cross_sdk`                                                 |

Source of truth: `cmake/profiles.cmake`, `cmake/features.cmake`, `cmake/providers.cmake`,
`CMakePresets.json`. A passing host configuration does not prove another provider combination.

## Tests

Unit tests are cmocka executables named `*_units.c`, registered in the nearest `CMakeLists.txt`.
Test-writing rules (owner: docs/engineering/20-api-security-reliability-quality-rules.md § Test
organization and infrastructure).

| Area                  | Tests                                                                                                 |
| --------------------- | ----------------------------------------------------------------------------------------------------- |
| Core                  | `tests/core/` (pipeline, timers, middleware, futures, client, error mapping)                          |
| Each feature          | `tests/features/<feature>/`                                                                           |
| Transports            | `tests/providers/transport/` (curl) and `.../socket/` (parser, builder, keepalive, DNS, IPv6)         |
| Allocator             | `tests/providers/allocator/` (arena, OOM injection)                                                   |
| Crypto, serialization | `tests/providers/crypto/`, `tests/providers/serialization/`                                           |
| CA bundle             | ctest `ca_bundle_pubnub_roots` via `tests/scripts/check_ca_bundle.sh`                                 |
| Integration           | `tests/integration/` (live; ask first)                                                                |
| Cross-SDK             | `tests/cross_sdk/` (live; ask first; CI job `cross-sdk` in `heavy-lanes.yml`; no local harness route) |
| Device                | `tests/iot_kitchensink/` (ESP-IDF; hardware)                                                          |
