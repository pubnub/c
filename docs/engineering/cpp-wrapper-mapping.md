# C++ wrapper mapping manifest

Wrapper rules: [cpp-wrapper.md](cpp-wrapper.md).

Every `PUBNUB_API` declaration in `include/pubnub/**` and every provider vtable field appears
exactly once: in the first column of a mapping table below or in "Not wrapped". `check cpp-drift`
reads that first column; keep the `C symbol` and `C vtable field` header names.

## Conventions

- `Client` is the move-only owner of `pubnub_context_t*`. Every child type (`Future<T>`, `Entity`,
  `Subscription`, `SubscriptionSet`, `Listener`) must be destroyed before its `Client` (owner:
  docs/engineering/cpp-wrapper.md § Decisions).
- `Future<T>` consumes itself in `await() &&` or `then(F) &&`. The C `*_result` and `*_result_*_at`
  accessors are not separate calls: they are applied inside `await`/`then`, which copy all data into
  the owning result type `T` before `pubnub_future_release`. Rows for those accessors name the
  member of `T` that exposes the data. `T` never holds views into a released slot.
- `StringView` is a wrapper-defined non-owning `(const char*, size_t)` view (C++11 has no
  `std::string_view`). `Result<X>` carries a value or an `Error` and never throws.
- Option structs mirror every `pubnub_*_opts_t` with the same zero defaults; string fields are
  non-owning views valid for the duration of the call (the C side deep-copies what it keeps).
- Result accessors that reach a sub-object (`channel(size_t)`, `occupants()`, ...) have two
  ref-qualified forms: a const reference into the result on an lvalue, the element by value on an
  rvalue, so `take().channel(0)` cannot dangle and the common path copies nothing.
- Local validation mirrors the C checks only; anything else is reported by the C call. A result
  class is empty when C has no result accessor.
- Ownership column legend: **owned** (caller owns, RAII type releases), **borrowed-ctx** (valid
  while the context lives or until the next mutating call named), **borrowed-cb** (valid only inside
  the callback or event accessor scope, never stored), **copied** (copied into an owning type by the
  wrapper), **transfer** (ownership moves into the SDK; the wrapper releases its handle on success),
  **none**.

## Client and lifecycle (`client.h`)

Creation and destruction need heap (`!PUBNUB_CFG_NO_HEAP`), which the wrapper requires (owner:
docs/engineering/cpp-wrapper.md § Decisions).

| C symbol                     | C++ method                                        | Ownership / lifetime                                                                          |
| ---------------------------- | ------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `pubnub_config_defaults`     | `Config::Config()` (defaults)                     | none; zero-default value type                                                                 |
| `pubnub_create`              | `Client::create(Config)` (consumes the config)    | owned; config strings deep-copied; raw providers borrowed; C++ providers kept by the `Client` |
| `pubnub_destroy`             | `Client::~Client()`                               | releases context; cancels outstanding futures                                                 |
| `pubnub_get_user_id`         | `Client::get_user_id()`                           | borrowed-ctx: valid until `set_user_id` or destroy                                            |
| `pubnub_get_auth_token`      | `Client::get_auth_token()`                        | borrowed-ctx: valid until `set_auth_token` or destroy                                         |
| `pubnub_set_auth_token`      | `Client::set_auth_token(StringView)`              | deep-copied by the SDK                                                                        |
| `pubnub_set_user_id`         | `Client::set_user_id(StringView)`                 | deep-copied by the SDK                                                                        |
| `pubnub_set_log_level`       | `Client::set_log_level(LogLevel)`                 | none                                                                                          |
| `pubnub_set_origin`          | `Client::set_origin(StringView)`                  | deep-copied by the SDK                                                                        |
| `pubnub_get_origin`          | `Client::get_origin()`                            | borrowed-ctx: valid until `set_origin` or destroy                                             |
| `pubnub_serialization`       | `Client::serialization()` (public, interop)       | borrowed-ctx: used by `Json`/`JsonView` for conversions                                       |
| `pubnub_set_dns_servers`     | `Client::set_dns_servers(StringView, StringView)` | strings copied by the SDK or transport                                                        |
| `pubnub_set_tls_ca_bundle`   | `Client::set_tls_ca_bundle(StringView)`           | PEM copied by the transport                                                                   |
| `pubnub_set_tls_skip_verify` | `Client::set_tls_skip_verify(bool)`               | none                                                                                          |

## Capabilities (`capabilities.h`)

| C symbol             | C++ method                     | Ownership / lifetime |
| -------------------- | ------------------------------ | -------------------- |
| `pubnub_has_feature` | `Client::has_feature(Feature)` | none                 |

## Errors, version and shared types (`error.h`, `version.h`, `types.h`)

| C symbol                    | C++ method                            | Ownership / lifetime                                                 |
| --------------------------- | ------------------------------------- | -------------------------------------------------------------------- |
| `pubnub_res_str`            | `pubnub::res_str(Res)` (free)         | static storage, never freed                                          |
| `pubnub_sdk_version`        | `pubnub::sdk_version()` (free)        | static storage, never freed                                          |
| `pubnub_clear_value_marker` | `pubnub::clear_value_marker()` (free) | static storage; App Context field-clear sentinel compared by address |

## Futures (`future.h`)

| C symbol                 | C++ method              | Ownership / lifetime                                                                                                             |
| ------------------------ | ----------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `pubnub_future_is_ready` | `Future<T>::is_ready()` | none                                                                                                                             |
| `pubnub_future_status`   | `Future<T>::status()`   | none                                                                                                                             |
| `pubnub_future_release`  | `Future<T>::~Future()`  | owned: exactly-once release, including failed futures                                                                            |
| `pubnub_await`           | `Future<T>::await() &&` | consumes the future; copies into `T`, then releases; inside a `then()` completion: `PUBNUB_ERR_INVALID_ARGUMENT`                 |
| `pubnub_async`           | `Future<T>::then(F) &&` | consumes the future; wrapper owns callable until the single C callback; may run with `PUBNUB_ERR_CANCELLED` and no readable data |
| `pubnub_future_cancel`   | `Future<T>::cancel()`   | none; slot still released on destruction                                                                                         |

`await()` is refused on any thread while it runs a wrapper completion (a `then()` callable, an
inline completion or a teardown completion), because the transaction timeout runs on the SDK thread
that `await()` would block. A raw C `pubnub_async` callback is not guarded.

## Responses and service errors (`response.h`, `service_error.h`)

Accessors on `Future<T>`-derived results are copied into `Error` / `ResponseInfo` at completion.

| C symbol                             | C++ method                         | Ownership / lifetime                            |
| ------------------------------------ | ---------------------------------- | ----------------------------------------------- |
| `pubnub_response_status_code`        | `ResponseInfo::status_code()`      | copied                                          |
| `pubnub_response_body`               | `ResponseInfo::body()`             | copied (C view valid only until future release) |
| `pubnub_response_error_message`      | `ResponseInfo::error_message()`    | copied (C view valid only until future release) |
| `pubnub_response_service_error`      | `Error::service_error()`           | copied                                          |
| `pubnub_service_error_detail_count`  | `ServiceError::detail_count()`     | copied                                          |
| `pubnub_service_error_detail_at`     | `ServiceError::detail_at(size_t)`  | copied                                          |
| `pubnub_service_error_channel_count` | `ServiceError::channel_count()`    | copied                                          |
| `pubnub_service_error_channel_at`    | `ServiceError::channel_at(size_t)` | copied (C view valid only until future release) |

## Logging (`log.h`)

`log_text_formatted` is gated by `PUBNUB_CFG_MAX_LOG_MESSAGE_SIZE > 0`.

| C symbol                   | C++ method                                                  | Ownership / lifetime                                                                                  |
| -------------------------- | ----------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `pubnub_log_text`          | `Client::log_text(LogLevel, StringView)`                    | message copied by the logger path                                                                     |
| `pubnub_log_object`        | `Client::log_object(LogLevel, StringView, const LogValue&)` | value converted to a temporary `pubnub_log_value_t`; not retained                                     |
| `pubnub_log_error`         | `Client::log_error(int, StringView, const LogValue*)`       | details optional; not retained                                                                        |
| `pubnub_logger_add`        | `Client::logger_add(std::shared_ptr<Logger>)`               | provider borrowed by the SDK; `Client` keeps the shared_ptr and adapter alive until remove or destroy |
| `pubnub_logger_remove`     | `Client::logger_remove(const Logger&)`                      | adapter storage freed after `pubnub_destroy` or after removal                                         |
| `pubnub_logger_remove_all` | `Client::logger_remove_all()`                               | as above                                                                                              |
| `pubnub_logger_log_level`  | `Client::logger_log_level()`                                | none                                                                                                  |

## JSON helpers (`json.h`)

The wrapper builds trees internally from `Json` through the context serialization provider. These
entries stay available on a `JsonBuilder` escape hatch only where the owning `Json` type needs them;
the C varargs builder is not exposed. `object_build`, `clone` and `to_debug_string` are gated by
`PUBNUB_CFG_JSON_HELPERS`.

| C symbol                      | C++ method                                                                                                                             | Ownership / lifetime                                                                                                        |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `pubnub_json_object_set`      | not called; `Json::to_tree(provider)` calls the provider's `object_set` directly                                                       | transfer: `child` moves into `obj` on success; on failure the child stays with the `JsonTree` guard, which destroys it      |
| `pubnub_json_array_append`    | called inside `Json::to_tree(provider)` (no separate C++ helper)                                                                       | transfer: `item` moves into `arr` on success; on failure the item stays with the `JsonTree` guard                           |
| `pubnub_json_destroy`         | `detail::JsonTree::reset()` / destructor                                                                                               | owned: destroys a tree the wrapper built and did not hand over; `release()` gives ownership to the C API                    |
| `pubnub_json_clone`           | not called; `JsonView::try_copy()` / `copy()` walk the view into an owning `Json`                                                      | copied into owning `Json`; source view is borrowed-cb; nesting limited to `kJsonMaxDepth` (128)                             |
| `pubnub_json_to_debug_string` | not called; `JsonView::to_string()` and `Json::serialize(provider)` serialize through the provider's `serialize` with a growing buffer | copied; there is no `Json::to_string()` because serialization needs a provider; `JsonView::to_string()` is empty on failure |

## nlohmann adapter (`include/pubnub/cpp/nlohmann.hpp`, `PUBNUB_CPP_NLOHMANN_JSON`)

No C entry point; the adapter converts between `nlohmann::json` and `Json` / `JsonView` only. It is
built when `PUBNUB_CPP_NLOHMANN_JSON=ON` (default OFF; configure fails without
`PUBNUB_ENABLE_CPP_WRAPPER`) and used by linking `pubnub::cpp_nlohmann`, which adds
`nlohmann_json::nlohmann_json` (installed package first, else a pinned `FetchContent` commit).
`pubnub.hpp` never includes it. Nothing throws, so it works with `JSON_NOEXCEPTION`.

| Function                                   | Result                   | Ownership / rules                                                                                                                                                                                          |
| ------------------------------------------ | ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `try_from_nlohmann(const nlohmann::json&)` | `Result<Json>`           | copied. Unsigned above `INT64_MAX` becomes a double; NaN and infinity become null; binary or discarded anywhere in the tree fails (`NOT_SUPPORTED` / `INVALID_ARGUMENT`); depth over `kJsonMaxDepth` fails |
| `from_nlohmann(const nlohmann::json&)`     | `Json`                   | as above; null on failure                                                                                                                                                                                  |
| `try_to_nlohmann(JsonView)`                | `Result<nlohmann::json>` | view serialized by its provider, parsed back without exceptions; invalid view is null; serializer or parse failure is `PUBNUB_ERR_SERIALIZATION`; result is independent of the view's tree                 |
| `to_nlohmann(JsonView)`                    | `nlohmann::json`         | as above; null on failure                                                                                                                                                                                  |

## Publish (`features/publish.h`, `PUBNUB_ENABLE_PUBLISH`)

| C symbol                          | C++ method                               | Ownership / lifetime                                                                                                                                                                                                                                                                                                                                                                          |
| --------------------------------- | ---------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pubnub_publish`                  | `Client::publish(const PublishOptions&)` | options borrowed for the call; `message_value`/`meta_value` converted for the call and destroyed; `method`, `store`, `compress` are `PublishMethod`, `PublishStore`, `PublishCompress`; both payload forms, no payload, both meta forms, empty channel or an out-of-range enum give an immediate `PUBNUB_ERR_INVALID_ARGUMENT` future; a non-null empty text payload is forwarded like C does |
| `pubnub_publish_result_timetoken` | `PublishResult::timetoken()`             | copied                                                                                                                                                                                                                                                                                                                                                                                        |

## Signal (`features/signal.h`, `PUBNUB_ENABLE_SIGNAL`)

| C symbol                         | C++ method                             | Ownership / lifetime                                                                                                           |
| -------------------------------- | -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `pubnub_signal`                  | `Client::signal(const SignalOptions&)` | options borrowed for the call; `message_value` converted for the call and destroyed; payload and channel checks as for publish |
| `pubnub_signal_result_timetoken` | `SignalResult::timetoken()`            | copied                                                                                                                         |

## Time (`features/time.h`, `PUBNUB_ENABLE_TIME`)

| C symbol                       | C++ method                | Ownership / lifetime |
| ------------------------------ | ------------------------- | -------------------- |
| `pubnub_time`                  | `Client::time()`          | none                 |
| `pubnub_time_result_timetoken` | `TimeResult::timetoken()` | copied               |

Timetoken results (publish, signal, time) are `const std::string&` to the copied decimal text, the
form `Client::subscribe_restore` takes.

## History (`features/history.h`, `PUBNUB_ENABLE_HISTORY`)

| C symbol                                  | C++ method                                              | Ownership / lifetime                                                   |
| ----------------------------------------- | ------------------------------------------------------- | ---------------------------------------------------------------------- |
| `pubnub_fetch_messages`                   | `Client::fetch_messages(const FetchMessagesOptions&)`   | options borrowed for the call                                          |
| `pubnub_delete_messages`                  | `Client::delete_messages(const DeleteMessagesOptions&)` | options borrowed for the call                                          |
| `pubnub_message_counts`                   | `Client::message_counts(const MessageCountsOptions&)`   | options borrowed for the call                                          |
| `pubnub_fetch_messages_result`            | `FetchMessagesResult` (page fields)                     | copied                                                                 |
| `pubnub_fetch_messages_result_channel_at` | `FetchMessagesResult::channel(size_t)`                  | copied                                                                 |
| `pubnub_fetch_messages_result_message_at` | `FetchMessagesChannel::message(size_t)`                 | copied; payload held as owning `Json`                                  |
| `pubnub_fetch_messages_result_file_at`    | `FetchMessagesChannel::file(size_t)`                    | copied                                                                 |
| `pubnub_fetch_messages_result_actions_at` | `HistoryMessage::actions()`                             | borrowed in C (valid until release); wrapper copies into owning `Json` |
| `pubnub_message_counts_result`            | `MessageCountsResult` (page fields)                     | copied                                                                 |
| `pubnub_message_counts_result_channel_at` | `MessageCountsResult::channel(size_t)`                  | copied                                                                 |

Notes:

- Copy each message right after `..._message_at`, then `..._file_at` and `..._actions_at`: the C
  layer keeps a single decrypted payload alive and the next call replaces it.
- File information is read for every entry, even when the message type is not
  `PUBNUB_EVENT_TYPE_FILE`, because replies may omit the type; with a crypto module this costs one
  extra decrypt attempt per string message.

## Message actions (`features/message_actions.h`, `PUBNUB_ENABLE_MESSAGE_ACTIONS`)

| C symbol                                      | C++ method                                                         | Ownership / lifetime          |
| --------------------------------------------- | ------------------------------------------------------------------ | ----------------------------- |
| `pubnub_add_message_action`                   | `Client::add_message_action(const AddMessageActionOptions&)`       | options borrowed for the call |
| `pubnub_get_message_actions`                  | `Client::get_message_actions(const GetMessageActionsOptions&)`     | options borrowed for the call |
| `pubnub_remove_message_action`                | `Client::remove_message_action(const RemoveMessageActionOptions&)` | options borrowed for the call |
| `pubnub_add_message_action_result`            | `AddMessageActionResult`                                           | copied                        |
| `pubnub_get_message_actions_result`           | `GetMessageActionsResult` (page fields)                            | copied                        |
| `pubnub_get_message_actions_result_action_at` | `GetMessageActionsResult::action(size_t)`                          | copied                        |

## Presence (`features/presence.h`, `PUBNUB_ENABLE_PRESENCE`)

| C symbol                             | C++ method                                  | Ownership / lifetime                                                       |
| ------------------------------------ | ------------------------------------------- | -------------------------------------------------------------------------- |
| `pubnub_here_now`                    | `Client::here_now(const HereNowOptions&)`   | options borrowed for the call                                              |
| `pubnub_where_now`                   | `Client::where_now(const WhereNowOptions&)` | options borrowed for the call                                              |
| `pubnub_set_state`                   | `Client::set_state(const SetStateOptions&)` | options borrowed for the call; `state_value` `Json` converted for the call |
| `pubnub_get_state`                   | `Client::get_state(const GetStateOptions&)` | options borrowed for the call                                              |
| `pubnub_here_now_result`             | `HereNowResult` (page fields)               | copied                                                                     |
| `pubnub_here_now_result_channel_at`  | `HereNowResult::channel(size_t)`            | copied                                                                     |
| `pubnub_here_now_result_occupant_at` | `HereNowChannel::occupant(size_t)`          | copied; occupant state as owning `Json`                                    |
| `pubnub_where_now_result`            | `WhereNowResult` (fields)                   | copied                                                                     |
| `pubnub_where_now_result_channel_at` | `WhereNowResult::channel(size_t)`           | copied (C view valid only until release); `std::string` from a temporary   |
| `pubnub_set_state_result`            | `SetStateResult`                            | copied                                                                     |
| `pubnub_get_state_result`            | `GetStateResult` (fields)                   | copied                                                                     |
| `pubnub_get_state_result_channel_at` | `GetStateResult::channel(size_t)`           | copied; state as owning `Json`                                             |

## Channel groups (`features/channel_groups.h`, `PUBNUB_ENABLE_CHANNEL_GROUPS`)

| C symbol                                      | C++ method                                                                | Ownership / lifetime                     |
| --------------------------------------------- | ------------------------------------------------------------------------- | ---------------------------------------- |
| `pubnub_channel_group_add_channels`           | `Client::channel_group_add_channels(const ChannelGroupAddOptions&)`       | options borrowed for the call            |
| `pubnub_channel_group_remove_channels`        | `Client::channel_group_remove_channels(const ChannelGroupRemoveOptions&)` | options borrowed for the call            |
| `pubnub_channel_group_list_channels`          | `Client::channel_group_list_channels(const ChannelGroupListOptions&)`     | options borrowed for the call            |
| `pubnub_channel_group_remove`                 | `Client::channel_group_remove(const ChannelGroupRemoveGroupOptions&)`     | options borrowed for the call            |
| `pubnub_channel_group_list_result`            | `ChannelGroupListResult` (fields)                                         | copied                                   |
| `pubnub_channel_group_list_result_channel_at` | `ChannelGroupListResult::channel(size_t)`                                 | copied (C view valid only until release) |

## Push notifications (`features/push.h`, `PUBNUB_ENABLE_PUSH_NOTIFICATIONS`)

| C symbol                                      | C++ method                                                       | Ownership / lifetime                     |
| --------------------------------------------- | ---------------------------------------------------------------- | ---------------------------------------- |
| `pubnub_push_add_channels`                    | `Client::push_add_channels(const PushAddChannelsOptions&)`       | options borrowed for the call            |
| `pubnub_push_remove_channels`                 | `Client::push_remove_channels(const PushRemoveChannelsOptions&)` | options borrowed for the call            |
| `pubnub_push_list_channels`                   | `Client::push_list_channels(const PushListChannelsOptions&)`     | options borrowed for the call            |
| `pubnub_push_remove_device`                   | `Client::push_remove_device(const PushRemoveDeviceOptions&)`     | options borrowed for the call            |
| `pubnub_push_list_channels_result`            | `PushListChannelsResult` (fields)                                | copied                                   |
| `pubnub_push_list_channels_result_channel_at` | `PushListChannelsResult::channel(size_t)`                        | copied (C view valid only until release) |

A default-constructed push option uses `PushGateway::Apns2` (the C zero value), which needs a topic.

## Files (`features/files.h`, `PUBNUB_ENABLE_FILES`)

| C symbol                             | C++ method                                                       | Ownership / lifetime                                                                |
| ------------------------------------ | ---------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `pubnub_send_file`                   | `Client::send_file(const SendFileOptions&)`                      | options borrowed for the call; data bytes COPIED once into memory the `Future` owns |
| `pubnub_list_files`                  | `Client::list_files(const ListFilesOptions&)`                    | options borrowed for the call                                                       |
| `pubnub_delete_file`                 | `Client::delete_file(const DeleteFileOptions&)`                  | options borrowed for the call                                                       |
| `pubnub_download_file`               | `Client::download_file(const DownloadFileOptions&)`              | options borrowed for the call; C has no caller output buffer (bytes are copied)     |
| `pubnub_publish_file_message`        | `Client::publish_file_message(const PublishFileMessageOptions&)` | options borrowed for the call                                                       |
| `pubnub_get_file_url`                | `Client::get_file_url(const GetFileUrlOptions&)`                 | synchronous; wrapper sizes the buffer and returns an owning string                  |
| `pubnub_send_file_result`            | `SendFileResult` (fields)                                        | copied                                                                              |
| `pubnub_list_files_result`           | `ListFilesResult` (page fields)                                  | copied                                                                              |
| `pubnub_list_files_result_file_at`   | `ListFilesResult::file(size_t)`                                  | copied                                                                              |
| `pubnub_download_file_result`        | `DownloadFileResult` (fields)                                    | copied; downloaded bytes copied into an owning buffer                               |
| `pubnub_publish_file_message_result` | `PublishFileMessageResult` (fields)                              | copied                                                                              |

Notes:

- The C core reads the `pubnub_send_file` data pointer after the first reply, possibly after the
  issuing `Future` is gone, so the wrapper copies the bytes into memory the `Future` owns. A
  `Future` destroyed before completion cancels and waits so the copy is never read late; on an SDK
  thread running a wrapper callable it cannot wait and parks the copy (never reclaimed).
- `send_file` is a composed request: `await()` and `then()` report the end of the whole chain.
- Partial success (upload done, publish failed) is an error `Result`; `id` and `name` stay readable
  with `pubnub_send_file_result(future.native_handle())` after `is_ready()` and before `await()`.

## Access manager (`features/access.h`, `PUBNUB_ENABLE_PAM`)

PAM requires a secret key and is a configure error on the embedded profile; hosted wrapper only.

`parse_token` copies the six resource lists under one process-wide lock, because the C parse
replaces the per-context cache that the accessors read unlocked.

| C symbol                                 | C++ method                                        | Ownership / lifetime                                                                                                          |
| ---------------------------------------- | ------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `pubnub_grant_token`                     | `Client::grant_token(const GrantTokenOptions&)`   | options borrowed for the call                                                                                                 |
| `pubnub_revoke_token`                    | `Client::revoke_token(const RevokeTokenOptions&)` | options borrowed for the call                                                                                                 |
| `pubnub_parse_token`                     | `Client::parse_token(StringView)`                 | C result is borrowed-ctx (valid until next `parse_token` on the context or destroy); wrapper copies into owning `ParsedToken` |
| `pubnub_parsed_token_channel_at`         | `ParsedToken::channel(size_t)`                    | copied from borrowed-ctx view during `parse_token`                                                                            |
| `pubnub_parsed_token_group_at`           | `ParsedToken::group(size_t)`                      | copied                                                                                                                        |
| `pubnub_parsed_token_uuid_at`            | `ParsedToken::uuid(size_t)`                       | copied                                                                                                                        |
| `pubnub_parsed_token_channel_pattern_at` | `ParsedToken::channel_pattern(size_t)`            | copied                                                                                                                        |
| `pubnub_parsed_token_group_pattern_at`   | `ParsedToken::group_pattern(size_t)`              | copied                                                                                                                        |
| `pubnub_parsed_token_uuid_pattern_at`    | `ParsedToken::uuid_pattern(size_t)`               | copied                                                                                                                        |
| `pubnub_grant_token_result`              | `GrantTokenResult::token()`                       | copied (C view valid only until release)                                                                                      |

## App Context (`features/app_context.h`, `PUBNUB_ENABLE_APP_CONTEXT`)

Event decoding entries are additionally gated by `PUBNUB_ENABLE_SUBSCRIBE`.

- The C `custom_value` tree transfers into the SDK at the call, which consumes it on every path,
  success or failure. The wrapper converts the borrowed `const Json* custom_value` into a tree held
  by a `detail::JsonTree` guard and `release()`s the guard right after the C call returns, whatever
  it returned; never destroy the tree after the call.
- C ignores and never frees the `custom_value` of `remove[]` entries, so the wrapper `remove` lists
  take identifiers only.

| C symbol                                            | C++ method                                                              | Ownership / lifetime                                                                                 |
| --------------------------------------------------- | ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `pubnub_get_all_uuid_metadata`                      | `Client::get_all_uuid_metadata(const GetAllUuidMetadataOptions&)`       | options borrowed for the call                                                                        |
| `pubnub_get_all_uuid_metadata_result`               | `GetAllUuidMetadataResult` (page fields)                                | copied                                                                                               |
| `pubnub_get_all_uuid_metadata_result_uuid_at`       | `GetAllUuidMetadataResult::uuid(size_t)`                                | copied; custom as owning `Json`                                                                      |
| `pubnub_get_uuid_metadata`                          | `Client::get_uuid_metadata(const GetUuidMetadataOptions&)`              | options borrowed for the call                                                                        |
| `pubnub_get_uuid_metadata_result`                   | `GetUuidMetadataResult::metadata()`                                     | copied                                                                                               |
| `pubnub_set_uuid_metadata`                          | `Client::set_uuid_metadata(const SetUuidMetadataOptions&)`              | `custom_value`: transfer into SDK                                                                    |
| `pubnub_set_uuid_metadata_result`                   | `SetUuidMetadataResult::metadata()`                                     | copied                                                                                               |
| `pubnub_remove_uuid_metadata`                       | `Client::remove_uuid_metadata(const RemoveUuidMetadataOptions&)`        | options borrowed for the call                                                                        |
| `pubnub_get_all_channel_metadata`                   | `Client::get_all_channel_metadata(const GetAllChannelMetadataOptions&)` | options borrowed for the call                                                                        |
| `pubnub_get_all_channel_metadata_result`            | `GetAllChannelMetadataResult` (page fields)                             | copied                                                                                               |
| `pubnub_get_all_channel_metadata_result_channel_at` | `GetAllChannelMetadataResult::channel(size_t)`                          | copied; custom as owning `Json`                                                                      |
| `pubnub_get_channel_metadata`                       | `Client::get_channel_metadata(const GetChannelMetadataOptions&)`        | options borrowed for the call                                                                        |
| `pubnub_get_channel_metadata_result`                | `GetChannelMetadataResult::metadata()`                                  | copied                                                                                               |
| `pubnub_set_channel_metadata`                       | `Client::set_channel_metadata(const SetChannelMetadataOptions&)`        | `custom_value`: transfer into SDK                                                                    |
| `pubnub_set_channel_metadata_result`                | `SetChannelMetadataResult::metadata()`                                  | copied                                                                                               |
| `pubnub_remove_channel_metadata`                    | `Client::remove_channel_metadata(const RemoveChannelMetadataOptions&)`  | options borrowed for the call                                                                        |
| `pubnub_get_memberships`                            | `Client::get_memberships(const GetMembershipsOptions&)`                 | options borrowed for the call                                                                        |
| `pubnub_get_memberships_result`                     | `GetMembershipsResult` (page fields)                                    | copied                                                                                               |
| `pubnub_get_memberships_result_membership_at`       | `GetMembershipsResult::membership(size_t)`                              | copied                                                                                               |
| `pubnub_set_memberships`                            | `Client::set_memberships(const SetMembershipsOptions&)`                 | per-item `custom_value`: transfer into SDK                                                           |
| `pubnub_set_memberships_result`                     | `SetMembershipsResult` (page fields)                                    | copied                                                                                               |
| `pubnub_set_memberships_result_membership_at`       | `SetMembershipsResult::membership(size_t)`                              | copied                                                                                               |
| `pubnub_get_channel_members`                        | `Client::get_channel_members(const GetChannelMembersOptions&)`          | options borrowed for the call                                                                        |
| `pubnub_get_channel_members_result`                 | `GetChannelMembersResult` (page fields)                                 | copied                                                                                               |
| `pubnub_get_channel_members_result_member_at`       | `GetChannelMembersResult::member(size_t)`                               | copied                                                                                               |
| `pubnub_set_channel_members`                        | `Client::set_channel_members(const SetChannelMembersOptions&)`          | per-item `custom_value`: transfer into SDK                                                           |
| `pubnub_set_channel_members_result`                 | `SetChannelMembersResult` (page fields)                                 | copied                                                                                               |
| `pubnub_set_channel_members_result_member_at`       | `SetChannelMembersResult::member(size_t)`                               | copied                                                                                               |
| `pubnub_subscribe_app_context_uuid_metadata`        | `AppContextEvent::uuid_metadata()` (callback arg)                       | event is borrowed-cb; wrapper copies into owning `UuidMetadata` (requires `PUBNUB_ENABLE_SUBSCRIBE`) |
| `pubnub_subscribe_app_context_channel_metadata`     | `AppContextEvent::channel_metadata()` (callback arg)                    | borrowed-cb source; copied                                                                           |
| `pubnub_subscribe_app_context_membership`           | `AppContextEvent::membership()` (callback arg)                          | borrowed-cb source; copied                                                                           |

## Subscribe (`features/subscribe.h`, `PUBNUB_ENABLE_SUBSCRIBE`)

- Event payloads (`StringView`, `JsonView`) are valid only inside the callback; `JsonView::copy()`
  yields an owning `Json`.
- The C remove functions do not wait for a running callback. `Listener::remove()` and `~Listener()`
  therefore block new entries, wait for in-flight invocations (except their own), remove the C
  listener, then destroy the callable before returning. The per-registration control block is owned
  by the `Client`, because no C remove or destroy waits for a dispatch pass that may still hold it.
- A listener token used after its owner (`Subscription`, `SubscriptionSet` or `Client`) is destroyed
  is a contract violation; declare listeners after their owner.
- C handle-returning calls report only NULL. The wrapper maps an empty input to
  `PUBNUB_ERR_INVALID_ARGUMENT`, a moved-from owner to `PUBNUB_ERR_NOT_INITIALIZED` and any other C
  NULL to `PUBNUB_ERR_LIMIT_REACHED`.

| C symbol                                          | C++ method                                                                 | Ownership / lifetime                                                                                                         |
| ------------------------------------------------- | -------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `pubnub_channel`                                  | `Client::channel(StringView)`                                              | owned; child of `Client`                                                                                                     |
| `pubnub_channel_group`                            | `Client::channel_group(StringView)`                                        | owned; child of `Client`                                                                                                     |
| `pubnub_channel_metadata`                         | `Client::channel_metadata_entity(StringView)`                              | owned; renamed to avoid clash with the App Context `channel_metadata` result type                                            |
| `pubnub_user_metadata`                            | `Client::user_metadata_entity(StringView)`                                 | owned; renamed as above                                                                                                      |
| `pubnub_entity_destroy`                           | `Entity::~Entity()`                                                        | owned: exactly-once release                                                                                                  |
| `pubnub_entity_name`                              | `Entity::name()`                                                           | borrowed: valid until the entity is destroyed                                                                                |
| `pubnub_entity_type`                              | `Entity::type()`                                                           | none                                                                                                                         |
| `pubnub_subscription_create`                      | `Subscription::create(const Entity&, const SubscriptionOptions&)`          | owned; entity may be destroyed afterwards (C note) but wrapper keeps it a child of `Client`                                  |
| `pubnub_subscription_destroy`                     | `Subscription::~Subscription()`                                            | owned: exactly-once release                                                                                                  |
| `pubnub_subscription_subscribe`                   | `Subscription::subscribe()`                                                | none                                                                                                                         |
| `pubnub_subscription_unsubscribe`                 | `Subscription::unsubscribe()`                                              | none                                                                                                                         |
| `pubnub_add_listener`                             | `Client::add_listener(ListenerCallbacks)`                                  | owned token, child of `Client`; control block owned by `Client`; status events only here                                     |
| `pubnub_remove_listener`                          | `Listener::~Listener()` / `Listener::remove()`                             | gates, waits for in-flight callback (unless called from it), removes the C listener, then frees callable before returning    |
| `pubnub_subscription_add_listener`                | `Subscription::add_listener(ListenerCallbacks)`                            | owned token; child of `Subscription`; no status events                                                                       |
| `pubnub_subscription_remove_listener`             | `Listener::~Listener()` / `Listener::remove()`                             | as above                                                                                                                     |
| `pubnub_subscription_set_create`                  | `Client::subscription_set()`                                               | owned; child of `Client`                                                                                                     |
| `pubnub_subscription_set_add_subscription`        | `SubscriptionSet::add(const Subscription&)`                                | set references the subscription; subscription must outlive membership or be removed first                                    |
| `pubnub_subscription_set_add_subscription_set`    | `SubscriptionSet::add(const SubscriptionSet&)`                             | as above                                                                                                                     |
| `pubnub_subscription_set_remove_subscription`     | `SubscriptionSet::remove(const Subscription&)`                             | none                                                                                                                         |
| `pubnub_subscription_set_remove_subscription_set` | `SubscriptionSet::remove(const SubscriptionSet&)`                          | none                                                                                                                         |
| `pubnub_subscription_set_subscribe`               | `SubscriptionSet::subscribe()`                                             | none                                                                                                                         |
| `pubnub_subscription_set_unsubscribe`             | `SubscriptionSet::unsubscribe()`                                           | none                                                                                                                         |
| `pubnub_subscription_set_destroy`                 | `SubscriptionSet::~SubscriptionSet()`                                      | owned: exactly-once release                                                                                                  |
| `pubnub_subscription_set_add_listener`            | `SubscriptionSet::add_listener(ListenerCallbacks)`                         | owned token; child of `SubscriptionSet`; no status events                                                                    |
| `pubnub_subscription_set_remove_listener`         | `Listener::~Listener()` / `Listener::remove()`                             | as above                                                                                                                     |
| `pubnub_subscribe_disconnect`                     | `Client::subscribe_disconnect()`                                           | none                                                                                                                         |
| `pubnub_subscribe_reconnect`                      | `Client::subscribe_reconnect()`                                            | none                                                                                                                         |
| `pubnub_subscribe_restore`                        | `Client::subscribe_restore(StringView)`                                    | view consumed by the call                                                                                                    |
| `pubnub_subscribe_unsubscribe_all`                | `Client::subscribe_unsubscribe_all()`                                      | none                                                                                                                         |
| `pubnub_subscribe_state`                          | `Client::subscribe_state()`                                                | none                                                                                                                         |
| `pubnub_subscriptions`                            | `Client::subscriptions()`                                                  | C handles borrowed (valid until a subscription is destroyed); returned as non-owning `SubscriptionRef`, never `Subscription` |
| `pubnub_subscription_sets`                        | `Client::subscription_sets()`                                              | borrowed as above                                                                                                            |
| `pubnub_subscription_set_subscriptions`           | `SubscriptionSet::subscriptions()` / `SubscriptionSetRef::subscriptions()` | borrowed as above                                                                                                            |
| `pubnub_subscribe_event_message`                  | `ListenerCallbacks::on_message(const MessageEvent&)` (trampoline decode)   | borrowed-cb: `message` and `user_metadata` are `JsonView`                                                                    |
| `pubnub_subscribe_event_signal`                   | `ListenerCallbacks::on_signal(const SignalEvent&)`                         | borrowed-cb                                                                                                                  |
| `pubnub_subscribe_event_presence`                 | `ListenerCallbacks::on_presence(const PresenceEvent&)`                     | borrowed-cb: state/joined/left/timed_out are `JsonView`                                                                      |
| `pubnub_subscribe_event_message_action`           | `ListenerCallbacks::on_message_action(const MessageActionEvent&)`          | borrowed-cb                                                                                                                  |
| `pubnub_subscribe_event_app_context`              | `ListenerCallbacks::on_app_context(const AppContextEvent&)`                | borrowed-cb: data is `JsonView`; typed App Context decoders are added with the App Context feature                           |
| `pubnub_subscribe_event_file`                     | `ListenerCallbacks::on_file(const FileEvent&)`                             | borrowed-cb                                                                                                                  |

## Crypto (`features/crypto.h`, `PUBNUB_ENABLE_CRYPTO`)

- `pubnub_crypto_module_create` borrows its cryptors; the factories `pubnub_crypto_module_aes_cbc`
  and `pubnub_crypto_module_legacy` own theirs. `CryptoModule::create` therefore keeps the
  `std::unique_ptr<Crypto>` cryptors and their adapters at fixed heap addresses and destroys them
  after the C module; a failed `create` destroys the cryptors it received.
- A module used as `Config::crypto_module` is borrowed by the `Client` and must outlive it.
- Crypto OFF: `Client::create` refuses a C++ cryptor with `PUBNUB_ERR_NOT_SUPPORTED`.

| C symbol                                     | C++ method                                                                                                   | Ownership / lifetime                                                                                                                                                                                                                                  |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pubnub_crypto_module_aes_cbc`               | `CryptoModule::aes_cbc(StringView key, bool random_iv)`                                                      | owned; module owns its internal cryptors                                                                                                                                                                                                              |
| `pubnub_crypto_module_legacy`                | `CryptoModule::legacy(StringView key, bool random_iv)`                                                       | owned; module owns its internal cryptors                                                                                                                                                                                                              |
| `pubnub_crypto_module_create`                | `CryptoModule::create(std::unique_ptr<Crypto> default_cryptor, std::vector<std::unique_ptr<Crypto>> others)` | the C module does NOT own the cryptors; the C++ module owns them and destroys them after the C module; `others` may be omitted; null default or null entry or more than `PUBNUB_CFG_CRYPTO_MAX_FALLBACK_CRYPTORS` gives `PUBNUB_ERR_INVALID_ARGUMENT` |
| `pubnub_crypto_module_destroy`               | `CryptoModule::~CryptoModule()`                                                                              | owned: exactly-once release                                                                                                                                                                                                                           |
| `pubnub_crypto_module_encrypt_size`          | `CryptoModule::encrypt_size(size_t)`                                                                         | none                                                                                                                                                                                                                                                  |
| `pubnub_crypto_module_encrypted_base64_size` | `CryptoModule::encrypted_base64_size(size_t)`                                                                | none                                                                                                                                                                                                                                                  |
| `pubnub_crypto_module_encrypt_buf`           | `CryptoModule::encrypt_into(const uint8_t*, size_t, uint8_t*, size_t)`                                       | caller-owned output buffer                                                                                                                                                                                                                            |
| `pubnub_crypto_module_decrypt_buf`           | `CryptoModule::decrypt_into(const uint8_t*, size_t, uint8_t*, size_t)`                                       | caller-owned output buffer                                                                                                                                                                                                                            |
| `pubnub_crypto_module_encrypt`               | `CryptoModule::encrypt(const uint8_t*, size_t)`                                                              | C buffer is allocated by the module allocator; wrapper copies and frees via `module_free`                                                                                                                                                             |
| `pubnub_crypto_module_decrypt`               | `CryptoModule::decrypt(const uint8_t*, size_t)`                                                              | as above                                                                                                                                                                                                                                              |
| `pubnub_crypto_module_free`                  | internal `detail::crypto_free` (called after copy-out)                                                       | releases a buffer allocated by `encrypt`/`decrypt`/`*_base64`                                                                                                                                                                                         |
| `pubnub_crypto_module_encrypt_to_base64`     | `CryptoModule::encrypt_to_base64(const uint8_t*, size_t)`                                                    | copied; C buffer freed internally                                                                                                                                                                                                                     |
| `pubnub_crypto_module_decrypt_from_base64`   | `CryptoModule::decrypt_from_base64(StringView)`                                                              | copied; C buffer freed internally                                                                                                                                                                                                                     |
| `pubnub_crypto_module_default_cryptor`       | `CryptoModule::default_cryptor()`                                                                            | borrowed: valid for the module's lifetime; non-owning reference                                                                                                                                                                                       |
| `pubnub_cryptor_aes_cbc_create`              | `Crypto::aes_cbc(StringView key)`                                                                            | owned; destroyed with `pubnub_cryptor_destroy`                                                                                                                                                                                                        |
| `pubnub_cryptor_legacy_create`               | `Crypto::legacy(StringView key, bool random_iv)`                                                             | owned; destroyed with `pubnub_cryptor_destroy`                                                                                                                                                                                                        |
| `pubnub_cryptor_destroy`                     | `Crypto` built-in destructor path                                                                            | owned: exactly-once release                                                                                                                                                                                                                           |

## Provider interfaces (`providers/*.h`)

Each vtable field maps to a virtual of the family base class in
`include/pubnub/cpp/providers/<family>.hpp`. The adapter rules are in cpp-wrapper.md § Ownership and
callbacks.

- An optional C slot is set only when the provider's `capabilities()` declares it (C all-or-nothing
  groups have one flag); a virtual default never substitutes a stub for NULL.
- Trampolines contain every exception whenever the compiler has exceptions, independent of
  `PUBNUB_CPP_EXCEPTIONS`; the option only decides whether the wrapper's own `Result::value()` /
  `take()` throw `Error` (see cpp-wrapper.md § Decisions, Errors). The Ownership column says what a
  throw becomes. Entries with no safe fallback (`platform.monotonic_ms`, `lock_acquire`,
  `lock_release`, `thread_join`) are `noexcept` virtuals, so a throw terminates.
- Entries are never called from interrupt context and may block, but must not call PubNub functions.
- Per family, `Config` takes a C++ provider or a raw C pointer, not both
  (`PUBNUB_ERR_INVALID_ARGUMENT`); with neither, the build default applies.

### Logger (`providers/logger.h`)

| C vtable field     | C++ virtual                                     | Ownership / lifetime                                                                           |
| ------------------ | ----------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `logger.log`       | `Logger::log(const LogEntry&)`                  | entry is borrowed-cb; any thread, concurrently, may run under the context lock; throw: dropped |
| `logger.set_level` | `Logger::set_level(LogLevel)` (`cap_set_level`) | none; runs under the context lock; throw: ignored                                              |

### Platform (`providers/platform.h`)

| C vtable field               | C++ virtual                                                    | Ownership / lifetime                                                                                                                                                                                                                 |
| ---------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `platform.monotonic_ms`      | `Platform::monotonic_ms()`                                     | none; throw: terminate                                                                                                                                                                                                               |
| `platform.wall_clock_ms`     | `Platform::wall_clock_ms()`                                    | none; throw: 0 (unavailable)                                                                                                                                                                                                         |
| `platform.sleep_ms`          | `Platform::sleep_ms(uint32_t)`                                 | none; throw: sleep ends                                                                                                                                                                                                              |
| `platform.random_bytes`      | `Platform::random_bytes(uint8_t*, size_t)`                     | caller-owned buffer; throw: failure                                                                                                                                                                                                  |
| `platform.secure_zero`       | `Platform::secure_zero(void*, size_t)` (`cap_secure_zero`)     | NULL slot: SDK volatile loop; throw: adapter zeroes                                                                                                                                                                                  |
| `platform.lock_size`         | adapter only (`cap_locks`): `sizeof(Platform::Lock*)`          | lock group is one capability                                                                                                                                                                                                         |
| `platform.lock_init`         | `Platform::create_lock()` (`cap_locks`)                        | the pointer is stored in SDK-allocated lock memory; non-recursive; null or throw: init failure                                                                                                                                       |
| `platform.lock_destroy`      | `Platform::Lock` virtual destructor                            | the SDK destroys the lock at teardown                                                                                                                                                                                                |
| `platform.lock_acquire`      | `Platform::Lock::acquire()`                                    | throw: terminate                                                                                                                                                                                                                     |
| `platform.lock_release`      | `Platform::Lock::release()`                                    | throw: terminate                                                                                                                                                                                                                     |
| `platform.thread_create`     | `Platform::thread_create(ThreadEntry, void*)` (`cap_threads`)  | handle owned by the platform until `thread_join`; called under the context lock by the first `Future::then`; C allocator not forwarded; throw: NULL. Verified optional: NULL group means no SDK thread (client.c:308-321, 3089-3092) |
| `platform.thread_join`       | `Platform::thread_join(void*)` (`cap_threads`)                 | exactly once per handle, on the destroying thread; throw: terminate                                                                                                                                                                  |
| `platform.thread_is_current` | `Platform::thread_is_current(void*)` (`cap_thread_is_current`) | standalone optional (client.c:952-953); throw: false                                                                                                                                                                                 |
| `platform.file_load`         | `Platform::file_load(StringView path)` (`cap_file_load`)       | standalone optional (platform.h:276-277); adapter copies into a buffer from the allocator the SDK passes; throw: `PUBNUB_ERR_INTERNAL`                                                                                               |

### Allocator (`providers/allocator.h`)

| C vtable field          | C++ virtual                                                                                 | Ownership / lifetime                                                    |
| ----------------------- | ------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `allocator.alloc`       | `Allocator::alloc(size_t, size_t align)`                                                    | caller owns until `free`; throw: NULL                                   |
| `allocator.realloc`     | `Allocator::realloc(void*, size_t old_size, size_t new_size, size_t align)` (`cap_realloc`) | NULL slot is a protocol (alloc + copy + free); throw: NULL              |
| `allocator.free`        | `Allocator::free(void*)`                                                                    | never called with NULL; throw: swallowed (leak)                         |
| `allocator.buf_acquire` | `Allocator::buf_acquire(BufferPurpose)`                                                     | by value; owned until `buf_release`; throw: empty buffer                |
| `allocator.buf_release` | `Allocator::buf_release(Buffer&)`                                                           | consumes the buffer; throw: swallowed                                   |
| `allocator.buf_grow`    | `Allocator::buf_grow(Buffer&, size_t)` (`cap_buf_grow`)                                     | NULL slot is a protocol (`PUBNUB_ERR_BUFFER_TOO_SMALL`); throw: failure |

### Transport (`providers/transport.h`)

| C vtable field                | C++ virtual                                                              | Ownership / lifetime                                                                                                                                                                                                             |
| ----------------------------- | ------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `transport.send`              | `Transport::send(HttpRequest&, HttpResponse&)`                           | request borrowed until completion or `cancel`; handle owned by the transport until `cancel`; never concurrent with poll/cancel; throw or NULL with a pending response: adapter sets `PUBNUB_HTTP_ERROR` / `PUBNUB_ERR_TRANSPORT` |
| `transport.poll`              | `Transport::poll(unsigned timeout_ms)`                                   | SDK thread while it runs; throw: -1                                                                                                                                                                                              |
| `transport.cancel`            | `Transport::cancel(void*)`                                               | also releases completed requests; throw: swallowed                                                                                                                                                                               |
| `transport.wake`              | `Transport::wake()` (`cap_wake`)                                         | any thread; throw: swallowed                                                                                                                                                                                                     |
| `transport.init`              | `Transport::init(const ProviderDeps&)` (`cap_lifecycle`)                 | deps borrowed for the context lifetime; throw: failure                                                                                                                                                                           |
| `transport.deinit`            | `Transport::deinit()` (`cap_lifecycle`)                                  | inside `pubnub_destroy`; throw: swallowed                                                                                                                                                                                        |
| `transport.set_dns_servers`   | `Transport::set_dns_servers(StringView, StringView)` (`cap_dns_servers`) | strings borrowed for the call; application thread; throw: `PUBNUB_ERR_INTERNAL`                                                                                                                                                  |
| `transport.set_tls_ca_bundle` | `Transport::set_tls_ca_bundle(StringView)` (`cap_tls_ca_bundle`)         | PEM borrowed for the call; copy if kept; throw: swallowed                                                                                                                                                                        |
| `transport.set_tls_verify`    | `Transport::set_tls_verify(bool skip_verify)` (`cap_tls_verify`)         | throw: swallowed                                                                                                                                                                                                                 |

### Serialization (`providers/serialization.h`)

- Nodes derive from `pubnub::JsonNode`, which records the creating provider; accessors without a
  provider argument dispatch through `JsonNode::owner()`.
- Entries reached through a provider's own vtable refuse a node of another provider with
  `PUBNUB_ERR_INVALID_ARGUMENT`, so `object_set` and `array_append` leave a foreign child with the
  caller.
- Throw convention: `pubnub_res_t` entries return `PUBNUB_ERR_SERIALIZATION`, node or view entries
  NULL, `value_type` `PUBNUB_JSON_NULL`, sizes 0, iterator steps 0, `init` failure; `value_destroy`
  and `deinit` swallow.

| C vtable field                           | C++ virtual                                                                                          | Ownership / lifetime                                                                       |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `serialization.parse`                    | `Serialization::parse(StringView)`                                                                   | caller owns the node; destroy via `value_destroy`                                          |
| `serialization.serialize`                | `Serialization::serialize(const JsonNode&, uint8_t*, size_t, size_t&)`                               | caller-owned buffer                                                                        |
| `serialization.value_destroy`            | `Serialization::value_destroy(JsonNode*)`                                                            | consumes the tree; never NULL                                                              |
| `serialization.init`                     | `Serialization::init(const ProviderDeps&)` (`cap_lifecycle`)                                         | none                                                                                       |
| `serialization.deinit`                   | `Serialization::deinit()` (`cap_lifecycle`)                                                          | none                                                                                       |
| `serialization.value_create_object`      | `Serialization::create_object()` (`cap_create`)                                                      | caller owns                                                                                |
| `serialization.value_create_array`       | `Serialization::create_array()` (`cap_create`)                                                       | caller owns                                                                                |
| `serialization.value_create_null`        | `Serialization::create_null()` (`cap_create`)                                                        | caller owns                                                                                |
| `serialization.value_create_bool`        | `Serialization::create_bool(bool)` (`cap_create`)                                                    | caller owns                                                                                |
| `serialization.value_create_int`         | `Serialization::create_int(int)` (`cap_create`)                                                      | caller owns; `int` is the C provider width, `Json` sends wider integers via `create_raw`   |
| `serialization.value_create_double`      | `Serialization::create_double(double)` (`cap_create_double`)                                         | caller owns                                                                                |
| `serialization.value_create_string`      | `Serialization::create_string(StringView)` (`cap_create`)                                            | string copied; caller owns node                                                            |
| `serialization.value_create_string_view` | `Serialization::create_string_view(StringView)` (`cap_create_string_view`)                           | string NOT copied: must outlive the node; C length 0 arrives measured                      |
| `serialization.value_create_raw`         | `Serialization::create_raw(StringView)` (`cap_create_raw`)                                           | raw JSON text; copied                                                                      |
| `serialization.object_set`               | `Serialization::object_set(JsonNode&, StringView, JsonNode*)` (`cap_mutate`)                         | transfer: child moves into object on `PUBNUB_OK` only; caller keeps it on failure or throw |
| `serialization.array_append`             | `Serialization::array_append(JsonNode&, JsonNode*)` (`cap_mutate`)                                   | transfer: item moves into array on `PUBNUB_OK` only                                        |
| `serialization.object_remove`            | `Serialization::object_remove(JsonNode&, StringView)` (`cap_mutate`)                                 | removed child destroyed by the provider                                                    |
| `serialization.array_remove`             | `Serialization::array_remove(JsonNode&, size_t)` (`cap_mutate`)                                      | removed child destroyed by the provider                                                    |
| `serialization.object_reserve`           | `Serialization::object_reserve(JsonNode&, size_t)` (`cap_reserve`)                                   | none                                                                                       |
| `serialization.array_reserve`            | `Serialization::array_reserve(JsonNode&, size_t)` (`cap_reserve`)                                    | none                                                                                       |
| `serialization.value_type`               | `Serialization::value_type(const JsonNode&)` (`cap_read`)                                            | none                                                                                       |
| `serialization.value_as_string`          | `Serialization::value_as_string(const JsonNode&)` (`cap_read`)                                       | borrowed until `value_destroy` of the root; null view: not a string                        |
| `serialization.value_as_int`             | `Serialization::value_as_int(const JsonNode&, int&)` (`cap_read`)                                    | none                                                                                       |
| `serialization.value_as_double`          | `Serialization::value_as_double(const JsonNode&, double&)` (`cap_read_double`)                       | none                                                                                       |
| `serialization.value_as_bool`            | `Serialization::value_as_bool(const JsonNode&, bool&)` (`cap_read`)                                  | none                                                                                       |
| `serialization.object_get`               | `Serialization::object_get(const JsonNode&, StringView)` (`cap_read`)                                | borrowed from the tree                                                                     |
| `serialization.object_size`              | `Serialization::object_size(const JsonNode&)` (`cap_read`)                                           | none                                                                                       |
| `serialization.array_get`                | `Serialization::array_get(const JsonNode&, size_t)` (`cap_read`)                                     | borrowed from the tree                                                                     |
| `serialization.array_size`               | `Serialization::array_size(const JsonNode&)` (`cap_read`)                                            | none                                                                                       |
| `serialization.object_iter_init`         | `Serialization::object_iter_init(const JsonNode&, uintptr_t& cursor)` (`cap_read`)                   | iterator borrows the object                                                                |
| `serialization.object_iter_next`         | `Serialization::object_iter_next(const JsonNode&, uintptr_t&, StringView&, JsonNode*&)` (`cap_read`) | key and value borrowed from the object                                                     |
| `serialization.array_iter_init`          | `Serialization::array_iter_init(const JsonNode&, uintptr_t& cursor)` (`cap_array_iter`)              | iterator borrows the array                                                                 |
| `serialization.array_iter_next`          | `Serialization::array_iter_next(const JsonNode&, uintptr_t&, JsonNode*&)` (`cap_array_iter`)         | value borrowed from the array                                                              |

### Crypto provider (`providers/crypto.h`)

Throw convention: `encrypt_size` 0, the `pubnub_res_t` entries `PUBNUB_ERR_CRYPTO`, `init` failure,
`deinit` swallowed.

| C vtable field        | C++ virtual                                                                            | Ownership / lifetime                                                |
| --------------------- | -------------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| `crypto.identifier`   | `Crypto::identifier()`                                                                 | copied into the C field when the `Client` is created                |
| `crypto.encrypt_size` | `Crypto::encrypt_size(size_t)`                                                         | none                                                                |
| `crypto.encrypt`      | `Crypto::encrypt(const uint8_t*, size_t, EncryptedData&)`                              | caller-owned output buffers                                         |
| `crypto.decrypt`      | `Crypto::decrypt(const EncryptedData&, uint8_t*, size_t&)`                             | caller-owned output buffer                                          |
| `crypto.hmac_sha256`  | `Crypto::hmac_sha256(key, key_len, data, data_len, out, out_len&)` (`cap_hmac_sha256`) | caller-owned output buffer; request signing uses the build provider |
| `crypto.init`         | `Crypto::init(const ProviderDeps&)` (`cap_lifecycle`)                                  | once per context, through the module                                |
| `crypto.deinit`       | `Crypto::deinit()` (`cap_lifecycle`)                                                   | inside `pubnub_destroy`                                             |

## Not wrapped

| C symbol or field                                                                     | Reason                                                                                                                                                                               |
| ------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `pubnub_init`                                                                         | Caller-provided context storage for no-heap targets; the wrapper uses `pubnub_create`.                                                                                               |
| `pubnub_deinit`                                                                       | Pairs with `pubnub_init`; `Client` calls `pubnub_destroy`.                                                                                                                           |
| `pubnub_context_size`                                                                 | Only needed to size `pubnub_init` storage.                                                                                                                                           |
| `pubnub_process`                                                                      | Cooperative polling; the wrapper requires the SDK background thread (`PUBNUB_CFG_THREAD_SAFETY=ON`).                                                                                 |
| `pubnub_arena_allocator_init`                                                         | Arena allocator is rejected at configure time (bounded-memory, no-heap targets).                                                                                                     |
| `pubnub_json_object_build`                                                            | C varargs builder with sentinel terminator is not type-safe; `Json` initializer lists replace it.                                                                                    |
| `pubnub_log_text_formatted`                                                           | Gated by `PUBNUB_CFG_MAX_LOG_MESSAGE_SIZE`; C varargs. Wrapper provides `log_text`; users format with standard C++. Not wrapped: no C++-native equivalent unless one is later found. |
| `allocator.init`, `allocator.deinit`                                                  | Called per context on a shared allocator; wrapper leaves both NULL and the C++ `Allocator` omits them (design decision).                                                             |
| Raw provider factories (built-in curl, cjson, jsmn, stdlib allocator, POSIX platform) | Build-time C selections; `Config` accepts raw provider pointers as an escape hatch only.                                                                                             |
| `pubnub_*_result` accessors outside `await`/`then`                                    | Applied inside `Future<T>::await`/`then`; no standalone call is exposed because the slot is released at completion.                                                                  |
