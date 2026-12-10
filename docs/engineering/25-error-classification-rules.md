# Error and Response Classification Rules

## Boundary policy

The SDK does not collapse the HTTP status code into the `pubnub_res_t` enum — only transport-layer
conditions (socket failure, timeout, cancellation) map to dedicated error codes. HTTP status codes
are preserved in the response status-code accessor and exposed alongside `PUBNUB_ERR_SERVER` so
callers can distinguish error sub-types without the SDK enumerating every HTTP status. The
feature-specific response validator, not the transport routing layer, decides whether an HTTP 2xx
response body represents a logical error.

| Source condition                                 | Resulting `pubnub_res_t`      | Response status-code accessor value |
| ------------------------------------------------ | ----------------------------- | ----------------------------------- |
| Synchronous argument validation                  | `PUBNUB_ERR_INVALID_ARGUMENT` | 0                                   |
| Queue full                                       | `PUBNUB_ERR_QUEUE_FULL`       | 0                                   |
| Compile-time `PUBNUB_CFG_MAX_*` capacity reached | `PUBNUB_ERR_LIMIT_REACHED`    | 0                                   |
| Transport socket failure                         | `PUBNUB_ERR_TRANSPORT`        | 0                                   |
| Transport timeout                                | `PUBNUB_ERR_TIMEOUT`          | 0                                   |
| HTTP 2xx and body parses                         | `PUBNUB_OK`                   | actual code                         |
| HTTP 2xx and body shape indicates logical error  | `PUBNUB_ERR_SERVER`           | actual code                         |
| HTTP 3xx, 4xx, or 5xx                            | `PUBNUB_ERR_SERVER`           | actual code                         |

Two policies are deliberately fixed:

1. `PUBNUB_ERR_HTTP_4XX` and `PUBNUB_ERR_HTTP_5XX` enum values do not exist. All HTTP error classes
   map to `PUBNUB_ERR_SERVER`. Callers distinguish sub-types via `pubnub_response_status_code(fut)`
   and `pubnub_response_error_message(fut)`.
2. HTTP 2xx with a body shape that signals a logical error (for example, a publish array whose first
   element is `0`) maps to `PUBNUB_ERR_SERVER`, not `PUBNUB_OK`. The result is that
   `pubnub_future_status(fut) == PUBNUB_OK` is a true success signal; the caller does not need to
   inspect the body shape.

## Transport diagnostic-body contract

When a transport reports `PUBNUB_HTTP_ERROR` with `status_code == 0` (connection refused, DNS
failure, peer reset before headers, or TLS handshake failure — conditions where there is no HTTP
framing), the transport provider MUST populate the response body according to exactly one of:

- **(a) No diagnostic.** Leave `body = NULL` and `body_len = 0`.
- **(b) Bounded printable-ASCII diagnostic.** Write at most `PUBNUB_CFG_TRANSPORT_DIAG_MAX` bytes.
  Every byte must be in the set `[0x20..0x7E] ∪ {0x0A}` (printable ASCII plus newline). Control
  characters (`0x00..0x1F` except `0x0A`, and `0x80..0xFF`) are forbidden. The buffer need not be
  NUL-terminated; consumers use `body_len`.

The response-error-message path must apply a defensive clamp when `status_code == 0`: cap the body
length at `PUBNUB_CFG_TRANSPORT_DIAG_MAX`, validate each byte against the printable-ASCII set, and
return `{NULL, 0}` on any violation before the JSON-shape scanner runs, so attacker-controlled
diagnostic bytes cannot inject into logs. HTTP-framed bodies (`status_code != 0`) go to the
JSON-shape scanner without the clamp.

## Stringification (`pubnub_res_str`)

`pubnub_res_str(pubnub_res_t res)` converts an error code to a static, NUL-terminated string.

Implementation constraints:

- Dispatch uses a `switch (res)` statement with an explicit `default: return "Unknown error";`
  clause. Array-indexed lookup is forbidden because the enum is sparse (gaps between classes).
- Every case label must return a distinct string so the implementation passes
  `bugprone-branch-clone` without warnings.
- `%llu` and `%lld` support in `pn_snprintf`/`pn_vsnprintf` is always compiled in, never behind a
  toggle: a disabled path would misread the `va_list` width of a `long long` argument.
- When `PUBNUB_CFG_RES_STR == 0` (embedded profile), the function still exists and returns `""` for
  every input, so diagnostic call sites compile cleanly across all configurations.

## Producer/consumer contract

There are two producers that store a `pubnub_res_t` result on a request slot:

- **`pn_request_on_success` / `pn_request_on_failure`** — middleware and pipeline completion paths
  store the result into `slot->result`. Transport completion routing reads
  `slot->http_response.transport_error` (set by the provider) and passes it to
  `pn_request_on_failure`; when `transport_error` is zero-initialized the core defaults to
  `PUBNUB_ERR_TRANSPORT`.
- **Synchronous validation** at the public API entry point — returns `pubnub_res_t` directly and
  stores it on the `PUBNUB_FUTURE_INVALID` sentinel future so that `pubnub_future_status` on that
  sentinel returns the synchronous error.

There are two consumers:

- **`pubnub_future_status(fut)`** reads `slot->result` directly. Returns `PUBNUB_IN_PROGRESS` while
  the slot is pending or in-flight; returns the stored `pubnub_res_t` once terminal; returns
  `PUBNUB_ERR_INVALID_ARGUMENT` for the `PUBNUB_FUTURE_INVALID` sentinel.
- **`pubnub_<feature>_result_*` accessors** read the parsed result cache (`slot->feature_state`)
  only when `slot->result == PUBNUB_OK`; otherwise they return zero-valued or NULL views. The
  accessor contract is "valid on a completed future", not "valid only on a successful future" — the
  caller gates on `pubnub_future_status` first when it needs to distinguish success from failure
  before reading result fields.
