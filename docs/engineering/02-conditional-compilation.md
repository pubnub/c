# Feature-Toggle and Conditional Compilation Rules

## Feature-toggle conditional compilation

### Toggle definition contract

All `PUBNUB_ENABLE_*` toggles are defined to exactly `0` or `1` via `#cmakedefine01` in
`config.h.in`. They are NEVER undefined. Code may use them in both preprocessor (`#if`) and runtime
(`if`) contexts without guarding against undefined-macro errors.

### Preferred pattern: runtime-constant guard

For code paths that check a toggle alongside a runtime condition (feature-hint fields, configuration
flags, request properties), use the toggle as a runtime constant in a normal `if` statement:

```c
if (PUBNUB_ENABLE_COMPRESSION && request->accept_compressed) {
    curl_easy_setopt(easy, CURLOPT_ACCEPT_ENCODING, "");
}
```

This is the **default pattern** for feature-gated behavior at call sites: line numbers in logs stay
the same in every feature configuration and the disabled branch is eliminated.

**Rules for this pattern:**

- The toggle macro must appear as the LEFT operand of `&&` (short-circuit ensures the runtime
  operand is never evaluated when disabled).
- The disabled path must have no observable side effects (the compiler eliminates it, but the source
  must read as safe regardless).
- When multiple toggles gate the same block, chain them:
  `if (PUBNUB_ENABLE_CRYPTO && PUBNUB_ENABLE_FILES && request->encrypt_file) { ... }`
- **Calls to conditionally-compiled functions require compile-and-link evidence.** Supported
  compiler/configuration combinations must prove that a disabled constant branch introduces no
  unresolved symbol, including Debug builds without optimization. Do not infer this guarantee from C
  syntax checking or a single optimized host build. The function declaration must be visible in a
  header (for type-checking), but the definition (in a conditionally-compiled `.c` file) need not
  exist. This means `#if` is NOT required at call sites merely because the callee is compiled
  conditionally — the runtime-constant pattern handles it:
  ```c
  /* signature_middleware.c is excluded from the build when toggle is 0,
   * but this compiles and links cleanly because the branch is eliminated. */
  if (PUBNUB_ENABLE_CRYPTO_SIGNATURES && NULL != secret_key) {
      layers[count] = pn_middleware_signature_create(...);
  }
  ```

### Assigning toggles as values

Toggles may be assigned directly to struct fields or variables:

```c
slot->http_request.secure = PUBNUB_ENABLE_SECURE_TRANSPORT;
```

This is valid because the toggle is always a well-defined integer constant (0 or 1).

### When to use `#if` instead

Use preprocessor `#if PUBNUB_ENABLE_*` guards only when:

1. **Whole-function conditional bodies** — when a function's ENTIRE body is feature-dependent and
   there is no runtime condition to pair with:
   ```c
   static void pn_retry_resolve_defaults(pubnub_config_t* cfg)
   {
   #if PUBNUB_ENABLE_RETRY
       if (cfg->retry_configuration.policy == PUBNUB_RETRY_NONE) {
           return;
       }
       /* ... real implementation ... */
   #else
       (void)cfg;
   #endif
   }
   ```
2. **Include directives** for feature-specific headers.
3. **Static/file-scope data** (lookup tables, format strings) that would waste `.rodata` space when
   unused.
4. **Entire translation units** controlled by CMake — CMake should simply not compile the module's
   sources when the feature is disabled.

### Rules for `#if`-guarded function bodies

- **In-file `#if`/`#else` is the default.** Keep both paths in the same `.c` file.
- **Single function definition** with conditional body. Do not duplicate the function signature in
  `#if` and `#else` branches — write the signature once, put the `#if`/`#else` inside the function
  body.
- The disabled-path (`#else`) must be trivially safe: no allocation, no locks, no I/O, bounded O
  (1). Use `(void)param;` to suppress unused-parameter warnings.
- Disabled-path return values: return the "nothing to do" success value (e.g., `PUBNUB_OK` for
  status, `NULL` for pointers). Return `PUBNUB_ERR_NOT_SUPPORTED` only when the caller explicitly
  needs to know the feature is absent.
- Disabled-path functions with output parameters: zero-initialize all outputs before returning.
- When a feature-dependent function has only one caller, make it `static` in the caller's file — no
  separate header or file needed.

### Prohibited patterns

- Do NOT use `#ifdef PUBNUB_ENABLE_*` — all toggles are always defined (to 0 or 1), so `#ifdef` is
  always true and is a bug.
- **Do not create separate `_stub.c` files.**
- **Do not use weak symbols** (`__attribute__((weak))`) for internal toggles — MSVC and some
  embedded toolchains (IAR, older ARM Compiler) do not support them portably.
- Do NOT wrap call sites in `#if` when the runtime-constant-guard pattern applies.
- **Verify toggle scope before applying.** Before guarding a code path with a `PUBNUB_ENABLE_*`
  toggle, confirm the toggle semantically controls THAT specific code path — not merely related
  functionality in a different subsystem.

  The test: "If I set this toggle to 0, does it make THIS code path impossible?" If the path belongs
  to a different subsystem that can still operate independently, the toggle is wrong.

  Concrete negative example:
  - `PUBNUB_ENABLE_CUSTOM_DNS` controls whether the **socket transport** uses its built-in UDP
    resolver. It has NO relationship to the **curl transport**'s `CURLOPT_DNS_SERVERS` path —
    libcurl resolves DNS independently of what the socket transport does.
  - WRONG: `if (PUBNUB_ENABLE_CUSTOM_DNS && transport->user_dns_primary)` in curl transport
  - CORRECT: `if (NULL != transport->user_dns_primary)` — the pointer itself controls the behaviour;
    the socket transport's resolver mode is irrelevant

  When the correct guard is a runtime NULL-check or field check, use that directly. Reserve
  `PUBNUB_ENABLE_*` guards for code paths that are genuinely impossible or undefined when the toggle
  is OFF (e.g. the UDP socket itself, the `pn_dns_resolver_t` usage, the address-parsing helpers
  that only exist inside `#if PUBNUB_ENABLE_CUSTOM_DNS`).

## Feature-hint fields in shared structs (ABI stability)

When a compile-time feature toggle (`PUBNUB_ENABLE_*`) introduces small flag/hint fields on shared
structs (types declared in `include/pubnub/` or passed between SDK layers):

- **Fields ≤ 8 bytes per feature SHOULD be unconditionally present** (no `#if` guard around the
  field declaration), so a consumer built with other toggles sees the same `sizeof` and layout.
- **The feature toggle controls behavior, not field presence.** Code that acts on the field uses
  `if (PUBNUB_ENABLE_X && field) { ... }`.
- **Prefer narrow types:** feature-hint fields SHOULD be `uint8_t` or `uint16_t`. Fields larger than
  2 bytes require explicit justification that they cannot be represented as a narrow flag/enum and a
  `PUBNUB_STATIC_ASSERT` proving the actual struct size delta on the smallest target.
- **Total unconditional overhead per struct must not exceed 32 bytes** from all feature-hint fields
  combined. If a feature needs more per-request state, use a pointer to separately-managed storage
  (which CAN be `#if`-guarded since it doesn't affect the parent struct's layout).
- **Applies only to shared/interface structs** — types in `include/pubnub/` headers or types passed
  across layer boundaries (request/response descriptors, config structs). Internal-only structs
  under `src/` may freely use `#if` around fields when the cost matters.
- **Default initialization:** unconditionally-present feature-hint fields must have a safe
  zero-means-disabled semantic. Code that zero-initializes the struct (via `= {0}` or `memset`)
  implicitly disables all feature hints.
- **Verify with `PUBNUB_STATIC_ASSERT`:** when adding unconditional fields, verify at the definition
  site (or in a test) that `sizeof(struct)` did not grow beyond expected padding absorption.
- Large per-feature storage (for example a 4096-byte workspace) stays `#if`-guarded.
