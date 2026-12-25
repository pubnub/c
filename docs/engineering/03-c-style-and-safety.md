# C Style, Static Analysis, and Struct-Safety Rules

## Struct initialization and field access safety

Before accessing a struct field or assigning `NULL` / zero to a field, trace how the struct instance
is initialized (or could remain uninitialized) in all reachable code paths:

1. **Identify the initialization site**: find the constructor, `_init` function, `memset`, compound
   literal, or designated initializer that populates the struct. If none exists on a reachable path,
   flag as unsafe.
2. **Check ownership semantics**: if the field being cleared (`= NULL`, `= 0`) is a pointer that may
   own heap memory or a handle that requires release, verify that a corresponding free/release
   precedes the clearing — or that the field is documented as non-owning.
3. **Check partial-init paths**: if the struct can be partially initialized (e.g., early-return
   after setting some fields), verify the accessed field is on the always-initialized path.
4. **Zero-init is not always safe to assume**: `calloc` and `= {0}` produce zero bits, but
   `malloc` + manual field assignment may leave unset fields indeterminate. Do not assume fields are
   zero unless the initialization guarantees it.

When initialization is uncertain, trace and repair the initialization path. A NULL guard does not
make an uninitialized pointer safe to read. Document proven invariants.

### Prefer `= {0}` over `memset` for initial declarations

- **Initial zero:** `pubnub_http_request_t request = {0};` (arrays: `= {{0}}`), never a declaration
  followed by `memset`.
- **Re-zeroing an already-used struct** (for example a pool slot): `memset` is acceptable.
- **Designated initializers** (`= { .field = val }`) are preferred over `= {0}` plus assignments
  when all non-zero fields are known at the declaration.
- Migrate an existing `memset`-at-declaration when you edit that code.

## Portability macros

- `include/pubnub/pubnub_compat.h` hosts the C99/C11 portability macros.
- Use `PUBNUB_STATIC_ASSERT(cond, msg)` for every compile-time assertion. Never use raw
  `_Static_assert` or hand-rolled typedef tricks.

## Code formatting and static analysis

- C sources must pass `.clang-format` and `.clang-tidy` unchanged; the configuration files are the
  rule. Format through `bash tools/clang-format.sh`.
- **Yoda conditions are mandatory.** In `==` and `!=` comparisons with a compile-time constant
  (literal, `NULL`, enum value, macro), put the constant on the left: `NULL == ptr`,
  `CURLE_OK != rc`.
- **Declaration placement.** When a variable is assigned later in the block, declare it at the top
  of the block, because vendor toolchains in C90 or strict mode may reject mixed declarations. A
  variable initialized at its first use may be declared there. Keep the style of the surrounding
  function; do not move existing declarations only for this rule.

- Do **not** format `.h.in` template files — CMake `@VAR@` substitution tokens are corrupted by
  clang-format.
- Wrap `extern "C"` with `// clang-format off` / `// clang-format on` to prevent non-idempotent
  blank-line insertion (`SeparateDefinitionBlocks` bug):
  ```c
  #ifdef __cplusplus
  // clang-format off
  extern "C" {
  // clang-format on
  #endif
  /* ... declarations ... */
  #ifdef __cplusplus
  // clang-format off
  }
  // clang-format on
  #endif
  ```
