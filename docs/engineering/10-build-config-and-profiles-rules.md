# Build, Config, and Profile Rules

## Build system policy

- CMake is the primary build system.
- Default build should produce a minimal secure core.
- Feature toggles must be explicit CMake options (for example `PUBNUB_ENABLE_PRESENCE`,
  `PUBNUB_ENABLE_PAM`, `PUBNUB_ENABLE_CRYPTO`, `PUBNUB_ENABLE_FILES`, `PUBNUB_ENABLE_CPP_WRAPPER`).
- Symphony is a compatibility path, not a required CI gate; keep build/provider wiring compatible
  with Symphony toolchains and bundled libraries.

## CMake formatting

- All `CMakeLists.txt` and `*.cmake` files are formatted with **gersemi** (`.gersemirc` in the repo
  root is authoritative): 100-column limit, 4-space indent, no column alignment of values.
- Do not align CMake arguments into columns by hand; the formatter removes the alignment.
- The post-edit hook formats each `CMakeLists.txt` or `*.cmake` file you change with Edit or Write.
  Check it with `bash tools/harness.sh check cmake-format --file F`, or run
  `bash tools/harness.sh verify --profile edit` for every changed file. Never run `gersemi`
  directly.
- There is no operation that reformats every CMake file at once. If you need one, STOP and write a
  gap note (command tried, capability expected, why existing operations cannot do it); do not run
  `find ... | xargs gersemi`.

## CMake target naming convention

- **`pubnub_*`** = public/exported targets (linked by SDK consumers, installed, or part of the
  user-facing contract): `pubnub`, `pubnub_public_headers`, `pubnub_cpp`, `pubnub_provider_*`,
  `pubnub_logger_mux`.
- **`pn_*`** = internal targets (implementation detail, never exported or installed): `pn_core`,
  `pn_core_runtime`, `pn_core_middleware`, `pn_feature_*`, etc.

CMake **variables**:

- **`PUBNUB_*`** = CACHE variables and user-facing configuration (`PUBNUB_CFG_*`, `PUBNUB_ENABLE_*`,
  `PUBNUB_PROVIDER_*`, `PUBNUB_BUILD_TESTS`).
- **`PN_*`** = file-local helper variables in internal CMakeLists.txt (e.g., source lists,
  intermediate values). These are never in the cache and never visible to consumers.

Additional target prefixes:

- **`example_<feature>_<style>`** = example/demo executables: `example_publish_cooperative`,
  `example_subscribe_async`, `example_history_sync`. The `<feature>` segment matches the feature
  directory name; `<style>` describes the consumption pattern (`cooperative`, `sync`, `async`,
  `callback`, etc.).
- **`test_<scope>_<name>`** = test executables: `test_feature_publish_units`,
  `test_core_pipeline_units`, `test_provider_curl_units`.

Rules:

- Internal OBJECT and STATIC libraries that are only linked into the aggregate `pubnub` target (or
  consumed by tests) must use the `pn_` prefix.
- Provider targets use `pubnub_provider_*` because they are user-selectable contracts.
- Internal CMake functions and macros use `_pn_`.
- Never add `install()` or `export()` rules for `pn_*` targets.

## CMakeLists.txt structure and hygiene

When you edit a `CMakeLists.txt`, verify and fix the whole file's structure.

### Statement ordering

Every `CMakeLists.txt` must follow this top-to-bottom order:

1. `cmake_minimum_required` / `project` (top-level only).
2. Options and cache variables (`option()`, `set(... CACHE ...)`).
3. `find_package` / `include` / `FetchContent` — external dependency resolution.
4. Target definitions (`add_library`, `add_executable`).
5. Target properties (`target_sources`, `target_include_directories`, `target_compile_definitions`,
   `target_compile_options`, `target_link_libraries`).
6. `add_subdirectory` calls — ordered by dependency graph:

- Third-party / vendored dependencies first.
- Libraries leaf-to-root (providers → core → features).
- Executables / examples.
- Tests last (guarded by build option).

7. Install rules (`install(...)`) at the bottom.

Within a group of peers at the same dependency level, use alphabetical order as tiebreaker.

### No wasteful or dead operations

- Do not call `find_package`, `include`, or `FetchContent` for packages/modules that are not
  actually used by any target in the current file or its subdirectories.
- Remove stale `find_package` / `include` calls when the dependency they served is deleted.
- Do not set variables that are never read.
- Do not define options that have no effect on the build.

### Scope discipline

- Use `PRIVATE` for anything that is an implementation detail of the target.
- Use `PUBLIC` only when downstream consumers (targets that link against this one) genuinely need
  the property (include path, compile definition, linked library).
- Use `INTERFACE` only on interface libraries or for properties that apply exclusively to consumers,
  not the target itself.
- Never use bare `target_link_libraries(target lib)` without a scope keyword — always specify
  `PRIVATE`, `PUBLIC`, or `INTERFACE`.
- Never use `include_directories()` or `link_libraries()` (directory-scope commands) — always use
  the target-scoped equivalents.

### General hygiene

- Prefer generator expressions over `if()`/`else()` for per-config or per-platform properties when
  the logic is simple (e.g., `$<$<CONFIG:Debug>:-g>`).
- Use `target_sources` with relative paths; do not `file(GLOB ...)` for source lists — explicit
  source lists make dependency tracking deterministic.
- Keep `CMakeLists.txt` files focused: one logical target per file where practical. Split when a
  file exceeds ~100 lines or manages unrelated targets.

## Provider selection policy

- Provider families are selected via explicit options:
  - `PUBNUB_PROVIDER_TRANSPORT`
  - `PUBNUB_PROVIDER_SERIALIZATION`
  - `PUBNUB_PROVIDER_CRYPTO`
  - `PUBNUB_PROVIDER_LOGGER`
  - `PUBNUB_PROVIDER_ALLOCATOR`
  - `PUBNUB_PROVIDER_PLATFORM`
- Exactly one implementation per required provider family must resolve for each profile.
- Configuration must fail if required provider families are unresolved.
- Build output must print resolved provider selection to avoid ambiguous binaries.
- TLS is not a provider family: `PUBNUB_ENABLE_SECURE_TRANSPORT` (ON by default) compiles the
  transport's TLS stack in or out. Payload crypto and signing belong to the crypto provider.
- Multiple ordered serialization fallbacks are allowed and must resolve deterministically.
- Hosted profiles prefer an OpenSSL-backed crypto provider when available.
- `PUBNUB_PROVIDER_CRYPTO=none` requires `PUBNUB_ENABLE_CRYPTO=OFF`; CMake rejects the other
  combination at configure time.

## Formatter selection

- `PUBNUB_CFG_MINIMAL_FORMATTER` selects the formatter behind `pn_snprintf` and `pn_vsnprintf`: `0`
  uses libc, `1` uses the bundled minimal formatter (about 400 bytes; supports `%s`, `%d`, `%u`,
  `%x`, `%%`). Embedded profile defaults to `1`; hosted defaults to `0`.
- All SDK code uses `pn_snprintf` or `pn_vsnprintf`, never libc `snprintf` or `vsnprintf`, so the
  embedded footprint stays fixed.

## Profiles

- Named profiles: `full`, `minimal`, `embedded`, each with memory/latency budgets.
- Support both hosted heap-managed mode and embedded preallocated/no-heap mode (per-context/request
  pools, fixed buffers).
- Memory budgets and limits (buffer sizes, concurrency) are build flags.
- No profile may require static/global context storage.

## Memory model and allocator usage rules

The allocator vtable has two tiers. **SDK core code uses both tiers on all platforms identically** —
the difference between hosted and embedded is in the provider implementation, never in which vtable
entry the core calls.

### Calling convention (for SDK core code, features, and middleware)

- **`buf_acquire` / `buf_release` / `buf_grow`**: use for per-request working memory that is
  acquired at request start and released at request end. This includes transport RX buffers,
  serialization output buffers, and middleware scratch space. Always use a purpose tag.
- **`alloc` / `realloc` / `free`**: use for structural objects that live for the context lifetime or
  longer (middleware structs, duplicated config strings, internal bookkeeping). Also use for objects
  whose size is not known until runtime and does not fit a purpose category.

The decision rule is lifetime, not platform:

- Short-lived (one request cycle) → `buf_acquire` / `buf_release`
- Long-lived (context or session lifetime) → `alloc` / `free`

Do NOT branch on profile/platform to decide which tier to call. The same core code path must work
for both hosted (stdlib malloc) and embedded (arena/pool) allocator implementations; on an arena,
`realloc` and `buf_grow` are often NULL.

### Concurrency constraint

- Purpose-tagged buffer pools MUST support N simultaneous outstanding buffers of the same purpose,
  where N = `PUBNUB_CFG_MAX_IN_FLIGHT_REQUESTS`. A `buf_acquire` call when all N slots of that
  purpose are in use returns `data=NULL, cap=0` (backpressure signal).
- The slot pool depth, pipeline in-flight limit, and allocator pool depth MUST be coordinated: all
  three must agree on the same N.
- Total embedded memory budget per context is deterministic at compile time:
  `N × (PUBNUB_CFG_RESPONSE_BUFFER_SIZE + PUBNUB_CFG_OBJECT_BUFFER_SIZE + PUBNUB_CFG_SCRATCH_BUFFER_SIZE) + bump_budget`.
- When implementing or reviewing features that allocate working memory, always verify the allocation
  is compatible with N concurrent requests (not just the single-request case).

## Concurrency and backpressure

- Do not hardcode one-request-per-context behavior.
- In-flight and pending limits are configurable per context; reaching them gives explicit bounded
  backpressure.
- Every supported profile allows at least 2 in-flight requests per context; hosted profiles default
  above 2.

## Timeout model

Resolution order: per-request override, then endpoint default, then global transport default.

## CI and local-run parity

- Every required CI gate must have a documented local execution path (for example via a harness
  profile or check).
- CI configuration changes must include matching local commands so checks remain runnable during
  active development.
