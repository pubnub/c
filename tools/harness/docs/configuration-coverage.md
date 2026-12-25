# Feature and dependency coverage

## Select checks by the change

Compiler, transport, feature and dependency coverage are separate dimensions. Curl/socket success
does not establish every combination. Use these profiles at a coherent milestone or final handoff;
do not repeat the matrix at each edit or checkpoint commit.

| Change                                                | Profiles to consider                         |
| ----------------------------------------------------- | -------------------------------------------- |
| Default hosted behavior                               | `phase`                                      |
| Feature gates, public headers or portability          | `portable`                                   |
| Wrapper feature gates                                 | `cpp`, `cpp-features-off`, `portable`        |
| Crypto provider backend (MbedTLS) or AES-GCM          | `portable`                                   |
| Dependency resolution or provider constraints         | `config-contracts`, affected normal build    |
| Optional TLS/crypto/compression dependency boundaries | `no-optional-deps`, affected normal build    |
| Compiler support                                      | Selected `gcc`, `clang` or `appleclang` lane |

Record required profiles in the task plan. This table guides selection; it does not remove existing
task requirements. Use focused tests during iteration. CI can invoke the same profiles and should
run unavailable platform/device combinations. These profiles add no CI jobs or automatic final
requirements.

## Existing feature matrix

`portable` already covers minimal C99/C11 tests, embedded-host compilation, retry/result-string
disabled tests, wrapper-OFF C-only tests and C99 syntax checks. `cpp-features-off` covers the
wrapper with optional API features disabled. These are curated configurations, not every feature
pair. The embedded-host lane is not a device result. Add a targeted ON/OFF or combination check when
a change introduces a new feature dependency; do not expand the full Cartesian product by default.

## Configuration contracts

```sh
bash tools/harness.sh verify --profile config-contracts
```

This offline profile calls actual repository CMake resolver and provider-validation functions in
five isolated projects: optional OpenSSL discovery disabled (success), required discovery disabled
(failure), relative OpenSSL library directory without a root (failure), cJSON with arena allocation
(failure), and jsmn with arena allocation (success). It does not build or run the SDK.

Each expected failure must have the intended diagnostic and a nonzero numeric exit code. Unexpected
success, an unrelated error, missing CMake or timeout fails the stage. Each probe starts with a new
cache under its run directory and writes a full log there. Use
`explain RUN --stage dependency-contracts` for the stage summary and log locations.

## Build with optional dependencies disabled

```sh
bash tools/harness.sh verify --profile no-optional-deps
```

This builds the minimal socket configuration with TLS, crypto, compression and the wrapper OFF.
CMake discovery of OpenSSL, MbedTLS, CURL, ZLIB and nlohmann_json is explicitly disabled. Effective
configuration assertions follow the build. Tests and examples are disabled, so the evidence tag is
`optional-dependencies-disabled-build`, not unit-test coverage.

The pinned cJSON source and system platform/toolchain remain required. This is discovery isolation,
not a fully dependency-free or offline SDK build. Fetched-source setup may need network access. For
stronger absence checks, CI should use an image without the optional headers/libraries and with
required fetched sources prepared. A developer machine can otherwise hide direct includes.

## Boundaries and extension

curl, zlib, mbedTLS and nlohmann may have download fallbacks. Missing discovery alone must not be
declared an expected failure for these. Test their documented fallback separately in a controlled
environment. Installed-package consumers and runtime tests remain separate coverage.

Repository checks live in `tools/harness/checks/config-contracts.cmake` and `config-probe/`; stage
definitions live in `tools/harness/policy/dependencies.json`. Add cases with a specific expected
diagnostic. The shared Rust engine schedules these ordinary argv stages, captures logs, and records
coverage; it contains no PubNub dependency rules.
