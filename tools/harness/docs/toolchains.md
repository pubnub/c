# Toolchain checks

## Select a lane

| Profile    | Selection                                                           | Required detected C compiler |
| ---------- | ------------------------------------------------------------------- | ---------------------------- |
| gcc        | Set CC to a real GNU compiler; use matching CXX when C++ is enabled | GNU                          |
| clang      | Explicit clang and clang++ resolved by CMake                        | Clang                        |
| appleclang | Explicit /usr/bin/clang and /usr/bin/clang++                        | AppleClang                   |

Each explicit lane has separate curl/socket directories and runs those C unit suites. It does not
enable the C++ wrapper or prove sanitizer coverage. A missing compiler or wrong detected identity
fails; it never falls back to another family. On macOS, use a PATH selecting installed LLVM for the
clang lane; AppleClang does not satisfy it. GCC still requires CC, as advertised by doctor.

These profiles are opt-in milestone/final checks. They are not added to edit, commit or every task.
Repository task requirements decide which compiler coverage is required. Existing SDK CI already
selects GCC/Clang on Linux and Clang on macOS; these profiles add no automatic CI job.

## Host builds and stale caches

phase, cpp, asan, tsan and their C++ counterparts use the compiler already configured in their build
directory. CC/CXX influence a fresh configuration; changing environment variables does not prove
that an existing CMake build switched compilers. Use separate directories or an intentional clean
reconfiguration. Do not silently rebuild every lane when the compiler environment changes.

The named compiler lanes pass explicit compiler paths/names to CMake (the GNU lane retains its
documented CC selection) and validate the detected compiler family. For a particular version, select
that executable/toolchain and inspect the reported version; a family match alone does not prove a
version-specific requirement.

## Effective reports

check effective --build DIR --report FILE retains the existing compiler and instrumentation fields
and adds toolchain metadata from CMake and the selected production compilation entries:

- C/C++ executable path, detected ID and version; configured target where available.
- System processor, explicit target architectures/triples and build type.
- Counts by final optimization option and recorded sanitizer/target/optimization arguments.
- unoptimized_entries counts absent optimization switches and explicit -O0 or /Od.

Missing metadata is null/empty, not inferred from the host. Architecture spellings are preserved.
check effective --expect-target-arch arm64 requires exactly that single architecture.
--expect-compiler-id verifies C and also C++ when selected production C++ entries are present.
--require-optimized rejects selected entries without an explicit optimized setting.

These are production-entry checks, not proof every dependency or test executable was instrumented.
The existing instrumentation and runtime tests remain necessary. Metadata is not a benchmark.

## Sanitizer execution

TSan configurations explicitly set Debug C/C++ flags to -g -O1 and validate production optimization.
They keep assertions enabled; no NDEBUG is added. This changes the tested optimization setting and
invalidates old evidence. ASan settings remain unchanged. Run TSan for concurrency work at a useful
milestone and for required final coverage, never merely because another checkpoint was committed.

Use timings for stage durations and explain for recorded diagnostics. Compare configure, build and
test separately. Compare native architecture, compiler/runtime version, optimization, parallelism
and the same tests before attributing a slowdown to GCC, Clang or Apple Silicon. Warm incremental
builds and cold builds answer different questions. No universal compiler speed ranking is assumed.
