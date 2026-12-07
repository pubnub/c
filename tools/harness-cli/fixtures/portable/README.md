# Native language smoke fixtures

## Run independently

Copy one language directory into a disposable Git repository, then use the same CLI as production:

```sh
git init
git add .
git -c user.name=Fixture -c user.email=fixture@example.invalid commit -m baseline
harness --config harness.json plan --all
harness --config harness.json verify --profile phase
```

Ignore `.harness/`, build directories and language caches before committing the fixture. These are
real framework smoke tests when their tools are installed; parser/command fixtures are separate.
The file is the shared Config v1 format, not a second portable policy. The shared task, review,
completion, detached-job and hook operations work with the same configuration.

## Prerequisites

C needs CMake, CTest and a C compiler. Rust needs Cargo, Clippy and rustfmt. Python needs pytest,
Ruff and mypy in its selected interpreter environment. Ruby needs Bundler and bundle install;
retain Gemfile.lock for controlled repeat runs. Objective-C needs a Mac with Xcode 16+.

This environment does not establish native Ruby or XCTest compatibility. Native analyzer and
sanitizer checks also require their actual platform/toolchain. The fixture is not proof of SDK API,
ABI, embedded-device or service compatibility. Explicit independent review remains required by a
task contract; the fixture profile alone does not approve completion.
