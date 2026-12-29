# Reusable harness CLI

## Entry point

This workspace builds the reusable `harness` executable. Language adapters are listed in
docs/adapters.md and are part of this shared software. Repository custom checks are independently
configured executables, not compiled project adapters.

```sh
cargo build --locked --release -p harness-cli --bin harness
./target/release/harness help --json
./target/release/harness capabilities --adapter python
```

To install the harness in another project, follow [Install the harness](docs/install.md). No client,
external tool or package is installed implicitly. Native operations require their own tools and
suitable OS.

## Guides

- [Install the harness](docs/install.md): setting up the harness in another repository.
- [Agent guide](docs/agent-guide.md): discovery, work and acceptance for a coding agent.
- [Command reference](docs/reference.md): command semantics, measurement and legacy commands.
- [Machine discovery](docs/machine-interface.md): JSON fields, focused requests and success meaning.
- [Language adapters](docs/adapters.md): available native tools and report formats.
- [Architecture](docs/ARCHITECTURE.md): reusable source ownership and executable extension protocol.
- [Maintenance](docs/maintenance.md): safe changes, failure contracts and evidence semantics.

SDK operators start with ../harness/README.md in the SDK checkout. Do not copy SDK review roles or
profile names into another project. Client event support is optional: HARNESS_CLIENT accepts claude
(the default), codex, cursor and none. With none, the same explicit task, verification, review and
completion workflow is used without hooks.
