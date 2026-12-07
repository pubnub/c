# PubNub C SDK Threat Model

Mitigations name the code that implements them. A **gap** has no implementation. Update this file
when a trust boundary, provider family, memory model or protocol ownership boundary changes.

## Scope

- In scope: request pipeline, protocol decoding, provider boundaries, memory ownership, public C and
  C++ API surface.
- Out of scope: deployment infrastructure outside the SDK runtime.

## Assets

- Subscribe/publish keys, secret keys and access tokens.
- Message payload confidentiality and integrity.
- Client availability and deterministic behavior under failure.
- Build artifact integrity and dependency trust.

## Trust boundaries

- Public API input.
- Network transport, including server responses and redirect `Location` headers.
- Provider interfaces: `transport`, `serialization`, `crypto`, `platform`, `allocator`, `logger`.
- Build and dependency supply chain.

## Threat agents and assumptions

- Network attacker able to intercept or modify traffic.
- Malicious or malformed server responses.
- Untrusted application-level input.
- Compromised third-party dependency.

Assumptions: the application protects its own keys and tokens. The platform RNG meets the quality
the crypto provider needs. TLS peer verification stays on unless the application calls
`pubnub_set_tls_skip_verify`.

## Threats and mitigations

### Malformed or hostile response parsing

- **Mitigation.** Bounds-checked parsers, typed `pubnub_res_t` errors. Fuzz targets in `tests/fuzz/`
  (base64, CBOR, HTTP parse, publish response, serialization, service error, URL encode). Subscribe
  drops a malformed batch, advances the cursor and escalates after `PN_SUBSCRIBE_MALFORMED_CEILING`
  consecutive batches.
- **Status.** Implemented.

### Header injection through origin, file URL or `Location`

- **Mitigation.** `pn_str_has_header_unsafe_byte` (CR, LF, space) at the origin setters
  (`client.c`), the redirect parser (`connection_fsm.c`) and file URL handling (`files_wire.c`).
- **Status.** Implemented.

### Timetoken or path parameter injection

- **Mitigation.** Per-endpoint validation in `*_wire*.c`. Caller strings use URL encoding or an
  explicit validator. A new `PN_ENCODE_NONE` site must validate its input.
- **Status.** Implemented.

### Redirect to an internal address

- **Hops.** Bounded by `PUBNUB_CFG_SOCKET_MAX_REDIRECTS` (0..8). Redirects are followed only for
  file downloads (`follow_redirects` is set in `files_wire.c`).
- **Host screening.** `pn_parse_redirect_url` screens the `Location` host
  (`pn_redirect_host_allowed`, `connection_fsm.c`). Literal IPv4/IPv6 hosts and
  `localhost`/`*.localhost`/`ip6-localhost`/`ip6-loopback` are classified PUBLIC < PRIVATE <
  LINK_LOCAL (169.254/16 including cloud metadata, fe80::/10) < LOOPBACK (127/8, ::1, the names
  above, 0.0.0.0/8, ::). IPv4-mapped/compatible and NAT64 forms use the embedded IPv4.
- **Rule.** A LINK_LOCAL or LOOPBACK target is refused unless the current effective host is of the
  same or a more sensitive class: a public, DNS or private origin cannot be redirected to loopback
  or the metadata address, while a loopback origin (local development) keeps working.
- **Private targets.** PRIVATE targets (10/8, 172.16/12, 192.168/16, fc00::/7, fec0::/10) are always
  allowed so on-prem setups (file storage behind a private address, split-horizon DNS, internal mock
  servers) keep working.
- **Refused hosts.** Non-canonical numeric hosts (`2130706433`, `0x7f.1`, `0177.0.0.1`, `127.1`,
  trailing dot), malformed bracket literals, `@`/`%`, empty hosts, spans of
  `PUBNUB_CFG_MAX_HOSTNAME_LEN` bytes or more (the resolver sees a truncated name) and header-unsafe
  host bytes.
- **Failure.** A refusal fails the request with `PUBNUB_HTTP_ERROR` / `PUBNUB_ERR_TRANSPORT`, like
  the https-to-http downgrade refusal. An ordinary unparseable `Location` (no `://`, unsupported
  scheme) still returns the 3xx to the caller.
- **Status.** Implemented for loopback and link-local literals.
- **Limits.** A DNS name is never screened: one that resolves to loopback, link-local or a private
  address passes, and an origin reached through a DNS name counts as PUBLIC. Private ranges are not
  blocked, including the AWS IPv6 metadata address `fd00:ec2::254` (in fc00::/7). 100.64/10,
  multicast and IPv6 transition prefixes other than mapped, compatible and NAT64 (6to4, Teredo) are
  not classified.

### Credential leakage in memory

- **Mitigation.** `secure_zero` platform hook, zeroizing string free in `pn_string.h`, crypto key
  state wiped on teardown (`providers/crypto/mbedtls/`).
- **Status.** Implemented.

### Credential leakage in logs

- **Mitigation.** None: no log redaction exists in `src/` or `include/`. Never log keys or tokens.
- **Status.** **gap**.

### Traffic interception or tampering

- **Mitigation.** `PUBNUB_ENABLE_SECURE_TRANSPORT` is on in the `full`, `minimal` and `embedded`
  profiles. Peer verification is on by default in the OpenSSL and mbedTLS backends.
  `pubnub_set_tls_skip_verify` disables it and removes MitM protection.
- **Status.** Implemented, application-controlled.

### Crypto misuse or downgrade

- **Mitigation.** Explicit crypto provider contract. No FIPS profile exists.
- **Status.** Partial.

### Queue or memory exhaustion

- **Mitigation.** Compile-time bounds: `PUBNUB_CFG_MAX_IN_FLIGHT_REQUESTS`,
  `PUBNUB_CFG_SOCKET_DECOMP_MAX_BUFFER_SIZE`, arena budgets. Overflow returns a typed error.
- **Status.** Implemented.

### Memory corruption from `select()` with high fd values

- **Mitigation.** POSIX transports use `poll()`; `select()` is allowed only on Windows (owner:
  20-api-security-reliability-quality-rules.md § Socket polling safety (POSIX transport)).
- **Status.** Implemented.

### Supply-chain compromise

- **Mitigation.** None: no dependency, SBOM or provenance scanning is configured under `.github/`.
- **Status.** **gap**.

## Security verification

- Unit tests for security-sensitive paths.
- Static analysis (`clang-tidy`) and warnings as errors.
- Sanitizer profiles (`asan`, `tsan`) where supported.
- Fuzzing of the protocol decoding boundaries listed above.
