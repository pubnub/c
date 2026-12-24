# TLS CA certificates

The SDK verifies the server certificate on every TLS connection unless the application calls
`pubnub_set_tls_skip_verify`. Roots are chosen at build time by
`src/providers/transport/socket/tls/certs/sources.cmake`.

## Where the roots come from

1. **`PUBNUB_TLS_CA_CERT_FILE`** (CMake cache variable). When set, CMake reads that PEM file at
   configure time and generates a loader that embeds its certificates. It replaces the platform
   loader on every platform.
   - The path is a file on the build machine, not on the device.
   - A relative path is resolved against the top-level source directory.
   - It works with the mbedTLS backend only.

2. **Platform loader**, used when the variable is empty:

   | Platform                                    | Roots                                                            |
   | ------------------------------------------- | ---------------------------------------------------------------- |
   | Windows                                     | Windows certificate store                                        |
   | macOS                                       | `/etc/ssl/cert.pem` or Homebrew certificate bundles              |
   | Linux, FreeBSD                              | System CA bundle files                                           |
   | ESP-IDF                                     | ESP-IDF certificate bundle (`CONFIG_MBEDTLS_CERTIFICATE_BUNDLE`) |
   | Zephyr                                      | Bundled `pubnub_roots.pem`                                       |
   | FreeRTOS without ESP-IDF, unknown platforms | None                                                             |

3. **No default roots.** On platforms without a loader, CMake prints a warning and TLS verification
   fails until the application provides roots with `PUBNUB_TLS_CA_CERT_FILE` (mbedTLS) or
   `pubnub_set_tls_ca_bundle()`.

At run time, `pubnub_set_tls_ca_bundle(ctx, ca_pem)` replaces the CA bundle for connections opened
after the call; `NULL` reverts to the platform roots.

## Zephyr default bundle

On Zephyr, `PUBNUB_TLS_CA_CERT_FILE` defaults to
`src/providers/transport/socket/tls/certs/pubnub_roots.pem`, which holds the roots that cover the
PubNub endpoints:

| Root                                               | SHA-256 fingerprint                                                                               | Covers                                |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------- | ------------------------------------- |
| Starfield Root Certificate Authority - G2          | `2C:E1:CB:0B:F9:D2:F9:E1:02:99:3F:BE:21:51:52:C3:B2:DD:0C:AB:DE:1C:68:E5:31:9B:83:91:54:DB:B7:F5` | `api.pubnub.com`, `pubsub.pubnub.com` |
| Starfield Services Root Certificate Authority - G2 | `56:8D:69:05:A2:C8:87:08:A4:B3:02:51:90:ED:CF:ED:B1:97:4A:60:6A:13:C6:E5:29:0F:CB:2A:E6:3E:DA:B5` | `ps.pndsn.com`, `ps*.pubnubapi.com`   |
| Amazon Root CA 1                                   | `8E:CD:E6:88:4F:3D:87:B1:12:5B:A3:1A:C3:FC:B1:3D:70:16:DE:7F:57:CC:90:4F:E1:CB:97:C6:AE:98:19:6E` | `ps.pndsn.com`, `ps*.pubnubapi.com`   |
| Amazon Root CA 3                                   | `18:CE:6C:FE:7B:F1:4E:60:B2:E3:47:B8:DF:E8:68:CB:31:D0:2E:BB:3A:DA:27:15:69:F5:03:43:B4:6D:B3:A4` | AWS ECDSA chains                      |

- Keep Amazon Root CA 3: chains can rotate within the Starfield and Amazon PKI, including ECDSA.
- `CONFIG_MBEDTLS_BUILTIN_ROOT_CERTIFICATES` is not needed; it adds the full Mozilla root set to
  flash.
- To rotate roots without a firmware update, the application passes a PEM from its own storage to
  `pubnub_set_tls_ca_bundle()`. Whoever can write that PEM controls which servers the device trusts.
- To reduce flash and mbedTLS heap, set `PUBNUB_TLS_CA_CERT_FILE` to a PEM with only the roots your
  endpoints chain to.

## Partial parse behavior

The generated loader succeeds when at least one certificate parses; the rest stay trusted and a
handshake that needs a missing root fails at run time. The CTest cases `ca_bundle_pubnub_roots` and
(for a custom file) `ca_bundle_custom` run `tests/scripts/check_ca_bundle.sh`, which checks that
every certificate parses, is not expired, verifies its own signature when self-signed, and that the
count matches. It needs the `openssl` command line tool and is skipped with a message without it.

## Updating the bundled roots

1. Download each root from its publisher: Starfield Root G2 from
   `https://certs.godaddy.com/repository/sfroot-g2.crt.pem`, Starfield Services Root G2 from
   `https://www.amazontrust.com/repository/SFSRootCAG2.pem`, Amazon Root CA 1 from
   `https://www.amazontrust.com/repository/AmazonRootCA1.pem` and Amazon Root CA 3 from
   `https://www.amazontrust.com/repository/AmazonRootCA3.pem`.
2. Check each fingerprint with `openssl x509 -in cert.pem -noout -fingerprint -sha256`.
3. Replace the block in `pubnub_roots.pem` in your own editor, because the host permission rules and
   `.claude/hooks/protect-files.sh` refuse an agent's edit of that file, then run the
   `ca_bundle_pubnub_roots` test.
