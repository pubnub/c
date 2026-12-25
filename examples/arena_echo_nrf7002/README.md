# PubNub arena echo on nRF7002 DK

Publishes and receives a message on an nRF7002 DK (nRF5340 application core) using the
arena allocator and the embedded profile.

## Build and flash

Use a Zephyr/nRF Connect SDK (NCS) v3.3.x environment.

```sh
source <path-to>/zephyr-venv/bin/activate
export ZEPHYR_BASE=<ncs>/zephyr
export ZEPHYR_SDK_INSTALL_DIR=<path-to>/zephyr-sdk-<version>
export ZEPHYR_TOOLCHAIN_VARIANT=zephyr

cd <ncs>
west build --pristine -b nrf7002dk/nrf5340/cpuapp -d <build-dir> <repo>/examples/arena_echo_nrf7002
west flash -d <build-dir>
```

- `west flash` rebuilds from the current sources before flashing. The runner is `nrfutil`.
- The application console is the higher-numbered J-Link CDC serial port.

## Credentials

`boards/nrf7002dk_nrf5340_cpuapp.conf` holds the WiFi and PubNub settings
(`CONFIG_PUBNUB_EXAMPLE_*`). Do not put real credentials into the tracked file. Build from a
copy of the repository outside the working tree and edit the board conf in that copy.

## Notes

- `CONFIG_NET_MAX_CONN` must stay at or above `CONFIG_NET_MAX_CONTEXTS`. Connect/close churn
  keeps connection entries in TIME_WAIT. A small pool makes `zsock_connect()` fail with
  `-ENOENT` on every address, and the request ends with `PUBNUB_ERR_TRANSPORT`. `prj.conf`
  explains the sizing.
- The embedded profile builds with `THREAD_SAFETY` off: cooperative mode and poll timeout 0.
  The wake pipe and TLS handshake interest narrowing apply only with a background thread.
