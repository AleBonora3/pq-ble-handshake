# Reusing PQ-BLE v1.3

Use the Windows Central and nRF54L15 DK as the reference pair. The first milestone for a new peripheral is to run the existing client unchanged through a full handshake, two authenticated PING/PONG exchanges, a disconnect and a successful resume. Continuous telemetry is a separate milestone.

This guide covers the v1.3 protocol and the v1.3.1 maintenance update. The session API and sensor example below are design targets. See the [wire specification, provisioning procedure and test results](research/v1.3-protocol-specification.md) for the implemented protocol.

## What to take from the firmware

Start with these six translation units in [firmware/src](../firmware/src/), their matching headers and [pq_profile.h](../firmware/src/pq_profile.h). Keep them in one shared source tree. File names reflect the version that introduced a feature. Several earlier files still implement v1.3.

| Source | Responsibility | Dependency to preserve |
| --- | --- | --- |
| [pq_v1_frame.c](../firmware/src/pq_v1_frame.c) | Framing for security status, key confirmation and application records | Common profile and length checks |
| [pq_v12.c](../firmware/src/pq_v12.c) | Ephemeral ML-KEM key pair, fragments, transcript and decapsulation | PSA randomness, mlkem-native and active credential |
| [pq_v13.c](../firmware/src/pq_v13.c) | Pair identity, credential generation binding and PSK contribution | Credential supplied by the platform |
| [pq_v1_cp3.c](../firmware/src/pq_v1_cp3.c) | SHA-256, HMAC, key derivation, FINISHED verification and erasure | PSA Crypto and resume root derivation |
| [pq_v1_cp4.c](../firmware/src/pq_v1_cp4.c) | AES-GCM records, nonce and authenticated header | PSA Crypto. Decryption currently enforces the demo message types and length |
| [pq_resume.c](../firmware/src/pq_resume.c) | Ticket policy, session keys, replay detection and confirmation | Caller provides trusted connection state, identity, monotonic time and randomness |

Build the vendored [mlkem-native](../firmware/third_party/mlkem-native/VENDORED.md) through **one** additional source, `mlkem/mlkem_native.c`. Keep the subtree, provenance and license. Use the ML-KEM-768 definitions in [CMakeLists.txt](../firmware/CMakeLists.txt). The deterministic key generation entry point requires fresh cryptographic randomness from the caller.

For the Nordic reference, [the build script](../scripts/build_v1_cp3.ps1) with `-Profile v13` combines `prj.conf`, `v1_smp_l4_mlkem.conf` and `v13_application_auth.conf`. Check the generated configuration for `CONFIG_PQ_PROFILE_V13_APPLICATION_AUTH=y` and `CONFIG_PQ_RESUMPTION=y`. The profile selects version `0x13` and its domain labels. The base configuration alone does not select v1.3.

## What still ties the peripheral to Zephyr

The six files above contain protocol operations. A working peripheral also needs the session state machine, transport and credential provider currently distributed across these four files.

| Reference | Extract or adapt for a new board |
| --- | --- |
| [v12_main.c](../firmware/src/v12_main.c) | Move the state transitions and fragment order checks into a session object. Adapt GATT, deadlines, worker scheduling and advertising. Keep the connection generation check so a late worker completion cannot affect a replacement link. |
| [pq_resume_service.c](../firmware/src/pq_resume_service.c) | Separate traffic keys and counters from ticket management. This service activates **both full and resumed** sessions. Adapt notifications, bond lookup, locks and timers. |
| [pq_v1_security.c](../firmware/src/pq_v1_security.c) | Use the target stack for authenticated LE Secure Connections, 16-byte link keys, Numeric Comparison, peer identity and bond changes. Check the current link before each sensitive operation. |
| [pq_v13_provision.c](../firmware/src/pq_v13_provision.c) | Provide `pq_v13_active_credential()` and trusted enrollment. The reference uses a trusted serial cable and volatile storage. Each reboot requires reloading the credential and a new full handshake. |

Keep the platform in charge of BLE initialization. Expose a Control write request and Secure Data notifications with the [client UUIDs](../src/common/constants.py). The two disabled legacy characteristics on the DK preserve cached handles. Test discovery with a fresh bond and a restored bond before changing that layout. The current code supports one active link and one peripheral ticket.

### ESP32-S3 compile check

The six C files above and `mlkem_native.c` compiled without source changes into seven Xtensa objects in a local probe using ESP-Clang 21.1.3, `--target=xtensa-esp-elf -mcpu=esp32s3 -Os`, ESP-IDF 6.1 headers, picolibc and the two v1.3 configuration defines. A relocatable link with `ld.lld -r` left references to the C library, eleven PSA functions and `pq_v13_active_credential()`. The local TF-PSA-Crypto archive exported all eleven PSA functions. A final ESP-IDF link, runtime crypto tests and radio tests remain open.

The largest individual stack frame reported by `-fstack-usage` was 13,184 bytes in `pqble_mlkem_indcpa_enc`. Size the worker from the entire call chain and measurements on the board. For platform APIs see Espressif's [NimBLE host](https://docs.espressif.com/projects/esp-idf/en/v6.1/esp32s3/api-reference/bluetooth/nimble/index.html) and [cryptography documentation](https://docs.espressif.com/projects/esp-idf/en/v6.1/esp32s3/api-reference/protocols/mbedtls.html).

### Files outside the v1.3 port

The reference v1.3.1 build uses ten C files from `firmware/src` plus `mlkem_native.c`. The files `main.c`, `mlkem_session.c`, `mlkem_selftest.c`, `pq_secure_channel.c`, `pq_phase5.c`, `pq_phase6.c` and `pq_phase7.c` remain available for the historical profiles. The CP2 diagnostic source `pq_v1_cp2.c` is compiled by v1.0 and v1.1.

Keep `tests/`, `benchmarks/`, `experimental/`, captures and reports outside a runtime package. Keep the tests in the development repository. The C/Python interoperability fixtures in [test_v12.py](../tests/test_v12.py) and [test_v13.py](../tests/test_v13.py) are particularly useful during extraction.

## Windows Central

Run [src.central.v13](../src/central/v13.py) from the repository for the first port. It handles Windows credential storage, serial enrollment and the CLI. Use `run --device NAME --full` for the first connection, then `run --device NAME` with the same pair and peripheral boot. Use a separate credential for each device pair. Changing the advertised name alone does not change the GATT UUIDs.

Install the Central dependencies with `python -m pip install -r requirements-runtime.txt`. The native liboqs shared library must also be installed and discoverable. Use `requirements.txt` to install the test and benchmark dependencies along with the runtime.

| Task | Entry points |
| --- | --- |
| Discover, pair and subscribe | [ble_client.py](../src/central/ble_client.py), [winrt_pairing.py](../src/central/winrt_pairing.py), [v1_smp_mlkem.py](../src/central/v1_smp_mlkem.py) |
| Select full or resume | [central/resumption.py](../src/central/resumption.py), [central/v12.py](../src/central/v12.py) |
| Authenticate the session | [resume_full.py](../src/common/resume_full.py), [common/v12.py](../src/common/v12.py), [common/v13.py](../src/common/v13.py), [v1_cp3.py](../src/common/v1_cp3.py), [ml_kem.py](../src/common/ml_kem.py) |
| Protect records and tickets | [v1_cp4.py](../src/common/v1_cp4.py), [common/resumption.py](../src/common/resumption.py), [resume_store.py](../src/common/resume_store.py), [dpapi.py](../src/common/dpapi.py) |

The table gives the entry points for each operation. The Windows Numeric Comparison prompt lives in `winrt_pairing.py` and can be supplied as a callback when adapting the session runner to another board. The v0.8 SAS prompt and application adapter load on demand. Packaging the session API will still require resolving its shared framing, test and measurement dependencies and defining interfaces for alternate pairing and storage backends.

## From the demo to continuous telemetry

1. **Separate connection lifetime from the demonstration.** In `central/resumption.py`, the 30-second timeout currently wraps the whole exchange. After two round trips the client clears the keys and stops notifications. Limit the handshake deadline to establishment, give the caller ownership of the open session and keep the two pings as a regression example.
2. **Separate record protection from message semantics.** Both C and Python currently require a 16-byte PING or PONG. The peripheral handler also uses a 16-byte plaintext buffer and a 72-byte response buffer. Define allowed types, direction and bounds for a versioned telemetry extension. Keep the existing demo strict. Add an independent peripheral transmit path and a bounded receive queue on the PC.
3. **Protect the session throughout streaming.** Expose ready, send, receive and close operations. The session owns keys, nonces and independent counters for each direction. Serialize sends. Retire the session on ambiguous delivery after encryption, sequence error, invalid tag, lost link security, unsubscribe or disconnect. Clear pending data on session replacement.
4. **Keep acquisition independent.** Publish a copy of each output to a bounded telemetry queue. A second consumer on the serial queue would take records away from USB. Track acquisition gaps, queue drops and rejected encrypted records separately. Flush a batch at a sample discontinuity. Use the sample index for acquisition gaps and the protected record sequence for transport ordering.

### Example sizing for a synthetic sensor

The current profile requires ATT MTU of at least 107. For a future data record retaining the existing 128-byte plaintext ceiling and 35-byte overhead, the available bytes are `min(128, min(ATT_MTU - 3, 512) - 35)`. At MTU 247 this gives 128 bytes. At MTU 107 it gives 69 bytes.

At 256 samples/s, a proposed batch of 16 signed 32-bit samples plus an 8-byte first index and a 1-byte count takes 73 plaintext bytes. That is 16 notifications/s at 62.5 ms intervals, 108 bytes per protected value, and a minimum MTU of 111. Reduce the batch to 15 at MTU 107. Encode fields explicitly, including byte order. Preserve the current authenticated message type and sequence fields. These are sizing calculations for the extension.

## Verification before integration

- **Reference** — Run the full test suite and the [manual DK procedure](research/v1.3-protocol-specification.md#stato-del-dk). Record negotiated MTU and distinguish handshake time from scan and pairing time.
- **New target** — Verify the cryptographic backend, randomness, protocol vectors, full handshake, resume and reboot fallback. Measure actual worker stack and free heap. Keep ML-KEM off the acquisition and BLE callback stacks.
- **Streaming** — Start with synthetic data. Compare every index and value with the wired reference for ten minutes. At 256 samples/s the expected total is 153,600. Record queue high-water marks and drops. Repeat with disconnect, subscription loss, wrong credential, replay and a slow consumer. Confirm acquisition continues and no samples leave before application authentication.
- **Standalone use** — Decide how to enroll, rotate, revoke and restore credentials after power loss. Validate the 24-hour and 100-resume limits on hardware. Treat the current protocol as experimental pending independent review.
