#!/usr/bin/env python3
"""
PQ-BLE-HANDSHAKE — Central (Client) Entry Point.

Primary isolated hardware modes:

    --phase2-e2e
        ML-KEM-768 liboqs <-> mlkem-native BLE interoperability.

    --phase3-secure
        Pure-PQ HKDF-SHA256 + AES-256-GCM secure-channel validation.

    --phase5-auth-pq
        v0.5 authenticated pure-PQ handshake.

    --phase6-c2p
        v0.6 authenticated single bidirectional application round trip.

    --phase6-bidirectional
        v0.6 authenticated bidirectional application traffic.

    --phase7-hybrid-e2e
        v0.7 CP2 TEST-ONLY ML-KEM-768 + P-256 hybrid interoperability.

    --phase7-auth-hybrid
        v0.7 authenticated hybrid ML-KEM-768 + P-256 secure channel.

CP4 TEST-ONLY security validation is selected with:

    --phase7-auth-hybrid --phase7-negative-test-only MODE

where MODE is one of:

    sas-reject
    finished-c
    pre-auth
    c2p-tamper
    c2p-replay
    p2c-tamper
    p2c-replay

Normal authenticated Phase 5/6/7 modes require explicit human SAS
confirmation. --no-sas-confirm remains restricted to the legacy flow.
"""
import argparse
import asyncio
import logging
import sys
import time
from ..common.logging_config import setup_logging
from ..common.constants import (
    DEVICE_NAME,
    SESSION_STORE_PATH,
)
from .ble_client import BLECentralClient
from .mlkem_e2e import Phase2E2EError, run_phase2_e2e
from .phase3_secure import Phase3SecureError, run_phase3_secure
from .phase5_auth import (
    PHASE5_NEGATIVE_MODES,
    Phase5AuthError,
    Phase5NegativeTestFailed,
    Phase5NegativeTestPassed,
    run_phase5_auth_pq,
)
from .phase6_c2p import (
    PHASE6_NEGATIVE_MODES,
    Phase6BidirectionalError,
    Phase6C2PError,
    Phase6NegativeTestFailed,
    Phase6NegativeTestPassed,
    run_phase6_bidirectional,
    run_phase6_c2p,
)
from .phase7_hybrid import run_phase7_hybrid_e2e

from .v1_smp_mlkem import (
    V1_NEGATIVE_MODES,
    V1Error,
    V1NegativeTestInconclusive,
    V1NegativeTestPassed,
    run_v1_cp1,
)
from .v1_cp2 import run_v1_cp2
from .v1_cp3 import run_v1_cp3
from .v1_cp4 import run_v1_cp4
from .phase7_auth import (
    PHASE7_NEGATIVE_MODES,
    Phase7AuthError,
    Phase7NegativeTestPassed,
    run_phase7_authenticated_hybrid,
)

logger = logging.getLogger("pq-ble.central.main")


def _load_legacy_components():
    """Import the legacy full-handshake stack only when that mode is used."""
    from ..common.session_store import SessionStore
    from .handshake import CentralHandshake
    from .secure_channel import CentralSecureChannel

    return SessionStore, CentralHandshake, CentralSecureChannel


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="PQ-BLE-HANDSHAKE Central (Client)"
    )
    parser.add_argument(
        "--device",
        default=DEVICE_NAME,
        help=f"BLE device name to scan for (default: {DEVICE_NAME})",
    )
    parser.add_argument(
        "--no-sas-confirm",
        action="store_true",
        help=(
            "Skip interactive SAS confirmation in the legacy flow only; "
            "not permitted with authenticated Phase 5/6/7 modes"
        ),
    )
    execution_mode = parser.add_mutually_exclusive_group()
    execution_mode.add_argument("--v08-resume-hybrid", action="store_true",
        help="v0.8: authenticated hybrid full handshake or fresh-key application resume")
    execution_mode.add_argument("--v12-security", action="store_true",
        help="v1.2: bonded L4, ephemeral ML-KEM or authenticated application resume")
    execution_mode.add_argument("--v11-smp-l4-mlkem-resume", action="store_true",
        help="v1.1: restore authenticated SMP L4, then app resume or full ML-KEM")
    parser.add_argument("--resume-full", action="store_true",
        help="New profiles only: force full authentication and replace the application ticket")
    from .resumption import NEGATIVE_MODES
    parser.add_argument("--resume-negative-test-only", choices=NEGATIVE_MODES,
        help="New profiles only: explicit resume rejection/lifecycle experiment")
    execution_mode.add_argument(
        "--demo",
        action="store_true",
        help=(
            "Legacy/deprecated demo: send START on Control and wait for an "
            "unparsed raw firmware notification"
        ),
    )
    execution_mode.add_argument(
        "--phase2-e2e",
        action="store_true",
        help=(
            "Phase 2 ML-KEM-768 BLE interoperability test "
            "(liboqs Central to mlkem-native DK)"
        ),
    )
    execution_mode.add_argument(
        "--phase3-secure",
        action="store_true",
        help=(
            "Phase 3 real-hardware PQ secure-channel test "
            "(ML-KEM + HKDF-SHA256 + AES-256-GCM)"
        ),
    )
    execution_mode.add_argument(
        "--phase5-auth-pq",
        action="store_true",
        help=(
            "Authenticated pure-PQ v0.5 hardware handshake "
            "(transcript + SAS + bidirectional FINISHED + AES-GCM)"
        ),
    )
    execution_mode.add_argument(
        "--phase6-c2p",
        action="store_true",
        help=(
            "v0.6 Checkpoint 2: authenticated "
            "Central-to-Peripheral AES-256-GCM traffic"
        ),
    )
    execution_mode.add_argument(
        "--phase6-bidirectional",
        action="store_true",
        help=(
            "v0.6 Checkpoint 3: authenticated "
            "bidirectional AES-256-GCM traffic "
            "(3 secure round trips)"
        ),
    )
    execution_mode.add_argument(
        "--phase7-hybrid-e2e",
        action="store_true",
        help="v0.7 CP2 hybrid key-agreement interoperability (TEST-ONLY, no SAS/FINISHED)",
    )
    execution_mode.add_argument(
        "--phase7-auth-hybrid",
        action="store_true",
        help=(
            "v0.7 authenticated hybrid ML-KEM-768 + P-256 "
            "secure channel (CP3 positive flow / CP4 validation)"
        ),
    )
    execution_mode.add_argument(
        "--v1-smp-l4-mlkem",
        action="store_true",
        help=(
            "v1.0 CP1: BLE SMP Security Mode 1 Level 4 foundation "
            "(real Numeric Comparison, PQ GATT closed before L4 / open after L4). "
            "Requires the v1_smp_l4_mlkem.conf firmware profile and Windows."
        ),
    )
    parser.add_argument(
        "--phase3-negative",
        choices=("tamper", "aad", "replay"),
        default=None,
        help=(
            "Run an optional Phase 3 negative test: "
            "'tamper' flips one AES-GCM tag bit; "
            "'aad' uses a wrong session_id; "
            "'replay' submits the authenticated frame twice"
        ),
    )

    parser.add_argument(
        "--phase5-negative",
        choices=PHASE5_NEGATIVE_MODES,
        default=None,
        help=(
            "Run an isolated Phase 5 negative test: "
            "'finished-c', 'finished-p', or 'transcript'"
        ),
    )

    parser.add_argument(
        "--phase6-negative",
        choices=PHASE6_NEGATIVE_MODES,
        default=None,
        help=(
            "Run one isolated v0.6 negative test: "
            "'c2p-tamper', 'c2p-replay', "
            "'p2c-tamper', 'p2c-replay', "
            "or 'pre-auth'"
        ),
    )

    parser.add_argument(
        "--phase7-negative-test-only",
        choices=PHASE7_NEGATIVE_MODES,
        default=None,
        help=(
            "TEST-ONLY CP4 security validation; requires --phase7-auth-hybrid. "
            "sas-reject simulates rejection; other modes require human SAS acceptance. "
            "P->C mutations are receiver-local checks on real BLE responses."
        ),
    )

    parser.add_argument(
        "--v1-negative",
        choices=V1_NEGATIVE_MODES,
        default=None,
        help=(
            "v1.0 CP1 negative test; requires --v1-smp-l4-mlkem. "
            "'pre-l4-only' proves gating without pairing; 'nc-reject' expects "
            "the operator to reject the Numeric Comparison; 'just-works' offers "
            "Windows CONFIRM_ONLY with minimum ENCRYPTION (legacy mode name; "
            "this application ceremony does not prove on-air BLE Just Works)"
        ),
    )
    parser.add_argument(
        "--v1-cp2", action="store_true",
        help="TEST ONLY: ML-KEM interoperability over L4; requires --v1-smp-l4-mlkem",
    )
    parser.add_argument(
        "--v1-cp3", action="store_true",
        help="CP3 transcript + FINISHED over L4; requires --v1-smp-l4-mlkem",
    )
    parser.add_argument(
        "--v1-cp4", action="store_true",
        help="CP3 then two AES-256-GCM PING/PONG rounds; requires --v1-smp-l4-mlkem",
    )
    parser.add_argument(
        "--v1-unpair-first",
        action="store_true",
        help=(
            "v1.0: delete the Windows bond after the initial connection "
            "(deterministic cold pairing; also clear DK bonds with BUTTON 3)"
        ),
    )
    parser.add_argument(
        "--v1-pairing-timeout",
        type=float,
        default=90.0,
        help="v1.0: seconds allowed for SMP pairing including human confirmation",
    )
    parser.add_argument(
        "--mtu",
        type=int,
        default=None,
        help="Request specific MTU size (default: negotiated by stack)",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging level (default: INFO)",
    )
    args = parser.parse_args(argv)
    new_profile = args.v08_resume_hybrid or args.v11_smp_l4_mlkem_resume or args.v12_security
    if args.v12_security and args.resume_negative_test_only:
        parser.error("--v12-security supports full handshakes and authenticated resumption")
    if (args.resume_full or args.resume_negative_test_only) and not new_profile:
        parser.error("select a resumption profile for the requested option")
    if new_profile and (args.no_sas_confirm or args.phase3_negative or args.phase5_negative
            or args.phase6_negative or args.phase7_negative_test_only or args.v1_negative
            or args.v1_unpair_first or args.v1_cp2 or args.v1_cp3 or args.v1_cp4):
        parser.error("new profiles require their own options and explicit authentication")
    if args.resume_full and args.resume_negative_test_only:
        parser.error("--resume-full cannot be combined with a resume negative experiment")
    if args.resume_negative_test_only == "pre-l4" and not args.v11_smp_l4_mlkem_resume:
        parser.error("pre-l4 requires --v11-smp-l4-mlkem-resume")
    if args.v1_cp4 and (not args.v1_smp_l4_mlkem or args.v1_cp2 or args.v1_cp3 or args.v1_negative is not None):
        parser.error("--v1-cp4 requires --v1-smp-l4-mlkem; incompatible with --v1-cp2 / --v1-cp3 / --v1-negative")
    if args.v1_cp3 and (not args.v1_smp_l4_mlkem or args.v1_cp2 or args.v1_negative is not None):
        parser.error("--v1-cp3 requires --v1-smp-l4-mlkem; incompatible with --v1-cp2 / --v1-negative")
    if args.v1_cp2 and (not args.v1_smp_l4_mlkem or args.v1_negative is not None):
        parser.error("--v1-cp2 requires --v1-smp-l4-mlkem and cannot use --v1-negative")
    if (args.v1_negative is not None or args.v1_unpair_first) and not args.v1_smp_l4_mlkem:
        parser.error("--v1-negative / --v1-unpair-first require --v1-smp-l4-mlkem")
    if args.v1_smp_l4_mlkem:
        if args.no_sas_confirm:
            parser.error("--no-sas-confirm is not allowed with --v1-smp-l4-mlkem")
        if any((args.phase3_negative, args.phase5_negative, args.phase6_negative,
                args.phase7_negative_test_only)):
            parser.error("v1.0 cannot be combined with another phase's negative switches")
    if args.phase7_negative_test_only is not None and not args.phase7_auth_hybrid:
        parser.error("--phase7-negative-test-only requires --phase7-auth-hybrid")
    if args.phase7_auth_hybrid:
        if args.no_sas_confirm:
            parser.error("--no-sas-confirm is not allowed with --phase7-auth-hybrid")
        if any((args.phase3_negative, args.phase5_negative, args.phase6_negative)):
            parser.error("Phase 7 cannot be combined with another phase's negative switches")
    return args


async def _run_phase2_e2e_cli(args) -> int:
    """Run Phase 2 without constructing any legacy handshake state."""
    client = BLECentralClient(device_name=args.device)
    logger.info("Scanning for peripheral '%s'...", args.device)
    try:
        connected = await client.scan_and_connect(timeout=15.0)
    except Exception as exc:
        logger.error("Phase 2 BLE scan/connect failed: %s", exc)
        try:
            await client.disconnect()
        except Exception as disconnect_exc:
            logger.warning(
                "Phase 2 disconnect after connect failure failed: %s",
                disconnect_exc,
            )
        return 1
    if not connected:
        logger.error(
            "Could not find '%s'. Make sure the Phase 2 firmware is running.",
            args.device,
        )
        return 1

    try:
        logger.info("=== PHASE 2 E2E: liboqs Central -> mlkem-native DK ===")
        result = await run_phase2_e2e(client)
        if not result.matches:
            raise Phase2E2EError(
                "Phase 2 runner returned mismatched diagnostic checksums"
            )

        print()
        print(
            "Central TEST-ONLY shared-secret diagnostic checksum: "
            f"0x{result.central_checksum:08X}"
        )
        print(
            "Peripheral TEST-ONLY shared-secret diagnostic checksum: "
            f"0x{result.peripheral_checksum:08X}"
        )
        print("ML-KEM E2E SHARED SECRET MATCH: YES")
        print()
        print(
            "The TEST-ONLY shared-secret diagnostic checksum is not "
            "authentication, not a KDF, not cryptographic key confirmation, "
            "and not part of the final protocol."
        )
        return 0
    except (Phase2E2EError, RuntimeError) as exc:
        logger.error("Phase 2 E2E failed: %s", exc)
        print("ML-KEM E2E SHARED SECRET MATCH: NO")
        return 1
    except Exception as exc:
        logger.error("Phase 2 E2E transport/encapsulation failed: %s", exc)
        print("ML-KEM E2E SHARED SECRET MATCH: NO")
        return 1
    finally:
        try:
            await client.disconnect()
        except Exception as exc:
            logger.warning("Phase 2 disconnect failed: %s", exc)

async def _run_phase3_secure_cli(args) -> int:
    """Run Phase 3 without constructing legacy handshake/session state."""

    client = BLECentralClient(device_name=args.device)

    logger.info("Scanning for peripheral '%s'...", args.device)

    try:
        connected = await client.scan_and_connect(timeout=15.0)
    except Exception as exc:
        logger.error("Phase 3 BLE scan/connect failed: %s", exc)
        try:
            await client.disconnect()
        except Exception as disconnect_exc:
            logger.warning(
                "Phase 3 disconnect after connect failure failed: %s",
                disconnect_exc,
            )
        return 1

    if not connected:
        logger.error(
            "Could not find '%s'. Make sure the Phase 3 firmware is running.",
            args.device,
        )
        return 1

    try:
        logger.info(
            "=== PHASE 3 SECURE CHANNEL: "
            "ML-KEM + HKDF-SHA256 + AES-256-GCM ==="
        )

        result = await run_phase3_secure(
            client,
            negative_test=args.phase3_negative,
        )

        print()
        print("ML-KEM key establishment: PASS")
        print("HKDF-SHA256 session-key derivation: PASS")
        print("AES-256-GCM authentication: PASS")
        print(
            "Decrypted payload: "
            f"{result.plaintext.decode('ascii')}"
        )
        print(
            f"Authenticated secure-wire length: "
            f"{result.wire_size} bytes"
        )
        print()
        print("PQ-BLE SECURE CHANNEL E2E: PASS")
        print()

        return 0

    except Phase3SecureError as exc:
        logger.error("Phase 3 secure channel failed: %s", exc)

        print()
        print("PQ-BLE SECURE CHANNEL E2E: FAIL")
        print()

        return 1

    except Exception as exc:
        logger.exception(
            "Unexpected Phase 3 transport/crypto failure: %s",
            exc,
        )

        print()
        print("PQ-BLE SECURE CHANNEL E2E: FAIL")
        print()

        return 1

    finally:
        try:
            await client.disconnect()
        except Exception as exc:
            logger.warning("Phase 3 disconnect failed: %s", exc)


async def _run_phase5_auth_pq_cli(args) -> int:
    """Run the isolated authenticated pure-PQ v0.5 path."""

    client = BLECentralClient(device_name=args.device)
    logger.info("Scanning for peripheral '%s'...", args.device)
    try:
        connected = await client.scan_and_connect(timeout=15.0)
    except Exception as exc:
        logger.error("Phase 5 BLE scan/connect failed: %s", exc)
        try:
            await client.disconnect()
        except Exception as disconnect_exc:
            logger.warning(
                "Phase 5 disconnect after connect failure failed: %s",
                disconnect_exc,
            )
        return 1

    if not connected:
        logger.error(
            "Could not find '%s'. Make sure the v0.5 firmware is running.",
            args.device,
        )
        return 1

    try:
        logger.info("=== v0.5 AUTHENTICATED PURE-PQ HANDSHAKE ===")
        result = await run_phase5_auth_pq(
            client,
            negative_test=args.phase5_negative,
        )

        if args.phase5_negative is not None:
            raise Phase5NegativeTestFailed(
                "NEGATIVE TEST FAIL: corrupted authentication unexpectedly "
                "completed"
            )

        print()
        print("Central FINISHED sent")
        print("Peripheral FINISHED verified: PASS")
        print("Authenticated PQ handshake: PASS")
        print("AES-256-GCM authentication: PASS")
        print(f"Decrypted payload: {result.plaintext.decode('ascii')}")
        print()
        print("PQ-BLE AUTHENTICATED HANDSHAKE E2E: PASS")
        print()
        return 0
    except Phase5NegativeTestPassed as exc:
        print()
        print(str(exc))
        print("PQ-BLE PHASE5 NEGATIVE TEST: PASS")
        print()
        return 0
    except Phase5AuthError as exc:
        logger.error("Phase 5 authenticated handshake failed: %s", exc)
        print()
        if args.phase5_negative is not None:
            if not isinstance(exc, Phase5NegativeTestFailed):
                print(f"NEGATIVE TEST FAIL: {exc}")
            else:
                print(str(exc))
            print("PQ-BLE PHASE5 NEGATIVE TEST: FAIL")
        else:
            print("PQ-BLE AUTHENTICATED HANDSHAKE E2E: FAIL")
        print()
        return 1
    except Exception as exc:
        logger.exception("Unexpected Phase 5 failure: %s", exc)
        print()
        if args.phase5_negative is not None:
            print(f"NEGATIVE TEST FAIL: unexpected error: {exc}")
            print("PQ-BLE PHASE5 NEGATIVE TEST: FAIL")
        else:
            print("PQ-BLE AUTHENTICATED HANDSHAKE E2E: FAIL")
        print()
        return 1
    finally:
        try:
            await client.disconnect()
        except Exception as exc:
            logger.warning("Phase 5 disconnect failed: %s", exc)

async def _run_phase6_c2p_cli(args) -> int:
    """Run v0.6 Checkpoint 2 on the real DK."""

    client = BLECentralClient(
        device_name=args.device
    )

    logger.info(
        "Scanning for peripheral '%s'...",
        args.device,
    )

    try:
        connected = await client.scan_and_connect(
            timeout=15.0
        )
    except Exception as exc:
        logger.error(
            "Phase 6 BLE scan/connect failed: %s",
            exc,
        )

        try:
            await client.disconnect()
        except Exception as disconnect_exc:
            logger.warning(
                "Phase 6 disconnect after "
                "connect failure failed: %s",
                disconnect_exc,
            )

        return 1

    if not connected:
        logger.error(
            "Could not find '%s'. "
            "Make sure the v0.6 firmware is running.",
            args.device,
        )

        return 1

    try:
        logger.info(
            "=== v0.6 CHECKPOINT 2: "
            "AUTHENTICATED C->P SECURE TRAFFIC ==="
        )

        result = await run_phase6_c2p(
            client
        )

        round_trip = result.round_trips[0]

        print()
        print(
            "Authenticated PQ handshake: PASS"
        )

        print(
            "Directional traffic keys derived: PASS"
        )

        print(
            "Central secure message sent: "
            f"{round_trip.c2p_plaintext.decode('ascii')}"
        )

        print(
            f"C->P sequence: "
            f"{round_trip.c2p_sequence}"
        )

        print(
            f"C->P secure-wire length: "
            f"{round_trip.c2p_wire_size} bytes"
        )

        print(
            "Peripheral secure response: "
            f"{round_trip.p2c_plaintext.decode('ascii')}"
        )

        print(
            f"P->C sequence: "
            f"{round_trip.p2c_sequence}"
        )

        print(
            "Bidirectional AES-GCM verification: PASS"
        )

        print()

        print(
            "PQ-BLE PHASE6 SINGLE ROUND-TRIP: PASS"
        )

        print()

        return 0

    except Phase6C2PError as exc:
        logger.error(
            "Phase 6 C->P failed: %s",
            exc,
        )

        print()
        print(
            "PQ-BLE PHASE6 C->P "
            "SECURE TRAFFIC: FAIL"
        )
        print()

        return 1

    except Exception as exc:
        logger.exception(
            "Unexpected Phase 6 failure: %s",
            exc,
        )

        print()
        print(
            "PQ-BLE PHASE6 C->P "
            "SECURE TRAFFIC: FAIL"
        )
        print()

        return 1

    finally:
        try:
            await client.disconnect()
        except Exception as exc:
            logger.warning(
                "Phase 6 disconnect failed: %s",
                exc,
            )

async def _run_phase6_bidirectional_cli(
    args,
) -> int:
    """Run v0.6 Checkpoint 3: three authenticated round trips."""

    client = BLECentralClient(
        device_name=args.device
    )

    logger.info(
        "Scanning for peripheral '%s'...",
        args.device,
    )

    try:
        connected = (
            await client.scan_and_connect(
                timeout=15.0
            )
        )

    except Exception as exc:
        logger.error(
            "Phase 6 BLE scan/connect "
            "failed: %s",
            exc,
        )

        try:
            await client.disconnect()
        except Exception:
            pass

        return 1

    if not connected:
        logger.error(
            "Could not find '%s'. "
            "Make sure the v0.6 firmware "
            "is running.",
            args.device,
        )

        return 1

    try:
        logger.info(
            "=== v0.6 CHECKPOINT 3: "
            "AUTHENTICATED BIDIRECTIONAL "
            "SECURE TRAFFIC ==="
        )

        result = await run_phase6_bidirectional(
            client,
            rounds=3,
            negative_test=args.phase6_negative,
        )

        if args.phase6_negative is not None:
            raise Phase6NegativeTestFailed(
                "NEGATIVE TEST FAIL: deliberately "
                "invalid Phase 6 traffic unexpectedly "
                "completed"
            )

        print()
        print(
            "Authenticated PQ handshake: PASS"
        )
        print(
            "Directional traffic keys derived: PASS"
        )
        print()

        for index, round_trip in enumerate(
            result.round_trips
        ):
            print(
                f"Round {index}:"
            )

            print(
                "  C->P "
                f"seq={round_trip.c2p_sequence}: "
                f"{round_trip.c2p_plaintext.decode('ascii')}"
            )

            print(
                "  P->C "
                f"seq={round_trip.p2c_sequence}: "
                f"{round_trip.p2c_plaintext.decode('ascii')}"
            )

            print(
                "  AES-256-GCM: PASS"
            )

        print()

        print(
            f"Central sent:     "
            f"{len(result.round_trips)}"
        )

        print(
            f"Central received: "
            f"{len(result.round_trips)}"
        )

        print()

        print(
            "PQ-BLE BIDIRECTIONAL "
            "SECURE CHANNEL E2E: PASS"
        )

        print()

        return 0
    
    except Phase6NegativeTestPassed as exc:
        print()
        print(str(exc))
        print(
            "PQ-BLE PHASE6 NEGATIVE TEST: PASS"
        )
        print()

        return 0
    
    except Phase6BidirectionalError as exc:
        logger.error(
            "Phase 6 bidirectional "
            "traffic failed: %s",
            exc,
        )

        print()

        if args.phase6_negative is not None:
            print(
                f"NEGATIVE TEST FAIL: {exc}"
            )
            print(
                "PQ-BLE PHASE6 NEGATIVE TEST: FAIL"
            )
        else:
            print(
                "PQ-BLE BIDIRECTIONAL "
                "SECURE CHANNEL E2E: FAIL"
            )

        print()

        return 1

    except Exception as exc:
        logger.exception(
            "Unexpected Phase 6 "
            "bidirectional failure: %s",
            exc,
        )

        print()
        print(
            "PQ-BLE BIDIRECTIONAL "
            "SECURE CHANNEL E2E: FAIL"
        )
        print()

        return 1

    finally:
        try:
            await client.disconnect()
        except Exception as exc:
            logger.warning(
                "Phase 6 disconnect "
                "failed: %s",
                exc,
            )
            
async def _confirm_numeric_comparison(pin: str) -> bool:
    """Human decision on the Central; never auto-accept."""

    print()
    print("=" * 56)
    print(f"  SMP NUMERIC COMPARISON (Windows shows): {pin}")
    print("  The nRF54L15 DK prints its own value on UART.")
    print("  On the DK: BUTTON 0 = accept, BUTTON 1 = reject.")
    print("=" * 56)
    from .winrt_pairing import read_console_line
    answer = await read_console_line("Do BOTH values match? Type 'yes' to accept, 'no' to reject: ")
    return answer.strip().lower() in ("y", "yes")


async def _run_resumption_cli(args) -> int:
    from .resumption import run_session, NegativePassed
    from ..common.resumption import V08, V11, V12
    client = BLECentralClient(device_name=args.device)
    profile = V12 if args.v12_security else (V08 if args.v08_resume_hybrid else V11)
    try:
        if not await client.scan_and_connect(timeout=15):
            return 1
        result = await run_session(client, profile, force_full=args.resume_full,
            confirm_numeric_comparison=_confirm_numeric_comparison,
            pairing_timeout=args.v1_pairing_timeout, negative=args.resume_negative_test_only)
        print(f"v{profile >> 4}.{profile & 15} {result.scenario} {result.path}: "
              f"APP_SECURE, {result.rounds} authenticated round trips; ticket saved={result.ticket_saved}")
        if result.fallback_reason:
            print(f"Full-handshake fallback: {result.fallback_reason}")
        return 0
    except NegativePassed as exc:
        print(f"Resume TEST-ONLY rejection observed: {exc}")
        return 0
    except Exception as exc:
        logger.error("New-profile handshake failed: %s", exc)
        return 1
    finally:
        await client.disconnect()


async def _run_v1_smp_l4_mlkem_cli(args) -> int:
    """v1.0 CP1: own the connection; disconnect before reporting."""

    negative_test = args.v1_negative
    cp2 = getattr(args, "v1_cp2", False)
    cp3 = getattr(args, "v1_cp3", False)
    cp4 = getattr(args, "v1_cp4", False)
    checkpoint = "CP4" if cp4 else "CP3" if cp3 else "CP2" if cp2 else "CP1"
    positive_marker = (
        "PQ-BLE V1.0 CP4 AES-256-GCM BIDIRECTIONAL DATA" if cp4 else
        "PQ-BLE V1.0 CP3 TRANSCRIPT + FINISHED" if cp3 else
        "PQ-BLE V1.0 CP2 ML-KEM-L4 INTEROPERABILITY" if cp2 else
        "PQ-BLE V1.0 CP1 SMP-L4 FOUNDATION"
    )
    client = BLECentralClient(device_name=args.device)
    negative_result = None
    try:
        logger.info("Scanning for peripheral '%s'...", args.device)
        if not await client.scan_and_connect(timeout=15.0):
            logger.error(
                "Could not find '%s'. Flash the v1.0 profile "
                "(firmware/v1_smp_l4_mlkem.conf).", args.device,
            )
            if cp2 or cp3 or cp4:
                print(f"{positive_marker}: FAIL")
            return 1
        logger.info("=== v1.0 %s ===", "CP4: AES-256-GCM BIDIRECTIONAL DATA" if cp4 else
                    "CP3: TRANSCRIPT + FINISHED" if cp3 else
                    "CP2: ML-KEM-768 OVER SMP LEVEL 4" if cp2 else
                    "CP1: SMP SECURITY MODE 1 LEVEL 4 FOUNDATION")
        run = run_v1_cp4 if cp4 else run_v1_cp3 if cp3 else run_v1_cp2 if cp2 else run_v1_cp1
        result = await run(
            client,
            confirm_numeric_comparison=_confirm_numeric_comparison,
            negative_test=negative_test,
            unpair_first=args.v1_unpair_first,
            pairing_timeout=args.v1_pairing_timeout,
        )
        if negative_test is not None:
            raise V1Error("CP1 negative test returned a positive result")
        print()
        print(f"Scenario: {result.scenario}")
        if result.pre_l4_denials:
            for name, reason in result.pre_l4_denials.items():
                print(f"Pre-L4 {name}: DENIED ({reason})")
        print(
            f"SMP pairing: {result.pairing_status} / {result.pairing_protection}"
            + (f" ({result.pairing_ms:.0f} ms incl. human time)" if result.pairing_ms else "")
        )
        print(f"DK attestation: {result.security_info.describe()}")
        if cp3 or cp4:
            if not all((result.start_sent, result.transcript_match, result.finished_c_sent,
                        result.finished_p_verified, result.app_secure)):
                raise V1Error("CP3 returned without both FINISHED and APP_SECURE")
            session = getattr(client, "_v1_cp3_session", None)
            if (session is None or session.state != "APP_SECURE" or not client.is_connected
                    or client.raw_client is not getattr(client, "_v1_cp3_link", None)):
                raise V1Error("CP3 connection/session invalidated before reporting")
            print("SMP Security Mode 1 Level 4: VERIFIED")
            print("ML-KEM public key: 1184 B")
            print("ML-KEM ciphertext: 1088 B")
            print("START_CP3: SENT")
            print("READY_CP3: RECEIVED")
            print("Transcript hash match: YES")
            print("FINISHED_C: SENT")
            print("FINISHED_C verification on DK: PASS (confirmed by valid FINISHED_P)")
            print("FINISHED_P: RECEIVED")
            print("FINISHED_P verification on Central: PASS")
            print("K_APP_C2P derived")
            print("K_APP_P2C derived")
            if cp4:
                app = getattr(client, "_v1_cp4_session", None)
                if (result.authenticated_rounds != 2 or app is None or
                        app.tx_c2p != 2 or app.rx_p2c != 2 or
                        getattr(client, "_v1_notify_link", None) is not client.raw_client):
                    raise V1Error("CP4 returned without two authenticated rounds on a live subscription")
                for seq in range(2):
                    print(f"CP4 C2P PING seq={seq}: SENT")
                    print(f"CP4 P2C PONG seq={seq}: AUTHENTICATED")
            print("Application state: APP_SECURE")
        if cp2:
            if not (result.diagnostic_match and result.start_sent and result.ready_received):
                raise V1Error("CP2 returned without a verified diagnostic exchange")
            print("SMP Security Mode 1 Level 4: VERIFIED")
            print("ML-KEM public key: 1184 B")
            print("ML-KEM ciphertext: 1088 B")
            print("ML-KEM shared secret: 32 B (value never logged)")
            print("START_V1: SENT")
            print("READY_V1: RECEIVED")
            print("CP2 diagnostic match: YES (TEST ONLY)")
        print(
            f"Post-L4 PQ GATT: Public Key {result.public_key_len} B, "
            f"Ciphertext {result.ciphertext_fragments} fragments, Control OK, "
            f"CCCD OK ({result.post_l4_ms:.0f} ms)"
        )
        print()
        print(f"{positive_marker}: PASS")
        print()
        return 0
    except V1NegativeTestPassed as exc:
        if negative_test is None:
            logger.error("Unexpected negative-test result in positive mode: %s", exc)
            return 1
        negative_result = str(exc)
    except V1NegativeTestInconclusive as exc:
        logger.warning("v1.0 CP1 negative experiment inconclusive: %s", exc)
        print()
        print(f"PQ-BLE V1.0 CP1 NEGATIVE TEST: INCONCLUSIVE ({negative_test})")
        if negative_test == "just-works":
            print("CONFIRM_ONLY FAIL-CLOSED: INCONCLUSIVE (insufficient automated evidence)")
            print("RADIO-LEVEL JUST WORKS: NOT DEMONSTRATED")
        print()
        return 1
    except V1Error as exc:
        logger.error("v1.0 %s failed: %s", checkpoint, exc)
        print()
        if negative_test is not None:
            print(f"PQ-BLE V1.0 CP1 NEGATIVE TEST: FAIL ({negative_test})")
        else:
            print(f"{positive_marker}: FAIL")
        print()
        return 1
    except Exception as exc:  # noqa: BLE001
        logger.exception("Unexpected v1.0 %s failure: %s", checkpoint, exc)
        print()
        if negative_test is not None:
            print(f"PQ-BLE V1.0 CP1 NEGATIVE TEST: FAIL ({negative_test})")
        else:
            print(f"{positive_marker}: FAIL")
        print()
        return 1
    finally:
        if cp3 or cp4:
            app = getattr(client, "_v1_cp4_session", None)
            if app is not None:
                app.clear()
            session = getattr(client, "_v1_cp3_session", None)
            if session is not None:
                session.clear()
        try:
            await client.disconnect()
        except Exception as exc:  # noqa: BLE001
            logger.warning("v1.0 disconnect failed: %s", exc)

    print(f"NEGATIVE TEST PASS: {negative_result}")
    print(f"PQ-BLE V1.0 CP1 NEGATIVE TEST: PASS ({negative_test})")
    if negative_test == "just-works":
        print("CONFIRM_ONLY FAIL-CLOSED: PASS")
        print("RADIO-LEVEL JUST WORKS: NOT DEMONSTRATED")
    return 0


async def _run_phase7_hybrid_e2e_cli(args) -> int:
    """Own the isolated CP2 connection, including cleanup after any failure."""
    client = BLECentralClient(device_name=args.device)
    try:
        logger.info("Scanning for peripheral '%s'...", args.device)
        if not await client.scan_and_connect(timeout=15.0):
            raise RuntimeError(f"Could not find '{args.device}'")
        await run_phase7_hybrid_e2e(client)
        print("PQ-BLE PHASE7 HYBRID KEY AGREEMENT E2E: PASS")
        return 0
    except Exception as exc:
        logger.error("Phase 7 CP2 failed: %s", exc)
        print("PQ-BLE PHASE7 HYBRID KEY AGREEMENT E2E: FAIL")
        return 1
    finally:
        try:
            await client.disconnect()
        except Exception as exc:
            logger.warning("Phase 7 disconnect failed: %s", exc)

async def _run_phase7_auth_hybrid_cli(
    args,
) -> int:
    """Run CP3 or one explicit CP4 test; disconnect before reporting CP4 PASS."""

    negative_test = args.phase7_negative_test_only

    client = BLECentralClient(
        device_name=args.device
    )

    logger.info(
        "Scanning for peripheral '%s'...",
        args.device,
    )

    try:
        connected = await client.scan_and_connect(
            timeout=15.0
        )

        if not connected:
            logger.error(
                "Could not find '%s'. "
                "Make sure the v0.7 firmware is running.",
                args.device,
            )
            return 1

        logger.info(
            "=== v0.7: AUTHENTICATED HYBRID "
            "SECURE CHANNEL (CP3/CP4) ==="
        )

        result = (
            await run_phase7_authenticated_hybrid(
                client, negative_test=negative_test,
            )
        )
        if negative_test is not None:
            raise Phase7AuthError("CP4 negative test returned a positive result")

        print()
        print(
            "ML-KEM + P-256 hybrid "
            "key agreement: PASS"
        )
        print(
            f"SAS: {result.sas}"
        )
        print(
            "FINISHED_C / FINISHED_P: PASS"
        )

        print(
            "Authenticated bidirectional "
            f"traffic: PASS "
            f"({result.rounds} rounds)"
        )

        print()

        print(
            "PQ-BLE PHASE7 AUTHENTICATED "
            "HYBRID SECURE CHANNEL E2E: PASS"
        )
        print()

        return 0

    except Phase7NegativeTestPassed as exc:
        if negative_test is None:
            logger.error("Unexpected CP4 result in positive mode")
            return 1
        negative_result = str(exc)

    except Phase7AuthError as exc:
        logger.error(
            "Phase 7 authenticated "
            "hybrid handshake failed: %s",
            exc,
        )

        print()
        if negative_test is not None:
            print(f"PQ-BLE PHASE7 CP4 NEGATIVE TEST: FAIL ({negative_test})")
            return 1
        print(
            "PQ-BLE PHASE7 AUTHENTICATED "
            "HYBRID SECURE CHANNEL E2E: FAIL"
        )
        print()

        return 1

    except Exception as exc:
        logger.exception(
            "Unexpected Phase 7 "
            "authenticated failure: %s",
            exc,
        )

        print()
        if negative_test is not None:
            print(f"PQ-BLE PHASE7 CP4 NEGATIVE TEST: FAIL ({negative_test})")
            return 1
        print(
            "PQ-BLE PHASE7 AUTHENTICATED "
            "HYBRID SECURE CHANNEL E2E: FAIL"
        )
        print()

        return 1

    finally:
        try:
            await client.disconnect()
        except Exception as exc:
            logger.warning(
                "Phase 7 authenticated "
                "disconnect failed: %s",
                exc,
            )
            if negative_test is not None:
                print(f"PQ-BLE PHASE7 CP4 NEGATIVE TEST: FAIL ({negative_test}; disconnect)")
                return 1

    print(f"NEGATIVE TEST PASS: {negative_result}")
    print(f"PQ-BLE PHASE7 CP4 NEGATIVE TEST: PASS ({negative_test})")
    return 0

async def main():
    args = parse_args()
    level = getattr(logging, args.log_level)
    setup_logging(level)

    logger.info("=" * 50)
    logger.info("PQ-BLE-HANDSHAKE — Central (Client)")
    logger.info("=" * 50)
    logger.info(
        "Device: %s | Demo: %s | Phase 2 E2E: %s | "
        "Phase 3 Secure: %s | Phase 5 Auth PQ: %s | "
        "Phase 6 C2P: %s | Phase 6 Bidi: %s | "
        "Phase 7 Hybrid E2E: %s | "
        "Phase 7 Auth Hybrid: %s | MTU: %s",
        args.device,
        args.demo,
        args.phase2_e2e,
        args.phase3_secure,
        getattr(
            args,
            "phase5_auth_pq",
            False,
        ),
        getattr(
            args,
            "phase6_c2p",
            False,
        ),
        getattr(
            args,
            "phase6_bidirectional",
            False,
        ),
        getattr(
            args,
            "phase7_hybrid_e2e",
            False,
        ),
        getattr(
            args,
            "phase7_auth_hybrid",
            False,
        ),
        args.mtu or "auto",
    )

    if getattr(args, "v08_resume_hybrid", False) or getattr(args, "v11_smp_l4_mlkem_resume", False) or getattr(args, "v12_security", False):
        return await _run_resumption_cli(args)

    if getattr(args, "v1_smp_l4_mlkem", False):
        return await _run_v1_smp_l4_mlkem_cli(args)

    if args.phase3_negative is not None and not args.phase3_secure:
        logger.error(
            "--phase3-negative can only be used with --phase3-secure"
        )
        return 2

    if (getattr(args, "phase5_negative", None) is not None
            and not getattr(args, "phase5_auth_pq", False)):
        logger.error(
            "--phase5-negative can only be used with --phase5-auth-pq"
        )
        return 2

    if (
        (
            getattr(
                args,
                "phase5_auth_pq",
                False,
            )
            or getattr(
                args,
                "phase6_c2p",
                False,
            )
            or getattr(
                args,
                "phase6_bidirectional",
                False,
            ) 
            or getattr(
                args,
                "phase7_auth_hybrid",
                False,
            )
        )
        and args.no_sas_confirm
    ):
        logger.error(
            "--no-sas-confirm is not allowed "
            "with authenticated Phase 5/6/7 modes; "
            "explicit human SAS confirmation "
            "is required"
        )

        return 2
    
    if (
        getattr(
            args,
            "phase6_negative",
            None,
        )
        is not None
        and not getattr(
            args,
            "phase6_bidirectional",
            False,
        )
    ):
        logger.error(
            "--phase6-negative can only be used "
            "with --phase6-bidirectional"
        )
        return 2
    
    if getattr(
        args,
        "phase6_bidirectional",
        False,
    ):
        return await (
            _run_phase6_bidirectional_cli(
                args
            )
        )
    if getattr(args, "phase7_auth_hybrid", False,):
        if args.no_sas_confirm:
            logger.error("--no-sas-confirm is not allowed with --phase7-auth-hybrid; explicit human SAS comparison is required")
            return 2
        return await _run_phase7_auth_hybrid_cli(args)
    
    if getattr(args, "phase7_hybrid_e2e", False):
        if args.no_sas_confirm:
            logger.error("--no-sas-confirm does not apply to CP2; omit it")
            return 2
        return await _run_phase7_hybrid_e2e_cli(args)

    if getattr(args, "phase6_c2p", False):
        return await _run_phase6_c2p_cli(args)
    
    if getattr(args, "phase5_auth_pq", False):
        return await _run_phase5_auth_pq_cli(args)

    if args.phase3_secure:
        return await _run_phase3_secure_cli(args)
    
    # Exit through the isolated path before constructing SessionStore,
    # CentralHandshake, SAS/HKDF, CentralSecureChannel, or persistence state.
    if args.phase2_e2e:
        return await _run_phase2_e2e_cli(args)

    SessionStore, CentralHandshake, CentralSecureChannel = _load_legacy_components()

    # ── Session store (persistent resume cache) ──────────────
    store = SessionStore(SESSION_STORE_PATH)
    logger.info("Session store: %d cached session(s).", store.count)
    if store.count > 0:
        for sid_hex, created_at, _usage in store.list_ids():
            age_h = (time.time() - created_at) / 3600
            logger.info("  Cached session %s... (%.1f h old)", sid_hex[:8], age_h)

    # ── Phase 0: Connect ────────────────────────────────────
    client = BLECentralClient(device_name=args.device)

    logger.info("Scanning for peripheral '%s'...", args.device)
    connected = await client.scan_and_connect(timeout=15.0)

    if not connected:
        logger.error(
            "Could not find '%s'. Make sure the peripheral is running.\n"
            "  • nRF54L15 DK: flash firmware/nrf54l15_pq_gatt_skeleton/ and check LED\n"
            "  • Python (experimental, Linux only): PYTHONPATH=. python -m experimental.peripheral.main",
            args.device,
        )
        return 1

    channel = None

    try:
        # ── Handshake (resume or full) ──────────────────────
        handshake = CentralHandshake(client, session_store=store)

        # SAS callback: auto-accept if --no-sas-confirm
        sas_callback = None
        if args.no_sas_confirm:
            async def _auto_accept(sas, sas_str):
                logger.info("SAS: %s (auto-accepted via --no-sas-confirm)", sas_str)
                return True
            sas_callback = _auto_accept

        session_key = await handshake.run(sas_callback=sas_callback)

        session_id = handshake.session_id
        if session_id:
            logger.info("Session ID: %s...", session_id.hex()[:16])

        if args.demo:
            logger.info(
                "[OK] Central-side ML-KEM encapsulation and session-key "
                "derivation completed. BLE/GATT transport demo ready."
            )
        else:
            logger.info("[OK] Handshake completato. Canale sicuro stabilito.")

        # ── Secure channel ──────────────────────────────────
        channel = CentralSecureChannel(session_key, client,
                                    session_id=session_id)

        # ── Demo mode: send START, wait for raw firmware notify ──
        if args.demo:
            logger.warning(
                "=== LEGACY/DEPRECATED DEMO MODE === Use --phase2-e2e to "
                "validate the Phase 2 PQM2 interoperability result."
            )
            logger.info(
                "Legacy demo notifications are received as raw bytes and are "
                "not parsed or verified as a PQM2 result."
            )

            await channel.start_receiving(decrypt_notifications=False)

            await client.send_control(b"START")
            logger.info("START sent. Waiting for raw demo notification...")

            msg = await channel.receive(timeout=10.0)
            if msg:
                logger.info("[OK] Raw demo notification received: %d bytes", len(msg))
                logger.debug("Raw demo notification hex: %s", msg.hex())

                print()
                print("Raw demo notification received")
                print(f"   Length: {len(msg)} bytes")
                print(f"   HEX: {msg.hex()}")
                print()
                print("[OK] BLE/GATT transport validation completed.")
            else:
                logger.error("No notification received within timeout.")

            return 0

        # Normal secure-channel mode
        await channel.start_receiving(decrypt_notifications=True)

        # ── Interactive loop ────────────────────────────────
        logger.info("Secure channel ready. Type 'quit' to exit.")
        print()
        print("═══ Canale Sicuro PQ-BLE Attivo ═══")
        print(" Scrivi un messaggio e premi INVIO per inviarlo.")
        print(" 'quit' per uscire.")
        print()

        async def print_received():
            while True:
                msg = await channel.receive(timeout=0.5)
                if msg:
                    print(f"\nRicevuto: {msg.decode(errors='replace')}")

        recv_task = asyncio.create_task(print_received())

        loop = asyncio.get_event_loop()
        while True:
            try:
                message = await loop.run_in_executor(
                    None, lambda: input("📤 > ")
                )
                if message.lower() == "quit":
                    break
                if message.strip():
                    await channel.send(message.encode())
                    print(f"   Inviato {len(message)} byte cifrati")
            except EOFError:
                break

        recv_task.cancel()

    except RuntimeError as e:
        logger.error("Handshake failed: %s", e)
        return 1
    except KeyboardInterrupt:
        logger.info("Interrotto dall'utente.")
    finally:
        if channel is not None:
            await channel.stop()
        await client.disconnect()

    logger.info("Central terminated.")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
