"""Windows CLI for the explicit PQ-BLE v1.3 profile and wired enrolment."""

import argparse
import asyncio
from contextlib import contextmanager
import hashlib
import logging
from pathlib import Path
import re
import sys
import time

from ..common import dpapi
from ..common.resume_store import TicketStore, atomic_write
from ..common.resumption import V13
from ..common.v13 import Credential, new_record, validate_record
from ..common.v1_cp3 import clear

PAIRS = Path(__file__).resolve().parents[2] / "data" / "keys" / "v13"
RECORD_MAGIC = b"PQ-BLE/v1.3/credential\x00"
BOOT, ACK = b"PQ13-BOOT", b"PQ13-OK"
DEVICE = "PQ-BLE-v1.3"


class PairStore:
    def __init__(self, name, directory=PAIRS):
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", name):
            raise ValueError("use a pair name of 1–32 lowercase ASCII letters, digits, _ or -")
        # Windows reserves these names even when a suffix is appended.
        if re.fullmatch(r"con|prn|aux|nul|com[0-9]|lpt[0-9]", name):
            raise ValueError("pair name is reserved on Windows")
        self.directory = Path(directory) / name
        self.path = self.directory / "credential.dpapi"
        self.tickets = TicketStore(self.directory / "tickets")

    @contextmanager
    def locked(self):
        import msvcrt

        self.directory.mkdir(parents=True, exist_ok=True)
        with (self.directory / "lock").open("a+b") as lock:
            lock.seek(0)
            try:
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise OSError("the selected v1.3 pair is busy") from exc
            try:
                yield
            finally:
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)

    def load(self):
        if not self.path.exists():
            raise ValueError("v1.3 credential missing or revoked")
        if self.path.stat().st_size > 8192:
            raise ValueError("oversized v1.3 credential file")
        data = bytearray(dpapi.transform(self.path.read_bytes(), protect=False))
        record = bytearray()
        try:
            if not data.startswith(RECORD_MAGIC):
                raise ValueError("invalid v1.3 credential format")
            record = data[len(RECORD_MAGIC):]
            validate_record(record)
            return record
        except BaseException:
            clear(record)
            raise
        finally:
            clear(data)

    def save(self, record):
        validate_record(record)
        data = bytearray(RECORD_MAGIC)
        data.extend(record)
        try:
            encrypted = dpapi.transform(data, protect=True)
            atomic_write(self.path, encrypted, prefix=".credential-")
        finally:
            clear(data)

    def delete_tickets(self):
        for ticket in self.tickets.directory.glob("*.dpapi"):
            ticket.unlink(missing_ok=True)

    def revoke(self):
        self.path.unlink(missing_ok=True)
        self.delete_tickets()


def _read_marker(port, marker, deadline):
    while time.monotonic() < deadline:
        line = port.read_until(b"\n", size=64)
        name, _, challenge = line.removesuffix(b"\r\n").partition(b" ")
        if line.endswith(b"\r\n") and name == marker and re.fullmatch(rb"[0-9a-f]{32}", challenge):
            return bytes.fromhex(challenge.decode("ascii"))
    if marker == BOOT:
        raise TimeoutError("nessun prompt PQ13-BOOT. Verifica la porta della console, il firmware aggiornato e il reset")
    raise TimeoutError("il DK non ha confermato il caricamento della credenziale")


def _send_record(port, challenge, record):
    response = bytearray(b"PQ13" + challenge)
    response.extend(record)
    response.extend(hashlib.sha256(response).digest())
    try:
        # The NCS polled UARTE receiver re-arms a one-byte DMA destination.
        for value in response:
            port.write(bytes((value,)))
            port.flush()
            time.sleep(0.004)
    finally:
        clear(response)
    if _read_marker(port, ACK, time.monotonic() + 5) != challenge:
        raise ValueError("DK acknowledged a different boot window")


def _provision(args, pair):
    if args.command == "create":
        if pair.path.exists():
            raise ValueError("pair already exists. Use rotate to replace its credential")
        record = new_record()
        try:
            pair.save(record)
            pair.delete_tickets()
        finally:
            clear(record)
        print("Credenziale creata e protetta con DPAPI.")
        return

    import serial

    record = pair.load() if args.command in ("load-dk", "rotate") else bytearray()
    try:
        with serial.Serial(args.port, 115200, timeout=0.25, write_timeout=1) as port:
            port.reset_input_buffer()
            print("Premi RESET sul DK connesso via USB. Attendo la finestra di provisioning.", flush=True)
            challenge = _read_marker(port, BOOT, time.monotonic() + 60)
            if args.command == "revoke":
                pair.revoke()
                print("Credenziale revocata. Il DK resta senza credenziale.")
                return
            if args.command == "rotate":
                replacement = new_record(record)
                clear(record)
                record = replacement
                pair.save(record)
                pair.delete_tickets()
            _send_record(port, challenge, record)
        print("Credenziale accettata dal DK per questo avvio.")
    finally:
        clear(record)


async def _run(args, pair):
    from .ble_client import BLECentralClient
    from .measurement import Recorder
    from .resumption import run_session
    from .winrt_pairing import confirm_numeric_comparison_on_dk

    record = pair.load()
    try:
        credential = Credential(record)
    finally:
        clear(record)
    client = BLECentralClient(device_name=args.device)
    try:
        if not await client.scan_and_connect(timeout=15):
            return 1
        recorder = Recorder()
        with recorder.activate():
            session = asyncio.create_task(run_session(
                client, V13, store=pair.tickets, credential=credential,
                force_full=args.full, pairing_timeout=args.pairing_timeout,
                confirm_numeric_comparison=confirm_numeric_comparison_on_dk,
            ))
        result = await session
        timestamps = {event["name"]: event["offset_ns"] for event in recorder.events}
        print(f"v1.3 {result.scenario} {result.path}: APP_SECURE, "
              f"{result.rounds} scambi AES-GCM, MTU {client.mtu_size}, "
              f"riprese {result.successful_resumes}")
        if "security_ready_attested" in timestamps and "app_secure" in timestamps:
            elapsed = (timestamps["app_secure"] - timestamps["security_ready_attested"]) / 1e6
            print(f"SEC_INFO→APP_SECURE {elapsed:.2f} ms")
        if result.fallback_reason:
            print(f"Full handshake v1.3 dopo {result.fallback_reason}.")
        return 0
    finally:
        credential.clear()
        await client.disconnect()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pair", required=True, help="Nome locale della coppia")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("create", help="Genera una credenziale casuale e la protegge con DPAPI")
    for action, help_text in (("load-dk", "Carica la credenziale in RAM via USB"),
                              ("rotate", "Ruota la credenziale con il DK appena riavviato"),
                              ("revoke", "Revoca la credenziale con il DK appena riavviato")):
        commands.add_parser(action, help=help_text).add_argument("--port", required=True)
    run = commands.add_parser("run", help="Esegue solo il profilo BLE v1.3")
    run.add_argument("--device", default=DEVICE)
    run.add_argument("--full", action="store_true")
    run.add_argument("--pairing-timeout", type=int, default=90)
    args = parser.parse_args(argv)
    if sys.platform != "win32":
        parser.error("la CLI v1.3 richiede Windows e DPAPI")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        pair = PairStore(args.pair)
        with pair.locked():
            if args.command == "run":
                return asyncio.run(_run(args, pair))
            _provision(args, pair)
        return 0
    except Exception as exc:
        logging.error("v1.3: %s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
