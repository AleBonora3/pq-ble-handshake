"""v1.2 Windows Central against the production C peripheral on a mock ATT link."""
import asyncio
import ctypes
import hashlib
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from src.central.resumption import run_session
from src.central.v1_smp_mlkem import V1Error
from src.common import v12, v1_smp_mlkem as v1
from src.common.resume_store import TicketStore
from src.common.resumption import V12, TTL, Ticket
from tests.test_v1_cp1 import FakePairingBackend


@pytest.fixture(scope="module")
def native(tmp_path_factory):
    return load_native(tmp_path_factory, "v12")


def load_native(tmp_path_factory, profile):
    compiler = shutil.which("gcc")
    if os.name != "nt" or compiler is None:
        pytest.skip("Windows BCrypt and host GCC required for native ephemeral-profile tests")
    root = Path(__file__).resolve().parents[1]
    firmware = root / "firmware/src"
    mlkem = root / "firmware/third_party/mlkem-native/mlkem"
    build = tmp_path_factory.mktemp(f"{profile}_native")
    for header in ("zephyr/kernel.h", "zephyr/bluetooth/bluetooth.h", "zephyr/bluetooth/conn.h",
                   "zephyr/bluetooth/gatt.h", "zephyr/logging/log.h"):
        path = build / header
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('#include "service_stub.h"\n')
    (build / "psa").mkdir()
    (build / "psa/crypto.h").write_text('#include "hybrid_psa.h"\n')
    if profile == "v13":
        (build / "zephyr/drivers").mkdir()
        for header in ("zephyr/device.h", "zephyr/drivers/uart.h"):
            (build / header).write_text('#include "provision_uart.h"\n')
    profile_flag = ("CONFIG_PQ_PROFILE_V13_APPLICATION_AUTH" if profile == "v13"
                    else "CONFIG_PQ_PROFILE_V12_SECURITY")
    cmd = [compiler, "-std=c11", "-O1", "-shared", f"-D{profile_flag}=1",
           "-DCONFIG_PQ_V1_CP3_TIMEOUT_MS=30000", "-DCP2_NATIVE_HASH_CAPACITY=4096",
           "-DMLK_CONFIG_PARAMETER_SET=768", "-DMLK_CONFIG_NO_RANDOMIZED_API",
           "-DMLK_CONFIG_NAMESPACE_PREFIX=pqble_mlkem", "-DMLK_CONFIG_INTERNAL_API_QUALIFIER=static"]
    for include in (build, root/"tests/native_v1", root/"tests/native_resume",
                    root/"tests/native_v12", firmware, mlkem):
        cmd += ["-I", str(include)]
    cmd += [str(root/"tests/native_v12/peripheral.c"), str(mlkem/"mlkem_native.c")]
    cmd += [str(firmware / name) for name in ("pq_v12.c", "pq_v1_cp3.c", "pq_v1_frame.c",
                                              "pq_resume_service.c", "pq_resume.c", "pq_v1_cp4.c")]
    if profile == "v13":
        cmd.append(str(firmware / "pq_v13.c"))
    dll = build / f"{profile}.dll"
    subprocess.run(cmd + ["-lbcrypt", "-o", str(dll)], check=True, timeout=120)
    lib = ctypes.CDLL(str(dll))
    lib.test_control.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.test_reply.argtypes = [ctypes.c_void_p]
    lib.test_transcript.argtypes = [ctypes.c_void_p] * 6
    return lib


class Link:
    address = "synthetic-peer"
    profile = V12

    def __init__(self, native, mtu):
        self.native = native
        self.mtu_size = mtu
        self.is_connected = False
        self.fulls, self.offers, self.public_keys, self.secure_sessions = [], [], [], []
        self.key = bytearray()
        self.drop_ready = False
        self.fail_finished = False
        self.connect()

    def connect(self):
        self.raw_client = object()
        self.native.test_connect(self.mtu_size)
        self.is_connected = True

    def disconnect(self):
        self.native.test_disconnect()
        self.is_connected = False
        assert self.native.test_clean()

    async def start_notify(self, cb):
        self.callback = cb

    async def stop_notify(self):
        self.callback = None

    async def send_control(self, wire):
        assert len(wire) <= v12.value_budget(self.mtu_size)
        if self.fail_finished and wire[:6] == b"PQV1" + bytes((self.profile, v1.V1_FINISHED_C)):
            wire = wire[:-1] + bytes((wire[-1] ^ 1,))
        assert self.native.test_control(wire, len(wire)) == len(wire)
        self.native.test_step()
        buf = ctypes.create_string_buffer(512)
        length = self.native.test_reply(buf)
        assert length <= v12.value_budget(self.mtu_size)
        if not length:
            return
        raw = buf.raw[:length]
        if raw[:4] == b"PQV1":
            if raw[5] == v12.OFFER:
                self.fulls.append(wire)
                self.offers.append(raw)
                self.key.clear()
            elif raw[5] == v12.PUBLIC:
                self.key.extend(raw[28:])
            elif raw[5] == 0x15:
                assert len(self.key) == 1184 and self.native.test_sk_zero()
                self.public_keys.append(bytes(self.key))
                if self.drop_ready:
                    return
            elif raw[5] == 0x21 and wire[8:16] == bytes(8):
                # Keep only fingerprints in this synthetic test process.
                session = self._v1_cp3_session
                self.secure_sessions.append(tuple(hashlib.sha256(key).digest() for key in
                                                  (session.app_c2p, session.app_p2c)))
        self.callback(None, raw)


@pytest.fixture
def peripheral(native):
    native.test_boot()
    yield native
    native.test_boot()


def run(link, store, *, full=False, timeout=5):
    return asyncio.run(run_session(link, V12, store=store, force_full=full,
                       pairing_backend=FakePairingBackend(link, paired=True), timeout=timeout))


@pytest.mark.parametrize("mtu", [107, 247, 515, 517])
def test_full_full_resume_and_expired_ticket(peripheral, tmp_path, mtu):
    link = Link(peripheral, mtu)
    now = [1000]
    store = TicketStore(tmp_path, clock=lambda: now[0])
    for path in ("full", "full", "resume"):
        result = run(link, store, full=path == "full")
        assert (result.path, result.app_secure, result.rounds) == (path, True, 2)
        link.disconnect()
        link.connect()
    assert len(link.public_keys) == len(set(link.public_keys)) == 2
    assert link.fulls[0][25:57] != link.fulls[1][25:57]
    assert link.offers[0][25:57] != link.offers[1][25:57]
    assert len({key for pair in link.secure_sessions for key in pair}) == 6
    now[0] += TTL
    result = run(link, store)
    assert result.path == "full" and result.rounds == 2
    # Reverse the mismatch: only Windows still has a usable ticket.
    peripheral.test_boot()
    link.connect()
    result = run(link, store)
    assert result.path == "full" and result.fallback_reason == "RESUME_REJECT"
    link.disconnect()


def start(lib):
    lib.test_connect(247)
    full = v12.hello(v12.FULL, bytes(16), bytes(32), 244)
    assert lib.test_control(full, len(full)) == len(full)
    return full


def test_canonical_transcript_vector(native):
    sid = bytes(range(16))
    full = v12.hello(v12.FULL, sid, bytes(range(32)), 512)
    offer = v12.hello(v12.OFFER, sid, bytes(range(32, 64)), 244)
    sec = bytes.fromhex("505156311202000404071012")
    pk = (bytes(range(256)) * 5)[:1184]
    ct = (bytes(reversed(range(256))) * 5)[:1088]
    expected = bytes.fromhex("606a22143818e52986b7d9052b24b731532736a2ff24fb8b757922319426dfb1")
    out = ctypes.create_string_buffer(32)
    assert native.test_transcript(sec, full, offer, pk, ct, out) == 0
    assert out.raw == hashlib.sha256(v12.canonical(sec, full, offer, pk, ct)).digest() == expected


@pytest.mark.parametrize("field", ["token", "count", "undersize", "oversize"])
def test_fragment_metadata_and_exact_length(peripheral, field):
    lib = peripheral
    start(lib)
    lib.test_step()
    offer = ctypes.create_string_buffer(512)
    assert lib.test_reply(offer) == 59
    token = offer.raw[25:41]
    for prefix, _ in v12.slices(token, 244, v12.GET):
        wire = v12.frame(v12.GET, prefix)
        assert lib.test_control(wire, len(wire)) == len(wire)
    prefix, span = next(v12.slices(token, 244, v12.CT))
    part = bytes(span.stop)
    if field == "token":
        prefix = bytes((prefix[0] ^ 1,)) + prefix[1:]
    elif field == "count":
        prefix = prefix[:-1] + bytes((prefix[-1] + 1,))
    elif field == "undersize":
        part = part[:-1]
    elif field == "oversize":
        part += b"\x00"
    wire = v12.frame(v12.CT, prefix + part)
    assert lib.test_control(wire, len(wire)) < 0
    assert lib.test_failed() and lib.test_clean()


@pytest.mark.parametrize("event", ["timeout", "disconnect", "lose_l4", "rng_failure",
                                   "stale_worker", "wrong_index", "early_data", "notify_failure"])
def test_fail_closed_and_erase(peripheral, event):
    lib = peripheral
    start(lib)
    if event in ("rng_failure", "stale_worker"):
        lib.test_rng_action(1 if event == "rng_failure" else 2)
    if event == "notify_failure":
        ctypes.c_int.in_dll(lib, "test_notify_error").value = 1
    lib.test_step()
    if event in ("timeout", "disconnect", "lose_l4", "wrong_index", "early_data"):
        assert not lib.test_sk_zero()
        if event == "wrong_index":
            offer = ctypes.create_string_buffer(512)
            assert lib.test_reply(offer) == 59
            token = offer.raw[25:41]
            prefixes = list(v12.slices(token, 244, v12.GET))
            wire = v12.frame(v12.GET, prefixes[1][0])
            assert lib.test_control(wire, len(wire)) < 0
        elif event == "early_data":
            wire = v12.frame(0x20, bytes(43))
            assert lib.test_control(wire, len(wire)) < 0
        else:
            getattr(lib, "test_" + event)()
    assert lib.test_clean()
    if event == "stale_worker":
        assert lib.test_reply(ctypes.create_string_buffer(512)) == 0
    elif event != "disconnect":
        assert lib.test_failed()


def test_central_timeout_clears_keys(peripheral, tmp_path):
    link = Link(peripheral, 247)
    link.drop_ready = True
    with pytest.raises((TimeoutError, V1Error)):
        run(link, TicketStore(tmp_path), full=True, timeout=0.25)
    session = link._v1_cp3_session
    assert session.state == "CLOSED" and not any(session.prk) and not any(session.confirm_c)
    assert not list(tmp_path.iterdir())
    link.disconnect()


def test_bad_finished_c_never_commits_application_state(peripheral, tmp_path):
    link = Link(peripheral, 247)
    link.fail_finished = True
    with pytest.raises(TimeoutError):
        run(link, TicketStore(tmp_path), full=True, timeout=1)
    assert peripheral.test_failed() and peripheral.test_clean()
    assert not link.secure_sessions and not list(tmp_path.iterdir())
    link.disconnect()


@pytest.mark.parametrize("mtu", [23, 106, 518])
def test_mtu_out_of_range(mtu):
    with pytest.raises(ValueError):
        v12.value_budget(mtu)


def test_dpapi_storage(tmp_path):
    if os.name != "nt":
        pytest.skip("DPAPI requires Windows")
    store = TicketStore(tmp_path, clock=lambda: 10)
    ticket = Ticket.issue(V12, "peer", bytes(32), bytes(range(32)), authenticated=True, now=10)
    store.save(ticket)
    path = store.path(V12, "peer")
    assert path.suffix == ".dpapi" and b"k_resume" not in path.read_bytes()
    assert store.load(V12, "peer").rid == ticket.rid
    blob = bytearray(path.read_bytes())
    blob[-1] ^= 1
    path.write_bytes(blob)
    assert store.load(V12, "peer") is None
