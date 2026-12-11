"""v1.3 interoperability, lifecycle and DPAPI tests with synthetic credentials."""

import asyncio
import ctypes
import hashlib
import hmac
import io
import sys
import time

import pytest

from src.central.resumption import run_session, tamper
from src.central.v13 import ACK, BOOT, PairStore, _read_marker
from src.central.v1_smp_mlkem import V1Error
from src.common import resumption as r, v12, v13, v1_smp_mlkem as v1
from src.common.resume_full import FullHandshake
from src.common.resume_store import TicketStore
from tests.test_v1_cp1 import FakePairingBackend
from tests.test_v12 import Link, load_native

RECORD = bytes(range(1, 81))
ROTATED = RECORD[:32] + bytes(range(81, 129))
PROFILE = r.V13


@pytest.fixture(scope="module")
def native(tmp_path_factory):
    lib = load_native(tmp_path_factory, "v13")
    lib.test_credential.argtypes = [ctypes.c_void_p]
    lib.test_advance.argtypes = [ctypes.c_uint32]
    lib.test_v13_schedule.argtypes = [ctypes.c_void_p] * 4
    lib.test_provision.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t,
                                   ctypes.c_uint32, ctypes.c_void_p, ctypes.c_size_t]
    return lib


@pytest.fixture
def peripheral(native):
    native.test_boot()
    assert native.test_credential(RECORD) == 0
    yield native
    native.test_boot()


@pytest.fixture
def credential():
    cred = v13.Credential(RECORD)
    yield cred
    cred.clear()


class V13Link(Link):
    profile = PROFILE
    fault = None

    def connect(self):
        super().connect()
        self.requests = []

    async def start_notify(self, callback):
        def intercept(sender, raw):
            if self.fault == "peripheral-proof" and raw[:6] == b"PQV1\x13\x13":
                raw = tamper(raw)
            callback(sender, raw)

        await super().start_notify(intercept)

    async def send_control(self, wire):
        self.requests.append(wire)
        if self.fault == "ciphertext" and wire[:6] == b"PQV1\x13\x44":
            wire = tamper(wire)
        await super().send_control(wire)


def run(link, store, credential, *, full=False, timeout=5):
    return asyncio.run(run_session(link, PROFILE, store=store, credential=credential, force_full=full,
                       pairing_backend=FakePairingBackend(link, paired=True), timeout=timeout))


def peer(link, credential):
    return link.address.upper() + "|" + credential.binding.hex()


def request(lib, wire):
    assert lib.test_control(wire, len(wire)) == len(wire)
    lib.test_step()
    out = ctypes.create_string_buffer(512)
    length = lib.test_reply(out)
    return out.raw[:length]


@pytest.mark.parametrize("prior_input,idle_ms", [("none", 0), ("truncated", 1500),
                                                 ("bad-checksum", 0), ("other-boot", 0)])
def test_serial_provisioning_and_readable_console(native, prior_input, idle_ms):
    class Port(io.BytesIO):
        def read_until(self, delimiter, size):
            assert delimiter == b"\n"
            return self.readline(size)

    native.test_boot()
    challenge = b"\x01" * 16  # first output of the isolated C RNG fixture
    body = b"PQ13" + challenge + RECORD
    valid = body + hashlib.sha256(body).digest()
    old_body = b"PQ13" + b"\x02" * 16 + RECORD
    prefix = {"none": b"", "truncated": valid[:35], "bad-checksum": tamper(valid),
              "other-boot": old_body + hashlib.sha256(old_body).digest()}[prior_input]
    stream = prefix + valid
    out = ctypes.create_string_buffer(4096)
    length = native.test_provision(stream, len(stream), len(prefix), idle_ms, out, len(out))
    assert length > 0
    serial = out.raw[:length]
    lines = serial.decode("ascii").splitlines()
    assert set(lines) == {"PQ13-BOOT " + challenge.hex(), "PQ13-OK " + challenge.hex()}
    if prior_input == "truncated":
        assert len(lines) >= 3
    assert RECORD not in serial and challenge not in serial
    port = Port(b"*** Booting Zephyr ***\r\nPQ13-BOOT incomplete\r\n" + serial)
    assert _read_marker(port, BOOT, time.monotonic() + 1) == challenge
    assert _read_marker(port, ACK, time.monotonic() + 1) == challenge
    native.test_boot()


@pytest.mark.parametrize("mtu", [107, 247, 517])
def test_two_fresh_full_handshakes_and_resume(peripheral, credential, tmp_path, mtu):
    link = V13Link(peripheral, mtu)
    store = TicketStore(tmp_path)
    for path in ("full", "full", "resume"):
        result = run(link, store, credential, full=path == "full")
        assert (result.path, result.app_secure, result.rounds) == (path, True, 2)
        assert result.successful_resumes == int(path == "resume")
        link.disconnect()
        link.connect()
    assert len(set(link.public_keys)) == 2
    assert len({hello[25:57] for hello in link.fulls}) == 2
    assert len({hello[25:57] for hello in link.offers}) == 2
    assert len({key for pair in link.secure_sessions for key in pair}) == 6


def test_deterministic_transcript_and_schedule(peripheral, credential):
    sid, nc, np = bytes(range(16)), bytes(range(32)), bytes(range(32, 64))
    full = v12.hello(v12.FULL, sid, nc, 512, profile=PROFILE, binding=credential.binding)
    offer = v12.hello(v12.OFFER, sid, np, 244, profile=PROFILE, binding=credential.binding)
    sec = bytes.fromhex("505156311302000404071013")
    pk = (bytes(range(256)) * 5)[:1184]
    ct = (bytes(reversed(range(256))) * 5)[:1088]
    ss, root = bytes(range(32)), bytes(range(64, 96))
    session = FullHandshake(PROFILE, credential=credential)
    session.begin(ss, pk, ct, sid, sec=sec, full=full, offer=offer)
    out = ctypes.create_string_buffer(32)
    assert peripheral.test_transcript(sec, full, offer, pk, ct, out) == 0
    assert out.raw == session.ready_hash
    assert out.raw.hex() == "135b313772c3c6e75bd4433e97a5bfbb832f06adddf652e93e4aaae4ef619b14"
    ready = v12.frame(v1.V1_READY_CP3, out.raw, profile=PROFILE)
    schedule = ctypes.create_string_buffer(160)
    assert peripheral.test_v13_schedule(ready, ss, root, schedule) == 0
    assert schedule.raw == (credential.binding + session.prk + session.confirm_c
                            + session.confirm_p + credential.resume_key(root))
    assert hashlib.sha256(schedule.raw).hexdigest() == "ae73da476b4a62bc95d4dc64dfcd6a1b999679f4d6979ff88ee729d51e3c9866"
    assert session.confirm_c != session.confirm_p
    assert session.prk != hmac.digest(session.ready_hash, ss, "sha256")
    assert not session.app_c2p and not session.app_p2c
    session.clear()


@pytest.mark.parametrize("fault", ["wrong-psk", "wrong-identity", "wrong-generation",
                                  "ciphertext", "central-proof", "peripheral-proof", "timeout"])
def test_failed_full_never_delivers_application(peripheral, credential, tmp_path, fault):
    link = V13Link(peripheral, 247)
    record = bytearray(RECORD)
    offsets = {"wrong-psk": 48, "wrong-identity": 16, "wrong-generation": 32}
    if fault in offsets:
        record[offsets[fault]] ^= 0x80
        credential.clear()
        credential = v13.Credential(record)
    link.fault = fault
    link.fail_finished = fault == "central-proof"
    link.drop_ready = fault == "timeout"
    with pytest.raises((V1Error, TimeoutError)):
        run(link, TicketStore(tmp_path), credential, full=True, timeout=0.5)
    assert not link.secure_sessions and not list(tmp_path.iterdir())
    assert all(wire[5] != v1.V1_APP_C2P for wire in link.requests)
    link.disconnect()
    credential.clear()


def test_missing_or_revoked_credential_fails_closed(peripheral, credential, tmp_path):
    link = V13Link(peripheral, 247)
    store = TicketStore(tmp_path)
    with pytest.raises(V1Error, match="credential unavailable"):
        run(link, store, None)
    credential.clear()
    with pytest.raises(V1Error, match="credential unavailable"):
        run(link, store, credential)
    assert not link.requests
    peripheral.test_boot()  # a reset clears the credential and RAM tickets
    link.connect()
    sec_query = v12.frame(v1.V1_SEC_QUERY, b"", profile=PROFILE)
    assert peripheral.test_control(sec_query, len(sec_query)) < 0
    assert peripheral.test_clean()


@pytest.mark.parametrize("event", ["disconnect", "timeout", "lose_l4"])
def test_retirement_during_full(peripheral, credential, event):
    peripheral.test_connect(247)
    full = v12.hello(v12.FULL, bytes(16), bytes(32), 244,
                     profile=PROFILE, binding=credential.binding)
    assert request(peripheral, full)[5] == v12.OFFER
    assert not peripheral.test_sk_zero()
    getattr(peripheral, "test_" + event)()
    assert peripheral.test_clean()
    app = v12.frame(v1.V1_APP_C2P, bytes(43), profile=PROFILE)
    assert peripheral.test_control(app, len(app)) < 0


def test_cross_profile_tickets_and_role_reflection(peripheral, credential, tmp_path):
    link = V13Link(peripheral, 247)
    store = TicketStore(tmp_path)
    old_peer = peer(link, credential)
    old = r.Ticket.issue(r.V12, old_peer, bytes(32), bytes(32), authenticated=True)
    store.save(old)
    # Even manually placed in the v1.3 file, the v1.2 plaintext schema is rejected.
    store.path(PROFILE, old_peer).write_bytes(store.path(r.V12, old_peer).read_bytes())
    assert store.load(PROFILE, old_peer) is None
    old_init = r.CentralResume(old).begin()
    assert peripheral.test_control(old_init, len(old_init)) < 0
    link.disconnect()
    link.connect()
    assert run(link, store, credential, full=True).path == "full"
    link.disconnect()
    link.connect()
    ticket = store.load(PROFILE, old_peer)
    resume = r.CentralResume(ticket, credential=credential)
    accept = request(peripheral, resume.begin())
    finish_c = resume.accept(accept)
    reflected = r.encode(PROFILE, r.FINISH_P, finish_c[8:])
    with pytest.raises(r.ResumeError, match="BAD_AUTH"):
        resume.finish(reflected)
    link.disconnect()


def test_replay_resume_and_application_sequence(peripheral, credential, tmp_path):
    link = V13Link(peripheral, 247)
    store = TicketStore(tmp_path)
    assert run(link, store, credential, full=True).path == "full"
    ping = next(w for w in link.requests if w[:6] == b"PQV1\x13\x20")
    assert peripheral.test_control(ping, len(ping)) < 0
    assert peripheral.test_failed() and peripheral.test_clean()
    link.disconnect()
    link.connect()
    assert run(link, store, credential).path == "resume"
    init = next(w for w in link.requests if w[:6] == b"PQRS\x13\x30")
    old_finish = next(w for w in link.requests if w[:6] == b"PQRS\x13\x32")
    link.disconnect()
    link.connect()
    assert request(peripheral, init) == r.encode(PROFILE, r.REJECT)
    ticket = store.load(PROFILE, peer(link, credential))
    fresh = r.CentralResume(ticket, credential=credential)
    fresh.accept(request(peripheral, fresh.begin()))
    assert request(peripheral, old_finish) == r.encode(PROFILE, r.REJECT)
    assert peripheral.test_failed() and peripheral.test_clean()
    fresh.clear()
    ticket.clear()


def test_ticket_alone_does_not_authenticate_resume(peripheral, credential, tmp_path):
    link = V13Link(peripheral, 247)
    store = TicketStore(tmp_path)
    run(link, store, credential, full=True)
    link.disconnect()
    link.connect()
    ticket = store.load(PROFILE, peer(link, credential))
    sid, nonce = b"s" * 16, b"n" * 32
    tag = r.auth(PROFILE, ticket.root, b"INIT", ticket.rid, sid, nonce)
    init = r.encode(PROFILE, r.INIT, ticket.rid + sid + nonce + tag)
    assert request(peripheral, init) == r.encode(PROFILE, r.REJECT)
    ticket.clear()


def test_rotation_changes_binding_and_retires_tickets(peripheral, credential, tmp_path):
    link = V13Link(peripheral, 247)
    store = TicketStore(tmp_path)
    assert run(link, store, credential, full=True).path == "full"
    saved_peer = peer(link, credential)
    saved_ticket = store.load(PROFILE, saved_peer)
    old_init = r.CentralResume(saved_ticket, credential=credential).begin()
    peripheral.test_boot()
    assert peripheral.test_credential(ROTATED) == 0
    link.connect()
    assert request(peripheral, old_init) == r.encode(PROFILE, r.REJECT)
    rotated = v13.Credential(ROTATED)
    assert peer(link, rotated) != saved_peer
    assert run(link, store, rotated).path == "full"
    rotated.clear()
    saved_ticket.clear()


def test_24_hour_boundary_with_controlled_clocks(peripheral, credential, tmp_path):
    link = V13Link(peripheral, 247)
    now = [1000]
    store = TicketStore(tmp_path, clock=lambda: now[0])
    run(link, store, credential, full=True)
    link.disconnect()
    peripheral.test_advance(r.TTL * 1000 - 1)
    now[0] += r.TTL - 1
    link.connect()
    assert run(link, store, credential).path == "resume"
    link.disconnect()
    peripheral.test_advance(1)
    link.connect()
    result = run(link, store, credential)
    assert (result.path, result.fallback_reason) == ("full", "RESUME_REJECT")


def test_100_resume_boundary_and_central_rollback(peripheral, credential, tmp_path):
    link = V13Link(peripheral, 247)
    store = TicketStore(tmp_path, clock=lambda: 1000)
    run(link, store, credential, full=True)
    path = store.path(PROFILE, peer(link, credential))
    checkpoint = path.read_bytes()
    for count in range(1, r.MAX_RESUMES + 1):
        link.disconnect()
        link.connect()
        result = run(link, store, credential)
        assert (result.path, result.successful_resumes) == ("resume", count)
    assert not path.exists()
    path.write_bytes(checkpoint)
    link.disconnect()
    link.connect()
    result = run(link, store, credential)
    assert (result.path, result.fallback_reason) == ("full", "RESUME_REJECT")


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI is Windows user scoped")
def test_dpapi_credential_rotation_and_revocation(tmp_path):
    pair = PairStore("synthetic", tmp_path)
    with pair.locked():
        with pytest.raises(OSError, match="busy"), pair.locked():
            pytest.fail("the same pair should be exclusively locked")
        pair.save(RECORD)
        assert RECORD not in pair.path.read_bytes()
        assert pair.load() == RECORD
        pair.tickets.save(r.Ticket.issue(PROFILE, "synthetic", bytes(32), bytes(32), authenticated=True))
        pair.save(ROTATED)
        pair.delete_tickets()
        assert pair.load() == ROTATED
        assert not list(pair.tickets.directory.iterdir())
        pair.revoke()
        with pytest.raises(ValueError, match="missing or revoked"):
            pair.load()
