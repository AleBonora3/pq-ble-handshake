"""Canonical v1.2 full handshake and bounded GATT fragment codec."""

import struct

from .resumption import V12, domain, lp, sized

FULL, OFFER, GET, PUBLIC, CT = range(0x40, 0x45)
HEADER = struct.Struct(">4sBBH")
HELLO = struct.Struct(">B16s32sH")
FRAGMENT = struct.Struct(">16sHH")
MIN_BUDGET = 104


def value_budget(mtu):
    if not 107 <= mtu <= 517:
        raise ValueError("v1.2 requires negotiated ATT MTU in [107,517]")
    return min(mtu - 3, 512)


def frame(kind, payload):
    if len(payload) > 504:
        raise ValueError("oversized attribute")
    return HEADER.pack(b"PQV1", V12, kind, len(payload)) + payload


def payload(raw, kind):
    if not 8 <= len(raw) <= 512 or raw[:8] != HEADER.pack(b"PQV1", V12, kind, len(raw)-8):
        raise ValueError("invalid v1.2 header")
    return raw[8:]


def hello(kind, sid, nonce, budget):
    if kind not in (FULL, OFFER) or not MIN_BUDGET <= budget <= 512:
        raise ValueError("invalid hello parameters")
    return frame(kind, HELLO.pack(1, sized(sid, 16), sized(nonce, 32), budget))


def parameters(full, offer):
    suite, sid, _, proposed = HELLO.unpack(sized(payload(full, FULL), HELLO.size))
    chosen, echo, nonce, budget = HELLO.unpack(sized(payload(offer, OFFER), HELLO.size))
    if suite != 1 or chosen != 1 or sid != echo or not MIN_BUDGET <= budget <= proposed <= 512:
        raise ValueError("unexpected full-handshake offer")
    return nonce[:16], budget


def slices(token, budget, kind):
    if kind not in (GET, CT) or not MIN_BUDGET <= budget <= 512:
        raise ValueError("invalid v1.2 transfer")
    capacity = budget - HEADER.size - FRAGMENT.size
    length = 1184 if kind == GET else 1088
    count = (length + capacity - 1) // capacity
    for index, start in enumerate(range(0, length, capacity)):
        prefix = FRAGMENT.pack(sized(token, 16), index, count)
        yield prefix, slice(start, min(start + capacity, length))


def public_slice(raw, prefix, span):
    part = payload(raw, PUBLIC)
    if part[:20] != prefix or len(part) != 20 + span.stop - span.start:
        raise ValueError("unexpected public-key fragment")
    return part[20:]


def canonical(sec, full, offer, pk, ct):
    parameters(full, offer)
    if sec != frame(2, bytes((4, 7, 16, V12))):
        raise ValueError("v1.2 requires authenticated L4")
    return (domain(V12) + b"/FULL/CENTRAL/PERIPHERAL" + sec + full + offer
            + lp(sized(pk, 1184)) + lp(sized(ct, 1088)))
