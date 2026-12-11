"""Canonical v1.2 full handshake and bounded GATT fragment codec."""

import struct

from .resumption import V12, V13, domain, lp, sized

FULL, OFFER, GET, PUBLIC, CT = range(0x40, 0x45)
HEADER = struct.Struct(">4sBBH")
HELLO = struct.Struct(">B16s32sH")
FRAGMENT = struct.Struct(">16sHH")
MIN_BUDGET = 104


def value_budget(mtu):
    if not 107 <= mtu <= 517:
        raise ValueError("profile requires negotiated ATT MTU in [107,517]")
    return min(mtu - 3, 512)


def frame(kind, payload, *, profile=V12):
    if len(payload) > 504:
        raise ValueError("oversized attribute")
    return HEADER.pack(b"PQV1", profile, kind, len(payload)) + payload


def payload(raw, kind, *, profile=V12):
    if not 8 <= len(raw) <= 512 or raw[:8] != HEADER.pack(b"PQV1", profile, kind, len(raw)-8):
        raise ValueError("invalid full-handshake header")
    return raw[8:]


def hello(kind, sid, nonce, budget, *, profile=V12, binding=b""):
    if kind not in (FULL, OFFER) or not MIN_BUDGET <= budget <= 512:
        raise ValueError("invalid hello parameters")
    binding = sized(binding, 32 if profile == V13 else 0)
    return frame(kind, HELLO.pack(1, sized(sid, 16), sized(nonce, 32), budget) + binding,
                 profile=profile)


def parameters(full, offer, *, profile=V12, binding=b""):
    binding = sized(binding, 32 if profile == V13 else 0)
    expected_size = HELLO.size + len(binding)
    request = sized(payload(full, FULL, profile=profile), expected_size)
    answer = sized(payload(offer, OFFER, profile=profile), expected_size)
    suite, sid, _, proposed = HELLO.unpack_from(request)
    chosen, echo, nonce, budget = HELLO.unpack_from(answer)
    if suite != 1 or chosen != 1 or sid != echo or not MIN_BUDGET <= budget <= proposed <= 512:
        raise ValueError("unexpected full-handshake offer")
    if request[HELLO.size:] != binding or answer[HELLO.size:] != binding:
        raise ValueError("unexpected application identity or credential generation")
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


def public_slice(raw, prefix, span, *, profile=V12):
    part = payload(raw, PUBLIC, profile=profile)
    if part[:20] != prefix or len(part) != 20 + span.stop - span.start:
        raise ValueError("unexpected public-key fragment")
    return part[20:]


def canonical(sec, full, offer, pk, ct, *, profile=V12, binding=b""):
    parameters(full, offer, profile=profile, binding=binding)
    if sec != frame(2, bytes((4, 7, 16, profile)), profile=profile):
        raise ValueError("full handshake requires authenticated L4")
    return (domain(profile) + b"/FULL/CENTRAL/PERIPHERAL" + sec + full + offer
            + lp(sized(pk, 1184)) + lp(sized(ct, 1088)))
