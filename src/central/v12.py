"""Perform the v1.2 full path over request writes and Secure Data notifications."""

import secrets

from ..common import v12
from ..common.resumption import V13
from ..common.ml_kem import encapsulate
from ..common.v1_cp3 import clear
from . import measurement as measure


async def begin(client, receive, session, sec):
    budget = v12.value_budget(client.mtu_size)
    sid = secrets.token_bytes(16)
    profile = session.profile
    binding = session.credential.binding if profile == V13 else b""
    full = v12.hello(v12.FULL, sid, secrets.token_bytes(32), budget,
                     profile=profile, binding=binding)
    await client.send_control(full)
    offer = await receive()
    token, budget = v12.parameters(full, offer, profile=profile, binding=binding)
    pk = bytearray()
    with measure.phase("public_key_transfer"):
        for prefix, span in v12.slices(token, budget, v12.GET):
            await client.send_control(v12.frame(v12.GET, prefix, profile=profile))
            pk.extend(v12.public_slice(await receive(), prefix, span, profile=profile))
    with measure.phase("mlkem_encapsulate"):
        ct, shared = encapsulate(pk)
    secret = bytearray(shared)
    del shared
    try:
        session.begin(secret, pk, ct, sid, sec=sec, full=full, offer=offer)
    finally:
        clear(secret)
    with measure.phase("ciphertext_transfer"):
        for prefix, span in v12.slices(token, budget, v12.CT):
            await client.send_control(v12.frame(v12.CT, prefix + ct[span], profile=profile))
