"""Pairwise v1.3 credentials and the PSK contribution to both key schedules."""

import hashlib
import hmac
import secrets

from .resumption import V13, domain, sized
from .v1_cp3 import clear, expand

D = domain(V13)
RECORD_SIZE = 80


def validate_record(record):
    if len(record) != RECORD_SIZE:
        raise ValueError("invalid v1.3 credential size")
    central, peripheral, generation = record[:16], record[16:32], record[32:48]
    if (central == peripheral or bytes(16) in (central, peripheral, generation)
            or record[48:] == bytes(32)):
        raise ValueError("invalid v1.3 credential")


def new_record(previous=None):
    if previous is not None:
        validate_record(previous)
    while True:
        ids = secrets.token_bytes(32) if previous is None else previous[:32]
        record = bytearray(ids + secrets.token_bytes(48))
        try:
            validate_record(record)
            if previous is None or (record[32:48] != previous[32:48]
                                    and record[48:] != previous[48:]):
                return record
        except ValueError:
            pass
        clear(record)


class Credential:
    def __init__(self, record):
        validate_record(record)
        self.binding = hashlib.sha256(D + b"/CREDENTIAL/CENTRAL/PERIPHERAL" + record[:48]).digest()
        self._early = bytearray(hmac.digest(bytes(32), record[48:], "sha256"))

    @property
    def valid(self):
        return self._early is not None

    def _extract(self, label, context, ikm):
        if self._early is None:
            raise ValueError("v1.3 credential unavailable")
        salt = expand(self._early, D + label, context)
        try:
            sized(ikm, 32)
            return bytearray(hmac.digest(salt, ikm, "sha256"))
        finally:
            clear(salt)

    def full_prk(self, th, shared_secret):
        return self._extract(b"/FULL-DERIVED", th, shared_secret)

    def resume_key(self, ticket_root):
        return self._extract(b"/RESUME-PSK", self.binding, ticket_root)

    def clear(self):
        if self._early is not None:
            clear(self._early)
            self._early = None
