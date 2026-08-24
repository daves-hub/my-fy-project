"""Sequence-proof authentication prototype with a stateless verifier."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature

# Domain-separation values for the protocol.
RATCHET_DOMAIN = b"SPA-RATCHET-v1"
DERIVE_DOMAIN = b"SPA-DERIVE-v1"
PAYLOAD_DOMAIN = b"SPA-PAYLOAD-v1"

HASH_NAME = "sha512_256"  # SHA-512 truncated to 256 bits.

STATE_BYTES = 32
NONCE_BYTES = 32
INDEX_BYTES = 8
SIG_BYTES = 64
TOKEN_BYTES = INDEX_BYTES + NONCE_BYTES + SIG_BYTES  # 104 bytes


def H(data: bytes) -> bytes:
    """The hash function of the model: SHA-512/256."""
    return hashlib.new(HASH_NAME, data).digest()


def kdf(state: bytes) -> bytes:
    """One ratchet step: S_{n+1} = H(RATCHET_DOMAIN || S_n)."""
    return H(RATCHET_DOMAIN + state)


def derive(state: bytes) -> bytes:
    """Per-index derived value r_n = H(DERIVE_DOMAIN || S_{n-1})."""
    return H(DERIVE_DOMAIN + state)


def payload(index: int, nonce: bytes) -> bytes:
    """Injective encoding of (index, r) as the signed message."""
    return PAYLOAD_DOMAIN + struct.pack(">Q", index) + nonce


@dataclass(frozen=True)
class Token:
    """An authentication token tau_n = (n, r_n, sigma_n)."""

    index: int
    nonce: bytes
    sig: bytes

    def encode(self) -> bytes:
        return struct.pack(">Q", self.index) + self.nonce + self.sig

    @staticmethod
    def decode(raw: bytes) -> "Token":
        if len(raw) != TOKEN_BYTES:
            raise ValueError("malformed token")
        index = struct.unpack(">Q", raw[:INDEX_BYTES])[0]
        nonce = raw[INDEX_BYTES:INDEX_BYTES + NONCE_BYTES]
        sig = raw[INDEX_BYTES + NONCE_BYTES:]
        return Token(index, nonce, sig)

    def to_base32(self) -> str:
        """Transport form suitable for a QR code or manual transcription."""
        return base64.b32encode(self.encode()).decode("ascii").rstrip("=")

    @staticmethod
    def from_base32(text: str) -> "Token":
        pad = "=" * ((8 - len(text) % 8) % 8)
        return Token.decode(base64.b32decode(text + pad))


class Client:
    """Offline authenticator: long-term signing key plus a destructive hash ratchet."""

    def __init__(self, private_key: Ed25519PrivateKey | None = None,
                 seed: bytes | None = None) -> None:
        self._sk = private_key or Ed25519PrivateKey.generate()
        self._state = seed if seed is not None else os.urandom(STATE_BYTES)
        self._index = 0  # index of the *next* token to be produced is _index + 1
        self._pending: Token | None = None

    # provisioning ------------------------------------------------------
    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._sk.public_key()

    def public_key_bytes(self) -> bytes:
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    @property
    def index(self) -> int:
        return self._index

    @property
    def pending(self) -> "Token | None":
        return self._pending

    # generation --------------------------------------------------------
    def generate(self) -> Token:
        """Produce the next token and ratchet the state forward (destructively)."""
        token = self.stage()
        self.commit()
        return token

    def stage(self) -> Token:
        """Compute the next token *without* advancing the ratchet (pending buffer).

        Repeated calls return the same token, so an accidental generation costs no
        index.  Forward secrecy for this index is obtained only once ``commit'' is
        called, since until then the current ratchet state is still stored.
        """
        if self._pending is None:
            index = self._index + 1
            nonce = derive(self._state)
            sig = self._sk.sign(payload(index, nonce))
            self._pending = Token(index, nonce, sig)
        return self._pending

    def commit(self) -> None:
        """Confirm the pending token: advance the index and destroy the old state."""
        if self._pending is None:
            raise ValueError("no pending token to commit")
        self._index = self._pending.index
        # Destructive ratchet: S_n is overwritten by S_{n+1} and is unrecoverable.
        self._state = kdf(self._state)
        self._pending = None

    def discard(self) -> None:
        """Drop the pending token without burning its index."""
        self._pending = None

    def skip(self, count: int) -> None:
        """Burn ``count'' indices without emitting the corresponding tokens."""
        for _ in range(count):
            self._index += 1
            self._state = kdf(self._state)
        if count:
            self._pending = None


class Verifier:
    """Offline verifier: a public key and one natural number (the high-water mark)."""

    def __init__(self, public_key_bytes: bytes, mark: int = 0) -> None:
        self._pk = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        self._mark = mark

    @property
    def mark(self) -> int:
        return self._mark

    def signature_valid(self, token: Token) -> bool:
        try:
            self._pk.verify(token.sig, payload(token.index, token.nonce))
        except InvalidSignature:
            return False
        return True

    def accept(self, token: Token) -> bool:
        """Decide a token without updating the stored mark."""
        return token.index > self._mark and self.signature_valid(token)

    def verify(self, token: Token) -> bool:
        """Decide a token and, on acceptance, jump the mark straight to its index."""
        if token.index <= self._mark:
            return False
        if not self.signature_valid(token):
            return False
        self._mark = token.index
        return True


# Reference HOTP verifier (RFC 4226) used as the comparison baseline.

def hotp(secret: bytes, counter: int, digits: int = 6) -> str:
    """RFC 4226 HMAC-SHA1 one-time password."""
    digest = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


class HOTPVerifier:
    """Counter-based verifier with a look-ahead window (the classical baseline)."""

    def __init__(self, secret: bytes, window: int = 10, digits: int = 6) -> None:
        self._secret = secret
        self._counter = 0
        self._window = window
        self._digits = digits
        self.evaluations = 0  # OTP evaluations performed by the last call

    @property
    def counter(self) -> int:
        return self._counter

    def verify(self, code: str) -> bool:
        self.evaluations = 0
        for step in range(1, self._window + 1):
            candidate = self._counter + step
            self.evaluations += 1
            if hmac.compare_digest(hotp(self._secret, candidate, self._digits), code):
                self._counter = candidate
                return True
        return False
