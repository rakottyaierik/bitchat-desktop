"""Noise_XX_25519_ChaChaPoly_SHA256 and per-peer session handling."""
from __future__ import annotations

import hashlib
import hmac
import struct
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .protocol import peer_id

PROTOCOL = b"Noise_XX_25519_ChaChaPoly_SHA256"
PATTERNS = (("e",), ("e", "ee", "s", "es"), ("s", "se"))


class NoiseError(Exception):
    pass


def _hkdf(ck: bytes, ikm: bytes) -> tuple[bytes, bytes]:
    temp = hmac.digest(ck, ikm, "sha256")
    one = hmac.digest(temp, b"\x01", "sha256")
    return one, hmac.digest(temp, one + b"\x02", "sha256")


def _nonce(n: int) -> bytes:
    return b"\0\0\0\0" + struct.pack("<Q", n)


class Handshake:
    def __init__(self, initiator: bool, static: X25519PrivateKey, prologue: bytes = b"",
                 ephemeral: X25519PrivateKey | None = None) -> None:
        self.initiator = initiator
        self.s = static
        self.e = ephemeral
        self.rs: bytes | None = None
        self.re: bytes | None = None
        self.step = 0
        self.h = self.ck = PROTOCOL.ljust(32, b"\0")
        self.k: bytes | None = None
        self.n = 0
        self._mix_hash(prologue)

    @property
    def done(self) -> bool:
        return self.step == 3

    def _mix_hash(self, data: bytes) -> None:
        self.h = hashlib.sha256(self.h + data).digest()

    def _dh(self, token: str) -> None:
        mine, theirs = {
            "ee": (self.e, self.re),
            "es": (self.e, self.rs) if self.initiator else (self.s, self.re),
            "se": (self.s, self.re) if self.initiator else (self.e, self.rs),
        }[token]
        try:  # cryptography rejects all-zero output, i.e. low-order points
            shared = mine.exchange(X25519PublicKey.from_public_bytes(theirs))
        except ValueError as e:
            raise NoiseError("invalid public key") from e
        self.ck, self.k = _hkdf(self.ck, shared)
        self.n = 0

    def _seal(self, data: bytes) -> bytes:
        if self.k:
            data = ChaCha20Poly1305(self.k).encrypt(_nonce(self.n), data, self.h)
            self.n += 1
        self._mix_hash(data)
        return data

    def _open(self, data: bytes) -> bytes:
        out = data
        if self.k:
            try:
                out = ChaCha20Poly1305(self.k).decrypt(_nonce(self.n), data, self.h)
            except (InvalidTag, ValueError) as e:
                raise NoiseError("handshake authentication failed") from e
            self.n += 1
        self._mix_hash(data)
        return out

    def write(self, payload: bytes = b"") -> bytes:
        out = b""
        for token in PATTERNS[self.step]:
            if token == "e":
                self.e = self.e or X25519PrivateKey.generate()
                pub = self.e.public_key().public_bytes_raw()
                self._mix_hash(pub)
                out += pub
            elif token == "s":
                out += self._seal(self.s.public_key().public_bytes_raw())
            else:
                self._dh(token)
        out += self._seal(payload)
        self.step += 1
        return out

    def read(self, message: bytes) -> bytes:
        saved = (self.h, self.ck, self.k, self.n, self.rs, self.re)
        try:
            for token in PATTERNS[self.step]:
                if token == "e":
                    if len(message) < 32:
                        raise NoiseError("short handshake message")
                    self.re, message = message[:32], message[32:]
                    self._mix_hash(self.re)
                elif token == "s":
                    size = 48 if self.k else 32
                    if len(message) < size:
                        raise NoiseError("short handshake message")
                    self.rs, message = self._open(message[:size]), message[size:]
                else:
                    self._dh(token)
            payload = self._open(message)
        except NoiseError:
            self.h, self.ck, self.k, self.n, self.rs, self.re = saved
            raise
        self.step += 1
        return payload

    def split(self) -> "Transport":
        a, b = _hkdf(self.ck, b"")
        return Transport(a, b) if self.initiator else Transport(b, a)


class Transport:
    """Established session. Each ciphertext carries its 4-byte nonce up front."""
    WINDOW = 1024

    def __init__(self, send_key: bytes, recv_key: bytes) -> None:
        self._send, self._recv = ChaCha20Poly1305(send_key), ChaCha20Poly1305(recv_key)
        self._n = 0
        self._high = -1
        self._seen: set[int] = set()

    def encrypt(self, data: bytes) -> bytes:
        if self._n >= 0xFFFFFFFF:
            raise NoiseError("nonce exhausted")
        n, self._n = self._n, self._n + 1
        return struct.pack(">I", n) + self._send.encrypt(_nonce(n), data, None)

    def decrypt(self, data: bytes) -> bytes:
        if len(data) < 20:
            raise NoiseError("short ciphertext")
        n = int.from_bytes(data[:4], "big")
        if n <= self._high - self.WINDOW or n in self._seen:
            raise NoiseError("replayed nonce")
        try:
            out = self._recv.decrypt(_nonce(n), data[4:], None)
        except InvalidTag as e:
            raise NoiseError("bad ciphertext") from e
        self._seen.add(n)
        if n > self._high:
            self._high = n
            if len(self._seen) > 2 * self.WINDOW:
                self._seen = {x for x in self._seen if x > n - self.WINDOW}
        return out


@dataclass
class _Slot:
    transport: Transport | None = None
    pending: Handshake | None = None
    pending_since: float = 0.0
    finished_as_initiator: float = 0.0
    attempts: list[float] = field(default_factory=list)


class Sessions:
    """One Noise session per peer, with upstream's rule for crossed handshakes:
    the lower peer ID stays initiator."""
    INITIATOR_TIMEOUT = 10.0
    RESPONDER_TIMEOUT = 20.0
    MAX_PER_MINUTE = 10

    def __init__(self, static: X25519PrivateKey) -> None:
        self._static = static
        self._me = peer_id(static.public_key().public_bytes_raw())
        self._slots: dict[bytes, _Slot] = {}

    def ready(self, peer: bytes) -> bool:
        """True when it is safe to encrypt to this peer."""
        s = self._slots.get(peer)
        # While answering a new handshake the peer may already have dropped the
        # old keys, so hold outgoing traffic until it completes.
        return bool(s and s.transport and not (s.pending and not s.pending.initiator))

    def has_transport(self, peer: bytes) -> bool:
        s = self._slots.get(peer)
        return bool(s and s.transport)

    def handshaking(self, peer: bytes) -> bool:
        s = self._slots.get(peer)
        return bool(s and s.pending)

    def drop(self, peer: bytes) -> None:
        self._slots.pop(peer, None)

    def _allow(self, s: _Slot) -> bool:
        now = time.monotonic()
        s.attempts = [t for t in s.attempts if now - t < 60]
        if len(s.attempts) >= self.MAX_PER_MINUTE:
            return False
        s.attempts.append(now)
        return True

    def start(self, peer: bytes) -> bytes | None:
        """First handshake message, or None if one is already under way."""
        s = self._slots.setdefault(peer, _Slot())
        if s.pending or not self._allow(s):
            return None
        s.pending, s.pending_since = Handshake(True, self._static), time.monotonic()
        return s.pending.write()

    def expire(self) -> list[bytes]:
        """Drop stalled handshakes; return the peers affected."""
        now, out = time.monotonic(), []
        for peer, s in self._slots.items():
            if s.pending:
                limit = self.INITIATOR_TIMEOUT if s.pending.initiator else self.RESPONDER_TIMEOUT
                if now - s.pending_since > limit:
                    s.pending = None
                    out.append(peer)
        return out

    def handle(self, peer: bytes, message: bytes) -> tuple[bytes | None, bool]:
        """Process a handshake message: (reply or None, newly established)."""
        now = time.monotonic()
        s = self._slots.setdefault(peer, _Slot())
        fresh = len(message) == 32
        if fresh:
            if self._me < peer:
                crossed = s.pending and s.pending.initiator
                late = s.transport and now - s.finished_as_initiator < 1.0
                if crossed or late:
                    return None, False
            if not self._allow(s):
                raise NoiseError("handshake rate limit")
            hs = Handshake(False, self._static)
            hs.read(message)
            reply = hs.write()
            s.pending, s.pending_since = hs, now
            return reply, False
        hs = s.pending
        if hs is None:
            if s.transport:
                return None, False
            raise NoiseError("unexpected handshake message")
        hs.read(message)
        reply = None if hs.done else hs.write()
        if peer_id(hs.rs) != peer:
            s.pending = None
            raise NoiseError("static key does not match peer ID")
        s.transport, s.pending = hs.split(), None
        s.finished_as_initiator = now if hs.initiator else 0.0
        return reply, True

    def encrypt(self, peer: bytes, data: bytes) -> bytes:
        if not self.ready(peer):
            raise NoiseError("no session")
        return self._slots[peer].transport.encrypt(data)

    def decrypt(self, peer: bytes, data: bytes) -> bytes:
        s = self._slots.get(peer)
        if not s or not s.transport:
            raise NoiseError("no session")
        return s.transport.decrypt(data)
