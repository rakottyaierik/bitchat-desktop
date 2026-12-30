"""bitchat wire format: packets, padding, TLV payloads and fragments.

Ported from upstream BinaryProtocol.swift / Packets.swift and checked against
upstream's cross-platform golden vectors (tests/vectors).
"""
from __future__ import annotations

import hashlib
import os
import struct
import zlib
from dataclasses import dataclass, replace

SERVICE_UUID = "f47b5e2d-4a9e-4c5a-9b3f-8e1d2c3a4b5c"
CHARACTERISTIC_UUID = "a1b2c3d4-e5f6-4a5b-8c9d-0e1f2a3b4c5d"
MAX_TTL = 7
BROADCAST = b"\xff" * 8

# Message types
ANNOUNCE, MESSAGE, LEAVE, COURIER = 0x01, 0x02, 0x03, 0x04
HANDSHAKE, ENCRYPTED = 0x10, 0x11
FRAGMENT, REQUEST_SYNC, FILE, BOARD, PREKEYS, GROUP = 0x20, 0x21, 0x22, 0x23, 0x24, 0x25
PING, PONG, CARRIER, VOICE = 0x26, 0x27, 0x28, 0x29
GOSSIP_TYPES = {ANNOUNCE, MESSAGE, FILE, BOARD, PREKEYS, GROUP}

# First byte of a decrypted Noise payload
P_MESSAGE, P_READ, P_DELIVERED = 0x01, 0x02, 0x03
P_FILE, P_FILE_LEGACY, P_PEER_STATE = 0x20, 0x09, 0x21

CAP_PRIVATE_MEDIA = 1 << 8

MAX_FILE_BYTES = 1024 * 1024
MAX_FRAMED_FILE = MAX_FILE_BYTES + 18 + 2 * 65535 + 96
MAX_DM_BYTES = 255
MAX_PUBLIC_BYTES = 60_000

_F_RECIPIENT, _F_SIGNATURE, _F_COMPRESSED, _F_ROUTE, _F_RSR = 1, 2, 4, 8, 16
_LIMITS = {
    FILE: MAX_FRAMED_FILE, ENCRYPTED: MAX_FRAMED_FILE,
    MESSAGE: 128 * 1024, GROUP: 128 * 1024,
    COURIER: 64 * 1024, CARRIER: 64 * 1024,
    REQUEST_SYNC: 8 * 1024, FRAGMENT: 1280,
}
_CONTROL = {ANNOUNCE, LEAVE, BOARD, PREKEYS, VOICE, HANDSHAKE, PING, PONG, 0x2C}


def payload_limit(kind: int) -> int:
    return _LIMITS.get(kind, 4096 if kind in _CONTROL else 128 * 1024)


# --- padding ---------------------------------------------------------------

def wire_block(size: int) -> int:
    return next((b for b in range(256, 2049, 256) if size <= b), size)


def signing_block(size: int) -> int:
    return next((b for b in (256, 512, 1024, 2048) if size + 16 <= b), size)


def pad(data: bytes, target: int) -> bytes:
    need = target - len(data)
    return data + bytes([need]) * need if 0 < need <= 255 else data


def unpad(data: bytes) -> bytes | None:
    if not data or not 0 < data[-1] <= len(data):
        return None
    n = data[-1]
    return data[:-n] if data[-n:] == bytes([n]) * n else None


# --- packets ---------------------------------------------------------------

@dataclass
class Packet:
    type: int
    sender: bytes
    payload: bytes
    timestamp: int
    recipient: bytes | None = None
    ttl: int = MAX_TTL
    signature: bytes | None = None
    version: int = 1
    route: tuple[bytes, ...] = ()
    rsr: bool = False
    # Compressed bytes exactly as received. DEFLATE output differs between
    # implementations, so relays and signature checks must reuse them.
    compressed: bytes | None = None

    @property
    def is_broadcast(self) -> bool:
        return self.recipient is None or self.recipient == BROADCAST

    @property
    def dedup_id(self) -> tuple:
        return (self.sender, self.timestamp, self.type,
                hashlib.sha256(self.payload).digest()[:4])

    @property
    def sync_id(self) -> bytes:
        return hashlib.sha256(bytes([self.type]) + self.sender
                              + self.timestamp.to_bytes(8, "big") + self.payload).digest()[:16]

    def encode(self, padded: bool | None = None) -> bytes:
        """Serialise. By default only Noise frames are padded, as on phones."""
        size_fmt = ">I" if self.version == 2 else ">H"
        body = self.payload
        if self.compressed is not None:
            body = struct.pack(size_fmt, len(self.payload)) + self.compressed
        flags = ((_F_RECIPIENT if self.recipient is not None else 0)
                 | (_F_SIGNATURE if self.signature is not None else 0)
                 | (_F_COMPRESSED if self.compressed is not None else 0)
                 | (_F_ROUTE if self.route and self.version == 2 else 0)
                 | (_F_RSR if self.rsr else 0))
        out = bytearray(struct.pack(">BBBQB", self.version, self.type, self.ttl,
                                    self.timestamp, flags))
        out += struct.pack(size_fmt, len(body)) + self.sender
        if self.recipient is not None:
            out += self.recipient
        if flags & _F_ROUTE:
            out += bytes([len(self.route)]) + b"".join(self.route)
        out += body
        if self.signature is not None:
            out += self.signature
        if padded is None:
            padded = self.type in (HANDSHAKE, ENCRYPTED)
        return pad(bytes(out), wire_block(len(out))) if padded else bytes(out)

    def _unsigned(self) -> bytes:
        return replace(self, signature=None, ttl=0, rsr=False).encode(padded=False)

    def signing_bytes(self) -> bytes:
        raw = self._unsigned()
        return pad(raw, signing_block(len(raw)))

    def verification_candidates(self) -> list[bytes]:
        raw = self._unsigned()
        return list(dict.fromkeys([pad(raw, signing_block(len(raw))),
                                   pad(raw, wire_block(len(raw)))]))


def frame_length(data: bytes) -> int | None:
    """Length of the frame at the start of data; None if more bytes are needed.

    Raises ValueError if this cannot be a bitchat frame.
    """
    if not data:
        return None
    if data[0] not in (1, 2):
        raise ValueError("bad version")
    v2 = data[0] == 2
    need = (16 if v2 else 14) + 8
    if len(data) < need:
        return None
    flags = data[11]
    size = int.from_bytes(data[12:16] if v2 else data[12:14], "big")
    if size > MAX_FRAMED_FILE:
        raise ValueError("oversized frame")
    if flags & _F_RECIPIENT:
        need += 8
    if v2 and flags & _F_ROUTE:
        if len(data) <= need:
            return None
        need += 1 + data[need] * 8
    return need + size + (64 if flags & _F_SIGNATURE else 0)


def _inflate(data: bytes, size: int) -> bytes | None:
    d = zlib.decompressobj(-15)
    try:
        out = d.decompress(data, size + 1)
    except zlib.error:
        return None
    return out if len(out) == size else None


def _decode_exact(data: bytes) -> Packet | None:
    try:
        if frame_length(data) != len(data):
            return None
    except ValueError:
        return None
    version, kind, ttl, ts, flags = struct.unpack_from(">BBBQB", data)
    width = 4 if version == 2 else 2
    size = int.from_bytes(data[12:12 + width], "big")
    pos = 12 + width

    def take(n: int) -> bytes:
        nonlocal pos
        pos += n
        return data[pos - n:pos]

    sender = take(8)
    recipient = take(8) if flags & _F_RECIPIENT else None
    route: tuple[bytes, ...] = ()
    if version == 2 and flags & _F_ROUTE:
        route = tuple(take(8) for _ in range(take(1)[0]))
    body = take(size)
    limit = payload_limit(kind)
    compressed = None
    if flags & _F_COMPRESSED:
        if size <= width:
            return None
        original = int.from_bytes(body[:width], "big")
        compressed = body[width:]
        ratio = 32 if kind in (FILE, ENCRYPTED) else 1032
        if not 0 < original <= min(limit, len(compressed) * ratio) or len(compressed) > limit:
            return None
        payload = _inflate(compressed, original)
        if payload is None:
            return None
    else:
        if size > limit:
            return None
        payload = body
    signature = take(64) if flags & _F_SIGNATURE else None
    return Packet(kind, sender, payload, ts, recipient, ttl, signature, version,
                  route, bool(flags & _F_RSR), compressed)


def decode(data: bytes) -> Packet | None:
    packet = _decode_exact(data)
    if packet is None and (raw := unpad(data)) is not None:
        packet = _decode_exact(raw)
    return packet


# --- TLV payloads ----------------------------------------------------------

def _tlv(kind: int, value: bytes, width: int = 1) -> bytes:
    return bytes([kind]) + len(value).to_bytes(width, "big") + value


def _read_tlvs(data: bytes, width: int = 1):
    """Yield (type, value). A short trailing remainder is tolerated, as upstream."""
    pos = 0
    while len(data) - pos >= 1 + width:
        kind = data[pos]
        size = int.from_bytes(data[pos + 1:pos + 1 + width], "big")
        pos += 1 + width
        if pos + size > len(data):
            raise ValueError("truncated TLV")
        yield kind, data[pos:pos + size]
        pos += size


def encode_caps(caps: int) -> bytes:
    return caps.to_bytes(max(1, (caps.bit_length() + 7) // 8), "little")


def peer_id(noise_public: bytes) -> bytes:
    return hashlib.sha256(noise_public).digest()[:8]


@dataclass
class Announcement:
    nickname: str
    noise_key: bytes
    signing_key: bytes
    neighbors: tuple[bytes, ...] = ()
    capabilities: int | None = None
    bridge_geohash: str | None = None

    def encode(self) -> bytes:
        out = (_tlv(1, self.nickname.encode()) + _tlv(2, self.noise_key)
               + _tlv(3, self.signing_key))
        if self.neighbors:
            out += _tlv(4, b"".join(self.neighbors[:10]))
        if self.capabilities is not None:
            out += _tlv(5, encode_caps(self.capabilities))
        if self.bridge_geohash:
            out += _tlv(6, self.bridge_geohash.encode())
        return out

    @classmethod
    def decode(cls, data: bytes) -> "Announcement | None":
        try:
            f = dict(_read_tlvs(data))
            nick, noise, signing = f[1].decode(), f[2], f[3]
            geo = f[6].decode() if 6 in f and len(f[6]) <= 12 else None
        except (ValueError, KeyError):
            return None
        if len(noise) != 32 or len(signing) != 32:
            return None
        raw = f.get(4, b"")
        hops = tuple(raw[i:i + 8] for i in range(0, len(raw), 8)) if len(raw) % 8 == 0 else ()
        caps = int.from_bytes(f[5][:8], "little") if 5 in f else None
        return cls(nick, noise, signing, hops, caps, geo)


def encode_dm(message_id: str, text: str) -> bytes:
    body = text.encode()
    if len(body) > MAX_DM_BYTES:
        raise ValueError(f"private messages are limited to {MAX_DM_BYTES} bytes")
    return _tlv(0, message_id.encode()) + _tlv(1, body)


def decode_dm(data: bytes) -> tuple[str, str] | None:
    pos, fields = 0, {}
    try:
        while len(data) - pos >= 2:
            kind = data[pos]
            width = {0: 1, 1: 1, 2: 2}[kind]
            size = int.from_bytes(data[pos + 1:pos + 1 + width], "big")
            pos += 1 + width
            if pos + size > len(data):
                return None
            fields[min(kind, 1)] = data[pos:pos + size].decode()
            pos += size
        return (fields[0], fields[1]) if fields[0] else None
    except (KeyError, UnicodeDecodeError):
        return None


def encode_peer_state(caps: int, signing_key: bytes) -> bytes:
    return b"\x01" + _tlv(1, encode_caps(caps)) + _tlv(2, signing_key)


def decode_peer_state(data: bytes) -> tuple[int, bytes] | None:
    if data[:1] != b"\x01":
        return None
    try:
        f = dict(_read_tlvs(data[1:]))
        caps, key = f[1], f[2]
    except (ValueError, KeyError):
        return None
    if len(key) != 32 or not 1 <= len(caps) <= 8:
        return None
    return int.from_bytes(caps, "little"), key


@dataclass
class FileTransfer:
    name: str
    mime: str
    content: bytes

    def encode(self) -> bytes:
        return (_tlv(1, self.name.encode(), 2) + _tlv(2, struct.pack(">I", len(self.content)), 2)
                + _tlv(3, self.mime.encode(), 2) + _tlv(4, self.content, 4))

    @classmethod
    def decode(cls, data: bytes) -> "FileTransfer | None":
        pos, name, mime, content = 0, "", "application/octet-stream", b""
        while pos < len(data):
            kind = data[pos]
            pos += 1
            width = 2
            if kind == 4 and len(data) - pos >= 4:
                if int.from_bytes(data[pos:pos + 4], "big") <= len(data) - pos - 4:
                    width = 4
            if len(data) - pos < width:
                return None
            size = int.from_bytes(data[pos:pos + width], "big")
            pos += width
            if pos + size > len(data):
                return None
            value = data[pos:pos + size]
            pos += size
            if kind == 1:
                name = value.decode("utf-8", "replace")
            elif kind == 3:
                mime = value.decode("utf-8", "replace")
            elif kind == 4:
                content += value
        if not content or len(content) > MAX_FILE_BYTES:
            return None
        return cls(name, mime, content)


# --- fragments -------------------------------------------------------------

FRAGMENT_OVERHEAD = 14 + 8 + 8 + 13
DEFAULT_CHUNK = 469


def fragment(packet: Packet, chunk: int, fragment_id: bytes | None = None) -> list[Packet]:
    raw = packet.encode()
    fragment_id = fragment_id or os.urandom(8)
    parts = [raw[i:i + chunk] for i in range(0, len(raw), chunk)]
    head = len(parts)
    return [Packet(FRAGMENT, packet.sender,
                   fragment_id + struct.pack(">HHB", i, head, packet.type) + part,
                   packet.timestamp, packet.recipient, packet.ttl,
                   version=2 if packet.route else 1, route=packet.route, rsr=packet.rsr)
            for i, part in enumerate(parts)]


def fragment_original_type(payload: bytes) -> int | None:
    return payload[12] if len(payload) >= 13 else None


class Reassembler:
    MAX_ASSEMBLIES = 128
    MAX_BYTES = 16 * 1024 * 1024
    LIFETIME = 30.0

    def __init__(self) -> None:
        self._open: dict[tuple[bytes, bytes], dict] = {}

    def add(self, packet: Packet, now: float) -> tuple[bytes, dict] | None:
        """Return (raw inner frame, assembly info) once every fragment is in."""
        p = packet.payload
        if len(p) < 14:
            return None
        index, total, kind = struct.unpack(">HHB", p[8:13])
        if not 0 < total <= 10_000 or index >= total or kind == FRAGMENT:
            return None
        key = (packet.sender, p[:8])
        a = self._open.get(key)
        if a is None:
            while len(self._open) >= self.MAX_ASSEMBLIES:
                self._open.pop(min(self._open, key=lambda k: self._open[k]["started"]))
            a = self._open[key] = dict(total=total, type=kind, parts={}, size=0,
                                       started=now, last=now, rsr=True,
                                       broadcast=packet.is_broadcast)
        if (a["total"], a["type"], a["broadcast"]) != (total, kind, packet.is_broadcast):
            return None
        if index in a["parts"]:
            return None
        data = p[13:]
        limit = payload_limit(kind) + 2600
        if a["size"] + len(data) > limit:
            del self._open[key]
            return None
        a["parts"][index] = data
        a["size"] += len(data)
        a["last"] = now
        a["rsr"] = a["rsr"] and packet.rsr
        while sum(x["size"] for x in self._open.values()) > self.MAX_BYTES:
            self._open.pop(min(self._open, key=lambda k: self._open[k]["started"]))
        if len(a["parts"]) < total:
            return None
        self._open.pop(key, None)
        return b"".join(a["parts"][i] for i in range(total)), a

    def expire(self, now: float) -> None:
        for key in [k for k, a in self._open.items() if now - a["last"] > self.LIFETIME]:
            del self._open[key]


class StreamAssembler:
    """Turns BLE writes/notifications into frames, joining any that were split."""

    def __init__(self) -> None:
        self._buf = b""
        self._at = 0.0

    def feed(self, chunk: bytes, now: float) -> list[Packet]:
        if self._buf and now - self._at > 0.5:
            self._buf = b""
        self._at = now
        # Normal case: one write is one frame, possibly with padding.
        packet = decode(chunk)
        if packet:
            self._buf = b""
            return [packet]
        self._buf += chunk
        out = []
        while self._buf:
            try:
                size = frame_length(self._buf)
            except ValueError:  # padding left over from the previous frame, or junk
                self._buf = b""
                break
            if size is None or len(self._buf) < size:
                break
            packet = _decode_exact(self._buf[:size])
            self._buf = self._buf[size:]
            if packet:
                out.append(packet)
        return out
