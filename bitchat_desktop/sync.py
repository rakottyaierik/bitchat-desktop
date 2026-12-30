"""Gossip history sync: Golomb-coded set filters and the replay store."""
from __future__ import annotations

import hashlib
import struct
from collections import OrderedDict

from . import protocol as p
from .protocol import Packet

TYPE_BITS = {p.ANNOUNCE: 0, p.MESSAGE: 1, p.LEAVE: 2, p.HANDSHAKE: 3, p.ENCRYPTED: 4,
             p.FRAGMENT: 5, p.REQUEST_SYNC: 6, p.FILE: 7, p.BOARD: 8, p.PREKEYS: 9, p.GROUP: 10}
FILTER_BYTES = 400
FILTER_P = 7  # ceil(log2(1 / 1% false positives))


def hash64(sync_id: bytes) -> int:
    return int.from_bytes(hashlib.sha256(sync_id).digest()[:8], "big") & (2**63 - 1)


def bucket(h: int, m: int) -> int:
    return (h % m or 1) if m > 1 else 0


def encode_gcs(values: list[int], bits: int) -> bytes:
    acc, n, prev = 0, 0, 0
    for v in values:
        q, r = divmod(v - prev - 1, 1 << bits)
        prev = v
        acc = (acc << q) | ((1 << q) - 1)
        acc = (acc << (bits + 1)) | r
        n += q + bits + 1
    fill = -n % 8
    return (acc << fill).to_bytes((n + fill) // 8, "big")


def decode_gcs(bits: int, m: int, data: bytes) -> set[int]:
    total, acc, pos, value, out = len(data) * 8, int.from_bytes(data, "big"), 0, 0, set()
    if m <= 1:
        return out
    while True:
        q = 0
        while pos < total and (acc >> (total - 1 - pos)) & 1:
            q += 1
            pos += 1
        pos += 1
        if pos + bits > total:
            return out
        r = (acc >> (total - pos - bits)) & ((1 << bits) - 1)
        pos += bits
        value += (q << bits) + r + 1
        if value >= m:
            return out
        out.add(value)


def build_filter(hashes: list[int], max_bytes: int = FILTER_BYTES) -> tuple[int, bytes, int]:
    """Return (modulus, filter bytes, number of hashes covered)."""
    count = min(len(hashes), max(1, max_bytes * 8 // (FILTER_P + 2)))
    if not count:
        return 1, b"", 0
    m = count << FILTER_P
    while True:
        data = encode_gcs(sorted({min(bucket(h, m), m - 1) for h in hashes[:count]}), FILTER_P)
        if len(data) <= max_bytes or count == 1:
            return m, data, count
        count = max(1, count * 9 // 10)


def type_flags(types) -> bytes:
    raw = sum(1 << TYPE_BITS[t] for t in types)
    return raw.to_bytes((raw.bit_length() + 7) // 8, "little")


def encode_request(m: int, data: bytes, types, since: int | None = None) -> bytes:
    out = (p._tlv(1, bytes([FILTER_P]), 2) + p._tlv(2, struct.pack(">I", m), 2)
           + p._tlv(3, data, 2) + p._tlv(4, type_flags(types), 2))
    return out + p._tlv(5, struct.pack(">Q", since), 2) if since is not None else out


def decode_request(payload: bytes) -> dict | None:
    try:
        f = dict(p._read_tlvs(payload, 2))
        bits, m, data = f[1][0], int.from_bytes(f[2], "big"), f[3]
    except (ValueError, KeyError, IndexError):
        return None
    if not 1 <= bits <= 32 or not m or len(f[2]) != 4 or len(data) > 1024:
        return None
    types = {p.ANNOUNCE, p.MESSAGE}
    if 1 <= len(f.get(4, b"")) <= 8:
        raw = int.from_bytes(f[4], "little")
        types = {t for t, bit in TYPE_BITS.items() if raw >> bit & 1}
    since = int.from_bytes(f[5], "big") if len(f.get(5, b"")) == 8 else None
    ids = None
    if 6 in f and len(f[6]) <= 1024:
        ids = set()
        for token in f[6].decode("ascii", "ignore").split(",")[:60]:
            try:
                ids.add(bytes.fromhex(token))
            except ValueError:
                pass
        ids = ids or None
    return dict(have=decode_gcs(bits, m, data), m=m, types=types, since=since, fragment_ids=ids)


class GossipStore:
    """Recent broadcast packets, replayed to peers who missed them."""
    # type -> (max packets, max payload bytes, max age in seconds)
    LIMITS = {
        p.ANNOUNCE: (1000, 1 << 20, 900), p.MESSAGE: (1000, 8 << 20, 6 * 3600),
        p.FRAGMENT: (600, 1 << 20, 900), p.FILE: (200, 32 << 20, 900),
        p.GROUP: (200, 4 << 20, 6 * 3600), p.BOARD: (200, 1 << 20, 900),
        p.PREKEYS: (200, 1 << 20, 24 * 3600),
    }

    def __init__(self) -> None:
        self._items: dict[int, OrderedDict] = {t: OrderedDict() for t in self.LIMITS}
        self._bytes = dict.fromkeys(self.LIMITS, 0)

    def _drop(self, kind: int, key) -> None:
        self._bytes[kind] -= len(self._items[kind].pop(key)[0].payload)

    def add(self, packet: Packet, now_ms: int) -> None:
        kind = packet.type
        if kind not in self.LIMITS or not packet.is_broadcast:
            return
        if kind == p.FRAGMENT and p.fragment_original_type(packet.payload) not in p.GOSSIP_TYPES:
            return
        count, size, age = self.LIMITS[kind]
        if not now_ms - age * 1000 <= packet.timestamp <= now_ms + 120_000:
            return
        # Only the newest announce/prekey bundle per peer matters.
        key = packet.sender if kind in (p.ANNOUNCE, p.PREKEYS) else packet.sync_id
        old = self._items[kind].get(key)
        if old:
            if old[0].timestamp >= packet.timestamp:
                return
            self._drop(kind, key)
        self._items[kind][key] = (packet, hash64(packet.sync_id))
        self._bytes[kind] += len(packet.payload)
        while len(self._items[kind]) > count or self._bytes[kind] > size:
            self._drop(kind, next(iter(self._items[kind])))

    def forget_announce(self, sender: bytes) -> None:
        if sender in self._items[p.ANNOUNCE]:
            self._drop(p.ANNOUNCE, sender)

    def fresh(self, types, now_ms: int) -> list[tuple[Packet, int]]:
        out = []
        for kind in sorted(set(types) & self.LIMITS.keys()):  # announces first: they carry keys
            cutoff = now_ms - self.LIMITS[kind][2] * 1000
            for key in [k for k, (pkt, _) in self._items[kind].items() if pkt.timestamp < cutoff]:
                self._drop(kind, key)
            out += self._items[kind].values()
        return out

    def request(self, types, now_ms: int) -> bytes:
        items = sorted(self.fresh(types, now_ms), key=lambda x: -x[0].timestamp)
        m, data, covered = build_filter([h for _, h in items])
        since = items[covered - 1][0].timestamp if 0 < covered < len(items) else None
        return encode_request(m, data, types, since)

    def missing(self, request: dict, requester: bytes, now_ms: int) -> list[Packet]:
        out = []
        for pkt, h in self.fresh(request["types"], now_ms):
            if pkt.sender == requester or bucket(h, request["m"]) in request["have"]:
                continue
            if pkt.type == p.FRAGMENT and request["fragment_ids"]:
                if pkt.payload[:8] not in request["fragment_ids"]:
                    continue
            elif (pkt.type not in (p.ANNOUNCE, p.PREKEYS) and request["since"]
                  and pkt.timestamp < request["since"]):
                continue
            out.append(pkt)
        return out
