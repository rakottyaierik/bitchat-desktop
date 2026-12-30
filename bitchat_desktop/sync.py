"""Gossip history sync: Golomb-coded set filters, and what we remember between rounds."""
from __future__ import annotations

import hashlib
import struct
from collections import OrderedDict, deque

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


class SeenLog:
    """Which broadcasts we already have, as hashes only, so neighbours skip them.

    Message content is deliberately not kept: this node never replays old messages.
    """
    # type -> (max entries, max age in seconds)
    LIMITS = {p.ANNOUNCE: (1000, 900), p.MESSAGE: (1000, 6 * 3600),
              p.FRAGMENT: (600, 900), p.FILE: (200, 900)}

    def __init__(self) -> None:
        self._items: dict[int, OrderedDict[bytes, tuple[int, int]]] = {
            t: OrderedDict() for t in self.LIMITS}

    def add(self, packet: Packet) -> None:
        if packet.type not in self.LIMITS or not packet.is_broadcast:
            return
        items = self._items[packet.type]
        # Only the newest announce per peer matters.
        key = packet.sender if packet.type == p.ANNOUNCE else packet.sync_id
        if key in items and items[key][0] >= packet.timestamp:
            return
        items[key] = (packet.timestamp, hash64(packet.sync_id))
        if len(items) > self.LIMITS[packet.type][0]:
            items.popitem(last=False)

    def __contains__(self, packet: Packet) -> bool:
        return packet.sync_id in self._items.get(packet.type, ())

    def forget_announce(self, sender: bytes) -> None:
        self._items[p.ANNOUNCE].pop(sender, None)

    def request(self, types, now_ms: int, oldest: int) -> bytes:
        """Ask for what we lack, but nothing sent before `oldest`."""
        entries = []
        for kind in types:
            cutoff = now_ms - self.LIMITS[kind][1] * 1000
            entries += [e for e in self._items[kind].values() if e[0] >= cutoff]
        entries.sort(reverse=True)
        m, data, covered = build_filter([h for _, h in entries])
        since = entries[covered - 1][0] if 0 < covered < len(entries) else 0
        return encode_request(m, data, types, max(since, oldest))


class FragmentRepair:
    """Pieces of transfers in progress, to fill gaps for peers who were here from the start."""
    KEEP_S = 60

    def __init__(self) -> None:
        self._items: deque[tuple[float, Packet]] = deque(maxlen=600)

    def add(self, packet: Packet, now: float) -> None:
        if packet.is_broadcast and p.fragment_original_type(packet.payload) in p.GOSSIP_TYPES:
            self._items.append((now, packet))

    def expire(self, now: float) -> None:
        while self._items and now - self._items[0][0] > self.KEEP_S:
            self._items.popleft()

    def missing(self, request: dict, requester: bytes, joined: float, now: float) -> list[Packet]:
        self.expire(now)
        if p.FRAGMENT not in request["types"]:
            return []
        ids, since = request["fragment_ids"], request["since"] or 0
        return [pkt for at, pkt in self._items
                if at >= joined and pkt.sender != requester
                and (pkt.payload[:8] in ids if ids else pkt.timestamp >= since)
                and bucket(hash64(pkt.sync_id), request["m"]) not in request["have"]]
