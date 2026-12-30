"""The mesh node: presence, public chat, private messages, relaying and sync.

Knows nothing about Bluetooth. A radio hands it Links; tests join nodes with
in-memory Links. Everything runs on one asyncio loop.
"""
from __future__ import annotations

import asyncio
import hashlib
import itertools
import logging
import os
import random
import time
import uuid
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field, replace
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from . import protocol as p
from .noise import NoiseError, Sessions
from .protocol import Packet
from .sync import FragmentRepair, SeenLog, decode_request

log = logging.getLogger("bitchat.mesh")

MAX_SKEW_MS = 120_000
STALE_MS = 900_000
PUBLIC_MAX_AGE_MS = 6 * 3600 * 1000
REACHABLE_S = 60
DENSE = 6
MAX_FRAGMENTS = 256  # Android refuses transfers with more
CAPABILITIES = p.CAP_PRIVATE_MEDIA


def now_ms() -> int:
    return int(time.time() * 1000)


class Link:
    """One Bluetooth connection. The radio supplies `write` and `limit`."""
    _ids = itertools.count(1)

    def __init__(self, write: Callable, limit: Callable[[], int], role: str, address: str = "") -> None:
        self.id = next(self._ids)
        self.role, self.address = role, address
        self.limit = limit
        self.peer: bytes | None = None
        self.joined = 0.0  # when that peer appeared on this link
        self.closed = False
        self.packets_in = self.packets_out = self.bytes_in = self.bytes_out = self.errors = 0
        self.last_in = 0.0
        self.assembler = p.StreamAssembler()
        self._write = write
        self._queue: asyncio.PriorityQueue = asyncio.PriorityQueue(2000)
        self._seq = itertools.count()
        self._task = asyncio.create_task(self._pump())

    def send(self, frame: bytes, bulk: bool = False) -> None:
        try:
            self._queue.put_nowait((bulk, next(self._seq), frame))
        except asyncio.QueueFull:
            log.warning("link %d send queue full, dropping frame", self.id)

    async def _pump(self) -> None:
        while True:
            bulk, _, frame = await self._queue.get()
            try:
                await self._write(frame)
                self.packets_out += 1
                self.bytes_out += len(frame)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self.errors += 1
                log.info("link %d write failed: %s", self.id, e)
            if bulk:
                await asyncio.sleep(0.025)

    @property
    def queued(self) -> int:
        return self._queue.qsize()

    def close(self) -> None:
        self.closed = True
        self._task.cancel()


@dataclass
class Peer:
    id: bytes
    nickname: str
    noise_key: bytes
    signing_key: bytes
    last_seen: float = 0.0
    neighbors: tuple[bytes, ...] = ()  # who they say they are connected to
    via: bytes | None = None  # who passed on their latest announcement; None if direct
    hops: int | None = None
    capabilities: int = 0
    proven_capabilities: int | None = None  # confirmed inside a Noise session

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.noise_key).hexdigest()


@dataclass
class OutgoingDM:
    id: str
    text: str
    status: str = "sending"
    sent_at: float = 0.0
    tries: int = 0


@dataclass
class _Seen:
    at: float
    links: set = field(default_factory=set)
    peers: set = field(default_factory=set)


class Mesh:
    def __init__(self, noise_key: X25519PrivateKey, signing_key: Ed25519PrivateKey, nickname: str,
                 emit: Callable[[str, dict], None] = lambda kind, data: None) -> None:
        self.noise_public = noise_key.public_key().public_bytes_raw()
        self.signing_public = signing_key.public_key().public_bytes_raw()
        self.id = p.peer_id(self.noise_public)
        self.nickname = nickname
        self.emit = emit
        self.links: dict[int, Link] = {}
        self.peers: dict[bytes, Peer] = {}
        self.blocked: set[str] = set()  # fingerprints
        self.stats: Counter = Counter()
        self.received: Counter[int] = Counter()  # by packet type, as are those sent
        self.sent: Counter[int] = Counter()
        self.started = now_ms()  # nothing sent before this is ever requested or shown
        self.seen_log = SeenLog()
        self.repair = FragmentRepair()
        self.sessions = Sessions(noise_key)
        self._signing = signing_key
        self._seen: OrderedDict[tuple, _Seen] = OrderedDict()
        self._relays: dict[tuple, asyncio.TimerHandle] = {}
        self._fragments = p.Reassembler()
        self._outbox: dict[bytes, dict[str, OutgoingDM]] = {}
        self._payloads: dict[bytes, deque[bytes]] = {}
        self._deferred: dict[bytes, list[Packet]] = {}
        self._spool: deque[tuple[float, Packet]] = deque(maxlen=512)
        self._dm_seen: OrderedDict[tuple, None] = OrderedDict()
        self._sync_asked: dict[bytes, float] = {}
        self._sync_served: dict[bytes, list[float]] = {}
        self._state_echoed: set[bytes] = set()
        self._bad_ciphertext: dict[bytes, float] = {}
        self._wanted: set[bytes] = set()  # peers we still owe a completed handshake
        self._announce_at = 0.0
        self._announced = 0.0
        self._task: asyncio.Task | None = None
        self._visible: set = set()

    # --- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        self._task = asyncio.create_task(self._maintain())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
        for handle in self._relays.values():
            handle.cancel()
        if self.links:
            self._broadcast(p.LEAVE, b"")
            await asyncio.sleep(0.3)  # let the goodbye out before links close
        for link in list(self.links.values()):
            self.remove_link(link)

    def add_link(self, link: Link) -> None:
        self.links[link.id] = link
        self.emit("links", {})
        self._call_later(0.05, self.announce)

    def remove_link(self, link: Link) -> None:
        link.close()
        if self.links.pop(link.id, None):
            self.emit("links", {})
            self._publish_peers()

    @staticmethod
    def _call_later(delay: float, fn, *args) -> asyncio.TimerHandle:
        return asyncio.get_running_loop().call_later(delay, fn, *args)

    # --- peers -------------------------------------------------------------

    def is_direct(self, peer: bytes) -> bool:
        return any(l.peer == peer for l in self.links.values())

    def is_visible(self, peer: bytes) -> bool:
        info = self.peers.get(peer)
        return bool(info and info.last_seen
                    and (time.time() - info.last_seen < REACHABLE_S or self.is_direct(peer)))

    def direct_peers(self) -> set[bytes]:
        return {l.peer for l in self.links.values() if l.peer}

    def is_blocked(self, peer: bytes) -> bool:
        return peer in self.peers and self.peers[peer].fingerprint in self.blocked

    def _publish_peers(self) -> None:
        self._visible = self._snapshot()
        self.emit("peers", {})

    def _snapshot(self) -> set:
        return {(i, x.nickname, self.is_direct(i), self.sessions.has_transport(i))
                for i, x in self.peers.items() if self.is_visible(i)}

    # --- sending -----------------------------------------------------------

    def _sign(self, pkt: Packet) -> Packet:
        pkt.signature = self._signing.sign(pkt.signing_bytes())
        return pkt

    def _broadcast(self, kind: int, payload: bytes, version: int = 1) -> Packet:
        pkt = self._sign(Packet(kind, self.id, payload, now_ms(), version=version))
        self._mark_seen(pkt.dedup_id)
        self.transmit(pkt)
        return pkt

    def announce(self) -> None:
        if not self.links or time.time() - self._announced < 0.15:
            return
        self._announced = time.time()
        dense = len(self.direct_peers()) >= DENSE
        self._announce_at = time.time() + (random.uniform(22, 38) if dense else random.uniform(11, 19))
        self._broadcast(p.ANNOUNCE, p.Announcement(
            self.nickname, self.noise_public, self.signing_public,
            tuple(sorted(self.direct_peers()))[:10], CAPABILITIES).encode())

    def send_public(self, text: str) -> dict:
        text = text.strip()
        body = text.encode()
        if not body or len(body) > p.MAX_PUBLIC_BYTES:
            raise ValueError("message is empty or too long")
        pkt = self._broadcast(p.MESSAGE, body)
        return dict(id=stable_id(pkt, text), text=text, ts=pkt.timestamp)

    def _file(self, file: p.FileTransfer) -> bytes:
        body = file.encode()
        if len(body) > (MAX_FRAGMENTS - 2) * 400:
            raise ValueError("file is too large for phones to accept over the mesh (about 100 KB)")
        return body

    def send_public_file(self, file: p.FileTransfer) -> dict:
        pkt = self._broadcast(p.FILE, self._file(file), version=2)
        return dict(id=uuid.uuid4().hex, ts=pkt.timestamp)

    def send_private_file(self, peer: bytes, file: p.FileTransfer) -> dict:
        body = self._file(file)
        info = self.peers.get(peer)
        if not self.sessions.ready(peer):
            self._handshake(peer)
            raise ValueError("still setting up encryption with this person, try again in a moment")
        if not (info and (info.proven_capabilities or 0) & p.CAP_PRIVATE_MEDIA):
            raise ValueError("this person's app has not confirmed it accepts encrypted files")
        self._encrypt_and_send(peer, bytes([p.P_FILE]) + body, version=2)
        return dict(id=uuid.uuid4().hex, ts=now_ms())

    def send_dm(self, peer: bytes, text: str) -> dict:
        text = text.strip()
        message = OutgoingDM(str(uuid.uuid4()).upper(), text)
        p.encode_dm(message.id, text)  # raises if too long
        self._outbox.setdefault(peer, {})[message.id] = message
        self._flush_dms(peer)
        return dict(id=message.id, text=text, ts=now_ms(), status=message.status)

    def _flush_dms(self, peer: bytes) -> None:
        box = self._outbox.get(peer)
        if not box or not self.is_visible(peer):
            return
        if not self.sessions.ready(peer):
            self._handshake(peer)
            return
        for m in list(box.values()):
            if time.time() - m.sent_at < 5:
                continue
            if m.tries >= 8:
                del box[m.id]
                self.emit("status", dict(peer=peer.hex(), id=m.id, status="failed"))
                continue
            self._encrypt_and_send(peer, bytes([p.P_MESSAGE]) + p.encode_dm(m.id, m.text))
            m.sent_at, m.tries = time.time(), m.tries + 1
            if m.status != "sent":
                m.status = "sent"
                self.emit("status", dict(peer=peer.hex(), id=m.id, status="sent"))

    def send_read(self, peer: bytes, message_id: str) -> None:
        self._send_payload(peer, bytes([p.P_READ]) + message_id.encode())

    def _send_payload(self, peer: bytes, payload: bytes) -> None:
        if self.sessions.ready(peer):
            self._encrypt_and_send(peer, payload)
        else:
            self._payloads.setdefault(peer, deque(maxlen=50)).append(payload)
            self._handshake(peer)

    def _encrypt_and_send(self, peer: bytes, payload: bytes, version: int = 1) -> None:
        self._originate(p.ENCRYPTED, self.sessions.encrypt(peer, payload), peer, version)

    def _originate(self, kind: int, payload: bytes, peer: bytes, version: int = 1) -> None:
        pkt = Packet(kind, self.id, payload, now_ms(), recipient=peer, version=version)
        self._mark_seen(pkt.dedup_id)
        self.transmit(pkt)

    def _handshake(self, peer: bytes) -> None:
        self._wanted.add(peer)
        if self.links and (first := self.sessions.start(peer)):
            self._originate(p.HANDSHAKE, first, peer)

    def transmit(self, pkt: Packet, skip: _Seen | None = None, only: Link | None = None) -> bool:
        """Send on every useful link: straight to the recipient if connected,
        otherwise everywhere except where the packet came from."""
        if only:
            targets = [] if only.closed else [only]
        else:
            targets, taken = [], set()
            links = sorted(self.links.values(), key=lambda l: l.role != "central")
            direct = [l for l in links if not pkt.is_broadcast and l.peer == pkt.recipient]
            for l in direct or links:
                if skip and (l.id in skip.links or l.peer in skip.peers):
                    continue
                if l.peer is not None and l.peer in taken:
                    continue  # connected in both directions; one copy is enough
                taken.add(l.peer)
                targets.append(l)
        if not targets:
            if not only and not pkt.is_broadcast and pkt.type in (p.ENCRYPTED, p.HANDSHAKE):
                self._spool.append((time.time(), pkt))
            return False
        frame = pkt.encode()
        limit = min(l.limit() for l in targets)
        if len(frame) <= limit:
            self.sent[pkt.type] += len(targets)
            for l in targets:
                l.send(frame, bulk=pkt.type == p.FRAGMENT)
            return True
        if pkt.type == p.FRAGMENT:  # never nest; send where it fits
            fits = [l for l in targets if len(frame) <= l.limit()]
            self.sent[pkt.type] += len(fits)
            for l in fits:
                l.send(frame, bulk=True)
            return bool(fits)
        chunk = max(64, min(p.DEFAULT_CHUNK, limit - p.FRAGMENT_OVERHEAD - 9 * len(pkt.route)))
        for part in p.fragment(pkt, chunk):
            self._mark_seen(part.dedup_id)
            if pkt.sender == self.id and not pkt.rsr:
                self.repair.add(part, time.time())
            raw = part.encode()
            self.sent[p.FRAGMENT] += len(targets)
            for l in targets:
                l.send(raw, bulk=True)
        return True

    # --- receiving ---------------------------------------------------------

    def _mark_seen(self, key: tuple) -> _Seen:
        self._seen[key] = seen = _Seen(time.time())
        while len(self._seen) > 8000:
            self._seen.popitem(last=False)
        return seen

    def on_bytes(self, link: Link, data: bytes) -> None:
        link.bytes_in += len(data)
        link.last_in = time.time()
        for pkt in link.assembler.feed(bytes(data), time.time()):
            link.packets_in += 1
            try:
                self._ingress(link, pkt)
            except Exception:
                log.exception("failed to handle packet type %#x", pkt.type)

    def _ingress(self, link: Link, pkt: Packet) -> None:
        self.stats["received"] += 1
        self.received[pkt.type] += 1
        self._mark_history(link, pkt)
        if pkt.sender == self.id:
            return
        kind = pkt.type
        if kind == p.FRAGMENT:
            kind = p.fragment_original_type(pkt.payload)
        if kind == p.REQUEST_SYNC:
            if link.peer != pkt.sender or not (pkt.is_broadcast or pkt.recipient == self.id):
                return
        if not self._timely(pkt, kind, link.peer):
            return
        if pkt.ttl == 0 and self._is_old(pkt, kind):
            return
        key = pkt.dedup_id
        seen = self._seen.get(key)
        # Fragments are re-requested by sync, so allow them again sooner.
        window = 3 if pkt.type == p.FRAGMENT and pkt.rsr else 300
        if seen and time.time() - seen.at < window:
            self.stats["duplicates"] += 1
            new_peer = link.peer not in seen.peers
            seen.links.add(link.id)
            if link.peer:
                seen.peers.add(link.peer)
            if pkt.type == p.ANNOUNCE and pkt.ttl == p.MAX_TTL:
                known = self.peers.get(pkt.sender)
                if known and self._verify(pkt, known.signing_key):
                    self._bind(link, pkt.sender)
            elif (pkt.is_broadcast and new_peer and len(self.direct_peers()) > 2
                  and pkt.type not in (p.FRAGMENT, p.VOICE, p.CARRIER) and key in self._relays):
                self._relays.pop(key).cancel()  # neighbours already have it
            return
        seen = self._mark_seen(key)
        seen.links.add(link.id)
        if link.peer:
            seen.peers.add(link.peer)
        self._process(link, pkt, seen)

    def _mark_history(self, link: Link, pkt: Packet) -> None:
        """Android answers history requests with ttl 0 but without the flag iOS sets."""
        kind = p.fragment_original_type(pkt.payload) if pkt.type == p.FRAGMENT else pkt.type
        if (not pkt.ttl and kind in p.GOSSIP_TYPES
                and time.time() - self._sync_asked.get(link.peer, 0) < 30):
            pkt.rsr = True

    def _is_old(self, pkt: Packet, kind: int | None) -> bool:
        """Replayed content from before we started (or were wiped), or that we already had.

        Live packets always arrive with ttl 1 or more, so a sender whose clock runs slow
        is not affected. Announcements pass: they carry the keys to check newer messages.
        """
        if kind not in p.GOSSIP_TYPES or kind == p.ANNOUNCE:
            return False
        old = pkt.timestamp < self.started or (pkt.type != p.FRAGMENT and pkt in self.seen_log)
        self.stats["old_refused"] += old
        return old

    def _timely(self, pkt: Packet, kind: int | None, source: bytes | None) -> bool:
        ahead = pkt.timestamp - now_ms()
        if pkt.rsr:
            asked = self._sync_asked.get(source, 0)
            return (kind in p.GOSSIP_TYPES and pkt.is_broadcast | (pkt.type == p.FRAGMENT)
                    and time.time() - asked < 30 and ahead <= MAX_SKEW_MS)
        if abs(ahead) > MAX_SKEW_MS:
            self.stats["clock_skew"] += 1
            if pkt.type == p.ANNOUNCE and pkt.ttl == p.MAX_TTL:
                self.emit("skew", dict(seconds=round(ahead / 1000)))
            return False
        return True

    def _process(self, link: Link, pkt: Packet, seen: _Seen, assembled: bool = False) -> None:
        handler = {
            p.ANNOUNCE: self._on_announce, p.MESSAGE: self._on_message, p.LEAVE: self._on_leave,
            p.HANDSHAKE: self._on_handshake, p.ENCRYPTED: self._on_encrypted,
            p.FRAGMENT: self._on_fragment, p.REQUEST_SYNC: self._on_request_sync,
            p.FILE: self._on_file, p.PING: self._on_ping, p.GROUP: self._on_opaque,
            p.BOARD: self._on_signed, p.PREKEYS: self._on_signed, p.VOICE: self._on_signed,
            p.PONG: self._on_pong, p.COURIER: self._on_opaque, p.CARRIER: self._on_opaque,
        }.get(pkt.type)
        if handler is None:
            return  # unknown types are dropped, not flooded, as upstream does
        accepted = handler(link, pkt)
        if accepted is None:
            # Could not be authenticated yet; allow a later copy to try again.
            self._seen.pop(pkt.dedup_id, None)
            self.stats["unverified"] += 1
            return
        if link.peer in self.peers and pkt.sender != link.peer:
            self.peers[link.peer].last_seen = max(self.peers[link.peer].last_seen, time.time())
        if accepted and not assembled:
            self._relay(pkt, seen)

    # --- relaying ----------------------------------------------------------

    def _relay(self, pkt: Packet, seen: _Seen) -> None:
        if pkt.ttl <= 1 or pkt.recipient == self.id or pkt.type == p.REQUEST_SYNC:
            return
        if self.id in pkt.route:
            i = pkt.route.index(self.id)
            hop = pkt.route[i + 1] if i + 1 < len(pkt.route) else pkt.recipient
            hop_link = next((l for l in self.links.values() if l.peer == hop), None)
            if hop and hop_link:
                self.transmit(replace(pkt, ttl=pkt.ttl - 1), only=hop_link)
                self._relayed(pkt)
                return
        ttl, delay = relay_plan(pkt, len(self.direct_peers()))
        if ttl < 1:
            return
        key = pkt.dedup_id

        def fire() -> None:
            self._relays.pop(key, None)
            if self.transmit(replace(pkt, ttl=ttl), skip=seen):
                self._relayed(pkt)

        if len(self._relays) < 1024:
            self._relays[key] = self._call_later(delay, fire)

    def _relayed(self, pkt: Packet) -> None:
        self.stats["relayed"] += 1

    # --- packet handlers ---------------------------------------------------
    # Return True to relay, False to stop here, None if not authenticated.

    def _verify(self, pkt: Packet, key: bytes) -> bool:
        if not pkt.signature:
            return False
        public = Ed25519PublicKey.from_public_bytes(key)
        for candidate in pkt.verification_candidates():
            try:
                public.verify(pkt.signature, candidate)
                return True
            except InvalidSignature:
                pass
        return False

    def _signer(self, pkt: Packet) -> Peer | None:
        info = self.peers.get(pkt.sender)
        return info if info and self._verify(pkt, info.signing_key) else None

    def _bind(self, link: Link, peer: bytes) -> None:
        if link.peer == peer:
            return
        if link.peer is not None:
            old = self.peers.get(link.peer)
            if old and time.time() - old.last_seen < REACHABLE_S:
                return  # a relayed copy claiming to be direct must not steal the link
        link.peer, link.joined = peer, time.time()
        self.emit("bound", dict(link=link))
        self._publish_peers()
        self._call_later(1.0, self._request_sync, link)
        for at, pkt in [x for x in self._spool]:
            if time.time() - at < 60:
                self.transmit(pkt)
        self._spool.clear()

    def _on_announce(self, link: Link, pkt: Packet) -> bool | None:
        a = p.Announcement.decode(pkt.payload)
        # Old announcements in requested history supply the keys to check departed people's messages.
        oldest = PUBLIC_MAX_AGE_MS if pkt.rsr else STALE_MS
        if not a or p.peer_id(a.noise_key) != pkt.sender or now_ms() - pkt.timestamp > oldest:
            return False
        known = self.peers.get(pkt.sender)
        if known and known.signing_key != a.signing_key:
            log.warning("announce for %s has a different signing key, ignored", pkt.sender.hex())
            return False
        if not self._verify(pkt, a.signing_key):
            return False
        was_visible = self.is_visible(pkt.sender)
        if not known:
            while len(self.peers) >= 2000:
                idle = [i for i in self.peers if not self.is_visible(i)] or list(self.peers)
                del self.peers[min(idle, key=lambda i: self.peers[i].last_seen)]
            known = self.peers[pkt.sender] = Peer(pkt.sender, a.nickname, a.noise_key, a.signing_key)
        heard = min(time.time(), pkt.timestamp / 1000)
        if heard >= known.last_seen or not known.last_seen:
            known.nickname = clean_name(a.nickname)
            known.capabilities = a.capabilities or 0
            known.last_seen = heard
            known.neighbors = a.neighbors
            if pkt.ttl:
                known.hops = p.MAX_TTL - pkt.ttl + 1
                known.via = link.peer if link.peer != pkt.sender else None
        if pkt.ttl == p.MAX_TTL:
            self._bind(link, pkt.sender)
        self.seen_log.add(pkt)
        if not was_visible and self.is_visible(pkt.sender):
            self._call_later(random.uniform(0.2, 0.5), self.announce)
            self._flush_dms(pkt.sender)
        if self._snapshot() != self._visible:
            self._publish_peers()
        return True

    def _on_leave(self, link: Link, pkt: Packet) -> bool | None:
        info = self._signer(pkt)
        if pkt.rsr or not info:
            return None
        info.last_seen = 0
        self.sessions.drop(pkt.sender)
        self.seen_log.forget_announce(pkt.sender)
        for l in self.links.values():
            if l.peer == pkt.sender:
                l.peer = None
        self._publish_peers()
        return True

    def _on_message(self, link: Link, pkt: Packet) -> bool | None:
        info = self._signer(pkt)
        if not info:
            return None
        if now_ms() - pkt.timestamp > PUBLIC_MAX_AGE_MS or len(pkt.payload) > 65535:
            return False
        try:
            text = pkt.payload.decode()
        except UnicodeDecodeError:
            return False
        self.seen_log.add(pkt)
        if not self.is_blocked(pkt.sender):
            self.emit("message", dict(id=stable_id(pkt, text), peer=pkt.sender.hex(),
                                      nick=info.nickname, text=text, ts=pkt.timestamp,
                                      # Replayed history arrives with ttl 0, which says nothing of distance.
                                      hops=p.MAX_TTL - pkt.ttl if pkt.ttl and not pkt.rsr else None))
        return True

    def _on_file(self, link: Link, pkt: Packet) -> bool | None:
        info = self._signer(pkt)
        if not info:
            return None if pkt.is_broadcast or pkt.recipient == self.id else True
        if pkt.is_broadcast:
            self.seen_log.add(pkt)
        elif pkt.recipient != self.id:
            return True
        self._deliver_file(pkt, pkt.payload, private=not pkt.is_broadcast, encrypted=False)
        return True

    def _deliver_file(self, pkt: Packet, body: bytes, private: bool, encrypted: bool) -> None:
        file = p.FileTransfer.decode(body)
        if file and not self.is_blocked(pkt.sender):
            self.emit("file", dict(id=pkt.sync_id.hex(), peer=pkt.sender.hex(), ts=pkt.timestamp,
                                   nick=self.peers[pkt.sender].nickname if pkt.sender in self.peers
                                   else pkt.sender.hex()[:8],
                                   file=file, private=private, encrypted=encrypted))

    def _on_signed(self, link: Link, pkt: Packet) -> bool | None:
        """Board posts, prekey bundles and live voice: carried for phones, not shown."""
        return True if pkt.is_broadcast and self._signer(pkt) else None

    def _on_opaque(self, link: Link, pkt: Packet) -> bool:
        """Traffic we cannot read but phones expect every node to carry."""
        return pkt.type != p.GROUP or (pkt.is_broadcast and len(pkt.payload) > 16)

    def _on_ping(self, link: Link, pkt: Packet) -> bool:
        if pkt.recipient != self.id:
            return True
        served = self._sync_served.setdefault(b"ping" + bytes([link.id & 255]), [])
        served[:] = [t for t in served if time.time() - t < 10]
        if len(pkt.payload) >= 9 and len(served) < 5:
            served.append(time.time())
            self._originate(p.PONG, pkt.payload[:8] + bytes([p.MAX_TTL]), pkt.sender)
        return False

    def send_ping(self, peer: bytes, nonce: bytes) -> None:
        self._originate(p.PING, nonce + bytes([p.MAX_TTL]), peer)

    def _on_pong(self, link: Link, pkt: Packet) -> bool:
        if pkt.recipient != self.id:
            return True
        if len(pkt.payload) >= 9:
            self.emit("pong", dict(nonce=pkt.payload[:8], peer=pkt.sender,
                                   hops=max(1, pkt.payload[8] - pkt.ttl + 1)))
        return False

    def _on_fragment(self, link: Link, pkt: Packet) -> bool:
        kind = p.fragment_original_type(pkt.payload)
        if kind is None or kind == p.FRAGMENT or (kind == p.REQUEST_SYNC and (pkt.ttl or pkt.rsr)):
            return False
        if not pkt.is_broadcast and pkt.recipient != self.id:
            return kind != p.REQUEST_SYNC
        if pkt.is_broadcast and kind != p.REQUEST_SYNC:
            self.seen_log.add(pkt)
            self.repair.add(pkt, time.time())
        done = self._fragments.add(pkt, time.time())
        if not done:
            return True
        raw, info = done
        inner = p.decode(raw)
        if not inner or inner.type != info["type"] or inner.sender == self.id:
            return True
        if inner.type == p.REQUEST_SYNC and inner.sender != link.peer:
            return False
        if inner.rsr and not info["rsr"]:
            return True
        inner.rsr, inner.ttl = info["rsr"], 0  # the fragments are what gets relayed
        if inner.rsr and self._is_old(inner, inner.type):
            return True
        # A slow transfer may finish after the inner packet's timestamp expired.
        slack = min(300, time.time() - info["started"])
        if not inner.rsr and abs(now_ms() - inner.timestamp) > MAX_SKEW_MS + slack * 1000:
            return True
        seen = self._seen.get(inner.dedup_id)
        if not seen or time.time() - seen.at > 300:
            self._process(link, inner, self._mark_seen(inner.dedup_id), assembled=True)
        return True

    # --- private messages --------------------------------------------------

    def _on_handshake(self, link: Link, pkt: Packet) -> bool:
        if pkt.recipient != self.id:
            return not pkt.is_broadcast
        try:
            reply, established = self.sessions.handle(pkt.sender, pkt.payload)
        except NoiseError as e:
            log.info("handshake with %s failed: %s", pkt.sender.hex(), e)
            return False
        if reply:
            self._originate(p.HANDSHAKE, reply, pkt.sender)
        if established:
            self._on_session(pkt.sender)
        return False

    def _on_session(self, peer: bytes) -> None:
        self._wanted.discard(peer)
        self._state_echoed.discard(peer)
        self._send_state(peer)
        for m in self._outbox.get(peer, {}).values():
            m.sent_at = 0  # may have been lost with the old session
        self._flush_dms(peer)
        for payload in self._payloads.pop(peer, ()):
            self._encrypt_and_send(peer, payload)
        for pkt in self._deferred.pop(peer, ()):
            self._decrypt(pkt)
        self._publish_peers()

    def _send_state(self, peer: bytes) -> None:
        self._encrypt_and_send(peer, bytes([p.P_PEER_STATE])
                               + p.encode_peer_state(CAPABILITIES, self.signing_public))

    def _on_encrypted(self, link: Link, pkt: Packet) -> bool:
        if pkt.recipient != self.id:
            return not pkt.is_broadcast
        self._decrypt(pkt, may_defer=True)
        return False

    def _decrypt(self, pkt: Packet, may_defer: bool = False) -> None:
        peer = pkt.sender
        try:
            plain = self.sessions.decrypt(peer, pkt.payload)
        except NoiseError as e:
            waiting = self._deferred.setdefault(peer, [])
            if may_defer and self.sessions.handshaking(peer) and len(waiting) < 4:
                waiting.append(pkt)  # overtook the final handshake message
                return
            log.info("cannot decrypt from %s: %s", peer.hex(), e)
            # Our session is gone or stale. Renegotiate without discarding the
            # current one, so forged ciphertext cannot tear it down.
            if time.time() - self._bad_ciphertext.get(peer, 0) > 30 and "replayed" not in str(e):
                self._bad_ciphertext[peer] = time.time()
                self._handshake(peer)
            return
        if peer in self.peers:
            self.peers[peer].last_seen = time.time()
        if plain:
            self._on_payload(pkt, plain[0], plain[1:])

    def _on_payload(self, pkt: Packet, kind: int, body: bytes) -> None:
        peer = pkt.sender
        if kind == p.P_MESSAGE and (dm := p.decode_dm(body)):
            message_id, text = dm
            if self.is_blocked(peer):
                return
            self._send_payload(peer, bytes([p.P_DELIVERED]) + message_id.encode())
            if (peer, message_id) in self._dm_seen:
                return
            self._dm_seen[(peer, message_id)] = None
            if len(self._dm_seen) > 5000:
                self._dm_seen.popitem(last=False)
            info = self.peers.get(peer)
            self.emit("dm", dict(id=message_id, peer=peer.hex(), text=text, ts=pkt.timestamp,
                                 nick=info.nickname if info else peer.hex()[:8]))
        elif kind in (p.P_DELIVERED, p.P_READ):
            message_id = body.decode("utf-8", "replace")
            self._outbox.get(peer, {}).pop(message_id, None)
            self.emit("status", dict(peer=peer.hex(), id=message_id,
                                     status="read" if kind == p.P_READ else "delivered"))
        elif kind in (p.P_FILE, p.P_FILE_LEGACY):
            self._deliver_file(pkt, body, private=True, encrypted=True)
        elif kind == p.P_PEER_STATE and (state := p.decode_peer_state(body)):
            caps, signing_key = state
            info = self.peers.get(peer)
            if info:
                info.signing_key, info.proven_capabilities = signing_key, caps
            if peer not in self._state_echoed:
                self._state_echoed.add(peer)
                self._send_state(peer)

    # --- history sync ------------------------------------------------------

    def _request_sync(self, link: Link, types=(p.ANNOUNCE, p.MESSAGE)) -> None:
        if link.closed or not link.peer:
            return
        self._sync_asked[link.peer] = time.time()
        pkt = Packet(p.REQUEST_SYNC, self.id, self.seen_log.request(types, now_ms(), self.started), now_ms(),
                     recipient=link.peer, ttl=0)
        self.transmit(self._sign(pkt), only=link)

    def _on_request_sync(self, link: Link, pkt: Packet) -> bool | None:
        """Phones answer this with hours of old messages. We only repair transfers in progress."""
        if pkt.ttl or not self._signer(pkt):
            return None
        served = self._sync_served.setdefault(pkt.sender, [])
        served[:] = [t for t in served if time.time() - t < 30]
        if len(served) >= 8 or not (request := decode_request(pkt.payload)):
            return False
        served.append(time.time())
        for item in self.repair.missing(request, pkt.sender, link.joined, time.time()):
            if self.transmit(replace(item, ttl=0, rsr=True), only=link):
                self.stats["repaired"] += 1
        return False

    # --- timers ------------------------------------------------------------

    async def _maintain(self) -> None:
        due = {(p.ANNOUNCE, p.MESSAGE): [15, 0.0], (p.FRAGMENT,): [30, 0.0],
               (p.FILE,): [60, 0.0]}
        while True:
            await asyncio.sleep(1)
            try:
                now = time.time()
                if now >= self._announce_at:
                    self.announce()
                for types, timer in due.items():
                    if now - timer[1] >= timer[0]:
                        timer[1] = now
                        asked = set()
                        for link in list(self.links.values()):
                            if link.peer and link.peer not in asked:
                                asked.add(link.peer)
                                self._request_sync(link, types)
                self._fragments.expire(now)
                self.repair.expire(now)
                for peer in self.sessions.expire():
                    self._deferred.pop(peer, None)
                    if self.is_visible(peer) and peer in self._wanted:
                        self._handshake(peer)
                for peer, box in self._outbox.items():
                    if box and any(now - m.sent_at > 30 for m in box.values()):
                        self._flush_dms(peer)
                while self._spool and now - self._spool[0][0] > 60:
                    self._spool.popleft()
                if self._snapshot() != self._visible:
                    self._publish_peers()
            except Exception:
                log.exception("maintenance failed")


def clean_name(name: str) -> str:
    name = "".join(c for c in name if c.isprintable()).strip()
    return name[:50] or "anon"


def stable_id(pkt: Packet, text: str) -> str:
    return hashlib.sha256(f"{pkt.sender.hex()}|{pkt.timestamp}|{text.strip()}".encode()).hexdigest()[:32]


def relay_plan(pkt: Packet, degree: int) -> tuple[int, float]:
    """(ttl to relay with, delay in seconds), mirroring upstream RelayController."""
    ttl = min(pkt.ttl, p.MAX_TTL)
    ms = random.randint
    if pkt.type == p.HANDSHAKE:
        return ttl - 1, ms(10, 35) / 1000
    if not pkt.is_broadcast:
        return ttl - 1, ms(20, 60) / 1000
    if pkt.type in (p.FRAGMENT, p.VOICE):
        return min(ttl, 5 if degree >= DENSE else 7) - 1, ms(8, 25) / 1000
    if degree >= DENSE:
        ttl = max(2, min(ttl, 5))
    elif degree > 2:
        ttl = max(2, min(ttl, 7 if pkt.type == p.ANNOUNCE else 6))
    low, high = ((10, 40) if degree <= 2 else (60, 150) if degree <= 5
                 else (80, 180) if degree <= 9 else (100, 220))
    return ttl - 1, ms(low, high) / 1000
