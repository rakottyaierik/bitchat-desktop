"""Location channels: geohash chat over public Nostr relays, as on phones."""
from __future__ import annotations

import asyncio
import csv
import hashlib
import hmac
import json
import logging
import math
import os
import random
import time
from collections import OrderedDict
from pathlib import Path
from typing import Callable

import aiohttp

log = logging.getLogger("bitchat.nostr")

CHAT, PRESENCE = 20000, 20001
RELAYS_PER_CHANNEL = 5
BASE32 = "0123456789bcdefghjkmnpqrstuvwxyz"

# --- BIP-340 Schnorr signatures on secp256k1 ---------------------------------

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _double(a):
    x, y, z = a
    if not y:
        return (0, 1, 0)
    s = 4 * x * y * y % P
    m = 3 * x * x % P
    nx = (m * m - 2 * s) % P
    return nx, (m * (s - nx) - 8 * y**4) % P, 2 * y * z % P


def _add(a, b):
    if not a[2]:
        return b
    if not b[2]:
        return a
    z1, z2 = a[2] * a[2] % P, b[2] * b[2] % P
    u1, u2 = a[0] * z2 % P, b[0] * z1 % P
    s1, s2 = a[1] * z2 * b[2] % P, b[1] * z1 * a[2] % P
    if u1 == u2:
        return _double(a) if s1 == s2 else (0, 1, 0)
    h, r = u2 - u1, s2 - s1
    h2 = h * h % P
    h3, v = h * h2 % P, u1 * h2 % P
    x = (r * r - h3 - 2 * v) % P
    return x, (r * (v - x) - s1 * h3) % P, h * a[2] * b[2] % P


def _mul(k: int, point) -> tuple[int, int] | None:
    out, add = (0, 1, 0), (*point, 1)
    while k:
        if k & 1:
            out = _add(out, add)
        add = _double(add)
        k >>= 1
    if not out[2]:
        return None
    inv = pow(out[2], -1, P)
    return out[0] * inv * inv % P, out[1] * inv**3 % P


def _tagged(tag: str, *parts: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + b"".join(parts)).digest()


def _b(n: int) -> bytes:
    return n.to_bytes(32, "big")


def public_key(secret: bytes) -> bytes:
    return _b(_mul(int.from_bytes(secret, "big"), G)[0])


def schnorr_sign(message: bytes, secret: bytes, aux: bytes | None = None) -> bytes:
    d = int.from_bytes(secret, "big")
    pub = _mul(d, G)
    d = d if pub[1] % 2 == 0 else N - d
    t = _b(d ^ int.from_bytes(_tagged("BIP0340/aux", aux or os.urandom(32)), "big"))
    k = int.from_bytes(_tagged("BIP0340/nonce", t, _b(pub[0]), message), "big") % N
    r = _mul(k, G)
    k = k if r[1] % 2 == 0 else N - k
    e = int.from_bytes(_tagged("BIP0340/challenge", _b(r[0]), _b(pub[0]), message), "big") % N
    return _b(r[0]) + _b((k + e * d) % N)


def schnorr_verify(message: bytes, public: bytes, signature: bytes) -> bool:
    x, r, s = (int.from_bytes(v, "big") for v in (public, signature[:32], signature[32:]))
    if len(signature) != 64 or x >= P or r >= P or s >= N:
        return False
    y2 = (x**3 + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return False
    y = y if y % 2 == 0 else P - y
    e = int.from_bytes(_tagged("BIP0340/challenge", signature[:32], public, message), "big") % N
    a, b = _mul(s, G), _mul(N - e, (x, y))
    if not a or not b:
        return False
    x3, y3, z3 = _add((*a, 1), (*b, 1))
    if not z3:
        return False
    inv = pow(z3, -1, P)
    return y3 * inv**3 % P % 2 == 0 and x3 * inv * inv % P == r


# --- events ------------------------------------------------------------------

def event_id(e: dict) -> str:
    raw = json.dumps([0, e["pubkey"], e["created_at"], e["kind"], e["tags"], e["content"]],
                     separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def make_event(secret: bytes, kind: int, tags: list, content: str) -> dict:
    e = dict(pubkey=public_key(secret).hex(), created_at=int(time.time()), kind=kind,
             tags=tags, content=content)
    e["id"] = event_id(e)
    e["sig"] = schnorr_sign(bytes.fromhex(e["id"]), secret).hex()
    return e


def valid_event(e: dict) -> bool:
    try:
        return (event_id(e) == e["id"] and len(e["pubkey"]) == 64
                and schnorr_verify(bytes.fromhex(e["id"]), bytes.fromhex(e["pubkey"]),
                                   bytes.fromhex(e["sig"])))
    except (KeyError, ValueError, TypeError, UnicodeEncodeError):
        return False


def channel_key(seed: bytes, geohash: str) -> bytes:
    """A separate identity per channel, so activity in two cells cannot be linked."""
    for i in range(16):
        key = hmac.digest(seed, geohash.encode() + i.to_bytes(4, "big"), "sha256")
        if 0 < int.from_bytes(key, "big") < N:
            return key
    raise RuntimeError("unreachable")


# --- geography ---------------------------------------------------------------

def valid_geohash(g: str) -> bool:
    return 1 <= len(g) <= 12 and all(c in BASE32 for c in g)


def geohash_center(g: str) -> tuple[float, float]:
    box = [[-180.0, 180.0], [-90.0, 90.0]]
    bits = "".join(f"{BASE32.index(c):05b}" for c in g)
    for i, bit in enumerate(bits):
        axis = box[i % 2]
        axis[bit == "0"] = sum(axis) / 2
    return sum(box[1]) / 2, sum(box[0]) / 2


def closest_relays(geohash: str, count: int = RELAYS_PER_CHANNEL) -> list[str]:
    lat, lon = map(math.radians, geohash_center(geohash))
    ranked = []
    with open(Path(__file__).with_name("relays.csv"), newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            try:
                a, b = math.radians(float(row["Latitude"])), math.radians(float(row["Longitude"]))
            except (ValueError, KeyError, TypeError):
                continue
            c = math.sin(lat) * math.sin(a) + math.cos(lat) * math.cos(a) * math.cos(lon - b)
            url = row["Relay URL"].strip()
            ranked.append((-c, url if "://" in url else f"wss://{url}"))
    return [url for _, url in sorted(ranked)[:count]]


# --- channels ----------------------------------------------------------------

class Channel:
    def __init__(self, geohash: str, seed: bytes, emit: Callable[[str, dict], None],
                 relays: list[str] | None = None) -> None:
        self.geohash = geohash
        self.secret = channel_key(seed, geohash)
        self.pubkey = public_key(self.secret).hex()
        self.relays = relays or closest_relays(geohash)
        self.people: dict[str, tuple[str, float]] = {}
        self._emit = emit
        self._sockets: dict[str, aiohttp.ClientWebSocketResponse] = {}
        self._seen: OrderedDict[str, None] = OrderedDict()
        self._checks = asyncio.Semaphore(4)
        self._tasks: list[asyncio.Task] = []

    @property
    def connected(self) -> int:
        return len(self._sockets)

    def start(self) -> None:
        self._tasks = [asyncio.create_task(self._follow(url)) for url in self.relays]

    async def stop(self) -> None:
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    async def send(self, text: str, nickname: str) -> dict:
        if not self._sockets:
            raise ValueError("not connected to any relay for this channel yet")
        # A computer has no location fix, so it is always marked as teleported.
        tags = [["g", self.geohash], ["n", nickname], ["t", "teleport"]]
        e = make_event(self.secret, CHAT, tags, text)
        self._seen[e["id"]] = None
        results = await asyncio.gather(*(ws.send_json(["EVENT", e]) for ws in self._sockets.values()),
                                       return_exceptions=True)
        if all(isinstance(r, Exception) for r in results):
            raise ValueError("no relay accepted the message")
        return dict(id=e["id"], text=text, ts=e["created_at"] * 1000)

    async def _follow(self, url: str) -> None:
        delay = 2.0
        async with aiohttp.ClientSession(trust_env=True) as session:
            while True:
                try:
                    async with session.ws_connect(url, heartbeat=30, max_msg_size=256 * 1024,
                                                  timeout=aiohttp.ClientWSTimeout(ws_close=5)) as ws:
                        await ws.send_json(["REQ", "geo", {
                            "kinds": [CHAT, PRESENCE], "#g": [self.geohash],
                            "since": int(time.time()) - 3600, "limit": 200}])
                        self._sockets[url] = ws
                        self._emit("geo_state", dict(geohash=self.geohash))
                        delay = 2.0
                        async for msg in ws:
                            if msg.type == aiohttp.WSMsgType.TEXT:
                                await self._on_text(msg.data)
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    log.info("relay %s: %s", url, e or type(e).__name__)
                finally:
                    if self._sockets.pop(url, None):
                        self._emit("geo_state", dict(geohash=self.geohash))
                await asyncio.sleep(delay * random.uniform(0.8, 1.2))
                delay = min(300, delay * 2)

    async def _on_text(self, raw: str) -> None:
        try:
            msg = json.loads(raw)
            if msg[0] != "EVENT":
                return
            e = msg[2]
            key, kind = str(e["id"]), e["kind"]
            tags = [t for t in e["tags"] if isinstance(t, list) and len(t) >= 2]
        except (ValueError, KeyError, IndexError, TypeError):
            return
        if (key in self._seen or kind not in (CHAT, PRESENCE)
                or ["g", self.geohash] not in [t[:2] for t in tags]):
            return
        async with self._checks:
            if not await asyncio.to_thread(valid_event, e) or key in self._seen:
                return
        self._seen[key] = None
        if len(self._seen) > 5000:
            self._seen.popitem(last=False)
        now = time.time()
        if not now - 3700 < e["created_at"] < now + 120:
            return
        pub = e["pubkey"]
        nick = next((str(t[1]) for t in tags if t[0] == "n"), "")
        nick = "".join(c for c in nick if c.isprintable()).strip()[:50]
        old_nick = self.people.get(pub, ("anon", 0))[0]
        self.people[pub] = (nick or old_nick, max(e["created_at"], self.people.get(pub, ("", 0))[1]))
        if len(self.people) > 1000:
            del self.people[min(self.people, key=lambda k: self.people[k][1])]
        if kind == CHAT and str(e["content"]).strip():
            self._emit("geo_message", dict(
                geohash=self.geohash, id=key, pubkey=pub, nick=nick or "anon",
                text=str(e["content"])[:16000], ts=e["created_at"] * 1000, mine=pub == self.pubkey))
        else:
            self._emit("geo_state", dict(geohash=self.geohash))

    def present(self) -> list[dict]:
        cutoff = time.time() - 300
        return [dict(id=k, nick=n, me=k == self.pubkey)
                for k, (n, at) in self.people.items() if at > cutoff]
