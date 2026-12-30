"""Health of the connection and shape of the mesh, for the diagnostics page.

Samples once a second into memory, so the page has the last minutes ready when opened.
Pings are sent only while someone is looking at the page.
"""
from __future__ import annotations

import os
import statistics
import time
from collections import Counter, deque

from . import protocol as p
from .mesh import Mesh

SAMPLES = 300  # seconds of history
RSSI_MAX_AGE = 15
PING_EVERY = 2.5  # phones answer at most 5 pings per 10 seconds on one link
PING_TIMEOUT = 10
WEAK, FAIR = -85, -75  # dBm

NAMES = {
    p.ANNOUNCE: "Announcements", p.MESSAGE: "Public messages", p.LEAVE: "Goodbyes",
    p.COURIER: "Courier mail", p.HANDSHAKE: "Encryption setup", p.ENCRYPTED: "Encrypted (private)",
    p.FRAGMENT: "Fragments of large packets", p.REQUEST_SYNC: "Requests for missed messages",
    p.FILE: "Files and pictures", p.BOARD: "Board notices", p.PREKEYS: "Key bundles",
    p.GROUP: "Group messages", p.PING: "Pings", p.PONG: "Ping replies",
    p.CARRIER: "Internet carrier", p.VOICE: "Live voice",
}


class Pings:
    def __init__(self) -> None:
        self.results: deque[float | None] = deque(maxlen=20)  # ms, or None when lost
        self.answers = False
        self.unanswered = 0
        self.sent_at = 0.0
        self.hops: int | None = None


class Monitor:
    def __init__(self, mesh: Mesh, radio=None) -> None:
        self.mesh, self.radio = mesh, radio
        self.samples: deque[dict] = deque(maxlen=SAMPLES)
        self.events: deque[dict] = deque(maxlen=200)
        self.pings: dict[bytes, Pings] = {}
        self._waiting: dict[bytes, tuple[bytes, float]] = {}
        self._next_ping = 0.0
        self._direct: dict[bytes, set[int]] = {}
        self._since: dict[bytes, float] = {}
        self._visible: set[bytes] = set()

    # --- sampling ----------------------------------------------------------

    def tick(self, now: float, watched: bool) -> None:
        self._track(now)
        self.samples.append(dict(
            t=round(now, 1), received=self.mesh.stats["received"], sent=self.mesh.sent.total(),
            rssi={i.hex(): self.rssi(i) for i in self._direct}))
        for nonce, (peer, at) in list(self._waiting.items()):
            if time.perf_counter() - at > PING_TIMEOUT:
                del self._waiting[nonce]
                x = self.pings[peer]
                x.unanswered += 1
                x.results.append(None)
        if watched and now >= self._next_ping:
            self._ping_someone(now)

    def _track(self, now: float) -> None:
        """Notice who came and went since the last tick."""
        mesh, direct = self.mesh, {}
        for link in mesh.links.values():
            if link.peer:
                direct.setdefault(link.peer, set()).add(link.id)
        visible = {i for i in mesh.peers if mesh.is_visible(i)}
        for peer in self._direct.keys() - direct.keys():
            self._since.pop(peer, None)
            self._log(now, "left" if not mesh.peers[peer].last_seen else "lost", peer)
        for peer in direct:
            before = self._direct.get(peer)
            if before and not before & direct[peer]:
                self._log(now, "lost", peer)  # dropped and came back within a second
            if not before or not before & direct[peer]:
                self._since[peer] = now
                self._log(now, "connected", peer)
        for peer in visible - self._visible - direct.keys():
            self._log(now, "reachable", peer)
        for peer in self._visible - visible - self._direct.keys():
            self._log(now, "quiet" if mesh.peers[peer].last_seen else "left", peer)
        self._direct, self._visible = direct, visible

    def _log(self, now: float, kind: str, peer: bytes) -> None:
        self.events.append(dict(t=round(now, 1), kind=kind, id=peer.hex(),
                                nick=self.mesh.peers[peer].nickname))

    def rssi(self, peer: bytes) -> int | None:
        """Signal strength of the peer's latest advertisement. Open links do not report one."""
        if not self.radio:
            return None
        addresses = {l.address.lower() for l in self.mesh.links.values() if l.peer == peer}
        heard = [(age, rssi) for address, rssi, age, who in self.radio.signals()
                 if age < RSSI_MAX_AGE and (address.lower() in addresses or who == peer)]
        return min(heard)[1] if heard else None

    def _steady_rssi(self, peer: bytes) -> int | None:
        """Single readings jump by 10 dB or more, so take the median of the last ten seconds."""
        recent = [v for s in list(self.samples)[-10:] if (v := s["rssi"].get(peer.hex())) is not None]
        return round(statistics.median(recent)) if recent else None

    # --- pings -------------------------------------------------------------

    def _ping_someone(self, now: float) -> None:
        def due(peer: bytes) -> bool:
            x = self.pings.get(peer)
            # Android does not answer; ask again only now and then.
            return not x or x.answers or x.unanswered < 3 or now - x.sent_at > 60

        waiting = {peer for peer, _ in self._waiting.values()}
        ready = [i for i in self._visible - waiting if due(i)]
        if not ready:
            return
        peer = min(ready, key=lambda i: self.pings[i].sent_at if i in self.pings else 0)
        self._next_ping = now + PING_EVERY
        self.pings.setdefault(peer, Pings()).sent_at = now
        nonce = os.urandom(8)
        self._waiting[nonce] = (peer, time.perf_counter())
        self.mesh.send_ping(peer, nonce)

    def on_pong(self, nonce: bytes, peer: bytes, hops: int) -> None:
        asked, at = self._waiting.get(nonce, (None, 0.0))
        if asked != peer:
            return
        del self._waiting[nonce]
        x = self.pings[peer]
        if not x.answers:
            x.results.clear()  # silence before the first answer was not loss
        x.answers, x.unanswered, x.hops = True, 0, hops
        x.results.append((time.perf_counter() - at) * 1000)

    def _ping_summary(self, peer: bytes) -> dict:
        x = self.pings.get(peer)
        if not x or not x.answers:
            return dict(state="silent" if x and x.unanswered >= 3 else "waiting")
        times = [r for r in x.results if r is not None]
        return dict(state="ok", last=round(times[-1]) if times else None,
                    median=round(statistics.median(times)) if times else None,
                    lost=len(x.results) - len(times), of=len(x.results), hops=x.hops)

    # --- the mesh as a tree ------------------------------------------------

    def tree(self) -> tuple[dict[bytes, dict], list[dict]]:
        """Shortest way to each node, from what nodes say about their own neighbours."""
        mesh, me = self.mesh, self.mesh.id
        near: dict[bytes, set[bytes]] = {i: set() for i in self._visible | self._direct.keys()}
        for peer in near:
            for other in mesh.peers[peer].neighbors:
                if other in near and other != peer:
                    near[peer].add(other)
                    near[other].add(peer)
        nodes = {i: dict(parent=me, depth=1, route="direct") for i in self._direct}
        level = sorted(nodes)
        while level:
            found = []
            for peer in sorted({n for i in level for n in near[i]} - nodes.keys()):
                options = [i for i in level if i in near[peer]]
                via = mesh.peers[peer].via
                parent = via if via in options else options[0]
                nodes[peer] = dict(parent=parent, depth=nodes[parent]["depth"] + 1, route="reported")
                found.append(peer)
            level = found
        for peer in sorted(near.keys() - nodes.keys()):
            # Nobody lists this node; all we know is who passed its announcement on.
            via = mesh.peers[peer].via
            parent = via if via in self._direct else me
            nodes[peer] = dict(parent=parent, depth=max(2, mesh.peers[peer].hops or 2), route="unknown")
        used = {frozenset((i, x["parent"])) for i, x in nodes.items()}
        extra = {frozenset((a, b)) for a in near for b in near[a]} - used
        return nodes, [dict(a=a.hex(), b=b.hex()) for a, b in sorted(map(sorted, extra))]

    # --- the report --------------------------------------------------------

    def report(self, now: float) -> dict:
        mesh, (tree, extra) = self.mesh, self.tree()
        nodes = []
        for peer, place in tree.items():
            info = mesh.peers[peer]
            links = [l for l in mesh.links.values() if l.peer == peer]
            nodes.append(dict(
                id=peer.hex(), nick=info.nickname, direct=peer in self._direct,
                parent=None if place["parent"] == mesh.id else place["parent"].hex(),
                depth=place["depth"], route=place["route"],
                heard=round(max(0, now - max([info.last_seen] + [l.last_in for l in links])), 1),
                ping=self._ping_summary(peer), rssi=self._steady_rssi(peer) if links else None,
                since=self._since.get(peer), drops=self._drops(peer, now),
                received=sum(l.packets_in for l in links), sent=sum(l.packets_out for l in links),
                bytes_in=sum(l.bytes_in for l in links), bytes_out=sum(l.bytes_out for l in links),
                queued=sum(l.queued for l in links), errors=sum(l.errors for l in links),
                roles=sorted({l.role for l in links}), frame=min((l.limit() for l in links), default=0)))
        nodes.sort(key=lambda n: (n["depth"], n["nick"].lower(), n["id"]))
        kinds = mesh.received.keys() | mesh.sent.keys()
        radio = self.radio.describe() if self.radio else None
        report = dict(
            me=dict(id=mesh.id.hex(), nick=mesh.nickname), started=mesh.started / 1000, now=round(now, 1),
            radio=radio, nodes=nodes, extra=extra, stats=dict(mesh.stats),
            strangers=self._strangers(),
            types=sorted((dict(name=NAMES.get(k, f"Unknown type {k:#x}"), received=mesh.received[k],
                               sent=mesh.sent[k]) for k in kinds),
                         key=lambda x: -(x["received"] + x["sent"])))
        report["health"] = self._health(report, now)
        return report

    def _strangers(self) -> int:
        """Advertisers in radio range that we have no connection to."""
        if not self.radio:
            return 0
        addresses = {l.address.lower() for l in self.mesh.links.values()}
        return sum(1 for address, _, age, who in self.radio.signals()
                   if age < RSSI_MAX_AGE and address.lower() not in addresses
                   and who != self.mesh.id and who not in self._direct)

    def _drops(self, peer: bytes, now: float) -> int:
        return sum(e["kind"] == "lost" and e["id"] == peer.hex() and now - e["t"] < SAMPLES
                   for e in self.events)

    def _health(self, r: dict, now: float) -> dict:
        def verdict(level: str, title: str, notes: list[str]) -> dict:
            return dict(level=level, title=title, notes=notes)

        if not r["radio"]:
            return verdict("bad", "Off", ["Running without Bluetooth."])
        if r["radio"]["central"] not in ("scanning", "starting"):
            return verdict("bad", "Bluetooth problem", [r["radio"]["central"]])
        recent = Counter((e["id"], e["nick"]) for e in self.events
                         if e["kind"] == "lost" and now - e["t"] < SAMPLES)
        notes = [f"{nick} dropped {n} times in the last 5 minutes."
                 for (_, nick), n in recent.items() if n >= 2]
        direct = [n for n in r["nodes"] if n["direct"]]
        if not direct:
            return verdict("warn", "No one connected", notes or ["Looking for nodes in Bluetooth range."])
        for n in direct:
            heard = [v for s in list(self.samples)[-30:] if (v := s["rssi"].get(n["id"])) is not None]
            if heard and (level := round(statistics.median(heard))) < WEAK:
                notes.append(f"Weak signal to {n['nick']} ({level} dBm). Moving closer should help.")
            if n["heard"] > 60:
                notes.append(f"Nothing from {n['nick']} for {round(n['heard'])} seconds.")
            if n["queued"] > 50:
                notes.append(f"{n['queued']} packets are waiting to go to {n['nick']}: the link is too slow for the traffic.")
        for n in r["nodes"]:
            x = n["ping"]
            if x["state"] == "ok" and x["of"] >= 5 and x["lost"] / x["of"] >= 0.2:
                notes.append(f"{x['lost']} of the last {x['of']} pings to {n['nick']} were lost.")
        if notes:
            return verdict("warn", "Unsteady", notes)
        notes = []
        if len(r["nodes"]) > len(direct) == 1:
            notes.append(f"Everyone else is reached through {direct[0]['nick']}. If they leave, the others go too.")
        return verdict("good", "Steady", notes or ["No drops, weak signals or lost pings."])
