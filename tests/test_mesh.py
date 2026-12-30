"""Several nodes joined by in-memory links, exchanging real wire frames."""
import asyncio
import os
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from bitchat_desktop import protocol as p
from bitchat_desktop.mesh import Link, Mesh, now_ms
from bitchat_desktop.sync import decode_request, encode_request


class Node(Mesh):
    def __init__(self, name):
        self.events = []
        self.wire = []
        super().__init__(X25519PrivateKey.generate(), Ed25519PrivateKey.generate(), name,
                         lambda kind, data: self.events.append((kind, data)))
        self.start()

    def on_bytes(self, link, data):
        self.wire.append(data)
        super().on_bytes(link, data)

    def got(self, kind):
        return [d for k, d in self.events if k == kind]


def connect(a, b, limit=509):
    async def to_b(frame):
        assert len(frame) <= limit
        b.on_bytes(lb, frame)

    async def to_a(frame):
        assert len(frame) <= limit
        a.on_bytes(la, frame)

    la = Link(to_b, lambda: limit, "central")
    lb = Link(to_a, lambda: limit, "peripheral")
    a.add_link(la)
    b.add_link(lb)
    return la, lb


async def until(check, timeout=8):
    end = time.time() + timeout
    while not check():
        assert time.time() < end, "timed out"
        await asyncio.sleep(0.02)


def run(coro):
    asyncio.run(coro)


async def line(*names, limit=509):
    nodes = [Node(n) for n in names]
    for a, b in zip(nodes, nodes[1:]):
        connect(a, b, limit)
    await until(lambda: all(a.is_visible(b.id) for a in nodes for b in nodes if a is not b))
    return nodes


def test_public_message_relayed_across_hops():
    async def go():
        a, b, c, d = await line("a", "b", "c", "d")
        sent = a.send_public("hello mesh")
        await until(lambda: d.got("message"))
        await asyncio.sleep(0.3)
        for n in (b, c, d):
            assert [m["id"] for m in n.got("message")] == [sent["id"]]
        assert d.got("message")[0]["hops"] == 2 and d.got("message")[0]["nick"] == "a"
        assert not a.got("message") and b.stats["relayed"] and c.stats["relayed"]
    run(go())


def test_private_message_through_a_relay_that_cannot_read_it():
    async def go():
        a, b, c = await line("a", "b", "c")
        sent = a.send_dm(c.id, "secret words")
        await until(lambda: any(s["status"] == "delivered" for s in a.got("status")))
        assert c.got("dm")[0]["text"] == "secret words"
        assert not b.got("dm") and not any(b"secret" in w for w in b.wire)
        c.send_read(a.id, sent["id"])
        await until(lambda: a.got("status")[-1]["status"] == "read")
        assert not a._outbox[c.id]
        c.send_dm(a.id, "reply")
        await until(lambda: a.got("dm"))
    run(go())


def test_simultaneous_handshakes_converge():
    async def go():
        a, b = await line("a", "b")
        a.send_dm(b.id, "from a")
        b.send_dm(a.id, "from b")
        await until(lambda: a.got("dm") and b.got("dm"))
    run(go())


def test_dm_survives_peer_restarting_its_session():
    async def go():
        a, b = await line("a", "b")
        a.send_dm(b.id, "one")
        await until(lambda: b.got("dm"))
        b.sessions.drop(a.id)  # b forgot the keys
        a.send_dm(b.id, "two")
        await until(lambda: len(b.got("dm")) == 2, 25)
        assert [m["text"] for m in b.got("dm")] == ["one", "two"]
    run(go())


@pytest.mark.parametrize("limit", [180, 509])
def test_large_payloads_fragment_across_hops(limit):
    async def go():
        a, b, c = await line("a", "b", "c", limit=limit)
        text = "long " * 400
        a.send_public(text)
        await until(lambda: c.got("message"), 20)
        assert c.got("message")[0]["text"] == text.strip()
        pic = p.FileTransfer("img.jpg", "image/jpeg", os.urandom(4000))
        a.send_public_file(pic)
        await until(lambda: c.got("file"), 20)
        assert c.got("file")[0]["file"] == pic
        with pytest.raises(ValueError):
            a.send_private_file(c.id, pic)
        await until(lambda: (a.peers[c.id].proven_capabilities or 0) & p.CAP_PRIVATE_MEDIA)
        a.send_private_file(c.id, pic)
        await until(lambda: len(c.got("file")) == 2, 20)
        assert c.got("file")[1]["encrypted"] and len(b.got("file")) == 1
    run(go())


def request_from(node, types):
    """What a phone with nothing sends: an empty filter and no cutoff."""
    link = next(iter(node.links.values()))
    link.send(node._sign(p.Packet(p.REQUEST_SYNC, node.id, encode_request(1, b"", types), now_ms(),
                                  recipient=link.peer, ttl=0)).encode())


EVERYTHING = [p.ANNOUNCE, p.MESSAGE, p.FRAGMENT, p.FILE, p.GROUP, p.BOARD, p.PREKEYS]


def test_old_messages_are_never_replayed_to_newcomers():
    async def go():
        a, b = await line("a", "b")
        a.send_public("from a")
        b.send_public("from b")
        a.send_public_file(p.FileTransfer("img_1.jpg", "image/jpeg", os.urandom(3000)))
        await until(lambda: b.got("message") and b.got("file") and a.got("message"))
        wiped = Node("wiped phone")  # a wipe gives a phone a new identity and an empty history
        connect(b, wiped)
        await until(lambda: wiped.is_visible(b.id) and b.is_direct(wiped.id))
        await asyncio.sleep(1.2)
        wiped.wire.clear()
        request_from(wiped, EVERYTHING)
        await asyncio.sleep(1)
        kinds = {pkt.type for w in wiped.wire if (pkt := p.decode(w))}
        assert not kinds & {p.MESSAGE, p.FRAGMENT, p.FILE}
        assert not wiped.got("message") and not wiped.got("file")
        b.send_public("live")
        await until(lambda: [m["text"] for m in wiped.got("message")] == ["live"])
    run(go())


def test_gaps_in_a_transfer_are_repaired_only_for_those_present():
    async def go():
        a, b, c = await line("a", "b", "c")
        a.send_public_file(p.FileTransfer("img_1.jpg", "image/jpeg", os.urandom(3000)))
        await until(lambda: c.got("file"))

        def pieces(node):
            return sum(pkt.type == p.FRAGMENT for w in node.wire if (pkt := p.decode(w)))
        c.wire.clear()
        request_from(c, [p.FRAGMENT])
        await until(lambda: pieces(c) >= 7)
        b.repair.expire(time.time() + 61)
        c.wire.clear()
        request_from(c, [p.FRAGMENT])
        await asyncio.sleep(0.5)
        assert not pieces(c)
    run(go())


def test_old_messages_from_phones_are_refused():
    async def go():
        phone, me = await line("phone", "me")
        link = next(iter(phone.links.values()))
        gone = Node("gone")

        def replay(sender, kind, body, age_ms, flagged):
            pkt = sender._sign(p.Packet(kind, sender.id, body, now_ms() - age_ms, ttl=0))
            pkt.rsr = flagged  # iOS flags replayed history, Android does not
            link.send(pkt.encode())

        me._sync_asked[phone.id] = time.time()
        for flagged in (True, False):
            for age in (600_000, 30_000):
                replay(phone, p.MESSAGE, b"old %d" % age, age, flagged)
        await asyncio.sleep(0.3)
        assert not me.got("message") and me.stats["old_refused"] == 4

        # Missed since we started, from someone we never met: still filled in, once.
        me.started -= 3_600_000
        me._sync_asked.clear()
        replay(phone, p.MESSAGE, b"unasked", 600_000, False)
        await asyncio.sleep(0.2)
        assert not me.got("message")
        me._sync_asked[phone.id] = time.time()
        replay(gone, p.ANNOUNCE, p.Announcement("gone", gone.noise_public,
                                                gone.signing_public).encode(), 1_800_000, False)
        replay(gone, p.MESSAGE, b"bye", 1_800_000, False)
        await until(lambda: me.got("message"))
        assert [(m["text"], m["nick"]) for m in me.got("message")] == [("bye", "gone")]
        assert not me.is_visible(gone.id)
    run(go())


def test_requests_ask_for_nothing_older_than_our_start():
    async def go():
        a, b = await line("a", "b")
        await until(lambda: any(p.decode(w).type == p.REQUEST_SYNC for w in b.wire if p.decode(w)))
        asked = [decode_request(p.decode(w).payload) for w in b.wire
                 if p.decode(w) and p.decode(w).type == p.REQUEST_SYNC]
        assert all(r["since"] >= a.started for r in asked)
    run(go())


def test_source_routed_packet_follows_its_route():
    async def go():
        a, b, c = await line("a", "b", "c")
        d = Node("d")
        connect(b, d)
        await until(lambda: b.is_direct(d.id))
        pkt = p.Packet(p.PING, a.id, os.urandom(8) + b"\x07", now_ms(), recipient=c.id,
                       version=2, route=(b.id,))
        d.wire.clear()
        a.transmit(pkt)
        await until(lambda: any(p.decode(w) and p.decode(w).type == p.PONG for w in a.wire))
        assert not any(p.decode(w).type == p.PING for w in d.wire)
    run(go())


def test_forgeries_are_neither_shown_nor_relayed():
    async def go():
        a, b, c = await line("a", "b", "c")
        link = next(iter(a.links.values()))
        forged = p.Packet(p.MESSAGE, a.id, b"not me", now_ms(), signature=bytes(64))
        link.send(forged.encode())
        real = a._sign(p.Packet(p.MESSAGE, a.id, b"too old", now_ms() - 600_000))
        link.send(real.encode())
        stolen = a._sign(p.Packet(p.ANNOUNCE, c.id, p.Announcement(
            "evil", c.noise_public, a.signing_public).encode(), now_ms()))
        link.send(stolen.encode())
        link.send(a._sign(p.Packet(p.LEAVE, c.id, b"", now_ms())).encode())
        unsolicited = a._sign(p.Packet(p.MESSAGE, a.id, b"unasked", now_ms() - 600_000, ttl=0))
        unsolicited.rsr = True
        b._sync_asked.clear()
        link.send(unsolicited.encode())
        await asyncio.sleep(0.5)
        assert not b.got("message") and not c.got("message")
        assert b.peers[c.id].nickname == "c" and b.is_visible(c.id)
    run(go())


def test_leave_and_block():
    async def go():
        a, b, c = await line("a", "b", "c")
        c.blocked.add(c.peers[a.id].fingerprint)
        a.send_public("spam")
        a.send_dm(c.id, "spam")
        await until(lambda: b.got("message"))
        await asyncio.sleep(0.5)
        assert not c.got("message") and not c.got("dm")
        await a.stop()
        await until(lambda: not c.is_visible(a.id))
        assert c.is_visible(b.id)
    run(go())


def test_ring_does_not_storm():
    async def go():
        nodes = await line(*"abcdef")
        connect(nodes[0], nodes[-1])
        await asyncio.sleep(1)
        for n in nodes:
            n.wire.clear()
        nodes[0].send_public("once")
        await until(lambda: all(n.got("message") for n in nodes[1:]))
        await asyncio.sleep(0.5)
        copies = sum(1 for n in nodes for w in n.wire if p.decode(w).type == p.MESSAGE)
        assert copies <= 8 and all(len(n.got("message")) == 1 for n in nodes[1:])
    run(go())
