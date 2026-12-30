"""The diagnostics monitor watching small in-memory meshes."""
import asyncio
import json
import time

import aiohttp
import pytest
from aiohttp import web
from test_mesh import connect, line, run, until

from bitchat_desktop.diagnostics import Monitor
from bitchat_desktop.web import App


class FakeRadio:
    def __init__(self):
        self.heard = []

    def signals(self):
        return self.heard

    def describe(self):
        return dict(central="scanning", nearby=len(self.heard), peripheral="advertising")


def watch(node, radio=None):
    monitor = Monitor(node, radio or FakeRadio())
    log = node.emit

    def emit(kind, data):
        log(kind, data)
        if kind == "pong":
            monitor.on_pong(data["nonce"], data["peer"], data["hops"])
    node.emit = emit
    return monitor


def test_tree_pings_and_counts():
    async def go():
        a, b, c, d = await line("a", "b", "c", "d")
        monitor = watch(a)
        for n in (b, c, d):  # say who they are connected to now that all links are up
            n._announced = 0
            n.announce()
        await until(lambda: c.id in a.peers[b.id].neighbors and d.id in a.peers[c.id].neighbors)
        now = time.time()
        for i in range(3):
            monitor.tick(now + 3 * i, watched=True)
            await until(lambda: not monitor._waiting)
        nodes = {n["nick"]: n for n in monitor.report(time.time())["nodes"]}
        assert [(n["depth"], n["route"]) for n in map(nodes.get, "bcd")] == [
            (1, "direct"), (2, "reported"), (3, "reported")]
        assert (nodes["b"]["parent"], nodes["c"]["parent"], nodes["d"]["parent"]) == (
            None, b.id.hex(), c.id.hex())
        assert [nodes[x]["ping"]["hops"] for x in "bcd"] == [1, 2, 3]
        assert all(nodes[x]["ping"]["lost"] == 0 for x in "bcd")
        assert nodes["b"]["received"] == sum(l.packets_in for l in a.links.values()) > 0
        assert a.stats["received"] == a.received.total()

        # Without neighbour lists we still know who passed the announcement on.
        for i in (b.id, c.id, d.id):
            a.peers[i].neighbors = ()
        nodes = {n["nick"]: n for n in monitor.report(time.time())["nodes"]}
        assert nodes["d"]["route"] == "unknown" and nodes["d"]["parent"] == b.id.hex()
        json.dumps(monitor.report(time.time()))
    run(go())


def test_pings_are_only_sent_while_watched():
    async def go():
        a, b = await line("a", "b")
        monitor = watch(a)
        monitor.tick(time.time(), watched=False)
        assert not monitor._waiting
        # A phone that never answers is not reported as losing pings.
        b._on_ping = lambda link, pkt: False
        for i in range(3):
            monitor.tick(time.time() + 3 * i, watched=True)
            for nonce, (peer, _) in list(monitor._waiting.items()):
                monitor._waiting[nonce] = (peer, time.perf_counter() - 11)
        monitor.tick(time.time() + 9, watched=True)
        assert monitor.report(time.time())["nodes"][0]["ping"] == dict(state="silent")
        assert monitor.report(time.time())["health"]["level"] == "good"
    run(go())


def test_drops_signal_and_health():
    async def go():
        radio = FakeRadio()
        a, b = await line("a", "b")
        monitor = watch(a, radio)
        now = time.time()
        monitor.tick(now, False)
        assert monitor.report(now)["health"]["title"] == "Steady"
        link = next(iter(a.links.values()))
        link.address = "AA:BB"
        radio.heard = [("aa:bb", -90, 1, None), ("cc:dd", -50, 1, None), ("ee:ff", -40, 99, None)]
        monitor.tick(now + 1, False)
        report = monitor.report(now + 1)
        assert report["nodes"][0]["rssi"] == -90 and report["strangers"] == 1
        assert "Weak signal to b (-90 dBm)" in report["health"]["notes"][0]
        radio.heard = []
        for i in range(2):  # replaced within a second: both links are new
            for node in (a, b):
                for l in list(node.links.values()):
                    node.remove_link(l)
            connect(a, b)
            for node in (a, b):
                node._announced = 0
            await until(lambda: a.is_direct(b.id))
            monitor.tick(now + 2 + i, False)
        report = monitor.report(now + 4)
        assert report["nodes"][0]["drops"] == 2 and report["health"]["title"] == "Unsteady"
        await b.stop()
        await until(lambda: not a.is_visible(b.id))
        monitor.tick(now + 5, False)
        assert monitor.events[-1]["kind"] == "left"
        assert monitor.report(now + 5)["health"]["title"] == "No one connected"
        a.blocked.clear()
    run(go())


def test_page_and_socket_are_guarded():
    async def go():
        app = App(18767, use_radio=False)
        runner = web.AppRunner(app.web_app())
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 18767).start()
        base = "http://127.0.0.1:18767"
        async with aiohttp.ClientSession() as s:
            async with s.get(base + "/diagnostics") as r:
                assert r.status == 200 and "default-src 'none'" in r.headers["Content-Security-Policy"]
            for headers in ({}, {"Origin": "https://evil.example"}):
                with pytest.raises(aiohttp.WSServerHandshakeError):
                    await s.ws_connect(base + "/ws/diagnostics", headers=headers)
            async with s.ws_connect(base + "/ws/diagnostics", headers={"Origin": base}) as ws:
                assert (await ws.receive_json())["type"] == "history"
                first = await ws.receive_json()
                assert first["report"]["health"]["title"] == "Off"
                await app.wipe()  # the page follows on to the new identity
                while (d := await ws.receive_json())["type"] != "history":
                    pass
                assert (await ws.receive_json())["report"]["me"] != first["report"]["me"]
        assert not app.watchers
        await runner.cleanup()
    asyncio.run(go())
