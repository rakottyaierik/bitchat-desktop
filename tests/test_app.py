"""Location channels against a local mock relay, plus the web server's guards."""
import asyncio
import json

import aiohttp
import pytest
from aiohttp import web

from bitchat_desktop import nostr
from bitchat_desktop.web import App

h = bytes.fromhex


def test_bip340_vectors():
    pub = "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9"
    sig = ("E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
           "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0")
    secret = (3).to_bytes(32, "big")
    assert nostr.public_key(secret) == h(pub)
    assert nostr.schnorr_sign(bytes(32), secret, bytes(32)) == h(sig)
    assert nostr.schnorr_verify(bytes(32), h(pub), h(sig))
    assert not nostr.schnorr_verify(b"\1" * 32, h(pub), h(sig))
    assert not nostr.schnorr_verify(bytes(32), h(pub), h(sig)[:-1] + b"\0")


def test_geography():
    lat, lon = nostr.geohash_center("u4pruyd")
    assert abs(lat - 57.649) < 0.01 and abs(lon - 10.407) < 0.01
    relays = nostr.closest_relays("dpz8")
    assert len(relays) == 5 and all(r.startswith("wss://") for r in relays)
    assert not nostr.valid_geohash("alio") and nostr.valid_geohash("dpz8")


def test_every_run_is_a_new_identity():
    a, b = App(1, use_radio=False), App(1, use_radio=False)
    assert a.mesh.id != b.mesh.id
    assert a.identity.signing_key.private_bytes_raw() != b.identity.signing_key.private_bytes_raw()
    assert a.identity.geo_seed != b.identity.geo_seed
    assert len({App(1, use_radio=False).mesh.nickname for _ in range(20)}) > 10


async def mock_relay():
    clients = set()

    async def ws(request):
        s = web.WebSocketResponse()
        await s.prepare(request)
        clients.add(s)
        async for m in s:
            d = json.loads(m.data)
            if d[0] == "EVENT":
                for c in clients:
                    await c.send_json(["EVENT", "geo", d[1]])
        return s

    app = web.Application()
    app.router.add_get("/", ws)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, f"ws://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"


def test_location_channel():
    async def go():
        runner, url = await mock_relay()
        got = []
        a, b = (nostr.Channel("dpz8", bytes([i]) * 32,
                              lambda k, d: k == "geo_message" and got.append(d), [url])
                for i in (1, 2))
        a.start(), b.start()
        while not (a.connected and b.connected):
            await asyncio.sleep(0.02)
        sent = await a.send("héllo \u2028 \"x\"", "ann")
        forged = nostr.make_event(a.secret, nostr.CHAT, [["g", "dpz8"]], "x")
        forged["content"] = "tampered"
        await a._sockets[url].send_json(["EVENT", forged])
        await asyncio.sleep(0.5)
        assert [(m["id"], m["nick"], m["mine"]) for m in got] == [(sent["id"], "ann", False)]
        assert b.present()[0]["nick"] == "ann"
        await a.stop(), await b.stop(), await runner.cleanup()
    asyncio.run(go())


def test_web_interface():
    async def go():
        app = App(18765, use_radio=False)
        runner = web.AppRunner(app.web_app())
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 18765).start()
        base = "http://127.0.0.1:18765"
        async with aiohttp.ClientSession() as s:
            async with s.get(base) as r:
                assert r.status == 200 and "default-src 'none'" in r.headers["Content-Security-Policy"]
            async with s.get(base, headers={"Host": "evil.example:18765"}) as r:
                assert r.status == 403  # DNS rebinding
            for origin in ({"Origin": "https://evil.example"}, {}):
                with pytest.raises(aiohttp.WSServerHandshakeError):
                    await s.ws_connect(base + "/ws", headers=origin)
            async with s.post(base + "/upload?chat=mesh", data=b"x",
                              headers={"Origin": "https://evil.example"}) as r:
                assert r.status == 403
            async with s.ws_connect(base + "/ws", headers={"Origin": base}) as ws:
                assert (await ws.receive_json())["type"] == "history"
                state = await ws.receive_json()
                assert state["type"] == "state"
                await ws.send_json(dict(op="send", chat="mesh", text="hi"))
                m = await ws.receive_json()
                assert m["message"]["text"] == "hi" and m["message"]["mine"]
                await ws.send_json(dict(op="nick", nick="  new\n"))
                assert (await ws.receive_json())["nick"] == "new"
                await ws.send_json(dict(op="join", geohash="alio"))
                assert (await ws.receive_json())["type"] == "error"
                await ws.send_json(dict(op="send", chat="dm:zz", text="x"))
                assert (await ws.receive_json())["type"] == "error"
                await ws.send_json(dict(op="wipe"))
                while (d := await ws.receive_json())["type"] != "state":
                    pass
                assert d["id"] != state["id"]
        await runner.cleanup()
    asyncio.run(go())
