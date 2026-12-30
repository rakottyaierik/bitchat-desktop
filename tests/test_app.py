"""The web server and its guards, alerts, and keeping nothing on disk."""
import asyncio
import io
import json
import os
import sys
import wave
from array import array

import aiohttp
import pytest
from aiohttp import web

from bitchat_desktop import sound
from bitchat_desktop.web import App


def test_every_run_is_a_new_identity():
    a, b = App(1, use_radio=False), App(1, use_radio=False)
    assert a.mesh.id != b.mesh.id
    assert a.identity.signing_key.private_bytes_raw() != b.identity.signing_key.private_bytes_raw()
    assert len({App(1, use_radio=False).mesh.nickname for _ in range(20)}) > 10


def test_alert_sound_is_a_valid_audible_wav():
    with wave.open(io.BytesIO(sound.ding_wav())) as w:
        samples = array("h", w.readframes(w.getnframes()))
        assert w.getframerate() == 44100 and 0.5 < w.getnframes() / 44100 < 1.5
    assert 8000 < max(samples) < 32767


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
                assert state["alerts"] == dict(dm=True, mesh=False)
                await ws.send_json(dict(op="alerts", kind="mesh", on=True))
                assert (await ws.receive_json())["alerts"]["mesh"] is True
                await ws.send_json(dict(op="send", chat="geo:dpz8", text="x"))
                assert (await ws.receive_json())["type"] == "error"
                await ws.send_json(dict(op="send", chat="dm:zz", text="x"))
                assert (await ws.receive_json())["type"] == "error"
                await ws.send_json(dict(op="wipe"))
                while (d := await ws.receive_json())["type"] != "state":
                    pass
                assert d["id"] != state["id"] and d["alerts"] == state["alerts"]
        await runner.cleanup()
    asyncio.run(go())


WRITES = []
watching = False


def _watch_files(event, args):
    if watching and event == "open" and not str(args[0]).endswith((".pyc", ".pyc.tmp")):
        mode, flags = args[1] or "", args[2] or 0
        if set(mode) & set("wax+") or flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT):
            WRITES.append(args[0])


def test_nothing_is_written_to_disk_and_wipe_forgets_everything():
    async def go():
        global watching
        sys.addaudithook(_watch_files)
        app = App(18766, use_radio=False)
        runner = web.AppRunner(app.web_app())
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 18766).start()
        base = "http://127.0.0.1:18766"
        picture = b"\xff\xd8\xff" + os.urandom(90_000)
        async with aiohttp.ClientSession(headers={"Origin": base}) as s:
            async with s.ws_connect(base + "/ws") as ws:
                WRITES.clear()
                watching = True
                await ws.send_json(dict(op="send", chat="mesh", text="secret"))
                async with s.post(base + "/upload?chat=mesh", data=picture,
                                  headers={"Content-Type": "image/jpeg"}) as r:
                    assert r.status == 200
                while not (m := await ws.receive_json()).get("message", {}).get("media"):
                    pass
                url = base + m["message"]["media"]["url"]
                async with s.get(url) as r:
                    assert await r.read() == picture and r.headers["Cache-Control"] == "no-store"
                await ws.send_json(dict(op="wipe"))
                while (await ws.receive_json())["type"] != "wiped":
                    pass
                watching = False
            async with s.get(url) as r:
                assert r.status == 404
            async with s.ws_connect(base + "/ws") as ws:
                assert (await ws.receive_json()) == dict(type="history", messages=[])
        await runner.cleanup()
    asyncio.run(go())
    assert not WRITES
