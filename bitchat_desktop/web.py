"""Local web interface: joins the mesh node to a browser tab over a WebSocket."""
from __future__ import annotations

import asyncio
import json
import logging
import secrets
import time
from collections import OrderedDict, deque
from pathlib import Path

from aiohttp import WSMsgType, web

from . import __version__, sound
from .diagnostics import Monitor
from .identity import Identity
from .mesh import Mesh, clean_name
from .protocol import FileTransfer

log = logging.getLogger("bitchat.web")
STATIC = Path(__file__).with_name("static")
INLINE_TYPES = {"image/jpeg", "image/png", "image/gif", "image/webp",
                "audio/mp4", "audio/m4a", "audio/x-m4a", "audio/aac", "audio/mpeg", "audio/wav"}
HISTORY = 1000
ALERTS = {"dm": True, "mesh": False}  # sound and flash, per kind of chat
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; "
       "media-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; "
       "frame-ancestors 'none'")


class App:
    def __init__(self, port: int, use_radio: bool = True) -> None:
        self.port, self.use_radio = port, use_radio
        self.sockets: set[web.WebSocketResponse] = set()
        self.watchers: set[web.WebSocketResponse] = set()  # open diagnostics pages
        self.history: dict[str, deque] = {}
        self.media: OrderedDict[str, FileTransfer] = OrderedDict()
        self.alerts = dict(ALERTS)
        self.radio = None
        self._push_due = False
        self._create_node()

    def _create_node(self) -> None:
        self.identity = Identity()
        self.mesh = Mesh(self.identity.noise_key, self.identity.signing_key,
                         self.identity.nickname, self.on_event)
        self.skew = 0

    # --- lifecycle ---------------------------------------------------------

    async def start(self, _app=None) -> None:
        self.mesh.start()
        if self.use_radio:
            from .radio import Radio
            self.radio = Radio(self.mesh)
            self.radio.start()
        self.monitor = Monitor(self.mesh, self.radio)
        self._sampling = asyncio.create_task(self._sample())

    async def _sample(self) -> None:
        for ws in list(self.watchers):
            await self._send(ws, self._diagnostics_history())
        while True:
            now = time.time()
            try:
                self.monitor.tick(now, bool(self.watchers))
                if self.watchers:
                    raw = json.dumps(dict(type="report", report=self.monitor.report(now),
                                          sample=self.monitor.samples[-1],
                                          events=list(self.monitor.events)[-50:]))
                    await asyncio.gather(*(self._send(ws, raw) for ws in list(self.watchers)))
            except Exception:
                log.exception("diagnostics failed")
            await asyncio.sleep(1)

    def _diagnostics_history(self) -> str:
        return json.dumps(dict(type="history", samples=list(self.monitor.samples)))

    async def stop(self, _app=None) -> None:
        self._sampling.cancel()
        await self.mesh.stop()
        if self.radio:
            await self.radio.stop()

    async def close_sockets(self, _app=None) -> None:
        for ws in [*self.sockets, *self.watchers]:
            await ws.close()

    # --- state -------------------------------------------------------------

    def snapshot(self) -> dict:
        m = self.mesh
        peers = [dict(id=i.hex(), nick=x.nickname, direct=m.is_direct(i),
                      secure=m.sessions.has_transport(i), fingerprint=x.fingerprint,
                      blocked=x.fingerprint in m.blocked)
                 for i, x in m.peers.items() if m.is_visible(i)]
        return dict(
            type="state", version=__version__, id=m.id.hex(), nick=m.nickname,
            fingerprint=_fingerprint(m.noise_public),
            peers=sorted(peers, key=lambda x: (not x["direct"], x["nick"].lower())),
            links=[dict(role=l.role, peer=l.peer.hex() if l.peer else None)
                   for l in m.links.values()],
            radio=self.radio.describe() if self.radio else None, skew=self.skew,
            stats=dict(m.stats), alerts=self.alerts, sound=sound.AVAILABLE)

    def push_state(self) -> None:
        """Coalesce bursts of changes into one update."""
        if not self._push_due:
            self._push_due = True
            asyncio.get_running_loop().call_later(0.1, self._push_now)

    def _push_now(self) -> None:
        self._push_due = False
        self.push(self.snapshot())

    def push(self, data: dict) -> None:
        raw = json.dumps(data)
        for ws in list(self.sockets):
            task = asyncio.create_task(self._send(ws, raw))
            task.add_done_callback(lambda t: t.exception())

    async def _send(self, ws: web.WebSocketResponse, raw: str) -> None:
        try:
            await asyncio.wait_for(ws.send_str(raw), 10)
        except (ConnectionError, asyncio.TimeoutError, RuntimeError):
            self.sockets.discard(ws)
            self.watchers.discard(ws)

    def add_message(self, chat: str, **m) -> None:
        log_ = self.history.setdefault(chat, deque(maxlen=HISTORY))
        if any(x["id"] == m["id"] for x in log_):
            return
        m = dict(dict(mine=False, status=None, media=None), chat=chat, **m)
        log_.append(m)
        self.push(dict(type="message", message=m))

    # --- mesh events -------------------------------------------------------

    def on_event(self, kind: str, d: dict) -> None:
        if kind == "message":
            self.add_message("mesh", id=d["id"], peer=d["peer"], nick=d["nick"], text=d["text"],
                             ts=d["ts"], hops=d["hops"])
        elif kind == "dm":
            self.add_message("dm:" + d["peer"], id=d["id"], peer=d["peer"], nick=d["nick"],
                             text=d["text"], ts=d["ts"], unread=True)
        elif kind == "file":
            chat = "dm:" + d["peer"] if d["private"] else "mesh"
            self.add_message(chat, id=d["id"], peer=d["peer"], nick=d["nick"], text="", ts=d["ts"],
                             media=self.keep(d["file"]),
                             insecure=d["private"] and not d["encrypted"])
        elif kind == "status":
            self.set_status(d["peer"], d["id"], d["status"])
        elif kind == "bound":
            if self.radio:
                self.radio.central.drop_if_redundant(d["link"])
        elif kind == "pong":
            self.monitor.on_pong(d["nonce"], d["peer"], d["hops"])
        elif kind == "skew":
            self.skew = d["seconds"]
            self.push_state()
        else:
            self.push_state()

    def set_status(self, peer: str, message_id: str, status: str) -> None:
        for m in self.history.get("dm:" + peer, ()):
            if m["id"] == message_id and m["mine"] and m["status"] != "read":
                m["status"] = status
                self.push(dict(type="status", chat=m["chat"], id=message_id, status=status))

    def keep(self, file: FileTransfer) -> dict:
        key = secrets.token_urlsafe(16)
        self.media[key] = file
        while sum(len(f.content) for f in self.media.values()) > 100 * 1024 * 1024:
            self.media.popitem(last=False)
        name = file.name.replace("\\", "/").rsplit("/", 1)[-1][:100] or "file"
        mime = file.mime.lower()
        kind = mime.split("/")[0] if mime in INLINE_TYPES else "file"
        return dict(url=f"/media/{key}", name=name, kind=kind, size=len(file.content))

    # --- commands from the browser -----------------------------------------

    async def command(self, d: dict) -> None:
        op = d.get("op")
        if op == "send":
            await self.send(str(d["chat"]), str(d["text"]))
        elif op == "nick":
            self.mesh.nickname = clean_name(str(d["nick"]))
            self.mesh.announce()
            self.push_state()
        elif op == "read":
            for m in self.history.get("dm:" + str(d["peer"]), ()):
                if m.pop("unread", None):
                    self.mesh.send_read(bytes.fromhex(d["peer"]), m["id"])
        elif op == "ding":
            asyncio.get_running_loop().run_in_executor(None, sound.ding)
        elif op == "alerts":
            if d["kind"] in self.alerts:
                self.alerts[d["kind"]] = bool(d["on"])
                self.push_state()
        elif op == "clear":
            self.history.pop(str(d["chat"]), None)
            self.push(dict(type="cleared", chat=d["chat"]))
        elif op == "block":
            info = self.mesh.peers.get(bytes.fromhex(d["peer"]))
            if info:
                (self.mesh.blocked.add if d["on"] else self.mesh.blocked.discard)(info.fingerprint)
                self.push_state()
        elif op == "wipe":
            await self.wipe()

    async def send(self, chat: str, text: str) -> None:
        if not text.strip():
            return
        kind, _, target = chat.partition(":")
        if kind == "mesh":
            sent = self.mesh.send_public(text)
        elif kind == "dm":
            sent = self.mesh.send_dm(bytes.fromhex(target), text)
        else:
            raise ValueError("there is no such chat")
        self.add_message(chat, peer=self.mesh.id.hex(), nick=self.mesh.nickname, mine=True, **sent)

    async def wipe(self) -> None:
        await self.stop()
        self.history.clear()
        self.media.clear()
        self.alerts = dict(ALERTS)
        self._create_node()
        await self.start()
        self.push(dict(type="wiped"))
        self.push_state()

    # --- HTTP --------------------------------------------------------------

    @web.middleware
    async def guard(self, request: web.Request, handler):
        # Any website can aim requests at 127.0.0.1, so insist that both the
        # address and the page making the request are ours.
        allowed = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        origin = request.headers.get("Origin")
        needs_origin = request.method != "GET" or request.path.startswith("/ws")
        if request.host not in allowed or (
                origin not in {f"http://{h}" for h in allowed} if origin or needs_origin else False):
            raise web.HTTPForbidden(text="This page is only available on this computer.")
        return await handler(request)

    @staticmethod
    async def headers(_request, response: web.StreamResponse) -> None:
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"

    async def index(self, _request) -> web.StreamResponse:
        return web.FileResponse(STATIC / "index.html")

    async def websocket(self, request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse(heartbeat=30, max_msg_size=256 * 1024)
        await ws.prepare(request)
        await ws.send_json(dict(type="history",
                                messages=[m for log_ in self.history.values() for m in log_]))
        await ws.send_json(self.snapshot())
        self.sockets.add(ws)
        try:
            async for msg in ws:
                if msg.type == WSMsgType.TEXT:
                    try:
                        await self.command(json.loads(msg.data))
                    except (ValueError, KeyError, TypeError, AttributeError) as e:
                        text = str(e) if type(e) is ValueError else "that did not work"
                        await ws.send_json(dict(type="error", text=text))
        finally:
            self.sockets.discard(ws)
        return ws

    async def diagnostics(self, _request) -> web.StreamResponse:
        return web.FileResponse(STATIC / "diagnostics.html")

    async def diagnostics_socket(self, request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse(heartbeat=30, max_msg_size=1024)
        await ws.prepare(request)
        await ws.send_str(self._diagnostics_history())
        self.watchers.add(ws)
        try:
            async for _ in ws:
                pass  # this page only listens
        finally:
            self.watchers.discard(ws)
        return ws

    async def upload(self, request: web.Request) -> web.Response:
        body = await request.read()
        if request.content_type != "image/jpeg" or body[:3] != b"\xff\xd8\xff":
            raise web.HTTPBadRequest(text="only pictures can be sent")
        import uuid
        file = FileTransfer(f"img_{str(uuid.uuid4()).upper()}.jpg", "image/jpeg", body)
        kind, _, target = request.query.get("chat", "").partition(":")
        try:
            if kind == "mesh":
                sent = self.mesh.send_public_file(file)
            elif kind == "dm":
                sent = self.mesh.send_private_file(bytes.fromhex(target), file)
            else:
                raise ValueError("pictures can only be sent over the mesh")
        except ValueError as e:
            raise web.HTTPBadRequest(text=str(e))
        self.add_message(request.query["chat"], peer=self.mesh.id.hex(), nick=self.mesh.nickname,
                         mine=True, text="", media=self.keep(file), **sent)
        return web.Response(text="ok")

    async def get_media(self, request) -> web.Response:
        file = self.media.get(request.match_info["key"])
        if not file:
            raise web.HTTPNotFound()
        inline = file.mime.lower() in INLINE_TYPES
        return web.Response(body=file.content, headers={
            "Content-Type": file.mime.lower() if inline else "application/octet-stream",
            "Content-Disposition": "inline" if inline else "attachment"})

    def web_app(self) -> web.Application:
        app = web.Application(middlewares=[self.guard], client_max_size=2 * 1024 * 1024)
        app.router.add_get("/", self.index)
        app.router.add_get("/ws", self.websocket)
        app.router.add_get("/diagnostics", self.diagnostics)
        app.router.add_get("/ws/diagnostics", self.diagnostics_socket)
        app.router.add_post("/upload", self.upload)
        app.router.add_get("/media/{key}", self.get_media)
        app.router.add_static("/static", STATIC)
        app.on_response_prepare.append(self.headers)
        app.on_startup.append(self.start)
        app.on_shutdown.append(self.close_sockets)
        app.on_cleanup.append(self.stop)
        return app


def _fingerprint(key: bytes) -> str:
    import hashlib
    return hashlib.sha256(key).hexdigest()
