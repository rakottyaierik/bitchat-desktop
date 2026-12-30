"""Bluetooth LE radio.

Phones act as central and peripheral at once. Here `Central` (all platforms,
via bleak) finds and connects to nearby nodes; `radio_windows.Peripheral`
advertises this computer so phones can connect to it.
"""
from __future__ import annotations

import asyncio
import logging
import sys
import time

from bleak import BleakClient, BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData

from .mesh import Link, Mesh
from .protocol import CHARACTERISTIC_UUID, SERVICE_UUID

log = logging.getLogger("bitchat.radio")

MAX_LINKS = 6
MIN_RSSI = -95


class Central:
    def __init__(self, mesh: Mesh) -> None:
        self.mesh = mesh
        self.status = "starting"
        self.clients: dict[str, tuple[BleakClient, Link]] = {}
        self.nearby: dict[str, tuple[BLEDevice, int, float, bytes | None]] = {}
        self._skip_until: dict[str, float] = {}
        self._failures: dict[str, int] = {}
        self._connecting: set[str] = set()
        self._tasks: set[asyncio.Task] = set()

    def _set_status(self, status: str) -> None:
        if status != self.status:
            self.status = status
            log.info("central: %s", status)
            self.mesh.emit("links", {})

    async def run(self) -> None:
        try:
            while True:
                try:
                    async with BleakScanner(self._seen, service_uuids=[SERVICE_UUID]):
                        self._set_status("scanning")
                        while True:
                            await asyncio.sleep(1)
                            self._connect_best()
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    self._set_status(str(e.args[0]) if e.args else type(e).__name__)
                    await asyncio.sleep(5)
        finally:
            for task in list(self._tasks):
                task.cancel()
            await asyncio.gather(*(c.disconnect() for c, _ in list(self.clients.values())),
                                 return_exceptions=True)

    def _seen(self, device: BLEDevice, adv: AdvertisementData) -> None:
        if SERVICE_UUID in [u.lower() for u in adv.service_uuids]:
            # Android puts its peer ID in the scan response.
            peer = adv.service_data.get(SERVICE_UUID)
            self.nearby[device.address] = (device, adv.rssi, time.monotonic(),
                                           peer if peer and len(peer) == 8 else None)

    def _connect_best(self) -> None:
        now = time.monotonic()
        self.nearby = {a: x for a, x in self.nearby.items() if now - x[2] < 15}
        if self._connecting or len(self.clients) >= MAX_LINKS:
            return
        ready = [x for a, x in self.nearby.items()
                 if a not in self.clients and x[1] >= MIN_RSSI
                 and now >= self._skip_until.get(a, 0)
                 and not (x[3] and self.mesh.is_direct(x[3])) and x[3] != self.mesh.id]
        if ready:
            device = max(ready, key=lambda x: x[1])[0]
            self._connecting.add(device.address)
            task = asyncio.create_task(self._connect(device))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _connect(self, device: BLEDevice) -> None:
        address, link = device.address, None

        def gone(_client) -> None:
            entry = self.clients.pop(address, None)
            if entry:
                log.info("link %d to %s closed", entry[1].id, address)
                self.mesh.remove_link(entry[1])
                self._skip_until[address] = time.monotonic() + 3

        client = BleakClient(device, disconnected_callback=gone, timeout=15,
                             **({"winrt": {"use_cached_services": False}}
                                if sys.platform == "win32" else {}))
        try:
            await client.connect()
            char = client.services.get_characteristic(CHARACTERISTIC_UUID)
            if char is None:
                raise RuntimeError("no bitchat characteristic")
            for _ in range(20):  # the packet size is negotiated just after connecting
                if char.max_write_without_response_size > 100:
                    break
                await asyncio.sleep(0.1)

            async def write(frame: bytes) -> None:
                await client.write_gatt_char(char, frame, response=False)

            link = Link(write, lambda: min(512, char.max_write_without_response_size),
                        "central", address)
            await client.start_notify(char, lambda _c, data: self.mesh.on_bytes(link, data))
            self.clients[address] = (client, link)
            self.mesh.add_link(link)
            self._failures.pop(address, None)
            log.info("link %d connected to %s, frame limit %d", link.id, address, link.limit())
        except asyncio.CancelledError:
            raise
        except Exception as e:
            n = self._failures[address] = self._failures.get(address, 0) + 1
            self._skip_until[address] = time.monotonic() + min(120, 5 * 2 ** n)
            log.info("could not connect to %s: %s", address, e or type(e).__name__)
            if link:
                link.close()
            try:
                await client.disconnect()
            except Exception:
                pass
        finally:
            self._connecting.discard(address)

    def drop_if_redundant(self, link: Link) -> None:
        """A phone that rotated its address may get connected to twice."""
        others = [l for l in self.mesh.links.values()
                  if l is not link and l.role == "central" and l.peer == link.peer]
        entry = self.clients.get(link.address)
        if others and entry:
            self._skip_until[link.address] = time.monotonic() + 300
            task = asyncio.create_task(entry[0].disconnect())
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)


class Radio:
    def __init__(self, mesh: Mesh) -> None:
        self.central = Central(mesh)
        self.peripheral = None
        if sys.platform == "win32":
            from .radio_windows import Peripheral
            self.peripheral = Peripheral(mesh)
        self._tasks: list[asyncio.Task] = []

    def start(self) -> None:
        self._tasks = [asyncio.create_task(x.run()) for x in (self.central, self.peripheral) if x]

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    def signals(self) -> list[tuple[str, int, float, bytes | None]]:
        """(address, dBm, seconds ago, peer ID if advertised) for every node heard lately."""
        now = time.monotonic()
        return [(a, rssi, now - at, who) for a, (_, rssi, at, who) in self.central.nearby.items()]

    def describe(self) -> dict:
        return dict(central=self.central.status, nearby=len(self.central.nearby),
                    peripheral=self.peripheral.status if self.peripheral
                    else "not supported on this system")
