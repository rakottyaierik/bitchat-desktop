"""Windows GATT server: lets phones discover this computer and connect to it."""
from __future__ import annotations

import asyncio
import logging
import uuid

from winrt.windows.devices.bluetooth import BluetoothAdapter, BluetoothError
from winrt.windows.devices.bluetooth.genericattributeprofile import (
    GattCharacteristicProperties as Props, GattLocalCharacteristicParameters,
    GattProtectionLevel, GattServiceProvider, GattServiceProviderAdvertisementStatus as AdvStatus,
    GattServiceProviderAdvertisingParameters, GattWriteOption)
from winrt.windows.storage.streams import DataWriter

from .mesh import Link, Mesh
from .protocol import CHARACTERISTIC_UUID, SERVICE_UUID

log = logging.getLogger("bitchat.radio")


def _buffer(data: bytes):
    writer = DataWriter()
    writer.write_bytes(data)
    return writer.detach_buffer()


class Peripheral:
    def __init__(self, mesh: Mesh) -> None:
        self.mesh = mesh
        self.status = "starting"
        self.links: dict[str, Link] = {}
        self._order = asyncio.Lock()
        self._tasks: set[asyncio.Task] = set()

    def _set_status(self, status: str) -> None:
        if status != self.status:
            self.status = status
            log.info("peripheral: %s", status)
            self.mesh.emit("links", {})

    async def run(self) -> None:
        self._loop = asyncio.get_running_loop()
        while True:
            try:
                await self._serve()
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self._set_status(f"cannot advertise: {e or type(e).__name__}")
            await asyncio.sleep(5)

    async def _serve(self) -> None:
        adapter = await BluetoothAdapter.get_default_async()
        if adapter is None or not adapter.is_peripheral_role_supported:
            self._set_status("this Bluetooth adapter cannot advertise")
            await asyncio.sleep(60)
            return
        result = await GattServiceProvider.create_async(uuid.UUID(SERVICE_UUID))
        if result.error != BluetoothError.SUCCESS:
            raise RuntimeError(f"Bluetooth is off or busy ({result.error.name})")
        provider = result.service_provider
        params = GattLocalCharacteristicParameters()
        params.characteristic_properties = (Props.READ | Props.WRITE
                                            | Props.WRITE_WITHOUT_RESPONSE | Props.NOTIFY)
        params.read_protection_level = GattProtectionLevel.PLAIN
        params.write_protection_level = GattProtectionLevel.PLAIN
        created = await provider.service.create_characteristic_async(
            uuid.UUID(CHARACTERISTIC_UUID), params)
        if created.error != BluetoothError.SUCCESS:
            raise RuntimeError(f"characteristic: {created.error.name}")
        char = created.characteristic

        # WinRT raises these on its own threads; hop to the event loop.
        def on_write(_sender, args) -> None:
            deferral = args.get_deferral()
            self._loop.call_soon_threadsafe(self._spawn, self._written(args, deferral))

        def on_subscribers(sender, _args) -> None:
            self._loop.call_soon_threadsafe(self._subscribers, sender)

        write_token = char.add_write_requested(on_write)
        subs_token = char.add_subscribed_clients_changed(on_subscribers)
        adv = GattServiceProviderAdvertisingParameters()
        adv.is_connectable = adv.is_discoverable = True
        provider.start_advertising_with_parameters(adv)
        try:
            for _ in range(30):
                if provider.advertisement_status == AdvStatus.STARTED:
                    break
                await asyncio.sleep(0.1)
            while provider.advertisement_status in (
                    AdvStatus.STARTED, AdvStatus.STARTED_WITHOUT_ALL_ADVERTISEMENT_DATA):
                self._set_status("advertising")
                await asyncio.sleep(2)
            raise RuntimeError(f"advertising {provider.advertisement_status.name.lower()}")
        finally:
            provider.stop_advertising()
            char.remove_write_requested(write_token)
            char.remove_subscribed_clients_changed(subs_token)
            for link in list(self.links.values()):
                self.mesh.remove_link(link)
            self.links.clear()

    def _spawn(self, coro) -> None:
        task = self._loop.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _written(self, args, deferral) -> None:
        try:
            async with self._order:  # keep writes in arrival order
                request = await args.get_request_async()
                if request is None:
                    return
                data = bytes(request.value)
                if request.option == GattWriteOption.WRITE_WITH_RESPONSE:
                    request.respond()
                link = self.links.get(args.session.device_id.id)
                if link:
                    self.mesh.on_bytes(link, data)
                else:
                    log.debug("write from a phone that has not subscribed yet")
        except Exception as e:
            log.info("incoming write failed: %s", e)
        finally:
            deferral.complete()

    def _subscribers(self, char) -> None:
        current = {c.session.device_id.id: c for c in char.subscribed_clients}
        for device, client in current.items():
            if device in self.links:
                continue

            async def write(frame: bytes, client=client) -> None:
                await char.notify_value_for_subscribed_client_async(_buffer(frame), client)

            link = self.links[device] = Link(
                write, lambda c=client: min(512, c.max_notification_size), "peripheral",
                device.rsplit("-", 1)[-1])
            log.info("link %d: %s connected to us, frame limit %d", link.id, link.address,
                     link.limit())
            self.mesh.add_link(link)
        for device in self.links.keys() - current.keys():
            link = self.links.pop(device)
            log.info("link %d closed by the other side", link.id)
            self.mesh.remove_link(link)
