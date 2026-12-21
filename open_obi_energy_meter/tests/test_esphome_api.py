"""ESPHome native API (Bluetooth proxy) against Home Assistant's own client library.

src/esphome_api.cpp is compiled natively together with tests/esphome_api_server.cpp (a TCP server with a
fake radio). aioesphomeapi -- the library Home Assistant's ESPHome integration uses -- then connects to it
exactly as Home Assistant would, so a field number or framing mistake shows up as a client error here.
"""

import asyncio
import os
import socket
import subprocess
from pathlib import Path

import pytest

aioesphomeapi = pytest.importorskip('aioesphomeapi')
from aioesphomeapi import APIClient  # noqa: E402
from aioesphomeapi.model import BluetoothProxyFeature  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PEER = 0x112233445566


@pytest.fixture(scope='session')
def server_binary(tmp_path_factory):
    build = tmp_path_factory.mktemp('esphome-api')
    binary = build / 'esphome_api_server'
    subprocess.run(['g++', '-std=c++11', '-Wall', '-Wextra', '-Werror', '-O1',
                    '-I', str(ROOT / 'include'),
                    str(ROOT / 'src' / 'esphome_api.cpp'), str(ROOT / 'tests' / 'esphome_api_server.cpp'),
                    '-o', str(binary)], check=True)
    return binary


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


@pytest.fixture(params=['passive', 'active'])
def server(request, server_binary):
    port = free_port()
    proc = subprocess.Popen([str(server_binary), str(port), request.param], stdout=subprocess.PIPE, text=True)
    assert proc.stdout.readline().strip() == 'ready'
    yield port, request.param
    proc.kill()
    proc.wait()


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 20))


async def connected(port):
    client = APIClient('127.0.0.1', port, None, client_info='pytest')
    await client.connect(login=True)
    return client


def test_device_info_and_entities(server):
    port, mode = server

    async def go():
        client = await connected(port)
        info = await client.device_info()
        entities, services = await client.list_entities_services()
        await client.disconnect()
        return info, entities, services

    info, entities, services = run(go())
    assert info.name == 'obi-gateway-test'
    assert info.friendly_name == 'OBI Gateway TEST'
    assert info.mac_address == 'AA:BB:CC:00:11:22'
    assert info.bluetooth_mac_address == 'AA:BB:CC:00:11:24'
    assert info.manufacturer == 'Espressif'
    flags = info.bluetooth_proxy_feature_flags_compat(client_api_version())
    assert flags & BluetoothProxyFeature.PASSIVE_SCAN
    assert flags & BluetoothProxyFeature.RAW_ADVERTISEMENTS
    assert bool(flags & BluetoothProxyFeature.ACTIVE_CONNECTIONS) == (mode == 'active')
    assert bool(flags & BluetoothProxyFeature.REMOTE_CACHING) == (mode == 'active')
    assert entities == [] and services == []


def client_api_version():
    from aioesphomeapi.model import APIVersion
    return APIVersion(1, 12)


def test_raw_advertisements(server):
    port, _ = server

    async def go():
        client = await connected(port)
        got = []
        unsub = client.subscribe_bluetooth_le_raw_advertisements(lambda batch: got.extend(batch.advertisements))
        for _ in range(50):
            if len(got) >= 6:
                break
            await asyncio.sleep(0.05)
        unsub()
        await client.disconnect()
        return got

    got = run(go())
    assert len(got) >= 6
    first = next(a for a in got if a.address == PEER)
    assert first.rssi == -61 and first.address_type == 0
    assert bytes(first.data[:13]) == bytes([2, 1, 6, 9, 9]) + b'OBI-TEST'
    other = next(a for a in got if a.address != PEER)
    assert other.address == 0xC0FFEE000001 and other.address_type == 1 and other.rssi == -90


def test_active_connection_roundtrip(server):
    port, mode = server
    if mode != 'active':
        pytest.skip('active connections only in active mode')

    async def go():
        client = await connected(port)
        info = await client.device_info()
        flags = info.bluetooth_proxy_feature_flags_compat(client_api_version())
        free = []
        client.subscribe_bluetooth_connections_free(lambda f, limit, alloc: free.append((f, limit, list(alloc))))
        states = []
        cancel = await client.bluetooth_device_connect(
            PEER, lambda c, mtu, err: states.append((c, mtu, err)), timeout=5,
            feature_flags=flags, has_cache=False, address_type=0)
        services = await client.bluetooth_gatt_get_services(PEER)
        level = await client.bluetooth_gatt_read(PEER, 3)
        await client.bluetooth_gatt_write(PEER, 7, b'hello', response=True)
        notified = []
        stop, _remove = await client.bluetooth_gatt_start_notify(PEER, 3, lambda h, d: notified.append((h, bytes(d))))
        await client.bluetooth_gatt_write_descriptor(PEER, 4, b'\x01\x00')
        for _ in range(40):
            if notified:
                break
            await asyncio.sleep(0.05)
        cccd = await client.bluetooth_gatt_read_descriptor(PEER, 4)
        await client.bluetooth_device_disconnect(PEER)
        cancel()
        await client.disconnect()
        return states, services, level, notified, cccd, free

    states, services, level, notified, cccd, free = run(go())
    assert states[0] == (True, 247, 0)
    svc = {s.uuid: s for s in services.services}
    battery = svc['0000180f-0000-1000-8000-00805f9b34fb']
    assert battery.handle == 1
    char = battery.characteristics[0]
    assert char.uuid == '00002a19-0000-1000-8000-00805f9b34fb' and char.handle == 3 and char.properties == 0x12
    assert char.descriptors[0].uuid == '00002902-0000-1000-8000-00805f9b34fb' and char.descriptors[0].handle == 4
    uart = svc['6e400001-b5a3-f393-e0a9-e50e24dcca9e']
    assert uart.characteristics[0].uuid == '6e400002-b5a3-f393-e0a9-e50e24dcca9e'
    assert bytes(level) == bytes([87])
    assert notified == [(3, bytes([42]))]
    assert bytes(cccd) == b'\x01\x00'
    assert free[0] == (1, 1, []) and any(f[0] == 0 and f[2] == [PEER] for f in free)


def test_garbage_closes_connection(server_binary):
    port = free_port()
    proc = subprocess.Popen([str(server_binary), str(port), 'passive'], stdout=subprocess.PIPE, text=True)
    try:
        assert proc.stdout.readline().strip() == 'ready'
        with socket.create_connection(('127.0.0.1', port), timeout=3) as s:
            s.sendall(b'\x01\x00\x10noise-handshake!')   # a Noise client: refused, not misparsed
            assert s.recv(64) == b''
        with socket.create_connection(('127.0.0.1', port), timeout=3) as s:
            s.sendall(b'\x00\xff\xff\x7f\x01')            # absurd frame length
            assert s.recv(64) == b''
        with socket.create_connection(('127.0.0.1', port), timeout=3) as s:
            s.sendall(b'\x00\x00\x09')                    # device info before hello
            assert s.recv(64) == b''
    finally:
        proc.kill()
        proc.wait()
