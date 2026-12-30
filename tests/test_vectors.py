"""Byte-for-byte checks against vectors published in the upstream iOS repo."""
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from bitchat_desktop import noise, protocol as p, sync

DIR = Path(__file__).parent / "vectors"
V = json.loads((DIR / "wire-format-test-vectors.json").read_text("utf-8"))
NOISE = json.loads((DIR / "NoiseTestVectors.json").read_text("utf-8"))
h = bytes.fromhex


@pytest.mark.parametrize("f", V["binaryProtocol"]["frames"], ids=lambda f: f["name"])
def test_frames(f):
    pkt = p.Packet(f["type"], h(f["senderID"]), h(f["payloadHex"]), f["timestampMillis"],
                   h(f["recipientID"]) if "recipientID" in f else None, f["ttl"],
                   h(f["signatureHex"]) if "signatureHex" in f else None, f["version"],
                   tuple(map(h, f.get("route", []))), f["isRSR"])
    assert pkt.encode(padded=False).hex() == f["unpaddedHex"]
    assert pkt.encode(padded=True).hex() == f["paddedHex"]
    assert p.decode(h(f["unpaddedHex"])) == pkt
    assert p.decode(h(f["paddedHex"])) == pkt


@pytest.mark.parametrize("c", V["wirePayloadInterop"]["cases"], ids=lambda c: c["name"])
def test_wire_payload_survives_verify_and_relay(c):
    pkt = p.decode(h(c["wireFrameHex"]))
    assert pkt.payload.decode() == c["payloadUTF8"]
    assert (pkt.compressed is not None) == c["isCompressedOnWire"]
    assert pkt.signing_bytes().hex() == c["signingPreimageHex"]
    key = Ed25519PrivateKey.from_private_bytes(h(V["inputs"]["signingSeed"]))
    key.public_key().verify(pkt.signature, pkt.signing_bytes())
    # (Apple's Ed25519 signer is randomised, so its exact bytes cannot be reproduced.)
    pkt.ttl, pkt.rsr = c["relayTTL"], c["relayIsRSR"]
    assert pkt.encode(padded=False).hex() == c["relayedWireFrameHex"]


@pytest.mark.parametrize("c", V["announcementPacket"]["cases"], ids=lambda c: c["name"])
def test_announcement(c):
    a = p.Announcement(c["nickname"], h(c["noisePublicKey"]), h(c["signingPublicKey"]),
                       tuple(map(h, c.get("directNeighbors", []))),
                       c.get("capabilitiesRawValue"), c.get("bridgeGeohash"))
    assert a.encode().hex() == c["encodedHex"]
    assert p.Announcement.decode(h(c["encodedHex"])) == a


def test_small_payloads():
    s = V["authenticatedPeerStatePacket"]
    assert p.encode_peer_state(s["capabilitiesRawValue"], h(s["signingPublicKey"])).hex() == s["encodedHex"]
    assert p.decode_peer_state(h(s["encodedHex"])) == (s["capabilitiesRawValue"], h(s["signingPublicKey"]))
    m = V["privateMessagePacket"]
    assert p.encode_dm(m["messageID"], m["content"]).hex() == m["encodedHex"]
    assert p.decode_dm(h(m["encodedHex"])) == (m["messageID"], m["content"])
    f = V["filePacket"]
    ft = p.FileTransfer(f["fileName"], f["mimeType"], h(f["contentHex"]))
    assert ft.encode().hex() == f["encodedHex"]
    assert p.FileTransfer.decode(h(f["encodedHex"])) == ft
    for c in V["peerCapabilities"]["cases"]:
        assert p.encode_caps(c["rawValue"]).hex() == c["encodedHex"]
    i = V["peerID"]
    assert p.peer_id(h(i["publicKeyHex"])).hex() == i["shortPeerID"]


def test_padding():
    for c in V["padding"]["signingBlockSizes"]:
        assert p.signing_block(c["inputLength"]) == c["targetLength"]
    for c in V["padding"]["wireBlockSizes"]:
        assert p.wire_block(c["inputLength"]) == c["targetLength"]


def test_fragmentation():
    f = V["fragmentation"]
    pkt = p.Packet(f["originalType"], h(f["senderID"]), h(f["innerPayloadHex"]),
                   f["timestampMillis"], ttl=f["ttl"])
    assert pkt.encode().hex() == f["innerFrameHex"]
    parts = p.fragment(pkt, f["chunkSize"], h(f["fragmentIDHex"]))
    assert [x.payload.hex() for x in parts] == f["fragmentPayloadsHex"]
    r = p.Reassembler()
    assert [r.add(x, 0) for x in (parts[2], parts[0])] == [None, None]
    assert p.decode(r.add(parts[1], 0)[0]) == pkt


@pytest.mark.parametrize("v", NOISE, ids=str.__class__)
def test_noise_vectors(v):
    key = lambda k: X25519PrivateKey.from_private_bytes(h(v[k]))
    a = noise.Handshake(True, key("init_static"), h(v["init_prologue"]), key("init_ephemeral"))
    b = noise.Handshake(False, key("resp_static"), h(v["resp_prologue"]), key("resp_ephemeral"))
    for i, m in enumerate(v["messages"][:3]):
        tx, rx = (a, b) if i % 2 == 0 else (b, a)
        wire = tx.write(h(m["payload"]))
        assert wire.hex() == m["ciphertext"]
        assert rx.read(wire).hex() == m["payload"]
    if "handshake_hash" in v:
        assert a.h.hex() == b.h.hex() == v["handshake_hash"]
    ta, tb = a.split(), b.split()
    for i, m in enumerate(v["messages"][3:]):
        tx, rx = (tb, ta) if i % 2 == 0 else (ta, tb)
        wire = tx.encrypt(h(m["payload"]))
        assert wire[4:].hex() == m["ciphertext"]  # bitchat prepends the nonce
        assert rx.decrypt(wire).hex() == m["payload"]
        with pytest.raises(noise.NoiseError):
            rx.decrypt(wire)


def test_gcs_round_trip():
    import random
    rng = random.Random(1)
    for n in (1, 2, 50, 300):
        hashes = [rng.getrandbits(63) for _ in range(n)]
        m, data, covered = sync.build_filter(hashes)
        req = sync.decode_request(sync.encode_request(m, data, [p.ANNOUNCE, p.MESSAGE], 5))
        assert len(data) <= sync.FILTER_BYTES and covered == n
        assert req["since"] == 5 and req["types"] == {p.ANNOUNCE, p.MESSAGE}
        assert all(min(sync.bucket(x, m), m - 1) in req["have"] for x in hashes)


def test_decoder_survives_garbage():
    import os
    good = h(V["binaryProtocol"]["frames"][2]["unpaddedHex"])
    for i in range(len(good)):
        p.decode(good[:i])
        p.decode(good[:i] + bytes([good[i] ^ 0xFF]) + good[i + 1:])
        p.decode(os.urandom(i))


def test_stream_assembler_joins_split_frames():
    f = V["binaryProtocol"]["frames"]
    for name in ("unpaddedHex", "paddedHex"):
        s = p.StreamAssembler()
        raw = h(f[1][name])
        assert s.feed(raw[:20], 0) == []
        assert [x.payload for x in s.feed(raw[20:], 0.01)] == [h(f[1]["payloadHex"])]
