"""PROXY protocol v2 parsing against the HAProxy specification (proxy-protocol.txt, section 2.2)."""

import io
import ipaddress
import struct

import pytest

from conet_cert.proxy import ProxyClient, ProxyCommand, ProxyError, ProxyHeader

SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"


def proxy(command: int = 0x1, family: int = 0x11, addresses=None, tlvs: bytes = b"", version: int = 0x2) -> bytes:
    if addresses is None:
        addresses = ipaddress.IPv4Address("10.64.0.4").packed + ipaddress.IPv4Address("10.64.0.3").packed + struct.pack("!HH", 40000, 7443)
    body = addresses + tlvs
    return SIGNATURE + bytes([(version << 4) | command, family]) + struct.pack("!H", len(body)) + body


def tlv(kind: int, value: bytes) -> bytes:
    return bytes([kind]) + struct.pack("!H", len(value)) + value


def ssl(client: int, verify: int, *subtlvs: bytes) -> bytes:
    return tlv(0x20, bytes([client]) + struct.pack("!I", verify) + b"".join(subtlvs))


def read(data: bytes):
    stream = io.BytesIO(data)
    header = ProxyHeader.read(stream)
    return header, stream.read()


def test_tcp4():
    header, rest = read(proxy() + b"CONET-CERT/1 CA\n")
    assert header.command is ProxyCommand.PROXY
    assert header.address == ipaddress.IPv4Address("10.64.0.4")
    assert rest == b"CONET-CERT/1 CA\n"
    assert not header.verified


def test_tcp6():
    addresses = ipaddress.IPv6Address("2001:db8::4").packed + ipaddress.IPv6Address("2001:db8::3").packed + struct.pack("!HH", 40000, 7443)
    header, _ = read(proxy(family=0x21, addresses=addresses))
    assert header.address == ipaddress.IPv6Address("2001:db8::4")


def test_unspec_has_no_address():
    header, _ = read(proxy(family=0x00, addresses=b""))
    assert header.address is None


def test_local_command_discards_addresses():
    # "the receiver must accept this connection as valid and must use the real connection endpoints"
    header, rest = read(proxy(command=0x0) + b"data")
    assert header.command is ProxyCommand.LOCAL
    assert header.address is None
    assert rest == b"data"


def test_verified_client_certificate():
    header, _ = read(proxy(tlvs=ssl(0x07, 0, tlv(0x21, b"TLSv1.3"), tlv(0x22, b"mail.conet.internal"))))
    assert header.verified
    assert header.common_name == "mail.conet.internal"
    assert header.client == ProxyClient.SSL | ProxyClient.CERT_CONN | ProxyClient.CERT_SESS


def test_verified_session_certificate():
    header, _ = read(proxy(tlvs=ssl(0x05, 0, tlv(0x22, b"mail.conet.internal"))))
    assert header.verified


@pytest.mark.parametrize("client,verify", [(0x01, 0), (0x03, 1), (0x02, 0), (0x06, 0), (0x00, 0)])
def test_unverified_client_certificate(client, verify):
    # verify is 0 only when the client presented a certificate that was verified.
    header, _ = read(proxy(tlvs=ssl(client, verify, tlv(0x22, b"mail.conet.internal"))))
    assert not header.verified


def test_ignores_unknown_tlvs():
    header, _ = read(proxy(tlvs=tlv(0x04, b"\x00" * 8) + tlv(0xE0, b"custom") + ssl(0x03, 0, tlv(0x25, b"EC384"), tlv(0x22, b"proxy.conet.internal"))))
    assert header.verified
    assert header.common_name == "proxy.conet.internal"


@pytest.mark.parametrize("data", [
    b"",
    b"PROXY TCP4 10.64.0.4 10.64.0.3 40000 7443\r\n",
    SIGNATURE[:-1] + b"X" + b"\x21\x11\x00\x0c",
    proxy(version=0x1),
    proxy(version=0x3),
    proxy(command=0x2),
    proxy(family=0x41),
    proxy()[:-1],
    proxy(family=0x11, addresses=b"\x00" * 8),
    proxy(tlvs=b"\x20\x00"),
    proxy(tlvs=tlv(0x20, b"\x07\x00\x00")),
    proxy(tlvs=b"\x20\x00\x10\x07"),
    proxy(tlvs=ssl(0x07, 0, b"\x22\x00\x05ab")),
    proxy(tlvs=ssl(0x07, 0, tlv(0x22, b"\xff\xfe"))),
], ids=lambda value: repr(value[:24]))
def test_rejects_invalid(data):
    with pytest.raises(ProxyError):
        read(data)
