"""PROXY protocol version 2 headers (https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt)."""

import ipaddress
import struct
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from typing import BinaryIO, ClassVar, Dict, List, Optional, Tuple, Union

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class ProxyError(Exception):
    """Raised when a PROXY protocol v2 header is malformed or unsupported."""


class ProxyCommand(IntEnum):
    LOCAL = 0x0
    PROXY = 0x1


class ProxyFamily(IntEnum):
    UNSPEC = 0x0
    INET = 0x1
    INET6 = 0x2
    UNIX = 0x3


class ProxyTLV(IntEnum):
    SSL = 0x20
    SSL_CN = 0x22


class ProxyClient(IntFlag):
    SSL = 0x01
    CERT_CONN = 0x02
    CERT_SESS = 0x04


@dataclass(frozen=True)
class ProxyHeader:
    command: ProxyCommand
    address: Optional[IPAddress] = None
    client: ProxyClient = ProxyClient(0)
    verify: Optional[int] = None
    common_name: Optional[str] = None

    SIGNATURE: ClassVar[bytes] = b"\r\n\r\n\x00\r\nQUIT\n"
    VERSION: ClassVar[int] = 2
    LENGTHS: ClassVar[Dict[ProxyFamily, int]] = {ProxyFamily.UNSPEC: 0, ProxyFamily.INET: 12, ProxyFamily.INET6: 36, ProxyFamily.UNIX: 216}

    @classmethod
    def read(cls, stream: BinaryIO) -> "ProxyHeader":
        prefix = stream.read(16)
        if len(prefix) != 16 or prefix[:12] != cls.SIGNATURE:
            raise ProxyError("missing PROXY protocol v2 signature")
        length = struct.unpack("!H", prefix[14:16])[0]
        body = stream.read(length)
        if len(body) != length:
            raise ProxyError("truncated PROXY protocol v2 header")
        return cls.parse(prefix[12], prefix[13], body)

    @classmethod
    def parse(cls, version: int, family: int, body: bytes) -> "ProxyHeader":
        if version >> 4 != cls.VERSION:
            raise ProxyError("unsupported PROXY protocol version")
        try:
            command = ProxyCommand(version & 0x0F)
            address_family = ProxyFamily(family >> 4)
        except ValueError as error:
            raise ProxyError(str(error)) from None
        length = cls.LENGTHS[address_family]
        if len(body) < length:
            raise ProxyError("truncated PROXY protocol v2 address block")
        if command is ProxyCommand.LOCAL:
            return cls(command)
        address: Optional[IPAddress] = None
        if address_family is ProxyFamily.INET:
            address = ipaddress.IPv4Address(body[:4])
        elif address_family is ProxyFamily.INET6:
            address = ipaddress.IPv6Address(body[:16])
        client = ProxyClient(0)
        verify: Optional[int] = None
        common_name: Optional[str] = None
        for kind, value in cls.tlvs(body[length:]):
            if kind != ProxyTLV.SSL:
                continue
            if len(value) < 5:
                raise ProxyError("truncated PP2_TYPE_SSL")
            client = ProxyClient(value[0] & 0x07)
            verify = struct.unpack("!I", value[1:5])[0]
            for subkind, subvalue in cls.tlvs(value[5:]):
                if subkind == ProxyTLV.SSL_CN:
                    try:
                        common_name = subvalue.decode()
                    except UnicodeDecodeError:
                        raise ProxyError("invalid PP2_SUBTYPE_SSL_CN") from None
        return cls(command, address, client, verify, common_name)

    @staticmethod
    def tlvs(data: bytes) -> List[Tuple[int, bytes]]:
        result: List[Tuple[int, bytes]] = []
        offset = 0
        while offset < len(data):
            if len(data) - offset < 3:
                raise ProxyError("truncated TLV")
            kind = data[offset]
            length = struct.unpack("!H", data[offset + 1:offset + 3])[0]
            if len(data) - offset - 3 < length:
                raise ProxyError("truncated TLV")
            result.append((kind, data[offset + 3:offset + 3 + length]))
            offset += 3 + length
        return result

    @property
    def verified(self) -> bool:
        """True when the client presented a certificate that HAProxy verified."""
        return (
            bool(self.client & ProxyClient.SSL)
            and bool(self.client & (ProxyClient.CERT_CONN | ProxyClient.CERT_SESS))
            and self.verify == 0
        )
