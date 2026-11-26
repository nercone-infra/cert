"""The Conet CA server.

HAProxy (conet-agent) terminates TLS in front of this server and prepends a
PROXY protocol v2 header with the WireGuard address of the client and the
result of the client certificate verification. WireGuard guarantees the
source address, so a member is identified by its address even before it
has a certificate (its first request). The address is mapped to a member
name through the Conet DNS, which the hubs serve from the registry, and the
name is confirmed by resolving it back to the same address.
"""

import ipaddress
import os
import socket
import socketserver
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, FrozenSet, Optional, Tuple

from .authority import Authority, AuthorityError, Network
from .openssl import OpenSSL, OpenSSLError
from .protocol import Command, ErrorCode, LetsEncryptFile, ProtocolError, Request, Response, VersionError
from .proxy import IPAddress, ProxyError, ProxyHeader
from .store import Store


class Log:
    @staticmethod
    def write(message: str) -> None:
        print(f"cert: {message}", file=sys.stderr, flush=True)


@dataclass(frozen=True)
class Resolver:
    """Maps a Conet address to a member name (forward-confirmed reverse DNS)."""

    network: Network

    def member(self, address: Optional[IPAddress]) -> Optional[str]:
        if not isinstance(address, ipaddress.IPv4Address) or address not in self.network.prefix:
            return None
        try:
            fqdn, _, _ = socket.gethostbyaddr(str(address))
            name = self.network.member(fqdn)
            _, _, addresses = socket.gethostbyname_ex(self.network.fqdn(name))
        except (OSError, AuthorityError):
            return None
        if str(address) not in addresses:
            return None
        return name


@dataclass(frozen=True)
class LetsEncrypt:
    directory: Path
    name: str
    members: FrozenSet[str]

    def read(self, file: LetsEncryptFile) -> Optional[bytes]:
        try:
            return (self.directory / "live" / self.name / file.filename).read_bytes()
        except FileNotFoundError:
            return None


@dataclass(frozen=True)
class Service:
    name: str
    network: Network
    authority: Authority
    resolver: Resolver
    letsencrypt: LetsEncrypt
    store: Store
    interval: int

    @classmethod
    def from_env(cls) -> "Service":
        network = Network(
            os.environ.get("CONET_DOMAIN", "conet.internal"),
            ipaddress.IPv4Network(os.environ.get("CONET_PREFIX", "10.64.0.0/24")),
        )
        openssl = OpenSSL(os.environ.get("CERT_OPENSSL", "openssl"))
        return cls(
            os.environ.get("CERT_NAME", "cert"),
            network,
            Authority(
                Path(os.environ.get("CA_DIRECTORY", "/var/lib/ca")),
                os.environ.get("CA_NAME", "Conet CA"),
                int(os.environ.get("CA_DAYS", "7300")),
                int(os.environ.get("CA_LEAF_DAYS", "30")),
                openssl,
            ),
            Resolver(network),
            LetsEncrypt(
                Path(os.environ.get("LETSENCRYPT_DIRECTORY", "/etc/letsencrypt")),
                os.environ.get("LETSENCRYPT_NAME", ""),
                frozenset(os.environ.get("LETSENCRYPT_MEMBERS", "").split()),
            ),
            Store(Path(os.environ.get("CERT_STORE", "/etc/certs"))),
            int(os.environ.get("CERT_INTERVAL", "3600")),
        )

    def renew(self) -> None:
        """Keeps the certificate of this host (used by its own HAProxy) valid."""
        if self.authority.ensure(self.network):
            Log.write(f"created {self.authority.name} ({self.authority.openssl.fingerprint(self.authority.certificate())})")
        certificate = self.store.read("conet", "cert.pem")
        if (
            certificate is not None
            and self.store.read("conet", "ca.pem") == self.authority.certificate()
            and not self.authority.openssl.expiring(certificate)
        ):
            return
        key = self.authority.openssl.key()
        fqdn = self.network.fqdn(self.name)
        certificate = self.authority.sign(self.authority.openssl.request(key, fqdn), fqdn)
        self.store.install("conet", {"ca.pem": self.authority.certificate(), "cert.pem": certificate, "key.pem": key})
        Log.write(f"installed the certificate of {fqdn}")

    def maintain(self) -> None:
        while True:
            time.sleep(self.interval)
            try:
                self.renew()
            except (AuthorityError, OpenSSLError, OSError) as error:
                Log.write(f"failed to renew the certificate of {self.name}: {error}")

    def handle(self, proxy: ProxyHeader, request: Request) -> Response:
        if request.command is Command.CA:
            return Response.ok(self.authority.certificate())
        member = self.resolver.member(proxy.address)
        if member is None:
            return Response.failure(ErrorCode.FORBIDDEN, "not a member of Conet")
        if request.command is Command.SIGN:
            return self.sign(member, request.body)
        if request.command is Command.LETSENCRYPT and request.argument is not None:
            return self.download(member, proxy, LetsEncryptFile(request.argument))
        return Response.failure(ErrorCode.BAD_REQUEST, "unknown command")

    def sign(self, member: str, body: bytes) -> Response:
        fqdn = self.network.fqdn(member)
        try:
            certificate = self.authority.sign(body, fqdn)
        except AuthorityError as error:
            Log.write(f"rejected a request from {member}: {error}")
            return Response.failure(ErrorCode.BAD_REQUEST, "invalid certificate request")
        Log.write(f"issued {fqdn}")
        return Response.ok(certificate)

    def download(self, member: str, proxy: ProxyHeader, file: LetsEncryptFile) -> Response:
        if member not in self.letsencrypt.members:
            return Response.failure(ErrorCode.FORBIDDEN, "not allowed to receive the Let's Encrypt certificate")
        if not proxy.verified or proxy.common_name != self.network.fqdn(member):
            return Response.failure(ErrorCode.FORBIDDEN, "a valid client certificate is required")
        content = self.letsencrypt.read(file)
        if content is None:
            return Response.failure(ErrorCode.NOT_FOUND, "not issued yet")
        return Response.ok(content)


class Handler(socketserver.StreamRequestHandler):
    service: ClassVar[Service]
    timeout = 30

    def handle(self) -> None:
        try:
            proxy = ProxyHeader.read(self.rfile)
        except (ProxyError, OSError):
            return
        try:
            request = Request.read(self.rfile)
        except VersionError as error:
            self.respond(Response.failure(ErrorCode.UNSUPPORTED_VERSION, str(error)))
            return
        except ProtocolError as error:
            self.respond(Response.failure(ErrorCode.BAD_REQUEST, str(error)))
            return
        except OSError:
            return
        try:
            response = self.service.handle(proxy, request)
        except (AuthorityError, OpenSSLError, OSError) as error:
            Log.write(f"failed to handle {request.command.value}: {error}")
            response = Response.failure(ErrorCode.UNAVAILABLE, "temporary failure")
        self.respond(response)

    def respond(self, response: Response) -> None:
        try:
            self.wfile.write(response.encode())
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    @classmethod
    def from_env(cls) -> "Server":
        address: Tuple[str, int] = (os.environ.get("LISTEN_HOST", "127.0.0.1"), int(os.environ.get("LISTEN_PORT", "7443")))
        return cls(address, Handler)

    @staticmethod
    def main() -> None:
        Handler.service = Service.from_env()
        Handler.service.renew()
        threading.Thread(target=Handler.service.maintain, daemon=True).start()
        server = Server.from_env()
        Log.write(f"listening on {server.server_address[0]}:{server.server_address[1]}")
        server.serve_forever()


if __name__ == "__main__":
    Server.main()
