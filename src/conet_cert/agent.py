"""The Conet certificate agent.

Runs next to conet-agent on every member and keeps these bundles in
CERT_STORE (default /etc/certs), each replaced atomically:

    conet/        ca.pem, cert.pem, key.pem    Conet certificate of this member
    letsencrypt/  fullchain.pem, privkey.pem   Let's Encrypt certificate (proxy only)

The first connection trusts the CA certificate it receives (the connection
already runs inside WireGuard, which authenticates the CA host). Set
CERT_CA_FINGERPRINT to pin the CA instead.
"""

import os
import signal
import socket
import ssl
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from types import FrameType
from typing import Callable, ClassVar, Dict, List, Optional

from .openssl import OpenSSL, OpenSSLError
from .protocol import Command, LetsEncryptFile, ProtocolError, Request, Response
from .store import Store


class AgentError(Exception):
    """Raised when a bundle cannot be updated."""


class Log:
    @staticmethod
    def write(message: str) -> None:
        print(f"cert-agent: {message}", file=sys.stderr, flush=True)


@dataclass(frozen=True)
class TLS:
    """Client contexts restricted to the Conet TLS settings.

    The TLS 1.3 cipher suites, key exchange groups and signature algorithms
    come from the OpenSSL configuration of the image (OPENSSL_CONF), because
    the ssl module of the supported Python versions cannot set them.
    """

    CIPHERS: ClassVar[str] = "ECDHE-ECDSA-AES256-GCM-SHA384"

    @classmethod
    def context(cls, trust: Optional[Path], certificate: Optional[Path] = None, key: Optional[Path] = None) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers(cls.CIPHERS)
        context.options |= ssl.OP_NO_TICKET
        if trust is None:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        else:
            context.load_verify_locations(cafile=str(trust))
        if certificate is not None and key is not None:
            context.load_cert_chain(str(certificate), str(key))
        return context


@dataclass(frozen=True)
class Client:
    host: str
    port: int
    timeout: float

    def request(self, request: Request, context: ssl.SSLContext) -> bytes:
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as connection:
                with context.wrap_socket(connection, server_hostname=self.host) as tls:
                    tls.sendall(request.encode())
                    with tls.makefile("rb") as stream:
                        response = Response.read(stream)
        except (OSError, ssl.SSLError, ProtocolError) as error:
            raise AgentError(f"{request.command.value} via {self.host}:{self.port}: {error}") from None
        if response.error is not None:
            raise AgentError(f"{request.command.value}: {response.error.value} {response.message}")
        return response.body


@dataclass
class Agent:
    client: Client
    store: Store
    openssl: OpenSSL
    bundles: List[str]
    fingerprint: Optional[str]
    interval: int
    retry: int
    stopping: threading.Event

    @classmethod
    def from_env(cls) -> "Agent":
        return cls(
            Client(
                os.environ.get("CERT_HOST", "cert.conet.internal"),
                int(os.environ.get("CERT_PORT", "7443")),
                float(os.environ.get("CERT_TIMEOUT", "30")),
            ),
            Store(Path(os.environ.get("CERT_STORE", "/etc/certs"))),
            OpenSSL(os.environ.get("CERT_OPENSSL", "openssl")),
            os.environ.get("CERT_BUNDLES", "conet").split(),
            os.environ.get("CERT_CA_FINGERPRINT") or None,
            int(os.environ.get("CERT_INTERVAL", "3600")),
            int(os.environ.get("CERT_RETRY", "60")),
            threading.Event(),
        )

    @property
    def trust(self) -> Path:
        return self.store.directory / ".trust.pem"

    def certificate(self) -> Optional[Path]:
        """The Conet certificate of this member, when it is valid for the trusted CA."""
        certificate = self.store.read("conet", "cert.pem")
        if certificate is None or not self.openssl.verify(certificate, self.trust.read_bytes(), "sslclient"):
            return None
        return self.store.path("conet", "cert.pem")

    def authenticated(self) -> ssl.SSLContext:
        certificate = self.certificate()
        if certificate is None:
            raise AgentError("no valid Conet certificate yet")
        return TLS.context(self.trust, certificate, self.store.path("conet", "key.pem"))

    def update_trust(self) -> None:
        if self.trust.exists():
            authority = self.client.request(Request(Command.CA), TLS.context(self.trust))
        else:
            unverified = self.client.request(Request(Command.CA), TLS.context(None))
            with tempfile.NamedTemporaryFile(dir=self.store.directory, prefix=".tmp.") as file:
                file.write(unverified)
                file.flush()
                # The CA must have issued the certificate of the server that sent it.
                authority = self.client.request(Request(Command.CA), TLS.context(Path(file.name)))
            if authority != unverified:
                raise AgentError("the CA certificate changed between two requests")
        fingerprint = self.openssl.fingerprint(authority)
        if self.fingerprint is not None and fingerprint.replace(":", "").upper() != self.fingerprint.replace(":", "").upper():
            raise AgentError(f"the CA fingerprint {fingerprint} does not match CERT_CA_FINGERPRINT")
        if self.trust.exists() and self.trust.read_bytes() == authority:
            return
        staging = self.store.directory / ".trust.pem.tmp"
        staging.write_bytes(authority)
        staging.replace(self.trust)
        Log.write(f"trusting the Conet CA {fingerprint}")

    def update_conet(self) -> None:
        authority = self.trust.read_bytes()
        current = self.store.read("conet", "cert.pem")
        if (
            current is not None
            and self.store.read("conet", "ca.pem") == authority
            and self.openssl.verify(current, authority, "sslserver")
            and not self.openssl.expiring(current)
        ):
            return
        certificate_path = self.certificate()
        if certificate_path is not None:
            context = TLS.context(self.trust, certificate_path, self.store.path("conet", "key.pem"))
        else:
            context = TLS.context(self.trust)
        key = self.openssl.key()
        request = self.openssl.request(key, "conet")
        certificate = self.client.request(Request(Command.SIGN, body=request), context)
        if not self.openssl.verify(certificate, authority, "sslserver") or not self.openssl.verify(certificate, authority, "sslclient"):
            raise AgentError("the CA returned a certificate that does not verify")
        if not self.openssl.matches(certificate, key):
            raise AgentError("the CA returned a certificate for another key")
        self.store.install("conet", {"ca.pem": authority, "cert.pem": certificate, "key.pem": key})
        Log.write("installed the Conet certificate")

    def update_letsencrypt(self) -> None:
        context = self.authenticated()
        files: Dict[str, bytes] = {}
        for file in LetsEncryptFile:
            files[file.filename] = self.client.request(Request(Command.LETSENCRYPT, file.value), context)
        if not self.openssl.matches(files[LetsEncryptFile.FULLCHAIN.filename], files[LetsEncryptFile.PRIVKEY.filename]):
            raise AgentError("the Let's Encrypt certificate and key do not match (renewed during the download?)")
        if all(self.store.read("letsencrypt", name) == content for name, content in files.items()):
            return
        self.store.install("letsencrypt", files)
        Log.write("installed the Let's Encrypt certificate")

    def synchronize(self) -> bool:
        updates: Dict[str, Callable[[], None]] = {"conet": self.update_conet, "letsencrypt": self.update_letsencrypt}
        try:
            self.update_trust()
        except (AgentError, OpenSSLError, OSError) as error:
            Log.write(f"failed to fetch the Conet CA: {error}")
            return False
        result = True
        for bundle in self.bundles:
            update = updates.get(bundle)
            if update is None:
                Log.write(f"unknown bundle {bundle}")
                result = False
                continue
            try:
                update()
            except (AgentError, OpenSSLError, OSError) as error:
                Log.write(f"failed to update {bundle}: {error}")
                result = False
        return result

    def stop(self, number: int, frame: Optional[FrameType]) -> None:
        self.stopping.set()

    def run(self) -> None:
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)
        self.store.prepare()
        while not self.stopping.is_set():
            delay = self.interval if self.synchronize() else self.retry
            self.stopping.wait(delay)

    def healthy(self) -> bool:
        return all(self.store.exists(bundle) for bundle in self.bundles)

    @classmethod
    def main(cls, arguments: List[str]) -> int:
        agent = cls.from_env()
        command = arguments[0] if arguments else "main"
        if command == "main":
            agent.run()
            return 0
        if command == "health":
            return 0 if agent.healthy() else 1
        print("Usage: cert-agent [main|health]", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(Agent.main(sys.argv[1:]))
