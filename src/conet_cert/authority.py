"""The Conet CA: an EC P-384 root that signs member certificates."""

import ipaddress
import os
import re
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Pattern

from .openssl import OpenSSL, OpenSSLError


class AuthorityError(Exception):
    """Raised when the CA cannot complete an operation."""


@dataclass(frozen=True)
class Network:
    """The part of the Conet registry the CA depends on."""

    domain: str
    prefix: ipaddress.IPv4Network

    NAME: ClassVar[Pattern[str]] = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")

    def fqdn(self, name: str) -> str:
        if not self.NAME.fullmatch(name):
            raise AuthorityError(f"invalid member name {name!r}")
        return f"{name}.{self.domain}"

    def member(self, fqdn: str) -> str:
        """The member name of <name>.<domain>, or an error for any other name."""
        name, dot, domain = fqdn.rstrip(".").partition(".")
        if not dot or domain != self.domain or not self.NAME.fullmatch(name):
            raise AuthorityError(f"{fqdn!r} is not a member of {self.domain}")
        return name


@dataclass(frozen=True)
class Authority:
    directory: Path
    name: str
    days: int
    leaf_days: int
    openssl: OpenSSL

    @property
    def key(self) -> Path:
        return self.directory / "ca.key"

    @property
    def path(self) -> Path:
        return self.directory / "ca.pem"

    def certificate(self) -> bytes:
        return self.path.read_bytes()

    def ensure(self, network: Network) -> bool:
        """Creates the CA unless it exists. Returns True when it was created."""
        if self.key.exists() and self.path.exists():
            return False
        if self.key.exists() or self.path.exists():
            raise AuthorityError(f"{self.directory} holds only half of a CA; restore or remove it")
        self.directory.mkdir(parents=True, exist_ok=True)
        os.chmod(self.directory, 0o700)
        constraints = (
            f"critical,permitted;DNS:{network.domain},"
            f"permitted;IP:{network.prefix.network_address}/{network.prefix.netmask}"
        )
        with tempfile.TemporaryDirectory(dir=self.directory) as staging:
            key = Path(staging) / "ca.key"
            certificate = Path(staging) / "ca.pem"
            self.openssl.run(
                "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-sha384", "-noenc",
                "-days", str(self.days), "-subj", f"/CN={self.name}",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", f"nameConstraints={constraints}",
                "-keyout", str(key), "-out", str(certificate),
            )
            os.chmod(key, 0o600)
            key.rename(self.key)
            certificate.rename(self.path)
        return True

    def sign(self, request: bytes, fqdn: str) -> bytes:
        """Signs a P-384 request for fqdn. The subject of the request is ignored."""
        with tempfile.TemporaryDirectory() as directory:
            staging = Path(directory)
            (staging / "request.pem").write_bytes(request)
            try:
                self.openssl.run("req", "-in", str(staging / "request.pem"), "-noout", "-verify")
                public = self.openssl.run("req", "-in", str(staging / "request.pem"), "-noout", "-pubkey")
                description = self.openssl.run("pkey", "-pubin", "-noout", "-text", data=public).decode()
            except OpenSSLError as error:
                raise AuthorityError(f"invalid request: {error}") from None
            if "NIST CURVE: P-384" not in description:
                raise AuthorityError("the request key is not an EC P-384 key")
            (staging / "public.pem").write_bytes(public)
            (staging / "extensions.cnf").write_text(
                "[conet]\n"
                "basicConstraints = critical,CA:FALSE\n"
                "keyUsage = critical,digitalSignature\n"
                "extendedKeyUsage = serverAuth,clientAuth\n"
                f"subjectAltName = DNS:{fqdn}\n"
                "subjectKeyIdentifier = hash\n"
                "authorityKeyIdentifier = keyid:always\n"
            )
            try:
                return self.openssl.run(
                    "x509", "-new", "-force_pubkey", str(staging / "public.pem"), "-subj", f"/CN={fqdn}",
                    "-CA", str(self.path), "-CAkey", str(self.key), "-sha384",
                    "-days", str(self.leaf_days), "-set_serial", f"0x{secrets.token_hex(16)}",
                    "-extfile", str(staging / "extensions.cnf"), "-extensions", "conet",
                )
            except OpenSSLError as error:
                raise AuthorityError(f"failed to sign: {error}") from None
