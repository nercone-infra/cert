"""Thin wrapper around the openssl command line tool."""

import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional, Tuple


class OpenSSLError(Exception):
    """Raised when openssl rejects an input or fails."""


@dataclass(frozen=True)
class OpenSSL:
    binary: str = "openssl"
    timeout: float = 60

    def run(self, *arguments: str, data: Optional[bytes] = None) -> bytes:
        try:
            result = subprocess.run([self.binary, *arguments], input=data, capture_output=True, timeout=self.timeout)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise OpenSSLError(str(error)) from None
        if result.returncode != 0:
            raise OpenSSLError(result.stderr.decode(errors="replace").strip())
        return result.stdout

    def key(self) -> bytes:
        """A new EC P-384 private key (PEM)."""
        return self.run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384")

    def request(self, key: bytes, common_name: str) -> bytes:
        """A certificate request signed with SHA-384 (PEM)."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "key.pem"
            path.write_bytes(key)
            return self.run("req", "-new", "-key", str(path), "-subj", f"/CN={common_name}", "-sha384")

    def public_key(self, certificate: bytes) -> bytes:
        return self.run("x509", "-noout", "-pubkey", data=certificate)

    def private_public_key(self, key: bytes) -> bytes:
        return self.run("pkey", "-pubout", data=key)

    def matches(self, certificate: bytes, key: bytes) -> bool:
        try:
            return self.public_key(certificate) == self.private_public_key(key)
        except OpenSSLError:
            return False

    def validity(self, certificate: bytes) -> Tuple[datetime, datetime]:
        output = self.run("x509", "-noout", "-startdate", "-enddate", "-dateopt", "iso_8601", data=certificate).decode()
        dates: Dict[str, str] = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        try:
            start = datetime.strptime(dates["notBefore"], "%Y-%m-%d %H:%M:%SZ").replace(tzinfo=timezone.utc)
            end = datetime.strptime(dates["notAfter"], "%Y-%m-%d %H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (KeyError, ValueError):
            raise OpenSSLError(f"unexpected validity: {output.strip()}") from None
        return start, end

    def expiring(self, certificate: bytes) -> bool:
        """True when less than a third of the validity period remains."""
        start, end = self.validity(certificate)
        return end - datetime.now(timezone.utc) < (end - start) / 3

    def verify(self, certificate: bytes, authority: bytes, purpose: str) -> bool:
        with tempfile.TemporaryDirectory() as directory:
            ca = Path(directory) / "ca.pem"
            leaf = Path(directory) / "cert.pem"
            ca.write_bytes(authority)
            leaf.write_bytes(certificate)
            try:
                self.run("verify", "-x509_strict", "-CAfile", str(ca), "-purpose", purpose, str(leaf))
            except OpenSSLError:
                return False
            return True

    def fingerprint(self, certificate: bytes) -> str:
        """SHA-256 fingerprint as colon-separated upper-case hex."""
        output = self.run("x509", "-noout", "-fingerprint", "-sha256", data=certificate).decode().strip()
        return output.split("=", 1)[1]
