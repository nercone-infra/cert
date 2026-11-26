"""The CA service, the server, the store and the agent working together."""

import datetime
import ipaddress
import socket
import ssl
import threading
from pathlib import Path
from typing import Dict, Optional

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from conet_cert.agent import Agent, AgentError, Client
from conet_cert.authority import Authority, Network
from conet_cert.openssl import OpenSSL
from conet_cert.protocol import Command, ErrorCode, LetsEncryptFile, Request, Response
from conet_cert.proxy import IPAddress, ProxyClient, ProxyCommand, ProxyHeader
from conet_cert.server import Handler, LetsEncrypt, Server, Service
from conet_cert.store import Store

DOMAIN = "conet.internal"
PREFIX = ipaddress.IPv4Network("10.64.0.0/24")
MEMBERS: Dict[str, str] = {"10.64.0.2": "proxy", "10.64.0.3": "cert", "10.64.0.4": "mail"}


class FakeResolver:
    """Stands in for the Conet DNS (forward-confirmed reverse lookup)."""

    def member(self, address: Optional[IPAddress]) -> Optional[str]:
        return MEMBERS.get(str(address))


def key_pem() -> bytes:
    return ec.generate_private_key(ec.SECP384R1()).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def request(key: bytes) -> bytes:
    private = serialization.load_pem_private_key(key, None)
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "conet")]))
    return builder.sign(private, hashes.SHA384()).public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def service(tmp_path: Path) -> Service:
    network = Network(DOMAIN, PREFIX)
    live = tmp_path / "letsencrypt" / "live" / "nercone.dev"
    live.mkdir(parents=True)
    le_key = key_pem()
    le_cert = x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nercone.dev")])) \
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nercone.dev")])) \
        .public_key(serialization.load_pem_private_key(le_key, None).public_key()) \
        .serial_number(1).not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2027, 1, 1)) \
        .sign(serialization.load_pem_private_key(le_key, None), hashes.SHA384()).public_bytes(serialization.Encoding.PEM)
    (live / "fullchain.pem").write_bytes(le_cert)
    (live / "privkey.pem").write_bytes(le_key)
    service = Service(
        "cert",
        network,
        Authority(tmp_path / "ca", "Conet CA", 7300, 30, OpenSSL()),
        FakeResolver(),  # type: ignore[arg-type]
        LetsEncrypt(tmp_path / "letsencrypt", "nercone.dev", frozenset({"proxy"})),
        Store(tmp_path / "certs"),
        3600,
    )
    service.renew()
    return service


def header(address: str, client: int = 0x00, verify: int = 1, common_name: Optional[str] = None) -> ProxyHeader:
    return ProxyHeader(ProxyCommand.PROXY, ipaddress.ip_address(address), ProxyClient(client), verify, common_name)


def test_ca_is_public(service):
    response = service.handle(header("10.64.0.99"), Request(Command.CA))
    assert response.error is None
    assert response.body == service.authority.certificate()


def test_sign_uses_the_name_of_the_address(service):
    response = service.handle(header("10.64.0.4"), Request(Command.SIGN, body=request(key_pem())))
    assert response.error is None
    certificate = x509.load_pem_x509_certificate(response.body)
    assert list(certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value) == [x509.DNSName(f"mail.{DOMAIN}")]


@pytest.mark.parametrize("address", ["10.64.0.99", "192.0.2.1", "2001:db8::4"])
def test_sign_rejects_non_members(service, address):
    response = service.handle(header(address), Request(Command.SIGN, body=request(key_pem())))
    assert response.error is ErrorCode.FORBIDDEN


def test_sign_rejects_local_command(service):
    response = service.handle(ProxyHeader(ProxyCommand.LOCAL), Request(Command.SIGN, body=request(key_pem())))
    assert response.error is ErrorCode.FORBIDDEN


def test_sign_rejects_invalid_request(service):
    assert service.handle(header("10.64.0.4"), Request(Command.SIGN, body=b"invalid")).error is ErrorCode.BAD_REQUEST


def test_letsencrypt_for_verified_member(service):
    response = service.handle(header("10.64.0.2", 0x03, 0, f"proxy.{DOMAIN}"), Request(Command.LETSENCRYPT, LetsEncryptFile.PRIVKEY.value))
    assert response.error is None
    assert response.body == service.letsencrypt.read(LetsEncryptFile.PRIVKEY)


@pytest.mark.parametrize("proxy_header", [
    header("10.64.0.4", 0x03, 0, f"mail.{DOMAIN}"),
    header("10.64.0.99", 0x03, 0, f"proxy.{DOMAIN}"),
    header("10.64.0.2"),
    header("10.64.0.2", 0x03, 1, f"proxy.{DOMAIN}"),
    header("10.64.0.2", 0x01, 0, f"proxy.{DOMAIN}"),
    header("10.64.0.2", 0x03, 0, f"mail.{DOMAIN}"),
    header("10.64.0.2", 0x03, 0, None),
], ids=["not-allowed", "non-member", "no-certificate", "failed-verification", "no-client-certificate", "other-name", "no-name"])
def test_letsencrypt_rejects(service, proxy_header):
    response = service.handle(proxy_header, Request(Command.LETSENCRYPT, LetsEncryptFile.FULLCHAIN.value))
    assert response.error is ErrorCode.FORBIDDEN


def test_renew_issues_own_certificate(service):
    certificate = x509.load_pem_x509_certificate(service.store.read("conet", "cert.pem"))
    assert list(certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value) == [x509.DNSName(f"cert.{DOMAIN}")]
    assert service.store.read("conet", "ca.pem") == service.authority.certificate()
    assert service.authority.openssl.matches(service.store.read("conet", "cert.pem"), service.store.read("conet", "key.pem"))


def test_renew_keeps_valid_certificate(service):
    before = service.store.read("conet", "cert.pem")
    service.renew()
    assert service.store.read("conet", "cert.pem") == before


# Server (PROXY header + protocol over a socket)

@pytest.fixture
def server(service):
    Handler.service = service
    instance = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    yield instance.server_address
    instance.shutdown()
    instance.server_close()


def proxy_v2(address: str) -> bytes:
    body = ipaddress.IPv4Address(address).packed + ipaddress.IPv4Address("10.64.0.3").packed + (40000).to_bytes(2, "big") + (7443).to_bytes(2, "big")
    return b"\r\n\r\n\x00\r\nQUIT\n" + bytes([0x21, 0x11]) + len(body).to_bytes(2, "big") + body


def exchange(address, data: bytes) -> bytes:
    with socket.create_connection(address, timeout=10) as connection:
        connection.sendall(data)
        connection.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks)


def test_server_serves_ca(server, service):
    assert exchange(server, proxy_v2("10.64.0.4") + Request(Command.CA).encode()) == Response.ok(service.authority.certificate()).encode()


def test_server_requires_proxy_header(server):
    assert exchange(server, Request(Command.CA).encode()) == b""


def test_server_rejects_other_versions(server):
    response = exchange(server, proxy_v2("10.64.0.4") + b"CONET-CERT/2 CA\n")
    assert response.startswith(b"CONET-CERT/1 ERROR UNSUPPORTED_VERSION ")


def test_server_rejects_http(server):
    response = exchange(server, proxy_v2("10.64.0.4") + b"GET /ca.pem HTTP/1.1\r\nHost: cert\r\n\r\n")
    assert response.startswith(b"CONET-CERT/1 ERROR UNSUPPORTED_VERSION ")


# Store

def test_store_install_replaces_atomically(tmp_path):
    store = Store(tmp_path / "certs")
    store.install("conet", {"cert.pem": b"one"})
    store.install("conet", {"cert.pem": b"two"})
    assert (tmp_path / "certs" / "conet").is_symlink()
    assert store.read("conet", "cert.pem") == b"two"
    assert (store.path("conet", "cert.pem").stat().st_mode & 0o777) == 0o600


def test_store_keeps_two_generations(tmp_path):
    store = Store(tmp_path / "certs")
    for index in range(5):
        store.install("conet", {"cert.pem": str(index).encode()})
    assert len([path for path in (tmp_path / "certs").iterdir() if path.name.startswith(".conet.")]) == 2


def test_store_replaces_plain_directory(tmp_path):
    (tmp_path / "certs" / "conet").mkdir(parents=True)
    store = Store(tmp_path / "certs")
    store.install("conet", {"cert.pem": b"new"})
    assert store.read("conet", "cert.pem") == b"new"


# Agent (with the client talking to the service directly instead of over TLS)

class DirectClient(Client):
    """Calls the service directly. Like HAProxy, it reports a verified client
    certificate once the member has one."""

    def __init__(self, service: Service, address: str, name: str, store: Path) -> None:
        super().__init__("cert.conet.internal", 7443, 10)
        object.__setattr__(self, "service", service)
        object.__setattr__(self, "address", address)
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "store", store)

    def request(self, request: Request, context: ssl.SSLContext) -> bytes:
        presented = (self.store / "conet" / "cert.pem").exists()  # type: ignore[attr-defined]
        proxy = header(self.address, 0x03 if presented else 0x01, 0 if presented else 1, self.name if presented else None)  # type: ignore[attr-defined]
        response = self.service.handle(proxy, request)  # type: ignore[attr-defined]
        if response.error is not None:
            raise AgentError(response.error.value)
        return response.body


def agent(tmp_path: Path, client: Client, bundles, fingerprint: Optional[str] = None) -> Agent:
    return Agent(client, Store(tmp_path / "member"), OpenSSL(), list(bundles), fingerprint, 3600, 60, threading.Event())


def test_agent_installs_conet_bundle(tmp_path, service):
    member = agent(tmp_path, DirectClient(service, "10.64.0.4", f"mail.{DOMAIN}", tmp_path / "member"), ["conet"])
    member.store.prepare()
    assert member.synchronize()
    assert member.trust.read_bytes() == service.authority.certificate()
    certificate = member.store.read("conet", "cert.pem")
    assert member.openssl.verify(certificate, service.authority.certificate(), "sslserver")
    assert member.openssl.matches(certificate, member.store.read("conet", "key.pem"))
    assert member.healthy()


def test_agent_installs_letsencrypt_bundle(tmp_path, service):
    member = agent(tmp_path, DirectClient(service, "10.64.0.2", f"proxy.{DOMAIN}", tmp_path / "member"), ["conet", "letsencrypt"])
    member.store.prepare()
    assert member.synchronize()
    assert member.store.read("letsencrypt", "privkey.pem") == service.letsencrypt.read(LetsEncryptFile.PRIVKEY)


def test_agent_rejects_wrong_fingerprint(tmp_path, service):
    member = agent(tmp_path, DirectClient(service, "10.64.0.4", f"mail.{DOMAIN}", tmp_path / "member"), ["conet"], fingerprint="00" * 32)
    member.store.prepare()
    assert not member.synchronize()
    assert not member.trust.exists()


def test_agent_accepts_pinned_fingerprint(tmp_path, service):
    fingerprint = service.authority.openssl.fingerprint(service.authority.certificate())
    member = agent(tmp_path, DirectClient(service, "10.64.0.4", f"mail.{DOMAIN}", tmp_path / "member"), ["conet"], fingerprint=fingerprint.replace(":", "").lower())
    member.store.prepare()
    assert member.synchronize()


def test_agent_keeps_valid_certificate(tmp_path, service):
    member = agent(tmp_path, DirectClient(service, "10.64.0.4", f"mail.{DOMAIN}", tmp_path / "member"), ["conet"])
    member.store.prepare()
    member.synchronize()
    before = member.store.read("conet", "cert.pem")
    member.synchronize()
    assert member.store.read("conet", "cert.pem") == before


def test_agent_without_permission_fails_letsencrypt(tmp_path, service):
    member = agent(tmp_path, DirectClient(service, "10.64.0.4", f"mail.{DOMAIN}", tmp_path / "member"), ["conet", "letsencrypt"])
    member.store.prepare()
    assert not member.synchronize()
    assert member.store.exists("conet")
    assert not member.store.exists("letsencrypt")
    assert not member.healthy()
