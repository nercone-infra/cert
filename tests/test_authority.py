"""The Conet CA against RFC 5280 and the Conet TLS requirements (EC P-384, SHA-384)."""

import base64
import datetime
import ipaddress
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from conet_cert.authority import Authority, AuthorityError, Network
from conet_cert.openssl import OpenSSL

DOMAIN = "conet.internal"
PREFIX = ipaddress.IPv4Network("10.64.0.0/24")


@pytest.fixture
def network() -> Network:
    return Network(DOMAIN, PREFIX)


@pytest.fixture
def authority(tmp_path: Path, network: Network) -> Authority:
    authority = Authority(tmp_path / "ca", "Conet CA", 7300, 30, OpenSSL())
    assert authority.ensure(network)
    return authority


@pytest.fixture
def root(authority: Authority) -> x509.Certificate:
    return x509.load_pem_x509_certificate(authority.certificate())


def request(key, common_name: str = "anything") -> bytes:
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
    algorithm = None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA384()
    return builder.sign(key, algorithm).public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def leaf(authority: Authority) -> x509.Certificate:
    return x509.load_pem_x509_certificate(authority.sign(request(ec.generate_private_key(ec.SECP384R1())), f"mail.{DOMAIN}"))


# Root (RFC 5280 4.1, 4.2.1.9, 4.2.1.3, 4.2.1.10)

def test_root_is_version_3(root):
    assert root.version == x509.Version.v3


def test_root_is_self_signed(root):
    assert root.issuer == root.subject
    root.public_key().verify(root.signature, root.tbs_certificate_bytes, ec.ECDSA(root.signature_hash_algorithm))


def test_root_key_is_p384(root):
    assert isinstance(root.public_key(), ec.EllipticCurvePublicKey)
    assert isinstance(root.public_key().curve, ec.SECP384R1)


def test_root_signature_is_ecdsa_sha384(root):
    assert root.signature_algorithm_oid == x509.SignatureAlgorithmOID.ECDSA_WITH_SHA384


def test_root_basic_constraints(root):
    extension = root.extensions.get_extension_for_class(x509.BasicConstraints)
    assert extension.critical
    assert extension.value.ca
    assert extension.value.path_length == 0


def test_root_key_usage(root):
    extension = root.extensions.get_extension_for_class(x509.KeyUsage)
    assert extension.critical
    assert extension.value.key_cert_sign
    assert extension.value.crl_sign
    assert not extension.value.digital_signature


def test_root_subject_key_identifier(root):
    # RFC 5280 4.2.1.2: MUST appear in conforming CA certificates, MUST NOT be critical.
    extension = root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    assert not extension.critical
    assert extension.value.digest


def test_root_name_constraints(root):
    # RFC 5280 4.2.1.10: conforming CAs MUST mark this extension as critical.
    extension = root.extensions.get_extension_for_class(x509.NameConstraints)
    assert extension.critical
    assert set(extension.value.permitted_subtrees) == {x509.DNSName(DOMAIN), x509.IPAddress(PREFIX)}
    assert not extension.value.excluded_subtrees


def test_root_validity(root):
    assert root.not_valid_after_utc - root.not_valid_before_utc == datetime.timedelta(days=7300)


def test_root_serial_number(root):
    # RFC 5280 4.1.2.2: positive, at most 20 octets.
    assert 0 < root.serial_number < 2 ** 159


def test_root_is_kept(authority, network):
    certificate = authority.certificate()
    assert not authority.ensure(network)
    assert authority.certificate() == certificate


def test_root_key_is_private(authority):
    assert authority.key.stat().st_mode & 0o077 == 0
    assert authority.directory.stat().st_mode & 0o077 == 0


def test_half_authority_is_refused(authority, network):
    authority.key.unlink()
    with pytest.raises(AuthorityError):
        authority.ensure(network)


# Leaf

def test_leaf_is_version_3(leaf):
    assert leaf.version == x509.Version.v3


def test_leaf_is_issued_by_root(leaf, root):
    assert leaf.issuer == root.subject
    root.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(leaf.signature_hash_algorithm))


def test_leaf_signature_is_ecdsa_sha384(leaf):
    assert leaf.signature_algorithm_oid == x509.SignatureAlgorithmOID.ECDSA_WITH_SHA384


def test_leaf_subject_ignores_requested_name(leaf):
    assert leaf.subject == x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"mail.{DOMAIN}")])


def test_leaf_subject_alternative_name(leaf):
    extension = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert not extension.critical
    assert list(extension.value) == [x509.DNSName(f"mail.{DOMAIN}")]


def test_leaf_satisfies_name_constraints(leaf):
    for name in leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName):
        assert name.endswith(f".{DOMAIN}")


def test_leaf_basic_constraints(leaf):
    extension = leaf.extensions.get_extension_for_class(x509.BasicConstraints)
    assert extension.critical
    assert not extension.value.ca
    assert extension.value.path_length is None


def test_leaf_key_usage(leaf):
    # ECDHE with ECDSA only needs digitalSignature (RFC 5480 3, RFC 8446 4.4.2.2).
    extension = leaf.extensions.get_extension_for_class(x509.KeyUsage)
    assert extension.critical
    assert extension.value.digital_signature
    assert not extension.value.key_cert_sign
    assert not extension.value.crl_sign
    assert not extension.value.key_agreement


def test_leaf_extended_key_usage(leaf):
    extension = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert set(extension.value) == {ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH}


def test_leaf_key_identifiers(leaf, root):
    subject = leaf.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    issuer = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    assert not subject.critical
    # RFC 5280 4.2.1.1: MUST NOT be critical.
    assert not issuer.critical
    assert subject.value == x509.SubjectKeyIdentifier.from_public_key(leaf.public_key())
    assert issuer.value.key_identifier == root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest


def test_leaf_validity(leaf):
    assert leaf.not_valid_after_utc - leaf.not_valid_before_utc == datetime.timedelta(days=30)


def test_leaf_serial_numbers_are_unique_and_valid(authority):
    key = ec.generate_private_key(ec.SECP384R1())
    serials = {x509.load_pem_x509_certificate(authority.sign(request(key), f"mail.{DOMAIN}")).serial_number for _ in range(4)}
    assert len(serials) == 4
    assert all(0 < serial < 2 ** 159 for serial in serials)


def test_leaf_uses_requested_key(authority):
    key = ec.generate_private_key(ec.SECP384R1())
    certificate = x509.load_pem_x509_certificate(authority.sign(request(key), f"mail.{DOMAIN}"))
    assert certificate.public_key().public_numbers() == key.public_key().public_numbers()


@pytest.mark.parametrize("key", [
    ec.generate_private_key(ec.SECP256R1()),
    ec.generate_private_key(ec.SECP521R1()),
    rsa.generate_private_key(65537, 3072),
    ed25519.Ed25519PrivateKey.generate(),
], ids=["p256", "p521", "rsa", "ed25519"])
def test_rejects_other_keys(authority, key):
    with pytest.raises(AuthorityError):
        authority.sign(request(key), f"mail.{DOMAIN}")


def test_rejects_invalid_request(authority):
    with pytest.raises(AuthorityError):
        authority.sign(b"-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n", f"mail.{DOMAIN}")


def test_rejects_forged_request(authority):
    signed = x509.load_pem_x509_csr(request(ec.generate_private_key(ec.SECP384R1()))).public_bytes(serialization.Encoding.DER)
    forged = bytearray(signed)
    forged[-1] ^= 0x01
    pem = b"-----BEGIN CERTIFICATE REQUEST-----\n" + base64.encodebytes(bytes(forged)) + b"-----END CERTIFICATE REQUEST-----\n"
    with pytest.raises(AuthorityError):
        authority.sign(pem, f"mail.{DOMAIN}")


def test_new_leaf_is_not_expiring(authority, leaf):
    assert not authority.openssl.expiring(leaf.public_bytes(serialization.Encoding.PEM))


def test_openssl_verifies_leaf_for_both_purposes(authority, leaf):
    pem = leaf.public_bytes(serialization.Encoding.PEM)
    assert authority.openssl.verify(pem, authority.certificate(), "sslserver")
    assert authority.openssl.verify(pem, authority.certificate(), "sslclient")


# Network

@pytest.mark.parametrize("name", ["mail", "mail-relay", "a", "x1"])
def test_network_accepts_member_names(network, name):
    assert network.member(network.fqdn(name)) == name
    assert network.member(f"{name}.{DOMAIN}.") == name


@pytest.mark.parametrize("fqdn", [f"Mail.{DOMAIN}", f"a.b.{DOMAIN}", "mail.example.com", DOMAIN, f"-mail.{DOMAIN}", f"mail-.{DOMAIN}", f"mail_x.{DOMAIN}", ""])
def test_network_rejects_other_names(network, fqdn):
    with pytest.raises(AuthorityError):
        network.member(fqdn)
