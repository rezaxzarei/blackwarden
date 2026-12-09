"""Ephemeral in-memory X.509 certificate generator for the local Mock BMC Lab and tests.

Never commits static keys or certificates to the repository.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


@dataclass(frozen=True, slots=True)
class EphemeralCertBundle:
    """In-memory CA and leaf certificate bundle with computed leaf SHA-256 fingerprint."""

    ca_cert_pem: str
    leaf_cert_pem: str
    leaf_key_pem: str
    leaf_fingerprint_sha256: str


def _san_for_name(common_name: str) -> x509.SubjectAlternativeName:
    try:
        ip_obj = ip_address(common_name)
    except ValueError:
        return x509.SubjectAlternativeName([x509.DNSName(common_name)])
    return x509.SubjectAlternativeName([x509.IPAddress(ip_obj)])


def generate_ephemeral_ca_and_leaf(
    *,
    common_name: str = "127.0.0.1",
    valid_days: int = 30,
) -> EphemeralCertBundle:
    """Generate a fresh corporate-style Root CA and CA-signed leaf cert for Mock BMCs."""
    now = datetime.now(UTC)

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Blackwarden-Mock-CA")])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ca_ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .add_extension(_san_for_name(common_name), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)
    return EphemeralCertBundle(
        ca_cert_pem=ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8"),
        leaf_cert_pem=leaf_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8"),
        leaf_key_pem=leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ).decode("utf-8"),
        leaf_fingerprint_sha256=hashlib.sha256(leaf_der).hexdigest(),
    )


def generate_ephemeral_self_signed(
    *,
    common_name: str = "127.0.0.1",
    valid_days: int = 30,
) -> EphemeralCertBundle:
    """Generate a factory-style self-signed BMC certificate for TOFU leaf-pinning tests."""
    now = datetime.now(UTC)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_san_for_name(common_name), critical=False)
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    return EphemeralCertBundle(
        ca_cert_pem=pem,
        leaf_cert_pem=pem,
        leaf_key_pem=key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ).decode("utf-8"),
        leaf_fingerprint_sha256=hashlib.sha256(der).hexdigest(),
    )
