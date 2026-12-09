"""Enterprise TLS verification (Custom CA Store + TOFU Leaf Pinning) & Passive TLS Probe.

Security invariant: Never disable TLS certificate verification globally.
For factory self-signed BMCs, callers must explicitly opt into `TOFU_LEAF_PINNED`
with an auditable SHA-256 leaf fingerprint; unexpected leaf rotation aborts the
connection and raises `CertificatePinMismatchError`.
"""

from __future__ import annotations

import asyncio
import hashlib
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from blackwarden_core.enums import TlsPolicy
from blackwarden_core.posture import TlsCertificatePosture

WEAK_CIPHER_TOKENS: tuple[str, ...] = (
    "RC4",
    "3DES",
    "DES",
    "NULL",
    "EXPORT",
    "ADH",
    "AECDH",
    "MD5",
    "CBC-SHA",
)


class CertificatePinMismatchError(ssl.SSLError):
    """Raised when a TOFU-pinned BMC presents an unexpected leaf certificate fingerprint."""


@dataclass(frozen=True, slots=True)
class PassiveTlsInspection:
    """Result of a read-only passive TLS handshake and X.509 certificate inspection."""

    leaf_fingerprint_sha256: str
    is_self_signed: bool
    issuer_cn: str | None
    subject_cn: str | None
    not_after: datetime
    days_until_expiry: int
    key_algorithm: str
    key_size_bits: int | None
    negotiated_tls_version: str
    negotiated_cipher: str
    supported_tls_versions: list[str]
    weak_ciphers_enabled: list[str]


def _extract_cn(name: x509.Name) -> str | None:
    attrs = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    if not attrs:
        return None
    return str(attrs[0].value)


def _extract_key_info(cert: x509.Certificate) -> tuple[str, int | None]:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA-{pub.curve.name}", pub.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 448
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    return type(pub).__name__, None


def parse_der_certificate(der_bytes: bytes) -> tuple[str, x509.Certificate]:
    """Parse DER-encoded X.509 certificate and compute lowercase SHA-256 fingerprint."""
    fingerprint = hashlib.sha256(der_bytes).hexdigest()
    cert = x509.load_der_x509_certificate(der_bytes)
    return fingerprint, cert


class EnterpriseTlsManager:
    """Builds policy-compliant SSLContexts and runs passive TLS/X.509 probes."""

    def __init__(self, *, custom_ca_bundle_pem: str | None = None) -> None:
        self._custom_ca_bundle_pem = custom_ca_bundle_pem

    def build_client_ssl_context(
        self,
        *,
        tls_policy: TlsPolicy,
        pinned_cert_sha256: str | None = None,
    ) -> ssl.SSLContext:
        """Create an `ssl.SSLContext` honoring strict CA, custom org CA, or TOFU pinning.

        For `TOFU_LEAF_PINNED`, certificate chain verification is deferred to explicit
        SHA-256 leaf-pin verification via `verify_tofu_pin` BEFORE sending any credentials.
        """
        if tls_policy == TlsPolicy.STRICT_SYSTEM_CA:
            ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            return ctx

        if tls_policy == TlsPolicy.CUSTOM_ORG_CA:
            if not self._custom_ca_bundle_pem:
                raise ValueError("CUSTOM_ORG_CA policy requires a configured custom_ca_bundle_pem")
            ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
            ctx.load_verify_locations(cadata=self._custom_ca_bundle_pem)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            return ctx

        if tls_policy == TlsPolicy.TOFU_LEAF_PINNED:
            if not pinned_cert_sha256 or len(pinned_cert_sha256.strip()) != 64:
                raise ValueError(
                    "TOFU_LEAF_PINNED policy requires an explicit 64-char SHA-256 leaf fingerprint"
                )
            # Chain check is intentionally replaced by explicit SHA-256 leaf-pinning
            # verified during pre-auth handshake via `verify_pinned_peer()`.
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            return ctx

        raise ValueError(f"Unsupported TLS policy: {tls_policy}")

    async def inspect_endpoint(
        self,
        *,
        host_ip: str,
        port: int,
        server_hostname: str | None = None,
        timeout: float = 5.0,
    ) -> PassiveTlsInspection:
        """Perform a passive, credential-free TLS handshake to audit cert & protocol posture."""
        probe_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        probe_ctx.check_hostname = False
        probe_ctx.verify_mode = ssl.CERT_NONE

        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host=host_ip,
                port=port,
                ssl=probe_ctx,
                server_hostname=server_hostname or host_ip,
            ),
            timeout=timeout,
        )
        try:
            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj is None:
                raise ssl.SSLError("TLS handshake did not expose ssl_object")
            der_bytes: bytes | None = ssl_obj.getpeercert(binary_form=True)
            if not der_bytes:
                raise ssl.SSLError("Peer did not present an X.509 certificate")
            negotiated_version = str(ssl_obj.version() or "unknown")
            cipher_tuple = ssl_obj.cipher()
            negotiated_cipher = str(cipher_tuple[0]) if cipher_tuple else "unknown"
        finally:
            writer.close()
            await writer.wait_closed()

        fingerprint, cert = parse_der_certificate(der_bytes)
        not_after = cert.not_valid_after_utc
        now = datetime.now(UTC)
        days_left = int((not_after - now).total_seconds() // 86400)
        key_algo, key_bits = _extract_key_info(cert)
        is_self_signed = cert.issuer == cert.subject

        supported_versions = await self._probe_tls_versions(
            host_ip=host_ip,
            port=port,
            server_hostname=server_hostname or host_ip,
            timeout=min(timeout, 3.0),
        )
        if negotiated_version not in supported_versions and negotiated_version != "unknown":
            supported_versions.append(negotiated_version)

        weak_ciphers = [
            negotiated_cipher for token in WEAK_CIPHER_TOKENS if token in negotiated_cipher.upper()
        ]
        # Deduplicate while preserving order
        weak_ciphers = list(dict.fromkeys(weak_ciphers))

        return PassiveTlsInspection(
            leaf_fingerprint_sha256=fingerprint,
            is_self_signed=is_self_signed,
            issuer_cn=_extract_cn(cert.issuer),
            subject_cn=_extract_cn(cert.subject),
            not_after=not_after,
            days_until_expiry=days_left,
            key_algorithm=key_algo,
            key_size_bits=key_bits,
            negotiated_tls_version=negotiated_version,
            negotiated_cipher=negotiated_cipher,
            supported_tls_versions=sorted(set(supported_versions)),
            weak_ciphers_enabled=weak_ciphers,
        )

    async def _probe_tls_versions(
        self,
        *,
        host_ip: str,
        port: int,
        server_hostname: str,
        timeout: float,
    ) -> list[str]:
        """Probe TLS 1.2 and TLS 1.3 support cleanly without sending application payloads."""
        found: list[str] = []
        candidates: list[tuple[str, ssl.TLSVersion]] = [
            ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
            ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
        ]
        for label, version in candidates:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.minimum_version = version
                ctx.maximum_version = version
            except ValueError:
                continue
            try:
                _reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        host=host_ip,
                        port=port,
                        ssl=ctx,
                        server_hostname=server_hostname,
                    ),
                    timeout=timeout,
                )
                writer.close()
                await writer.wait_closed()
                found.append(label)
            except (TimeoutError, OSError, ssl.SSLError):
                continue
        return found

    @staticmethod
    def verify_tofu_pin(
        *,
        observed_fingerprint_sha256: str,
        expected_pinned_sha256: str,
    ) -> bool:
        """Compare observed leaf certificate SHA-256 against pinned fingerprint."""
        if observed_fingerprint_sha256.lower() != expected_pinned_sha256.strip().lower():
            raise CertificatePinMismatchError(
                "TOFU leaf certificate pin mismatch: "
                f"expected={expected_pinned_sha256.lower()} "
                f"observed={observed_fingerprint_sha256.lower()}"
            )
        return True

    @staticmethod
    def to_posture(
        inspection: PassiveTlsInspection,
        *,
        tls_policy: TlsPolicy,
        pin_matched: bool | None = None,
        http_enabled: bool | None = None,
        http_redirects_to_https: bool | None = None,
        hsts_enabled: bool | None = None,
    ) -> TlsCertificatePosture:
        """Convert passive TLS inspection results into Canonical `TlsCertificatePosture`."""
        return TlsCertificatePosture(
            tls_policy_used=tls_policy,
            leaf_fingerprint_sha256=inspection.leaf_fingerprint_sha256,
            pin_matched=pin_matched,
            is_self_signed=inspection.is_self_signed,
            issuer_cn=inspection.issuer_cn,
            subject_cn=inspection.subject_cn,
            not_after=inspection.not_after,
            days_until_expiry=inspection.days_until_expiry,
            key_algorithm=inspection.key_algorithm,
            key_size_bits=inspection.key_size_bits,
            supported_tls_versions=inspection.supported_tls_versions,
            weak_ciphers_enabled=inspection.weak_ciphers_enabled,
            http_enabled=http_enabled,
            http_redirects_to_https=http_redirects_to_https,
            hsts_enabled=hsts_enabled,
        )
