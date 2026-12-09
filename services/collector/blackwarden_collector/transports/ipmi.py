"""Read-only IPMI / RMCP+ UDP assessment probe (zero brute-force, zero credential guessing).

Performs two safe, RFC/IPMI-v2.0-compliant read-only checks on UDP port 623:
1. IPMI Get Channel Authentication Capabilities (NetFn 0x06, Cmd 0x38) to determine
   whether IPMI-over-LAN responds, whether IPMI v1.5 / v2.0 is advertised, and whether
   anonymous/null-user authentication is enabled.
2. RMCP+ Open Session Request (Payload Type 0x10) proposing Cipher Suite 0
   (Auth=None, Integrity=None, Confidentiality=None) to detect CVE-2013-4786 / Cipher 0
   exposure without authenticating or cracking hashes.
"""

from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass

from blackwarden_core.posture import IpmiPosture

RMCP_VERSION_1_0 = 0x06
RMCP_CLASS_IPMI = 0x07
RMCP_PAYLOAD_IPMI = 0x00
RMCP_PAYLOAD_OPEN_SESSION_REQ = 0x10
RMCP_PAYLOAD_OPEN_SESSION_RESP = 0x11


def _ipmi_checksum(data: bytes) -> int:
    return (-sum(data)) & 0xFF


def build_get_channel_auth_capabilities_packet() -> bytes:
    """Construct an IPMI v1.5-wrapped Get Channel Authentication Capabilities request."""
    # RMCP Header: version=0x06, reserved=0x00, seq=0xff, class=0x07 (IPMI)
    rmcp = bytes([RMCP_VERSION_1_0, 0x00, 0xFF, RMCP_CLASS_IPMI])
    # IPMI v1.5 Session Header: auth_type=0 (None), seq=0, session_id=0, msg_len=9
    session_hdr = struct.pack("<BIIB", 0x00, 0, 0, 9)
    # IPMI Message: rsAddr=0x20, netFn/rsLUN=0x18 (App=0x06<<2), chk1,
    #               rqAddr=0x81, rqSeq/rqLUN=0x04, cmd=0x38, channel=0x8e (v2.0+current),
    #               priv=0x04 (Admin query), chk2
    part1 = bytes([0x20, 0x18])
    chk1 = _ipmi_checksum(part1)
    part2 = bytes([0x81, 0x04, 0x38, 0x8E, 0x04])
    chk2 = _ipmi_checksum(part2)
    return rmcp + session_hdr + part1 + bytes([chk1]) + part2 + bytes([chk2])


def build_rmcp_plus_cipher_zero_open_session_request(tag: int = 0x01) -> bytes:
    """Construct an RMCP+ Open Session Request proposing Cipher Suite 0 (None/None/None)."""
    rmcp = bytes([RMCP_VERSION_1_0, 0x00, 0xFF, RMCP_CLASS_IPMI])
    # RMCP+ Session Header: auth_type=0x06 (RMCP+), payload_type=0x10,
    # session_id=0, session_seq=0, payload_len=32
    session_hdr = struct.pack("<BBIIH", 0x06, RMCP_PAYLOAD_OPEN_SESSION_REQ, 0, 0, 32)
    # Open Session Request body (32 bytes):
    # tag (1), max_priv=0x00 (highest), reserved (2), console_session_id (4)
    # Auth payload (8 bytes): type=0x00, res(2), len=0x08, algo=0x00 (RAKP-none), res(3)
    # Integrity payload (8 bytes): type=0x01, res(2), len=0x08, algo=0x00 (None), res(3)
    # Confidentiality payload (8 bytes): type=0x02, res(2), len=0x08, algo=0x00 (None), res(3)
    body = (
        struct.pack("<BBHI", tag, 0x00, 0x0000, 0x11223344)
        + struct.pack("<BHBB3s", 0x00, 0, 0x08, 0x00, b"\x00\x00\x00")
        + struct.pack("<BHBB3s", 0x01, 0, 0x08, 0x00, b"\x00\x00\x00")
        + struct.pack("<BHBB3s", 0x02, 0, 0x08, 0x00, b"\x00\x00\x00")
    )
    return rmcp + session_hdr + body


@dataclass(frozen=True, slots=True)
class IpmiProbeResult:
    """Structured result of passive/read-only IPMI UDP probes."""

    responded: bool
    ipmi_v15_supported: bool | None = None
    ipmi_v20_supported: bool | None = None
    anonymous_login_enabled: bool | None = None
    cipher_suite_zero_enabled: bool | None = None
    rakp_hash_disclosure_risk: bool | None = None


class _SingleDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self._future = future

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self._future.done():
            self._future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self._future.done():
            self._future.set_exception(exc)


async def _udp_exchange(host: str, port: int, payload: bytes, timeout: float) -> bytes | None:
    loop = asyncio.get_running_loop()
    future: asyncio.Future[bytes] = loop.create_future()
    transport, _protocol = await loop.create_datagram_endpoint(
        lambda: _SingleDatagramProtocol(future),
        remote_addr=(host, port),
    )
    try:
        transport.sendto(payload)
        return await asyncio.wait_for(future, timeout=timeout)
    except (TimeoutError, OSError):
        return None
    finally:
        transport.close()


class IpmiProbeTransport:
    """Read-only UDP IPMI / RMCP+ security probe."""

    def __init__(self, *, timeout_seconds: float = 2.0) -> None:
        self._timeout = timeout_seconds

    async def probe(self, *, host_ip: str, port: int = 623) -> IpmiProbeResult:
        """Probe IPMI auth capabilities and Cipher Suite 0 acceptance on UDP port."""
        cap_resp = await _udp_exchange(
            host_ip, port, build_get_channel_auth_capabilities_packet(), self._timeout
        )
        if cap_resp is None or len(cap_resp) < 28:
            return IpmiProbeResult(responded=False)

        # Parse Get Channel Auth Capabilities response payload:
        # RMCP(4) + Session(10) + IPMI header(6) + completion_code(1) + channel(1)
        # + auth_type_support(1) + auth_status(1) + extended_caps(1)
        completion_code = cap_resp[20]
        if completion_code != 0x00:
            return IpmiProbeResult(responded=True)

        auth_type_support = cap_resp[22]
        auth_status = cap_resp[23]
        extended_caps = cap_resp[24]

        ipmi_v20_supported = bool(auth_type_support & 0x80) and bool(extended_caps & 0x02)
        ipmi_v15_supported = bool(extended_caps & 0x01) or bool(auth_type_support & 0x17)
        anonymous_login_enabled = bool(auth_status & 0x01)

        cipher_zero_enabled: bool | None = None
        if ipmi_v20_supported:
            c0_resp = await _udp_exchange(
                host_ip,
                port,
                build_rmcp_plus_cipher_zero_open_session_request(),
                self._timeout,
            )
            if c0_resp is not None and len(c0_resp) >= 18:
                payload_type = c0_resp[5] & 0x3F
                status_code = c0_resp[17]
                if payload_type == RMCP_PAYLOAD_OPEN_SESSION_RESP:
                    cipher_zero_enabled = status_code == 0x00

        # Non-intrusive indicator: RMCP+ enabled + (Cipher 0 or anonymous login or IPMI v1.5)
        # flags elevated RAKP/IPMI exposure without extracting any user password hashes.
        rakp_risk = bool(ipmi_v20_supported and (cipher_zero_enabled or anonymous_login_enabled))

        return IpmiProbeResult(
            responded=True,
            ipmi_v15_supported=ipmi_v15_supported,
            ipmi_v20_supported=ipmi_v20_supported,
            anonymous_login_enabled=anonymous_login_enabled,
            cipher_suite_zero_enabled=cipher_zero_enabled,
            rakp_hash_disclosure_risk=rakp_risk,
        )

    @staticmethod
    def to_posture(result: IpmiProbeResult) -> IpmiPosture:
        """Convert UDP IPMI probe result into canonical `IpmiPosture`."""
        return IpmiPosture(
            ipmi_over_lan_enabled=result.responded,
            ipmi_v15_enabled=result.ipmi_v15_supported,
            cipher_suite_zero_enabled=result.cipher_suite_zero_enabled,
            rakp_hash_disclosure_vulnerable=result.rakp_hash_disclosure_risk,
            anonymous_login_enabled=result.anonymous_login_enabled,
        )
