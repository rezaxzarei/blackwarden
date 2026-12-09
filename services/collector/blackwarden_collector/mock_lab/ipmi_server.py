"""Async UDP RMCP / RMCP+ Mock IPMI responder bound to `127.0.0.1:0`."""

from __future__ import annotations

import asyncio
import struct

from blackwarden_collector.transports.ipmi import (
    RMCP_CLASS_IPMI,
    RMCP_PAYLOAD_OPEN_SESSION_REQ,
    RMCP_PAYLOAD_OPEN_SESSION_RESP,
    RMCP_VERSION_1_0,
)


class _MockIpmiProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        *,
        cipher_suite_zero_enabled: bool,
        anonymous_login_enabled: bool,
        ipmi_v15_enabled: bool,
    ) -> None:
        self._cipher_zero = cipher_suite_zero_enabled
        self._anonymous = anonymous_login_enabled
        self._ipmi_v15 = ipmi_v15_enabled
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.DatagramTransport)
        self._transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self._transport is None or len(data) < 12:
            return
        if data[0] != RMCP_VERSION_1_0 or data[3] != RMCP_CLASS_IPMI:
            return

        auth_type = data[4]

        # 1. IPMI v1.5 Get Channel Authentication Capabilities (Cmd 0x38)
        if auth_type == 0x00 and len(data) >= 21 and data[19] == 0x38:
            rmcp = bytes([RMCP_VERSION_1_0, 0x00, 0xFF, RMCP_CLASS_IPMI])
            sess_hdr = struct.pack("<BIIB", 0x00, 0, 0, 16)
            ipmi_hdr = bytes([0x81, 0x1C, 0x63, 0x20, 0x04, 0x38])
            auth_support = 0x80 | (0x14 if self._ipmi_v15 else 0x00)
            auth_status = 0x01 if self._anonymous else 0x00
            ext_caps = 0x02 | (0x01 if self._ipmi_v15 else 0x00)
            payload = bytes([0x00, 0x01, auth_support, auth_status, ext_caps, 0, 0, 0, 0, 0])
            self._transport.sendto(rmcp + sess_hdr + ipmi_hdr + payload, addr)
            return

        # 2. RMCP+ Open Session Request (Payload Type 0x10)
        if (
            auth_type == 0x06
            and len(data) >= 48
            and (data[5] & 0x3F) == RMCP_PAYLOAD_OPEN_SESSION_REQ
        ):
            tag = data[16]
            requested_auth_algo = data[28]
            requested_int_algo = data[36]
            requested_conf_algo = data[44]
            is_cipher_zero = (
                requested_auth_algo == 0x00
                and requested_int_algo == 0x00
                and requested_conf_algo == 0x00
            )
            # 0x00 = No errors (accepted), 0x09 = Invalid authentication algorithm (rejected)
            status_code = 0x00 if (is_cipher_zero and self._cipher_zero) else 0x09
            rmcp = bytes([RMCP_VERSION_1_0, 0x00, 0xFF, RMCP_CLASS_IPMI])
            sess_hdr = struct.pack("<BBIIH", 0x06, RMCP_PAYLOAD_OPEN_SESSION_RESP, 0, 0, 8)
            body = struct.pack("<BBHI", tag, status_code, 0x0000, 0x11223344)
            self._transport.sendto(rmcp + sess_hdr + body, addr)


class MockIpmiServer:
    """Manages an async UDP RMCP/RMCP+ Mock IPMI server bound to a free localhost port."""

    def __init__(
        self,
        *,
        cipher_suite_zero_enabled: bool = False,
        anonymous_login_enabled: bool = False,
        ipmi_v15_enabled: bool = True,
    ) -> None:
        self._cipher_zero = cipher_suite_zero_enabled
        self._anonymous = anonymous_login_enabled
        self._ipmi_v15 = ipmi_v15_enabled
        self._transport: asyncio.DatagramTransport | None = None
        self._port: int = 0

    @property
    def port(self) -> int:
        return self._port

    async def start(self) -> int:
        loop = asyncio.get_running_loop()
        transport, _protocol = await loop.create_datagram_endpoint(
            lambda: _MockIpmiProtocol(
                cipher_suite_zero_enabled=self._cipher_zero,
                anonymous_login_enabled=self._anonymous,
                ipmi_v15_enabled=self._ipmi_v15,
            ),
            local_addr=("127.0.0.1", 0),
        )
        assert isinstance(transport, asyncio.DatagramTransport)
        self._transport = transport
        sockname = transport.get_extra_info("sockname")
        self._port = int(sockname[1])
        return self._port

    def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None
