"""SSRF prevention, DNS resolution validation, and authorized CIDR allowlisting."""

from __future__ import annotations

import socket
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network

IPAddress = IPv4Address | IPv6Address
IPNetwork = IPv4Network | IPv6Network

# Always blocked regardless of allowlist to prevent cloud metadata / link-local SSRF.
_ALWAYS_BLOCKED_NETWORKS: tuple[IPNetwork, ...] = (
    ip_network("169.254.0.0/16"),  # IPv4 link-local & AWS/GCP/Azure metadata (169.254.169.254)
    ip_network("fe80::/10"),  # IPv6 link-local
    ip_network("fd00:ec2::254/128"),  # AWS IMDSv2 IPv6
    ip_network("0.0.0.0/8"),  # Unspecified / current network
    ip_network("::/128"),  # IPv6 unspecified
    ip_network("224.0.0.0/4"),  # IPv4 multicast
    ip_network("ff00::/8"),  # IPv6 multicast
)

_LOOPBACK_NETWORKS: tuple[IPNetwork, ...] = (
    ip_network("127.0.0.0/8"),
    ip_network("::1/128"),
)


class TargetNotAuthorizedError(PermissionError):
    """Raised when a target IP or resolved hostname violates SSRF/CIDR allowlist rules."""


class TargetAllowlistGuard:
    """Enforces explicit OOB target CIDR allowlists and blocks SSRF destinations."""

    def __init__(
        self,
        allowlisted_cidrs: list[str],
        *,
        allow_loopback_for_lab: bool = False,
    ) -> None:
        if not allowlisted_cidrs:
            raise ValueError("At least one allowlisted CIDR or IP must be configured")
        self._networks: list[IPNetwork] = [
            ip_network(entry.strip(), strict=False) for entry in allowlisted_cidrs
        ]
        self._allow_loopback_for_lab = allow_loopback_for_lab

    def validate_ip(self, addr: IPAddress) -> IPAddress:
        """Validate a single IP against mandatory SSRF blocks and explicit allowlist."""
        for blocked in _ALWAYS_BLOCKED_NETWORKS:
            if addr.version == blocked.version and addr in blocked:
                raise TargetNotAuthorizedError(
                    f"Target IP {addr} is in a mandatory SSRF-blocked range ({blocked})"
                )

        if not self._allow_loopback_for_lab:
            for loopback in _LOOPBACK_NETWORKS:
                if addr.version == loopback.version and addr in loopback:
                    raise TargetNotAuthorizedError(
                        f"Loopback target {addr} is blocked outside explicit lab mode"
                    )

        for allowed in self._networks:
            if addr.version == allowed.version and addr in allowed:
                return addr

        raise TargetNotAuthorizedError(
            f"Target IP {addr} is not within any authorized OOB allowlist CIDR"
        )

    def resolve_and_validate(self, management_address: str) -> str:
        """Resolve hostname (if needed) and verify EVERY returned IP is allowlisted.

        Returning the validated IP string prevents DNS rebinding between check and use.
        """
        raw = management_address.strip()
        if not raw or "://" in raw or "/" in raw or "@" in raw or " " in raw:
            raise TargetNotAuthorizedError(
                f"Invalid management address format: {management_address!r}"
            )

        try:
            direct_ip = ip_address(raw)
        except ValueError:
            direct_ip = None

        if direct_ip is not None:
            return str(self.validate_ip(direct_ip))

        try:
            infos = socket.getaddrinfo(raw, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise TargetNotAuthorizedError(
                f"DNS resolution failed for management address {raw!r}"
            ) from exc

        if not infos:
            raise TargetNotAuthorizedError(f"No IP addresses resolved for {raw!r}")

        validated_ips: list[str] = []
        for info in infos:
            sockaddr = info[4]
            resolved_ip = ip_address(str(sockaddr[0]))
            validated_ips.append(str(self.validate_ip(resolved_ip)))

        return validated_ips[0]
