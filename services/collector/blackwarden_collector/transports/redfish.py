"""Read-only DMTF Redfish transport with guaranteed session teardown.

Security invariants:
- Never follows cross-host redirects (`follow_redirects=False`).
- Strictly read-only: only executes HTTP GET on Redfish resource paths, plus
  session lifecycle POST/DELETE strictly on `/redfish/v1/SessionService/Sessions`.
- Always tears down any opened Redfish session in a `finally` block so fragile
  embedded BMCs never experience session-table exhaustion.
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass, field
from typing import Any

import httpx

from blackwarden_collector.config import BmcCredential


class ReadOnlyGuardError(RuntimeError):
    """Raised if code ever attempts a non-read-only Redfish operation."""


@dataclass
class RawRedfishCollection:
    """Raw JSON documents retrieved from a single read-only Redfish assessment."""

    service_root: dict[str, Any] = field(default_factory=dict)
    manager: dict[str, Any] = field(default_factory=dict)
    network_protocol: dict[str, Any] = field(default_factory=dict)
    ethernet_interfaces: list[dict[str, Any]] = field(default_factory=list)
    host_interfaces: list[dict[str, Any]] = field(default_factory=list)
    virtual_media: list[dict[str, Any]] = field(default_factory=list)
    log_services: list[dict[str, Any]] = field(default_factory=list)
    account_service: dict[str, Any] = field(default_factory=dict)
    accounts: list[dict[str, Any]] = field(default_factory=list)
    session_service: dict[str, Any] = field(default_factory=dict)
    system: dict[str, Any] = field(default_factory=dict)
    secure_boot: dict[str, Any] = field(default_factory=dict)
    oem_security: dict[str, Any] = field(default_factory=dict)
    hsts_header_present: bool = False
    authenticated_username: str | None = None
    session_properly_closed: bool = True
    warnings: list[str] = field(default_factory=list)


class RedfishTransport:
    """Async, session-safe, strictly read-only DMTF Redfish client."""

    def __init__(self, *, timeout_seconds: float = 8.0) -> None:
        self._timeout = httpx.Timeout(timeout_seconds)

    @staticmethod
    def _validate_resource_path(path: str) -> str:
        if not path.startswith("/redfish/"):
            raise ReadOnlyGuardError(f"Refusing non-Redfish URI path: {path!r}")
        if "://" in path or ".." in path:
            raise ReadOnlyGuardError(f"Refusing suspicious URI path: {path!r}")
        return path

    async def _safe_get(
        self,
        client: httpx.AsyncClient,
        path: str,
        headers: dict[str, str],
        warnings: list[str],
    ) -> tuple[dict[str, Any] | None, httpx.Headers | None]:
        safe_path = self._validate_resource_path(path)
        try:
            resp = await client.get(safe_path, headers=headers)
        except httpx.HTTPError as exc:
            warnings.append(f"Redfish GET {safe_path} failed: {type(exc).__name__}")
            return None, None

        if resp.status_code == 200:
            try:
                data = resp.json()
            except ValueError:
                warnings.append(f"Redfish GET {safe_path} returned non-JSON payload")
                return None, resp.headers
            if isinstance(data, dict):
                return data, resp.headers
            return None, resp.headers

        if resp.status_code in (401, 403, 404, 405, 501):
            warnings.append(f"Redfish GET {safe_path} returned HTTP {resp.status_code}")
            return None, resp.headers

        warnings.append(f"Redfish GET {safe_path} unexpected HTTP {resp.status_code}")
        return None, resp.headers

    async def _collect_members(
        self,
        client: httpx.AsyncClient,
        collection_path: str | None,
        headers: dict[str, str],
        warnings: list[str],
        *,
        limit: int = 32,
    ) -> list[dict[str, Any]]:
        if not collection_path:
            return []
        coll, _ = await self._safe_get(client, collection_path, headers, warnings)
        if not coll:
            return []
        members = coll.get("Members", [])
        if not isinstance(members, list):
            return []
        results: list[dict[str, Any]] = []
        for entry in members[:limit]:
            if isinstance(entry, dict) and isinstance(entry.get("@odata.id"), str):
                item, _ = await self._safe_get(client, entry["@odata.id"], headers, warnings)
                if item is not None:
                    results.append(item)
        return results

    async def collect(
        self,
        *,
        host_ip: str,
        port: int,
        ssl_context: ssl.SSLContext,
        credential: BmcCredential | None = None,
        server_hostname: str | None = None,
    ) -> RawRedfishCollection:
        """Run a complete read-only Redfish telemetry sweep and close any opened session."""
        base_url = f"https://{host_ip}:{port}"
        result = RawRedfishCollection(
            authenticated_username=credential.username if credential else None
        )
        headers: dict[str, str] = {"Accept": "application/json"}
        if server_hostname and server_hostname != host_ip:
            headers["Host"] = f"{server_hostname}:{port}"

        session_location: str | None = None

        async with httpx.AsyncClient(
            base_url=base_url,
            verify=ssl_context,
            timeout=self._timeout,
            follow_redirects=False,
        ) as client:
            # 1. ServiceRoot (unauthenticated per DMTF Redfish spec)
            root, root_headers = await self._safe_get(
                client, "/redfish/v1", headers, result.warnings
            )
            if root is None:
                return result
            result.service_root = root
            if root_headers and "strict-transport-security" in root_headers:
                result.hsts_header_present = True

            # 2. Authenticate via Redfish SessionService (preferred over Basic Auth)
            try:
                if credential is not None:
                    session_uri = "/redfish/v1/SessionService/Sessions"
                    try:
                        auth_resp = await client.post(
                            session_uri,
                            json={
                                "UserName": credential.username,
                                "Password": credential.password,
                            },
                            headers=headers,
                        )
                        if auth_resp.status_code in (200, 201):
                            token = auth_resp.headers.get("X-Auth-Token")
                            if token:
                                headers["X-Auth-Token"] = token
                            loc = auth_resp.headers.get("Location")
                            if not loc:
                                body = auth_resp.json()
                                if isinstance(body, dict) and isinstance(
                                    body.get("@odata.id"), str
                                ):
                                    loc = body["@odata.id"]
                            if loc and loc.startswith("/redfish/"):
                                session_location = loc
                        else:
                            result.warnings.append(
                                f"Redfish Session login returned HTTP {auth_resp.status_code}"
                            )
                    except httpx.HTTPError as exc:
                        result.warnings.append(
                            f"Redfish Session login failed: {type(exc).__name__}"
                        )

                # 3. AccountService & local accounts
                acct_svc_ref = _odata_id(root.get("AccountService")) or "/redfish/v1/AccountService"
                acct_svc, _ = await self._safe_get(client, acct_svc_ref, headers, result.warnings)
                if acct_svc:
                    result.account_service = acct_svc
                    result.accounts = await self._collect_members(
                        client,
                        _odata_id(acct_svc.get("Accounts")),
                        headers,
                        result.warnings,
                    )

                # 4. SessionService
                sess_svc_ref = _odata_id(root.get("SessionService")) or "/redfish/v1/SessionService"
                sess_svc, _ = await self._safe_get(client, sess_svc_ref, headers, result.warnings)
                if sess_svc:
                    result.session_service = sess_svc

                # 5. Primary Manager + sub-resources
                managers = await self._collect_members(
                    client,
                    _odata_id(root.get("Managers")) or "/redfish/v1/Managers",
                    headers,
                    result.warnings,
                    limit=2,
                )
                if managers:
                    mgr = managers[0]
                    result.manager = mgr

                    net_proto_ref = _odata_id(mgr.get("NetworkProtocol"))
                    if net_proto_ref:
                        net_proto, _ = await self._safe_get(
                            client, net_proto_ref, headers, result.warnings
                        )
                        if net_proto:
                            result.network_protocol = net_proto

                    result.ethernet_interfaces = await self._collect_members(
                        client,
                        _odata_id(mgr.get("EthernetInterfaces")),
                        headers,
                        result.warnings,
                        limit=8,
                    )
                    result.host_interfaces = await self._collect_members(
                        client,
                        _odata_id(mgr.get("HostInterfaces")),
                        headers,
                        result.warnings,
                        limit=4,
                    )
                    result.virtual_media = await self._collect_members(
                        client,
                        _odata_id(mgr.get("VirtualMedia")),
                        headers,
                        result.warnings,
                        limit=8,
                    )
                    result.log_services = await self._collect_members(
                        client,
                        _odata_id(mgr.get("LogServices")),
                        headers,
                        result.warnings,
                        limit=4,
                    )

                    # Optional vendor OEM security endpoints advertised via Manager.Oem
                    oem_block = mgr.get("Oem")
                    if isinstance(oem_block, dict):
                        await self._collect_oem_links(
                            client, oem_block, headers, result.oem_security, result.warnings
                        )

                # 6. Primary System + SecureBoot
                systems = await self._collect_members(
                    client,
                    _odata_id(root.get("Systems")) or "/redfish/v1/Systems",
                    headers,
                    result.warnings,
                    limit=1,
                )
                if systems:
                    sys_obj = systems[0]
                    result.system = sys_obj
                    sb_ref = _odata_id(sys_obj.get("SecureBoot"))
                    if sb_ref:
                        sb, _ = await self._safe_get(client, sb_ref, headers, result.warnings)
                        if sb:
                            result.secure_boot = sb
            finally:
                # Guaranteed Redfish session cleanup to prevent BMC session exhaustion.
                if session_location is not None:
                    try:
                        del_resp = await client.delete(
                            self._validate_resource_path(session_location),
                            headers=headers,
                        )
                        result.session_properly_closed = del_resp.status_code in (200, 202, 204)
                    except httpx.HTTPError:
                        result.session_properly_closed = False
                        result.warnings.append(
                            f"Failed to cleanly close Redfish session {session_location}"
                        )

        return result

    async def _collect_oem_links(
        self,
        client: httpx.AsyncClient,
        oem_block: dict[str, Any],
        headers: dict[str, str],
        target_dict: dict[str, Any],
        warnings: list[str],
    ) -> None:
        """Follow known read-only OEM security sub-links (HPE SecurityService, Dell Attributes)."""
        for vendor_key, vendor_payload in oem_block.items():
            if not isinstance(vendor_payload, dict):
                continue
            links = vendor_payload.get("Links")
            if not isinstance(links, dict):
                continue
            for link_name, link_obj in links.items():
                if link_name in (
                    "SecurityService",
                    "DellAttributes",
                    "IPAccessControl",
                    "Syslog",
                    "LenovoSecurity",
                    "CiscoSecurity",
                    "NvidiaSecurity",
                    "BlueFieldSecurity",
                    "HuaweiSecurity",
                    "IbmSecurity",
                    "SeagateSecurity",
                ):
                    ref = _odata_id(link_obj)
                    if ref:
                        doc, _ = await self._safe_get(client, ref, headers, warnings)
                        if doc:
                            target_dict[f"{vendor_key}.{link_name}"] = doc


def _odata_id(obj: Any) -> str | None:
    if isinstance(obj, dict):
        val = obj.get("@odata.id")
        if isinstance(val, str) and val.startswith("/redfish/"):
            return val
    return None
