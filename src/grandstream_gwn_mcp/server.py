#!/usr/bin/env python3
"""Full-featured Grandstream GWN Manager MCP server.

Covers the complete Grandstream GWN OpenAPI v1.0.0 specification
(https://doc.grandstream.dev/GWN-API/EN/):
  - Networks, Devices/APs, SSIDs, Clients, Access Lists, Captive Portal,
    Vouchers, Statistics, Site Survey, Schedules/Policies, and Common lookups.
  - Disruptive/destructive actions (reboot, factory reset, delete) require
    explicit confirm=True.
  - Sensitive Wi-Fi / RADIUS secret fields are redacted in get_ssid_config.

Required environment variables (set in environment):
  - GWN_URL        : Base URL, e.g. https://gwn.example.com
  - GWN_APP_ID     : API Developer App ID
  - GWN_SECRET_KEY : API Developer Secret Key
Optional:
  - GWN_VERIFY_SSL : "true" / "false" (default: "true" for hostnames, "false" for raw IPs)
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import mimetypes
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer
except ImportError:
    from mcp.server.fastmcp import FastMCP as MCPServer

mcp = MCPServer("gwn-manager")

_TIME_RANGES = {
    "2h": 0,
    "1d": 1,
    "1w": 2,
    "1m": 3,
}


class GwnClient:
    """Single-process OAuth2 + SHA-256 signed client for GWN Manager OpenAPI v1.0.0."""

    def __init__(self) -> None:
        self.base_url = os.environ["GWN_URL"].strip().rstrip("/")
        self.app_id = os.environ["GWN_APP_ID"].strip()
        self.secret_key = os.environ["GWN_SECRET_KEY"].strip()

        verify_env = os.environ.get("GWN_VERIFY_SSL", "").strip().lower()
        if verify_env in ("0", "false", "no"):
            verify_ssl = False
        elif verify_env in ("1", "true", "yes"):
            verify_ssl = True
        else:
            host = urllib.parse.urlparse(self.base_url).hostname or ""
            try:
                ipaddress.ip_address(host)
                verify_ssl = False
            except ValueError:
                verify_ssl = True

        self._ssl_ctx = ssl.create_default_context() if verify_ssl else ssl._create_unverified_context()
        self._token: str | None = None
        self._token_expires_at: float = 0.0
        self._default_network_id: int | None = None

    def _fetch_token(self) -> str:
        form = urllib.parse.urlencode(
            {
                "grant_type": "client_credentials",
                "client_id": self.app_id,
                "client_secret": self.secret_key,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/oauth/token",
            data=form,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15, context=self._ssl_ctx) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        token = data.get("access_token")
        if not token:
            raise RuntimeError(f"GWN OAuth response missing access_token: keys={list(data.keys())}")
        expires_in = int(data.get("expires_in", 3600))
        self._token = token
        self._token_expires_at = time.time() + max(60, expires_in - 60)
        return token

    def _get_token(self, force_refresh: bool = False) -> str:
        if force_refresh or not self._token or time.time() >= self._token_expires_at:
            return self._fetch_token()
        return self._token

    def request(
        self,
        method: str,
        endpoint: str,
        query_params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        _retry: bool = True,
    ) -> dict[str, Any]:
        token = self._get_token()
        ts = str(int(time.time() * 1000))

        params: dict[str, str] = {
            "access_token": token,
            "appID": self.app_id,
            "secretKey": self.secret_key,
            "timestamp": ts,
        }
        if query_params:
            for k, v in query_params.items():
                if v is not None:
                    params[k] = str(v)

        param_str = "&".join(f"{k}={v}" for k, v in sorted(params.items()))

        body_bytes: bytes | None = None
        if json_body is not None:
            raw_body = json.dumps(json_body, separators=(",", ":"))
            body_bytes = raw_body.encode("utf-8")
            body_hash = hashlib.sha256(body_bytes).hexdigest()
            sign_src = f"&{param_str}&{body_hash}&"
        else:
            sign_src = f"&{param_str}&"

        signature = hashlib.sha256(sign_src.encode("utf-8")).hexdigest()

        url_params = {k: v for k, v in params.items() if k != "secretKey"}
        url_params["signature"] = signature
        qs = urllib.parse.urlencode(url_params)
        path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
        url = f"{self.base_url}{path}?{qs}"

        headers = {"Accept": "application/json"}
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=15, context=self._ssl_ctx) as resp:
                result = json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            if exc.code == 401 and _retry:
                self._get_token(force_refresh=True)
                return self.request(method, endpoint, query_params=query_params, json_body=json_body, _retry=False)
            err_text = exc.read().decode("utf-8", errors="replace")[:400]
            raise RuntimeError(f"GWN API HTTP {exc.code} on {method} {path}: {err_text}") from exc

        if isinstance(result, dict) and result.get("retCode") == 50003 and _retry:
            self._get_token(force_refresh=True)
            return self.request(method, endpoint, query_params=query_params, json_body=json_body, _retry=False)

        return result

    def upload_file(
        self,
        endpoint: str,
        file_path: str,
        form_fields: dict[str, Any],
        file_field: str = "file",
        _retry: bool = True,
    ) -> dict[str, Any]:
        """Upload a file using Grandstream's form-submit signature (MD5 of file content)."""
        with open(file_path, "rb") as fh:
            file_bytes = fh.read()
        file_md5 = hashlib.md5(file_bytes).hexdigest().lower()

        token = self._get_token()
        ts = str(int(time.time() * 1000))
        sign_params: dict[str, str] = {
            "access_token": token,
            "appID": self.app_id,
            "secretKey": self.secret_key,
            "timestamp": ts,
            file_field: file_md5,
        }
        for k, v in form_fields.items():
            if v is not None:
                sign_params[k] = str(v)

        param_str = "&".join(f"{k}={v}" for k, v in sorted(sign_params.items()))
        signature = hashlib.sha256(f"&{param_str}&".encode("utf-8")).hexdigest()

        url_params = {
            "access_token": token,
            "appID": self.app_id,
            "timestamp": ts,
            "signature": signature,
        }
        path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
        url = f"{self.base_url}{path}?{urllib.parse.urlencode(url_params)}"

        boundary = f"----GwnMcpBoundary{uuid.uuid4().hex}"
        filename = os.path.basename(file_path)
        ctype = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        parts: list[bytes] = []
        for k, v in form_fields.items():
            if v is not None:
                parts.append(
                    f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode("utf-8")
                )
        parts.append(
            (
                f"--{boundary}\r\n"
                f"Content-Disposition: form-data; name=\"{file_field}\"; filename=\"{filename}\"\r\n"
                f"Content-Type: {ctype}\r\n\r\n"
            ).encode("utf-8")
            + file_bytes
            + b"\r\n"
        )
        parts.append(f"--{boundary}--\r\n".encode("utf-8"))
        body = b"".join(parts)

        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Accept": "application/json",
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30, context=self._ssl_ctx) as resp:
                result = json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            if exc.code == 401 and _retry:
                self._get_token(force_refresh=True)
                return self.upload_file(endpoint, file_path, form_fields, file_field=file_field, _retry=False)
            err_text = exc.read().decode("utf-8", errors="replace")[:400]
            raise RuntimeError(f"GWN API HTTP {exc.code} on UPLOAD {path}: {err_text}") from exc

        if isinstance(result, dict) and result.get("retCode") == 50003 and _retry:
            self._get_token(force_refresh=True)
            return self.upload_file(endpoint, file_path, form_fields, file_field=file_field, _retry=False)
        return result

    def resolve_network_id(self, network_id: int | None) -> int:
        if network_id is not None:
            return int(network_id)
        if self._default_network_id is not None:
            return self._default_network_id
        res = self.request("GET", "/oapi/v1.0.0/network/list", query_params={"pageNum": 1, "pageSize": 20})
        nets = (res.get("data") or {}).get("result") or []
        if not nets:
            raise RuntimeError("No GWN networks found")
        self._default_network_id = int(nets[0]["id"])
        return self._default_network_id


_client: GwnClient | None = None


def _get_client() -> GwnClient:
    global _client
    if _client is None:
        _client = GwnClient()
    return _client


def _clean_nulls(obj: dict[str, Any]) -> dict[str, Any]:
    """Strip null / empty internal fields from GWN records to keep tool output compact."""
    drop_keys = {
        "rowKey",
        "c1",
        "c1Array",
        "enterprise_id",
        "network_id",
        "update_time",
        "delta_bytes_rx",
        "delta_bytes_tx",
        "delta_bytes_total",
    }
    return {k: v for k, v in obj.items() if k not in drop_keys and v is not None and v != ""}


def _require_confirm(confirm: bool, action: str) -> None:
    if not confirm:
        raise ValueError(f"Refusing to run disruptive action '{action}' without confirm=True.")


def _redact_secrets(obj: Any) -> Any:
    """Recursively redact password/secret/PSK fields in API responses."""
    secret_tokens = ("password", "secret", "psk", "passphrase", "wpakey", "wepkey")
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if any(tok in k.lower() for tok in secret_tokens) and isinstance(v, str) and v:
                out[k] = "<REDACTED>"
            else:
                out[k] = _redact_secrets(v)
        return out
    if isinstance(obj, list):
        return [_redact_secrets(item) for item in obj]
    return obj


# =============================================================================
# Networks
# =============================================================================


@mcp.tool()
def list_networks(page_num: int = 1, page_size: int = 50) -> dict[str, Any]:
    """List network groups configured in Grandstream GWN Manager."""
    return _get_client().request(
        "GET",
        "/oapi/v1.0.0/network/list",
        query_params={"pageNum": page_num, "pageSize": page_size},
    )


@mcp.tool()
def get_network_detail(network_id: int | None = None) -> dict[str, Any]:
    """Get detailed settings for a GWN network group (defaults to the first network)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/network/detail", json_body={"id": nid})


@mcp.tool()
def create_network(
    network_name: str,
    country: str,
    timezone: str,
    network_administrators: str,
    clone_network_id: int | None = None,
) -> dict[str, Any]:
    """Create a new network group in GWN Manager."""
    body: dict[str, Any] = {
        "networkName": network_name,
        "country": country,
        "timezone": timezone,
        "networkAdministrators": network_administrators,
    }
    if clone_network_id is not None:
        body["cloneNetworkId"] = clone_network_id
    return _get_client().request("POST", "/oapi/v1.0.0/network/create", json_body=body)


@mcp.tool()
def update_network(
    network_id: int,
    network_name: str,
    country: str,
    timezone: str,
    network_administrators: str,
) -> dict[str, Any]:
    """Update settings for an existing network group in GWN Manager."""
    return _get_client().request(
        "POST",
        "/oapi/v1.0.0/network/update",
        json_body={
            "id": network_id,
            "networkName": network_name,
            "country": country,
            "timezone": timezone,
            "networkAdministrators": network_administrators,
        },
    )


@mcp.tool()
def delete_network(network_id: int, confirm: bool = False) -> dict[str, Any]:
    """Delete a network group in GWN Manager (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"delete_network({network_id})")
    return _get_client().request("POST", "/oapi/v1.0.0/network/delete", json_body={"id": network_id})


@mcp.tool()
def move_networks(
    move_network_ids: list[int],
    organization_id: int,
    original_organization_name: str = "",
    move_network_names: list[str] | None = None,
) -> dict[str, Any]:
    """Move one or more networks to another organization."""
    body: dict[str, Any] = {
        "moveNetworkIds": move_network_ids,
        "organizationId": organization_id,
    }
    if original_organization_name:
        body["originalOrganizationName"] = original_organization_name
    if move_network_names:
        body["moveNetworkNames"] = move_network_names
    return _get_client().request("POST", "/oapi/v1.0.0/network/move", json_body=body)


# =============================================================================
# Devices / Access Points (Note: GWN Manager also lists switches here)
# =============================================================================


@mcp.tool()
def list_aps(
    network_id: int | None = None,
    search: str = "",
    status: str = "all",
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List Grandstream APs and adopted switches in a network.

    Args:
        network_id: Network group ID (optional; defaults to primary network).
        search: Optional search filter (name, MAC, IP).
        status: 'all', 'online', or 'offline'.
        page_num: Page number (1-indexed).
        page_size: Results per page (max 100).
    """
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    show_map = {"all": "all", "online": "1", "offline": "0", "1": "1", "0": "0"}
    show_type = show_map.get(status.lower(), "all")
    body: dict[str, Any] = {
        "networkId": str(nid),
        "pageNum": page_num,
        "pageSize": min(max(1, page_size), 100),
        "filter": {"showType": show_type},
    }
    if search:
        body["search"] = search
    res = c.request("POST", "/oapi/v1.0.0/ap/list", json_body=body)
    data = res.get("data") or {}
    if isinstance(data.get("result"), list):
        data["result"] = [_clean_nulls(ap) for ap in data["result"]]
    return res


@mcp.tool()
def get_ap_info(macs: list[str]) -> dict[str, Any]:
    """Get detailed hardware, radio, and telemetry information for one or more AP/switch MAC addresses."""
    return _get_client().request("POST", "/oapi/v1.0.0/ap/info", json_body={"mac": macs})


@mcp.tool()
def get_ap_channels(mac: str) -> dict[str, Any]:
    """Get available/configured Wi-Fi channels for a specific AP MAC address."""
    return _get_client().request("POST", "/oapi/v1.0.0/ap/config/channel", json_body={"mac": [mac]})


@mcp.tool()
def add_ap(
    mac: str,
    name: str = "",
    password: str = "",
    network_id: int | None = None,
) -> dict[str, Any]:
    """Adopt/add an AP or GWN device into a network group by MAC address."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {"mac": mac, "networkId": str(nid)}
    if name:
        body["name"] = name
    if password:
        body["password"] = password
    return c.request("POST", "/oapi/v1.0.0/ap/add", json_body=body)


@mcp.tool()
def edit_ap_config(config: dict[str, Any]) -> dict[str, Any]:
    """Edit AP configuration (name, channels, power, width, band steering, static IP, RSSI limits).

    Pass the GWN /oapi/v1.0.0/ap/config/edit payload fields (must include ap_mac and ap_name,
    plus radio/network fields such as ap_2g4_channel, ap_5g_channel, ap_2g4_power, ap_5g_power, etc.).
    """
    return _get_client().request("POST", "/oapi/v1.0.0/ap/config/edit", json_body=config)


@mcp.tool()
def move_aps(macs: list[str], target_network_id: int) -> dict[str, Any]:
    """Move one or more APs/devices to another GWN network group."""
    return _get_client().request(
        "POST",
        "/oapi/v1.0.0/ap/move",
        json_body={"mac": macs, "networkId": str(target_network_id)},
    )


@mcp.tool()
def reboot_aps(macs: list[str], confirm: bool = False) -> dict[str, Any]:
    """Reboot one or more APs/switches by MAC address (DISRUPTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"reboot_aps({macs})")
    return _get_client().request("POST", "/oapi/v1.0.0/ap/reboot", json_body={"mac": macs})


@mcp.tool()
def reset_aps(macs: list[str], confirm: bool = False) -> dict[str, Any]:
    """Factory reset one or more APs/devices by MAC address (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"reset_aps({macs})")
    return _get_client().request("POST", "/oapi/v1.0.0/ap/reset", json_body={"mac": macs})


@mcp.tool()
def delete_aps(macs: list[str], confirm: bool = False) -> dict[str, Any]:
    """Remove/delete one or more APs/devices from GWN Manager (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"delete_aps({macs})")
    return _get_client().request("POST", "/oapi/v1.0.0/ap/delete", json_body={"mac": macs})


@mcp.tool()
def return_devices(macs: list[str], unlock_isp_config: bool = False, confirm: bool = False) -> dict[str, Any]:
    """Return/release one or more devices from the account (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"return_devices({macs})")
    return _get_client().request(
        "POST",
        "/oapi/v1.0.0/ap/return",
        json_body={"mac": macs, "unlockIspConfig": unlock_isp_config},
    )


@mcp.tool()
def edit_device_location(macs: list[str], latitude: str, longitude: str) -> dict[str, Any]:
    """Set geographic latitude (-90..90) and longitude (-180..180) for one or more devices."""
    return _get_client().request(
        "POST",
        "/oapi/v1.0.0/ap/config/location",
        json_body={"mac": macs, "ap_latitude": str(latitude), "ap_longitude": str(longitude)},
    )


# =============================================================================
# SSIDs
# =============================================================================


@mcp.tool()
def list_ssids(network_id: int | None = None, page_num: int = 1, page_size: int = 50) -> dict[str, Any]:
    """List Wi-Fi SSIDs configured in a GWN network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/ssid/list",
        json_body={"networkId": nid, "pageNum": page_num, "pageSize": min(max(1, page_size), 100)},
    )


@mcp.tool()
def list_ssids_simple(network_id: int | None = None) -> dict[str, Any]:
    """Get simplified list of SSIDs (IDs and names) in a GWN network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/ssid/ssids", json_body={"networkId": nid})


@mcp.tool()
def get_ssid_config(ssid_id: int) -> dict[str, Any]:
    """Get full configuration details (VLAN, security, bands, client isolation, etc.) for an SSID ID.

    Sensitive fields (passphrase/PSK/RADIUS secrets) are redacted automatically.
    """
    res = _get_client().request(
        "GET",
        "/oapi/v1.0.0/ssid/configuration",
        query_params={"id": ssid_id},
    )
    secret_substrings = ("key", "password", "secret", "psk", "passphrase")
    data = res.get("data")
    if isinstance(data, dict):
        for k in list(data.keys()):
            if any(s in k.lower() for s in secret_substrings) and data[k]:
                data[k] = "<REDACTED>"
    return res


@mcp.tool()
def create_ssid(config: dict[str, Any], network_id: int | None = None) -> dict[str, Any]:
    """Create a new Wi-Fi SSID in GWN Manager.

    Pass GWN /oapi/v1.0.0/ssid/create fields (e.g., ssidSsid, ssidEnable, ssidVlan, ssidVlanid,
    ssidEncryption, ssidWpaKey, bindMacs, etc.). networkId is filled automatically if omitted.
    """
    c = _get_client()
    body = dict(config)
    if "networkId" not in body:
        body["networkId"] = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/ssid/create", json_body=body)


@mcp.tool()
def update_ssid(config: dict[str, Any], network_id: int | None = None) -> dict[str, Any]:
    """Update an existing Wi-Fi SSID configuration in GWN Manager (/oapi/v1.0.0/ssid/update).

    Pass the SSID id and fields to update. networkId is filled automatically if omitted.
    """
    c = _get_client()
    body = dict(config)
    if "networkId" not in body:
        body["networkId"] = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/ssid/update", json_body=body)


@mcp.tool()
def delete_ssid(ssid_id: int, confirm: bool = False) -> dict[str, Any]:
    """Delete a Wi-Fi SSID by ID (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"delete_ssid({ssid_id})")
    return _get_client().request("POST", "/oapi/v1.0.0/ssid/delete", json_body={"id": ssid_id})


# =============================================================================
# Clients
# =============================================================================


@mcp.tool()
def list_clients(
    network_id: int | None = None,
    search: str = "",
    order: str = "",
    ssid_id: str = "all_ssid",
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List currently connected clients with IP, MAC, AP, SSID, RSSI, channel, and traffic stats."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {
        "networkId": nid,
        "pageNum": page_num,
        "pageSize": min(max(1, page_size), 100),
        "filter": {"ssidId": ssid_id or "all_ssid"},
    }
    if search:
        body["search"] = search
    if order:
        body["order"] = order
    res = c.request("POST", "/oapi/v1.0.0/client/list", json_body=body)
    data = res.get("data") or {}
    if isinstance(data.get("result"), list):
        data["result"] = [_clean_nulls(cl) for cl in data["result"]]
    return res


@mcp.tool()
def get_client_info(client_mac: str, network_id: int | None = None) -> dict[str, Any]:
    """Get detailed information for a specific client by MAC address."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/client/info",
        json_body={"networkId": nid, "clientId": client_mac},
    )


@mcp.tool()
def list_client_history(
    network_id: int | None = None,
    search: str = "",
    order: str = "lastSeen",
    sort_dir: str = "desc",
    is_guest: str | None = None,
    start_time_ms: int | None = None,
    end_time_ms: int | None = None,
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List historical clients seen by GWN Manager."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {
        "networkId": nid,
        "pageNum": page_num,
        "pageSize": min(max(1, page_size), 100),
        "order": order,
        "type": sort_dir,
    }
    if search:
        body["search"] = search
    if is_guest is not None:
        body["filter"] = {"isGuest": str(is_guest)}
    if start_time_ms is not None:
        body["startTime"] = start_time_ms
    if end_time_ms is not None:
        body["endTime"] = end_time_ms
    res = c.request("POST", "/oapi/v1.0.0/client/history/list", json_body=body)
    data = res.get("data") or {}
    if isinstance(data.get("result"), list):
        data["result"] = [_clean_nulls(cl) for cl in data["result"]]
    return res


@mcp.tool()
def edit_client(client_mac: str, name: str) -> dict[str, Any]:
    """Set or update the display name of a client by MAC address."""
    return _get_client().request(
        "POST",
        "/oapi/v1.0.0/client/edit",
        json_body={"clientId": client_mac, "name": name},
    )


@mcp.tool()
def set_client_block(client_mac: str, blocked: bool, network_id: int | None = None) -> dict[str, Any]:
    """Block (blocked=True) or unblock (blocked=False) a client MAC address on the network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    # GWN API: block=0 means Block, block=1 means Unblock
    return c.request(
        "POST",
        "/oapi/v1.0.0/client/block",
        json_body={"networkId": nid, "clientId": client_mac, "block": 0 if blocked else 1},
    )


@mcp.tool()
def clear_client_usage(client_mac: str, network_id: int | None = None) -> dict[str, Any]:
    """Clear usage counters for a client MAC address."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/client/clear",
        json_body={"networkId": nid, "clientId": client_mac},
    )


@mcp.tool()
def get_client_geoanalytics(
    network_id: int | None = None,
    ap_macs: list[str] | None = None,
    band_type: int | None = None,
    page_num: int | None = None,
    page_size: int | None = None,
) -> dict[str, Any]:
    """Get RSSI/signal-strength geoanalytics of clients detected around APs.

    Args:
        network_id: Network group ID (optional; defaults to primary network).
        ap_macs: Optional list of AP MACs (omit for all APs in network).
        band_type: Optional band filter (1=5GHz, 2=2.4GHz, 3=all/both).
        page_num: Optional page number.
        page_size: Optional page size.
    """
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {"networkId": nid}
    if ap_macs:
        body["apMacs"] = ap_macs
    if band_type is not None:
        body["type"] = band_type
    if page_num is not None:
        body["pageNum"] = page_num
    if page_size is not None:
        body["pageSize"] = page_size
    return c.request("POST", "/oapi/v1.0.0/client/geoanalytics", json_body=body)


@mcp.tool()
def set_client_global_bypass(device_mac: str, client_macs: str, action: str = "2") -> dict[str, Any]:
    """Add or delete captive-portal global bypass MACs on a device (max 128 MACs).

    Args:
        device_mac: AP/device MAC address.
        client_macs: Comma-separated client MACs string.
        action: '2' to add bypass MACs, '1' to delete bypass MACs.
    """
    return _get_client().request(
        "POST",
        "/oapi/v1.0.0/client/send/global-bypass",
        json_body={"deviceMac": device_mac, "clientMacs": client_macs, "action": str(action)},
    )


# =============================================================================
# Access Lists
# =============================================================================


@mcp.tool()
def list_access_lists(network_id: int | None = None, page_num: int = 1, page_size: int = 50) -> dict[str, Any]:
    """List MAC access control lists (allow/block lists) in a GWN network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/access/list",
        json_body={"networkId": nid, "pageNum": page_num, "pageSize": min(max(1, page_size), 100)},
    )


@mcp.tool()
def get_access_list_info(access_list_id: int, network_id: int | None = None) -> dict[str, Any]:
    """Get details and MAC entries for a specific access list ID."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/access/info",
        json_body={"networkId": nid, "id": access_list_id},
    )


@mcp.tool()
def edit_access_list(access_list_id: int, macs: str, network_id: int | None = None) -> dict[str, Any]:
    """Edit MAC addresses in an access list (comma-separated MACs string)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/access/edit",
        json_body={"networkId": nid, "id": access_list_id, "macs": macs},
    )


# =============================================================================
# Captive Portal
# =============================================================================


@mcp.tool()
def list_portals(network_id: int | None = None) -> dict[str, Any]:
    """List captive portals configured in a GWN network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/portal/list", json_body={"networkId": str(nid)})


@mcp.tool()
def portal_pass_client(
    ap_mac: str,
    client_mac: str,
    ssid_name: str,
    auth_type: str = "",
    start_use_time_ms: str = "",
    end_use_time_ms: str = "",
) -> dict[str, Any]:
    """Authorize/pass a guest client through a captive portal on an AP."""
    body: dict[str, Any] = {"mac": ap_mac, "client_mac": client_mac, "ssid_name": ssid_name}
    if auth_type:
        body["auth_type"] = auth_type
    if start_use_time_ms:
        body["start_use_time"] = start_use_time_ms
    if end_use_time_ms:
        body["end_use_time"] = end_use_time_ms
    return _get_client().request("POST", "/oapi/v1.0.0/portal/pass", json_body=body)


@mcp.tool()
def portal_kick_client(ap_mac: str, client_mac: str, ssid_name: str) -> dict[str, Any]:
    """Kick/disconnect a captive portal guest client from an AP."""
    return _get_client().request(
        "POST",
        "/oapi/v1.0.0/portal/kick",
        json_body={"mac": ap_mac, "client_mac": client_mac, "ssid_name": ssid_name},
    )


@mcp.tool()
def list_online_portal_guests(
    network_id: int | None = None,
    search: str = "",
    order: str = "loginTimeStr",
    sort_dir: str = "descending",
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List currently online captive portal guest clients."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {
        "networkId": nid,
        "order": order,
        "type": sort_dir,
        "pageNum": page_num,
        "pageSize": min(max(1, page_size), 100),
    }
    if search:
        body["search"] = search
    return c.request("POST", "/oapi/v1.0.0/portal/monitor/list", json_body=body)


@mcp.tool()
def list_portal_guests(
    network_id: int | None = None,
    start_date_ms: str = "",
    end_date_ms: str = "",
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List historical captive portal guest sessions in JSON format."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {
        "networkId": str(nid),
        "pageNum": str(page_num),
        "pageSize": str(min(max(1, page_size), 1000)),
    }
    if start_date_ms:
        body["startDate"] = str(start_date_ms)
    if end_date_ms:
        body["endDate"] = str(end_date_ms)
    return c.request("POST", "/oapi/v1.0.0/portal/guest/list", json_body=body)


@mcp.tool()
def export_portal_guests_csv(
    network_id: int | None = None,
    start_date_ms: str = "",
    end_date_ms: str = "",
) -> dict[str, Any]:
    """Export captive portal guest list as CSV (/oapi/v1.0.0/portal/guest/export)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {"networkId": str(nid)}
    if start_date_ms:
        body["startDate"] = str(start_date_ms)
    if end_date_ms:
        body["endDate"] = str(end_date_ms)
    return c.request("POST", "/oapi/v1.0.0/portal/guest/export", json_body=body)


# =============================================================================
# Vouchers
# =============================================================================


@mcp.tool()
def list_voucher_groups(
    network_id: int | None = None,
    search: str = "",
    order: str = "",
    sort_dir: str = "desc",
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List voucher groups in a GWN network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {
        "networkId": nid,
        "pageNum": page_num,
        "pageSize": min(max(1, page_size), 100),
        "type": sort_dir,
    }
    if search:
        body["search"] = search
    if order:
        body["order"] = order
    return c.request("POST", "/oapi/v1.0.0/voucher/list", json_body=body)


@mcp.tool()
def create_voucher_group(
    name: str,
    voucher_count: int,
    device_limit: int,
    expiration_days: int,
    duration_days: int = 0,
    duration_hours: int = 24,
    duration_minutes: int = 0,
    up_rate_kbps: int = 0,
    down_rate_kbps: int = 0,
    usage_quota_mb: int = 0,
    usage_limit_type: int = 0,
    description: str = "",
    network_id: int | None = None,
) -> dict[str, Any]:
    """Create a new guest voucher group in GWN Manager."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {
        "networkId": nid,
        "name": name,
        "vocherNum": voucher_count,
        "deviceNum": device_limit,
        "expiration": expiration_days,
        "effectDurationMap": {
            "d": str(duration_days),
            "h": str(duration_hours),
            "m": str(duration_minutes),
        },
        "upRate": up_rate_kbps,
        "downRate": down_rate_kbps,
        "usageQuota": usage_quota_mb,
        "usageLimitType": usage_limit_type,
    }
    if description:
        body["description"] = description
    return c.request("POST", "/oapi/v1.0.0/voucher/save", json_body=body)


@mcp.tool()
def delete_voucher_groups(group_ids: list[int], network_id: int | None = None, confirm: bool = False) -> dict[str, Any]:
    """Delete one or more voucher groups (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"delete_voucher_groups({group_ids})")
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/voucher/delete",
        json_body={"networkId": nid, "groupIds": group_ids},
    )


@mcp.tool()
def list_vouchers(
    group_id: int,
    network_id: int | None = None,
    search: str = "",
    state: str | None = None,
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List individual vouchers inside a voucher group."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {
        "networkId": nid,
        "groupId": group_id,
        "pageNum": page_num,
        "pageSize": min(max(1, page_size), 100),
    }
    if search:
        body["search"] = search
    if state is not None:
        body["filter"] = {"state": state}
    return c.request("POST", "/oapi/v1.0.0/voucher/vouchers/list", json_body=body)


@mcp.tool()
def get_voucher_states() -> dict[str, Any]:
    """Get valid voucher state definitions."""
    return _get_client().request("POST", "/oapi/v1.0.0/voucher/vouchers/states")


@mcp.tool()
def renew_voucher(voucher_id: int, network_id: int | None = None) -> dict[str, Any]:
    """Renew an existing voucher by ID."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/voucher/vouchers/renew", json_body={"networkId": nid, "id": voucher_id})


@mcp.tool()
def delete_voucher(voucher_id: int, network_id: int | None = None, confirm: bool = False) -> dict[str, Any]:
    """Delete an individual voucher by ID (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"delete_voucher({voucher_id})")
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/voucher/vouchers/delete", json_body={"networkId": nid, "id": voucher_id})


@mcp.tool()
def get_voucher_page(network_id: int | None = None) -> dict[str, Any]:
    """Get voucher portal page configuration."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/voucher/page/show", json_body={"networkId": nid})


@mcp.tool()
def save_voucher_page(slogan: str, logo_file_id: int, network_id: int | None = None) -> dict[str, Any]:
    """Save voucher print/portal page configuration (slogan and uploaded logoFileId)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/voucher/page/save",
        json_body={"networkId": nid, "slogan": slogan, "logoFileId": logo_file_id},
    )


@mcp.tool()
def upload_voucher_logo(file_path: str, network_id: int | None = None) -> dict[str, Any]:
    """Upload a local logo image file for voucher pages (/oapi/v1.0.0/voucher/logo/upload)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.upload_file("/oapi/v1.0.0/voucher/logo/upload", file_path, {"networkId": nid})


# =============================================================================
# Statistics
# =============================================================================


@mcp.tool()
def get_statistics(
    metric: str = "client",
    time_range: str = "1d",
    network_id: int | None = None,
    ap_mac: str | None = None,
    ssid_id: str | None = None,
    client_mac: str | None = None,
) -> dict[str, Any]:
    """Get client-count or bandwidth time-series statistics from GWN Manager.

    Args:
        metric: 'client' or 'bandwidth'.
        time_range: '2h', '1d', '1w', or '1m'.
        network_id: Network group ID (optional; defaults to primary network).
        ap_mac: Optional AP MAC to scope stats to a specific AP.
        ssid_id: Optional SSID ID to scope stats to a specific SSID.
        client_mac: Optional client MAC (supported for network bandwidth stats).
    """
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    metric_norm = metric.strip().lower()
    if metric_norm not in ("client", "bandwidth"):
        raise ValueError("metric must be 'client' or 'bandwidth'")
    t_code = _TIME_RANGES.get(time_range.strip().lower())
    if t_code is None:
        raise ValueError("time_range must be one of: '2h', '1d', '1w', '1m'")

    body: dict[str, Any] = {"networkId": nid, "type": t_code}
    if ap_mac:
        endpoint = f"/oapi/v1.0.0/statistics/ap/{metric_norm}"
        body["mac"] = ap_mac
    elif ssid_id:
        endpoint = f"/oapi/v1.0.0/statistics/ssid/{metric_norm}"
        body["ssidId"] = ssid_id
    else:
        endpoint = f"/oapi/v1.0.0/statistics/{metric_norm}"
        if metric_norm == "bandwidth" and client_mac:
            body["clientId"] = client_mac
    return c.request("POST", endpoint, json_body=body)


# =============================================================================
# Site Survey
# =============================================================================


@mcp.tool()
def list_site_survey(
    network_id: int | None = None,
    search: str = "",
    band: str | None = None,
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """Get neighboring Wi-Fi site survey scan results from GWN APs."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {
        "networkId": str(nid),
        "pageNum": page_num,
        "pageSize": min(max(1, page_size), 100),
    }
    if search:
        body["search"] = search
    if band:
        b = band.lower().replace("ghz", "").replace("g", "").strip()
        if b in ("2.4", "2"):
            body["filter"] = {"channel": "2"}
        elif b == "5":
            body["filter"] = {"channel": "5"}
    return c.request("POST", "/oapi/v1.0.0/survey/list", json_body=body)


@mcp.tool()
def trigger_site_survey(network_id: int | None = None) -> dict[str, Any]:
    """Send a Wi-Fi site survey scan command to APs in the network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/survey/send", json_body={"networkId": str(nid)})


# =============================================================================
# Switch Management & Port Profiles
# =============================================================================


@mcp.tool()
def list_port_profiles(
    network_id: int | None = None,
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List switch port profiles (native VLAN, allowed VLANs, profile name/ID) in a network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/portsProfiles/list",
        json_body={"networkId": nid, "pageNum": page_num, "pageSize": min(max(1, page_size), 100)},
    )


@mcp.tool()
def get_switch_ports(mac: str) -> dict[str, Any]:
    """Get detailed port configuration, link status, speed, traffic rates, PoE, and VLAN/profile info for a switch MAC."""
    return _get_client().request("POST", "/oapi/v1.0.0/switch/port/info", json_body={"mac": mac})


@mcp.tool()
def get_all_switch_ports(
    network_id: int | None = None,
    page_num: int = 1,
    page_size: int = 20,
) -> dict[str, Any]:
    """Get port information for all switches in a GWN network in a single call."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/switch/port/batchInfos",
        json_body={"networkId": nid, "pageNum": page_num, "pageSize": min(max(1, page_size), 50)},
    )


@mcp.tool()
def configure_switch_port(
    mac: str,
    port_id: str,
    name: str,
    port_config: dict[str, Any],
    admin_status: str = "true",
    dhcp_snooping: str = "false",
    port_mirror: bool = False,
    source_port_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Configure a switch port (VLANs, speed/duplex, STP, storm control, isolation, PoE/802.1X, mirror, admin state).

    Args:
        mac: Switch MAC address (e.g. '02:00:00:00:00:01').
        port_id: 0-indexed port ID string (e.g. '0' for port 1, '20' for port 21).
        name: Port display name.
        port_config: GWN portConfig dict (nativeLan, allowedLans, vlanVoiceState, adminSpeed,
            adminDuplex, adminFlowCtrl, stpEnable, igrState, igrRate, egrState, egrRate,
            medStatus, networkPolicy, stormState, bcEnable, broadcast, umcEnable, unknownMC,
            uncEnable, unknownUC, protect, secure, addrLimit, sticky, stateDot1x, modeDot1x,
            selMethods, guest, ctrl, reauth). Call get_switch_ports first to inspect current values.
        admin_status: 'true' (enabled) or 'false' (disabled).
        dhcp_snooping: 'true' or 'false' (trust DHCP snooping).
        port_mirror: Enable port mirroring (True/False).
        source_port_ids: List of 0-indexed source port IDs when port_mirror is True.
    """
    body = {
        "mac": mac,
        "portId": str(port_id),
        "name": name,
        "adminStatus": str(admin_status).lower(),
        "dhcpSnooping": str(dhcp_snooping).lower(),
        "portMirror": bool(port_mirror),
        "sourcePortIds": source_port_ids or [],
        "portConfig": port_config,
    }
    return _get_client().request("POST", "/oapi/v1.0.0/switch/port/config", json_body=body)


@mcp.tool()
def run_switch_cli_command(
    mac: str,
    command: str,
    wait_for_result: bool = True,
    timeout_seconds: int = 12,
) -> dict[str, Any]:
    """Execute a single CLI command on a GWN switch via GWN Manager and optionally wait for the output.

    Args:
        mac: Switch MAC address.
        command: Single CLI command (e.g. 'show interface status', 'show poe status').
        wait_for_result: If True, polls /oapi/v1.0.0/switch/cli/command/result until output is ready.
        timeout_seconds: Max seconds to poll for command output (1-30).
    """
    c = _get_client()
    submit = c.request("POST", "/oapi/v1.0.0/switch/cli/command", json_body={"mac": mac, "command": command})
    if not wait_for_result or submit.get("retCode") != 0:
        return submit
    data = submit.get("data")
    msg_key = data.get("msgKey") if isinstance(data, dict) else (data if isinstance(data, str) else None)
    if not msg_key:
        return submit

    deadline = time.time() + max(1, min(int(timeout_seconds), 30))
    last_res: dict[str, Any] = submit
    while time.time() < deadline:
        time.sleep(1.0)
        res = c.request("POST", "/oapi/v1.0.0/switch/cli/command/result", json_body={"msgKey": str(msg_key)})
        last_res = res
        rdata = res.get("data")
        if res.get("retCode") == 0 and rdata:
            # Return once output text or completed status is present
            if isinstance(rdata, str) or (isinstance(rdata, dict) and (rdata.get("result") or rdata.get("output") or rdata.get("status") not in (None, 0, "running", "pending"))):
                return {"submit": submit, "result": res}
    return {"submit": submit, "result": last_res, "timed_out": True}


@mcp.tool()
def get_switch_cli_result(msg_key: str) -> dict[str, Any]:
    """Query the output of a previously submitted switch CLI command using its msgKey."""
    return _get_client().request("POST", "/oapi/v1.0.0/switch/cli/command/result", json_body={"msgKey": msg_key})


@mcp.tool()
def configure_global_switch_settings(config: dict[str, Any], network_id: int | None = None) -> dict[str, Any]:
    """Configure global switch settings for a network (Voice VLAN, IGMP/MLD multicast, DHCP snooping, 802.1X, Jumbo frames)."""
    c = _get_client()
    body = dict(config)
    if "networkId" not in body:
        body["networkId"] = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/global/switch/setting", json_body=body)


# =============================================================================
# Extended Device, Firmware & Network Overview
# =============================================================================


@mcp.tool()
def get_device_info(mac: str, network_id: int | None = None) -> dict[str, Any]:
    """Get detailed device information including port info (/oapi/v1.0.0/device/info)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/device/info", json_body={"mac": mac, "networkId": nid})


@mcp.tool()
def get_ap_info_v2(macs: list[str]) -> dict[str, Any]:
    """Get v2 detailed device info including connected wireless clients (/oapi/v2.0.0/ap/info)."""
    return _get_client().request("POST", "/oapi/v2.0.0/ap/info", json_body={"mac": macs})


@mcp.tool()
def get_recommended_firmware(network_id: int | None = None) -> dict[str, Any]:
    """Get recommended firmware versions for devices in a network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/upgrade/version", json_body={"networkId": nid})


@mcp.tool()
def upgrade_devices(macs: list[str], confirm: bool = False) -> dict[str, Any]:
    """Upgrade one or more devices to recommended firmware (DISRUPTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"upgrade_devices({macs})")
    return _get_client().request("POST", "/oapi/v1.0.0/upgrade/add", json_body={"macs": macs})


@mcp.tool()
def get_network_overview(network_id: int | None = None) -> dict[str, Any]:
    """Get high-level network overview (online/offline APs, switches, routers, wired & wireless client counts)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/statistics/monitor/device/all", json_body={"networkId": str(nid)})


# =============================================================================
# Bandwidth Rules
# =============================================================================


@mcp.tool()
def list_bandwidth_rules(network_id: int | None = None, page_num: int = 1, page_size: int = 50) -> dict[str, Any]:
    """List bandwidth rules configured in a GWN network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/bandwidth/list",
        json_body={"networkId": nid, "pageNum": page_num, "pageSize": min(max(1, page_size), 200)},
    )


@mcp.tool()
def get_bandwidth_rule(rule_id: int, network_id: int | None = None) -> dict[str, Any]:
    """Get details for a specific bandwidth rule ID."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/bandwidth/info", json_body={"networkId": nid, "id": rule_id})


@mcp.tool()
def save_bandwidth_rule(
    name: str,
    upstream_rate_kbps: int | None = None,
    downstream_rate_kbps: int | None = None,
    rule_id: int | None = None,
    schedule_id: int | None = None,
    network_id: int | None = None,
) -> dict[str, Any]:
    """Create or update a bandwidth rule (pass rule_id to edit an existing rule)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {"networkId": nid, "name": name}
    if rule_id is not None:
        body["id"] = rule_id
    if schedule_id is not None:
        body["scheduleId"] = schedule_id
    if upstream_rate_kbps is not None:
        body["upstreamRate"] = upstream_rate_kbps
    if downstream_rate_kbps is not None:
        body["downstreamRate"] = downstream_rate_kbps
    return c.request("POST", "/oapi/v1.0.0/bandwidth/save", json_body=body)


@mcp.tool()
def delete_bandwidth_rule(
    rule_id: int,
    network_id: int | None = None,
    force: bool = False,
    confirm: bool = False,
) -> dict[str, Any]:
    """Delete a bandwidth rule by ID (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"delete_bandwidth_rule({rule_id})")
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/bandwidth/delete",
        json_body={"networkId": nid, "id": rule_id, "isCheck": not force, "force": force},
    )


# =============================================================================
# Alerts, Change Log, Inventory & Device Groups
# =============================================================================


@mcp.tool()
def list_alerts(
    network_id: int | None = None,
    alert_type: str = "",
    search: str = "",
    start_date_ms: str = "",
    end_date_ms: str = "",
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List GWN Manager alerts (system, performance, security, network)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    flt: dict[str, Any] = {}
    if alert_type:
        flt["type"] = alert_type
    if start_date_ms:
        flt["startDate"] = start_date_ms
    if end_date_ms:
        flt["endDate"] = end_date_ms
    body: dict[str, Any] = {
        "networkId": nid,
        "pageNum": page_num,
        "pageSize": min(max(1, page_size), 100),
        "filter": flt,
    }
    if search:
        body["search"] = search
    return c.request("POST", "/oapi/v1.0.0/alert/list", json_body=body)


@mcp.tool()
def get_alert_overview(network_ids: list[int] | None = None) -> dict[str, Any]:
    """Get alert summary overview across one or more networks."""
    body: dict[str, Any] = {}
    if network_ids:
        body["ids"] = network_ids
    return _get_client().request("POST", "/oapi/v1.0.0/network/alert/overview", json_body=body)


@mcp.tool()
def list_change_log(
    search: str = "",
    start_date_ms: int | None = None,
    end_date_ms: int | None = None,
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """Get GWN Manager administrator change/audit log (past month)."""
    body: dict[str, Any] = {"pageNum": page_num, "pageSize": min(max(1, page_size), 100)}
    if search:
        body["search"] = search
    if start_date_ms is not None:
        body["startDate"] = start_date_ms
    if end_date_ms is not None:
        body["endDate"] = end_date_ms
    return _get_client().request("POST", "/oapi/v1.0.0/user/changeLog", json_body=body)


@mcp.tool()
def list_inventory(
    search: str = "",
    device_model: str = "",
    device_type: str = "",
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List GWN hardware inventory (filterable by device_model: 'ap', 'switch', 'router', or device_type)."""
    body: dict[str, Any] = {"pageNum": page_num, "pageSize": min(max(1, page_size), 100)}
    if search:
        body["search"] = search
    flt: dict[str, Any] = {}
    if device_model:
        flt["deviceModel"] = device_model
    if device_type:
        flt["deviceType"] = device_type
    if flt:
        body["filter"] = flt
    return _get_client().request("POST", "/oapi/v1.0.0/inventory/list", json_body=body)


@mcp.tool()
def list_device_groups(network_id: int | None = None, include_full_list: bool = True) -> dict[str, Any]:
    """List device groups (sites) in a GWN network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/site/list",
        json_body={"networkId": nid, "deviceGroupList": include_full_list},
    )


@mcp.tool()
def list_device_group_devices(
    site_id: int,
    network_id: int | None = None,
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List devices belonging to a specific device group (site)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/site/device/list",
        json_body={"networkId": nid, "siteId": site_id, "pageNum": page_num, "pageSize": min(max(1, page_size), 100)},
    )


@mcp.tool()
def get_device_group_info(site_id: int, network_id: int | None = None) -> dict[str, Any]:
    """Get detailed information for a specific device group (site)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/site/info", json_body={"networkId": nid, "id": site_id})


@mcp.tool()
def create_device_group(
    name: str,
    network_id: int | None = None,
    parent_id: int | None = None,
    macs: list[str] | None = None,
    description: str = "",
    business_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a device group (site), optionally with switch/AP pre-provisioning businessConfig."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {"networkId": str(nid), "name": name}
    if parent_id is not None:
        body["parentId"] = parent_id
    if macs:
        body["macs"] = macs
    if description:
        body["description"] = description
    if business_config is not None:
        body["businessConfig"] = business_config
    return c.request("POST", "/oapi/v1.0.0/site/add", json_body=body)


@mcp.tool()
def edit_device_group(
    site_id: str,
    name: str,
    network_id: int | None = None,
    parent_id: int | None = None,
    macs: str | list[str] | None = None,
    description: str = "",
    business_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Edit a device group (site), including switch port pre-provisioning or AP config templates."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {"networkId": str(nid), "id": str(site_id), "name": name}
    if parent_id is not None:
        body["parentId"] = parent_id
    if macs is not None:
        body["macs"] = macs
    if description:
        body["description"] = description
    if business_config is not None:
        body["businessConfig"] = business_config
    return c.request("POST", "/oapi/v1.0.0/site/edit", json_body=body)


@mcp.tool()
def delete_device_group(
    site_id: int,
    network_id: int | None = None,
    target_id: int | None = None,
    confirm: bool = False,
) -> dict[str, Any]:
    """Delete a device group (site) (DESTRUCTIVE: requires confirm=True). Pass target_id if devices must move."""
    _require_confirm(confirm, f"delete_device_group({site_id})")
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {"networkId": nid, "siteId": site_id}
    if target_id is not None:
        body["targetId"] = target_id
    return c.request("POST", "/oapi/v1.0.0/site/delete", json_body=body)


@mcp.tool()
def transfer_devices_to_group(
    site_id: int,
    target_id: int,
    macs: list[str],
    network_id: int | None = None,
) -> dict[str, Any]:
    """Transfer one or more devices from one device group (site_id) to another (target_id)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/site/transfer",
        json_body={"networkId": nid, "siteId": site_id, "targetId": target_id, "macs": macs},
    )


# =============================================================================
# PPSK & RADIUS Profiles
# =============================================================================


@mcp.tool()
def list_ppsk_groups(network_id: int | None = None, page_num: int = 1, page_size: int = 50) -> dict[str, Any]:
    """List Private Pre-Shared Key (PPSK) groups in a GWN network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/ppsk/group/list",
        json_body={"networkId": nid, "pageNum": page_num, "pageSize": min(max(1, page_size), 200)},
    )


@mcp.tool()
def get_ppsk_group(group_id: int, network_id: int | None = None) -> dict[str, Any]:
    """Get detailed PPSK group info (Wi-Fi passwords are redacted)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return _redact_secrets(c.request("POST", "/oapi/v1.0.0/ppsk/group/info", json_body={"networkId": nid, "id": group_id}))


@mcp.tool()
def save_ppsk_group(
    name: str,
    ppsk_item_list: list[dict[str, Any]],
    group_id: int | None = None,
    network_id: int | None = None,
) -> dict[str, Any]:
    """Create or edit a PPSK group (/oapi/v1.0.0/ppsk/group/save)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {"networkId": nid, "name": name, "ppskItemList": ppsk_item_list}
    if group_id is not None:
        body["id"] = group_id
    return c.request("POST", "/oapi/v1.0.0/ppsk/group/save", json_body=body)


@mcp.tool()
def delete_ppsk_group(group_id: int, network_id: int | None = None, confirm: bool = False) -> dict[str, Any]:
    """Delete a PPSK group by ID (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"delete_ppsk_group({group_id})")
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/ppsk/group/delete", json_body={"networkId": nid, "id": group_id})


@mcp.tool()
def get_ppsk_item(item_id: int, network_id: int | None = None) -> dict[str, Any]:
    """Get a single PPSK item by ID (Wi-Fi password is redacted)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return _redact_secrets(c.request("POST", "/oapi/v1.0.0/ppsk/group/item/info", json_body={"networkId": nid, "id": item_id}))


@mcp.tool()
def add_ppsk_item(
    group_id: str,
    account_name: str,
    password: str,
    max_stas: int,
    vlan: str,
    open_rate: str = "0",
    urate: str = "0",
    drate: str = "0",
    mac: str = "",
    network_id: int | None = None,
) -> dict[str, Any]:
    """Add a PPSK item (account/passphrase/VLAN mapping) to a PPSK group."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {
        "networkId": nid,
        "groupId": str(group_id),
        "accountName": account_name,
        "password": password,
        "maxStas": max_stas,
        "openRate": str(open_rate),
        "urate": str(urate),
        "drate": str(drate),
        "vlan": str(vlan),
    }
    if mac:
        body["mac"] = mac
    return c.request("POST", "/oapi/v1.0.0/ppsk/group/item/add", json_body=body)


@mcp.tool()
def edit_ppsk_item(
    item_id: int,
    account_name: str,
    password: str,
    max_stas: int,
    vlan: str,
    open_rate: str = "0",
    urate: str = "0",
    drate: str = "0",
    mac: str = "",
) -> dict[str, Any]:
    """Edit an existing PPSK item by ID."""
    body: dict[str, Any] = {
        "id": item_id,
        "accountName": account_name,
        "password": password,
        "maxStas": max_stas,
        "openRate": str(open_rate),
        "urate": str(urate),
        "drate": str(drate),
        "vlan": str(vlan),
    }
    if mac:
        body["mac"] = mac
    return _get_client().request("POST", "/oapi/v1.0.0/ppsk/group/item/edit", json_body=body)


@mcp.tool()
def delete_ppsk_item(item_id: int, network_id: int | None = None, confirm: bool = False) -> dict[str, Any]:
    """Delete a PPSK item by ID (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"delete_ppsk_item({item_id})")
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/ppsk/group/item/delete", json_body={"networkId": nid, "id": item_id})


@mcp.tool()
def list_radius_profiles(network_id: int | None = None, page_num: int = 1, page_size: int = 50) -> dict[str, Any]:
    """List RADIUS server profiles configured in a GWN network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/radius/list",
        json_body={"networkId": nid, "pageNum": page_num, "pageSize": min(max(1, page_size), 100)},
    )


@mcp.tool()
def get_radius_profile(profile_id: int) -> dict[str, Any]:
    """Get details for a RADIUS profile (shared secrets are redacted)."""
    return _redact_secrets(_get_client().request("POST", "/oapi/v1.0.0/radius/show", json_body={"id": profile_id}))


@mcp.tool()
def add_radius_profile(config: dict[str, Any], network_id: int | None = None) -> dict[str, Any]:
    """Add a RADIUS server profile (/oapi/v1.0.0/radius/add). networkId is filled automatically if omitted."""
    c = _get_client()
    body = dict(config)
    if "networkId" not in body:
        body["networkId"] = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/radius/add", json_body=body)


@mcp.tool()
def edit_radius_profile(config: dict[str, Any], network_id: int | None = None) -> dict[str, Any]:
    """Edit an existing RADIUS server profile (/oapi/v1.0.0/radius/edit). Must include profile 'id'."""
    c = _get_client()
    body = dict(config)
    if "networkId" not in body:
        body["networkId"] = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/radius/edit", json_body=body)


@mcp.tool()
def delete_radius_profiles(profile_ids: list[int], network_id: int | None = None, confirm: bool = False) -> dict[str, Any]:
    """Delete one or more RADIUS server profiles by ID list (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"delete_radius_profiles({profile_ids})")
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/radius/delete", json_body={"networkId": nid, "ids": profile_ids})


# =============================================================================
# Router & WAN (GWN70xx Routers)
# =============================================================================


@mcp.tool()
def edit_router_config(config: dict[str, Any]) -> dict[str, Any]:
    """Edit GWN router configuration (/oapi/v1.0.0/router/config: ports, radios, band steering, LED, acceleration)."""
    return _get_client().request("POST", "/oapi/v1.0.0/router/config", json_body=config)


@mcp.tool()
def list_wans(
    network_id: int | None = None,
    search: str = "",
    page_num: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List WAN interfaces configured on GWN routers in a network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    body: dict[str, Any] = {
        "networkId": nid,
        "pageNum": page_num,
        "pageSize": min(max(10, page_size), 200),
    }
    if search:
        body["search"] = search
    return c.request("POST", "/oapi/v1.0.0/wan/list", json_body=body)


@mcp.tool()
def list_wan_ports(
    device_type: int,
    device_value: str,
    network_id: int | None = None,
) -> dict[str, Any]:
    """Get available WAN ports and LANs for a router device (device_type=0, MAC) or device group (device_type=1, siteId)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/wan/port/list",
        json_body={"networkId": nid, "device": {"type": device_type, "deviceValue": str(device_value)}},
    )


@mcp.tool()
def get_wan_info(wan_id: int, network_id: int | None = None) -> dict[str, Any]:
    """Get detailed configuration for a WAN interface (PPPoE/DDNS passwords redacted)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return _redact_secrets(c.request("POST", "/oapi/v1.0.0/wan/info", json_body={"networkId": nid, "id": wan_id}))


@mcp.tool()
def add_wan(config: dict[str, Any], network_id: int | None = None) -> dict[str, Any]:
    """Add a WAN interface configuration (/oapi/v1.0.0/wan/add). networkId is filled automatically if omitted."""
    c = _get_client()
    body = dict(config)
    if "networkId" not in body:
        body["networkId"] = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/wan/add", json_body=body)


@mcp.tool()
def edit_wan(config: dict[str, Any], network_id: int | None = None) -> dict[str, Any]:
    """Edit an existing WAN interface configuration (/oapi/v1.0.0/wan/edit). Must include WAN 'id'."""
    c = _get_client()
    body = dict(config)
    if "networkId" not in body:
        body["networkId"] = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/wan/edit", json_body=body)


@mcp.tool()
def delete_wan(wan_id: int, network_id: int | None = None, confirm: bool = False) -> dict[str, Any]:
    """Delete a WAN interface by ID (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"delete_wan({wan_id})")
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request("POST", "/oapi/v1.0.0/wan/delete", json_body={"networkId": nid, "id": wan_id})


# =============================================================================
# Subscriptions / Push Webhooks, Reseller Channel, URL Access Log & Organizations
# =============================================================================


@mcp.tool()
def get_subscription_options() -> dict[str, Any]:
    """Query supported webhook subscription types and alert options."""
    return _get_client().request("POST", "/oapi/v1.0.0/subscribe/available_options")


@mcp.tool()
def get_subscriptions() -> dict[str, Any]:
    """Query currently configured push/webhook subscriptions."""
    return _get_client().request("POST", "/oapi/v1.0.0/subscribe/info")


@mcp.tool()
def save_subscription(callback_url: str, subscribe_list: list[dict[str, Any]]) -> dict[str, Any]:
    """Create or update alert/BLE push webhook subscriptions (/oapi/v1.0.0/subscribe/save)."""
    return _get_client().request(
        "POST",
        "/oapi/v1.0.0/subscribe/save",
        json_body={"callbackUrl": callback_url, "subscribeList": subscribe_list},
    )


@mcp.tool()
def delete_subscriptions(network_id_list: list[int], confirm: bool = False) -> dict[str, Any]:
    """Delete webhook subscriptions for the given network IDs (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"delete_subscriptions({network_id_list})")
    return _get_client().request(
        "POST",
        "/oapi/v1.0.0/subscribe/delete",
        json_body={"networkIdList": network_id_list},
    )


@mcp.tool()
def assign_reseller_devices(site_id: int, macs: list[str], network_id: int | None = None) -> dict[str, Any]:
    """Assign devices from reseller channel to a network and device group."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/assign/network",
        json_body={"networkId": nid, "siteId": site_id, "macs": macs},
    )


@mcp.tool()
def download_url_access_log(download_timestamp_ms: int, network_id: int | None = None) -> dict[str, Any]:
    """Export URL access log for a given 13-digit timestamp (/oapi/v1.0.0/url/log/download)."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    return c.request(
        "POST",
        "/oapi/v1.0.0/url/log/download",
        json_body={"networkId": nid, "downloadTimestamp": download_timestamp_ms},
    )


@mcp.tool()
def list_organizations(search: str = "") -> dict[str, Any]:
    """List organizations in GWN.Cloud / GWN Manager (optionally filter by name)."""
    return _get_client().request("POST", "/oapi/v1.0.0/organization/list", json_body={"search": search})


@mcp.tool()
def get_organization_info(organization_id: int) -> dict[str, Any]:
    """Get details for a specific organization ID."""
    return _get_client().request("POST", "/oapi/v1.0.0/organization/info", json_body={"id": organization_id})


@mcp.tool()
def create_organization(name: str, account_ids: list[int] | None = None) -> dict[str, Any]:
    """Create a new organization."""
    body: dict[str, Any] = {"name": name}
    if account_ids is not None:
        body["accountIds"] = account_ids
    return _get_client().request("POST", "/oapi/v1.0.0/organization/add", json_body=body)


@mcp.tool()
def edit_organization(organization_id: int, name: str, account_ids: list[int] | None = None) -> dict[str, Any]:
    """Edit an existing organization's name and admin account IDs."""
    body: dict[str, Any] = {"id": organization_id, "name": name}
    if account_ids is not None:
        body["accountIds"] = account_ids
    return _get_client().request("POST", "/oapi/v1.0.0/organization/edit", json_body=body)


@mcp.tool()
def delete_organization(organization_id: int, confirm: bool = False) -> dict[str, Any]:
    """Delete an organization by ID (DESTRUCTIVE: requires confirm=True)."""
    _require_confirm(confirm, f"delete_organization({organization_id})")
    return _get_client().request("POST", "/oapi/v1.0.0/organization/delete", json_body={"id": organization_id})


@mcp.tool()
def sort_organization(organization_id: int, target_priority: int) -> dict[str, Any]:
    """Update display sort priority of an organization."""
    return _get_client().request(
        "POST",
        "/oapi/v1.0.0/organization/sort",
        json_body={"organizationId": organization_id, "targetPriority": target_priority},
    )


# =============================================================================
# Common & Raw Escape Hatch
# =============================================================================


@mcp.tool()
def list_schedules_and_policies(network_id: int | None = None) -> dict[str, Any]:
    """List Wi-Fi schedules and time policies configured in a GWN network."""
    c = _get_client()
    nid = c.resolve_network_id(network_id)
    schedules = c.request("POST", "/oapi/v1.0.0/schedule/list", json_body={"networkId": str(nid)})
    policies = c.request(
        "POST",
        "/oapi/v1.0.0/policy/list",
        json_body={"networkId": nid, "pageNum": 1, "pageSize": 50},
    )
    return {"schedules": schedules, "policies": policies}


@mcp.tool()
def list_countries() -> dict[str, Any]:
    """List supported country codes in GWN Manager."""
    return _get_client().request("GET", "/oapi/v1.0.0/country")


@mcp.tool()
def list_timezones() -> dict[str, Any]:
    """List supported timezones in GWN Manager."""
    return _get_client().request("GET", "/oapi/v1.0.0/timezone")


@mcp.tool()
def list_users() -> dict[str, Any]:
    """List GWN Manager user accounts available to bind to networks."""
    return _get_client().request("GET", "/oapi/v1.0.0/user/list")


@mcp.tool()
def gwn_raw_api_call(
    method: str,
    endpoint: str,
    query_params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Call any GWN Manager OpenAPI endpoint under /oapi/ directly with automatic OAuth + SHA-256 signing.

    Useful for newly added or undocumented GWN Manager OpenAPI endpoints.
    """
    ep = endpoint if endpoint.startswith("/") else f"/{endpoint}"
    if not ep.startswith("/oapi/"):
        raise ValueError("endpoint must start with '/oapi/'")
    return _get_client().request(method.upper(), ep, query_params=query_params, json_body=json_body)


def main() -> None:
    """Entry point for the grandstream-gwn-mcp console script."""
    mcp.run()


if __name__ == "__main__":
    main()
