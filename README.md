# Grandstream GWN Manager / GWN.Cloud MCP Server

A comprehensive [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server providing **100% coverage of the Grandstream GWN OpenAPI** (`122 / 122` documented endpoints across **117 MCP tools**), compatible with both on-premise **GWN Manager** and **GWN.Cloud / GDMS Networking**.

Built with zero third-party HTTP dependencies beyond the official `mcp` Python SDK.

---

## Features

- **Full API Coverage (117 tools):**
  - **Switches & Port Profiles:** Inspect per-port config/status/traffic across single or all switches, configure VLANs/STP/storm control/802.1X/port isolation/mirroring/admin state, manage global switch settings, and execute switch CLI commands with automatic output polling.
  - **Access Points & Devices:** List/inspect APs & switches (`v1` & `v2`), adopt, edit radio/channel/power/band-steering config, move, firmware check/upgrade, location, reboot, reset, delete, return.
  - **SSIDs, PPSK & RADIUS:** Full CRUD for Wi-Fi SSIDs, Private Pre-Shared Key (PPSK) groups/items, and RADIUS server profiles.
  - **Clients & Access Lists:** Live & historical client lists, detailed client telemetry, geoanalytics RSSI, rename, block/unblock, usage reset, global captive-portal bypass, and MAC allow/block lists.
  - **Captive Portal & Vouchers:** Portal listing, guest pass/kick, online & historical guest lists, CSV export, voucher groups/vouchers CRUD, renewal, page config, and logo upload (multipart MD5 signing).
  - **Bandwidth Rules, Statistics & Site Survey:** Network/AP/SSID client & bandwidth time-series stats, network overview, bandwidth rule CRUD, neighboring Wi-Fi site surveys.
  - **Routers & WANs:** Router configuration and full WAN interface CRUD (DHCP/Static/PPPoE/IPv6/DDNS/DMZ/UPnP).
  - **Alerts, Audit Log, Inventory, Device Groups, Subscriptions & Organizations:** Full coverage including switch pre-provisioning templates, push webhook subscriptions, change logs, and multi-org management.
  - **Escape Hatch (`gwn_raw_api_call`):** Call any `/oapi/*` endpoint directly with automatic OAuth2 and SHA-256 request signing.
- **Automatic OAuth2 + SHA-256 Signing:** Automatically obtains and caches `/oauth/token` (`client_credentials`), refreshes expired tokens on `401` / `retCode=50003`, and computes Grandstream's SHA-256 query/body and MD5 multipart signatures.
- **Built-In Safety Guardrails:**
  - Destructive and disruptive tools (`delete_*`, `reboot_aps`, `reset_aps`, `return_devices`, `upgrade_devices`) require explicit `confirm=True`.
  - Sensitive credential fields (`password`, `secret`, `psk`, `passphrase`, `wpaKey`, `wepKey`) are recursively redacted from read responses (`get_ssid_config`, `get_radius_profile`, `get_ppsk_group`, `get_ppsk_item`, `get_wan_info`).

---

## Prerequisites

1. **Enable API Developer Mode** in GWN Manager or GWN.Cloud:
   - Log in to your GWN Manager web UI (or GWN.Cloud).
   - Navigate to **Global / System → API Developer** and enable **API Developer Mode**.
   - Note your **App ID** (`GWN_APP_ID`) and **Secret Key** (`GWN_SECRET_KEY`).
2. **Python 3.10+** and [`uv`](https://docs.astral.sh/uv/) (recommended) or `pip`.

---

## Configuration

Set the following environment variables (never commit secrets to version control):

| Variable | Required | Description |
|---|---|---|
| `GWN_URL` | Yes | Base URL of your GWN Manager or GWN.Cloud instance (e.g. `https://gwn.example.com` or `https://192.0.2.10:8443` or `https://www.gwn.cloud`) |
| `GWN_APP_ID` | Yes | API Developer App ID |
| `GWN_SECRET_KEY` | Yes | API Developer Secret Key |
| `GWN_VERIFY_SSL` | No | `true` or `false` (defaults to `true` for hostnames, `false` for raw IP addresses) |

---

## Quick Start with MCP Clients

### Using `uvx` directly from GitHub

Add this entry to your MCP client configuration (`mcp_config.json`, `claude_desktop_config.json`, Cursor MCP settings, etc.):

```json
{
  "mcpServers": {
    "gwn-manager": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/R-j-walker/grandstream-gwn-mcp",
        "grandstream-gwn-mcp"
      ],
      "env": {
        "GWN_URL": "https://gwn.example.com",
        "GWN_APP_ID": "YOUR_APP_ID",
        "GWN_SECRET_KEY": "YOUR_SECRET_KEY"
      }
    }
  }
}
```

### Local Development Install

```bash
git clone https://github.com/R-j-walker/grandstream-gwn-mcp.git
cd grandstream-gwn-mcp
uv sync --extra dev
uv run pytest
```

Run the server directly over stdio:

```bash
uv run grandstream-gwn-mcp
```

---

## API Coverage Summary

Based on the official [Grandstream GWN OpenAPI Documentation](https://doc.grandstream.dev/GWN-API/EN/):

| Category | Endpoints Covered | Key Tools |
|---|---|---|
| **Token** | Automatic | OAuth2 `client_credentials` token caching & auto-refresh |
| **Switch** | 6 / 6 | `get_switch_ports`, `get_all_switch_ports`, `configure_switch_port`, `run_switch_cli_command`, `get_switch_cli_result`, `configure_global_switch_settings` |
| **Devices / APs** | 15 / 15 | `list_aps`, `get_ap_info`, `get_ap_info_v2`, `get_device_info`, `get_ap_channels`, `add_ap`, `edit_ap_config`, `edit_device_location`, `move_aps`, `reboot_aps`, `reset_aps`, `delete_aps`, `return_devices`, `get_recommended_firmware`, `upgrade_devices` |
| **Networks** | 6 / 6 | `list_networks`, `get_network_detail`, `create_network`, `update_network`, `delete_network`, `move_networks` |
| **SSIDs** | 6 / 6 | `list_ssids`, `list_ssids_simple`, `get_ssid_config`, `create_ssid`, `update_ssid`, `delete_ssid` |
| **Clients** | 8 / 8 | `list_clients`, `get_client_info`, `list_client_history`, `edit_client`, `set_client_block`, `clear_client_usage`, `get_client_geoanalytics`, `set_client_global_bypass` |
| **Access Lists** | 3 / 3 | `list_access_lists`, `get_access_list_info`, `edit_access_list` |
| **Captive Portal** | 6 / 6 | `list_portals`, `portal_pass_client`, `portal_kick_client`, `list_online_portal_guests`, `list_portal_guests`, `export_portal_guests_csv` |
| **Vouchers** | 10 / 10 | `list_voucher_groups`, `create_voucher_group`, `delete_voucher_groups`, `list_vouchers`, `get_voucher_states`, `renew_voucher`, `delete_voucher`, `get_voucher_page`, `save_voucher_page`, `upload_voucher_logo` |
| **Statistics** | 7 / 7 | `get_statistics` (network/AP/SSID client & bandwidth), `get_network_overview` |
| **Site Survey** | 2 / 2 | `list_site_survey`, `trigger_site_survey` |
| **Common** | 6 / 6 | `list_port_profiles`, `list_schedules_and_policies`, `list_countries`, `list_timezones`, `list_users` |
| **Bandwidth Rules** | 4 / 4 | `list_bandwidth_rules`, `get_bandwidth_rule`, `save_bandwidth_rule`, `delete_bandwidth_rule` |
| **PPSK** | 8 / 8 | `list_ppsk_groups`, `get_ppsk_group`, `save_ppsk_group`, `delete_ppsk_group`, `get_ppsk_item`, `add_ppsk_item`, `edit_ppsk_item`, `delete_ppsk_item` |
| **RADIUS** | 5 / 5 | `list_radius_profiles`, `get_radius_profile`, `add_radius_profile`, `edit_radius_profile`, `delete_radius_profiles` |
| **Router & WAN** | 7 / 7 | `edit_router_config`, `list_wans`, `list_wan_ports`, `get_wan_info`, `add_wan`, `edit_wan`, `delete_wan` |
| **Device Groups** | 7 / 7 | `list_device_groups`, `get_device_group_info`, `list_device_group_devices`, `create_device_group`, `edit_device_group`, `delete_device_group`, `transfer_devices_to_group` |
| **Alerts & Audit** | 4 / 4 | `list_alerts`, `get_alert_overview`, `list_change_log`, `list_inventory` |
| **Subscriptions, Reseller, URL Log & Orgs** | 12 / 12 | `get_subscription_options`, `get_subscriptions`, `save_subscription`, `delete_subscriptions`, `assign_reseller_devices`, `download_url_access_log`, `list_organizations`, `get_organization_info`, `create_organization`, `edit_organization`, `delete_organization`, `sort_organization` |
| **Raw API** | — | `gwn_raw_api_call` |

---

## License

[MIT](LICENSE)
