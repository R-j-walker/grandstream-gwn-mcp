from __future__ import annotations

import hashlib
import io
import json
import urllib.parse
from unittest.mock import patch

import pytest

from grandstream_gwn_mcp import server


class _FakeResponse:
    def __init__(self, payload: dict) -> None:
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


@pytest.fixture(autouse=True)
def _reset_client(monkeypatch):
    monkeypatch.setenv("GWN_URL", "https://gwn.example.com")
    monkeypatch.setenv("GWN_APP_ID", "100000")
    monkeypatch.setenv("GWN_SECRET_KEY", "test-secret-key-0000000000000000")
    server._client = None
    yield
    server._client = None


def test_signature_get_and_post_matches_grandstream_spec():
    captured_requests = []

    def fake_urlopen(req, timeout=15, context=None):
        captured_requests.append(req)
        if req.full_url.endswith("/oauth/token"):
            return _FakeResponse({"access_token": "tok-abc-123", "expires_in": 3600})
        return _FakeResponse({"retCode": 0, "msg": "", "data": {"result": [{"id": 1}]}})

    with patch("urllib.request.urlopen", side_effect=fake_urlopen), patch("time.time", return_value=1700000000.0):
        c = server._get_client()
        # 1. GET without body
        res_get = c.request("GET", "/oapi/v1.0.0/network/list", query_params={"pageNum": 1, "pageSize": 10})
        assert res_get["retCode"] == 0

        # 2. POST with JSON body
        body = {"networkId": 1, "pageNum": 1}
        res_post = c.request("POST", "/oapi/v1.0.0/ap/list", json_body=body)
        assert res_post["retCode"] == 0

    # Token should be fetched once and cached for second request
    assert len(captured_requests) == 3

    # Verify GET signature
    get_qs = urllib.parse.parse_qs(urllib.parse.urlparse(captured_requests[1].full_url).query)
    assert "secretKey" not in get_qs
    expected_get_src = (
        "&access_token=tok-abc-123&appID=100000&pageNum=1&pageSize=10"
        "&secretKey=test-secret-key-0000000000000000&timestamp=1700000000000&"
    )
    assert get_qs["signature"][0] == hashlib.sha256(expected_get_src.encode()).hexdigest()

    # Verify POST signature with body hash
    post_qs = urllib.parse.parse_qs(urllib.parse.urlparse(captured_requests[2].full_url).query)
    raw_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
    body_hash = hashlib.sha256(raw_body).hexdigest()
    expected_post_src = (
        "&access_token=tok-abc-123&appID=100000"
        "&secretKey=test-secret-key-0000000000000000&timestamp=1700000000000"
        f"&{body_hash}&"
    )
    assert post_qs["signature"][0] == hashlib.sha256(expected_post_src.encode()).hexdigest()


def test_token_auto_refreshes_on_retcode_50003():
    calls = {"token": 0, "api": 0}

    def fake_urlopen(req, timeout=15, context=None):
        if req.full_url.endswith("/oauth/token"):
            calls["token"] += 1
            return _FakeResponse({"access_token": f"tok-{calls['token']}", "expires_in": 3600})
        calls["api"] += 1
        if calls["api"] == 1:
            return _FakeResponse({"retCode": 50003, "msg": "Authentication Failure"})
        return _FakeResponse({"retCode": 0, "data": {"ok": True}})

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        res = server.list_countries()

    assert res["retCode"] == 0
    assert calls["token"] == 2
    assert calls["api"] == 2


def test_upload_voucher_logo_signs_file_md5(tmp_path):
    logo = tmp_path / "logo.png"
    logo_bytes = b"\x89PNG\r\n\x1a\nfake-image-bytes"
    logo.write_bytes(logo_bytes)
    expected_md5 = hashlib.md5(logo_bytes).hexdigest().lower()

    captured = []

    def fake_urlopen(req, timeout=15, context=None):
        captured.append(req)
        if req.full_url.endswith("/oauth/token"):
            return _FakeResponse({"access_token": "tok-up", "expires_in": 3600})
        return _FakeResponse({"retCode": 0, "data": {"logoFileId": 42}})

    with patch("urllib.request.urlopen", side_effect=fake_urlopen), patch("time.time", return_value=1700000000.0):
        res = server.upload_voucher_logo(str(logo), network_id=1)

    assert res["data"]["logoFileId"] == 42
    upload_req = captured[1]
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(upload_req.full_url).query)
    expected_src = (
        f"&access_token=tok-up&appID=100000&file={expected_md5}"
        "&networkId=1&secretKey=test-secret-key-0000000000000000&timestamp=1700000000000&"
    )
    assert qs["signature"][0] == hashlib.sha256(expected_src.encode()).hexdigest()


def test_destructive_tools_require_confirm():
    destructive_calls = [
        lambda: server.delete_network(1),
        lambda: server.reboot_aps(["02:00:00:00:00:01"]),
        lambda: server.reset_aps(["02:00:00:00:00:01"]),
        lambda: server.delete_aps(["02:00:00:00:00:01"]),
        lambda: server.return_devices(["02:00:00:00:00:01"]),
        lambda: server.upgrade_devices(["02:00:00:00:00:01"]),
        lambda: server.delete_ssid(1),
        lambda: server.delete_voucher_groups([1], network_id=1),
        lambda: server.delete_voucher(1, network_id=1),
        lambda: server.delete_bandwidth_rule(1, network_id=1),
        lambda: server.delete_device_group(1, network_id=1),
        lambda: server.delete_ppsk_group(1, network_id=1),
        lambda: server.delete_ppsk_item(1, network_id=1),
        lambda: server.delete_radius_profiles([1], network_id=1),
        lambda: server.delete_wan(1, network_id=1),
        lambda: server.delete_subscriptions([1]),
        lambda: server.delete_organization(1),
    ]
    for fn in destructive_calls:
        with pytest.raises(ValueError, match="confirm=True"):
            fn()


def test_secret_redaction_recursive():
    sample = {
        "retCode": 0,
        "data": {
            "name": "Corp",
            "ssidWpaKey": "super-secret-wifi",
            "nested": [{"pppoePassword": "isp-password", "user": "alice", "secret": "rad-sec"}],
        },
    }
    redacted = server._redact_secrets(sample)
    assert redacted["data"]["name"] == "Corp"
    assert redacted["data"]["ssidWpaKey"] == "<REDACTED>"
    assert redacted["data"]["nested"][0]["pppoePassword"] == "<REDACTED>"
    assert redacted["data"]["nested"][0]["secret"] == "<REDACTED>"
    assert redacted["data"]["nested"][0]["user"] == "alice"


def test_raw_api_call_rejects_non_oapi_paths():
    with pytest.raises(ValueError, match="/oapi/"):
        server.gwn_raw_api_call("GET", "/oauth/token")


def test_all_117_tools_registered():
    tools = server.mcp._tool_manager.list_tools()
    assert len(tools) == 117
