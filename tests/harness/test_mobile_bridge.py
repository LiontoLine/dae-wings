# ruff: noqa: RUF001
"""End-to-end tests for Route A Android Companion Bridge, Tailscale auth,
Share intake, Notification Radar, Floating Bubble status, Accessibility gating,
and Multi-Platform Release packaging structure.
"""

from __future__ import annotations

import base64
import json
import shutil
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from fastapi.testclient import TestClient

from daedalus.config import ServiceSettings, Settings, WorkspaceSettings
from daedalus.harness.radar import local_day_iso
from daedalus.service.access import AccessControl, _allowed_peer
from daedalus.service.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_settings(tmp_path: Path, *, host: str = "127.0.0.1", auth_required: bool = False) -> Settings:
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    return Settings(
        workspace=WorkspaceSettings(root=str(ws)),
        service=ServiceSettings(host=host, port=13475, auth_required=auth_required),
    )


def test_tailscale_ip_range_and_device_token_auth(tmp_path: Path) -> None:
    # 1. CGNAT / Tailscale 100.64.0.0/10 is allowed for remote LAN/mesh access
    assert _allowed_peer("100.64.12.34") is True
    assert _allowed_peer("100.127.255.1") is True
    assert _allowed_peer("198.51.100.25") is False

    # 2. Configure host auth password and issue hashed device Bearer token (0600 mode)
    settings = _make_settings(tmp_path, host="0.0.0.0", auth_required=True)
    guard = AccessControl(settings)
    guard.save_password("SuperSecretPass123!")
    issued = guard.issue_device_token(name="Pixel 9 Pro", platform="android")
    raw_token = issued["token"]
    dev_id = issued["device"]["device_id"]
    assert raw_token.startswith("dwdev_")
    assert guard.valid_device_token(raw_token) is True

    dev_file = settings.workspace.root_path / ".service" / "mobile_devices.json"
    assert dev_file.is_file()
    mode = stat.S_IMODE(dev_file.stat().st_mode)
    assert mode == 0o600
    assert raw_token not in dev_file.read_text(encoding="utf-8")

    # Public IP is always 403
    app_pub = create_app(settings)
    with TestClient(app_pub, client=("198.51.100.25", 50000)) as pub_client:
        res_pub = pub_client.get(
            "/api/dots/mobile/status",
            headers={"Authorization": f"Bearer {raw_token}"},
        )
        assert res_pub.status_code == 403

    # Tailscale IP without token is blocked (401), WITH Bearer token succeeds (200)
    app_ts = create_app(settings)
    live_guard = app_ts.state.access
    with TestClient(app_ts, client=("100.64.12.34", 50001)) as ts_client:
        res_anon = ts_client.get("/api/dots/mobile/status")
        assert res_anon.status_code == 401

        res_ok = ts_client.get(
            "/api/dots/mobile/status",
            headers={"Authorization": f"Bearer {raw_token}"},
        )
        assert res_ok.status_code == 200
        assert "headline" in res_ok.json()

        # Revoke token immediately blocks subsequent phone calls
        assert live_guard.revoke_device(dev_id) is True
        res_revoked = ts_client.get(
            "/api/dots/mobile/status",
            headers={"Authorization": f"Bearer {raw_token}"},
        )
        assert res_revoked.status_code == 401


def test_mobile_companion_end_to_end_flows(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    app = create_app(settings)

    with TestClient(app) as client:
        # 1. Pair device route issues deep-link & token, lists safely, and revokes
        pair_res = client.post(
            "/api/dots/mobile/devices",
            json={"name": "Xiaomi 15", "platform": "android", "capabilities": ["share", "notifications", "bubble", "accessibility"]},
        )
        assert pair_res.status_code == 201
        pair_data = pair_res.json()
        assert pair_data["token"].startswith("dwdev_")
        assert pair_data["pair_uri"].startswith("daewings://pair?server=")
        dev_id = pair_data["device"]["device_id"]

        listed = client.get("/api/dots/mobile/devices").json()["devices"]
        assert any(d["device_id"] == dev_id and "token" not in d for d in listed)

        # 2. System Share Sheet ingestion (text + attachment + secret scrubbing)
        note_b64 = base64.b64encode("架构评审纪要：重点确认权限边界。".encode("utf-8")).decode("ascii")
        share_res = client.post(
            "/api/dots/mobile/share",
            json={
                "title": "项目架构会议纪要",
                "text": "请整理下本周核心结论，勿泄露 sk-1234567890abcdefghijklmnop 密钥。",
                "url": "https://example.com/architecture",
                "filename": "../../evil-path.txt",
                "content_base64": note_b64,
                "source_app": "微信",
                "auto_chat": False,
            },
        )
        assert share_res.status_code == 201
        share_payload = share_res.json()
        assert share_payload["mission_id"].startswith("mission_")
        assert share_payload["dispatched"] is False
        saved_rel = share_payload["saved_file"]["path"]
        assert ".." not in saved_rel

        # Stored source file lives under read-only sources/ with scrubbed secret
        sources = client.get(f"/api/dots/missions/{share_payload['mission_id']}/sources").json()["sources"]
        assert len(sources) == 1
        src_detail = client.get(
            f"/api/dots/missions/{share_payload['mission_id']}/file",
            params={"path": saved_rel},
        ).json()
        assert "sk-1234567890abcdefghijklmnop" not in src_detail["content"]
        assert "架构评审纪要" in src_detail["content"]

        # 3. Whitelist Notification Capture: noise filtering + yesterday report rollup
        noise_res = client.post(
            "/api/dots/mobile/notifications",
            json={"app_package": "com.tencent.mm", "title": "hi", "body": ""},
        )
        assert noise_res.status_code == 201
        assert noise_res.json()["captured"] is False

        yday = local_day_iso(-1)
        notif_res = client.post(
            "/api/dots/mobile/notifications",
            json={
                "device_id": dev_id,
                "app_package": "com.tencent.mm",
                "app_label": "微信",
                "title": "王总：明早10点预算审批请确认",
                "body": "请在钉钉/飞书查看新版预算附件并待办跟进。",
                "posted_at": f"{yday}T09:30:00",
            },
        )
        assert notif_res.status_code == 201
        assert notif_res.json()["captured"] is True
        assert notif_res.json()["actionable"] is True

        # Deduplicate same day + package + title
        dup_res = client.post(
            "/api/dots/mobile/notifications",
            json={
                "device_id": dev_id,
                "app_package": "com.tencent.mm",
                "app_label": "微信",
                "title": "王总：明早10点预算审批请确认",
                "body": "请在钉钉/飞书查看新版预算附件并待办跟进。",
                "posted_at": f"{yday}T09:35:00",
            },
        )
        assert dup_res.status_code == 201
        assert dup_res.json()["notif_id"] == notif_res.json()["notif_id"]

        daily = client.get("/api/dots/radar/daily-report", params={"day": yday}).json()["report"]
        assert "王总：明早10点预算审批请确认" in daily["rendered_markdown"]

        # 4. Accessibility Cross-App Actions: strict AWAITING_APPROVAL gating for mutating steps
        ro_res = client.post(
            "/api/dots/mobile/actions",
            json={"target_app": "微信", "action_kind": "read_screen_summary", "reason": "读取当前界面"},
        )
        assert ro_res.status_code == 201
        assert ro_res.json()["action"]["status"] == "APPROVED"

        mut_res = client.post(
            "/api/dots/mobile/actions",
            json={
                "target_app": "微信",
                "action_kind": "tap_text",
                "payload": {"text": "确认发送"},
                "reason": "点击发送按钮",
            },
        )
        assert mut_res.status_code == 201
        action = mut_res.json()["action"]
        aid = action["action_id"]
        assert action["status"] == "AWAITING_APPROVAL"

        # Cannot report result before approval
        pre_result = client.post(
            f"/api/dots/mobile/actions/{aid}/result",
            json={"ok": True, "result_summary": "bypass test"},
        )
        assert pre_result.status_code == 422

        # Bubble status reflects pending action & radar items
        status = client.get("/api/dots/mobile/status").json()
        assert status["pending_actions_count"] == 1
        assert status["approved_actions_count"] == 1
        assert status["attention_count"] >= 1

        # Approve -> Execute -> Radar recorded
        approved = client.post(
            f"/api/dots/mobile/actions/{aid}/approve",
            json={"approved_by": "desktop_owner"},
        )
        assert approved.status_code == 200
        assert approved.json()["action"]["status"] == "APPROVED"

        executed = client.post(
            f"/api/dots/mobile/actions/{aid}/result",
            json={"ok": True, "result_summary": "已点击【确认发送】"},
        )
        assert executed.status_code == 200
        assert executed.json()["action"]["status"] == "EXECUTED"

        # Second action can be rejected
        rej_src = client.post(
            "/api/dots/mobile/actions",
            json={"target_app": "邮件", "action_kind": "input_text", "payload": {"text": "test"}},
        ).json()["action"]
        rej = client.post(
            f"/api/dots/mobile/actions/{rej_src['action_id']}/reject",
            json={"rejected_by": "owner", "reason": "暂不发送"},
        )
        assert rej.status_code == 200
        assert rej.json()["action"]["status"] == "REJECTED"

        # Revoke paired device via HTTP route
        del_res = client.delete(f"/api/dots/mobile/devices/{dev_id}")
        assert del_res.status_code == 200
        assert del_res.json()["revoked"] is True

        # PWA manifest & mobile-ready responsive drawer headers
        html = client.get("/wings").text
        assert 'rel="manifest" href="/static/manifest.json' in html
        assert "wings-mobile-pair-form" in html
        assert "wings-sidebar-toggle" in html
        assert "wings-sidebar-backdrop" in html
        assert "wings-android-native-btn" in html
        manifest = client.get("/static/manifest.json").json()
        assert manifest["start_url"] == "/wings"

        css = client.get("/static/dots.css").text
        assert "@media (max-width: 900px)" in css
        assert "@media (max-width: 600px)" in css
        assert "flex-direction: column !important;" in css
        assert ".wings-drawer," in css
        assert "DaeWingsNative" in (REPO_ROOT / "src" / "daedalus" / "service" / "static" / "dots.js").read_text("utf-8")


def test_mobile_frontend_android_and_release_contracts() -> None:
    dots_js = (REPO_ROOT / "src" / "daedalus" / "service" / "static" / "dots.js").read_text(encoding="utf-8")
    assert "renderMobileDevices" in dots_js
    assert "renderMobileActions" in dots_js

    # Node contract verifying exported helper functions render cleanly
    proc = subprocess.run(
        [
            "node",
            "-e",
            (
                "const mod = require('./src/daedalus/service/static/dots.js');"
                "if (typeof mod.renderMobileDevices !== 'function') throw new Error('missing renderMobileDevices');"
                "if (typeof mod.renderMobileActions !== 'function') throw new Error('missing renderMobileActions');"
                "const h1 = mod.renderMobileDevices([{device_id:'dev_1',name:'Pixel',platform:'android',capabilities:['share','bubble']}]);"
                "if (!h1.includes('Pixel') || !h1.includes('dev_1')) throw new Error('bad devices render');"
                "const h2 = mod.renderMobileActions([{action_id:'act_1',target_app:'WeChat',action_kind:'tap_text',status:'AWAITING_APPROVAL',payload:{text:'OK'}}]);"
                "if (!h2.includes('AWAITING_APPROVAL') || !h2.includes('act_1')) throw new Error('bad actions render');"
            ),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.returncode == 0

    # Android companion project + 4-platform release workflow sanity checks
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = pyproject["project"]["version"]
    gradle_app = (REPO_ROOT / "android" / "app" / "build.gradle.kts").read_text(encoding="utf-8")
    assert f'versionName = "{version}"' in gradle_app

    required_android_files = [
        "android/settings.gradle.kts",
        "android/build.gradle.kts",
        "android/gradle.properties",
        "android/app/proguard-rules.pro",
        "android/app/src/main/AndroidManifest.xml",
        "android/app/src/main/python/wings_android_entry.py",
        "android/app/src/main/java/com/daewings/android/EmbeddedWingsService.kt",
        "android/app/src/main/java/com/daewings/android/MainActivity.kt",
        "android/app/src/main/java/com/daewings/android/SettingsActivity.kt",
        "android/app/src/main/java/com/daewings/android/ShareReceiverActivity.kt",
        "android/app/src/main/java/com/daewings/android/WingsNotificationListener.kt",
        "android/app/src/main/java/com/daewings/android/FloatingBubbleService.kt",
        "android/app/src/main/java/com/daewings/android/WingsAccessibilityService.kt",
        "android/app/src/test/java/com/daewings/android/WingsProtocolTest.kt",
        "src/daedalus/service/_pydantic_compat.py",
        ".github/workflows/release.yml",
        "scripts/wings_launcher.py",
        "scripts/build_release.py",
    ]
    for rel in required_android_files:
        assert (REPO_ROOT / rel).is_file(), f"missing required release file: {rel}"


def test_frozen_startup_manifest_hashes_bundle_assets_and_rejects_missing_static(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from daedalus.service._pydantic_compat import StrictModel, dump_model, list_field, pattern_field
    from daedalus.service.startup_manifest import CORE_SOURCE_FILES, collect_startup_source_sha256

    class _SampleItem(StrictModel):
        tag: str = pattern_field(r"^(alpha|beta)$", default="alpha")
        items: list[str] = list_field(min_items=1, max_items=3)

    sample = _SampleItem(items=["one"])
    assert dump_model(sample) == {"tag": "alpha", "items": ["one"]}

    bundle_svc = tmp_path / "daedalus" / "service"
    shutil.copytree(REPO_ROOT / "src" / "daedalus" / "service" / "templates", bundle_svc / "templates")
    shutil.copytree(REPO_ROOT / "src" / "daedalus" / "service" / "static", bundle_svc / "static")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)

    digests = collect_startup_source_sha256(tmp_path / "daedalus", ())
    assert set(digests.keys()) == set(CORE_SOURCE_FILES)
    assert all(isinstance(v, str) and len(v) == 64 for v in digests.values())

    # Embedded Android env var triggers the same non-.py-strict manifest mode
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    monkeypatch.delattr(sys, "_MEIPASS", raising=False)
    monkeypatch.setenv("DAEDALUS_ANDROID_EMBEDDED", "1")
    digests_android = collect_startup_source_sha256(tmp_path / "daedalus", ())
    assert set(digests_android.keys()) == set(CORE_SOURCE_FILES)

    # Removing a non-Python static bundle asset must still fail closed
    (bundle_svc / "static" / "manifest.json").unlink()
    with pytest.raises(FileNotFoundError):
        collect_startup_source_sha256(tmp_path / "daedalus", ())


def test_mobile_preview_studio_loopback_framing_and_security(tmp_path: Path) -> None:
    # 1. Loopback requests get preview studio + SAMEORIGIN only when ?android_preview=1
    settings = _make_settings(tmp_path, host="127.0.0.1", auth_required=False)
    app = create_app(settings)
    with TestClient(app, client=("127.0.0.1", 50100)) as client:
        studio = client.get("/wings/mobile-preview")
        assert studio.status_code == 200
        for preset in ("360", "390", "412", "768"):
            assert preset in studio.text

        # Standard /wings keeps strict anti-clickjacking headers and NO native mock
        prod_page = client.get("/wings")
        assert prod_page.status_code == 200
        assert prod_page.headers.get("x-frame-options") == "DENY"
        assert "frame-ancestors 'none'" in prod_page.headers.get("content-security-policy", "")
        assert "daewings_preview_open_settings" not in prod_page.text

        # Loopback ?android_preview=1 permits same-origin framing inside the preview studio
        prev_page = client.get("/wings", params={"android_preview": 1})
        assert prev_page.status_code == 200
        assert prev_page.headers.get("x-frame-options") == "SAMEORIGIN"
        assert "frame-ancestors 'self'" in prev_page.headers.get("content-security-policy", "")
        assert "daewings_preview_open_settings" in prev_page.text

    # 2. Non-loopback client (e.g. Tailscale peer) CANNOT open preview studio or weaken frame headers
    remote_settings = _make_settings(tmp_path / "remote", host="0.0.0.0", auth_required=True)
    guard = AccessControl(remote_settings)
    guard.save_password("SuperSecretPass123!")
    tok = guard.issue_device_token(name="Phone", platform="android")["token"]
    remote_app = create_app(remote_settings)
    with TestClient(remote_app, client=("100.64.12.34", 50101)) as remote_client:
        res_studio = remote_client.get(
            "/wings/mobile-preview",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert res_studio.status_code == 403

        res_wings = remote_client.get(
            "/wings",
            params={"android_preview": 1},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert res_wings.status_code == 200
        assert res_wings.headers.get("x-frame-options") == "DENY"
        assert "frame-ancestors 'none'" in res_wings.headers.get("content-security-policy", "")
        assert "daewings_preview_open_settings" not in res_wings.text
