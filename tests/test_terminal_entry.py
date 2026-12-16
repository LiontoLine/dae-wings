"""The bare terminal command, explicit human continuation, and reversible local install."""

import io
import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from daedalus.errors import DaedalusError
from daedalus.service import terminal
from scripts.install_cli import install


def console_fixture(tmp_path, monkeypatch, lines):
    config = tmp_path / "console.toml"
    config.write_text("[workspace]\nroot = " + json.dumps(str(tmp_path / "workspace")) + "\n")
    commands, requests = [], []

    def control(action, path, **options):
        commands.append(action)
        return {"status": "stopped" if action == "stop" else "running", "message": action}

    def api(settings, path, body=None):
        requests.append((path, body))
        if path == "/api/service":
            return {
                "control": {"managed": True},
                "previous_session": {"note": "inspect saved checkpoint"},
                "reminders": [],
            }
        if path == "/api/health":
            return {"workspace": str(tmp_path / "workspace")}
        if path == "/api/dots/missions":
            return {"missions": [{"mission_id": "task-1", "title": "演示任务", "status": "PAUSED"}]}
        if path == "/api/dots/missions/task-1":
            return {"mission": {"mission_id": "task-1", "title": "演示任务", "status": "PAUSED"}, "latest_handoff": {"summary": "已保存断点"}}
        if path == "/api/dots/approvals":
            return {"approvals": []}
        return {"ok": True}

    monkeypatch.setattr(terminal, "command", control)
    monkeypatch.setattr(terminal, "_api", api)
    iterator = iter(lines)

    def read(prompt):
        item = next(iterator)
        if isinstance(item, BaseException):
            raise item
        return item

    return config, commands, requests, read, io.StringIO()


def test_terminal_has_service_controls_and_detaches_without_stopping(tmp_path, monkeypatch):
    config, commands, requests, read, output = console_fixture(tmp_path, monkeypatch, ["/status", "/stop", "/start", "/detach"])
    assert terminal.run_console(config_path=str(config), read=read, output=output) == 0
    assert commands == ["start", "status", "stop", "start"]
    assert all(body is None for _, body in requests)
    assert "inspect saved checkpoint" in output.getvalue()


def test_ctrl_c_saves_and_stops_the_managed_backend(tmp_path, monkeypatch):
    config, commands, _, read, output = console_fixture(tmp_path, monkeypatch, [KeyboardInterrupt()])
    assert terminal.run_console(config_path=str(config), read=read, output=output) == 0
    assert commands == ["start", "stop"]
    assert "保存断点" in output.getvalue()


@pytest.mark.parametrize("confirm", [False, True])
def test_review_is_read_only_and_recover_requires_explicit_confirmation(tmp_path, monkeypatch, confirm):
    lines = ["/review task-1", "/recover task-1", "operator", "verified checkpoint", "y" if confirm else "n", "/detach"]
    config, commands, requests, read, output = console_fixture(tmp_path, monkeypatch, lines)
    assert terminal.run_console(config_path=str(config), read=read, output=output) == 0
    posts = [(path, body) for path, body in requests if body is not None]
    if confirm:
        assert posts == [("/api/dots/missions/task-1/recover", {"actor": "operator", "reason": "verified checkpoint"})]
    else:
        assert posts == []
        assert "任务保持暂停" in output.getvalue()
    assert "审查仅查看状态" in output.getvalue()
    assert commands == ["start"]


def test_terminal_routes_and_management_endpoints_exist_on_real_app(tmp_path):
    from fastapi.testclient import TestClient

    from daedalus.cli import main
    from daedalus.config import load_settings
    from daedalus.service.app import create_app

    cfg = tmp_path / "daedalus.toml"
    ws = tmp_path / "ws"
    assert main(["init", "--path", str(cfg), "--workspace", str(ws)]) == 0
    settings = load_settings(cfg)
    assert settings.workspace.root_path.resolve() == ws.resolve()
    app = create_app(settings)
    with TestClient(app) as client:
        mid = client.post("/api/dots/missions", json={"objective": "断点恢复验证", "title": "断点恢复验证"}).json()["mission"]["mission_id"]
        app.state.daedalus.dots.missions.start_session(mid, actor="owner")
        svc = client.get("/api/service")
        assert svc.status_code == 200
        assert any(r["mission_id"] == mid for r in svc.json()["reminders"])
        assert client.get("/api/dots/missions").status_code == 200
        assert client.get(f"/api/dots/missions/{mid}").status_code == 200
        assert client.get("/api/dots/approvals").status_code == 200
        assert client.post(f"/api/dots/missions/{mid}/recover", json={"actor": "owner", "reason": "ok"}).status_code == 200
        assert client.get("/api/backups").status_code == 200
        owners = client.get("/api/owners")
        assert owners.status_code == 200 and "owners" in owners.json()


def test_startup_refusal_preserves_the_console_without_stopping_an_old_service(tmp_path, monkeypatch):
    config, _commands, requests, read, output = console_fixture(tmp_path, monkeypatch, ["/detach"])

    def refuse(*args, **kwargs):
        raise DaedalusError("original service preserved")

    monkeypatch.setattr(terminal, "command", refuse)
    assert terminal.run_console(config_path=str(config), read=read, output=output) == 0
    assert "original service preserved" in output.getvalue()
    assert requests == []


def test_installer_preserves_shell_config_and_passes_arguments_without_shell_evaluation(tmp_path):
    project = tmp_path / "project with spaces"
    home = tmp_path / "home"
    python = project / ".venv/bin/python"
    python.parent.mkdir(parents=True)
    home.mkdir()
    (home / ".zshrc").write_text("# existing user settings\n")
    code = "import json,sys;print(json.dumps(sys.argv[1:]))"
    python.write_text("#!/bin/sh\nexec " + shlex.quote(sys.executable) + " -c " + shlex.quote(code) + ' "$@"\n')
    python.chmod(0o755)
    wrapper = install(project, home)
    install(project, home)
    assert (home / ".zshrc").read_text().startswith("# existing user settings\n")
    assert (home / ".zshrc").read_text().count("# Daedalus terminal entry") == 1
    result = subprocess.run(
        [str(wrapper), "status", "a b", "$(never-execute)"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(result.stdout) == ["-m", "daedalus", "status", "a b", "$(never-execute)"]


def test_installer_refuses_to_replace_an_unrelated_command(tmp_path):
    project = tmp_path / "project"
    home = tmp_path / "home"
    python = project / ".venv/bin/python"
    python.parent.mkdir(parents=True)
    python.write_text("placeholder")
    destination = home / ".local/bin/daedalus"
    destination.parent.mkdir(parents=True)
    destination.write_text("unrelated command")
    with pytest.raises(RuntimeError, match="unrelated"):
        install(project, home)
    assert destination.read_text() == "unrelated command"


@pytest.mark.parametrize("mode", ["legacy", "other_workspace"])
def test_terminal_never_sends_resume_to_a_legacy_backend_or_other_workspace(tmp_path, monkeypatch, mode):
    config, _, requests, read, output = console_fixture(tmp_path, monkeypatch, ["/resume task-1", "/detach"])

    def unsafe_backend(settings, path, body=None):
        requests.append((path, body))
        if path == "/api/service":
            return {"control": {"managed": mode != "legacy"}, "reminders": []}
        if path == "/api/health":
            return {"workspace": str(tmp_path / "other-workspace")}
        pytest.fail("an unsafe backend must not receive recovery commands")

    monkeypatch.setattr(terminal, "_api", unsafe_backend)
    terminal.run_console(config_path=str(config), read=read, output=output)
    assert all(body is None for _, body in requests)
    assert ("需要新版托管后端" if mode == "legacy" else "工作区不同") in output.getvalue()
