"""Exercise real OS ownership, SQLite WAL-only commits and restart after a killed restore."""

from __future__ import annotations

import json
import multiprocessing
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from daedalus.application import backup
from daedalus.application.identity import OwnerRegistry
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.identity import Role, compute_signature
from daedalus.harness.contracts import ActionRiskLevel, ToolCall, ToolSpec
from daedalus.harness.mobile_bridge import MobileBridge
from daedalus.harness.outbox import ToolOutbox
from daedalus.harness.radar import ActivityRadar
from daedalus.harness.runtime import rejection_sign_subject
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.fs_atomic import WorkspaceWriterLock
from daedalus.infrastructure.store import EventStore
from daedalus.service.app import create_app

_SPAWN = multiprocessing.get_context("spawn")


def _cli(root, *args):
    return subprocess.run(
        [sys.executable, "-m", "daedalus", *args, "--workspace", str(root), "--json"],
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "src")},
        capture_output=True,
        text=True,
        timeout=20,
    )


def _hold_writer(root, ready, stop):
    lock = WorkspaceWriterLock(root / ".runtime_writer.lock", instance_id="independent-writer")
    assert lock.try_acquire()
    try:
        ready.set()
        assert stop.wait(45)
    finally:
        lock.release()


def test_foreign_writer_refuses_cli_and_http_before_any_capture(tmp_path):
    root = tmp_path / "workspace"
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(root))))
    with TestClient(app) as client:
        rt = app.state.daedalus.dots
        mid = rt.create_mission(objective="do not change").mission_id
        inbox = root / "inbox"
        inbox.mkdir(exist_ok=True)
        note = inbox / "incoming.srt"
        note.write_bytes(b"1\n00:00:00,000 --> 00:00:02,000\nOriginal\n")

        def snapshot():
            files = {
                p.relative_to(root): p.read_bytes()
                for folder in (inbox, rt._mission_workspace_dir(mid), root / "blobs")
                for p in folder.rglob("*") if p.is_file()
            }
            return rt.store.event_count(), rt.shares.count_by_status(), rt.list_missions(), files

        before = snapshot()
        # Simulate an already-open HTTP process losing ownership to another process.
        rt._writer_lock.release()
        ready, stop = _SPAWN.Event(), _SPAWN.Event()
        child = _SPAWN.Process(target=_hold_writer, args=(root, ready, stop))
        child.start()
        try:
            assert ready.wait(15)
            for args in (("ingest", str(note), "--mission", mid), ("doctor",), ("approvals", "list")):
                result = _cli(root, *args)
                assert result.returncode == 1, result.stderr
                assert "owned by another" in json.loads(result.stdout)["error"]
            for route, body in (
                (f"missions/{mid}/sources", {"name": note.name, "content": note.read_text()}),
                ("capture/clip", {"mission_id": mid, "content": "untrusted web clip"}),
                ("capture/clip", {"content": "must not create a mission"}),
                ("capture/inbox/scan", {"mission_id": mid}),
                ("capture/inbox/scan", {}),
            ):
                response = client.post(f"/api/dots/{route}", json=body)
                assert response.status_code in (409, 422), response.text
                assert "owned by another" in response.json()["detail"]
            assert snapshot() == before
        finally:
            stop.set()
            child.join(15)
            assert child.exitcode == 0
            assert rt._writer_lock.try_acquire()


def _commit_without_checkpoint(root, mid, send):
    store = EventStore(root / "daedalus.db")
    identity = OwnerRegistry(store)
    identity.enroll("operator", role=Role.OWNER, secret_env="TEST_GENERATION_OWNER")
    record = ToolOutbox(store, ContentAddressedBlobStore(root / "blobs")).prepare(
        ToolCall(call_id="request", tool_name="publish", arguments={"title": "WAL only"}),
        ToolSpec(name="publish", description="publish", risk_level=ActionRiskLevel.EXTERNAL_MUTATING),
        mission_id=mid, session_id="offline", turn=1, tainted_context=False, require_approval=True,
    ).record
    radar = ActivityRadar(root)
    mobile = MobileBridge(root)
    receipt = mobile.ingest_notification(app_package="example.local", title="WAL-only notification", radar=radar)
    send.send((record.outbox_id, record.args_digest, receipt))
    os._exit(0)  # Normal SQLite connection.close() would checkpoint the last connection.


def _crash_restore(workspace, source, checkpoint):
    rename = Path.rename
    verify = backup._verify

    def interrupt_move(path, destination):
        result = rename(path, destination)
        if checkpoint == "evacuate:" + path.name and ".replaced-" in destination.name:
            os._exit(71)
        if checkpoint == "install:" + path.name and ".restore-staging-" in str(path):
            os._exit(71)
        return result

    def interrupt_verify(path):
        if checkpoint == "verifying" and path == workspace.database_path:
            os._exit(71)
        return verify(path)

    with patch.object(Path, "rename", interrupt_move), patch.object(backup, "_verify", interrupt_verify):
        backup.restore_backup(workspace, source=source, force=True)


def _count(database, table, *, immutable=False):
    uri = database.as_uri() + ("?immutable=1" if immutable else "?mode=ro")
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        return conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]


@pytest.mark.parametrize("checkpoint", ["evacuate:daedalus.db", "evacuate:mobile.db", "install:daedalus.db", "install:radar.db", "verifying"])
def test_first_cli_after_crash_recovers_wal_and_uses_original_authority(tmp_path, monkeypatch, checkpoint):
    root = tmp_path / "workspace"
    workspace = WorkspaceSettings(root=str(root))
    app = create_app(Settings(workspace=workspace))
    with TestClient(app):
        mid = app.state.daedalus.dots.create_mission(objective="recover original intent").mission_id
    snapshot = backup.create_backup(workspace)
    key = "offline-generation-test-signing-material"
    monkeypatch.setenv("TEST_GENERATION_OWNER", key)
    recv, send = _SPAWN.Pipe(duplex=False)
    writer = _SPAWN.Process(target=_commit_without_checkpoint, args=(root, mid, send))
    writer.start()
    send.close()
    writer.join(15)
    assert writer.exitcode == 0
    oid, digest, receipt = recv.recv()
    recv.close()
    tables = {workspace.database_path: "tool_outbox", root / "mobile/mobile.db": "mobile_notifications", root / "radar/radar.db": "radar_items"}
    for path, table in tables.items():
        assert _count(path, table, immutable=True) == 0
        assert _count(path, table) == 1

    child = _SPAWN.Process(target=_crash_restore, args=(workspace, snapshot.path, checkpoint))
    child.start()
    child.join(20)
    assert child.exitcode == 71
    journal = root / backup.RESTORE_JOURNAL_NAME
    state = json.loads(journal.read_text())
    if checkpoint.startswith("install:") or checkpoint == "verifying":
        for path in tables:
            aside = path.with_name(f"{path.name}.replaced-{state['stamp']}-wal")
            assert aside.stat().st_size > 0 and not Path(str(path) + "-wal").exists()
    if checkpoint == "evacuate:daedalus.db":
        doctor = _cli(root, "doctor")
        assert doctor.returncode == 0, doctor.stderr
        assert not journal.exists()
    token = compute_signature(key, rejection_sign_subject(oid, digest))
    result = _cli(root, "approvals", "reject", oid, "--actor", "operator", "--token", token)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert json.loads(result.stdout)["approval"]["outbox_id"] == oid
    assert not journal.exists()
    with EventStore(workspace.database_path) as store:
        assert not store.verify_sequences()
        events = store.events_for(f"outbox:{oid}")
        assert [event.event_type for event in events] == ["ToolActionApprovalRequested", "ToolActionRejected"]
    with closing(sqlite3.connect(root / "mobile/mobile.db")) as mobile, closing(sqlite3.connect(root / "radar/radar.db")) as radar:
        assert mobile.execute("SELECT notif_id, radar_item_id FROM mobile_notifications").fetchall() == [(receipt["notif_id"], receipt["radar_item_id"])]
        assert radar.execute("SELECT item_id FROM radar_items").fetchall() == [(receipt["radar_item_id"],)]


def test_legacy_interleaved_swap_does_not_discard_unattributed_wal(tmp_path):
    live = tmp_path / "daedalus.db"
    aside = tmp_path / "daedalus.db.replaced-old"
    wal = tmp_path / "daedalus.db-wal"
    for path in (live, aside, wal):
        path.write_bytes(path.name.encode())
    journal = tmp_path / backup.RESTORE_JOURNAL_NAME
    journal.write_text(json.dumps({
        "phase": "swapping", "entries": [
            {"live": str(live), "aside": str(aside), "staged": str(tmp_path / "staged.db"), "had_live": True},
            {"live": str(wal), "aside": str(aside) + "-wal", "staged": "", "had_live": True},
        ],
    }))
    result = _cli(tmp_path, "doctor")
    assert result.returncode == 1 and "ambiguous" in json.loads(result.stdout)["error"]
    assert json.loads(journal.read_text())["phase"] == "rollback_incomplete"
    for path in (live, aside, wal):
        assert path.read_bytes() == path.name.encode()
