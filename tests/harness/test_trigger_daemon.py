"""Phase 4 tests: TriggerDaemon (cron/interval/webhook/file_watch), anti-storm, & Kill Switch."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from daedalus.harness.channels import ChannelDispatcher, MemoryChannel, NotificationSeverity
from daedalus.harness.contracts import MissionConstraints, TriggerKind
from daedalus.harness.handoff import MissionManager
from daedalus.harness.triggers import TriggerDaemon, TriggerError, TriggerRecord, cron_matches
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore


def test_cron_parser_and_schedule_matching() -> None:
    """5-field UTC cron matcher validates bounds and matches steps/ranges accurately."""
    dt_mon_9 = datetime(2026, 12, 7, 9, 0, tzinfo=UTC)  # Monday 09:00 UTC
    dt_sun_9 = datetime(2026, 12, 6, 9, 0, tzinfo=UTC)  # Sunday 09:00 UTC
    assert cron_matches("0 9 * * 1-5", dt_mon_9) is True
    assert cron_matches("0 9 * * 1-5", dt_sun_9) is False
    assert cron_matches("*/15 * * * *", datetime(2026, 12, 7, 14, 45, tzinfo=UTC)) is True
    assert cron_matches("*/15 * * * *", datetime(2026, 12, 7, 14, 46, tzinfo=UTC)) is False
    with pytest.raises(TriggerError):
        cron_matches("99 * * * *", dt_mon_9)
    with pytest.raises(TriggerError):
        cron_matches("* * *", dt_mon_9)


def test_trigger_daemon_webhook_storm_backoff_budget_breaker_and_kill_switch(
    tmp_path: Path,
) -> None:
    """Duplicate webhooks dedup, burst rate-limits, budget breaker alerts, and Kill Switch halts."""
    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        missions = MissionManager(store, blobs)
        alerts = MemoryChannel(name="alerts")
        dispatcher = ChannelDispatcher(channels=(alerts,))

        fired_log: list[tuple[str, str, dict[str, Any]]] = []
        fail_next = {"flag": False}

        def _on_fire(trg: TriggerRecord, dedup: str, payload: dict[str, Any]) -> None:
            if fail_next["flag"]:
                raise RuntimeError("downstream transient failure")
            fired_log.append((trg.trigger_id, dedup, payload))

        daemon = TriggerDaemon(
            store=store,
            missions=missions,
            workspace_root=tmp_path,
            on_fire=_on_fire,
            channels=dispatcher,
            weekly_token_limit=5000,
        )
        mission = missions.create_mission(
            title="Inbox Watcher",
            objective="React to incoming events safely.",
            constraints=MissionConstraints(max_daily_tokens=1000),
        )
        wh = daemon.register_trigger(
            mission_id=mission.mission_id,
            kind=TriggerKind.WEBHOOK,
            schedule_or_pattern="/hooks/inbox",
            min_interval_sec=30,
            max_fires_per_day=5,
        )

        # 1. First webhook fires cleanly.
        d1 = daemon.fire_webhook(
            wh.trigger_id,
            payload={"event": "new_mail", "id": 1},
            dedup_key="delivery-1",
            now_iso="2026-12-03T10:00:00Z",
        )
        assert d1.fired and len(fired_log) == 1

        # 2. Exact duplicate webhook delivery is dropped cleanly.
        d_dup = daemon.fire_webhook(
            wh.trigger_id,
            payload={"event": "new_mail", "id": 1},
            dedup_key="delivery-1",
            now_iso="2026-12-03T10:05:00Z",
        )
        assert not d_dup.fired and d_dup.reason == "duplicate_event"

        # 3. Burst flood of 20 unique deliveries within 5 seconds -> all rate-limited!
        for i in range(20):
            burst = daemon.fire_webhook(
                wh.trigger_id,
                payload={"event": "storm", "seq": i},
                dedup_key=f"storm-{i}",
                now_iso="2026-12-03T10:00:05Z",
            )
            assert not burst.fired and burst.reason == "rate_limited_min_interval"
        assert len(fired_log) == 1

        # 4. Callback error activates exponential failure backoff (30s * 2^1 = 60s).
        fail_next["flag"] = True
        d_fail = daemon.fire_webhook(
            wh.trigger_id,
            payload={"event": "err"},
            dedup_key="err-1",
            now_iso="2026-12-03T10:01:00Z",
        )
        assert not d_fail.fired and "callback_error" in d_fail.reason
        fail_next["flag"] = False

        d_cool = daemon.fire_webhook(
            wh.trigger_id,
            payload={"event": "too_soon"},
            dedup_key="err-2",
            now_iso="2026-12-03T10:01:45Z",  # 45s < 60s backoff
        )
        assert not d_cool.fired and d_cool.reason == "backoff_cooling"

        # 5. Daily token budget circuit breaker trips and pushes ALERT notification!
        s1, _ = missions.start_session(mission.mission_id, now_override="2026-12-03T10:02:00Z")
        missions.checkpoint_turn(s1.session_id, turn_count=1, tokens_delta=1000, tainted=False)
        missions.pause_mission(mission.mission_id, actor="test", reason="done")

        d_budget = daemon.fire_webhook(
            wh.trigger_id,
            payload={"event": "over_budget"},
            dedup_key="budget-1",
            now_iso="2026-12-03T10:10:00Z",
        )
        assert not d_budget.fired and d_budget.reason == "daily_budget_exceeded"
        assert any(m.severity is NotificationSeverity.ALERT for m in alerts.messages)

        # 6. Global Kill Switch freezes ALL triggers immediately and persists across restart!
        daemon.activate_kill_switch(actor="owner", reason="incident_drill")
        assert daemon.kill_switch_active is True

        # Re-open a brand-new TriggerDaemon instance on the same workspace -> Kill Switch persists!
        daemon2 = TriggerDaemon(
            store=store,
            missions=missions,
            workspace_root=tmp_path,
            on_fire=_on_fire,
            channels=dispatcher,
        )
        assert daemon2.kill_switch_active is True
        d_ks = daemon2.fire_webhook(
            wh.trigger_id,
            payload={"event": "after_ks"},
            dedup_key="ks-1",
            now_iso="2026-12-04T10:00:00Z",  # even on next day with fresh budget!
        )
        assert not d_ks.fired and d_ks.reason == "kill_switch_active"

        # Deactivating Kill Switch restores firing on next day.
        daemon2.deactivate_kill_switch(actor="owner", reason="all_clear")
        d_ok = daemon2.fire_webhook(
            wh.trigger_id,
            payload={"event": "resumed"},
            dedup_key="ks-2",
            now_iso="2026-12-04T10:05:00Z",
        )
        assert d_ok.fired and len(fired_log) == 2
        assert store.verify_sequences() == []


def test_trigger_daemon_cron_interval_and_file_watch_tick(tmp_path: Path) -> None:
    """Cron, Interval, and FileWatch triggers fire deterministically without unchanged duplicates."""
    watch_dir = tmp_path / "inbox"
    watch_dir.mkdir()
    (watch_dir / "initial.md").write_text("hello", encoding="utf-8")

    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        missions = MissionManager(store, blobs)
        fired: list[str] = []
        daemon = TriggerDaemon(
            store=store,
            missions=missions,
            workspace_root=tmp_path,
            on_fire=lambda trg, _d, _p: fired.append(trg.kind.value),
        )
        mission = missions.create_mission(objective="Periodic check")

        daemon.register_trigger(
            mission_id=mission.mission_id,
            kind=TriggerKind.CRON,
            schedule_or_pattern="30 8 * * *",
            min_interval_sec=60,
        )
        daemon.register_trigger(
            mission_id=mission.mission_id,
            kind=TriggerKind.INTERVAL,
            schedule_or_pattern="5m",
            min_interval_sec=60,
        )
        daemon.register_trigger(
            mission_id=mission.mission_id,
            kind=TriggerKind.FILE_WATCH,
            schedule_or_pattern=f"{watch_dir}:*.md",
            min_interval_sec=10,
        )

        # At 08:30 UTC: cron + interval fire; file_watch stays silent (unchanged since register).
        res1 = daemon.tick(now_iso="2026-12-03T08:30:00Z")
        assert {d.reason for d in res1} == {"fired"}
        assert sorted(fired) == ["cron", "interval"]

        # Same minute tick -> nothing fires again.
        res2 = daemon.tick(now_iso="2026-12-03T08:30:20Z")
        assert all(not d.fired for d in res2)

        # Add a new markdown file -> file_watch detects change and fires once!
        (watch_dir / "note2.md").write_text("new content", encoding="utf-8")
        res3 = daemon.tick(now_iso="2026-12-03T08:31:00Z")
        assert any(d.fired for d in res3)
        assert fired.count("file_watch") == 1

        # Next tick with no further file changes -> file_watch stays silent!
        res4 = daemon.tick(now_iso="2026-12-03T08:32:00Z")
        assert not any(d.fired for d in res4)
