"""SQLite schema (Spec §18, §19).

Two classes of table live here and must never be confused:
* **Event log** — `events`. Append-only, the authoritative record of *what happened*.
* **Projections & Harness state** — `runs`, `steps`, `leases`, `specs`, `artifacts`,
  `gate_results`, `idempotency`, plus Dae-Wings personal agent tables (`blobs`,
  `missions`, `sessions`, `tool_outbox`, `memories`, `triggers`, `harness_meta`,
  `mission_archive_index`, `trigger_plans`, `trigger_runs`, `commitments`,
  `action_feedback`, `action_executions`, `share_items`).

`PRAGMA user_version` carries the schema version. A database written by a newer
Daedalus is refused rather than silently misinterpreted.
"""

from __future__ import annotations

import re
import sqlite3

_INTAKES_TABLE = """
    CREATE TABLE IF NOT EXISTS intakes (
        intake_id TEXT PRIMARY KEY,
        repo_path TEXT NOT NULL,
        objective TEXT NOT NULL,
        model TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'QUESTIONING'
            CHECK (status IN ('QUESTIONING', 'DERIVED', 'FROZEN', 'ABANDONED')),
        questions TEXT NOT NULL DEFAULT '[]',
        answers TEXT NOT NULL DEFAULT '[]',
        rejections TEXT NOT NULL DEFAULT '[]',
        spec_digest TEXT NOT NULL DEFAULT '',
        run_id TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
"""

_INTAKES_INDEX = "CREATE INDEX IF NOT EXISTS intakes_created_idx ON intakes (created_at)"

_V8_BLOBS_TABLE = """
    CREATE TABLE IF NOT EXISTS blobs (
        blob_sha256 TEXT PRIMARY KEY,
        media_type TEXT NOT NULL DEFAULT 'application/octet-stream',
        raw_bytes INTEGER NOT NULL DEFAULT 0,
        stored_bytes INTEGER NOT NULL DEFAULT 0,
        compressed INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        last_accessed_at TEXT NOT NULL
    )
"""

_V8_MISSIONS_TABLE = """
    CREATE TABLE IF NOT EXISTS missions (
        mission_id TEXT PRIMARY KEY,
        title TEXT NOT NULL DEFAULT '',
        objective TEXT NOT NULL,
        workspace_root TEXT NOT NULL DEFAULT '',
        workspace_kind TEXT NOT NULL DEFAULT 'local_dir'
            CHECK (workspace_kind IN ('local_dir', 'git_repo', 'ephemeral')),
        status TEXT NOT NULL DEFAULT 'PENDING'
            CHECK (status IN (
                'PENDING', 'RUNNING', 'PAUSED', 'WAITING_EVENT',
                'AWAITING_APPROVAL', 'COMPLETED', 'FAILED', 'CANCELLED'
            )),
        constraints_json TEXT NOT NULL DEFAULT '{}',
        active_session_id TEXT NOT NULL DEFAULT '',
        daily_token_limit INTEGER NOT NULL DEFAULT 0,
        tokens_used_today INTEGER NOT NULL DEFAULT 0,
        budget_day TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
"""

_V8_MISSIONS_INDEX = "CREATE INDEX IF NOT EXISTS missions_status_idx ON missions (status, updated_at)"

_V8_SESSIONS_TABLE = """
    CREATE TABLE IF NOT EXISTS sessions (
        session_id TEXT PRIMARY KEY,
        mission_id TEXT NOT NULL,
        parent_session_id TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'PENDING'
            CHECK (status IN (
                'PENDING', 'RUNNING', 'PAUSED', 'WAITING_EVENT',
                'AWAITING_APPROVAL', 'COMPLETED', 'FAILED', 'CANCELLED'
            )),
        spec_digest TEXT NOT NULL DEFAULT '',
        progress_blob_sha256 TEXT NOT NULL DEFAULT '',
        tainted INTEGER NOT NULL DEFAULT 0,
        turn_count INTEGER NOT NULL DEFAULT 0,
        tokens_used INTEGER NOT NULL DEFAULT 0,
        started_at TEXT NOT NULL DEFAULT '',
        finished_at TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL
    )
"""

_V8_SESSIONS_INDEX = "CREATE INDEX IF NOT EXISTS sessions_mission_idx ON sessions (mission_id, updated_at)"

_V8_TOOL_OUTBOX_TABLE = """
    CREATE TABLE IF NOT EXISTS tool_outbox (
        outbox_id TEXT PRIMARY KEY,
        idempotency_key TEXT NOT NULL UNIQUE,
        mission_id TEXT NOT NULL DEFAULT '',
        session_id TEXT NOT NULL DEFAULT '',
        tool_name TEXT NOT NULL,
        risk_level TEXT NOT NULL
            CHECK (risk_level IN (
                'read_only', 'reversible_local',
                'external_mutating', 'privileged_irreversible'
            )),
        args_digest TEXT NOT NULL,
        tainted_context INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'PENDING'
            CHECK (status IN ('PENDING', 'AWAITING_APPROVAL', 'EXECUTED', 'REJECTED', 'FAILED')),
        approval_id TEXT NOT NULL DEFAULT '',
        result_blob_sha256 TEXT NOT NULL DEFAULT '',
        error TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        executed_at TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL
    )
"""

_V8_TOOL_OUTBOX_INDEX = "CREATE INDEX IF NOT EXISTS tool_outbox_session_idx ON tool_outbox (session_id, status)"

_V8_MEMORIES_TABLE = """
    CREATE TABLE IF NOT EXISTS memories (
        memory_id TEXT PRIMARY KEY,
        scope TEXT NOT NULL DEFAULT 'global',
        layer TEXT NOT NULL CHECK (layer IN ('working', 'episodic', 'semantic', 'procedural')),
        memory_key TEXT NOT NULL DEFAULT '',
        content TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        source_ref TEXT NOT NULL DEFAULT '',
        confidence REAL NOT NULL DEFAULT 1.0,
        importance REAL NOT NULL DEFAULT 0.5,
        temperature REAL NOT NULL DEFAULT 0.5,
        stability_hours REAL NOT NULL DEFAULT 168.0,
        access_count INTEGER NOT NULL DEFAULT 0,
        pinned INTEGER NOT NULL DEFAULT 0,
        superseded_by TEXT NOT NULL DEFAULT '',
        last_accessed_at TEXT NOT NULL DEFAULT '',
        verified INTEGER NOT NULL DEFAULT 0,
        tainted INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (scope, layer, content_sha256)
    )
"""

_V8_MEMORIES_INDEX = "CREATE INDEX IF NOT EXISTS memories_scope_layer_idx ON memories (scope, layer, updated_at)"

_V8_TRIGGERS_TABLE = """
    CREATE TABLE IF NOT EXISTS triggers (
        trigger_id TEXT PRIMARY KEY,
        mission_id TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('cron', 'interval', 'webhook', 'file_watch')),
        schedule_or_pattern TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        min_interval_sec INTEGER NOT NULL DEFAULT 60,
        max_fires_per_day INTEGER NOT NULL DEFAULT 24,
        fires_today INTEGER NOT NULL DEFAULT 0,
        budget_day TEXT NOT NULL DEFAULT '',
        last_fired_at TEXT NOT NULL DEFAULT '',
        last_dedup_key TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
"""

_V8_TRIGGERS_INDEX = "CREATE INDEX IF NOT EXISTS triggers_mission_idx ON triggers (mission_id, enabled)"

_V8_STATEMENTS: tuple[str, ...] = (
    _V8_BLOBS_TABLE,
    _V8_MISSIONS_TABLE,
    _V8_MISSIONS_INDEX,
    _V8_SESSIONS_TABLE,
    _V8_SESSIONS_INDEX,
    _V8_TOOL_OUTBOX_TABLE,
    _V8_TOOL_OUTBOX_INDEX,
    _V8_MEMORIES_TABLE,
    _V8_MEMORIES_INDEX,
    _V8_TRIGGERS_TABLE,
    _V8_TRIGGERS_INDEX,
)

# ------------------------------------------------------------------ Schema v9
# Consolidates all 8 harness tables that were previously created ad hoc at runtime,
# plus composite indexes for memory conflict resolution and mission outbox queries.

_V9_HARNESS_META_TABLE = """
    CREATE TABLE IF NOT EXISTS harness_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
"""

_V9_MISSION_ARCHIVE_INDEX_TABLE = """
    CREATE TABLE IF NOT EXISTS mission_archive_index (
        mission_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        blob_sha256 TEXT NOT NULL,
        archive_type TEXT NOT NULL DEFAULT 'progress_compaction',
        tainted INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        source_event_id TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (mission_id, blob_sha256)
    )
"""

_V9_MISSION_ARCHIVE_IDX = (
    "CREATE INDEX IF NOT EXISTS mission_archive_idx_mission ON mission_archive_index (mission_id, created_at)"
)

_V9_TRIGGER_PLANS_TABLE = """
    CREATE TABLE IF NOT EXISTS trigger_plans (
        trigger_id TEXT PRIMARY KEY,
        template_id TEXT NOT NULL DEFAULT 'custom',
        name TEXT NOT NULL DEFAULT '',
        timezone TEXT NOT NULL DEFAULT '',
        task_goal TEXT NOT NULL DEFAULT '',
        data_sources_json TEXT NOT NULL DEFAULT '[]',
        output_path TEXT NOT NULL DEFAULT '',
        completion_criteria TEXT NOT NULL DEFAULT '',
        notify_mode TEXT NOT NULL DEFAULT 'attention_only',
        token_budget INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
    )
"""

_V9_TRIGGER_RUNS_TABLE = """
    CREATE TABLE IF NOT EXISTS trigger_runs (
        run_id TEXT PRIMARY KEY,
        trigger_id TEXT NOT NULL,
        dedup_key TEXT NOT NULL,
        mission_id TEXT NOT NULL,
        session_id TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'DISPATCHED',
        dispatch_status TEXT NOT NULL DEFAULT 'DISPATCHED',
        execution_status TEXT NOT NULL DEFAULT 'RUNNING',
        delivery_grade TEXT NOT NULL DEFAULT '',
        output_paths_json TEXT NOT NULL DEFAULT '[]',
        summary TEXT NOT NULL DEFAULT '',
        error TEXT NOT NULL DEFAULT '',
        started_at TEXT NOT NULL,
        finished_at TEXT NOT NULL DEFAULT ''
    )
"""

_V9_TRIGGER_RUNS_IDX = (
    "CREATE INDEX IF NOT EXISTS trigger_runs_trg_started_idx ON trigger_runs (trigger_id, started_at DESC)"
)

_V9_COMMITMENTS_TABLE = """
    CREATE TABLE IF NOT EXISTS commitments (
        commitment_id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        due_at TEXT NOT NULL DEFAULT '',
        checklist_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL DEFAULT 'pending',
        reminder_at TEXT NOT NULL DEFAULT '',
        reminder_status TEXT NOT NULL DEFAULT '',
        reminder_fired_at TEXT NOT NULL DEFAULT '',
        reminder_attempt_count INTEGER NOT NULL DEFAULT 0,
        reminder_last_error TEXT NOT NULL DEFAULT '',
        reminder_next_retry_at TEXT NOT NULL DEFAULT '',
        reminder_version INTEGER NOT NULL DEFAULT 1,
        reminder_delivered_channels_json TEXT NOT NULL DEFAULT '[]',
        source_ref TEXT NOT NULL DEFAULT '',
        source_excerpt TEXT NOT NULL DEFAULT '',
        mission_id TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
"""

_V9_COMMITMENTS_STATUS_IDX = (
    "CREATE INDEX IF NOT EXISTS idx_commitments_status ON commitments (status, due_at)"
)
_V9_COMMITMENTS_REMINDER_IDX = (
    "CREATE INDEX IF NOT EXISTS idx_commitments_reminder ON commitments (reminder_status, reminder_at)"
)

_V9_ACTION_FEEDBACK_TABLE = """
    CREATE TABLE IF NOT EXISTS action_feedback (
        action_key TEXT PRIMARY KEY,
        action_type TEXT NOT NULL,
        status TEXT NOT NULL,
        dismiss_count INTEGER NOT NULL DEFAULT 0,
        cooldown_until TEXT NOT NULL DEFAULT '',
        target_id TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL
    )
"""

_V9_ACTION_EXECUTIONS_TABLE = """
    CREATE TABLE IF NOT EXISTS action_executions (
        action_key TEXT PRIMARY KEY,
        action_type TEXT NOT NULL,
        payload_digest TEXT NOT NULL,
        result_json TEXT NOT NULL,
        owner_instance_id TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    )
"""

_V9_SHARE_ITEMS_TABLE = """
    CREATE TABLE IF NOT EXISTS share_items (
        share_id TEXT PRIMARY KEY,
        source_app TEXT NOT NULL DEFAULT 'Android',
        title TEXT NOT NULL DEFAULT '',
        url TEXT NOT NULL DEFAULT '',
        text_preview TEXT NOT NULL DEFAULT '',
        content_hash TEXT NOT NULL,
        client_share_id TEXT NOT NULL DEFAULT '',
        rel_path TEXT NOT NULL DEFAULT '',
        topic TEXT NOT NULL DEFAULT '',
        mission_id TEXT NOT NULL,
        processing_status TEXT NOT NULL DEFAULT 'saved',
        received_at TEXT NOT NULL,
        last_used_at TEXT NOT NULL DEFAULT '',
        used_count INTEGER NOT NULL DEFAULT 0,
        original_filename TEXT NOT NULL DEFAULT '',
        blob_sha256 TEXT NOT NULL DEFAULT ''
    )
"""

_V9_SHARE_ITEMS_HASH_IDX = "CREATE INDEX IF NOT EXISTS idx_share_items_hash ON share_items (content_hash)"
_V9_SHARE_ITEMS_CLIENT_IDX = "CREATE INDEX IF NOT EXISTS idx_share_items_client ON share_items (client_share_id)"
_V9_SHARE_ITEMS_QUEUE_IDX = (
    "CREATE INDEX IF NOT EXISTS idx_share_items_queue ON share_items (mission_id, processing_status, received_at)"
)

_V9_MEMORIES_CONFLICT_IDX = (
    "CREATE INDEX IF NOT EXISTS memories_scope_layer_key_idx "
    "ON memories (scope, layer, memory_key, superseded_by, updated_at)"
)
_V9_MEMORIES_SCOPE_KEY_IDX = (
    "CREATE INDEX IF NOT EXISTS memories_scope_key_idx "
    "ON memories (scope, memory_key, superseded_by, updated_at)"
)
_V9_MEMORIES_KEY_SUPERSEDED_IDX = (
    "CREATE INDEX IF NOT EXISTS memories_key_superseded_idx ON memories (memory_key, superseded_by)"
)
_V9_MEMORIES_SUPERSEDED_IDX = (
    "CREATE INDEX IF NOT EXISTS memories_superseded_idx ON memories (superseded_by, updated_at)"
)
_V9_OUTBOX_MISSION_STATUS_IDX = (
    "CREATE INDEX IF NOT EXISTS tool_outbox_mission_status_idx ON tool_outbox (mission_id, status, created_at)"
)
_V9_OUTBOX_STATUS_CREATED_IDX = (
    "CREATE INDEX IF NOT EXISTS tool_outbox_status_created_idx ON tool_outbox (status, created_at)"
)

_V9_TABLES_AND_INDEXES: tuple[str, ...] = (
    _V9_HARNESS_META_TABLE,
    _V9_MISSION_ARCHIVE_INDEX_TABLE,
    _V9_MISSION_ARCHIVE_IDX,
    _V9_TRIGGER_PLANS_TABLE,
    _V9_TRIGGER_RUNS_TABLE,
    _V9_TRIGGER_RUNS_IDX,
    _V9_COMMITMENTS_TABLE,
    _V9_COMMITMENTS_STATUS_IDX,
    _V9_COMMITMENTS_REMINDER_IDX,
    _V9_ACTION_FEEDBACK_TABLE,
    _V9_ACTION_EXECUTIONS_TABLE,
    _V9_SHARE_ITEMS_TABLE,
    _V9_SHARE_ITEMS_HASH_IDX,
    _V9_SHARE_ITEMS_CLIENT_IDX,
    _V9_SHARE_ITEMS_QUEUE_IDX,
    _V9_MEMORIES_CONFLICT_IDX,
    _V9_MEMORIES_SCOPE_KEY_IDX,
    _V9_MEMORIES_KEY_SUPERSEDED_IDX,
    _V9_MEMORIES_SUPERSEDED_IDX,
    _V9_OUTBOX_MISSION_STATUS_IDX,
    _V9_OUTBOX_STATUS_CREATED_IDX,
)

_V9_TRIGGER_RUNS_LEGACY_BACKFILL = """
    UPDATE trigger_runs
    SET dispatch_status = CASE
            WHEN status = 'FAILED' AND session_id = '' THEN 'DISPATCH_FAILED'
            ELSE 'DISPATCHED'
        END,
        execution_status = CASE status
            WHEN 'SUCCEEDED' THEN 'COMPLETED'
            WHEN 'NEEDS_CONFIRMATION' THEN 'COMPLETED'
            WHEN 'PARTIAL' THEN 'COMPLETED'
            WHEN 'FAILED' THEN 'FAILED'
            WHEN 'RECONCILE_REQUIRED' THEN 'INTERRUPTED'
            WHEN 'SKIPPED' THEN 'SKIPPED'
            ELSE execution_status
        END
    WHERE status != 'DISPATCHED' AND execution_status = 'RUNNING'
"""

_V9_MIGRATION_STATEMENTS: tuple[str, ...] = (
    # Ensure v7/v8 tables also exist on minimal/partial v8 snapshots before adding v9 columns & indexes
    _INTAKES_TABLE,
    _INTAKES_INDEX,
    *_V8_STATEMENTS,
    # Idempotently create or upgrade all 8 harness tables that were previously created ad hoc on v8
    _V9_HARNESS_META_TABLE,
    _V9_MISSION_ARCHIVE_INDEX_TABLE,
    "ALTER TABLE mission_archive_index ADD COLUMN archive_type TEXT NOT NULL DEFAULT 'progress_compaction'",
    "ALTER TABLE mission_archive_index ADD COLUMN tainted INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE mission_archive_index ADD COLUMN source_event_id TEXT NOT NULL DEFAULT ''",
    _V9_MISSION_ARCHIVE_IDX,
    _V9_TRIGGER_PLANS_TABLE,
    "ALTER TABLE trigger_plans ADD COLUMN template_id TEXT NOT NULL DEFAULT 'custom'",
    "ALTER TABLE trigger_plans ADD COLUMN name TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE trigger_plans ADD COLUMN timezone TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE trigger_plans ADD COLUMN task_goal TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE trigger_plans ADD COLUMN data_sources_json TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE trigger_plans ADD COLUMN output_path TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE trigger_plans ADD COLUMN completion_criteria TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE trigger_plans ADD COLUMN notify_mode TEXT NOT NULL DEFAULT 'attention_only'",
    "ALTER TABLE trigger_plans ADD COLUMN token_budget INTEGER NOT NULL DEFAULT 0",
    _V9_TRIGGER_RUNS_TABLE,
    "ALTER TABLE trigger_runs ADD COLUMN session_id TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE trigger_runs ADD COLUMN dispatch_status TEXT NOT NULL DEFAULT 'DISPATCHED'",
    "ALTER TABLE trigger_runs ADD COLUMN execution_status TEXT NOT NULL DEFAULT 'RUNNING'",
    "ALTER TABLE trigger_runs ADD COLUMN delivery_grade TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE trigger_runs ADD COLUMN output_paths_json TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE trigger_runs ADD COLUMN summary TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE trigger_runs ADD COLUMN error TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE trigger_runs ADD COLUMN finished_at TEXT NOT NULL DEFAULT ''",
    _V9_TRIGGER_RUNS_LEGACY_BACKFILL,
    _V9_TRIGGER_RUNS_IDX,
    _V9_COMMITMENTS_TABLE,
    "ALTER TABLE commitments ADD COLUMN due_at TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE commitments ADD COLUMN checklist_json TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE commitments ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'",
    "ALTER TABLE commitments ADD COLUMN reminder_at TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE commitments ADD COLUMN reminder_status TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE commitments ADD COLUMN reminder_fired_at TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE commitments ADD COLUMN reminder_attempt_count INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE commitments ADD COLUMN reminder_last_error TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE commitments ADD COLUMN reminder_next_retry_at TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE commitments ADD COLUMN reminder_version INTEGER NOT NULL DEFAULT 1",
    "ALTER TABLE commitments ADD COLUMN reminder_delivered_channels_json TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE commitments ADD COLUMN source_ref TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE commitments ADD COLUMN source_excerpt TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE commitments ADD COLUMN mission_id TEXT NOT NULL DEFAULT ''",
    _V9_COMMITMENTS_STATUS_IDX,
    _V9_COMMITMENTS_REMINDER_IDX,
    _V9_ACTION_FEEDBACK_TABLE,
    "ALTER TABLE action_feedback ADD COLUMN dismiss_count INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE action_feedback ADD COLUMN cooldown_until TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE action_feedback ADD COLUMN target_id TEXT NOT NULL DEFAULT ''",
    _V9_ACTION_EXECUTIONS_TABLE,
    "ALTER TABLE action_executions ADD COLUMN owner_instance_id TEXT NOT NULL DEFAULT ''",
    _V9_SHARE_ITEMS_TABLE,
    "ALTER TABLE share_items ADD COLUMN client_share_id TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE share_items ADD COLUMN rel_path TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE share_items ADD COLUMN topic TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE share_items ADD COLUMN processing_status TEXT NOT NULL DEFAULT 'saved'",
    "ALTER TABLE share_items ADD COLUMN last_used_at TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE share_items ADD COLUMN used_count INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE share_items ADD COLUMN original_filename TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE share_items ADD COLUMN blob_sha256 TEXT NOT NULL DEFAULT ''",
    _V9_SHARE_ITEMS_HASH_IDX,
    _V9_SHARE_ITEMS_CLIENT_IDX,
    _V9_SHARE_ITEMS_QUEUE_IDX,
    # Ensure pre-thermodynamic v8 memories tables carry all columns before creating composite indexes
    "ALTER TABLE memories ADD COLUMN memory_key TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE memories ADD COLUMN source_ref TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE memories ADD COLUMN confidence REAL NOT NULL DEFAULT 1.0",
    "ALTER TABLE memories ADD COLUMN importance REAL NOT NULL DEFAULT 0.5",
    "ALTER TABLE memories ADD COLUMN temperature REAL NOT NULL DEFAULT 0.5",
    "ALTER TABLE memories ADD COLUMN stability_hours REAL NOT NULL DEFAULT 168.0",
    "ALTER TABLE memories ADD COLUMN access_count INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE memories ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE memories ADD COLUMN superseded_by TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE memories ADD COLUMN last_accessed_at TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE memories ADD COLUMN verified INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE memories ADD COLUMN tainted INTEGER NOT NULL DEFAULT 0",
    _V9_MEMORIES_CONFLICT_IDX,
    _V9_MEMORIES_SCOPE_KEY_IDX,
    _V9_MEMORIES_KEY_SUPERSEDED_IDX,
    _V9_MEMORIES_SUPERSEDED_IDX,
    _V9_OUTBOX_MISSION_STATUS_IDX,
    _V9_OUTBOX_STATUS_CREATED_IDX,
)

# ---------------------------------------------------------------------------
# Schema v10 (Phase 2 — Spec v2 Appendix A.12): exact 6 managed tables
# ---------------------------------------------------------------------------

_V10_DRAFT_SNAPSHOTS_TABLE = """
    CREATE TABLE IF NOT EXISTS draft_snapshots (
        snapshot_id TEXT PRIMARY KEY,
        mission_id TEXT NOT NULL DEFAULT '',
        relative_path TEXT NOT NULL DEFAULT '',
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
"""
_V10_DRAFT_SNAPSHOTS_IDX = "CREATE INDEX IF NOT EXISTS draft_snapshots_mission_idx ON draft_snapshots (mission_id, created_at)"

_V10_STANDING_GRANTS_TABLE = """
    CREATE TABLE IF NOT EXISTS standing_grants (
        grant_id TEXT PRIMARY KEY,
        mission_id TEXT NOT NULL DEFAULT '',
        tool_name TEXT NOT NULL,
        arg_scope TEXT NOT NULL DEFAULT '{}',
        max_uses INTEGER NOT NULL DEFAULT 1,
        used_count INTEGER NOT NULL DEFAULT 0,
        expires_at TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'ACTIVE'
            CHECK (status IN ('ACTIVE', 'EXHAUSTED', 'EXPIRED', 'REVOKED', 'FENCED_RESTORE')),
        issued_by TEXT NOT NULL DEFAULT '',
        signature TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
"""
_V10_STANDING_GRANTS_IDX = "CREATE INDEX IF NOT EXISTS standing_grants_status_idx ON standing_grants (status, mission_id, tool_name)"

_V10_DECISION_CONFLICTS_TABLE = """
    CREATE TABLE IF NOT EXISTS decision_conflicts (
        conflict_id TEXT PRIMARY KEY,
        topic_key TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'OPEN'
            CHECK (status IN ('OPEN', 'RESOLVED', 'DISMISSED')),
        detail_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
"""
_V10_DECISION_CONFLICTS_IDX = "CREATE INDEX IF NOT EXISTS decision_conflicts_topic_idx ON decision_conflicts (status, topic_key)"

_V10_CUSTOM_REDACTION_RULES_TABLE = """
    CREATE TABLE IF NOT EXISTS custom_redaction_rules (
        rule_id TEXT NOT NULL,
        profile_id TEXT NOT NULL DEFAULT 'default',
        pattern TEXT NOT NULL,
        label TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (profile_id, rule_id)
    )
"""

_V10_CALLBACK_NONCES_TABLE = """
    CREATE TABLE IF NOT EXISTS callback_nonces (
        nonce TEXT PRIMARY KEY,
        channel TEXT NOT NULL DEFAULT '',
        timestamp_sec INTEGER NOT NULL DEFAULT 0,
        body_sha256 TEXT NOT NULL DEFAULT '',
        received_at TEXT NOT NULL
    )
"""
_V10_CALLBACK_NONCES_IDX = "CREATE INDEX IF NOT EXISTS callback_nonces_ts_idx ON callback_nonces (timestamp_sec)"

_V10_CHANNEL_DELIVERY_LOGS_TABLE = """
    CREATE TABLE IF NOT EXISTS channel_delivery_logs (
        log_id TEXT PRIMARY KEY,
        channel TEXT NOT NULL DEFAULT '',
        direction TEXT NOT NULL DEFAULT 'outbound',
        status TEXT NOT NULL DEFAULT '',
        tainted INTEGER NOT NULL DEFAULT 0,
        summary TEXT NOT NULL DEFAULT '',
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
    )
"""
_V10_CHANNEL_DELIVERY_LOGS_IDX = "CREATE INDEX IF NOT EXISTS channel_delivery_logs_ch_idx ON channel_delivery_logs (channel, created_at)"

_V10_MIGRATION_STATEMENTS: tuple[str, ...] = (
    _V10_DRAFT_SNAPSHOTS_TABLE,
    _V10_DRAFT_SNAPSHOTS_IDX,
    _V10_STANDING_GRANTS_TABLE,
    _V10_STANDING_GRANTS_IDX,
    _V10_DECISION_CONFLICTS_TABLE,
    _V10_DECISION_CONFLICTS_IDX,
    _V10_CUSTOM_REDACTION_RULES_TABLE,
    _V10_CALLBACK_NONCES_TABLE,
    _V10_CALLBACK_NONCES_IDX,
    _V10_CHANNEL_DELIVERY_LOGS_TABLE,
    _V10_CHANNEL_DELIVERY_LOGS_IDX,
)

SCHEMA_VERSION = 10

_OWNERS_TABLE = """
    CREATE TABLE IF NOT EXISTS owners (
        owner_id TEXT PRIMARY KEY,
        display_name TEXT NOT NULL DEFAULT '',
        role TEXT NOT NULL DEFAULT 'viewer'
            CHECK (role IN ('viewer', 'operator', 'reviewer', 'owner')),
        secret_env TEXT NOT NULL DEFAULT '',
        key_fingerprint TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        revoked_at TEXT NOT NULL DEFAULT ''
    )
"""

_EXECUTIONS_TABLE = """
    CREATE TABLE IF NOT EXISTS executions (
        execution_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        parent_execution_id TEXT NOT NULL DEFAULT '',
        replay_from_commit TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL DEFAULT 'run'
            CHECK (kind IN ('run', 'replay', 'resume', 'recovery')),
        status TEXT NOT NULL DEFAULT 'PENDING',
        spec_digest TEXT NOT NULL DEFAULT '',
        started_at TEXT NOT NULL DEFAULT '',
        finished_at TEXT NOT NULL DEFAULT '',
        step_total INTEGER NOT NULL DEFAULT 0,
        step_committed INTEGER NOT NULL DEFAULT 0,
        step_failed INTEGER NOT NULL DEFAULT 0,
        -- Cancelled/superseded/stale steps are neither committed nor failed. Without this the
        -- row could not reconcile: `PARTIAL_FAILURE` with zero failures was reachable.
        step_neutral INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    )
"""

_INITIAL_SCHEMA: tuple[str, ...] = (
    _INTAKES_TABLE,
    _INTAKES_INDEX,
    *_V8_STATEMENTS,
    *_V9_TABLES_AND_INDEXES,
    """
    CREATE TABLE runs (
        run_id TEXT PRIMARY KEY,
        goal_id TEXT NOT NULL,
        execution_id TEXT NOT NULL UNIQUE,
        spec_digest TEXT NOT NULL,
        parent_execution_id TEXT,
        replay_from_commit TEXT,
        status TEXT NOT NULL
            CHECK (status IN (
                'PENDING', 'RUNNING', 'AWAITING_APPROVAL',
                'COMPLETED', 'PARTIAL_FAILURE', 'FAILED', 'CANCELLED'
            )),
        base_commit TEXT NOT NULL DEFAULT '',
        worktree_path TEXT NOT NULL DEFAULT '',
        branch TEXT NOT NULL DEFAULT '',
        correlation_id TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
""",
    """
    CREATE INDEX runs_goal_idx ON runs (goal_id, created_at)
""",
    """
    CREATE TABLE specs (
        spec_digest TEXT PRIMARY KEY,
        goal_id TEXT NOT NULL,
        spec_version INTEGER NOT NULL,
        parent_spec_digest TEXT NOT NULL DEFAULT '',
        owner_id TEXT NOT NULL DEFAULT '',
        risk_level TEXT NOT NULL
            CHECK (risk_level IN ('low', 'normal', 'high', 'critical')),
        document TEXT NOT NULL,
        approved_by TEXT NOT NULL DEFAULT '',
        approved_at TEXT,
        signature TEXT NOT NULL DEFAULT '',
        -- v4 (Spec §3.2): whether the sign-off was *verified* against a registered owner,
        -- and by which primitive. An approval that predates the machinery is marked 0
        -- rather than assumed good. These four columns are also added by MIGRATIONS[3];
        -- a column cannot be shared between the two paths, unlike a whole table.
        approval_verified INTEGER NOT NULL DEFAULT 0,
        approval_scheme TEXT NOT NULL DEFAULT '',
        approval_role TEXT NOT NULL DEFAULT '',
        approval_fingerprint TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    )
""",
    """
    CREATE INDEX specs_goal_idx ON specs (goal_id, spec_version)
""",
    """
    CREATE TABLE steps (
        step_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        execution_id TEXT NOT NULL,
        node_id TEXT NOT NULL,
        objective TEXT NOT NULL DEFAULT '',
        intent TEXT NOT NULL DEFAULT '',
        deps TEXT NOT NULL DEFAULT '[]',
        expected_artifacts TEXT NOT NULL DEFAULT '[]',
        allowed_tools TEXT NOT NULL DEFAULT '[]',
        state TEXT NOT NULL,
        attempt INTEGER NOT NULL DEFAULT 0,
        max_attempts INTEGER NOT NULL DEFAULT 3,
        timeout_sec INTEGER NOT NULL DEFAULT 300,
        spec_digest TEXT NOT NULL,
        base_commit TEXT NOT NULL DEFAULT '',
        lease_id TEXT,
        worker_id TEXT,
        lease_expires_at TEXT,
        revision_of TEXT NOT NULL DEFAULT '',
        last_failure TEXT NOT NULL DEFAULT '',
        granted_attempts INTEGER NOT NULL DEFAULT 0,
        worktree_path TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (run_id, node_id, execution_id)
    )
""",
    """
    CREATE INDEX steps_run_state_idx ON steps (run_id, state)
""",
    """
    CREATE INDEX steps_ready_idx ON steps (execution_id, state, step_id)
""",
    """
    CREATE TABLE events (
        global_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE,
        aggregate_id TEXT NOT NULL,
        execution_id TEXT NOT NULL,
        sequence INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        schema_version INTEGER NOT NULL,
        actor TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        correlation_id TEXT NOT NULL DEFAULT '',
        causation_id TEXT NOT NULL DEFAULT '',
        payload TEXT NOT NULL,
        body_digest TEXT NOT NULL,
        UNIQUE (aggregate_id, sequence)
    )
""",
    """
    CREATE INDEX events_execution_idx ON events (execution_id, global_sequence)
""",
    """
    CREATE INDEX events_type_idx ON events (event_type, global_sequence)
""",
    """
    CREATE INDEX events_correlation_idx ON events (correlation_id)
""",
    """
    CREATE TABLE leases (
        lease_id TEXT PRIMARY KEY,
        step_id TEXT NOT NULL,
        execution_id TEXT NOT NULL,
        worker_id TEXT NOT NULL,
        attempt INTEGER NOT NULL,
        acquired_at TEXT NOT NULL,
        expire_at TEXT NOT NULL,
        released_at TEXT,
        outcome TEXT NOT NULL DEFAULT ''
            CHECK (outcome IN ('', 'COMPLETED', 'EXPIRED', 'RELEASED', 'REVOKED'))
    )
""",
    """
    CREATE INDEX leases_step_idx ON leases (step_id, acquired_at)
""",
    """
    CREATE INDEX leases_live_idx ON leases (execution_id, expire_at) WHERE released_at IS NULL
""",
    """
    CREATE TABLE artifacts (
        artifact_digest TEXT PRIMARY KEY,
        step_id TEXT NOT NULL,
        execution_id TEXT NOT NULL,
        parent_commit TEXT NOT NULL DEFAULT '',
        changed_files TEXT NOT NULL DEFAULT '[]',
        patch_digest TEXT NOT NULL DEFAULT '',
        spec_digest TEXT NOT NULL DEFAULT '',
        node_spec_digest TEXT NOT NULL DEFAULT '',
        dependency_digest TEXT NOT NULL DEFAULT '',
        toolchain_digest TEXT NOT NULL DEFAULT '',
        code_base_digest TEXT NOT NULL DEFAULT '',
        input_artifact_digest TEXT NOT NULL DEFAULT '',
        execution_log_ref TEXT NOT NULL DEFAULT '',
        gate_result_ref TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT '',
        worker_id TEXT NOT NULL DEFAULT '',
        sandbox_image TEXT NOT NULL DEFAULT '',
        model TEXT NOT NULL DEFAULT '',
        document TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
""",
    """
    CREATE INDEX artifacts_step_idx ON artifacts (step_id, created_at)
""",
    """
    CREATE TABLE gate_results (
        gate_result_id TEXT PRIMARY KEY,
        step_id TEXT NOT NULL,
        execution_id TEXT NOT NULL,
        artifact_digest TEXT NOT NULL,
        tier INTEGER NOT NULL CHECK (tier IN (1, 2)),
        decision TEXT NOT NULL CHECK (decision IN ('PASS', 'APPROVE', 'REVISE', 'FAIL', 'ESCALATE')),
        subject_digest TEXT NOT NULL DEFAULT '',
        reasons TEXT NOT NULL DEFAULT '[]',
        violations TEXT NOT NULL DEFAULT '[]',
        confidence REAL,
        evidence TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
    )
""",
    """
    CREATE INDEX gate_results_step_idx ON gate_results (step_id, tier, created_at)
""",
    """
    CREATE TABLE idempotency (
        idempotency_key TEXT PRIMARY KEY,
        execution_id TEXT NOT NULL,
        step_id TEXT NOT NULL,
        operation_type TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('IN_PROGRESS', 'COMPLETED')),
        result TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        completed_at TEXT
    )
""",
    """
    CREATE TABLE approvals (
        approval_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        step_id TEXT NOT NULL,
        execution_id TEXT NOT NULL,
        decision TEXT NOT NULL
            CHECK (decision IN ('proceed', 'retry', 'reject')),
        approved_by TEXT NOT NULL
            CHECK (length(trim(approved_by)) > 0),
        note TEXT NOT NULL DEFAULT '',
        artifact_digest TEXT NOT NULL DEFAULT '',
        subject_digest TEXT NOT NULL DEFAULT '',
        granted_attempts INTEGER NOT NULL DEFAULT 0,
        -- v5 (Spec §3.2 x §10): whether this decision was a signature that verified against
        -- a registered owner. This is the decision that lets a critical change commit after a
        -- gate refused it, so a typed name is not evidence enough once owners are enrolled.
        verified INTEGER NOT NULL DEFAULT 0,
        approval_scheme TEXT NOT NULL DEFAULT '',
        key_fingerprint TEXT NOT NULL DEFAULT '',
        approval_digest TEXT NOT NULL,
        created_at TEXT NOT NULL,
        -- A PROCEED without an artifact would authorise "whatever comes next", which is
        -- exactly the ambiguity the binding exists to remove.
        CHECK (decision != 'proceed' OR length(artifact_digest) > 0)
    )
""",
    """
    CREATE INDEX approvals_run_idx ON approvals (run_id, created_at)
""",
    """
    CREATE INDEX approvals_step_idx ON approvals (step_id, created_at)
""",
    """
    CREATE TABLE workers (
        worker_id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('IDLE', 'BUSY', 'CRASHED', 'RETIRED')),
        current_step_id TEXT,
        last_heartbeat_at TEXT,
        started_at TEXT NOT NULL,
        notes TEXT NOT NULL DEFAULT ''
    )
""",
    """
    CREATE TABLE timeline (
        timeline_id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT NOT NULL,
        execution_id TEXT NOT NULL,
        step_id TEXT NOT NULL DEFAULT '',
        event_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        actor TEXT NOT NULL DEFAULT '',
        summary TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL DEFAULT 'info'
            CHECK (severity IN ('debug', 'info', 'warning', 'error', 'critical')),
        created_at TEXT NOT NULL
    )
""",
    """
    CREATE INDEX timeline_run_idx ON timeline (run_id, timeline_id)
""",
    """
    CREATE TABLE metrics (
        metric_id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        value REAL NOT NULL,
        unit TEXT NOT NULL DEFAULT '',
        run_id TEXT NOT NULL DEFAULT '',
        step_id TEXT NOT NULL DEFAULT '',
        labels TEXT NOT NULL DEFAULT '{}',
        recorded_at TEXT NOT NULL
    )
""",
    _OWNERS_TABLE,
    """
    CREATE INDEX owners_role_idx ON owners (role, revoked_at)
""",
    _EXECUTIONS_TABLE,
    """
    CREATE INDEX executions_run_idx ON executions (run_id, started_at)
""",
    """
    CREATE INDEX workers_heartbeat_idx ON workers (last_heartbeat_at)
""",
    """
    CREATE INDEX metrics_name_idx ON metrics (name, recorded_at)
""",
    *_V10_MIGRATION_STATEMENTS,
)

MIGRATIONS: dict[int, tuple[str, ...]] = {
    2: ("ALTER TABLE artifacts ADD COLUMN node_spec_digest TEXT NOT NULL DEFAULT ''",),
    3: (
        _OWNERS_TABLE,
        "CREATE INDEX IF NOT EXISTS owners_role_idx ON owners (role, revoked_at)",
        "ALTER TABLE specs ADD COLUMN approval_verified INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE specs ADD COLUMN approval_scheme TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE specs ADD COLUMN approval_role TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE specs ADD COLUMN approval_fingerprint TEXT NOT NULL DEFAULT ''",
        _EXECUTIONS_TABLE,
        "CREATE INDEX IF NOT EXISTS executions_run_idx ON executions (run_id, started_at)",
        "CREATE INDEX IF NOT EXISTS workers_heartbeat_idx ON workers (last_heartbeat_at)",
    ),
    4: (
        "ALTER TABLE approvals ADD COLUMN verified INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE approvals ADD COLUMN approval_scheme TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE approvals ADD COLUMN key_fingerprint TEXT NOT NULL DEFAULT ''",
    ),
    5: ("ALTER TABLE executions ADD COLUMN step_neutral INTEGER NOT NULL DEFAULT 0",),
    6: (
        _INTAKES_TABLE,
        _INTAKES_INDEX,
    ),
    7: _V8_STATEMENTS,
    8: _V9_MIGRATION_STATEMENTS,
    9: _V10_MIGRATION_STATEMENTS,
}

MIGRATION_REQUIRES: dict[int, tuple[str, ...]] = {
    2: ("artifacts",),
    3: ("specs", "workers"),
    4: ("approvals",),
    5: ("executions",),
    9: ("tool_outbox", "memories", "triggers", "harness_meta"),
}


def _missing_tables(connection: sqlite3.Connection, names: tuple[str, ...]) -> list[str]:
    present = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    return [name for name in names if name not in present]


def ensure_v10_schema_complete(connection: sqlite3.Connection) -> None:
    """Idempotently reconcile Schema v10 tables and indexes."""
    use_savepoint = bool(getattr(connection, "in_transaction", False))
    if use_savepoint:
        connection.execute("SAVEPOINT _daedalus_schema_v10_heal")
    else:
        connection.execute("BEGIN IMMEDIATE")
    try:
        for statement in _V10_MIGRATION_STATEMENTS:
            if _column_already_present(connection, statement):
                continue
            connection.execute(statement)
    except Exception:
        if use_savepoint:
            connection.execute("ROLLBACK TO SAVEPOINT _daedalus_schema_v10_heal")
            connection.execute("RELEASE SAVEPOINT _daedalus_schema_v10_heal")
        else:
            connection.execute("ROLLBACK")
        raise
    else:
        if use_savepoint:
            connection.execute("RELEASE SAVEPOINT _daedalus_schema_v10_heal")
        else:
            connection.execute("COMMIT")


def ensure_v9_schema_complete(connection: sqlite3.Connection) -> None:
    """Idempotently reconcile Schema v9 tables, columns, indexes, and legacy row backfills.

    Provides one authoritative DDL entry point in `schema.py` so harness subsystems never
    duplicate `CREATE TABLE` / `ALTER TABLE` statements outside the schema migration pipeline.
    """
    use_savepoint = bool(getattr(connection, "in_transaction", False))
    if use_savepoint:
        connection.execute("SAVEPOINT _daedalus_schema_v9_heal")
    else:
        connection.execute("BEGIN IMMEDIATE")
    try:
        for statement in _V9_MIGRATION_STATEMENTS:
            if _column_already_present(connection, statement):
                continue
            connection.execute(statement)
    except Exception:
        if use_savepoint:
            connection.execute("ROLLBACK TO SAVEPOINT _daedalus_schema_v9_heal")
            connection.execute("RELEASE SAVEPOINT _daedalus_schema_v9_heal")
        else:
            connection.execute("ROLLBACK")
        raise
    else:
        if use_savepoint:
            connection.execute("RELEASE SAVEPOINT _daedalus_schema_v9_heal")
        else:
            connection.execute("COMMIT")


def initialize_schema(connection: sqlite3.Connection) -> None:
    """Create the schema, migrate an older one, or refuse a newer one."""
    row = connection.execute("PRAGMA user_version").fetchone()
    current = int(row[0]) if row else 0

    if current > SCHEMA_VERSION:
        raise RuntimeError(
            f"database schema version {current} is newer than supported {SCHEMA_VERSION}; refusing to open (a newer Daedalus wrote this file)"
        )
    if current == 0:
        for statement in _INITIAL_SCHEMA:
            connection.execute(statement)
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        return
    if current == SCHEMA_VERSION:
        return

    version = current
    while version < SCHEMA_VERSION:
        statements = MIGRATIONS.get(version)
        if statements is None:
            raise RuntimeError(
                f"no migration path from schema version {version} to {version + 1}. "
                "Automatic migration exists only for versions that shipped; an older "
                "development database must be recreated."
            )
        missing = _missing_tables(connection, MIGRATION_REQUIRES.get(version, ()))
        if missing:
            raise RuntimeError(
                f"cannot migrate schema {version} -> {version + 1}: this database is missing "
                f"{missing}, which version {version} always had. It has been modified outside "
                "Daedalus. Restore a backup (`daedalus restore`) or recreate the workspace; "
                "migrating a database whose shape is unknown would guess at the contents."
            )
        use_savepoint = bool(getattr(connection, "in_transaction", False))
        if use_savepoint:
            connection.execute("SAVEPOINT _daedalus_schema_migrate")
        else:
            connection.execute("BEGIN IMMEDIATE")
        try:
            for statement in statements:
                if _column_already_present(connection, statement):
                    continue
                connection.execute(statement)
            connection.execute(f"PRAGMA user_version = {version + 1}")
        except Exception:
            if use_savepoint:
                connection.execute("ROLLBACK TO SAVEPOINT _daedalus_schema_migrate")
                connection.execute("RELEASE SAVEPOINT _daedalus_schema_migrate")
            else:
                connection.execute("ROLLBACK")
            raise
        else:
            if use_savepoint:
                connection.execute("RELEASE SAVEPOINT _daedalus_schema_migrate")
            else:
                connection.execute("COMMIT")
        version += 1


_ADD_COLUMN = re.compile(
    r"^\s*ALTER\s+TABLE\s+(?P<table>\w+)\s+ADD\s+COLUMN\s+(?P<column>\w+)",
    re.IGNORECASE,
)
_LEADING_COMMENT = re.compile(r"^(?:\s*(?:--[^\n]*(?:\n|$)|/\*.*?\*/))+", re.DOTALL)


def _without_leading_comments(statement: str) -> str:
    """Strip any leading SQL comments and whitespace repeatedly.

    A block comment leaves its trailing newline behind, so a single substitution
    would fail to anchor the regex on the subsequent SQL keyword.
    """
    previous = statement
    stripped = _LEADING_COMMENT.sub("", statement)
    while stripped != previous:
        previous = stripped
        stripped = _LEADING_COMMENT.sub("", stripped)
    return stripped.lstrip()


def _column_already_present(connection: sqlite3.Connection, statement: str) -> bool:
    """True when an `ADD COLUMN` migration has already been applied.

    Migrations are idempotent so partially-applied changes or pre-existing dynamic
    columns never wedge an upgrade with `duplicate column name`.
    """
    match = _ADD_COLUMN.match(_without_leading_comments(statement))
    if match is None:
        return False
    columns = {str(row[1]) for row in connection.execute(f"PRAGMA table_info({match['table']})")}
    return match["column"] in columns
