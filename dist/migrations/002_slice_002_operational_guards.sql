-- Migration 002: Slice 002 Operational Guards, Idle Session Timeout Setting,
-- Final Sign-Off Immutability Trigger, and Latest Save/Fix Linkage Columns

INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES
  ('session_idle_timeout_ms', '1800000', '2026-01-01T00:00:00.000Z');

ALTER TABLE founder_sessions
  ADD COLUMN last_activity_at TEXT;

ALTER TABLE github_backup_statuses
  ADD COLUMN latest_fix_task_id TEXT REFERENCES screen_fix_tasks(id) ON DELETE RESTRICT;

ALTER TABLE github_backup_statuses
  ADD COLUMN last_pushed_at TEXT;

ALTER TABLE github_backup_statuses
  ADD COLUMN redacted_secret_scan_summary TEXT NOT NULL DEFAULT 'Not scanned yet';

ALTER TABLE cloud_run_deployments
  ADD COLUMN latest_fix_task_id TEXT REFERENCES screen_fix_tasks(id) ON DELETE RESTRICT;

-- PGA-STMT-2345BF12: Once Final Build Sign-Off is approved, it stays permanently recorded
-- and cannot be downgraded, revoked, or have its sign-off metadata cleared via UPDATE.
CREATE TRIGGER IF NOT EXISTS trg_build_packs_final_signoff_immutable
BEFORE UPDATE ON build_packs
WHEN OLD.status = 'FINAL_SIGNOFF_APPROVED' OR OLD.final_signoff_badge = 1
BEGIN
  SELECT CASE
    WHEN NEW.status != 'FINAL_SIGNOFF_APPROVED'
      OR NEW.final_signoff_badge != 1
      OR NEW.signed_off_at IS NULL
      OR NEW.signed_off_at != OLD.signed_off_at
      OR NEW.signed_off_by IS NULL
      OR NEW.signed_off_by != OLD.signed_off_by
    THEN RAISE(ABORT, 'FINAL_SIGNOFF_IMMUTABLE')
  END;
END;
