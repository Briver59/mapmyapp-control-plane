-- Migration 003: Workspace Blueprint/Lifecycle Display Fields, Active Link Detach,
-- Standing Rule Blueprint Link, and Screen Check Non-Telemetry Source Constraint

ALTER TABLE workspaces
  ADD COLUMN linked_blueprint_id TEXT;

ALTER TABLE workspaces
  ADD COLUMN linked_blueprint_title TEXT;

ALTER TABLE workspaces
  ADD COLUMN lifecycle_state TEXT NOT NULL DEFAULT 'READY_TO_BUILD' CHECK (
    lifecycle_state IN (
      'SETUP_PENDING',
      'READY_TO_BUILD',
      'AUDITING',
      'READY_TO_LAUNCH',
      'LAUNCHED',
      'DETACHED'
    )
  );

ALTER TABLE workspaces
  ADD COLUMN is_active_link INTEGER NOT NULL DEFAULT 1 CHECK (is_active_link IN (0, 1));

ALTER TABLE founder_sessions
  ADD COLUMN active_workspace_id TEXT REFERENCES workspaces(id) ON DELETE SET NULL;

ALTER TABLE standing_rules_cache
  ADD COLUMN blueprint_id TEXT;

ALTER TABLE screen_fix_tasks
  ADD COLUMN data_source TEXT NOT NULL DEFAULT 'ANTIGRAVITY_DESKTOP_PREVIEW' CHECK (
    data_source IN ('ANTIGRAVITY_DESKTOP_PREVIEW', 'MAPMYAPP_API')
  );
