-- Migration 001: Initial Operational Entities & Settings Schema
-- Enforces PRAGMA foreign_keys = ON at connection initialization.
-- Strictly ZERO notification tables, ZERO raw token/secret columns, ZERO fabricated seed users.

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES
  ('mapmyapp_api_timeout_ms', '30000', '2026-01-01T00:00:00.000Z'),
  ('build_pack_max_zip_bytes', '52428800', '2026-01-01T00:00:00.000Z'),
  ('screen_check_target_ms', '5000', '2026-01-01T00:00:00.000Z'),
  ('cloud_history_retention_min_days', '60', '2026-01-01T00:00:00.000Z'),
  ('cloud_history_retention_max_days', '90', '2026-01-01T00:00:00.000Z');

-- 1. founder_sessions (Non-secret OAuth 2.0 PKCE session metadata only; tokens stay RAM-only)
CREATE TABLE IF NOT EXISTS founder_sessions (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'founder' CHECK (role = 'founder'),
  display_name TEXT NOT NULL,
  email_masked TEXT NOT NULL,
  auth_provider TEXT NOT NULL CHECK (auth_provider IN ('MAPMYAPP_COGNITO_PKCE')),
  selected_blueprint_id TEXT,
  selected_blueprint_name TEXT,
  status TEXT NOT NULL CHECK (status IN ('SIGNED_OUT', 'CONNECTING', 'ACTIVE', 'EXPIRED', 'REVOKED')),
  connected_at TEXT,
  expires_at TEXT,
  disconnected_at TEXT,
  creation_trigger TEXT NOT NULL CHECK (
    creation_trigger IN (
      'AUTO_ON_ACTION',
      'MANUAL_FOUNDER',
      'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT',
      'EXTERNAL_GITHUB_OR_CLOUD_RUN'
    )
  ),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_founder_sessions_owner_status
  ON founder_sessions (owner_user_id, status);

-- 2. workspaces (Founder's isolated local project folder & active project context)
CREATE TABLE IF NOT EXISTS workspaces (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  session_id TEXT NOT NULL REFERENCES founder_sessions(id) ON DELETE RESTRICT,
  mapmyapp_project_id TEXT NOT NULL,
  project_name TEXT NOT NULL,
  repo_root_path TEXT NOT NULL,
  git_branch TEXT NOT NULL,
  setup_status TEXT NOT NULL CHECK (setup_status IN ('UNINITIALIZED', 'READY', 'NEEDS_ATTENTION', 'ARCHIVED')),
  preview_command TEXT,
  preview_port INTEGER,
  final_signoff_badge INTEGER NOT NULL DEFAULT 0 CHECK (final_signoff_badge IN (0, 1)),
  github_backup_badge INTEGER NOT NULL DEFAULT 0 CHECK (github_backup_badge IN (0, 1)),
  cloud_run_live_badge INTEGER NOT NULL DEFAULT 0 CHECK (cloud_run_live_badge IN (0, 1)),
  creation_trigger TEXT NOT NULL CHECK (
    creation_trigger IN (
      'AUTO_ON_ACTION',
      'MANUAL_FOUNDER',
      'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT',
      'EXTERNAL_GITHUB_OR_CLOUD_RUN'
    )
  ),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (owner_user_id, repo_root_path),
  UNIQUE (owner_user_id, mapmyapp_project_id)
);

CREATE INDEX IF NOT EXISTS idx_workspaces_owner
  ON workspaces (owner_user_id);

-- 3. build_packs (SHA-256 verified MapMyApp Build Pack ZIP unpacked into isolated folder)
CREATE TABLE IF NOT EXISTS build_packs (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT,
  packet_id TEXT NOT NULL,
  plan_id TEXT NOT NULL,
  blueprint_version TEXT NOT NULL,
  packet_integrity_hash TEXT NOT NULL,
  zip_size_bytes INTEGER NOT NULL CHECK (zip_size_bytes >= 0),
  sha256_status TEXT NOT NULL CHECK (sha256_status IN ('PENDING', 'VERIFIED', 'MISMATCH')),
  file_manifest_json TEXT NOT NULL,
  total_slices INTEGER NOT NULL CHECK (total_slices >= 0),
  completed_slices INTEGER NOT NULL DEFAULT 0 CHECK (completed_slices >= 0),
  total_requirements INTEGER NOT NULL CHECK (total_requirements >= 0),
  status TEXT NOT NULL CHECK (
    status IN (
      'PENDING_FETCH',
      'DOWNLOADED',
      'VERIFIED',
      'SLICE_000_LOCKED',
      'IN_PROGRESS',
      'READY_FOR_SIGNOFF',
      'FINAL_SIGNOFF_APPROVED',
      'SUPERSEDED'
    )
  ),
  final_signoff_badge INTEGER NOT NULL DEFAULT 0 CHECK (final_signoff_badge IN (0, 1)),
  signed_off_at TEXT,
  signed_off_by TEXT,
  creation_trigger TEXT NOT NULL CHECK (
    creation_trigger IN (
      'AUTO_ON_ACTION',
      'MANUAL_FOUNDER',
      'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT',
      'EXTERNAL_GITHUB_OR_CLOUD_RUN'
    )
  ),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (workspace_id, packet_id)
);

CREATE INDEX IF NOT EXISTS idx_build_packs_workspace
  ON build_packs (workspace_id);

CREATE INDEX IF NOT EXISTS idx_build_packs_owner
  ON build_packs (owner_user_id);

-- 4. audit_slices (Formally linked to Build Pack; cloud-authoritative slice history projection)
CREATE TABLE IF NOT EXISTS audit_slices (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT,
  build_pack_id TEXT NOT NULL REFERENCES build_packs(id) ON DELETE RESTRICT,
  slice_code TEXT NOT NULL,
  slice_order INTEGER NOT NULL CHECK (slice_order >= 0),
  title TEXT NOT NULL,
  track INTEGER NOT NULL CHECK (track IN (1, 2)),
  requirement_count INTEGER NOT NULL CHECK (requirement_count >= 0),
  status TEXT NOT NULL CHECK (
    status IN ('QUEUED', 'REVIEWING', 'NEEDS_DECISION', 'PASSED', 'WAIVED', 'BLOCKED')
  ),
  plain_summary TEXT NOT NULL DEFAULT '',
  cloud_receipt_id TEXT,
  cloud_receipt_at TEXT,
  inspector_qa_notes TEXT NOT NULL DEFAULT '',
  receipt_path TEXT,
  commit_sha TEXT,
  cloud_authoritative INTEGER NOT NULL DEFAULT 1 CHECK (cloud_authoritative = 1),
  creation_trigger TEXT NOT NULL CHECK (
    creation_trigger IN (
      'AUTO_ON_ACTION',
      'MANUAL_FOUNDER',
      'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT',
      'EXTERNAL_GITHUB_OR_CLOUD_RUN'
    )
  ),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (build_pack_id, slice_code),
  UNIQUE (build_pack_id, slice_order)
);

CREATE INDEX IF NOT EXISTS idx_audit_slices_pack_status
  ON audit_slices (build_pack_id, status);

-- 5. standing_rules_cache (Standing Rules & Quick Decision / Known-Limit Waivers cached from cloud)
CREATE TABLE IF NOT EXISTS standing_rules_cache (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT,
  build_pack_id TEXT NOT NULL REFERENCES build_packs(id) ON DELETE RESTRICT,
  record_kind TEXT NOT NULL CHECK (
    record_kind IN ('STANDING_RULE', 'QUICK_DECISION', 'KNOWN_LIMIT_WAIVER')
  ),
  cloud_record_id TEXT NOT NULL,
  rule_key TEXT NOT NULL,
  rule_title TEXT NOT NULL,
  rule_body TEXT NOT NULL,
  source_hash TEXT NOT NULL,
  cloud_persisted INTEGER NOT NULL DEFAULT 1 CHECK (cloud_persisted = 1),
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
  fetched_at TEXT NOT NULL,
  creation_trigger TEXT NOT NULL CHECK (
    creation_trigger IN (
      'AUTO_ON_ACTION',
      'MANUAL_FOUNDER',
      'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT',
      'EXTERNAL_GITHUB_OR_CLOUD_RUN'
    )
  ),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (build_pack_id, rule_key)
);

CREATE INDEX IF NOT EXISTS idx_standing_rules_pack
  ON standing_rules_cache (build_pack_id, is_active);

-- 6. screen_fix_tasks (5-sec Screen Check / Fix my Build! Tasks linked to Workspace & Audit Slice)
CREATE TABLE IF NOT EXISTS screen_fix_tasks (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT,
  audit_slice_id TEXT NOT NULL REFERENCES audit_slices(id) ON DELETE RESTRICT,
  screen_route TEXT NOT NULL,
  check_duration_ms INTEGER NOT NULL CHECK (check_duration_ms >= 0),
  severity TEXT NOT NULL CHECK (severity IN ('BLOCKER', 'HIGH', 'MEDIUM', 'LOW')),
  plain_summary TEXT NOT NULL,
  remediation_prompt TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('OPEN', 'SENT_TO_CHAT', 'RESOLVED', 'VERIFIED', 'DISMISSED')),
  resolved_at TEXT,
  creation_trigger TEXT NOT NULL CHECK (
    creation_trigger IN (
      'AUTO_ON_ACTION',
      'MANUAL_FOUNDER',
      'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT',
      'EXTERNAL_GITHUB_OR_CLOUD_RUN'
    )
  ),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_screen_fix_tasks_slice_status
  ON screen_fix_tasks (audit_slice_id, status);

-- 7. save_game_checkpoints (Formally linked to Workspace AND active Audit Slice(s))
CREATE TABLE IF NOT EXISTS save_game_checkpoints (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT,
  audit_slice_id TEXT NOT NULL REFERENCES audit_slices(id) ON DELETE RESTRICT,
  active_slice_ids_json TEXT NOT NULL,
  branch_name TEXT NOT NULL,
  commit_sha TEXT,
  commit_message TEXT NOT NULL,
  checks_passed_json TEXT NOT NULL,
  secret_scan_clean INTEGER NOT NULL CHECK (secret_scan_clean IN (0, 1)),
  status TEXT NOT NULL CHECK (status IN ('CHECKING', 'BLOCKED_BY_CHECKS', 'COMMITTED', 'FAILED')),
  failure_reason TEXT,
  creation_trigger TEXT NOT NULL CHECK (
    creation_trigger IN (
      'AUTO_ON_ACTION',
      'MANUAL_FOUNDER',
      'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT',
      'EXTERNAL_GITHUB_OR_CLOUD_RUN'
    )
  ),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_save_game_workspace
  ON save_game_checkpoints (workspace_id, created_at DESC);

-- 8. github_backup_statuses (Formally linked to Workspace and its project folder)
CREATE TABLE IF NOT EXISTS github_backup_statuses (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT,
  checkpoint_id TEXT REFERENCES save_game_checkpoints(id) ON DELETE RESTRICT,
  project_folder_path TEXT NOT NULL,
  linked_repo TEXT NOT NULL,
  branch_name TEXT NOT NULL,
  commit_sha TEXT,
  secret_scan_status TEXT NOT NULL CHECK (secret_scan_status IN ('PENDING', 'CLEAN', 'SECRETS_DETECTED')),
  secret_scan_clean INTEGER NOT NULL DEFAULT 0 CHECK (secret_scan_clean IN (0, 1)),
  last_push_status TEXT NOT NULL CHECK (
    last_push_status IN ('NEVER_PUSHED', 'LOCAL_CHANGES_READY_TO_PUSH', 'PUSHING', 'BACKED_UP', 'BLOCKED', 'FAILED')
  ),
  sync_badge TEXT NOT NULL CHECK (
    sync_badge IN ('Not pushed yet', 'Local changes ready to push', 'Backed Up to GitHub ✓', 'Push blocked')
  ),
  preflight_passed INTEGER NOT NULL DEFAULT 0 CHECK (preflight_passed IN (0, 1)),
  confirmation_token TEXT,
  confirmed_at TEXT,
  status TEXT NOT NULL CHECK (
    status IN ('PREFLIGHT_REQUIRED', 'AWAITING_CONFIRMATION', 'PUSHING', 'BACKED_UP', 'LOCAL_CHANGES_READY_TO_PUSH', 'BLOCKED', 'FAILED')
  ),
  error_summary TEXT,
  creation_trigger TEXT NOT NULL CHECK (
    creation_trigger IN (
      'AUTO_ON_ACTION',
      'MANUAL_FOUNDER',
      'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT',
      'EXTERNAL_GITHUB_OR_CLOUD_RUN'
    )
  ),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_github_backup_workspace
  ON github_backup_statuses (workspace_id, created_at DESC);

-- 9. cloud_run_deployments (Formally linked to Workspace AND deployed Build Pack)
CREATE TABLE IF NOT EXISTS cloud_run_deployments (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT,
  build_pack_id TEXT NOT NULL REFERENCES build_packs(id) ON DELETE RESTRICT,
  checkpoint_id TEXT REFERENCES save_game_checkpoints(id) ON DELETE RESTRICT,
  gcp_project_id TEXT NOT NULL,
  gcp_region TEXT NOT NULL,
  service_name TEXT NOT NULL,
  access_mode TEXT NOT NULL CHECK (access_mode IN ('PRIVATE_AUTHENTICATED', 'PUBLIC_UNAUTHENTICATED')),
  deploy_progress INTEGER NOT NULL DEFAULT 0 CHECK (deploy_progress >= 0 AND deploy_progress <= 100),
  deploy_stage_label TEXT NOT NULL DEFAULT 'Not started',
  milestone_badge TEXT NOT NULL CHECK (
    milestone_badge IN ('Not deployed yet', 'Live on Cloud Run ✓', 'Updates ready to re-deploy')
  ),
  preflight_passed INTEGER NOT NULL DEFAULT 0 CHECK (preflight_passed IN (0, 1)),
  confirmation_token TEXT,
  confirmed_at TEXT,
  service_url TEXT,
  status TEXT NOT NULL CHECK (
    status IN ('PREFLIGHT_REQUIRED', 'AWAITING_CONFIRMATION', 'DEPLOYING', 'LIVE', 'UPDATES_READY_TO_REDEPLOY', 'BLOCKED', 'FAILED')
  ),
  error_summary TEXT,
  creation_trigger TEXT NOT NULL CHECK (
    creation_trigger IN (
      'AUTO_ON_ACTION',
      'MANUAL_FOUNDER',
      'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT',
      'EXTERNAL_GITHUB_OR_CLOUD_RUN'
    )
  ),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cloud_run_workspace
  ON cloud_run_deployments (workspace_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_cloud_run_build_pack
  ON cloud_run_deployments (build_pack_id, created_at DESC);

-- 10. idempotent_operations (Append-only idempotent write & mutation ledger)
CREATE TABLE IF NOT EXISTS idempotent_operations (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  operation_type TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('IN_PROGRESS', 'SUCCEEDED', 'REJECTED', 'FAILED')),
  response_json TEXT,
  error_code TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (owner_user_id, operation_id)
);

CREATE INDEX IF NOT EXISTS idx_idempotent_ops_entity
  ON idempotent_operations (entity_type, entity_id, created_at DESC);
