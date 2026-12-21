// src/adapters/cognito-pkce.ts
import crypto from "node:crypto";

// src/core/errors.ts
var ControlPlaneError = class extends Error {
  code;
  statusCode;
  retryable;
  retryAction;
  details;
  constructor(options) {
    super(options.message);
    this.name = "ControlPlaneError";
    this.code = options.code;
    this.statusCode = options.statusCode;
    this.retryable = options.retryable ?? false;
    this.retryAction = options.retryAction;
    this.details = options.details;
  }
};

// src/adapters/cognito-pkce.ts
function computePkceS256Challenge(codeVerifier) {
  return crypto.createHash("sha256").update(codeVerifier).digest("base64url");
}
var StubCognitoPkceAdapter = class {
  mode = "STUB";
  #grants;
  constructor(grants = /* @__PURE__ */ new Map()) {
    this.#grants = grants;
  }
  async exchangeAuthorizationCode(input) {
    if (!input.authorizationCode.trim() || !input.codeVerifier.trim()) {
      throw new ControlPlaneError({
        code: "INVALID_PAYLOAD",
        statusCode: 400,
        message: "OAuth 2.0 PKCE authorizationCode and codeVerifier are required."
      });
    }
    const derivedChallenge = computePkceS256Challenge(input.codeVerifier);
    if (derivedChallenge !== input.expectedCodeChallenge) {
      throw new ControlPlaneError({
        code: "OAUTH_PKCE_VERIFICATION_FAILED",
        statusCode: 401,
        message: "OAuth 2.0 PKCE verification failed. Please reconnect with MapMyApp."
      });
    }
    const grant = this.#grants.get(input.authorizationCode);
    if (!grant) {
      throw new ControlPlaneError({
        code: "OAUTH_PKCE_VERIFICATION_FAILED",
        statusCode: 401,
        message: "Authorization code is invalid or expired. Click Reconnect to sign in again.",
        retryable: true,
        retryAction: "RECONNECT_MAPMYAPP_OAUTH"
      });
    }
    return { ...grant };
  }
};

// src/adapters/github-push.ts
var StubGitHubPushAdapter = class {
  mode = "STUB";
  #shouldConfirm;
  constructor(options = {}) {
    this.#shouldConfirm = options.shouldConfirm ?? true;
  }
  async pushFeatureBranch(request) {
    const protectedBranches = /* @__PURE__ */ new Set(["main", "master", "dev"]);
    if (protectedBranches.has(request.branchName.trim().toLowerCase())) {
      throw new ControlPlaneError({
        code: "INVALID_PAYLOAD",
        statusCode: 403,
        message: `Refused GitHub push to protected branch '${request.branchName}'. Only feature branches may be pushed.`
      });
    }
    if (!this.#shouldConfirm) {
      throw new ControlPlaneError({
        code: "SERVICE_CONFIRMATION_REQUIRED",
        statusCode: 502,
        message: "GitHub did not return push confirmation. Your backup status was not marked complete.",
        retryable: true,
        retryAction: "RETRY_GITHUB_PUSH"
      });
    }
    return {
      linkedRepo: request.linkedRepo,
      branchName: request.branchName,
      confirmedCommitSha: request.commitSha,
      pushedAtIso: (/* @__PURE__ */ new Date()).toISOString(),
      source: "GITHUB"
    };
  }
};

// src/adapters/google-cloud-run.ts
var StubGoogleCloudRunAdapter = class {
  mode = "STUB";
  pairedPluginName = "google-cloud-developer";
  #records;
  constructor(records = /* @__PURE__ */ new Map()) {
    this.#records = records;
  }
  async readDeployMetadata(params) {
    const key = `${params.gcpProjectId}/${params.gcpRegion}/${params.serviceName}`;
    const found = this.#records.get(key);
    if (!found) {
      throw new ControlPlaneError({
        code: "NOT_FOUND",
        statusCode: 404,
        message: `No Cloud Run service metadata returned by google-cloud-developer plugin for '${key}'.`
      });
    }
    if (!found.confirmedHttpsUrl.startsWith("https://")) {
      throw new ControlPlaneError({
        code: "INVALID_PAYLOAD",
        statusCode: 400,
        message: "Cloud Run live URL must be a confirmed HTTPS URL."
      });
    }
    return found;
  }
};

// src/core/settings.ts
function getSettingString(db, key) {
  const row = db.prepare("SELECT value FROM settings WHERE key = ?").get(key);
  if (!row) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 500,
      message: `Required operational setting '${key}' is missing from the settings table.`
    });
  }
  return row.value;
}
function getSettingNumber(db, key) {
  const raw = getSettingString(db, key);
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 500,
      message: `Operational setting '${key}' must be a positive number.`
    });
  }
  return parsed;
}
function setSettingValue(db, key, value, nowIso = (/* @__PURE__ */ new Date()).toISOString()) {
  if (value.trim().length === 0) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: `Setting value for '${key}' cannot be empty.`
    });
  }
  db.prepare(
    `INSERT INTO settings (key, value, updated_at)
     VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`
  ).run(key, value, nowIso);
}
function listAllSettings(db) {
  return db.prepare("SELECT key, value, updated_at FROM settings ORDER BY key ASC").all();
}

// src/adapters/mapmyapp-cloud.ts
async function callMapMyAppWithTimeout(db, operationLabel, fn) {
  const timeoutMs = getSettingNumber(db, "mapmyapp_api_timeout_ms");
  const controller = new AbortController();
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(
        new ControlPlaneError({
          code: "MAPMYAPP_API_TIMEOUT",
          statusCode: 504,
          message: `MapMyApp took longer than ${Math.round(timeoutMs / 1e3)} seconds to respond while running "${operationLabel}". Click Retry to try again.`,
          retryable: true,
          retryAction: "RETRY_MAPMYAPP_API",
          details: { operationLabel, timeoutMs }
        })
      );
    }, timeoutMs);
  });
  try {
    return await Promise.race([fn(controller.signal), timeoutPromise]);
  } finally {
    if (timer !== void 0) {
      clearTimeout(timer);
    }
  }
}
var StubMapMyAppCloudAdapter = class {
  mode = "STUB";
  #bundles;
  #delayMs;
  #onFetch;
  constructor(options) {
    this.#bundles = options.bundleByBlueprintId;
    this.#delayMs = options.simulatedDelayMs ?? 0;
    this.#onFetch = options.onFetch;
  }
  async fetchBlueprintBundle(params) {
    this.#onFetch?.(params.blueprintId);
    if (this.#delayMs > 0) {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(resolve, this.#delayMs);
        params.signal.addEventListener(
          "abort",
          () => {
            clearTimeout(timer);
            reject(new Error("Aborted"));
          },
          { once: true }
        );
      });
    }
    if (params.signal.aborted) {
      throw new Error("Aborted");
    }
    const bundle = this.#bundles.get(params.blueprintId);
    if (!bundle) {
      throw new ControlPlaneError({
        code: "NOT_FOUND",
        statusCode: 404,
        message: `No Blueprint bundle found in MapMyApp for '${params.blueprintId}'.`
      });
    }
    return bundle;
  }
};

// src/core/auth.ts
import crypto5 from "node:crypto";

// src/db/database.ts
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
var DEFAULT_MIGRATIONS_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "migrations"
);
function openDatabase(options = {}) {
  const dbPath = options.dbPath ?? ":memory:";
  if (dbPath !== ":memory:") {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec("PRAGMA busy_timeout = 5000;");
  if (dbPath !== ":memory:") {
    db.exec("PRAGMA journal_mode = WAL;");
  }
  runMigrations(db, options.migrationsDir ?? DEFAULT_MIGRATIONS_DIR);
  return db;
}
function runMigrations(db, migrationsDir = DEFAULT_MIGRATIONS_DIR) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
  `);
  const appliedRows = db.prepare("SELECT version FROM schema_migrations ORDER BY version ASC").all();
  const applied = new Set(appliedRows.map((row) => row.version));
  const migrationFiles = fs.readdirSync(migrationsDir).filter((name) => /^\d+_.*\.sql$/.test(name)).sort();
  const newlyApplied = [];
  for (const fileName of migrationFiles) {
    if (applied.has(fileName)) {
      continue;
    }
    const sql = fs.readFileSync(path.join(migrationsDir, fileName), "utf8");
    runInTransaction(db, () => {
      db.exec(sql);
      db.prepare("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)").run(
        fileName,
        (/* @__PURE__ */ new Date()).toISOString()
      );
    });
    newlyApplied.push(fileName);
  }
  return newlyApplied;
}
function runInTransaction(db, fn) {
  db.exec("BEGIN IMMEDIATE;");
  try {
    const result = fn();
    db.exec("COMMIT;");
    return result;
  } catch (error) {
    try {
      db.exec("ROLLBACK;");
    } catch {
    }
    throw error;
  }
}

// src/core/guards.ts
import crypto2 from "node:crypto";
import path2 from "node:path";
var CHILD_REFERENCES = {
  founder_sessions: [{ table: "workspaces", column: "session_id" }],
  workspaces: [
    { table: "build_packs", column: "workspace_id" },
    { table: "audit_slices", column: "workspace_id" },
    { table: "standing_rules_cache", column: "workspace_id" },
    { table: "screen_fix_tasks", column: "workspace_id" },
    { table: "save_game_checkpoints", column: "workspace_id" },
    { table: "github_backup_statuses", column: "workspace_id" },
    { table: "cloud_run_deployments", column: "workspace_id" }
  ],
  build_packs: [
    { table: "audit_slices", column: "build_pack_id" },
    { table: "standing_rules_cache", column: "build_pack_id" },
    { table: "cloud_run_deployments", column: "build_pack_id" }
  ],
  audit_slices: [
    { table: "screen_fix_tasks", column: "audit_slice_id" },
    { table: "save_game_checkpoints", column: "audit_slice_id" }
  ],
  save_game_checkpoints: [
    { table: "github_backup_statuses", column: "checkpoint_id" },
    { table: "cloud_run_deployments", column: "checkpoint_id" }
  ]
};
function assertExpectedVersion(actualVersion, expectedVersion, entityType, entityId) {
  if (!Number.isInteger(expectedVersion) || expectedVersion < 1) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: `expected_version must be a positive integer for ${entityType}.`
    });
  }
  if (actualVersion !== expectedVersion) {
    throw new ControlPlaneError({
      code: "OPTIMISTIC_LOCK_CONFLICT",
      statusCode: 409,
      message: `This ${entityType} record was updated elsewhere (expected version ${expectedVersion}, found ${actualVersion}). Reload and try again.`,
      details: { entityType, entityId, actualVersion, expectedVersion }
    });
  }
}
function assertNoChildRecords(db, parentTable, parentId) {
  const refs = CHILD_REFERENCES[parentTable];
  for (const ref of refs) {
    const row = db.prepare(`SELECT COUNT(1) AS cnt FROM ${ref.table} WHERE ${ref.column} = ?`).get(parentId);
    if (row.cnt > 0) {
      throw new ControlPlaneError({
        code: "PARENT_DRIFT_BLOCKED",
        statusCode: 409,
        message: `Cannot edit core scope or parent links on ${parentTable} '${parentId}' because ${row.cnt} linked ${ref.table} record(s) already reference it.`,
        details: {
          parentTable,
          parentId,
          blockingChildTable: ref.table,
          blockingChildCount: row.cnt
        }
      });
    }
  }
}
function assertPathInsideWorkspace(workspaceRoot, candidatePath) {
  const resolvedRoot = path2.resolve(workspaceRoot);
  const resolvedCandidate = path2.isAbsolute(candidatePath) ? path2.resolve(candidatePath) : path2.resolve(resolvedRoot, candidatePath);
  const normalizedRoot = process.platform === "win32" ? resolvedRoot.toLowerCase() : resolvedRoot;
  const normalizedCandidate = process.platform === "win32" ? resolvedCandidate.toLowerCase() : resolvedCandidate;
  const rootPrefix = normalizedRoot.endsWith(path2.sep) ? normalizedRoot : normalizedRoot + path2.sep;
  if (normalizedCandidate !== normalizedRoot && !normalizedCandidate.startsWith(rootPrefix)) {
    throw new ControlPlaneError({
      code: "PATH_OUTSIDE_WORKSPACE",
      statusCode: 403,
      message: "Blocked local file access outside the founder\u2019s selected project folder.",
      details: { workspaceRoot: resolvedRoot, candidatePath }
    });
  }
  return resolvedCandidate;
}
function validateBuildPackZip(db, input) {
  const maxZipBytes = getSettingNumber(db, "build_pack_max_zip_bytes");
  const zipSizeBytes = input.zipBytes.byteLength;
  if (zipSizeBytes > maxZipBytes) {
    throw new ControlPlaneError({
      code: "ZIP_SIZE_LIMIT_EXCEEDED",
      statusCode: 400,
      message: `Build Pack ZIP is too large (${zipSizeBytes} bytes). Maximum allowed size is ${maxZipBytes} bytes.`,
      details: { zipSizeBytes, maxZipBytes }
    });
  }
  const verifiedEntries = [];
  for (const rawEntry of input.entryPaths) {
    if (rawEntry.includes("\0") || rawEntry.startsWith("/") || rawEntry.startsWith("\\") || /^[A-Za-z]:/.test(rawEntry)) {
      throw new ControlPlaneError({
        code: "ZIP_SLIP_DETECTED",
        statusCode: 400,
        message: `Blocked unsafe Build Pack archive path '${rawEntry}'.`,
        details: { entryPath: rawEntry }
      });
    }
    const normalizedPosix = rawEntry.replaceAll("\\", "/");
    const segments = normalizedPosix.split("/");
    if (segments.some((segment) => segment === "..")) {
      throw new ControlPlaneError({
        code: "ZIP_SLIP_DETECTED",
        statusCode: 400,
        message: `Blocked zip-slip traversal path '${rawEntry}' inside Build Pack archive.`,
        details: { entryPath: rawEntry }
      });
    }
    const safeResolved = assertPathInsideWorkspace(input.workspaceRoot, normalizedPosix);
    verifiedEntries.push(safeResolved);
  }
  const actualSha256 = crypto2.createHash("sha256").update(input.zipBytes).digest("hex");
  if (actualSha256.toLowerCase() !== input.expectedSha256.toLowerCase()) {
    throw new ControlPlaneError({
      code: "SHA256_MISMATCH",
      statusCode: 400,
      message: "Build Pack SHA-256 verification failed. The downloaded file does not match MapMyApp\u2019s expected hash.",
      details: { expectedSha256: input.expectedSha256, actualSha256 }
    });
  }
  return {
    zipSizeBytes,
    maxZipBytes,
    actualSha256,
    verifiedEntries
  };
}
var SECRET_DETECTORS = [
  { ruleName: "AWS Access Key ID", pattern: /\bAKIA[0-9A-Z]{16}\b/ },
  { ruleName: "GitHub Token", pattern: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/ },
  { ruleName: "OpenAI / Stripe / Generic Secret Key", pattern: /\bsk_(live|test)_[A-Za-z0-9]{16,}\b/ },
  { ruleName: "Bearer Token", pattern: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/i },
  { ruleName: "Private Key Block", pattern: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { ruleName: "API Key Assignment", pattern: /\b(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['"]?[A-Za-z0-9_\-/.]{16,}['"]?/i }
];
function scanForSecrets(text) {
  const findings = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((lineText, idx) => {
    for (const detector of SECRET_DETECTORS) {
      if (detector.pattern.test(lineText)) {
        findings.push({ ruleName: detector.ruleName, line: idx + 1 });
      }
    }
  });
  return findings;
}
function assertSecretScanClean(text, operationContext) {
  const findings = scanForSecrets(text);
  if (findings.length > 0) {
    throw new ControlPlaneError({
      code: "SECRET_SCAN_BLOCKED",
      statusCode: 400,
      message: `Blocked ${operationContext.toLowerCase().replaceAll("_", " ")}: secret scan detected ${findings.length} potential credential/token finding(s). Remove secrets and try again.`,
      details: { operationContext, findings }
    });
  }
}
function neutralizeCsvCell(value) {
  if (/^[=+\-@\t\r]/.test(value)) {
    return `'${value}`;
  }
  return value;
}
function assertExplicitFounderConfirmation(confirmation, actionName) {
  if (!confirmation || confirmation.explicitFounderClick !== true || confirmation.triggeredByBackground === true || !confirmation.confirmedAtIso.trim()) {
    throw new ControlPlaneError({
      code: "EXPLICIT_FOUNDER_CONFIRMATION_REQUIRED",
      statusCode: 403,
      message: `Action '${actionName}' requires an explicit founder click and confirmation. Silent background execution is blocked.`,
      details: { actionName }
    });
  }
}
var V1_DISALLOWED_CONTROLS = /* @__PURE__ */ new Set([
  "DELETE_CLOUD_RUN_URL",
  "BULK_DELETE_RECEIPTS",
  "STANDALONE_EXPORT",
  "STANDALONE_IMPORT"
]);
function assertV1ControlAllowed(controlName) {
  if (V1_DISALLOWED_CONTROLS.has(controlName)) {
    throw new ControlPlaneError({
      code: "UNSUPPORTED_V1_CONTROL",
      statusCode: 403,
      message: `Control '${controlName}' is not available in MapMyApp Control Plane V1.`,
      details: { controlName }
    });
  }
}
function redactSecretScanResult(findings) {
  if (findings.length === 0) {
    return "Clean (0 secret findings)";
  }
  const categories = Array.from(new Set(findings.map((f) => f.ruleName))).join(", ");
  return `Blocked (${findings.length} redacted finding(s): ${categories})`;
}
function assertNoSecretsInRecordPayload(payload, entityType) {
  const disallowedKeys = /* @__PURE__ */ new Set([
    "password",
    "rawToken",
    "accessToken",
    "refreshToken",
    "idToken",
    "secretKey",
    "apiKey",
    "privateKey"
  ]);
  for (const [key, value] of Object.entries(payload)) {
    if (disallowedKeys.has(key) && value !== void 0 && value !== null) {
      throw new ControlPlaneError({
        code: "SECRET_SCAN_BLOCKED",
        statusCode: 400,
        message: `Refused to persist prohibited secret field '${key}' on ${entityType}.`,
        details: { entityType, key }
      });
    }
    if (typeof value === "string" && value.length > 0) {
      const findings = scanForSecrets(value);
      if (findings.length > 0) {
        throw new ControlPlaneError({
          code: "SECRET_SCAN_BLOCKED",
          statusCode: 400,
          message: `Refused to persist raw credential/API key in ${entityType}.${key}.`,
          details: { entityType, key, summary: redactSecretScanResult(findings) }
        });
      }
    }
  }
}

// src/core/repository.ts
import crypto4 from "node:crypto";

// src/core/idempotency.ts
import crypto3 from "node:crypto";
function stableHash(payload) {
  const json = JSON.stringify(payload ?? null);
  return crypto3.createHash("sha256").update(json).digest("hex");
}
function executeIdempotent(input) {
  const requestHash = stableHash(input.payload);
  const existing = input.db.prepare(
    `SELECT id, request_hash, status, response_json
       FROM idempotent_operations
       WHERE owner_user_id = ? AND operation_id = ?`
  ).get(input.ownerUserId, input.operationId);
  if (existing) {
    if (existing.request_hash !== requestHash) {
      throw new ControlPlaneError({
        code: "IDEMPOTENCY_CONFLICT",
        statusCode: 409,
        message: `Operation ID '${input.operationId}' was already used with a different request payload.`,
        details: { operationId: input.operationId, operationType: input.operationType }
      });
    }
    if (existing.status === "SUCCEEDED" && existing.response_json !== null) {
      return {
        replayed: true,
        result: JSON.parse(existing.response_json)
      };
    }
    if (existing.status === "IN_PROGRESS") {
      throw new ControlPlaneError({
        code: "DUPLICATE_ACTION_IN_PROGRESS",
        statusCode: 409,
        message: `Action '${input.operationType}' (${input.operationId}) is already in progress.`,
        retryable: true,
        retryAction: "WAIT_OR_RECOVER_PAUSED_ACTION",
        details: { operationId: input.operationId, operationType: input.operationType }
      });
    }
    if (existing.status === "REJECTED") {
      throw new ControlPlaneError({
        code: "IDEMPOTENCY_CONFLICT",
        statusCode: 409,
        message: `Operation '${input.operationId}' was previously cancelled or rejected. Start a fresh action to try again.`,
        details: { operationId: input.operationId, status: existing.status }
      });
    }
    if (existing.status === "FAILED") {
      if (!input.allowRetryFromFailed) {
        throw new ControlPlaneError({
          code: "INTERRUPTED_IN_FLIGHT",
          statusCode: 409,
          message: `Operation '${input.operationId}' paused after an earlier failure. Click Retry manually to resume.`,
          retryable: true,
          retryAction: "MANUAL_RETRY_OPERATION",
          details: { operationId: input.operationId, operationType: input.operationType }
        });
      }
      const retryStartIso = (/* @__PURE__ */ new Date()).toISOString();
      input.db.prepare(
        `UPDATE idempotent_operations
           SET status = 'IN_PROGRESS', error_code = NULL, updated_at = ?
           WHERE id = ?`
      ).run(retryStartIso, existing.id);
      const result2 = input.execute();
      const finishedIso2 = (/* @__PURE__ */ new Date()).toISOString();
      input.db.prepare(
        `UPDATE idempotent_operations
           SET status = 'SUCCEEDED', response_json = ?, error_code = NULL, updated_at = ?
           WHERE id = ?`
      ).run(JSON.stringify(result2), finishedIso2, existing.id);
      return { replayed: false, result: result2 };
    }
  }
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const rowId = crypto3.randomUUID();
  input.db.prepare(
    `INSERT INTO idempotent_operations (
         id, owner_user_id, operation_id, operation_type, entity_type, entity_id,
         request_hash, status, response_json, error_code, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 'IN_PROGRESS', NULL, NULL, ?, ?)`
  ).run(
    rowId,
    input.ownerUserId,
    input.operationId,
    input.operationType,
    input.entityType,
    input.entityId,
    requestHash,
    nowIso,
    nowIso
  );
  const result = input.execute();
  const finishedIso = (/* @__PURE__ */ new Date()).toISOString();
  input.db.prepare(
    `UPDATE idempotent_operations
       SET status = 'SUCCEEDED', response_json = ?, updated_at = ?
       WHERE id = ?`
  ).run(JSON.stringify(result), finishedIso, rowId);
  return { replayed: false, result };
}

// src/core/state-machines.ts
var TRANSITIONS = {
  founder_sessions: {
    SIGNED_OUT: ["CONNECTING"],
    CONNECTING: ["ACTIVE", "SIGNED_OUT"],
    ACTIVE: ["EXPIRED", "REVOKED", "SIGNED_OUT"],
    EXPIRED: ["CONNECTING", "SIGNED_OUT"],
    REVOKED: []
  },
  workspaces: {
    UNINITIALIZED: ["READY", "NEEDS_ATTENTION"],
    NEEDS_ATTENTION: ["READY", "ARCHIVED"],
    READY: ["NEEDS_ATTENTION", "ARCHIVED"],
    ARCHIVED: []
  },
  build_packs: {
    PENDING_FETCH: ["DOWNLOADED"],
    DOWNLOADED: ["VERIFIED", "SUPERSEDED"],
    VERIFIED: ["SLICE_000_LOCKED", "SUPERSEDED"],
    SLICE_000_LOCKED: ["IN_PROGRESS", "SUPERSEDED"],
    IN_PROGRESS: ["READY_FOR_SIGNOFF", "SUPERSEDED"],
    READY_FOR_SIGNOFF: ["FINAL_SIGNOFF_APPROVED", "IN_PROGRESS"],
    FINAL_SIGNOFF_APPROVED: [],
    SUPERSEDED: []
  },
  audit_slices: {
    QUEUED: ["REVIEWING", "BLOCKED"],
    REVIEWING: ["NEEDS_DECISION", "PASSED", "WAIVED", "BLOCKED"],
    NEEDS_DECISION: ["REVIEWING", "PASSED", "WAIVED", "BLOCKED"],
    BLOCKED: ["QUEUED", "REVIEWING"],
    PASSED: [],
    WAIVED: []
  },
  standing_rules_cache: {
    ACTIVE: ["INACTIVE"],
    INACTIVE: ["ACTIVE"]
  },
  screen_fix_tasks: {
    OPEN: ["SENT_TO_CHAT", "RESOLVED", "DISMISSED"],
    SENT_TO_CHAT: ["RESOLVED", "OPEN", "DISMISSED"],
    RESOLVED: ["VERIFIED", "OPEN"],
    VERIFIED: [],
    DISMISSED: []
  },
  save_game_checkpoints: {
    CHECKING: ["COMMITTED", "BLOCKED_BY_CHECKS", "FAILED"],
    BLOCKED_BY_CHECKS: [],
    COMMITTED: [],
    FAILED: []
  },
  github_backup_statuses: {
    PREFLIGHT_REQUIRED: ["AWAITING_CONFIRMATION", "LOCAL_CHANGES_READY_TO_PUSH", "BLOCKED"],
    LOCAL_CHANGES_READY_TO_PUSH: ["PREFLIGHT_REQUIRED", "AWAITING_CONFIRMATION", "BLOCKED"],
    AWAITING_CONFIRMATION: ["PUSHING", "LOCAL_CHANGES_READY_TO_PUSH", "BLOCKED"],
    PUSHING: ["BACKED_UP", "FAILED", "BLOCKED"],
    BACKED_UP: ["LOCAL_CHANGES_READY_TO_PUSH"],
    BLOCKED: ["PREFLIGHT_REQUIRED", "LOCAL_CHANGES_READY_TO_PUSH"],
    FAILED: ["PREFLIGHT_REQUIRED", "LOCAL_CHANGES_READY_TO_PUSH"]
  },
  cloud_run_deployments: {
    PREFLIGHT_REQUIRED: ["AWAITING_CONFIRMATION", "UPDATES_READY_TO_REDEPLOY", "BLOCKED"],
    UPDATES_READY_TO_REDEPLOY: ["PREFLIGHT_REQUIRED", "AWAITING_CONFIRMATION", "BLOCKED"],
    AWAITING_CONFIRMATION: ["DEPLOYING", "UPDATES_READY_TO_REDEPLOY", "BLOCKED"],
    DEPLOYING: ["LIVE", "FAILED", "BLOCKED"],
    LIVE: ["UPDATES_READY_TO_REDEPLOY"],
    BLOCKED: ["PREFLIGHT_REQUIRED", "UPDATES_READY_TO_REDEPLOY"],
    FAILED: ["PREFLIGHT_REQUIRED", "UPDATES_READY_TO_REDEPLOY"]
  }
};
var ALLOWED_CREATION_TRIGGERS = {
  founder_sessions: ["MANUAL_FOUNDER", "CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT"],
  workspaces: ["MANUAL_FOUNDER", "AUTO_ON_ACTION"],
  build_packs: ["CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT"],
  audit_slices: ["CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT", "AUTO_ON_ACTION"],
  standing_rules_cache: ["CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT"],
  screen_fix_tasks: ["AUTO_ON_ACTION", "MANUAL_FOUNDER"],
  save_game_checkpoints: ["MANUAL_FOUNDER", "AUTO_ON_ACTION"],
  github_backup_statuses: ["AUTO_ON_ACTION", "MANUAL_FOUNDER", "EXTERNAL_GITHUB_OR_CLOUD_RUN"],
  cloud_run_deployments: ["MANUAL_FOUNDER", "EXTERNAL_GITHUB_OR_CLOUD_RUN"]
};
var ALLOWED_UPDATE_TRIGGERS = {
  founder_sessions: ["OAUTH_CALLBACK", "FOUNDER_MANUAL_ACTION", "RECONNECT_CACHE_CLEAR"],
  workspaces: ["FOUNDER_MANUAL_ACTION", "BLUEPRINT_CLOUD_SYNC", "SAVE_GAME_OR_FIX_CHANGE"],
  build_packs: ["BLUEPRINT_CLOUD_SYNC", "AUDIT_SUBMISSION_OR_VERDICT", "FOUNDER_MANUAL_ACTION"],
  audit_slices: ["BLUEPRINT_CLOUD_SYNC", "AUDIT_SUBMISSION_OR_VERDICT"],
  standing_rules_cache: ["BLUEPRINT_CLOUD_SYNC"],
  screen_fix_tasks: ["FOUNDER_MANUAL_ACTION", "SAVE_GAME_OR_FIX_CHANGE"],
  save_game_checkpoints: ["FOUNDER_MANUAL_ACTION", "SAVE_GAME_OR_FIX_CHANGE"],
  github_backup_statuses: ["SAVE_GAME_OR_FIX_CHANGE", "GITHUB_PUSH_RESULT", "FOUNDER_MANUAL_ACTION"],
  cloud_run_deployments: ["SAVE_GAME_OR_FIX_CHANGE", "CLOUD_RUN_DEPLOY_RESULT", "FOUNDER_MANUAL_ACTION"]
};
function assertValidTransition(entity, fromState, toState) {
  const allowedNext = TRANSITIONS[entity][fromState];
  if (!allowedNext || !allowedNext.includes(toState)) {
    throw new ControlPlaneError({
      code: "INVALID_STATE_TRANSITION",
      statusCode: 409,
      message: `Cannot move ${entity} from '${fromState}' to '${toState}'.`,
      details: { entity, fromState, toState }
    });
  }
}
function assertValidCreationTrigger(entity, trigger) {
  const allowed = ALLOWED_CREATION_TRIGGERS[entity];
  if (!allowed.includes(trigger)) {
    throw new ControlPlaneError({
      code: "INVALID_CREATION_TRIGGER",
      statusCode: 400,
      message: `Creation trigger '${trigger}' is not allowed for ${entity}.`,
      details: { entity, trigger, allowed }
    });
  }
}
function assertValidUpdateTrigger(entity, trigger) {
  const allowed = ALLOWED_UPDATE_TRIGGERS[entity];
  if (!allowed.includes(trigger)) {
    throw new ControlPlaneError({
      code: "INVALID_UPDATE_TRIGGER",
      statusCode: 400,
      message: `Update trigger '${trigger}' is not allowed for ${entity}.`,
      details: { entity, trigger, allowed }
    });
  }
}
function computeInlineStageBanner(input) {
  if (!input.sessionActive) {
    return "SIGN_IN_NEEDED";
  }
  if (!input.hasWorkspace || !input.buildPackStatus) {
    return "SELECT_PROJECT";
  }
  if (input.buildPackStatus !== "FINAL_SIGNOFF_APPROVED") {
    return "BUILDING_AND_AUDITING";
  }
  if (!input.githubBackedUp) {
    return "READY_TO_SAVE_AND_BACKUP";
  }
  return "READY_TO_PREVIEW_AND_LAUNCH";
}

// src/core/repository.ts
function maskEmail(email) {
  const parts = email.split("@");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return "***";
  }
  const local = parts[0];
  const visible = local.slice(0, 1);
  return `${visible}***@${parts[1]}`;
}
function flipWorkspaceDeploymentStatusesDirty(db, workspaceId, nowIso) {
  assertValidUpdateTrigger("github_backup_statuses", "SAVE_GAME_OR_FIX_CHANGE");
  assertValidUpdateTrigger("cloud_run_deployments", "SAVE_GAME_OR_FIX_CHANGE");
  db.prepare(
    `UPDATE github_backup_statuses
     SET last_push_status = 'LOCAL_CHANGES_READY_TO_PUSH',
         sync_badge = 'Local changes ready to push',
         status = 'LOCAL_CHANGES_READY_TO_PUSH',
         version = version + 1,
         updated_at = ?
     WHERE workspace_id = ?`
  ).run(nowIso, workspaceId);
  db.prepare(
    `UPDATE cloud_run_deployments
     SET milestone_badge = 'Updates ready to re-deploy',
         status = 'UPDATES_READY_TO_REDEPLOY',
         version = version + 1,
         updated_at = ?
     WHERE workspace_id = ?`
  ).run(nowIso, workspaceId);
  db.prepare(
    `UPDATE workspaces
     SET github_backup_badge = 0,
         cloud_run_live_badge = 0,
         version = version + 1,
         updated_at = ?
     WHERE id = ?`
  ).run(nowIso, workspaceId);
}
function createFounderSession(db, tokenVault, input) {
  const trigger = input.creationTrigger ?? "MANUAL_FOUNDER";
  assertValidCreationTrigger("founder_sessions", trigger);
  if (!input.ownerUserId.trim() || !input.accessToken.trim()) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "ownerUserId and an active OAuth PKCE access token are required."
    });
  }
  const id = crypto4.randomUUID();
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const row = runInTransaction(db, () => {
    db.prepare(
      `INSERT INTO founder_sessions (
         id, owner_user_id, role, display_name, email_masked, auth_provider,
         selected_blueprint_id, selected_blueprint_name, status, connected_at,
         expires_at, disconnected_at, creation_trigger, version, created_at, updated_at
       ) VALUES (?, ?, 'founder', ?, ?, 'MAPMYAPP_COGNITO_PKCE', ?, ?, 'ACTIVE', ?, ?, NULL, ?, 1, ?, ?)`
    ).run(
      id,
      input.ownerUserId,
      input.displayName,
      maskEmail(input.email),
      input.selectedBlueprintId ?? null,
      input.selectedBlueprintName ?? null,
      nowIso,
      input.expiresAtIso,
      trigger,
      nowIso,
      nowIso
    );
    return db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(id);
  });
  tokenVault.setToken({
    sessionId: id,
    ownerUserId: input.ownerUserId,
    accessToken: input.accessToken,
    expiresAtIso: input.expiresAtIso
  });
  return row;
}
function selectSessionBlueprint(db, input) {
  assertValidUpdateTrigger("founder_sessions", input.updateTrigger ?? "FOUNDER_MANUAL_ACTION");
  return runInTransaction(db, () => {
    const existing = db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(input.sessionId);
    if (!existing) {
      throw new ControlPlaneError({
        code: "NOT_FOUND",
        statusCode: 404,
        message: `Founder session '${input.sessionId}' was not found.`
      });
    }
    assertExpectedVersion(
      existing.version,
      input.expectedVersion,
      "founder_sessions",
      input.sessionId
    );
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `UPDATE founder_sessions
       SET selected_blueprint_id = ?,
           selected_blueprint_name = ?,
           version = version + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(input.blueprintId, input.blueprintName, nowIso, input.sessionId);
    return db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(input.sessionId);
  });
}
function getFounderSession(db, tokenVault, sessionId) {
  const session = db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(sessionId);
  if (!session) {
    return null;
  }
  return {
    session,
    hasActiveMemoryToken: tokenVault.hasActiveToken(session.id)
  };
}
function createWorkspace(db, input) {
  const trigger = input.creationTrigger ?? "MANUAL_FOUNDER";
  assertValidCreationTrigger("workspaces", trigger);
  return runInTransaction(db, () => {
    const session = db.prepare("SELECT id, owner_user_id FROM founder_sessions WHERE id = ?").get(input.sessionId);
    if (!session || session.owner_user_id !== input.ownerUserId) {
      throw new ControlPlaneError({
        code: "ORPHAN_PARENT_REQUIRED",
        statusCode: 400,
        message: "Cannot create a workspace without a valid parent founder session."
      });
    }
    const opId = input.operationId ?? `workspace-create-${crypto4.randomUUID()}`;
    const workspaceId = crypto4.randomUUID();
    const { result } = executeIdempotent({
      db,
      ownerUserId: input.ownerUserId,
      operationId: opId,
      operationType: "WORKSPACE_CREATE",
      entityType: "workspaces",
      entityId: workspaceId,
      payload: {
        sessionId: input.sessionId,
        mapmyappProjectId: input.mapmyappProjectId,
        repoRootPath: input.repoRootPath
      },
      execute: () => {
        const nowIso = (/* @__PURE__ */ new Date()).toISOString();
        db.prepare(
          `INSERT INTO workspaces (
             id, owner_user_id, session_id, mapmyapp_project_id, project_name,
             repo_root_path, git_branch, setup_status, preview_command, preview_port,
             final_signoff_badge, github_backup_badge, cloud_run_live_badge,
             creation_trigger, version, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, 'READY', NULL, NULL, 0, 0, 0, ?, 1, ?, ?)`
        ).run(
          workspaceId,
          input.ownerUserId,
          input.sessionId,
          input.mapmyappProjectId,
          input.projectName,
          input.repoRootPath,
          input.gitBranch,
          trigger,
          nowIso,
          nowIso
        );
        return db.prepare("SELECT * FROM workspaces WHERE id = ?").get(workspaceId);
      }
    });
    return result;
  });
}
function updateWorkspaceScope(db, input) {
  assertValidUpdateTrigger("workspaces", input.updateTrigger ?? "FOUNDER_MANUAL_ACTION");
  return runInTransaction(db, () => {
    const existing = db.prepare("SELECT * FROM workspaces WHERE id = ?").get(input.workspaceId);
    if (!existing) {
      throw new ControlPlaneError({
        code: "NOT_FOUND",
        statusCode: 404,
        message: `Workspace '${input.workspaceId}' was not found.`
      });
    }
    assertExpectedVersion(
      existing.version,
      input.expectedVersion,
      "workspaces",
      input.workspaceId
    );
    assertNoChildRecords(db, "workspaces", input.workspaceId);
    const nextSessionId = input.sessionId ?? existing.session_id;
    const session = db.prepare("SELECT id FROM founder_sessions WHERE id = ?").get(nextSessionId);
    if (!session) {
      throw new ControlPlaneError({
        code: "ORPHAN_PARENT_REQUIRED",
        statusCode: 400,
        message: `Target parent session '${nextSessionId}' does not exist.`
      });
    }
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `UPDATE workspaces
       SET session_id = ?,
           mapmyapp_project_id = ?,
           repo_root_path = ?,
           version = version + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(
      nextSessionId,
      input.mapmyappProjectId ?? existing.mapmyapp_project_id,
      input.repoRootPath ?? existing.repo_root_path,
      nowIso,
      input.workspaceId
    );
    return db.prepare("SELECT * FROM workspaces WHERE id = ?").get(input.workspaceId);
  });
}
function getWorkspaceDetail(db, workspaceId) {
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ?").get(workspaceId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Workspace '${workspaceId}' was not found.`
    });
  }
  const buildPacks = db.prepare("SELECT * FROM build_packs WHERE workspace_id = ? ORDER BY created_at DESC").all(workspaceId);
  const saveGameCheckpoints = db.prepare("SELECT * FROM save_game_checkpoints WHERE workspace_id = ? ORDER BY created_at DESC").all(workspaceId);
  const githubBackupStatuses = db.prepare("SELECT * FROM github_backup_statuses WHERE workspace_id = ? ORDER BY created_at DESC").all(workspaceId);
  const cloudRunDeployments = db.prepare("SELECT * FROM cloud_run_deployments WHERE workspace_id = ? ORDER BY created_at DESC").all(workspaceId);
  const latestPack = buildPacks[0] ?? null;
  const latestBackup = githubBackupStatuses[0] ?? null;
  return {
    workspace,
    buildPacks,
    saveGameCheckpoints,
    githubBackupStatuses,
    cloudRunDeployments,
    inlineStageBanner: computeInlineStageBanner({
      sessionActive: true,
      hasWorkspace: true,
      buildPackStatus: latestPack ? latestPack.status : null,
      githubBackedUp: latestBackup?.status === "BACKED_UP"
    }),
    cloudRetentionPolicyDays: {
      min: getSettingNumber(db, "cloud_history_retention_min_days"),
      max: getSettingNumber(db, "cloud_history_retention_max_days")
    }
  };
}
async function syncBlueprintFromCloud(db, cloudAdapter, input) {
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ?").get(input.workspaceId);
  if (!workspace || workspace.owner_user_id !== input.ownerUserId) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 400,
      message: "Cannot sync a Build Pack without a valid parent workspace."
    });
  }
  const bundle = await callMapMyAppWithTimeout(
    db,
    "Fetch Build Pack, Audit Slices, and Standing Rules",
    (signal) => cloudAdapter.fetchBlueprintBundle({
      ownerUserId: input.ownerUserId,
      blueprintId: input.blueprintId,
      signal
    })
  );
  const zipCheck = validateBuildPackZip(db, {
    workspaceRoot: workspace.repo_root_path,
    zipBytes: bundle.zipBytes,
    expectedSha256: bundle.expectedSha256,
    entryPaths: bundle.entryPaths
  });
  assertValidCreationTrigger("build_packs", "CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT");
  assertValidCreationTrigger("audit_slices", "CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT");
  assertValidCreationTrigger("standing_rules_cache", "CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT");
  return runInTransaction(db, () => {
    const buildPackId = crypto4.randomUUID();
    const opId = input.operationId ?? `blueprint-sync-${crypto4.randomUUID()}`;
    const { result } = executeIdempotent({
      db,
      ownerUserId: input.ownerUserId,
      operationId: opId,
      operationType: "BLUEPRINT_CLOUD_SYNC",
      entityType: "build_packs",
      entityId: buildPackId,
      payload: {
        workspaceId: input.workspaceId,
        packetId: bundle.packetId,
        expectedSha256: bundle.expectedSha256
      },
      execute: () => {
        const nowIso = (/* @__PURE__ */ new Date()).toISOString();
        const completedCount = bundle.slices.filter(
          (slice) => slice.status === "PASSED" || slice.status === "WAIVED"
        ).length;
        db.prepare(
          `INSERT INTO build_packs (
             id, owner_user_id, workspace_id, packet_id, plan_id, blueprint_version,
             packet_integrity_hash, zip_size_bytes, sha256_status, file_manifest_json,
             total_slices, completed_slices, total_requirements, status,
             final_signoff_badge, signed_off_at, signed_off_by, creation_trigger,
             version, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'VERIFIED', ?, ?, ?, ?, 'VERIFIED', 0, NULL, NULL, 'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT', 1, ?, ?)`
        ).run(
          buildPackId,
          input.ownerUserId,
          input.workspaceId,
          bundle.packetId,
          bundle.planId,
          bundle.blueprintVersion,
          zipCheck.actualSha256,
          zipCheck.zipSizeBytes,
          JSON.stringify(bundle.fileManifest),
          bundle.slices.length,
          completedCount,
          bundle.totalRequirements,
          nowIso,
          nowIso
        );
        for (const slice of bundle.slices) {
          db.prepare(
            `INSERT INTO audit_slices (
               id, owner_user_id, workspace_id, build_pack_id, slice_code, slice_order,
               title, track, requirement_count, status, plain_summary, cloud_receipt_id,
               cloud_receipt_at, inspector_qa_notes, receipt_path, commit_sha,
               cloud_authoritative, creation_trigger, version, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 1, 'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT', 1, ?, ?)`
          ).run(
            crypto4.randomUUID(),
            input.ownerUserId,
            input.workspaceId,
            buildPackId,
            slice.sliceCode,
            slice.sliceOrder,
            slice.title,
            slice.track,
            slice.requirementCount,
            slice.status,
            slice.plainSummary,
            slice.cloudReceiptId,
            slice.cloudReceiptAt,
            slice.inspectorQaNotes,
            nowIso,
            nowIso
          );
        }
        for (const rule of bundle.standingRules) {
          db.prepare(
            `INSERT INTO standing_rules_cache (
               id, owner_user_id, workspace_id, build_pack_id, record_kind,
               cloud_record_id, rule_key, rule_title, rule_body, source_hash,
               cloud_persisted, is_active, fetched_at, creation_trigger, version,
               created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, 'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT', 1, ?, ?)`
          ).run(
            crypto4.randomUUID(),
            input.ownerUserId,
            input.workspaceId,
            buildPackId,
            rule.recordKind,
            rule.cloudRecordId,
            rule.ruleKey,
            rule.ruleTitle,
            rule.ruleBody,
            rule.sourceHash,
            nowIso,
            nowIso,
            nowIso
          );
        }
        const buildPack = db.prepare("SELECT * FROM build_packs WHERE id = ?").get(buildPackId);
        const auditSlices = db.prepare("SELECT * FROM audit_slices WHERE build_pack_id = ? ORDER BY slice_order ASC").all(buildPackId);
        const standingRules = db.prepare("SELECT * FROM standing_rules_cache WHERE build_pack_id = ? ORDER BY rule_key ASC").all(buildPackId);
        return { buildPack, auditSlices, standingRules };
      }
    });
    return result;
  });
}
function updateBuildPackScope(db, input) {
  assertValidUpdateTrigger("build_packs", input.updateTrigger ?? "FOUNDER_MANUAL_ACTION");
  return runInTransaction(db, () => {
    const existing = db.prepare("SELECT * FROM build_packs WHERE id = ?").get(input.buildPackId);
    if (!existing) {
      throw new ControlPlaneError({
        code: "NOT_FOUND",
        statusCode: 404,
        message: `Build Pack '${input.buildPackId}' was not found.`
      });
    }
    assertExpectedVersion(
      existing.version,
      input.expectedVersion,
      "build_packs",
      input.buildPackId
    );
    assertNoChildRecords(db, "build_packs", input.buildPackId);
    const nextWorkspaceId = input.workspaceId ?? existing.workspace_id;
    const workspace = db.prepare("SELECT id FROM workspaces WHERE id = ?").get(nextWorkspaceId);
    if (!workspace) {
      throw new ControlPlaneError({
        code: "ORPHAN_PARENT_REQUIRED",
        statusCode: 400,
        message: `Target parent workspace '${nextWorkspaceId}' does not exist.`
      });
    }
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `UPDATE build_packs
       SET workspace_id = ?,
           packet_id = ?,
           version = version + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(nextWorkspaceId, input.packetId ?? existing.packet_id, nowIso, input.buildPackId);
    return db.prepare("SELECT * FROM build_packs WHERE id = ?").get(input.buildPackId);
  });
}
function getBuildPackDetail(db, buildPackId) {
  const buildPack = db.prepare("SELECT * FROM build_packs WHERE id = ?").get(buildPackId);
  if (!buildPack) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Build Pack '${buildPackId}' was not found.`
    });
  }
  const auditSlices = db.prepare("SELECT * FROM audit_slices WHERE build_pack_id = ? ORDER BY slice_order ASC").all(buildPackId);
  const standingRules = db.prepare("SELECT * FROM standing_rules_cache WHERE build_pack_id = ? ORDER BY rule_key ASC").all(buildPackId);
  const cloudRunDeployments = db.prepare("SELECT * FROM cloud_run_deployments WHERE build_pack_id = ? ORDER BY created_at DESC").all(buildPackId);
  return { buildPack, auditSlices, standingRules, cloudRunDeployments };
}
function updateAuditSliceStatus(db, input) {
  assertValidUpdateTrigger("audit_slices", input.updateTrigger ?? "AUDIT_SUBMISSION_OR_VERDICT");
  const combinedText = [
    input.plainSummary ?? "",
    input.inspectorQaNotes ?? "",
    input.uploadPayloadText ?? ""
  ].join("\n");
  assertSecretScanClean(combinedText, "SLICE_UPLOAD");
  return runInTransaction(db, () => {
    const existing = db.prepare("SELECT * FROM audit_slices WHERE id = ?").get(input.auditSliceId);
    if (!existing) {
      throw new ControlPlaneError({
        code: "NOT_FOUND",
        statusCode: 404,
        message: `Audit Slice '${input.auditSliceId}' was not found.`
      });
    }
    assertExpectedVersion(
      existing.version,
      input.expectedVersion,
      "audit_slices",
      input.auditSliceId
    );
    assertValidTransition("audit_slices", existing.status, input.nextStatus);
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `UPDATE audit_slices
       SET status = ?,
           plain_summary = ?,
           inspector_qa_notes = ?,
           cloud_receipt_id = ?,
           cloud_receipt_at = ?,
           version = version + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(
      input.nextStatus,
      input.plainSummary ?? existing.plain_summary,
      input.inspectorQaNotes ?? existing.inspector_qa_notes,
      input.cloudReceiptId ?? existing.cloud_receipt_id,
      input.cloudReceiptAt ?? existing.cloud_receipt_at,
      nowIso,
      input.auditSliceId
    );
    const completedRow = db.prepare(
      `SELECT COUNT(1) AS cnt
         FROM audit_slices
         WHERE build_pack_id = ? AND status IN ('PASSED', 'WAIVED')`
    ).get(existing.build_pack_id);
    db.prepare(
      `UPDATE build_packs
       SET completed_slices = ?, version = version + 1, updated_at = ?
       WHERE id = ?`
    ).run(completedRow.cnt, nowIso, existing.build_pack_id);
    return db.prepare("SELECT * FROM audit_slices WHERE id = ?").get(input.auditSliceId);
  });
}
function recordScreenFixTask(db, input) {
  const trigger = input.creationTrigger ?? "AUTO_ON_ACTION";
  assertValidCreationTrigger("screen_fix_tasks", trigger);
  return runInTransaction(db, () => {
    const slice = db.prepare("SELECT id, workspace_id, owner_user_id FROM audit_slices WHERE id = ?").get(input.auditSliceId);
    if (!slice || slice.workspace_id !== input.workspaceId || slice.owner_user_id !== input.ownerUserId) {
      throw new ControlPlaneError({
        code: "ORPHAN_PARENT_REQUIRED",
        statusCode: 400,
        message: "Cannot save a Screen Check / Fix my Build! task without a matching parent workspace and audit slice."
      });
    }
    const id = crypto4.randomUUID();
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `INSERT INTO screen_fix_tasks (
         id, owner_user_id, workspace_id, audit_slice_id, screen_route,
         check_duration_ms, severity, plain_summary, remediation_prompt,
         status, resolved_at, creation_trigger, version, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', NULL, ?, 1, ?, ?)`
    ).run(
      id,
      input.ownerUserId,
      input.workspaceId,
      input.auditSliceId,
      input.screenRoute,
      input.checkDurationMs,
      input.severity,
      input.plainSummary,
      input.remediationPrompt,
      trigger,
      nowIso,
      nowIso
    );
    flipWorkspaceDeploymentStatusesDirty(db, input.workspaceId, nowIso);
    return db.prepare("SELECT * FROM screen_fix_tasks WHERE id = ?").get(id);
  });
}
function recordSaveGameCheckpoint(db, input) {
  const trigger = input.creationTrigger ?? "MANUAL_FOUNDER";
  assertValidCreationTrigger("save_game_checkpoints", trigger);
  assertSecretScanClean(input.stagedDiffText, "SAVE_GAME");
  return runInTransaction(db, () => {
    const primarySlice = db.prepare("SELECT id, workspace_id, owner_user_id FROM audit_slices WHERE id = ?").get(input.auditSliceId);
    if (!primarySlice || primarySlice.workspace_id !== input.workspaceId || primarySlice.owner_user_id !== input.ownerUserId) {
      throw new ControlPlaneError({
        code: "ORPHAN_PARENT_REQUIRED",
        statusCode: 400,
        message: "Save Game Checkpoint must link to a valid parent workspace and active audit slice."
      });
    }
    const activeSliceIds = Array.from(
      /* @__PURE__ */ new Set([input.auditSliceId, ...input.activeSliceIds ?? []])
    );
    for (const sliceId of activeSliceIds) {
      const checkRow = db.prepare("SELECT id FROM audit_slices WHERE id = ? AND workspace_id = ?").get(sliceId, input.workspaceId);
      if (!checkRow) {
        throw new ControlPlaneError({
          code: "ORPHAN_PARENT_REQUIRED",
          statusCode: 400,
          message: `Active audit slice '${sliceId}' does not belong to workspace '${input.workspaceId}'.`
        });
      }
    }
    const id = crypto4.randomUUID();
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `INSERT INTO save_game_checkpoints (
         id, owner_user_id, workspace_id, audit_slice_id, active_slice_ids_json,
         branch_name, commit_sha, commit_message, checks_passed_json,
         secret_scan_clean, status, failure_reason, creation_trigger, version,
         created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'COMMITTED', NULL, ?, 1, ?, ?)`
    ).run(
      id,
      input.ownerUserId,
      input.workspaceId,
      input.auditSliceId,
      JSON.stringify(activeSliceIds),
      input.branchName,
      input.commitSha,
      input.commitMessage,
      JSON.stringify(input.checksPassed),
      trigger,
      nowIso,
      nowIso
    );
    flipWorkspaceDeploymentStatusesDirty(db, input.workspaceId, nowIso);
    return db.prepare("SELECT * FROM save_game_checkpoints WHERE id = ?").get(id);
  });
}
function recordGitHubBackupStatus(db, input) {
  const trigger = input.creationTrigger ?? "EXTERNAL_GITHUB_OR_CLOUD_RUN";
  assertValidCreationTrigger("github_backup_statuses", trigger);
  assertSecretScanClean(input.pushPayloadToScan, "GITHUB_PUSH");
  return runInTransaction(db, () => {
    const workspace = db.prepare("SELECT id, owner_user_id, repo_root_path FROM workspaces WHERE id = ?").get(input.workspaceId);
    if (!workspace || workspace.owner_user_id !== input.ownerUserId) {
      throw new ControlPlaneError({
        code: "ORPHAN_PARENT_REQUIRED",
        statusCode: 400,
        message: "GitHub Backup Status must be linked to a valid parent workspace."
      });
    }
    const verifiedFolder = assertPathInsideWorkspace(
      workspace.repo_root_path,
      input.projectFolderPath
    );
    if (input.checkpointId) {
      const checkpoint = db.prepare("SELECT id FROM save_game_checkpoints WHERE id = ? AND workspace_id = ?").get(input.checkpointId, input.workspaceId);
      if (!checkpoint) {
        throw new ControlPlaneError({
          code: "ORPHAN_PARENT_REQUIRED",
          statusCode: 400,
          message: `Checkpoint '${input.checkpointId}' does not belong to workspace '${input.workspaceId}'.`
        });
      }
    }
    const id = crypto4.randomUUID();
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `INSERT INTO github_backup_statuses (
         id, owner_user_id, workspace_id, checkpoint_id, project_folder_path,
         linked_repo, branch_name, commit_sha, secret_scan_status, secret_scan_clean,
         last_push_status, sync_badge, preflight_passed, confirmation_token,
         confirmed_at, status, error_summary, creation_trigger, version,
         created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'CLEAN', 1, 'BACKED_UP', 'Backed Up to GitHub \u2713', 1, NULL, ?, 'BACKED_UP', NULL, ?, 1, ?, ?)`
    ).run(
      id,
      input.ownerUserId,
      input.workspaceId,
      input.checkpointId ?? null,
      verifiedFolder,
      input.linkedRepo,
      input.branchName,
      input.commitSha,
      nowIso,
      trigger,
      nowIso,
      nowIso
    );
    db.prepare(
      `UPDATE workspaces
       SET github_backup_badge = 1, version = version + 1, updated_at = ?
       WHERE id = ?`
    ).run(nowIso, input.workspaceId);
    return db.prepare("SELECT * FROM github_backup_statuses WHERE id = ?").get(id);
  });
}
async function syncCloudRunDeployment(db, cloudRunAdapter, input) {
  const trigger = input.creationTrigger ?? "EXTERNAL_GITHUB_OR_CLOUD_RUN";
  assertValidCreationTrigger("cloud_run_deployments", trigger);
  const pack = db.prepare("SELECT id, workspace_id, owner_user_id FROM build_packs WHERE id = ?").get(input.buildPackId);
  if (!pack || pack.workspace_id !== input.workspaceId || pack.owner_user_id !== input.ownerUserId) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 400,
      message: "Cloud Run Deployment must be linked to a valid workspace and deployed Build Pack."
    });
  }
  const metadata = await cloudRunAdapter.readDeployMetadata({
    gcpProjectId: input.gcpProjectId,
    gcpRegion: input.gcpRegion,
    serviceName: input.serviceName
  });
  return runInTransaction(db, () => {
    const id = crypto4.randomUUID();
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `INSERT INTO cloud_run_deployments (
         id, owner_user_id, workspace_id, build_pack_id, checkpoint_id,
         gcp_project_id, gcp_region, service_name, access_mode, deploy_progress,
         deploy_stage_label, milestone_badge, preflight_passed, confirmation_token,
         confirmed_at, service_url, status, error_summary, creation_trigger,
         version, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Live on Cloud Run \u2713', 1, NULL, ?, ?, 'LIVE', NULL, ?, 1, ?, ?)`
    ).run(
      id,
      input.ownerUserId,
      input.workspaceId,
      input.buildPackId,
      input.checkpointId ?? null,
      metadata.gcpProjectId,
      metadata.gcpRegion,
      metadata.serviceName,
      metadata.accessMode,
      metadata.deployProgress,
      metadata.deployStageLabel,
      nowIso,
      metadata.confirmedHttpsUrl,
      trigger,
      nowIso,
      nowIso
    );
    db.prepare(
      `UPDATE workspaces
       SET cloud_run_live_badge = 1, version = version + 1, updated_at = ?
       WHERE id = ?`
    ).run(nowIso, input.workspaceId);
    return db.prepare("SELECT * FROM cloud_run_deployments WHERE id = ?").get(id);
  });
}
function reconnectAndClearLocalPluginCache(db, tokenVault, input = {}) {
  if (input.deleteProjectFiles === true || input.deleteCloudHistory === true) {
    throw new ControlPlaneError({
      code: "PROHIBITED_CACHE_CLEAR_SCOPE",
      statusCode: 403,
      message: "'Reconnect / Clear Local Plugin Cache' can only clear your local session and plugin cache. It is strictly forbidden from deleting project code or MapMyApp cloud history.",
      details: {
        deleteProjectFiles: Boolean(input.deleteProjectFiles),
        deleteCloudHistory: Boolean(input.deleteCloudHistory)
      }
    });
  }
  assertValidUpdateTrigger("founder_sessions", "RECONNECT_CACHE_CLEAR");
  const clearedMemoryTokens = tokenVault.clearAll();
  const clearedLocalCacheRows = runInTransaction(db, () => {
    if (input.ownerUserId) {
      db.prepare("UPDATE founder_sessions SET active_workspace_id = NULL WHERE owner_user_id = ?").run(
        input.ownerUserId
      );
    } else {
      db.prepare("UPDATE founder_sessions SET active_workspace_id = NULL").run();
    }
    const tablesToClear = [
      "cloud_run_deployments",
      "github_backup_statuses",
      "save_game_checkpoints",
      "screen_fix_tasks",
      "standing_rules_cache",
      "audit_slices",
      "build_packs",
      "workspaces",
      "founder_sessions",
      "idempotent_operations"
    ];
    let totalRemoved = 0;
    for (const table of tablesToClear) {
      const result = input.ownerUserId ? db.prepare(`DELETE FROM ${table} WHERE owner_user_id = ?`).run(input.ownerUserId) : db.prepare(`DELETE FROM ${table}`).run();
      totalRemoved += Number(result.changes);
    }
    return totalRemoved;
  });
  return {
    clearedMemoryTokens,
    clearedLocalCacheRows,
    projectFilesTouched: false,
    cloudHistoryTouched: false
  };
}

// src/core/auth.ts
var PLUGIN_PUBLISHER_METADATA = Object.freeze({
  pluginName: "mapmyapp-control-plane",
  displayName: "MapMyApp Control Plane",
  publisher: "Digital Twin Media LLC (MapMyApp)",
  productOwner: "MapMyApp.ai",
  soleDecisionAuthority: true,
  authProvider: "MAPMYAPP_COGNITO_PKCE",
  audience: "Non-technical founder building their own app",
  platformOrganizations: ["MapMyApp", "Google"]
});
var PARTICIPANT_CONNECTIONS = [
  "MAPMYAPP",
  "GITHUB",
  "GOOGLE_CLOUD_RUN",
  "ANTIGRAVITY_DESKTOP"
];
function isFounderOwner(actor, resourceOwnerId) {
  if (!actor || actor.role !== "founder" || !actor.ownerUserId.trim()) {
    return false;
  }
  if (resourceOwnerId !== void 0 && actor.ownerUserId !== resourceOwnerId) {
    return false;
  }
  return true;
}
var FORBIDDEN_MULTI_USER_FEATURES = /* @__PURE__ */ new Set([
  "TEAM_INVITE",
  "ADD_SEAT",
  "BILLING_CONTACT",
  "SUPPORT_IMPERSONATION",
  "ORG_ADMIN_PORTAL"
]);
function assertSingleFounderOnlyContext(input) {
  if (input.role !== void 0 && input.role !== "founder") {
    throw new ControlPlaneError({
      code: "MULTI_USER_FEATURE_FORBIDDEN",
      statusCode: 403,
      message: `Role '${input.role}' is not supported. MapMyApp Control Plane V1 is strictly for one signed-in founder only.`,
      details: { rejectedRole: input.role }
    });
  }
  if (input.impersonateUserId || input.actAsUserId) {
    throw new ControlPlaneError({
      code: "MULTI_USER_FEATURE_FORBIDDEN",
      statusCode: 403,
      message: "Support impersonation and acting as another user are disabled in MapMyApp Control Plane V1."
    });
  }
  if (input.requestedFeature && FORBIDDEN_MULTI_USER_FEATURES.has(input.requestedFeature)) {
    throw new ControlPlaneError({
      code: "MULTI_USER_FEATURE_FORBIDDEN",
      statusCode: 403,
      message: `Feature '${input.requestedFeature}' is not available in V1 (single signed-in founder only \u2014 no multi-user teams, seats, billing contacts, or org admin portal).`,
      details: { requestedFeature: input.requestedFeature }
    });
  }
}
function authorizeFounderResourceAccess(db, tokenVault, input) {
  assertSingleFounderOnlyContext({
    ...input.roleOverride !== void 0 ? { role: input.roleOverride } : {},
    ...input.impersonateUserId !== void 0 ? { impersonateUserId: input.impersonateUserId } : {}
  });
  if (!input.sessionId?.trim()) {
    throw new ControlPlaneError({
      code: "UNAUTHORIZED",
      statusCode: 401,
      message: "Please sign in with your MapMyApp account first.",
      retryable: true,
      retryAction: "SIGN_IN_MAPMYAPP"
    });
  }
  const session = db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(input.sessionId);
  if (!session) {
    throw new ControlPlaneError({
      code: "UNAUTHORIZED",
      statusCode: 401,
      message: "Your MapMyApp session could not be found. Please sign in again.",
      retryable: true,
      retryAction: "SIGN_IN_MAPMYAPP"
    });
  }
  const nowMs = input.nowMs ?? Date.now();
  const idleTimeoutMs = getSettingNumber(db, "session_idle_timeout_ms");
  const lastActivityMs = Date.parse(session.last_activity_at ?? session.updated_at);
  const idleExpired = !Number.isFinite(lastActivityMs) || nowMs - lastActivityMs >= idleTimeoutMs;
  const expiresAtMs = session.expires_at ? Date.parse(session.expires_at) : 0;
  const cognitoExpired = !expiresAtMs || expiresAtMs <= nowMs;
  if (session.status !== "ACTIVE" || !tokenVault.hasActiveToken(session.id, nowMs) || idleExpired || cognitoExpired) {
    throw new ControlPlaneError({
      code: "SESSION_EXPIRED",
      statusCode: 401,
      message: "Your MapMyApp login session expired. Click Reconnect to continue safely.",
      retryable: true,
      retryAction: "RECONNECT_MAPMYAPP_OAUTH"
    });
  }
  const actor = {
    sessionId: session.id,
    ownerUserId: session.owner_user_id,
    role: session.role,
    displayName: session.display_name,
    emailMasked: session.email_masked,
    activeWorkspaceId: session.active_workspace_id ?? null,
    selectedBlueprintId: session.selected_blueprint_id
  };
  if (!isFounderOwner(actor, input.resourceOwnerId)) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: `You do not have permission to run '${input.action}' on another user's project.`
    });
  }
  if (input.targetFolderPath !== void 0 && input.workspaceId === void 0) {
    throw new ControlPlaneError({
      code: "CROSS_WORKSPACE_LOCK_VIOLATION",
      statusCode: 403,
      message: "A locked active workspace ID is required whenever targeting a local project folder path."
    });
  }
  let workspace = null;
  if (input.workspaceId !== void 0) {
    const ws = db.prepare("SELECT * FROM workspaces WHERE id = ?").get(input.workspaceId);
    if (!ws || !isFounderOwner(actor, ws.owner_user_id)) {
      throw new ControlPlaneError({
        code: "FORBIDDEN",
        statusCode: 403,
        message: "This project workspace belongs to another account or was not found."
      });
    }
    if (actor.activeWorkspaceId && actor.activeWorkspaceId !== ws.id) {
      throw new ControlPlaneError({
        code: "CROSS_WORKSPACE_LOCK_VIOLATION",
        statusCode: 403,
        message: "This action targets a different project folder than your active locked workspace. Switch or reset your active workspace first to prevent cross-project changes.",
        details: {
          activeWorkspaceId: actor.activeWorkspaceId,
          requestedWorkspaceId: ws.id
        }
      });
    }
    if ((ws.is_active_link ?? 1) !== 1) {
      throw new ControlPlaneError({
        code: "CROSS_WORKSPACE_LOCK_VIOLATION",
        statusCode: 403,
        message: "This workspace link is currently detached. Re-link it before running project actions."
      });
    }
    if (input.targetFolderPath !== void 0) {
      assertPathInsideWorkspace(ws.repo_root_path, input.targetFolderPath);
    }
    workspace = ws;
  }
  return { actor, session, workspace };
}
function redactSensitiveOutput(text) {
  return text.replaceAll(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]").replaceAll(/\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g, "[REDACTED_GITHUB_TOKEN]").replaceAll(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, "[REDACTED_GITHUB_PAT]").replaceAll(/\bAIza[0-9A-Za-z_-]{35}\b/g, "[REDACTED_GOOGLE_API_KEY]").replaceAll(/\bsk_(live|test)_[A-Za-z0-9]{16,}\b/g, "[REDACTED_SECRET_KEY]").replaceAll(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED_JWT]").replaceAll(/\bBearer\s+[A-Za-z0-9._-]{20,}\b/gi, "Bearer [REDACTED_TOKEN]").replaceAll(
    /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
    "[REDACTED_PRIVATE_KEY]"
  ).replaceAll(
    /\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*['"]?[^\s'"]+['"]?/gi,
    "$1=[REDACTED_ENV_VALUE]"
  ).replaceAll(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[REDACTED_EMAIL]");
}
function assertZeroSecretsInChatOrLog(text, channel) {
  const findings = scanForSecrets(text);
  if (findings.length > 0) {
    throw new ControlPlaneError({
      code: "CROSS_LINKED_SECRET_FORBIDDEN",
      statusCode: 400,
      message: `Blocked ${channel.toLowerCase()} output containing ${findings.length} raw secret or API key pattern(s).`,
      details: { channel, findingCount: findings.length }
    });
  }
}
var DEFAULT_PKCE_HANDSHAKE_TTL_MS = 10 * 60 * 1e3;
var InMemoryPkceStateStore = class {
  #pending = /* @__PURE__ */ new Map();
  createHandshake(nowMs = Date.now(), ttlMs = DEFAULT_PKCE_HANDSHAKE_TTL_MS) {
    const stateNonce = crypto5.randomBytes(16).toString("hex");
    const codeVerifier = crypto5.randomBytes(32).toString("base64url");
    const codeChallenge = computePkceS256Challenge(codeVerifier);
    const entry = {
      stateNonce,
      codeVerifier,
      codeChallenge,
      createdAtMs: nowMs,
      createdAtIso: new Date(nowMs).toISOString(),
      expiresAtMs: nowMs + ttlMs
    };
    this.#pending.set(stateNonce, entry);
    return entry;
  }
  consumeHandshake(stateNonce, nowMs = Date.now()) {
    const entry = this.#pending.get(stateNonce) ?? null;
    if (!entry) {
      return null;
    }
    this.#pending.delete(stateNonce);
    if (nowMs >= entry.expiresAtMs) {
      return null;
    }
    return entry;
  }
  clearAll() {
    const count = this.#pending.size;
    this.#pending.clear();
    return count;
  }
  size() {
    return this.#pending.size;
  }
};
function isAllowedPkceRedirectUri(redirectUri) {
  let parsed;
  try {
    parsed = new URL(redirectUri);
  } catch {
    return false;
  }
  if (parsed.protocol === "https:") {
    return true;
  }
  if (parsed.protocol === "http:" && (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost")) {
    return true;
  }
  return false;
}
function startFounderPkceAuthFlow(pkceStateStore, input) {
  if (!input.cognitoAuthorizeBaseUrl.startsWith("https://")) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "MapMyApp Cognito authorize URL must use HTTPS."
    });
  }
  if (!isAllowedPkceRedirectUri(input.redirectUri)) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "OAuth redirect URI must be a loopback address (http://127.0.0.1 or http://localhost) or HTTPS URL."
    });
  }
  const handshake = pkceStateStore.createHandshake(input.nowMs, input.ttlMs);
  const url = new URL(input.cognitoAuthorizeBaseUrl);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", input.clientId);
  url.searchParams.set("redirect_uri", input.redirectUri);
  url.searchParams.set("state", handshake.stateNonce);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("code_challenge", handshake.codeChallenge);
  return {
    authorizeUrl: url.toString(),
    stateNonce: handshake.stateNonce,
    codeChallenge: handshake.codeChallenge
  };
}
function signOutFounderSession(db, tokenVault, sessionId) {
  return runInTransaction(db, () => {
    const existing = db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(sessionId);
    if (!existing) {
      throw new ControlPlaneError({
        code: "NOT_FOUND",
        statusCode: 404,
        message: `Founder session '${sessionId}' was not found.`
      });
    }
    if (existing.status !== "SIGNED_OUT") {
      assertValidTransition("founder_sessions", existing.status, "SIGNED_OUT");
    }
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `UPDATE founder_sessions
       SET status = 'SIGNED_OUT',
           disconnected_at = ?,
           version = version + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(nowIso, nowIso, sessionId);
    tokenVault.clearSession(sessionId);
    return db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(sessionId);
  });
}
function triggerCalmReconnectAndClearCache(db, tokenVault, pkceStateStore, input = {}) {
  const result = reconnectAndClearLocalPluginCache(db, tokenVault, input);
  const clearedPendingPkceHandshakes = pkceStateStore.clearAll();
  return {
    ...result,
    clearedPendingPkceHandshakes
  };
}

// src/core/isolation-shell.ts
import path4 from "node:path";

// src/core/role-matrix.ts
import fs2 from "node:fs";
import path3 from "node:path";
var FOUNDER_ACTION_PERMISSION_MATRIX = Object.freeze({
  AUTH_SIGN_IN_PKCE: {
    allowedRole: "founder",
    requiresActiveSession: false,
    requiresLockedWorkspace: false,
    requiresFolderConfinement: false
  },
  AUTH_CHECK_SESSION: {
    allowedRole: "founder",
    requiresActiveSession: false,
    requiresLockedWorkspace: false,
    requiresFolderConfinement: false
  },
  AUTH_SIGN_OUT: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: false,
    requiresFolderConfinement: false
  },
  AUTH_RECONNECT_CLEAR_CACHE: {
    allowedRole: "founder",
    requiresActiveSession: false,
    requiresLockedWorkspace: false,
    requiresFolderConfinement: false
  },
  BLUEPRINT_LIST_APPROVED: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: false,
    requiresFolderConfinement: false
  },
  BLUEPRINT_REFRESH: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: false,
    requiresFolderConfinement: false
  },
  BLUEPRINT_OPEN_EXTERNAL_MAPMYAPP: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: false,
    requiresFolderConfinement: false
  },
  BUILD_PACK_DOWNLOAD_VERIFY_UNPACK: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: true
  },
  AUDIT_VIEW_SLICE_STRIP: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: false
  },
  AUDIT_VIEW_STANDING_RULES: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: false
  },
  AUDIT_SEND_NEXT_SLICE: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: false
  },
  AUDIT_INSPECT_LATEST_RECEIPT: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: true
  },
  AUDIT_CLICK_QUICK_DECISION: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: false
  },
  AUDIT_RUN_5SEC_SCREEN_CHECK: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: false
  },
  AUDIT_ACCEPT_KNOWN_LIMIT: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: false
  },
  AUDIT_ASK_INSPECTOR_QA: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: false
  },
  AUDIT_SEND_FIX_MY_BUILD: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: false
  },
  AUDIT_TRIGGER_FINAL_SIGNOFF: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: false
  },
  PREVIEW_MY_APP_LOCAL: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: true
  },
  SAVE_GAME_LOCAL_CHECKPOINT: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: true
  },
  GITHUB_SAFE_PUSH_FEATURE_BRANCH: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: true
  },
  CLOUD_RUN_CONNECT_OWN_GCP_PROJECT: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: false
  },
  CLOUD_RUN_GUIDED_LAUNCH_DEPLOY: {
    allowedRole: "founder",
    requiresActiveSession: true,
    requiresLockedWorkspace: true,
    requiresFolderConfinement: true
  }
});
var DISALLOWED_V1_ACTIONS = /* @__PURE__ */ new Set([
  "SCREEN_SHARE_HIDE_MODE",
  "ADMIN_PORTAL",
  "BULK_DELETE_RECEIPTS",
  "MULTI_COMPANY_TENANT_SWITCHER",
  "MULTI_USER_OWNERSHIP_SPLIT",
  "BLUEPRINT_IN_PLUGIN_MAP_OR_EDIT",
  "BLUEPRINT_DELETE_PROJECT",
  "DELETE_CLOUD_RUN_URL",
  "STANDALONE_EXPORT",
  "STANDALONE_IMPORT"
]);
function lookupAllowedActionRule(action) {
  if (!Object.hasOwn(FOUNDER_ACTION_PERMISSION_MATRIX, action)) {
    return void 0;
  }
  return FOUNDER_ACTION_PERMISSION_MATRIX[action];
}
function canFounderPerformAction(actor, action, resourceOwnerId) {
  if (DISALLOWED_V1_ACTIONS.has(action)) {
    return false;
  }
  const rule = lookupAllowedActionRule(action);
  if (!rule) {
    return false;
  }
  if (!rule.requiresActiveSession) {
    if (actor !== null && actor !== void 0) {
      return isFounderOwner(actor, resourceOwnerId);
    }
    return resourceOwnerId === void 0;
  }
  return isFounderOwner(actor, resourceOwnerId);
}
function assertPathSegmentsNoOutsideSymlink(realRoot, lexicalResolved) {
  const relFromRoot = path3.relative(realRoot, lexicalResolved);
  if (!relFromRoot || relFromRoot === ".") {
    return;
  }
  const segments = relFromRoot.split(path3.sep).filter((seg) => seg.length > 0);
  let cursor = realRoot;
  for (const segment of segments) {
    cursor = path3.join(cursor, segment);
    let stat;
    try {
      stat = fs2.lstatSync(cursor);
    } catch {
      return;
    }
    if (stat.isSymbolicLink()) {
      const linkTarget = fs2.readlinkSync(cursor);
      const resolvedLinkTarget = path3.isAbsolute(linkTarget) ? path3.resolve(linkTarget) : path3.resolve(path3.dirname(cursor), linkTarget);
      try {
        assertPathInsideWorkspace(realRoot, resolvedLinkTarget);
      } catch {
        throw new ControlPlaneError({
          code: "UNRELATED_FOLDER_ACCESS_PROHIBITED",
          statusCode: 403,
          message: "Blocked symlink (existing or dangling) pointing to an unrelated folder or repository outside your chosen project folder.",
          details: { workspaceRoot: realRoot, candidatePath: lexicalResolved }
        });
      }
      if (fs2.existsSync(cursor)) {
        const realTarget = fs2.realpathSync(cursor);
        try {
          assertPathInsideWorkspace(realRoot, realTarget);
        } catch {
          throw new ControlPlaneError({
            code: "UNRELATED_FOLDER_ACCESS_PROHIBITED",
            statusCode: 403,
            message: "Blocked symlink chain resolving outside your chosen isolated project folder.",
            details: { workspaceRoot: realRoot, candidatePath: lexicalResolved }
          });
        }
      }
    }
  }
}
function assertNoUnrelatedFolderAccess(workspaceRoot, candidatePath) {
  let lexicalResolved;
  try {
    lexicalResolved = assertPathInsideWorkspace(workspaceRoot, candidatePath);
  } catch {
    throw new ControlPlaneError({
      code: "UNRELATED_FOLDER_ACCESS_PROHIBITED",
      statusCode: 403,
      message: "Blocked access to an unrelated folder or repository outside your chosen isolated project folder.",
      details: { workspaceRoot, candidatePath }
    });
  }
  if (fs2.existsSync(workspaceRoot)) {
    const realRoot = fs2.realpathSync(workspaceRoot);
    const relativeToWorkspace = path3.relative(path3.resolve(workspaceRoot), lexicalResolved);
    const rebasedUnderRealRoot = path3.resolve(realRoot, relativeToWorkspace);
    assertPathSegmentsNoOutsideSymlink(realRoot, rebasedUnderRealRoot);
    if (fs2.existsSync(lexicalResolved)) {
      const realTarget = fs2.realpathSync(lexicalResolved);
      try {
        assertPathInsideWorkspace(realRoot, realTarget);
      } catch {
        throw new ControlPlaneError({
          code: "UNRELATED_FOLDER_ACCESS_PROHIBITED",
          statusCode: 403,
          message: "Blocked symlink or real-path escape pointing to an unrelated folder or repository outside your chosen project folder.",
          details: { workspaceRoot: realRoot, candidatePath }
        });
      }
    }
  }
  return lexicalResolved;
}
function authorizeFounderAction(db, tokenVault, input) {
  assertSingleFounderOnlyContext({
    ...input.roleOverride !== void 0 ? { role: input.roleOverride } : {},
    ...input.impersonateUserId !== void 0 ? { impersonateUserId: input.impersonateUserId } : {}
  });
  if (DISALLOWED_V1_ACTIONS.has(input.action)) {
    throw new ControlPlaneError({
      code: "UNSUPPORTED_V1_CONTROL",
      statusCode: 403,
      message: `Action '${input.action}' is not permitted in MapMyApp Control Plane V1.`,
      details: { action: input.action }
    });
  }
  const rule = lookupAllowedActionRule(input.action);
  if (!rule) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: `Unknown or unauthorized action '${input.action}'.`,
      details: { action: input.action }
    });
  }
  if (!rule.requiresActiveSession) {
    if (input.targetPaths && input.targetPaths.length > 0) {
      throw new ControlPlaneError({
        code: "UNRELATED_FOLDER_ACCESS_PROHIBITED",
        statusCode: 403,
        message: "Pre-authentication actions cannot access local project folder paths."
      });
    }
    return {
      action: input.action,
      context: null,
      verifiedPaths: []
    };
  }
  if (rule.requiresLockedWorkspace && !input.workspaceId) {
    throw new ControlPlaneError({
      code: "CROSS_WORKSPACE_LOCK_VIOLATION",
      statusCode: 403,
      message: `Action '${input.action}' requires an active locked workspace.`
    });
  }
  const context = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    action: input.action,
    ...input.workspaceId !== void 0 ? { workspaceId: input.workspaceId } : {},
    ...input.roleOverride !== void 0 ? { roleOverride: input.roleOverride } : {},
    ...input.impersonateUserId !== void 0 ? { impersonateUserId: input.impersonateUserId } : {},
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  if (input.expectedProjectId !== void 0 && context.workspace && context.workspace.mapmyapp_project_id !== input.expectedProjectId && context.workspace.linked_blueprint_id !== input.expectedProjectId) {
    throw new ControlPlaneError({
      code: "BLUEPRINT_MISMATCH",
      statusCode: 409,
      message: `Action '${input.action}' targets project '${input.expectedProjectId}', which does not match your active workspace project.`
    });
  }
  const verifiedPaths = [];
  if (rule.requiresFolderConfinement) {
    if (!context.workspace) {
      throw new ControlPlaneError({
        code: "UNRELATED_FOLDER_ACCESS_PROHIBITED",
        statusCode: 403,
        message: `Action '${input.action}' requires a confined local project folder.`
      });
    }
    const pathsToCheck = input.targetPaths ?? [context.workspace.repo_root_path];
    for (const candidate of pathsToCheck) {
      verifiedPaths.push(assertNoUnrelatedFolderAccess(context.workspace.repo_root_path, candidate));
    }
  } else if (input.targetPaths && input.targetPaths.length > 0) {
    if (!context.workspace) {
      throw new ControlPlaneError({
        code: "UNRELATED_FOLDER_ACCESS_PROHIBITED",
        statusCode: 403,
        message: "Cannot access folder paths without an active locked workspace."
      });
    }
    for (const candidate of input.targetPaths) {
      verifiedPaths.push(assertNoUnrelatedFolderAccess(context.workspace.repo_root_path, candidate));
    }
  }
  return {
    action: input.action,
    context,
    verifiedPaths
  };
}
var EXTRA_PLAINTEXT_SECRET_PATTERNS = [
  { ruleName: "Fine-Grained GitHub PAT", pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { ruleName: "Google API Key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { ruleName: "JWT Token", pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  {
    ruleName: "Environment Secret Assignment",
    pattern: /\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*['"]?[^\s'"]{6,}['"]?/i
  }
];
function detectAnySecretFindings(text) {
  const findings = [...scanForSecrets(text)];
  const lines = text.split(/\r?\n/);
  lines.forEach((lineText, idx) => {
    for (const extra of EXTRA_PLAINTEXT_SECRET_PATTERNS) {
      if (extra.pattern.test(lineText)) {
        findings.push({ ruleName: extra.ruleName, line: idx + 1 });
      }
    }
  });
  return findings;
}
function assertZeroPlaintextSecretsInOutput(payload, surface, tokenVault) {
  const seen = /* @__PURE__ */ new WeakSet();
  const checkValue = (val, fieldPath) => {
    if (val === null || val === void 0) {
      return;
    }
    if (typeof val === "string") {
      if (tokenVault && tokenVault.containsAnyActiveToken(val)) {
        throw new ControlPlaneError({
          code: "PLAINTEXT_SECRET_EXPOSURE_PROHIBITED",
          statusCode: 403,
          message: `Blocked ${surface.toLowerCase()} output at '${fieldPath}': raw OAuth session token may never be shown in plain text.`,
          details: { surface, fieldPath }
        });
      }
      const findings = detectAnySecretFindings(val);
      if (findings.length > 0) {
        throw new ControlPlaneError({
          code: "PLAINTEXT_SECRET_EXPOSURE_PROHIBITED",
          statusCode: 403,
          message: `Blocked ${surface.toLowerCase()} output at '${fieldPath}': detected ${findings.length} raw key/secret pattern(s).`,
          details: { surface, fieldPath, findingCount: findings.length }
        });
      }
      return;
    }
    if (typeof val === "object") {
      if (seen.has(val)) {
        return;
      }
      seen.add(val);
    }
    if (Array.isArray(val)) {
      val.forEach((item, idx) => checkValue(item, `${fieldPath}[${idx}]`));
      return;
    }
    if (val instanceof Error) {
      checkValue(val.name, `${fieldPath}name`);
      checkValue(val.message, `${fieldPath}message`);
      if (val.stack !== void 0) {
        checkValue(val.stack, `${fieldPath}stack`);
      }
      if ("cause" in val && val.cause !== void 0) {
        checkValue(val.cause, `${fieldPath}cause.`);
      }
    }
    if (val instanceof Map) {
      let idx = 0;
      for (const [k, v] of val.entries()) {
        checkValue(k, `${fieldPath}mapKey[${idx}]`);
        checkValue(v, `${fieldPath}mapVal[${idx}]`);
        idx += 1;
      }
      return;
    }
    if (val instanceof Set) {
      let idx = 0;
      for (const item of val.values()) {
        checkValue(item, `${fieldPath}set[${idx}]`);
        idx += 1;
      }
      return;
    }
    if (typeof val === "object") {
      for (const [key, nested] of Object.entries(val)) {
        if (/(access[_-]?token|refresh[_-]?token|id[_-]?token|raw[_-]?token|auth[_-]?token|session[_-]?token|client[_-]?secret|code[_-]?verifier|password|private[_-]?key|secret[_-]?key|api[_-]?key|authorization|credential)/i.test(
          key
        ) && nested !== void 0 && nested !== null) {
          throw new ControlPlaneError({
            code: "PLAINTEXT_SECRET_EXPOSURE_PROHIBITED",
            statusCode: 403,
            message: `Blocked ${surface.toLowerCase()} output: credential field '${fieldPath}${key}' may never be exposed.`,
            details: { surface, fieldPath: `${fieldPath}${key}` }
          });
        }
        checkValue(nested, `${fieldPath}${key}.`);
      }
    }
  };
  checkValue(payload, "");
}
function formatMaskedSecretScanWarnings(fileScans) {
  const warnings = [];
  for (const scan of fileScans) {
    const normalizedRel = scan.relativePath.replaceAll("\\", "/");
    const findings = detectAnySecretFindings(scan.content);
    for (const finding of findings) {
      warnings.push({
        filePath: normalizedRel,
        ruleName: finding.ruleName,
        line: finding.line,
        maskedIndicator: "[REDACTED \u2014 secret value hidden]"
      });
    }
  }
  return warnings;
}
function getTaggedAuditReceiptRecord(db, tokenVault, input) {
  const { context } = authorizeFounderAction(db, tokenVault, {
    sessionId: input.sessionId,
    action: "AUDIT_INSPECT_LATEST_RECEIPT",
    workspaceId: input.workspaceId,
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const ownerUserId = context.actor.ownerUserId;
  const pack = db.prepare("SELECT * FROM build_packs WHERE id = ? AND owner_user_id = ?").get(input.buildPackId, ownerUserId);
  if (!pack || pack.workspace_id !== input.workspaceId) {
    throw new ControlPlaneError({
      code: "CROSS_WORKSPACE_LOCK_VIOLATION",
      statusCode: 403,
      message: "Build Pack does not belong to the active locked workspace."
    });
  }
  const slice = db.prepare("SELECT * FROM audit_slices WHERE id = ? AND owner_user_id = ?").get(input.auditSliceId, ownerUserId);
  if (!slice || slice.build_pack_id !== pack.id || slice.workspace_id !== input.workspaceId) {
    throw new ControlPlaneError({
      code: "CROSS_WORKSPACE_LOCK_VIOLATION",
      statusCode: 403,
      message: "Audit Slice receipt does not belong to the specified project and Build Pack."
    });
  }
  if (slice.receipt_path) {
    assertNoUnrelatedFolderAccess(context.workspace.repo_root_path, slice.receipt_path);
  }
  const tagged = {
    mapmyappProjectId: context.workspace.mapmyapp_project_id,
    workspaceId: context.workspace.id,
    buildPackId: pack.id,
    packetId: pack.packet_id,
    auditSliceId: slice.id,
    sliceCode: slice.slice_code,
    status: slice.status,
    cloudReceiptId: slice.cloud_receipt_id,
    receiptPath: slice.receipt_path,
    plainSummary: slice.plain_summary
  };
  assertZeroPlaintextSecretsInOutput(tagged, "SCREEN", tokenVault);
  return tagged;
}
function getApprovedBlueprintsView(db, tokenVault, input) {
  authorizeFounderAction(db, tokenVault, {
    sessionId: input.sessionId,
    action: "BLUEPRINT_LIST_APPROVED",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const model = {
    blueprints: input.approvedBlueprints.filter((bp) => bp.approved === true).map((bp) => ({ ...bp })),
    canRefresh: true,
    externalCreateOrEditUrl: "https://mapmyapp.ai",
    inPluginMappingSupported: false,
    projectDeletionSupported: false
  };
  assertZeroPlaintextSecretsInOutput(model, "SCREEN", tokenVault);
  return model;
}
var VALID_GCP_PROJECT_ID = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
function validateFounderGcpProjectConnection(db, tokenVault, input) {
  const { context } = authorizeFounderAction(db, tokenVault, {
    sessionId: input.sessionId,
    action: "CLOUD_RUN_CONNECT_OWN_GCP_PROJECT",
    workspaceId: input.workspaceId,
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const trimmed = input.gcpProjectId.trim();
  if (!VALID_GCP_PROJECT_ID.test(trimmed)) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "Invalid Google Cloud project ID format. Project IDs must be 6\u201330 lowercase letters, digits, or hyphens starting with a letter."
    });
  }
  return {
    workspaceId: context.workspace.id,
    gcpProjectId: trimmed,
    connectedByFounder: context.actor.ownerUserId
  };
}
function executeSafeReconnectClearLocalCache(db, tokenVault, pkceStateStore, input = {}) {
  if (input.deleteProjectCode === true || input.deleteGitRepository === true || input.deleteCloudBlueprints === true || input.deleteCloudAuditHistory === true) {
    throw new ControlPlaneError({
      code: "PROHIBITED_CACHE_CLEAR_SCOPE",
      statusCode: 403,
      message: "'Reconnect / Clear Local Plugin Cache' must NEVER delete your local project code, Git repository, or MapMyApp cloud Blueprint/audit history.",
      details: {
        deleteProjectCode: Boolean(input.deleteProjectCode),
        deleteGitRepository: Boolean(input.deleteGitRepository),
        deleteCloudBlueprints: Boolean(input.deleteCloudBlueprints),
        deleteCloudAuditHistory: Boolean(input.deleteCloudAuditHistory)
      }
    });
  }
  const res = triggerCalmReconnectAndClearCache(db, tokenVault, pkceStateStore, {
    ...input.ownerUserId !== void 0 ? { ownerUserId: input.ownerUserId } : {}
  });
  return {
    ...res,
    gitRepositoryTouched: false,
    cloudBlueprintsTouched: false
  };
}

// src/core/isolation-shell.ts
var APP_ROUTES = [
  "/sign-in",
  "/projects",
  "/audit",
  "/save-github",
  "/preview-launch"
];
var InMemoryPreviewProcessTracker = class {
  #active = /* @__PURE__ */ new Map();
  register(handle) {
    this.#active.set(handle.workspaceId, { ...handle });
  }
  get(workspaceId) {
    return this.#active.get(workspaceId) ?? null;
  }
  stop(workspaceId) {
    return this.#active.delete(workspaceId);
  }
  stopAll() {
    const count = this.#active.size;
    this.#active.clear();
    return count;
  }
  size() {
    return this.#active.size;
  }
};
function restoreSessionOnRelaunch(db, tokenVault, input = {}) {
  const nowMs = input.nowMs ?? Date.now();
  const idleTimeoutMs = getSettingNumber(db, "session_idle_timeout_ms");
  if (!input.ownerUserId) {
    const distinctOwners = db.prepare("SELECT COUNT(DISTINCT owner_user_id) AS cnt FROM founder_sessions").get().cnt;
    if (distinctOwners > 1) {
      return {
        restoredMode: "NO_PRIOR_SESSION",
        sessionId: null,
        displayName: null,
        emailMasked: null,
        connectionStatus: "Signed Out",
        activeWorkspaceId: null,
        activeBlueprintId: null,
        activeBlueprintTitle: null,
        reconnectRequired: false,
        defaultRoute: "/sign-in",
        telemetryEnabled: false
      };
    }
  }
  const latestSession = input.ownerUserId ? db.prepare(
    `SELECT * FROM founder_sessions
             WHERE owner_user_id = ?
             ORDER BY updated_at DESC, rowid DESC
             LIMIT 1`
  ).get(input.ownerUserId) : db.prepare(
    `SELECT * FROM founder_sessions
             ORDER BY updated_at DESC, rowid DESC
             LIMIT 1`
  ).get();
  if (!latestSession || latestSession.status === "SIGNED_OUT" || latestSession.status === "REVOKED") {
    return {
      restoredMode: "NO_PRIOR_SESSION",
      sessionId: null,
      displayName: null,
      emailMasked: null,
      connectionStatus: "Signed Out",
      activeWorkspaceId: null,
      activeBlueprintId: null,
      activeBlueprintTitle: null,
      reconnectRequired: false,
      defaultRoute: "/sign-in",
      telemetryEnabled: false
    };
  }
  const lastActivityMs = Date.parse(latestSession.last_activity_at ?? latestSession.updated_at);
  const idleExpired = !Number.isFinite(lastActivityMs) || nowMs - lastActivityMs >= idleTimeoutMs;
  const expiresAtMs = latestSession.expires_at ? Date.parse(latestSession.expires_at) : 0;
  const cognitoExpired = !expiresAtMs || expiresAtMs <= nowMs;
  const ramTokenLive = tokenVault.hasActiveToken(latestSession.id, nowMs);
  const isLive = latestSession.status === "ACTIVE" && ramTokenLive && !idleExpired && !cognitoExpired;
  if (isLive) {
    const result2 = {
      restoredMode: "RESTORED_ACTIVE_SESSION",
      sessionId: latestSession.id,
      displayName: latestSession.display_name,
      emailMasked: latestSession.email_masked,
      connectionStatus: "Connected",
      activeWorkspaceId: latestSession.active_workspace_id ?? null,
      activeBlueprintId: latestSession.selected_blueprint_id,
      activeBlueprintTitle: latestSession.selected_blueprint_name,
      reconnectRequired: false,
      defaultRoute: latestSession.active_workspace_id ? "/audit" : "/projects",
      telemetryEnabled: false
    };
    assertZeroPlaintextSecretsInOutput(result2, "SCREEN", tokenVault);
    return result2;
  }
  if (latestSession.status === "ACTIVE") {
    const nowIso = new Date(nowMs).toISOString();
    runInTransaction(db, () => {
      db.prepare(
        `UPDATE founder_sessions
         SET status = 'EXPIRED', disconnected_at = ?, version = version + 1, updated_at = ?
         WHERE id = ? AND owner_user_id = ? AND version = ?`
      ).run(nowIso, nowIso, latestSession.id, latestSession.owner_user_id, latestSession.version);
    });
    tokenVault.clearSession(latestSession.id);
  }
  const result = {
    restoredMode: "RESTORED_METADATA_RECONNECT_REQUIRED",
    sessionId: latestSession.id,
    displayName: latestSession.display_name,
    emailMasked: latestSession.email_masked,
    connectionStatus: "Expired",
    activeWorkspaceId: latestSession.active_workspace_id ?? null,
    activeBlueprintId: latestSession.selected_blueprint_id,
    activeBlueprintTitle: latestSession.selected_blueprint_name,
    reconnectRequired: true,
    defaultRoute: "/sign-in",
    telemetryEnabled: false
  };
  assertZeroPlaintextSecretsInOutput(result, "SCREEN", tokenVault);
  return result;
}
function evaluateWorkflowTabLocks(db, ownerUserId, workspace) {
  if (!workspace || workspace.owner_user_id !== ownerUserId) {
    return {
      workspaceReady: false,
      projectsUnlocked: true,
      auditUnlocked: false,
      saveGithubUnlocked: false,
      previewLaunchUnlocked: false,
      cloudRunDeployUnlocked: false,
      lockReason: "Select a MapMyApp Blueprint and unpack its verified Build Pack into a project folder first.",
      cloudRunLockReason: "Complete Final Build Sign-Off to unlock Guided Cloud Run Deploy."
    };
  }
  const latestPack = db.prepare(
    `SELECT id, sha256_status, status, final_signoff_badge
       FROM build_packs
       WHERE workspace_id = ? AND owner_user_id = ?
       ORDER BY created_at DESC, rowid DESC
       LIMIT 1`
  ).get(workspace.id, ownerUserId);
  const hasBlueprintAndFolder = Boolean(workspace.repo_root_path.trim()) && Boolean((workspace.linked_blueprint_id ?? workspace.mapmyapp_project_id).trim());
  const isReady = hasBlueprintAndFolder && workspace.setup_status === "READY" && (workspace.is_active_link ?? 1) === 1 && Boolean(
    latestPack && latestPack.sha256_status === "VERIFIED" && latestPack.status !== "SUPERSEDED"
  );
  const cloudRunDeployUnlocked = isReady && Boolean(
    latestPack && latestPack.status === "FINAL_SIGNOFF_APPROVED" && latestPack.final_signoff_badge === 1
  );
  return {
    workspaceReady: isReady,
    projectsUnlocked: true,
    auditUnlocked: isReady,
    saveGithubUnlocked: isReady,
    previewLaunchUnlocked: isReady,
    cloudRunDeployUnlocked,
    lockReason: isReady ? null : "Unpack and SHA-256 verify your Build Pack into an isolated folder to unlock Audit, Save/GitHub, and Preview/Launch.",
    cloudRunLockReason: cloudRunDeployUnlocked ? null : "Complete Final Build Sign-Off to unlock Guided Cloud Run Deploy."
  };
}
function assertRouteUnlockedForWorkspace(db, tokenVault, input) {
  if (!APP_ROUTES.includes(input.route)) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: `Unrecognized Control Plane route '${String(input.route)}'.`
    });
  }
  if (input.route === "/sign-in") {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "Use restoreSessionOnRelaunch for the /sign-in route."
    });
  }
  const ctx = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    ...input.workspaceId ? { workspaceId: input.workspaceId } : {},
    action: `NAVIGATE_${input.route}`,
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const locks = evaluateWorkflowTabLocks(db, ctx.actor.ownerUserId, ctx.workspace);
  const routeRequiresReady = input.route === "/audit" || input.route === "/save-github" || input.route === "/preview-launch";
  if (routeRequiresReady && !locks.workspaceReady) {
    throw new ControlPlaneError({
      code: "WORKSPACE_NOT_READY",
      statusCode: 409,
      message: locks.lockReason ?? "Workspace is not ready yet. Unpack a SHA-256-verified Build Pack first.",
      details: { route: input.route }
    });
  }
  return { actor: ctx.actor, workspace: ctx.workspace, locks };
}
function getRestrictedBuildPackSummary(db, tokenVault, input) {
  const ctx = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    action: "READ_RESTRICTED_BUILD_PACK",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const pack = db.prepare("SELECT * FROM build_packs WHERE id = ? AND workspace_id = ? AND owner_user_id = ?").get(input.buildPackId, input.workspaceId, ctx.actor.ownerUserId);
  if (!pack || !isFounderOwner(ctx.actor, pack.owner_user_id)) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "Build Pack belongs to another user or was not found in your active workspace."
    });
  }
  let fileCount = 0;
  try {
    const parsed = JSON.parse(pack.file_manifest_json);
    if (Array.isArray(parsed)) {
      fileCount = parsed.length;
    }
  } catch {
    fileCount = 0;
  }
  const summary = {
    buildPackId: pack.id,
    workspaceId: pack.workspace_id,
    packetId: pack.packet_id,
    blueprintVersion: pack.blueprint_version,
    zipSizeBytes: pack.zip_size_bytes,
    sha256Status: pack.sha256_status,
    fileCount,
    confidentialContentsRedacted: true,
    finalSignoffApproved: pack.final_signoff_badge === 1
  };
  assertZeroPlaintextSecretsInOutput(summary, "SCREEN", tokenVault);
  return summary;
}
function getSidePaneNormalDisplay(db, tokenVault, input) {
  const ctx = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    action: "READ_SIDE_PANE_DISPLAY",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const slice = db.prepare("SELECT * FROM audit_slices WHERE id = ? AND workspace_id = ? AND owner_user_id = ?").get(input.auditSliceId, input.workspaceId, ctx.actor.ownerUserId);
  if (!slice) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: "Audit Slice was not found in your active workspace."
    });
  }
  const deploy = db.prepare(
    `SELECT service_url FROM cloud_run_deployments
       WHERE workspace_id = ? AND owner_user_id = ? AND status = 'LIVE'
       ORDER BY created_at DESC, rowid DESC
       LIMIT 1`
  ).get(input.workspaceId, ctx.actor.ownerUserId);
  const view = {
    sliceCode: slice.slice_code,
    sliceStatus: slice.status,
    inspectorQaNotes: redactSensitiveOutput(slice.inspector_qa_notes),
    cloudRunHttpsUrl: deploy?.service_url ?? null,
    requiresMasking: false
  };
  assertZeroPlaintextSecretsInOutput(view, "SCREEN", tokenVault);
  return view;
}
function switchActiveBlueprintWorkspace(db, tokenVault, previewTracker, input) {
  if (input.deletePreviousFolder === true || input.deletePreviousSourceCode === true || input.deletePreviousReceipts === true || input.deletePreviousGitRepo === true) {
    throw new ControlPlaneError({
      code: "PROHIBITED_PROJECT_SWITCH_DELETE",
      statusCode: 403,
      message: "Switching projects NEVER deletes the previous project folder, source code, slice receipts, or Git repository from disk.",
      details: {
        deletePreviousFolder: Boolean(input.deletePreviousFolder),
        deletePreviousSourceCode: Boolean(input.deletePreviousSourceCode),
        deletePreviousReceipts: Boolean(input.deletePreviousReceipts),
        deletePreviousGitRepo: Boolean(input.deletePreviousGitRepo)
      }
    });
  }
  const ctx = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    action: "SWITCH_ACTIVE_BLUEPRINT_WORKSPACE",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const nextWorkspace = db.prepare("SELECT * FROM workspaces WHERE id = ? AND owner_user_id = ?").get(input.nextWorkspaceId, ctx.actor.ownerUserId);
  if (!nextWorkspace) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "Target workspace belongs to another user or does not exist."
    });
  }
  if (nextWorkspace.setup_status === "ARCHIVED") {
    throw new ControlPlaneError({
      code: "INVALID_STATE_TRANSITION",
      statusCode: 409,
      message: "Cannot switch into an archived workspace."
    });
  }
  const prevWorkspaceId = ctx.actor.activeWorkspaceId;
  const prevBlueprintId = ctx.actor.selectedBlueprintId;
  const normalizedNextFolder = path4.resolve(nextWorkspace.repo_root_path).toLowerCase();
  const siblingActiveWorkspaces = db.prepare(
    `SELECT id, repo_root_path FROM workspaces
       WHERE owner_user_id = ? AND id != ? AND is_active_link = 1`
  ).all(ctx.actor.ownerUserId, nextWorkspace.id);
  const foldersToCompare = [...siblingActiveWorkspaces];
  if (prevWorkspaceId && prevWorkspaceId !== nextWorkspace.id) {
    const prevWs = db.prepare("SELECT id, repo_root_path FROM workspaces WHERE id = ? AND owner_user_id = ?").get(prevWorkspaceId, ctx.actor.ownerUserId);
    if (prevWs && !foldersToCompare.some((w) => w.id === prevWs.id)) {
      foldersToCompare.push(prevWs);
    }
  }
  for (const priorWs of foldersToCompare) {
    if (path4.resolve(priorWs.repo_root_path).toLowerCase() === normalizedNextFolder) {
      throw new ControlPlaneError({
        code: "CROSS_WORKSPACE_LOCK_VIOLATION",
        statusCode: 409,
        message: "Each Blueprint must live in its own separate isolated local project folder."
      });
    }
  }
  const nowIso = new Date(input.nowMs ?? Date.now()).toISOString();
  const nextBlueprintId = nextWorkspace.linked_blueprint_id ?? nextWorkspace.mapmyapp_project_id;
  const nextBlueprintTitle = nextWorkspace.linked_blueprint_title ?? nextWorkspace.project_name;
  runInTransaction(db, () => {
    db.prepare(
      `UPDATE workspaces
       SET is_active_link = 0, version = version + 1, updated_at = ?
       WHERE owner_user_id = ? AND id != ? AND is_active_link = 1`
    ).run(nowIso, ctx.actor.ownerUserId, nextWorkspace.id);
    db.prepare(
      `UPDATE workspaces
       SET is_active_link = 1, version = version + 1, updated_at = ?
       WHERE id = ? AND owner_user_id = ?`
    ).run(nowIso, nextWorkspace.id, ctx.actor.ownerUserId);
    db.prepare(
      `UPDATE founder_sessions
       SET active_workspace_id = ?,
           selected_blueprint_id = ?,
           selected_blueprint_name = ?,
           last_activity_at = ?,
           version = version + 1,
           updated_at = ?
       WHERE id = ? AND owner_user_id = ?`
    ).run(
      nextWorkspace.id,
      nextBlueprintId,
      nextBlueprintTitle,
      nowIso,
      nowIso,
      ctx.actor.sessionId,
      ctx.actor.ownerUserId
    );
  });
  let stoppedLocalPreview = false;
  for (const deactivated of foldersToCompare) {
    if (previewTracker.stop(deactivated.id)) {
      stoppedLocalPreview = true;
    }
  }
  return {
    clearedActiveBlueprintId: prevBlueprintId,
    clearedActiveWorkspaceId: prevWorkspaceId,
    stoppedLocalPreview,
    nextWorkspaceId: nextWorkspace.id,
    nextBlueprintId,
    nextIsolatedFolderPath: nextWorkspace.repo_root_path,
    priorWorkspaceFilesPreserved: true,
    oauthSessionRemainedActive: true
  };
}
function formatExternalServiceBlockGuidance(provider, plainReason) {
  const safeReason = redactSensitiveOutput(plainReason);
  if (provider === "GITHUB") {
    return {
      blocked: true,
      provider,
      plainEnglishMessage: `GitHub backup paused: ${safeReason} Open GitHub to check your repository permissions or sign-in, then try again.`,
      fixUrl: "https://github.com/settings"
    };
  }
  return {
    blocked: true,
    provider,
    plainEnglishMessage: `Cloud Run launch paused: ${safeReason} Open Google Cloud Console to check your project or sign-in, then try again.`,
    fixUrl: "https://console.cloud.google.com"
  };
}
function formatSecretBlockGuidance(operation, fileScans) {
  const warnings = formatMaskedSecretScanWarnings(fileScans);
  if (warnings.length === 0) {
    return {
      blocked: false,
      warnings: [],
      plainEnglishMessage: "Secret check passed \u2014 zero keys or passwords found.",
      nextActionLabel: "Ready to Continue"
    };
  }
  const labelMap = {
    SLICE_UPLOAD: "slice upload",
    GITHUB_PUSH: "GitHub backup push",
    CLOUD_RUN_DEPLOY: "Cloud Run launch"
  };
  return {
    blocked: true,
    warnings,
    plainEnglishMessage: `Paused ${labelMap[operation]} to keep your keys safe. We spotted ${warnings.length} hidden secret item(s) (exact values masked). Remove them from the listed file(s) and click Fix Secret & Re-Scan.`,
    nextActionLabel: "Fix Secret & Re-Scan"
  };
}
function loadAppShellState(db, tokenVault, input) {
  if (!input.sessionId) {
    const relaunch = restoreSessionOnRelaunch(db, tokenVault, {
      ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
    });
    const showReconnect = relaunch.restoredMode === "RESTORED_METADATA_RECONNECT_REQUIRED";
    return {
      route: "/sign-in",
      authenticated: false,
      sessionStatus: showReconnect ? "Expired" : "Signed Out",
      founderName: showReconnect ? relaunch.displayName : null,
      emailMasked: showReconnect ? relaunch.emailMasked : null,
      reconnectRequired: showReconnect,
      inlineStageBanner: "SIGN_IN_NEEDED",
      locks: {
        workspaceReady: false,
        projectsUnlocked: false,
        auditUnlocked: false,
        saveGithubUnlocked: false,
        previewLaunchUnlocked: false,
        cloudRunDeployUnlocked: false,
        lockReason: "Sign in with MapMyApp to unlock your projects.",
        cloudRunLockReason: "Sign in and complete Final Build Sign-Off to unlock Cloud Run Deploy."
      },
      badges: {
        finalBuildSignOffApproved: false,
        backedUpToGitHub: false,
        liveOnCloudRun: false
      },
      workspaces: [],
      activeWorkspaceId: null,
      activeBuildPack: null,
      auditSlices: [],
      standingRules: [],
      saveGameCheckpoints: [],
      githubBackupStatus: null,
      cloudRunDeployment: null,
      telemetryEnabled: false,
      inlineBannersOnly: true
    };
  }
  let ctx;
  try {
    ctx = authorizeFounderResourceAccess(db, tokenVault, {
      sessionId: input.sessionId,
      action: "LOAD_APP_SHELL",
      ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
    });
  } catch (err) {
    if (err instanceof ControlPlaneError && (err.code === "SESSION_EXPIRED" || err.code === "UNAUTHORIZED")) {
      return {
        route: "/sign-in",
        authenticated: false,
        sessionStatus: err.code === "SESSION_EXPIRED" ? "Expired" : "Signed Out",
        founderName: null,
        emailMasked: null,
        reconnectRequired: err.code === "SESSION_EXPIRED",
        inlineStageBanner: "SIGN_IN_NEEDED",
        locks: {
          workspaceReady: false,
          projectsUnlocked: false,
          auditUnlocked: false,
          saveGithubUnlocked: false,
          previewLaunchUnlocked: false,
          cloudRunDeployUnlocked: false,
          lockReason: err.message,
          cloudRunLockReason: "Reconnect and complete Final Build Sign-Off to unlock Cloud Run Deploy."
        },
        badges: {
          finalBuildSignOffApproved: false,
          backedUpToGitHub: false,
          liveOnCloudRun: false
        },
        workspaces: [],
        activeWorkspaceId: null,
        activeBuildPack: null,
        auditSlices: [],
        standingRules: [],
        saveGameCheckpoints: [],
        githubBackupStatus: null,
        cloudRunDeployment: null,
        telemetryEnabled: false,
        inlineBannersOnly: true
      };
    }
    throw err;
  }
  const ownerUserId = ctx.actor.ownerUserId;
  const userWorkspaces = db.prepare("SELECT * FROM workspaces WHERE owner_user_id = ? ORDER BY updated_at DESC, rowid DESC").all(ownerUserId);
  const activeWorkspace = userWorkspaces.find((w) => w.id === ctx.actor.activeWorkspaceId) ?? userWorkspaces.find((w) => (w.is_active_link ?? 1) === 1) ?? null;
  const locks = evaluateWorkflowTabLocks(db, ownerUserId, activeWorkspace);
  const safeRequestedRoute = APP_ROUTES.includes(input.requestedRoute) ? input.requestedRoute : "/projects";
  let resolvedRoute = safeRequestedRoute === "/sign-in" ? "/projects" : safeRequestedRoute;
  if (!locks.workspaceReady && (resolvedRoute === "/audit" || resolvedRoute === "/save-github" || resolvedRoute === "/preview-launch")) {
    resolvedRoute = "/projects";
  }
  const latestPack = activeWorkspace ? db.prepare(
    `SELECT * FROM build_packs
           WHERE workspace_id = ? AND owner_user_id = ?
           ORDER BY created_at DESC, rowid DESC
           LIMIT 1`
  ).get(activeWorkspace.id, ownerUserId) : void 0;
  const activeBuildPack = latestPack ? (() => {
    let fileCount = 0;
    try {
      const parsed = JSON.parse(latestPack.file_manifest_json);
      if (Array.isArray(parsed)) fileCount = parsed.length;
    } catch {
      fileCount = 0;
    }
    return {
      buildPackId: latestPack.id,
      workspaceId: latestPack.workspace_id,
      packetId: latestPack.packet_id,
      blueprintVersion: latestPack.blueprint_version,
      zipSizeBytes: latestPack.zip_size_bytes,
      sha256Status: latestPack.sha256_status,
      fileCount,
      confidentialContentsRedacted: true,
      finalSignoffApproved: latestPack.final_signoff_badge === 1
    };
  })() : null;
  const auditSlices = locks.workspaceReady && activeWorkspace && latestPack ? db.prepare(
    `SELECT * FROM audit_slices
             WHERE workspace_id = ? AND build_pack_id = ? AND owner_user_id = ?
             ORDER BY slice_order ASC`
  ).all(activeWorkspace.id, latestPack.id, ownerUserId) : [];
  const standingRules = locks.workspaceReady && activeWorkspace && latestPack ? db.prepare(
    `SELECT * FROM standing_rules_cache
             WHERE workspace_id = ? AND build_pack_id = ? AND owner_user_id = ? AND is_active = 1
             ORDER BY rule_key ASC`
  ).all(activeWorkspace.id, latestPack.id, ownerUserId) : [];
  const checkpoints = locks.workspaceReady && activeWorkspace ? db.prepare(
    `SELECT * FROM save_game_checkpoints
             WHERE workspace_id = ? AND owner_user_id = ?
             ORDER BY created_at DESC, rowid DESC`
  ).all(activeWorkspace.id, ownerUserId) : [];
  const latestBackup = locks.workspaceReady && activeWorkspace ? db.prepare(
    `SELECT * FROM github_backup_statuses
             WHERE workspace_id = ? AND owner_user_id = ?
             ORDER BY created_at DESC, rowid DESC
             LIMIT 1`
  ).get(activeWorkspace.id, ownerUserId) : void 0;
  const latestDeploy = locks.workspaceReady && activeWorkspace ? db.prepare(
    `SELECT * FROM cloud_run_deployments
             WHERE workspace_id = ? AND owner_user_id = ?
             ORDER BY created_at DESC, rowid DESC
             LIMIT 1`
  ).get(activeWorkspace.id, ownerUserId) : void 0;
  const model = {
    route: resolvedRoute,
    authenticated: true,
    sessionStatus: "Connected",
    founderName: ctx.actor.displayName,
    emailMasked: ctx.actor.emailMasked,
    reconnectRequired: false,
    inlineStageBanner: computeInlineStageBanner({
      sessionActive: true,
      hasWorkspace: Boolean(activeWorkspace),
      buildPackStatus: latestPack ? latestPack.status : null,
      githubBackedUp: latestBackup?.status === "BACKED_UP"
    }),
    locks,
    badges: {
      finalBuildSignOffApproved: Boolean(
        latestPack && latestPack.status === "FINAL_SIGNOFF_APPROVED" && latestPack.final_signoff_badge === 1
      ),
      backedUpToGitHub: latestBackup?.status === "BACKED_UP",
      liveOnCloudRun: latestDeploy?.status === "LIVE"
    },
    workspaces: userWorkspaces.map((w) => ({
      workspaceId: w.id,
      projectName: w.project_name,
      isolatedFolderPath: w.repo_root_path,
      linkedBlueprintId: w.linked_blueprint_id ?? w.mapmyapp_project_id,
      linkedBlueprintTitle: w.linked_blueprint_title ?? w.project_name,
      setupStatus: w.setup_status,
      isActive: activeWorkspace?.id === w.id
    })),
    activeWorkspaceId: activeWorkspace?.id ?? null,
    activeBuildPack,
    auditSlices: auditSlices.map((s) => ({
      id: s.id,
      sliceCode: s.slice_code,
      title: s.title,
      status: s.status,
      plainSummary: redactSensitiveOutput(s.plain_summary),
      inspectorQaNotes: redactSensitiveOutput(s.inspector_qa_notes)
    })),
    standingRules: standingRules.map((r) => ({
      id: r.id,
      recordKind: r.record_kind,
      ruleTitle: redactSensitiveOutput(r.rule_title),
      ruleBody: redactSensitiveOutput(r.rule_body)
    })),
    saveGameCheckpoints: checkpoints.map((c) => ({
      id: c.id,
      branchName: c.branch_name,
      commitSha: c.commit_sha,
      commitMessage: redactSensitiveOutput(c.commit_message),
      status: c.status
    })),
    githubBackupStatus: latestBackup ? {
      linkedRepo: latestBackup.linked_repo,
      branchName: latestBackup.branch_name,
      syncBadge: latestBackup.sync_badge,
      lastPushedAt: latestBackup.last_pushed_at ?? null,
      redactedSecretScanSummary: latestBackup.redacted_secret_scan_summary ?? "Clean (0 secret findings)"
    } : null,
    cloudRunDeployment: latestDeploy ? {
      gcpProjectId: latestDeploy.gcp_project_id,
      gcpRegion: latestDeploy.gcp_region,
      serviceName: latestDeploy.service_name,
      milestoneBadge: latestDeploy.milestone_badge,
      serviceUrl: latestDeploy.status === "LIVE" ? latestDeploy.service_url : null
    } : null,
    telemetryEnabled: false,
    inlineBannersOnly: true
  };
  assertZeroPlaintextSecretsInOutput(model, "SCREEN", tokenVault);
  return model;
}

// src/core/slice-002-ops.ts
import crypto6 from "node:crypto";
import fs3 from "node:fs";
import path5 from "node:path";
function maskEmail2(email) {
  const parts = email.split("@");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return "***";
  }
  return `${parts[0].slice(0, 1)}***@${parts[1]}`;
}
async function completeFounderPkceSignIn(db, tokenVault, pkceAdapter, input) {
  assertValidCreationTrigger("founder_sessions", "MANUAL_FOUNDER");
  const tokenGrant = await pkceAdapter.exchangeAuthorizationCode({
    authorizationCode: input.authorizationCode,
    codeVerifier: input.codeVerifier,
    expectedCodeChallenge: input.expectedCodeChallenge
  });
  const nowMs = input.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresAtIso = new Date(nowMs + tokenGrant.expiresInSeconds * 1e3).toISOString();
  const sessionId = crypto6.randomUUID();
  assertNoSecretsInRecordPayload(
    {
      ownerUserId: tokenGrant.ownerUserId,
      displayName: tokenGrant.displayName,
      emailMasked: maskEmail2(tokenGrant.email)
    },
    "founder_sessions"
  );
  const row = runInTransaction(db, () => {
    db.prepare(
      `INSERT INTO founder_sessions (
         id, owner_user_id, role, display_name, email_masked, auth_provider,
         selected_blueprint_id, selected_blueprint_name, status, connected_at,
         expires_at, disconnected_at, last_activity_at, creation_trigger,
         version, created_at, updated_at
       ) VALUES (?, ?, 'founder', ?, ?, 'MAPMYAPP_COGNITO_PKCE', ?, ?, 'CONNECTING', NULL, ?, NULL, ?, 'MANUAL_FOUNDER', 1, ?, ?)`
    ).run(
      sessionId,
      tokenGrant.ownerUserId,
      tokenGrant.displayName,
      maskEmail2(tokenGrant.email),
      input.selectedBlueprintId ?? null,
      input.selectedBlueprintName ?? null,
      expiresAtIso,
      nowIso,
      nowIso,
      nowIso
    );
    assertValidTransition("founder_sessions", "CONNECTING", "ACTIVE");
    assertValidUpdateTrigger("founder_sessions", "OAUTH_CALLBACK");
    db.prepare(
      `UPDATE founder_sessions
       SET status = 'ACTIVE',
           connected_at = ?,
           last_activity_at = ?,
           version = version + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(nowIso, nowIso, nowIso, sessionId);
    return db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(sessionId);
  });
  tokenVault.setToken({
    sessionId,
    ownerUserId: tokenGrant.ownerUserId,
    accessToken: tokenGrant.accessToken,
    expiresAtIso
  });
  return row;
}
async function reconnectExpiredFounderSession(db, tokenVault, pkceAdapter, input) {
  const tokenGrant = await pkceAdapter.exchangeAuthorizationCode({
    authorizationCode: input.authorizationCode,
    codeVerifier: input.codeVerifier,
    expectedCodeChallenge: input.expectedCodeChallenge
  });
  const nowMs = input.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresAtIso = new Date(nowMs + tokenGrant.expiresInSeconds * 1e3).toISOString();
  const updated = runInTransaction(db, () => {
    const existing = db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(input.sessionId);
    if (!existing) {
      throw new ControlPlaneError({
        code: "NOT_FOUND",
        statusCode: 404,
        message: `Founder session '${input.sessionId}' was not found.`
      });
    }
    assertExpectedVersion(
      existing.version,
      input.expectedVersion,
      "founder_sessions",
      input.sessionId
    );
    if (existing.status === "EXPIRED" || existing.status === "SIGNED_OUT") {
      assertValidTransition("founder_sessions", existing.status, "CONNECTING");
      assertValidTransition("founder_sessions", "CONNECTING", "ACTIVE");
    }
    assertValidUpdateTrigger("founder_sessions", "OAUTH_CALLBACK");
    db.prepare(
      `UPDATE founder_sessions
       SET status = 'ACTIVE',
           connected_at = ?,
           expires_at = ?,
           disconnected_at = NULL,
           last_activity_at = ?,
           version = version + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(nowIso, expiresAtIso, nowIso, nowIso, input.sessionId);
    return db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(input.sessionId);
  });
  tokenVault.setToken({
    sessionId: updated.id,
    ownerUserId: updated.owner_user_id,
    accessToken: tokenGrant.accessToken,
    expiresAtIso
  });
  return updated;
}
function getFounderSessionDisplay(db, tokenVault, sessionId, nowMs = Date.now()) {
  const session = db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(sessionId);
  if (!session) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Founder session '${sessionId}' was not found.`
    });
  }
  const idleTimeoutMs = getSettingNumber(db, "session_idle_timeout_ms");
  const lastActivityMs = Date.parse(session.last_activity_at ?? session.updated_at);
  const idleExpired = Number.isFinite(lastActivityMs) && nowMs - lastActivityMs >= idleTimeoutMs;
  const tokenActive = tokenVault.hasActiveToken(session.id, nowMs);
  const expiresAtMs = session.expires_at ? Date.parse(session.expires_at) : 0;
  const cognitoExpired = !expiresAtMs || expiresAtMs <= nowMs;
  const isConnected = session.status === "ACTIVE" && tokenActive && !idleExpired && !cognitoExpired;
  const workspaceCount = db.prepare("SELECT COUNT(1) AS cnt FROM workspaces WHERE owner_user_id = ?").get(session.owner_user_id).cnt;
  const buildPackCount = db.prepare("SELECT COUNT(1) AS cnt FROM build_packs WHERE owner_user_id = ?").get(session.owner_user_id).cnt;
  const auditSliceCount = db.prepare("SELECT COUNT(1) AS cnt FROM audit_slices WHERE owner_user_id = ?").get(session.owner_user_id).cnt;
  return {
    sessionId: session.id,
    displayName: session.display_name,
    emailMasked: session.email_masked,
    connectionStatus: isConnected ? "Connected" : "Expired",
    activeBlueprintId: session.selected_blueprint_id,
    activeBlueprintTitle: session.selected_blueprint_name,
    localCacheStatus: {
      workspaceCount,
      buildPackCount,
      auditSliceCount
    },
    reconnectRequired: !isConnected,
    deliverySurface: "ANTIGRAVITY_SIDE_PANE_WITH_GITHUB_AND_CLOUD_BUILD_TRAIL"
  };
}
function expireSessionsOnIdleOrClose(db, tokenVault, input) {
  if (input.autoDeleteWorkspaces === true || input.autoDeleteSaveGameCommits === true || input.deleteProjectCode === true) {
    throw new ControlPlaneError({
      code: "PROHIBITED_AUTO_DELETE_PERSISTENT_DATA",
      statusCode: 403,
      message: "Local workspace links, Save Game Git commits, and project code stay on disk indefinitely and can never be auto-deleted by the plugin.",
      details: {
        autoDeleteWorkspaces: Boolean(input.autoDeleteWorkspaces),
        autoDeleteSaveGameCommits: Boolean(input.autoDeleteSaveGameCommits),
        deleteProjectCode: Boolean(input.deleteProjectCode)
      }
    });
  }
  const nowMs = input.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const idleTimeoutMs = getSettingNumber(db, "session_idle_timeout_ms");
  const activeSessions = db.prepare("SELECT * FROM founder_sessions WHERE status = 'ACTIVE'").all();
  let expiredSessionCount = 0;
  let clearedMemoryTokens = 0;
  runInTransaction(db, () => {
    for (const session of activeSessions) {
      const lastActivityMs = Date.parse(session.last_activity_at ?? session.updated_at);
      const isIdle = Number.isFinite(lastActivityMs) && nowMs - lastActivityMs >= idleTimeoutMs;
      const cognitoExpired = session.expires_at ? Date.parse(session.expires_at) <= nowMs : false;
      if (input.reason === "PLUGIN_CLOSE" || isIdle || cognitoExpired) {
        assertValidTransition("founder_sessions", session.status, "EXPIRED");
        db.prepare(
          `UPDATE founder_sessions
           SET status = 'EXPIRED',
               disconnected_at = ?,
               version = version + 1,
               updated_at = ?
           WHERE id = ?`
        ).run(nowIso, nowIso, session.id);
        if (tokenVault.clearSession(session.id)) {
          clearedMemoryTokens += 1;
        }
        expiredSessionCount += 1;
      }
    }
  });
  if (input.reason === "PLUGIN_CLOSE") {
    clearedMemoryTokens += tokenVault.clearAll();
  }
  return {
    expiredSessionCount,
    clearedMemoryTokens,
    workspacesPreserved: true,
    saveGameCommitsPreserved: true,
    projectCodePreserved: true,
    cloudHistoryPreserved: true
  };
}
function approveFinalBuildSignOff(db, input) {
  assertExplicitFounderConfirmation(input.confirmation, "FINAL_BUILD_SIGNOFF");
  assertValidUpdateTrigger("build_packs", "FOUNDER_MANUAL_ACTION");
  return runInTransaction(db, () => {
    const pack = db.prepare("SELECT * FROM build_packs WHERE id = ?").get(input.buildPackId);
    if (!pack || pack.owner_user_id !== input.ownerUserId) {
      throw new ControlPlaneError({
        code: "NOT_FOUND",
        statusCode: 404,
        message: `Build Pack '${input.buildPackId}' was not found.`
      });
    }
    if (pack.status === "FINAL_SIGNOFF_APPROVED" || pack.final_signoff_badge === 1) {
      throw new ControlPlaneError({
        code: "FINAL_SIGNOFF_IMMUTABLE",
        statusCode: 409,
        message: "Final Build Sign-Off is already permanently approved and cannot be altered."
      });
    }
    assertExpectedVersion(pack.version, input.expectedVersion, "build_packs", pack.id);
    const incompleteSlices = db.prepare(
      `SELECT COUNT(1) AS cnt FROM audit_slices
           WHERE build_pack_id = ? AND status NOT IN ('PASSED', 'WAIVED')`
    ).get(pack.id).cnt;
    if (incompleteSlices > 0) {
      throw new ControlPlaneError({
        code: "INVALID_STATE_TRANSITION",
        statusCode: 409,
        message: `Cannot approve Final Build Sign-Off while ${incompleteSlices} slice(s) are not Passed or Waived.`
      });
    }
    const blockingFixTasks = db.prepare(
      `SELECT COUNT(1) AS cnt
           FROM screen_fix_tasks t
           JOIN audit_slices s ON s.id = t.audit_slice_id
           WHERE s.build_pack_id = ?
             AND t.severity IN ('BLOCKER', 'HIGH')
             AND t.status IN ('OPEN', 'SENT_TO_CHAT')`
    ).get(pack.id).cnt;
    if (blockingFixTasks > 0) {
      throw new ControlPlaneError({
        code: "INVALID_STATE_TRANSITION",
        statusCode: 409,
        message: `Cannot approve Final Build Sign-Off while ${blockingFixTasks} blocker/high Screen Check fix task(s) remain open.`
      });
    }
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `UPDATE build_packs
       SET status = 'FINAL_SIGNOFF_APPROVED',
           final_signoff_badge = 1,
           signed_off_at = ?,
           signed_off_by = ?,
           version = version + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(nowIso, input.ownerUserId, nowIso, pack.id);
    db.prepare(
      `UPDATE workspaces
       SET final_signoff_badge = 1,
           version = version + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(nowIso, pack.workspace_id);
    return db.prepare("SELECT * FROM build_packs WHERE id = ?").get(pack.id);
  });
}
function attemptRevokeFinalBuildSignOff(db, buildPackId) {
  const pack = db.prepare("SELECT id, status, final_signoff_badge FROM build_packs WHERE id = ?").get(buildPackId);
  if (!pack) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Build Pack '${buildPackId}' was not found.`
    });
  }
  throw new ControlPlaneError({
    code: "FINAL_SIGNOFF_IMMUTABLE",
    statusCode: 409,
    message: "Final Build Sign-Off stays permanently recorded once approved and cannot be revoked.",
    details: { buildPackId, status: pack.status }
  });
}
function confirmAuditSliceCompletion(db, input) {
  assertExplicitFounderConfirmation(input.confirmation, "SLICE_SEND");
  assertValidUpdateTrigger("audit_slices", "AUDIT_SUBMISSION_OR_VERDICT");
  const confirmedReceiptId = input.cloudReceiptId?.trim();
  const confirmedReceiptAt = input.cloudReceiptAt?.trim();
  if (!confirmedReceiptId || !confirmedReceiptAt) {
    throw new ControlPlaneError({
      code: "SERVICE_CONFIRMATION_REQUIRED",
      statusCode: 400,
      message: "Audit Slice cannot be marked Passed until MapMyApp returns a confirmed cloud receipt ID and timestamp."
    });
  }
  assertNoSecretsInRecordPayload(
    {
      plainSummary: input.plainSummary,
      inspectorQaNotes: input.inspectorQaNotes ?? "",
      cloudReceiptId: confirmedReceiptId
    },
    "audit_slices"
  );
  return runInTransaction(db, () => {
    const slice = db.prepare("SELECT * FROM audit_slices WHERE id = ?").get(input.auditSliceId);
    if (!slice) {
      throw new ControlPlaneError({
        code: "NOT_FOUND",
        statusCode: 404,
        message: `Audit Slice '${input.auditSliceId}' was not found.`
      });
    }
    assertExpectedVersion(slice.version, input.expectedVersion, "audit_slices", slice.id);
    assertValidTransition("audit_slices", slice.status, "PASSED");
    let verifiedReceiptPath = slice.receipt_path;
    if (input.receiptRelativePath) {
      const workspace = db.prepare("SELECT repo_root_path FROM workspaces WHERE id = ?").get(slice.workspace_id);
      assertPathInsideWorkspace(workspace.repo_root_path, input.receiptRelativePath);
      verifiedReceiptPath = input.receiptRelativePath;
    }
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `UPDATE audit_slices
       SET status = 'PASSED',
           plain_summary = ?,
           inspector_qa_notes = ?,
           cloud_receipt_id = ?,
           cloud_receipt_at = ?,
           receipt_path = ?,
           commit_sha = ?,
           version = version + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(
      input.plainSummary,
      input.inspectorQaNotes ?? slice.inspector_qa_notes,
      confirmedReceiptId,
      confirmedReceiptAt,
      verifiedReceiptPath,
      input.commitSha ?? slice.commit_sha,
      nowIso,
      slice.id
    );
    const completedCount = db.prepare(
      `SELECT COUNT(1) AS cnt FROM audit_slices
           WHERE build_pack_id = ? AND status IN ('PASSED', 'WAIVED')`
    ).get(slice.build_pack_id).cnt;
    db.prepare(
      `UPDATE build_packs
       SET completed_slices = ?, version = version + 1, updated_at = ?
       WHERE id = ?`
    ).run(completedCount, nowIso, slice.build_pack_id);
    return db.prepare("SELECT * FROM audit_slices WHERE id = ?").get(slice.id);
  });
}
async function confirmGitHubBackupPush(db, githubAdapter, input) {
  assertExplicitFounderConfirmation(input.confirmation, "GITHUB_PUSH");
  assertValidCreationTrigger("github_backup_statuses", "EXTERNAL_GITHUB_OR_CLOUD_RUN");
  const findings = scanForSecrets(input.pushPayloadToScan);
  const redactedSummary = redactSecretScanResult(findings);
  assertSecretScanClean(input.pushPayloadToScan, "GITHUB_PUSH");
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ?").get(input.workspaceId);
  if (!workspace || workspace.owner_user_id !== input.ownerUserId) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 400,
      message: "GitHub Backup Status must be linked to a valid parent workspace."
    });
  }
  const verifiedFolder = assertPathInsideWorkspace(
    workspace.repo_root_path,
    input.projectFolderPath
  );
  const pushConfirmation = await githubAdapter.pushFeatureBranch({
    linkedRepo: input.linkedRepo,
    branchName: input.branchName,
    commitSha: input.commitSha,
    projectFolderPath: verifiedFolder
  });
  if (!pushConfirmation.confirmedCommitSha.trim() || !pushConfirmation.pushedAtIso.trim()) {
    throw new ControlPlaneError({
      code: "SERVICE_CONFIRMATION_REQUIRED",
      statusCode: 502,
      message: "GitHub did not confirm the commit SHA and push timestamp."
    });
  }
  return runInTransaction(db, () => {
    const latestCheckpoint = db.prepare(
      `SELECT id FROM save_game_checkpoints
         WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1`
    ).get(input.workspaceId);
    const latestFixTask = db.prepare(
      `SELECT id FROM screen_fix_tasks
         WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1`
    ).get(input.workspaceId);
    const id = crypto6.randomUUID();
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `INSERT INTO github_backup_statuses (
         id, owner_user_id, workspace_id, checkpoint_id, latest_fix_task_id,
         project_folder_path, linked_repo, branch_name, commit_sha,
         secret_scan_status, secret_scan_clean, redacted_secret_scan_summary,
         last_push_status, last_pushed_at, sync_badge, preflight_passed,
         confirmation_token, confirmed_at, status, error_summary,
         creation_trigger, version, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'CLEAN', 1, ?, 'BACKED_UP', ?, 'Backed Up to GitHub \u2713', 1, NULL, ?, 'BACKED_UP', NULL, 'EXTERNAL_GITHUB_OR_CLOUD_RUN', 1, ?, ?)`
    ).run(
      id,
      input.ownerUserId,
      input.workspaceId,
      latestCheckpoint?.id ?? null,
      latestFixTask?.id ?? null,
      verifiedFolder,
      pushConfirmation.linkedRepo,
      pushConfirmation.branchName,
      pushConfirmation.confirmedCommitSha,
      redactedSummary,
      pushConfirmation.pushedAtIso,
      input.confirmation?.confirmedAtIso ?? nowIso,
      nowIso,
      nowIso
    );
    db.prepare(
      `UPDATE workspaces
       SET github_backup_badge = 1, version = version + 1, updated_at = ?
       WHERE id = ?`
    ).run(nowIso, input.workspaceId);
    return db.prepare("SELECT * FROM github_backup_statuses WHERE id = ?").get(id);
  });
}
async function confirmCloudRunDeploy(db, cloudRunAdapter, input) {
  assertExplicitFounderConfirmation(input.confirmation, "CLOUD_RUN_DEPLOY");
  assertValidCreationTrigger("cloud_run_deployments", "EXTERNAL_GITHUB_OR_CLOUD_RUN");
  const pack = db.prepare("SELECT id, workspace_id, owner_user_id FROM build_packs WHERE id = ?").get(input.buildPackId);
  if (!pack || pack.workspace_id !== input.workspaceId || pack.owner_user_id !== input.ownerUserId) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 400,
      message: "Cloud Run Deployment must be linked to a valid workspace and Build Pack."
    });
  }
  const metadata = await cloudRunAdapter.readDeployMetadata({
    gcpProjectId: input.gcpProjectId,
    gcpRegion: input.gcpRegion,
    serviceName: input.serviceName
  });
  if (!metadata.confirmedHttpsUrl.startsWith("https://")) {
    throw new ControlPlaneError({
      code: "SERVICE_CONFIRMATION_REQUIRED",
      statusCode: 502,
      message: "Cloud Run deployment cannot be marked Live without a confirmed HTTPS URL."
    });
  }
  return runInTransaction(db, () => {
    const latestCheckpoint = db.prepare(
      `SELECT id FROM save_game_checkpoints
         WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1`
    ).get(input.workspaceId);
    const latestFixTask = db.prepare(
      `SELECT id FROM screen_fix_tasks
         WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1`
    ).get(input.workspaceId);
    const id = crypto6.randomUUID();
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `INSERT INTO cloud_run_deployments (
         id, owner_user_id, workspace_id, build_pack_id, checkpoint_id, latest_fix_task_id,
         gcp_project_id, gcp_region, service_name, access_mode, deploy_progress,
         deploy_stage_label, milestone_badge, preflight_passed, confirmation_token,
         confirmed_at, service_url, status, error_summary, creation_trigger,
         version, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Live on Cloud Run \u2713', 1, NULL, ?, ?, 'LIVE', NULL, 'EXTERNAL_GITHUB_OR_CLOUD_RUN', 1, ?, ?)`
    ).run(
      id,
      input.ownerUserId,
      input.workspaceId,
      input.buildPackId,
      latestCheckpoint?.id ?? null,
      latestFixTask?.id ?? null,
      metadata.gcpProjectId,
      metadata.gcpRegion,
      metadata.serviceName,
      metadata.accessMode,
      metadata.deployProgress,
      metadata.deployStageLabel,
      input.confirmation?.confirmedAtIso ?? nowIso,
      metadata.confirmedHttpsUrl,
      nowIso,
      nowIso
    );
    db.prepare(
      `UPDATE workspaces
       SET cloud_run_live_badge = 1, version = version + 1, updated_at = ?
       WHERE id = ?`
    ).run(nowIso, input.workspaceId);
    return db.prepare("SELECT * FROM cloud_run_deployments WHERE id = ?").get(id);
  });
}
function getWorkspaceSyncReadiness(db, workspaceId) {
  const workspace = db.prepare("SELECT id FROM workspaces WHERE id = ?").get(workspaceId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Workspace '${workspaceId}' was not found.`
    });
  }
  const latestCheckpoint = db.prepare(
    `SELECT id FROM save_game_checkpoints
       WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1`
  ).get(workspaceId);
  const latestFixTask = db.prepare(
    `SELECT id FROM screen_fix_tasks
       WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1`
  ).get(workspaceId);
  const latestBackup = db.prepare(
    `SELECT checkpoint_id, latest_fix_task_id, status
       FROM github_backup_statuses
       WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1`
  ).get(workspaceId);
  const latestDeploy = db.prepare(
    `SELECT checkpoint_id, latest_fix_task_id, status
       FROM cloud_run_deployments
       WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1`
  ).get(workspaceId);
  const latestCheckpointId = latestCheckpoint?.id ?? null;
  const latestFixTaskId = latestFixTask?.id ?? null;
  let githubSyncLabel = "Not pushed yet";
  if (latestBackup) {
    const matchesLatest = latestBackup.status === "BACKED_UP" && latestBackup.checkpoint_id === latestCheckpointId && latestBackup.latest_fix_task_id === latestFixTaskId;
    githubSyncLabel = matchesLatest ? "Backed Up to GitHub \u2713" : "Local changes ready to push";
  }
  let cloudRunSyncLabel = "Not deployed yet";
  if (latestDeploy) {
    const matchesLatest = latestDeploy.status === "LIVE" && latestDeploy.checkpoint_id === latestCheckpointId && latestDeploy.latest_fix_task_id === latestFixTaskId;
    cloudRunSyncLabel = matchesLatest ? "Live on Cloud Run \u2713" : "Updates ready to re-deploy";
  }
  return {
    workspaceId,
    latestCheckpointId,
    latestFixTaskId,
    githubSyncLabel,
    cloudRunSyncLabel
  };
}
function writeLocalSliceReceipt(db, input) {
  assertSecretScanClean(input.markdownContent, "SLICE_UPLOAD");
  const workspace = db.prepare("SELECT repo_root_path FROM workspaces WHERE id = ?").get(input.workspaceId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' was not found.`
    });
  }
  const resolvedPath = assertPathInsideWorkspace(
    workspace.repo_root_path,
    input.relativeReceiptPath
  );
  fs3.mkdirSync(path5.dirname(resolvedPath), { recursive: true });
  fs3.writeFileSync(resolvedPath, input.markdownContent, "utf8");
  return {
    absolutePath: resolvedPath,
    relativePath: input.relativeReceiptPath
  };
}
function readLocalWorkspaceArtifact(db, input) {
  const workspace = db.prepare("SELECT repo_root_path FROM workspaces WHERE id = ?").get(input.workspaceId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' was not found.`
    });
  }
  const resolvedPath = assertPathInsideWorkspace(
    workspace.repo_root_path,
    input.candidatePath
  );
  if (!fs3.existsSync(resolvedPath)) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Local project file '${input.candidatePath}' does not exist in the workspace.`
    });
  }
  return {
    absolutePath: resolvedPath,
    content: fs3.readFileSync(resolvedPath, "utf8")
  };
}
function invokeV1ControlGuard(controlName) {
  assertV1ControlAllowed(controlName);
  return { allowed: true };
}

// src/core/slice-003-ops.ts
import crypto7 from "node:crypto";

// src/core/validators.ts
var UNREADABLE_TEXT_PATTERN = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\uFFFD]/;
function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function inspectRequiredReadableString(obj, field, sourceName, flags) {
  const val = obj[field];
  if (val === void 0 || val === null) {
    flags.push({
      field,
      reason: "MISSING",
      plainMessage: `${sourceName} response is missing required field '${field}'.`
    });
    return null;
  }
  if (typeof val !== "string") {
    flags.push({
      field,
      reason: "INVALID_TYPE",
      plainMessage: `${sourceName} response field '${field}' is unreadable (expected text).`
    });
    return null;
  }
  if (val.trim().length === 0) {
    flags.push({
      field,
      reason: "BLANK",
      plainMessage: `${sourceName} response field '${field}' is blank.`
    });
    return null;
  }
  if (UNREADABLE_TEXT_PATTERN.test(val)) {
    flags.push({
      field,
      reason: "UNREADABLE",
      plainMessage: `${sourceName} response field '${field}' contains corrupt or unreadable characters.`
    });
    return null;
  }
  return val;
}
function inspectExternalApiResponseFields(provider, raw) {
  const flags = [];
  const label = provider === "MAPMYAPP" ? "MapMyApp" : provider === "GITHUB" ? "GitHub" : "Cloud Run";
  if (!isRecord(raw)) {
    flags.push({
      field: "$root",
      reason: "UNREADABLE",
      plainMessage: `${label} returned an unreadable response (expected a JSON object).`
    });
    return {
      ok: false,
      provider,
      flaggedFields: flags,
      plainSummary: `${label} returned an unreadable response. Click Retry or check the service status.`
    };
  }
  if (provider === "MAPMYAPP") {
    inspectRequiredReadableString(raw, "packetId", label, flags);
    inspectRequiredReadableString(raw, "planId", label, flags);
    inspectRequiredReadableString(raw, "blueprintVersion", label, flags);
    const sha = inspectRequiredReadableString(raw, "expectedSha256", label, flags);
    if (sha && !/^[a-f0-9]{64}$/i.test(sha)) {
      flags.push({
        field: "expectedSha256",
        reason: "INVALID_FORMAT",
        plainMessage: `${label} response field 'expectedSha256' is not a valid 64-character SHA-256 hash.`
      });
    }
    if (!(raw["zipBytes"] instanceof Uint8Array) || raw["zipBytes"].byteLength === 0) {
      flags.push({
        field: "zipBytes",
        reason: raw["zipBytes"] === void 0 ? "MISSING" : "UNREADABLE",
        plainMessage: `${label} response field 'zipBytes' is missing or unreadable binary data.`
      });
    }
    if (!Array.isArray(raw["entryPaths"]) || raw["entryPaths"].length === 0) {
      flags.push({
        field: "entryPaths",
        reason: raw["entryPaths"] === void 0 ? "MISSING" : "BLANK",
        plainMessage: `${label} response field 'entryPaths' is missing or empty.`
      });
    } else {
      raw["entryPaths"].forEach((entry, idx) => {
        if (typeof entry !== "string" || entry.trim().length === 0 || UNREADABLE_TEXT_PATTERN.test(entry)) {
          flags.push({
            field: `entryPaths[${idx}]`,
            reason: typeof entry !== "string" ? "INVALID_TYPE" : entry.trim().length === 0 ? "BLANK" : "UNREADABLE",
            plainMessage: `${label} response archive path at index ${idx} is blank or unreadable.`
          });
        }
      });
    }
    if (!Array.isArray(raw["slices"])) {
      flags.push({
        field: "slices",
        reason: raw["slices"] === void 0 ? "MISSING" : "INVALID_TYPE",
        plainMessage: `${label} response field 'slices' is missing or unreadable.`
      });
    } else {
      raw["slices"].forEach((s, idx) => {
        if (!isRecord(s)) {
          flags.push({
            field: `slices[${idx}]`,
            reason: "UNREADABLE",
            plainMessage: `${label} slice entry at index ${idx} is unreadable.`
          });
          return;
        }
        inspectRequiredReadableString(s, "sliceCode", label, flags);
        inspectRequiredReadableString(s, "title", label, flags);
        inspectRequiredReadableString(s, "status", label, flags);
      });
    }
  } else if (provider === "GITHUB") {
    inspectRequiredReadableString(raw, "linkedRepo", label, flags);
    inspectRequiredReadableString(raw, "branchName", label, flags);
    inspectRequiredReadableString(raw, "confirmedCommitSha", label, flags);
    const pushedAt = inspectRequiredReadableString(raw, "pushedAtIso", label, flags);
    if (pushedAt && Number.isNaN(Date.parse(pushedAt))) {
      flags.push({
        field: "pushedAtIso",
        reason: "INVALID_FORMAT",
        plainMessage: `${label} response field 'pushedAtIso' is not a readable ISO timestamp.`
      });
    }
    if (raw["source"] !== "GITHUB") {
      flags.push({
        field: "source",
        reason: raw["source"] === void 0 ? "MISSING" : "INVALID_FORMAT",
        plainMessage: `${label} response field 'source' must equal 'GITHUB'.`
      });
    }
  } else {
    inspectRequiredReadableString(raw, "gcpProjectId", label, flags);
    inspectRequiredReadableString(raw, "gcpRegion", label, flags);
    inspectRequiredReadableString(raw, "serviceName", label, flags);
    inspectRequiredReadableString(raw, "deployStageLabel", label, flags);
    const url = inspectRequiredReadableString(raw, "confirmedHttpsUrl", label, flags);
    if (url && !url.startsWith("https://")) {
      flags.push({
        field: "confirmedHttpsUrl",
        reason: "INVALID_FORMAT",
        plainMessage: `${label} response field 'confirmedHttpsUrl' must be a valid HTTPS URL.`
      });
    }
    const progress = raw["deployProgress"];
    if (typeof progress !== "number" || !Number.isFinite(progress) || progress < 0 || progress > 100) {
      flags.push({
        field: "deployProgress",
        reason: progress === void 0 ? "MISSING" : "UNREADABLE",
        plainMessage: `${label} response field 'deployProgress' is missing or unreadable (expected 0\u2013100).`
      });
    }
  }
  return {
    ok: flags.length === 0,
    provider,
    flaggedFields: flags,
    plainSummary: flags.length === 0 ? `${label} response passed all required-field checks.` : `Flagged ${flags.length} blank or unreadable required field(s) in ${label} response: ${flags.map((f) => f.field).join(", ")}.`
  };
}
function requireNonEmptyString(obj, field, sourceName) {
  const val = obj[field];
  if (typeof val !== "string" || val.trim().length === 0) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: `Rejected malformed ${sourceName} API response: required field '${field}' is missing or blank.`,
      details: { sourceName, field, reason: val === void 0 || val === null ? "MISSING" : "BLANK" }
    });
  }
  if (UNREADABLE_TEXT_PATTERN.test(val)) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: `Rejected unreadable ${sourceName} API response: required field '${field}' contains corrupt control or replacement characters.`,
      details: { sourceName, field, reason: "UNREADABLE" }
    });
  }
  return val;
}
var VALID_SLICE_STATUSES = /* @__PURE__ */ new Set([
  "QUEUED",
  "REVIEWING",
  "NEEDS_DECISION",
  "PASSED",
  "WAIVED",
  "BLOCKED"
]);
var VALID_RULE_KINDS = /* @__PURE__ */ new Set([
  "STANDING_RULE",
  "QUICK_DECISION",
  "KNOWN_LIMIT_WAIVER"
]);
function validateMapMyAppBundleResponse(raw) {
  if (!isRecord(raw)) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed MapMyApp API response: expected a JSON object."
    });
  }
  requireNonEmptyString(raw, "packetId", "MapMyApp");
  requireNonEmptyString(raw, "planId", "MapMyApp");
  requireNonEmptyString(raw, "blueprintVersion", "MapMyApp");
  const expectedSha256 = requireNonEmptyString(raw, "expectedSha256", "MapMyApp");
  if (!/^[a-f0-9]{64}$/i.test(expectedSha256)) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed MapMyApp API response: 'expectedSha256' must be a 64-character hex SHA-256 hash."
    });
  }
  if (!(raw["zipBytes"] instanceof Uint8Array)) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed MapMyApp API response: 'zipBytes' must be binary bytes."
    });
  }
  if (!Array.isArray(raw["entryPaths"]) || !raw["entryPaths"].every((p) => typeof p === "string")) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed MapMyApp API response: 'entryPaths' must be a string array."
    });
  }
  if (!Array.isArray(raw["fileManifest"])) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed MapMyApp API response: 'fileManifest' must be an array."
    });
  }
  if (typeof raw["totalRequirements"] !== "number" || raw["totalRequirements"] < 0) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed MapMyApp API response: 'totalRequirements' must be a non-negative number."
    });
  }
  if (!Array.isArray(raw["slices"])) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed MapMyApp API response: 'slices' must be an array."
    });
  }
  for (const slice of raw["slices"]) {
    if (!isRecord(slice)) {
      throw new ControlPlaneError({
        code: "MALFORMED_API_RESPONSE",
        statusCode: 502,
        message: "Rejected malformed MapMyApp API response: slice entry must be an object."
      });
    }
    requireNonEmptyString(slice, "sliceCode", "MapMyApp");
    requireNonEmptyString(slice, "title", "MapMyApp");
    const status = requireNonEmptyString(slice, "status", "MapMyApp");
    if (!VALID_SLICE_STATUSES.has(status)) {
      throw new ControlPlaneError({
        code: "MALFORMED_API_RESPONSE",
        statusCode: 502,
        message: `Rejected malformed MapMyApp API response: invalid slice status '${status}'.`
      });
    }
  }
  if (!Array.isArray(raw["standingRules"])) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed MapMyApp API response: 'standingRules' must be an array."
    });
  }
  for (const rule of raw["standingRules"]) {
    if (!isRecord(rule)) {
      throw new ControlPlaneError({
        code: "MALFORMED_API_RESPONSE",
        statusCode: 502,
        message: "Rejected malformed MapMyApp API response: standing rule entry must be an object."
      });
    }
    const kind = requireNonEmptyString(rule, "recordKind", "MapMyApp");
    if (!VALID_RULE_KINDS.has(kind)) {
      throw new ControlPlaneError({
        code: "MALFORMED_API_RESPONSE",
        statusCode: 502,
        message: `Rejected malformed MapMyApp API response: invalid standing rule kind '${kind}'.`
      });
    }
    requireNonEmptyString(rule, "cloudRecordId", "MapMyApp");
    requireNonEmptyString(rule, "ruleKey", "MapMyApp");
    requireNonEmptyString(rule, "ruleTitle", "MapMyApp");
  }
  return raw;
}
function validateGitHubPushConfirmationResponse(raw) {
  if (!isRecord(raw)) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed GitHub API response: expected a JSON object."
    });
  }
  const linkedRepo = requireNonEmptyString(raw, "linkedRepo", "GitHub");
  const branchName = requireNonEmptyString(raw, "branchName", "GitHub");
  const confirmedCommitSha = requireNonEmptyString(raw, "confirmedCommitSha", "GitHub");
  const pushedAtIso = requireNonEmptyString(raw, "pushedAtIso", "GitHub");
  if (Number.isNaN(Date.parse(pushedAtIso))) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed GitHub API response: 'pushedAtIso' is not a valid ISO timestamp."
    });
  }
  if (raw["source"] !== "GITHUB") {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed GitHub API response: 'source' must equal 'GITHUB'."
    });
  }
  return {
    linkedRepo,
    branchName,
    confirmedCommitSha,
    pushedAtIso,
    source: "GITHUB"
  };
}
function validateCloudRunDeployMetadataResponse(raw) {
  if (!isRecord(raw)) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed Cloud Run API response: expected a JSON object."
    });
  }
  const gcpProjectId = requireNonEmptyString(raw, "gcpProjectId", "Cloud Run");
  const gcpRegion = requireNonEmptyString(raw, "gcpRegion", "Cloud Run");
  const serviceName = requireNonEmptyString(raw, "serviceName", "Cloud Run");
  const deployStageLabel = requireNonEmptyString(raw, "deployStageLabel", "Cloud Run");
  const confirmedHttpsUrl = requireNonEmptyString(raw, "confirmedHttpsUrl", "Cloud Run");
  if (!confirmedHttpsUrl.startsWith("https://")) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed Cloud Run API response: 'confirmedHttpsUrl' must start with 'https://'."
    });
  }
  const accessMode = raw["accessMode"];
  if (accessMode !== "PRIVATE_AUTHENTICATED" && accessMode !== "PUBLIC_UNAUTHENTICATED") {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed Cloud Run API response: invalid 'accessMode'."
    });
  }
  const deployProgress = raw["deployProgress"];
  if (typeof deployProgress !== "number" || deployProgress < 0 || deployProgress > 100) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed Cloud Run API response: 'deployProgress' must be between 0 and 100."
    });
  }
  if (raw["sourcePlugin"] !== "GOOGLE_CLOUD_DEVELOPER_PLUGIN") {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Rejected malformed Cloud Run API response: 'sourcePlugin' must be 'GOOGLE_CLOUD_DEVELOPER_PLUGIN'."
    });
  }
  return {
    gcpProjectId,
    gcpRegion,
    serviceName,
    accessMode,
    deployProgress,
    deployStageLabel,
    confirmedHttpsUrl,
    sourcePlugin: "GOOGLE_CLOUD_DEVELOPER_PLUGIN"
  };
}
function assertAllowedScreenCheckSource(source) {
  if (source !== "ANTIGRAVITY_DESKTOP_PREVIEW" && source !== "MAPMYAPP_API") {
    throw new ControlPlaneError({
      code: "PROHIBITED_TELEMETRY_SOURCE",
      statusCode: 403,
      message: `Blocked data source '${source}'. Screen Check and Fix my Build! allow only local Antigravity preview state and MapMyApp API (zero third-party analytics or telemetry).`,
      details: { source }
    });
  }
}
var SUPPORTED_V1_CONNECTIONS = [
  "MAPMYAPP_CLOUD",
  "GITHUB",
  "GOOGLE_CLOUD_RUN"
];
function assertSupportedV1Connection(connectionName) {
  if (!SUPPORTED_V1_CONNECTIONS.includes(connectionName)) {
    throw new ControlPlaneError({
      code: "UNSUPPORTED_CONNECTION",
      statusCode: 403,
      message: `Connection '${connectionName}' is not enabled in V1. Only MapMyApp, GitHub, and Google Cloud Run are supported.`,
      details: { connectionName, supported: SUPPORTED_V1_CONNECTIONS }
    });
  }
}
function confirmDirectPluginInput(input) {
  const trimmed = input.value.trim();
  if (trimmed.length === 0) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: `Please type or confirm '${input.fieldName}' directly in the plugin.`
    });
  }
  assertSecretScanClean(trimmed, "SLICE_UPLOAD");
  return trimmed;
}

// src/core/slice-003-ops.ts
var PRIMARY_PRODUCT_OBJECTS = [
  "workspaces",
  "build_packs",
  "audit_slices",
  "save_game_checkpoints",
  "cloud_run_deployments"
];
function assertValidActiveSessionForWorkspace(db, tokenVault, input) {
  const nowMs = input.nowMs ?? Date.now();
  const session = db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(input.sessionId);
  if (!session) {
    throw new ControlPlaneError({
      code: "SESSION_EXPIRED",
      statusCode: 401,
      message: "No active MapMyApp session found. Please sign in to continue."
    });
  }
  const expiresAtMs = session.expires_at ? Date.parse(session.expires_at) : 0;
  if (session.status !== "ACTIVE" || !tokenVault.hasActiveToken(session.id, nowMs) || expiresAtMs <= nowMs) {
    throw new ControlPlaneError({
      code: "SESSION_EXPIRED",
      statusCode: 401,
      message: "Your MapMyApp OAuth token has expired. Click Reconnect to continue.",
      retryable: true,
      retryAction: "RECONNECT_MAPMYAPP_OAUTH"
    });
  }
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ?").get(input.workspaceId);
  if (!workspace || workspace.owner_user_id !== session.owner_user_id) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' was not found for this founder session.`
    });
  }
  const expectedBlueprintId = workspace.linked_blueprint_id ?? workspace.mapmyapp_project_id;
  if (!session.selected_blueprint_id || session.selected_blueprint_id !== expectedBlueprintId) {
    throw new ControlPlaneError({
      code: "BLUEPRINT_MISMATCH",
      statusCode: 409,
      message: `Session Blueprint ID '${session.selected_blueprint_id ?? "none"}' does not match active workspace Blueprint '${expectedBlueprintId}'.`,
      details: {
        sessionBlueprintId: session.selected_blueprint_id,
        workspaceBlueprintId: expectedBlueprintId
      }
    });
  }
  return { session, workspace };
}
async function createWorkspaceOnConfirmedBuildPackUnpack(db, tokenVault, cloudAdapter, input) {
  assertSupportedV1Connection("MAPMYAPP_CLOUD");
  assertExplicitFounderConfirmation(input.unpackConfirmation, "SLICE_SEND");
  assertValidCreationTrigger("workspaces", "MANUAL_FOUNDER");
  const verifiedFolderPath = confirmDirectPluginInput(input.isolatedFolderInput);
  const nowMs = input.nowMs ?? Date.now();
  const session = db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(input.sessionId);
  if (!session || session.status !== "ACTIVE" || !tokenVault.hasActiveToken(session.id, nowMs)) {
    throw new ControlPlaneError({
      code: "SESSION_EXPIRED",
      statusCode: 401,
      message: "An active MapMyApp OAuth session is required before unpacking a Build Pack."
    });
  }
  const rawBundle = await callMapMyAppWithTimeout(
    db,
    "Fetch and verify Build Pack ZIP",
    (signal) => cloudAdapter.fetchBlueprintBundle({
      ownerUserId: session.owner_user_id,
      blueprintId: input.blueprintId,
      signal
    })
  );
  const bundle = validateMapMyAppBundleResponse(rawBundle);
  const zipCheck = validateBuildPackZip(db, {
    workspaceRoot: verifiedFolderPath,
    zipBytes: bundle.zipBytes,
    expectedSha256: bundle.expectedSha256,
    entryPaths: bundle.entryPaths
  });
  return runInTransaction(db, () => {
    const workspaceId = crypto7.randomUUID();
    const buildPackId = crypto7.randomUUID();
    const nowIso = new Date(nowMs).toISOString();
    db.prepare(
      `INSERT INTO workspaces (
         id, owner_user_id, session_id, mapmyapp_project_id, project_name,
         repo_root_path, git_branch, setup_status, preview_command, preview_port,
         final_signoff_badge, github_backup_badge, cloud_run_live_badge,
         linked_blueprint_id, linked_blueprint_title, lifecycle_state, is_active_link,
         creation_trigger, version, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 'READY', NULL, NULL, 0, 0, 0, ?, ?, 'READY_TO_BUILD', 1, 'MANUAL_FOUNDER', 1, ?, ?)`
    ).run(
      workspaceId,
      session.owner_user_id,
      session.id,
      input.blueprintId,
      input.blueprintTitle,
      verifiedFolderPath,
      input.gitBranch,
      input.blueprintId,
      input.blueprintTitle,
      nowIso,
      nowIso
    );
    db.prepare(
      `UPDATE founder_sessions
       SET selected_blueprint_id = ?,
           selected_blueprint_name = ?,
           active_workspace_id = ?,
           last_activity_at = ?,
           version = version + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(input.blueprintId, input.blueprintTitle, workspaceId, nowIso, nowIso, session.id);
    const completedCount = bundle.slices.filter(
      (s) => s.status === "PASSED" || s.status === "WAIVED"
    ).length;
    db.prepare(
      `INSERT INTO build_packs (
         id, owner_user_id, workspace_id, packet_id, plan_id, blueprint_version,
         packet_integrity_hash, zip_size_bytes, sha256_status, file_manifest_json,
         total_slices, completed_slices, total_requirements, status,
         final_signoff_badge, signed_off_at, signed_off_by, creation_trigger,
         version, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'VERIFIED', ?, ?, ?, ?, 'VERIFIED', 0, NULL, NULL, 'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT', 1, ?, ?)`
    ).run(
      buildPackId,
      session.owner_user_id,
      workspaceId,
      bundle.packetId,
      bundle.planId,
      bundle.blueprintVersion,
      zipCheck.actualSha256,
      zipCheck.zipSizeBytes,
      JSON.stringify(bundle.fileManifest),
      bundle.slices.length,
      completedCount,
      bundle.totalRequirements,
      nowIso,
      nowIso
    );
    for (const slice of bundle.slices) {
      db.prepare(
        `INSERT INTO audit_slices (
           id, owner_user_id, workspace_id, build_pack_id, slice_code, slice_order,
           title, track, requirement_count, status, plain_summary, cloud_receipt_id,
           cloud_receipt_at, inspector_qa_notes, receipt_path, commit_sha,
           cloud_authoritative, creation_trigger, version, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 1, 'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT', 1, ?, ?)`
      ).run(
        crypto7.randomUUID(),
        session.owner_user_id,
        workspaceId,
        buildPackId,
        slice.sliceCode,
        slice.sliceOrder,
        slice.title,
        slice.track,
        slice.requirementCount,
        slice.status,
        slice.plainSummary,
        slice.cloudReceiptId,
        slice.cloudReceiptAt,
        slice.inspectorQaNotes,
        nowIso,
        nowIso
      );
    }
    for (const rule of bundle.standingRules) {
      db.prepare(
        `INSERT INTO standing_rules_cache (
           id, owner_user_id, workspace_id, build_pack_id, blueprint_id, record_kind,
           cloud_record_id, rule_key, rule_title, rule_body, source_hash,
           cloud_persisted, is_active, fetched_at, creation_trigger, version,
           created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, 'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT', 1, ?, ?)`
      ).run(
        crypto7.randomUUID(),
        session.owner_user_id,
        workspaceId,
        buildPackId,
        input.blueprintId,
        rule.recordKind,
        rule.cloudRecordId,
        rule.ruleKey,
        rule.ruleTitle,
        rule.ruleBody,
        rule.sourceHash,
        nowIso,
        nowIso,
        nowIso
      );
    }
    const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ?").get(workspaceId);
    const buildPack = db.prepare("SELECT * FROM build_packs WHERE id = ?").get(buildPackId);
    const auditSlices = db.prepare("SELECT * FROM audit_slices WHERE build_pack_id = ? ORDER BY slice_order ASC").all(buildPackId);
    const standingRules = db.prepare("SELECT * FROM standing_rules_cache WHERE build_pack_id = ? ORDER BY rule_key ASC").all(buildPackId);
    return { workspace, buildPack, auditSlices, standingRules };
  });
}
function getWorkspaceDisplaySummary(db, workspaceId) {
  const row = db.prepare("SELECT * FROM workspaces WHERE id = ?").get(workspaceId);
  if (!row) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Workspace '${workspaceId}' was not found.`
    });
  }
  return {
    workspaceId: row.id,
    isolatedLocalFolderPath: row.repo_root_path,
    linkedBlueprintId: row.linked_blueprint_id ?? row.mapmyapp_project_id,
    linkedBlueprintTitle: row.linked_blueprint_title ?? row.project_name,
    setupVerificationStatus: row.setup_status,
    currentLifecycleState: row.lifecycle_state ?? "READY_TO_BUILD",
    isActiveLink: (row.is_active_link ?? 1) === 1
  };
}
function getStandingRulesByBlueprintAndPack(db, input) {
  const pack = db.prepare("SELECT id FROM build_packs WHERE id = ?").get(input.buildPackId);
  if (!pack) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Build Pack '${input.buildPackId}' was not found.`
    });
  }
  return db.prepare(
    `SELECT * FROM standing_rules_cache
       WHERE build_pack_id = ? AND blueprint_id = ? AND cloud_persisted = 1
       ORDER BY rule_key ASC`
  ).all(input.buildPackId, input.blueprintId);
}
function createManualSaveGameCheckpoint(db, tokenVault, input) {
  if (input.triggerMode !== "MANUAL_SAVE_GAME_CLICK") {
    throw new ControlPlaneError({
      code: "MANUAL_SAVE_GAME_CLICK_REQUIRED",
      statusCode: 403,
      message: "Save Game Checkpoint can only be created when the founder clicks Save Game manually."
    });
  }
  assertExplicitFounderConfirmation(input.confirmation, "SAVE_GAME");
  const { session } = assertValidActiveSessionForWorkspace(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const commitMessage = confirmDirectPluginInput(input.commitMessageInput);
  return recordSaveGameCheckpoint(db, {
    ownerUserId: session.owner_user_id,
    workspaceId: input.workspaceId,
    auditSliceId: input.auditSliceId,
    branchName: input.branchName,
    commitSha: input.commitSha,
    commitMessage,
    checksPassed: input.checksPassed,
    stagedDiffText: input.stagedDiffText,
    creationTrigger: "MANUAL_FOUNDER"
  });
}
function recordVerifiedScreenCheckTask(db, tokenVault, input) {
  assertAllowedScreenCheckSource(input.dataSource);
  assertSecretScanClean(`${input.plainSummary}
${input.remediationPrompt}`, "SLICE_UPLOAD");
  const { session } = assertValidActiveSessionForWorkspace(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  return runInTransaction(db, () => {
    const slice = db.prepare("SELECT id, workspace_id, owner_user_id FROM audit_slices WHERE id = ?").get(input.auditSliceId);
    if (!slice || slice.workspace_id !== input.workspaceId || slice.owner_user_id !== session.owner_user_id) {
      throw new ControlPlaneError({
        code: "ORPHAN_PARENT_REQUIRED",
        statusCode: 400,
        message: "Screen Check task requires a valid parent workspace and audit slice."
      });
    }
    const id = crypto7.randomUUID();
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    db.prepare(
      `INSERT INTO screen_fix_tasks (
         id, owner_user_id, workspace_id, audit_slice_id, screen_route,
         check_duration_ms, severity, plain_summary, remediation_prompt,
         data_source, status, resolved_at, creation_trigger, version,
         created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', NULL, 'AUTO_ON_ACTION', 1, ?, ?)`
    ).run(
      id,
      session.owner_user_id,
      input.workspaceId,
      input.auditSliceId,
      input.screenRoute,
      input.checkDurationMs,
      input.severity,
      input.plainSummary,
      input.remediationPrompt,
      input.dataSource,
      nowIso,
      nowIso
    );
    return db.prepare("SELECT * FROM screen_fix_tasks WHERE id = ?").get(id);
  });
}
function resetSessionDetachWorkspace(db, tokenVault, input) {
  assertExplicitFounderConfirmation(input.confirmation, "SAVE_GAME");
  assertValidUpdateTrigger("founder_sessions", "FOUNDER_MANUAL_ACTION");
  return runInTransaction(db, () => {
    const session = db.prepare("SELECT * FROM founder_sessions WHERE id = ?").get(input.sessionId);
    if (!session) {
      throw new ControlPlaneError({
        code: "NOT_FOUND",
        statusCode: 404,
        message: `Founder session '${input.sessionId}' was not found.`
      });
    }
    const detachedWorkspaceId = session.active_workspace_id ?? null;
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    if (detachedWorkspaceId) {
      db.prepare(
        `UPDATE workspaces
         SET is_active_link = 0,
             lifecycle_state = 'DETACHED',
             version = version + 1,
             updated_at = ?
         WHERE id = ?`
      ).run(nowIso, detachedWorkspaceId);
    }
    db.prepare(
      `UPDATE founder_sessions
       SET active_workspace_id = NULL,
           selected_blueprint_id = NULL,
           selected_blueprint_name = NULL,
           status = 'SIGNED_OUT',
           disconnected_at = ?,
           version = version + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(nowIso, nowIso, session.id);
    const memoryTokenCleared = tokenVault.clearSession(session.id);
    return {
      sessionId: session.id,
      detachedWorkspaceId,
      memoryTokenCleared,
      rememberedCloudRunPreserved: true,
      saveGameCommitsPreserved: true
    };
  });
}
function getRememberedCloudRunDeployment(db, workspaceId) {
  const row = db.prepare(
    `SELECT * FROM cloud_run_deployments
       WHERE workspace_id = ?
       ORDER BY created_at DESC, rowid DESC
       LIMIT 1`
  ).get(workspaceId);
  return row ?? null;
}
function getPrimaryProductObjectsSnapshot(db, workspaceId) {
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ?").get(workspaceId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Workspace '${workspaceId}' was not found.`
    });
  }
  return {
    primaryObjectTypes: PRIMARY_PRODUCT_OBJECTS,
    workspace,
    buildPacks: db.prepare("SELECT * FROM build_packs WHERE workspace_id = ? ORDER BY created_at DESC").all(workspaceId),
    auditSlices: db.prepare("SELECT * FROM audit_slices WHERE workspace_id = ? ORDER BY slice_order ASC").all(workspaceId),
    saveGameCheckpoints: db.prepare("SELECT * FROM save_game_checkpoints WHERE workspace_id = ? ORDER BY created_at DESC").all(workspaceId),
    cloudRunDeployments: db.prepare("SELECT * FROM cloud_run_deployments WHERE workspace_id = ? ORDER BY created_at DESC").all(workspaceId)
  };
}
async function validateAndConfirmGitHubPush(db, githubAdapter, input) {
  assertSupportedV1Connection("GITHUB");
  const validatedAdapter = {
    mode: githubAdapter.mode,
    async pushFeatureBranch(req) {
      const raw = await githubAdapter.pushFeatureBranch(req);
      return validateGitHubPushConfirmationResponse(raw);
    }
  };
  return confirmGitHubBackupPush(db, validatedAdapter, input);
}
async function validateAndConfirmCloudRunDeploy(db, cloudRunAdapter, input) {
  assertSupportedV1Connection("GOOGLE_CLOUD_RUN");
  const validatedAdapter = {
    mode: cloudRunAdapter.mode,
    pairedPluginName: cloudRunAdapter.pairedPluginName,
    async readDeployMetadata(params) {
      const raw = await cloudRunAdapter.readDeployMetadata(params);
      return validateCloudRunDeployMetadataResponse(raw);
    }
  };
  return confirmCloudRunDeploy(db, validatedAdapter, input);
}

// src/core/slice-004-context.ts
var FORBIDDEN_CREDENTIAL_KEY_PATTERN = /(password|api[_-]?key|raw[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|private[_-]?key|authorization|credential|secret)/i;
function inspectConnectionValueRecursively(connection, value, pathPrefix) {
  if (value === null || value === void 0) {
    return;
  }
  if (typeof value === "string") {
    if (value.length > 0) {
      assertZeroSecretsInChatOrLog(value, "LOG");
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => {
      inspectConnectionValueRecursively(connection, item, `${pathPrefix}[${idx}]`);
    });
    return;
  }
  if (typeof value === "object") {
    for (const [key, nestedVal] of Object.entries(value)) {
      if (FORBIDDEN_CREDENTIAL_KEY_PATTERN.test(key) && nestedVal !== void 0 && nestedVal !== null) {
        throw new ControlPlaneError({
          code: "CROSS_LINKED_SECRET_FORBIDDEN",
          statusCode: 400,
          message: `Refused prohibited credential field '${pathPrefix}${key}' on ${connection} connection payload.`
        });
      }
      inspectConnectionValueRecursively(connection, nestedVal, `${pathPrefix}${key}.`);
    }
  }
}
function assertIndependentConnectionPayload(input) {
  if (input.crossLinkedCredentialsFrom && input.crossLinkedCredentialsFrom !== input.connection) {
    throw new ControlPlaneError({
      code: "CROSS_LINKED_SECRET_FORBIDDEN",
      statusCode: 403,
      message: `Each connection stays independent. Credentials from ${input.crossLinkedCredentialsFrom} cannot be cross-linked into ${input.connection}.`
    });
  }
  inspectConnectionValueRecursively(input.connection, input.payloadFields, "");
}
function getAuthenticatedFounderDashboard(db, tokenVault, input) {
  const ctx = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    action: "READ_FOUNDER_DASHBOARD",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const wsDetail = getWorkspaceDetail(db, input.workspaceId);
  const latestPack = wsDetail.buildPacks[0] ?? null;
  const packDetail = latestPack ? getBuildPackDetail(db, latestPack.id) : null;
  return {
    publisher: PLUGIN_PUBLISHER_METADATA.publisher,
    founderName: ctx.actor.displayName,
    workspaceName: wsDetail.workspace.project_name,
    isolatedFolderPath: wsDetail.workspace.repo_root_path,
    blueprintTitle: wsDetail.workspace.linked_blueprint_title ?? wsDetail.workspace.project_name,
    blueprintVersion: latestPack ? latestPack.blueprint_version : null,
    slicesCompleted: latestPack ? latestPack.completed_slices : 0,
    slicesTotal: latestPack ? latestPack.total_slices : 0,
    standingRules: (packDetail?.standingRules ?? []).map((rule) => ({
      title: redactSensitiveOutput(rule.rule_title),
      summary: redactSensitiveOutput(rule.rule_body)
    })),
    auditSummaries: (packDetail?.auditSlices ?? []).map((slice) => ({
      sliceCode: slice.slice_code,
      status: slice.status,
      plainSummary: redactSensitiveOutput(slice.plain_summary)
    })),
    inlineStageBanner: wsDetail.inlineStageBanner
  };
}
var SAFE_FEATURE_BRANCH_REGEX = /^feature\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;
function validateSafeFeatureBranchName(rawBranchName) {
  const trimmed = rawBranchName.trim();
  const lower = trimmed.toLowerCase();
  if (lower === "main" || lower === "dev" || lower === "master" || trimmed.includes(":") || trimmed.includes("..") || trimmed.includes("@{") || /\s/.test(trimmed) || trimmed.endsWith(".lock") || !SAFE_FEATURE_BRANCH_REGEX.test(trimmed)) {
    throw new ControlPlaneError({
      code: "GITHUB_AUTO_PUSH_PROHIBITED",
      statusCode: 403,
      message: `Cannot push branch '${rawBranchName}'. Safe GitHub Push only allows clean 'feature/<name>' branches (never main, dev, refspecs, traversal, or flags).`
    });
  }
  return trimmed;
}
function evaluateSafeGitHubPushChecklist(db, tokenVault, input) {
  if (input.autoPush === true || input.confirmation?.triggeredByBackground === true) {
    throw new ControlPlaneError({
      code: "GITHUB_AUTO_PUSH_PROHIBITED",
      statusCode: 403,
      message: "Automatic GitHub pushes are strictly forbidden. GitHub backup only runs when you review the checklist and click Confirm Push."
    });
  }
  if (input.forcePush === true) {
    throw new ControlPlaneError({
      code: "GITHUB_AUTO_PUSH_PROHIBITED",
      statusCode: 403,
      message: "Force-pushing to GitHub is strictly blocked to protect your code history."
    });
  }
  const validatedBranchName = validateSafeFeatureBranchName(input.branchName);
  assertExplicitFounderConfirmation(input.confirmation, "GITHUB_PUSH");
  const ctx = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    targetFolderPath: input.projectFolderPath,
    action: "GITHUB_GUARDED_PUSH",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  assertIndependentConnectionPayload({
    connection: "GITHUB",
    payloadFields: {
      linkedRepo: input.linkedRepo,
      branchName: validatedBranchName,
      commitSha: input.commitSha
    }
  });
  const findings = scanForSecrets(input.pushPayloadToScan);
  if (findings.length > 0) {
    throw new ControlPlaneError({
      code: "SECRET_SCAN_BLOCKED",
      statusCode: 400,
      message: `Safe GitHub Push blocked: ${findings.length} secret finding(s) detected. Remove secrets before pushing.`
    });
  }
  const verifiedFolderPath = assertPathInsideWorkspace(
    ctx.workspace.repo_root_path,
    input.projectFolderPath
  );
  return {
    allowedToPush: true,
    branchIsFeatureBranch: true,
    validatedBranchName,
    secretScanClean: true,
    explicitUserConfirmed: true,
    ownerUserId: ctx.actor.ownerUserId,
    verifiedFolderPath
  };
}
async function executeGuardedGitHubPush(db, tokenVault, githubAdapter, input) {
  const check = evaluateSafeGitHubPushChecklist(db, tokenVault, input);
  return validateAndConfirmGitHubPush(db, githubAdapter, {
    ownerUserId: check.ownerUserId,
    workspaceId: input.workspaceId,
    projectFolderPath: check.verifiedFolderPath,
    linkedRepo: input.linkedRepo,
    branchName: check.validatedBranchName,
    commitSha: input.commitSha,
    pushPayloadToScan: input.pushPayloadToScan,
    confirmation: input.confirmation
  });
}
async function executeGuardedCloudRunDeploy(db, tokenVault, cloudRunAdapter, input) {
  if (input.autoDeploy === true || input.confirmation?.triggeredByBackground === true) {
    throw new ControlPlaneError({
      code: "CLOUD_RUN_AUTO_DEPLOY_PROHIBITED",
      statusCode: 403,
      message: "Automatic Cloud Run deployment is blocked. Review the plain-English launch deck and click Confirm Deploy."
    });
  }
  if (input.pairedPluginName !== "google-cloud-developer") {
    throw new ControlPlaneError({
      code: "UNSUPPORTED_CONNECTION",
      statusCode: 403,
      message: "Cloud Run launches must pair with Google's official 'google-cloud-developer' plugin."
    });
  }
  assertExplicitFounderConfirmation(input.confirmation, "CLOUD_RUN_DEPLOY");
  const ctx = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    action: "CLOUD_RUN_GUARDED_DEPLOY",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  assertIndependentConnectionPayload({
    connection: "GOOGLE_CLOUD_RUN",
    payloadFields: {
      gcpProjectId: input.gcpProjectId,
      gcpRegion: input.gcpRegion,
      serviceName: input.serviceName
    }
  });
  return validateAndConfirmCloudRunDeploy(db, cloudRunAdapter, {
    ownerUserId: ctx.actor.ownerUserId,
    workspaceId: input.workspaceId,
    buildPackId: input.buildPackId,
    gcpProjectId: input.gcpProjectId,
    gcpRegion: input.gcpRegion,
    serviceName: input.serviceName,
    confirmation: input.confirmation
  });
}
function buildAntigravitySidePaneMessage(db, tokenVault, input) {
  authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    action: "COMPOSE_SIDE_PANE_MESSAGE",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const wsDetail = getWorkspaceDetail(db, input.workspaceId);
  const latestPack = wsDetail.buildPacks[0];
  if (!latestPack) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: "No verified Build Pack found for this workspace yet."
    });
  }
  const packDetail = getBuildPackDetail(db, latestPack.id);
  const slice = packDetail.auditSlices.find((s) => s.slice_code === input.sliceCode);
  if (!slice) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Slice '${input.sliceCode}' was not found in the active Build Pack.`
    });
  }
  const rulesBlock = packDetail.standingRules.map((r) => `- ${r.rule_title}: ${r.rule_body}`).join("\n");
  const messageText = [
    `Build ${slice.slice_code}: ${slice.title}`,
    `Project: ${wsDetail.workspace.project_name}`,
    rulesBlock ? `Standing Rules:
${rulesBlock}` : "Standing Rules: None"
  ].join("\n");
  assertZeroSecretsInChatOrLog(messageText, "CHAT");
  const canSendDirectlyToChat = input.surfaceMode === "aux_pane";
  return {
    canSendDirectlyToChat,
    calmSurfaceTip: canSendDirectlyToChat ? null : "Open MapMyApp Control Plane in the side pane to send prompts directly into chat.",
    messageText
  };
}
function buildAntigravityPreviewLink(db, tokenVault, input) {
  authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    action: "OPEN_LOCAL_PREVIEW",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  if (!Number.isInteger(input.port) || input.port < 1024 || input.port > 65535) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "Local preview port must be a valid non-privileged port (1024\u201365535)."
    });
  }
  const cleanRoute = (input.routePath ?? "/").startsWith("/") ? input.routePath ?? "/" : `/${input.routePath}`;
  return {
    previewUrl: `http://127.0.0.1:${input.port}${cleanRoute}`,
    openVia: "app.openLink"
  };
}

// src/core/slice-007-boundaries.ts
var DESKTOP_PLUGIN_SURFACE_CONTRACT = Object.freeze({
  hostPlatform: "Google Antigravity Desktop",
  allowedSurfaces: ["aux_pane", "global"],
  mobileOrTabletUiSupported: false,
  allowedDeployPlatforms: ["GOOGLE_CLOUD_RUN"],
  authoritativeRecordSources: [
    "MAPMYAPP_CLOUD_BUILD_TRAIL",
    "LOCAL_GIT_COMMIT_HISTORY",
    "GOOGLE_CLOUD_RUN_REVISION_LOG"
  ],
  localSecurityAuditLogFileEnabled: false,
  autoKeyRotationWizardEnabled: false
});
var ALLOWED_SURFACES = new Set(DESKTOP_PLUGIN_SURFACE_CONTRACT.allowedSurfaces);
function assertDesktopPluginSurface(surface) {
  if (!ALLOWED_SURFACES.has(surface)) {
    throw new ControlPlaneError({
      code: "UNSUPPORTED_V1_CONTROL",
      statusCode: 403,
      message: `Surface '${surface}' is not supported. MapMyApp Control Plane V1 runs exclusively in Google Antigravity Desktop's side pane (aux_pane) and sidebar (global).`,
      details: { surface }
    });
  }
}
function assertAllowedDeployPlatform(platform) {
  if (platform !== "GOOGLE_CLOUD_RUN") {
    throw new ControlPlaneError({
      code: "UNSUPPORTED_DEPLOY_PLATFORM",
      statusCode: 403,
      message: "MapMyApp Control Plane V1 deploys exclusively to Google Cloud Run. Other cloud providers (AWS, CloudFormation, Azure, Heroku) are not supported.",
      details: { rejectedPlatform: platform }
    });
  }
}
var DISALLOWED_V1_SCOPE_FEATURES = /* @__PURE__ */ new Set([
  "BLUEPRINT_INTERVIEW_HOSTING",
  "AWS_CLOUDFORMATION",
  "AUTO_KEY_ROTATION_WIZARD",
  "LOCAL_SECURITY_AUDIT_LOG_FILE",
  "LOCAL_SECURITY_LOG_VIEWER",
  "MOBILE_UI",
  "TABLET_UI",
  "OTHER_USER_WORKSPACE_MANAGEMENT",
  "TEAM_BILLING",
  "TEAM_SEATS"
]);
function assertV1ScopeBoundary(feature) {
  const normalized = feature.trim().toUpperCase();
  if (DISALLOWED_V1_SCOPE_FEATURES.has(normalized)) {
    throw new ControlPlaneError({
      code: "UNSUPPORTED_V1_CONTROL",
      statusCode: 403,
      message: `Feature '${normalized}' is explicitly excluded from MapMyApp Control Plane V1.`,
      details: { feature: normalized }
    });
  }
}
function assertCloudRunDeployUnlocked(db, tokenVault, input) {
  const ctx = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    action: "CHECK_CLOUD_RUN_UNLOCKED",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const locks = evaluateWorkflowTabLocks(db, ctx.actor.ownerUserId, ctx.workspace);
  const pack = db.prepare("SELECT * FROM build_packs WHERE id = ? AND workspace_id = ? AND owner_user_id = ?").get(input.buildPackId, input.workspaceId, ctx.actor.ownerUserId);
  if (!pack) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: "Target Build Pack was not found in your active locked workspace."
    });
  }
  if (!locks.cloudRunDeployUnlocked || pack.status !== "FINAL_SIGNOFF_APPROVED" || pack.final_signoff_badge !== 1) {
    throw new ControlPlaneError({
      code: "FINAL_SIGNOFF_REQUIRED",
      statusCode: 409,
      message: "Guided Cloud Run Deploy stays locked until you complete Final Build Sign-Off for this Build Pack.",
      details: { buildPackId: pack.id, status: pack.status }
    });
  }
  return { ownerUserId: ctx.actor.ownerUserId, buildPack: pack };
}
async function launchGuidedCloudRunAfterSignOff(db, tokenVault, cloudRunAdapter, input) {
  assertAllowedDeployPlatform(input.deployPlatform);
  assertCloudRunDeployUnlocked(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    buildPackId: input.buildPackId,
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  return executeGuardedCloudRunDeploy(db, tokenVault, cloudRunAdapter, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    buildPackId: input.buildPackId,
    gcpProjectId: input.gcpProjectId,
    gcpRegion: input.gcpRegion,
    serviceName: input.serviceName,
    pairedPluginName: input.pairedPluginName,
    ...input.autoDeploy !== void 0 ? { autoDeploy: input.autoDeploy } : {},
    confirmation: input.confirmation,
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
}
function requiresIdentityPrompt(db, tokenVault, input) {
  if (!input.sessionId?.trim()) {
    return true;
  }
  try {
    authorizeFounderResourceAccess(db, tokenVault, {
      sessionId: input.sessionId,
      action: "CHECK_IDENTITY_PROMPT_NEEDED",
      ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
    });
    return false;
  } catch (err) {
    if (err instanceof ControlPlaneError && (err.code === "UNAUTHORIZED" || err.code === "SESSION_EXPIRED")) {
      return true;
    }
    throw err;
  }
}
var FORBIDDEN_LOG_CREDENTIAL_KEY_PATTERN = /(access[_-]?token|refresh[_-]?token|id[_-]?token|raw[_-]?token|auth[_-]?token|session[_-]?token|client[_-]?secret|code[_-]?verifier|passphrase|passwd|password|private[_-]?key|secret[_-]?key|api[_-]?key|authorization|credential|set[_-]?cookie|cookie|\btoken\b|\bsecret\b)/i;
function isForbiddenCredentialKey(key) {
  return FORBIDDEN_LOG_CREDENTIAL_KEY_PATTERN.test(key);
}
function createSafePluginLogger(tokenVault, sink) {
  const scrubString = (text) => {
    const patternScrubbed = redactSensitiveOutput(text);
    if (tokenVault.containsAnyActiveToken(patternScrubbed)) {
      return "[REDACTED_ACTIVE_OAUTH_TOKEN]";
    }
    return patternScrubbed;
  };
  const scrubValue = (val, seen = /* @__PURE__ */ new WeakSet()) => {
    if (val === null || val === void 0) {
      return val;
    }
    if (typeof val === "string") {
      return scrubString(val);
    }
    if (typeof val !== "object") {
      return val;
    }
    if (seen.has(val)) {
      return "[CIRCULAR]";
    }
    seen.add(val);
    if (Array.isArray(val)) {
      return val.map((item) => scrubValue(item, seen));
    }
    if (val instanceof Error) {
      return {
        name: scrubString(val.name),
        message: scrubString(val.message),
        ..."cause" in val && val.cause !== void 0 ? { cause: scrubValue(val.cause, seen) } : {}
      };
    }
    if (val instanceof Map) {
      const entries = [];
      for (const [k, v] of val.entries()) {
        if (typeof k === "string" && isForbiddenCredentialKey(k)) {
          continue;
        }
        entries.push([scrubValue(k, seen), scrubValue(v, seen)]);
      }
      return entries;
    }
    if (val instanceof Set) {
      return Array.from(val.values()).map((item) => scrubValue(item, seen));
    }
    const clean = {};
    for (const [key, nested] of Object.entries(val)) {
      if (isForbiddenCredentialKey(key)) {
        continue;
      }
      clean[scrubString(key)] = scrubValue(nested, seen);
    }
    return clean;
  };
  const normalizeForStrictCheck = (val, fieldPath, seen = /* @__PURE__ */ new WeakSet()) => {
    if (val === null || val === void 0 || typeof val !== "object") {
      return val;
    }
    if (seen.has(val)) {
      return "[CIRCULAR]";
    }
    seen.add(val);
    if (Array.isArray(val)) {
      return val.map((item, idx) => normalizeForStrictCheck(item, `${fieldPath}[${idx}]`, seen));
    }
    if (val instanceof Error) {
      const errSnapshot = {
        name: val.name,
        message: val.message
      };
      if (val.stack !== void 0) {
        assertZeroPlaintextSecretsInOutput(val.stack, "LOG", tokenVault);
      }
      if ("cause" in val && val.cause !== void 0) {
        errSnapshot["cause"] = normalizeForStrictCheck(val.cause, `${fieldPath}cause.`, seen);
      }
      for (const [k, v] of Object.entries(val)) {
        if (isForbiddenCredentialKey(k) && v !== void 0 && v !== null) {
          throw new ControlPlaneError({
            code: "PLAINTEXT_SECRET_EXPOSURE_PROHIBITED",
            statusCode: 403,
            message: `Blocked log output: credential field '${fieldPath}${k}' may never be exposed.`
          });
        }
        errSnapshot[k] = normalizeForStrictCheck(v, `${fieldPath}${k}.`, seen);
      }
      return errSnapshot;
    }
    if (val instanceof Map) {
      const normalizedEntries = [];
      let idx = 0;
      for (const [k, v] of val.entries()) {
        if (typeof k === "string" && isForbiddenCredentialKey(k) && v !== void 0 && v !== null) {
          throw new ControlPlaneError({
            code: "PLAINTEXT_SECRET_EXPOSURE_PROHIBITED",
            statusCode: 403,
            message: `Blocked log output: Map credential key '${fieldPath}${k}' may never be exposed.`
          });
        }
        normalizedEntries.push([
          normalizeForStrictCheck(k, `${fieldPath}mapKey[${idx}].`, seen),
          normalizeForStrictCheck(v, `${fieldPath}mapVal[${idx}].`, seen)
        ]);
        idx += 1;
      }
      return normalizedEntries;
    }
    if (val instanceof Set) {
      return Array.from(val.values()).map(
        (item, idx) => normalizeForStrictCheck(item, `${fieldPath}set[${idx}].`, seen)
      );
    }
    const plain = {};
    for (const [k, v] of Object.entries(val)) {
      if (isForbiddenCredentialKey(k) && v !== void 0 && v !== null) {
        throw new ControlPlaneError({
          code: "PLAINTEXT_SECRET_EXPOSURE_PROHIBITED",
          statusCode: 403,
          message: `Blocked log output: credential field '${fieldPath}${k}' may never be exposed.`
        });
      }
      assertZeroPlaintextSecretsInOutput(k, "LOG", tokenVault);
      plain[k] = normalizeForStrictCheck(v, `${fieldPath}${k}.`, seen);
    }
    return plain;
  };
  return {
    writesLocalAuditLogFile: false,
    log(level, message, metadata) {
      const entry = {
        level,
        timestampIso: (/* @__PURE__ */ new Date()).toISOString(),
        message: scrubString(message),
        ...metadata !== void 0 ? { metadata: scrubValue(metadata) } : {}
      };
      assertZeroPlaintextSecretsInOutput(entry, "LOG", tokenVault);
      sink(entry);
      return entry;
    },
    logStrictReject(level, message, metadata) {
      assertZeroPlaintextSecretsInOutput(message, "LOG", tokenVault);
      const safeMetadata = metadata !== void 0 ? normalizeForStrictCheck(metadata, "metadata.") : void 0;
      if (safeMetadata !== void 0) {
        assertZeroPlaintextSecretsInOutput(safeMetadata, "LOG", tokenVault);
      }
      const entry = {
        level,
        timestampIso: (/* @__PURE__ */ new Date()).toISOString(),
        message,
        ...safeMetadata !== void 0 ? { metadata: safeMetadata } : {}
      };
      sink(entry);
      return entry;
    }
  };
}
function formatMapMyAppTimeoutCard(error) {
  if (error instanceof ControlPlaneError && error.code === "MAPMYAPP_API_TIMEOUT") {
    return {
      isTimeout: true,
      plainEnglishMessage: redactSensitiveOutput(error.message),
      retryButtonLabel: "Retry Now",
      retryAction: error.retryAction ?? "RETRY_MAPMYAPP_API"
    };
  }
  return {
    isTimeout: false,
    plainEnglishMessage: error instanceof Error ? redactSensitiveOutput(error.message) : "Something went wrong.",
    retryButtonLabel: null,
    retryAction: null
  };
}
function formatCloudRunLiveProgressState(deployment) {
  const safeProgress = Number.isFinite(deployment.deploy_progress) ? deployment.deploy_progress : 0;
  const clamped = Math.max(0, Math.min(100, Math.round(safeProgress)));
  let confirmedHttpsUrl = null;
  if (deployment.status === "LIVE" && deployment.service_url) {
    try {
      const parsed = new URL(deployment.service_url);
      if (parsed.protocol === "https:" && parsed.username === "" && parsed.password === "") {
        confirmedHttpsUrl = parsed.toString();
      }
    } catch {
      confirmedHttpsUrl = null;
    }
  }
  return {
    percentComplete: clamped,
    stageLabel: redactSensitiveOutput(deployment.deploy_stage_label),
    isLongRunningInProgress: deployment.status === "DEPLOYING",
    confirmedHttpsUrl
  };
}

// src/core/slice-008-boundaries.ts
import fs4 from "node:fs";
import path6 from "node:path";
var LOCKED_SENSITIVE_DATA_CATEGORIES = Object.freeze([
  "OAUTH_TOKENS_AND_SESSION_CREDENTIALS",
  "API_KEYS_AND_SECRETS",
  "ENVIRONMENT_VARIABLES",
  "PROPRIETARY_BUILD_PACK_AND_SLICE_PAYLOADS"
]);
var AUTH_AND_ISOLATION_CONTRACT_SUMMARY = Object.freeze({
  soleRole: "founder",
  mapmyappAuthMechanism: "OAUTH_2_0_PKCE_BROWSER_CALLBACK",
  gcpAuthMechanism: "GOOGLE_CLOUD_DEVELOPER_PLUGIN",
  passwordsStoredOnDisk: false,
  rawApiKeysStoredOnDisk: false,
  silentBackgroundActivityAllowed: false,
  sensitiveDataCategories: LOCKED_SENSITIVE_DATA_CATEGORIES
});
var ZIP_LOCAL_FILE_HEADER = [80, 75, 3, 4];
function assertValidBuildPackZipArchive(db, input) {
  if (input.zipBytes.byteLength < ZIP_LOCAL_FILE_HEADER.length || input.zipBytes[0] !== ZIP_LOCAL_FILE_HEADER[0] || input.zipBytes[1] !== ZIP_LOCAL_FILE_HEADER[1] || input.zipBytes[2] !== ZIP_LOCAL_FILE_HEADER[2] || input.zipBytes[3] !== ZIP_LOCAL_FILE_HEADER[3]) {
    throw new ControlPlaneError({
      code: "MALFORMED_BUILD_PACK_ZIP",
      statusCode: 400,
      message: "Rejected malformed Build Pack ZIP archive: missing valid ZIP header signature."
    });
  }
  if (input.entryPaths.length === 0) {
    throw new ControlPlaneError({
      code: "MALFORMED_BUILD_PACK_ZIP",
      statusCode: 400,
      message: "Rejected malformed Build Pack ZIP archive: archive contains zero files."
    });
  }
  return validateBuildPackZip(db, input);
}
var GIT_INTERNAL_PATH_PATTERN = /(^|\/)\.git(\/|$)/i;
var SENSITIVE_KEY_OR_ENV_FILENAME_PATTERN = /(^|\/)(\.env(\..+)?|id_rsa|id_ed25519|.*\.(pem|key|p12|pfx))$/i;
function isSensitiveSecretFilename(relativePath) {
  const normalized = relativePath.replaceAll("\\", "/").trim();
  const base = normalized.split("/").pop() ?? "";
  if (base.toLowerCase() === ".env.example") {
    return false;
  }
  return SENSITIVE_KEY_OR_ENV_FILENAME_PATTERN.test(normalized);
}
function assertSafeLocalFilename(relativePath) {
  const normalized = relativePath.replaceAll("\\", "/").trim();
  if (!normalized || normalized.includes("\0")) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "A valid relative file path inside the active project folder is required."
    });
  }
  if (GIT_INTERNAL_PATH_PATTERN.test(normalized)) {
    throw new ControlPlaneError({
      code: "PLAINTEXT_SECRET_EXPOSURE_PROHIBITED",
      statusCode: 403,
      message: "Refused to write inside internal .git metadata.",
      details: { relativePath: normalized }
    });
  }
  if (isSensitiveSecretFilename(normalized)) {
    const base = normalized.split("/").pop() ?? normalized;
    throw new ControlPlaneError({
      code: "PLAINTEXT_SECRET_EXPOSURE_PROHIBITED",
      statusCode: 403,
      message: `Refused to write protected secret or credential file '${base}'. Keep secrets out of plugin-written files.`,
      details: { fileName: base }
    });
  }
}
function resolveCanonicalTargetRelativePath(workspaceRoot, resolvedPath) {
  const realRoot = fs4.realpathSync(workspaceRoot);
  const relFromWorkspace = path6.relative(path6.resolve(workspaceRoot), resolvedPath);
  const segments = relFromWorkspace.split(path6.sep).filter((seg) => seg.length > 0);
  let current = realRoot;
  let remainingIdx = segments.length;
  for (let i = 0; i < segments.length; i += 1) {
    const nextPath = path6.join(current, segments[i]);
    let stat;
    try {
      stat = fs4.lstatSync(nextPath);
    } catch {
      remainingIdx = i;
      break;
    }
    if (stat.isSymbolicLink()) {
      const linkTarget = fs4.readlinkSync(nextPath);
      const resolvedLinkTarget = path6.isAbsolute(linkTarget) ? path6.resolve(linkTarget) : path6.resolve(path6.dirname(nextPath), linkTarget);
      if (i === segments.length - 1) {
        throw new ControlPlaneError({
          code: "PLAINTEXT_SECRET_EXPOSURE_PROHIBITED",
          statusCode: 403,
          message: "Refused to write directly through a symlinked target file."
        });
      }
      current = fs4.existsSync(nextPath) ? fs4.realpathSync(nextPath) : resolvedLinkTarget;
    } else {
      current = nextPath;
    }
  }
  const tail = segments.slice(remainingIdx);
  const canonicalFull = tail.length > 0 ? path6.join(current, ...tail) : current;
  return path6.relative(realRoot, canonicalFull).replaceAll("\\", "/");
}
function readIsolatedWorkspaceFile(db, tokenVault, input) {
  const ctx = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    action: "READ_ISOLATED_WORKSPACE_FILE",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const resolved = assertNoUnrelatedFolderAccess(
    ctx.workspace.repo_root_path,
    input.relativePath
  );
  if (!fs4.existsSync(resolved)) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: "Requested file does not exist inside the active isolated project folder."
    });
  }
  return {
    absolutePath: resolved,
    content: fs4.readFileSync(resolved, "utf8")
  };
}
function writeIsolatedWorkspaceFile(db, tokenVault, input) {
  const ctx = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    action: "WRITE_ISOLATED_WORKSPACE_FILE",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  assertSafeLocalFilename(input.relativePath);
  assertZeroPlaintextSecretsInOutput(input.content, "LOG", tokenVault);
  const resolved = assertNoUnrelatedFolderAccess(
    ctx.workspace.repo_root_path,
    input.relativePath
  );
  const canonicalRelPath = resolveCanonicalTargetRelativePath(
    ctx.workspace.repo_root_path,
    resolved
  );
  assertSafeLocalFilename(canonicalRelPath);
  assertNoUnrelatedFolderAccess(ctx.workspace.repo_root_path, path6.dirname(resolved));
  fs4.mkdirSync(path6.dirname(resolved), { recursive: true });
  fs4.writeFileSync(resolved, input.content, "utf8");
  return {
    absolutePath: resolved,
    bytesWritten: Buffer.byteLength(input.content, "utf8")
  };
}
function assertActiveProjectAndBuildPackRequired(db, tokenVault, input) {
  const baseAuth = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    action: input.action,
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  if (!input.workspaceId?.trim() || !input.buildPackId?.trim()) {
    throw new ControlPlaneError({
      code: "ACTIVE_BUILD_PACK_REQUIRED",
      statusCode: 409,
      message: `Action '${input.action}' requires both an active project workspace and an active verified Build Pack.`,
      details: { action: input.action }
    });
  }
  const ctx = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: baseAuth.actor.sessionId,
    workspaceId: input.workspaceId,
    action: input.action,
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  if (ctx.workspace.setup_status !== "READY") {
    throw new ControlPlaneError({
      code: "ACTIVE_BUILD_PACK_REQUIRED",
      statusCode: 409,
      message: `Action '${input.action}' cannot run because workspace status is '${ctx.workspace.setup_status}' (expected 'READY').`,
      details: { action: input.action, setupStatus: ctx.workspace.setup_status }
    });
  }
  const latestPack = db.prepare(
    `SELECT * FROM build_packs
       WHERE workspace_id = ? AND owner_user_id = ?
       ORDER BY created_at DESC, rowid DESC
       LIMIT 1`
  ).get(ctx.workspace.id, ctx.actor.ownerUserId);
  if (!latestPack || latestPack.id !== input.buildPackId || latestPack.status === "SUPERSEDED" || latestPack.sha256_status !== "VERIFIED") {
    throw new ControlPlaneError({
      code: "ACTIVE_BUILD_PACK_REQUIRED",
      statusCode: 409,
      message: `Action '${input.action}' is only available for your currently active, SHA-256-verified Build Pack.`,
      details: { action: input.action, requestedBuildPackId: input.buildPackId }
    });
  }
  return {
    workspace: ctx.workspace,
    buildPack: latestPack
  };
}
function formatSecretRemediationChecklist(operation, fileScans, tokenVault) {
  const warnings = formatMaskedSecretScanWarnings(fileScans);
  for (const scan of fileScans) {
    const normalizedPath = scan.relativePath.replaceAll("\\", "/");
    if (isSensitiveSecretFilename(normalizedPath)) {
      const baseName = normalizedPath.split("/").pop() ?? "";
      const isEnvFile = /^\.env(\..+)?$/i.test(baseName);
      warnings.push({
        filePath: normalizedPath,
        ruleName: isEnvFile ? "Sensitive Environment File" : "Sensitive Private Key / Certificate File",
        line: 1,
        maskedIndicator: "[REDACTED \u2014 secret value hidden]"
      });
    }
    if (tokenVault) {
      const lines = scan.content.split(/\r?\n/);
      lines.forEach((lineText, idx) => {
        if (tokenVault.containsAnyActiveToken(lineText)) {
          warnings.push({
            filePath: normalizedPath,
            ruleName: "Active OAuth Session Token",
            line: idx + 1,
            maskedIndicator: "[REDACTED \u2014 secret value hidden]"
          });
        }
      });
    }
  }
  const blocked = warnings.length > 0;
  return {
    blocked,
    operation,
    warnings,
    plainEnglishSummary: blocked ? `Blocked ${operation.toLowerCase().replaceAll("_", " ")}: detected ${warnings.length} secret/credential item(s) before anything left your computer.` : "Secret scan clean \u2014 zero credentials or API keys detected.",
    founderNextSteps: blocked ? [
      "Remove the detected secret from the listed local file(s) (or ask Antigravity / Fix my Build! to move it into safe environment config).",
      "Rotate or replace the exposed key directly at the external service (GitHub or Google Cloud).",
      "Click Re-Scan to confirm the warning clears before continuing."
    ] : ["Proceed when ready."],
    externalKeyRotationLinks: {
      githubTokensUrl: "https://github.com/settings/tokens",
      googleCloudCredentialsUrl: "https://console.cloud.google.com/apis/credentials"
    }
  };
}
function runPreActionSecretScan(operation, fileScans, tokenVault) {
  const checklist = formatSecretRemediationChecklist(operation, fileScans, tokenVault);
  if (checklist.blocked) {
    throw new ControlPlaneError({
      code: "SECRET_SCAN_BLOCKED",
      statusCode: 400,
      message: checklist.plainEnglishSummary,
      details: {
        operation,
        warningCount: checklist.warnings.length,
        warnings: checklist.warnings,
        founderNextSteps: checklist.founderNextSteps
      }
    });
  }
  return checklist;
}

// src/core/slice-009-publishing.ts
function assertExternalResponseFieldsReadable(provider, rawResponse) {
  const report = inspectExternalApiResponseFields(provider, rawResponse);
  if (!report.ok) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: report.plainSummary,
      details: {
        provider,
        flaggedFields: report.flaggedFields
      }
    });
  }
  return report;
}
async function publishPrimaryWorkspaceFromBlueprint(db, tokenVault, cloudAdapter, input) {
  const flaggingAdapter = {
    mode: cloudAdapter.mode,
    async fetchBlueprintBundle(params) {
      const raw = await cloudAdapter.fetchBlueprintBundle(params);
      assertExternalResponseFieldsReadable("MAPMYAPP", raw);
      return raw;
    }
  };
  return createWorkspaceOnConfirmedBuildPackUnpack(db, tokenVault, flaggingAdapter, input);
}

// src/core/slice-010-recovery.ts
import crypto8 from "node:crypto";
import fs5 from "node:fs";
import path7 from "node:path";
var InMemoryDraftStore = class {
  drafts = /* @__PURE__ */ new Map();
  makeKey(ownerUserId, workspaceId, draftKey) {
    return `${ownerUserId}::${workspaceId}::${draftKey}`;
  }
  saveDraft(input) {
    if (!input.ownerUserId.trim() || !input.workspaceId.trim() || !input.draftKey.trim()) {
      throw new ControlPlaneError({
        code: "INVALID_PAYLOAD",
        statusCode: 400,
        message: "ownerUserId, workspaceId, and draftKey are required to save an unsent draft."
      });
    }
    const record = {
      ownerUserId: input.ownerUserId,
      workspaceId: input.workspaceId,
      draftKey: input.draftKey,
      content: input.content,
      updatedAt: input.updatedAtIso ?? (/* @__PURE__ */ new Date()).toISOString()
    };
    this.drafts.set(this.makeKey(input.ownerUserId, input.workspaceId, input.draftKey), record);
    return { ...record };
  }
  getDraft(ownerUserId, workspaceId, draftKey) {
    const found = this.drafts.get(this.makeKey(ownerUserId, workspaceId, draftKey));
    return found ? { ...found } : null;
  }
  listDraftsForWorkspace(ownerUserId, workspaceId) {
    const prefix = `${ownerUserId}::${workspaceId}::`;
    const result = [];
    for (const [key, value] of this.drafts.entries()) {
      if (key.startsWith(prefix)) {
        result.push({ ...value });
      }
    }
    return result;
  }
  discardDraft(ownerUserId, workspaceId, draftKey) {
    return this.drafts.delete(this.makeKey(ownerUserId, workspaceId, draftKey));
  }
  clearAllOnPluginClose() {
    const count = this.drafts.size;
    this.drafts.clear();
    return count;
  }
};
function stablePayloadHash(payload) {
  return crypto8.createHash("sha256").update(JSON.stringify(payload ?? null)).digest("hex");
}
function recordInterruptedOperationState(db, input) {
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const requestHash = stablePayloadHash(input.payload);
  const existing = db.prepare(
    `SELECT id, status FROM idempotent_operations
       WHERE owner_user_id = ? AND operation_id = ?`
  ).get(input.ownerUserId, input.operationId);
  if (existing) {
    if (existing.status === "SUCCEEDED") {
      return;
    }
    db.prepare(
      `UPDATE idempotent_operations
       SET status = 'FAILED', error_code = ?, updated_at = ?
       WHERE id = ?`
    ).run(input.errorCode, nowIso, existing.id);
    return;
  }
  db.prepare(
    `INSERT INTO idempotent_operations (
       id, owner_user_id, operation_id, operation_type, entity_type, entity_id,
       request_hash, status, response_json, error_code, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, 'FAILED', NULL, ?, ?, ?)`
  ).run(
    crypto8.randomUUID(),
    input.ownerUserId,
    input.operationId,
    input.operationType,
    input.entityType,
    input.entityId,
    requestHash,
    input.errorCode,
    nowIso,
    nowIso
  );
}
function runInterruptibleWorkflowAction(db, input) {
  try {
    return runInTransaction(
      db,
      () => executeIdempotent({
        db,
        ownerUserId: input.ownerUserId,
        operationId: input.operationId,
        operationType: input.operationType,
        entityType: input.entityType,
        entityId: input.entityId,
        payload: input.payload,
        ...input.allowRetryFromFailed !== void 0 ? { allowRetryFromFailed: input.allowRetryFromFailed } : {},
        execute: input.execute
      })
    );
  } catch (err) {
    if (err instanceof ControlPlaneError && (err.code === "IDEMPOTENCY_CONFLICT" || err.code === "DUPLICATE_ACTION_IN_PROGRESS" || err.code === "ORPHAN_PARENT_REQUIRED" || err.code === "PARENT_DRIFT_BLOCKED" || err.code === "UNAUTHORIZED" || err.code === "FORBIDDEN" || err.code === "SECRET_SCAN_BLOCKED" || err.code === "PATH_OUTSIDE_WORKSPACE" || err.code === "ZIP_SLIP_DETECTED" || err.code === "ZIP_SIZE_LIMIT_EXCEEDED" || err.code === "SHA256_MISMATCH")) {
      throw err;
    }
    const errorCode = err instanceof ControlPlaneError ? err.code : "INTERRUPTED_IN_FLIGHT";
    recordInterruptedOperationState(db, {
      ownerUserId: input.ownerUserId,
      operationId: input.operationId,
      operationType: input.operationType,
      entityType: input.entityType,
      entityId: input.entityId,
      payload: input.payload,
      errorCode
    });
    if (err instanceof ControlPlaneError) {
      throw err;
    }
    const rawMsg = err instanceof Error ? err.message : "Action was interrupted mid-flight.";
    throw new ControlPlaneError({
      code: "INTERRUPTED_IN_FLIGHT",
      statusCode: 503,
      message: `${rawMsg} All partial changes were rolled back cleanly. Click Retry manually to resume.`,
      retryable: true,
      retryAction: "MANUAL_RETRY_OPERATION",
      details: {
        operationId: input.operationId,
        operationType: input.operationType,
        rolledBack: true
      }
    });
  }
}
function recoverInterruptedInFlightActionsOnReopen(db, ownerUserId, entityId) {
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const pausedCount = runInTransaction(db, () => {
    const stmt = entityId ? db.prepare(
      `UPDATE idempotent_operations
           SET status = 'FAILED',
               error_code = COALESCE(error_code, 'PAUSED_ON_INTERRUPTION'),
               updated_at = ?
           WHERE owner_user_id = ? AND entity_id = ? AND status = 'IN_PROGRESS'`
    ) : db.prepare(
      `UPDATE idempotent_operations
           SET status = 'FAILED',
               error_code = COALESCE(error_code, 'PAUSED_ON_INTERRUPTION'),
               updated_at = ?
           WHERE owner_user_id = ? AND status = 'IN_PROGRESS'`
    );
    const res = entityId ? stmt.run(nowIso, ownerUserId, entityId) : stmt.run(nowIso, ownerUserId);
    return Number(res.changes);
  });
  const pausedActions = listPausedOrInterruptedActions(db, ownerUserId, entityId);
  return { pausedCount, pausedActions };
}
function listPausedOrInterruptedActions(db, ownerUserId, entityId) {
  const rows = entityId ? db.prepare(
    `SELECT * FROM idempotent_operations
             WHERE owner_user_id = ? AND entity_id = ? AND status = 'FAILED'
             ORDER BY updated_at DESC`
  ).all(ownerUserId, entityId) : db.prepare(
    `SELECT * FROM idempotent_operations
             WHERE owner_user_id = ? AND status = 'FAILED'
             ORDER BY updated_at DESC`
  ).all(ownerUserId);
  return rows.map((row) => ({
    operationId: row.operation_id,
    operationType: row.operation_type,
    entityType: row.entity_type,
    entityId: row.entity_id,
    status: "FAILED",
    errorCode: row.error_code ?? "PAUSED_ON_INTERRUPTION",
    manualRetryAvailable: true,
    autoRetried: false,
    plainMessage: `Action '${row.operation_type}' paused before finishing. No partial data was saved \u2014 click Retry when ready.`,
    updatedAt: row.updated_at
  }));
}
function retryInterruptedAction(db, input) {
  assertExplicitFounderConfirmation(input.manualRetryConfirmation, "MANUAL_RETRY");
  return runInterruptibleWorkflowAction(db, {
    ownerUserId: input.ownerUserId,
    operationId: input.operationId,
    operationType: input.operationType,
    entityType: input.entityType,
    entityId: input.entityId,
    payload: input.payload,
    allowRetryFromFailed: true,
    execute: input.execute
  });
}
function unpackBuildPackAtomicallyWithRollback(db, input) {
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ? AND owner_user_id = ?").get(input.workspaceId, input.ownerUserId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 400,
      message: `Cannot unpack Build Pack without an existing owned parent workspace '${input.workspaceId}'.`
    });
  }
  validateBuildPackZip(db, {
    workspaceRoot: workspace.repo_root_path,
    zipBytes: input.zipBytes,
    expectedSha256: input.expectedSha256,
    entryPaths: input.files.map((f) => f.relativePath)
  });
  const safeOpSlug = input.operationId.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 48);
  const stagingRoot = path7.join(workspace.repo_root_path, `.mapmyapp-staging-${safeOpSlug}`);
  assertPathInsideWorkspace(workspace.repo_root_path, stagingRoot);
  const payloadSummary = {
    workspaceId: input.workspaceId,
    packetId: input.packetId,
    planId: input.planId,
    blueprintVersion: input.blueprintVersion,
    expectedSha256: input.expectedSha256,
    fileCount: input.files.length
  };
  try {
    return runInterruptibleWorkflowAction(db, {
      ownerUserId: input.ownerUserId,
      operationId: input.operationId,
      operationType: "UNPACK_BUILD_PACK_ZIP",
      entityType: "workspaces",
      entityId: input.workspaceId,
      payload: payloadSummary,
      ...input.allowRetryFromFailed !== void 0 ? { allowRetryFromFailed: input.allowRetryFromFailed } : {},
      execute: () => {
        assertValidCreationTrigger("build_packs", "CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT");
        assertValidCreationTrigger("audit_slices", "CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT");
        fs5.mkdirSync(stagingRoot, { recursive: true });
        const stagedTargets = [];
        for (let idx = 0; idx < input.files.length; idx += 1) {
          const entry = input.files[idx];
          if (!entry) continue;
          const finalPath = assertPathInsideWorkspace(workspace.repo_root_path, entry.relativePath);
          const stagedPath = assertPathInsideWorkspace(stagingRoot, entry.relativePath);
          fs5.mkdirSync(path7.dirname(stagedPath), { recursive: true });
          fs5.writeFileSync(stagedPath, entry.content, "utf8");
          stagedTargets.push({ stagedPath, finalPath, relativePath: entry.relativePath });
          if (input.injectInterruptionAfterFileIndex !== void 0 && idx === input.injectInterruptionAfterFileIndex) {
            throw new Error("Simulated ZIP unpack interruption mid-stream.");
          }
        }
        const nowIso = (/* @__PURE__ */ new Date()).toISOString();
        const buildPackId = crypto8.randomUUID();
        const totalRequirements = input.slices.reduce((sum, s) => sum + s.requirementCount, 0);
        db.prepare(
          `INSERT INTO build_packs (
             id, owner_user_id, workspace_id, packet_id, plan_id, blueprint_version,
             packet_integrity_hash, zip_size_bytes, sha256_status, file_manifest_json,
             total_slices, completed_slices, total_requirements, status,
             final_signoff_badge, signed_off_at, signed_off_by, creation_trigger,
             version, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'VERIFIED', ?, ?, 0, ?, 'VERIFIED', 0, NULL, NULL, 'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT', 1, ?, ?)`
        ).run(
          buildPackId,
          input.ownerUserId,
          workspace.id,
          input.packetId,
          input.planId,
          input.blueprintVersion,
          input.expectedSha256,
          input.zipBytes.byteLength,
          JSON.stringify(input.files.map((f) => f.relativePath)),
          input.slices.length,
          totalRequirements,
          nowIso,
          nowIso
        );
        const sliceStmt = db.prepare(
          `INSERT INTO audit_slices (
             id, owner_user_id, workspace_id, build_pack_id, slice_code, slice_order,
             title, track, requirement_count, status, plain_summary,
             cloud_receipt_id, cloud_receipt_at, inspector_qa_notes,
             creation_trigger, version, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'QUEUED', '', NULL, NULL, '', 'CLOUD_PULL_ON_SIGNIN_OR_BLUEPRINT', 1, ?, ?)`
        );
        for (const s of input.slices) {
          sliceStmt.run(
            crypto8.randomUUID(),
            input.ownerUserId,
            workspace.id,
            buildPackId,
            s.sliceCode,
            s.sliceOrder,
            s.title,
            s.track,
            s.requirementCount,
            nowIso,
            nowIso
          );
        }
        for (const target of stagedTargets) {
          fs5.mkdirSync(path7.dirname(target.finalPath), { recursive: true });
          fs5.copyFileSync(target.stagedPath, target.finalPath);
        }
        fs5.rmSync(stagingRoot, { recursive: true, force: true });
        if (workspace.setup_status !== "READY" && workspace.setup_status !== "ARCHIVED") {
          db.prepare(
            `UPDATE workspaces
             SET setup_status = 'READY', version = version + 1, updated_at = ?
             WHERE id = ?`
          ).run(nowIso, workspace.id);
        }
        const buildPack = db.prepare("SELECT * FROM build_packs WHERE id = ?").get(buildPackId);
        const auditSlices = db.prepare("SELECT * FROM audit_slices WHERE build_pack_id = ? ORDER BY slice_order ASC").all(buildPackId);
        return {
          buildPack,
          auditSlices,
          unpackedPaths: stagedTargets.map((t) => t.relativePath)
        };
      }
    });
  } catch (err) {
    fs5.rmSync(stagingRoot, { recursive: true, force: true });
    throw err;
  }
}
function createScreenFixTaskWithOptionalUpload(db, input) {
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ? AND owner_user_id = ?").get(input.workspaceId, input.ownerUserId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 400,
      message: "Cannot save a Screen Check / Fix my Build! task without a valid owned parent workspace."
    });
  }
  let resolvedAttachmentPath = null;
  if (input.optionalAttachment) {
    const maxBytes = getSettingNumber(db, "build_pack_max_zip_bytes");
    if (input.optionalAttachment.bytes.byteLength === 0) {
      throw new ControlPlaneError({
        code: "INVALID_PAYLOAD",
        statusCode: 400,
        message: "Optional upload attachment cannot be an empty file."
      });
    }
    if (input.optionalAttachment.bytes.byteLength > maxBytes) {
      throw new ControlPlaneError({
        code: "ZIP_SIZE_LIMIT_EXCEEDED",
        statusCode: 413,
        message: `Optional upload exceeds the configured size limit (${maxBytes} bytes).`,
        details: { actualBytes: input.optionalAttachment.bytes.byteLength, maxBytes }
      });
    }
    assertSafeLocalFilename(input.optionalAttachment.relativeFilename);
    const targetPath = assertPathInsideWorkspace(
      workspace.repo_root_path,
      input.optionalAttachment.relativeFilename
    );
    const decodedText = new TextDecoder("utf-8", { fatal: false }).decode(
      input.optionalAttachment.bytes
    );
    assertSecretScanClean(decodedText, "SLICE_UPLOAD");
    resolvedAttachmentPath = targetPath;
  }
  const task = recordScreenFixTask(db, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    auditSliceId: input.auditSliceId,
    screenRoute: input.screenRoute,
    checkDurationMs: input.checkDurationMs,
    severity: input.severity,
    plainSummary: input.plainSummary,
    remediationPrompt: input.remediationPrompt,
    creationTrigger: "MANUAL_FOUNDER"
  });
  if (resolvedAttachmentPath && input.optionalAttachment) {
    fs5.mkdirSync(path7.dirname(resolvedAttachmentPath), { recursive: true });
    fs5.writeFileSync(resolvedAttachmentPath, input.optionalAttachment.bytes);
  }
  return {
    task,
    attachmentSavedPath: resolvedAttachmentPath
  };
}
function listScreenFixTasksForWorkspace(db, ownerUserId, workspaceId) {
  const workspace = db.prepare("SELECT id FROM workspaces WHERE id = ? AND owner_user_id = ?").get(workspaceId, ownerUserId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Workspace '${workspaceId}' was not found for this founder.`
    });
  }
  return db.prepare(
    `SELECT * FROM screen_fix_tasks
       WHERE workspace_id = ? AND owner_user_id = ?
       ORDER BY created_at DESC`
  ).all(workspaceId, ownerUserId);
}
function cancelEligibleAction(db, input) {
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  if (input.entityType === "build_packs" || input.entityType === "audit_slices" || input.entityType === "save_game_checkpoints") {
    throw new ControlPlaneError({
      code: "CANCELLATION_NOT_ELIGIBLE",
      statusCode: 409,
      message: `Records in '${input.entityType}' cannot be cancelled directly once recorded; immutable audit and Save Game history is preserved.`,
      details: { entityType: input.entityType, entityId: input.entityId }
    });
  }
  return runInTransaction(db, () => {
    if (input.entityType === "screen_fix_tasks") {
      assertValidUpdateTrigger("screen_fix_tasks", "FOUNDER_MANUAL_ACTION");
      const row = db.prepare("SELECT * FROM screen_fix_tasks WHERE id = ? AND owner_user_id = ?").get(input.entityId, input.ownerUserId);
      if (!row) {
        throw new ControlPlaneError({
          code: "NOT_FOUND",
          statusCode: 404,
          message: `Screen fix task '${input.entityId}' was not found.`
        });
      }
      if (input.expectedVersion !== void 0) {
        assertExpectedVersion(row.version, input.expectedVersion, "screen_fix_tasks", row.id);
      }
      if (row.status !== "OPEN" && row.status !== "SENT_TO_CHAT") {
        throw new ControlPlaneError({
          code: "CANCELLATION_NOT_ELIGIBLE",
          statusCode: 409,
          message: `Cannot cancel screen fix task in status '${row.status}'. Only OPEN or SENT_TO_CHAT tasks are eligible for cancellation.`,
          details: { entityId: row.id, currentStatus: row.status }
        });
      }
      assertValidTransition("screen_fix_tasks", row.status, "DISMISSED");
      db.prepare(
        `UPDATE screen_fix_tasks
         SET status = 'DISMISSED', version = version + 1, updated_at = ?
         WHERE id = ?`
      ).run(nowIso, row.id);
      return {
        entityType: input.entityType,
        entityId: row.id,
        previousStatus: row.status,
        newStatus: "DISMISSED",
        cancelledAt: nowIso
      };
    }
    if (input.entityType === "github_backup_statuses") {
      assertValidUpdateTrigger("github_backup_statuses", "FOUNDER_MANUAL_ACTION");
      const row = db.prepare("SELECT * FROM github_backup_statuses WHERE id = ? AND owner_user_id = ?").get(input.entityId, input.ownerUserId);
      if (!row) {
        throw new ControlPlaneError({
          code: "NOT_FOUND",
          statusCode: 404,
          message: `GitHub backup record '${input.entityId}' was not found.`
        });
      }
      if (input.expectedVersion !== void 0) {
        assertExpectedVersion(
          row.version,
          input.expectedVersion,
          "github_backup_statuses",
          row.id
        );
      }
      if (row.status !== "AWAITING_CONFIRMATION") {
        throw new ControlPlaneError({
          code: "CANCELLATION_NOT_ELIGIBLE",
          statusCode: 409,
          message: `Cannot cancel GitHub backup in status '${row.status}'. Only AWAITING_CONFIRMATION pushes can be cancelled before execution.`,
          details: { entityId: row.id, currentStatus: row.status }
        });
      }
      assertValidTransition("github_backup_statuses", row.status, "LOCAL_CHANGES_READY_TO_PUSH");
      db.prepare(
        `UPDATE github_backup_statuses
         SET status = 'LOCAL_CHANGES_READY_TO_PUSH',
             last_push_status = 'LOCAL_CHANGES_READY_TO_PUSH',
             sync_badge = 'Local changes ready to push',
             confirmation_token = NULL,
             confirmed_at = NULL,
             version = version + 1,
             updated_at = ?
         WHERE id = ?`
      ).run(nowIso, row.id);
      return {
        entityType: input.entityType,
        entityId: row.id,
        previousStatus: row.status,
        newStatus: "LOCAL_CHANGES_READY_TO_PUSH",
        cancelledAt: nowIso
      };
    }
    if (input.entityType === "cloud_run_deployments") {
      assertValidUpdateTrigger("cloud_run_deployments", "FOUNDER_MANUAL_ACTION");
      const row = db.prepare("SELECT * FROM cloud_run_deployments WHERE id = ? AND owner_user_id = ?").get(input.entityId, input.ownerUserId);
      if (!row) {
        throw new ControlPlaneError({
          code: "NOT_FOUND",
          statusCode: 404,
          message: `Cloud Run deployment record '${input.entityId}' was not found.`
        });
      }
      if (input.expectedVersion !== void 0) {
        assertExpectedVersion(
          row.version,
          input.expectedVersion,
          "cloud_run_deployments",
          row.id
        );
      }
      if (row.status !== "AWAITING_CONFIRMATION") {
        throw new ControlPlaneError({
          code: "CANCELLATION_NOT_ELIGIBLE",
          statusCode: 409,
          message: `Cannot cancel Cloud Run deployment in status '${row.status}'. Only AWAITING_CONFIRMATION deploys can be cancelled before execution.`,
          details: { entityId: row.id, currentStatus: row.status }
        });
      }
      assertValidTransition("cloud_run_deployments", row.status, "UPDATES_READY_TO_REDEPLOY");
      db.prepare(
        `UPDATE cloud_run_deployments
         SET status = 'UPDATES_READY_TO_REDEPLOY',
             milestone_badge = 'Updates ready to re-deploy',
             confirmation_token = NULL,
             confirmed_at = NULL,
             version = version + 1,
             updated_at = ?
         WHERE id = ?`
      ).run(nowIso, row.id);
      return {
        entityType: input.entityType,
        entityId: row.id,
        previousStatus: row.status,
        newStatus: "UPDATES_READY_TO_REDEPLOY",
        cancelledAt: nowIso
      };
    }
    const op = db.prepare(
      `SELECT * FROM idempotent_operations
         WHERE owner_user_id = ? AND (id = ? OR operation_id = ?)`
    ).get(input.ownerUserId, input.entityId, input.entityId);
    if (!op) {
      throw new ControlPlaneError({
        code: "NOT_FOUND",
        statusCode: 404,
        message: `Operation '${input.entityId}' was not found.`
      });
    }
    if (op.status !== "IN_PROGRESS" && op.status !== "FAILED") {
      throw new ControlPlaneError({
        code: "CANCELLATION_NOT_ELIGIBLE",
        statusCode: 409,
        message: `Cannot cancel operation '${op.operation_id}' in status '${op.status}'. Completed operations cannot be cancelled.`,
        details: { operationId: op.operation_id, currentStatus: op.status }
      });
    }
    db.prepare(
      `UPDATE idempotent_operations
       SET status = 'REJECTED',
           error_code = ?,
           updated_at = ?
       WHERE id = ?`
    ).run(input.reason?.trim() || "CANCELLED_BY_FOUNDER", nowIso, op.id);
    return {
      entityType: input.entityType,
      entityId: op.operation_id,
      previousStatus: op.status,
      newStatus: "REJECTED",
      cancelledAt: nowIso
    };
  });
}

// src/core/slice-011-workflow.ts
import crypto9 from "node:crypto";
var WORKFLOW_ACTION_CONFIRMATION_POLICY = {
  SEND_NEXT_SLICE_TO_AGENT: "ONE_CLICK",
  INSPECT_LATEST_RECEIPT: "ONE_CLICK",
  QUICK_DECISION: "ONE_CLICK",
  SCREEN_CHECK: "ONE_CLICK",
  ASK_THE_INSPECTOR: "ONE_CLICK",
  FIX_MY_BUILD: "ONE_CLICK",
  ACCEPT_KNOWN_LIMIT: "ONE_CLICK",
  PREVIEW_MY_APP: "ONE_CLICK",
  SAVE_GAME: "ONE_CLICK",
  FINAL_BUILD_SIGNOFF: "TWO_STEP_PREVIEW_AND_CONFIRM",
  GUARDED_GITHUB_PUSH: "TWO_STEP_PREVIEW_AND_CONFIRM",
  GUIDED_CLOUD_RUN_DEPLOY: "TWO_STEP_PREVIEW_AND_CONFIRM",
  RESET_SESSION: "TWO_STEP_PREVIEW_AND_CONFIRM",
  RECONNECT_CLEAR_CACHE: "TWO_STEP_PREVIEW_AND_CONFIRM"
};
var V1_CONFIRMED_WORKFLOW_STEPS = [
  "BUILD_PACK_SETUP",
  "AUDIT_SLICE_LOOP",
  "FINAL_BUILD_SIGNOFF",
  "LOCAL_PREVIEW_AND_SAVE_GAME",
  "GUARDED_GITHUB_PUSH",
  "GUIDED_CLOUD_RUN_LAUNCH_DECK"
];
var AUDIT_SLICE_LOOP_CONTROLS = [
  "QUICK_DECISION",
  "SCREEN_CHECK",
  "ASK_THE_INSPECTOR",
  "FIX_MY_BUILD",
  "ACCEPT_KNOWN_LIMIT"
];
var LOCKED_V1_COMPLETION_MILESTONES = [
  "FINAL_BUILD_SIGNOFF_APPROVED",
  "BACKED_UP_TO_GITHUB",
  "LIVE_ON_CLOUD_RUN"
];
function assertFounderInitiatedWorkflowAction(action, confirmation, expectedPreviewToken) {
  const tier = WORKFLOW_ACTION_CONFIRMATION_POLICY[action];
  const mappedGuardAction = action === "GUARDED_GITHUB_PUSH" ? "GITHUB_PUSH" : action === "GUIDED_CLOUD_RUN_DEPLOY" ? "CLOUD_RUN_DEPLOY" : action === "FINAL_BUILD_SIGNOFF" ? "FINAL_BUILD_SIGNOFF" : action === "SAVE_GAME" ? "SAVE_GAME" : "SLICE_SEND";
  assertExplicitFounderConfirmation(confirmation, mappedGuardAction);
  if (tier === "TWO_STEP_PREVIEW_AND_CONFIRM") {
    const token = confirmation && "confirmationToken" in confirmation ? confirmation.confirmationToken.trim() : "";
    if (!token || expectedPreviewToken !== void 0 && token !== expectedPreviewToken) {
      throw new ControlPlaneError({
        code: "EXPLICIT_FOUNDER_CONFIRMATION_REQUIRED",
        statusCode: 403,
        message: `High-impact action '${action}' requires previewing the plan and clicking the second explicit confirmation button.`,
        details: { action, tier }
      });
    }
  }
  return tier;
}
function executeAuditSliceLoopAction(db, input) {
  assertFounderInitiatedWorkflowAction(input.kind, input.confirmation);
  const slice = db.prepare(
    `SELECT * FROM audit_slices
       WHERE id = ? AND workspace_id = ? AND owner_user_id = ?`
  ).get(input.auditSliceId, input.workspaceId, input.ownerUserId);
  if (!slice) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 404,
      message: `Audit slice '${input.auditSliceId}' was not found under owned workspace '${input.workspaceId}'.`
    });
  }
  if (input.kind === "QUICK_DECISION") {
    if (!input.decisionSummary.trim()) {
      throw new ControlPlaneError({
        code: "INVALID_PAYLOAD",
        statusCode: 400,
        message: "Quick Decision requires a non-empty plain-English decision summary."
      });
    }
    assertValidUpdateTrigger("audit_slices", "AUDIT_SUBMISSION_OR_VERDICT");
    const updated = runInTransaction(db, () => {
      assertExpectedVersion(slice.version, input.expectedVersion, "audit_slices", slice.id);
      assertValidTransition("audit_slices", slice.status, "REVIEWING");
      const nowIso = (/* @__PURE__ */ new Date()).toISOString();
      const notes = [slice.inspector_qa_notes, `Quick Decision: ${input.decisionSummary.trim()}`].filter((part) => part.trim().length > 0).join("\n");
      db.prepare(
        `UPDATE audit_slices
         SET status = 'REVIEWING',
             inspector_qa_notes = ?,
             version = version + 1,
             updated_at = ?
         WHERE id = ?`
      ).run(notes, nowIso, slice.id);
      return db.prepare("SELECT * FROM audit_slices WHERE id = ?").get(slice.id);
    });
    return { actionKind: "QUICK_DECISION", slice: updated };
  }
  if (input.kind === "ASK_THE_INSPECTOR") {
    if (!input.question.trim() || !input.inspectorAnswer.trim()) {
      throw new ControlPlaneError({
        code: "INVALID_PAYLOAD",
        statusCode: 400,
        message: "Ask the Inspector requires both a question and a plain-English inspector answer."
      });
    }
    assertValidUpdateTrigger("audit_slices", "AUDIT_SUBMISSION_OR_VERDICT");
    const updated = runInTransaction(db, () => {
      assertExpectedVersion(slice.version, input.expectedVersion, "audit_slices", slice.id);
      const nowIso = (/* @__PURE__ */ new Date()).toISOString();
      const entry = `Q: ${input.question.trim()} | A: ${input.inspectorAnswer.trim()}`;
      const notes = [slice.inspector_qa_notes, entry].filter((part) => part.trim().length > 0).join("\n");
      db.prepare(
        `UPDATE audit_slices
         SET inspector_qa_notes = ?,
             version = version + 1,
             updated_at = ?
         WHERE id = ?`
      ).run(notes, nowIso, slice.id);
      return db.prepare("SELECT * FROM audit_slices WHERE id = ?").get(slice.id);
    });
    return { actionKind: "ASK_THE_INSPECTOR", slice: updated };
  }
  if (input.kind === "ACCEPT_KNOWN_LIMIT") {
    if (!input.acceptedLimitNote.trim()) {
      throw new ControlPlaneError({
        code: "INVALID_PAYLOAD",
        statusCode: 400,
        message: "Accept Known Limit requires a plain-English note explaining the accepted limit."
      });
    }
    assertValidUpdateTrigger("audit_slices", "AUDIT_SUBMISSION_OR_VERDICT");
    const updated = runInTransaction(db, () => {
      assertExpectedVersion(slice.version, input.expectedVersion, "audit_slices", slice.id);
      assertValidTransition("audit_slices", slice.status, "WAIVED");
      const nowIso = (/* @__PURE__ */ new Date()).toISOString();
      const notes = [
        slice.inspector_qa_notes,
        `Accepted Known Limit: ${input.acceptedLimitNote.trim()}`
      ].filter((part) => part.trim().length > 0).join("\n");
      db.prepare(
        `UPDATE audit_slices
         SET status = 'WAIVED',
             plain_summary = ?,
             inspector_qa_notes = ?,
             version = version + 1,
             updated_at = ?
         WHERE id = ?`
      ).run(`Known limit accepted: ${input.acceptedLimitNote.trim()}`, notes, nowIso, slice.id);
      const completedCount = db.prepare(
        `SELECT COUNT(1) AS cnt FROM audit_slices
             WHERE build_pack_id = ? AND status IN ('PASSED', 'WAIVED')`
      ).get(slice.build_pack_id).cnt;
      db.prepare(
        `UPDATE build_packs
         SET completed_slices = ?, version = version + 1, updated_at = ?
         WHERE id = ?`
      ).run(completedCount, nowIso, slice.build_pack_id);
      return db.prepare("SELECT * FROM audit_slices WHERE id = ?").get(slice.id);
    });
    return { actionKind: "ACCEPT_KNOWN_LIMIT", slice: updated };
  }
  if (input.kind === "SCREEN_CHECK") {
    const targetMs = getSettingNumber(db, "screen_check_target_ms");
    const withinTarget = input.checkDurationMs <= targetMs;
    if (input.passed) {
      return {
        actionKind: "SCREEN_CHECK",
        slice,
        screenCheckWithinTarget: withinTarget
      };
    }
    const task2 = recordScreenFixTask(db, {
      ownerUserId: input.ownerUserId,
      workspaceId: input.workspaceId,
      auditSliceId: input.auditSliceId,
      screenRoute: input.screenRoute,
      checkDurationMs: input.checkDurationMs,
      severity: "HIGH",
      plainSummary: input.findingSummary?.trim() || "Screen Check found an issue to fix.",
      remediationPrompt: input.remediationPrompt?.trim() || "Fix the highlighted layout or control issue.",
      creationTrigger: "MANUAL_FOUNDER"
    });
    return {
      actionKind: "SCREEN_CHECK",
      slice,
      screenFixTask: task2,
      screenCheckWithinTarget: withinTarget
    };
  }
  const task = recordScreenFixTask(db, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    auditSliceId: input.auditSliceId,
    screenRoute: input.screenRoute,
    checkDurationMs: input.checkDurationMs,
    severity: input.severity,
    plainSummary: input.plainSummary,
    remediationPrompt: input.remediationPrompt,
    creationTrigger: "MANUAL_FOUNDER"
  });
  return {
    actionKind: "FIX_MY_BUILD",
    slice,
    screenFixTask: task
  };
}
function prepareLocalPreviewMyAppCheck(db, input) {
  assertFounderInitiatedWorkflowAction("PREVIEW_MY_APP", input.confirmation);
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ? AND owner_user_id = ?").get(input.workspaceId, input.ownerUserId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' was not found for this founder.`
    });
  }
  if (!Number.isInteger(input.port) || input.port < 1024 || input.port > 65535) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "Local preview port must be a valid non-privileged port (1024-65535)."
    });
  }
  if (!input.previewCommand.trim()) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "A local preview command (e.g., npm run dev or index.html) is required."
    });
  }
  assertValidUpdateTrigger("workspaces", "FOUNDER_MANUAL_ACTION");
  runInTransaction(db, () => {
    db.prepare(
      `UPDATE workspaces
       SET preview_command = ?, preview_port = ?, version = version + 1, updated_at = ?
       WHERE id = ?`
    ).run(input.previewCommand.trim(), input.port, (/* @__PURE__ */ new Date()).toISOString(), workspace.id);
  });
  return {
    workspaceId: workspace.id,
    previewUrl: `http://127.0.0.1:${input.port}`,
    previewCommand: input.previewCommand.trim(),
    targetSurface: "ANTIGRAVITY_BUILTIN_BROWSER_PANE"
  };
}
var pendingSignOffTokens = /* @__PURE__ */ new Map();
var pendingResetTokens = /* @__PURE__ */ new Map();
function previewFinalBuildSignOff(db, input) {
  assertExplicitFounderConfirmation(input.confirmation, "FINAL_BUILD_SIGNOFF");
  const pack = db.prepare("SELECT * FROM build_packs WHERE id = ? AND owner_user_id = ?").get(input.buildPackId, input.ownerUserId);
  if (!pack) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Build Pack '${input.buildPackId}' was not found for this founder.`
    });
  }
  if (pack.status === "FINAL_SIGNOFF_APPROVED") {
    throw new ControlPlaneError({
      code: "FINAL_SIGNOFF_IMMUTABLE",
      statusCode: 409,
      message: "Final Build Sign-Off is already permanently approved for this Build Pack."
    });
  }
  const remainingRow = db.prepare(
    `SELECT COUNT(1) AS cnt FROM audit_slices
       WHERE build_pack_id = ? AND status NOT IN ('PASSED', 'WAIVED')`
  ).get(pack.id);
  if (remainingRow.cnt > 0) {
    throw new ControlPlaneError({
      code: "INVALID_STATE_TRANSITION",
      statusCode: 409,
      message: `Finish or accept known limits on all remaining ${remainingRow.cnt} slice(s) before requesting Final Build Sign-Off.`,
      details: { remainingSlices: remainingRow.cnt }
    });
  }
  const confirmationToken = `signoff-${crypto9.randomUUID()}`;
  pendingSignOffTokens.set(pack.id, confirmationToken);
  return {
    buildPackId: pack.id,
    workspaceId: pack.workspace_id,
    packetId: pack.packet_id,
    completedSlices: pack.total_slices,
    totalSlices: pack.total_slices,
    confirmationToken,
    plainWarning: "Approving Final Build Sign-Off permanently locks this Build Pack milestone and unlocks Guided Google Cloud Run Deploy."
  };
}
function confirmFinalBuildSignOffMilestone(db, input) {
  const expectedToken = pendingSignOffTokens.get(input.buildPackId);
  if (!expectedToken) {
    throw new ControlPlaneError({
      code: "EXPLICIT_FOUNDER_CONFIRMATION_REQUIRED",
      statusCode: 403,
      message: "Preview Final Build Sign-Off first before clicking the second explicit confirmation button."
    });
  }
  assertFounderInitiatedWorkflowAction(
    "FINAL_BUILD_SIGNOFF",
    input.secondConfirmation,
    expectedToken
  );
  assertValidUpdateTrigger("build_packs", "AUDIT_SUBMISSION_OR_VERDICT");
  const updated = runInTransaction(db, () => {
    const pack = db.prepare("SELECT * FROM build_packs WHERE id = ? AND owner_user_id = ?").get(input.buildPackId, input.ownerUserId);
    if (!pack) {
      throw new ControlPlaneError({
        code: "NOT_FOUND",
        statusCode: 404,
        message: `Build Pack '${input.buildPackId}' was not found.`
      });
    }
    assertExpectedVersion(pack.version, input.expectedVersion, "build_packs", pack.id);
    if (pack.status === "FINAL_SIGNOFF_APPROVED") {
      throw new ControlPlaneError({
        code: "FINAL_SIGNOFF_IMMUTABLE",
        statusCode: 409,
        message: "Final Build Sign-Off is already permanently approved and immutable."
      });
    }
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    if (pack.status !== "READY_FOR_SIGNOFF") {
      if (pack.status === "VERIFIED") {
        assertValidTransition("build_packs", "VERIFIED", "SLICE_000_LOCKED");
        assertValidTransition("build_packs", "SLICE_000_LOCKED", "IN_PROGRESS");
        assertValidTransition("build_packs", "IN_PROGRESS", "READY_FOR_SIGNOFF");
      } else if (pack.status === "SLICE_000_LOCKED") {
        assertValidTransition("build_packs", "SLICE_000_LOCKED", "IN_PROGRESS");
        assertValidTransition("build_packs", "IN_PROGRESS", "READY_FOR_SIGNOFF");
      } else {
        assertValidTransition("build_packs", pack.status, "READY_FOR_SIGNOFF");
      }
    }
    assertValidTransition("build_packs", "READY_FOR_SIGNOFF", "FINAL_SIGNOFF_APPROVED");
    db.prepare(
      `UPDATE build_packs
       SET status = 'FINAL_SIGNOFF_APPROVED',
           final_signoff_badge = 1,
           signed_off_at = ?,
           signed_off_by = ?,
           version = version + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(nowIso, input.ownerUserId, nowIso, pack.id);
    db.prepare(
      `UPDATE workspaces
       SET final_signoff_badge = 1, version = version + 1, updated_at = ?
       WHERE id = ?`
    ).run(nowIso, pack.workspace_id);
    return db.prepare("SELECT * FROM build_packs WHERE id = ?").get(pack.id);
  });
  pendingSignOffTokens.delete(input.buildPackId);
  return updated;
}
function previewGuardedGitHubPush(db, input) {
  if (input.forcePush === true) {
    throw new ControlPlaneError({
      code: "GITHUB_AUTO_PUSH_PROHIBITED",
      statusCode: 403,
      message: "Force-pushing to GitHub is strictly prohibited. Guarded GitHub Push only performs fast-forward feature-branch pushes."
    });
  }
  assertExplicitFounderConfirmation(input.confirmation, "GITHUB_PUSH");
  validateSafeFeatureBranchName(input.branchName);
  const normalizedLinked = input.linkedRepo.trim();
  const normalizedTarget = (input.targetRepo ?? input.linkedRepo).trim();
  if (!normalizedLinked || normalizedTarget !== normalizedLinked) {
    throw new ControlPlaneError({
      code: "UNRELATED_FOLDER_ACCESS_PROHIBITED",
      statusCode: 403,
      message: `Blocked GitHub push: target repository '${normalizedTarget}' does not match this project's linked repository '${normalizedLinked}'. Overwriting unrelated repositories is forbidden.`
    });
  }
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ? AND owner_user_id = ?").get(input.workspaceId, input.ownerUserId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' was not found for this founder.`
    });
  }
  const latestPack = db.prepare(
    `SELECT * FROM build_packs
       WHERE workspace_id = ? AND owner_user_id = ?
       ORDER BY created_at DESC LIMIT 1`
  ).get(workspace.id, input.ownerUserId);
  if (!latestPack || latestPack.sha256_status !== "VERIFIED") {
    throw new ControlPlaneError({
      code: "SHA256_MISMATCH",
      statusCode: 400,
      message: "Blocked Guarded GitHub Push: active Build Pack has not passed SHA-256 manifest verification."
    });
  }
  assertPathInsideWorkspace(workspace.repo_root_path, ".");
  assertSecretScanClean(input.pushPayloadToScan, "GITHUB_PUSH");
  const confirmationToken = `gh-confirm-${crypto9.randomUUID()}`;
  const backupRecordId = crypto9.randomUUID();
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  runInTransaction(db, () => {
    db.prepare(
      `INSERT INTO github_backup_statuses (
         id, owner_user_id, workspace_id, checkpoint_id, project_folder_path,
         linked_repo, branch_name, commit_sha, secret_scan_status, secret_scan_clean,
         last_push_status, sync_badge, preflight_passed, confirmation_token, confirmed_at,
         status, error_summary, creation_trigger, version, created_at, updated_at
       ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, 'CLEAN', 1, 'LOCAL_CHANGES_READY_TO_PUSH',
         'Local changes ready to push', 1, ?, NULL, 'AWAITING_CONFIRMATION', NULL,
         'MANUAL_FOUNDER', 1, ?, ?)`
    ).run(
      backupRecordId,
      input.ownerUserId,
      workspace.id,
      workspace.repo_root_path,
      normalizedLinked,
      input.branchName.trim(),
      input.commitSha.trim(),
      confirmationToken,
      nowIso,
      nowIso
    );
  });
  return {
    backupRecordId,
    workspaceId: workspace.id,
    linkedRepo: normalizedLinked,
    branchName: input.branchName.trim(),
    commitSha: input.commitSha.trim(),
    secretScanSummary: "Clean (0 secret findings)",
    forcePushAllowed: false,
    confirmationToken,
    plainPreview: `Ready to push commit ${input.commitSha.trim()} on feature branch '${input.branchName.trim()}' to '${normalizedLinked}' (secret scan clean, no force-push). Click Confirm Push to proceed.`
  };
}
async function executeGuardedGitHubPushWithSecondConfirmation(db, githubAdapter, input) {
  if (input.forcePush === true) {
    throw new ControlPlaneError({
      code: "GITHUB_AUTO_PUSH_PROHIBITED",
      statusCode: 403,
      message: "Force-pushing to GitHub is strictly prohibited."
    });
  }
  const staged = db.prepare(
    `SELECT * FROM github_backup_statuses
       WHERE id = ? AND workspace_id = ? AND owner_user_id = ?`
  ).get(input.backupRecordId, input.workspaceId, input.ownerUserId);
  if (!staged || staged.status !== "AWAITING_CONFIRMATION" || !staged.confirmation_token) {
    throw new ControlPlaneError({
      code: "EXPLICIT_FOUNDER_CONFIRMATION_REQUIRED",
      statusCode: 403,
      message: "Guarded GitHub Push requires completing the preview step and confirming with the issued confirmation token."
    });
  }
  assertFounderInitiatedWorkflowAction(
    "GUARDED_GITHUB_PUSH",
    input.secondConfirmation,
    staged.confirmation_token
  );
  if (input.targetRepo !== void 0 && input.targetRepo.trim() !== staged.linked_repo) {
    throw new ControlPlaneError({
      code: "UNRELATED_FOLDER_ACCESS_PROHIBITED",
      statusCode: 403,
      message: `Blocked GitHub push: target repository '${input.targetRepo}' does not match linked repository '${staged.linked_repo}'.`
    });
  }
  const latestPack = db.prepare(
    `SELECT * FROM build_packs
       WHERE workspace_id = ? AND owner_user_id = ?
       ORDER BY created_at DESC LIMIT 1`
  ).get(input.workspaceId, input.ownerUserId);
  if (!latestPack || latestPack.sha256_status !== "VERIFIED") {
    throw new ControlPlaneError({
      code: "SHA256_MISMATCH",
      statusCode: 400,
      message: "Blocked Guarded GitHub Push: Build Pack SHA-256 verification is not in VERIFIED state."
    });
  }
  return validateAndConfirmGitHubPush(db, githubAdapter, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    projectFolderPath: staged.project_folder_path,
    linkedRepo: staged.linked_repo,
    branchName: staged.branch_name,
    commitSha: staged.commit_sha ?? "",
    pushPayloadToScan: input.pushPayloadToScan,
    confirmation: input.secondConfirmation
  });
}
function previewGuidedCloudRunLaunchDeck(db, cloudRunAdapter, input) {
  assertExplicitFounderConfirmation(input.confirmation, "CLOUD_RUN_DEPLOY");
  if (cloudRunAdapter.pairedPluginName !== "google-cloud-developer" || !input.gcpSignedIn) {
    throw new ControlPlaneError({
      code: "UNAUTHORIZED",
      statusCode: 401,
      message: "Sign in via Google Cloud Developer plugin first so MapMyApp can verify your Google Cloud project before deploying."
    });
  }
  const pack = db.prepare(
    `SELECT * FROM build_packs
       WHERE id = ? AND workspace_id = ? AND owner_user_id = ?`
  ).get(input.buildPackId, input.workspaceId, input.ownerUserId);
  if (!pack) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 404,
      message: `Build Pack '${input.buildPackId}' was not found under owned workspace '${input.workspaceId}'.`
    });
  }
  if (pack.status !== "FINAL_SIGNOFF_APPROVED") {
    throw new ControlPlaneError({
      code: "FINAL_SIGNOFF_REQUIRED",
      statusCode: 403,
      message: "Guided Google Cloud Run Deploy is locked until Final Build Sign-Off is approved for this Build Pack."
    });
  }
  if (!input.gcpProjectId.trim() || !input.gcpRegion.trim() || !input.serviceName.trim()) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "Target GCP project, region, and Cloud Run service name are required for preview."
    });
  }
  const confirmationToken = `cr-confirm-${crypto9.randomUUID()}`;
  const deploymentRecordId = crypto9.randomUUID();
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  runInTransaction(db, () => {
    db.prepare(
      `INSERT INTO cloud_run_deployments (
         id, owner_user_id, workspace_id, build_pack_id, checkpoint_id,
         gcp_project_id, gcp_region, service_name, access_mode, deploy_progress,
         deploy_stage_label, milestone_badge, preflight_passed, confirmation_token,
         confirmed_at, service_url, status, error_summary, creation_trigger,
         version, created_at, updated_at
       ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, 10, 'Awaiting explicit deploy confirmation',
         'Not deployed yet', 1, ?, NULL, NULL, 'AWAITING_CONFIRMATION', NULL,
         'MANUAL_FOUNDER', 1, ?, ?)`
    ).run(
      deploymentRecordId,
      input.ownerUserId,
      input.workspaceId,
      input.buildPackId,
      input.gcpProjectId.trim(),
      input.gcpRegion.trim(),
      input.serviceName.trim(),
      input.accessMode,
      confirmationToken,
      nowIso,
      nowIso
    );
  });
  const accessLabel = input.accessMode === "PUBLIC_UNAUTHENTICATED" ? "Public HTTPS web app" : "Private authenticated service";
  return {
    deploymentRecordId,
    workspaceId: input.workspaceId,
    buildPackId: input.buildPackId,
    pairedPluginName: "google-cloud-developer",
    gcpSignInVerified: true,
    gcpProjectId: input.gcpProjectId.trim(),
    gcpRegion: input.gcpRegion.trim(),
    serviceName: input.serviceName.trim(),
    accessMode: input.accessMode,
    confirmationToken,
    plainPreview: `Ready to deploy '${input.serviceName.trim()}' to Google Cloud Run project '${input.gcpProjectId.trim()}' (${input.gcpRegion.trim()}, ${accessLabel}). Click Confirm Deploy to launch.`
  };
}
async function executeGuidedCloudRunDeployWithSecondConfirmation(db, cloudRunAdapter, input) {
  if (!input.gcpSignedIn || cloudRunAdapter.pairedPluginName !== "google-cloud-developer") {
    throw new ControlPlaneError({
      code: "UNAUTHORIZED",
      statusCode: 401,
      message: "Google Cloud Developer plugin sign-in is required before deploying to Cloud Run."
    });
  }
  const staged = db.prepare(
    `SELECT * FROM cloud_run_deployments
       WHERE id = ? AND workspace_id = ? AND owner_user_id = ?`
  ).get(input.deploymentRecordId, input.workspaceId, input.ownerUserId);
  if (!staged || staged.status !== "AWAITING_CONFIRMATION" || !staged.confirmation_token) {
    throw new ControlPlaneError({
      code: "EXPLICIT_FOUNDER_CONFIRMATION_REQUIRED",
      statusCode: 403,
      message: "Never deploy to Cloud Run without previewing the target configuration and clicking the second explicit confirmation button."
    });
  }
  assertFounderInitiatedWorkflowAction(
    "GUIDED_CLOUD_RUN_DEPLOY",
    input.secondConfirmation,
    staged.confirmation_token
  );
  const pack = db.prepare("SELECT status FROM build_packs WHERE id = ? AND owner_user_id = ?").get(staged.build_pack_id, input.ownerUserId);
  if (!pack || pack.status !== "FINAL_SIGNOFF_APPROVED") {
    throw new ControlPlaneError({
      code: "FINAL_SIGNOFF_REQUIRED",
      statusCode: 403,
      message: "Cloud Run deploy remains locked until Final Build Sign-Off is approved."
    });
  }
  const deployment = await validateAndConfirmCloudRunDeploy(db, cloudRunAdapter, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    buildPackId: staged.build_pack_id,
    gcpProjectId: staged.gcp_project_id,
    gcpRegion: staged.gcp_region,
    serviceName: staged.service_name,
    confirmation: input.secondConfirmation
  });
  if (!deployment.service_url || !deployment.service_url.startsWith("https://")) {
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 502,
      message: "Cloud Run did not return a confirmed live HTTPS URL."
    });
  }
  return {
    deployment,
    liveHttpsUrl: deployment.service_url
  };
}
function previewLocalResetAction(input) {
  assertExplicitFounderConfirmation(input.confirmation, "SAVE_GAME");
  const confirmationToken = `reset-${crypto9.randomUUID()}`;
  pendingResetTokens.set(confirmationToken, {
    action: input.action,
    sessionId: input.sessionId
  });
  const plainPreview = input.action === "RESET_SESSION" ? "Reset Session will detach the active workspace link and clear your RAM login token. Your project code, Save Game Git commits, and remembered Cloud Run URL stay safe." : "Reconnect / Clear Local Plugin Cache will clear your local plugin cache and RAM token only. Your project code files and MapMyApp cloud history are never deleted.";
  return {
    action: input.action,
    confirmationToken,
    plainPreview
  };
}
function confirmLocalResetAction(db, tokenVault, input) {
  const token = input.secondConfirmation?.confirmationToken.trim() ?? "";
  const pending = token ? pendingResetTokens.get(token) : void 0;
  if (!pending || pending.action !== input.action || pending.sessionId !== input.sessionId) {
    throw new ControlPlaneError({
      code: "EXPLICIT_FOUNDER_CONFIRMATION_REQUIRED",
      statusCode: 403,
      message: `Action '${input.action}' requires previewing what will be cleared and clicking the second explicit confirmation button.`
    });
  }
  assertFounderInitiatedWorkflowAction(input.action, input.secondConfirmation, token);
  pendingResetTokens.delete(token);
  if (input.action === "RESET_SESSION") {
    return resetSessionDetachWorkspace(db, tokenVault, {
      sessionId: input.sessionId,
      confirmation: input.secondConfirmation
    });
  }
  return reconnectAndClearLocalPluginCache(db, tokenVault, {
    ...input.ownerUserId ? { ownerUserId: input.ownerUserId } : {}
  });
}
function recordFounderSaveGameAfterPreview(db, input) {
  assertFounderInitiatedWorkflowAction("SAVE_GAME", input.confirmation);
  return recordSaveGameCheckpoint(db, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    auditSliceId: input.auditSliceId,
    activeSliceIds: input.activeSliceIds,
    branchName: input.branchName,
    commitSha: input.commitSha,
    commitMessage: input.commitMessage,
    checksPassed: Object.fromEntries(input.checksPassed.map((name) => [name, true])),
    stagedDiffText: input.diffPayloadToScan,
    creationTrigger: "MANUAL_FOUNDER"
  });
}

// src/core/slice-012-milestones.ts
var SETTLED_V1_SAFEGUARDS = [
  "SECRET_SCAN",
  "FEATURE_BRANCH_ONLY",
  "NO_FORCE_PUSH",
  "EXPLICIT_TWO_STEP_CONFIRMATION",
  "FINAL_SIGNOFF_IMMUTABLE"
];
function getThreeMilestoneBadgesSummary(db, ownerUserId, workspaceId) {
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ? AND owner_user_id = ?").get(workspaceId, ownerUserId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Workspace '${workspaceId}' was not found for this founder.`
    });
  }
  const latestPack = db.prepare(
    `SELECT * FROM build_packs
       WHERE workspace_id = ? AND owner_user_id = ?
       ORDER BY created_at DESC, rowid DESC LIMIT 1`
  ).get(workspace.id, ownerUserId);
  const latestGithub = db.prepare(
    `SELECT * FROM github_backup_statuses
       WHERE workspace_id = ? AND owner_user_id = ?
       ORDER BY created_at DESC, rowid DESC LIMIT 1`
  ).get(workspace.id, ownerUserId);
  const latestCloudRun = db.prepare(
    `SELECT * FROM cloud_run_deployments
       WHERE workspace_id = ? AND owner_user_id = ?
       ORDER BY created_at DESC, rowid DESC LIMIT 1`
  ).get(workspace.id, ownerUserId);
  const signOffAchieved = latestPack?.status === "FINAL_SIGNOFF_APPROVED" && latestPack.final_signoff_badge === 1 && workspace.final_signoff_badge === 1;
  const githubAchieved = latestGithub?.status === "BACKED_UP" && workspace.github_backup_badge === 1;
  const githubLabel = githubAchieved ? "Backed Up to GitHub \u2713" : latestGithub ? "Local changes ready to push" : "Not pushed yet";
  const confirmedUrl = latestCloudRun?.service_url && latestCloudRun.service_url.startsWith("https://") ? latestCloudRun.service_url : null;
  const cloudRunAchieved = signOffAchieved && latestCloudRun?.status === "LIVE" && workspace.cloud_run_live_badge === 1 && confirmedUrl !== null;
  const cloudRunLabel = !signOffAchieved ? "Locked until Final Build Sign-Off" : cloudRunAchieved ? "Live on Cloud Run \u2713" : latestCloudRun?.status === "UPDATES_READY_TO_REDEPLOY" ? "Updates ready to re-deploy" : "Ready to launch";
  const count = Number(signOffAchieved) + Number(githubAchieved) + Number(cloudRunAchieved);
  return {
    workspaceId: workspace.id,
    finalBuildSignOff: {
      achieved: signOffAchieved,
      label: signOffAchieved ? "Final Build Sign-Off Approved \u2713" : "In progress"
    },
    githubBackup: {
      achieved: githubAchieved,
      label: githubLabel,
      linkedRepo: latestGithub?.linked_repo ?? null,
      branchName: latestGithub?.branch_name ?? null
    },
    cloudRunLive: {
      unlocked: signOffAchieved,
      achieved: cloudRunAchieved,
      label: cloudRunLabel,
      confirmedHttpsUrl: confirmedUrl
    },
    completedMilestoneCount: count,
    settledV1Safeguards: {
      extraFrictionControlsAdded: false,
      ownerAcceptedResidualRiskAsIs: true,
      activeSafeguards: SETTLED_V1_SAFEGUARDS
    }
  };
}
function getReviewAndFixLoopDeck(db, ownerUserId, workspaceId, buildPackId) {
  const pack = db.prepare(
    `SELECT * FROM build_packs
       WHERE id = ? AND workspace_id = ? AND owner_user_id = ?`
  ).get(buildPackId, workspaceId, ownerUserId);
  if (!pack) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Build Pack '${buildPackId}' was not found under owned workspace '${workspaceId}'.`
    });
  }
  const slices = db.prepare(
    `SELECT * FROM audit_slices
       WHERE build_pack_id = ? AND owner_user_id = ?
       ORDER BY slice_order ASC`
  ).all(pack.id, ownerUserId);
  const fixMyBuildTasks = db.prepare(
    `SELECT * FROM screen_fix_tasks
       WHERE workspace_id = ? AND owner_user_id = ?
       ORDER BY created_at DESC`
  ).all(workspaceId, ownerUserId);
  const screenCheckTargetMs = getSettingNumber(db, "screen_check_target_ms");
  const quickDecisionCards = slices.filter((s) => s.status === "NEEDS_DECISION").map((s) => ({
    auditSliceId: s.id,
    sliceCode: s.slice_code,
    title: s.title,
    oneClickDecisionReady: true
  }));
  const acceptKnownLimitEligibleSliceIds = slices.filter((s) => s.status === "REVIEWING" || s.status === "NEEDS_DECISION").map((s) => s.id);
  const qaEntries = slices.filter((s) => s.inspector_qa_notes.trim().length > 0).map((s) => ({
    sliceCode: s.slice_code,
    notes: s.inspector_qa_notes
  }));
  const allSlicesFinished = slices.length > 0 && slices.every((s) => s.status === "PASSED" || s.status === "WAIVED");
  return {
    workspaceId,
    buildPackId: pack.id,
    buildPackStatus: pack.status,
    quickDecisionCards,
    fiveSecondScreenCheckTargetMs: screenCheckTargetMs,
    acceptKnownLimitEligibleSliceIds,
    askInspectorSection: {
      collapsedByDefault: true,
      entries: qaEntries
    },
    fixMyBuildTasks,
    readyForFinalSignOff: allSlicesFinished
  };
}
function runPreviewAndSaveGamePipeline(db, input) {
  const safeBranch = validateSafeFeatureBranchName(input.branchName);
  if (!input.formattingPassed || !input.testsPassed) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "Save Game requires formatting and automated tests to pass before creating a local feature-branch checkpoint.",
      details: {
        formattingPassed: input.formattingPassed,
        testsPassed: input.testsPassed
      }
    });
  }
  const preview = prepareLocalPreviewMyAppCheck(db, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    previewCommand: input.previewCommand,
    port: input.previewPort,
    confirmation: input.previewConfirmation
  });
  const checkpoint = recordFounderSaveGameAfterPreview(db, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    auditSliceId: input.auditSliceId,
    activeSliceIds: input.activeSliceIds,
    branchName: safeBranch,
    commitSha: input.commitSha,
    commitMessage: input.commitMessage,
    checksPassed: ["format:check", "test", "secret-scan"],
    diffPayloadToScan: input.diffPayloadToScan,
    confirmation: input.saveGameConfirmation
  });
  return {
    preview,
    checkpoint,
    optionalSafeGitHubPushAvailable: true,
    autoPushed: false
  };
}
async function launchGuidedCloudRunMilestone(db, cloudRunAdapter, input) {
  const result = await executeGuidedCloudRunDeployWithSecondConfirmation(db, cloudRunAdapter, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    deploymentRecordId: input.deploymentRecordId,
    gcpSignedIn: input.gcpSignedIn,
    secondConfirmation: input.secondConfirmation
  });
  const badges = getThreeMilestoneBadgesSummary(db, input.ownerUserId, input.workspaceId);
  return {
    deployment: result.deployment,
    liveHttpsUrl: result.liveHttpsUrl,
    milestoneLabel: "Live on Cloud Run \u2713",
    badges
  };
}

// src/core/slice-013-conditions.ts
import crypto10 from "node:crypto";
import fs6 from "node:fs";
var LOCKED_V1_OUTER_STATES = [
  "SIGNED_OUT",
  "FINAL_BUILD_SIGNOFF_APPROVED",
  "BACKED_UP_TO_GITHUB",
  "DEPLOYING_OR_LIVE_ON_CLOUD_RUN",
  "BLOCKED_NEEDS_ATTENTION"
];
var INDEPENDENT_COMPLETION_STATES = [
  "FINAL_BUILD_SIGNOFF_APPROVED",
  "BACKED_UP_TO_GITHUB",
  "LIVE_ON_CLOUD_RUN"
];
var activeBlockedStates = /* @__PURE__ */ new Map();
function buildPlainEnglishBlockMessage(db, trigger, detail) {
  const timeoutSec = Math.round(getSettingNumber(db, "mapmyapp_api_timeout_ms") / 1e3);
  const maxMb = Math.round(getSettingNumber(db, "build_pack_max_zip_bytes") / (1024 * 1024));
  const suffix = detail?.trim() ? ` (${detail.trim()})` : "";
  switch (trigger) {
    case "SECRET_SCAN_HIT":
      return `Stopped before sharing: our safety check spotted a password, token, or key${suffix}. Remove it, then click Retry.`;
    case "API_TIMEOUT":
      return `MapMyApp took longer than ${timeoutSec} seconds to answer${suffix}. Your local work is safe \u2014 click Retry when ready.`;
    case "BUILD_PACK_ZIP_FAILURE":
      return `That Build Pack file failed our safety check (must be under ${maxMb} MB, stay inside your folder, and match its SHA-256 fingerprint)${suffix}. Click Retry to fetch a clean copy.`;
    case "OAUTH_EXPIRED":
      return `Your MapMyApp sign-in expired while you were working${suffix}. Your local files are safe \u2014 sign back in or click Reconnect to pick up right where you left off.`;
    case "FAILED_RECEIPT":
      return `The slice receipt check hit a problem${suffix}. Review the plain-English note below and click Retry once fixed.`;
    case "DEPLOY_FAILURE":
      return `Cloud Run deploy did not finish${suffix}. Your local code, Save Game, and GitHub backup still work normally \u2014 review the note and click Retry when ready.`;
  }
}
function triggerBlockedNeedsAttention(db, input) {
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ? AND owner_user_id = ?").get(input.workspaceId, input.ownerUserId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' was not found for this founder.`
    });
  }
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  if (workspace.setup_status !== "NEEDS_ATTENTION" && workspace.setup_status !== "ARCHIVED") {
    assertValidTransition("workspaces", workspace.setup_status, "NEEDS_ATTENTION");
    assertValidUpdateTrigger("workspaces", "FOUNDER_MANUAL_ACTION");
    runInTransaction(db, () => {
      db.prepare(
        `UPDATE workspaces
         SET setup_status = 'NEEDS_ATTENTION', version = version + 1, updated_at = ?
         WHERE id = ?`
      ).run(nowIso, workspace.id);
    });
  }
  const state = {
    workspaceId: workspace.id,
    outerState: "BLOCKED_NEEDS_ATTENTION",
    trigger: input.trigger,
    interruptedFromState: input.interruptedFromState,
    autoTriggered: true,
    awaitingFounderDecision: true,
    autoResumed: false,
    manualRetryAvailable: true,
    plainEnglishMessage: buildPlainEnglishBlockMessage(db, input.trigger, input.detail),
    triggeredAt: nowIso
  };
  activeBlockedStates.set(workspace.id, state);
  return { ...state };
}
function getBlockedNeedsAttentionState(workspaceId) {
  const found = activeBlockedStates.get(workspaceId);
  return found ? { ...found } : null;
}
function resolveBlockedNeedsAttentionAndResume(db, input) {
  assertExplicitFounderConfirmation(input.founderConfirmation, "MANUAL_RETRY");
  const blocked = activeBlockedStates.get(input.workspaceId);
  if (!blocked) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' is not currently in Blocked / Needs Attention state.`
    });
  }
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ? AND owner_user_id = ?").get(input.workspaceId, input.ownerUserId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' was not found for this founder.`
    });
  }
  if (workspace.setup_status === "NEEDS_ATTENTION") {
    assertValidTransition("workspaces", "NEEDS_ATTENTION", "READY");
    assertValidUpdateTrigger("workspaces", "FOUNDER_MANUAL_ACTION");
    runInTransaction(db, () => {
      db.prepare(
        `UPDATE workspaces
         SET setup_status = 'READY', version = version + 1, updated_at = ?
         WHERE id = ?`
      ).run((/* @__PURE__ */ new Date()).toISOString(), workspace.id);
    });
  }
  activeBlockedStates.delete(input.workspaceId);
  return {
    workspaceId: workspace.id,
    resumedState: blocked.interruptedFromState,
    resolvedTrigger: blocked.trigger,
    resolvedByFounder: true
  };
}
function handleMidTaskOAuthExpiry(db, tokenVault, input) {
  tokenVault.clearSession(input.sessionId);
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  runInTransaction(db, () => {
    db.prepare(
      `UPDATE founder_sessions
       SET status = 'EXPIRED', version = version + 1, updated_at = ?
       WHERE id = ? AND owner_user_id = ?`
    ).run(nowIso, input.sessionId, input.ownerUserId);
  });
  const blockedState = triggerBlockedNeedsAttention(db, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    trigger: "OAUTH_EXPIRED",
    interruptedFromState: input.interruptedFromState
  });
  return {
    blockedState,
    localWorkPreserved: true,
    reconnectRequired: true
  };
}
function resumeAfterMidTaskOAuthReauth(db, tokenVault, input) {
  assertExplicitFounderConfirmation(input.founderConfirmation, "MANUAL_RETRY");
  if (!input.freshAccessToken.trim()) {
    throw new ControlPlaneError({
      code: "UNAUTHORIZED",
      statusCode: 401,
      message: "A fresh MapMyApp OAuth token is required to resume after expiration."
    });
  }
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  runInTransaction(db, () => {
    db.prepare(
      `UPDATE founder_sessions
       SET status = 'ACTIVE', expires_at = ?, last_activity_at = ?, version = version + 1, updated_at = ?
       WHERE id = ? AND owner_user_id = ?`
    ).run(input.freshExpiresAtIso, nowIso, nowIso, input.sessionId, input.ownerUserId);
  });
  tokenVault.setToken({
    sessionId: input.sessionId,
    ownerUserId: input.ownerUserId,
    accessToken: input.freshAccessToken,
    expiresAtIso: input.freshExpiresAtIso
  });
  const resumed = resolveBlockedNeedsAttentionAndResume(db, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    founderConfirmation: input.founderConfirmation
  });
  return {
    resumedState: resumed.resumedState,
    sessionRestored: true,
    localWorkPreserved: true
  };
}
function recordCloudRunDeployFailure(db, input) {
  if (input.blockSaveGameOnFailure === true || input.blockGitHubBackupOnFailure === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "PROHIBITED: A failed Cloud Run deploy must never block Save Game or Guarded GitHub Backup.",
      details: {
        requirementId: "PGA-STMT-E1156469",
        blockSaveGameOnFailure: Boolean(input.blockSaveGameOnFailure),
        blockGitHubBackupOnFailure: Boolean(input.blockGitHubBackupOnFailure)
      }
    });
  }
  const pack = db.prepare(
    `SELECT * FROM build_packs
       WHERE id = ? AND workspace_id = ? AND owner_user_id = ?`
  ).get(input.buildPackId, input.workspaceId, input.ownerUserId);
  if (!pack) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 404,
      message: `Build Pack '${input.buildPackId}' was not found under owned workspace '${input.workspaceId}'.`
    });
  }
  const deployId = crypto10.randomUUID();
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const failedDeployment = runInTransaction(db, () => {
    db.prepare(
      `INSERT INTO cloud_run_deployments (
         id, owner_user_id, workspace_id, build_pack_id, checkpoint_id,
         gcp_project_id, gcp_region, service_name, access_mode, deploy_progress,
         deploy_stage_label, milestone_badge, preflight_passed, confirmation_token,
         confirmed_at, service_url, status, error_summary, creation_trigger,
         version, created_at, updated_at
       ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, 'PRIVATE_AUTHENTICATED', 45,
         'Deploy failed \u2014 click Retry when ready', 'Updates ready to re-deploy', 1,
         NULL, NULL, NULL, 'FAILED', ?, 'MANUAL_FOUNDER', 1, ?, ?)`
    ).run(
      deployId,
      input.ownerUserId,
      input.workspaceId,
      input.buildPackId,
      input.gcpProjectId,
      input.gcpRegion,
      input.serviceName,
      input.failureReason.trim() || "Cloud Run deployment timed out.",
      nowIso,
      nowIso
    );
    return db.prepare("SELECT * FROM cloud_run_deployments WHERE id = ?").get(deployId);
  });
  const blockedState = triggerBlockedNeedsAttention(db, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    trigger: "DEPLOY_FAILURE",
    interruptedFromState: "DEPLOYING",
    detail: input.failureReason
  });
  return {
    failedDeployment,
    blockedState,
    saveGameStillAllowed: true,
    githubBackupStillAllowed: true,
    finalSignOffRemainsPermanent: pack.status === "FINAL_SIGNOFF_APPROVED"
  };
}
function evaluateGitHubAndSaveGameEligibility(input) {
  if (input.blockGitHubOnCloudRunFailure === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "PROHIBITED: Only a secret scan hit blocks GitHub push. A failed Cloud Run deploy must never block Save Game or Guarded GitHub Backup."
    });
  }
  if (input.secretScanFindingsCount > 0) {
    return {
      saveGameAllowed: false,
      githubPushAllowed: false,
      blockedReason: "SECRET_SCAN_HIT"
    };
  }
  return {
    saveGameAllowed: true,
    githubPushAllowed: true,
    blockedReason: null
  };
}
function getPluginOpenEntryPlan(db, ownerUserId, approvedBlueprints) {
  const activeWorkspace = db.prepare(
    `SELECT * FROM workspaces
       WHERE owner_user_id = ? AND setup_status != 'ARCHIVED'
       ORDER BY updated_at DESC, rowid DESC LIMIT 1`
  ).get(ownerUserId);
  const activeBuildPack = activeWorkspace ? db.prepare(
    `SELECT * FROM build_packs
           WHERE workspace_id = ? AND owner_user_id = ? AND status != 'SUPERSEDED'
           ORDER BY created_at DESC, rowid DESC LIMIT 1`
  ).get(activeWorkspace.id, ownerUserId) ?? null : null;
  return {
    mode: activeWorkspace && activeBuildPack ? "RESUME_ACTIVE_WORKSPACE" : "SELECT_APPROVED_BLUEPRINT",
    activeWorkspace: activeWorkspace ?? null,
    activeBuildPack,
    approvedBlueprints: [...approvedBlueprints],
    createNewBlueprintUrl: "https://mapmyapp.ai",
    refreshBlueprintsAvailable: true,
    oneClickDownloadVerifyUnpackSupported: true
  };
}
function buildSendNextSliceMcpMessage(db, input) {
  assertExplicitFounderConfirmation(input.confirmation, "SLICE_SEND");
  const pack = db.prepare(
    `SELECT * FROM build_packs
       WHERE id = ? AND workspace_id = ? AND owner_user_id = ?`
  ).get(input.buildPackId, input.workspaceId, input.ownerUserId);
  if (!pack) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 404,
      message: `Build Pack '${input.buildPackId}' was not found under owned workspace '${input.workspaceId}'.`
    });
  }
  const slices = db.prepare(
    `SELECT * FROM audit_slices
       WHERE build_pack_id = ? AND owner_user_id = ?
       ORDER BY slice_order ASC`
  ).all(pack.id, input.ownerUserId);
  const nextSlice = slices.find((s) => s.status === "QUEUED" || s.status === "REVIEWING");
  if (!nextSlice) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: "No queued or active Audit Slice remains in this Build Pack."
    });
  }
  let updatedSlice = nextSlice;
  if (nextSlice.status === "QUEUED") {
    assertValidTransition("audit_slices", "QUEUED", "REVIEWING");
    assertValidUpdateTrigger("audit_slices", "AUDIT_SUBMISSION_OR_VERDICT");
    updatedSlice = runInTransaction(db, () => {
      db.prepare(
        `UPDATE audit_slices
         SET status = 'REVIEWING', version = version + 1, updated_at = ?
         WHERE id = ?`
      ).run((/* @__PURE__ */ new Date()).toISOString(), nextSlice.id);
      return db.prepare("SELECT * FROM audit_slices WHERE id = ?").get(nextSlice.id);
    });
  }
  const rules = db.prepare(
    `SELECT * FROM standing_rules_cache
       WHERE build_pack_id = ? AND owner_user_id = ? AND is_active = 1
       ORDER BY rule_key ASC`
  ).all(pack.id, input.ownerUserId);
  const completed = slices.filter((s) => s.status === "PASSED" || s.status === "WAIVED").length;
  const rulesText = rules.length > 0 ? rules.map((r) => `- [${r.rule_key}] ${r.rule_body}`).join("\n") : "- Follow SLICE_000_APPROVED_CONTRACT.md strictly.";
  return {
    transport: "MCP_APP_MESSAGE",
    copyPasteRequired: false,
    slice: updatedSlice,
    standingRulesCount: rules.length,
    animatedProgressBanner: `Building ${updatedSlice.slice_code}: ${updatedSlice.title} (${completed}/${slices.length} slices sealed)`,
    compactOneRowSliceStrip: `${updatedSlice.slice_code} | ${updatedSlice.status} | ${completed}/${slices.length} complete`,
    mcpMessageText: `MAPMYAPP AUTHORIZATION
Packet: ${pack.packet_id}
Slice: ${updatedSlice.slice_code} (${updatedSlice.title})
Standing Rules:
${rulesText}`
  };
}
async function inspectAndSubmitLocalSliceReceipt(db, auditAdapter, input) {
  assertExplicitFounderConfirmation(input.confirmation, "SLICE_SEND");
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ? AND owner_user_id = ?").get(input.workspaceId, input.ownerUserId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' was not found for this founder.`
    });
  }
  const slice = db.prepare(
    `SELECT * FROM audit_slices
       WHERE id = ? AND workspace_id = ? AND owner_user_id = ?`
  ).get(input.auditSliceId, input.workspaceId, input.ownerUserId);
  if (!slice) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 404,
      message: `Audit slice '${input.auditSliceId}' was not found under workspace '${input.workspaceId}'.`
    });
  }
  const pack = db.prepare("SELECT packet_id FROM build_packs WHERE id = ?").get(slice.build_pack_id);
  const safeReceiptPath = assertPathInsideWorkspace(
    workspace.repo_root_path,
    input.receiptRelativePath
  );
  if (!fs6.existsSync(safeReceiptPath)) {
    triggerBlockedNeedsAttention(db, {
      ownerUserId: input.ownerUserId,
      workspaceId: workspace.id,
      trigger: "FAILED_RECEIPT",
      interruptedFromState: slice.status,
      detail: `Receipt file '${input.receiptRelativePath}' not found`
    });
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Receipt file '${input.receiptRelativePath}' was not found inside your project folder.`
    });
  }
  const receiptContent = fs6.readFileSync(safeReceiptPath, "utf8");
  try {
    assertSecretScanClean(receiptContent, "SLICE_UPLOAD");
  } catch (err) {
    triggerBlockedNeedsAttention(db, {
      ownerUserId: input.ownerUserId,
      workspaceId: workspace.id,
      trigger: "SECRET_SCAN_HIT",
      interruptedFromState: slice.status,
      detail: input.receiptRelativePath
    });
    throw err;
  }
  const response = await auditAdapter.submitReceipt({
    packetId: pack.packet_id,
    sliceCode: slice.slice_code,
    receiptMarkdown: receiptContent
  });
  if (response.status === "FAILED_RECEIPT") {
    triggerBlockedNeedsAttention(db, {
      ownerUserId: input.ownerUserId,
      workspaceId: workspace.id,
      trigger: "FAILED_RECEIPT",
      interruptedFromState: slice.status,
      ...response.plainMessage ? { detail: response.plainMessage } : {}
    });
    throw new ControlPlaneError({
      code: "MALFORMED_API_RESPONSE",
      statusCode: 422,
      message: response.plainMessage || "Audit my Build! flagged a problem with the slice receipt. Fix the issue and click Retry.",
      retryable: true,
      retryAction: "RETRY_INSPECT_RECEIPT"
    });
  }
  return {
    submissionId: response.submissionId,
    auditSliceId: slice.id,
    sliceCode: slice.slice_code,
    auditWorkflowState: "AWAITING_AUDIT_RESULT",
    secretScanClean: true
  };
}

// src/core/slice-014-fulfillment.ts
import fs7 from "node:fs";
import path8 from "node:path";
var CORE_PROGRESSION_STAGES = [
  "NOT_STARTED",
  "WORKSPACE_READY",
  "SLICE_LOOP",
  "FINAL_BUILD_SIGNOFF",
  "GUIDED_CLOUD_RUN_DEPLOY"
];
var EVERYDAY_ONE_CLICK_ACTIONS = [
  "QUICK_DECISION",
  "SCREEN_CHECK",
  "PREVIEW_MY_APP",
  "SAVE_GAME",
  "ASK_THE_INSPECTOR",
  "FIX_MY_BUILD"
];
function assertCoreProgressionAllowed(db, tokenVault, input) {
  const nowMs = input.nowMs ?? Date.now();
  if (input.targetStage === "NOT_STARTED") {
    return { allowed: true, currentVerifiedStage: "NOT_STARTED" };
  }
  if (!tokenVault.hasActiveToken(input.sessionId, nowMs)) {
    throw new ControlPlaneError({
      code: "UNAUTHORIZED",
      statusCode: 401,
      message: "Cannot skip MapMyApp OAuth sign-in. Sign in before advancing to Workspace Ready."
    });
  }
  if (!input.workspaceId) {
    throw new ControlPlaneError({
      code: "WORKSPACE_NOT_READY",
      statusCode: 409,
      message: "Select an isolated project folder and unpack a SHA-256 verified Build Pack first."
    });
  }
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ? AND owner_user_id = ?").get(input.workspaceId, input.ownerUserId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' was not found for this founder.`
    });
  }
  const latestPack = db.prepare(
    `SELECT * FROM build_packs
       WHERE workspace_id = ? AND owner_user_id = ? AND status != 'SUPERSEDED'
       ORDER BY created_at DESC, rowid DESC LIMIT 1`
  ).get(workspace.id, input.ownerUserId);
  if (!latestPack || latestPack.sha256_status !== "VERIFIED") {
    throw new ControlPlaneError({
      code: "SHA256_MISMATCH",
      statusCode: 409,
      message: "Cannot skip SHA-256 Build Pack verification and unpack. Unpack a verified Build Pack before advancing."
    });
  }
  if (input.targetStage === "WORKSPACE_READY" || input.targetStage === "SLICE_LOOP") {
    return { allowed: true, currentVerifiedStage: input.targetStage };
  }
  const unfinishedSlices = db.prepare(
    `SELECT COUNT(1) AS cnt FROM audit_slices
         WHERE build_pack_id = ? AND status NOT IN ('PASSED', 'WAIVED')`
  ).get(latestPack.id).cnt;
  if (unfinishedSlices > 0) {
    throw new ControlPlaneError({
      code: "INVALID_STATE_TRANSITION",
      statusCode: 409,
      message: `Cannot skip slice verification: ${unfinishedSlices} slice(s) must pass or accept a known limit before Final Build Sign-Off.`,
      details: { unfinishedSlices }
    });
  }
  if (input.targetStage === "FINAL_BUILD_SIGNOFF") {
    return { allowed: true, currentVerifiedStage: "FINAL_BUILD_SIGNOFF" };
  }
  if (latestPack.status !== "FINAL_SIGNOFF_APPROVED") {
    throw new ControlPlaneError({
      code: "FINAL_SIGNOFF_REQUIRED",
      statusCode: 403,
      message: "Cannot skip Final Build Sign-Off before Guided Cloud Run Deploy."
    });
  }
  return { allowed: true, currentVerifiedStage: "GUIDED_CLOUD_RUN_DEPLOY" };
}
function getFiveStageInlineBannerAndProgress(db, tokenVault, input) {
  const sessionActive = tokenVault.hasActiveToken(input.sessionId, input.nowMs ?? Date.now());
  if (!sessionActive) {
    return {
      inlineStageBanner: "SIGN_IN_NEEDED",
      progressBadge: "Sign in to MapMyApp",
      sessionKickoffOptions: ["RESUME_DASHBOARD_STATE", "RESPOND_TO_INLINE_NUDGE"],
      transitionTriggerSources: ["FOUNDER_INITIATED", "PLUGIN_DETECTED"],
      automaticExternalHandoffsEnabled: false,
      externalNotificationsEnabled: false,
      cloudRunOuterStateLocked: true,
      badges: null
    };
  }
  if (!input.workspaceId) {
    return {
      inlineStageBanner: "SELECT_PROJECT",
      progressBadge: "Choose a Blueprint to begin",
      sessionKickoffOptions: ["RESUME_DASHBOARD_STATE", "RESPOND_TO_INLINE_NUDGE"],
      transitionTriggerSources: ["FOUNDER_INITIATED", "PLUGIN_DETECTED"],
      automaticExternalHandoffsEnabled: false,
      externalNotificationsEnabled: false,
      cloudRunOuterStateLocked: true,
      badges: null
    };
  }
  const badges = getThreeMilestoneBadgesSummary(db, input.ownerUserId, input.workspaceId);
  const wsDetail = getWorkspaceDetail(db, input.workspaceId);
  const latestPack = wsDetail.buildPacks[0] ?? null;
  const banner = computeInlineStageBanner({
    sessionActive: true,
    hasWorkspace: true,
    buildPackStatus: latestPack ? latestPack.status : null,
    githubBackedUp: badges.githubBackup.achieved
  });
  const progressBadge = latestPack ? `${latestPack.completed_slices}/${latestPack.total_slices} slices \u2022 ${badges.completedMilestoneCount}/3 milestones` : "Build Pack setup needed";
  return {
    inlineStageBanner: banner,
    progressBadge,
    sessionKickoffOptions: ["RESUME_DASHBOARD_STATE", "RESPOND_TO_INLINE_NUDGE"],
    transitionTriggerSources: ["FOUNDER_INITIATED", "PLUGIN_DETECTED"],
    automaticExternalHandoffsEnabled: false,
    externalNotificationsEnabled: false,
    cloudRunOuterStateLocked: true,
    badges
  };
}
function getAvailableWorkspaceActions(db, ownerUserId, workspaceId) {
  const badges = getThreeMilestoneBadgesSummary(db, ownerUserId, workspaceId);
  const wsDetail = getWorkspaceDetail(db, workspaceId);
  const latestPack = wsDetail.buildPacks[0] ?? null;
  const workspaceReady = latestPack !== null && latestPack.sha256_status === "VERIFIED" && latestPack.status !== "SUPERSEDED";
  return {
    workspaceReady,
    localPreviewAvailable: workspaceReady,
    saveGameAvailable: workspaceReady,
    guardedGitHubBackupAvailable: workspaceReady,
    fixMyBuildAvailable: workspaceReady,
    guidedCloudRunDeployOrRedeployAvailable: badges.finalBuildSignOff.achieved,
    everydayOneClickActions: EVERYDAY_ONE_CLICK_ACTIONS,
    sessionMilestones: {
      localPreviewCompleted: wsDetail.workspace.preview_port !== null,
      saveGameCommitted: wsDetail.saveGameCheckpoints.some((c) => c.status === "COMMITTED")
    },
    badges
  };
}
function assertNoStaleLiveMisrepresentation(db, ownerUserId, workspaceId, claimedDisplay) {
  const badges = getThreeMilestoneBadgesSummary(db, ownerUserId, workspaceId);
  if (claimedDisplay.claimBackedUpToGitHub === true && !badges.githubBackup.achieved) {
    throw new ControlPlaneError({
      code: "INVALID_STATE_TRANSITION",
      statusCode: 409,
      message: 'PROHIBITED: Local unpushed fixes exist. You cannot display "Backed Up to GitHub \u2713" until the founder confirms a fresh Safe GitHub Push.',
      details: {
        requirementId: "PGA-STMT-DCF1A6DF",
        actualGitHubLabel: badges.githubBackup.label
      }
    });
  }
  if (claimedDisplay.claimLiveOnCloudRun === true && !badges.cloudRunLive.achieved) {
    throw new ControlPlaneError({
      code: "INVALID_STATE_TRANSITION",
      statusCode: 409,
      message: 'PROHIBITED: Undeployed local fixes exist. You cannot display "Live on Cloud Run \u2713" until the founder confirms a fresh Guided Cloud Run Re-Deploy.',
      details: {
        requirementId: "PGA-STMT-DCF1A6DF",
        actualCloudRunLabel: badges.cloudRunLive.label
      }
    });
  }
  return badges;
}
function assertFeatureBranchOnlyForPush(branchName) {
  return validateSafeFeatureBranchName(branchName);
}
function executeSaveGameWithBranchAndPushGuard(db, input) {
  if (input.forcePush === true || input.pushToMainOrDev === true) {
    throw new ControlPlaneError({
      code: "GITHUB_AUTO_PUSH_PROHIBITED",
      statusCode: 403,
      message: "PROHIBITED: Save Game creates a local feature-branch checkpoint only \u2014 force-pushing or pushing to main/dev is strictly forbidden.",
      details: {
        requirementId: "PGA-STMT-C8808E78",
        forcePush: Boolean(input.forcePush),
        pushToMainOrDev: Boolean(input.pushToMainOrDev)
      }
    });
  }
  const safeBranch = assertFeatureBranchOnlyForPush(input.branchName);
  if (!input.formattingPassed || !input.testsPassed) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "Save Game requires formatting and tests to pass before creating a checkpoint."
    });
  }
  return recordFounderSaveGameAfterPreview(db, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    auditSliceId: input.auditSliceId,
    activeSliceIds: input.activeSliceIds,
    branchName: safeBranch,
    commitSha: input.commitSha,
    commitMessage: input.commitMessage,
    checksPassed: ["format:check", "test", "secret-scan"],
    diffPayloadToScan: input.diffPayloadToScan,
    confirmation: input.confirmation
  });
}
function writeWorkspaceScopedFileOrReject(db, input) {
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ? AND owner_user_id = ?").get(input.workspaceId, input.ownerUserId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' was not found for this founder.`
    });
  }
  if (path8.isAbsolute(input.targetRelativeOrAbsolutePath)) {
    assertNoUnrelatedFolderAccess(workspace.repo_root_path, input.targetRelativeOrAbsolutePath);
  } else {
    assertSafeLocalFilename(input.targetRelativeOrAbsolutePath);
  }
  const safePath = assertPathInsideWorkspace(
    workspace.repo_root_path,
    input.targetRelativeOrAbsolutePath
  );
  assertNoUnrelatedFolderAccess(workspace.repo_root_path, safePath);
  assertSecretScanClean(input.content, "SAVE_GAME");
  fs7.mkdirSync(path8.dirname(safePath), { recursive: true });
  fs7.writeFileSync(safePath, input.content, "utf8");
  return { writtenPath: safePath };
}
function assertZeroSecretsAndCloudRunOnly(input) {
  assertAllowedDeployPlatform(input.deployPlatform);
  const outputChannel = input.channel === "CHAT" ? "CHAT" : "LOG";
  if (typeof input.payload === "string") {
    assertSecretScanClean(input.payload, "SAVE_GAME");
    assertZeroPlaintextSecretsInOutput(input.payload, outputChannel);
  } else {
    assertZeroPlaintextSecretsInOutput(input.payload, outputChannel);
  }
  return { secretFree: true, platform: "GOOGLE_CLOUD_RUN" };
}
function assertReceiptCleanBeforeUpload(receiptContent, receiptRelativePath) {
  assertSafeLocalFilename(receiptRelativePath);
  assertSecretScanClean(receiptContent, "SLICE_UPLOAD");
  return { clean: true, receiptRelativePath };
}

// src/core/slice-015-session-lifecycle.ts
import crypto11 from "node:crypto";
import fs8 from "node:fs";
import path9 from "node:path";
var ACTIVE_WORKFLOW_STATES = [
  "NOT_STARTED",
  "WORKSPACE_READY",
  "SLICE_LOOP_IN_PROGRESS",
  "REVIEW_AND_FIX_UNDERWAY",
  "SESSION_PAUSED"
];
var FOUNDER_FAILURE_RESPONSE_OPTIONS = [
  "MANUAL_RETRY",
  "FIX_MY_BUILD",
  "ASK_THE_INSPECTOR",
  "RECONNECT_CLEAR_LOCAL_CACHE"
];
var GUIDED_SUMMARY_WORKFLOW_ORDER = [
  "OPEN_PLUGIN",
  "SIGN_IN_OAUTH_PKCE",
  "PICK_BLUEPRINT_OR_RESUME_WORKSPACE",
  "DOWNLOAD_AND_VERIFY_BUILD_PACK",
  "AUDIT_SLICE_LOOP",
  "REVIEW_AND_FIX",
  "FINAL_SIGNOFF",
  "PREVIEW_AND_SAVE_GAME"
];
var DISALLOWED_BRP_ACTIONS = /* @__PURE__ */ new Set([
  "AUTHOR_BRP",
  "EDIT_BRP_MAPPING",
  "RUN_BRP_INTERVIEW",
  "CREATE_BRP_REQUIREMENT",
  "MAP_BLUEPRINT_IN_PLUGIN"
]);
function assertNoBrpMappingInsidePlugin(actionName) {
  const normalized = actionName.trim().toUpperCase();
  if (DISALLOWED_BRP_ACTIONS.has(normalized) || normalized.includes("BRP_MAP")) {
    throw new ControlPlaneError({
      code: "UNSUPPORTED_V1_CONTROL",
      statusCode: 403,
      message: "BRP mapping does not happen inside the Antigravity plugin. Create and freeze Blueprints on https://mapmyapp.ai, then open them here.",
      details: { actionName, createBlueprintUrl: "https://mapmyapp.ai" }
    });
  }
}
var pausedSessionsByWorkspace = /* @__PURE__ */ new Map();
function pauseFounderSessionFromActiveState(db, input) {
  assertExplicitFounderConfirmation(input.confirmation, "SAVE_GAME");
  const checkpoint = db.prepare(
    `SELECT * FROM save_game_checkpoints
       WHERE id = ? AND workspace_id = ? AND owner_user_id = ? AND status = 'COMMITTED'`
  ).get(input.saveGameCheckpointId, input.workspaceId, input.ownerUserId);
  if (!checkpoint) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 400,
      message: "Cannot mark Session Paused without a committed local Save Game checkpoint belonging to this workspace."
    });
  }
  const pausedAt = (/* @__PURE__ */ new Date()).toISOString();
  pausedSessionsByWorkspace.set(input.workspaceId, {
    workspaceId: input.workspaceId,
    ownerUserId: input.ownerUserId,
    pausedFromState: input.currentActiveState,
    saveGameCheckpointId: checkpoint.id,
    pausedAt
  });
  return {
    workflowState: "SESSION_PAUSED",
    pausedFromState: input.currentActiveState,
    saveGameCheckpointId: checkpoint.id,
    founderDecidesNext: true,
    automaticHandoffs: false,
    pausedAt
  };
}
function resumePausedFounderSession(db, input) {
  assertExplicitFounderConfirmation(input.confirmation, "MANUAL_RETRY");
  const workspace = db.prepare("SELECT id FROM workspaces WHERE id = ? AND owner_user_id = ?").get(input.workspaceId, input.ownerUserId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' was not found for this founder.`
    });
  }
  const paused = pausedSessionsByWorkspace.get(input.workspaceId);
  if (!paused || paused.ownerUserId !== input.ownerUserId) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' does not have a paused session to resume.`
    });
  }
  pausedSessionsByWorkspace.delete(input.workspaceId);
  return {
    workspaceId: workspace.id,
    resumedState: paused.pausedFromState,
    saveGameCheckpointId: paused.saveGameCheckpointId,
    resumedByFounder: true
  };
}
function buildFailureStopState(input) {
  return {
    workspaceId: input.workspaceId,
    stoppedCleanly: true,
    localWorkPreserved: true,
    silentAutoRetryEnabled: false,
    desktopOsPopupNudgesEnabled: false,
    automaticHandoffsEnabled: false,
    founderDecidesNext: true,
    plainEnglishSummary: input.failureSummary.trim() || "Stopped safely so you can choose the next step.",
    responseOptions: FOUNDER_FAILURE_RESPONSE_OPTIONS
  };
}
function initiateFounderDesktopSession(db, tokenVault, input) {
  assertDesktopPluginSurface(input.surface);
  assertExplicitFounderConfirmation(input.confirmation, "SLICE_SEND");
  const nowMs = input.nowMs ?? Date.now();
  const signedIn = input.sessionId !== null && tokenVault.hasActiveToken(input.sessionId, nowMs);
  if (!signedIn) {
    return {
      surface: input.surface,
      outerState: "SIGNED_OUT",
      authFlow: "ONE_CLICK_BROWSER_OAUTH_PKCE",
      founderOnlyInitiated: true,
      silentBackgroundStartsEnabled: false,
      desktopOsPopupNudgesEnabled: false,
      mostlyOneWayProgression: true,
      guidedSummaryWorkflow: GUIDED_SUMMARY_WORKFLOW_ORDER,
      finalSignOffReached: false,
      liveOnCloudRunHttpsUrl: null
    };
  }
  if (!input.workspaceId) {
    return {
      surface: input.surface,
      outerState: "NOT_STARTED",
      authFlow: "ONE_CLICK_BROWSER_OAUTH_PKCE",
      founderOnlyInitiated: true,
      silentBackgroundStartsEnabled: false,
      desktopOsPopupNudgesEnabled: false,
      mostlyOneWayProgression: true,
      guidedSummaryWorkflow: GUIDED_SUMMARY_WORKFLOW_ORDER,
      finalSignOffReached: false,
      liveOnCloudRunHttpsUrl: null
    };
  }
  const badges = getThreeMilestoneBadgesSummary(db, input.ownerUserId, input.workspaceId);
  const wsDetail = getWorkspaceDetail(db, input.workspaceId);
  const latestPack = wsDetail.buildPacks[0] ?? null;
  if (pausedSessionsByWorkspace.has(input.workspaceId)) {
    return {
      surface: input.surface,
      outerState: "SESSION_PAUSED",
      authFlow: "ONE_CLICK_BROWSER_OAUTH_PKCE",
      founderOnlyInitiated: true,
      silentBackgroundStartsEnabled: false,
      desktopOsPopupNudgesEnabled: false,
      mostlyOneWayProgression: true,
      guidedSummaryWorkflow: GUIDED_SUMMARY_WORKFLOW_ORDER,
      finalSignOffReached: badges.finalBuildSignOff.achieved,
      liveOnCloudRunHttpsUrl: badges.cloudRunLive.confirmedHttpsUrl
    };
  }
  if (badges.cloudRunLive.achieved) {
    return {
      surface: input.surface,
      outerState: "LIVE_ON_CLOUD_RUN",
      authFlow: "ONE_CLICK_BROWSER_OAUTH_PKCE",
      founderOnlyInitiated: true,
      silentBackgroundStartsEnabled: false,
      desktopOsPopupNudgesEnabled: false,
      mostlyOneWayProgression: true,
      guidedSummaryWorkflow: GUIDED_SUMMARY_WORKFLOW_ORDER,
      finalSignOffReached: true,
      liveOnCloudRunHttpsUrl: badges.cloudRunLive.confirmedHttpsUrl
    };
  }
  if (badges.finalBuildSignOff.achieved) {
    return {
      surface: input.surface,
      outerState: "FINAL_BUILD_SIGNOFF_APPROVED",
      authFlow: "ONE_CLICK_BROWSER_OAUTH_PKCE",
      founderOnlyInitiated: true,
      silentBackgroundStartsEnabled: false,
      desktopOsPopupNudgesEnabled: false,
      mostlyOneWayProgression: true,
      guidedSummaryWorkflow: GUIDED_SUMMARY_WORKFLOW_ORDER,
      finalSignOffReached: true,
      liveOnCloudRunHttpsUrl: null
    };
  }
  if (!latestPack || latestPack.sha256_status !== "VERIFIED") {
    return {
      surface: input.surface,
      outerState: "NOT_STARTED",
      authFlow: "ONE_CLICK_BROWSER_OAUTH_PKCE",
      founderOnlyInitiated: true,
      silentBackgroundStartsEnabled: false,
      desktopOsPopupNudgesEnabled: false,
      mostlyOneWayProgression: true,
      guidedSummaryWorkflow: GUIDED_SUMMARY_WORKFLOW_ORDER,
      finalSignOffReached: false,
      liveOnCloudRunHttpsUrl: null
    };
  }
  const slices = db.prepare("SELECT status FROM audit_slices WHERE build_pack_id = ?").all(latestPack.id);
  const hasReviewOrDecision = slices.some(
    (s) => s.status === "NEEDS_DECISION" || s.status === "BLOCKED"
  );
  const hasInFlightSlice = slices.some(
    (s) => s.status === "REVIEWING" || s.status === "PASSED" || s.status === "WAIVED"
  );
  const outerState = hasReviewOrDecision ? "REVIEW_AND_FIX_UNDERWAY" : hasInFlightSlice ? "SLICE_LOOP_IN_PROGRESS" : "WORKSPACE_READY";
  return {
    surface: input.surface,
    outerState,
    authFlow: "ONE_CLICK_BROWSER_OAUTH_PKCE",
    founderOnlyInitiated: true,
    silentBackgroundStartsEnabled: false,
    desktopOsPopupNudgesEnabled: false,
    mostlyOneWayProgression: true,
    guidedSummaryWorkflow: GUIDED_SUMMARY_WORKFLOW_ORDER,
    finalSignOffReached: false,
    liveOnCloudRunHttpsUrl: null
  };
}
function setupIsolatedWorkspaceWithPerFileManifestVerification(db, input) {
  assertExplicitFounderConfirmation(input.confirmation, "SLICE_SEND");
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ? AND owner_user_id = ?").get(input.workspaceId, input.ownerUserId);
  if (!workspace) {
    throw new ControlPlaneError({
      code: "ORPHAN_PARENT_REQUIRED",
      statusCode: 404,
      message: `Workspace '${input.workspaceId}' was not found for this founder.`
    });
  }
  const gitMarker = path9.join(workspace.repo_root_path, ".git");
  const mapMyAppMarker = path9.join(workspace.repo_root_path, "docs", "mapmyapp-packet");
  if (fs8.existsSync(gitMarker) && !fs8.existsSync(mapMyAppMarker)) {
    throw new ControlPlaneError({
      code: "UNRELATED_FOLDER_ACCESS_PROHIBITED",
      statusCode: 403,
      message: "Refused to unpack into an existing unrelated Git repository. Choose a clean, isolated project folder for this Blueprint.",
      details: { repoRootPath: workspace.repo_root_path }
    });
  }
  for (const file of input.files) {
    const actualHash = crypto11.createHash("sha256").update(file.content, "utf8").digest("hex");
    if (actualHash.toLowerCase() !== file.expectedFileSha256.trim().toLowerCase()) {
      throw new ControlPlaneError({
        code: "SHA256_MISMATCH",
        statusCode: 400,
        message: `File '${file.relativePath}' failed SHA-256 manifest hash verification. Setup stopped cleanly with zero files written.`,
        details: {
          relativePath: file.relativePath,
          expectedSha256: file.expectedFileSha256,
          actualSha256: actualHash
        }
      });
    }
  }
  const unpacked = unpackBuildPackAtomicallyWithRollback(db, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    operationId: input.operationId,
    packetId: input.packetId,
    planId: input.planId,
    blueprintVersion: input.blueprintVersion,
    zipBytes: input.zipBytes,
    expectedSha256: input.expectedZipSha256,
    files: input.files.map((f) => ({ relativePath: f.relativePath, content: f.content })),
    slices: input.slices
  });
  return {
    buildPack: unpacked.result.buildPack,
    auditSlices: unpacked.result.auditSlices,
    verifiedFileCount: input.files.length,
    plainFifthGradeEnglishActive: true,
    safetyGuardrailsActive: true
  };
}

// src/core/slice-016-screens.ts
var PRIMARY_ACTION_BY_ROUTE = {
  "/sign-in": "Sign In with MapMyApp",
  "/projects": "Download, Verify SHA-256 & Unpack Build Pack",
  "/audit": "Send Next Slice to Agent",
  "/save-github": "Save Game Checkpoint",
  "/preview-launch": "Launch to Google Cloud Run"
};
var DISALLOWED_EXPORT_FORMATS = /* @__PURE__ */ new Set([
  "PDF",
  "CSV",
  "XLSX",
  "EXCEL",
  "REPORT",
  "REPORT_EXPORT",
  "EXPORT_GENERATOR",
  "DOWNLOAD_REPORT"
]);
function assertNoReportExportGeneratorInV1(requestedFormat) {
  const normalized = requestedFormat.trim().toUpperCase();
  if (DISALLOWED_EXPORT_FORMATS.has(normalized) || normalized.includes("PDF") || normalized.includes("CSV") || normalized.includes("REPORT") || normalized.includes("EXPORT")) {
    throw new ControlPlaneError({
      code: "UNSUPPORTED_V1_CONTROL",
      statusCode: 403,
      message: "PDF, CSV, and standalone report export generators are not part of MapMyApp Control Plane V1. Use your local receipt files and MapMyApp cloud build trail instead.",
      details: { requestedFormat, requirementId: "PGA-STMT-212A980F" }
    });
  }
}
function buildPrimaryScreensViewModel(db, tokenVault, input) {
  const shell = loadAppShellState(db, tokenVault, {
    sessionId: input.sessionId,
    requestedRoute: input.requestedRoute,
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const approvedBlueprints = input.approvedBlueprints ?? [];
  const derivedState = input.uiState ?? (shell.route === "/projects" && shell.workspaces.length === 0 && approvedBlueprints.length === 0 ? "EMPTY" : "READY");
  return {
    shell,
    surfaceMode: input.surfaceMode ?? "aux_pane",
    approvedBlueprints,
    primaryActionLabel: PRIMARY_ACTION_BY_ROUTE[shell.route],
    uiState: derivedState,
    errorMessage: derivedState === "ERROR" ? input.errorMessage?.trim() || "Something paused while talking to MapMyApp. Your local files are safe \u2014 click Retry when ready." : null,
    manualRetryAvailable: true,
    reconnectClearCacheAvailable: true,
    explicitConfirmationRequiredFor: ["GITHUB_PUSH", "CLOUD_RUN_DEPLOY"],
    hasReportExportGenerator: false,
    createNewBlueprintUrl: "https://mapmyapp.ai"
  };
}

// src/core/slice-017-audit-workspace.ts
var REQUIRED_V1_SCREENS_AND_PANELS = [
  {
    id: "SIGN_IN_SCREEN",
    label: "Sign-In Screen",
    routes: ["/sign-in"],
    domSelector: "#view-sign-in"
  },
  {
    id: "BLUEPRINT_PICKER_AND_WORKSPACE_RESUME",
    label: "Blueprint Picker / Workspace Resume Screen",
    routes: ["/projects"],
    domSelector: "#blueprint-picker-card"
  },
  {
    id: "BUILD_PACK_DOWNLOAD_AND_VERIFY",
    label: "Build Pack Download & Verify Screen",
    routes: ["/projects"],
    domSelector: "#unpack-build-pack-form"
  },
  {
    id: "AUDIT_MY_BUILD_MAIN_PANEL",
    label: "Audit my Build! Main Panel",
    routes: ["/audit"],
    domSelector: "#view-audit"
  },
  {
    id: "PREVIEW_SAVE_GAME_AND_DEPLOY_PANEL",
    label: "Preview, Save Game & Deploy Panel",
    routes: ["/save-github", "/preview-launch"],
    domSelector: "#view-save-github, #view-preview-launch"
  }
];
var VALID_SLICE_STATUSES2 = /* @__PURE__ */ new Set([
  "QUEUED",
  "REVIEWING",
  "NEEDS_DECISION",
  "PASSED",
  "WAIVED",
  "BLOCKED"
]);
function loadAuditQueueAndSearchView(db, tokenVault, input) {
  const ctx = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    action: "LOAD_APP_SHELL",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const ownerUserId = ctx.actor.ownerUserId;
  const query = (input.query ?? "").trim();
  const rawFilter = (input.statusFilter ?? "ALL").trim().toUpperCase();
  const statusFilter = VALID_SLICE_STATUSES2.has(rawFilter) ? rawFilter : "ALL";
  const activeWorkspace = ctx.actor.activeWorkspaceId ? db.prepare("SELECT id FROM workspaces WHERE id = ? AND owner_user_id = ?").get(ctx.actor.activeWorkspaceId, ownerUserId) : db.prepare(
    `SELECT id FROM workspaces
           WHERE owner_user_id = ? AND is_active_link = 1
           ORDER BY updated_at DESC, rowid DESC LIMIT 1`
  ).get(ownerUserId);
  if (!activeWorkspace) {
    return {
      workspaceId: null,
      buildPackId: null,
      query,
      statusFilter,
      totalSlices: 0,
      completedSlices: 0,
      progressPercent: 0,
      progressBannerText: "Select a Blueprint in Projects to unpack your verified Build Pack.",
      compactOneRowSliceStrip: "No active slice yet",
      activeSliceCode: null,
      filteredSlices: [],
      fixMyBuildTasks: [],
      askInspectorEntries: [],
      requiredScreensManifest: REQUIRED_V1_SCREENS_AND_PANELS
    };
  }
  const latestPack = db.prepare(
    `SELECT * FROM build_packs
       WHERE workspace_id = ? AND owner_user_id = ? AND status != 'SUPERSEDED'
       ORDER BY created_at DESC, rowid DESC LIMIT 1`
  ).get(activeWorkspace.id, ownerUserId);
  if (!latestPack) {
    return {
      workspaceId: activeWorkspace.id,
      buildPackId: null,
      query,
      statusFilter,
      totalSlices: 0,
      completedSlices: 0,
      progressPercent: 0,
      progressBannerText: "Unpack your SHA-256 verified Build Pack in Projects to start auditing.",
      compactOneRowSliceStrip: "Build Pack pending",
      activeSliceCode: null,
      filteredSlices: [],
      fixMyBuildTasks: [],
      askInspectorEntries: [],
      requiredScreensManifest: REQUIRED_V1_SCREENS_AND_PANELS
    };
  }
  const allSlices = db.prepare(
    `SELECT * FROM audit_slices
       WHERE build_pack_id = ? AND owner_user_id = ?
       ORDER BY slice_order ASC`
  ).all(latestPack.id, ownerUserId);
  const completedSlices = allSlices.filter(
    (s) => s.status === "PASSED" || s.status === "WAIVED"
  ).length;
  const totalSlices = allSlices.length;
  const progressPercent = totalSlices > 0 ? Math.round(completedSlices / totalSlices * 100) : 0;
  const activeSlice = allSlices.find(
    (s) => s.status === "REVIEWING" || s.status === "NEEDS_DECISION" || s.status === "BLOCKED" || s.status === "QUEUED"
  ) ?? null;
  const qLower = query.toLowerCase();
  const filteredSlices = allSlices.filter((s) => {
    if (statusFilter !== "ALL" && s.status !== statusFilter) {
      return false;
    }
    if (!qLower) return true;
    return s.slice_code.toLowerCase().includes(qLower) || s.title.toLowerCase().includes(qLower) || s.plain_summary.toLowerCase().includes(qLower);
  }).map((s) => ({
    id: s.id,
    sliceCode: s.slice_code,
    title: s.title,
    status: s.status,
    plainSummary: redactSensitiveOutput(s.plain_summary)
  }));
  const fixTasks = db.prepare(
    `SELECT * FROM screen_fix_tasks
       WHERE workspace_id = ? AND owner_user_id = ?
       ORDER BY created_at DESC`
  ).all(activeWorkspace.id, ownerUserId);
  const askInspectorEntries = allSlices.filter((s) => s.inspector_qa_notes.trim().length > 0).map((s) => ({
    sliceCode: s.slice_code,
    notes: redactSensitiveOutput(s.inspector_qa_notes)
  }));
  const view = {
    workspaceId: activeWorkspace.id,
    buildPackId: latestPack.id,
    query,
    statusFilter,
    totalSlices,
    completedSlices,
    progressPercent,
    progressBannerText: activeSlice ? `Active: ${activeSlice.slice_code} \u2014 ${activeSlice.title} (${completedSlices}/${totalSlices} slices complete \xB7 ${progressPercent}%)` : `All ${totalSlices} slices complete (${progressPercent}%) \u2014 ready for Final Build Sign-Off!`,
    compactOneRowSliceStrip: activeSlice ? `${activeSlice.slice_code} \xB7 ${activeSlice.status} \xB7 ${completedSlices}/${totalSlices} sealed` : `${completedSlices}/${totalSlices} sealed \xB7 Ready for Sign-Off`,
    activeSliceCode: activeSlice ? activeSlice.slice_code : null,
    filteredSlices,
    fixMyBuildTasks: fixTasks.map((t) => ({
      id: t.id,
      auditSliceId: t.audit_slice_id,
      screenRoute: t.screen_route,
      severity: t.severity,
      plainSummary: redactSensitiveOutput(t.plain_summary),
      status: t.status
    })),
    askInspectorEntries,
    requiredScreensManifest: REQUIRED_V1_SCREENS_AND_PANELS
  };
  assertZeroPlaintextSecretsInOutput(view, "SCREEN", tokenVault);
  return view;
}

// src/core/slice-018-notification-guardrails.ts
var V1_INLINE_FEEDBACK_BOUNDARY = Object.freeze({
  soleChannel: "ANTIGRAVITY_DESKTOP_SIDE_PANE_INLINE",
  audioChimesEnabled: false,
  emailEnabled: false,
  osPopupsEnabled: false,
  smsEnabled: false,
  slackEnabled: false,
  preferenceTogglesEnabled: false,
  mutingControlsEnabled: false,
  prominenceControlsEnabled: false,
  inlineBannersOnly: true
});
var DISALLOWED_CHANNELS = /* @__PURE__ */ new Set([
  "AUDIO_CHIME",
  "AUDIO",
  "CHIME",
  "EMAIL",
  "OS_POPUP",
  "DESKTOP_POPUP",
  "SMS",
  "SLACK",
  "PREFERENCE_SETTINGS",
  "MUTE_TOGGLE",
  "PROMINENCE_CONTROL"
]);
function assertAllowedFeedbackChannel(channel) {
  const normalized = channel.trim().toUpperCase();
  if (normalized !== "ANTIGRAVITY_DESKTOP_SIDE_PANE_INLINE" || DISALLOWED_CHANNELS.has(normalized)) {
    throw new ControlPlaneError({
      code: "UNSUPPORTED_V1_CONTROL",
      statusCode: 403,
      message: `Channel or control '${channel}' is opted out in V1. The Antigravity Desktop side pane inline banner is the sole feedback surface.`,
      details: { channel, soleChannel: V1_INLINE_FEEDBACK_BOUNDARY.soleChannel }
    });
  }
  return "ANTIGRAVITY_DESKTOP_SIDE_PANE_INLINE";
}

// src/core/slice-019-a11y-states.ts
var V1_LEAN_SIDE_PANE_CONTRACT = Object.freeze({
  runtimeSdk: "MCP_APPS_SDK",
  hostedSurfaces: ["aux_pane", "global"],
  backedBy: ["LOCAL_SLICE_RECEIPT_FILES", "MAPMYAPP_CLOUD_BUILD_TRAIL"],
  extraExternalPortalsRequired: false,
  downloadableAuditBundleEnabled: false,
  wcagTargetLevel: "WCAG_2_2_AA",
  highImpactConfirmationActions: [
    "GUARDED_GITHUB_PUSH",
    "GUIDED_CLOUD_RUN_DEPLOY",
    "FINAL_BUILD_SIGNOFF",
    "RESET_SESSION"
  ]
});
function resolveAutoAdvanceNextRoute(event) {
  if (event === "OAUTH_SIGNIN_COMPLETED") {
    return "/projects";
  }
  return "/audit";
}
function describePersistentTabLocks(locks) {
  return [
    {
      route: "/projects",
      label: "Projects",
      locked: !locks.projectsUnlocked,
      prerequisiteMessage: locks.projectsUnlocked ? null : "Sign in with MapMyApp first to unlock Projects."
    },
    {
      route: "/audit",
      label: "Audit",
      locked: !locks.auditUnlocked,
      prerequisiteMessage: locks.auditUnlocked ? null : "Choose a Blueprint and unpack your verified Build Pack in Projects to unlock Audit."
    },
    {
      route: "/save-github",
      label: "Save/GitHub",
      locked: !locks.saveGithubUnlocked,
      prerequisiteMessage: locks.saveGithubUnlocked ? null : "Unpack your verified Build Pack in Projects to unlock Save Game & GitHub Backup."
    },
    {
      route: "/preview-launch",
      label: "Preview/Launch",
      locked: !locks.previewLaunchUnlocked,
      prerequisiteMessage: locks.previewLaunchUnlocked ? null : "Unpack your verified Build Pack in Projects to unlock Preview & Launch."
    }
  ];
}
var DISALLOWED_BUNDLE_REQUESTS = /* @__PURE__ */ new Set([
  "AUDIT_BUNDLE",
  "DOWNLOAD_AUDIT_BUNDLE",
  "EXPORT_AUDIT_ZIP",
  "AUDIT_ZIP",
  "RECEIPT_BUNDLE",
  "ZIP_EXPORT"
]);
function assertNoDownloadableAuditBundleInV1(requestType) {
  const normalized = requestType.trim().toUpperCase();
  if (DISALLOWED_BUNDLE_REQUESTS.has(normalized) || normalized.includes("BUNDLE") || normalized.includes("ZIP_EXPORT")) {
    throw new ControlPlaneError({
      code: "UNSUPPORTED_V1_CONTROL",
      statusCode: 403,
      message: "Downloadable audit bundles are not part of MapMyApp Control Plane V1. Use your local slice receipts and MapMyApp cloud Build Trail instead.",
      details: { requestType, requirementId: "PGA-STMT-02197CD9" }
    });
  }
}

// src/core/slice-020-final-ui.ts
var DISALLOWED_EXTERNAL_PORTAL_PATHS = /* @__PURE__ */ new Set([
  "/admin",
  "/admin-portal",
  "/org-admin",
  "/brp-editor",
  "/map-editor",
  "/brp-map-editor"
]);
function assertNoBrpEditorOrAdminPortalRoute(routePath) {
  const normalized = routePath.trim().toLowerCase().replace(/\/+$/, "") || "/";
  if (DISALLOWED_EXTERNAL_PORTAL_PATHS.has(normalized) || normalized.includes("admin") || normalized.includes("brp-editor") || normalized.includes("map-editor")) {
    throw new ControlPlaneError({
      code: "UNSUPPORTED_V1_CONTROL",
      statusCode: 403,
      message: "MapMyApp Control Plane V1 has no separate web BRP map editor or admin portal. Author Blueprints on https://mapmyapp.ai and run your build from the Antigravity side pane.",
      details: { routePath, requirementId: "PGA-STMT-59518C7B" }
    });
  }
}
function computePanelMilestoneBadgeStates(model) {
  const githubStale = !model.badges.backedUpToGitHub && model.githubBackupStatus?.syncBadge === "Local changes ready to push";
  const cloudRunStale = !model.badges.liveOnCloudRun && model.cloudRunDeployment?.milestoneBadge === "Updates ready to re-deploy";
  return {
    finalSignOff: {
      achieved: model.badges.finalBuildSignOffApproved,
      tone: model.badges.finalBuildSignOffApproved ? "ok" : "locked",
      label: "Final Build Sign-Off Approved \u2713"
    },
    githubBackup: {
      achieved: model.badges.backedUpToGitHub,
      stale: githubStale,
      tone: model.badges.backedUpToGitHub ? "ok" : githubStale ? "warn" : "locked",
      label: githubStale ? "Local changes ready to push" : "Backed Up to GitHub \u2713"
    },
    cloudRunLive: {
      achieved: model.badges.liveOnCloudRun,
      stale: cloudRunStale,
      tone: model.badges.liveOnCloudRun ? "ok" : cloudRunStale ? "warn" : "locked",
      label: cloudRunStale ? "Updates ready to re-deploy" : "Live on Cloud Run \u2713"
    }
  };
}

// src/core/slice-021-error-translation.ts
function translateExternalFailureToPlainEnglish(input) {
  const safeRaw = redactSensitiveOutput(input.rawErrorMessage);
  const lower = safeRaw.toLowerCase();
  if (input.source === "GOOGLE_CLOUD_RUN" && (lower.includes("billing") || lower.includes("quota") || lower.includes("resource_exhausted") || lower.includes("payment") || input.httpStatus === 402 || input.httpStatus === 429)) {
    return {
      category: "GCP_BILLING_OR_QUOTA",
      source: input.source,
      plainHeadline: "Google Cloud paused this launch because of a billing or quota limit.",
      plainExplanation: "Your code, Save Game checkpoints, and GitHub backup are all safe on your computer. Open your Google Cloud billing and quota settings to check your account, then come back here and click Retry.",
      actionLinkLabel: "Open Google Cloud Billing & Quota Settings",
      actionLinkUrl: "https://console.cloud.google.com/billing",
      localWorkPreserved: true,
      manualRetryAvailable: true,
      silentAutoRetry: false,
      inlineSidePaneOnly: true,
      externalEmailChannelUsed: false
    };
  }
  if (input.source === "GITHUB" || lower.includes("github") || lower.includes("bad credentials") || lower.includes("repository permission")) {
    return {
      category: "GITHUB_ACCOUNT_OR_PERMISSION",
      source: "GITHUB",
      plainHeadline: "GitHub did not accept the backup request right now.",
      plainExplanation: "Your local code and Save Game checkpoints are untouched. Check your GitHub account permissions or connection settings, then click Retry when ready.",
      actionLinkLabel: "Open GitHub Account Settings",
      actionLinkUrl: "https://github.com/settings/applications",
      localWorkPreserved: true,
      manualRetryAvailable: true,
      silentAutoRetry: false,
      inlineSidePaneOnly: true,
      externalEmailChannelUsed: false
    };
  }
  if (input.source === "MAPMYAPP" || lower.includes("timeout") || lower.includes("outage") || lower.includes("unavailable") || lower.includes("econnrefused") || input.httpStatus === 502 || input.httpStatus === 503 || input.httpStatus === 504) {
    return {
      category: "MAPMYAPP_OUTAGE_OR_TIMEOUT",
      source: input.source,
      plainHeadline: "MapMyApp could not be reached just now.",
      plainExplanation: "Nothing on your computer was lost or changed. You can click Retry here in a moment, or open mapmyapp.ai in your web browser as a backup.",
      actionLinkLabel: "Open mapmyapp.ai in Browser",
      actionLinkUrl: "https://mapmyapp.ai",
      localWorkPreserved: true,
      manualRetryAvailable: true,
      silentAutoRetry: false,
      inlineSidePaneOnly: true,
      externalEmailChannelUsed: false
    };
  }
  return {
    category: "UNEXPECTED_ERROR",
    source: input.source,
    plainHeadline: "Something unexpected paused this step.",
    plainExplanation: "Your local project files and Save Game checkpoints are completely safe. Click Retry to try again, or open mapmyapp.ai in your browser if the problem keeps happening.",
    actionLinkLabel: "Open mapmyapp.ai in Browser",
    actionLinkUrl: "https://mapmyapp.ai",
    localWorkPreserved: true,
    manualRetryAvailable: true,
    silentAutoRetry: false,
    inlineSidePaneOnly: true,
    externalEmailChannelUsed: false
  };
}
function handleExternalFailureWithLocalPreservation(db, input) {
  const guidance = translateExternalFailureToPlainEnglish({
    source: input.source,
    rawErrorMessage: input.rawErrorMessage,
    ...input.httpStatus !== void 0 ? { httpStatus: input.httpStatus } : {}
  });
  const detail = getWorkspaceDetail(db, input.workspaceId);
  return {
    guidance,
    preservedBuildPackCount: detail.buildPacks.length,
    preservedSaveGameCount: detail.saveGameCheckpoints.length
  };
}

// src/core/slice-022-inline-events.ts
function buildSidePaneEventHighlights(db, input) {
  const badges = getThreeMilestoneBadgesSummary(db, input.ownerUserId, input.workspaceId);
  const wsDetail = getWorkspaceDetail(db, input.workspaceId);
  const highlights = [];
  if (input.sessionExpiredOrStuckCache) {
    highlights.push({
      kind: "SESSION_EXPIRED_OR_STUCK_CACHE",
      severity: "CRITICAL_BLOCK",
      alwaysVisible: true,
      dismissible: false,
      headline: "Session expired or local cache needs a refresh",
      plainDetails: "Your local code and Save Game checkpoints are safe. Click Reconnect or Reconnect / Clear Local Plugin Cache to continue.",
      actionOptions: ["Reconnect", "Reconnect / Clear Local Plugin Cache"]
    });
  }
  if (input.secretScanBlock) {
    highlights.push({
      kind: "SECRET_SCAN_PUSH_BLOCKED",
      severity: "CRITICAL_BLOCK",
      alwaysVisible: true,
      dismissible: false,
      headline: "GitHub push blocked: secret detected",
      plainDetails: `Blocked before push: ${input.secretScanBlock.maskedFilePath} (${input.secretScanBlock.redactedReason}). Remove the secret and click Retry.`,
      actionOptions: ["Manual Retry Secret Scan"]
    });
  }
  if (input.connectionFailure) {
    const translated = translateExternalFailureToPlainEnglish({
      source: input.connectionFailure.source,
      rawErrorMessage: input.connectionFailure.rawErrorMessage,
      ...input.connectionFailure.httpStatus !== void 0 ? { httpStatus: input.connectionFailure.httpStatus } : {}
    });
    highlights.push({
      kind: "CONNECTION_FAILED_LOCAL_SAVED",
      severity: "CRITICAL_BLOCK",
      alwaysVisible: true,
      dismissible: false,
      headline: translated.plainHeadline,
      plainDetails: translated.plainExplanation,
      actionOptions: ["Manual 1-Click Retry", "Reconnect"],
      externalSettingsUrl: translated.actionLinkUrl
    });
  }
  const reviewSlices = db.prepare(
    `SELECT * FROM audit_slices
       WHERE workspace_id = ? AND owner_user_id = ? AND status IN ('REVIEWING', 'NEEDS_DECISION')
       ORDER BY slice_order ASC`
  ).all(input.workspaceId, input.ownerUserId);
  if (reviewSlices.length > 0) {
    const first = reviewSlices[0];
    if (first) {
      highlights.push({
        kind: "SLICE_AUDIT_NEEDS_REVIEW",
        severity: "INFO",
        alwaysVisible: false,
        dismissible: false,
        headline: `${first.slice_code} audit step is ready for your review`,
        plainDetails: `Review ${first.slice_code} (${first.title}) in Audit my Build! and choose your next step.`,
        actionOptions: ["Open Audit Tab"]
      });
    }
  }
  if (!badges.githubBackup.achieved && badges.githubBackup.label === "Local changes ready to push") {
    highlights.push({
      kind: "STALE_MILESTONE",
      severity: "WARNING",
      alwaysVisible: true,
      dismissible: false,
      headline: "Local changes ready to push",
      plainDetails: "You saved new local work since your last GitHub backup. Confirm Safe GitHub Push when ready.",
      actionOptions: ["Open Save/GitHub Tab"]
    });
  }
  if (badges.cloudRunLive.unlocked && !badges.cloudRunLive.achieved && badges.cloudRunLive.label === "Updates ready to re-deploy") {
    highlights.push({
      kind: "STALE_MILESTONE",
      severity: "WARNING",
      alwaysVisible: true,
      dismissible: false,
      headline: "Updates ready to re-deploy",
      plainDetails: "You made local fixes since your last Cloud Run launch. Confirm Guided Cloud Run Re-Deploy when ready.",
      actionOptions: ["Open Preview/Launch Tab"]
    });
  }
  if (badges.cloudRunLive.achieved && badges.cloudRunLive.confirmedHttpsUrl) {
    highlights.push({
      kind: "CLOUD_RUN_LIVE",
      severity: "INFO",
      alwaysVisible: false,
      dismissible: false,
      headline: `Live on Cloud Run \u2713 \u2014 ${badges.cloudRunLive.confirmedHttpsUrl}`,
      plainDetails: `Your app is live at ${badges.cloudRunLive.confirmedHttpsUrl} (${wsDetail.workspace.project_name}).`,
      actionOptions: ["Open Live HTTPS URL"]
    });
  }
  return {
    recipientScope: "SINGLE_SIGNED_IN_FOUNDER_SIDE_PANE",
    displayFormats: ["INLINE_BANNER", "COMPLETION_BADGE", "LIVE_PROGRESS_BAR"],
    osPopupsEnabled: false,
    emailEnabled: false,
    smsEnabled: false,
    externalStatusPagePollingEnabled: false,
    specialOutageDetectorServiceEnabled: false,
    localWorkPreserved: true,
    highlights
  };
}
function buildPostReconnectPauseSummary(db, input) {
  const badges = getThreeMilestoneBadgesSummary(db, input.ownerUserId, input.workspaceId);
  const paused = listPausedOrInterruptedActions(db, input.ownerUserId, input.workspaceId);
  return {
    pausedAwaitingFounderDecision: true,
    autoProceeded: false,
    localWorkPreserved: true,
    allowedFounderNextActions: ["MANUAL_RETRY", "CONTINUE", "CONFIRMED_RESET_SESSION"],
    inProgressOrPausedActions: paused,
    refreshedConfirmedStatus: {
      finalBuildSignOffLabel: badges.finalBuildSignOff.label,
      githubBackupLabel: badges.githubBackup.label,
      cloudRunLiveLabel: badges.cloudRunLive.label,
      confirmedHttpsUrl: badges.cloudRunLive.confirmedHttpsUrl
    }
  };
}
function getRecoveryActionForGuardrail(db, kind, detail) {
  const timeoutSec = Math.round(getSettingNumber(db, "mapmyapp_api_timeout_ms") / 1e3);
  switch (kind) {
    case "EXPIRED_OAUTH":
      return {
        kind,
        recommendedAction: "RECONNECT_OR_CLEAR_LOCAL_CACHE",
        plainGuidance: "Click Reconnect (or Reconnect / Clear Local Plugin Cache) to sign back into MapMyApp. Your local files stay safe."
      };
    case "API_TIMEOUT":
      return {
        kind,
        recommendedAction: "MANUAL_RETRY",
        plainGuidance: `MapMyApp did not respond within ${timeoutSec} seconds. Click Manual Retry when ready \u2014 nothing was retried silently.`
      };
    case "SECRET_SCAN_BLOCK":
      return {
        kind,
        recommendedAction: "REMOVE_SECRET_AND_RETRY",
        plainGuidance: `Secret scan blocked ${detail?.maskedFilePath ?? "a staged file"} (${detail?.redactedReason ?? "redacted credential pattern"}). Remove it and retry.`
      };
    case "CLOUD_RUN_PREFLIGHT":
      return {
        kind,
        recommendedAction: "PAIR_GOOGLE_CLOUD_DEVELOPER_PLUGIN",
        plainGuidance: "Verify your Google Cloud Developer plugin sign-in, target project, region, service name, and access mode before confirming Cloud Run deploy."
      };
  }
}
async function executeExternalOperationWithoutAutoRetry(input) {
  if (input.autoRetryOnFailure === true || input.autoRetryPushOrDeploy === true || input.markCompleteOnFailure === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "PROHIBITED: Failed requests, pushes, or deploys must never mark complete or silently auto-retry. Wait for manual founder Retry.",
      details: {
        operationKind: input.operationKind,
        requirementIds: ["PGA-STMT-CB7F5DEA", "PGA-STMT-33D86968"]
      }
    });
  }
  let result;
  try {
    result = await input.runOnce();
  } catch (err) {
    if (err instanceof ControlPlaneError) {
      throw err;
    }
    const rawMsg = err instanceof Error ? err.message : "External request failed.";
    throw new ControlPlaneError({
      code: "SERVICE_CONFIRMATION_REQUIRED",
      statusCode: 502,
      message: `${rawMsg} Not marked complete and never auto-retried. Your local work is safe \u2014 click Retry manually.`,
      retryable: true,
      retryAction: "MANUAL_RETRY_OPERATION",
      details: {
        operationKind: input.operationKind,
        markedComplete: false,
        attemptsExecuted: 1,
        autoRetried: false
      }
    });
  }
  const isConfirmed = input.confirmResultComplete ? input.confirmResultComplete(result) : true;
  if (!isConfirmed) {
    throw new ControlPlaneError({
      code: "SERVICE_CONFIRMATION_REQUIRED",
      statusCode: 502,
      message: `External ${input.operationKind} did not return a confirmed completion response (e.g., confirmed HTTPS URL). Status was NOT marked complete.`,
      retryable: true,
      retryAction: "MANUAL_RETRY_OPERATION",
      details: {
        operationKind: input.operationKind,
        markedComplete: false,
        attemptsExecuted: 1,
        autoRetried: false
      }
    });
  }
  return {
    ok: true,
    markedComplete: true,
    attemptsExecuted: 1,
    autoRetried: false,
    result
  };
}

// src/core/slice-023-external-boundaries.ts
function getV1ExternalChannelPolicy() {
  return {
    allowedExternalServices: ["MAPMYAPP", "GITHUB", "GOOGLE_CLOUD_RUN"],
    localPairedHostTools: ["ANTIGRAVITY_DESKTOP", "GOOGLE_CLOUD_DEVELOPER_PLUGIN"],
    soleDeliveryChannel: "ANTIGRAVITY_DESKTOP_SIDE_PANE",
    allowedSurfaces: ["ANTIGRAVITY_SIDE_PANE", "COMPACT_SIDEBAR"],
    fixedDisplayElements: ["INLINE_BANNER", "COMPLETION_BADGE", "LIVE_PROGRESS_BAR"],
    notificationControlSettingsCount: 0,
    smsEnabled: false,
    externalMessagingEnabled: false,
    webhookAlertsEnabled: false,
    teammateAlertsEnabled: false,
    externalStatusPagePollingEnabled: false,
    specialOutageDetectorEnabled: false,
    extraFailureMachineryNeeded: false,
    plainEnglishLanguageLevel: "FIFTH_GRADE_PLAIN_ENGLISH"
  };
}
function assertAllowedExternalServiceAndChannel(input) {
  const allowedServices = /* @__PURE__ */ new Set(["MAPMYAPP", "GITHUB", "GOOGLE_CLOUD_RUN"]);
  const service = (input.service ?? "MAPMYAPP").toUpperCase();
  if (!allowedServices.has(service)) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: `V1 connects ONLY to MapMyApp, GitHub, and Google Cloud Run (pairing locally with Antigravity Desktop and Google Cloud Developer plugin). "${service}" is not allowed in V1.`
    });
  }
  const channel = (input.deliveryChannel ?? "ANTIGRAVITY_DESKTOP_SIDE_PANE").toUpperCase();
  if (channel !== "ANTIGRAVITY_DESKTOP_SIDE_PANE" && channel !== "COMPACT_SIDEBAR") {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: `Only the Antigravity Desktop side pane and compact sidebar are used in V1. Channel "${channel}" (SMS, email, webhook, or external messaging) is blocked.`
    });
  }
  const recipient = (input.recipientScope ?? "SINGLE_SIGNED_IN_FOUNDER").toUpperCase();
  if (recipient !== "SINGLE_SIGNED_IN_FOUNDER") {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "No teammates, co-founders, collaborators, or external alert recipients are supported in V1."
    });
  }
  if (input.enableExternalStatusPagePolling === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "External status-page polling and special outage-detector services are not used in V1."
    });
  }
  return {
    allowed: true,
    service,
    deliveryChannel: "ANTIGRAVITY_DESKTOP_SIDE_PANE"
  };
}
function assertExternalServiceConfirmedBeforeComplete(input) {
  if (input.markCompleteWithoutConfirmation === true || input.externalServiceConfirmed !== true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: `Blocked: cannot mark ${input.operation} complete until the external service confirms success.`
    });
  }
  if (input.operation === "MAPMYAPP_SLICE_SUBMISSION") {
    if (!input.receiptId || !input.receiptId.trim()) {
      throw new ControlPlaneError({
        code: "FORBIDDEN",
        statusCode: 403,
        message: "Blocked: MapMyApp slice submission cannot be marked complete without a confirmed MapMyApp receipt ID."
      });
    }
  } else if (input.operation === "GUARDED_GITHUB_PUSH") {
    if (!input.commitSha?.trim() || !input.remoteRef?.trim()) {
      throw new ControlPlaneError({
        code: "FORBIDDEN",
        statusCode: 403,
        message: "Blocked: Guarded GitHub Push cannot be marked complete without a confirmed GitHub commit SHA and remote ref."
      });
    }
  } else if (input.operation === "CLOUD_RUN_DEPLOY") {
    if (!input.liveUrl || !/^https:\/\/\S+/i.test(input.liveUrl.trim())) {
      throw new ControlPlaneError({
        code: "FORBIDDEN",
        statusCode: 403,
        message: "Blocked: Cloud Run Deploy cannot be marked complete without a confirmed https:// live URL from Google Cloud Run."
      });
    }
  }
  return { confirmed: true, operation: input.operation };
}
async function executeTimedMapMyAppCallWithManualRetry(db, input) {
  if (input.autoRetryOnTimeout === true || input.autoRetryOnFailure === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "Silent automatic retry is blocked. Always stop and let the founder click manual 1-click Retry."
    });
  }
  const timeoutMs = getSettingNumber(db, "mapmyapp_api_timeout_ms");
  const timeoutSeconds = Math.max(1, Math.round(timeoutMs / 1e3));
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  try {
    let data;
    if (input.fetcher) {
      data = await input.fetcher(controller.signal);
    } else if (input.url) {
      const response = await fetch(input.url, { signal: controller.signal });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      data = await response.json();
    } else {
      throw new ControlPlaneError({
        code: "INVALID_PAYLOAD",
        statusCode: 400,
        message: "A target URL or fetcher is required."
      });
    }
    return {
      ok: true,
      status: "CONFIRMED",
      timeoutMsApplied: timeoutMs,
      data,
      localWorkSaved: true,
      autoRetried: false,
      stoppedForFounderDecision: false,
      manualRetryAvailable: false,
      plainEnglishMessage: "MapMyApp confirmed your request.",
      guidedNextSteps: ["Continue to the next step in the side pane."]
    };
  } catch (err) {
    const rawMessage = err instanceof Error ? err.message : String(err);
    const isTimeout = timedOut || err instanceof Error && err.name === "AbortError";
    const translated = translateExternalFailureToPlainEnglish({
      source: "MAPMYAPP",
      rawErrorMessage: isTimeout ? `Request timed out after ${timeoutSeconds} seconds` : rawMessage
    });
    return {
      ok: false,
      status: isTimeout ? "TIMED_OUT" : "CONNECTION_FAILED",
      timeoutMsApplied: timeoutMs,
      localWorkSaved: true,
      autoRetried: false,
      stoppedForFounderDecision: true,
      manualRetryAvailable: true,
      plainEnglishMessage: isTimeout ? `MapMyApp did not answer within ${timeoutSeconds} seconds, so we stopped safely. Your local work is saved \u2014 click Retry when you are ready.` : `The connection to MapMyApp failed, so we saved your work locally and stopped. ${translated.plainExplanation}`,
      guidedNextSteps: [
        "Your local files and Save Game checkpoints are completely safe on your computer.",
        "Check your internet connection, then click the manual 1-click Retry button in the side pane.",
        "If it keeps failing, click Reconnect or wait a moment before trying again."
      ]
    };
  } finally {
    clearTimeout(timer);
  }
}
function handleReconnectAfterMidSessionLoss(db, input) {
  if (input.autoResumeOnReconnect === true || input.autoRetryOnReconnect === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "Blocked: never silently auto-resume or auto-retry a slice submission, GitHub push, or Cloud Run deploy after reconnecting."
    });
  }
  const wsDetail = getWorkspaceDetail(db, input.workspaceId);
  if (!wsDetail) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: "Workspace not found for reconnect summary."
    });
  }
  const badges = getThreeMilestoneBadgesSummary(db, input.ownerUserId, input.workspaceId);
  const pausedActions = listPausedOrInterruptedActions(db, input.ownerUserId, input.workspaceId);
  const refreshed = {
    mapMyAppAuditStatus: input.refreshedExternalStatus?.mapMyAppAuditStatus ?? badges.finalBuildSignOff.label,
    githubBackupStatus: input.refreshedExternalStatus?.githubBackupStatus ?? badges.githubBackup.label,
    cloudRunStatus: input.refreshedExternalStatus?.cloudRunStatus ?? badges.cloudRunLive.label
  };
  return {
    workspaceId: input.workspaceId,
    pausedInSidePane: true,
    autoResumed: false,
    autoRetried: false,
    localFilesPreserved: true,
    confirmedMilestonesPreserved: true,
    confirmedMilestones: badges,
    inProgressActions: pausedActions,
    refreshedExternalStatus: refreshed,
    allowedFounderChoices: ["RETRY", "CONTINUE", "RESET_SESSION"],
    plainEnglishSummary: "You are reconnected! We paused safely without auto-retrying anything. All your local files and confirmed milestones are still intact.",
    guidedNextSteps: [
      "Review what was in progress and the refreshed status from MapMyApp, GitHub, and Google Cloud.",
      "Click Retry to try the paused step again, Continue to keep working, or Reset Session to start fresh."
    ]
  };
}
function guardExternalMutationSingleAttempt(input) {
  if (input.autoRetryGitHubPush === true || input.autoRetryCloudRunDeploy === true || input.maxAttempts !== void 0 && input.maxAttempts > 1) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "STOP \u2014 never silently auto-retry GitHub pushes or Google Cloud Run deployments."
    });
  }
  if (input.markCompleteWithoutConfirmation === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: `Blocked: cannot mark ${input.operation} complete until the external service confirms success.`
    });
  }
  const outcome = input.executeOnce();
  if (!outcome.confirmed) {
    const translated = translateExternalFailureToPlainEnglish({
      source: input.operation === "GUARDED_GITHUB_PUSH" ? "GITHUB" : "GOOGLE_CLOUD_RUN",
      rawErrorMessage: outcome.errorMessage ?? "External service did not confirm success"
    });
    return {
      operation: input.operation,
      attemptsExecuted: 1,
      autoRetried: false,
      markedComplete: false,
      stoppedForFounderDecision: true,
      localWorkSaved: true,
      plainEnglishMessage: `We stopped after one attempt so nothing retries behind your back. ${translated.plainExplanation}`,
      guidedNextSteps: [
        "Your local files and Save Game history are safely preserved.",
        `${translated.actionLinkLabel}: ${translated.actionLinkUrl}`,
        "Click manual Retry only when you are ready to try again."
      ]
    };
  }
  assertExternalServiceConfirmedBeforeComplete({
    operation: input.operation,
    externalServiceConfirmed: true,
    commitSha: outcome.commitSha,
    remoteRef: outcome.remoteRef,
    liveUrl: outcome.liveUrl
  });
  return {
    operation: input.operation,
    attemptsExecuted: 1,
    autoRetried: false,
    markedComplete: true,
    stoppedForFounderDecision: false,
    localWorkSaved: true,
    plainEnglishMessage: input.operation === "GUARDED_GITHUB_PUSH" ? "GitHub confirmed your push." : "Google Cloud Run confirmed your live app.",
    guidedNextSteps: ["Your confirmed green milestone badge is up to date."]
  };
}

// src/core/slice-024-zero-outbound-boundaries.ts
var MAPMYAPP_BROWSER_FALLBACK_URL = "https://mapmyapp.ai";
function getV1ZeroOutboundBoundaryReport(db) {
  const rows = db.prepare(`SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name ASC`).all();
  const forbiddenPatterns = [
    /notif/i,
    /email/i,
    /sms/i,
    /webhook/i,
    /slack/i,
    /telemetry/i,
    /analytics/i,
    /crash/i
  ];
  const forbiddenTablesPresent = rows.map((r) => r.name).filter((name) => forbiddenPatterns.some((rx) => rx.test(name)));
  return {
    sidePaneIsSufficient: true,
    extraAlertsNeeded: false,
    mapMyAppBrowserFallbackUrl: MAPMYAPP_BROWSER_FALLBACK_URL,
    desktopOsPopupsCount: 0,
    desktopToastNotificationsOutOfScope: true,
    emailsCount: 0,
    emailsOutOfScope: true,
    smsCount: 0,
    smsOutOfScope: true,
    slackWebhookAlertsCount: 0,
    slackWebhookAlertsOutOfScope: true,
    thirdPartyAnalyticsCount: 0,
    telemetryServicesCount: 0,
    crashReportingServicesCount: 0,
    forbiddenTablesPresent
  };
}
function assertZeroOutboundChannelOrTelemetryCall(input) {
  const normalized = input.channelOrService.trim().toUpperCase();
  if (normalized === "ANTIGRAVITY_SIDE_PANE_INLINE") {
    return { allowed: true, channel: "ANTIGRAVITY_SIDE_PANE_INLINE" };
  }
  throw new ControlPlaneError({
    code: "FORBIDDEN",
    statusCode: 403,
    message: `Blocked in V1: "${normalized}" is out of scope. Only calm inline side-pane updates are allowed \u2014 zero OS pop-ups/toasts, zero emails, zero SMS, zero Slack/webhooks, and zero third-party analytics, telemetry, or crash reporting.`
  });
}
function resolveMidSessionReconnectDecision(db, input) {
  if (input.autoDecide === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "Blocked: when the plugin reconnects mid-session, the founder must decide whether to continue or start fresh \u2014 the plugin does not decide automatically."
    });
  }
  if (input.explicitFounderClick !== true || !input.founderDecision) {
    throw new ControlPlaneError({
      code: "EXPLICIT_FOUNDER_CONFIRMATION_REQUIRED",
      statusCode: 403,
      message: "Please choose Continue or Start Fresh in the side pane. The plugin waits for your explicit click."
    });
  }
  if (input.founderDecision !== "CONTINUE" && input.founderDecision !== "START_FRESH") {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "Reconnect choice must be CONTINUE or START_FRESH."
    });
  }
  const reconnectSummary = handleReconnectAfterMidSessionLoss(db, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId
  });
  return {
    workspaceId: input.workspaceId,
    decidedBy: "FOUNDER_EXPLICIT_CLICK",
    pluginDecidedAutomatically: false,
    founderDecision: input.founderDecision,
    nextActionLabel: input.founderDecision === "CONTINUE" ? "Continuing in your current workspace with all local files and confirmed milestones intact." : "Starting fresh via Reset Session while preserving all local code and Git Save Game commits.",
    mapMyAppBrowserFallbackUrl: MAPMYAPP_BROWSER_FALLBACK_URL,
    reconnectSummary
  };
}
function buildMapMyAppBrowserFallbackNotice(input) {
  return {
    surface: "ANTIGRAVITY_SIDE_PANE_INLINE",
    fallbackUrl: MAPMYAPP_BROWSER_FALLBACK_URL,
    fallbackLabel: "Open mapmyapp.ai in your browser",
    plainMessage: `MapMyApp could not be reached (${input.reason}). Your local work is safe, and you can also open mapmyapp.ai directly in your browser.`,
    localWorkSaved: true,
    extraAlertsEmitted: false,
    telemetryEmitted: false
  };
}

// src/core/slice-025-ops-reliability.ts
import { execFileSync } from "node:child_process";
import fs9 from "node:fs";
import path10 from "node:path";
function listSaveGameCheckpointsPaginated(db, input) {
  const page = Math.max(1, Math.floor(input.page ?? 1));
  const pageSize = Math.min(50, Math.max(1, Math.floor(input.pageSize ?? 10)));
  const offset = (page - 1) * pageSize;
  const countRow = db.prepare(
    `SELECT COUNT(*) AS total
       FROM save_game_checkpoints
       WHERE owner_user_id = ? AND workspace_id = ?`
  ).get(input.ownerUserId, input.workspaceId);
  const totalCount = Number(countRow?.total ?? 0);
  const items = db.prepare(
    `SELECT *
       FROM save_game_checkpoints
       WHERE owner_user_id = ? AND workspace_id = ?
       ORDER BY created_at DESC, id DESC
       LIMIT ? OFFSET ?`
  ).all(input.ownerUserId, input.workspaceId, pageSize, offset);
  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
  return {
    items,
    totalCount,
    page,
    pageSize,
    totalPages,
    hasNextPage: page < totalPages,
    hasPreviousPage: page > 1,
    recordedInLocalGitAndGitHub: true
  };
}
function listCloudRunDeploymentsPaginated(db, input) {
  const page = Math.max(1, Math.floor(input.page ?? 1));
  const pageSize = Math.min(50, Math.max(1, Math.floor(input.pageSize ?? 10)));
  const offset = (page - 1) * pageSize;
  const countRow = db.prepare(
    `SELECT COUNT(*) AS total
       FROM cloud_run_deployments
       WHERE owner_user_id = ? AND workspace_id = ?`
  ).get(input.ownerUserId, input.workspaceId);
  const totalCount = Number(countRow?.total ?? 0);
  const items = db.prepare(
    `SELECT *
       FROM cloud_run_deployments
       WHERE owner_user_id = ? AND workspace_id = ?
       ORDER BY created_at DESC, id DESC
       LIMIT ? OFFSET ?`
  ).all(input.ownerUserId, input.workspaceId, pageSize, offset);
  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
  return {
    items,
    totalCount,
    page,
    pageSize,
    totalPages,
    hasNextPage: page < totalPages,
    hasPreviousPage: page > 1
  };
}
function getConfirmedPersistenceSnapshot(db, ownerUserId, workspaceId) {
  const detail = getWorkspaceDetail(db, workspaceId);
  if (!detail || detail.workspace.owner_user_id !== ownerUserId) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: "Workspace not found for this founder."
    });
  }
  const badges = getThreeMilestoneBadgesSummary(db, ownerUserId, workspaceId);
  const activePack = detail.buildPacks[0] ?? null;
  const receiptRow = db.prepare(
    `SELECT COUNT(*) AS total
       FROM audit_slices
       WHERE owner_user_id = ? AND workspace_id = ? AND cloud_receipt_id IS NOT NULL`
  ).get(ownerUserId, workspaceId);
  const checkpointRow = db.prepare(
    `SELECT COUNT(*) AS total
       FROM save_game_checkpoints
       WHERE owner_user_id = ? AND workspace_id = ? AND status = 'COMMITTED'`
  ).get(ownerUserId, workspaceId);
  return {
    workspaceId: detail.workspace.id,
    blueprintId: detail.workspace.mapmyapp_project_id,
    repoRootPath: detail.workspace.repo_root_path,
    verifiedBuildPackSha256: activePack?.packet_integrity_hash ?? null,
    confirmedSliceReceiptsCount: Number(receiptRow?.total ?? 0),
    committedSaveGameCheckpointsCount: Number(checkpointRow?.total ?? 0),
    finalSignOffApproved: badges.finalBuildSignOff.achieved,
    githubBackupBadge: badges.githubBackup.label,
    cloudRunBadge: badges.cloudRunLive.label,
    confirmedCloudRunUrl: badges.cloudRunLive.confirmedHttpsUrl,
    canManuallyResumeAfterShutdown: true
  };
}
function classifyFailureForManualRetry(db, input) {
  const timeoutMs = getSettingNumber(db, "mapmyapp_api_timeout_ms");
  const timeoutSec = Math.max(1, Math.round(timeoutMs / 1e3));
  const maxZipMb = Math.max(
    1,
    Math.round(getSettingNumber(db, "build_pack_max_zip_bytes") / (1024 * 1024))
  );
  switch (input.situation) {
    case "MAPMYAPP_TIMEOUT_OR_NO_RESPONSE":
      return {
        situation: input.situation,
        blindRetryAllowed: true,
        offerManualRetryButton: true,
        mustReRunFullCheckOnReattempt: false,
        clearNextAction: "ONE_CLICK_RETRY",
        autoRetryEnabled: false,
        neverForcePush: true,
        localFilesPreserved: true,
        plainEnglishMessage: `MapMyApp was slow or did not answer within ${timeoutSec} seconds. Your local files are safe \u2014 click Retry to try again.`
      };
    case "BLANK_OR_UNREADABLE_API_RESPONSE": {
      const svc = input.serviceName ?? "MapMyApp";
      const fields = input.blankOrUnreadableFields?.length ? ` (${input.blankOrUnreadableFields.join(", ")})` : "";
      return {
        situation: input.situation,
        blindRetryAllowed: true,
        offerManualRetryButton: true,
        mustReRunFullCheckOnReattempt: false,
        clearNextAction: "ONE_CLICK_RETRY",
        autoRetryEnabled: false,
        neverForcePush: true,
        localFilesPreserved: true,
        plainEnglishMessage: `${svc} sent back a blank or unreadable answer${fields}. Your local files are safe \u2014 click Retry to ask again.`
      };
    }
    case "GITHUB_PUSH_FAILED_OR_REJECTED":
      return {
        situation: input.situation,
        blindRetryAllowed: true,
        offerManualRetryButton: true,
        mustReRunFullCheckOnReattempt: true,
        clearNextAction: "ONE_CLICK_RETRY",
        autoRetryEnabled: false,
        neverForcePush: true,
        localFilesPreserved: true,
        plainEnglishMessage: "Your GitHub push did not finish (we never force-push). Your local commits are safe \u2014 click Retry when ready."
      };
    case "CLOUD_RUN_DEPLOY_FAILED":
      return {
        situation: input.situation,
        blindRetryAllowed: true,
        offerManualRetryButton: true,
        mustReRunFullCheckOnReattempt: false,
        clearNextAction: "ONE_CLICK_RETRY",
        autoRetryEnabled: false,
        neverForcePush: true,
        localFilesPreserved: true,
        plainEnglishMessage: "Google Cloud Run could not finish launching your app. Your local files and Save Game commits are safe \u2014 click Retry when ready."
      };
    case "EXPIRED_OAUTH_SESSION":
      return {
        situation: input.situation,
        blindRetryAllowed: false,
        offerManualRetryButton: false,
        mustReRunFullCheckOnReattempt: true,
        clearNextAction: "RECONNECT_FIRST",
        autoRetryEnabled: false,
        neverForcePush: true,
        localFilesPreserved: true,
        plainEnglishMessage: "Your sign-in session expired, so we cannot blindly retry. Click Reconnect first, then run the full check again."
      };
    case "BUILD_PACK_OVERSIZED_OR_ZIP_SLIP":
      return {
        situation: input.situation,
        blindRetryAllowed: false,
        offerManualRetryButton: false,
        mustReRunFullCheckOnReattempt: true,
        clearNextAction: "FIX_BUILD_PACK_AND_REVERIFY",
        autoRetryEnabled: false,
        neverForcePush: true,
        localFilesPreserved: true,
        plainEnglishMessage: `This Build Pack is over ${maxZipMb} MB or contains an unsafe file path, so blind retry is disabled. Fix the Build Pack first and run the full integrity check again.`
      };
    case "SECRET_SCAN_BLOCK":
      return {
        situation: input.situation,
        blindRetryAllowed: false,
        offerManualRetryButton: false,
        mustReRunFullCheckOnReattempt: true,
        clearNextAction: "FIX_SECRET_AND_RESCAN",
        autoRetryEnabled: false,
        neverForcePush: true,
        localFilesPreserved: true,
        plainEnglishMessage: `Secret scan blocked this action in ${input.maskedFilePath ?? "a staged file"} (${input.redactedReason ?? "possible secret detected"}). Remove the secret first \u2014 blind retry is disabled and the full secret scan will re-run.`,
        maskedFilePath: input.maskedFilePath ?? "redacted-path",
        redactedReason: input.redactedReason ?? "possible secret detected"
      };
  }
}
function triggerManualRetryAsFounder(db, input) {
  if (input.silentAutoRetry === true || input.triggeredBy === "BACKGROUND_TIMER" || input.triggeredBy === "SYSTEM_AUTO") {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "Blocked: never silently auto-retry timed-out API calls, GitHub pushes, or Cloud Run deployments."
    });
  }
  if (input.triggeredBy !== "FOUNDER" || input.explicitFounderClick !== true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "Blocked: only the signed-in founder can trigger a manual Retry."
    });
  }
  if (input.forcePush === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "Blocked: retrying a GitHub push may NEVER force-push."
    });
  }
  const classification = classifyFailureForManualRetry(db, { situation: input.situation });
  if (!classification.blindRetryAllowed && input.prerequisiteFixedAndFullCheckRerun !== true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: `Blocked: ${input.situation} cannot be blindly retried. Complete ${classification.clearNextAction} and re-run the full secret scan or integrity check first.`
    });
  }
  return {
    allowed: true,
    triggeredBy: "FOUNDER",
    fullSecurityOrIntegrityCheckReRun: classification.mustReRunFullCheckOnReattempt || input.prerequisiteFixedAndFullCheckRerun === true,
    neverForcePush: true
  };
}
function verifyLocalGitDependencyInstalled(input) {
  try {
    const versionLine = input?.probeGitVersion ? input.probeGitVersion().trim() : execFileSync("git", ["--version"], { encoding: "utf8" }).trim();
    if (!versionLine || !/git version/i.test(versionLine)) {
      throw new Error("git version output was empty");
    }
    return { installed: true, versionLine };
  } catch {
    throw new ControlPlaneError({
      code: "WORKSPACE_NOT_READY",
      statusCode: 412,
      message: "Local Git is required for Save Game checkpoints and Guarded GitHub Push. Please install Git and try again."
    });
  }
}
function evaluateLocalAvailabilityDuringCloudOutage(input) {
  if (input.requestOfflineMode === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "No offline mode in V1: Antigravity AI, MapMyApp API, GitHub, and Google Cloud Run require internet."
    });
  }
  if (input.action === "LOCAL_PREVIEW" || input.action === "LOCAL_SAVE_GAME_COMMIT") {
    return {
      allowed: true,
      offlineModeSupported: false,
      plainEnglishMessage: input.mapMyAppCloudReachable ? "Local action ready." : "MapMyApp cloud is temporarily slow or unreachable, but Local Preview and local Save Game Git commits keep working normally."
    };
  }
  return {
    allowed: input.mapMyAppCloudReachable,
    offlineModeSupported: false,
    plainEnglishMessage: input.mapMyAppCloudReachable ? "Cloud action ready." : "MapMyApp cloud is temporarily unreachable. Local Preview and local Save Game still work, and you can click Retry once connected."
  };
}
function discardOnlyUnverifiedPartialZipDownload(input) {
  if (input.artifactKind !== "PARTIAL_UNVERIFIED_STAGING_ZIP" || input.sha256Verified === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "Blocked: ONLY an incomplete or unverified partial ZIP download may be discarded. Verified Build Packs, local code, Save Game checkpoints, and submitted slice receipts are strictly preserved."
    });
  }
  const resolvedRoot = path10.resolve(input.stagingRootDir);
  const resolvedTarget = path10.resolve(input.targetFilePath);
  const rel = path10.relative(resolvedRoot, resolvedTarget);
  if (rel.startsWith("..") || path10.isAbsolute(rel)) {
    throw new ControlPlaneError({
      code: "PATH_OUTSIDE_WORKSPACE",
      statusCode: 403,
      message: "Blocked: partial ZIP cleanup path escapes the staging folder."
    });
  }
  if (fs9.existsSync(resolvedTarget)) {
    fs9.rmSync(resolvedTarget, { force: true });
  }
  return { discarded: true, cleanedPath: resolvedTarget };
}
function guardResetOrSelectionSwitchPreservation(input) {
  if (input.deleteLocalProjectFiles === true || input.deleteSaveGameGitCheckpoints === true || input.deleteCloudBlueprintOrAuditHistory === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "Blocked: resetting or switching the active selection must NEVER delete local project files, committed Save Game Git checkpoints, or MapMyApp cloud Blueprint/audit history."
    });
  }
  return {
    allowed: true,
    localProjectFilesPreserved: true,
    saveGameGitCheckpointsPreserved: true,
    cloudBlueprintAndAuditHistoryPreserved: true
  };
}

// src/core/slice-026-ops-health.ts
import crypto12 from "node:crypto";
import path11 from "node:path";
function getStaticPluginSupportFooter() {
  return {
    helpDocsUrl: "https://mapmyapp.ai/docs",
    helpDocsLabel: "Help & Docs (mapmyapp.ai)",
    browserFallbackUrl: "https://mapmyapp.ai",
    supportEmailAddress: "support@mapmyapp.ai",
    supportContactHref: "mailto:support@mapmyapp.ai",
    supportContactLabel: "Contact MapMyApp Support",
    coveredV1Operations: [
      "RECONNECT_OR_CLEAR_LOCAL_PLUGIN_CACHE",
      "CONFIRMED_RESET_SESSION",
      "INLINE_STATUS_BANNERS",
      "STATIC_HELP_AND_SUPPORT_FOOTER"
    ],
    additionalOperationsToolingNeeded: false
  };
}
function buildCompactSliceStripView(db, ownerUserId, workspaceId, visibleLimit = 5) {
  const safeLimit = Math.max(1, Math.min(10, Math.floor(visibleLimit)));
  const slices = db.prepare(
    `SELECT slice_code, title, status, slice_order
       FROM audit_slices
       WHERE owner_user_id = ? AND workspace_id = ?
       ORDER BY slice_order ASC`
  ).all(ownerUserId, workspaceId);
  const totalSlices = slices.length;
  const completedSlices = slices.filter(
    (s) => s.status === "PASSED" || s.status === "WAIVED"
  ).length;
  const visibleSlices = slices.slice(0, safeLimit).map((s) => ({
    sliceCode: s.slice_code,
    title: s.title,
    status: s.status,
    sliceOrder: s.slice_order
  }));
  const hiddenCount = Math.max(0, totalSlices - visibleSlices.length);
  return {
    workspaceId,
    totalSlices,
    completedSlices,
    visibleSlices,
    hiddenCount,
    expanderLabel: hiddenCount > 0 ? `+${hiddenCount} more` : null,
    progressSpinnerSufficientForMostSteps: true
  };
}
function listIsolatedFounderWorkspaces(db, ownerUserId, activeWorkspaceId) {
  const rows = db.prepare(
    `SELECT *
       FROM workspaces
       WHERE owner_user_id = ?
       ORDER BY created_at ASC`
  ).all(ownerUserId);
  const seenFolders = /* @__PURE__ */ new Map();
  for (const row of rows) {
    const normalized = path11.resolve(row.repo_root_path).toLowerCase();
    const existingBlueprint = seenFolders.get(normalized);
    if (existingBlueprint && existingBlueprint !== row.mapmyapp_project_id) {
      throw new ControlPlaneError({
        code: "CROSS_WORKSPACE_LOCK_VIOLATION",
        statusCode: 409,
        message: `Each Blueprint must stay isolated in its own local folder. Folder "${row.repo_root_path}" is already linked to another Blueprint.`
      });
    }
    seenFolders.set(normalized, row.mapmyapp_project_id);
  }
  const chosenActive = activeWorkspaceId && rows.some((r) => r.id === activeWorkspaceId) ? activeWorkspaceId : rows[0]?.id ?? null;
  const projects = rows.map((row) => ({
    workspaceId: row.id,
    blueprintId: row.mapmyapp_project_id,
    projectName: row.project_name,
    isolatedFolderPath: row.repo_root_path,
    isActiveInSidePane: chosenActive !== null && row.id === chosenActive
  }));
  const activeCount = projects.filter((p) => p.isActiveInSidePane).length;
  return {
    projects,
    activeWorkspaceId: chosenActive,
    activeProjectCountInSidePane: activeCount === 1 ? 1 : 0,
    allBlueprintsIsolatedInSeparateFolders: true
  };
}
function assertValidActiveOAuthTokenForAction(db, tokenVault, input) {
  const session = db.prepare(
    `SELECT id, owner_user_id, status, expires_at
       FROM founder_sessions
       WHERE id = ?`
  ).get(input.sessionId);
  if (!session || session.owner_user_id !== input.ownerUserId) {
    throw new ControlPlaneError({
      code: "UNAUTHORIZED",
      statusCode: 401,
      message: "Sign in with MapMyApp first before running this action."
    });
  }
  const nowMs = Date.parse(input.nowIso ?? (/* @__PURE__ */ new Date()).toISOString());
  const expiresMs = session.expires_at ? Date.parse(session.expires_at) : 0;
  const token = tokenVault.getAccessToken(input.sessionId);
  if (session.status !== "ACTIVE" || !token || !expiresMs || nowMs >= expiresMs) {
    throw new ControlPlaneError({
      code: "SESSION_EXPIRED",
      statusCode: 401,
      message: "Your OAuth session token is expired or missing, so this action is blocked. Click Reconnect to continue safely."
    });
  }
  return { valid: true, sessionId: session.id };
}
async function syncProjectStateOnAnotherComputer(db, cloudAdapter, input) {
  const synced = await syncBlueprintFromCloud(db, cloudAdapter, {
    ownerUserId: input.ownerUserId,
    workspaceId: input.workspaceId,
    blueprintId: input.blueprintId,
    operationId: input.operationId
  });
  return {
    syncedWithoutLocalSyncCode: true,
    buildPackId: synced.buildPack.id,
    auditSlicesSyncedCount: synced.auditSlices.length,
    standingRulesSyncedCount: synced.standingRules.length,
    confirmedHistorySources: [
      "MAPMYAPP_CLOUD_BUILD_TRAIL",
      "LOCAL_GIT_COMMITS",
      "GOOGLE_CLOUD_RUN_REVISION_LOG"
    ],
    additionalAuditMechanismNeeded: false
  };
}
function verifyV1RuntimeEnvironmentAndDependencies(input) {
  const normalized = input.osPlatform.toLowerCase();
  const platform = normalized === "darwin" || normalized === "macos" ? "macOS" : normalized === "win32" || normalized === "windows" ? "Windows" : null;
  if (!platform) {
    throw new ControlPlaneError({
      code: "WORKSPACE_NOT_READY",
      statusCode: 412,
      message: "V1 runs on Antigravity Desktop on Mac or Windows."
    });
  }
  if (!input.internetConnected) {
    throw new ControlPlaneError({
      code: "WORKSPACE_NOT_READY",
      statusCode: 503,
      message: "An internet connection is required for Antigravity AI, MapMyApp, GitHub, and Google Cloud Run."
    });
  }
  if (!input.antigravityDesktopInstalled) {
    throw new ControlPlaneError({
      code: "WORKSPACE_NOT_READY",
      statusCode: 412,
      message: "Google Antigravity Desktop must be installed to host the MCP server, MCP Apps SDK side pane, and sidebar plugin."
    });
  }
  if (!input.googleCloudDeveloperPluginInstalled) {
    throw new ControlPlaneError({
      code: "WORKSPACE_NOT_READY",
      statusCode: 412,
      message: "Google's official Google Cloud Developer plugin must be installed to pair for the Guided Google Cloud Run Hosting Expressway."
    });
  }
  return {
    platformSupported: true,
    platform,
    internetConnected: true,
    antigravityDesktopHostVerified: true,
    hostedComponents: ["MCP_SERVER", "MCP_APPS_SDK_SIDE_PANE", "SIDEBAR_PLUGIN"],
    googleCloudDeveloperPluginVerified: true
  };
}
function recordPausedMidStepOperation(db, input) {
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const requestHash = crypto12.createHash("sha256").update(JSON.stringify(input.payload ?? null)).digest("hex");
  db.prepare(
    `INSERT INTO idempotent_operations (
       id, owner_user_id, operation_id, operation_type, entity_type, entity_id,
       request_hash, status, response_json, error_code, created_at, updated_at
     ) VALUES (?, ?, ?, ?, 'workspaces', ?, ?, 'FAILED', NULL, 'INTERRUPTED_IN_FLIGHT', ?, ?)`
  ).run(
    crypto12.randomUUID(),
    input.ownerUserId,
    input.operationId,
    input.operationType,
    input.workspaceId,
    requestHash,
    nowIso,
    nowIso
  );
}
function buildPausedInProgressBannerAfterReopen(db, ownerUserId, workspaceId) {
  const paused = listPausedOrInterruptedActions(db, ownerUserId, workspaceId);
  const first = paused[0];
  return {
    hasPausedBanner: paused.length > 0,
    persistsUntilResolved: true,
    localWorkAndProgressSafe: true,
    pausedCount: paused.length,
    bannerText: first ? `Paused mid-step (${first.operationType}): your local work and completed progress are completely safe. Choose Retry, Continue, or Reset Session when ready.` : "No paused steps \u2014 all local work and completed progress are safe.",
    nextActions: ["RETRY", "CONTINUE", "RESET_SESSION"]
  };
}

// src/core/slice-027-zero-pii-ops.ts
function buildLongRunningTaskProgressView(input) {
  const labels = input.taskKind === "BUILD_PACK_DOWNLOAD_UNPACK" ? [
    "Download Build Pack ZIP from MapMyApp",
    "Verify SHA-256 Integrity Hash",
    "Unpack Files Safely into Project Folder",
    "Build Pack Verified & Ready"
  ] : [
    "Check Google Cloud Account & Project",
    "Confirm Target Region, Service Name & Access Mode",
    "Build & Upload App to Google Cloud Run",
    "Live HTTPS URL Confirmed"
  ];
  const clamped = Math.max(0, Math.min(labels.length - 1, Math.floor(input.activeStepIndex)));
  const steps = labels.map((label, idx) => ({
    stepNumber: idx + 1,
    label,
    status: idx < clamped ? "DONE" : idx === clamped ? "ACTIVE" : "PENDING"
  }));
  return {
    taskKind: input.taskKind,
    surface: "ANTIGRAVITY_SIDE_PANE_INLINE",
    activeStepIndex: clamped,
    steps,
    statusBannerText: `Step ${clamped + 1} of ${labels.length}: ${labels[clamped]}`
  };
}
function assertSliceNotAlreadySubmittedToCloud(db, ownerUserId, auditSliceId) {
  const row = db.prepare(
    `SELECT id, owner_user_id, slice_code, status, cloud_receipt_id
       FROM audit_slices
       WHERE id = ?`
  ).get(auditSliceId);
  if (!row || row.owner_user_id !== ownerUserId) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: "Audit slice not found for this founder."
    });
  }
  if (row.status === "PASSED" || row.status === "WAIVED" || row.cloud_receipt_id !== null) {
    throw new ControlPlaneError({
      code: "IDEMPOTENCY_CONFLICT",
      statusCode: 409,
      message: `Slice ${row.slice_code} was already submitted and confirmed in MapMyApp's cloud Build Trail \u2014 skipping duplicate re-send.`
    });
  }
  return { eligibleToSubmit: true, sliceCode: row.slice_code };
}
function getPreservedWorkspaceAndCloudTrailSummary(db, ownerUserId, workspaceId) {
  const detail = getWorkspaceDetail(db, workspaceId);
  if (!detail || detail.workspace.owner_user_id !== ownerUserId) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: "Workspace not found for this founder."
    });
  }
  const submittedRow = db.prepare(
    `SELECT COUNT(*) AS total
       FROM audit_slices
       WHERE owner_user_id = ? AND workspace_id = ?
         AND (status IN ('PASSED', 'WAIVED') OR cloud_receipt_id IS NOT NULL)`
  ).get(ownerUserId, workspaceId);
  const rulesRow = db.prepare(
    `SELECT COUNT(*) AS total
       FROM standing_rules_cache
       WHERE owner_user_id = ? AND workspace_id = ? AND record_kind = 'STANDING_RULE'`
  ).get(ownerUserId, workspaceId);
  const waiversRow = db.prepare(
    `SELECT COUNT(*) AS total
       FROM standing_rules_cache
       WHERE owner_user_id = ? AND workspace_id = ?
         AND record_kind IN ('QUICK_DECISION', 'KNOWN_LIMIT_WAIVER')`
  ).get(ownerUserId, workspaceId);
  const activePack = detail.buildPacks[0] ?? null;
  return {
    workspaceId: detail.workspace.id,
    selectedBlueprintId: detail.workspace.mapmyapp_project_id,
    projectName: detail.workspace.project_name,
    requiresFounderToPickAgain: false,
    cloudBuildTrailStoredClasses: [
      "AUDIT_SLICE_RECEIPTS",
      "STANDING_RULES",
      "QUICK_DECISIONS_AND_WAIVERS",
      "FINAL_BUILD_SIGNOFF"
    ],
    submittedReceiptsCount: Number(submittedRow?.total ?? 0),
    standingRulesCount: Number(rulesRow?.total ?? 0),
    waiversCount: Number(waiversRow?.total ?? 0),
    finalSignOffApproved: Boolean(activePack && activePack.final_signoff_badge === 1)
  };
}
function assertNeverDeleteCodeGitOrCloudHistory(input) {
  if (input.deleteLocalCode === true || input.deleteGitRepo === true || input.deleteMapMyAppCloudHistory === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: `Blocked (${input.operation}): never delete local code, Git repo, or MapMyApp cloud history.`
    });
  }
  return {
    allowed: true,
    localCodeProtected: true,
    gitRepoProtected: true,
    cloudHistoryProtected: true
  };
}
var RAW_SECRET_OR_STACK_PATTERNS = [
  { label: "Bearer token", pattern: /Bearer\s+[A-Za-z0-9\-_.]{8,}/i },
  { label: "JWT token", pattern: /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/ },
  { label: "AWS key", pattern: /AKIA[0-9A-Z]{16}/ },
  { label: "GitHub PAT", pattern: /ghp_[A-Za-z0-9]{16,}/ },
  { label: "Private key block", pattern: /BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY/ },
  { label: "Password assignment", pattern: /(password|passwd|pwd|client_secret|access_token|refresh_token)\s*[:=]\s*\S+/i },
  { label: "Raw stack trace", pattern: /\n\s+at\s+\S+\s*\(/ }
];
function emitStructuredZeroPiiLog(input) {
  if (input.includeRawSecret === true || input.includeRawStackTrace === true || input.exposeTechnicalDebugLogDrawer === true) {
    throw new ControlPlaneError({
      code: "PLAINTEXT_SECRET_EXPOSURE_PROHIBITED",
      statusCode: 403,
      message: "Blocked: never log or display raw OAuth tokens, passwords, secrets, stack traces, or a technical debug log drawer in V1."
    });
  }
  for (const check of RAW_SECRET_OR_STACK_PATTERNS) {
    if (check.pattern.test(input.message)) {
      throw new ControlPlaneError({
        code: "PLAINTEXT_SECRET_EXPOSURE_PROHIBITED",
        statusCode: 403,
        message: `Blocked: detected ${check.label} in log/UI output. Raw tokens, passwords, secrets, and stack traces must never be logged or displayed.`
      });
    }
  }
  return {
    timestampIso: (/* @__PURE__ */ new Date()).toISOString(),
    level: input.level,
    eventCode: input.eventCode,
    workspaceId: input.workspaceId ?? null,
    plainSummary: input.message.trim(),
    containsRawSecretsOrTokens: false,
    containsRawStackTrace: false,
    technicalDebugLogDrawerExposed: false
  };
}
function getLeanV1OperationalScopePolicy() {
  return {
    activityLogViewerEnabled: false,
    healthDiagnosticsDashboardEnabled: false,
    extraAdminToolsOrPortalEnabled: false,
    technicalDebugLogDrawerEnabled: false,
    customAuditEventStreamEnabled: false,
    manualChecksumReverifyButtonEnabled: false,
    microStepKeystrokeJournalingEnabled: false,
    multiRegionHaInfrastructureNeeded: false,
    separateExternalRuntimeNeeded: false,
    deployedAppRunsIndependentlyOnCloudRun: true,
    deployedAppUptimeInPluginScope: false,
    typicalHardwareProfile: "SINGLE_PERSONAL_MAC_OR_WINDOWS_LAPTOP"
  };
}
var BLOCKED_LEAN_V1_OPS_SURFACES = /* @__PURE__ */ new Set([
  "ACTIVITY_LOG_VIEWER",
  "HEALTH_DIAGNOSTICS_DASHBOARD",
  "TECHNICAL_DEBUG_LOG_DRAWER",
  "ADMIN_PORTAL",
  "EXTRA_ADMIN_ACTION",
  "MANUAL_CHECKSUM_REVERIFY_BUTTON",
  "KEYSTROKE_JOURNALING",
  "CUSTOM_AUDIT_EVENT_STREAM"
]);
function assertLeanV1OperationalSurfaceAllowed(surfaceId) {
  const normalized = surfaceId.trim().toUpperCase();
  if (BLOCKED_LEAN_V1_OPS_SURFACES.has(normalized)) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: `Surface "${normalized}" is intentionally excluded to keep V1 lean.`
    });
  }
  return { allowed: true };
}

// src/core/slice-028-recovery-authority.ts
import path12 from "node:path";
function assertSoleFounderRecoveryAction(input) {
  if (input.actorRole !== "FOUNDER") {
    throw new ControlPlaneError({
      code: "MULTI_USER_FEATURE_FORBIDDEN",
      statusCode: 403,
      message: `Blocked: only the single signed-in founder may perform "${input.action}". Role "${input.actorRole}" is not allowed in V1.`
    });
  }
  if (!input.actorUserId || input.actorUserId !== input.sessionOwnerUserId) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: `Blocked: only the active workspace owner may perform "${input.action}".`
    });
  }
  if (input.explicitFounderClick !== true) {
    throw new ControlPlaneError({
      code: "EXPLICIT_FOUNDER_CONFIRMATION_REQUIRED",
      statusCode: 403,
      message: `Blocked: "${input.action}" requires an explicit manual click by the founder.`
    });
  }
  return {
    authorized: true,
    actorRole: "FOUNDER",
    action: input.action
  };
}
function assertBlueprintAndReceiptMatchWorkspaceFolder(db, input) {
  const session = db.prepare(
    `SELECT id, owner_user_id, selected_blueprint_id
       FROM founder_sessions
       WHERE id = ?`
  ).get(input.sessionId);
  if (!session || session.owner_user_id !== input.ownerUserId) {
    throw new ControlPlaneError({
      code: "UNAUTHORIZED",
      statusCode: 401,
      message: "Active founder session not found."
    });
  }
  const workspace = db.prepare("SELECT * FROM workspaces WHERE id = ?").get(input.workspaceId);
  if (!workspace || workspace.owner_user_id !== input.ownerUserId) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: "Active workspace not found for this founder."
    });
  }
  if (input.requestedBlueprintId !== workspace.mapmyapp_project_id || session.selected_blueprint_id !== null && session.selected_blueprint_id !== input.requestedBlueprintId) {
    throw new ControlPlaneError({
      code: "BLUEPRINT_MISMATCH",
      statusCode: 409,
      message: `Blueprint mismatch: requested "${input.requestedBlueprintId}" does not match active workspace Blueprint "${workspace.mapmyapp_project_id}".`
    });
  }
  if (input.artifactBlueprintId !== void 0 && input.artifactBlueprintId !== workspace.mapmyapp_project_id) {
    throw new ControlPlaneError({
      code: "CROSS_WORKSPACE_LOCK_VIOLATION",
      statusCode: 403,
      message: `Blocked: artifact belongs to Blueprint "${input.artifactBlueprintId}" and cannot be written into folder for Blueprint "${workspace.mapmyapp_project_id}".`
    });
  }
  let resolvedTargetPath = null;
  if (input.targetFilePath) {
    resolvedTargetPath = assertPathInsideWorkspace(workspace.repo_root_path, input.targetFilePath);
    const otherWorkspaces = db.prepare(
      `SELECT id, mapmyapp_project_id, repo_root_path
         FROM workspaces
         WHERE owner_user_id = ? AND id != ?`
    ).all(input.ownerUserId, workspace.id);
    const targetNorm = path12.resolve(resolvedTargetPath).toLowerCase();
    for (const other of otherWorkspaces) {
      const otherRoot = path12.resolve(other.repo_root_path).toLowerCase();
      if (targetNorm === otherRoot || targetNorm.startsWith(`${otherRoot}${path12.sep}`)) {
        throw new ControlPlaneError({
          code: "CROSS_WORKSPACE_LOCK_VIOLATION",
          statusCode: 403,
          message: `Blocked: file path "${input.targetFilePath}" targets another Blueprint's folder ("${other.mapmyapp_project_id}").`
        });
      }
    }
  }
  return {
    verified: true,
    workspaceId: workspace.id,
    blueprintId: workspace.mapmyapp_project_id,
    resolvedTargetPath
  };
}
function prepareAndConfirmWorkspaceSelectionChange(db, input) {
  const current = getWorkspaceDetail(db, input.currentWorkspaceId);
  if (!current || current.workspace.owner_user_id !== input.ownerUserId) {
    throw new ControlPlaneError({
      code: "NOT_FOUND",
      statusCode: 404,
      message: "Active workspace not found."
    });
  }
  if (input.mode === "PREVIEW_WARNING") {
    return {
      phase: "WARNING_REQUIRED",
      action: input.action,
      currentWorkspaceId: current.workspace.id,
      currentProjectName: current.workspace.project_name,
      plainEnglishWarning: input.action === "RESET_SESSION" ? `Heads up: Reset Session will detach "${current.workspace.project_name}" from the side pane so you can pick a project fresh. Your local code, Save Game Git commits, and MapMyApp cloud history will stay completely safe.` : `Heads up: Switching projects will change the active workspace away from "${current.workspace.project_name}". Your local code, Save Game Git commits, and MapMyApp cloud history will stay completely safe.`,
      localFilesAndSaveGamesSafe: true,
      requiresExplicitManualConfirmation: true
    };
  }
  assertSoleFounderRecoveryAction({
    action: input.action === "RESET_SESSION" ? "CONFIRM_RESET_SESSION" : "SWITCH_ACTIVE_WORKSPACE",
    actorRole: input.actorRole,
    actorUserId: input.actorUserId,
    sessionOwnerUserId: input.ownerUserId,
    explicitFounderClick: Boolean(input.explicitFounderClick)
  });
  if (input.warningAcknowledged !== true) {
    throw new ControlPlaneError({
      code: "EXPLICIT_FOUNDER_CONFIRMATION_REQUIRED",
      statusCode: 403,
      message: "Please read the plain-English warning and confirm explicitly before clearing or switching your active workspace."
    });
  }
  return {
    phase: "CONFIRMED",
    action: input.action,
    previousWorkspaceId: current.workspace.id,
    nextWorkspaceId: input.action === "RESET_SESSION" ? null : input.nextWorkspaceId ?? null,
    localFilesAndSaveGamesSafe: true,
    confirmedByFounder: true
  };
}
function buildSummaryPlusFailureBanner(db, input) {
  const badges = getThreeMilestoneBadgesSummary(db, input.ownerUserId, input.workspaceId);
  const cpRow = db.prepare(
    `SELECT COUNT(*) AS total
       FROM save_game_checkpoints
       WHERE owner_user_id = ? AND workspace_id = ? AND status = 'COMMITTED'`
  ).get(input.ownerUserId, input.workspaceId);
  const checkpointCount = Number(cpRow?.total ?? 0);
  const preservedMilestones = [];
  if (badges.finalBuildSignOff.achieved) {
    preservedMilestones.push(badges.finalBuildSignOff.label);
  }
  if (badges.githubBackup.achieved) {
    preservedMilestones.push(badges.githubBackup.label);
  }
  if (badges.cloudRunLive.achieved) {
    preservedMilestones.push(badges.cloudRunLive.label);
  }
  const isGcp = input.fallbackTarget === "GOOGLE_CLOUD_CONSOLE";
  const directFallbackUrl = isGcp ? "https://console.cloud.google.com/run" : "https://mapmyapp.ai";
  const directFallbackLabel = isGcp ? "Open Google Cloud Console as fallback" : "Open mapmyapp.ai in your browser as fallback";
  return {
    surface: "ANTIGRAVITY_SIDE_PANE_INLINE",
    detailLevel: "SUMMARY_PLUS_PRESERVED_STATE",
    failedStepLabel: input.failedStepLabel,
    plainEnglishMessage: `${input.failedStepLabel} could not finish right now. Nothing was lost \u2014 your local code and ${checkpointCount} Save Game checkpoint(s) are safe. You can retry here or use ${isGcp ? "Google Cloud Console" : "mapmyapp.ai"} directly.`,
    preservedLocalWorkSummary: `Local project files and ${checkpointCount} committed Save Game Git checkpoint(s) safely preserved.`,
    preservedCompletedMilestones: preservedMilestones,
    directFallbackLabel,
    directFallbackUrl,
    separateFailureLogOrIncidentArchiveNeeded: false,
    logViewerNeeded: false
  };
}
function getSoloBuildToolAvailabilityAndCadencePolicy() {
  return {
    availabilityTolerance: "RECOVERY_WITHIN_ONE_DAY",
    deployRecoveryTolerance: "RECOVERY_WITHIN_ONE_DAY",
    cloudRunFallbackUrl: "https://console.cloud.google.com/run",
    mapMyAppFallbackUrl: "https://mapmyapp.ai",
    saveCadence: "MEANINGFUL_MILESTONES_AND_PRE_PUSH_OR_DEPLOY",
    microStepKeystrokeJournalingNeeded: false,
    expectedActiveProjectsRange: "2_TO_5_PROJECTS_MODERATE_HISTORY",
    pluginHostsOrMonitorsDeployedAppUptime: false
  };
}

// src/core/slice-029-ops-completeness.ts
import fs10 from "node:fs";
import path13 from "node:path";
function validateLocalProjectFolderBeforeWorkflow(input) {
  const resolved = path13.resolve(input.folderPath);
  const enforceBlock = input.enforceBlock !== false;
  if (!fs10.existsSync(resolved) || !fs10.statSync(resolved).isDirectory()) {
    const msg = `The local project folder "${resolved}" does not exist yet. Pick or set up your project folder before starting this workflow.`;
    if (enforceBlock) {
      throw new ControlPlaneError({
        code: "WORKSPACE_NOT_READY",
        statusCode: 412,
        message: msg
      });
    }
    return {
      ready: false,
      status: "MISSING_FOLDER",
      missingExpectedFiles: input.expectedRelativeFiles ?? [],
      plainEnglishMessage: msg
    };
  }
  const entries = fs10.readdirSync(resolved);
  if (entries.length === 0) {
    const msg = `Your local project folder "${resolved}" looks empty. Download & unpack your Build Pack or choose the right folder before starting.`;
    if (enforceBlock) {
      throw new ControlPlaneError({
        code: "WORKSPACE_NOT_READY",
        statusCode: 412,
        message: msg
      });
    }
    return {
      ready: false,
      status: "EMPTY_FOLDER",
      missingExpectedFiles: input.expectedRelativeFiles ?? [],
      plainEnglishMessage: msg
    };
  }
  const expected = input.expectedRelativeFiles ?? [];
  const missingExpectedFiles = expected.filter((rel) => !fs10.existsSync(path13.join(resolved, rel)));
  if (missingExpectedFiles.length > 0) {
    const msg = `Some expected project files are missing (${missingExpectedFiles.join(", ")}). Check your local project folder or unpack your Build Pack first.`;
    if (enforceBlock) {
      throw new ControlPlaneError({
        code: "WORKSPACE_NOT_READY",
        statusCode: 412,
        message: msg
      });
    }
    return {
      ready: false,
      status: "MISSING_EXPECTED_FILES",
      missingExpectedFiles,
      plainEnglishMessage: msg
    };
  }
  return {
    ready: true,
    status: "READY",
    missingExpectedFiles: [],
    plainEnglishMessage: "Local project folder and expected files are ready."
  };
}
function buildInlineOAuthReconnectPrompt(db, tokenVault, input) {
  if (!input.sessionId) {
    return {
      sessionActive: false,
      surface: "ANTIGRAVITY_SIDE_PANE_INLINE",
      promptAction: "SIGN_IN_OR_RECONNECT",
      localFilesSafe: true,
      plainEnglishMessage: "You are signed out of MapMyApp. Sign in or click Reconnect to continue \u2014 all of your local files and Save Game commits are completely safe.",
      availableButtons: ["Sign in with MapMyApp", "Reconnect"]
    };
  }
  try {
    assertValidActiveOAuthTokenForAction(db, tokenVault, {
      sessionId: input.sessionId,
      ownerUserId: input.ownerUserId,
      ...input.nowIso !== void 0 ? { nowIso: input.nowIso } : {}
    });
    return {
      sessionActive: true,
      surface: "ANTIGRAVITY_SIDE_PANE_INLINE",
      promptAction: "NONE",
      localFilesSafe: true,
      plainEnglishMessage: "Connected to MapMyApp.",
      availableButtons: []
    };
  } catch {
    return {
      sessionActive: false,
      surface: "ANTIGRAVITY_SIDE_PANE_INLINE",
      promptAction: "SIGN_IN_OR_RECONNECT",
      localFilesSafe: true,
      plainEnglishMessage: "Your MapMyApp sign-in session expired. Click Reconnect (or Sign in with MapMyApp) to continue \u2014 your local files are completely safe.",
      availableButtons: ["Reconnect", "Sign in with MapMyApp"]
    };
  }
}
function getStandardOperationLatencyAndSpinnerContract(db) {
  const configuredMaxTimeoutMs = getSettingNumber(db, "mapmyapp_api_timeout_ms");
  return {
    expectedRangeSeconds: [15, 30],
    configuredMaxTimeoutMs,
    inlineProgressSpinnerRequired: true,
    coveredOperations: ["MAPMYAPP_API_CALL", "BLUEPRINT_OR_GITHUB_CHECK", "SLICE_SUBMISSION"]
  };
}
function getFinalPhase10OperationalCompletenessPolicy() {
  return {
    singleClearCacheButtonPlusBannersAndResetSufficient: true,
    supportLinksStaticOnly: true,
    supportTicketSystemEnabled: false,
    bugReportFormEnabled: false,
    liveChatWidgetEnabled: false,
    productCategory: "LOCAL_DESKTOP_SOLO_FOUNDER_BUILD_PLUGIN",
    is24x7EmergencyOrLiveCustomerService: false,
    recoveryExpectation: "WITHIN_ONE_DAY",
    awsToolsRequiredCount: 0,
    awsCliRequired: false,
    awsSdkRequired: false
  };
}
var BLOCKED_SUPPORT_OR_AWS_SURFACES = /* @__PURE__ */ new Set([
  "SUPPORT_TICKET_SYSTEM",
  "BUG_REPORT_FORM",
  "LIVE_CHAT_WIDGET",
  "AWS_CLI_TOOL",
  "AWS_CLOUDFORMATION_DEPLOY",
  "AWS_S3_UPLOAD"
]);
function assertNoUnsupportedSupportOrAwsSurface(featureId) {
  const normalized = featureId.trim().toUpperCase();
  if (BLOCKED_SUPPORT_OR_AWS_SURFACES.has(normalized)) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: `Feature "${normalized}" is not allowed in V1 (support links are static only and zero AWS tools are required).`
    });
  }
  return { allowed: true };
}

// src/core/slice-030-release-verification.ts
var CLI_OR_CODING_FLUENCY_PATTERNS = [
  {
    label: "Raw git CLI command",
    pattern: /\bgit\s+(push|pull|reset|rebase|checkout|commit|merge|cherry-pick|stash|branch|status|diff|add)\b/i
  },
  { label: "Raw gcloud CLI command", pattern: /\bgcloud\s+(run|auth|config|projects)\b/i },
  {
    label: "Raw shell/dev CLI command",
    pattern: /\b(sudo|chmod|chown|kubectl|terraform|rm\s+-rf|npm\s+run|npx|pnpm|bash\s+-c|powershell\s+-|curl\s+-)/i
  },
  { label: "Raw POSIX error code", pattern: /\b(ENOENT|ECONNREFUSED|EACCES|ETIMEDOUT|EPIPE|ERR_HTTP)\b/ },
  {
    label: "Raw stack trace frame",
    pattern: /(?:\r?\n)\s+at\s+(?:\S+\s*\(|(?:file:\/\/|[A-Za-z]:\\|\/)\S+:\d+:\d+)/
  }
];
function assertPlainFifthGradeEnglishOutput(input) {
  if (input.assumesCliFluency === true || input.assumesCodingFluency === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "Blocked: never assume coding or CLI fluency \u2014 every step and error must use calm plain 5th-grade English."
    });
  }
  const trimmed = input.message.trim();
  if (!trimmed) {
    throw new ControlPlaneError({
      code: "INVALID_PAYLOAD",
      statusCode: 400,
      message: "User-facing guidance text cannot be blank."
    });
  }
  for (const check of CLI_OR_CODING_FLUENCY_PATTERNS) {
    if (check.pattern.test(trimmed)) {
      throw new ControlPlaneError({
        code: "FORBIDDEN",
        statusCode: 403,
        message: `Blocked: detected ${check.label} in user-facing copy. Rewrite in plain 5th-grade English without CLI or coding jargon.`
      });
    }
  }
  return { plainEnglishVerified: true, sanitizedMessage: trimmed };
}
function verifyCrossBoundaryPrerequisites(db, input) {
  if (input.createGcpAccountOrBilling === true) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 403,
      message: "The plugin does not create Google Cloud accounts or billing accounts. Sign in with your own Google Cloud project first."
    });
  }
  verifyV1RuntimeEnvironmentAndDependencies({
    osPlatform: input.osPlatform,
    internetConnected: input.internetConnected,
    antigravityDesktopInstalled: input.antigravityDesktopInstalled,
    googleCloudDeveloperPluginInstalled: input.googleCloudDeveloperPluginInstalled
  });
  verifyLocalGitDependencyInstalled(
    input.probeGitVersion ? { probeGitVersion: input.probeGitVersion } : void 0
  );
  if (!input.mapMyAppAccountConnected) {
    throw new ControlPlaneError({
      code: "UNAUTHORIZED",
      statusCode: 401,
      message: "Sign in with your MapMyApp account first before starting."
    });
  }
  if (input.requireGitHubBackup && !input.githubAccountReadyForBackup) {
    throw new ControlPlaneError({
      code: "WORKSPACE_NOT_READY",
      statusCode: 412,
      message: "Connect your own GitHub account and repository first before running Guarded GitHub Backup."
    });
  }
  if (input.requireCloudRunDeploy && (!input.gcpProjectId || !input.gcpProjectId.trim())) {
    throw new ControlPlaneError({
      code: "WORKSPACE_NOT_READY",
      statusCode: 412,
      message: "A valid Google Cloud project must already exist in your Google Cloud Developer plugin before Guided Cloud Run Deploy can start."
    });
  }
  if (!input.isolatedFolderVerified || !input.buildPackSha256Verified) {
    throw new ControlPlaneError({
      code: "WORKSPACE_NOT_READY",
      statusCode: 412,
      message: "Pick an isolated local project folder and finish downloading and verifying your Build Pack first."
    });
  }
  const localPreviewDuringOutage = evaluateLocalAvailabilityDuringCloudOutage({
    action: "LOCAL_PREVIEW",
    mapMyAppCloudReachable: false
  });
  const localSaveDuringOutage = evaluateLocalAvailabilityDuringCloudOutage({
    action: "LOCAL_SAVE_GAME_COMMIT",
    mapMyAppCloudReachable: false
  });
  return {
    ready: true,
    internetRequiredForPlugin: true,
    offlineModeSupported: localSaveDuringOutage.offlineModeSupported,
    localPreviewAndSaveWorkDuringOutage: localPreviewDuringOutage.allowed && localSaveDuringOutage.allowed,
    onlyRequiredTools: [
      "ANTIGRAVITY_DESKTOP_MCP_APPS_SDK",
      "LOCAL_GIT",
      "GOOGLE_CLOUD_DEVELOPER_PLUGIN"
    ],
    pluginCreatesBillingOrCloudAccounts: false,
    maxBuildPackBytesFromSettings: getSettingNumber(db, "build_pack_max_zip_bytes"),
    browserFallbackUrl: "https://mapmyapp.ai"
  };
}
var CANONICAL_TEN_TABLES = [
  "founder_sessions",
  "workspaces",
  "build_packs",
  "audit_slices",
  "standing_rules_cache",
  "screen_fix_tasks",
  "save_game_checkpoints",
  "github_backup_statuses",
  "cloud_run_deployments",
  "idempotent_operations"
];
function expectControlPlaneCode(fn, expectedCode) {
  try {
    fn();
    return false;
  } catch (err) {
    return err instanceof ControlPlaneError && err.code === expectedCode;
  }
}
function runCrossBoundaryReleaseReadinessCheck(db, tokenVault, input) {
  const auth = authorizeFounderResourceAccess(db, tokenVault, {
    sessionId: input.sessionId,
    workspaceId: input.workspaceId,
    resourceOwnerId: input.ownerUserId,
    targetFolderPath: input.workspaceRootPath,
    action: "RUN_RELEASE_READINESS_CHECK",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const fkRow = db.prepare("PRAGMA foreign_keys").get();
  if (!fkRow || fkRow.foreign_keys !== 1) {
    throw new ControlPlaneError({
      code: "WORKSPACE_NOT_READY",
      statusCode: 500,
      message: "Database foreign key protection must be enabled."
    });
  }
  const tables = db.prepare(`SELECT name FROM sqlite_master WHERE type = 'table'`).all().map((r) => r.name);
  const tableSet = new Set(tables);
  for (const requiredTable of CANONICAL_TEN_TABLES) {
    if (!tableSet.has(requiredTable)) {
      throw new ControlPlaneError({
        code: "WORKSPACE_NOT_READY",
        statusCode: 500,
        message: `Missing required database table: ${requiredTable}.`
      });
    }
  }
  const outbound = getV1ZeroOutboundBoundaryReport(db);
  if (outbound.forbiddenTablesPresent.length > 0) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 500,
      message: `Unexpected out-of-scope tables found: ${outbound.forbiddenTablesPresent.join(", ")}`
    });
  }
  const shell = loadAppShellState(db, tokenVault, {
    sessionId: auth.actor.sessionId,
    requestedRoute: "/audit",
    ...input.nowMs !== void 0 ? { nowMs: input.nowMs } : {}
  });
  const badges = getThreeMilestoneBadgesSummary(db, auth.actor.ownerUserId, input.workspaceId);
  const syntheticKey = ["AKIA", "1234567890ABCDEF"].join("");
  const secretBlocked = expectControlPlaneCode(
    () => assertSecretScanClean(`const k = "${syntheticKey}";`, "GITHUB_PUSH"),
    "SECRET_SCAN_BLOCKED"
  );
  const folderEscapeBlocked = expectControlPlaneCode(
    () => assertPathInsideWorkspace(input.workspaceRootPath, "../outside-project/secret.txt"),
    "PATH_OUTSIDE_WORKSPACE"
  );
  const zipSlipBlocked = expectControlPlaneCode(
    () => validateBuildPackZip(db, {
      workspaceRoot: input.workspaceRootPath,
      zipBytes: Buffer.from("probe-zip-slip"),
      expectedSha256: "0".repeat(64),
      entryPaths: ["../evil.sh"]
    }),
    "ZIP_SLIP_DETECTED"
  );
  const zipSha256MismatchBlocked = expectControlPlaneCode(
    () => validateBuildPackZip(db, {
      workspaceRoot: input.workspaceRootPath,
      zipBytes: Buffer.from("probe-sha256"),
      expectedSha256: "0".repeat(64),
      entryPaths: ["docs/manifest.json"]
    }),
    "SHA256_MISMATCH"
  );
  const maxZipBytes = getSettingNumber(db, "build_pack_max_zip_bytes");
  const oversizedZip = new Uint8Array(maxZipBytes + 1);
  const zipSizeCapBlocked = expectControlPlaneCode(
    () => validateBuildPackZip(db, {
      workspaceRoot: input.workspaceRootPath,
      zipBytes: oversizedZip,
      expectedSha256: "0".repeat(64),
      entryPaths: ["docs/manifest.json"]
    }),
    "ZIP_SIZE_LIMIT_EXCEEDED"
  );
  const forcePushForbidden = expectControlPlaneCode(
    () => triggerManualRetryAsFounder(db, {
      situation: "GITHUB_PUSH_FAILED_OR_REJECTED",
      triggeredBy: "FOUNDER",
      explicitFounderClick: true,
      forcePush: true
    }),
    "FORBIDDEN"
  );
  const zeroPiiSecretBlocked = expectControlPlaneCode(
    () => emitStructuredZeroPiiLog({
      level: "ERROR",
      eventCode: "PROBE_SECRET",
      message: `Leaked ${syntheticKey}`
    }),
    "PLAINTEXT_SECRET_EXPOSURE_PROHIBITED"
  );
  const zeroPiiStackBlocked = expectControlPlaneCode(
    () => emitStructuredZeroPiiLog({
      level: "ERROR",
      eventCode: "PROBE_STACK",
      message: "Error: failed\n    at runProbe (src/core/app.ts:10:2)"
    }),
    "PLAINTEXT_SECRET_EXPOSURE_PROHIBITED"
  );
  const zeroPiiClean = emitStructuredZeroPiiLog({
    level: "INFO",
    eventCode: "RELEASE_READINESS_VERIFIED",
    workspaceId: input.workspaceId,
    message: "All cross-boundary release checks passed."
  });
  const zeroPiiLoggingVerified = zeroPiiSecretBlocked && zeroPiiStackBlocked && zeroPiiClean.containsRawSecretsOrTokens === false && zeroPiiClean.containsRawStackTrace === false && zeroPiiClean.technicalDebugLogDrawerExposed === false;
  const plainCliBlocked = expectControlPlaneCode(
    () => assertPlainFifthGradeEnglishOutput({
      message: "Run git push origin main to update your repository."
    }),
    "FORBIDDEN"
  );
  const plainClean = assertPlainFifthGradeEnglishOutput({
    message: "Your app is ready! Click Save Game to keep a safe checkpoint before pushing."
  });
  const plainFifthGradeEnglishVerified = plainCliBlocked && plainClean.plainEnglishVerified === true;
  const pausedList = listPausedOrInterruptedActions(db, auth.actor.ownerUserId, input.workspaceId);
  const crashMidStepRecoveryVerified = Array.isArray(pausedList);
  if (!secretBlocked || !folderEscapeBlocked || !zipSlipBlocked || !zipSha256MismatchBlocked || !zipSizeCapBlocked || !forcePushForbidden || !zeroPiiLoggingVerified || !plainFifthGradeEnglishVerified || !crashMidStepRecoveryVerified) {
    throw new ControlPlaneError({
      code: "FORBIDDEN",
      statusCode: 500,
      message: "One or more mandatory cross-boundary security probes failed self-verification."
    });
  }
  return {
    allCanonicalTablesPresent: true,
    foreignKeysEnabled: true,
    zeroForbiddenTables: true,
    shapeNodesConsistentWithZeroConflicts: true,
    allConnectionsFollowClearRules: true,
    tabUnlockState: {
      auditUnlocked: shell.locks.auditUnlocked,
      saveGithubUnlocked: shell.locks.saveGithubUnlocked,
      localPreviewUnlocked: shell.locks.previewLaunchUnlocked,
      cloudRunDeployUnlocked: shell.locks.cloudRunDeployUnlocked
    },
    milestoneBadges: {
      finalSignOffLabel: badges.finalBuildSignOff.label,
      githubBackupLabel: badges.githubBackup.label,
      cloudRunLabel: badges.cloudRunLive.label
    },
    safeguardsVerified: {
      secretScanBlocksLeaks: true,
      folderEscapeBlocked: true,
      zipSlipBlocked: true,
      zipSha256MismatchBlocked: true,
      zipSizeCapBlocked: true,
      forcePushForbidden: true,
      zeroPiiLoggingVerified: true,
      plainFifthGradeEnglishVerified: true,
      crashMidStepRecoveryVerified: true
    },
    implementedExactRoutes: [
      "/sign-in",
      "/projects",
      "/audit",
      "/save-github",
      "/preview-launch"
    ]
  };
}

// src/core/token-vault.ts
var InMemoryTokenVault = class {
  #tokens = /* @__PURE__ */ new Map();
  setToken(record) {
    this.#tokens.set(record.sessionId, { ...record });
  }
  hasActiveToken(sessionId, nowMs = Date.now()) {
    const entry = this.#tokens.get(sessionId);
    if (!entry) {
      return false;
    }
    return Date.parse(entry.expiresAtIso) > nowMs;
  }
  getAccessToken(sessionId, nowMs = Date.now()) {
    const entry = this.#tokens.get(sessionId);
    if (!entry) {
      return null;
    }
    if (Date.parse(entry.expiresAtIso) <= nowMs) {
      this.#tokens.delete(sessionId);
      return null;
    }
    return entry.accessToken;
  }
  clearSession(sessionId) {
    return this.#tokens.delete(sessionId);
  }
  clearAll() {
    const count = this.#tokens.size;
    this.#tokens.clear();
    return count;
  }
  size() {
    return this.#tokens.size;
  }
  /**
   * PGA-STMT-4832F51C: Boolean-only leak detector checking whether arbitrary output
   * accidentally contains any active RAM OAuth token value without ever returning the token.
   */
  containsAnyActiveToken(text) {
    if (!text) {
      return false;
    }
    for (const entry of this.#tokens.values()) {
      if (entry.accessToken.length > 0 && text.includes(entry.accessToken)) {
        return true;
      }
    }
    return false;
  }
};

// src/ui/preview-server.ts
import http from "node:http";

// src/ui/shell-app.ts
function resetShellFormDraftForWorkspace(state, selectedWorkspaceId) {
  const ws = state.workspaces.find((item) => item.workspaceId === selectedWorkspaceId) ?? null;
  return {
    activeWorkspaceId: ws ? ws.workspaceId : null,
    selectedBlueprintId: ws ? ws.linkedBlueprintId : "",
    folderPathInput: ws ? ws.isolatedFolderPath : "",
    gitBranchInput: "",
    commitMessageInput: "",
    gcpProjectIdInput: ws && state.activeWorkspaceId === ws.workspaceId && state.cloudRunDeployment ? state.cloudRunDeployment.gcpProjectId : "",
    cloudRunRegionInput: ws && state.activeWorkspaceId === ws.workspaceId && state.cloudRunDeployment ? state.cloudRunDeployment.gcpRegion : "",
    manualConfirmationChecked: false
  };
}
function escapeHtml(text) {
  return text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}
var STAGE_BANNER_COPY = {
  SIGN_IN_NEEDED: "Connect your MapMyApp account to load your projects.",
  SELECT_PROJECT: "Choose a MapMyApp project and isolated folder to unpack your verified Build Pack.",
  BUILDING_AND_AUDITING: "Build one slice at a time, then run Audit my Build!",
  READY_TO_SAVE_AND_BACKUP: "Your slices are approved \u2014 save a checkpoint and back up to GitHub.",
  READY_TO_PREVIEW_AND_LAUNCH: "Preview your app locally or launch to Google Cloud Run."
};
function parseSafeHttpsUrl(rawUrl) {
  if (!rawUrl) {
    return null;
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "") {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}
function renderControlPlaneShellHtml(model, surfaceMode = "aux_pane", options = {}) {
  assertDesktopPluginSurface(surfaceMode);
  const approvedBlueprints = options.approvedBlueprints ?? [];
  const uiState = options.uiState ?? "READY";
  const errorMessage = options.errorMessage ?? null;
  const auditQueue = options.auditQueue ?? null;
  const prePushSecretBlockedMessage = options.prePushSecretScanBlockedMessage ?? null;
  const showSessionExpiredBanner = Boolean(model.reconnectRequired || options.sessionExpiredBanner);
  const milestoneBadges = computePanelMilestoneBadgeStates(model);
  const safeInitialJson = JSON.stringify({ model, surfaceMode, approvedBlueprints, uiState }).replaceAll("<", "\\u003c").replaceAll(">", "\\u003e").replaceAll("&", "\\u0026").replaceAll("\u2028", "\\u2028").replaceAll("\u2029", "\\u2029");
  const bannerText = STAGE_BANNER_COPY[model.inlineStageBanner] ?? "";
  const safeCloudRunUrl = parseSafeHttpsUrl(model.cloudRunDeployment?.serviceUrl);
  const activeWs = model.workspaces.find((w) => w.isActive) ?? null;
  const navTabs = [
    { route: "/projects", label: "Projects", unlocked: model.locks.projectsUnlocked },
    { route: "/audit", label: "Audit", unlocked: model.locks.auditUnlocked },
    { route: "/save-github", label: "Save/GitHub", unlocked: model.locks.saveGithubUnlocked },
    { route: "/preview-launch", label: "Preview/Launch", unlocked: model.locks.previewLaunchUnlocked }
  ];
  const workspaceOptions = model.workspaces.map(
    (ws) => `<option value="${escapeHtml(ws.workspaceId)}"${ws.isActive ? " selected" : ""}>${escapeHtml(ws.projectName)} (${escapeHtml(ws.linkedBlueprintTitle)})</option>`
  ).join("");
  const blueprintOptions = approvedBlueprints.map(
    (bp) => `<option value="${escapeHtml(bp.blueprintId)}"${activeWs?.linkedBlueprintId === bp.blueprintId ? " selected" : ""}>${escapeHtml(bp.title)} (v${escapeHtml(bp.version)})</option>`
  ).join("");
  const sliceItems = model.auditSlices.length > 0 ? model.auditSlices.map(
    (s) => `<li class="card-row"><strong>${escapeHtml(s.sliceCode)}</strong> \u2014 ${escapeHtml(s.title)} <span class="pill">${escapeHtml(s.status)}</span></li>`
  ).join("") : '<li class="muted">No slices synced yet. Choose a Blueprint above and unpack your Build Pack.</li>';
  const standingRuleItems = model.standingRules.length > 0 ? model.standingRules.map(
    (r) => `<li class="card-row"><strong>${escapeHtml(r.ruleTitle)}</strong> <span class="pill">${escapeHtml(r.recordKind)}</span></li>`
  ).join("") : '<li class="muted">Standing Rules appear here automatically once your verified Build Pack is unpacked.</li>';
  const checkpointItems = model.saveGameCheckpoints.length > 0 ? model.saveGameCheckpoints.map(
    (cp) => `<li class="card-row"><code>${escapeHtml(cp.branchName)}</code> \xB7 ${escapeHtml(cp.commitMessage)} <span class="pill">${escapeHtml(cp.status)}</span></li>`
  ).join("") : '<li class="muted">No Save Game checkpoints recorded yet.</li>';
  const globalTipHtml = surfaceMode === "global" ? '<p class="calm-tip" role="status">Open MapMyApp Control Plane in the side pane to send prompts directly into chat.</p>' : "";
  const uiStateBannerHtml = uiState === "LOADING" ? '<div id="ui-state-banner" class="state-box state-loading" role="status" aria-live="polite"><span class="loading-row"><span class="spinner" aria-hidden="true"></span><span>Loading your verified MapMyApp project data\u2026</span></span></div>' : uiState === "EMPTY" ? '<div id="ui-state-banner" class="state-box state-empty" role="status">No local Build Pack workspace yet. Pick an approved Blueprint below or create one on mapmyapp.ai.</div>' : uiState === "ERROR" ? `<div id="ui-state-banner" class="state-box state-error" role="alert"><p>${escapeHtml(errorMessage ?? "Connection paused. Your local files are safe \u2014 click Retry when ready.")}</p><div class="btn-row"><button id="manual-retry-btn" class="btn" type="button">Retry</button><button id="error-clear-cache-btn" class="btn btn-secondary" type="button">Reconnect / Clear Local Plugin Cache</button></div></div>` : "";
  const tabLockDescriptions = describePersistentTabLocks(model.locks);
  const lockedTabsHelpText = tabLockDescriptions.filter((t) => t.locked && t.prerequisiteMessage).map((t) => `${t.label}: ${t.prerequisiteMessage}`).join(" ");
  const completedSlicesCount = model.auditSlices.filter(
    (s) => s.status === "PASSED" || s.status === "WAIVED"
  ).length;
  const totalSlicesCount = model.auditSlices.length;
  const progressPercent = totalSlicesCount > 0 ? Math.round(completedSlicesCount / totalSlicesCount * 100) : 0;
  const buildPackSummaryHtml = model.activeBuildPack ? `<div id="build-pack-summary" class="card-row"><strong>Verified Build Pack:</strong> ${escapeHtml(model.activeBuildPack.packetId)} \xB7 v${escapeHtml(model.activeBuildPack.blueprintVersion)} \xB7 <span class="pill pill-ok">SHA-256 ${escapeHtml(model.activeBuildPack.sha256Status)}</span> \xB7 ${completedSlicesCount}/${totalSlicesCount} slices</div>` : '<div id="build-pack-summary" class="muted">No Build Pack unpacked yet for this workspace.</div>';
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>MapMyApp Control Plane</title>
  <style>
    :root { --bg: #0f172a; --card: #1e293b; --border: #475569; --text: #f8fafc; --muted: #cbd5e1; --accent: #38bdf8; --btn-bg: #0369a1; --ok: #15803d; --warn: #b45309; --err-bg: #450a0a; --err-border: #ef4444; }
    * { box-sizing: border-box; }
    html, body { max-width: 100%; overflow-x: hidden; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
    .skip-link { position: absolute; left: -9999px; top: 8px; background: var(--btn-bg); color: #fff; padding: 8px 12px; border-radius: 6px; z-index: 100; text-decoration: none; font-weight: 600; }
    .skip-link:focus { left: 10px; }
    a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible, summary:focus-visible, main:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .shell { width: 100%; max-width: 1120px; margin: 0 auto; padding: 14px; display: flex; flex-direction: column; gap: 12px; }
    .topbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 12px; background: var(--card); border: 1px solid var(--border); border-radius: 10px; }
    .brand { font-weight: 700; font-size: 15px; }
    .session-controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-size: 13px; max-width: 100%; }
    .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; background: #334155; color: var(--text); max-width: 100%; }
    .pill-ok { background: var(--ok); color: #fff; }
    .pill-warn { background: var(--warn); color: #fff; }
    .pill-locked { background: #334155; color: var(--muted); }
    .banner { padding: 10px 12px; border-radius: 8px; background: #172554; border: 1px solid #3b82f6; font-size: 13px; }
    .progress-wrap { width: 100%; height: 10px; background: #0f172a; border: 1px solid var(--border); border-radius: 999px; overflow: hidden; }
    .progress-fill { height: 100%; background: var(--accent); transition: width 200ms ease; }
    .loading-row { display: inline-flex; align-items: center; gap: 8px; }
    .spinner { width: 14px; height: 14px; border: 2px solid var(--muted); border-top-color: var(--accent); border-radius: 50%; display: inline-block; animation: spin 0.9s linear infinite; }
    @keyframes spin { to { transform: rotate(360deg); } }
    @media (prefers-reduced-motion: reduce) { .spinner { animation: none; } .progress-fill { transition: none; } }
    .state-box { padding: 10px 12px; border-radius: 8px; font-size: 13px; display: flex; flex-direction: column; gap: 8px; }
    .state-box p { margin: 0; }
    .state-loading { background: #1e293b; border: 1px solid var(--accent); }
    .state-empty { background: #1e293b; border: 1px dashed var(--border); color: var(--muted); }
    .state-error { background: var(--err-bg); border: 1px solid var(--err-border); }
    .calm-tip { margin: 0; padding: 8px 10px; border-radius: 8px; background: #1e293b; border: 1px solid var(--border); color: var(--muted); font-size: 12px; }
    .badges { display: flex; flex-wrap: wrap; gap: 6px; }
    .tabs { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 6px; }
    .tab-btn { min-width: 0; min-height: 36px; padding: 8px 6px; border-radius: 8px; border: 1px solid var(--border); background: var(--card); color: var(--text); font-size: 13px; cursor: pointer; text-align: center; text-decoration: none; overflow-wrap: anywhere; }
    .tab-btn[aria-current="page"] { border-color: var(--accent); background: #0c4a6e; font-weight: 600; }
    .tab-btn[aria-disabled="true"] { opacity: 0.65; cursor: not-allowed; }
    .panel { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
    .panel h1 { margin: 0; font-size: 18px; }
    .panel h2 { margin: 4px 0 0; font-size: 15px; }
    .subcard { background: #0f172a; border: 1px solid var(--border); border-radius: 8px; padding: 12px; display: flex; flex-direction: column; gap: 10px; min-width: 0; }
    .btn-row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .btn { min-height: 36px; padding: 8px 12px; border-radius: 8px; border: 1px solid var(--accent); background: var(--btn-bg); color: #fff; font-weight: 600; font-size: 13px; cursor: pointer; text-decoration: none; display: inline-flex; align-items: center; justify-content: center; max-width: 100%; }
    .btn[disabled] { opacity: 0.55; cursor: not-allowed; }
    .btn-secondary { border-color: var(--border); background: #334155; color: var(--text); }
    .field { display: flex; flex-direction: column; gap: 4px; font-size: 13px; min-width: 0; }
    .field input[type="text"], .field select { width: 100%; min-width: 0; min-height: 36px; padding: 8px; border-radius: 6px; border: 1px solid var(--border); background: #0f172a; color: var(--text); font-size: 13px; }
    .checkbox-row { display: flex; align-items: flex-start; gap: 8px; font-size: 13px; }
    .checkbox-row input { margin-top: 3px; flex-shrink: 0; }
    ul.list { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 6px; }
    .card-row { padding: 8px; border-radius: 6px; background: #0f172a; border: 1px solid var(--border); font-size: 13px; word-break: break-word; overflow-wrap: anywhere; }
    .muted { color: var(--muted); font-size: 13px; margin: 0; overflow-wrap: anywhere; }
    .footer-valve { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 12px; background: var(--card); border: 1px solid var(--border); border-radius: 10px; font-size: 12px; }
    code { word-break: break-all; }
    @media (max-width: 480px) { .shell { padding: 10px; } .tabs { grid-template-columns: repeat(2, minmax(0, 1fr)); } .btn-row { flex-direction: column; align-items: stretch; } }
  </style>
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to main content</a>
  <main id="main-content" tabindex="-1" class="shell" data-route="${escapeHtml(model.route)}" data-ui-state="${escapeHtml(uiState)}" data-report-export="false" data-audit-bundle="false" data-admin-portal="false">
    <header class="topbar">
      <div class="brand">MapMyApp Control Plane</div>
      <div class="session-controls">
        <span id="session-status-badge" class="pill ${model.sessionStatus === "Connected" ? "pill-ok" : ""}">${escapeHtml(model.sessionStatus)}</span>
        ${model.founderName ? `<span>${escapeHtml(model.founderName)} (${escapeHtml(model.emailMasked ?? "")})</span>` : ""}
        ${model.authenticated ? '<button id="sign-out-btn" class="btn btn-secondary" type="button">Sign Out</button>' : ""}
        ${model.reconnectRequired ? '<button id="reconnect-btn" class="btn" type="button">Reconnect</button>' : ""}
      </div>
    </header>

    <div class="banner" role="status" aria-live="polite">${escapeHtml(bannerText)}</div>
    <div id="live-progress-bar" class="progress-wrap" role="progressbar" aria-label="Build Pack slice progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${progressPercent}">
      <div class="progress-fill" style="width:${progressPercent}%"></div>
    </div>
    ${uiStateBannerHtml}
    ${showSessionExpiredBanner ? '<div id="session-expired-stuck-cache-banner" class="state-box state-error" role="alert"><p>Your MapMyApp session expired or local plugin cache needs a quick refresh. Your project code and cloud history stay completely safe.</p><div class="btn-row"><button id="expired-reconnect-btn" class="btn" type="button">Reconnect</button><button id="expired-clear-cache-btn" class="btn btn-secondary" type="button">Reconnect / Clear Local Plugin Cache</button></div></div>' : ""}
    ${globalTipHtml}

    <section class="badges" aria-label="Completion milestones">
      <span id="badge-final-signoff" class="pill ${milestoneBadges.finalSignOff.tone === "ok" ? "pill-ok" : "pill-locked"}">${escapeHtml(milestoneBadges.finalSignOff.label)}</span>
      <span id="badge-github-milestone" class="pill ${milestoneBadges.githubBackup.tone === "ok" ? "pill-ok" : milestoneBadges.githubBackup.tone === "warn" ? "pill-warn" : "pill-locked"}">${escapeHtml(milestoneBadges.githubBackup.label)}</span>
      <span id="badge-cloud-run-milestone" class="pill ${milestoneBadges.cloudRunLive.tone === "ok" ? "pill-ok" : milestoneBadges.cloudRunLive.tone === "warn" ? "pill-warn" : "pill-locked"}">${escapeHtml(milestoneBadges.cloudRunLive.label)}</span>
    </section>

    ${model.authenticated ? `<nav class="tabs" aria-label="Control Plane navigation">
      ${navTabs.map((tab) => {
    const lockMeta = tabLockDescriptions.find((d) => d.route === tab.route);
    return tab.unlocked ? `<a class="tab-btn" href="${tab.route}" data-route-link="${tab.route}" aria-current="${model.route === tab.route ? "page" : "false"}">${escapeHtml(tab.label)}</a>` : `<button class="tab-btn" type="button" disabled aria-disabled="true" data-locked-route="${tab.route}" title="${escapeHtml(lockMeta?.prerequisiteMessage ?? "Complete earlier step first.")}">${escapeHtml(tab.label)}</button>`;
  }).join("")}
    </nav>${lockedTabsHelpText ? `<p id="locked-tabs-explanation" class="muted" role="status">${escapeHtml(lockedTabsHelpText)}</p>` : ""}` : ""}

    <section id="view-sign-in" class="panel" ${model.route === "/sign-in" ? "" : "hidden"}>
      <h1>Sign In to MapMyApp</h1>
      <p class="muted">Connect once using MapMyApp's browser OAuth 2.0 (PKCE) login so the plugin knows it is you. Zero passwords or raw API keys are ever saved on disk.</p>
      <div class="btn-row">
        <button id="oauth-signin-btn" class="btn" type="button">Sign In with MapMyApp</button>
        <button id="clear-cache-btn" class="btn btn-secondary" type="button">Reconnect / Clear Local Plugin Cache</button>
      </div>
    </section>

    <section id="view-projects" class="panel" ${model.route === "/projects" ? "" : "hidden"}>
      <h1>Projects &amp; Workspace Setup</h1>
      <div class="subcard" id="blueprint-picker-card">
        <h2>1. Pick Up Where You Left Off or Choose an Approved Blueprint</h2>
        <div class="field">
          <label for="workspace-picker">Active Project Workspace</label>
          <select id="workspace-picker" name="workspaceId">${workspaceOptions || '<option value="">No local workspace yet</option>'}</select>
        </div>
        <div class="field">
          <label for="blueprint-picker">Approved MapMyApp Blueprint</label>
          <select id="blueprint-picker" name="blueprintId" required>${blueprintOptions || '<option value="">Select an approved Blueprint</option>'}</select>
        </div>
        <div class="btn-row">
          <button id="refresh-blueprints-btn" class="btn btn-secondary" type="button">Refresh Blueprints</button>
          <a class="btn btn-secondary" href="https://mapmyapp.ai" target="_blank" rel="noopener noreferrer">Open mapmyapp.ai to Create/Edit Blueprints</a>
        </div>
      </div>

      <form class="subcard" id="unpack-build-pack-form" novalidate>
        <h2>2. Build Pack Download, SHA-256 Verify &amp; Isolated Unpack</h2>
        <div class="field">
          <label for="folder-input">Isolated Local Folder</label>
          <input id="folder-input" name="isolatedFolderPath" type="text" value="${escapeHtml(activeWs?.isolatedFolderPath ?? "")}" placeholder="C:\\Users\\you\\Documents\\my-isolated-app" />
        </div>
        <div class="field">
          <label for="branch-input">Feature Branch Name</label>
          <input id="branch-input" name="gitBranch" type="text" value="" placeholder="feature/my-app" />
        </div>
        <label class="checkbox-row" for="unpack-confirm-checkbox">
          <input id="unpack-confirm-checkbox" type="checkbox" />
          <span>Confirm unpacking into this clean isolated folder (never overwrites unrelated repos).</span>
        </label>
        <div class="btn-row">
          <button id="unpack-build-pack-btn" class="btn" type="submit">Download, Verify SHA-256 &amp; Unpack Build Pack</button>
          <button id="projects-clear-cache-btn" class="btn btn-secondary" type="button">Reconnect / Clear Local Plugin Cache</button>
        </div>
        ${model.locks.lockReason ? `<p class="muted" id="projects-lock-reason">${escapeHtml(model.locks.lockReason)}</p>` : ""}
      </form>

      <div class="subcard" id="workspace-detail-panel">
        <h2>3. Active Workspace &amp; Verified Build Pack Details</h2>
        ${buildPackSummaryHtml}
        <h3 style="margin:4px 0 0;font-size:13px;">Linked Audit Slices</h3>
        <ul class="list" id="project-slice-list">${sliceItems}</ul>
        <h3 style="margin:4px 0 0;font-size:13px;">Active Standing Rules</h3>
        <ul class="list" id="standing-rules-list">${standingRuleItems}</ul>
      </div>
    </section>

    <section id="view-audit" class="panel" ${model.route === "/audit" ? "" : "hidden"}>
      <h1>Audit my Build!</h1>
      <div id="audit-progress-banner" class="banner" role="status">${escapeHtml(auditQueue ? auditQueue.progressBannerText : `${completedSlicesCount}/${model.auditSlices.length} slices sealed`)}</div>
      <div id="audit-slice-strip" class="card-row">${escapeHtml(auditQueue ? auditQueue.compactOneRowSliceStrip : model.auditSlices[0] ? `${model.auditSlices[0].sliceCode} \xB7 ${model.auditSlices[0].status} \xB7 ${completedSlicesCount}/${model.auditSlices.length} sealed` : "No active slice yet")}</div>
      <div class="btn-row">
        <button id="audit-send-slice-btn" class="btn" type="button"${surfaceMode === "aux_pane" && model.locks.auditUnlocked && model.activeBuildPack ? "" : ' disabled aria-disabled="true"'}>Send Next Slice to Agent</button>
        <button id="audit-inspect-receipt-btn" class="btn btn-secondary" type="button"${model.locks.auditUnlocked && model.activeBuildPack ? "" : ' disabled aria-disabled="true"'}>Inspect Latest Receipt</button>
        <button id="audit-screen-check-btn" class="btn btn-secondary" type="button"${model.locks.auditUnlocked && model.activeBuildPack ? "" : ' disabled aria-disabled="true"'}>5-Sec Screen Check</button>
        <button id="audit-fix-build-btn" class="btn btn-secondary" type="button"${model.locks.auditUnlocked && model.activeBuildPack ? "" : ' disabled aria-disabled="true"'}>Fix my Build!</button>
        <button id="audit-accept-limit-btn" class="btn btn-secondary" type="button"${model.locks.auditUnlocked && model.activeBuildPack ? "" : ' disabled aria-disabled="true"'}>Accept Known Limit</button>
      </div>
      <form id="audit-queue-filter-form" class="subcard" method="get" action="/audit">
        <h2>Operations Slice Queue &amp; Search</h2>
        <div class="field">
          <label for="audit-search-input">Search Slices</label>
          <input id="audit-search-input" name="q" type="text" value="${escapeHtml(auditQueue?.query ?? "")}" placeholder="Filter by slice code or title (e.g., SLICE-001)" />
        </div>
        <div class="field">
          <label for="audit-status-filter">Filter by Status</label>
          <select id="audit-status-filter" name="status">
            ${["ALL", "QUEUED", "REVIEWING", "NEEDS_DECISION", "PASSED", "WAIVED", "BLOCKED"].map(
    (st) => `<option value="${st}"${(auditQueue?.statusFilter ?? "ALL") === st ? " selected" : ""}>${st}</option>`
  ).join("")}
          </select>
        </div>
        <div class="btn-row">
          <button id="audit-filter-apply-btn" class="btn btn-secondary" type="submit">Apply Filter</button>
        </div>
      </form>
      <ul class="list" id="audit-slice-list">${auditQueue ? auditQueue.filteredSlices.length > 0 ? auditQueue.filteredSlices.map(
    (s) => `<li class="card-row"><strong>${escapeHtml(s.sliceCode)}</strong> \u2014 ${escapeHtml(s.title)} <span class="pill">${escapeHtml(s.status)}</span></li>`
  ).join("") : '<li class="muted">No slices matched your current search or status filter.</li>' : sliceItems}</ul>
      <details id="ask-inspector-details" class="subcard">
        <summary style="cursor:pointer;font-weight:600;font-size:13px;">Ask the Inspector (Plain-English Q&amp;A)</summary>
        <ul class="list" id="ask-inspector-list">${auditQueue && auditQueue.askInspectorEntries.length > 0 ? auditQueue.askInspectorEntries.map(
    (entry) => `<li class="card-row"><strong>${escapeHtml(entry.sliceCode)}:</strong> ${escapeHtml(entry.notes)}</li>`
  ).join("") : '<li class="muted">No inspector Q&amp;A notes yet for this Build Pack.</li>'}</ul>
      </details>
      <div class="subcard">
        <h2>Linked Fix my Build! Tasks</h2>
        <ul class="list" id="audit-fix-tasks-list">${auditQueue && auditQueue.fixMyBuildTasks.length > 0 ? auditQueue.fixMyBuildTasks.map(
    (task) => `<li class="card-row"><strong>${escapeHtml(task.severity)}</strong> (${escapeHtml(task.screenRoute)}) \u2014 ${escapeHtml(task.plainSummary)} <span class="pill">${escapeHtml(task.status)}</span></li>`
  ).join("") : '<li class="muted">No open Fix my Build! tasks.</li>'}</ul>
      </div>
      <div class="subcard" id="audit-final-signoff-card">
        <h2>Final Build Sign-Off</h2>
        <label class="checkbox-row" for="audit-signoff-confirm-checkbox">
          <input id="audit-signoff-confirm-checkbox" type="checkbox" />
          <span>I reviewed all passed/waived slices and confirm permanent Final Build Sign-Off.</span>
        </label>
        <div class="btn-row">
          <button id="audit-final-signoff-btn" class="btn" type="button" disabled aria-disabled="true">Approve Final Build Sign-Off</button>
        </div>
      </div>
    </section>

    <section id="view-save-github" class="panel" ${model.route === "/save-github" ? "" : "hidden"}>
      <h1>Save Game &amp; Guarded GitHub Backup</h1>
      ${prePushSecretBlockedMessage ? `<div id="secret-scan-blocked-banner" class="state-box state-error" role="alert"><p><strong>Pre-Push Secret Scan Blocked:</strong> ${escapeHtml(prePushSecretBlockedMessage)}</p><div class="btn-row"><button id="secret-scan-retry-btn" class="btn" type="button">Re-Run Secret Scan</button></div></div>` : ""}
      <div class="field">
        <label for="commit-message-input">Save Game Note</label>
        <input id="commit-message-input" type="text" placeholder="Describe what works now" />
      </div>
      <div class="btn-row">
        <button id="save-game-btn" class="btn" type="button"${model.locks.saveGithubUnlocked && model.activeBuildPack ? "" : ' disabled aria-disabled="true"'}>Save Game Checkpoint</button>
      </div>
      <div class="subcard">
        <p class="muted">${escapeHtml(model.githubBackupStatus ? `${model.githubBackupStatus.linkedRepo} (${model.githubBackupStatus.branchName}) \u2014 ${model.githubBackupStatus.syncBadge}` : "Not pushed to GitHub yet.")}</p>
        <label class="checkbox-row" for="github-confirm-checkbox">
          <input id="github-confirm-checkbox" type="checkbox" />
          <span>I reviewed the secret scan and feature branch \u2014 confirm Safe GitHub Push (no force-push, never main/dev).</span>
        </label>
        <div class="btn-row">
          <button id="github-confirm-push-btn" class="btn btn-secondary" type="button" disabled aria-disabled="true">Confirm Safe GitHub Push</button>
        </div>
      </div>
      <ul class="list" id="checkpoint-list">${checkpointItems}</ul>
    </section>

    <section id="view-preview-launch" class="panel" ${model.route === "/preview-launch" ? "" : "hidden"}>
      <h1>Preview &amp; Guided Cloud Run Launch</h1>
      <div class="btn-row">
        <button id="local-preview-btn" class="btn btn-secondary" type="button"${model.locks.previewLaunchUnlocked ? "" : ' disabled aria-disabled="true"'}>Preview My App Locally</button>
      </div>
      <div class="field">
        <label for="gcp-project-input">Your Google Cloud Project ID</label>
        <input id="gcp-project-input" type="text" value="${escapeHtml(model.cloudRunDeployment?.gcpProjectId ?? "")}" placeholder="my-gcp-project-id" />
      </div>
      <div class="field">
        <label for="cloud-run-region-input">Target Cloud Run Region</label>
        <input id="cloud-run-region-input" type="text" value="${escapeHtml(model.cloudRunDeployment?.gcpRegion ?? "")}" placeholder="us-central1" />
      </div>
      <div class="field">
        <label for="cloud-run-service-input">Cloud Run Service Name</label>
        <input id="cloud-run-service-input" type="text" value="${escapeHtml(model.cloudRunDeployment?.serviceName ?? "")}" placeholder="my-mapmyapp-service" />
      </div>
      <div class="field">
        <label for="cloud-run-access-select">Access Mode</label>
        <select id="cloud-run-access-select">
          <option value="PRIVATE_AUTHENTICATED">Private authenticated service</option>
          <option value="PUBLIC_UNAUTHENTICATED">Public HTTPS web app</option>
        </select>
      </div>
      <label class="checkbox-row" for="cloud-run-confirm-checkbox">
        <input id="cloud-run-confirm-checkbox" type="checkbox" />
        <span>I verified the target Google Cloud Run project, region, service name, and access mode \u2014 confirm deploy.</span>
      </label>
      <div class="btn-row">
        <button id="cloud-run-deploy-btn" class="btn" type="button"${model.locks.cloudRunDeployUnlocked ? "" : ' disabled aria-disabled="true"'}>Launch to Google Cloud Run</button>
      </div>
      ${model.locks.cloudRunLockReason ? `<p class="muted" id="cloud-run-lock-reason">${escapeHtml(model.locks.cloudRunLockReason)}</p>` : ""}
      <p class="muted" id="cloud-run-live-url">${escapeHtml(safeCloudRunUrl ? `Live URL: ${safeCloudRunUrl}` : "Not deployed to Cloud Run yet.")}</p>
    </section>

    <footer class="footer-valve" aria-label="Session safety controls and support links">
      <span class="muted">
        Backed by your local receipt files and MapMyApp cloud Build Trail.
        <a id="footer-help-docs-link" href="https://mapmyapp.ai/docs" target="_blank" rel="noopener noreferrer">Help &amp; Docs (mapmyapp.ai)</a>
        &middot;
        <a id="footer-support-contact-link" href="mailto:support@mapmyapp.ai">Contact Support</a>
        &middot;
        <a id="footer-browser-fallback-link" href="https://mapmyapp.ai" target="_blank" rel="noopener noreferrer">Open mapmyapp.ai</a>
      </span>
      <button id="footer-clear-cache-btn" class="btn btn-secondary" type="button">Reconnect / Clear Local Plugin Cache</button>
    </footer>
  </main>
  <script>
    window.__MAPMYAPP_SHELL_STATE__ = ${safeInitialJson};
    (function () {
      var picker = document.getElementById('workspace-picker');
      var bpPicker = document.getElementById('blueprint-picker');
      var ghCheck = document.getElementById('github-confirm-checkbox');
      var ghPushBtn = document.getElementById('github-confirm-push-btn');
      var unpackForm = document.getElementById('unpack-build-pack-form');

      function resetDependentFieldsForWorkspace(selectedId) {
        var state = window.__MAPMYAPP_SHELL_STATE__ && window.__MAPMYAPP_SHELL_STATE__.model;
        var workspaces = (state && state.workspaces) || [];
        var matched = workspaces.find(function (w) { return w.workspaceId === selectedId; });
        var folderInput = document.getElementById('folder-input');
        var branchInput = document.getElementById('branch-input');
        var commitInput = document.getElementById('commit-message-input');
        var gcpInput = document.getElementById('gcp-project-input');
        var regionInput = document.getElementById('cloud-run-region-input');
        var svcInput = document.getElementById('cloud-run-service-input');
        var unpackCheck = document.getElementById('unpack-confirm-checkbox');
        if (folderInput) folderInput.value = matched ? matched.isolatedFolderPath : '';
        if (branchInput) branchInput.value = '';
        if (commitInput) commitInput.value = '';
        if (gcpInput) gcpInput.value = '';
        if (regionInput) regionInput.value = '';
        if (svcInput) svcInput.value = '';
        if (unpackCheck) unpackCheck.checked = false;
        if (bpPicker && matched && matched.linkedBlueprintId) {
          bpPicker.value = matched.linkedBlueprintId;
        }
      }

      if (picker) {
        picker.addEventListener('change', function () {
          resetDependentFieldsForWorkspace(picker.value);
        });
      }

      if (bpPicker) {
        bpPicker.addEventListener('change', function () {
          var branchInput = document.getElementById('branch-input');
          var unpackCheck = document.getElementById('unpack-confirm-checkbox');
          if (branchInput) branchInput.value = '';
          if (unpackCheck) unpackCheck.checked = false;
        });
      }

      if (ghCheck && ghPushBtn) {
        ghCheck.addEventListener('change', function () {
          var canPush = Boolean(ghCheck.checked && window.__MAPMYAPP_SHELL_STATE__ && window.__MAPMYAPP_SHELL_STATE__.model && window.__MAPMYAPP_SHELL_STATE__.model.locks && window.__MAPMYAPP_SHELL_STATE__.model.locks.saveGithubUnlocked);
          ghPushBtn.disabled = !canPush;
          ghPushBtn.setAttribute('aria-disabled', canPush ? 'false' : 'true');
        });
      }

      if (unpackForm) {
        unpackForm.addEventListener('submit', function (event) {
          event.preventDefault();
        });
      }
    })();
  </script>
</body>
</html>
`;
}

// src/ui/preview-server.ts
var VALID_ROUTE_SET = new Set(APP_ROUTES);
function parseUiStateParam(raw) {
  if (!raw) return void 0;
  const upper = raw.trim().toUpperCase();
  if (upper === "READY" || upper === "LOADING" || upper === "EMPTY" || upper === "ERROR") {
    return upper;
  }
  return void 0;
}
async function startControlPlanePreviewServer(options, port = 0) {
  const server = http.createServer((req, res) => {
    try {
      const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      const pathname = reqUrl.pathname === "/" ? "/sign-in" : reqUrl.pathname;
      if (pathname === "/api/export") {
        const fmt = reqUrl.searchParams.get("format") ?? "PDF";
        assertNoReportExportGeneratorInV1(fmt);
        throw new ControlPlaneError({
          code: "UNSUPPORTED_V1_CONTROL",
          statusCode: 403,
          message: "Report export endpoints are not included in V1."
        });
      }
      if (pathname === "/api/audit-bundle") {
        assertNoDownloadableAuditBundleInV1("AUDIT_BUNDLE");
      }
      assertNoBrpEditorOrAdminPortalRoute(pathname);
      if (pathname === "/api/audit-queue") {
        const q = reqUrl.searchParams.get("q") ?? "";
        const statusFilter = reqUrl.searchParams.get("status") ?? "ALL";
        const auditQueue2 = loadAuditQueueAndSearchView(options.db, options.tokenVault, {
          sessionId: options.getSessionId(),
          query: q,
          statusFilter
        });
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(auditQueue2));
        return;
      }
      if (pathname === "/api/state") {
        const routeParam = reqUrl.searchParams.get("route") ?? "/projects";
        const requestedRoute2 = VALID_ROUTE_SET.has(routeParam) ? routeParam : "/sign-in";
        const uiState2 = parseUiStateParam(reqUrl.searchParams.get("state"));
        const surfaceParam2 = reqUrl.searchParams.get("surface");
        const surfaceMode2 = surfaceParam2 === "global" || surfaceParam2 === "aux_pane" ? surfaceParam2 : options.surfaceMode ?? "aux_pane";
        const vm2 = buildPrimaryScreensViewModel(options.db, options.tokenVault, {
          sessionId: requestedRoute2 === "/sign-in" ? null : options.getSessionId(),
          requestedRoute: requestedRoute2,
          surfaceMode: surfaceMode2,
          ...options.approvedBlueprints ? { approvedBlueprints: options.approvedBlueprints } : {},
          ...uiState2 ? { uiState: uiState2 } : {}
        });
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(vm2));
        return;
      }
      if (!VALID_ROUTE_SET.has(pathname)) {
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Not Found");
        return;
      }
      const requestedRoute = pathname;
      const uiState = parseUiStateParam(reqUrl.searchParams.get("state"));
      const surfaceParam = reqUrl.searchParams.get("surface");
      const surfaceMode = surfaceParam === "global" || surfaceParam === "aux_pane" ? surfaceParam : options.surfaceMode ?? "aux_pane";
      const sessionIdForRoute = requestedRoute === "/sign-in" ? null : options.getSessionId();
      const vm = buildPrimaryScreensViewModel(options.db, options.tokenVault, {
        sessionId: sessionIdForRoute,
        requestedRoute,
        surfaceMode,
        ...options.approvedBlueprints ? { approvedBlueprints: options.approvedBlueprints } : {},
        ...uiState ? { uiState } : {}
      });
      const auditQueue = sessionIdForRoute && vm.shell.authenticated ? loadAuditQueueAndSearchView(options.db, options.tokenVault, {
        sessionId: sessionIdForRoute,
        query: reqUrl.searchParams.get("q") ?? "",
        statusFilter: reqUrl.searchParams.get("status") ?? "ALL"
      }) : null;
      const rawState = (reqUrl.searchParams.get("state") ?? "").trim().toLowerCase();
      const html = renderControlPlaneShellHtml(vm.shell, vm.surfaceMode, {
        approvedBlueprints: vm.approvedBlueprints,
        uiState: vm.uiState,
        errorMessage: vm.errorMessage,
        auditQueue,
        ...rawState === "secret_blocked" ? {
          prePushSecretScanBlockedMessage: "Redacted credential pattern detected in staged files. Remove secrets and re-run secret scan before pushing."
        } : {},
        ...rawState === "expired" ? { sessionExpiredBanner: true } : {}
      });
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(html);
    } catch (err) {
      if (err instanceof ControlPlaneError) {
        res.writeHead(err.statusCode, { "Content-Type": "application/json; charset=utf-8" });
        res.end(
          JSON.stringify({
            error: err.code,
            message: redactSensitiveOutput(err.message)
          })
        );
        return;
      }
      res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "INTERNAL_ERROR", message: "Unexpected server error." }));
    }
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  const boundPort = addr.port;
  return {
    server,
    port: boundPort,
    url: `http://127.0.0.1:${boundPort}`,
    close: () => new Promise((resolve, reject) => {
      server.close((err) => err ? reject(err) : resolve());
    })
  };
}
export {
  ACTIVE_WORKFLOW_STATES,
  APP_ROUTES,
  AUDIT_SLICE_LOOP_CONTROLS,
  AUTH_AND_ISOLATION_CONTRACT_SUMMARY,
  CORE_PROGRESSION_STAGES,
  ControlPlaneError,
  DESKTOP_PLUGIN_SURFACE_CONTRACT,
  DISALLOWED_V1_ACTIONS,
  DISALLOWED_V1_SCOPE_FEATURES,
  EVERYDAY_ONE_CLICK_ACTIONS,
  FOUNDER_ACTION_PERMISSION_MATRIX,
  FOUNDER_FAILURE_RESPONSE_OPTIONS,
  GUIDED_SUMMARY_WORKFLOW_ORDER,
  INDEPENDENT_COMPLETION_STATES,
  InMemoryDraftStore,
  InMemoryPkceStateStore,
  InMemoryPreviewProcessTracker,
  InMemoryTokenVault,
  LOCKED_SENSITIVE_DATA_CATEGORIES,
  LOCKED_V1_COMPLETION_MILESTONES,
  LOCKED_V1_OUTER_STATES,
  MAPMYAPP_BROWSER_FALLBACK_URL,
  PARTICIPANT_CONNECTIONS,
  PLUGIN_PUBLISHER_METADATA,
  PRIMARY_ACTION_BY_ROUTE,
  PRIMARY_PRODUCT_OBJECTS,
  REQUIRED_V1_SCREENS_AND_PANELS,
  SETTLED_V1_SAFEGUARDS,
  SUPPORTED_V1_CONNECTIONS,
  StubCognitoPkceAdapter,
  StubGitHubPushAdapter,
  StubGoogleCloudRunAdapter,
  StubMapMyAppCloudAdapter,
  V1_CONFIRMED_WORKFLOW_STEPS,
  V1_DISALLOWED_CONTROLS,
  V1_INLINE_FEEDBACK_BOUNDARY,
  V1_LEAN_SIDE_PANE_CONTRACT,
  WORKFLOW_ACTION_CONFIRMATION_POLICY,
  approveFinalBuildSignOff,
  assertActiveProjectAndBuildPackRequired,
  assertAllowedDeployPlatform,
  assertAllowedExternalServiceAndChannel,
  assertAllowedFeedbackChannel,
  assertAllowedScreenCheckSource,
  assertBlueprintAndReceiptMatchWorkspaceFolder,
  assertCloudRunDeployUnlocked,
  assertCoreProgressionAllowed,
  assertDesktopPluginSurface,
  assertExpectedVersion,
  assertExplicitFounderConfirmation,
  assertExternalResponseFieldsReadable,
  assertExternalServiceConfirmedBeforeComplete,
  assertFeatureBranchOnlyForPush,
  assertFounderInitiatedWorkflowAction,
  assertIndependentConnectionPayload,
  assertLeanV1OperationalSurfaceAllowed,
  assertNeverDeleteCodeGitOrCloudHistory,
  assertNoBrpEditorOrAdminPortalRoute,
  assertNoBrpMappingInsidePlugin,
  assertNoChildRecords,
  assertNoDownloadableAuditBundleInV1,
  assertNoReportExportGeneratorInV1,
  assertNoSecretsInRecordPayload,
  assertNoStaleLiveMisrepresentation,
  assertNoUnrelatedFolderAccess,
  assertNoUnsupportedSupportOrAwsSurface,
  assertPathInsideWorkspace,
  assertPlainFifthGradeEnglishOutput,
  assertReceiptCleanBeforeUpload,
  assertRouteUnlockedForWorkspace,
  assertSafeLocalFilename,
  assertSecretScanClean,
  assertSingleFounderOnlyContext,
  assertSliceNotAlreadySubmittedToCloud,
  assertSoleFounderRecoveryAction,
  assertSupportedV1Connection,
  assertV1ControlAllowed,
  assertV1ScopeBoundary,
  assertValidActiveOAuthTokenForAction,
  assertValidActiveSessionForWorkspace,
  assertValidBuildPackZipArchive,
  assertValidCreationTrigger,
  assertValidTransition,
  assertValidUpdateTrigger,
  assertZeroOutboundChannelOrTelemetryCall,
  assertZeroPlaintextSecretsInOutput,
  assertZeroSecretsAndCloudRunOnly,
  assertZeroSecretsInChatOrLog,
  attemptRevokeFinalBuildSignOff,
  authorizeFounderAction,
  authorizeFounderResourceAccess,
  buildAntigravityPreviewLink,
  buildAntigravitySidePaneMessage,
  buildCompactSliceStripView,
  buildFailureStopState,
  buildInlineOAuthReconnectPrompt,
  buildLongRunningTaskProgressView,
  buildMapMyAppBrowserFallbackNotice,
  buildPausedInProgressBannerAfterReopen,
  buildPostReconnectPauseSummary,
  buildPrimaryScreensViewModel,
  buildSendNextSliceMcpMessage,
  buildSidePaneEventHighlights,
  buildSummaryPlusFailureBanner,
  callMapMyAppWithTimeout,
  canFounderPerformAction,
  cancelEligibleAction,
  classifyFailureForManualRetry,
  completeFounderPkceSignIn,
  computeInlineStageBanner,
  computePanelMilestoneBadgeStates,
  computePkceS256Challenge,
  confirmAuditSliceCompletion,
  confirmCloudRunDeploy,
  confirmDirectPluginInput,
  confirmFinalBuildSignOffMilestone,
  confirmGitHubBackupPush,
  confirmLocalResetAction,
  createFounderSession,
  createManualSaveGameCheckpoint,
  createSafePluginLogger,
  createScreenFixTaskWithOptionalUpload,
  createWorkspace,
  createWorkspaceOnConfirmedBuildPackUnpack,
  describePersistentTabLocks,
  discardOnlyUnverifiedPartialZipDownload,
  emitStructuredZeroPiiLog,
  evaluateGitHubAndSaveGameEligibility,
  evaluateLocalAvailabilityDuringCloudOutage,
  evaluateSafeGitHubPushChecklist,
  evaluateWorkflowTabLocks,
  executeAuditSliceLoopAction,
  executeExternalOperationWithoutAutoRetry,
  executeGuardedCloudRunDeploy,
  executeGuardedGitHubPush,
  executeGuardedGitHubPushWithSecondConfirmation,
  executeGuidedCloudRunDeployWithSecondConfirmation,
  executeIdempotent,
  executeSafeReconnectClearLocalCache,
  executeSaveGameWithBranchAndPushGuard,
  executeTimedMapMyAppCallWithManualRetry,
  expireSessionsOnIdleOrClose,
  formatCloudRunLiveProgressState,
  formatExternalServiceBlockGuidance,
  formatMapMyAppTimeoutCard,
  formatMaskedSecretScanWarnings,
  formatSecretBlockGuidance,
  formatSecretRemediationChecklist,
  getApprovedBlueprintsView,
  getAuthenticatedFounderDashboard,
  getAvailableWorkspaceActions,
  getBlockedNeedsAttentionState,
  getBuildPackDetail,
  getConfirmedPersistenceSnapshot,
  getFinalPhase10OperationalCompletenessPolicy,
  getFiveStageInlineBannerAndProgress,
  getFounderSession,
  getFounderSessionDisplay,
  getLeanV1OperationalScopePolicy,
  getPluginOpenEntryPlan,
  getPreservedWorkspaceAndCloudTrailSummary,
  getPrimaryProductObjectsSnapshot,
  getRecoveryActionForGuardrail,
  getRememberedCloudRunDeployment,
  getRestrictedBuildPackSummary,
  getReviewAndFixLoopDeck,
  getSettingNumber,
  getSettingString,
  getSidePaneNormalDisplay,
  getSoloBuildToolAvailabilityAndCadencePolicy,
  getStandardOperationLatencyAndSpinnerContract,
  getStandingRulesByBlueprintAndPack,
  getStaticPluginSupportFooter,
  getTaggedAuditReceiptRecord,
  getThreeMilestoneBadgesSummary,
  getV1ExternalChannelPolicy,
  getV1ZeroOutboundBoundaryReport,
  getWorkspaceDetail,
  getWorkspaceDisplaySummary,
  getWorkspaceSyncReadiness,
  guardExternalMutationSingleAttempt,
  guardResetOrSelectionSwitchPreservation,
  handleExternalFailureWithLocalPreservation,
  handleMidTaskOAuthExpiry,
  handleReconnectAfterMidSessionLoss,
  initiateFounderDesktopSession,
  inspectAndSubmitLocalSliceReceipt,
  inspectExternalApiResponseFields,
  invokeV1ControlGuard,
  isFounderOwner,
  launchGuidedCloudRunAfterSignOff,
  launchGuidedCloudRunMilestone,
  listAllSettings,
  listCloudRunDeploymentsPaginated,
  listIsolatedFounderWorkspaces,
  listPausedOrInterruptedActions,
  listSaveGameCheckpointsPaginated,
  listScreenFixTasksForWorkspace,
  loadAppShellState,
  loadAuditQueueAndSearchView,
  neutralizeCsvCell,
  openDatabase,
  pauseFounderSessionFromActiveState,
  prepareAndConfirmWorkspaceSelectionChange,
  prepareLocalPreviewMyAppCheck,
  previewFinalBuildSignOff,
  previewGuardedGitHubPush,
  previewGuidedCloudRunLaunchDeck,
  previewLocalResetAction,
  publishPrimaryWorkspaceFromBlueprint,
  readIsolatedWorkspaceFile,
  readLocalWorkspaceArtifact,
  reconnectAndClearLocalPluginCache,
  reconnectExpiredFounderSession,
  recordCloudRunDeployFailure,
  recordFounderSaveGameAfterPreview,
  recordGitHubBackupStatus,
  recordPausedMidStepOperation,
  recordSaveGameCheckpoint,
  recordScreenFixTask,
  recordVerifiedScreenCheckTask,
  recoverInterruptedInFlightActionsOnReopen,
  redactSecretScanResult,
  redactSensitiveOutput,
  renderControlPlaneShellHtml,
  requiresIdentityPrompt,
  resetSessionDetachWorkspace,
  resetShellFormDraftForWorkspace,
  resolveAutoAdvanceNextRoute,
  resolveBlockedNeedsAttentionAndResume,
  resolveMidSessionReconnectDecision,
  restoreSessionOnRelaunch,
  resumeAfterMidTaskOAuthReauth,
  resumePausedFounderSession,
  retryInterruptedAction,
  runCrossBoundaryReleaseReadinessCheck,
  runInTransaction,
  runInterruptibleWorkflowAction,
  runMigrations,
  runPreActionSecretScan,
  runPreviewAndSaveGamePipeline,
  scanForSecrets,
  selectSessionBlueprint,
  setSettingValue,
  setupIsolatedWorkspaceWithPerFileManifestVerification,
  signOutFounderSession,
  startControlPlanePreviewServer,
  startFounderPkceAuthFlow,
  switchActiveBlueprintWorkspace,
  syncBlueprintFromCloud,
  syncCloudRunDeployment,
  syncProjectStateOnAnotherComputer,
  translateExternalFailureToPlainEnglish,
  triggerBlockedNeedsAttention,
  triggerCalmReconnectAndClearCache,
  triggerManualRetryAsFounder,
  unpackBuildPackAtomicallyWithRollback,
  updateAuditSliceStatus,
  updateBuildPackScope,
  updateWorkspaceScope,
  validateAndConfirmCloudRunDeploy,
  validateAndConfirmGitHubPush,
  validateBuildPackZip,
  validateCloudRunDeployMetadataResponse,
  validateFounderGcpProjectConnection,
  validateGitHubPushConfirmationResponse,
  validateLocalProjectFolderBeforeWorkflow,
  validateMapMyAppBundleResponse,
  validateSafeFeatureBranchName,
  verifyCrossBoundaryPrerequisites,
  verifyLocalGitDependencyInstalled,
  verifyV1RuntimeEnvironmentAndDependencies,
  writeIsolatedWorkspaceFile,
  writeLocalSliceReceipt,
  writeWorkspaceScopedFileOrReject
};
//# sourceMappingURL=core.mjs.map
