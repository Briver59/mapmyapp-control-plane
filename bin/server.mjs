import { execFile, execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { InMemoryTokenVault } from '../dist/core.mjs';
import { MapMyAppCloudClient } from './cloud-client.mjs';
import { createOsSessionVault } from './session-vault.mjs';
import {
  AutopilotBridgeController,
  createDedicatedAntigravityConversation,
  probeLocalPreviewUrl,
  sanitizeLocalPreviewUrl,
} from './autopilot-bridge.mjs';
import { cleanLaunchEnvValue, testLaunchServiceLive } from './launch-service-checks.mjs';
import { rollbackToSaveGame, runOnStarDoctorCheck } from './onstar-doctor.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, '..');
const APP_HTML_PATH =
  process.env.MAPMYAPP_CONTROL_PLANE_HTML || path.join(PLUGIN_ROOT, 'dist', 'app.html');
const APP_URI = 'ui://mapmyapp-control-plane/app.html';
const PROTOCOL_VERSION = '2025-03-26';
const MAPMYAPP_URL = process.env.MAPMYAPP_CLOUD_URL || 'https://beta.mapmyapp.ai';

function parseDataDirArg() {
  const flag = process.argv.find((arg) => arg.startsWith('--data_dir='));
  if (flag) {
    const val = flag.slice('--data_dir='.length).trim();
    if (val) return path.resolve(val);
  }
  return path.join(os.homedir(), '.gemini', 'config', 'plugin-data', 'mapmyapp-control-plane');
}

const DATA_DIR = parseDataDirArg();
fs.mkdirSync(DATA_DIR, { recursive: true });
const STATE_JSON_PATH = path.join(DATA_DIR, 'studio-state.json');

const tokenVault = new InMemoryTokenVault();
const sessionVault = createOsSessionVault({ dataDir: DATA_DIR, baseUrl: MAPMYAPP_URL });
const cloudClient = new MapMyAppCloudClient(MAPMYAPP_URL, {
  onSessionUpdated: (session) => {
    void sessionVault.save(session).catch(() => false);
  },
  onSessionExpired: () => {
    handleCloudSessionExpired();
  },
});
let cachedCloudProjects = [];
let cachedCloudAuditByProject = new Map();
let cachedFolderScanByPath = new Map();
let cachedGitByPath = new Map();
let cachedDownloadsScan = { atMs: 0, items: [] };
let lastLoginError = null;
let lastCloudMcpVerifiedAt = null;
let autoWiredCloudMcpOnce = false;
let cloudMcpConnectInFlight = null;

const CLOUD_MCP_BEARER_RE = /^bearer\s+mma_(?:oauth|pat)_[A-Za-z0-9_-]{20,240}$/iu;

function getAntigravityMcpConfigPath() {
  return path.join(os.homedir(), '.gemini', 'config', 'mcp_config.json');
}

function inspectCloudMcpConfigStatus() {
  const configPath = getAntigravityMcpConfigPath();
  const expectedUrl = `${MAPMYAPP_URL}/api/mcp`;
  try {
    if (!fs.existsSync(configPath)) {
      return {
        configured: false,
        endpointUrl: expectedUrl,
        configPath,
        hasValidTokenFormat: false,
        lastVerifiedAt: lastCloudMcpVerifiedAt,
      };
    }
    const raw = fs.readFileSync(configPath, 'utf8');
    const parsed = JSON.parse(raw);
    const entry = parsed?.mcpServers?.['mapmyapp-cloud'];
    const url = typeof entry?.serverUrl === 'string' ? entry.serverUrl.trim() : typeof entry?.url === 'string' ? entry.url.trim() : '';
    const auth =
      typeof entry?.headers?.Authorization === 'string'
        ? entry.headers.Authorization.trim()
        : typeof entry?.headers?.authorization === 'string'
          ? entry.headers.authorization.trim()
          : '';
    const hasValidTokenFormat = CLOUD_MCP_BEARER_RE.test(auth);
    const configured = url === expectedUrl && typeof entry?.serverUrl === 'string' && hasValidTokenFormat;
    return {
      configured,
      endpointUrl: expectedUrl,
      configPath,
      hasValidTokenFormat,
      lastVerifiedAt: lastCloudMcpVerifiedAt,
    };
  } catch {
    return {
      configured: false,
      endpointUrl: expectedUrl,
      configPath,
      hasValidTokenFormat: false,
      lastVerifiedAt: lastCloudMcpVerifiedAt,
    };
  }
}

async function connectCloudMcpOneClick({ forceNew = false } = {}) {
  if (!cloudClient.isSignedIn()) {
    throw new Error('Sign in to MapMyApp first before connecting Cloud MCP.');
  }
  if (!forceNew && inspectCloudMcpConfigStatus().configured) {
    return {
      connected: true,
      alreadyConfigured: true,
      endpointUrl: `${MAPMYAPP_URL}/api/mcp`,
      message: 'Cloud MCP is already connected ✓ — zero setup needed!',
    };
  }
  if (cloudMcpConnectInFlight) {
    return await cloudMcpConnectInFlight;
  }
  cloudMcpConnectInFlight = (async () => {
    const label = `Antigravity Desktop (${os.hostname().slice(0, 24)})`;
    const created = await cloudClient.createPersonalMcpToken(label, 'antigravity');
    const endpointUrl =
      typeof created.mcp_endpoint_url === 'string' && created.mcp_endpoint_url.trim()
        ? created.mcp_endpoint_url.trim()
        : `${MAPMYAPP_URL}/api/mcp`;
    const authHeader = `Bearer ${created.access_token}`;

    // Verify the brand-new token live against /api/mcp before writing mcp_config.json!
    const probe = await fetch(endpointUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        authorization: authHeader,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: {},
          clientInfo: { name: 'mapmyapp-control-plane-setup', version: '1.0.0' },
        },
      }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!probe.ok) {
      throw new Error(
        `MapMyApp created the token, but the live MCP verification check returned HTTP ${probe.status}. Please try again.`,
      );
    }

    // Safely merge into ~/.gemini/config/mcp_config.json without disturbing any other MCP servers!
    const configPath = getAntigravityMcpConfigPath();
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    let doc = { mcpServers: {} };
    if (fs.existsSync(configPath)) {
      try {
        const existing = JSON.parse(fs.readFileSync(configPath, 'utf8'));
        if (existing && typeof existing === 'object' && !Array.isArray(existing)) {
          doc = existing;
        }
      } catch {
        // Back up unreadable JSON before writing a clean config
        const backupPath = `${configPath}.bak-${Date.now()}`;
        try {
          fs.copyFileSync(configPath, backupPath);
        } catch {
          // Non-fatal
        }
        doc = { mcpServers: {} };
      }
    }
    if (!doc.mcpServers || typeof doc.mcpServers !== 'object' || Array.isArray(doc.mcpServers)) {
      doc.mcpServers = {};
    }
    doc.mcpServers['mapmyapp-cloud'] = {
      serverUrl: endpointUrl,
      headers: {
        Authorization: authHeader,
      },
    };
    const tmpPath = `${configPath}.tmp-${process.pid}-${Date.now()}`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(doc, null, 2)}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    fs.renameSync(tmpPath, configPath);
    lastCloudMcpVerifiedAt = new Date().toISOString();

    return {
      connected: true,
      alreadyConfigured: false,
      endpointUrl,
      clientName: created.client_name || label,
      expiresInDays: created.expires_in_days || 90,
      message:
        'Cloud MCP connected and verified ✓! Click Restart on "mapmyapp-cloud" in Antigravity Plugins (or open a new chat) — zero JSON editing needed.',
    };
  })();
  try {
    return await cloudMcpConnectInFlight;
  } finally {
    cloudMcpConnectInFlight = null;
  }
}
// Strictly RAM-only per-project launch keys vault (never written to disk, SQLite, Git, or MapMyApp cloud!)
const launchEnvVaultByProject = new Map();
const launchServiceChecksByProject = new Map();

function getLinkedWorkspacePathForProject(projectId) {
  if (!projectId) return null;
  try {
    const persisted = loadPersistedState();
    const match = persisted.workspaces.find((w) => w && w.cloudProjectId === projectId);
    if (match?.isolatedFolderPath && fs.existsSync(match.isolatedFolderPath)) {
      return match.isolatedFolderPath;
    }
  } catch {
    // Non-fatal
  }
  return null;
}

async function downloadFixAttachmentsForActiveSlice(projectId, auditView, activeSlice) {
  const downloadedFixAssets = [];
  if (
    !activeSlice?.is_fix_slice ||
    !activeSlice?.fix_request_id ||
    !Array.isArray(auditView?.fix_requests) ||
    typeof cloudClient.downloadFixAttachmentBytes !== 'function'
  ) {
    return downloadedFixAssets;
  }
  const linkedFix = auditView.fix_requests.find(
    (f) => f && f.fix_request_id === activeSlice.fix_request_id,
  );
  const workspaceDir =
    autopilotBridge.getState().activeWorkspacePath || getLinkedWorkspacePathForProject(projectId);
  if (!linkedFix || !Array.isArray(linkedFix.attachments) || !workspaceDir) {
    return downloadedFixAssets;
  }
  const workspaceRoot = path.resolve(workspaceDir);
  for (const att of linkedFix.attachments) {
    const rel =
      typeof att?.workspace_relative_path === 'string'
        ? att.workspace_relative_path.replace(/\\/g, '/')
        : '';
    if (!rel.startsWith('public/uploads/mapmyapp/') || rel.includes('..')) continue;
    const destAbs = path.resolve(workspaceRoot, rel);
    if (!destAbs.startsWith(workspaceRoot + path.sep)) continue;
    try {
      if (!fs.existsSync(destAbs)) {
        const bytes = await cloudClient.downloadFixAttachmentBytes(
          projectId,
          linkedFix.fix_request_id,
          att.attachment_id,
        );
        if (bytes && bytes.length > 0) {
          fs.mkdirSync(path.dirname(destAbs), { recursive: true });
          fs.writeFileSync(destAbs, bytes);
        }
      }
      if (fs.existsSync(destAbs)) {
        downloadedFixAssets.push(rel);
      }
    } catch {
      // Non-fatal; report what succeeded
    }
  }
  return downloadedFixAssets;
}

function handleCloudSessionExpired() {
  autopilotBridge.stop();
  cachedCloudProjects = [];
  cachedCloudAuditByProject.clear();
  if (ramSession.sessionId) {
    try {
      tokenVault.clearSession(ramSession.sessionId);
    } catch {
      // Ignore already cleared session
    }
  }
  ramSession = {
    authenticated: false,
    sessionMode: 'SIGNED_OUT',
    sessionId: null,
    founderName: null,
    emailMasked: null,
  };
  lastLoginError =
    'Your MapMyApp sign-in expired. Click Reconnect to MapMyApp below — your local app files are 100% safe.';
  void sessionVault.clear().catch(() => false);
}

function getProjectLaunchEnvVars(projectId) {
  const key = String(projectId || 'default').trim() || 'default';
  return { ...(launchEnvVaultByProject.get(key) || {}) };
}

function setProjectLaunchEnvVar(projectId, envKey, rawVal) {
  const pid = String(projectId || 'default').trim() || 'default';
  const key = String(envKey || '').trim().toUpperCase();
  const val = cleanLaunchEnvValue(key, rawVal);
  if (!/^[A-Z][A-Z0-9_]{1,48}$/.test(key) || !val) return;
  const existing = launchEnvVaultByProject.get(pid) || {};
  existing[key] = val;
  launchEnvVaultByProject.set(pid, existing);
}

function getProjectServiceChecks(projectId) {
  const key = String(projectId || 'default').trim() || 'default';
  return { ...(launchServiceChecksByProject.get(key) || {}) };
}

function setProjectServiceCheck(projectId, serviceId, check) {
  const pid = String(projectId || 'default').trim() || 'default';
  if (!serviceId || !check) return;
  const existing = launchServiceChecksByProject.get(pid) || {};
  existing[serviceId] = check;
  launchServiceChecksByProject.set(pid, existing);
}

function mapEnvKeyToServiceId(envKey) {
  switch (envKey) {
    case 'DATABASE_URL':
      return 'persistent_database';
    case 'STORAGE_BUCKET':
      return 'file_storage';
    case 'GEMINI_API_KEY':
      return 'ai_services';
    case 'STRIPE_SECRET_KEY':
    case 'STRIPE_PUBLISHABLE_KEY':
      return 'payments_billing';
    case 'RESEND_API_KEY':
    case 'FROM_EMAIL':
      return 'outbound_email';
    case 'TWILIO_ACCOUNT_SID':
    case 'TWILIO_AUTH_TOKEN':
    case 'TWILIO_FROM_NUMBER':
      return 'outbound_sms';
    default:
      return null;
  }
}

function getProjectLaunchEnvKeyNames(projectId) {
  return Object.keys(getProjectLaunchEnvVars(projectId)).sort();
}

function findExistingBuiltProjectFolder(projectName) {
  const rawName = String(projectName || '').trim();
  if (!rawName) return null;
  const slug = rawName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 42);
  const compact = rawName.replace(/[^A-Za-z0-9_-]+/g, '');
  const home = os.homedir();
  const docRoots = [
    path.join(home, 'Documents'),
    path.join(home, 'OneDrive', 'Documents'),
  ];
  const candidates = [];
  for (const docsDir of docRoots) {
    if (compact) candidates.push(path.join(docsDir, compact));
    candidates.push(path.join(docsDir, rawName));
    if (slug) candidates.push(path.join(docsDir, 'MapMyApp_Apps', slug));
  }

  for (const dir of candidates) {
    try {
      if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) continue;
      if (
        fs.existsSync(path.join(dir, 'package.json')) ||
        fs.existsSync(path.join(dir, 'Dockerfile'))
      ) {
        return dir;
      }
    } catch {
      // Ignore inaccessible candidate folder
    }
  }
  return null;
}

async function prepareCloudProjectWorkspace({
  projectId,
  projectName,
  packetId,
  packetProjectId,
  ensureAuditSession = true,
}) {
  const persisted = loadPersistedState();
  let existing = persisted.workspaces.find((w) => w.cloudProjectId === projectId);
  let resolvedPacketId = String(packetId || existing?.packetId || '').trim();
  let downloadProjectId = String(packetProjectId || projectId).trim();

  if (!existing || !fs.existsSync(existing.isolatedFolderPath)) {
    if (!resolvedPacketId) {
      const projects = await cloudClient.listProjects();
      cachedCloudProjects = projects;
      const found = projects.find((p) => p.projectId === projectId);
      if (found?.latestPacketId) resolvedPacketId = found.latestPacketId;
      if (found?.packetProjectId) downloadProjectId = found.packetProjectId;
    }

    // If the founder already built this app locally via Live Cloud MCP (e.g., ~/Documents/MyApp),
    // link that real built folder directly instead of overwriting or unpacking an empty Build Pack ZIP!
    const localBuiltFolder = findExistingBuiltProjectFolder(projectName);
    if (localBuiltFolder) {
      const normPath = path.resolve(localBuiltFolder).toLowerCase();
      const byPath = persisted.workspaces.find(
        (w) => w.isolatedFolderPath && path.resolve(w.isolatedFolderPath).toLowerCase() === normPath,
      );
      if (existing) {
        existing.isolatedFolderPath = localBuiltFolder;
        if (resolvedPacketId) existing.packetId = resolvedPacketId;
        existing.projectName = projectName;
      } else if (byPath) {
        byPath.cloudProjectId = projectId;
        byPath.projectName = projectName;
        byPath.linkedBlueprintTitle = projectName;
        if (resolvedPacketId) byPath.packetId = resolvedPacketId;
        existing = byPath;
      } else {
        const wsId = `ws-${crypto.randomUUID().slice(0, 8)}`;
        existing = {
          workspaceId: wsId,
          cloudProjectId: projectId,
          projectName,
          linkedBlueprintTitle: projectName,
          isolatedFolderPath: localBuiltFolder,
          packetId: resolvedPacketId || `DOC-PKT-${projectId.replaceAll('-', '').slice(0, 16).toUpperCase()}`,
        };
        persisted.workspaces.push(existing);
      }
    } else {
      if (!resolvedPacketId) {
        throw new Error(
          'This project does not have an approved Build Pack yet. Finish approving your Blueprint on mapmyapp.ai first.',
        );
      }
      const downloaded = await cloudClient.downloadAntigravityBuildPack(downloadProjectId, resolvedPacketId);
      const tmpZip = path.join(os.tmpdir(), `mma-pack-${crypto.randomUUID()}.zip`);
      try {
        fs.writeFileSync(tmpZip, downloaded.buffer);
        const { finalFolder } = await safelyImportBuildPackZip(tmpZip, projectName);
        if (existing) {
          existing.isolatedFolderPath = finalFolder;
          existing.packetId = resolvedPacketId;
          existing.projectName = projectName;
        } else {
          const wsId = `ws-${crypto.randomUUID().slice(0, 8)}`;
          existing = {
            workspaceId: wsId,
            cloudProjectId: projectId,
            projectName,
            linkedBlueprintTitle: projectName,
            isolatedFolderPath: finalFolder,
            packetId: resolvedPacketId,
          };
          persisted.workspaces.push(existing);
        }
      } finally {
        try {
          fs.rmSync(tmpZip, { force: true });
        } catch {
          // Ignore temp cleanup
        }
      }
    }
  }

  persisted.activeWorkspaceId = existing.workspaceId;
  savePersistedState(persisted);
  autopilotBridge.switchActiveWorkspace({
    projectId,
    projectName: existing.projectName || projectName,
    workspacePath: existing.isolatedFolderPath,
  });

  let auditView = null;
  if (ensureAuditSession) {
    auditView = await cloudClient.getAuditBuildView(projectId);
    if (!auditView || !auditView.session) {
      auditView = await cloudClient.startAuditBuild(projectId);
    }
    cachedCloudAuditByProject.set(projectId, summarizeCloudAudit(auditView));
  }
  return {
    workspace: existing,
    workspacePath: existing.isolatedFolderPath,
    packetId: resolvedPacketId,
    auditView,
  };
}

async function readLocalClipboardText() {
  const clipRes =
    process.platform === 'win32'
      ? await execFileAsync('powershell.exe', ['-NoProfile', '-Command', 'Get-Clipboard -Raw'], 5_000)
      : process.platform === 'darwin'
        ? await execFileAsync('pbpaste', [], 5_000)
        : await execFileAsync('xclip', ['-o', '-selection', 'clipboard'], 5_000);
  return clipRes.ok ? String(clipRes.out || '') : '';
}

const autopilotBridge = new AutopilotBridgeController({
  cloudClient,
  isSignedIn: () => cloudClient.isSignedIn(),
  prepareProjectWorkspace: prepareCloudProjectWorkspace,
  launchConversation: createDedicatedAntigravityConversation,
  lockFilePath: path.join(DATA_DIR, 'active-build-locks.json'),
  getLaunchEnvVars: (projectId) => getProjectLaunchEnvVars(projectId),
  setLaunchEnvVar: (projectId, k, v) => setProjectLaunchEnvVar(projectId, k, v),
  getServiceChecks: (projectId) => getProjectServiceChecks(projectId),
  setServiceCheck: (projectId, sid, check) => setProjectServiceCheck(projectId, sid, check),
  readClipboardText: readLocalClipboardText,
  startLocalPreview: (folderPath) => startWorkspacePreview(folderPath),
  onCloudStatusSaved: (projectId, workspacePath, cloudStatus) => {
    try {
      if (!cloudStatus?.live_url) return;
      const persisted = loadPersistedState();
      const ws =
        persisted.workspaces.find((w) => w.cloudProjectId === projectId) ||
        persisted.workspaces.find(
          (w) =>
            workspacePath &&
            w.isolatedFolderPath &&
            path.resolve(w.isolatedFolderPath).toLowerCase() === path.resolve(workspacePath).toLowerCase(),
        );
      if (!ws) return;
      persisted.cloudRunByWs[ws.workspaceId] = {
        gcpProjectId: cloudStatus.gcp_project_id || null,
        region: cloudStatus.gcp_region || 'us-east1',
        serviceName: cloudStatus.service_name || null,
        liveUrl: cloudStatus.live_url,
        lastDeployedAt: cloudStatus.last_deployed_at || new Date().toISOString(),
      };
      savePersistedState(persisted);
    } catch {
      // Non-fatal persistence
    }
  },
  getRequireStorageApi: (projectId) => {
    const audit = projectId ? cachedCloudAuditByProject.get(projectId) : null;
    const svcs = audit?.launchRequirements?.services;
    return Array.isArray(svcs) && svcs.some((s) => s?.id === 'file_storage');
  },
});

function restorePersistedWorkspaceToBridge() {
  try {
    const persisted = loadPersistedState();
    const active =
      getActiveWorkspaceRecord(persisted) ||
      persisted.workspaces.find((w) => w && w.isolatedFolderPath && fs.existsSync(w.isolatedFolderPath)) ||
      null;
    if (active && active.isolatedFolderPath && fs.existsSync(active.isolatedFolderPath)) {
      autopilotBridge.hydrateActiveWorkspace({
        projectId: active.cloudProjectId || null,
        projectName: active.projectName || null,
        workspacePath: active.isolatedFolderPath,
      });
    }
  } catch {
    // Non-fatal on cold start
  }
}

function classifyNextAutopilotAction(auditView, pausedByOwner) {
  if (pausedByOwner) return 'PAUSED';
  const session = auditView?.session;
  if (!session) return 'AWAITING_START';
  switch (session.status) {
    case 'COMPLETED':
      return 'COMPLETED';
    case 'READY_FOR_FINAL_SIGN_OFF':
      return 'READY_FOR_SIGN_OFF';
    case 'PAUSED':
      return 'PAUSED';
    case 'AWAITING_GAP_SUBMISSION':
      return 'WAIT_FOR_SLICE_001_APPROVAL';
    case 'AWAITING_SLICE_OWNER_APPROVAL':
      return 'WAIT_FOR_OWNER_SLICE_APPROVAL';
    case 'AWAITING_UI_TAP_CHECK':
      return 'WAIT_FOR_SCREEN_CHECK';
    case 'HUMAN_TAKEOVER_REQUIRED':
      return 'WAIT_FOR_3_OF_3_APPROVAL';
    case 'AWAITING_CORRECTIVE_RECEIPT':
      return 'CORRECTIVE_FIX';
    default:
      return 'NEXT_SLICE';
  }
}

function ensureIsolatedRescueGitBranch(projectId, auditView) {
  const packetId = String(auditView?.session?.packet_id || '');
  const status = auditView?.session?.status || '';
  if (!packetId.startsWith('RESCUE-') || status !== 'AWAITING_SLICE_RECEIPT') {
    return null;
  }
  const workspacePath = getLinkedWorkspacePathForProject(projectId);
  if (!workspacePath || !fs.existsSync(workspacePath)) {
    return null;
  }
  try {
    const inside = execFileSync('git', ['rev-parse', '--is-inside-work-tree'], {
      cwd: workspacePath,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 4_000,
    }).trim();
    if (inside !== 'true') return null;

    const currentBranch = execFileSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], {
      cwd: workspacePath,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 4_000,
    }).trim();

    const safeSlug = packetId
      .replace(/^RESCUE-/iu, '')
      .toLowerCase()
      .replaceAll(/[^a-z0-9._-]+/gu, '-')
      .replace(/^-+|-+$/gu, '')
      .slice(0, 48);
    const targetBranch = `rescue/${safeSlug || 'session'}`;
    if (currentBranch === targetBranch) {
      return { branch: currentBranch, isolated: true, switched: false };
    }
    if (currentBranch.startsWith('rescue/')) {
      return { branch: currentBranch, isolated: true, switched: false };
    }
    execFileSync('git', ['checkout', '-B', targetBranch], {
      cwd: workspacePath,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 6_000,
    });
    return { branch: targetBranch, isolated: true, switched: true };
  } catch {
    return null;
  }
}

function maskEmail(email) {
  const s = String(email || '').trim();
  const at = s.indexOf('@');
  if (at <= 1) return s || 'MapMyApp Account';
  return `${s.slice(0, 2)}***${s.slice(at)}`;
}

function summarizeCloudAudit(audit) {
  if (!audit || !audit.session) return null;
  const s = audit.session;
  const activePrompt = audit.active_prompt || null;
  const latestHistory =
    audit.latest_evaluation ||
    (Array.isArray(audit.history) && audit.history.length > 0 ? audit.history[0] : null);
  const slices = Array.isArray(audit.slices) ? audit.slices : [];
  const activeSlice =
    slices.find((sl) => sl.slice_index === s.current_slice_index) ||
    slices.find((sl) => sl.status !== 'SEALED') ||
    null;

  return {
    projectId: s.project_id,
    projectName: s.project_name,
    packetId: s.packet_id,
    status: s.status,
    currentSliceIndex: s.current_slice_index,
    totalSlices: s.total_slices,
    sealedCount: s.sealed_slice_count,
    activeSliceCode: activeSlice ? activeSlice.slice_id : null,
    activeSliceTitle: activeSlice ? activeSlice.title : null,
    activePromptTitle: activePrompt ? activePrompt.title : null,
    activePromptSubtitle: activePrompt ? activePrompt.subtitle : null,
    activePromptKind: activePrompt ? activePrompt.kind : null,
    activePromptBody: activePrompt ? activePrompt.body : null,
    pendingTapCheck: audit.pending_ui_tap_check || null,
    pendingDecisions: Array.isArray(audit.pending_owner_decisions)
      ? audit.pending_owner_decisions
      : [],
    latestVerdict: latestHistory ? latestHistory.verdict : null,
    latestSummary: latestHistory ? latestHistory.plain_english_summary : null,
    launchRequirements: audit.launch_requirements || null,
    slices: slices.map((sl) => ({
      sliceCode: sl.slice_id,
      sliceOrder: sl.slice_index,
      title: sl.title,
      status: sl.status === 'SEALED' ? 'PASSED' : sl.status,
    })),
  };
}

const PROTECTED_BRANCHES = new Set([
  'main',
  'master',
  'dev',
  'dev-clean',
  'codex/governed-brp-packet-engine-backup',
]);

const PRIVATE_PATH_PATTERNS = [
  /^\.local\//i,
  /^\.tmp\//i,
  /^\.codex_work\//i,
  /^\.pnpm-store\//i,
  /^outputs\//i,
  /(?:^|\/)\.env(?:\..+)?$/i,
];

const SECRET_LINE_PATTERNS = [
  { label: 'AWS access key', pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  {
    label: 'Private key block',
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/,
  },
  { label: 'GitHub token', pattern: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b/ },
  { label: 'Slack token', pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ },
  { label: 'API key', pattern: /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,})\b/ },
  { label: 'Google API key', pattern: /\bAIza[0-9A-Za-z_-]{35}\b/ },
];

// Memory-only founder session (zero tokens written to disk!)
let ramSession = {
  authenticated: false,
  sessionMode: 'SIGNED_OUT',
  sessionId: null,
  founderName: null,
  emailMasked: null,
};

let runningPreview = {
  proc: null,
  url: null,
  commandLabel: null,
  workspacePath: null,
};

let cachedGcloud = null;

function loadPersistedState() {
  try {
    if (!fs.existsSync(STATE_JSON_PATH)) {
      return {
        activeWorkspaceId: null,
        workspaces: [],
        finalSignOffByWs: {},
        pushedByWs: {},
        cloudRunByWs: {},
      };
    }
    const parsed = JSON.parse(fs.readFileSync(STATE_JSON_PATH, 'utf8'));
    return {
      activeWorkspaceId: parsed.activeWorkspaceId ?? null,
      workspaces: Array.isArray(parsed.workspaces) ? parsed.workspaces : [],
      finalSignOffByWs:
        parsed.finalSignOffByWs && typeof parsed.finalSignOffByWs === 'object'
          ? parsed.finalSignOffByWs
          : {},
      pushedByWs:
        parsed.pushedByWs && typeof parsed.pushedByWs === 'object' ? parsed.pushedByWs : {},
      cloudRunByWs:
        parsed.cloudRunByWs && typeof parsed.cloudRunByWs === 'object' ? parsed.cloudRunByWs : {},
    };
  } catch {
    return {
      activeWorkspaceId: null,
      workspaces: [],
      finalSignOffByWs: {},
      pushedByWs: {},
      cloudRunByWs: {},
    };
  }
}

function savePersistedState(state) {
  fs.writeFileSync(STATE_JSON_PATH, `${JSON.stringify(state, null, 2)}\n`, 'utf8');
}

function scrubText(text) {
  return String(text || '')
    .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, '[REDACTED_KEY]')
    .replace(/\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b/g, '[REDACTED_TOKEN]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]')
    .trim();
}

function tryGit(cwd, args) {
  try {
    const out = execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
      maxBuffer: 8 * 1024 * 1024,
    }).trimEnd();
    return { ok: true, out, err: '' };
  } catch (err) {
    const stderr = err && typeof err === 'object' && 'stderr' in err ? String(err.stderr || '') : '';
    const stdout = err && typeof err === 'object' && 'stdout' in err ? String(err.stdout || '') : '';
    return { ok: false, out: stdout.trimEnd(), err: scrubText(stderr || String(err)) };
  }
}

function execFileAsync(bin, args, timeoutMs = 8000) {
  return new Promise((resolve) => {
    try {
      const isWinBatch = process.platform === 'win32' && /\.(?:cmd|bat)$/i.test(bin);
      const actualBin = isWinBatch ? 'cmd.exe' : bin;
      const actualArgs = isWinBatch ? ['/d', '/c', bin, ...args] : args;
      execFile(
        actualBin,
        actualArgs,
        {
          encoding: 'utf8',
          timeout: timeoutMs,
          windowsHide: true,
          maxBuffer: 2 * 1024 * 1024,
        },
        (err, stdout, stderr) => {
          if (err) {
            resolve({
              ok: false,
              out: String(stdout || '').trim(),
              err: scrubText(stderr || err.message || ''),
            });
            return;
          }
          resolve({ ok: true, out: String(stdout || '').trim(), err: scrubText(stderr || '') });
        },
      );
    } catch (syncErr) {
      resolve({
        ok: false,
        out: '',
        err: scrubText(syncErr instanceof Error ? syncErr.message : String(syncErr)),
      });
    }
  });
}

function scanBuildPackFolder(folderPath) {
  const abs = path.resolve(folderPath);
  const slicesDir = path.join(abs, '.agents', 'skills', 'mapmyapp-build', 'references', 'slices');
  const receiptsDir = path.join(abs, 'docs', 'mapmyapp-packet', 'receipts');
  const contractPath = path.join(abs, 'docs', 'mapmyapp-packet', 'SLICE_000_APPROVED_CONTRACT.md');

  let packetId = null;
  if (fs.existsSync(contractPath)) {
    const contractText = fs.readFileSync(contractPath, 'utf8');
    const m = /(?:PGA|DOC)-PKT-[A-Z0-9]+/.exec(contractText);
    if (m) packetId = m[0];
  }

  const slices = [];
  if (fs.existsSync(slicesDir)) {
    const files = fs
      .readdirSync(slicesDir)
      .filter((f) => /^slice-\d+\.md$/i.test(f))
      .sort();
    for (const file of files) {
      const full = path.join(slicesDir, file);
      const numMatch = /slice-(\d+)\.md/i.exec(file);
      const order = numMatch ? Number(numMatch[1]) : slices.length + 1;
      const code = `SLICE-${String(order).padStart(3, '0')}`;
      const firstLine = fs.readFileSync(full, 'utf8').split(/\r?\n/, 1)[0] || '';
      const title = firstLine.replace(/^#\s*SLICE-\d+\s*[—-]\s*/i, '').replace(/^#\s*/, '').trim() || code;
      const receiptFile = path.join(receiptsDir, `slice-${String(order).padStart(3, '0')}-receipt.md`);
      const hasReceipt = fs.existsSync(receiptFile);
      slices.push({
        sliceCode: code,
        sliceOrder: order,
        title,
        status: hasReceipt ? 'PASSED' : 'QUEUED',
        hasReceipt,
        receiptPath: hasReceipt ? receiptFile : null,
        sliceFilePath: full,
      });
    }
  }

  // Fallback for Import PRD / Docs Build Pack layout (manifest.json + slices/SLICE-NNN.md)
  const docManifestPath = path.join(abs, 'manifest.json');
  if (!packetId && fs.existsSync(docManifestPath)) {
    try {
      const manifest = JSON.parse(fs.readFileSync(docManifestPath, 'utf8'));
      if (manifest?.schema_version === 'doc-to-blueprint-pack-v1' && typeof manifest.project_id === 'string') {
        const cleanId = manifest.project_id.replaceAll('-', '').slice(0, 16).toUpperCase();
        packetId = `DOC-PKT-${cleanId}`;
      }
    } catch {
      // Ignore malformed manifest
    }
  }
  const docSlicesDir = path.join(abs, 'slices');
  if (slices.length === 0 && fs.existsSync(docSlicesDir)) {
    const docFiles = fs
      .readdirSync(docSlicesDir)
      .filter((f) => /^SLICE-\d+\.md$/i.test(f))
      .sort();
    for (const file of docFiles) {
      const full = path.join(docSlicesDir, file);
      const numMatch = /SLICE-(\d+)\.md/i.exec(file);
      const order = numMatch ? Number(numMatch[1]) : slices.length + 1;
      if (order === 0) continue;
      const code = `SLICE-${String(order).padStart(3, '0')}`;
      const firstLine = fs.readFileSync(full, 'utf8').split(/\r?\n/, 1)[0] || '';
      const title = firstLine.replace(/^#\s*SLICE-\d+\s*[—:-]\s*/i, '').replace(/^#\s*/, '').trim() || code;
      const receiptFile = path.join(receiptsDir, `slice-${String(order).padStart(3, '0')}-receipt.md`);
      const hasReceipt = fs.existsSync(receiptFile);
      slices.push({
        sliceCode: code,
        sliceOrder: order,
        title,
        status: hasReceipt ? 'PASSED' : 'QUEUED',
        hasReceipt,
        receiptPath: hasReceipt ? receiptFile : null,
        sliceFilePath: full,
      });
    }
  }

  return { packetId, slices };
}

function scanGitAndSecrets(folderPath) {
  const empty = {
    isGitRepo: false,
    branch: null,
    protectedBranch: false,
    dirtyCount: 0,
    dirtyFiles: [],
    unpushedCount: 0,
    remoteName: null,
    secretScanPassed: true,
    secretIssues: [],
  };
  if (!folderPath || !fs.existsSync(folderPath)) return empty;

  const inside = tryGit(folderPath, ['rev-parse', '--is-inside-work-tree']);
  if (!inside.ok || inside.out.trim() !== 'true') return empty;

  const branchRes = tryGit(folderPath, ['rev-parse', '--abbrev-ref', 'HEAD']);
  const branch = branchRes.ok ? branchRes.out.trim() : null;
  const protectedBranch = !branch || PROTECTED_BRANCHES.has(branch) || !branch.startsWith('feature/');

  const statusRes = tryGit(folderPath, ['status', '--porcelain']);
  const dirtyLines = statusRes.ok && statusRes.out ? statusRes.out.split(/\r?\n/).filter(Boolean) : [];
  const dirtyFiles = dirtyLines.map((line) => line.slice(3).trim());

  const remoteRes = tryGit(folderPath, ['remote']);
  const remoteName = remoteRes.ok && remoteRes.out ? remoteRes.out.split(/\r?\n/)[0].trim() : null;

  let unpushedCount = 0;
  if (remoteName && branch) {
    const revRes = tryGit(folderPath, ['rev-list', '--count', '@{u}..HEAD']);
    if (revRes.ok) {
      unpushedCount = Number(revRes.out.trim()) || 0;
    } else {
      const localCount = tryGit(folderPath, ['rev-list', '--count', 'HEAD']);
      unpushedCount = localCount.ok ? Number(localCount.out.trim()) || 0 : 0;
    }
  }

  // Scan dirty + tracked source files for private paths or secrets
  const secretIssues = [];
  const checkFiles = new Set(dirtyFiles);
  const trackedRes = tryGit(folderPath, ['ls-files']);
  if (trackedRes.ok && trackedRes.out) {
    for (const f of trackedRes.out.split(/\r?\n/)) {
      if (f && !f.startsWith('docs/mapmyapp-packet/')) checkFiles.add(f);
    }
  }

  for (const relPath of checkFiles) {
    const normalized = relPath.replaceAll('\\', '/');
    if (PRIVATE_PATH_PATTERNS.some((rx) => rx.test(normalized)) && !normalized.endsWith('.env.example')) {
      secretIssues.push(`Private file detected: ${normalized}`);
      continue;
    }
    const full = path.join(folderPath, relPath);
    if (!fs.existsSync(full)) continue;
    try {
      const stat = fs.statSync(full);
      if (!stat.isFile() || stat.size > 512 * 1024) continue;
      const content = fs.readFileSync(full, 'utf8');
      for (const rule of SECRET_LINE_PATTERNS) {
        if (rule.pattern.test(content)) {
          secretIssues.push(`${rule.label} found in ${normalized}`);
        }
      }
    } catch {
      // Ignore unreadable binary files
    }
  }

  return {
    isGitRepo: true,
    branch,
    protectedBranch,
    dirtyCount: dirtyFiles.length,
    dirtyFiles,
    unpushedCount,
    remoteName,
    secretScanPassed: secretIssues.length === 0,
    secretIssues: secretIssues.slice(0, 6),
  };
}

async function checkGcloudStatus(force = false) {
  if (cachedGcloud && !force) return cachedGcloud;
  const bin = process.platform === 'win32' ? 'gcloud.cmd' : 'gcloud';
  const ver = await execFileAsync(bin, ['--version'], 6000);
  if (!ver.ok) {
    cachedGcloud = {
      installed: false,
      signedIn: false,
      account: null,
      projectId: null,
      region: 'us-central1',
      summary:
        'Google Cloud is not connected on this computer yet. You can still build, save, and test your app — connect Google Cloud when you are ready to go live.',
    };
    return cachedGcloud;
  }

  const acct = await execFileAsync(bin, ['config', 'get-value', 'account', '--quiet'], 5000);
  const proj = await execFileAsync(bin, ['config', 'get-value', 'project', '--quiet'], 5000);
  const reg = await execFileAsync(bin, ['config', 'get-value', 'run/region', '--quiet'], 5000);

  const account = acct.ok && acct.out && acct.out !== '(unset)' ? acct.out.split(/\r?\n/)[0].trim() : null;
  const projectId = proj.ok && proj.out && proj.out !== '(unset)' ? proj.out.split(/\r?\n/)[0].trim() : null;
  const region = reg.ok && reg.out && reg.out !== '(unset)' ? reg.out.split(/\r?\n/)[0].trim() : 'us-central1';

  cachedGcloud = {
    installed: true,
    signedIn: Boolean(account),
    account,
    projectId,
    region,
    summary: account
      ? `Connected to Google Cloud as ${account}${projectId ? ` (${projectId})` : ' — enter your Google Cloud project name below'}.`
      : 'Google Cloud is ready on your computer, but you are not signed in yet. Sign in when you are ready to put your app live.',
  };
  return cachedGcloud;
}

function getDefaultFolderSuggestion() {
  const appsRoot = path.join(os.homedir(), 'Documents', 'MapMyApp_Apps');
  if (fs.existsSync(appsRoot)) return appsRoot;
  return path.join(os.homedir(), 'Documents');
}

function scanDownloadsForBuildPacks(force = false) {
  const now = Date.now();
  if (!force && now - cachedDownloadsScan.atMs < 60_000) {
    return cachedDownloadsScan.items;
  }
  const downloadsDir = path.join(os.homedir(), 'Downloads');
  if (!fs.existsSync(downloadsDir)) {
    cachedDownloadsScan = { atMs: now, items: [] };
    return [];
  }
  try {
    const entries = fs
      .readdirSync(downloadsDir, { withFileTypes: true })
      .filter((e) => e.isFile() && /\.zip$/i.test(e.name))
      .map((e) => {
        const fullPath = path.join(downloadsDir, e.name);
        const stat = fs.statSync(fullPath);
        const looksLikeMapMyApp = /mapmyapp|build[-_ ]?pack|packet|blueprint/i.test(e.name);
        const friendlyName = e.name
          .replace(/\.zip$/i, '')
          .replace(/[-_]+/g, ' ')
          .replace(/\s+/g, ' ')
          .trim();
        return {
          fileName: e.name,
          fullPath,
          friendlyName,
          looksLikeMapMyApp,
          mtimeMs: stat.mtimeMs,
          sizeBytes: stat.size,
        };
      })
      .filter((item) => item.sizeBytes > 0 && item.sizeBytes <= 52428800)
      .sort((a, b) => {
        if (a.looksLikeMapMyApp !== b.looksLikeMapMyApp) return a.looksLikeMapMyApp ? -1 : 1;
        return b.mtimeMs - a.mtimeMs;
      })
      .slice(0, 5);
    const items = entries.map(({ fileName, fullPath, friendlyName, looksLikeMapMyApp }) => ({
      fileName,
      fullPath,
      friendlyName,
      looksLikeMapMyApp,
    }));
    cachedDownloadsScan = { atMs: now, items };
    return items;
  } catch {
    return cachedDownloadsScan.items;
  }
}

async function openNativeZipPicker() {
  if (process.platform === 'darwin') {
    const res = await execFileAsync(
      'osascript',
      [
        '-e',
        'POSIX path of (choose file with prompt "Choose your MapMyApp Build Pack (.zip)" of type {"zip"})',
      ],
      120000,
    );
    return res.ok && res.out ? res.out.trim() : null;
  }
  if (process.platform !== 'win32') {
    throw new Error('Visual file picker is supported on Windows and macOS.');
  }
  const script = [
    'Add-Type -AssemblyName System.Windows.Forms',
    '$dlg = New-Object System.Windows.Forms.OpenFileDialog',
    "$dlg.Title = 'Choose your MapMyApp Build Pack (.zip)'",
    "$dlg.Filter = 'MapMyApp Build Pack (*.zip)|*.zip'",
    `$dlg.InitialDirectory = '${path.join(os.homedir(), 'Downloads').replaceAll("'", "''")}'`,
    '$dlg.TopMost = $true',
    'if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $dlg.FileName }',
  ].join('; ');
  const res = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-STA', '-Command', script],
    120000,
  );
  return res.ok && res.out ? res.out.trim() : null;
}

async function openNativeFolderPicker() {
  if (process.platform === 'darwin') {
    const res = await execFileAsync(
      'osascript',
      ['-e', 'POSIX path of (choose folder with prompt "Choose your existing app folder")'],
      120000,
    );
    return res.ok && res.out ? res.out.trim() : null;
  }
  if (process.platform !== 'win32') {
    throw new Error('Visual folder picker is supported on Windows and macOS.');
  }
  const script = [
    'Add-Type -AssemblyName System.Windows.Forms',
    '$dlg = New-Object System.Windows.Forms.FolderBrowserDialog',
    "$dlg.Description = 'Choose your existing app folder'",
    `$dlg.SelectedPath = '${path.join(os.homedir(), 'Documents').replaceAll("'", "''")}'`,
    'if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $dlg.SelectedPath }',
  ].join('; ');
  const res = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-STA', '-Command', script],
    120000,
  );
  return res.ok && res.out ? res.out.trim() : null;
}

async function safelyImportBuildPackZip(zipPath, customName) {
  const absZip = path.resolve(zipPath);
  if (!fs.existsSync(absZip) || !fs.statSync(absZip).isFile()) {
    throw new Error('Could not find that Build Pack file.');
  }
  const stat = fs.statSync(absZip);
  if (stat.size > 52428800) {
    throw new Error('That zip file is over the 50 MB safety limit. Please check that it is a MapMyApp Build Pack.');
  }

  const baseName = (customName || path.basename(absZip, path.extname(absZip))).trim();
  const slug =
    baseName
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 42) || 'mapmyapp-project';
  const appsRoot = path.join(os.homedir(), 'Documents', 'MapMyApp_Apps');
  fs.mkdirSync(appsRoot, { recursive: true });

  let destFolder = path.join(appsRoot, slug);
  if (fs.existsSync(destFolder) && fs.readdirSync(destFolder).length > 0) {
    destFolder = path.join(appsRoot, `${slug}-${Date.now().toString().slice(-4)}`);
  }
  fs.mkdirSync(destFolder, { recursive: true });

  // Cross-platform safe zip-slip checked extraction (Windows .NET ZipFile / macOS & Linux python3 zipfile)
  let extractRes;
  if (process.platform === 'win32') {
    const psScript = [
      'Add-Type -AssemblyName System.IO.Compression.FileSystem',
      `$zipPath = '${absZip.replaceAll("'", "''")}'`,
      `$destRoot = [System.IO.Path]::GetFullPath('${destFolder.replaceAll("'", "''")}')`,
      `$destRootWithSep = $destRoot.TrimEnd('\\', '/') + [System.IO.Path]::DirectorySeparatorChar`,
      '$archive = [System.IO.Compression.ZipFile]::OpenRead($zipPath)',
      'try {',
      '  foreach ($entry in $archive.Entries) {',
      '    if ($entry.FullName -match "(^|[\\\\/])\\.\\.([\\\\/]|$)" -or $entry.FullName.StartsWith("/") -or $entry.FullName.StartsWith("\\") -or $entry.FullName.Contains(":")) {',
      '      throw "Unsafe zip path blocked"',
      '    }',
      '    $target = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($destRoot, $entry.FullName))',
      '    if (-not $target.StartsWith($destRootWithSep, [System.StringComparison]::OrdinalIgnoreCase)) {',
      '      throw "Zip path escaped target folder"',
      '    }',
      '    if ($entry.FullName.EndsWith("/") -or $entry.FullName.EndsWith("\\")) {',
      '      [System.IO.Directory]::CreateDirectory($target) | Out-Null',
      '    } else {',
      '      $parent = [System.IO.Path]::GetDirectoryName($target)',
      '      if ($parent) { [System.IO.Directory]::CreateDirectory($parent) | Out-Null }',
      '      [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)',
      '    }',
      '  }',
      '} finally { $archive.Dispose() }',
    ].join('\n');

    extractRes = await execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-Command', psScript],
      30000,
    );
  } else {
    const pyScript = [
      'import os, stat, sys, zipfile',
      'zip_path, dest_root = sys.argv[1], os.path.realpath(sys.argv[2])',
      'dest_prefix = dest_root.rstrip(os.sep) + os.sep',
      'with zipfile.ZipFile(zip_path, "r") as zf:',
      '    for info in zf.infolist():',
      '        name = info.filename',
      '        if not name or name.startswith(("/", "\\\\")) or ":" in name or ".." in name.replace("\\\\", "/").split("/"):',
      '            raise RuntimeError("Unsafe zip path blocked")',
      '        if stat.S_ISLNK(info.external_attr >> 16):',
      '            raise RuntimeError("Symlink entry blocked")',
      '        target = os.path.realpath(os.path.join(dest_root, name))',
      '        if target != dest_root and not target.startswith(dest_prefix):',
      '            raise RuntimeError("Zip path escaped target folder")',
      '        if name.endswith("/") or name.endswith("\\\\"):',
      '            os.makedirs(target, exist_ok=True)',
      '        else:',
      '            os.makedirs(os.path.dirname(target), exist_ok=True)',
      '            with zf.open(info, "r") as src, open(target, "wb") as dst:',
      '                dst.write(src.read())',
    ].join('\n');

    extractRes = await execFileAsync('python3', ['-c', pyScript, absZip, destFolder], 30000);
  }

  if (!extractRes.ok) {
    fs.rmSync(destFolder, { recursive: true, force: true });
    throw new Error('Could not safely unpack that zip file. Please make sure it is a valid MapMyApp Build Pack.');
  }

  // If the zip wrapped everything inside a single top-level subfolder, point straight to it
  const topEntries = fs.readdirSync(destFolder, { withFileTypes: true });
  let finalFolder = destFolder;
  if (topEntries.length === 1 && topEntries[0].isDirectory()) {
    const inner = path.join(destFolder, topEntries[0].name);
    if (
      fs.existsSync(path.join(inner, '.agents')) ||
      fs.existsSync(path.join(inner, 'docs', 'mapmyapp-packet')) ||
      fs.existsSync(path.join(inner, 'manifest.json')) ||
      fs.existsSync(path.join(inner, 'slices'))
    ) {
      finalFolder = inner;
    }
  }

  // Initialize a safe local feature branch if not already a Git repo
  const gitCheck = tryGit(finalFolder, ['rev-parse', '--is-inside-work-tree']);
  if (!gitCheck.ok) {
    tryGit(finalFolder, ['init', '-b', `feature/${slug}`]);
    tryGit(finalFolder, ['config', 'core.autocrlf', 'false']);
  }

  return { finalFolder, friendlyName: baseName };
}

function scanBuildPackFolderCached(folderPath, force = false) {
  if (!folderPath || !fs.existsSync(folderPath)) return { packetId: null, slices: [] };
  const key = path.resolve(folderPath).toLowerCase();
  const cached = cachedFolderScanByPath.get(key);
  const now = Date.now();
  if (!force && cached && now - cached.atMs < 20_000) {
    return cached.data;
  }
  const data = scanBuildPackFolder(folderPath);
  cachedFolderScanByPath.set(key, { atMs: now, data });
  return data;
}

function scanGitAndSecretsCached(folderPath, force = false) {
  if (!folderPath || !fs.existsSync(folderPath)) return scanGitAndSecrets(null);
  const key = path.resolve(folderPath).toLowerCase();
  const cached = cachedGitByPath.get(key);
  const now = Date.now();
  if (!force && cached && now - cached.atMs < 45_000) {
    return cached.data;
  }
  const data = scanGitAndSecrets(folderPath);
  cachedGitByPath.set(key, { atMs: now, data });
  return data;
}

async function buildSnapshot(options = {}) {
  const lightPoll = Boolean(options.lightPoll);
  const forceRefresh = Boolean(options.refreshWorkspace);

  // Prevent "Ghost Connected" state if cloudClient cleared its session after a 401
  if (
    ramSession.authenticated &&
    ramSession.sessionMode === 'MAPMYAPP_CLOUD' &&
    !cloudClient.isSignedIn()
  ) {
    handleCloudSessionExpired();
  }

  const persisted = loadPersistedState();
  const workspaces = persisted.workspaces.map((ws) => {
    const scanned = scanBuildPackFolderCached(ws.isolatedFolderPath, forceRefresh);
    const gitBranch =
      !lightPoll && fs.existsSync(ws.isolatedFolderPath)
        ? (() => {
            const gitRes = tryGit(ws.isolatedFolderPath, ['rev-parse', '--abbrev-ref', 'HEAD']);
            return gitRes.ok ? gitRes.out.trim() : ws.gitBranch || '';
          })()
        : ws.gitBranch || '';
    const sealed = scanned.slices.filter((s) => s.status === 'PASSED').length;
    return {
      workspaceId: ws.workspaceId,
      projectName: ws.projectName,
      linkedBlueprintTitle: ws.linkedBlueprintTitle || ws.projectName,
      isolatedFolderPath: ws.isolatedFolderPath,
      gitBranch,
      isActive: ws.workspaceId === persisted.activeWorkspaceId,
      packetId: scanned.packetId ?? ws.packetId ?? null,
      totalSlices: scanned.slices.length,
      sealedSlices: sealed,
    };
  });

  const activeWs = workspaces.find((w) => w.isActive) ?? null;
  const activeScan = activeWs
    ? scanBuildPackFolderCached(activeWs.isolatedFolderPath, forceRefresh)
    : { packetId: null, slices: [] };

  const nextSlice = activeScan.slices.find((s) => s.status !== 'PASSED') ?? null;
  const git = activeWs
    ? lightPoll
      ? cachedGitByPath.get(path.resolve(activeWs.isolatedFolderPath).toLowerCase())?.data ??
        scanGitAndSecrets(null)
      : scanGitAndSecretsCached(activeWs.isolatedFolderPath, forceRefresh)
    : scanGitAndSecrets(null);
  const gcloud = lightPoll && cachedGcloud ? cachedGcloud : await checkGcloudStatus(Boolean(options.refreshGcloud));

  const finalSignOffApproved = Boolean(activeWs && persisted.finalSignOffByWs[activeWs.workspaceId]);
  const backedUpToGitHub = Boolean(activeWs && persisted.pushedByWs[activeWs.workspaceId]);
  const liveOnCloudRun = Boolean(activeWs && persisted.cloudRunByWs[activeWs.workspaceId]);
  const localChangesPendingPush = git.dirtyCount > 0 || git.unpushedCount > 0;

  let cloudAudit = null;
  const activePersisted = persisted.workspaces.find((w) => w.workspaceId === persisted.activeWorkspaceId) || null;
  if (cloudClient.isSignedIn() && !options.deferCloudRefresh) {
    if (options.refreshCloudProjects || cachedCloudProjects.length === 0) {
      try {
        cachedCloudProjects = await cloudClient.listProjects();
      } catch {
        // Keep last known projects if transient network hiccup
      }
    }
    if (activePersisted?.cloudProjectId) {
      if (options.refreshCloudAudit || !cachedCloudAuditByProject.has(activePersisted.cloudProjectId)) {
        try {
          const liveAudit = await cloudClient.getAuditBuildView(activePersisted.cloudProjectId);
          cachedCloudAuditByProject.set(activePersisted.cloudProjectId, summarizeCloudAudit(liveAudit));
        } catch {
          // Keep cached audit if network paused
        }
      }
      cloudAudit = cachedCloudAuditByProject.get(activePersisted.cloudProjectId) ?? null;
    }
  } else if (activePersisted?.cloudProjectId) {
    cloudAudit = cachedCloudAuditByProject.get(activePersisted.cloudProjectId) ?? null;
  }

  const effectiveFinalSignOff = Boolean(
    finalSignOffApproved || (cloudAudit && cloudAudit.status === 'COMPLETED'),
  );

  let statusBanner = 'Sign in with MapMyApp to load your approved app plans.';
  if (ramSession.authenticated) {
    if (!activeWs) {
      statusBanner = 'Pick an app to start building and auditing.';
    } else if (cloudAudit && cloudAudit.status === 'COMPLETED') {
      statusBanner = `${activeWs.projectName} is approved! Save a backup or launch live.`;
    } else if (cloudAudit) {
      statusBanner = `${activeWs.projectName} · ${cloudAudit.sealedCount} of ${cloudAudit.totalSlices} parts checked and sealed.`;
    } else if (nextSlice) {
      statusBanner = `Active app: ${activeWs.projectName} · Ready for Part ${nextSlice.sliceOrder}.`;
    } else if (!effectiveFinalSignOff) {
      statusBanner = `All ${activeScan.slices.length} parts are built! Give your final thumbs-up on Step 3.`;
    } else {
      statusBanner = `${activeWs.projectName} is approved — test it, save a backup, or get ready to go live.`;
    }
  }

  let livePreviewHealthy = false;
  const bridgePreviewUrl = autopilotBridge.getState().previewUrl;
  const effectivePreviewUrl = runningPreview.url || bridgePreviewUrl;
  if (effectivePreviewUrl) {
    if (bridgePreviewUrl) {
      livePreviewHealthy = await autopilotBridge.refreshPreviewHealth({
        force: Boolean(options.refreshWorkspace),
      });
    } else {
      livePreviewHealthy = await probeLocalPreviewUrl(effectivePreviewUrl, 1_200);
    }
  }
  const bridgeState = autopilotBridge.getState();

  return {
    authenticated: ramSession.authenticated,
    sessionMode: ramSession.sessionMode,
    founderName: ramSession.founderName,
    emailMasked: ramSession.emailMasked,
    mapmyappUrl: MAPMYAPP_URL,
    activeWorkspaceId: activeWs?.workspaceId ?? null,
    activeCloudProjectId: activePersisted?.cloudProjectId ?? null,
    workspaces: workspaces.map((w) => {
      const rec = persisted.workspaces.find((p) => p.workspaceId === w.workspaceId);
      return { ...w, cloudProjectId: rec?.cloudProjectId ?? null };
    }),
    cloudProjects: cloudClient.isSignedIn() ? cachedCloudProjects : [],
    cloudAudit,
    activeSlices: activeScan.slices,
    nextSliceCode: nextSlice?.sliceCode ?? null,
    finalSignOffApproved: effectiveFinalSignOff,
    backedUpToGitHub,
    liveOnCloudRun,
    localChangesPendingPush,
    git,
    preview: {
      running: Boolean(effectivePreviewUrl && livePreviewHealthy),
      healthy: Boolean(effectivePreviewUrl && livePreviewHealthy),
      url: effectivePreviewUrl,
      commandLabel: runningPreview.commandLabel,
    },
    bridge: bridgeState,
    launchEnvKeys: getProjectLaunchEnvKeyNames(
      autopilotBridge.getState().activeProjectId || activePersisted?.cloudProjectId || 'default',
    ),
    launchServiceChecks: getProjectServiceChecks(
      autopilotBridge.getState().activeProjectId || activePersisted?.cloudProjectId || 'default',
    ),
    launchRequirements: cloudAudit?.launchRequirements ?? null,
    cloudMcp: inspectCloudMcpConfigStatus(),
    loginError: lastLoginError,
    gcloud,
    detectedDownloadsZips: lightPoll ? cachedDownloadsScan.items : scanDownloadsForBuildPacks(forceRefresh),
    defaultFolderSuggestion: getDefaultFolderSuggestion(),
    statusBanner,
  };
}

function stopRunningPreview() {
  const proc = runningPreview.proc;
  if (proc) {
    try {
      if (process.platform === 'win32' && proc.pid) {
        // Kill the entire child process tree (cmd.exe + npm + Vite/Node dev server) so ports are freed cleanly!
        execFile('taskkill', ['/PID', String(proc.pid), '/T', '/F'], { windowsHide: true }, () => {});
      } else if (process.platform !== 'win32' && proc.pid) {
        try {
          process.kill(-proc.pid, 'SIGTERM');
        } catch {
          proc.kill();
        }
      } else {
        proc.kill();
      }
    } catch {
      // Ignore already exited process
    }
  }
  runningPreview = { proc: null, url: null, commandLabel: null, workspacePath: null };
}

async function startWorkspacePreview(folderPath) {
  stopRunningPreview();
  const abs = path.resolve(folderPath);
  const previewScript = path.join(abs, 'scripts', 'preview-server.mjs');
  const pkgPath = path.join(abs, 'package.json');

  let cmd = null;
  let args = [];
  let commandLabel = '';
  let fallbackUrl = 'http://127.0.0.1:4176';

  if (fs.existsSync(previewScript)) {
    cmd = process.execPath;
    args = [previewScript];
    commandLabel = 'node scripts/preview-server.mjs';
  } else if (fs.existsSync(pkgPath)) {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    const scripts = pkg.scripts || {};
    const npmBin = process.platform === 'win32' ? 'npm.cmd' : 'npm';
    if (scripts.dev) {
      cmd = npmBin;
      args = ['run', 'dev'];
      commandLabel = 'npm run dev';
      fallbackUrl = 'http://localhost:5173';
    } else if (scripts.start) {
      cmd = npmBin;
      args = ['start'];
      commandLabel = 'npm start';
      fallbackUrl = 'http://localhost:3000';
    }
  }

  if (!cmd) {
    throw new Error(
      'No local preview script (scripts/preview-server.mjs or package.json dev/start) was found in this project folder.',
    );
  }

  // If the builder agent (or a previous session) already has this app's preview
  // running on localhost, attach straight to it instead of spawning a duplicate
  // server that immediately crashes with EADDRINUSE.
  const bridgeUrl = autopilotBridge.getState().previewUrl;
  const candidateUrls = [
    ...(bridgeUrl ? [bridgeUrl] : []),
    fallbackUrl,
    ...(fallbackUrl.includes('localhost') ? [fallbackUrl.replace('localhost', '127.0.0.1')] : []),
    ...(fallbackUrl.includes('127.0.0.1') ? [fallbackUrl.replace('127.0.0.1', 'localhost')] : []),
  ].filter((u, idx, arr) => Boolean(u) && arr.indexOf(u) === idx);

  for (const candidate of candidateUrls) {
    if (await probeLocalPreviewUrl(candidate, 1_200)) {
      runningPreview = {
        proc: null,
        url: candidate,
        commandLabel: `${commandLabel} (already running)`,
        workspacePath: abs,
      };
      autopilotBridge.updateLocalState({
        previewUrl: candidate,
        previewHealthy: true,
      });
      return { url: candidate, commandLabel: runningPreview.commandLabel };
    }
  }

  const isWinBatch = process.platform === 'win32' && /\.(?:cmd|bat)$/i.test(cmd);
  const actualCmd = isWinBatch ? 'cmd.exe' : cmd;
  const actualArgs = isWinBatch ? ['/d', '/c', cmd, ...args] : args;
  const child = spawn(actualCmd, actualArgs, {
    cwd: abs,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
    detached: process.platform !== 'win32',
    env: { ...process.env, PREVIEW_PORT: '4176' },
  });

  const detectedUrl = await new Promise((resolve) => {
    let resolved = false;
    const finish = (url) => {
      if (resolved) return;
      resolved = true;
      resolve(url);
    };
    const onData = (chunk) => {
      const text = String(chunk || '');
      const m = /https?:\/\/(?:127\.0\.0\.1|localhost):\d+[^\s]*/i.exec(text);
      if (m) finish(m[0]);
    };
    child.stdout?.on('data', onData);
    child.stderr?.on('data', onData);
    child.on('exit', () => finish(null));
    setTimeout(() => finish(fallbackUrl), 3500);
  });

  if (!detectedUrl) {
    for (const candidate of candidateUrls) {
      if (await probeLocalPreviewUrl(candidate, 1_200)) {
        runningPreview = {
          proc: null,
          url: candidate,
          commandLabel: `${commandLabel} (already running)`,
          workspacePath: abs,
        };
        autopilotBridge.updateLocalState({
          previewUrl: candidate,
          previewHealthy: true,
        });
        return { url: candidate, commandLabel: runningPreview.commandLabel };
      }
    }
    throw new Error('The local preview server exited before opening a local URL.');
  }

  runningPreview = {
    proc: child,
    url: detectedUrl,
    commandLabel,
    workspacePath: abs,
  };
  child.on('exit', () => {
    if (runningPreview.proc === child) {
      runningPreview = { proc: null, url: null, commandLabel: null, workspacePath: null };
    }
  });
  return { url: detectedUrl, commandLabel };
}

const TOOLS = [
  {
    name: 'open_control_plane',
    title: 'MapMyApp Studio',
    description:
      'Opens the MapMyApp Control Plane studio in Antigravity right side pane for verified Blueprint workspaces, Audit my Build!, local preview, Save Game GitHub backup, and Cloud Run readiness.',
    inputSchema: { type: 'object', properties: {} },
    _meta: {
      ui: { resourceUri: APP_URI },
      'com.google.antigravity/ui': {
        entrypoints: [{ type: 'aux_pane', title: 'MapMyApp Studio' }],
      },
    },
  },
  {
    name: 'autopilot_status',
    title: 'Read MapMyApp Autopilot Status & Active Slice',
    description:
      'Returns the active authorized slice, standing rules, active MapMyApp prompt, and nextAction for an autopilot build.',
    annotations: { readOnlyHint: true, idempotentHint: true },
    inputSchema: {
      type: 'object',
      required: ['projectId'],
      properties: { projectId: { type: 'string' } },
    },
  },
  {
    name: 'autopilot_ping',
    title: 'Post Live Plain-English Progress Update to MapMyApp.ai',
    description:
      'Streams a short 1-sentence plain-English progress ping straight to the founder on MapMyApp.ai (for example: "Reading Slice 000 Blueprint rules...", "Writing Slice 1 tests...", "Saving local checkpoint...").',
    annotations: { idempotentHint: true },
    inputSchema: {
      type: 'object',
      required: ['projectId', 'message'],
      properties: {
        projectId: { type: 'string' },
        message: { type: 'string' },
        sliceId: { type: 'string' },
      },
    },
  },
  {
    name: 'autopilot_submit_gaps',
    title: 'Submit Slice 000 Gaps to MapMyApp',
    description:
      'Sends Slice 000 workspace audit questions/gaps straight back to MapMyApp.ai so the founder can review and click Approve Slice 001.',
    inputSchema: {
      type: 'object',
      required: ['projectId'],
      properties: {
        projectId: { type: 'string' },
        gapsText: { type: 'string' },
        noGapsReported: { type: 'boolean' },
      },
    },
  },
  {
    name: 'autopilot_submit_receipt',
    title: 'Submit Slice Receipt to MapMyApp Inspector',
    description:
      'Submits the completed slice proof receipt to MapMyApp Audit my Build! and returns the exact nextAction (NEXT_SLICE, CORRECTIVE_FIX, WAIT_FOR_SCREEN_CHECK, WAIT_FOR_3_OF_3_APPROVAL, READY_FOR_SIGN_OFF, or COMPLETED) plus the next prompt.',
    inputSchema: {
      type: 'object',
      required: ['projectId', 'receiptText'],
      properties: {
        projectId: { type: 'string' },
        receiptText: { type: 'string' },
      },
    },
  },
  {
    name: 'autopilot_wait_owner',
    title: 'Wait for Owner Decision or Next Fix on MapMyApp.ai',
    description:
      'Waits quietly while paused for Approve Slice 001, a 5-Second Live Screen Check, 3/3 Fix Approval, or the next Fix my Build! request (waitForNextFix=true) on MapMyApp.ai, waking the same builder chat as soon as the founder clicks.',
    annotations: { readOnlyHint: true, idempotentHint: true },
    inputSchema: {
      type: 'object',
      required: ['projectId'],
      properties: {
        projectId: { type: 'string' },
        timeoutSeconds: { type: 'number' },
        waitForNextFix: { type: 'boolean' },
      },
    },
  },
  {
    name: 'autopilot_report_preview',
    title: 'Report Live Localhost App Preview URL to MapMyApp.ai',
    description:
      'Reports a running http://localhost:<port> preview URL so MapMyApp.ai lights up the green Preview Your App button for the founder.',
    annotations: { idempotentHint: true },
    inputSchema: {
      type: 'object',
      required: ['projectId', 'previewUrl'],
      properties: {
        projectId: { type: 'string' },
        previewUrl: { type: 'string' },
        healthy: { type: 'boolean' },
      },
    },
  },
  {
    name: 'autopilot_save_blueprint_update',
    title: 'Save Direct Tweak Back to Living MapMyApp Blueprint',
    description:
      "Saves a completed tweak or change made directly in Google Antigravity back to the founder's living MapMyApp Digital Blueprint as an additive Change Order (AS-BUILT-00N). IMPORTANT: ONLY for Blueprint-originated projects (never Rescue / non-Blueprint apps). After finishing a direct founder tweak outside a MapMyApp Fix Work Order, ask with a clear YES / NO confirmation: 'Would you like to save this change to your MapMyApp.ai Blueprint?' — and ONLY call this tool if the founder explicitly clicks/says YES (never silently).",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
    inputSchema: {
      type: 'object',
      required: ['title', 'summaryPlainEnglish'],
      properties: {
        projectId: { type: 'string' },
        title: { type: 'string' },
        summaryPlainEnglish: { type: 'string' },
        changes: { type: 'array', items: { type: 'string' } },
        untouched: { type: 'array', items: { type: 'string' } },
        affectedAreas: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'get_studio_state',
    title: 'Refresh MapMyApp Studio state',
    description: 'App-only tool that reads local studio state, slices, Git status, and preview status.',
    inputSchema: {
      type: 'object',
      properties: { refreshWorkspace: { type: 'boolean' } },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'connect_session',
    title: 'Connect founder session',
    description: 'App-only tool that starts an in-memory founder session (zero tokens stored on disk).',
    inputSchema: {
      type: 'object',
      properties: { mode: { type: 'string' } },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'start_mapmyapp_login',
    title: 'Start MapMyApp browser PKCE login',
    description: 'App-only tool that starts a temporary loopback callback and returns the MapMyApp browser sign-in URL.',
    inputSchema: { type: 'object', properties: {} },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'await_mapmyapp_login',
    title: 'Wait for MapMyApp browser login completion',
    description: 'App-only tool that waits for the founder to click Connect in their browser and loads their MapMyApp projects.',
    inputSchema: { type: 'object', properties: {} },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'setup_cloud_project',
    title: 'Download and set up a MapMyApp Blueprint project',
    description: 'App-only tool that downloads the verified Antigravity Build Pack from MapMyApp, verifies SHA-256, unpacks into a clean folder, and syncs Audit my Build!.',
    inputSchema: {
      type: 'object',
      required: ['projectId', 'projectName'],
      properties: {
        projectId: { type: 'string' },
        projectName: { type: 'string' },
        packetId: { type: 'string' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'submit_cloud_gaps',
    title: 'Complete Slice 000 setup check on MapMyApp',
    description: 'App-only tool that submits the setup gap check directly to MapMyApp Audit my Build!.',
    inputSchema: {
      type: 'object',
      properties: {
        gapsText: { type: 'string' },
        noGapsReported: { type: 'boolean' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'inspect_latest_cloud_receipt',
    title: 'Send latest build receipt to MapMyApp Audit my Build!',
    description: 'App-only tool that reads the active slice receipt from disk and submits it straight to MapMyApp for inspection and sealing.',
    inputSchema: {
      type: 'object',
      properties: { receiptText: { type: 'string' } },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'submit_cloud_screen_check',
    title: 'Confirm 5-second screen check on MapMyApp',
    description: 'App-only tool that submits Yes or Needs Fix for a pending UI screen check directly to MapMyApp.',
    inputSchema: {
      type: 'object',
      required: ['confirmed'],
      properties: {
        confirmed: { type: 'boolean' },
        issueNote: { type: 'string' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'resolve_cloud_decision',
    title: 'Save a Quick Decision on MapMyApp',
    description: 'App-only tool that saves the founder choice for a pending Quick Decision directly to MapMyApp.',
    inputSchema: {
      type: 'object',
      required: ['ruleText'],
      properties: {
        ruleText: { type: 'string' },
        promptId: { type: 'string' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'submit_cloud_fix_request',
    title: 'Submit Fix my Build! request to MapMyApp',
    description: 'App-only tool that diagnoses a plain-English issue via MapMyApp and returns a ready-to-send fix prompt.',
    inputSchema: {
      type: 'object',
      required: ['problemDescription'],
      properties: { problemDescription: { type: 'string' } },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'sign_out_session',
    title: 'Sign out of MapMyApp Studio',
    description: 'App-only tool that clears the in-memory session token and signs out.',
    inputSchema: { type: 'object', properties: {} },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'reset_local_cache',
    title: 'Reconnect / Clear Local Plugin Cache',
    description: 'App-only escape valve that refreshes local plugin cache without touching code or Git history.',
    inputSchema: { type: 'object', properties: {} },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'attach_local_workspace',
    title: 'Link local Build Pack workspace',
    description: 'App-only tool that links an isolated local Build Pack folder and scans its slices and receipts.',
    inputSchema: {
      type: 'object',
      required: ['folderPath'],
      properties: {
        folderPath: { type: 'string' },
        projectName: { type: 'string' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'browse_and_import_zip',
    title: 'Pick and unpack a MapMyApp Build Pack (.zip)',
    description: 'App-only tool that opens a native file picker (or uses a Downloads zip) and safely unpacks it into a new isolated app folder.',
    inputSchema: {
      type: 'object',
      properties: {
        zipPath: { type: 'string' },
        projectName: { type: 'string' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'browse_and_open_folder',
    title: 'Pick an existing app folder visually',
    description: 'App-only tool that opens a native folder picker so the founder never has to type a file path.',
    inputSchema: { type: 'object', properties: {} },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'load_slice_prompt',
    title: 'Load verified slice prompt',
    description: 'App-only tool that loads the exact prompt for a slice so the UI can send it straight to chat.',
    inputSchema: {
      type: 'object',
      properties: { sliceCode: { type: 'string' } },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'read_slice_receipt',
    title: 'Read local slice receipt',
    description: 'App-only tool that previews a verified receipt file from docs/mapmyapp-packet/receipts.',
    inputSchema: {
      type: 'object',
      required: ['sliceCode'],
      properties: { sliceCode: { type: 'string' } },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'confirm_final_signoff',
    title: 'Confirm Final Build Sign-Off',
    description: 'App-only tool that records explicit Final Build Sign-Off to unlock Cloud Run launch planning.',
    inputSchema: {
      type: 'object',
      required: ['confirmed'],
      properties: { confirmed: { type: 'boolean' } },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'run_save_game_commit',
    title: 'Create local Save Game commit',
    description: 'App-only tool that scans for secrets and creates a local Git commit on a feature branch only.',
    inputSchema: {
      type: 'object',
      properties: { message: { type: 'string' } },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'preview_safe_github_push',
    title: 'Preview guarded GitHub push',
    description: 'App-only Step 1 check verifying feature branch, unpushed commits, and secret scan.',
    inputSchema: { type: 'object', properties: {} },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'confirm_safe_github_push',
    title: 'Confirm guarded GitHub push',
    description: 'App-only Step 2 push of a verified feature branch to origin without force-push.',
    inputSchema: {
      type: 'object',
      required: ['confirmed'],
      properties: {
        confirmed: { type: 'boolean' },
        expectedBranch: { type: 'string' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'start_local_preview',
    title: 'Start local app preview',
    description: 'App-only tool that launches the active workspace local preview server.',
    inputSchema: { type: 'object', properties: {} },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'stop_local_preview',
    title: 'Stop local app preview',
    description: 'App-only tool that stops the running local preview server.',
    inputSchema: { type: 'object', properties: {} },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'check_cloud_run_readiness',
    title: 'Check Google Cloud Run status',
    description: 'App-only read-only check of local Google Cloud CLI account and project status.',
    inputSchema: { type: 'object', properties: {} },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'prepare_cloud_run_launch_plan',
    title: 'Prepare Cloud Run launch plan',
    description: 'App-only read-only readiness plan verifying Final Sign-Off and Google Cloud project details.',
    inputSchema: {
      type: 'object',
      required: ['projectId', 'serviceName'],
      properties: {
        projectId: { type: 'string' },
        region: { type: 'string' },
        serviceName: { type: 'string' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'pause_autopilot_bridge',
    title: 'Pause MapMyApp Autopilot',
    description: 'App-only tool to pause the active MapMyApp autopilot bridge safely.',
    inputSchema: { type: 'object', properties: {} },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'clear_autopilot_status',
    title: 'Clear Current Status Event',
    description:
      'App-only tool to clear the current displayed status message and start fresh in the MapMyApp panel without affecting saved files or active builds.',
    inputSchema: { type: 'object', properties: {} },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'claim_autopilot_launch',
    title: 'Atomically Claim Antigravity Autopilot Launch Ticket',
    description:
      'App-only tool called by the MapMyApp side panel before app.sendMessage so only one open panel can launch a given launchId.',
    inputSchema: {
      type: 'object',
      required: ['launchId'],
      properties: {
        launchId: { type: 'string' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'confirm_autopilot_launch',
    title: 'Confirm Antigravity Autopilot Conversation Launch',
    description:
      'App-only tool called by the MapMyApp side panel after launching a new background Antigravity conversation via app.sendMessage.',
    inputSchema: {
      type: 'object',
      properties: {
        launchId: { type: 'string' },
        conversationId: { type: 'string' },
        error: { type: 'string' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'set_launch_env_var',
    title: 'Save Launch Service Key in Local RAM Vault',
    description:
      'App-only Zero-Knowledge tool that stores an environment key (e.g. DATABASE_URL, RESEND_API_KEY) strictly in local RAM for Google Cloud Run deploys — never written to disk, Git, or MapMyApp cloud. Supports fromClipboard=true to read directly from the local clipboard.',
    inputSchema: {
      type: 'object',
      required: ['key'],
      properties: {
        projectId: { type: 'string' },
        key: { type: 'string' },
        value: { type: 'string' },
        fromClipboard: { type: 'boolean' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'remove_launch_env_var',
    title: 'Remove Launch Service Key from Local RAM Vault',
    description: 'App-only tool that removes a stored launch key from local RAM.',
    inputSchema: {
      type: 'object',
      required: ['key'],
      properties: {
        projectId: { type: 'string' },
        key: { type: 'string' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'select_workspace',
    title: 'Switch Active Antigravity App Workspace',
    description:
      'App-only tool that switches the active local Antigravity app workspace so founders managing multiple apps can pick 1 of N projects to preview, check, or launch.',
    inputSchema: {
      type: 'object',
      required: ['workspaceId'],
      properties: {
        workspaceId: { type: 'string' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'connect_cloud_mcp',
    title: 'Auto-Connect MapMyApp Cloud MCP (1 Click)',
    description:
      'App-only 1-click tool that mints a private 90-day MapMyApp Cloud MCP token, verifies it live, and safely writes mapmyapp-cloud into ~/.gemini/config/mcp_config.json without touching other MCP servers.',
    inputSchema: {
      type: 'object',
      properties: {
        forceNew: { type: 'boolean' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'run_launch_doctor',
    title: 'Run Launch Doctor & 5-Point Cloud Run Pre-Flight',
    description:
      'App-only tool that checks MapMyApp connection, live localhost preview health, recent local Git Save-Games, and the 5-point Google Cloud Run Pre-Flight checklist.',
    inputSchema: { type: 'object', properties: {} },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'undo_to_save_game',
    title: 'Restore an Earlier Working Local Save-Game',
    description:
      'App-only guarded tool that saves an automatic backup branch first, then restores a selected local Git Save-Game checkpoint on the active feature branch.',
    inputSchema: {
      type: 'object',
      required: ['targetSha', 'confirmed'],
      properties: {
        targetSha: { type: 'string' },
        confirmed: { type: 'boolean' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
];

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}
function sendResult(id, result) {
  send({ jsonrpc: '2.0', id, result });
}
function sendError(id, code, message) {
  send({ jsonrpc: '2.0', id, error: { code, message } });
}

function getActiveWorkspaceRecord(persisted) {
  if (!persisted.activeWorkspaceId) return null;
  return persisted.workspaces.find((w) => w.workspaceId === persisted.activeWorkspaceId) ?? null;
}

function activateCloudSession(account) {
  lastLoginError = null;
  if (ramSession.authenticated && ramSession.sessionMode === 'MAPMYAPP_CLOUD') {
    return;
  }
  const sid = `cloud-${crypto.randomUUID()}`;
  tokenVault.setToken({
    sessionId: sid,
    ownerUserId: account?.email || 'mapmyapp-founder',
    accessToken: `cloud-ram-${crypto.randomUUID()}`,
    expiresAtIso: account?.expiresAt || new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString(),
  });
  ramSession = {
    authenticated: true,
    sessionMode: 'MAPMYAPP_CLOUD',
    sessionId: sid,
    founderName: account?.displayName || 'MapMyApp Founder',
    emailMasked: maskEmail(account?.email || ''),
  };
  cachedCloudProjects = [];
  cachedCloudAuditByProject.clear();
  restorePersistedWorkspaceToBridge();
  autopilotBridge.start();
  if (!autoWiredCloudMcpOnce && !inspectCloudMcpConfigStatus().configured) {
    autoWiredCloudMcpOnce = true;
    void connectCloudMcpOneClick({ forceNew: false }).catch(() => {
      // Non-fatal background auto-wire; founder can also click Connect Cloud MCP anytime
    });
  }
}

async function restoreSavedCloudSessionOnStartup(attempt = 1) {
  if (ramSession.authenticated || cloudClient.isSignedIn()) return;
  try {
    const saved = await sessionVault.load();
    if (!saved) return;
    if (!cloudClient.hydrateSession(saved)) {
      await sessionVault.clear().catch(() => false);
      return;
    }
    try {
      const ok = await cloudClient.refreshSessionKeepAlive({ throwOnNetworkError: true });
      if (ok && cloudClient.isSignedIn()) {
        activateCloudSession(cloudClient.getAccount());
        return;
      }
      // Confirmed invalid/expired (not a network outage)
      cloudClient.clearMemorySession();
      await sessionVault.clear().catch(() => false);
    } catch {
      // Transient network error (e.g., PC just woke from sleep & Wi-Fi is still reconnecting)
      cloudClient.clearMemorySession();
      if (attempt < 4) {
        setTimeout(() => {
          void restoreSavedCloudSessionOnStartup(attempt + 1);
        }, 5_000 * attempt);
      }
    }
  } catch {
    // Non-fatal on cold boot
  }
}

async function handleToolCall(toolName, args) {
  if (toolName === 'open_control_plane' || toolName === 'get_studio_state') {
    const refresh = Boolean(args.refreshWorkspace);
    const isLight = toolName === 'get_studio_state' && !refresh;
    const snapshot = await buildSnapshot({
      lightPoll: isLight,
      deferCloudRefresh: isLight,
      refreshWorkspace: refresh,
      refreshCloudProjects: refresh,
      refreshCloudAudit: refresh,
    });
    const active = snapshot.workspaces.find((w) => w.isActive);
    return {
      content: [
        {
          type: 'text',
          text: active
            ? `MapMyApp Studio open for ${active.projectName} (${active.sealedSlices}/${active.totalSlices} build steps ready).`
            : 'MapMyApp Studio is open in the side pane. Sign in on Step 1 to get started.',
        },
      ],
      structuredContent: snapshot,
    };
  }

  if (toolName === 'start_mapmyapp_login') {
    lastLoginError = null;
    const { authorizeUrl } = await cloudClient.startBrowserPkceLogin();
    void cloudClient
      .waitForPendingLogin(180_000)
      .then((account) => {
        if (account) activateCloudSession(account);
      })
      .catch((err) => {
        lastLoginError = scrubText(err instanceof Error ? err.message : String(err));
      });
    return {
      content: [{ type: 'text', text: 'Opened MapMyApp sign-in in your browser.' }],
      structuredContent: { authorizeUrl },
    };
  }

  if (toolName === 'await_mapmyapp_login') {
    const account = await cloudClient.waitForPendingLogin(120_000);
    activateCloudSession(account);
    // Return Connected immediately (<1s) and warm project list + gcloud status in the background
    void (async () => {
      try {
        cachedCloudProjects = await cloudClient.listProjects();
      } catch {
        // Non-fatal background warmup
      }
      try {
        await checkGcloudStatus(false);
      } catch {
        // Non-fatal background warmup
      }
    })();
    const snapshot = await buildSnapshot({ lightPoll: true, deferCloudRefresh: true });
    return {
      content: [{ type: 'text', text: `Signed in to MapMyApp as ${ramSession.founderName}.` }],
      structuredContent: {
        snapshot,
        message: `Connected as ${ramSession.founderName}! Open MapMyApp.ai and click Send to Antigravity to start building.`,
      },
    };
  }

  if (toolName === 'connect_cloud_mcp') {
    const result = await connectCloudMcpOneClick({ forceNew: Boolean(args.forceNew) });
    const snapshot = await buildSnapshot({ lightPoll: true, deferCloudRefresh: true });
    return {
      content: [{ type: 'text', text: result.message }],
      structuredContent: {
        snapshot,
        cloudMcp: result,
        message: result.message,
      },
    };
  }

  if (toolName === 'setup_cloud_project') {
    if (!cloudClient.isSignedIn()) {
      throw new Error('Sign in with MapMyApp on Step 1 first.');
    }
    const projectId = String(args.projectId || '').trim();
    const projectName = String(args.projectName || 'MapMyApp Project').trim();
    let packetId = String(args.packetId || '').trim();
    if (!projectId) throw new Error('Pick a MapMyApp project first.');

    const setup = await prepareCloudProjectWorkspace({
      projectId,
      projectName,
      packetId,
    });
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: `Set up "${projectName}" and synced with MapMyApp.` }],
      structuredContent: {
        snapshot,
        message: `All set! "${projectName}" is ready in its own safe folder (${setup.workspacePath}) and synced with MapMyApp.`,
      },
    };
  }

  if (toolName === 'submit_cloud_gaps') {
    if (!cloudClient.isSignedIn()) throw new Error('Sign in with MapMyApp on Step 1 first.');
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    if (!active?.cloudProjectId) throw new Error('Pick a MapMyApp project on Step 2 first.');
    const noGaps = args.noGapsReported !== false && !String(args.gapsText || '').trim();
    const auditView = await cloudClient.submitAuditGaps(
      active.cloudProjectId,
      String(args.gapsText || ''),
      noGaps,
    );
    cachedCloudAuditByProject.set(active.cloudProjectId, summarizeCloudAudit(auditView));
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: 'Setup check finished — Part 1 is unlocked!' }],
      structuredContent: {
        snapshot,
        message: 'Setup check passed ✓ — Part 1 is ready to build!',
      },
    };
  }

  if (toolName === 'inspect_latest_cloud_receipt') {
    if (!cloudClient.isSignedIn()) throw new Error('Sign in with MapMyApp on Step 1 first.');
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    if (!active?.cloudProjectId) throw new Error('Pick a MapMyApp project on Step 2 first.');
    let receiptText = String(args.receiptText || '').trim();
    if (!receiptText) {
      const currentAudit = cachedCloudAuditByProject.get(active.cloudProjectId);
      const sliceCode = currentAudit?.activeSliceCode || '';
      const receiptsDir = path.join(active.isolatedFolderPath, 'docs', 'mapmyapp-packet', 'receipts');
      let targetFile = null;
      if (sliceCode && fs.existsSync(receiptsDir)) {
        const expected = path.join(receiptsDir, `${sliceCode.toLowerCase()}-receipt.md`);
        if (fs.existsSync(expected)) targetFile = expected;
      }
      if (!targetFile && fs.existsSync(receiptsDir)) {
        const candidates = fs
          .readdirSync(receiptsDir)
          .filter((f) => /^slice-\d+-receipt\.md$/i.test(f))
          .map((f) => ({
            full: path.join(receiptsDir, f),
            mtime: fs.statSync(path.join(receiptsDir, f)).mtimeMs,
          }))
          .sort((a, b) => b.mtime - a.mtime);
        targetFile = candidates[0]?.full ?? null;
      }
      if (!targetFile) {
        throw new Error(
          'Your AI builder has not finished writing the proof receipt for this part yet. Wait for it to finish, then click Check & Approve again.',
        );
      }
      receiptText = fs.readFileSync(targetFile, 'utf8');
    }
    const auditView = await cloudClient.submitAuditReceipt(active.cloudProjectId, receiptText);
    const summary = summarizeCloudAudit(auditView);
    cachedCloudAuditByProject.set(active.cloudProjectId, summary);
    const snapshot = await buildSnapshot();
    const verdictNote =
      summary?.latestSummary ||
      (summary?.latestVerdict === 'PASS'
        ? 'That part passed and is now sealed ✓ — next part unlocked!'
        : 'MapMyApp checked that part — see the note below.');
    return {
      content: [{ type: 'text', text: verdictNote }],
      structuredContent: { snapshot, message: verdictNote },
    };
  }

  if (toolName === 'submit_cloud_screen_check') {
    if (!cloudClient.isSignedIn()) throw new Error('Sign in with MapMyApp on Step 1 first.');
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    if (!active?.cloudProjectId) throw new Error('Pick a MapMyApp project on Step 2 first.');
    const confirmed = Boolean(args.confirmed);
    const auditView = await cloudClient.submitUiTapCheck(
      active.cloudProjectId,
      confirmed,
      args.issueNote ? String(args.issueNote) : undefined,
    );
    cachedCloudAuditByProject.set(active.cloudProjectId, summarizeCloudAudit(auditView));
    const snapshot = await buildSnapshot();
    return {
      content: [
        {
          type: 'text',
          text: confirmed ? 'Screen check approved — next part unlocked!' : 'Fix note sent to MapMyApp.',
        },
      ],
      structuredContent: {
        snapshot,
        message: confirmed
          ? 'Awesome! That part is sealed ✓ and the next part is ready.'
          : 'Got it — MapMyApp prepared a targeted fix step for your AI builder.',
      },
    };
  }

  if (toolName === 'resolve_cloud_decision') {
    if (!cloudClient.isSignedIn()) throw new Error('Sign in with MapMyApp on Step 1 first.');
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    if (!active?.cloudProjectId) throw new Error('Pick a MapMyApp project on Step 2 first.');
    const ruleText = String(args.ruleText || '').trim();
    if (!ruleText) throw new Error('Choose one of the options first.');
    const auditView = await cloudClient.resolveOwnerDecision(
      active.cloudProjectId,
      ruleText,
      args.promptId ? String(args.promptId) : undefined,
    );
    cachedCloudAuditByProject.set(active.cloudProjectId, summarizeCloudAudit(auditView));
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: 'Saved your choice cleanly.' }],
      structuredContent: { snapshot, message: 'Got it! Your preference is saved for the rest of the build.' },
    };
  }

  if (toolName === 'submit_cloud_fix_request') {
    if (!cloudClient.isSignedIn()) throw new Error('Sign in with MapMyApp on Step 1 first.');
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    if (!active?.cloudProjectId) throw new Error('Pick a MapMyApp project on Step 2 first.');
    const problem = String(args.problemDescription || '').trim();
    if (!problem) throw new Error('Describe what looks off first.');
    const auditView = await cloudClient.submitFixMyBuild(active.cloudProjectId, problem);
    const summary = summarizeCloudAudit(auditView);
    cachedCloudAuditByProject.set(active.cloudProjectId, summary);
    const snapshot = await buildSnapshot();
    const fixPrompt = summary?.activePromptBody
      ? `Workspace folder: ${active.isolatedFolderPath}\n\n${summary.activePromptBody}`
      : `Please fix this in ${active.isolatedFolderPath}: ${problem}`;
    return {
      content: [{ type: 'text', text: 'Prepared Fix my Build! step from MapMyApp.' }],
      structuredContent: {
        snapshot,
        promptText: fixPrompt,
        message: 'MapMyApp prepared a safe fix step — sending straight to your AI builder!',
      },
    };
  }

  if (toolName === 'connect_session') {
    const sid = `session-${crypto.randomUUID()}`;
    tokenVault.setToken({
      sessionId: sid,
      ownerUserId: 'local-founder',
      accessToken: `ram-only-${crypto.randomUUID()}`,
      expiresAtIso: new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString(),
    });
    ramSession = {
      authenticated: true,
      sessionMode: 'LOCAL_STUDIO',
      sessionId: sid,
      founderName: 'Founder',
      emailMasked: 'Local Mode',
    };
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: 'Connected local founder studio session (memory-only).' }],
      structuredContent: {
        snapshot,
        message: 'Ready in Local Mode! You can sign in to MapMyApp anytime for live cloud sync.',
      },
    };
  }

  if (toolName === 'sign_out_session') {
    autopilotBridge.stop();
    await cloudClient.signOut();
    await sessionVault.clear().catch(() => false);
    lastLoginError = null;
    cachedCloudProjects = [];
    cachedCloudAuditByProject.clear();
    launchEnvVaultByProject.clear();
    launchServiceChecksByProject.clear();
    if (ramSession.sessionId) tokenVault.clearSession(ramSession.sessionId);
    stopRunningPreview();
    ramSession = {
      authenticated: false,
      sessionMode: 'SIGNED_OUT',
      sessionId: null,
      founderName: null,
      emailMasked: null,
    };
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: 'Signed out cleanly.' }],
      structuredContent: {
        snapshot,
        message: 'Signed out safely. Your app files and saved work stay right where you left them.',
      },
    };
  }

  if (toolName === 'reset_local_cache') {
    cachedGcloud = null;
    const snapshot = await buildSnapshot({ refreshGcloud: true });
    return {
      content: [{ type: 'text', text: 'Refreshed local plugin cache cleanly.' }],
      structuredContent: {
        snapshot,
        message: 'Local plugin cache refreshed. Your local code and Git saves were not touched.',
      },
    };
  }

  if (toolName === 'attach_local_workspace') {
    if (!ramSession.authenticated) {
      throw new Error('Connect your founder session first.');
    }
    const rawFolder = String(args.folderPath || '').trim();
    if (!rawFolder) throw new Error('Enter a valid local folder path first.');
    const absFolder = path.resolve(rawFolder);
    if (!fs.existsSync(absFolder) || !fs.statSync(absFolder).isDirectory()) {
      throw new Error(`Could not find folder: ${absFolder}`);
    }
    const scanned = scanBuildPackFolder(absFolder);
    const persisted = loadPersistedState();
    const existing = persisted.workspaces.find(
      (w) => path.resolve(w.isolatedFolderPath).toLowerCase() === absFolder.toLowerCase(),
    );
    const projectName =
      String(args.projectName || '').trim() || existing?.projectName || path.basename(absFolder);

    let wsId;
    if (existing) {
      existing.projectName = projectName;
      existing.packetId = scanned.packetId ?? existing.packetId ?? null;
      wsId = existing.workspaceId;
    } else {
      wsId = `ws-${crypto.randomUUID().slice(0, 8)}`;
      persisted.workspaces.push({
        workspaceId: wsId,
        projectName,
        linkedBlueprintTitle: projectName,
        isolatedFolderPath: absFolder,
        packetId: scanned.packetId,
      });
    }
    persisted.activeWorkspaceId = wsId;
    savePersistedState(persisted);
    const snapshot = await buildSnapshot();
    return {
      content: [
        {
          type: 'text',
          text: `Linked ${projectName} (${scanned.slices.length} slices detected).`,
        },
      ],
      structuredContent: {
        snapshot,
        message: `Loaded ${projectName} (${scanned.slices.length} slices found on disk).`,
      },
    };
  }

  if (toolName === 'load_slice_prompt') {
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    if (!active) throw new Error('Pick your app on Step 2 first.');
    if (active.cloudProjectId && cloudClient.isSignedIn()) {
      const liveAudit =
        cachedCloudAuditByProject.get(active.cloudProjectId) ??
        summarizeCloudAudit(await cloudClient.getAuditBuildView(active.cloudProjectId));
      if (liveAudit?.activePromptBody) {
        const promptText = `Workspace folder: ${active.isolatedFolderPath}\n\n${liveAudit.activePromptBody}`;
        return {
          content: [
            { type: 'text', text: `Prepared live MapMyApp prompt (${liveAudit.activePromptTitle}).` },
          ],
          structuredContent: {
            sliceCode: liveAudit.activeSliceCode || 'ACTIVE',
            promptText,
          },
        };
      }
    }
    const scanned = scanBuildPackFolder(active.isolatedFolderPath);
    const targetCode = String(args.sliceCode || '').trim().toUpperCase();
    const slice = targetCode
      ? scanned.slices.find((s) => s.sliceCode === targetCode)
      : scanned.slices.find((s) => s.status !== 'PASSED') ?? scanned.slices[0];
    if (!slice || !slice.sliceFilePath) {
      throw new Error('Could not find a build step file in this app folder.');
    }
    const promptText = [
      `MAPMYAPP CONTROL PLANE — AUTHORIZED SLICE: ${slice.sliceCode} (${slice.title})`,
      `Workspace: ${active.isolatedFolderPath}`,
      `Read docs/mapmyapp-packet/SLICE_000_APPROVED_CONTRACT.md and ${path.relative(active.isolatedFolderPath, slice.sliceFilePath).replaceAll('\\', '/')} only.`,
      `Build ONLY ${slice.sliceCode}, run all local quality gates and tests, write docs/mapmyapp-packet/receipts/${slice.sliceCode.toLowerCase()}-receipt.md, create one clean local Git save-game commit on the feature branch (never push or deploy), and summarize in plain 5th-grade English.`,
    ].join('\n');
    return {
      content: [{ type: 'text', text: `Prepared prompt for ${slice.sliceCode}.` }],
      structuredContent: { sliceCode: slice.sliceCode, promptText },
    };
  }

  if (toolName === 'read_slice_receipt') {
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    if (!active) throw new Error('Link a local project folder first.');
    const code = String(args.sliceCode || '').trim().toUpperCase();
    const scanned = scanBuildPackFolder(active.isolatedFolderPath);
    const slice = scanned.slices.find((s) => s.sliceCode === code);
    if (!slice || !slice.receiptPath || !fs.existsSync(slice.receiptPath)) {
      throw new Error(`No receipt file found yet for ${code}.`);
    }
    const raw = fs.readFileSync(slice.receiptPath, 'utf8');
    const excerpt = scrubText(raw).slice(0, 2400);
    return {
      content: [{ type: 'text', text: `Loaded receipt for ${code}.` }],
      structuredContent: { sliceCode: code, excerpt },
    };
  }

  if (toolName === 'browse_and_import_zip') {
    if (!ramSession.authenticated) {
      throw new Error('Sign in on Step 1 first.');
    }
    const chosenZip = args.zipPath ? String(args.zipPath).trim() : await openNativeZipPicker();
    if (!chosenZip) {
      return {
        content: [{ type: 'text', text: 'Cancelled picking a Build Pack.' }],
        structuredContent: { cancelled: true },
      };
    }
    const { finalFolder, friendlyName } = await safelyImportBuildPackZip(
      chosenZip,
      args.projectName ? String(args.projectName) : undefined,
    );
    const scanned = scanBuildPackFolder(finalFolder);
    const persisted = loadPersistedState();
    const wsId = `ws-${crypto.randomUUID().slice(0, 8)}`;
    persisted.workspaces.push({
      workspaceId: wsId,
      projectName: friendlyName,
      linkedBlueprintTitle: friendlyName,
      isolatedFolderPath: finalFolder,
      packetId: scanned.packetId,
    });
    persisted.activeWorkspaceId = wsId;
    savePersistedState(persisted);
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: `Set up new app "${friendlyName}" safely.` }],
      structuredContent: {
        snapshot,
        message: `All set! "${friendlyName}" is unpacked in its own safe folder and ready for Step 3.`,
      },
    };
  }

  if (toolName === 'browse_and_open_folder') {
    if (!ramSession.authenticated) {
      throw new Error('Sign in on Step 1 first.');
    }
    const chosenFolder = await openNativeFolderPicker();
    if (!chosenFolder) {
      return {
        content: [{ type: 'text', text: 'Cancelled picking a folder.' }],
        structuredContent: { cancelled: true },
      };
    }
    const absFolder = path.resolve(chosenFolder);
    const scanned = scanBuildPackFolder(absFolder);
    const persisted = loadPersistedState();
    const existing = persisted.workspaces.find(
      (w) => path.resolve(w.isolatedFolderPath).toLowerCase() === absFolder.toLowerCase(),
    );
    const projectName = existing?.projectName || path.basename(absFolder);
    let wsId;
    if (existing) {
      existing.packetId = scanned.packetId ?? existing.packetId ?? null;
      wsId = existing.workspaceId;
    } else {
      wsId = `ws-${crypto.randomUUID().slice(0, 8)}`;
      persisted.workspaces.push({
        workspaceId: wsId,
        projectName,
        linkedBlueprintTitle: projectName,
        isolatedFolderPath: absFolder,
        packetId: scanned.packetId,
      });
    }
    persisted.activeWorkspaceId = wsId;
    savePersistedState(persisted);
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: `Opened app "${projectName}".` }],
      structuredContent: {
        snapshot,
        message: `Opened "${projectName}" (${scanned.slices.length} build steps found)!`,
      },
    };
  }

  if (toolName === 'confirm_final_signoff') {
    if (args.confirmed !== true) {
      throw new Error('Check the box first to confirm you are happy with your app.');
    }
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    if (!active) throw new Error('Pick your app on Step 2 first.');
    if (active.cloudProjectId && cloudClient.isSignedIn()) {
      const auditView = await cloudClient.completeAuditBuild(
        active.cloudProjectId,
        'Approved by founder inside MapMyApp Studio.',
      );
      cachedCloudAuditByProject.set(active.cloudProjectId, summarizeCloudAudit(auditView));
    }
    persisted.finalSignOffByWs[active.workspaceId] = new Date().toISOString();
    savePersistedState(persisted);
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: 'App approved.' }],
      structuredContent: {
        snapshot,
        message: 'App approved ✓ — Step 5 (Go Live) is now unlocked!',
      },
    };
  }

  if (toolName === 'run_save_game_commit') {
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    if (!active) throw new Error('Link a local project folder first.');
    const git = scanGitAndSecrets(active.isolatedFolderPath);
    if (!git.isGitRepo) throw new Error('This folder is not a Git repository yet.');
    if (git.protectedBranch) {
      throw new Error(
        `Save Game commits are only allowed on feature/* branches (current branch: ${git.branch ?? 'unknown'}).`,
      );
    }
    if (!git.secretScanPassed) {
      throw new Error(`Save Game blocked by secret scan: ${git.secretIssues.join('; ')}`);
    }
    if (git.dirtyCount === 0) {
      throw new Error('Everything is already cleanly saved — no new changes to commit.');
    }
    const msg = String(args.message || 'Save game checkpoint').trim().slice(0, 140);
    const addRes = tryGit(active.isolatedFolderPath, ['add', '-A']);
    if (!addRes.ok) throw new Error(`Could not stage files: ${addRes.err}`);
    const commitRes = tryGit(active.isolatedFolderPath, ['commit', '-m', msg]);
    if (!commitRes.ok) throw new Error(`Could not create Save Game commit: ${commitRes.err}`);
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: `Created local Save Game commit on ${git.branch}.` }],
      structuredContent: {
        snapshot,
        message: `Saved cleanly locally on ${git.branch}! Nothing was pushed to GitHub.`,
      },
    };
  }

  if (toolName === 'preview_safe_github_push') {
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    if (!active) throw new Error('Link a local project folder first.');
    const git = scanGitAndSecrets(active.isolatedFolderPath);
    if (!git.isGitRepo) throw new Error('This folder is not a Git repository yet.');
    if (git.protectedBranch) {
      throw new Error(
        `Safe GitHub Backup blocks pushing protected branches (current branch: ${git.branch ?? 'unknown'}). Use a feature/* branch.`,
      );
    }
    const summary = !git.secretScanPassed
      ? 'Paused by safety check: we found something that looks like a password or private key. Remove it first so it never leaks online.'
      : !git.remoteName
        ? 'Your work is saved safely on your computer! Connect a private GitHub repository when you are ready to keep an online backup too.'
        : git.unpushedCount === 0
          ? 'Your online backup is already completely up to date ✓'
          : `Safety check passed ✓ — Ready to back up ${git.unpushedCount} saved checkpoint(s) online without touching your live version.`;
    return {
      content: [{ type: 'text', text: summary }],
      structuredContent: {
        branch: git.branch,
        unpushedCount: git.remoteName ? git.unpushedCount : 0,
        secretScanPassed: git.secretScanPassed && Boolean(git.remoteName),
        secretIssues: git.secretIssues,
        summary,
      },
    };
  }

  if (toolName === 'confirm_safe_github_push') {
    if (args.confirmed !== true) {
      throw new Error('Explicit confirmation is required before pushing to GitHub.');
    }
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    if (!active) throw new Error('Link a local project folder first.');
    const git = scanGitAndSecrets(active.isolatedFolderPath);
    if (!git.isGitRepo || git.protectedBranch || !git.branch) {
      throw new Error('Push blocked: only clean feature/* branches can be backed up.');
    }
    if (args.expectedBranch && args.expectedBranch !== git.branch) {
      throw new Error('Branch changed since preview — please run Step 1 preview again.');
    }
    if (!git.secretScanPassed) {
      throw new Error(`Push blocked by secret scan: ${git.secretIssues.join('; ')}`);
    }
    if (!git.remoteName) {
      throw new Error('No GitHub remote is configured for this folder yet.');
    }
    const pushRes = tryGit(active.isolatedFolderPath, ['push', '-u', git.remoteName, git.branch]);
    if (!pushRes.ok) {
      throw new Error(`GitHub backup paused: ${pushRes.err || 'check your GitHub connection.'}`);
    }
    persisted.pushedByWs[active.workspaceId] = new Date().toISOString();
    savePersistedState(persisted);
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: `Backed up ${git.branch} safely to GitHub.` }],
      structuredContent: {
        snapshot,
        message: `Backed Up to GitHub ✓ (${git.branch})`,
      },
    };
  }

  if (toolName === 'start_local_preview' || toolName === 'start_live_preview') {
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    const folder = active?.isolatedFolderPath || autopilotBridge.getState().activeWorkspacePath;
    if (!folder) throw new Error('Link a local project folder first.');
    const started = await startWorkspacePreview(folder);
    autopilotBridge.recordActivity(`Local preview running at ${started.url}`, {
      previewUrl: started.url,
      previewHealthy: true,
    });
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: `Local preview running at ${started.url}.` }],
      structuredContent: {
        url: started.url,
        snapshot,
        message: `Local preview is running at ${started.url}!`,
      },
    };
  }

  if (toolName === 'stop_local_preview') {
    stopRunningPreview();
    autopilotBridge.recordActivity('Local preview stopped.', {
      previewUrl: null,
      previewHealthy: false,
    });
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: 'Stopped local app preview.' }],
      structuredContent: { snapshot, message: 'Local preview stopped cleanly.' },
    };
  }

  if (toolName === 'select_workspace') {
    const targetId = String(args.workspaceId || '').trim();
    const persisted = loadPersistedState();
    const target = persisted.workspaces.find((w) => w.workspaceId === targetId);
    if (!target) {
      throw new Error('Could not find that app workspace — click Refresh to reload your apps.');
    }
    persisted.activeWorkspaceId = target.workspaceId;
    savePersistedState(persisted);
    autopilotBridge.switchActiveWorkspace({
      projectId: target.cloudProjectId ?? null,
      projectName: target.projectName,
      workspacePath: target.isolatedFolderPath,
    });
    const snapshot = await buildSnapshot({ refreshCloudAudit: Boolean(target.cloudProjectId) });
    return {
      content: [{ type: 'text', text: `Switched active app to "${target.projectName}".` }],
      structuredContent: {
        snapshot,
        message: `Switched to "${target.projectName}" ✓`,
      },
    };
  }

  if (toolName === 'run_launch_doctor' || toolName === 'run_onstar_doctor') {
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    const bridgeState = autopilotBridge.getState();
    const folder = active?.isolatedFolderPath || bridgeState.activeWorkspacePath || null;
    const activeProjectId = bridgeState.activeProjectId || active?.cloudProjectId || null;
    const cloudAudit = activeProjectId ? cachedCloudAuditByProject.get(activeProjectId) || null : null;
    let previewUrl = runningPreview.url || bridgeState.previewUrl || null;
    if (!previewUrl) {
      for (const candidate of [
        'http://localhost:5173',
        'http://127.0.0.1:5173',
        'http://localhost:4176',
        'http://127.0.0.1:4176',
        'http://localhost:4173',
        'http://127.0.0.1:4173',
        'http://localhost:3000',
        'http://127.0.0.1:3000',
      ]) {
        if (await probeLocalPreviewUrl(candidate, 450)) {
          previewUrl = candidate;
          break;
        }
      }
    }
    const report = await runOnStarDoctorCheck({
      workspacePath: folder,
      isSignedIn: cloudClient.isSignedIn(),
      cloudAudit,
      previewUrl,
      previewHealthy: bridgeState.previewHealthy,
    });
    if (previewUrl) {
      autopilotBridge.updateLocalState({
        previewUrl,
        previewHealthy: report.previewHealthy,
      });
    }
    const snapshot = await buildSnapshot({ refreshWorkspace: true });
    return {
      content: [{ type: 'text', text: report.headline }],
      structuredContent: {
        report,
        snapshot,
        message: report.headline,
      },
    };
  }

  if (toolName === 'undo_to_save_game') {
    if (args?.confirmed !== true) {
      throw new Error('Explicit confirmation is required before restoring an earlier save-game.');
    }
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    const folder = active?.isolatedFolderPath || autopilotBridge.getState().activeWorkspacePath || null;
    const result = rollbackToSaveGame({
      workspacePath: folder,
      targetSha: args?.targetSha,
    });
    const snapshot = await buildSnapshot({ refreshWorkspace: true });
    return {
      content: [{ type: 'text', text: result.message }],
      structuredContent: {
        rollback: result,
        snapshot,
        message: result.message,
      },
    };
  }

  if (toolName === 'check_cloud_run_readiness') {
    const snapshot = await buildSnapshot({ refreshGcloud: true });
    return {
      content: [{ type: 'text', text: snapshot.gcloud.summary }],
      structuredContent: { snapshot, message: snapshot.gcloud.summary },
    };
  }

  if (toolName === 'prepare_cloud_run_launch_plan') {
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    if (!active) throw new Error('Link a local project folder first.');
    if (!persisted.finalSignOffByWs[active.workspaceId]) {
      throw new Error('Approve Final Build Sign-Off on the Audit tab before launching to Cloud Run.');
    }
    const projectId = String(args.projectId || '').trim();
    const region = String(args.region || 'us-central1').trim();
    const serviceName = String(args.serviceName || '').trim();
    if (!projectId || !serviceName) {
      throw new Error('Enter both your Google Cloud Project ID and Service Name first.');
    }
    const gcloud = await checkGcloudStatus(true);
    const snapshot = await buildSnapshot();
    return {
      content: [
        {
          type: 'text',
          text: `Launch plan verified for ${serviceName} in ${projectId} (${region}). No live deploy was run yet.`,
        },
      ],
      structuredContent: {
        snapshot,
        message: gcloud.signedIn
          ? `Launch plan ready for "${serviceName}" in Google Cloud project "${projectId}" (${region}). No live deploy ran yet — your cloud bill stays $0 until you explicitly run live launch.`
          : `Plan saved for "${serviceName}" (${region}), but Google Cloud sign-in is needed first before launching.`,
      },
    };
  }

  if (toolName === 'pause_autopilot_bridge') {
    autopilotBridge.setPaused(true, 'Paused from Antigravity Status Strip. Click Resume Build on MapMyApp.ai anytime.');
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: 'Autopilot paused safely.' }],
      structuredContent: { snapshot, message: 'Autopilot paused safely.' },
    };
  }

  if (toolName === 'clear_autopilot_status') {
    autopilotBridge.clearStatusEvent();
    const snapshot = await buildSnapshot({ lightPoll: true });
    return {
      content: [{ type: 'text', text: 'Status event cleared.' }],
      structuredContent: { snapshot },
    };
  }

  if (toolName === 'claim_autopilot_launch') {
    const result = autopilotBridge.claimPendingLaunch(
      typeof args.launchId === 'string' ? args.launchId : '',
    );
    return {
      content: [{ type: 'text', text: result.claimed ? 'Claimed launch ticket.' : 'Launch already claimed.' }],
      structuredContent: result,
    };
  }

  if (toolName === 'confirm_autopilot_launch') {
    const result = await autopilotBridge.confirmPendingLaunch({
      launchId: typeof args.launchId === 'string' ? args.launchId : undefined,
      conversationId: typeof args.conversationId === 'string' ? args.conversationId : undefined,
      error: typeof args.error === 'string' ? args.error : undefined,
    });
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: result.ok ? 'Autopilot launched.' : 'Autopilot launch updated.' }],
      structuredContent: { snapshot, result },
    };
  }

  if (toolName === 'set_launch_env_var') {
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    const projectId = String(
      args.projectId || autopilotBridge.getState().activeProjectId || active?.cloudProjectId || 'default',
    ).trim();
    const key = String(args.key || '').trim().toUpperCase();
    let rawValue = typeof args.value === 'string' ? args.value : '';
    if (args.fromClipboard === true && !rawValue.trim()) {
      rawValue = await readLocalClipboardText();
      if (!rawValue.trim()) {
        throw new Error('Your clipboard looks empty — copy the key from Neon/Resend/Twilio/Google first, then click Paste From Clipboard.');
      }
    }
    const val = cleanLaunchEnvValue(key, rawValue);
    if (!/^[A-Z][A-Z0-9_]{1,48}$/.test(key)) {
      throw new Error('Key name must look like DATABASE_URL or RESEND_API_KEY (letters, numbers, underscores).');
    }
    if (!val || val.length > 4096) {
      throw new Error('Paste a non-empty value for that key first.');
    }
    setProjectLaunchEnvVar(projectId, key, val);

    // Run immediate live self-test strictly from local PC RAM when a known service key is saved!
    const matchedServiceId = mapEnvKeyToServiceId(key);
    let checkResult = null;
    const envVarsNow = getProjectLaunchEnvVars(projectId);
    const shouldAutoTest =
      matchedServiceId &&
      matchedServiceId !== 'file_storage' &&
      (matchedServiceId !== 'outbound_sms' ||
        (envVarsNow.TWILIO_ACCOUNT_SID && envVarsNow.TWILIO_AUTH_TOKEN));

    if (shouldAutoTest) {
      checkResult = await testLaunchServiceLive({
        serviceId: matchedServiceId,
        envVars: envVarsNow,
        gcpProjectId: autopilotBridge.getState().cloudStatus?.gcp_project_id || null,
        workspacePath: active?.isolatedFolderPath || process.cwd(),
      }).catch(() => null);
      if (checkResult) {
        if (
          matchedServiceId === 'outbound_email' &&
          checkResult.detected_sender &&
          !envVarsNow.FROM_EMAIL
        ) {
          setProjectLaunchEnvVar(projectId, 'FROM_EMAIL', checkResult.detected_sender);
        }
        if (
          matchedServiceId === 'outbound_sms' &&
          checkResult.detected_phone &&
          !envVarsNow.TWILIO_FROM_NUMBER
        ) {
          setProjectLaunchEnvVar(projectId, 'TWILIO_FROM_NUMBER', checkResult.detected_phone);
        }
        setProjectServiceCheck(projectId, matchedServiceId, checkResult);
      }
    }

    await autopilotBridge.refreshCloudStatus({ force: true }).catch(() => null);
    if (cloudClient.isSignedIn()) {
      await autopilotBridge.sendHeartbeatOnce({ claimNextJob: false }).catch(() => null);
    }
    const snapshot = await buildSnapshot();
    if (checkResult && checkResult.status === 'ERROR') {
      return {
        content: [{ type: 'text', text: checkResult.message }],
        structuredContent: {
          snapshot,
          checkResult,
          message: `⚠️ ${checkResult.message}`,
        },
      };
    }
    return {
      content: [
        {
          type: 'text',
          text:
            checkResult?.message ||
            `Saved ${key} in local RAM vault (never written to disk or cloud).`,
        },
      ],
      structuredContent: {
        snapshot,
        checkResult,
        message:
          checkResult?.message ||
          `Saved ${key} safely in local RAM ✓ — MapMyApp's Liquid Launch Wizard will mark it green!`,
      },
    };
  }

  if (toolName === 'remove_launch_env_var') {
    const persisted = loadPersistedState();
    const active = getActiveWorkspaceRecord(persisted);
    const projectId = String(
      args.projectId || autopilotBridge.getState().activeProjectId || active?.cloudProjectId || 'default',
    ).trim();
    const key = String(args.key || '').trim().toUpperCase();
    const existing = launchEnvVaultByProject.get(projectId);
    if (existing) {
      delete existing[key];
      if (Object.keys(existing).length === 0) {
        launchEnvVaultByProject.delete(projectId);
      }
    }
    const matchedServiceId = mapEnvKeyToServiceId(key);
    if (matchedServiceId) {
      const checks = launchServiceChecksByProject.get(projectId);
      if (checks) {
        delete checks[matchedServiceId];
      }
    }
    await autopilotBridge.refreshCloudStatus({ force: true }).catch(() => null);
    if (cloudClient.isSignedIn()) {
      await autopilotBridge.sendHeartbeatOnce({ claimNextJob: false }).catch(() => null);
    }
    const snapshot = await buildSnapshot();
    return {
      content: [{ type: 'text', text: `Removed ${key} from local RAM vault.` }],
      structuredContent: { snapshot, message: `Cleared ${key} from local RAM.` },
    };
  }

  if (toolName === 'autopilot_ping' || toolName === 'mapmyapp_autopilot_update_status') {
    if (!cloudClient.isSignedIn()) {
      throw new Error('Connect to MapMyApp in the MapMyApp Studio side panel first.');
    }
    if (autopilotBridge.getState().pausedByOwner) {
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({
              ok: false,
              paused: true,
              nextAction: 'PAUSED',
              instruction:
                'PAUSED BY FOUNDER — stop editing files immediately and call autopilot_wait_owner(projectId) to stay parked quietly on a coffee break until the founder clicks Resume on MapMyApp.ai (do NOT end your turn so the exact same builder chat resumes!).',
            }),
          },
        ],
      };
    }
    const projectId = String(args.projectId || autopilotBridge.getState().activeProjectId || '').trim();
    const message = String(args.message || '').trim();
    const sliceId = typeof args.sliceId === 'string' && args.sliceId.trim() ? args.sliceId.trim() : undefined;
    if (!message) throw new Error('Missing status message.');
    const currentBuildState = autopilotBridge.getState().buildState;
    autopilotBridge.recordActivity(message, {
      ...(projectId ? { activeProjectId: projectId } : {}),
      ...(sliceId ? { currentSliceId: sliceId } : {}),
      ...(currentBuildState === 'AWAITING_OWNER' ? {} : { buildState: 'RUNNING' }),
    });
    return {
      content: [{ type: 'text', text: JSON.stringify({ ok: true, paused: false, message }) }],
    };
  }

  if (toolName === 'autopilot_status' || toolName === 'mapmyapp_autopilot_status') {
    if (!cloudClient.isSignedIn()) {
      throw new Error('Connect to MapMyApp in the MapMyApp Studio side panel first.');
    }
    const projectId = String(args.projectId || autopilotBridge.getState().activeProjectId || '').trim();
    if (!projectId) throw new Error('Missing projectId.');
    const auditView = await cloudClient.getAuditBuildView(projectId);
    const summary = summarizeCloudAudit(auditView);
    cachedCloudAuditByProject.set(projectId, summary);
    const nextAction = classifyNextAutopilotAction(auditView, autopilotBridge.getState().pausedByOwner);
    const activeSlice =
      auditView?.session && Array.isArray(auditView?.slices)
        ? auditView.slices[auditView.session.current_slice_index] || null
        : null;
    if (nextAction === 'COMPLETED' || nextAction === 'READY_FOR_SIGN_OFF') {
      autopilotBridge.updateLocalState({
        activeProjectId: projectId,
        buildState: 'COMPLETED',
        currentSliceId: activeSlice?.slice_id ?? null,
        statusMessage:
          nextAction === 'READY_FOR_SIGN_OFF'
            ? 'All slices sealed ✓ — ready for your Final Build Sign-Off on MapMyApp.ai!'
            : summary?.latestSummary || 'All slices sealed and verified ✓',
      });
    } else if (activeSlice?.slice_id && autopilotBridge.getState().buildState === 'RUNNING') {
      autopilotBridge.recordActivity(
        `🔍 Reading ${activeSlice.slice_id}: ${activeSlice.title || 'active build step'}…`,
        { activeProjectId: projectId, currentSliceId: activeSlice.slice_id },
      );
    }
    const downloadedFixAssets = await downloadFixAttachmentsForActiveSlice(
      projectId,
      auditView,
      activeSlice,
    );
    const rescueBranchInfo = ensureIsolatedRescueGitBranch(projectId, auditView);
    if (rescueBranchInfo?.switched) {
      autopilotBridge.recordActivity(
        `🛡️ Switched to isolated rescue branch ${rescueBranchInfo.branch} (main untouched)`,
        { activeProjectId: projectId, currentSliceId: activeSlice?.slice_id ?? null },
      );
    }
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              projectId,
              nextAction,
              sessionStatus: auditView?.session?.status ?? null,
              sealedSlices: auditView?.session?.sealed_slice_count ?? 0,
              totalSlices: auditView?.session?.total_slices ?? 0,
              activeSliceId: activeSlice?.slice_id ?? null,
              activeSliceTitle: activeSlice?.title ?? null,
              standingRules: (auditView?.standing_decisions ?? []).map((r) => r.text),
              activePrompt: auditView?.active_prompt ?? null,
              pendingTapCheck: auditView?.pending_ui_tap_check ?? null,
              ...(rescueBranchInfo ? { rescueBranch: rescueBranchInfo } : {}),
              ...(downloadedFixAssets.length > 0 ? { downloadedFixAssets } : {}),
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  if (toolName === 'autopilot_submit_gaps' || toolName === 'mapmyapp_autopilot_submit_gaps') {
    if (!cloudClient.isSignedIn()) {
      throw new Error('Connect to MapMyApp in the MapMyApp Studio side panel first.');
    }
    const projectId = String(args.projectId || autopilotBridge.getState().activeProjectId || '').trim();
    if (!projectId) throw new Error('Missing projectId.');
    let auditView = await cloudClient.getAuditBuildView(projectId);
    if (!auditView || !auditView.session) {
      auditView = await cloudClient.startAuditBuild(projectId);
    }
    const gapsText = String(args.gapsText || '').trim();
    const noGaps = Boolean(args.noGapsReported) || gapsText.length === 0;
    if (auditView?.session?.status === 'AWAITING_GAP_SUBMISSION' && !noGaps) {
      auditView = await cloudClient.submitAuditGaps(projectId, gapsText, false);
    }
    cachedCloudAuditByProject.set(projectId, summarizeCloudAudit(auditView));
    const awaitingApproval = auditView?.session?.status === 'AWAITING_GAP_SUBMISSION';
    const nextAction = awaitingApproval
      ? 'WAIT_FOR_SLICE_001_APPROVAL'
      : classifyNextAutopilotAction(auditView, autopilotBridge.getState().pausedByOwner);
    const targetBuildState = awaitingApproval ? 'AWAITING_OWNER' : 'RUNNING';
    const targetMessage = awaitingApproval
      ? noGaps
        ? 'Slice 000 check complete (zero blockers) — click Approve & Start Autopilot (SLICE-001) on MapMyApp.ai!'
        : 'Slice 000 notes sent to MapMyApp.ai — click Approve & Start Autopilot (SLICE-001) when ready!'
      : 'Slice 000 notes reconciled — moving automatically into SLICE-001…';
    await autopilotBridge.settlePendingLaunchForProject(projectId, {
      buildState: targetBuildState,
      sliceId: 'SLICE-000',
      statusMessage: targetMessage,
    });
    autopilotBridge.updateLocalState({
      activeProjectId: projectId,
      buildState: targetBuildState,
      currentSliceId: 'SLICE-000',
      statusMessage: targetMessage,
    });
    await autopilotBridge.sendHeartbeatOnce({ claimNextJob: false });
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify({
            ok: true,
            nextAction,
            sessionStatus: auditView?.session?.status ?? null,
          }),
        },
      ],
    };
  }

  if (toolName === 'autopilot_submit_receipt' || toolName === 'mapmyapp_autopilot_submit_receipt') {
    if (!cloudClient.isSignedIn()) {
      throw new Error('Connect to MapMyApp in the MapMyApp Studio side panel first.');
    }
    const projectId = String(args.projectId || autopilotBridge.getState().activeProjectId || '').trim();
    const receiptText = String(args.receiptText || '').trim();
    if (!projectId || !receiptText) throw new Error('Both projectId and receiptText are required.');

    // Local Slice-Mismatch Guard: prevent a builder from accidentally submitting a previous slice's receipt
    let submittedSliceWasFix = false;
    try {
      const liveCheck = await cloudClient.getAuditBuildView(projectId);
      const preActiveSlice =
        liveCheck?.session && Array.isArray(liveCheck?.slices)
          ? liveCheck.slices[liveCheck.session.current_slice_index] || null
          : null;
      submittedSliceWasFix = Boolean(preActiveSlice?.is_fix_slice);
      const expectedSlice = preActiveSlice?.slice_id || null;
      if (expectedSlice && /^SLICE-\d{3}$/i.test(expectedSlice)) {
        const headerSliceMatches = receiptText.slice(0, 450).match(/\bSLICE-\d{3}\b/gi) || [];
        const normalizedExpected = expectedSlice.toUpperCase();
        const mentionsExpected = headerSliceMatches.some((m) => m.toUpperCase() === normalizedExpected);
        if (headerSliceMatches.length > 0 && !mentionsExpected) {
          const foundSlice = headerSliceMatches[0].toUpperCase();
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  ok: false,
                  nextAction: 'WRONG_SLICE_RECEIPT',
                  expectedSliceId: normalizedExpected,
                  submittedSliceId: foundSlice,
                  instruction: `Blocked locally before grading: your receipt header says ${foundSlice}, but MapMyApp is waiting for ${normalizedExpected}. Call autopilot_status(projectId="${projectId}") to read ${normalizedExpected}, complete ${normalizedExpected}, and submit a ${normalizedExpected} receipt.`,
                }),
              },
            ],
          };
        }
      }
    } catch {
      // Fall through to cloud Inspector if pre-check lookup fails
    }

    autopilotBridge.recordActivity('MapMyApp Inspector is grading your latest slice receipt…', {
      activeProjectId: projectId,
      buildState: 'RUNNING',
    });

    const auditView = await cloudClient.submitAuditReceipt(projectId, receiptText);
    const summary = summarizeCloudAudit(auditView);
    cachedCloudAuditByProject.set(projectId, summary);
    const nextAction = classifyNextAutopilotAction(auditView, autopilotBridge.getState().pausedByOwner);
    const activeSlice =
      auditView?.session && Array.isArray(auditView?.slices)
        ? auditView.slices[auditView.session.current_slice_index] || null
        : null;

    const nextBuildState =
      nextAction === 'COMPLETED' || nextAction === 'READY_FOR_SIGN_OFF'
        ? 'COMPLETED'
        : nextAction === 'WAIT_FOR_SCREEN_CHECK' || nextAction === 'WAIT_FOR_3_OF_3_APPROVAL'
          ? 'AWAITING_OWNER'
          : nextAction === 'PAUSED'
            ? 'PAUSED'
            : 'RUNNING';

    const statusMsg =
      nextAction === 'NEXT_SLICE'
        ? `Sealed ✓ — Autopilot moving automatically to ${activeSlice?.slice_id || 'next slice'}…`
        : nextAction === 'CORRECTIVE_FIX'
          ? `Inspector requested a targeted fix on ${activeSlice?.slice_id || 'current slice'} — fixing automatically…`
          : nextAction === 'WAIT_FOR_SCREEN_CHECK'
            ? `Paused for your 5-second workflow check on ${activeSlice?.slice_id || 'this screen'}!`
            : nextAction === 'WAIT_FOR_3_OF_3_APPROVAL'
              ? `Reached 3/3 fix safety brake on ${activeSlice?.slice_id || 'this slice'} — approve 1 more fix on MapMyApp.ai.`
              : nextAction === 'READY_FOR_SIGN_OFF'
                ? 'All slices sealed ✓ — ready for your Final Build Sign-Off on MapMyApp.ai!'
                : summary?.latestSummary || 'Updated MapMyApp Inspector.';

    autopilotBridge.updateLocalState({
      activeProjectId: projectId,
      buildState: nextBuildState,
      currentSliceId: activeSlice?.slice_id ?? null,
      statusMessage: statusMsg,
    });

    const completedFixStandby =
      submittedSliceWasFix &&
      (nextAction === 'COMPLETED' || nextAction === 'READY_FOR_SIGN_OFF');
    const returnedNextAction = completedFixStandby ? 'WAIT_FOR_NEXT_FIX' : nextAction;

    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              nextAction: returnedNextAction,
              sessionStatus: auditView?.session?.status ?? null,
              sealedSlices: auditView?.session?.sealed_slice_count ?? 0,
              totalSlices: auditView?.session?.total_slices ?? 0,
              activeSliceId: activeSlice?.slice_id ?? null,
              activeSliceTitle: activeSlice?.title ?? null,
              latestVerdict: summary?.latestVerdict ?? null,
              latestSummary: summary?.latestSummary ?? null,
              activePrompt: auditView?.active_prompt ?? null,
              pendingTapCheck: auditView?.pending_ui_tap_check ?? null,
              ...(completedFixStandby
                ? {
                    standbyInstruction: `Fix verified and sealed ✓! Give a brief 2-line plain-English summary of what you fixed, then IMMEDIATELY call autopilot_wait_owner(projectId="${projectId}", waitForNextFix=true) to stay parked quietly on standby so if the founder sends another Fix my Build! request, YOU wake up right here in this same chat!`,
                  }
                : {}),
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  if (toolName === 'autopilot_wait_owner' || toolName === 'mapmyapp_autopilot_wait_for_owner') {
    if (!cloudClient.isSignedIn()) {
      throw new Error('Connect to MapMyApp in the MapMyApp Studio side panel first.');
    }
    const projectId = String(args.projectId || autopilotBridge.getState().activeProjectId || '').trim();
    if (!projectId) throw new Error('Missing projectId.');
    const waitForNextFix = Boolean(args.waitForNextFix);
    // Wait patiently (default 25 min, max 60 min) so ONE single builder agent stays alive across
    // founder screen checks, quick decisions, and back-to-back Fix my Build! slices!
    const timeoutMs = Math.max(5_000, Math.min(Number(args.timeoutSeconds || 1500) * 1000, 3_600_000));
    const started = Date.now();
    let lastKeepAliveMs = Date.now();

    try {
      while (Date.now() - started < timeoutMs) {
        if (!cloudClient.isSignedIn()) {
          throw new Error('Your MapMyApp sign-in expired. Click Reconnect to MapMyApp in the side panel.');
        }
        // Keep the Single-Chef Lock, parked-waiter heartbeat & session fresh even during standby!
        autopilotBridge.markWaitOwnerHeartbeat(projectId);
        if (Date.now() - lastKeepAliveMs >= 20 * 60_000) {
          lastKeepAliveMs = Date.now();
          await cloudClient.refreshSessionKeepAlive().catch(() => false);
        }
        if (autopilotBridge.getState().pausedByOwner) {
          await new Promise((r) => setTimeout(r, 3_500));
          continue;
        }
        let auditView;
        try {
          auditView = await cloudClient.getAuditBuildView(projectId);
        } catch (pollErr) {
          if (!cloudClient.isSignedIn()) {
            throw pollErr;
          }
          // Transient Wi-Fi or cloud hiccup — stay parked quietly and retry in 5 seconds!
          await new Promise((r) => setTimeout(r, 5_000));
          continue;
        }
        const nextAction = classifyNextAutopilotAction(auditView, autopilotBridge.getState().pausedByOwner);
        if (
          waitForNextFix &&
          (nextAction === 'COMPLETED' || nextAction === 'READY_FOR_SIGN_OFF')
        ) {
          // Stay quietly parked on standby waiting for the next Fix my Build! slice (keep buildState COMPLETED!)
          await new Promise((r) => setTimeout(r, 3_500));
          continue;
        }
        if (
          nextAction === 'WAIT_FOR_SLICE_001_APPROVAL' ||
          nextAction === 'WAIT_FOR_OWNER_SLICE_APPROVAL' ||
          nextAction === 'WAIT_FOR_SCREEN_CHECK' ||
          nextAction === 'WAIT_FOR_3_OF_3_APPROVAL'
        ) {
          const waitingMsg =
            nextAction === 'WAIT_FOR_SLICE_001_APPROVAL'
              ? 'Slice 000 check complete — click Approve & Start Autopilot on MapMyApp.ai!'
              : nextAction === 'WAIT_FOR_OWNER_SLICE_APPROVAL'
                ? 'Paused for your plain-English Rescue fix approval on MapMyApp.ai (zero edits until approved).'
                : nextAction === 'WAIT_FOR_SCREEN_CHECK'
                  ? 'Paused for your 5-second workflow check on MapMyApp.ai!'
                  : 'Paused at the 3/3 fix safety brake — approve 1 more fix on MapMyApp.ai.';
          const settled = await autopilotBridge.settlePendingLaunchForProject(projectId, {
            buildState: 'AWAITING_OWNER',
            statusMessage: waitingMsg,
          });
          if (settled || autopilotBridge.getState().buildState !== 'AWAITING_OWNER') {
            autopilotBridge.updateLocalState({
              activeProjectId: projectId,
              buildState: 'AWAITING_OWNER',
              statusMessage: waitingMsg,
            });
            await autopilotBridge.sendHeartbeatOnce({ claimNextJob: false });
          }
        }
        if (
          nextAction === 'NEXT_SLICE' ||
          nextAction === 'CORRECTIVE_FIX' ||
          nextAction === 'READY_FOR_SIGN_OFF' ||
          nextAction === 'COMPLETED'
        ) {
          const activeSlice =
            auditView?.session && Array.isArray(auditView?.slices)
              ? auditView.slices[auditView.session.current_slice_index] || null
              : null;
          const downloadedFixAssets =
            nextAction === 'NEXT_SLICE' || nextAction === 'CORRECTIVE_FIX'
              ? await downloadFixAttachmentsForActiveSlice(projectId, auditView, activeSlice)
              : [];
          const rescueBranchInfo =
            nextAction === 'NEXT_SLICE'
              ? ensureIsolatedRescueGitBranch(projectId, auditView)
              : null;
          if (rescueBranchInfo?.switched) {
            autopilotBridge.recordActivity(
              `🛡️ Switched to isolated rescue branch ${rescueBranchInfo.branch} (main untouched)`,
              { activeProjectId: projectId, currentSliceId: activeSlice?.slice_id ?? null },
            );
          }
          autopilotBridge.recordActivity(
            nextAction === 'NEXT_SLICE'
              ? waitForNextFix
                ? `☕ Woke up your existing builder — starting ${activeSlice?.slice_id || 'next fix'}…`
                : `Owner approved ✓ — building ${activeSlice?.slice_id || 'next slice'}…`
              : nextAction === 'CORRECTIVE_FIX'
                ? `Applying fix on ${activeSlice?.slice_id || 'current slice'}…`
                : 'Ready for Final Sign-Off on MapMyApp.ai!',
            {
              activeProjectId: projectId,
              buildState:
                nextAction === 'READY_FOR_SIGN_OFF' || nextAction === 'COMPLETED'
                  ? 'COMPLETED'
                  : 'RUNNING',
              currentSliceId: activeSlice?.slice_id ?? null,
            },
          );
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    nextAction,
                    sessionStatus: auditView?.session?.status ?? null,
                    activeSliceId: activeSlice?.slice_id ?? null,
                    activePrompt: auditView?.active_prompt ?? null,
                    ...(downloadedFixAssets.length > 0 ? { downloadedFixAssets } : {}),
                  },
                  null,
                  2,
                ),
              },
            ],
          };
        }
        await new Promise((r) => setTimeout(r, 3_500));
      }
    } finally {
      autopilotBridge.clearWaitOwnerHeartbeat(projectId);
    }

    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            waitForNextFix
              ? {
                  nextAction: 'COMPLETED',
                  message:
                    'Standby window ended cleanly with no new Fix my Build! requests. You can end your turn now — a fresh builder will start automatically if the founder requests another fix later.',
                }
              : {
                  nextAction: 'STILL_WAITING',
                  message:
                    'Still waiting for the founder to click on MapMyApp.ai. Call autopilot_wait_owner again right away to stay the same single builder agent (so the founder does not have to re-approve tools in a new chat).',
                },
          ),
        },
      ],
    };
  }

  if (toolName === 'autopilot_report_preview' || toolName === 'mapmyapp_autopilot_report_preview') {
    const projectId = String(args.projectId || autopilotBridge.getState().activeProjectId || '').trim();
    const safeUrl = sanitizeLocalPreviewUrl(args.previewUrl);
    if (!safeUrl) {
      throw new Error('Preview URL must be a local loopback URL like http://localhost:5173/');
    }
    autopilotBridge.updateLocalState({
      ...(projectId ? { activeProjectId: projectId } : {}),
      previewUrl: safeUrl,
      previewHealthy: args.healthy !== false,
    });
    return {
      content: [
        {
          type: 'text',
          text: `Live preview URL ${safeUrl} reported to MapMyApp.ai — founder can click Preview Your App now!`,
        },
      ],
    };
  }

  if (
    toolName === 'autopilot_save_blueprint_update' ||
    toolName === 'mapmyapp_autopilot_save_blueprint_update'
  ) {
    if (!cloudClient.isSignedIn()) {
      throw new Error('Connect to MapMyApp in the MapMyApp Studio side panel first.');
    }
    const projectId = String(args.projectId || autopilotBridge.getState().activeProjectId || '').trim();
    if (!projectId) {
      throw new Error('Missing projectId — open or select your MapMyApp project in the side panel first.');
    }
    const title = String(args.title || '').trim();
    const summaryPlainEnglish = String(
      args.summaryPlainEnglish || args.summary_plain_english || args.summary || '',
    ).trim();
    if (title.length < 4 || summaryPlainEnglish.length < 8) {
      throw new Error('Provide a short plain-English title (4+ chars) and summary (8+ chars).');
    }
    const cleanStringArray = (raw) =>
      Array.isArray(raw) ? raw.map((x) => String(x || '').trim()).filter(Boolean) : [];
    const created = await cloudClient.createBlueprintAddendum(projectId, {
      title,
      summary_plain_english: summaryPlainEnglish,
      changes: cleanStringArray(args.changes),
      untouched: cleanStringArray(args.untouched),
      affected_areas: cleanStringArray(args.affectedAreas || args.affected_areas),
    });
    const addendumNum = Number(created?.addendum?.addendum_number || 1);
    const addendumCode = `AS-BUILT-${String(Math.max(1, addendumNum)).padStart(3, '0')}`;
    autopilotBridge.recordActivity(`Saved ${addendumCode} ("${title}") back to your MapMyApp Blueprint ✓`, {
      activeProjectId: projectId,
    });
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              status: 'SAVED_TO_BLUEPRINT',
              addendum_code: addendumCode,
              addendum_id: created?.addendum?.addendum_id ?? null,
              project_id: projectId,
              title: created?.addendum?.title ?? title,
              summary_plain_english: created?.addendum?.summary_plain_english ?? summaryPlainEnglish,
              active_addenda_count: Array.isArray(created?.addenda) ? created.addenda.length : 1,
              synced_builders: Array.isArray(created?.synced_builders) ? created.synced_builders : [],
              original_blueprint_preserved: true,
              undo_note:
                'Saved to your living MapMyApp Blueprint! Your original signed Blueprint stays untouched, and you can Undo in 1 click anytime on MapMyApp.ai.',
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  throw new Error(`Unknown tool: ${toolName}`);
}

async function handleRequest(req) {
  const { id, method, params = {} } = req;
  if (id === undefined || id === null) return;

  try {
    if (method === 'initialize') {
      sendResult(id, {
        protocolVersion: params.protocolVersion || PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
          resources: { subscribe: false, listChanged: false },
        },
        serverInfo: { name: 'mapmyapp-control-plane', version: '1.0.0' },
      });
      return;
    }

    if (method === 'ping') {
      sendResult(id, {});
      return;
    }

    if (method === 'tools/list') {
      sendResult(id, { tools: TOOLS });
      return;
    }

    if (method === 'resources/list') {
      sendResult(id, {
        resources: [
          {
            uri: APP_URI,
            name: 'MapMyApp Control Plane Studio',
            description: 'Plain-English side-pane studio for MapMyApp Blueprints, Audits, Save Games, and Cloud Run.',
            mimeType: 'text/html;profile=mcp-app',
            _meta: { ui: { prefersBorder: false } },
          },
        ],
      });
      return;
    }

    if (method === 'resources/read') {
      if (params.uri !== APP_URI) {
        sendError(id, -32602, `Unknown resource URI: ${params.uri}`);
        return;
      }
      const html = fs.readFileSync(APP_HTML_PATH, 'utf8');
      sendResult(id, {
        contents: [
          {
            uri: APP_URI,
            mimeType: 'text/html;profile=mcp-app',
            text: html,
            _meta: { ui: { prefersBorder: false } },
          },
        ],
      });
      return;
    }

    if (method === 'tools/call') {
      const result = await handleToolCall(params.name, params.arguments || {});
      sendResult(id, result);
      return;
    }

    sendError(id, -32601, `Method not found: ${method}`);
  } catch (err) {
    const msg = scrubText(err instanceof Error ? err.message : String(err));
    if (method === 'tools/call') {
      sendResult(id, {
        isError: true,
        content: [{ type: 'text', text: msg }],
        structuredContent: { error: msg },
      });
    } else {
      sendError(id, -32603, msg);
    }
  }
}

let shutdownStarted = false;
function cleanupOnShutdown() {
  if (shutdownStarted) return;
  shutdownStarted = true;
  launchEnvVaultByProject.clear();
  launchServiceChecksByProject.clear();
  autopilotBridge.stop();
  stopRunningPreview();
  try {
    // Clean exit (no unused SQLite handle to close)
  } catch {
    // Ignore shutdown errors
  }
}

process.on('exit', cleanupOnShutdown);
process.on('SIGINT', () => {
  cleanupOnShutdown();
  process.exit(0);
});
process.on('SIGTERM', () => {
  cleanupOnShutdown();
  process.exit(0);
});

restorePersistedWorkspaceToBridge();
void restoreSavedCloudSessionOnStartup();

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('close', () => {
  cleanupOnShutdown();
  process.exit(0);
});
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const parsed = JSON.parse(trimmed);
    void handleRequest(parsed);
  } catch (err) {
    process.stderr.write(`Invalid JSON-RPC line: ${String(err)}\n`);
  }
});
