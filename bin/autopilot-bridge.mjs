import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  buildCiFixAutopilotPrompt,
  executeGuardedGithubAction,
  inspectWorkspaceGithubStatus,
} from './github-autopilot.mjs';
import {
  executeGuardedCloudRunAction,
  inspectWorkspaceCloudStatus,
} from './cloudrun-autopilot.mjs';
import { cleanLaunchEnvValue, mapEnvKeyToServiceId } from './launch-service-checks.mjs';
import { archiveSleepyAutopilotBuilders } from './archive-sleepy-builders.mjs';

export function sanitizeLocalPreviewUrl(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 256) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:') return null;
    if (parsed.hostname !== 'localhost' && parsed.hostname !== '127.0.0.1') return null;
    const port = Number(parsed.port);
    if (!Number.isInteger(port) || port < 1024 || port > 65535) return null;
    if (parsed.username || parsed.password) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

export async function probeLocalPreviewUrl(rawUrl, timeoutMs = 1_500) {
  const safe = sanitizeLocalPreviewUrl(rawUrl);
  if (!safe) return false;
  const base = safe.replace(/\/+$/, '');
  const endpoints = [`${base}/health`, `${base}/`];
  for (const endpoint of endpoints) {
    try {
      const res = await fetch(endpoint, {
        method: 'GET',
        signal: AbortSignal.timeout(Math.max(400, timeoutMs)),
      });
      if (res.status < 500) return true;
    } catch {
      // Try fallback endpoint or mark asleep
    }
  }
  return false;
}

export function buildSlice000AutopilotPrompt({
  projectId,
  projectName,
  workspacePath,
  packetId,
}) {
  return [
    `MAPMYAPP AUTOPILOT — SLICE-000 WORKSPACE AUDIT & CONTRACT LOCK-IN`,
    `Project: ${projectName} | Project ID: ${projectId} | Packet ID: ${packetId || 'latest'}`,
    `STRICT ISOLATED WORKSPACE FOLDER: ${workspacePath}`,
    '',
    `IMPORTANT: Work STRICTLY inside "${workspacePath}". Never read or modify any unrelated repository or parent directory.`,
    '',
    `Your autopilot steps for Slice 000:`,
    `0. Right Side Pane & Live Status Tracker: Call "open_control_plane" once so the MapMyApp Control Plane stays open in Antigravity's right side pane, and call "autopilot_ping" with projectId="${projectId}" and short plain-English 1-line updates as you move through each step ("Reading your Slice 000 Blueprint rules...", "Checking manifest hashes and planning your live preview...", "Sending Slice 000 report back to MapMyApp...") so the founder sees live progress on MapMyApp.ai!`,
    `1. Follow ".agents/skills/mapmyapp-build/SKILL.md" and ".agents/skills/mapmyapp-build/references/02-slice-000-lockin.md" inside "${workspacePath}".`,
    `2. Inspect "${workspacePath}" read-only (zero app source edits yet), verify docs/mapmyapp-packet/manifest.json hashes & requirement counts, and plan the clean local-first stack including:`,
    `   - A real live localhost preview dev/preview server command that stays running & auto-reloads as slices progress`,
    `   - Mobile-responsive (390px) layouts and basic PWA Home Screen icon manifest`,
    `3. CRITICAL AUTOPILOT RULE (DO NOT SKIP): Call the MCP tool "autopilot_submit_gaps" with projectId="${projectId}" and either your plain-English pre-build questions/gap check summary (or noGapsReported=true if there are zero blockers) so the founder sees your report and the "Approve & Start" button immediately on MapMyApp.ai.`,
    `4. CRITICAL AUTOPILOT RULE (DO NOT ASK FOR APPROVAL IN CHAT): Immediately after "autopilot_submit_gaps", call "autopilot_wait_owner" with projectId="${projectId}" BEFORE ending your turn! NEVER ask the founder to reply "approved" or "go" in this chat — all approvals happen via MapMyApp.ai, and "autopilot_wait_owner" will wake you up automatically the instant they click!`,
    `5. Once "autopilot_wait_owner" returns approval: initialize Git on a clean feature branch inside "${workspacePath}", save docs/mapmyapp-packet/SLICE_000_APPROVED_CONTRACT.md, make one clean baseline commit, and immediately begin the Autopilot Slice Loop starting at SLICE-001!`,
  ].join('\n');
}

export function buildAutopilotLoopPrompt({
  projectId,
  projectName,
  workspacePath,
  sliceId,
  activePromptBody,
}) {
  return [
    `MAPMYAPP AUTOPILOT — ACTIVE BUILD LOOP (${sliceId || 'NEXT SLICE'})`,
    `Project: ${projectName} | Project ID: ${projectId}`,
    `STRICT ISOLATED WORKSPACE FOLDER: ${workspacePath}`,
    '',
    `IMPORTANT: Work STRICTLY inside "${workspacePath}". Never touch any other folder or repo, and NEVER push to GitHub or deploy to cloud without explicit owner command.`,
    '',
    `Autopilot Loop Protocol:`,
    `0. Right Side Pane & Live Status Tracker: Call "open_control_plane" once so the MapMyApp Control Plane stays open in Antigravity's right side pane, and call "autopilot_ping" with projectId="${projectId}" and a short plain-English 1-line update whenever you start a major step ("Reading ${sliceId || 'slice'} instructions...", "Writing app code & database guards...", "Running automated tests...", "Saving local checkpoint commit...", "Sending proof receipt to MapMyApp Inspector...") so the founder sees live progress on MapMyApp.ai! IMPORTANT: If ANY MapMyApp tool ever returns paused=true or nextAction="PAUSED", stop editing files immediately and call "autopilot_wait_owner" (projectId="${projectId}") to stay parked quietly on a coffee break until the founder clicks Resume — do NOT end your turn so the exact same builder chat resumes!`,
    `1. Call "autopilot_status" with projectId="${projectId}" to read the current authorized slice, standing rules, and active MapMyApp prompt.`,
    `2. Build ONLY the single active slice inside "${workspacePath}", honor every standing rule and guardrail, run real local tests/typecheck/lint/build, write docs/mapmyapp-packet/receipts/<slice>-receipt.md, and create ONE clean local Git save-game commit on the feature branch.`,
    `3. Live Preview Rule: As soon as your app shell runs on localhost, keep the local preview server running on localhost and call "autopilot_report_preview" with projectId="${projectId}" and the exact http://localhost:<port> URL so the founder can click "Preview Your App" right from MapMyApp.ai!`,
    `4. Submit your proof receipt directly to MapMyApp's Inspector by calling "autopilot_submit_receipt" with projectId="${projectId}" and the full receipt text.`,
    `5. Follow the exact nextAction returned by "autopilot_submit_receipt":`,
    `   - NEXT_SLICE: immediately build the next authorized slice in the loop!`,
    `   - CORRECTIVE_FIX: immediately apply ONLY the targeted surgical fix and call "autopilot_submit_receipt" again!`,
    `   - WAIT_FOR_SCREEN_CHECK or WAIT_FOR_3_OF_3_APPROVAL: call "autopilot_wait_owner" (projectId="${projectId}") and resume the moment the founder clicks on MapMyApp.ai!`,
    `   - WAIT_FOR_NEXT_FIX: post a brief 2-line plain-English summary of what you fixed, then IMMEDIATELY call "autopilot_wait_owner" (projectId="${projectId}", waitForNextFix=true) to stay parked quietly on standby so if the founder sends another Fix my Build! request, YOU wake up right here in this same chat!`,
    `   - PAUSED, READY_FOR_SIGN_OFF, or COMPLETED: stop cleanly and summarize in plain 5th-grade English.`,
    '',
    ...(activePromptBody ? ['Current Active MapMyApp Instructions:', activePromptBody] : []),
  ].join('\n');
}

export async function createDedicatedAntigravityConversation({ title, prompt }) {
  const lsAddress = process.env.ANTIGRAVITY_LS_ADDRESS || '';
  const csrfToken = process.env.ANTIGRAVITY_CSRF_TOKEN || '';
  if (!lsAddress || !csrfToken) {
    return {
      launched: false,
      conversationId: null,
      reason: 'ANTIGRAVITY_LS_UNAVAILABLE',
    };
  }

  try {
    const res = await fetch(
      `http://${lsAddress}/product.v1.ConversationService/CreateConversation`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Connect-Protocol-Version': '1',
          'x-antigravity-csrf-token': csrfToken,
        },
        body: JSON.stringify({
          title: String(title || 'MapMyApp Autopilot Build').slice(0, 120),
          tags: ['mapmyapp-autopilot'],
          prompt: [{ text: String(prompt || '') }],
        }),
        signal: AbortSignal.timeout(15_000),
      },
    );

    if (!res.ok) {
      return {
        launched: false,
        conversationId: null,
        reason: `LS_HTTP_${res.status}`,
      };
    }

    const json = await res.json().catch(() => ({}));
    const convId = json?.conversation?.id || null;
    return {
      launched: Boolean(convId),
      conversationId: convId,
      reason: convId ? 'OK' : 'NO_CONVERSATION_ID',
    };
  } catch (err) {
    return {
      launched: false,
      conversationId: null,
      reason: err instanceof Error ? err.message : 'LS_FETCH_ERROR',
    };
  }
}

export class AutopilotBridgeController {
  #clientInstanceId;
  #timer = null;
  #polling = false;
  #processingJob = false;
  #deps;
  #lastActivityMs = Date.now();
  #lastFolderMtimeMs = 0;
  #lastGithubProbeMs = 0;
  #lastCloudProbeMs = 0;
  #lastPreviewProbeMs = 0;
  #lastSessionKeepAliveMs = Date.now();
  #ciFixAttemptsByProject = new Map();
  #deployFixAttemptsByProject = new Map();
  #parkedWaiterByProject = new Map();
  #approvalNoticeShown = false;
  #state = {
    connected: false,
    buildState: 'IDLE',
    activeProjectId: null,
    activeProjectName: null,
    activeWorkspacePath: null,
    activeConversationId: null,
    currentSliceId: null,
    statusMessage: 'Connected — waiting for a build from MapMyApp.ai',
    previewUrl: null,
    previewHealthy: false,
    githubStatus: null,
    cloudStatus: null,
    pausedByOwner: false,
    pendingLaunch: null,
    lastHeartbeatAt: null,
    lastError: null,
    statusClearedAt: null,
  };

  constructor(deps) {
    this.#deps = deps;
    this.#clientInstanceId = `ag-${os.hostname()}-${crypto.randomBytes(4).toString('hex')}`.slice(
      0,
      64,
    );
  }

  #lockFilePath() {
    return this.#deps.lockFilePath || null;
  }

  #readLocks() {
    const file = this.#lockFilePath();
    if (!file) return {};
    try {
      const raw = fs.readFileSync(file, 'utf8');
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
      return {};
    }
  }

  #writeLocks(locks) {
    const file = this.#lockFilePath();
    if (!file) return;
    try {
      fs.writeFileSync(file, JSON.stringify(locks, null, 2), 'utf8');
    } catch {
      // Ignore transient lock write issues
    }
  }

  #setProjectLock(projectId, entry) {
    if (!projectId) return;
    const locks = this.#readLocks();
    if (entry === null) {
      delete locks[projectId];
    } else {
      locks[projectId] = entry;
    }
    this.#writeLocks(locks);
  }

  #touchProjectLock(projectId, extra = {}) {
    if (!projectId) return;
    const locks = this.#readLocks();
    const existing = locks[projectId] || {};
    const now = Date.now();
    locks[projectId] = {
      ...existing,
      ...extra,
      startedAtMs: existing.startedAtMs || now,
      lastActiveAtMs: now,
      paused: false,
    };
    this.#writeLocks(locks);
  }

  #hasActiveBuilderLock(projectId, workspacePath, targetSliceId = null) {
    if (!projectId) return false;
    const lock = this.#readLocks()[projectId];
    if (!lock || lock.paused) return false;
    if (lock.sliceId && targetSliceId && lock.sliceId !== targetSliceId) {
      return false;
    }
    const now = Date.now();
    const lastActiveMs = Number(lock.lastActiveAtMs || lock.startedAtMs || 0);
    const recentlyActive = lastActiveMs > 0 && now - lastActiveMs >= 0 && now - lastActiveMs < 15 * 60_000;
    const latestMtime = this.#scanWorkspaceLatestMtime(workspacePath);
    const recentlyTouched = latestMtime > 0 && now - latestMtime >= 0 && now - latestMtime < 10 * 60_000;
    return recentlyActive || recentlyTouched;
  }

  getState() {
    return { ...this.#state };
  }

  updateLocalState(patch) {
    if (patch.previewUrl !== undefined) {
      patch.previewUrl = sanitizeLocalPreviewUrl(patch.previewUrl);
      if (patch.previewUrl === null) patch.previewHealthy = false;
    }
    if (
      typeof patch.statusMessage === 'string' &&
      patch.statusMessage.trim().length > 0 &&
      patch.statusClearedAt === undefined
    ) {
      patch.statusClearedAt = null;
    }
    this.#state = { ...this.#state, ...patch };
    this.#lastActivityMs = Date.now();
    const targetProjectId = patch.activeProjectId || this.#state.activeProjectId;
    if (
      (patch.buildState === 'COMPLETED' || patch.buildState === 'IDLE') &&
      targetProjectId &&
      !this.hasLiveParkedWaiter(targetProjectId)
    ) {
      this.#setProjectLock(targetProjectId, null);
    }
    if (typeof patch.statusMessage === 'string' && !patch.statusMessage.startsWith('🔔')) {
      this.#approvalNoticeShown = false;
    }
    if (this.#deps.isSignedIn()) {
      void this.sendHeartbeatOnce({ claimNextJob: false });
    }
  }

  recordActivity(statusMessage, patch = {}) {
    this.#lastActivityMs = Date.now();
    this.#approvalNoticeShown = false;
    if (this.#state.activeWorkspacePath) {
      this.#lastFolderMtimeMs = Math.max(
        this.#lastFolderMtimeMs,
        this.#scanWorkspaceLatestMtime(this.#state.activeWorkspacePath),
      );
    }
    const isTerminalOrPaused =
      patch.buildState === 'COMPLETED' ||
      patch.buildState === 'IDLE' ||
      patch.buildState === 'PAUSED';
    if (this.#state.activeProjectId && !this.#state.pausedByOwner && !isTerminalOrPaused) {
      this.#touchProjectLock(this.#state.activeProjectId, {
        sliceId: patch.currentSliceId || this.#state.currentSliceId,
      });
    }
    this.updateLocalState({
      ...patch,
      ...(statusMessage ? { statusMessage: String(statusMessage).trim().slice(0, 260) } : {}),
    });
  }

  #scanWorkspaceLatestMtime(rootDir) {
    if (!rootDir || typeof rootDir !== 'string') return 0;
    let latest = 0;
    const walk = (dir, depth) => {
      if (depth > 2) return;
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        if (entry.name === '.git' || entry.name === 'node_modules') continue;
        const full = path.join(dir, entry.name);
        try {
          const stat = fs.statSync(full);
          if (stat.mtimeMs > latest) latest = stat.mtimeMs;
          if (entry.isDirectory() && depth < 2) walk(full, depth + 1);
        } catch {
          // Ignore transient file locks
        }
      }
    };
    walk(rootDir, 0);
    return latest;
  }

  setPaused(paused, reasonMessage) {
    this.#state.pausedByOwner = Boolean(paused);
    if (paused) {
      this.#state.pendingLaunch = null;
      this.#state.buildState = 'PAUSED';
      this.#state.statusClearedAt = null;
      this.#state.statusMessage =
        reasonMessage ||
        'Paused safely on a quiet coffee break — click Resume Build on MapMyApp.ai anytime to wake this same builder.';
      if (this.#state.activeProjectId && !this.hasLiveParkedWaiter(this.#state.activeProjectId)) {
        this.#setProjectLock(this.#state.activeProjectId, null);
      }
    }
    if (this.#deps.isSignedIn()) {
      void this.sendHeartbeatOnce({ claimNextJob: false });
    }
  }

  clearStatusEvent() {
    const isActivelyRunning =
      this.#state.buildState === 'RUNNING' || this.#state.buildState === 'PREPARING';
    this.#state.statusMessage = '';
    this.#state.lastError = null;
    this.#state.statusClearedAt = new Date().toISOString();
    this.#approvalNoticeShown = false;
    if (!isActivelyRunning) {
      this.#state.buildState = 'IDLE';
      this.#state.currentSliceId = null;
      this.#state.pausedByOwner = false;
    }
    if (this.#deps.isSignedIn()) {
      void this.sendHeartbeatOnce({ claimNextJob: false });
    }
    return this.getState();
  }

  markWaitOwnerHeartbeat(projectId) {
    if (!projectId) return;
    this.#parkedWaiterByProject.set(projectId, Date.now());
    this.#lastActivityMs = Date.now();
    this.#touchProjectLock(projectId, {
      sliceId: this.#state.currentSliceId,
      waitingForOwner: true,
      paused: Boolean(this.#state.pausedByOwner),
    });
  }

  clearWaitOwnerHeartbeat(projectId) {
    if (!projectId) return;
    this.#parkedWaiterByProject.delete(projectId);
  }

  hasLiveParkedWaiter(projectId) {
    if (!projectId) return false;
    const lastMs = this.#parkedWaiterByProject.get(projectId) || 0;
    return lastMs > 0 && Date.now() - lastMs < 20_000;
  }

  touchActiveWaitLock(projectId) {
    if (!projectId) return;
    this.markWaitOwnerHeartbeat(projectId);
  }

  claimPendingLaunch(launchId) {
    const pending = this.#state.pendingLaunch;
    if (!pending) return { claimed: false, reason: 'NO_PENDING_LAUNCH' };
    if (launchId && pending.launchId !== launchId) {
      return { claimed: false, reason: 'MISMATCHED_LAUNCH_ID' };
    }
    if (pending.claimed) {
      const claimedMs = Date.parse(pending.claimedAt || '');
      const claimStale = Number.isFinite(claimedMs) && Date.now() - claimedMs >= 20_000;
      if (!claimStale) {
        return { claimed: false, reason: 'ALREADY_CLAIMED' };
      }
    }
    pending.claimed = true;
    pending.claimedAt = new Date().toISOString();
    this.#touchProjectLock(pending.projectId, {
      jobId: pending.jobId,
      sliceId: pending.sliceId,
      launchId: pending.launchId,
    });
    return { claimed: true, launchId: pending.launchId };
  }

  async confirmPendingLaunch({ launchId, conversationId, error } = {}) {
    const pending = this.#state.pendingLaunch;
    if (!pending || (launchId && pending.launchId !== launchId)) {
      return { ok: false, alreadyHandled: true };
    }
    this.#state.pendingLaunch = null;

    if (error) {
      this.#state.buildState = 'AWAITING_OWNER';
      this.#state.statusClearedAt = null;
      this.#state.statusMessage = String(error);
      try {
        await this.#deps.cloudClient.updateBridgeJob(pending.jobId, {
          status: 'SUCCEEDED',
          result: {
            workspace_path: pending.workspacePath,
            slice_id: pending.sliceId,
            launched: false,
            reason: String(error),
          },
          build_state: 'AWAITING_OWNER',
          current_slice_id: pending.sliceId,
          status_message: this.#state.statusMessage,
          active_workspace_path: pending.workspacePath,
        });
      } catch {
        // Ignore secondary sync failure
      }
      return { ok: false, error: String(error) };
    }

    this.#state.activeConversationId = conversationId || this.#state.activeConversationId;
    const preserveWaitingState =
      this.#state.buildState === 'AWAITING_OWNER' ||
      this.#state.buildState === 'PAUSED' ||
      this.#state.buildState === 'COMPLETED';
    if (!preserveWaitingState) {
      this.#state.buildState = 'RUNNING';
      this.#state.statusClearedAt = null;
      this.#state.statusMessage = `🤖 Dedicated Antigravity builder started — reading ${pending.sliceId} for "${pending.projectName}"…`;
    }
    this.#lastActivityMs = Date.now();
    this.#approvalNoticeShown = false;
    this.#lastFolderMtimeMs = this.#scanWorkspaceLatestMtime(pending.workspacePath);
    this.#touchProjectLock(pending.projectId, {
      jobId: pending.jobId,
      sliceId: pending.sliceId,
      conversationId: this.#state.activeConversationId,
    });
    try {
      await this.#deps.cloudClient.updateBridgeJob(pending.jobId, {
        status: 'SUCCEEDED',
        result: {
          workspace_path: pending.workspacePath,
          slice_id: pending.sliceId,
          conversation_id: conversationId || null,
          launched: true,
        },
        build_state: this.#state.buildState,
        current_slice_id: this.#state.currentSliceId || pending.sliceId,
        status_message: this.#state.statusMessage,
        active_workspace_path: pending.workspacePath,
        active_conversation_id: this.#state.activeConversationId,
      });
    } catch {
      // Ignore secondary sync failure
    }
    return { ok: true, conversationId: this.#state.activeConversationId };
  }

  async settlePendingLaunchForProject(projectId, { buildState, sliceId, statusMessage } = {}) {
    const pending = this.#state.pendingLaunch;
    if (!pending || (projectId && pending.projectId !== projectId)) {
      return false;
    }
    this.#state.pendingLaunch = null;
    const nextState = buildState || this.#state.buildState || 'RUNNING';
    const nextSlice = sliceId || this.#state.currentSliceId || pending.sliceId;
    const nextMsg = statusMessage || this.#state.statusMessage;
    this.#state.buildState = nextState;
    this.#state.currentSliceId = nextSlice;
    if (nextMsg) {
      this.#state.statusClearedAt = null;
      this.#state.statusMessage = nextMsg;
    }
    try {
      await this.#deps.cloudClient.updateBridgeJob(pending.jobId, {
        status: 'SUCCEEDED',
        result: {
          workspace_path: pending.workspacePath,
          slice_id: nextSlice,
          launched: true,
          settled_by_builder: true,
        },
        build_state: nextState,
        current_slice_id: nextSlice,
        status_message: nextMsg,
        active_workspace_path: pending.workspacePath,
      });
    } catch {
      // Ignore secondary sync failure
    }
    return true;
  }

  start() {
    this.stop();
    if (!this.#deps.isSignedIn()) return;
    this.#state.connected = true;
    this.#state.lastError = null;
    void this.tick();
    const intervalMs = Number(process.env.MAPMYAPP_BRIDGE_POLL_MS || 6_000);
    this.#timer = setInterval(() => {
      void this.tick();
    }, Math.max(1_000, intervalMs));
  }

  hydrateActiveWorkspace({ projectId, projectName, workspacePath }) {
    if (!this.#state.activeWorkspacePath && workspacePath) {
      this.#state.activeWorkspacePath = workspacePath;
    }
    if (!this.#state.activeProjectId && projectId) {
      this.#state.activeProjectId = projectId;
    }
    if (!this.#state.activeProjectName && projectName) {
      this.#state.activeProjectName = projectName;
    }
  }

  switchActiveWorkspace({ projectId = null, projectName = null, workspacePath = null }) {
    this.#state.activeProjectId = projectId || null;
    this.#state.activeProjectName = projectName || null;
    this.#state.activeWorkspacePath = workspacePath || null;
    this.#state.activeConversationId = null;
    this.#state.buildState = 'IDLE';
    this.#state.currentSliceId = null;
    this.#state.previewUrl = null;
    this.#state.previewHealthy = false;
    this.#state.githubStatus = null;
    this.#state.cloudStatus = null;
    this.#state.lastError = null;
    this.#state.statusClearedAt = null;
    this.#state.statusMessage = projectName
      ? `Switched to "${projectName}". Ready to preview, check health, or launch.`
      : 'Ready for a build from MapMyApp.ai.';
    this.#lastGithubProbeMs = 0;
    this.#lastCloudProbeMs = 0;
  }

  stop() {
    if (this.#timer) {
      clearInterval(this.#timer);
      this.#timer = null;
    }
    this.#state.connected = false;
    this.#state.buildState = 'IDLE';
    this.#state.pausedByOwner = false;
    this.#state.pendingLaunch = null;
  }

  async refreshGithubStatus({ force = false } = {}) {
    const pid = this.#state.activeProjectId;
    if (!this.#state.activeWorkspacePath || !pid) return null;
    const now = Date.now();
    if (!force && now - this.#lastGithubProbeMs < 60_000) {
      return this.#state.githubStatus;
    }
    this.#lastGithubProbeMs = now;
    try {
      const attempts = this.#ciFixAttemptsByProject.get(pid) || 0;
      const status = await inspectWorkspaceGithubStatus({
        workspacePath: this.#state.activeWorkspacePath,
        projectId: pid,
        fixAttempts: attempts,
        maxAttempts: 3,
      });
      this.#state.githubStatus = status;
      return status;
    } catch {
      return this.#state.githubStatus;
    }
  }

  async refreshCloudStatus({ force = false } = {}) {
    const pid = this.#state.activeProjectId;
    if (!this.#state.activeWorkspacePath || !pid) return null;
    const now = Date.now();
    // Avoid spawning 8-10 gcloud subprocesses every 45s in the background; probe on demand or every 5 min
    if (!force && now - this.#lastCloudProbeMs < 300_000) {
      return this.#state.cloudStatus;
    }
    this.#lastCloudProbeMs = now;
    try {
      const attempts = this.#deployFixAttemptsByProject.get(pid) || 0;
      const status = await inspectWorkspaceCloudStatus({
        workspacePath: this.#state.activeWorkspacePath,
        projectId: pid,
        projectName: this.#state.activeProjectName || 'mapmyapp-app',
        fixAttempts: attempts,
        maxAttempts: 3,
        previousStatus: this.#state.cloudStatus,
        launchEnvVars:
          typeof this.#deps.getLaunchEnvVars === 'function'
            ? this.#deps.getLaunchEnvVars(pid)
            : null,
        serviceChecks:
          typeof this.#deps.getServiceChecks === 'function'
            ? this.#deps.getServiceChecks(pid)
            : null,
        requireStorageApi:
          typeof this.#deps.getRequireStorageApi === 'function'
            ? Boolean(this.#deps.getRequireStorageApi(pid))
            : false,
      });
      this.#state.cloudStatus = status;
      return status;
    } catch {
      return this.#state.cloudStatus;
    }
  }

  async refreshPreviewHealth({ force = false } = {}) {
    const url = sanitizeLocalPreviewUrl(this.#state.previewUrl);
    if (!url) {
      this.#state.previewHealthy = false;
      return false;
    }
    const now = Date.now();
    if (!force && now - this.#lastPreviewProbeMs < 12_000) {
      return this.#state.previewHealthy;
    }
    this.#lastPreviewProbeMs = now;
    const alive = await probeLocalPreviewUrl(url, 1_500);
    this.#state.previewHealthy = alive;
    return alive;
  }

  async sendHeartbeatOnce({ claimNextJob = true } = {}) {
    if (!this.#deps.isSignedIn()) return null;
    try {
      const activePid = this.#state.activeProjectId;
      const safeGithub =
        activePid && this.#state.githubStatus?.project_id === activePid
          ? this.#state.githubStatus
          : null;
      const safeCloud =
        activePid && this.#state.cloudStatus?.project_id === activePid
          ? this.#state.cloudStatus
          : null;
      const res = await this.#deps.cloudClient.sendBridgeHeartbeat({
        client_instance_id: this.#clientInstanceId,
        client_label: 'Google Antigravity',
        plugin_version: '1.0.2',
        active_project_id: activePid,
        active_project_name: this.#state.activeProjectName,
        active_workspace_path: this.#state.activeWorkspacePath,
        active_conversation_id: this.#state.activeConversationId,
        build_state: this.#state.buildState,
        current_slice_id: this.#state.currentSliceId,
        status_message: this.#state.statusMessage,
        preview_url: this.#state.previewUrl,
        preview_healthy: this.#state.previewHealthy,
        github_status: safeGithub,
        cloud_status: safeCloud,
        claim_next_job: claimNextJob && !this.#processingJob,
      });
      this.#state.connected = true;
      this.#state.lastHeartbeatAt = new Date().toISOString();
      this.#state.lastError = null;
      return res;
    } catch (err) {
      this.#state.lastError = err instanceof Error ? err.message : String(err);
      return null;
    }
  }

  async tick() {
    if (this.#polling || !this.#deps.isSignedIn()) return;
    this.#polling = true;
    try {
      if (
        this.#state.pendingLaunch &&
        !this.#state.pendingLaunch.claimed &&
        !this.#state.pausedByOwner
      ) {
        const createdMs = Date.parse(this.#state.pendingLaunch.createdAt || '');
        if (Number.isFinite(createdMs) && Date.now() - createdMs >= 15_000) {
          this.#state.statusMessage = `🔔 Build Pack ready ✓ — In Antigravity, click + → MapMyApp in the right side pane (or type "Open MapMyApp" in any chat) so Autopilot can start ${this.#state.pendingLaunch.sliceId || 'SLICE-000'}!`;
        }
      }
      if (
        this.#state.buildState === 'RUNNING' &&
        !this.#state.pausedByOwner &&
        !this.#processingJob
      ) {
        const latestMtime = this.#scanWorkspaceLatestMtime(this.#state.activeWorkspacePath);
        if (latestMtime > this.#lastFolderMtimeMs + 500) {
          this.#lastFolderMtimeMs = latestMtime;
          this.#lastActivityMs = Date.now();
          if (this.#approvalNoticeShown) {
            this.#approvalNoticeShown = false;
            this.#state.statusMessage = `⚙️ Building ${this.#state.currentSliceId || 'your app'} inside Google Antigravity…`;
          }
        } else if (!this.#approvalNoticeShown && Date.now() - this.#lastActivityMs >= 600_000) {
          this.#approvalNoticeShown = true;
          const label = this.#state.activeProjectName || 'your app';
          this.#state.statusMessage = `🔔 Still working quietly in Antigravity — peek at "${label}" just in case a permission popup is waiting for Always Allow (otherwise it's just thinking through a big step!).`;
        }
      }
      if (Date.now() - this.#lastSessionKeepAliveMs >= 20 * 60_000) {
        this.#lastSessionKeepAliveMs = Date.now();
        if (typeof this.#deps.cloudClient.refreshSessionKeepAlive === 'function') {
          await this.#deps.cloudClient.refreshSessionKeepAlive().catch(() => false);
        }
      }
      if (!this.#processingJob && this.#state.activeWorkspacePath && this.#state.activeProjectId) {
        await this.refreshGithubStatus({ force: false });
        await this.refreshCloudStatus({ force: false });
      }
      if (this.#state.previewUrl) {
        await this.refreshPreviewHealth({ force: false });
      }
      const res = await this.sendHeartbeatOnce({ claimNextJob: !this.#processingJob });
      if (res?.pendingJob && !this.#processingJob) {
        await this.executeJob(res.pendingJob);
      }
    } finally {
      this.#polling = false;
    }
  }

  async executeJob(job) {
    this.#processingJob = true;
    this.#state.statusClearedAt = null;
    try {
      const jobType = job.job_type;
      const projectId = job.project_id;
      const payload = job.payload || {};
      const projectName = String(payload.project_name || this.#state.activeProjectName || 'MapMyApp App');
      const packetId = typeof payload.packet_id === 'string' ? payload.packet_id : '';
      const packetProjectId =
        typeof payload.packet_project_id === 'string' && payload.packet_project_id.trim()
          ? payload.packet_project_id.trim()
          : projectId;

      if (jobType === 'PAUSE_BUILD') {
        this.#setProjectLock(projectId, null);
        this.setPaused(true, 'Paused from MapMyApp Control Plane. All completed work is saved safely.');
        await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
          status: 'SUCCEEDED',
          build_state: 'PAUSED',
          status_message: 'Paused safely. Click Resume Build anytime.',
        });
        return;
      }

      if (jobType === 'START_BUILD') {
        this.#state.pausedByOwner = false;
        this.#state.pendingLaunch = null;
        this.#state.activeProjectId = projectId;
        this.#state.activeProjectName = projectName;
        this.#state.buildState = 'PREPARING';
        this.#state.currentSliceId = 'SLICE-000';
        this.#state.statusMessage = `📥 Downloading verified Blueprint pack and creating clean folder for "${projectName}"…`;
        this.#lastActivityMs = Date.now();
        this.#approvalNoticeShown = false;
        await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
          status: 'RUNNING',
          build_state: 'PREPARING',
          current_slice_id: 'SLICE-000',
          status_message: this.#state.statusMessage,
        });

        const setup = await this.#deps.prepareProjectWorkspace({
          projectId,
          projectName,
          packetId,
          packetProjectId,
          ensureAuditSession: false,
        });
        this.#state.activeWorkspacePath = setup.workspacePath;
        const folderName = path.basename(setup.workspacePath);
        this.#state.statusMessage = `📁 Created clean project folder (${folderName}) — spinning up your dedicated Antigravity builder…`;
        void this.sendHeartbeatOnce({ claimNextJob: false });

        const prompt = buildSlice000AutopilotPrompt({
          projectId,
          projectName,
          workspacePath: setup.workspacePath,
          packetId: setup.packetId,
        });
        const conv = await this.#deps.launchConversation({
          title: `MapMyApp Build — ${projectName}`,
          prompt,
        });
        void archiveSleepyAutopilotBuilders().catch(() => undefined);

        if (conv.launched) {
          this.#state.pendingLaunch = null;
          this.#state.activeConversationId = conv.conversationId;
          this.#state.buildState = 'RUNNING';
          this.#state.statusMessage = `Running Slice 000 in "${projectName}"'s dedicated Antigravity build session…`;
          await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
            status: 'SUCCEEDED',
            result: {
              workspace_path: setup.workspacePath,
              conversation_id: conv.conversationId,
              launched: true,
            },
            build_state: 'RUNNING',
            current_slice_id: 'SLICE-000',
            status_message: this.#state.statusMessage,
            active_workspace_path: setup.workspacePath,
            active_conversation_id: conv.conversationId,
          });
        } else {
          const launchId = crypto.randomUUID();
          this.#touchProjectLock(projectId, {
            jobId: job.job_id,
            sliceId: 'SLICE-000',
            launchId,
          });
          this.#state.pendingLaunch = {
            launchId,
            claimed: false,
            jobId: job.job_id,
            projectId,
            projectName,
            sliceId: 'SLICE-000',
            workspacePath: setup.workspacePath,
            title: `MapMyApp Build — ${projectName}`,
            prompt,
            createdAt: new Date().toISOString(),
          };
          this.#state.buildState = 'PREPARING';
          this.#state.statusMessage = `Launching dedicated Antigravity build chat for "${projectName}" (SLICE-000)…`;
          await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
            status: 'RUNNING',
            build_state: 'PREPARING',
            current_slice_id: 'SLICE-000',
            status_message: this.#state.statusMessage,
            active_workspace_path: setup.workspacePath,
          });
        }
        return;
      }

      if (jobType === 'APPROVE_SLICE_001' || jobType === 'RESUME_BUILD') {
        const priorBuildState = this.#state.buildState;
        const requestedSliceId =
          typeof payload.slice_id === 'string' && payload.slice_id.trim()
            ? payload.slice_id.trim()
            : null;
        const forceWakeFix = payload.force_wake_fix === true;
        this.#state.pausedByOwner = false;
        this.#state.pendingLaunch = null;
        this.#state.activeProjectId = projectId;
        this.#state.activeProjectName = projectName;
        this.#state.buildState = 'RUNNING';

        const setup = await this.#deps.prepareProjectWorkspace({
          projectId,
          projectName,
          packetId,
          packetProjectId,
          ensureAuditSession: false,
        });
        this.#state.activeWorkspacePath = setup.workspacePath;

        const wokeParked = this.hasLiveParkedWaiter(projectId);
        if (
          !wokeParked &&
          (forceWakeFix ||
            priorBuildState === 'COMPLETED' ||
            priorBuildState === 'PAUSED' ||
            priorBuildState === 'IDLE')
        ) {
          this.#setProjectLock(projectId, null);
        }

        if (
          (jobType === 'RESUME_BUILD' || jobType === 'APPROVE_SLICE_001') &&
          (wokeParked ||
            this.#hasActiveBuilderLock(projectId, setup.workspacePath, requestedSliceId))
        ) {
          this.#state.buildState = 'RUNNING';
          this.#state.statusMessage = wokeParked
            ? `☕ Woke up your existing Antigravity builder for "${projectName}" right where you left off…`
            : `⚙️ Dedicated Antigravity builder is already actively running for "${projectName}" — prevented a duplicate agent from starting!`;
          await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
            status: 'SUCCEEDED',
            result: {
              workspace_path: setup.workspacePath,
              deduplicated: true,
              woke_existing_builder: wokeParked,
              launched: false,
            },
            build_state: 'RUNNING',
            status_message: this.#state.statusMessage,
            active_workspace_path: setup.workspacePath,
          });
          return;
        }

        const auditView = await this.#deps.cloudClient.getAuditBuildView(projectId);
        const session = auditView?.session || null;
        const activeSlice =
          session && Array.isArray(auditView?.slices)
            ? auditView.slices[session.current_slice_index] || null
            : null;
        const sliceId =
          activeSlice?.slice_id ||
          (typeof payload.slice_id === 'string' ? payload.slice_id : 'SLICE-001');

        this.#state.currentSliceId = sliceId;
        this.#state.statusMessage = `🤖 Starting dedicated Antigravity builder on ${sliceId} for "${projectName}"…`;
        this.#lastActivityMs = Date.now();
        this.#approvalNoticeShown = false;
        this.#lastFolderMtimeMs = this.#scanWorkspaceLatestMtime(setup.workspacePath);
        await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
          status: 'RUNNING',
          build_state: 'RUNNING',
          current_slice_id: sliceId,
          status_message: this.#state.statusMessage,
          active_workspace_path: setup.workspacePath,
        });

        // If this is a Fix my Build! slice with attached logos or screenshots, download
        // each image safely into <workspacePath>/public/uploads/mapmyapp/ before launch!
        const savedFixAssetLines = [];
        if (
          activeSlice?.is_fix_slice &&
          activeSlice?.fix_request_id &&
          Array.isArray(auditView?.fix_requests) &&
          typeof this.#deps.cloudClient.downloadFixAttachmentBytes === 'function'
        ) {
          const linkedFix = auditView.fix_requests.find(
            (f) => f && f.fix_request_id === activeSlice.fix_request_id,
          );
          if (linkedFix && Array.isArray(linkedFix.attachments)) {
            const workspaceRoot = path.resolve(setup.workspacePath);
            for (const att of linkedFix.attachments) {
              const rel = typeof att?.workspace_relative_path === 'string'
                ? att.workspace_relative_path.replace(/\\/g, '/')
                : '';
              if (!rel.startsWith('public/uploads/mapmyapp/') || rel.includes('..')) continue;
              const destAbs = path.resolve(workspaceRoot, rel);
              if (!destAbs.startsWith(workspaceRoot + path.sep)) continue;
              try {
                const bytes = await this.#deps.cloudClient.downloadFixAttachmentBytes(
                  projectId,
                  linkedFix.fix_request_id,
                  att.attachment_id,
                );
                if (bytes && bytes.length > 0) {
                  fs.mkdirSync(path.dirname(destAbs), { recursive: true });
                  fs.writeFileSync(destAbs, bytes);
                  savedFixAssetLines.push(`- ${rel} (downloaded and ready in workspace)`);
                }
              } catch {
                // Non-fatal; continue launching builder
              }
            }
          }
        }

        const baseActivePromptBody = auditView?.active_prompt?.body || '';
        const enrichedPromptBody =
          savedFixAssetLines.length > 0
            ? `${baseActivePromptBody}\n\n### Downloaded Founder Image Files (Verified On Disk)\n${savedFixAssetLines.join('\n')}`
            : baseActivePromptBody;

        const prompt = buildAutopilotLoopPrompt({
          projectId,
          projectName,
          workspacePath: setup.workspacePath,
          sliceId,
          activePromptBody: enrichedPromptBody,
        });
        const conv = await this.#deps.launchConversation({
          title: `MapMyApp Autopilot — ${projectName} (${sliceId})`,
          prompt,
        });
        void archiveSleepyAutopilotBuilders().catch(() => undefined);

        if (conv.launched) {
          this.#state.pendingLaunch = null;
          this.#state.activeConversationId = conv.conversationId || this.#state.activeConversationId;
          this.#state.buildState = 'RUNNING';
          this.#state.statusMessage = `Autopilot active on ${sliceId} in Google Antigravity…`;
          this.#touchProjectLock(projectId, {
            jobId: job.job_id,
            sliceId,
            conversationId: this.#state.activeConversationId,
          });
          await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
            status: 'SUCCEEDED',
            result: {
              workspace_path: setup.workspacePath,
              slice_id: sliceId,
              conversation_id: conv.conversationId,
              launched: true,
            },
            build_state: 'RUNNING',
            current_slice_id: sliceId,
            status_message: this.#state.statusMessage,
            active_workspace_path: setup.workspacePath,
            active_conversation_id: this.#state.activeConversationId,
          });
        } else {
          const launchId = crypto.randomUUID();
          this.#touchProjectLock(projectId, {
            jobId: job.job_id,
            sliceId,
            launchId,
          });
          this.#state.pendingLaunch = {
            launchId,
            claimed: false,
            jobId: job.job_id,
            projectId,
            projectName,
            sliceId,
            workspacePath: setup.workspacePath,
            title: `MapMyApp Autopilot — ${projectName} (${sliceId})`,
            prompt,
            createdAt: new Date().toISOString(),
          };
          this.#state.buildState = 'PREPARING';
          this.#state.statusMessage = `Launching dedicated Antigravity build chat for ${sliceId}…`;
          await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
            status: 'RUNNING',
            build_state: 'PREPARING',
            current_slice_id: sliceId,
            status_message: this.#state.statusMessage,
            active_workspace_path: setup.workspacePath,
          });
        }
        return;
      }

      if (jobType === 'GITHUB_PUSH') {
        const action = typeof payload.action === 'string' ? payload.action : 'PUSH';
        this.#state.activeProjectId = projectId;
        this.#state.activeProjectName = projectName;
        const setup = await this.#deps.prepareProjectWorkspace({
          projectId,
          projectName,
          packetId,
          packetProjectId,
          ensureAuditSession: false,
        });
        this.#state.activeWorkspacePath = setup.workspacePath;

        const currentAttempts = this.#ciFixAttemptsByProject.get(projectId) || 0;
        let triggeredCiFix = false;

        const outcome = await executeGuardedGithubAction({
          action,
          workspacePath: setup.workspacePath,
          projectId,
          projectName,
          fixAttempts: currentAttempts,
          maxAttempts: 3,
          onStatusUpdate: async (ghStatus) => {
            this.#state.githubStatus = ghStatus;
            await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
              status: 'RUNNING',
              status_message: ghStatus.message,
              active_workspace_path: setup.workspacePath,
              github_status: ghStatus,
            });
          },
          onTriggerCiFix: async ({ attemptNumber, maxAttempts, branch, ciRunUrl, failedLogs }) => {
            triggeredCiFix = true;
            const prompt = buildCiFixAutopilotPrompt({
              projectId,
              projectName,
              workspacePath: setup.workspacePath,
              branch,
              ciRunUrl,
              failedLogs,
              attemptNumber,
              maxAttempts,
            });
            const conv = await this.#deps.launchConversation({
              title: `MapMyApp CI Fix (${attemptNumber}/${maxAttempts}) — ${projectName}`,
              prompt,
            });
            if (!conv.launched) {
              this.#state.pendingLaunch = {
                launchId: crypto.randomUUID(),
                jobId: job.job_id,
                projectId,
                projectName,
                sliceId: `CI-FIX-${attemptNumber}`,
                workspacePath: setup.workspacePath,
                title: `MapMyApp CI Fix (${attemptNumber}/${maxAttempts}) — ${projectName}`,
                prompt,
                createdAt: new Date().toISOString(),
              };
            } else {
              this.#state.activeConversationId = conv.conversationId;
            }
          },
        });

        this.#ciFixAttemptsByProject.set(projectId, outcome.fixAttempts);
        this.#state.githubStatus = outcome.status;
        if (!triggeredCiFix) {
          await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
            status: 'SUCCEEDED',
            result: {
              action,
              github_state: outcome.status.state,
              repo_url: outcome.status.repo_url,
              ci_run_url: outcome.status.ci_run_url,
            },
            status_message: outcome.status.message,
            active_workspace_path: setup.workspacePath,
            github_status: outcome.status,
          });
        }
        return;
      }

      if (jobType === 'DEPLOY_CLOUD_RUN') {
        const action = typeof payload.action === 'string' ? payload.action : 'CHECK_STATUS';
        const allowPublic = payload.allow_public !== false;
        const customDomain = typeof payload.custom_domain === 'string' ? payload.custom_domain : null;
        const polishNotes = typeof payload.polish_notes === 'string' ? payload.polish_notes : null;
        const selectedGcpProjectId =
          typeof payload.selected_gcp_project_id === 'string' ? payload.selected_gcp_project_id : null;
        const bucketName = typeof payload.bucket_name === 'string' ? payload.bucket_name : null;
        const serviceId = typeof payload.service_id === 'string' ? payload.service_id : null;
        const testRecipient = typeof payload.test_recipient === 'string' ? payload.test_recipient : null;
        const requireStorageApi =
          Boolean(payload.require_storage_api) ||
          (typeof this.#deps.getRequireStorageApi === 'function'
            ? Boolean(this.#deps.getRequireStorageApi(projectId))
            : false);

        this.#state.activeProjectId = projectId;
        this.#state.activeProjectName = projectName;
        const setup = await this.#deps.prepareProjectWorkspace({
          projectId,
          projectName,
          packetId,
          packetProjectId,
          ensureAuditSession: false,
        });
        this.#state.activeWorkspacePath = setup.workspacePath;

        if (action === 'START_LOCAL_PREVIEW') {
          if (typeof this.#deps.startLocalPreview !== 'function') {
            await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
              status: 'FAILED',
              error_message: 'Local preview launcher is not available in this plug-in session.',
              active_workspace_path: setup.workspacePath,
            });
            return;
          }
          try {
            const started = await this.#deps.startLocalPreview(setup.workspacePath);
            const cleanUrl = sanitizeLocalPreviewUrl(started?.url);
            if (!cleanUrl) {
              throw new Error('Preview server started without a valid localhost URL.');
            }
            this.#state.previewUrl = cleanUrl;
            this.#state.previewHealthy = true;
            this.#state.statusMessage = `Local preview running at ${cleanUrl}`;
            await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
              status: 'SUCCEEDED',
              result: { action, preview_url: cleanUrl },
              status_message: this.#state.statusMessage,
              active_workspace_path: setup.workspacePath,
              preview_url: cleanUrl,
              preview_healthy: true,
            });
          } catch (previewErr) {
            const errMsg =
              previewErr instanceof Error ? previewErr.message : 'Could not start local preview.';
            await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
              status: 'FAILED',
              error_message: errMsg,
              status_message: errMsg,
              active_workspace_path: setup.workspacePath,
            });
          }
          return;
        }

        let effectiveAction = action;
        let effectiveServiceId = serviceId;
        if (action === 'GRAB_CLIPBOARD_KEY') {
          const envKey = typeof payload.env_key === 'string' ? payload.env_key.trim().toUpperCase() : '';
          if (!/^[A-Z][A-Z0-9_]{1,48}$/.test(envKey)) {
            await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
              status: 'FAILED',
              error_message: 'Missing or invalid environment key name.',
              active_workspace_path: setup.workspacePath,
            });
            return;
          }
          const rawClip =
            typeof this.#deps.readClipboardText === 'function'
              ? await this.#deps.readClipboardText().catch(() => '')
              : '';
          const cleaned = cleanLaunchEnvValue(envKey, rawClip);
          if (!cleaned || cleaned.length > 4096) {
            const emptyMsg =
              'Your clipboard looks empty — copy the key from your provider tab first, then click Grab Copied Key again!';
            if (effectiveServiceId && typeof this.#deps.setServiceCheck === 'function') {
              this.#deps.setServiceCheck(projectId, effectiveServiceId, {
                status: 'ERROR',
                message: emptyMsg,
                checked_at: new Date().toISOString(),
              });
            }
            const refreshed = await inspectWorkspaceCloudStatus({
              workspacePath: setup.workspacePath,
              projectId,
              projectName,
              previousStatus: this.#state.cloudStatus,
              launchEnvVars:
                typeof this.#deps.getLaunchEnvVars === 'function'
                  ? this.#deps.getLaunchEnvVars(projectId)
                  : null,
              serviceChecks:
                typeof this.#deps.getServiceChecks === 'function'
                  ? this.#deps.getServiceChecks(projectId)
                  : null,
              requireStorageApi,
            });
            this.#state.cloudStatus = refreshed;
            await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
              status: 'FAILED',
              error_message: emptyMsg,
              status_message: emptyMsg,
              active_workspace_path: setup.workspacePath,
              cloud_status: refreshed,
            });
            return;
          }
          if (typeof this.#deps.setLaunchEnvVar === 'function') {
            this.#deps.setLaunchEnvVar(projectId, envKey, cleaned);
          }
          effectiveServiceId = effectiveServiceId || mapEnvKeyToServiceId(envKey);
          const envNow =
            typeof this.#deps.getLaunchEnvVars === 'function'
              ? this.#deps.getLaunchEnvVars(projectId)
              : {};
          // For Twilio, wait until both Account SID & Auth Token are in RAM before testing live
          const canTestNow =
            Boolean(effectiveServiceId) &&
            effectiveServiceId !== 'file_storage' &&
            (effectiveServiceId !== 'outbound_sms' ||
              Boolean(envNow?.TWILIO_ACCOUNT_SID && envNow?.TWILIO_AUTH_TOKEN));
          effectiveAction = canTestNow ? 'TEST_SERVICE' : 'CHECK_STATUS';
        }

        const currentAttempts = this.#deployFixAttemptsByProject.get(projectId) || 0;
        // Keep the heartbeat alive during 1-3 minute Cloud Run builds so MapMyApp.ai
        // never flips to "Waiting for Antigravity" while deployment is running!
        const deployKeepAlive = setInterval(() => {
          if (Date.now() - this.#lastSessionKeepAliveMs >= 20 * 60_000) {
            this.#lastSessionKeepAliveMs = Date.now();
            if (typeof this.#deps.cloudClient.refreshSessionKeepAlive === 'function') {
              void this.#deps.cloudClient.refreshSessionKeepAlive().catch(() => false);
            }
          }
          void this.sendHeartbeatOnce({ claimNextJob: false });
        }, 25_000);

        let outcome;
        try {
          outcome = await executeGuardedCloudRunAction({
            action: effectiveAction,
            workspacePath: setup.workspacePath,
            projectId,
            projectName,
            allowPublic,
            customDomain,
            polishNotes,
            selectedGcpProjectId,
            bucketName,
            serviceId: effectiveServiceId,
            testRecipient,
            requireStorageApi,
            fixAttempts: currentAttempts,
            maxAttempts: 3,
            previousStatus: this.#state.cloudStatus,
            launchEnvVars:
              typeof this.#deps.getLaunchEnvVars === 'function'
                ? this.#deps.getLaunchEnvVars(projectId)
                : null,
            serviceChecks:
              typeof this.#deps.getServiceChecks === 'function'
                ? this.#deps.getServiceChecks(projectId)
                : null,
            onSetEnvVar:
              typeof this.#deps.setLaunchEnvVar === 'function'
                ? (k, v) => this.#deps.setLaunchEnvVar(projectId, k, v)
                : null,
            onSetServiceCheck:
              typeof this.#deps.setServiceCheck === 'function'
                ? (sid, check) => this.#deps.setServiceCheck(projectId, sid, check)
                : null,
            onStatusUpdate: async (cloudStatus) => {
              this.#state.cloudStatus = cloudStatus;
              await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
                status: 'RUNNING',
                status_message: cloudStatus.message,
                active_workspace_path: setup.workspacePath,
                cloud_status: cloudStatus,
              });
            },
            onTriggerAgent: async ({ title, sliceId, prompt }) => {
              const conv = await this.#deps.launchConversation({ title, prompt });
              if (!conv.launched) {
                const launchId = crypto.randomUUID();
                this.#state.pendingLaunch = {
                  launchId,
                  claimed: false,
                  jobId: job.job_id,
                  projectId,
                  projectName,
                  sliceId,
                  workspacePath: setup.workspacePath,
                  title,
                  prompt,
                  createdAt: new Date().toISOString(),
                };
              } else {
                this.#state.activeConversationId = conv.conversationId;
              }
            },
          });
        } finally {
          clearInterval(deployKeepAlive);
        }

        this.#deployFixAttemptsByProject.set(projectId, outcome.fixAttempts);
        this.#state.cloudStatus = outcome.status;
        // Prevent the next 6s tick from immediately firing a redundant gcloud probe that could overwrite LIVE status
        this.#lastCloudProbeMs = Date.now();
        if (typeof this.#deps.onCloudStatusSaved === 'function' && outcome.status) {
          try {
            this.#deps.onCloudStatusSaved(projectId, setup.workspacePath, outcome.status);
          } catch {
            // Non-fatal
          }
        }
        if (!outcome.triggeredAgent) {
          const finalPayload = {
            status: 'SUCCEEDED',
            result: {
              action,
              cloud_state: outcome.status.state,
              live_url: outcome.status.live_url,
              custom_domain: outcome.status.custom_domain,
              domain_verified: outcome.status.domain_verified,
            },
            status_message: outcome.status.message,
            active_workspace_path: setup.workspacePath,
            cloud_status: outcome.status,
          };
          for (let attempt = 1; attempt <= 3; attempt += 1) {
            try {
              await this.#deps.cloudClient.updateBridgeJob(job.job_id, finalPayload);
              break;
            } catch (updErr) {
              if (attempt === 3) throw updErr;
              await new Promise((r) => setTimeout(r, 1_500 * attempt));
            }
          }
        }
        return;
      }

      await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
        status: 'FAILED',
        error_message: `Command "${jobType}" is scheduled for the next milestone.`,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.#state.buildState = 'ERROR';
      this.#state.statusMessage = `Paused with an error: ${msg}`;
      try {
        await this.#deps.cloudClient.updateBridgeJob(job.job_id, {
          status: 'FAILED',
          error_message: msg.slice(0, 480),
          build_state: 'ERROR',
          status_message: this.#state.statusMessage,
        });
      } catch {
        // Ignore secondary failure while reporting error
      }
    } finally {
      this.#processingJob = false;
    }
  }
}
