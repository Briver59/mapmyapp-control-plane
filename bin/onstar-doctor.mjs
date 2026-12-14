import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { scanWorkspaceForSecrets } from './github-autopilot.mjs';
import { probeLocalPreviewUrl, sanitizeLocalPreviewUrl } from './autopilot-bridge.mjs';

const PROTECTED_BRANCHES = new Set([
  'main',
  'master',
  'dev',
  'dev-clean',
  'codex/governed-brp-packet-engine-backup',
]);

function runGitSync(cwd, args) {
  try {
    const out = execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
      timeout: 8_000,
    });
    return { ok: true, out: String(out || '').trim(), err: '' };
  } catch (err) {
    return {
      ok: false,
      out: '',
      err: String(err?.stderr || err?.message || 'Git command failed').trim(),
    };
  }
}

export function listRecentSaveGames(workspacePath, limit = 5) {
  if (!workspacePath || !fs.existsSync(workspacePath)) {
    return { isGitRepo: false, branch: null, protectedBranch: false, dirtyCount: 0, commits: [] };
  }
  const branchRes = runGitSync(workspacePath, ['rev-parse', '--abbrev-ref', 'HEAD']);
  if (!branchRes.ok || !branchRes.out) {
    return { isGitRepo: false, branch: null, protectedBranch: false, dirtyCount: 0, commits: [] };
  }
  const branch = branchRes.out.trim();
  const statusRes = runGitSync(workspacePath, ['status', '--porcelain']);
  const dirtyCount = statusRes.ok && statusRes.out ? statusRes.out.split(/\r?\n/).filter(Boolean).length : 0;

  const logRes = runGitSync(workspacePath, [
    'log',
    `-n${Math.max(1, Math.min(10, Number(limit) || 5))}`,
    '--pretty=format:%h%x1f%H%x1f%cr%x1f%s',
  ]);
  const commits = [];
  if (logRes.ok && logRes.out) {
    for (const line of logRes.out.split(/\r?\n/)) {
      if (!line.trim()) continue;
      const [shortSha, fullSha, relTime, ...msgParts] = line.split('\x1f');
      if (shortSha && fullSha) {
        commits.push({
          shortSha: shortSha.trim(),
          fullSha: fullSha.trim(),
          relativeTime: (relTime || '').trim(),
          message: msgParts.join(' ').trim().slice(0, 110),
        });
      }
    }
  }
  return {
    isGitRepo: true,
    branch,
    protectedBranch: PROTECTED_BRANCHES.has(branch),
    dirtyCount,
    commits,
  };
}

function readCandidateServerText(workspacePath) {
  const candidates = [
    'src/server.mjs',
    'src/server.js',
    'src/server.ts',
    'src/index.mjs',
    'src/index.js',
    'src/index.ts',
    'src/config.mjs',
    'src/config.js',
    'src/config.ts',
    'src/config/runtime-config.mjs',
    'src/config/runtime-config.js',
    'src/config/runtime-config.ts',
    'server.mjs',
    'server.js',
    'index.mjs',
    'index.js',
    'app.py',
    'main.py',
    'main.go',
    'Dockerfile',
  ];
  const configDir = path.join(workspacePath, 'src', 'config');
  try {
    if (fs.existsSync(configDir) && fs.statSync(configDir).isDirectory()) {
      for (const entry of fs.readdirSync(configDir)) {
        if (/\.(?:mjs|js|ts)$/i.test(entry)) {
          candidates.push(path.join('src', 'config', entry));
        }
      }
    }
  } catch {
    // Ignore unreadable config directory
  }
  const seen = new Set();
  let combined = '';
  for (const rel of candidates) {
    if (seen.has(rel)) continue;
    seen.add(rel);
    const full = path.join(workspacePath, rel);
    try {
      if (fs.existsSync(full) && fs.statSync(full).isFile()) {
        const text = fs.readFileSync(full, 'utf8');
        const chunk =
          text.length > 48_000 ? `${text.slice(0, 24_000)}\n${text.slice(-24_000)}` : text;
        combined += `\n/* ${rel} */\n` + chunk;
      }
    } catch {
      // Ignore unreadable file
    }
  }
  return combined;
}

function hasBuiltAppFiles(dir) {
  if (!dir || !fs.existsSync(dir)) return false;
  return (
    fs.existsSync(path.join(dir, 'package.json')) ||
    fs.existsSync(path.join(dir, 'requirements.txt')) ||
    fs.existsSync(path.join(dir, 'go.mod')) ||
    fs.existsSync(path.join(dir, 'Dockerfile'))
  );
}

/**
 * If a workspace points at a suffixed Blueprint starter folder (e.g., "my-app-2187")
 * that only holds Blueprint docs while the built app lives in the sibling "my-app" folder,
 * automatically inspect the built app folder so founders never see false 1/5 alarms.
 */
export function resolveBuiltWorkspacePath(workspacePath) {
  if (!workspacePath || !fs.existsSync(workspacePath)) {
    return { effectivePath: workspacePath, appBuilt: false, resolvedFromSibling: false };
  }
  if (hasBuiltAppFiles(workspacePath)) {
    return { effectivePath: workspacePath, appBuilt: true, resolvedFromSibling: false };
  }
  const baseName = path.basename(workspacePath);
  const stripped = baseName.replace(/-\d{3,6}$/, '');
  if (stripped && stripped !== baseName) {
    const sibling = path.join(path.dirname(workspacePath), stripped);
    if (hasBuiltAppFiles(sibling)) {
      return { effectivePath: sibling, appBuilt: true, resolvedFromSibling: true };
    }
  }
  return { effectivePath: workspacePath, appBuilt: false, resolvedFromSibling: false };
}

export async function evaluateCloudRunPreflight(workspacePath, gitInfo = null) {
  if (!workspacePath || !fs.existsSync(workspacePath)) {
    return {
      readyCount: 0,
      totalCount: 5,
      allReady: false,
      appNotBuiltYet: true,
      autoFixPrompt: null,
      items: [
        {
          id: 'workspace',
          label: 'App folder connected',
          ok: false,
          detail: 'Open or link your app folder first so Launch Doctor can check it.',
        },
      ],
    };
  }

  const resolved = resolveBuiltWorkspacePath(workspacePath);
  const targetDir = resolved.effectivePath;
  const git = gitInfo || listRecentSaveGames(targetDir, 5);
  const serverText = readCandidateServerText(targetDir);
  const hasPortBinding =
    /process\.env\.PORT|\bPORT\b|os\.environ\.get\(\s*['"]PORT['"]|os\.Getenv\(\s*"PORT"/i.test(
      serverText,
    );
  const hasZeroBind = /0\.0\.0\.0/.test(serverText);
  const pillar1Ok = hasPortBinding && hasZeroBind;

  const hasDockerfile = fs.existsSync(path.join(targetDir, 'Dockerfile'));
  const hasPkg = fs.existsSync(path.join(targetDir, 'package.json'));
  const hasPy = fs.existsSync(path.join(targetDir, 'requirements.txt'));
  const hasGo = fs.existsSync(path.join(targetDir, 'go.mod'));
  const hasIgnore =
    fs.existsSync(path.join(targetDir, '.gcloudignore')) ||
    fs.existsSync(path.join(targetDir, '.dockerignore'));
  const pillar2Ok = (hasDockerfile || hasPkg || hasPy || hasGo) && hasIgnore;

  const secretScan = await scanWorkspaceForSecrets(targetDir);
  const pillar3Ok = Boolean(secretScan?.clean);

  const hasCompose =
    fs.existsSync(path.join(targetDir, 'docker-compose.yml')) ||
    fs.existsSync(path.join(targetDir, 'docker-compose.yaml'));
  const pillar4Ok = (hasPkg || hasPy || hasGo || hasDockerfile) && !hasCompose;

  const pillar5Ok = Boolean(git.isGitRepo && !git.protectedBranch && git.dirtyCount === 0);

  const items = [
    {
      id: 'port_host',
      label: 'Cloud Hosting Connection',
      ok: pillar1Ok,
      detail: pillar1Ok
        ? 'Ready to welcome visitors on Google Cloud ✓'
        : 'Needs a quick cloud connection tweak so Google Cloud can open your app. Click Auto-Fix below.',
    },
    {
      id: 'container_hygiene',
      label: 'Clean Upload Package',
      ok: pillar2Ok,
      detail: pillar2Ok
        ? 'Packaged cleanly — private and temporary files will stay out of the upload ✓'
        : 'Needs a quick packing rule so private files stay off the cloud. Click Auto-Fix below.',
    },
    {
      id: 'zero_secrets',
      label: 'Private Keys Protected',
      ok: pillar3Ok,
      detail: pillar3Ok
        ? 'All clear ✓ — zero passwords or secret keys found in your app files.'
        : 'Spotted a possible password or secret key inside your app files. Click Auto-Fix below to move it safely.',
    },
    {
      id: 'starter_tier_fit',
      label: 'Free Starter Tier Fit',
      ok: pillar4Ok,
      detail: pillar4Ok
        ? 'Lightweight single-app setup — fits Google Cloud Free Starter Tier ✓'
        : hasCompose
          ? 'Your app includes extra multi-server settings — click Auto-Fix to simplify it for Free Starter Tier.'
          : 'Needs a startup file so Google Cloud knows how to launch your app. Click Auto-Fix below.',
    },
    {
      id: 'clean_save_game',
      label: 'Safety Save-Game',
      ok: pillar5Ok,
      detail: pillar5Ok
        ? `Clean save-game ready on "${git.branch}" — you can undo anytime ✓`
        : !git.isGitRepo
          ? 'No save-game history created yet — click Auto-Fix to save your first safety checkpoint.'
          : git.protectedBranch
            ? `Currently on protected branch "${git.branch}" — click Auto-Fix to move to a safe working branch.`
            : `${git.dirtyCount} unsaved change(s) — click Auto-Fix to save a clean safety checkpoint.`,
    },
  ];

  const fixTasks = [];
  if (!pillar1Ok) {
    fixTasks.push(
      'Ensure the app server reads process.env.PORT (or PORT) and listens on 0.0.0.0 when running in Google Cloud Run.',
    );
  }
  if (!pillar2Ok) {
    fixTasks.push(
      'Add a clean .gcloudignore (and .dockerignore if using a Dockerfile) excluding .git, .env*, node_modules, and local temp files.',
    );
  }
  if (!pillar3Ok) {
    const formattedFindings = (secretScan?.findings || [])
      .slice(0, 2)
      .map((f) =>
        typeof f === 'string'
          ? f
          : `${f?.file || 'project file'}${f?.reason ? ` (${f.reason})` : ''}`,
      )
      .join('; ');
    fixTasks.push(
      `Remove any hardcoded secrets or API keys from project files and read them from environment variables instead${formattedFindings ? ` (${formattedFindings})` : ''}.`,
    );
  }
  if (!pillar4Ok) {
    fixTasks.push(
      'Ensure the project has a clean single-service runtime manifest (package.json / Dockerfile) compatible with Google Cloud Run Starter Tier.',
    );
  }
  if (!pillar5Ok) {
    fixTasks.push(
      'Ensure the repo is on a feature/* branch with all changes cleanly committed as a local save-game (do NOT push to GitHub).',
    );
  }

  const readyCount = items.filter((i) => i.ok).length;
  const appNotBuiltYet = !resolved.appBuilt;
  const autoFixPrompt =
    !appNotBuiltYet && fixTasks.length > 0
      ? `Please prepare the app in "${targetDir}" for 1-click Google Cloud Launch by fixing these Launch Doctor items (plain-English summary when done; do NOT push to GitHub or deploy yet):\n${fixTasks.map((t, i) => `${i + 1}. ${t}`).join('\n')}`
      : null;

  return {
    readyCount,
    totalCount: items.length,
    allReady: readyCount === items.length,
    appNotBuiltYet,
    scannedFolderName: path.basename(targetDir),
    autoFixPrompt,
    items,
  };
}

export async function runOnStarDoctorCheck({
  workspacePath,
  isSignedIn,
  cloudAudit,
  previewUrl,
  previewHealthy,
}) {
  const safePreviewUrl = sanitizeLocalPreviewUrl(previewUrl);
  const livePreviewOk = safePreviewUrl
    ? await probeLocalPreviewUrl(safePreviewUrl, 1_500)
    : Boolean(previewHealthy);
  const resolved = resolveBuiltWorkspacePath(workspacePath);
  const targetDir = resolved.effectivePath;
  const git = listRecentSaveGames(targetDir, 5);
  const cloudRunPreflight = await evaluateCloudRunPreflight(targetDir, git);

  const checks = [
    {
      id: 'mapmyapp_connection',
      label: 'MapMyApp Cloud Sync',
      ok: Boolean(isSignedIn),
      detail: isSignedIn
        ? cloudAudit
          ? `Connected ✓ — ${cloudAudit.sealedCount} of ${cloudAudit.totalSlices} steps verified.`
          : 'Connected to MapMyApp.ai ✓'
        : 'Session paused after restart — click Connect to MapMyApp (1 click) to reconnect.',
    },
    {
      id: 'live_preview',
      label: 'Live App Preview',
      ok: Boolean(safePreviewUrl && livePreviewOk),
      detail:
        safePreviewUrl && livePreviewOk
          ? `Running smoothly at ${safePreviewUrl} ✓`
          : safePreviewUrl
            ? 'Your preview went to sleep — click Wake Up Preview below.'
            : cloudRunPreflight.appNotBuiltYet
              ? 'Preview will turn on automatically once your first app step is built.'
              : 'Preview is paused — click Start Live Preview below to open your app.',
    },
    {
      id: 'save_game_safety',
      label: 'Undo Safety Net',
      ok: Boolean(git.isGitRepo && git.commits.length > 0 && !git.protectedBranch),
      detail:
        git.isGitRepo && git.commits.length > 0
          ? `${git.commits.length} save-game(s) stored safely${git.dirtyCount > 0 ? ` (${git.dirtyCount} unsaved edit(s))` : ' — all changes saved ✓'}.`
          : cloudRunPreflight.appNotBuiltYet
            ? 'Your first safety save-game will be created automatically once building starts.'
            : 'No save-game stored yet — click Auto-Fix below to save your first checkpoint.',
    },
  ];

  const attentionCount = cloudRunPreflight.appNotBuiltYet
    ? isSignedIn
      ? 0
      : 1
    : checks.filter((c) => !c.ok).length + (cloudRunPreflight.totalCount - cloudRunPreflight.readyCount);

  return {
    checkedAt: new Date().toISOString(),
    overall: attentionCount === 0 ? 'HEALTHY' : 'NEEDS_ATTENTION',
    headline:
      cloudRunPreflight.appNotBuiltYet
        ? 'Connected & waiting for your app files — finish building Step 1 first, then re-check!'
        : attentionCount === 0
          ? 'All systems green ✓ — connected, preview live, and 5/5 ready to launch!'
          : !isSignedIn
            ? 'Session paused — click Connect to MapMyApp to wake Autopilot back up.'
            : safePreviewUrl && !livePreviewOk
              ? 'Your local preview went to sleep — click Wake Up Preview (1 click) to bring it right back.'
              : cloudRunPreflight.allReady
                ? 'Launch checks are 5/5 green ✓ — click Start Live Preview to test your app.'
                : `${cloudRunPreflight.readyCount} of ${cloudRunPreflight.totalCount} launch checks ready — click Auto-Fix below and we will handle the rest!`,
    scannedFolderName: cloudRunPreflight.scannedFolderName || null,
    appNotBuiltYet: Boolean(cloudRunPreflight.appNotBuiltYet),
    previewUrl: safePreviewUrl,
    previewHealthy: Boolean(safePreviewUrl && livePreviewOk),
    checks,
    cloudRunPreflight,
    saveGames: git.commits,
    gitBranch: git.branch,
    protectedBranch: git.protectedBranch,
    dirtyCount: git.dirtyCount,
  };
}

export function rollbackToSaveGame({ workspacePath, targetSha }) {
  if (!workspacePath || !fs.existsSync(workspacePath)) {
    throw new Error('Link a local project folder first before rolling back.');
  }
  const sha = String(targetSha || '').trim();
  if (!/^[0-9a-f]{7,40}$/i.test(sha)) {
    throw new Error('Pick a valid save-game commit from the list first.');
  }
  const git = listRecentSaveGames(workspacePath, 10);
  if (!git.isGitRepo || !git.branch) {
    throw new Error('This project folder does not have Git save-games initialized yet.');
  }
  if (git.protectedBranch) {
    throw new Error(`Undo is blocked on protected branch "${git.branch}". Switch to a feature/* branch first.`);
  }
  const verifyRes = runGitSync(workspacePath, ['cat-file', '-t', sha]);
  if (!verifyRes.ok || verifyRes.out !== 'commit') {
    throw new Error(`Save-game "${sha}" was not found in this folder's Git history.`);
  }

  // Always preserve current state before rolling back so even an Undo can be undone!
  const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
  const backupBranch = `backup/before-undo-${stamp}`;
  if (git.dirtyCount > 0) {
    const stashRes = runGitSync(workspacePath, [
      'stash',
      'push',
      '-u',
      '-m',
      `Launch Doctor automatic safety stash before undo to ${sha.slice(0, 7)}`,
    ]);
    if (!stashRes.ok) {
      throw new Error(`Could not safely stash uncommitted edits first: ${stashRes.err}`);
    }
  }
  const backupRes = runGitSync(workspacePath, ['branch', backupBranch, 'HEAD']);
  if (!backupRes.ok) {
    throw new Error(`Could not create safety backup branch first: ${backupRes.err}`);
  }
  const resetRes = runGitSync(workspacePath, ['reset', '--hard', sha]);
  if (!resetRes.ok) {
    throw new Error(`Could not restore save-game ${sha.slice(0, 7)}: ${resetRes.err}`);
  }
  const newHead = runGitSync(workspacePath, ['rev-parse', '--short', 'HEAD']);
  return {
    ok: true,
    restoredSha: newHead.ok ? newHead.out : sha.slice(0, 7),
    backupBranch,
    branch: git.branch,
    message: `Restored save-game ${sha.slice(0, 7)} cleanly ✓ (previous state backed up safely on branch "${backupBranch}").`,
  };
}
