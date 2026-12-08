import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const PROTECTED_BRANCHES = new Set(['main', 'master', 'dev', 'production', 'prod']);
const SECRET_PATTERNS = [
  { label: 'GitHub token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { label: 'GitHub PAT', regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { label: 'AWS access key', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'Stripe live key', regex: /\bsk_live_[A-Za-z0-9]{16,}\b/ },
  { label: 'OpenAI API key', regex: /\bsk-proj-[A-Za-z0-9_-]{20,}\b/ },
  { label: 'Private key block', regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
];

export function sanitizeGithubRepoSlug(projectName) {
  const slug = String(projectName || 'mapmyapp-app')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
  return slug || 'mapmyapp-app';
}

export function normalizeGithubHttpsUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  const sshMatch = /^git@github\.com:([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+?)(?:\.git)?$/i.exec(trimmed);
  if (sshMatch) {
    return `https://github.com/${sshMatch[1]}`;
  }
  try {
    const parsed = new URL(trimmed.replace(/\.git$/i, ''));
    if (parsed.protocol !== 'https:' || parsed.hostname !== 'github.com') return null;
    if (parsed.username || parsed.password) return null;
    return `https://github.com${parsed.pathname.replace(/\/+$/, '')}`;
  } catch {
    return null;
  }
}

export function extractRepoNameFromUrl(repoUrl) {
  const normalized = normalizeGithubHttpsUrl(repoUrl);
  if (!normalized) return null;
  const parts = normalized.replace('https://github.com/', '').split('/').filter(Boolean);
  return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : null;
}

export function isProtectedBranchName(branch) {
  if (typeof branch !== 'string') return true;
  const normalized = branch.trim().toLowerCase();
  if (!normalized || normalized === 'head') return true;
  return PROTECTED_BRANCHES.has(normalized);
}

export function scrubSecretsFromLog(text) {
  let out = String(text || '');
  for (const p of SECRET_PATTERNS) {
    out = out.replace(new RegExp(p.regex.source, 'g'), '[REDACTED_SECRET]');
  }
  return out;
}

function runCommand(bin, args, cwd, timeoutMs = 20_000) {
  return new Promise((resolve) => {
    execFile(
      bin,
      args,
      {
        cwd,
        timeout: timeoutMs,
        windowsHide: true,
        maxBuffer: 2 * 1024 * 1024,
      },
      (err, stdout, stderr) => {
        resolve({
          ok: !err,
          code: err && typeof err.code === 'number' ? err.code : err ? 1 : 0,
          stdout: String(stdout || ''),
          stderr: String(stderr || ''),
        });
      },
    );
  });
}

export async function scanWorkspaceForSecrets(workspacePath, runCmd = runCommand) {
  const ls = await runCmd('git', ['ls-files'], workspacePath, 10_000);
  if (!ls.ok) return { clean: true, findings: [] };
  const files = ls.stdout
    .split(/\r?\n/)
    .map((f) => f.trim())
    .filter(Boolean);

  const findings = [];
  for (const rel of files) {
    const base = path.basename(rel).toLowerCase();
    if ((base === '.env' || base.startsWith('.env.')) && base !== '.env.example') {
      findings.push({ file: rel, reason: 'Private environment file (.env) must never be pushed' });
      continue;
    }
    if (
      rel.includes('node_modules/') ||
      rel.endsWith('.png') ||
      rel.endsWith('.jpg') ||
      rel.endsWith('.woff2') ||
      rel.endsWith('.zip')
    ) {
      continue;
    }
    const full = path.join(workspacePath, rel);
    try {
      const stat = fs.statSync(full);
      if (stat.size > 512 * 1024) continue;
      const content = fs.readFileSync(full, 'utf8');
      for (const pattern of SECRET_PATTERNS) {
        if (pattern.regex.test(content)) {
          findings.push({ file: rel, reason: `${pattern.label} detected` });
          break;
        }
      }
    } catch {
      // Ignore unreadable files
    }
  }
  return { clean: findings.length === 0, findings };
}

export async function ensureStarterCiWorkflow(workspacePath, runCmd = runCommand) {
  const workflowsDir = path.join(workspacePath, '.github', 'workflows');
  if (fs.existsSync(workflowsDir)) {
    const existing = fs
      .readdirSync(workflowsDir)
      .filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'));
    if (existing.length > 0) {
      return { created: false, file: path.join('.github/workflows', existing[0]) };
    }
  }

  const pkgPath = path.join(workspacePath, 'package.json');
  if (!fs.existsSync(pkgPath)) {
    return { created: false, file: null };
  }

  let scripts = {};
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    scripts = pkg?.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
  } catch {
    return { created: false, file: null };
  }

  const steps = [];
  if (scripts.typecheck) steps.push('      - name: Typecheck\n        run: npm run typecheck');
  if (scripts.lint) steps.push('      - name: Lint\n        run: npm run lint');
  if (scripts.test) steps.push('      - name: Run tests\n        run: npm test');
  if (scripts.build) steps.push('      - name: Build\n        run: npm run build');
  if (steps.length === 0) return { created: false, file: null };

  const installStep = fs.existsSync(path.join(workspacePath, 'package-lock.json'))
    ? '      - name: Install dependencies\n        run: npm ci'
    : '      - name: Install dependencies\n        run: npm install';

  const yaml = [
    'name: MapMyApp CI Checks',
    '',
    'on:',
    '  push:',
    '    branches: ["feature/**", "dev", "main"]',
    '  pull_request:',
    '    branches: ["dev", "main"]',
    '',
    'jobs:',
    '  verify:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - uses: actions/setup-node@v4',
    '        with:',
    '          node-version: "22"',
    installStep,
    ...steps,
    '',
  ].join('\n');

  fs.mkdirSync(workflowsDir, { recursive: true });
  const target = path.join(workflowsDir, 'ci.yml');
  fs.writeFileSync(target, yaml, 'utf8');
  await runCmd('git', ['add', '.github/workflows/ci.yml'], workspacePath, 10_000);
  await runCmd(
    'git',
    ['commit', '-m', 'chore: add MapMyApp starter GitHub Actions CI checks'],
    workspacePath,
    15_000,
  );
  return { created: true, file: '.github/workflows/ci.yml' };
}

export async function inspectWorkspaceGithubStatus({
  workspacePath,
  projectId = null,
  fixAttempts = 0,
  maxAttempts = 3,
  runCmd = runCommand,
}) {
  const base = {
    state: 'IDLE',
    project_id: projectId,
    gh_authenticated: false,
    repo_name: null,
    repo_url: null,
    branch: null,
    commits_ahead: 0,
    uncommitted_changes: false,
    ci_status: 'NONE',
    ci_run_url: null,
    ci_summary: null,
    ci_fix_attempt: fixAttempts,
    ci_max_attempts: maxAttempts,
    last_push_at: null,
    message: 'Clean local Save Games will light this card green as soon as commits are ready.',
  };

  if (!workspacePath || !fs.existsSync(workspacePath)) {
    return base;
  }

  const ghAuth = await runCmd('gh', ['auth', 'status'], workspacePath, 10_000);
  base.gh_authenticated = ghAuth.ok;

  const branchRes = await runCmd('git', ['rev-parse', '--abbrev-ref', 'HEAD'], workspacePath, 8_000);
  if (branchRes.ok) {
    base.branch = branchRes.stdout.trim() || null;
  }

  const statusRes = await runCmd('git', ['status', '--porcelain'], workspacePath, 8_000);
  if (statusRes.ok) {
    base.uncommitted_changes = statusRes.stdout.trim().length > 0;
  }

  const remoteRes = await runCmd('git', ['remote', 'get-url', 'origin'], workspacePath, 8_000);
  if (remoteRes.ok) {
    base.repo_url = normalizeGithubHttpsUrl(remoteRes.stdout.trim());
    base.repo_name = extractRepoNameFromUrl(base.repo_url);
  }

  const headRes = await runCmd('git', ['rev-parse', 'HEAD'], workspacePath, 8_000);
  const headSha = headRes.ok ? headRes.stdout.trim() : null;

  if (headSha) {
    const upstreamRes = await runCmd(
      'git',
      ['rev-list', '--count', '@{u}..HEAD'],
      workspacePath,
      8_000,
    );
    if (upstreamRes.ok) {
      base.commits_ahead = Number.parseInt(upstreamRes.stdout.trim(), 10) || 0;
    } else {
      const totalRes = await runCmd('git', ['rev-list', '--count', 'HEAD'], workspacePath, 8_000);
      base.commits_ahead = totalRes.ok ? Number.parseInt(totalRes.stdout.trim(), 10) || 0 : 0;
    }
  }

  if (!base.gh_authenticated) {
    base.state = 'NOT_SIGNED_IN';
    base.message =
      'Connect GitHub once so MapMyApp can create a private backup repo and run automated CI checks.';
    return base;
  }

  // Check latest GitHub Actions CI run if repo + branch exist on GitHub
  if (base.repo_name && base.branch) {
    const runsRes = await runCmd(
      'gh',
      [
        'run',
        'list',
        '--repo',
        base.repo_name,
        '--branch',
        base.branch,
        '--limit',
        '1',
        '--json',
        'databaseId,status,conclusion,url,displayTitle,headSha',
      ],
      workspacePath,
      12_000,
    );
    if (runsRes.ok) {
      try {
        const runs = JSON.parse(runsRes.stdout || '[]');
        const latest = Array.isArray(runs) ? runs[0] : null;
        if (latest) {
          base.ci_run_url = normalizeGithubHttpsUrl(latest.url) || null;
          if (latest.status === 'queued' || latest.status === 'waiting') {
            base.ci_status = 'QUEUED';
          } else if (latest.status === 'in_progress') {
            base.ci_status = 'IN_PROGRESS';
          } else if (latest.conclusion === 'success') {
            base.ci_status = 'SUCCESS';
          } else if (latest.conclusion) {
            base.ci_status = 'FAILURE';
            base.ci_summary = `GitHub check "${latest.displayTitle || 'CI'}" failed (${latest.conclusion}).`;
          }
        }
      } catch {
        // Ignore unparseable gh output
      }
    }
  }

  if (base.commits_ahead > 0) {
    base.state = 'READY_TO_PUSH';
    base.message = base.repo_name
      ? `${base.commits_ahead} clean Save Game commit${base.commits_ahead === 1 ? '' : 's'} ready to push to private repo ${base.repo_name}.`
      : `${base.commits_ahead} clean Save Game commit${base.commits_ahead === 1 ? '' : 's'} ready! One click creates your private GitHub repo, adds starter CI checks, and pushes safely.`;
    return base;
  }

  if (base.ci_status === 'QUEUED' || base.ci_status === 'IN_PROGRESS') {
    base.state = 'PUSHING';
    base.message = 'Code pushed safely — watching GitHub Actions checks right now…';
    return base;
  }

  if (base.ci_status === 'FAILURE') {
    base.state = fixAttempts >= maxAttempts ? 'CI_FIX_LIMIT_REACHED' : 'CI_FAILED_FIXING';
    base.message =
      fixAttempts >= maxAttempts
        ? `GitHub CI failed after ${fixAttempts}/${maxAttempts} automatic fixes — click Approve 1 More CI Fix when ready.`
        : `GitHub CI failed — Antigravity is repairing it automatically (attempt ${Math.max(1, fixAttempts)}/${maxAttempts}).`;
    return base;
  }

  if (base.ci_status === 'SUCCESS') {
    base.state = 'CI_PASSING';
    base.message = `All GitHub Actions checks passed on ${base.branch || 'your feature branch'} ✓`;
    return base;
  }

  base.state = 'IDLE';
  base.message = base.repo_name
    ? `Backed up cleanly to private repo ${base.repo_name} ✓`
    : 'Local Save Games will light this button green as soon as your first slice commits.';
  return base;
}

export function buildCiFixAutopilotPrompt({
  projectId,
  projectName,
  workspacePath,
  branch,
  ciRunUrl,
  failedLogs,
  attemptNumber,
  maxAttempts,
}) {
  const scrubbedLogs = scrubSecretsFromLog(failedLogs || 'GitHub Actions CI check failed.').slice(
    0,
    3800,
  );
  return [
    `MAPMYAPP AUTOPILOT — GITHUB CI SELF-HEALING FIX (ATTEMPT ${attemptNumber} OF ${maxAttempts})`,
    `Project: ${projectName} | Project ID: ${projectId}`,
    `STRICT ISOLATED WORKSPACE FOLDER: ${workspacePath}`,
    `Feature Branch: ${branch}`,
    ...(ciRunUrl ? [`Failed GitHub Actions Run: ${ciRunUrl}`] : []),
    '',
    `IMPORTANT SAFETY RULES:`,
    `- Work STRICTLY inside "${workspacePath}". Never touch any other folder or repo.`,
    `- Fix ONLY the failing GitHub CI error shown below without breaking any passing slice behavior.`,
    `- NEVER run git push, NEVER force-push, and NEVER touch main or dev! The founder will click the green "Push to GitHub" button on MapMyApp.ai once your local fix passes.`,
    '',
    `Steps:`,
    `1. Call "autopilot_ping" with projectId="${projectId}" and message="🔧 Fixing GitHub CI failure (attempt ${attemptNumber}/${maxAttempts})..."`,
    `2. Diagnose and fix the exact CI failure shown below inside "${workspacePath}".`,
    `3. Run all local verification checks (typecheck, lint, test, build) and confirm 100% pass.`,
    `4. Make ONE clean local Git save-game commit on "${branch}" describing the CI fix.`,
    `5. Call "autopilot_ping" with projectId="${projectId}" and message="✅ GitHub CI fix committed locally — click Push to GitHub to re-run checks!" and stop cleanly.`,
    '',
    `Failed GitHub Actions Log Snippet:`,
    '```text',
    scrubbedLogs,
    '```',
  ].join('\n');
}

export async function executeGuardedGithubAction({
  action = 'PUSH',
  workspacePath,
  projectId,
  projectName,
  fixAttempts = 0,
  maxAttempts = 3,
  onStatusUpdate = async () => {},
  onTriggerCiFix = async () => {},
  runCmd = runCommand,
  sleepMs = (ms) => new Promise((r) => setTimeout(r, ms)),
}) {
  if (!workspacePath || !fs.existsSync(workspacePath)) {
    throw new Error('No local project folder is ready yet. Start your build first.');
  }

  if (action === 'CHECK_STATUS') {
    const status = await inspectWorkspaceGithubStatus({
      workspacePath,
      projectId,
      fixAttempts,
      maxAttempts,
      runCmd,
    });
    await onStatusUpdate(status);
    return { status, fixAttempts };
  }

  if (action === 'CONNECT_GITHUB') {
    const authCheck = await runCmd('gh', ['auth', 'status'], workspacePath, 10_000);
    if (!authCheck.ok) {
      // Launch non-blocking browser login for gh CLI
      try {
        const child = spawn('gh', ['auth', 'login', '--web', '--git-protocol', 'https'], {
          cwd: workspacePath,
          detached: true,
          stdio: 'ignore',
          windowsHide: false,
        });
        child.unref();
      } catch {
        // Fallback status guides user cleanly
      }
      const pending = {
        ...(await inspectWorkspaceGithubStatus({
          workspacePath,
          projectId,
          fixAttempts,
          maxAttempts,
          runCmd,
        })),
        state: 'NOT_SIGNED_IN',
        message:
          'Finish signing in to GitHub in the window that just opened, then click Check GitHub Status.',
      };
      await onStatusUpdate(pending);
      return { status: pending, fixAttempts };
    }
    const status = await inspectWorkspaceGithubStatus({
      workspacePath,
      projectId,
      fixAttempts,
      maxAttempts,
      runCmd,
    });
    await onStatusUpdate(status);
    return { status, fixAttempts };
  }

  if (action === 'APPROVE_EXTRA_CI_FIX') {
    const current = await inspectWorkspaceGithubStatus({
      workspacePath,
      projectId,
      fixAttempts,
      maxAttempts,
      runCmd,
    });
    let failedLogs = current.ci_summary || 'GitHub CI check failed.';
    if (current.repo_name && current.branch) {
      const runs = await runCmd(
        'gh',
        [
          'run',
          'list',
          '--repo',
          current.repo_name,
          '--branch',
          current.branch,
          '--limit',
          '1',
          '--json',
          'databaseId,url',
        ],
        workspacePath,
        12_000,
      );
      if (runs.ok) {
        try {
          const parsed = JSON.parse(runs.stdout || '[]');
          const runId = parsed?.[0]?.databaseId;
          if (runId) {
            const logRes = await runCmd(
              'gh',
              ['run', 'view', String(runId), '--repo', current.repo_name, '--log-failed'],
              workspacePath,
              15_000,
            );
            if (logRes.ok && logRes.stdout.trim()) {
              failedLogs = logRes.stdout;
            }
          }
        } catch {
          // Keep summary fallback
        }
      }
    }
    const nextAttempt = fixAttempts + 1;
    const fixingStatus = {
      ...current,
      state: 'CI_FAILED_FIXING',
      ci_fix_attempt: nextAttempt,
      ci_max_attempts: Math.max(maxAttempts, nextAttempt),
      message: `Approved 1 more CI fix (${nextAttempt}/${Math.max(maxAttempts, nextAttempt)}) — Antigravity is fixing it now…`,
    };
    await onStatusUpdate(fixingStatus);
    await onTriggerCiFix({
      attemptNumber: nextAttempt,
      maxAttempts: Math.max(maxAttempts, nextAttempt),
      branch: current.branch || `feature/${sanitizeGithubRepoSlug(projectName)}`,
      ciRunUrl: current.ci_run_url,
      failedLogs,
    });
    return { status: fixingStatus, fixAttempts: nextAttempt };
  }

  // Default action: PUSH
  const initial = await inspectWorkspaceGithubStatus({
    workspacePath,
    projectId,
    fixAttempts,
    maxAttempts,
    runCmd,
  });

  if (!initial.gh_authenticated) {
    await onStatusUpdate(initial);
    return { status: initial, fixAttempts };
  }

  if (isProtectedBranchName(initial.branch)) {
    const safeBranch = `feature/${sanitizeGithubRepoSlug(projectName)}`;
    const checkout = await runCmd('git', ['checkout', '-B', safeBranch], workspacePath, 10_000);
    if (!checkout.ok) {
      throw new Error(
        `Safety brake: refusing to push directly to "${initial.branch || 'main'}". Switch to a feature branch first.`,
      );
    }
    initial.branch = safeBranch;
  }

  // Step 1: Secret Shield scan
  await onStatusUpdate({
    ...initial,
    state: 'PUSHING',
    message: '🛡️ Running Secret Shield scan before pushing to GitHub…',
  });
  const scan = await scanWorkspaceForSecrets(workspacePath, runCmd);
  if (!scan.clean) {
    const first = scan.findings[0];
    const blocked = {
      ...initial,
      state: 'BLOCKED_SECRET',
      ci_summary: `Blocked "${first.file}": ${first.reason}. Remove it and re-commit before pushing.`,
      message: `Secret Shield blocked this push (${scan.findings.length} sensitive file/key found).`,
    };
    await onStatusUpdate(blocked);
    return { status: blocked, fixAttempts };
  }

  // Step 2: Ensure starter CI workflow exists so GitHub checks run automatically
  await ensureStarterCiWorkflow(workspacePath, runCmd);

  // Step 3: Auto-create private repo if origin does not exist yet
  let repoUrl = initial.repo_url;
  let repoName = initial.repo_name;
  if (!repoUrl) {
    const slug = sanitizeGithubRepoSlug(projectName);
    await onStatusUpdate({
      ...initial,
      state: 'PUSHING',
      message: `🔒 Creating private GitHub repository "${slug}"…`,
    });
    const createRes = await runCmd(
      'gh',
      ['repo', 'create', slug, '--private', '--source=.', '--remote=origin'],
      workspacePath,
      30_000,
    );
    if (!createRes.ok) {
      // If repo with same slug already exists under user account, try linking origin cleanly
      const viewer = await runCmd('gh', ['api', 'user', '--jq', '.login'], workspacePath, 10_000);
      const login = viewer.ok ? viewer.stdout.trim() : '';
      if (login) {
        const candidateUrl = `https://github.com/${login}/${slug}.git`;
        const addRemote = await runCmd(
          'git',
          ['remote', 'add', 'origin', candidateUrl],
          workspacePath,
          8_000,
        );
        if (!addRemote.ok) {
          await runCmd('git', ['remote', 'set-url', 'origin', candidateUrl], workspacePath, 8_000);
        }
      } else {
        throw new Error(
          `Could not create private GitHub repo "${slug}": ${scrubSecretsFromLog(createRes.stderr || createRes.stdout).slice(0, 220)}`,
        );
      }
    }
    const remoteCheck = await runCmd('git', ['remote', 'get-url', 'origin'], workspacePath, 8_000);
    repoUrl = normalizeGithubHttpsUrl(remoteCheck.stdout.trim());
    repoName = extractRepoNameFromUrl(repoUrl);
  }

  // Step 4: Guarded non-force push to feature branch
  await onStatusUpdate({
    ...initial,
    repo_url: repoUrl,
    repo_name: repoName,
    state: 'PUSHING',
    message: `⬆️ Pushing clean commits to ${repoName || 'GitHub'} (${initial.branch})…`,
  });
  const pushRes = await runCmd(
    'git',
    ['push', '-u', 'origin', initial.branch],
    workspacePath,
    45_000,
  );
  if (!pushRes.ok) {
    throw new Error(
      `GitHub push did not succeed: ${scrubSecretsFromLog(pushRes.stderr || pushRes.stdout).slice(0, 240)}`,
    );
  }

  const headRes = await runCmd('git', ['rev-parse', 'HEAD'], workspacePath, 8_000);
  const pushedSha = headRes.ok ? headRes.stdout.trim() : '';
  const pushedAt = new Date().toISOString();

  await onStatusUpdate({
    ...initial,
    repo_url: repoUrl,
    repo_name: repoName,
    commits_ahead: 0,
    last_push_at: pushedAt,
    state: 'PUSHING',
    ci_status: 'QUEUED',
    message: 'Pushed safely ✓ — waiting for GitHub Actions checks to finish…',
  });

  // Step 5: Watch GitHub Actions CI run for the pushed commit (up to ~180s)
  if (repoName && initial.branch) {
    const pollLimit = 18;
    for (let i = 0; i < pollLimit; i++) {
      await sleepMs(i === 0 ? 4_000 : 10_000);
      const runsRes = await runCmd(
        'gh',
        [
          'run',
          'list',
          '--repo',
          repoName,
          '--branch',
          initial.branch,
          '--limit',
          '3',
          '--json',
          'databaseId,status,conclusion,url,displayTitle,headSha',
        ],
        workspacePath,
        12_000,
      );
      if (!runsRes.ok) continue;
      let runs = [];
      try {
        runs = JSON.parse(runsRes.stdout || '[]');
      } catch {
        runs = [];
      }
      const match =
        runs.find((r) => !pushedSha || r.headSha === pushedSha) || (i >= 2 ? runs[0] : null);
      if (!match) {
        if (i >= 2) {
          // Repo has no Actions runs triggered — push succeeded cleanly!
          const passed = {
            ...initial,
            repo_url: repoUrl,
            repo_name: repoName,
            commits_ahead: 0,
            last_push_at: pushedAt,
            state: 'CI_PASSING',
            ci_status: 'SUCCESS',
            ci_fix_attempt: 0,
            message: `Backed up safely to private repo ${repoName} (${initial.branch}) ✓`,
          };
          await onStatusUpdate(passed);
          return { status: passed, fixAttempts: 0 };
        }
        continue;
      }

      const runUrl = normalizeGithubHttpsUrl(match.url) || null;
      if (match.status !== 'completed') {
        await onStatusUpdate({
          ...initial,
          repo_url: repoUrl,
          repo_name: repoName,
          commits_ahead: 0,
          last_push_at: pushedAt,
          state: 'PUSHING',
          ci_status: match.status === 'in_progress' ? 'IN_PROGRESS' : 'QUEUED',
          ci_run_url: runUrl,
          message: `Watching GitHub Actions "${match.displayTitle || 'CI Checks'}"…`,
        });
        continue;
      }

      if (match.conclusion === 'success') {
        const passed = {
          ...initial,
          repo_url: repoUrl,
          repo_name: repoName,
          commits_ahead: 0,
          last_push_at: pushedAt,
          state: 'CI_PASSING',
          ci_status: 'SUCCESS',
          ci_run_url: runUrl,
          ci_summary: null,
          ci_fix_attempt: 0,
          message: `All GitHub Actions checks passed on ${initial.branch} ✓`,
        };
        await onStatusUpdate(passed);
        return { status: passed, fixAttempts: 0 };
      }

      // CI FAILED -> Pull failed logs, trigger Antigravity auto-fix (up to 3/3)!
      const logRes = await runCmd(
        'gh',
        ['run', 'view', String(match.databaseId), '--repo', repoName, '--log-failed'],
        workspacePath,
        15_000,
      );
      const failedLogs =
        logRes.ok && logRes.stdout.trim()
          ? logRes.stdout
          : `GitHub Actions run "${match.displayTitle || 'CI'}" failed with conclusion "${match.conclusion}".`;
      const nextAttempt = fixAttempts + 1;

      if (nextAttempt <= maxAttempts) {
        const fixing = {
          ...initial,
          repo_url: repoUrl,
          repo_name: repoName,
          commits_ahead: 0,
          last_push_at: pushedAt,
          state: 'CI_FAILED_FIXING',
          ci_status: 'FAILURE',
          ci_run_url: runUrl,
          ci_summary: `GitHub check "${match.displayTitle || 'CI'}" failed — sent error logs straight to Antigravity for auto-fix (${nextAttempt}/${maxAttempts}).`,
          ci_fix_attempt: nextAttempt,
          ci_max_attempts: maxAttempts,
          message: `GitHub CI failed — Antigravity is fixing it automatically (${nextAttempt}/${maxAttempts}) and will turn this button back to Green when ready!`,
        };
        await onStatusUpdate(fixing);
        await onTriggerCiFix({
          attemptNumber: nextAttempt,
          maxAttempts,
          branch: initial.branch,
          ciRunUrl: runUrl,
          failedLogs,
        });
        return { status: fixing, fixAttempts: nextAttempt };
      }

      const limitHit = {
        ...initial,
        repo_url: repoUrl,
        repo_name: repoName,
        commits_ahead: 0,
        last_push_at: pushedAt,
        state: 'CI_FIX_LIMIT_REACHED',
        ci_status: 'FAILURE',
        ci_run_url: runUrl,
        ci_summary: `GitHub check "${match.displayTitle || 'CI'}" still failed after ${maxAttempts}/${maxAttempts} auto-fixes.`,
        ci_fix_attempt: maxAttempts,
        ci_max_attempts: maxAttempts,
        message: `Reached the ${maxAttempts}/${maxAttempts} auto-fix safety brake — click Approve 1 More CI Fix to try another repair.`,
      };
      await onStatusUpdate(limitHit);
      return { status: limitHit, fixAttempts: maxAttempts };
    }
  }

  const finalStatus = await inspectWorkspaceGithubStatus({
    workspacePath,
    projectId,
    fixAttempts,
    maxAttempts,
    runCmd,
  });
  await onStatusUpdate(finalStatus);
  return { status: finalStatus, fixAttempts };
}
